package versola.oauth.handoff

import versola.oauth.AuthMetrics
import versola.oauth.authorize.model.ResponseTypeEntry
import versola.oauth.client.model.{PassedFactorRecord, TenantId}
import versola.oauth.clientauth.ClientAssertionRepository
import versola.oauth.conversation.model.ConversationRecord
import versola.oauth.session.SessionRepository
import versola.oauth.session.model.{PublicSessionId, SupersededSession}
import versola.user.given
import versola.user.model.UserId
import versola.util.http.HandoffForward
import versola.util.{Base64, CoreConfig, Dpop, Email, Es256Jwt, JWT, Phone, RoutingKey}
import zio.http.URL
import zio.json.*
import zio.json.ast.Json
import zio.{Chunk, Clock, Duration, IO, Task, UIO, ZIO, ZLayer, durationInt}

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant

/** A sign-in handed from the cell that took it to the cell that holds its user (versolauth/versola#547 D18, #1046).
  *
  * A new sign-in is placed in a cell before anyone knows who is signing in. When the address typed, a login and password, a passkey, a
  * verified registration or a session the browser holds belongs to another cell, the first cell seals what the request asked for, and says so
  * to the edge in front of it ([[versola.util.http.HandoffForward.Directive]]); the edge sends the seal, and where the purpose has one the body of
  * the request, to the cell that holds the user, and relays what that cell answers. The seal does not travel through the browser, so it is not
  * bound by what a cookie can hold.
  *
  * The seal is a JWS signed with ES256 by the key central made for the cell that seals, and is not encrypted: it goes from one cell to the
  * other over the network between them, through the edge. Only a cell the receiving cell knows by its key can have made it, and which one is
  * in the seal (`iss`); no key is shared between cells, and the private half of a cell's key is given to that cell alone, so a cell cannot make
  * a seal in another's name. It names the cell it is for (`aud`), lives [[CellHandoff.Lifetime]], and has an id (`jti`) that the cell that opens
  * it takes once: a seal that is presented twice is refused the second time, whatever it carries.
  *
  * ==What a seal is for==
  * One payload type carries a [[CellHandoff.Purpose]]:
  *   - `address`: the address typed on the credential card names a user of the other cell, which starts the sign-in with it as the login hint;
  *   - `submission`: a login and password, or a passkey with no address typed, name the user only once they are submitted, and the person is
  *     not asked for them twice: the edge sends the body of the POST with the seal, and the other cell checks it in the sign-in it starts;
  *   - `registration`: a registration whose credential was verified in a cell that takes no users;
  *   - `authorize`: the request had the address as its `login_hint`, and nothing of the sign-in has been shown yet;
  *   - `sso`: the browser holds a session of the other cell, which decides with it and starts a normal sign-in when it has none.
  *
  * The first three act on a conversation the person is in, so they carry a digest of the first cell's conversation cookie, which the browser
  * must still present (a seal made for somebody's own account cannot be posted from another site into a browser that never held that
  * conversation); a submission also carries the digest of the body it was made for, so that the seal cannot be used for another.
  */
trait CellHandoff:
  /** The seal for `sealing`, signed with this cell's key. Fails with [[CellHandoff.NoKey]] when this cell has no key to sign with. */
  def seal(sealing: CellHandoff.Sealing): Task[String]

  /** What was sealed for this cell and has not expired. The caller checks what the purpose requires of the request ([[CellHandoff.Payload.checks]])
    * and takes the `jti` once. */
  def open(presented: String): IO[CellHandoff.Refused, CellHandoff.Opened]

object CellHandoff:
  /** How long a seal is good for. Short, because it is made at the moment the edge is about to use it, and used within a hop (the edge's deadline is
    * [[versola.util.http.HandoffForward.Deadline]]): a seal that has outlived a failed hop is not a way back in. */
  val Lifetime: Duration = 15.seconds

  /** The clock skew between cells that a seal is held to, one way and the other. A seal is refused as [[Refused.Forged]] when it expires
    * more than [[Lifetime]] plus this from now (no cell makes one that lives longer), and a seal up to this long past its `exp` is still taken;
    * the record that it was taken is kept that long past `exp` as well, so that the leeway is not a second use. */
  val ClockLeeway: Duration = 10.seconds

  /** The most the parameters of an authorization request may weigh as JSON, in a deployment with cells: the request is refused at `/authorize`
    * as `invalid_request` when they are over it, so that no seal made later for it can be too large to be sent
    * ([[versola.util.http.HandoffForward.MaxSealChars]]). Not applied by an auth that is no cell, which hands nothing over. */
  val MaxParametersBytes: Int = 128 * 1024

  /** This cell has no key to sign a seal with (central has not been reached since it started, or serves none it can read): nothing can
    * be handed over. The caller keeps its conversation, as for a directory that does not answer. */
  final case class NoKey(cell: String) extends RuntimeException(s"cell '$cell' has no key to sign a handoff with")

  /** What this cell records, where the records of things seen once are kept, when it hands over a sign-in that replaces one of its
    * own sessions: the session and its user. The cell where the sign-in finishes has the session ended through central, and this cell
    * ends it on that request only when it has this record ([[handedSessionKey]]). Without it any cell could have any session of any
    * user ended by naming it; with it, a session is ended only after its own cell gave it up. */
  val HandedSessions = "cell handed session"

  /** How long after a handoff the session it replaces may be ended on the word of another cell: the time a sign-in is given to
    * finish in the cell it was handed to. Bounded by what the store of such records holds (`PostgresClientAssertionRepository`);
    * a sign-in that takes longer leaves the session to expire, as one that cannot be ended for any other reason does. */
  val HandedSessionLifetime: Duration = 15.minutes

  /** What the id of a seal is recorded under by the cell that takes it, once. A name with spaces, as the others ([[HandedSessions]]). */
  val HandedSeals = "cell handoff"

  /** What the slots of the hand-offs of one conversation are recorded under ([[HandoffsPerConversation]]). Like [[HandedSessions]] and the name the ids of
    * seals are recorded under, a name with spaces: no client id has one (`^[a-z][a-z0-9-]*$`), so the record of none of a client's assertions is one of these. */
  val HandoffSlots = "cell handoff slots"

  /** The most a sign-in that stays in a cell may be handed over: each of its requests that the other cell takes is one, and a person who types
    * addresses of other cells again and again, or a script, is refused after this many. The conversation of the first cell keeps its step. */
  val HandoffsPerConversation: Int = 5

  /** The hand-offs of a conversation are all taken: the sign-in stays where it is, and the person is told the step is unavailable. */
  case object BudgetExhausted extends RuntimeException("the sign-in has been handed over as often as one may be")

  /** What the bodies of passkey assertions handed over are recorded under ([[AssertionUsed]]); a name with spaces, as the others. */
  val HandedAssertions = "cell handed assertions"

  /** A passkey assertion that was handed over once is presented again in the conversation that stays behind: an assertion is good once, as in a cell
    * of one, and is not sent again. */
  case object AssertionUsed extends RuntimeException("the passkey assertion was handed over before")

  def handedSessionKey(userId: UserId, sessionId: PublicSessionId): String = s"$userId:$sessionId"

  /** What a seal is for: the claim `purpose`, one of a closed set that is also the label of the metrics. */
  enum Purpose(val wire: String):
    case Address extends Purpose("address")
    case Submission extends Purpose("submission")
    case Registration extends Purpose("registration")
    case Authorize extends Purpose("authorize")
    case Sso extends Purpose("sso")

    /** Whether the seal acts on a conversation the browser holds the cookie of, which it must present. */
    def bindsCookie: Boolean = this == Address || this == Submission || this == Registration

    /** Whether the request that carries the seal brings the body it was made for. */
    def replaysBody: Boolean = this == Submission

  object Purpose:
    def fromWire(wire: String): Option[Purpose] = values.find(_.wire == wire)

  /** Why a handoff is not taken; a closed set. `reason` is the description of the recorded error, `code` the stable word of the label `reason` of
    * `auth_handoff_refused_total` and the value of [[versola.util.http.HandoffForward.RefusedHeader]]: snake_case, never made of what a request carries. */
  enum Refused(val reason: String, val code: String):
    case Malformed extends Refused("malformed", "malformed")
    case Forged extends Refused("not sealed by a cell", "forged")
    case Expired extends Refused("expired", "expired")
    case Elsewhere extends Refused("sealed for another cell", "elsewhere")
    case NotACell extends Refused("this auth is not a cell", "not_a_cell")
    case AnotherBrowser extends Refused("not the browser the sign-in was started in", "another_browser")
    case BodyMismatch extends Refused("not the body the seal was made for", "body")
    case Replayed extends Refused("presented before", "replayed")
    case Purpose extends Refused("sealed for a use this cell does not know", "purpose")
    case TooLarge extends Refused("more than a request of a handoff may weigh", "too_large")

  /** A seal that was opened: its purpose and what it carries, and what the cell that opened it needs to take it once.
    *
    * @param jti the id of the seal, taken once by the cell that opens it
    * @param expiresAt when the seal can no longer be opened (its `exp` and the [[ClockLeeway]]), which is how long its id is kept
    */
  final case class Opened(purpose: Purpose, payload: Payload, jti: String, expiresAt: Instant)

  /** What a seal carries. Who made it, whom it is for, what for, and when it expires are claims of the seal, checked once.
    *
    * @param params what an authorization request asked for, as the parameters of `/authorize` it was made with or resolved to, with the address
    *   typed as its `login_hint` where the purpose is `address`; the receiving cell validates them as it validates any authorization request
    * @param pushed the request was pushed (RFC 9126), which the receiving cell's record of the request says as well
    * @param uiLocale the `ui_locale` the person picked on the page that submitted, which is a query parameter and does not come with the body
    * @param inline the submission was made from script, and the answer is wanted in the shape a script reads
    * @param cookie [[cookieDigest]] of the first cell's conversation cookie; required for an address, a submission and a registration
    * @param body [[bodyDigest]] of the body the request is replayed with; required for a submission
    * @param passkeyRequest the assertion request (with its challenge) a passkey submission answered; none for a login and password
    * @param registered what the first cell verified, for a registration
    * @param superseded the session the browser had in the first cell when the sign-in was started there, which a sign-in that finishes in the
    *   receiving cell replaces: that cell has it ended through central once the sign-in is finished, as the first cell would have ended it itself
    * @param ip the address of the client as the first cell read it by the header the tenant names, for every purpose: the request the receiving cell is
    *   posted comes from the edge, and no header of it is the client's, so this is the address its audit and antifraud records have
    */
  final case class Payload(
      params: Map[String, List[String]],
      pushed: Boolean,
      uiLocale: Option[String],
      inline: Boolean,
      cookie: Option[String],
      body: Option[String],
      passkeyRequest: Option[String],
      registered: Option[RegisteredPayload],
      superseded: Option[SupersededSession],
      ip: Option[String],
  ) derives JsonCodec:

    /** Whether the payload has what its purpose requires and nothing that purpose has no use for: a seal that does not is not one a cell makes. */
    def completeFor(purpose: Purpose): Boolean =
      val bound = !purpose.bindsCookie || cookie.isDefined
      val replays = body.isDefined == purpose.replaysBody
      val registration = registered.isDefined == (purpose == Purpose.Registration) && registered.forall(_.registered.isDefined)
      val passkey = passkeyRequest.isEmpty || purpose == Purpose.Submission
      bound && replays && registration && passkey

  /** What the first cell says of a credential it verified, as it is carried: exactly one of the email and the phone number. */
  final case class RegisteredPayload(email: Option[Email], phone: Option[Phone], verified: PassedFactorRecord, tenantId: TenantId)
    derives JsonCodec:
    /** `None` unless exactly one of the email and the phone number is there. */
    def registered: Option[Registered] =
      (email, phone) match
        case (Some(email), None) => Some(Registered(credential = Left(email), verified = verified, tenantId = tenantId))
        case (None, Some(phone)) => Some(Registered(credential = Right(phone), verified = verified, tenantId = tenantId))
        case _ => None

  /** What a cell that verified a credential says of it to the cell that registers the user.
    *
    * @param credential the email or phone number the code was verified for
    * @param verified which factor verified it and when, as the conversation recorded it: the sign-in that ends in the other cell
    *   has the same `amr` and `auth_time`
    * @param tenantId the tenant of the client the request is for; the cell that registers checks it is the one of its own client
    */
  final case class Registered(credential: Either[Email, Phone], verified: PassedFactorRecord, tenantId: TenantId)

  /** What a cell seals. Every field is given: which of them the purpose needs is [[Payload.completeFor]].
    *
    * @param cookie the content of this cell's conversation cookie, as the browser presented it
    * @param body the body of the request the seal travels with, as the browser sent it
    * @param conversation the conversation whose session the sign-in replaces, where there is one
    */
  final case class Sealing(
      to: RoutingKey.CellId,
      purpose: Purpose,
      params: Map[String, List[String]],
      pushed: Boolean,
      uiLocale: Option[String],
      inline: Boolean,
      cookie: Option[String],
      body: Option[Chunk[Byte]],
      passkeyRequest: Option[String],
      registered: Option[Registered],
      conversation: Option[ConversationRecord],
      ip: Option[String],
  )

  /** `params` with the `redirect_uri` as the client registered it. A request is accepted only when its `redirect_uri` is, character for character, one the
    * client registered (RFC 6749 §3.1.2.3), and the one a cell holds is a parsed URL, which writes itself back normalized (`%20` in a query as `+`): sent like
    * that, the cell that is handed the request would refuse a redirect the first cell accepted. The registered string that normalizes to the same URL is
    * the one the request was accepted with. */
  def withRegisteredRedirect(params: Map[String, List[String]], registered: Set[String]): Map[String, List[String]] =
    params.get("redirect_uri") match
      case Some(List(written)) if !registered.contains(written) =>
        registered
          .find(candidate => URL.decode(candidate).toOption.exists(_.encode == written))
          .fold(params)(exact => params.updated("redirect_uri", List(exact)))
      case _ => params

  /** What a seal keeps of a conversation cookie. */
  def cookieDigest(content: String): String =
    Base64.urlEncode(MessageDigest.getInstance("SHA-256").digest(content.getBytes(StandardCharsets.UTF_8)))

  /** Whether `content` is the cookie whose [[cookieDigest]] is `digest`. */
  def sameCookie(digest: String, content: String): Boolean =
    MessageDigest.isEqual(digest.getBytes(StandardCharsets.UTF_8), cookieDigest(content).getBytes(StandardCharsets.UTF_8))

  /** What a seal keeps of the body it travels with. */
  def bodyDigest(body: Chunk[Byte]): String =
    Base64.urlEncode(MessageDigest.getInstance("SHA-256").digest(body.toArray))

  /** Whether `body` is the body whose [[bodyDigest]] is `digest`. */
  def sameBody(digest: String, body: Chunk[Byte]): Boolean =
    MessageDigest.isEqual(digest.getBytes(StandardCharsets.UTF_8), bodyDigest(body).getBytes(StandardCharsets.UTF_8))

  /** The parameters of the request a conversation was started for, with the credential, where there is one, as the login
    * hint. A pushed request and a request object are already resolved in the record, so what is written here is the
    * request itself.
    *
    * What decides whether a session the browser already has may be used is not written, because the home cell has no
    * such session to decide about: a session cookie names its cell, so a browser with a session in the home cell was
    * sent there by `/authorize` in the first place. That is `max_age`, `prompt=login` and `prompt=select_account`; the
    * sign-in in the home cell is always a new authentication, and its `auth_time` says so. `prompt=none` never starts
    * a conversation, and an `id_token_hint` that names a user starts one that knows its user, which is not handed over.
    *
    * The session the browser had in the first cell is named in the seal beside the parameters
    * ([[Payload.superseded]]): a sign-in that finishes in the home cell has it ended through central. Its refresh
    * tokens are ended with it and not moved to the new session, as they are for the same user in one cell: the user of
    * a session in this cell is not a user of the home cell. */
  def paramsOf(record: ConversationRecord, credential: Option[Either[Email, Phone]]): Map[String, List[String]] =
    def one(name: String, value: Option[String]) = value.map(name -> List(_))
    List(
      one("client_id", Some(record.clientId)),
      one("redirect_uri", Some(record.redirectUri.encode)),
      one("response_type", Some(if record.responseType.contains(ResponseTypeEntry.IdToken) then "code id_token" else "code")),
      one("response_mode", Some(record.responseMode.parameterValue)),
      one("scope", Option.when(record.scope.nonEmpty)(record.scope.toList.map(identity[String]).sorted.mkString(" "))),
      one("state", record.state.map(identity[String])),
      one("code_challenge", record.codeChallenge.map(identity[String])),
      one("code_challenge_method", record.codeChallengeMethod.map(_.toString)),
      one("nonce", record.nonce.map(identity[String])),
      one("claims", record.requestedClaims.map(_.toJson)),
      one("ui_locales", record.uiLocales.filter(_.nonEmpty).map(_.mkString(" "))),
      one("prompt", Option.when(record.promptConsent)("consent")),
      one("acr_values", record.targetAcr.map(identity[String])),
      one("authorization_details", record.authorizationDetails.map(_.toJson)),
      one(Dpop.Jkt.Parameter, record.dpopJkt),
      one("login_hint", credential.map(_.merge)),
      Option.when(record.resources.nonEmpty)("resource" -> record.resources.map(identity[String])),
    ).flatten.toMap

  val live: ZLayer[CoreConfig & CellRegistry & SessionRepository & ClientAssertionRepository, Nothing, CellHandoff] =
    ZLayer.fromFunction(Impl(_, _, _, _))

  /** The seals a cell makes are signed here with its own key and opened with the keys of the cell that made them
    * ([[CellRegistry.handoffKeysOf]]); there is no encryption and so no RSA operation on the route that opens them. */
  class Impl(
      config: CoreConfig,
      registry: CellRegistry,
      sessions: SessionRepository,
      records: ClientAssertionRepository,
  ) extends CellHandoff:

    override def seal(sealing: Sealing): Task[String] =
      for
        own <- ZIO.fromOption(config.cellId).orElseFail(IllegalStateException("an auth that is no cell has no handoff to seal"))
        // A cell that has not read its key yet reads the cells once more before it is refused.
        key <- registry.ownHandoffKey.some
          .orElse(registry.refreshAfterMiss *> registry.ownHandoffKey.some)
          .orElseFail(NoKey(own))
        made <- sealing.conversation.fold(ZIO.succeed((Option.empty[SupersededSession], ZIO.unit: UIO[Unit])))(supersededBy)
        (superseded, recording) = made
        payload = Payload(
          params = sealing.params,
          pushed = sealing.pushed,
          uiLocale = sealing.uiLocale,
          inline = sealing.inline,
          cookie = sealing.cookie.map(cookieDigest),
          body = sealing.body.map(bodyDigest),
          passkeyRequest = sealing.passkeyRequest,
          registered = sealing.registered.map: registered =>
            RegisteredPayload(
              email = registered.credential.left.toOption,
              phone = registered.credential.toOption,
              verified = registered.verified,
              tenantId = registered.tenantId,
            ),
          superseded = superseded,
          ip = sealing.ip,
        )
        // What the purpose requires is made here, not left to the cell that opens the seal to find missing.
        _ <- ZIO.fail(
          IllegalStateException(s"a ${sealing.purpose.wire} seal is not made of what it requires"),
        ).unless(payload.completeFor(sealing.purpose))
        body <- ZIO.fromEither(payload.toJsonAST).mapError(IllegalStateException(_))
        jws <- JWT.serialize(
          claims = JWT.Claims(
            issuer = own,
            subject = own,
            audience = List(sealing.to),
            custom = Json.Obj("purpose" -> Json.Str(sealing.purpose.wire), "payload" -> body),
          ),
          ttl = Lifetime,
          signature = JWT.Signature.Asymmetric(algorithm = JWT.Algorithm.ES256, keyId = key.keyId, privateKey = key.privateKey),
        )
        // Every seal is measured: how large the requests of the clients come.
        _ <- AuthMetrics.handoffSealed(sealing.purpose.wire, jws.length)
        _ <- ZIO.fail(
          IllegalStateException(s"a seal of ${jws.length} characters is over what an edge sends"),
        ).when(jws.length > HandoffForward.MaxSealChars)
        // Taken once the value is known to be one that can be sent: a value that is not sent leaves no record, and uses no slot.
        _ <- ZIO.foreachDiscard(sealing.cookie)(takeSlot)
        _ <- ZIO.foreachDiscard(sealing.body.filter(_ => sealing.passkeyRequest.isDefined))(takeAssertion(_))
        _ <- recording
      yield jws

    /** One of the [[HandoffsPerConversation]] slots of the conversation whose cookie is `content`, kept as long as a conversation is (the longest it can live
      * is under what the store keeps a record, 24 minutes): [[BudgetExhausted]] when they are all taken. The slots are records of what is seen once,
      * which is what the store is for, so that no table is added and no field of the conversation changes. */
    private def takeSlot(content: String): Task[Unit] =
      val digest = cookieDigest(content)
      for
        now <- Clock.instant
        // One call for the whole cap, not one per slot: the first slot that is free is taken.
        taken <- records.recordFirstAbsent(
          clientId = HandoffSlots,
          jtis = (1 to HandoffsPerConversation).toList.map(slot => s"$digest:$slot"),
          expiresAt = now.plus(HandedSessionLifetime),
        )
        _ <- ZIO.fail(BudgetExhausted).unless(taken)
      yield ()

    /** Records the assertion a passkey submission carries as handed over: the conversation that stays behind has the challenge it answered still, so the
      * second presentation of the same assertion would be a second sign-in. */
    private def takeAssertion(body: Chunk[Byte]): Task[Unit] =
      Clock.instant.flatMap: now =>
        records.recordIfAbsent(clientId = HandedAssertions, jti = bodyDigest(body), expiresAt = now.plus(HandedSessionLifetime))
          .flatMap(fresh => ZIO.fail(AssertionUsed).unless(fresh).unit)

    /** The session this sign-in replaces, as the home cell can name it: the one handed here with the sign-in, or this cell's own, by its
      * public id, and what is to be done to record it as handed over ([[CellHandoff.HandedSessions]]), which the caller does only once the value
      * is known to be one that can be sent. A session that cannot be read is left out, and stays until it expires: the sign-in is not refused for it. */
    private def supersededBy(record: ConversationRecord): UIO[(Option[SupersededSession], UIO[Unit])] =
      record.supersededSession match
        case handed @ Some(_) => ZIO.succeed((handed, ZIO.unit))
        case None =>
          (record.priorSessionId, record.priorSessionUserId) match
            case (Some(id), Some(userId)) =>
              sessions.findSession(id)
                .map: found =>
                  found.fold((Option.empty[SupersededSession], ZIO.unit: UIO[Unit])): session =>
                    (
                      Some(SupersededSession(userId = userId, sessionId = session.publicId)),
                      Clock.instant
                        .flatMap(now =>
                          records.recordIfAbsent(
                            clientId = HandedSessions,
                            jti = handedSessionKey(userId, session.publicId),
                            expiresAt = now.plus(HandedSessionLifetime),
                          ),
                        )
                        // Not recorded, the home cell's request to end the session is refused here and the session expires by itself.
                        .unit
                        .catchAllCause(cause =>
                          ZIO.logWarningCause("Could not record the session a handed sign-in replaces; it is left to expire", cause),
                        ),
                    )
                .catchAllCause(cause =>
                  ZIO.logWarningCause("Could not read the session a handed sign-in replaces; it is left to expire", cause)
                    .as((Option.empty[SupersededSession], ZIO.unit: UIO[Unit])),
                )
            case _ => ZIO.succeed((None, ZIO.unit))

    private case class Issuer(iss: String) derives JsonDecoder

    private case class Kid(kid: String) derives JsonDecoder

    /** The claims of a seal that matter to the cell that opens it. */
    private case class Claims(iss: String, aud: List[String], exp: Long, jti: String, purpose: String, payload: Json)

    private val claimsDecoder: JsonDecoder[Claims] = JsonDecoder[Json.Obj].mapOrFail: obj =>
      for
        iss <- obj.get("iss").flatMap(_.asString).toRight("no iss")
        aud <- obj.get("aud") match
          case Some(Json.Str(single)) => Right(List(single))
          case Some(Json.Arr(many)) => Right(many.collect { case Json.Str(value) => value }.toList)
          case _ => Left("no aud")
        exp <- obj.get("exp").flatMap(_.asNumber).map(_.value.longValue).toRight("no exp")
        jti <- obj.get("jti").flatMap(_.asString).toRight("no jti")
        purpose <- obj.get("purpose").flatMap(_.asString).toRight("no purpose")
        payload <- obj.get("payload").toRight("no payload")
      yield Claims(iss = iss, aud = aud, exp = exp, jti = jti, purpose = purpose, payload = payload)

    /** The keys of the cell `iss` that list `kid`: read once more from central when there are none, as a cell registered a moment ago is
      * unknown to this auth until its next refresh (at most once in [[CellRegistry.MissRefreshEvery]], whoever asks). */
    private def keysFor(iss: String, kid: String): IO[Refused, JWT.PublicKeys] =
      val found = registry.handoffKeysOf(iss).map(_.filter(keys => keys.keys.getKeyByKeyId(kid) != null))
      found.some.orElse(registry.refreshAfterMiss *> found.some).orElseFail(Refused.Forged)

    /** Everything that is not the sealing cell's key, the audience, the purpose, or the clock is a seal that was not made by a cell this
      * one knows: the algorithm is ES256 whatever the header says, and a seal with no `exp` or no `jti` is not one a cell makes. */
    override def open(presented: String): IO[Refused, Opened] =
      for
        own <- ZIO.fromOption(config.cellId).orElseFail(Refused.NotACell)
        _ <- ZIO.fail(Refused.TooLarge).when(presented.length > HandoffForward.MaxSealChars)
        _ <- ZIO.fail(Refused.Malformed).unless(presented.count(_ == '.') == 2)
        // Read before it is verified, only to know whose key to verify it with: nothing else in it is believed until then.
        sealer <- JWT.parseClaims[Issuer](presented).orElseFail(Refused.Forged)
        header <- JWT.parseHeader[Kid](presented).orElseFail(Refused.Forged)
        keys <- keysFor(sealer.iss, header.kid)
        // The expiry is judged below, with the leeway between cells, and not by the verifier.
        claims <- Es256Jwt.deserialize[Claims](presented, keys, validateExpiry = false)(using claimsDecoder).orElseFail(Refused.Forged)
        // A cell does not hand a sign-in to itself, so a seal that says it did is not one a cell makes.
        _ <- ZIO.fail(Refused.Forged).when(claims.iss == own)
        now <- Clock.instant
        expires = Instant.ofEpochSecond(claims.exp)
        // A seal that lives longer than a cell makes one is not a cell's: whoever holds a key could otherwise mint one that stays good for years.
        _ <- ZIO.fail(Refused.Forged).when(expires.isAfter(now.plus(Lifetime).plus(ClockLeeway)))
        _ <- ZIO.fail(Refused.Expired).when(expires.plus(ClockLeeway).isBefore(now))
        _ <- ZIO.fail(Refused.Elsewhere).unless(claims.aud.contains(own: String))
        // Compared after the signature, so that nothing about a seal that is not one is learned from which use it was for.
        purpose <- ZIO.fromOption(Purpose.fromWire(claims.purpose)).orElseFail(Refused.Purpose)
        payload <- ZIO.fromEither(claims.payload.as[Payload]).orElseFail(Refused.Forged)
        _ <- ZIO.fail(Refused.Forged).unless(payload.completeFor(purpose))
      yield Opened(purpose = purpose, payload = payload, jti = claims.jti, expiresAt = expires.plus(ClockLeeway))
