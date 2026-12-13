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
import versola.util.{Base64, CoreConfig, Dpop, Email, Es256Jwt, JWT, Phone, RoutingKey}
import zio.http.{Path, URL}
import zio.json.*
import zio.json.ast.Json
import zio.{Clock, Duration, IO, Task, UIO, ZIO, ZLayer, durationInt}

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant

/** A sign-in handed from the cell that took it to the cell that holds its user (versolauth/versola#547 D18, #1046).
  *
  * A new sign-in is placed in a cell before anyone knows who is signing in. When the address typed belongs to a user of
  * another cell, the first cell seals what the authorization request asked for together with the address, and sends
  * the browser to the home cell with it; the home cell opens it and starts the request as its own `/authorize` would,
  * with the address as the login hint.
  *
  * The seal is a JWS signed with ES256 by the key central made for the cell that seals, and is not encrypted: it travels in a
  * cookie ([[HandoffCookie]]) and not in a URL, so nothing reads it on the way that could not read the browser's cookies. Only a
  * cell the home cell knows by its key can have made it, and which one is in the seal (`iss`); no key is shared between
  * cells, and the private half of a cell's key is given to that cell alone, so a cell cannot make a seal in another's name.
  * It names the cell it is for (`aud`), lives [[CellHandoff.Lifetime]], and has an id (`jti`) that the cell that opens it takes
  * once: a seal that is presented twice is refused the second time, whatever it carries.
  *
  * ==A submission handed over (versolauth/versola#1048)==
  * A login and password, or a passkey with no address typed, name the user only once they are submitted, and the person
  * is not asked for them twice: the first cell answers the POST with a `307` to the home cell, the browser repeats the
  * same POST there, and the home cell checks it in the request it starts. Such a seal does more than start a sign-in,
  * so it carries more: a digest of the first cell's conversation cookie, which the browser must still present (a seal made
  * for somebody's own account cannot be posted from another site into a browser that never held that conversation), and,
  * for a passkey, the request the assertion answers.
  */
trait CellHandoff:
  /** The value of the handoff cookie ([[HandoffCookie]]): the routing key of `to` in front of the seal, so that what is in front of
    * the cells sends the browser there. Fails with [[CellHandoff.NoKey]] when this cell has no key to sign with, and with
    * [[CellHandoff.TooLarge]] when the value is more than a cookie may be ([[CellHandoff.MaxLength]]). */
  def seal(record: ConversationRecord, credential: Either[Email, Phone], to: RoutingKey.CellId): Task[String]

  /** The same for a submission the home cell is to check ([[CellHandoff.Submission]]).
    *
    * @param cookie the content of this cell's conversation cookie, as the browser presented it
    * @param passkeyRequest the assertion request a passkey submission answers; none for a login and password
    */
  def sealSubmission(record: ConversationRecord, to: RoutingKey.CellId, cookie: String, passkeyRequest: Option[String]): Task[String]

  /** What was sealed for this cell and has not expired. The caller takes the `jti` once. */
  def open(presented: String): IO[CellHandoff.Refused, CellHandoff.Opened[CellHandoff.Payload]]

  /** A registration whose credential was verified in this cell, handed to `to`, which takes users (versolauth/versola#1052): the
    * value of the `registration` parameter of `/challenge/registration`. Bound to the browser's conversation cookie and taken once
    * by the cell that opens it, like a submission. Fails with [[CellHandoff.NoKey]] and [[CellHandoff.TooLarge]] as [[seal]] does.
    *
    * @param cookie the content of this cell's conversation cookie, as the browser presented it
    */
  def sealRegistration(record: ConversationRecord, registered: CellHandoff.Registered, to: RoutingKey.CellId, cookie: String): Task[String]

  /** What was sealed for this cell as a registration and has not expired. A seal made for another use is refused as
    * [[CellHandoff.Refused.Purpose]], whoever made it. */
  def openRegistration(presented: String): IO[CellHandoff.Refused, CellHandoff.Opened[CellHandoff.RegistrationPayload]]

object CellHandoff:
  val Lifetime: Duration = 1.minute

  /** The clock skew between cells that a seal is held to, one way and the other. A seal is refused as [[Refused.Forged]] when it expires
    * more than [[Lifetime]] plus this from now (no cell makes one that lives longer), and a seal up to this long past its `exp` is still taken;
    * the record that it was taken is kept that long past `exp` as well, so that the leeway is not a second use. */
  val ClockLeeway: Duration = 10.seconds

  /** The most the value of the handoff cookie may be, in characters. A browser keeps 4096 bytes per cookie, its name and attributes
    * included (RFC 6265 §6.1), and an ingress in front of edge with a 4k buffer for response headers has to pass the whole
    * `Set-Cookie` line with the other headers of the answer: what is more is lost on the way, after the first cell had ended its
    * conversation. An authorization request with a very large `authorization_details` or `claims` would be. */
  val MaxLength = 3400

  /** A request too large to be sealed into a cookie ([[MaxLength]]). The caller keeps its conversation. */
  final case class TooLarge(length: Int) extends RuntimeException(s"a handoff of $length characters is over $MaxLength")

  /** This cell has no key to sign a seal with (central has not been reached since it started, or serves none it can read): nothing can
    * be handed over. The caller keeps its conversation, as for a directory that does not answer. */
  final case class NoKey(cell: String) extends RuntimeException(s"cell '$cell' has no key to sign a handoff with")

  /** What this cell records, where the records of things seen once are kept, when it hands over a sign-in that replaces one of its
    * own sessions: the session and its user. The cell where the sign-in finishes has the session ended through central, and this cell
    * ends it on that request only when it has this record ([[handedSessionKey]]). Without it any cell could have any session of any
    * user ended by naming it; with it, a session is ended only after its own cell gave it up. */
  val HandedSessions = "cell-handed-session"

  /** How long after a handoff the session it replaces may be ended on the word of another cell: the time a sign-in is given to
    * finish in the cell it was handed to. Bounded by what the store of such records holds (`PostgresClientAssertionRepository`);
    * a sign-in that takes longer leaves the session to expire, as one that cannot be ended for any other reason does. */
  val HandedSessionLifetime: Duration = 15.minutes

  def handedSessionKey(userId: UserId, sessionId: PublicSessionId): String = s"$userId:$sessionId"

  /** Why a handoff is not taken; a closed set. `reason` is the description of the recorded error, `code` the stable word of the label `reason` of
    * `auth_handoff_refused_total`: snake_case, never made of what a request carries. */
  enum Refused(val reason: String, val code: String):
    case Malformed extends Refused("malformed", "malformed")
    case Forged extends Refused("not sealed by a cell", "forged")
    case Expired extends Refused("expired", "expired")
    case Elsewhere extends Refused("sealed for another cell", "elsewhere")
    case NotACell extends Refused("this auth is not a cell", "not_a_cell")
    case NotASubmission extends Refused("sealed to start a sign-in, not to carry a submission", "not_a_submission")
    case Submission extends Refused("sealed to carry a submission, which a GET does not have", "submission")
    case AnotherBrowser extends Refused("not the browser the sign-in was started in", "another_browser")
    case Replayed extends Refused("presented before", "replayed")
    case Purpose extends Refused("sealed for another use than the one it was presented for", "purpose")

  /** A seal that was opened: what it carries, and what the cell that opened it needs to take it once.
    *
    * @param jti the id of the seal, taken once by the cell that opens it
    * @param expiresAt when the seal can no longer be opened (its `exp` and the [[ClockLeeway]]), which is how long its id is kept
    */
  final case class Opened[A](payload: A, jti: String, expiresAt: Instant)

  /** What an authorization request asked for, as the parameters of `/authorize` it was made with or resolved to, with
    * the address typed as its `login_hint`. The home cell validates them as it validates any authorization request. Who made the
    * seal, whom it is for and when it expires are claims of the seal, checked once.
    *
    * @param submission set when the request that follows the seal is the submission the first cell took
    * @param superseded the session the browser had in the first cell when the sign-in was started there, which a
    *   sign-in that finishes in the home cell replaces: the home cell has it ended through central once the sign-in is
    *   finished, as the first cell would have ended it itself
    */
  final case class Payload(
      params: Map[String, List[String]],
      submission: Option[Submission],
      superseded: Option[SupersededSession],
  ) derives JsonCodec

  /** What a seal that hands a submission over carries besides the request.
    *
    * @param cookie [[cookieDigest]] of the first cell's conversation cookie
    * @param passkeyRequest the assertion request (with its challenge) the passkey answered; none for a login and password
    */
  final case class Submission(cookie: String, passkeyRequest: Option[String]) derives JsonCodec

  /** What a cell that verified a credential says of it to the cell that registers the user.
    *
    * @param credential the email or phone number the code was verified for
    * @param verified which factor verified it and when, as the conversation recorded it: the sign-in that ends in the other cell
    *   has the same `amr` and `auth_time`
    * @param tenantId the tenant of the client the request is for; the cell that registers checks it is the one of its own client
    */
  final case class Registered(credential: Either[Email, Phone], verified: PassedFactorRecord, tenantId: TenantId)

  /** What a seal that hands a verified registration over carries: the request, as for a handoff, and [[Registered]] in place of the
    * login hint.
    *
    * @param cookie [[cookieDigest]] of the first cell's conversation cookie
    * @param superseded as in [[Payload]]
    */
  final case class RegistrationPayload(
      params: Map[String, List[String]],
      cookie: String,
      email: Option[Email],
      phone: Option[Phone],
      verified: PassedFactorRecord,
      tenantId: TenantId,
      superseded: Option[SupersededSession],
  ) derives JsonCodec:
    /** `None` unless exactly one of the email and the phone number is there. */
    def registered: Option[Registered] =
      (email, phone) match
        case (Some(email), None) => Some(Registered(credential = Left(email), verified = verified, tenantId = tenantId))
        case (None, Some(phone)) => Some(Registered(credential = Right(phone), verified = verified, tenantId = tenantId))
        case _ => None

  /** What a seal keeps of a conversation cookie. */
  def cookieDigest(content: String): String =
    Base64.urlEncode(MessageDigest.getInstance("SHA-256").digest(content.getBytes(StandardCharsets.UTF_8)))

  /** Whether `content` is the cookie a seal was made with. */
  def sameCookie(submission: Submission, content: String): Boolean = sameCookie(submission.cookie, content)

  /** Whether `content` is the cookie whose [[cookieDigest]] is `digest`. */
  def sameCookie(digest: String, content: String): Boolean =
    MessageDigest.isEqual(digest.getBytes(StandardCharsets.UTF_8), cookieDigest(content).getBytes(StandardCharsets.UTF_8))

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
  private[handoff] def paramsOf(record: ConversationRecord, credential: Option[Either[Email, Phone]]): Map[String, List[String]] =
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
    * ([[CellRegistry.handoffKeysOf]]); there is no encryption and so no RSA operation on the routes that open them. */
  class Impl(
      config: CoreConfig,
      registry: CellRegistry,
      sessions: SessionRepository,
      records: ClientAssertionRepository,
  ) extends CellHandoff:

    override def seal(record: ConversationRecord, credential: Either[Email, Phone], to: RoutingKey.CellId): Task[String] =
      sealOf(record, params = paramsOf(record, Some(credential)), to = to, submission = None)

    override def sealSubmission(record: ConversationRecord, to: RoutingKey.CellId, cookie: String, passkeyRequest: Option[String]): Task[String] =
      sealOf(
        record,
        params = paramsOf(record, None),
        to = to,
        submission = Some(Submission(cookie = cookieDigest(cookie), passkeyRequest = passkeyRequest)),
      )

    override def sealRegistration(
        record: ConversationRecord,
        registered: Registered,
        to: RoutingKey.CellId,
        cookie: String,
    ): Task[String] =
      signed(
        to = to,
        purpose = Purpose.Registration,
        kind = "registration",
        payload = supersededBy(record).map: (superseded, recording) =>
          (
            RegistrationPayload(
              params = paramsOf(record, None),
              cookie = cookieDigest(cookie),
              email = registered.credential.left.toOption,
              phone = registered.credential.toOption,
              verified = registered.verified,
              tenantId = registered.tenantId,
              superseded = superseded,
            ),
            recording,
          ),
      )

    override def openRegistration(presented: String): IO[Refused, Opened[RegistrationPayload]] =
      // Exactly one credential, or the seal is not one a cell makes.
      opened[RegistrationPayload](Purpose.Registration, presented)
        .filterOrFail(_.payload.registered.isDefined)(Refused.Forged)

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

    private def sealOf(
        record: ConversationRecord,
        params: Map[String, List[String]],
        to: RoutingKey.CellId,
        submission: Option[Submission],
    ): Task[String] =
      signed(
        to = to,
        purpose = Purpose.Handoff,
        kind = if submission.isDefined then "submission" else "address",
        payload = supersededBy(record).map: (superseded, recording) =>
          (Payload(params = params, submission = submission, superseded = superseded), recording),
      )

    /** The cookie value for `to`: the seal, signed with this cell's key, behind the routing key of `to`. `payload` is made once the cell
      * is known to have a key to sign with, with what is to be recorded for it, and the length is checked before anything is recorded and the
      * value is handed on: a caller ends its conversation only with one that can be sent, and a value that is not sent leaves no record. */
    private def signed[P: JsonEncoder](to: RoutingKey.CellId, purpose: String, kind: String, payload: Task[(P, UIO[Unit])]): Task[String] =
      for
        own <- ZIO.fromOption(config.cellId).orElseFail(IllegalStateException("an auth that is no cell has no handoff to seal"))
        // A cell that has not read its key yet reads the cells once more before it is refused.
        key <- registry.ownHandoffKey.some
          .orElse(registry.refreshAfterMiss *> registry.ownHandoffKey.some)
          .orElseFail(NoKey(own))
        made <- payload
        (content, recording) = made
        body <- ZIO.fromEither(content.toJsonAST).mapError(IllegalStateException(_))
        jws <- JWT.serialize(
          claims = JWT.Claims(
            issuer = own,
            subject = own,
            audience = List(to),
            custom = Json.Obj("purpose" -> Json.Str(purpose), "payload" -> body),
          ),
          ttl = Lifetime,
          signature = JWT.Signature.Asymmetric(algorithm = JWT.Algorithm.ES256, keyId = key.keyId, privateKey = key.privateKey),
        )
        value = RoutingKey.encode(to, jws)
        // Every seal is measured, the one that is not sent too: the share over the cap is what says whether the cap is felt.
        _ <- AuthMetrics.handoffSealed(kind, value.length)
        _ <- (AuthMetrics.handoffTooLarge(kind) *> ZIO.fail(TooLarge(value.length))).when(value.length > MaxLength)
        _ <- recording
      yield value

    override def open(presented: String): IO[Refused, Opened[Payload]] = opened[Payload](Purpose.Handoff, presented)

    private case class Issuer(iss: String) derives JsonDecoder

    private case class Kid(kid: String) derives JsonDecoder

    /** The claims of a seal that matter to the cell that opens it. */
    private case class Claims[P](iss: String, aud: List[String], exp: Long, jti: String, purpose: String, payload: P)

    private def claimsDecoder[P: JsonDecoder]: JsonDecoder[Claims[P]] = JsonDecoder[Json.Obj].mapOrFail: obj =>
      for
        iss <- obj.get("iss").flatMap(_.asString).toRight("no iss")
        aud <- obj.get("aud") match
          case Some(Json.Str(single)) => Right(List(single))
          case Some(Json.Arr(many)) => Right(many.collect { case Json.Str(value) => value }.toList)
          case _ => Left("no aud")
        exp <- obj.get("exp").flatMap(_.asNumber).map(_.value.longValue).toRight("no exp")
        jti <- obj.get("jti").flatMap(_.asString).toRight("no jti")
        purpose <- obj.get("purpose").flatMap(_.asString).toRight("no purpose")
        payload <- obj.get("payload").toRight("no payload").flatMap(_.as[P])
      yield Claims(iss = iss, aud = aud, exp = exp, jti = jti, purpose = purpose, payload = payload)

    /** The keys of the cell `iss` that list `kid`: read once more from central when there are none, as a cell registered a moment ago is
      * unknown to this auth until its next refresh (at most once in [[CellRegistry.MissRefreshEvery]], whoever asks). */
    private def keysFor(iss: String, kid: String): IO[Refused, JWT.PublicKeys] =
      val found = registry.handoffKeysOf(iss).map(_.filter(keys => keys.keys.getKeyByKeyId(kid) != null))
      found.some.orElse(registry.refreshAfterMiss *> found.some).orElseFail(Refused.Forged)

    /** Everything that is not the sealing cell's key, the audience, the purpose, or the clock is a seal that was not made by a cell this
      * one knows: the algorithm is ES256 whatever the header says, and a seal with no `exp` or no `jti` is not one a cell makes. */
    private def opened[P: JsonDecoder](purpose: String, presented: String): IO[Refused, Opened[P]] =
      for
        own <- ZIO.fromOption(config.cellId).orElseFail(Refused.NotACell)
        decoded <- ZIO.fromEither(RoutingKey.decode(presented)).orElseFail(Refused.Malformed)
        // Nothing is sealed here without the key of its cell in front of it, and what is for another cell is not this one's to open.
        sealedFor <- ZIO.fromOption(decoded.cell).orElseFail(Refused.Malformed)
        _ <- ZIO.fail(Refused.Elsewhere).unless(sealedFor == own)
        jws = decoded.value
        _ <- ZIO.fail(Refused.Malformed).unless(jws.count(_ == '.') == 2)
        // Read before it is verified, only to know whose key to verify it with: nothing else in it is believed until then.
        sealer <- JWT.parseClaims[Issuer](jws).orElseFail(Refused.Forged)
        header <- JWT.parseHeader[Kid](jws).orElseFail(Refused.Forged)
        keys <- keysFor(sealer.iss, header.kid)
        // The expiry is judged below, with the leeway between cells, and not by the verifier.
        claims <- Es256Jwt.deserialize[Claims[Json]](jws, keys, validateExpiry = false)(using claimsDecoder[Json]).orElseFail(Refused.Forged)
        now <- Clock.instant
        expires = Instant.ofEpochSecond(claims.exp)
        // A seal that lives longer than a cell makes one is not a cell's: whoever holds a key could otherwise mint one that stays good for years.
        _ <- ZIO.fail(Refused.Forged).when(expires.isAfter(now.plus(Lifetime).plus(ClockLeeway)))
        _ <- ZIO.fail(Refused.Expired).when(expires.plus(ClockLeeway).isBefore(now))
        // The cell is inside the seal: the key in front of it only chose where it was sent.
        _ <- ZIO.fail(Refused.Elsewhere).unless(claims.aud.contains(own: String))
        // Compared after the signature, so that nothing about a seal that is not one is learned from which use it was for.
        _ <- ZIO.fail(Refused.Purpose).unless(claims.purpose == purpose)
        payload <- ZIO.fromEither(claims.payload.as[P]).orElseFail(Refused.Forged)
      yield Opened(payload = payload, jti = claims.jti, expiresAt = Instant.ofEpochSecond(claims.exp).plus(ClockLeeway))

  /** What a seal is for: the claim `purpose`. */
  object Purpose:
    val Handoff = "handoff"
    val Registration = "registration"

  /** Where the first cell sends the browser; the seal is in [[HandoffCookie]]. */
  val location: URL = URL.root.copy(path = Path.root / "challenge" / "handoff")

  /** Where the cell that verified a registration sends the browser, to the cell that takes it; the seal is in [[HandoffCookie]]. */
  val registrationLocation: URL = URL.root.copy(path = Path.root / "challenge" / "registration")
