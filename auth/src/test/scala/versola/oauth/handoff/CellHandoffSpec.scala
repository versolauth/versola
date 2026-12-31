package versola.oauth.handoff

import com.nimbusds.jose.crypto.{ECDSASigner, MACSigner, RSASSASigner}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import org.scalamock.stubs.Stub
import versola.auth.TestEnvConfig
import versola.oauth.AuthMetrics
import versola.oauth.client.model.{AuthMethodRef, PassedFactorRecord, TenantId}
import versola.oauth.clientauth.{ClientAssertionRepository, InMemoryClientAssertionRepository}
import versola.oauth.conversation.ConversationRouterSpec
import versola.oauth.conversation.model.ConversationRecord
import versola.oauth.model.{Nonce, State}
import versola.oauth.session.SessionRepository
import versola.oauth.session.model.{ClientEntry, PublicSessionId, SessionRecord, SupersededSession, UserAgentId}
import versola.user.model.UserId
import versola.util.http.HandoffForward
import versola.util.{Base64, EcKeyPair, Email, JWT, MAC, Phone, RoutingKey, UnitSpecBase}
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}
import zio.test.*

import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.interfaces.{ECPrivateKey, ECPublicKey}
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.UUID

/** The seal a sign-in is handed to another cell in (versolauth/versola#1046, #1050, #557): a JWS signed with ES256 by the key central made for
  * the cell that seals, that an edge carries from the cell that took the request to the cell that holds the user; what goes in it, and who may open it.
  *
  * Four cells take part. `kz-1` is the sealing cell of most cases, `kz-2` (the home cell) opens, `kz-3` is a cell every registry knows;
  * `kz-9` has a key and is known to nobody. Each has an EC key of its own. */
object CellHandoffSpec extends UnitSpecBase:

  private val home = RoutingKey.CellId.parse("kz-2").toOption.get
  private val record = ConversationRouterSpec.initialRecord.copy(nonce = Some(Nonce("n-1")), promptConsent = true, uiLocales = Some(List("ru", "kk")))
  private val email = Email("user@example.com")

  private val cookie = "conversation-cookie-content"

  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000a1"))
  private val priorMac = MAC(Array.fill(32)(7.toByte))

  private val priorSession = SessionRecord(
    userId = userId,
    clients = List(ClientEntry(record.clientId, Instant.EPOCH)),
    userAgentId = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000b1")),
    createdAt = Instant.EPOCH,
    amr = Map.empty,
    publicId = PublicSessionId("kz-1.first-cells-session"),
    expiresAt = Instant.EPOCH,
  )

  /** A sign-in that was started in a cell by a browser that had a session there. */
  private val withPrior = record.copy(priorSessionId = Some(priorMac), priorSessionUserId = Some(userId))

  private def generate(keyId: String): EcKeyPair =
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(ECGenParameterSpec("secp256r1"))
    val pair = generator.generateKeyPair()
    EcKeyPair(keyId, pair.getPublic.asInstanceOf[ECPublicKey], pair.getPrivate.asInstanceOf[ECPrivateKey])

  private val strangerKeyPair = generate("2026-12-02_10-00-09-0000e9")

  /** The keys of the cells the registry lists, with the shape of a key id central makes. */
  private val listed: Map[String, EcKeyPair] =
    Map(
      "kz-1" -> generate("2026-12-02_10-00-01-0000a1"),
      "kz-2" -> generate("2026-12-02_10-00-02-0000a2"),
      "kz-3" -> generate("2026-12-02_10-00-03-0000a3"),
    )

  private val keyOf: Map[String, EcKeyPair] = listed + ("kz-9" -> strangerKeyPair)

  private def publicKeysOf(pair: EcKeyPair): JWT.PublicKeys =
    JWT.PublicKeys.fromJson(Json.Obj("keys" -> Json.Arr(pair.toPublicJwk)))

  private def registryOf(
      known: Map[String, EcKeyPair] = listed,
      withoutKey: Set[String] = Set.empty,
      own: Option[EcKeyPair] = None,
  ): CellRegistry =
    new CellRegistry:
      override def keysOf(cell: String) = ZIO.none
      override def encryptionKeyOf(cell: String) = ZIO.none
      override def handoffKeysOf(cell: String) = ZIO.succeed(known.get(cell).filterNot(_ => withoutKey(cell)).map(publicKeysOf))
      override def ownHandoffKey =
        ZIO.succeed(own.map(pair => CellSyncClient.OwnHandoffKey(keyId = pair.keyId, privateKey = pair.privateKey, notAfter = None)))
      override def all = ZIO.succeed(Nil)
      override def find(cell: String) = ZIO.none
      override def refresh = ZIO.unit
      override def refreshAfterMiss = ZIO.unit

  /** A registry that learns of `late` (and of this cell's key, with `lateOwn`) only when it is read again after a miss, as an auth learns
    * of a cell that was registered since its last refresh; `refreshed` counts those reads. */
  private def registryLearning(late: Option[String], lateOwn: Option[EcKeyPair], refreshed: Ref[Int]): UIO[CellRegistry] =
    for
      known <- Ref.make(late.fold(listed)(listed - _))
      own <- Ref.make(Option.empty[EcKeyPair])
    yield new CellRegistry:
      override def keysOf(cell: String) = ZIO.none
      override def encryptionKeyOf(cell: String) = ZIO.none
      override def handoffKeysOf(cell: String) = known.get.map(_.get(cell).map(publicKeysOf))
      override def ownHandoffKey =
        own.get.map(_.map(pair => CellSyncClient.OwnHandoffKey(keyId = pair.keyId, privateKey = pair.privateKey, notAfter = None)))
      override def all = ZIO.succeed(Nil)
      override def find(cell: String) = ZIO.none
      override def refresh = ZIO.unit
      override def refreshAfterMiss = refreshed.update(_ + 1) *> known.set(listed) *> own.set(lateOwn)

  private val kz1Old = generate("2026-12-10_10-00-01-0000b1")
  private val kz1New = generate("2026-12-10_10-15-01-0000b2")

  /** What central answers one cell with while kz-1's key is replaced: `published` are kz-1's public keys, `signing` the one it names as kz-1's
    * own at the moment of the read (only to kz-1). `reads` counts the reads of this cell. */
  private def centralFor(cell: String, published: Ref[List[EcKeyPair]], signing: Ref[EcKeyPair], reads: Ref[Int]): CellSyncClient =
    new CellSyncClient:
      override def getAll =
        for
          keys <- published.get
          own <- signing.get
          _ <- reads.update(_ + 1)
        yield CellSyncClient.Cells(
          cells = Vector(
            CellInfo("kz-1", "open", 100, "kz", Nil, keys.map(_.toPublicJwk)),
            CellInfo("kz-2", "open", 100, "kz", Nil, List(listed("kz-2").toPublicJwk)),
          ),
          handoffKey = Option.when(cell == "kz-1")(CellSyncClient.OwnHandoffKey(keyId = own.keyId, privateKey = own.privateKey, notAfter = None)),
          signableFor = Some(30.minutes),
          confirmed = true,
        )

  /** The `kid` in the header of a seal. */
  private def kidOf(ticket: String): Option[String] =
    ticket.split('.').headOption
      .flatMap(header => new String(Base64.urlDecode(header), StandardCharsets.UTF_8).fromJson[Json.Obj].toOption)
      .flatMap(_.get("kid")).flatMap(_.asString)

  /** The cell `cell`, under its own key; one that is none for `None`. `pair` puts another key in its place; `registry` replaces the
    * registry (which has this cell's key by default). */
  private def at(
      cell: Option[String],
      pair: Option[EcKeyPair] = None,
      sessions: Stub[SessionRepository] = stub[SessionRepository],
      registry: Option[CellRegistry] = None,
      records: ClientAssertionRepository = InMemoryClientAssertionRepository.make,
  ): UIO[CellHandoff] =
    val keys = pair.orElse(cell.flatMap(keyOf.get))
    ZIO.succeed:
      CellHandoff.Impl(
        config = TestEnvConfig.coreConfig.copy(cellId = cell.map(RoutingKey.CellId.parse(_).toOption.get)),
        registry = registry.getOrElse(registryOf(own = keys)),
        sessions = sessions,
        records = records,
      )

  extension (handoff: CellHandoff)
    private def payloadOf(ticket: String): IO[CellHandoff.Refused, CellHandoff.Payload] = handoff.open(ticket).map(_.payload)

  private def b64(json: String): String = Base64.urlEncode(json.getBytes(StandardCharsets.UTF_8))

  /** How a seal is signed in [[forged]]: the algorithm named in the header, and the signature made by whatever that algorithm signs with. */
  private enum Signing:
    case Ec(pair: EcKeyPair)
    case Rsa
    case Hmac
    case Unsigned

  /** A seal as a cell that does what it should not would make it: the header and the claims written by the caller, the signature made
    * properly by `signing` over them, whatever the header says. */
  private def forged(
      signing: Signing = Signing.Ec(listed("kz-1")),
      algorithm: String = "ES256",
      kid: Option[String] = Some(listed("kz-1").keyId),
      issuer: String = "kz-1",
      audience: List[String] = List("kz-2"),
      purpose: String = "address",
      exp: Option[Long] = Some(10),
      jti: Option[String] = Some("jti-1"),
      payload: Json = payloadJson(cookie = Some(CellHandoff.cookieDigest(cookie))),
  ): String =
    val header = Json.Obj((List("alg" -> Json.Str(algorithm), "typ" -> Json.Str("JWT")) ++ kid.map(k => "kid" -> Json.Str(k)).toList)*)
    val claims = Json.Obj(
      (List(
        "iss" -> Json.Str(issuer),
        "aud" -> Json.Arr(audience.map(Json.Str(_))*),
        "purpose" -> Json.Str(purpose),
        "payload" -> payload,
      ) ++ exp.map(e => "exp" -> Json.Num(e)).toList ++ jti.map(j => "jti" -> Json.Str(j)).toList)*,
    )
    val signingInput = s"${b64(header.toJson)}.${b64(claims.toJson)}"
    val signature = signing match
      case Signing.Ec(pair) =>
        ECDSASigner(pair.privateKey).sign(JWSHeader(JWSAlgorithm.ES256), signingInput.getBytes(StandardCharsets.UTF_8)).toString
      case Signing.Rsa =>
        RSASSASigner(TestEnvConfig.authKeyPair.privateKey).sign(JWSHeader(JWSAlgorithm.RS256), signingInput.getBytes(StandardCharsets.UTF_8)).toString
      case Signing.Hmac =>
        MACSigner(Array.fill[Byte](32)(3)).sign(JWSHeader(JWSAlgorithm.HS256), signingInput.getBytes(StandardCharsets.UTF_8)).toString
      case Signing.Unsigned => ""
    s"$signingInput.$signature"

  /** A payload as a cell makes it, with what a test varies given; the rest is empty. */
  private def payloadJson(
      cookie: Option[String] = None,
      body: Option[String] = None,
      passkeyRequest: Option[String] = None,
      registered: Option[CellHandoff.RegisteredPayload] = None,
  ): Json =
    CellHandoff.Payload(
      params = Map("client_id" -> List("c")),
      pushed = false,
      uiLocale = None,
      inline = false,
      cookie = cookie,
      body = body,
      passkeyRequest = passkeyRequest,
      registered = registered,
      superseded = None,
      ip = None,
    ).toJsonAST.toOption.get

  private val verifiedAt = Instant.ofEpochSecond(1_000)
  private val verifiedByCode = PassedFactorRecord(at = verifiedAt, methods = Set(AuthMethodRef.otp))
  private val tenant = TenantId("t1")
  private val registered = CellHandoff.Registered(credential = Left(email), verified = verifiedByCode, tenantId = tenant)

  /** The claims of a seal, read without verifying anything, for what a test asserts about the shape. */
  private def claimsOf(ticket: String): IO[JWT.Error, Json.Obj] =
    JWT.parseClaims[Json.Obj](ticket)

  private val passkey =
    Some("""{"challenge":"yBO3RR9k3zWpZQ1p0y2v8hLWZ0fE5jvD0cT3qk0jVqQ","rpId":"example.com","timeout":60000,"userVerification":"preferred"}""")

  private val formBody = "login=user&password=secret"
  private val bodyBytes = Chunk.fromArray(formBody.getBytes(StandardCharsets.UTF_8))

  /** What a cell seals for `purpose`, complete: every field the purpose requires, and none it does not. */
  private def sealing(purpose: CellHandoff.Purpose, rec: ConversationRecord = record, to: RoutingKey.CellId = home): CellHandoff.Sealing =
    val credential = purpose match
      case CellHandoff.Purpose.Address | CellHandoff.Purpose.Registration | CellHandoff.Purpose.Authorize => Some(Left(email))
      case _ => None
    CellHandoff.Sealing(
      to = to,
      purpose = purpose,
      params = CellHandoff.paramsOf(rec, credential),
      pushed = purpose == CellHandoff.Purpose.Sso,
      uiLocale = Some("kk"),
      inline = purpose == CellHandoff.Purpose.Address,
      cookie = Option.when(purpose.bindsCookie)(cookie),
      body = Option.when(purpose.replaysBody)(bodyBytes),
      passkeyRequest = Option.when(purpose == CellHandoff.Purpose.Submission)(passkey.get),
      registered = Option.when(purpose == CellHandoff.Purpose.Registration)(registered),
      conversation = Option.when(purpose != CellHandoff.Purpose.Sso)(rec),
      ip = Some("198.51.100.7"),
    )

  private def address(handoff: CellHandoff, rec: ConversationRecord = record): Task[String] =
    handoff.seal(sealing(CellHandoff.Purpose.Address, rec))

  private def submission(handoff: CellHandoff, rec: ConversationRecord = record): Task[String] =
    handoff.seal(sealing(CellHandoff.Purpose.Submission, rec))

  /** A cell's seal for `purpose` made with `change` applied to what it seals. */
  private def sealedFor(purpose: CellHandoff.Purpose)(change: CellHandoff.Sealing => CellHandoff.Sealing): Task[String] =
    at(Some("kz-1")).flatMap(_.seal(change(sealing(purpose))))

  def spec = suite("CellHandoff")(
    test("the home cell opens what another cell sealed for it: the request's parameters and the address as the login hint") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        ticket <- address(first)
        opened <- second.open(ticket)
        payload = opened.payload
      yield assertTrue(
        opened.purpose == CellHandoff.Purpose.Address,
        opened.jti.nonEmpty,
        opened.expiresAt == Instant.EPOCH.plusSeconds(15).plus(CellHandoff.ClockLeeway),
        payload.params("client_id") == List(record.clientId: String),
        payload.params("redirect_uri") == List(record.redirectUri.encode),
        payload.params("response_type") == List("code"),
        payload.params("state") == record.state.toList.map(identity[String]),
        payload.params("code_challenge") == record.codeChallenge.toList.map(identity[String]),
        payload.params("code_challenge_method") == List("S256"),
        payload.params("nonce") == List("n-1"),
        payload.params("prompt") == List("consent"),
        payload.params("ui_locales") == List("ru kk"),
        payload.params("login_hint") == List("user@example.com"),
        payload.uiLocale.contains("kk"),
        payload.inline,
        !payload.params.contains("claims") && !payload.params.contains("authorization_details") && !payload.params.contains("resource"),
      )
    },
    test(
      "a seal is a compact ES256 JWS with no routing key: the key id in the header, who made it, for whom, until when, its id and its purpose as claims, the payload an object",
    ) {
      for
        first <- at(Some("kz-1"))
        ticket <- address(first)
        header <- JWT.parseHeader[Json.Obj](ticket)
        claims <- claimsOf(ticket)
      yield assertTrue(
        ticket.count(_ == '.') == 2,
        !ticket.startsWith("v1."),
        header.get("alg").flatMap(_.asString).contains("ES256"),
        header.get("kid").flatMap(_.asString).contains(listed("kz-1").keyId),
        claims.get("iss").flatMap(_.asString).contains("kz-1"),
        claims.get("aud").flatMap(_.asString).contains("kz-2"),
        claims.get("exp").flatMap(_.asNumber).map(_.value.longValue).contains(15L),
        claims.get("jti").flatMap(_.asString).exists(_.nonEmpty),
        claims.get("purpose").flatMap(_.asString).contains("address"),
        claims.get("payload").exists(_.isInstanceOf[Json.Obj]),
        // one statement of each fact: the payload does not say again who, for whom or until when
        claims.get("payload").flatMap(_.asObject).exists(payload =>
          !payload.fields.exists((name, _) => Set("from", "to", "expiresAt", "id", "purpose").contains(name)),
        ),
      )
    },
    test("a phone is carried as the login hint in the form it is stored in") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        ticket <- first.seal(sealing(CellHandoff.Purpose.Address).copy(params = CellHandoff.paramsOf(record, Some(Right(Phone("+15551234567"))))))
        payload <- second.payloadOf(ticket)
      yield assertTrue(payload.params("login_hint") == List("+15551234567"))
    },
    test("a seal is opened only by the cell it is for, whatever is in front of it") {
      for
        first <- at(Some("kz-1"))
        third <- at(Some("kz-3"))
        ticket <- address(first)
        elsewhere <- third.open(ticket).either
        notACell <- at(None).flatMap(_.open(ticket).either)
      yield assertTrue(elsewhere == Left(CellHandoff.Refused.Elsewhere), notACell == Left(CellHandoff.Refused.NotACell))
    },
    test("a seal that was altered, or made under another key, or is not one, is refused") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        // `kz-1` with a key the registry does not list for it: not the cell it says
        stranger <- at(Some("kz-1"), pair = Some(strangerKeyPair))
        // the same key id as `kz-1`'s, another key
        impostor <- at(Some("kz-1"), pair = Some(strangerKeyPair.copy(keyId = listed("kz-1").keyId)))
        ticket <- address(first)
        altered <- second.open(ticket.dropRight(4) + "AAAA").either
        // a changed claim under the same signature
        changed = ticket.split('.').toList match
          case header :: claims :: signature :: Nil =>
            val tampered =
              Base64.urlEncode(String(Base64.urlDecode(claims), StandardCharsets.UTF_8).replace("kz-2", "kz-3").getBytes(StandardCharsets.UTF_8))
            List(header, tampered, signature).mkString(".")
          case _ => ticket
        tampered <- second.open(changed).either
        foreign <- address(stranger).flatMap(second.open(_).either)
        impersonated <- address(impostor).flatMap(second.open(_).either)
        garbage <- second.open("not base64!").either
        twoParts <- second.open("abc.def").either
        fourParts <- second.open(ticket + ".x").either
        bare <- second.open("").either
      yield assertTrue(
        altered == Left(CellHandoff.Refused.Forged),
        tampered == Left(CellHandoff.Refused.Forged),
        foreign == Left(CellHandoff.Refused.Forged),
        impersonated == Left(CellHandoff.Refused.Forged),
        garbage == Left(CellHandoff.Refused.Malformed),
        twoParts == Left(CellHandoff.Refused.Malformed),
        fourParts == Left(CellHandoff.Refused.Malformed),
        bare == Left(CellHandoff.Refused.Malformed),
      )
    },
    test("a seal lives 15 seconds, and is still taken for the clock skew between cells after that, and not past it") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        ticket <- address(first)
        _ <- TestClock.adjust(14.seconds)
        inTime <- second.open(ticket).either
        _ <- TestClock.adjust(2.seconds)
        withinLeeway <- second.open(ticket).either
        _ <- TestClock.adjust(CellHandoff.ClockLeeway)
        late <- second.open(ticket).either
      yield assertTrue(
        inTime.isRight,
        withinLeeway.isRight,
        late == Left(CellHandoff.Refused.Expired),
        CellHandoff.Lifetime == 15.seconds,
        CellHandoff.ClockLeeway == 10.seconds,
      )
    },
    test("a seal that expires further ahead than a cell makes one is forged, however well it is signed; the id is kept past the leeway") {
      val limit = CellHandoff.Lifetime.getSeconds + CellHandoff.ClockLeeway.getSeconds
      for
        second <- at(Some("kz-2"))
        atLimit <- second.open(forged(exp = Some(limit))).either
        beyond <- second.open(forged(exp = Some(limit + 1))).either
        years <- second.open(forged(exp = Some(limit * 1_000_000))).either
      yield assertTrue(
        atLimit.exists(_.expiresAt == Instant.ofEpochSecond(limit).plus(CellHandoff.ClockLeeway)),
        beyond == Left(CellHandoff.Refused.Forged),
        years == Left(CellHandoff.Refused.Forged),
      )
    },
    test("every refusal has its own closed-set code for the metric label and the refusal header") {
      val codes = CellHandoff.Refused.values.toList.map(_.code)
      assertTrue(
        codes.distinct.size == CellHandoff.Refused.values.length,
        codes.forall(_.matches("[a-z_]+")),
        CellHandoff.Refused.Forged.code == "forged",
        CellHandoff.Refused.Replayed.code == "replayed",
        CellHandoff.Refused.BodyMismatch.code == "body",
      )
    },
    test("two seals of the same sign-in have different ids") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        one <- address(first).flatMap(second.open)
        two <- address(first).flatMap(second.open)
      yield assertTrue(one.jti != two.jti)
    },
    suite("each purpose")(
      test("an address seal carries the cookie digest and no body, passkey or registration") {
        for
          second <- at(Some("kz-2"))
          opened <- sealedFor(CellHandoff.Purpose.Address)(identity).flatMap(second.open)
          payload = opened.payload
        yield assertTrue(
          opened.purpose == CellHandoff.Purpose.Address,
          payload.cookie.contains(CellHandoff.cookieDigest(cookie)),
          payload.body.isEmpty && payload.passkeyRequest.isEmpty && payload.registered.isEmpty,
        )
      },
      test("a submission seal carries the digest of the cookie and of the body, and the passkey request, and not the cookie or the body") {
        for
          second <- at(Some("kz-2"))
          ticket <- sealedFor(CellHandoff.Purpose.Submission)(identity)
          opened <- second.open(ticket)
          payload = opened.payload
        yield assertTrue(
          opened.purpose == CellHandoff.Purpose.Submission,
          payload.cookie.exists(CellHandoff.sameCookie(_, cookie)),
          payload.body.exists(CellHandoff.sameBody(_, bodyBytes)),
          payload.passkeyRequest == passkey,
          !payload.params.contains("login_hint"),
          !new String(Base64.urlDecode(ticket.split('.')(1)), StandardCharsets.UTF_8).contains(cookie),
          !new String(Base64.urlDecode(ticket.split('.')(1)), StandardCharsets.UTF_8).contains("secret"),
        )
      },
      test("a submission with a login and password carries no passkey request") {
        for
          second <- at(Some("kz-2"))
          payload <- sealedFor(CellHandoff.Purpose.Submission)(_.copy(passkeyRequest = None)).flatMap(second.payloadOf(_))
        yield assertTrue(payload.passkeyRequest.isEmpty, payload.body.isDefined)
      },
      test("a registration seal carries what the first cell verified, as one of an email and a phone, and the digest of the cookie") {
        for
          second <- at(Some("kz-2"))
          byEmail <- sealedFor(CellHandoff.Purpose.Registration)(identity).flatMap(second.open)
          byPhone <-
            sealedFor(CellHandoff.Purpose.Registration)(_.copy(registered = Some(registered.copy(credential = Right(Phone("+15551234567"))))))
              .flatMap(second.open)
        yield assertTrue(
          byEmail.purpose == CellHandoff.Purpose.Registration,
          byEmail.payload.registered.flatMap(_.registered) == Some(registered),
          byPhone.payload.registered.flatMap(_.registered) == Some(registered.copy(credential = Right(Phone("+15551234567")))),
          byEmail.payload.cookie.exists(CellHandoff.sameCookie(_, cookie)),
        )
      },
      test("an authorize seal and an sso seal carry no cookie digest: the browser has no conversation of the first cell") {
        for
          second <- at(Some("kz-2"))
          authorize <- sealedFor(CellHandoff.Purpose.Authorize)(identity).flatMap(second.open)
          sso <- sealedFor(CellHandoff.Purpose.Sso)(identity).flatMap(second.open)
        yield assertTrue(
          authorize.purpose == CellHandoff.Purpose.Authorize,
          authorize.payload.cookie.isEmpty,
          authorize.payload.params("login_hint") == List("user@example.com"),
          sso.purpose == CellHandoff.Purpose.Sso,
          sso.payload.cookie.isEmpty,
          sso.payload.pushed,
          sso.payload.superseded.isEmpty,
        )
      },
      test("the purposes are a closed set, each with the word it has on the wire") {
        assertTrue(
          CellHandoff.Purpose.values.toList.map(_.wire) == List("address", "submission", "registration", "authorize", "sso"),
          CellHandoff.Purpose.values.forall(purpose => CellHandoff.Purpose.fromWire(purpose.wire).contains(purpose)),
          CellHandoff.Purpose.fromWire("handoff").isEmpty,
          CellHandoff.Purpose.fromWire("").isEmpty,
        )
      },
    ),
    suite("what a purpose requires")(
      test("a cell does not make a seal that lacks what its purpose requires, or has what it has no use for") {
        for
          noCookieAddress <- sealedFor(CellHandoff.Purpose.Address)(_.copy(cookie = None)).either
          noCookieSubmission <- sealedFor(CellHandoff.Purpose.Submission)(_.copy(cookie = None)).either
          noCookieRegistration <- sealedFor(CellHandoff.Purpose.Registration)(_.copy(cookie = None)).either
          noBody <- sealedFor(CellHandoff.Purpose.Submission)(_.copy(body = None)).either
          noRegistration <- sealedFor(CellHandoff.Purpose.Registration)(_.copy(registered = None)).either
          bodyOnAddress <- sealedFor(CellHandoff.Purpose.Address)(_.copy(body = Some(bodyBytes))).either
          registrationOnAddress <- sealedFor(CellHandoff.Purpose.Address)(_.copy(registered = Some(registered))).either
          passkeyOnAuthorize <- sealedFor(CellHandoff.Purpose.Authorize)(_.copy(passkeyRequest = passkey)).either
          bodyOnSso <- sealedFor(CellHandoff.Purpose.Sso)(_.copy(body = Some(bodyBytes))).either
          complete <- ZIO.foreach(CellHandoff.Purpose.values.toList)(purpose => sealedFor(purpose)(identity).either)
        yield assertTrue(
          Vector(
            noCookieAddress,
            noCookieSubmission,
            noCookieRegistration,
            noBody,
            noRegistration,
            bodyOnAddress,
            registrationOnAddress,
            passkeyOnAuthorize,
            bodyOnSso,
          )
            .forall(_.left.exists(_.isInstanceOf[IllegalStateException])),
          complete.forall(_.isRight),
        )
      },
      test("a cell does not take a seal that lacks what its purpose requires, however well it is signed") {
        val digest = Some(CellHandoff.cookieDigest(cookie))
        val bodyDigest = Some(CellHandoff.bodyDigest(bodyBytes))
        val shapes = List(
          ("address", payloadJson(cookie = None)),
          ("submission", payloadJson(cookie = digest, body = None)),
          ("submission", payloadJson(cookie = None, body = bodyDigest)),
          ("registration", payloadJson(cookie = digest, registered = None)),
          ("address", payloadJson(cookie = digest, body = bodyDigest)),
          ("authorize", payloadJson(cookie = None, body = bodyDigest)),
          ("sso", payloadJson(cookie = None, passkeyRequest = passkey)),
          ("registration", payloadJson(cookie = digest, registered = Some(CellHandoff.RegisteredPayload(None, None, verifiedByCode, tenant)))),
          (
            "registration",
            payloadJson(
              cookie = digest,
              registered = Some(CellHandoff.RegisteredPayload(Some(email), Some(Phone("+15551234567")), verifiedByCode, tenant)),
            ),
          ),
        )
        for
          second <- at(Some("kz-2"))
          refused <- ZIO.foreach(shapes)((purpose, payload) => second.open(forged(purpose = purpose, payload = payload)).either)
          // what each purpose does require is taken
          address <- second.open(forged(purpose = "address", payload = payloadJson(cookie = digest))).either
          authorize <- second.open(forged(purpose = "authorize", payload = payloadJson())).either
          sso <- second.open(forged(purpose = "sso", payload = payloadJson())).either
          submission <- second.open(forged(purpose = "submission", payload = payloadJson(cookie = digest, body = bodyDigest))).either
        yield assertTrue(
          refused.forall(_ == Left(CellHandoff.Refused.Forged)),
          address.isRight,
          authorize.isRight,
          sso.isRight,
          submission.isRight,
        )
      },
      test("the digests of the cookie and of the body accept what was sealed and refuse any other") {
        assertTrue(
          CellHandoff.sameCookie(CellHandoff.cookieDigest(cookie), cookie),
          !CellHandoff.sameCookie(CellHandoff.cookieDigest(cookie), cookie + "x"),
          !CellHandoff.sameCookie(CellHandoff.cookieDigest(cookie), ""),
          CellHandoff.sameBody(CellHandoff.bodyDigest(bodyBytes), bodyBytes),
          !CellHandoff.sameBody(CellHandoff.bodyDigest(bodyBytes), Chunk.fromArray((formBody + "&x=1").getBytes(StandardCharsets.UTF_8))),
          !CellHandoff.sameBody(CellHandoff.bodyDigest(bodyBytes), Chunk.empty),
        )
      },
    ),
    // versolauth/versola#1050: each cell has a key of its own; central keeps the pair and tells a cell only its own private half.
    suite("who made a seal, and for whom")(
      test("a seal by cell A for cell B opens in B, and names A: the key it is verified with is A's") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          fromFirst <- address(first)
          claims <- claimsOf(fromFirst)
          opened <- second.open(fromFirst)
          // and the other way round: the same code, the roles swapped
          backTicket <- second.seal(sealing(CellHandoff.Purpose.Address, to = RoutingKey.CellId.parse("kz-1").toOption.get))
          back <- first.open(backTicket)
          backClaims <- claimsOf(backTicket)
        yield assertTrue(
          claims.get("iss").flatMap(_.asString).contains("kz-1"),
          claims.get("aud").flatMap(_.asString).contains("kz-2"),
          opened.payload.params("client_id") == List(record.clientId: String),
          back.payload.params("client_id") == List(record.clientId: String),
          backClaims.get("iss").flatMap(_.asString).contains("kz-2"),
        )
      },
      test("a seal made by a cell the home cell does not know is refused, though it is well made") {
        for
          stranger <- at(Some("kz-9"))
          second <- at(Some("kz-2"))
          refused <- address(stranger).flatMap(second.open(_).either)
        yield assertTrue(refused == Left(CellHandoff.Refused.Forged))
      },
      test("a cell that does not know another's key does not take its seal") {
        for
          first <- at(Some("kz-1"))
          // the home cell's registry has lost kz-1, or lists no usable key for it
          second <- at(Some("kz-2"), registry = Some(registryOf(known = listed - "kz-1")))
          noKey <- at(Some("kz-2"), registry = Some(registryOf(withoutKey = Set("kz-1"))))
          ticket <- address(first)
          unknown <- second.open(ticket).either
          keyless <- noKey.open(ticket).either
        yield assertTrue(unknown == Left(CellHandoff.Refused.Forged), keyless == Left(CellHandoff.Refused.Forged))
      },
      test("a well-made forged seal opens, which is what the refusals below are measured against") {
        for
          second <- at(Some("kz-2"))
          opened <- second.open(forged()).either
        yield assertTrue(opened.isRight)
      },
      test("a seal that says this cell made it is forged, whoever signed it: a cell does not hand a sign-in to itself") {
        for
          second <- at(Some("kz-2"))
          own <- second.open(forged(signing = Signing.Ec(listed("kz-2")), kid = Some(listed("kz-2").keyId), issuer = "kz-2")).either
        yield assertTrue(own == Left(CellHandoff.Refused.Forged))
      },
      test("a seal whose audience names another cell is refused as sealed for another cell") {
        for
          second <- at(Some("kz-2"))
          wrongAudience <- second.open(forged(audience = List("kz-3"))).either
          noAudience <- second.open(forged(audience = Nil)).either
          withHome <- second.open(forged(audience = List("kz-3", "kz-2"))).either
        yield assertTrue(
          wrongAudience == Left(CellHandoff.Refused.Elsewhere),
          // a seal that names nobody is not one a cell makes
          noAudience == Left(CellHandoff.Refused.Elsewhere),
          withHome.isRight,
        )
      },
      test("a seal that says another cell made it than the one whose key signed it is refused") {
        for
          second <- at(Some("kz-2"))
          // kz-1 signs and says kz-3 is the issuer: kz-3's keys do not verify it
          claimed <- second.open(forged(issuer = "kz-3", kid = Some(listed("kz-3").keyId))).either
          // kz-1 signs under kz-3's key id and says kz-1: kz-1's keys list no such key
          otherKid <- second.open(forged(kid = Some(listed("kz-3").keyId))).either
          // kz-3 signs as itself but says kz-1: a cell cannot make a seal in another's name
          inOthersName <- second.open(forged(signing = Signing.Ec(listed("kz-3")), kid = Some(listed("kz-3").keyId))).either
        yield assertTrue(
          claimed == Left(CellHandoff.Refused.Forged),
          otherKid == Left(CellHandoff.Refused.Forged),
          inOthersName == Left(CellHandoff.Refused.Forged),
        )
      },
      test("a seal made for a purpose this cell does not know is refused, whoever made it") {
        for
          second <- at(Some("kz-2"))
          retired <- second.open(forged(purpose = "handoff")).either
          other <- second.open(forged(purpose = "user-move")).either
          empty <- second.open(forged(purpose = "")).either
        yield assertTrue(
          retired == Left(CellHandoff.Refused.Purpose),
          other == Left(CellHandoff.Refused.Purpose),
          empty == Left(CellHandoff.Refused.Purpose),
        )
      },
      test("a seal signed with anything but ES256 is refused, whatever its header says and whichever key id it names") {
        val kid = Some(listed("kz-1").keyId)
        for
          second <- at(Some("kz-2"))
          rs256 <- second.open(forged(signing = Signing.Rsa, algorithm = "RS256")).either
          hs256 <- second.open(forged(signing = Signing.Hmac, algorithm = "HS256")).either
          none <- second.open(forged(signing = Signing.Unsigned, algorithm = "none")).either
          noKid <- second.open(forged(kid = None)).either
          rsaSignedAsEs <- second.open(forged(signing = Signing.Rsa)).either
          headerLies <- second.open(forged(algorithm = "RS256")).either
          impostor <- second.open(forged(signing = Signing.Ec(strangerKeyPair), kid = kid)).either
        yield assertTrue(
          rs256 == Left(CellHandoff.Refused.Forged),
          hs256 == Left(CellHandoff.Refused.Forged),
          none == Left(CellHandoff.Refused.Forged),
          noKid == Left(CellHandoff.Refused.Forged),
          rsaSignedAsEs == Left(CellHandoff.Refused.Forged),
          headerLies == Left(CellHandoff.Refused.Forged),
          impostor == Left(CellHandoff.Refused.Forged),
        )
      },
      test("a seal with no expiry is refused, and so is one with no id; one past its expiry is expired") {
        for
          second <- at(Some("kz-2"))
          noExp <- second.open(forged(exp = None)).either
          noJti <- second.open(forged(jti = None)).either
          expired <- second.open(forged(exp = Some(-11))).either
          fresh <- second.open(forged(exp = Some(0))).either
        yield assertTrue(
          noExp == Left(CellHandoff.Refused.Forged),
          noJti == Left(CellHandoff.Refused.Forged),
          expired == Left(CellHandoff.Refused.Expired),
          fresh.isRight,
        )
      },
      test("a payload that is not one is refused") {
        for
          second <- at(Some("kz-2"))
          notAnObject <- second.open(forged(payload = Json.Str("x"))).either
          wrongShape <- second.open(forged(payload = Json.Obj("params" -> Json.Num(1)))).either
        yield assertTrue(notAnObject == Left(CellHandoff.Refused.Forged), wrongShape == Left(CellHandoff.Refused.Forged))
      },
      test("a seal over the cap an edge sends is refused before anything is read of it") {
        for
          second <- at(Some("kz-2"))
          large <- second.open("a" * (HandoffForward.MaxSealChars + 1)).either
        yield assertTrue(large == Left(CellHandoff.Refused.TooLarge))
      },
      test("a cell registered since the last refresh is opened from after the cells are read once more, once") {
        for
          openerReads <- Ref.make(0)
          // kz-2 does not know kz-1 yet when it opens.
          openerRegistry <- registryLearning(late = Some("kz-1"), lateOwn = None, refreshed = openerReads)
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"), registry = Some(openerRegistry))
          ticket <- address(first)
          payload <- second.payloadOf(ticket)
          readsToOpen <- openerReads.get
          // a cell nobody registered is read for once per seal and then refused
          stranger <- at(Some("kz-9")).flatMap(address(_))
          refused <- second.open(stranger).either
          readsAfter <- openerReads.get
        yield assertTrue(
          payload.params("client_id") == List(record.clientId: String),
          readsToOpen == 1,
          refused == Left(CellHandoff.Refused.Forged),
          readsAfter == 2,
        )
      },
      test("a cell whose own key is not read yet reads the cells once more, and is then sealed for") {
        for
          reads <- Ref.make(0)
          registry <- registryLearning(late = None, lateOwn = Some(listed("kz-1")), refreshed = reads)
          first <- at(Some("kz-1"), registry = Some(registry))
          second <- at(Some("kz-2"))
          payload <- address(first).flatMap(second.payloadOf(_))
          read <- reads.get
        yield assertTrue(payload.params("client_id") == List(record.clientId: String), read == 1)
      },
      test("a seal by a cell with no signing key is not made: a typed error after one more read, and nothing is read for it") {
        val sessions = stub[SessionRepository]
        for
          reads <- Ref.make(0)
          registry <- registryLearning(late = None, lateOwn = None, refreshed = reads)
          first <- at(Some("kz-1"), sessions = sessions, registry = Some(registry))
          sealedAll <- ZIO.foreach(CellHandoff.Purpose.values.toList)(purpose => first.seal(sealing(purpose, withPrior)).either)
          read <- reads.get
        yield assertTrue(
          sealedAll.forall(_ == Left(CellHandoff.NoKey("kz-1"))),
          read == CellHandoff.Purpose.values.length,
          sessions.findSession.calls.isEmpty,
        )
      },
      test("an auth that is no cell does not seal") {
        for
          plain <- at(None)
          result <- address(plain).either
        yield assertTrue(result.isLeft, !result.left.exists(_.isInstanceOf[CellHandoff.NoKey]))
      },
    ),
    suite("a cell's key is replaced")(
      test(
        "the seals of both keys verify through the overlap, whichever instance signs and whenever a verifier read the cells, and the old key's end is the end of its seals",
      ) {
        ZIO.scoped:
          for
            published <- Ref.make(List(kz1Old))
            signing <- Ref.make(kz1Old)
            readsA <- Ref.make(0)
            readsB <- Ref.make(0)
            readsHome <- Ref.make(0)
            readsLate <- Ref.make(0)
            // two instances of kz-1, the home cell, and an instance of the home cell that has not read anything since the old key alone was published
            registryA <-
              CellRegistry.make(isCell = true, source = centralFor("kz-1", published, signing, readsA), config = TestEnvConfig.cellCoreConfig)
            registryB <-
              CellRegistry.make(isCell = true, source = centralFor("kz-1", published, signing, readsB), config = TestEnvConfig.cellCoreConfig)
            registryHome <-
              CellRegistry.make(isCell = true, source = centralFor("kz-2", published, signing, readsHome), config = TestEnvConfig.cellCoreConfig)
            registryLate <-
              CellRegistry.make(isCell = true, source = centralFor("kz-2", published, signing, readsLate), config = TestEnvConfig.cellCoreConfig)
            instanceA <- at(Some("kz-1"), registry = Some(registryA))
            instanceB <- at(Some("kz-1"), registry = Some(registryB))
            opener <- at(Some("kz-2"), registry = Some(registryHome))
            late <- at(Some("kz-2"), registry = Some(registryLate))
            // the old key alone
            first <- address(instanceA)
            _ <- opener.open(first)
            // the new key is published: a verifier that read it opens what is still signed with the old key
            _ <- published.set(List(kz1Old, kz1New))
            _ <- registryHome.refresh
            beforeSwitch <- address(instanceA)
            _ <- opener.open(beforeSwitch)
            // the switch: instance A reads the cells and signs with the new key, instance B has not yet, and still signs with the old one
            _ <- signing.set(kz1New)
            _ <- registryA.refresh
            fromA <- address(instanceA)
            fromB <- address(instanceB)
            openedA <- opener.open(fromA).either
            openedB <- opener.open(fromB).either
            // the verifier that knows only the old key reads the cells once, because of the key id it has not seen, and then opens it
            _ <- TestClock.adjust(10.seconds)
            readsBefore <- readsLate.get
            openedLate <- late.open(fromA).either
            readsAfter <- readsLate.get
            // the old key is retired: its seals are refused, the new key's are not
            _ <- published.set(List(kz1New))
            _ <- registryHome.refresh
            _ <- registryB.refresh
            newFromB <- address(instanceB)
            afterRetire <- opener.open(newFromB).either
            oldAfterRetire <- opener.open(fromB).either
          yield assertTrue(
            kidOf(first).contains(kz1Old.keyId),
            kidOf(beforeSwitch).contains(kz1Old.keyId),
            kidOf(fromA).contains(kz1New.keyId),
            kidOf(fromB).contains(kz1Old.keyId),
            openedA.isRight,
            openedB.isRight,
            openedLate.isRight,
            readsAfter == readsBefore + 1,
            kidOf(newFromB).contains(kz1New.keyId),
            afterRetire.isRight,
            oldAfterRetire == Left(CellHandoff.Refused.Forged),
          )
      },
      test("a cell signs with the key central names at its next read, and with the old one until then") {
        ZIO.scoped:
          for
            published <- Ref.make(List(kz1Old, kz1New))
            signing <- Ref.make(kz1Old)
            reads <- Ref.make(0)
            registry <-
              CellRegistry.make(isCell = true, source = centralFor("kz-1", published, signing, reads), config = TestEnvConfig.cellCoreConfig)
            before <- registry.ownHandoffKey
            _ <- signing.set(kz1New)
            stillOld <- registry.ownHandoffKey
            _ <- registry.refresh
            after <- registry.ownHandoffKey
          yield assertTrue(
            before.map(_.keyId).contains(kz1Old.keyId),
            stillOld.map(_.keyId).contains(kz1Old.keyId),
            after.map(_.keyId).contains(kz1New.keyId),
          )
      },
    ),
    suite("the address, the budget and the names of the records")(
      test("every purpose seals the address of the client, which the home cell reads back, and none when the first cell read none") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          read <- ZIO.foreach(CellHandoff.Purpose.values.toList)(purpose =>
            first.seal(sealing(purpose).copy(ip = Some("198.51.100.7"))).flatMap(second.payloadOf(_)).map(_.ip),
          )
          none <- first.seal(sealing(CellHandoff.Purpose.Address).copy(ip = None)).flatMap(second.payloadOf(_)).map(_.ip)
        yield assertTrue(read.forall(_.contains("198.51.100.7")), none.isEmpty)
      },
      test("a conversation is handed over at most five times, then the sixth is refused and no seal is made; another conversation is not counted") {
        for
          first <- at(Some("kz-1"))
          made <- ZIO.foreach(1 to CellHandoff.HandoffsPerConversation)(_ => first.seal(sealing(CellHandoff.Purpose.Address)).either)
          sixth <- first.seal(sealing(CellHandoff.Purpose.Address)).either
          another <- first.seal(sealing(CellHandoff.Purpose.Address).copy(cookie = Some("another-conversations-cookie"))).either
        yield assertTrue(made.forall(_.isRight), sixth == Left(CellHandoff.BudgetExhausted), another.isRight)
      },
      test("a slot is taken by one call to the store per seal, and the sixth seal of a conversation is refused by that call") {
        for
          calls <- Ref.make(List.empty[(String, List[String])])
          inner = InMemoryClientAssertionRepository.make
          counting = new ClientAssertionRepository:
            override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant) =
              calls.update(_ :+ (clientId -> List(jti))) *> inner.recordIfAbsent(clientId, jti, expiresAt)
            override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant) =
              calls.update(_ :+ (clientId -> jtis)) *> inner.recordFirstAbsent(clientId, jtis, expiresAt)
            override def isRecorded(clientId: String, jti: String) = inner.isRecorded(clientId, jti)
          first <- at(Some("kz-1"), records = counting)
          _ <- ZIO.foreach(1 to CellHandoff.HandoffsPerConversation)(_ => first.seal(sealing(CellHandoff.Purpose.Address)))
          seen <- calls.get
          sixth <- first.seal(sealing(CellHandoff.Purpose.Address)).either
          all <- calls.get
        yield assertTrue(
          seen.size == CellHandoff.HandoffsPerConversation,
          seen.forall((client, jtis) => client == CellHandoff.HandoffSlots && jtis.size == CellHandoff.HandoffsPerConversation),
          sixth == Left(CellHandoff.BudgetExhausted),
          all.size == CellHandoff.HandoffsPerConversation + 1,
        )
      },
      test("a seal that is not made uses no slot: one over the cap, five times, leaves the budget whole") {
        val large = record.copy(state = Some(State("s" * HandoffForward.MaxSealChars)))
        for
          first <- at(Some("kz-1"))
          _ <- ZIO.foreach(1 to 6)(_ => address(first, large).either)
          made <- ZIO.foreach(1 to CellHandoff.HandoffsPerConversation)(_ => address(first).either)
        yield assertTrue(made.forall(_.isRight))
      },
      test("a seal that names no conversation cookie (authorize, sso) is not counted") {
        for
          first <- at(Some("kz-1"))
          made <- ZIO.foreach(1 to 8)(_ => first.seal(sealing(CellHandoff.Purpose.Authorize)).either)
        yield assertTrue(made.forall(_.isRight))
      },
      test("a passkey assertion is handed over once: the same body again is refused, and another assertion is not") {
        for
          first <- at(Some("kz-1"))
          one <- submission(first).either
          again <- submission(first).either
          other <- first.seal(sealing(CellHandoff.Purpose.Submission).copy(body =
            Some(Chunk.fromArray("login=user&password=secret&n=2".getBytes(StandardCharsets.UTF_8))),
          )).either
        yield assertTrue(one.isRight, again == Left(CellHandoff.AssertionUsed), other.isRight)
      },
      test("a store of records that is down refuses the hand-over: the slots cannot be counted, and nothing is sealed (fail closed)") {
        val down = new ClientAssertionRepository:
          override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant) = ZIO.fail(RuntimeException("down"))
          override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant) = ZIO.fail(RuntimeException("down"))
          override def isRecorded(clientId: String, jti: String) = ZIO.succeed(false)
        for
          first <- at(Some("kz-1"), records = down)
          refused <- address(first).either
        yield assertTrue(refused.left.exists(_.getMessage == "down"))
      },
      test("a login and password submission may be handed over again: no assertion is recorded for it") {
        for
          first <- at(Some("kz-1"))
          one <- first.seal(sealing(CellHandoff.Purpose.Submission).copy(passkeyRequest = None)).either
          again <- first.seal(sealing(CellHandoff.Purpose.Submission).copy(passkeyRequest = None)).either
        yield assertTrue(one.isRight, again.isRight)
      },
      test("the redirect URI is carried as the client registered it when the parsed URL writes itself differently, and as it is otherwise") {
        val registered = Set("https://example.com/callback?a=b&c=d%20e", "https://example.com/cb")
        val parsed = Map("redirect_uri" -> List("https://example.com/callback?a=b&c=d+e"), "client_id" -> List("c"))
        assertTrue(
          CellHandoff.withRegisteredRedirect(parsed, registered)("redirect_uri") == List("https://example.com/callback?a=b&c=d%20e"),
          CellHandoff.withRegisteredRedirect(
            Map("redirect_uri" -> List("https://example.com/cb")),
            registered,
          )("redirect_uri") == List("https://example.com/cb"),
          // nothing registered names it: left as it is, and the other cell refuses it as it would any request
          CellHandoff.withRegisteredRedirect(parsed, Set("https://other.example/cb")) == parsed,
        )
      },
      test(
        "no record of what is seen once is under a name a client id can have (^[a-z][a-z0-9-]*$), so a client's assertion never collides with one",
      ) {
        val clientId = "^[a-z][a-z0-9-]*$".r
        val names = List(CellHandoff.HandedSessions, CellHandoff.HandedSeals, CellHandoff.HandoffSlots, CellHandoff.HandedAssertions)
        assertTrue(names.forall(name => clientId.findFirstIn(name).isEmpty), names.distinct.size == names.size)
      },
    ),
    suite("the size of a seal")(
      test("every seal is measured by its purpose, and one over the cap is measured and not made") {
        val large = record.copy(state = Some(State("s" * HandoffForward.MaxSealChars)))
        def measured(kind: String) =
          Metric.histogram("auth_handoff_seal_chars", AuthMetrics.HandoffSealBoundaries).tagged(MetricLabel("kind", kind)).value.map(_.count)
        for
          first <- at(Some("kz-1"))
          before <- ZIO.foreach(CellHandoff.Purpose.values.toList)(purpose => measured(purpose.wire))
          _ <- ZIO.foreach(CellHandoff.Purpose.values.toList)(purpose => first.seal(sealing(purpose)))
          tooLarge <- address(first, large).either
          after <- ZIO.foreach(CellHandoff.Purpose.values.toList)(purpose => measured(purpose.wire))
        // at least: the other cases of this spec seal at the same time and are measured by the same process
        yield assertTrue(
          before.zip(after).zipWithIndex.forall { case ((b, a), i) => a - b >= (if i == 0 then 2 else 1) },
          tooLarge.left.exists(_.isInstanceOf[IllegalStateException]),
        )
      },
      test("the largest parameters a request may have (128 KiB) are sealed and opened, and the seal is under the cap") {
        val atLimit = record.copy(state = Some(State("s" * (CellHandoff.MaxParametersBytes - 2048))))
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          ticket <- address(first, atLimit)
          opened <- second.open(ticket)
        yield assertTrue(
          CellHandoff.paramsOf(atLimit, None).toJson.getBytes(StandardCharsets.UTF_8).length <= CellHandoff.MaxParametersBytes,
          ticket.length <= HandoffForward.MaxSealChars,
          opened.payload.params("state").head.length == CellHandoff.MaxParametersBytes - 2048,
        )
      },
      test("the caps agree: a seal of parameters at the limit fits what an edge sends, and the envelope holds the seal and a form") {
        assertTrue(
          CellHandoff.MaxParametersBytes == 128 * 1024,
          // the parameters as base64url in the payload, and room for the other claims, the header and the signature
          HandoffForward.MaxSealChars > CellHandoff.MaxParametersBytes * 4 / 3 + 4096,
          HandoffForward.MaxEnvelopeBytes >= HandoffForward.MaxSealChars + 100 * 1024,
        )
      },
    ),
    suite("the session the sign-in replaces")(
      test("an address seal names the prior session of the first cell by its public id and its user, and the first cell records it as handed over") {
        val sessions = stub[SessionRepository]
        val records = InMemoryClientAssertionRepository.make
        val key = CellHandoff.handedSessionKey(userId, priorSession.publicId)
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions, records = records)
          second <- at(Some("kz-2"))
          before <- records.isRecorded(CellHandoff.HandedSessions, key)
          payload <- address(first, withPrior).flatMap(second.payloadOf(_))
          after <- records.isRecorded(CellHandoff.HandedSessions, key)
        yield assertTrue(
          payload.superseded == Some(SupersededSession(userId = userId, sessionId = priorSession.publicId)),
          sessions.findSession.calls.size == 1,
          !before,
          after,
        )
      },
      test(
        "a session that cannot be recorded as handed over is named all the same, and the sign-in is sealed: the home cell's request to end it is refused here",
      ) {
        val sessions = stub[SessionRepository]
        val failing = new ClientAssertionRepository:
          override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant) =
            // the record of the handed session is what is down; the slots of the conversation are kept elsewhere in the same store and are taken
            if clientId == CellHandoff.HandedSessions then ZIO.fail(RuntimeException("down")) else ZIO.succeed(true)
          override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant) = ZIO.succeed(true)
          override def isRecorded(clientId: String, jti: String) = ZIO.succeed(false)
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions, records = failing)
          second <- at(Some("kz-2"))
          payload <- address(first, withPrior).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded.isDefined)
      } @@ TestAspect.silentLogging,
      test("nothing is recorded as handed over for a seal that is not made: over the cap an edge sends, or no key") {
        val sessions = stub[SessionRepository]
        val records = InMemoryClientAssertionRepository.make
        val key = CellHandoff.handedSessionKey(userId, priorSession.publicId)
        val large = withPrior.copy(state = Some(State("s" * HandoffForward.MaxSealChars)))
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions, records = records)
          noKey <- at(Some("kz-1"), sessions = sessions, records = records, registry = Some(registryOf(own = None)))
          tooLarge <- address(first, large).either
          missing <- address(noKey, withPrior).either
          recorded <- records.isRecorded(CellHandoff.HandedSessions, key)
        yield assertTrue(
          tooLarge.left.exists(_.isInstanceOf[IllegalStateException]),
          missing == Left(CellHandoff.NoKey("kz-1")),
          !recorded,
        )
      },
      test("a submission seal names it too") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          payload <- submission(first, withPrior).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded == Some(SupersededSession(userId = userId, sessionId = priorSession.publicId)))
      },
      test("the session id is looked up by the record's prior session, and the seal does not carry the MAC") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions)
          ticket <- address(first, withPrior)
        yield assertTrue(
          sessions.findSession.calls.size == 1,
          java.util.Arrays.equals(sessions.findSession.calls.head: Array[Byte], priorMac: Array[Byte]),
        )
      },
      test("a record that already carries a superseded session carries that one, and the repository is not asked") {
        val sessions = stub[SessionRepository]
        val handed = SupersededSession(userId = userId, sessionId = PublicSessionId("kz-0.sessions-of-another-cell"))
        val handedRecord = withPrior.copy(supersededSessionId = Some(handed.sessionId), supersededSessionUserId = Some(handed.userId))
        for
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          address <- address(first, handedRecord).flatMap(second.payloadOf(_))
          submission <- submission(first, handedRecord).flatMap(second.payloadOf(_))
        yield assertTrue(
          address.superseded == Some(handed),
          submission.superseded == Some(handed),
          sessions.findSession.calls.isEmpty,
        )
      },
      test("a record with no prior session carries none, and the repository is not asked") {
        val sessions = stub[SessionRepository]
        for
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          address <- address(first).flatMap(second.payloadOf(_))
          submission <- submission(first).flatMap(second.payloadOf(_))
        yield assertTrue(address.superseded.isEmpty, submission.superseded.isEmpty, sessions.findSession.calls.isEmpty)
      },
      test("a prior session the repository no longer knows gives none, and the seal is made") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.succeedsWith(None)
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          payload <- address(first, withPrior).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded.isEmpty)
      },
      test("a repository that fails gives none, and the seal is still made") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.failsWith(RuntimeException("database is down"))
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          address <- address(first, withPrior).flatMap(second.payloadOf(_))
          submission <- submission(first, withPrior).flatMap(second.payloadOf(_))
        yield assertTrue(address.superseded.isEmpty, submission.superseded.isEmpty, address.params("client_id") == List(record.clientId: String))
      },
      test("a prior session id without a user gives none: a session id is not acted on without its user") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          payload <- address(first, withPrior.copy(priorSessionUserId = None)).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded.isEmpty)
      },
      test("a record with only half of a superseded session falls back to its own prior session") {
        val sessions = stub[SessionRepository]
        val half = withPrior.copy(supersededSessionId = Some(PublicSessionId("kz-0.x")), supersededSessionUserId = None)
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          payload <- address(first, half).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded == Some(SupersededSession(userId = userId, sessionId = priorSession.publicId)))
      },
    ),
    suite("SupersededSession")(
      test("round-trips through JSON as the user id and the session id") {
        val session = SupersededSession(userId = userId, sessionId = PublicSessionId("kz-1.first-cells-session"))
        val json = session.toJson
        assertTrue(
          json.fromJson[SupersededSession] == Right(session),
          json.fromJson[zio.json.ast.Json] == Right(
            zio.json.ast.Json.Obj(
              "userId" -> zio.json.ast.Json.Str(userId.toString),
              "sessionId" -> zio.json.ast.Json.Str("kz-1.first-cells-session"),
            ),
          ),
        )
      },
      test("is not read from a body that lacks the user") {
        assertTrue("""{"sessionId":"kz-1.s"}""".fromJson[SupersededSession].isLeft)
      },
    ),
    suite("paramsOf")(
      test("has no login_hint without a credential") {
        assertTrue(!CellHandoff.paramsOf(record, None).contains("login_hint"))
      },
      test("has the address as login_hint with a credential") {
        assertTrue(CellHandoff.paramsOf(record, Some(Left(email)))("login_hint") == List("user@example.com"))
      },
    ),
  )
