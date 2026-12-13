package versola.oauth.handoff

import com.nimbusds.jose.crypto.{ECDSASigner, MACSigner, RSASSASigner}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import org.scalamock.stubs.Stub
import versola.auth.TestEnvConfig
import versola.oauth.AuthMetrics
import versola.oauth.client.model.{AuthMethodRef, PassedFactorRecord, TenantId}
import versola.oauth.clientauth.{ClientAssertionRepository, InMemoryClientAssertionRepository}
import versola.oauth.conversation.ConversationRouterSpec
import versola.oauth.model.{Nonce, State}
import versola.oauth.session.SessionRepository
import versola.oauth.session.model.{ClientEntry, PublicSessionId, SessionRecord, SupersededSession, UserAgentId}
import versola.user.model.UserId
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

/** The seal a sign-in is handed to another cell in (versolauth/versola#1046, #1050): a JWS signed with ES256 by the key central made for
  * the cell that seals, in a cookie; what goes in it, and who may open it.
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

  /** The `kid` in the header of the seal in a cookie value (`v1.<cell>.<jws>`). */
  private def kidOf(ticket: String): Option[String] =
    RoutingKey.strip(ticket).split('.').headOption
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
      purpose: String = CellHandoff.Purpose.Handoff,
      exp: Option[Long] = Some(60),
      jti: Option[String] = Some("jti-1"),
      payload: Json = CellHandoff.Payload(params = Map("client_id" -> List("c")), submission = None, superseded = None).toJsonAST.toOption.get,
      to: String = "kz-2",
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
    RoutingKey.encode(RoutingKey.CellId.parse(to).toOption.get, s"$signingInput.$signature")

  private val verifiedAt = Instant.ofEpochSecond(1_000)
  private val verifiedByCode = PassedFactorRecord(at = verifiedAt, methods = Set(AuthMethodRef.otp))
  private val tenant = TenantId("t1")
  private val registered = CellHandoff.Registered(credential = Left(email), verified = verifiedByCode, tenantId = tenant)

  private def registrationPayload(email: Option[Email] = Some(CellHandoffSpec.email), phone: Option[Phone] = None): Json =
    CellHandoff.RegistrationPayload(
      params = Map("client_id" -> List("c")),
      cookie = CellHandoff.cookieDigest(cookie),
      email = email,
      phone = phone,
      verified = verifiedByCode,
      tenantId = tenant,
      superseded = None,
    ).toJsonAST.toOption.get

  /** The claims of a seal, read without verifying anything, for what a test asserts about the shape. */
  private def claimsOf(ticket: String): IO[JWT.Error, Json.Obj] =
    JWT.parseClaims[Json.Obj](RoutingKey.strip(ticket))

  private val passkey =
    Some("""{"challenge":"yBO3RR9k3zWpZQ1p0y2v8hLWZ0fE5jvD0cT3qk0jVqQ","rpId":"example.com","timeout":60000,"userVerification":"preferred"}""")

  /** What the seals of the fixtures below measured at, in the characters of the cookie value (`v1.kz-2.<jws>`). */
  private val AddressLength = 887
  private val PasswordLength = 935
  private val PasskeyLength = 1150
  private val RegistrationLength = 1058
  private val LargestState = 1894
  private val Margin = 12

  def spec = suite("CellHandoff")(
    test("the home cell opens what another cell sealed for it: the request's parameters and the address as the login hint") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        ticket <- first.seal(record, Left(email), home)
        opened <- second.open(ticket)
        payload = opened.payload
      yield assertTrue(
        ticket.startsWith("v1.kz-2."),
        opened.jti.nonEmpty,
        opened.expiresAt == Instant.EPOCH.plusSeconds(60).plus(CellHandoff.ClockLeeway),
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
        !payload.params.contains("claims") && !payload.params.contains("authorization_details") && !payload.params.contains("resource"),
      )
    },
    test(
      "a seal is a compact ES256 JWS: the key id in the header, who made it, for whom, until when, its id and its use as claims, the payload an object",
    ) {
      for
        first <- at(Some("kz-1"))
        ticket <- first.seal(record, Left(email), home)
        header <- JWT.parseHeader[Json.Obj](RoutingKey.strip(ticket))
        claims <- claimsOf(ticket)
      yield assertTrue(
        header.get("alg").flatMap(_.asString).contains("ES256"),
        header.get("kid").flatMap(_.asString).contains(listed("kz-1").keyId),
        claims.get("iss").flatMap(_.asString).contains("kz-1"),
        claims.get("aud").flatMap(_.asString).contains("kz-2"),
        claims.get("exp").flatMap(_.asNumber).map(_.value.longValue).contains(60L),
        claims.get("jti").flatMap(_.asString).exists(_.nonEmpty),
        claims.get("purpose").flatMap(_.asString).contains("handoff"),
        claims.get("payload").exists(_.isInstanceOf[Json.Obj]),
        // one statement of each fact: the payload does not say again who, for whom or until when
        claims.get("payload").flatMap(_.asObject).exists(payload =>
          !payload.fields.exists((name, _) => Set("from", "to", "expiresAt", "id").contains(name)),
        ),
      )
    },
    test("a phone is carried as the login hint in the form it is stored in") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        ticket <- first.seal(record, Right(Phone("+15551234567")), home)
        payload <- second.payloadOf(ticket)
      yield assertTrue(payload.params("login_hint") == List("+15551234567"))
    },
    test("a seal is opened only by the cell it is for, whatever key stands in front of it") {
      for
        first <- at(Some("kz-1"))
        third <- at(Some("kz-3"))
        ticket <- first.seal(record, Left(email), home)
        // the routing key in front names another cell
        elsewhere <- third.open(ticket).either
        // the key in front is a hint for the router: changing it does not change who the seal is for, which is inside it
        relabelled <- third.open(ticket.replace("v1.kz-2.", "v1.kz-3.")).either
        notACell <- at(None).flatMap(_.open(ticket).either)
      yield assertTrue(
        elsewhere == Left(CellHandoff.Refused.Elsewhere),
        relabelled == Left(CellHandoff.Refused.Elsewhere),
        notACell == Left(CellHandoff.Refused.NotACell),
      )
    },
    test("a seal that was altered, or made under another key, or is not one, is refused") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        // `kz-1` with a key the registry does not list for it: not the cell it says
        stranger <- at(Some("kz-1"), pair = Some(strangerKeyPair))
        // the same key id as `kz-1`'s, another key
        impostor <- at(Some("kz-1"), pair = Some(strangerKeyPair.copy(keyId = listed("kz-1").keyId)))
        ticket <- first.seal(record, Left(email), home)
        altered <- second.open(ticket.dropRight(4) + "AAAA").either
        // a changed claim under the same signature
        changed = ticket.split('.').toList match
          case prefix :: kzTwo :: header :: claims :: signature :: Nil =>
            val tampered =
              Base64.urlEncode(String(Base64.urlDecode(claims), StandardCharsets.UTF_8).replace("kz-2", "kz-3").getBytes(StandardCharsets.UTF_8))
            List(prefix, kzTwo, header, tampered, signature).mkString(".")
          case _ => ticket
        tampered <- second.open(changed).either
        foreign <- stranger.seal(record, Left(email), home).flatMap(second.open(_).either)
        impersonated <- impostor.seal(record, Left(email), home).flatMap(second.open(_).either)
        garbage <- second.open("v1.kz-2.not base64!").either
        twoParts <- second.open("v1.kz-2.abc.def").either
        unrouted <- second.open(RoutingKey.strip(ticket)).either
        bare <- second.open("").either
      yield assertTrue(
        altered == Left(CellHandoff.Refused.Forged),
        tampered == Left(CellHandoff.Refused.Forged),
        foreign == Left(CellHandoff.Refused.Forged),
        impersonated == Left(CellHandoff.Refused.Forged),
        garbage == Left(CellHandoff.Refused.Malformed),
        twoParts == Left(CellHandoff.Refused.Malformed),
        // a value that names no cell is not one this cell was sent
        unrouted == Left(CellHandoff.Refused.Malformed),
        bare == Left(CellHandoff.Refused.Malformed),
      )
    },
    test("a seal lives a minute, and is still taken for the clock skew between cells after that, and not past it") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        ticket <- first.seal(record, Left(email), home)
        _ <- TestClock.adjust(59.seconds)
        inTime <- second.open(ticket).either
        _ <- TestClock.adjust(2.seconds)
        withinLeeway <- second.open(ticket).either
        _ <- TestClock.adjust(CellHandoff.ClockLeeway)
        late <- second.open(ticket).either
      yield assertTrue(
        inTime.isRight,
        withinLeeway.isRight,
        late == Left(CellHandoff.Refused.Expired),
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
    test("every refusal has its own closed-set code for the metric label") {
      val codes = CellHandoff.Refused.values.toList.map(_.code)
      assertTrue(
        codes.distinct.size == CellHandoff.Refused.values.length,
        codes.forall(_.matches("[a-z_]+")),
        CellHandoff.Refused.Forged.code == "forged",
        CellHandoff.Refused.Replayed.code == "replayed",
      )
    },
    test("an address seal carries no submission") {
      for
        first <- at(Some("kz-1"))
        second <- at(Some("kz-2"))
        ticket <- first.seal(record, Left(email), home)
        payload <- second.payloadOf(ticket)
      yield assertTrue(payload.submission.isEmpty)
    },
    suite("a submission seal")(
      test("round-trips with the digest of the cookie, the passkey request and no login hint") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          ticket <- first.sealSubmission(record, home, cookie, Some("""{"challenge":"c"}"""))
          opened <- second.open(ticket)
          payload = opened.payload
        yield assertTrue(
          ticket.startsWith("v1.kz-2."),
          opened.jti.nonEmpty,
          payload.submission.map(_.cookie) == Some(CellHandoff.cookieDigest(cookie)),
          payload.submission.flatMap(_.passkeyRequest) == Some("""{"challenge":"c"}"""),
          payload.params("client_id") == List(record.clientId: String),
          !payload.params.contains("login_hint"),
        )
      },
      test("carries no passkey request for a login and password") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          payload <- first.sealSubmission(record, home, cookie, None).flatMap(second.payloadOf(_))
        yield assertTrue(payload.submission.exists(_.passkeyRequest.isEmpty))
      },
      test("does not carry the cookie itself") {
        for
          first <- at(Some("kz-1"))
          ticket <- first.sealSubmission(record, home, cookie, None)
          claims <- claimsOf(ticket)
        yield assertTrue(!ticket.contains(cookie), !claims.toJson.contains(cookie))
      },
      test("is not made for a request too large for a cookie, and neither is an address seal") {
        val large = record.copy(state = Some(State("s" * CellHandoff.MaxLength)))
        for
          first <- at(Some("kz-1"))
          submission <- first.sealSubmission(large, home, cookie, None).either
          passkeyTooLarge <- first.sealSubmission(record, home, cookie, Some("r" * CellHandoff.MaxLength)).either
          address <- first.seal(large, Left(email), home).either
          fits <- first.sealSubmission(record, home, cookie, Some("""{"challenge":"c"}""")).either
        yield assertTrue(
          submission.left.exists(_.isInstanceOf[CellHandoff.TooLarge]),
          passkeyTooLarge.left.exists(_.isInstanceOf[CellHandoff.TooLarge]),
          address.left.exists(_.isInstanceOf[CellHandoff.TooLarge]),
          fits.exists(_.length <= CellHandoff.MaxLength),
        )
      },
      test("every seal is measured by its kind, and one over the cap is counted and still measured") {
        val large = record.copy(state = Some(State("s" * CellHandoff.MaxLength)))
        def measured(kind: String) =
          Metric.histogram("auth_handoff_seal_chars", AuthMetrics.HandoffSealBoundaries).tagged(MetricLabel("kind", kind)).value.map(_.count)
        def tooLarge(kind: String) = Metric.counter("auth_handoff_too_large_total").tagged(MetricLabel("kind", kind)).value.map(_.count)
        for
          first <- at(Some("kz-1"))
          addressBefore <- measured("address")
          submissionBefore <- measured("submission")
          registrationBefore <- measured("registration")
          refusedBefore <- tooLarge("address")
          _ <- first.seal(record, Left(email), home)
          _ <- first.sealSubmission(record, home, cookie, None)
          _ <- first.sealRegistration(record, registered, home, cookie)
          _ <- first.seal(large, Left(email), home).either
          addressAfter <- measured("address")
          submissionAfter <- measured("submission")
          registrationAfter <- measured("registration")
          refusedAfter <- tooLarge("address")
        // at least: the other cases of this spec seal at the same time and are measured by the same process
        yield assertTrue(
          addressAfter - addressBefore >= 2,
          submissionAfter - submissionBefore >= 1,
          registrationAfter - registrationBefore >= 1,
          refusedAfter - refusedBefore >= 1.0,
        )
      },
      test("two seals of the same submission have different ids") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          one <- first.sealSubmission(record, home, cookie, None).flatMap(second.open)
          two <- first.sealSubmission(record, home, cookie, None).flatMap(second.open)
        yield assertTrue(one.jti != two.jti)
      },
      test("sameCookie accepts the cookie sealed and refuses another") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          payload <- first.sealSubmission(record, home, cookie, None).flatMap(second.payloadOf(_))
          submission = payload.submission.get
        yield assertTrue(
          CellHandoff.sameCookie(submission, cookie),
          !CellHandoff.sameCookie(submission, cookie + "x"),
          !CellHandoff.sameCookie(submission, ""),
        )
      },
      test("is opened only by the cell it is for") {
        for
          first <- at(Some("kz-1"))
          third <- at(Some("kz-3"))
          ticket <- first.sealSubmission(record, home, cookie, None)
          elsewhere <- third.open(ticket).either
        yield assertTrue(elsewhere == Left(CellHandoff.Refused.Elsewhere))
      },
    ),
    // versolauth/versola#1050: each cell has a key of its own; central keeps the pair and tells a cell only its own private half.
    suite("who made a seal, and for whom")(
      test("a seal by cell A for cell B opens in B, and names A: the key it is verified with is A's") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          fromFirst <- first.seal(record, Left(email), home)
          claims <- claimsOf(fromFirst)
          opened <- second.open(fromFirst)
          // and the other way round: the same code, the roles swapped
          back <- second.seal(record, Left(email), RoutingKey.CellId.parse("kz-1").toOption.get).flatMap(first.open)
          backClaims <- second.seal(record, Left(email), RoutingKey.CellId.parse("kz-1").toOption.get).flatMap(claimsOf)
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
          ticket <- stranger.seal(record, Left(email), home)
          refused <- second.open(ticket).either
        yield assertTrue(refused == Left(CellHandoff.Refused.Forged))
      },
      test("a cell that does not know another's key does not take its seal") {
        for
          first <- at(Some("kz-1"))
          // the home cell's registry has lost kz-1, or lists no usable key for it
          second <- at(Some("kz-2"), registry = Some(registryOf(known = listed - "kz-1")))
          noKey <- at(Some("kz-2"), registry = Some(registryOf(withoutKey = Set("kz-1"))))
          ticket <- first.seal(record, Left(email), home)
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
      test("a seal made for another use is refused, whoever made it, in both directions") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          registration <- first.sealRegistration(record, registered, home, cookie)
          handoff <- first.seal(record, Left(email), home)
          asHandoff <- second.open(registration).either
          asRegistration <- second.openRegistration(handoff).either
          other <- second.open(forged(purpose = "user-move")).either
        yield assertTrue(
          asHandoff == Left(CellHandoff.Refused.Purpose),
          asRegistration == Left(CellHandoff.Refused.Purpose),
          other == Left(CellHandoff.Refused.Purpose),
        )
      },
      test("a seal signed with anything but ES256 is refused, whatever its header says and whichever key id it names") {
        val kid = Some(listed("kz-1").keyId)
        for
          second <- at(Some("kz-2"))
          // RS256 under the EC key's kid, HS256 under it, `none` under it, and no kid at all
          rs256 <- second.open(forged(signing = Signing.Rsa, algorithm = "RS256")).either
          hs256 <- second.open(forged(signing = Signing.Hmac, algorithm = "HS256")).either
          none <- second.open(forged(signing = Signing.Unsigned, algorithm = "none")).either
          noKid <- second.open(forged(kid = None)).either
          // ES256 in the header, signed by an RSA key
          rsaSignedAsEs <- second.open(forged(signing = Signing.Rsa)).either
          // the header says RS256 and the signature is a good ES256 one: the algorithm is not the header's to choose
          headerLies <- second.open(forged(algorithm = "RS256")).either
          // another key under the same key id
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
      test("a cell registered since the last refresh is opened from after the cells are read once more, once") {
        for
          openerReads <- Ref.make(0)
          // kz-2 does not know kz-1 yet when it opens.
          openerRegistry <- registryLearning(late = Some("kz-1"), lateOwn = None, refreshed = openerReads)
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"), registry = Some(openerRegistry))
          ticket <- first.seal(record, Left(email), home)
          payload <- second.payloadOf(ticket)
          readsToOpen <- openerReads.get
          // a cell nobody registered is read for once per seal and then refused
          stranger <- at(Some("kz-9")).flatMap(_.seal(record, Left(email), home))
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
          payload <- first.seal(record, Left(email), home).flatMap(second.payloadOf(_))
          read <- reads.get
        yield assertTrue(payload.params("client_id") == List(record.clientId: String), read == 1)
      },
      test("a seal by a cell with no signing key is not made: a typed error after one more read, and nothing is read for it") {
        val sessions = stub[SessionRepository]
        for
          reads <- Ref.make(0)
          registry <- registryLearning(late = None, lateOwn = None, refreshed = reads)
          first <- at(Some("kz-1"), sessions = sessions, registry = Some(registry))
          address <- first.seal(withPrior, Left(email), home).either
          submission <- first.sealSubmission(withPrior, home, cookie, None).either
          registration <- first.sealRegistration(withPrior, registered, home, cookie).either
          read <- reads.get
        yield assertTrue(
          address == Left(CellHandoff.NoKey("kz-1")),
          submission == Left(CellHandoff.NoKey("kz-1")),
          registration == Left(CellHandoff.NoKey("kz-1")),
          read == 3,
          sessions.findSession.calls.isEmpty,
        )
      },
      test("an auth that is no cell does not seal") {
        for
          plain <- at(None)
          result <- plain.seal(record, Left(email), home).either
        yield assertTrue(result.isLeft, !result.left.exists(_.isInstanceOf[CellHandoff.NoKey]))
      },
    ),
    // The key of a cell is replaced with an overlap (versolauth/versola#557): the new key is published before it signs and the old one after
    // it stopped, and the cell's instances and its verifiers read the cells at their own times.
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
            first <- instanceA.seal(record, Left(email), home)
            _ <- opener.open(first)
            // the new key is published: a verifier that read it opens what is still signed with the old key
            _ <- published.set(List(kz1Old, kz1New))
            _ <- registryHome.refresh
            beforeSwitch <- instanceA.seal(record, Left(email), home)
            _ <- opener.open(beforeSwitch)
            // the switch: instance A reads the cells and signs with the new key, instance B has not yet, and still signs with the old one
            _ <- signing.set(kz1New)
            _ <- registryA.refresh
            fromA <- instanceA.seal(record, Left(email), home)
            fromB <- instanceB.seal(record, Left(email), home)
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
            newFromB <- instanceB.seal(record, Left(email), home)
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
    // The size of the cookie value, so that growth is seen. Measured with a realistic clock and key ids (26 characters, as central makes them).
    suite("the size of a seal")(
      test("the cookie value of each kind of seal is of the length measured, with a small margin, and under the cap") {
        for
          _ <- TestClock.setTime(Instant.parse("2026-12-02T10:00:00Z"))
          first <- at(Some("kz-1"))
          address <- first.seal(record, Left(email), home)
          password <- first.sealSubmission(record, home, cookie, None)
          passkeyRequest <- first.sealSubmission(record, home, cookie, passkey)
          registration <- first.sealRegistration(record, registered, home, cookie)
          _ <- ZIO.debug(
            s"SEAL LENGTHS address=${address.length} password=${password.length} passkey=${passkeyRequest.length} registration=${registration.length}",
          )
        yield assertTrue(
          address.length <= AddressLength + Margin,
          address.length >= AddressLength - Margin,
          password.length <= PasswordLength + Margin,
          password.length >= PasswordLength - Margin,
          passkeyRequest.length <= PasskeyLength + Margin,
          passkeyRequest.length >= PasskeyLength - Margin,
          registration.length <= RegistrationLength + Margin,
          registration.length >= RegistrationLength - Margin,
          List(address, password, passkeyRequest, registration).forall(_.length < CellHandoff.MaxLength / 2),
        )
      },
      test("the largest request that fits is found: one character more is refused") {
        def fits(first: CellHandoff, size: Int) =
          first.seal(record.copy(state = Some(State("s" * size))), Left(email), home).either.map(_.isRight)
        def largestFrom(first: CellHandoff, size: Int): UIO[Int] =
          fits(first, size + 1).flatMap(ok => if ok then largestFrom(first, size + 1) else ZIO.succeed(size))
        for
          _ <- TestClock.setTime(Instant.parse("2026-12-02T10:00:00Z"))
          first <- at(Some("kz-1"))
          // a character of the state is 4/3 of one in the cookie value, so what fits is well under the cap: counted up from a size that fits
          largest <- largestFrom(first, 1000)
          one <- fits(first, largest)
          more <- fits(first, largest + 1)
          value <- first.seal(record.copy(state = Some(State("s" * largest))), Left(email), home)
          _ <- ZIO.debug(s"SEAL LARGEST state=$largest value=${value.length}")
        yield assertTrue(one, !more, value.length <= CellHandoff.MaxLength, largest == LargestState)
      },
    ),
    // versolauth/versola#1048: the session the browser had in the first cell travels in the seal.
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
          payload <- first.seal(withPrior, Left(email), home).flatMap(second.payloadOf(_))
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
          override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant) = ZIO.fail(RuntimeException("down"))
          override def isRecorded(clientId: String, jti: String) = ZIO.succeed(false)
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions, records = failing)
          second <- at(Some("kz-2"))
          payload <- first.seal(withPrior, Left(email), home).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded.isDefined)
      } @@ TestAspect.silentLogging,
      test("nothing is recorded as handed over for a seal that is not made: too large for a cookie, or no key") {
        val sessions = stub[SessionRepository]
        val records = InMemoryClientAssertionRepository.make
        val key = CellHandoff.handedSessionKey(userId, priorSession.publicId)
        val large = withPrior.copy(state = Some(State("s" * CellHandoff.MaxLength)))
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions, records = records)
          noKey <- at(Some("kz-1"), sessions = sessions, records = records, registry = Some(registryOf(own = None)))
          address <- first.seal(large, Left(email), home).either
          submission <- first.sealSubmission(large, home, cookie, None).either
          registration <- first.sealRegistration(large, registered, home, cookie).either
          missing <- noKey.seal(withPrior, Left(email), home).either
          recorded <- records.isRecorded(CellHandoff.HandedSessions, key)
        yield assertTrue(
          address.left.exists(_.isInstanceOf[CellHandoff.TooLarge]),
          submission.left.exists(_.isInstanceOf[CellHandoff.TooLarge]),
          registration.left.exists(_.isInstanceOf[CellHandoff.TooLarge]),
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
          payload <- first.sealSubmission(withPrior, home, cookie, None).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded == Some(SupersededSession(userId = userId, sessionId = priorSession.publicId)))
      },
      test("the session id is looked up by the record's prior session, and the seal does not carry the MAC") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions)
          ticket <- first.seal(withPrior, Left(email), home)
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
          address <- first.seal(handedRecord, Left(email), home).flatMap(second.payloadOf(_))
          submission <- first.sealSubmission(handedRecord, home, cookie, None).flatMap(second.payloadOf(_))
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
          address <- first.seal(record, Left(email), home).flatMap(second.payloadOf(_))
          submission <- first.sealSubmission(record, home, cookie, None).flatMap(second.payloadOf(_))
        yield assertTrue(address.superseded.isEmpty, submission.superseded.isEmpty, sessions.findSession.calls.isEmpty)
      },
      test("a prior session the repository no longer knows gives none, and the seal is made") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.succeedsWith(None)
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          payload <- first.seal(withPrior, Left(email), home).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded.isEmpty)
      },
      test("a repository that fails gives none, and the seal is still made") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.failsWith(RuntimeException("database is down"))
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          address <- first.seal(withPrior, Left(email), home).flatMap(second.payloadOf(_))
          submission <- first.sealSubmission(withPrior, home, cookie, None).flatMap(second.payloadOf(_))
        yield assertTrue(address.superseded.isEmpty, submission.superseded.isEmpty, address.params("client_id") == List(record.clientId: String))
      },
      test("a prior session id without a user gives none: a session id is not acted on without its user") {
        val sessions = stub[SessionRepository]
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          payload <- first.seal(withPrior.copy(priorSessionUserId = None), Left(email), home).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded.isEmpty)
      },
      test("a record with only half of a superseded session falls back to its own prior session") {
        val sessions = stub[SessionRepository]
        val half = withPrior.copy(supersededSessionId = Some(PublicSessionId("kz-0.x")), supersededSessionUserId = None)
        for
          _ <- sessions.findSession.succeedsWith(Some(priorSession))
          first <- at(Some("kz-1"), sessions = sessions)
          second <- at(Some("kz-2"))
          payload <- first.seal(half, Left(email), home).flatMap(second.payloadOf(_))
        yield assertTrue(payload.superseded == Some(SupersededSession(userId = userId, sessionId = priorSession.publicId)))
      },
    ),
    // versolauth/versola#1052: the verified registration a cell that does not take users hands to the one that does.
    suite("a registration seal")(
      test("round-trips: the request without a login hint, the credential, the factor and when, the tenant, the digest of the cookie") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          ticket <- first.sealRegistration(record, registered, home, cookie)
          opened <- second.openRegistration(ticket)
          payload = opened.payload
        yield assertTrue(
          ticket.startsWith("v1.kz-2."),
          opened.jti.nonEmpty,
          payload.params("client_id") == List(record.clientId: String),
          !payload.params.contains("login_hint"),
          payload.registered == Some(registered),
          payload.verified == verifiedByCode,
          payload.tenantId == tenant,
          payload.cookie == CellHandoff.cookieDigest(cookie),
          !payload.cookie.contains(cookie),
        )
      },
      test("carries a phone as the credential") {
        val byPhone = registered.copy(credential = Right(Phone("+15551234567")))
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          payload <- first.sealRegistration(record, byPhone, home, cookie).flatMap(second.openRegistration).map(_.payload)
        yield assertTrue(payload.registered == Some(byPhone), payload.email.isEmpty)
      },
      test("two seals of the same registration have different ids, and sameCookie accepts the cookie sealed and refuses another") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          one <- first.sealRegistration(record, registered, home, cookie).flatMap(second.openRegistration)
          two <- first.sealRegistration(record, registered, home, cookie).flatMap(second.openRegistration)
        yield assertTrue(
          one.jti != two.jti,
          CellHandoff.sameCookie(one.payload.cookie, cookie),
          !CellHandoff.sameCookie(one.payload.cookie, cookie + "x"),
          !CellHandoff.sameCookie(one.payload.cookie, ""),
        )
      },
      test("a registration seal is not a handoff, and a handoff is not a registration, whoever made it") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          registration <- first.sealRegistration(record, registered, home, cookie)
          handoff <- first.seal(record, Left(email), home)
          submission <- first.sealSubmission(record, home, cookie, None)
          registrationAsHandoff <- second.open(registration).either
          handoffAsRegistration <- second.openRegistration(handoff).either
          submissionAsRegistration <- second.openRegistration(submission).either
          movedAsRegistration <- second.openRegistration(forged(purpose = "user-move", payload = registrationPayload())).either
          handoffBodyAsRegistration <- second.openRegistration(forged(purpose = CellHandoff.Purpose.Registration)).either
        yield assertTrue(
          registrationAsHandoff == Left(CellHandoff.Refused.Purpose),
          handoffAsRegistration == Left(CellHandoff.Refused.Purpose),
          submissionAsRegistration == Left(CellHandoff.Refused.Purpose),
          movedAsRegistration == Left(CellHandoff.Refused.Purpose),
          handoffBodyAsRegistration == Left(CellHandoff.Refused.Forged),
        )
      },
      test("is opened only by the cell it is for: another cell, a cell that is none, a seal that names another cell") {
        for
          first <- at(Some("kz-1"))
          third <- at(Some("kz-3"))
          ticket <- first.sealRegistration(record, registered, home, cookie)
          elsewhere <- third.openRegistration(ticket).either
          notACell <- at(None).flatMap(_.openRegistration(ticket).either)
          second <- at(Some("kz-2"))
          audienceOther <- second.openRegistration(forged(
            audience = List("kz-3"),
            purpose = CellHandoff.Purpose.Registration,
            payload = registrationPayload(),
          )).either
        yield assertTrue(
          elsewhere == Left(CellHandoff.Refused.Elsewhere),
          notACell == Left(CellHandoff.Refused.NotACell),
          audienceOther == Left(CellHandoff.Refused.Elsewhere),
        )
      },
      test("expires after a minute") {
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          ticket <- first.sealRegistration(record, registered, home, cookie)
          _ <- TestClock.adjust(59.seconds)
          inTime <- second.openRegistration(ticket).either
          _ <- TestClock.adjust(12.seconds)
          late <- second.openRegistration(ticket).either
        yield assertTrue(inTime.isRight, late == Left(CellHandoff.Refused.Expired))
      },
      test("forged, altered, made under another key, in another cell's name, or with no credential or two, is refused") {
        def made(payload: Json, signing: Signing = Signing.Ec(listed("kz-1")), kid: String = listed("kz-1").keyId) =
          forged(purpose = CellHandoff.Purpose.Registration, payload = payload, signing = signing, kid = Some(kid))
        for
          first <- at(Some("kz-1"))
          second <- at(Some("kz-2"))
          stranger <- at(Some("kz-9"))
          ticket <- first.sealRegistration(record, registered, home, cookie)
          good <- second.openRegistration(made(registrationPayload())).either
          altered <- second.openRegistration(ticket.dropRight(4) + "AAAA").either
          foreign <- stranger.sealRegistration(record, registered, home, cookie).flatMap(second.openRegistration(_).either)
          wrongKey <- second.openRegistration(made(registrationPayload(), signing = Signing.Ec(strangerKeyPair))).either
          inOthersName <- second.openRegistration(made(registrationPayload(), signing = Signing.Ec(listed("kz-3")))).either
          noCredential <- second.openRegistration(made(registrationPayload(email = None))).either
          twoCredentials <- second.openRegistration(made(registrationPayload(phone = Some(Phone("+15551234567"))))).either
          garbage <- second.openRegistration("v1.kz-2.not base64!").either
          bare <- second.openRegistration("").either
        yield assertTrue(
          good.isRight,
          altered == Left(CellHandoff.Refused.Forged),
          foreign == Left(CellHandoff.Refused.Forged),
          wrongKey == Left(CellHandoff.Refused.Forged),
          inOthersName == Left(CellHandoff.Refused.Forged),
          noCredential == Left(CellHandoff.Refused.Forged),
          twoCredentials == Left(CellHandoff.Refused.Forged),
          garbage == Left(CellHandoff.Refused.Malformed),
          bare == Left(CellHandoff.Refused.Malformed),
        )
      },
      test("is not made for a request too large for a cookie, or by an auth that is no cell") {
        val large = record.copy(state = Some(State("s" * CellHandoff.MaxLength)))
        for
          first <- at(Some("kz-1"))
          tooLarge <- first.sealRegistration(large, registered, home, cookie).either
          plain <- at(None).flatMap(_.sealRegistration(record, registered, home, cookie).either)
        yield assertTrue(
          tooLarge.left.exists(_.isInstanceOf[CellHandoff.TooLarge]),
          plain.isLeft,
          !plain.left.exists(_.isInstanceOf[CellHandoff.NoKey]),
        )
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
