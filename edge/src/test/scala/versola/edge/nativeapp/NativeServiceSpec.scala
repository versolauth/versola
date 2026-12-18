package versola.edge.nativeapp

import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.{Curve, ECKey}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import versola.edge.dpop.{DpopPolicyService, DpopReplayGuard}
import versola.edge.model.{ApplicationType, ClientCredential, ClientId, EdgeId, OAuthClient, PermissionId}
import versola.edge.{EdgeConfig, EdgeMode, OAuthClientService}
import versola.util.http.{ClientIpSource, GuardMode, NativeStartRateLimit}
import versola.util.{Base64, Dpop, DpopNonce, PrivateClientCertificate, Secret, SecureRandom, SecurityService, TestCertificates}
import zio.*
import zio.http.*
import zio.json.*
import zio.test.*

import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.time.Instant
import java.util.{Date, UUID}
import javax.crypto.spec.SecretKeySpec

object NativeServiceSpec extends ZIOSpecDefault:

  private val EdgeUrl = "https://edge.example"
  private val IssuerUrl = "https://idp.example"
  private val MtlsExternal = "https://mtls.idp.example"
  private val TokenHtu = s"$MtlsExternal/token"
  private val RevokeHtu = s"$MtlsExternal/revoke"
  private val NativeClientId = "mobile-app"
  private val WebClientId = "web-app"
  private val Callback = "https://app.example/callback"
  private val ParAnswer = """{"request_uri":"urn:ietf:params:oauth:request_uri:abc","expires_in":60}"""

  private val nonceSalt = Secret.Bytes32(Array.fill(32)(9.toByte))
  private val blobKey = Secret.Bytes32(Array.fill(32)(5.toByte))

  // A limit that refuses and whose bucket takes a day to give back one start, so the outcome of a test never depends on how long
  // the test took. The edge's own default (60 a minute, burst 20) is read through `NativeStartLimit.effective`, which has no clock.
  private val SlowLimit = NativeStartRateLimit(limit = 3, windowSeconds = 86400, burst = 3, mode = GuardMode.Enforce)

  private val FormContentType = "application/x-www-form-urlencoded"

  private val rsaKey =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair().getPrivate.nn

  private def url(address: String): URL =
    URL.decode(address).fold(error => throw IllegalArgumentException(s"bad test url $address", error), identity)

  private val clientCertificate =
    PrivateClientCertificate(TestCertificates.generate(subject = "CN=mobile-app,O=Versola,C=KZ").bundle).material
      .fold(reason => throw IllegalStateException(reason), identity)

  private def registered(id: String, applicationType: ApplicationType, redirectUris: Set[String]) =
    OAuthClient(
      id = ClientId(id),
      credential = ClientCredential.MutualTls(clientCertificate),
      permissions = Set.empty[PermissionId],
      accessTokenTtl = 15.minutes,
      requireSignedRequestObject = false,
      requirePushedAuthorizationRequests = true,
      applicationType = applicationType,
      redirectUris = redirectUris,
    )

  private val nativeClient = registered(NativeClientId, ApplicationType.native, Set(Callback))
  private val webClient = registered(WebClientId, ApplicationType.web, Set(Callback))

  // ---- the device ---------------------------------------------------------------------------

  /** A phone's key: P-256, never sent anywhere, only used to sign proofs. */
  private final class DeviceKey:
    private val key = ECKeyGenerator(Curve.P_256).generate()
    val thumbprint: String = key.computeThumbprint().toString

    def proof(
        htu: String,
        htm: String = "POST",
        nonce: Option[String] = None,
        iat: Instant = Instant.now(),
    ): String =
      val header = JWSHeader.Builder(JWSAlgorithm.ES256).`type`(Dpop.JwtType).jwk(key.toPublicJWK).build()
      val claims = JWTClaimsSet.Builder().claim("htm", htm).claim("htu", htu).jwtID(UUID.randomUUID().toString).issueTime(Date.from(iat))
      nonce.foreach(claims.claim("nonce", _))
      val jwt = SignedJWT(header, claims.build())
      jwt.sign(ECDSASigner(key))
      jwt.serialize()

  private def encoded(fields: Map[String, String]): String =
    fields.map((name, value) => s"${URLEncoder.encode(name, StandardCharsets.UTF_8)}=${URLEncoder.encode(value, StandardCharsets.UTF_8)}").mkString(
      "&",
    )

  /** A post to `path` on this edge carrying `body` exactly as given, with the proof when one is given. */
  private def rawRequest(path: String, body: String, contentType: String = FormContentType, proof: Option[String] = None): Request =
    val base = Request
      .post(url(s"$EdgeUrl$path"), Body.fromString(body))
      .addHeader(Header.Custom("Content-Type", contentType))
    proof.fold(base)(value => base.addHeader(Header.Custom("DPoP", value)))

  /** A form post to `path` on this edge, with the proof when one is given. */
  private def request(path: String, fields: Map[String, String], proof: Option[String]): Request =
    rawRequest(path, encoded(fields), proof = proof)

  /** A refresh carrying `body` exactly as given, with a valid proof. */
  private def rawRefresh(body: String, contentType: String = FormContentType): Request =
    rawRequest(s"/native/token/$NativeClientId", body, contentType, Some(DeviceKey().proof(TokenHtu)))

  private def startPath(clientId: String = NativeClientId) = s"/native/start/$clientId"

  private def startRequest(device: DeviceKey, fields: Map[String, String] = Map.empty, clientId: String = NativeClientId): Request =
    request(startPath(clientId), fields, Some(device.proof(s"$EdgeUrl${startPath(clientId)}")))

  private def completeRequest(device: DeviceKey, fields: Map[String, String], htu: String = TokenHtu): Request =
    request(s"/native/complete/$NativeClientId", fields, Some(device.proof(htu)))

  private def refreshRequest(device: DeviceKey, fields: Map[String, String]): Request =
    request(s"/native/token/$NativeClientId", fields, Some(device.proof(TokenHtu)))

  private def revokeRequest(device: DeviceKey, fields: Map[String, String], htu: String = RevokeHtu): Request =
    request(s"/native/revoke/$NativeClientId", fields, Some(device.proof(htu)))

  // ---- auth, as far as edge can see it ----------------------------------------------------

  /** One call edge made to auth: its endpoint, who it named, the fields in the order sent, and the headers. */
  private final case class Call(endpoint: String, clientId: String, fields: List[(String, String)], headers: Headers):
    def form: Map[String, List[String]] = fields.groupMap(_._1)(_._2)
    def names: List[String] = fields.map(_._1)

  private def json(status: Status, body: String) =
    NativeAuthClient.Relayed(status, Headers(Header.ContentType(MediaType.application.json)), Chunk.fromArray(body.getBytes(StandardCharsets.UTF_8)))

  private def defaultAnswer(call: Call): NativeAuthClient.Relayed =
    call.endpoint match
      case "par" => json(Status.Created, ParAnswer)
      case "token" =>
        json(Status.Ok, """{"access_token":"at","token_type":"DPoP","expires_in":3600,"refresh_token":"rt-2"}""")
      case _ => NativeAuthClient.Relayed(Status.Ok, Headers.empty, Chunk.empty)

  private final class FakeAuth(calls: Ref[List[Call]], answer: Ref[Call => NativeAuthClient.Relayed]) extends NativeAuthClient:
    private def record(endpoint: String, clientId: String, form: Form, headers: Headers) =
      val call = Call(
        endpoint = endpoint,
        clientId = clientId,
        fields = form.formData.toList.collect { case field: FormField.Simple => field.name -> field.value },
        headers = headers,
      )
      calls.update(_ :+ call) *> answer.get.map(_(call))

    override def par(clientId: String, certificate: PrivateClientCertificate.Material, form: Form) =
      record("par", clientId, form, Headers.empty)

    override def token(clientId: String, certificate: PrivateClientCertificate.Material, form: Form, forwardedHeaders: Headers) =
      record("token", clientId, form, forwardedHeaders)

    override def revoke(clientId: String, certificate: PrivateClientCertificate.Material, form: Form, forwardedHeaders: Headers) =
      record("revoke", clientId, form, forwardedHeaders)

  // ---- the service under test -------------------------------------------------------------

  private def edgeConfig(native: Boolean, withDpopBlock: Boolean, clientIp: ClientIpSource, authIssuer: Option[URL]): EdgeConfig =
    val secret = Secret.Bytes32(Array.fill(32)(1.toByte))
    EdgeConfig(
      id = EdgeId("edge-1"),
      keyId = "edge-key",
      privateKey = rsaKey,
      security = EdgeConfig.Security(
        tokenEncryption = EdgeConfig.Security.TokenEncryption(secret),
        edgeSessions = EdgeConfig.Security.EdgeSessions(secret, 1.hour),
      ),
      central = EdgeConfig.CentralConfig(url = url("https://central.example")),
      versolaUrl = url(IssuerUrl),
      edgeUrl = url(EdgeUrl),
      configurationCacheRefreshInterval = 5.minutes,
      dpop = Option.when(withDpopBlock)(EdgeConfig.Dpop.default(nonceSalt)),
      clientIp = clientIp,
      native = Option.when(native)(
        EdgeConfig.Native(
          authMutualTlsUrl = url("https://auth.internal:8083"),
          authMutualTlsExternalUrl = Some(url(MtlsExternal)),
          trustedCertificates = Set("/unused/in/this/spec.pem"),
          blobKey = blobKey,
          blobTtl = 10.minutes,
          authIssuer = authIssuer,
        ),
      ),
    )

  private def clientsOf(clients: List[OAuthClient]) = new OAuthClientService:
    override def findPreset(presetId: versola.edge.model.PresetId) = ZIO.none
    override def listPresets(presetIds: List[versola.edge.model.PresetId]) = ZIO.succeed(Nil)
    override def findClient(clientId: ClientId) = ZIO.succeed(clients.find(_.id == clientId))
    override def listClients = ZIO.succeed(clients)
    override def refreshNow = ZIO.unit

  private def policyOf(algorithms: Set[Dpop.Algorithm], nonceRequired: Boolean) = new DpopPolicyService:
    override def allowedAlgorithms = ZIO.succeed(algorithms)
    override def requireNonce = ZIO.succeed(nonceRequired)
    override def refreshNow = ZIO.unit

  private final case class Harness(
      service: NativeService,
      calls: Ref[List[Call]],
      answer: Ref[Call => NativeAuthClient.Relayed],
      securityService: SecurityService,
  ):
    def sealingKey: SecretKeySpec = SecretKeySpec(blobKey, "AES")
    def blobOf(response: String): Task[NativeBlob] =
      NativeBlob.open(response, sealingKey, securityService).mapError(_ => RuntimeException("blob not readable"))
    def seal(blob: NativeBlob): Task[String] = NativeBlob.seal(blob, sealingKey, securityService)

  private def harness(
      clients: List[OAuthClient] = List(nativeClient, webClient),
      native: Boolean = true,
      requireNonce: Boolean = false,
      clientIp: ClientIpSource = ClientIpSource.Socket,
      limit: NativeStartRateLimit = SlowLimit,
      algorithms: Set[Dpop.Algorithm] = Dpop.Algorithm.Default,
      authIssuer: Option[URL] = None,
  ): ZIO[SecureRandom & SecurityService & Scope, Nothing, Harness] =
    for
      secureRandom <- ZIO.service[SecureRandom]
      securityService <- ZIO.service[SecurityService]
      calls <- Ref.make(List.empty[Call])
      answer <- Ref.make[Call => NativeAuthClient.Relayed](defaultAnswer)
      serviceConfig = edgeConfig(native, withDpopBlock = requireNonce, clientIp = clientIp, authIssuer = authIssuer)
      startLimit <- NativeStartLimit.make(ZIO.some(limit), ZIO.succeed(1), serviceConfig)
      service = NativeService.Impl(
        serviceConfig,
        clientsOf(clients),
        FakeAuth(calls, answer),
        policyOf(algorithms, requireNonce),
        DpopReplayGuard.Impl(DpopReplayGuard.MaxSlotEntries),
        secureRandom,
        securityService,
        startLimit,
      )
    yield Harness(service, calls, answer, securityService)

  /** What the service refused with, or nothing when it answered. */
  private def failure[A](effect: IO[NativeError | Throwable, A]): UIO[Option[NativeError | Throwable]] =
    effect.either.map(_.left.toOption)

  private def bodyOf(response: Response): UIO[String] = response.body.asString.orDie

  private def started(h: Harness, device: DeviceKey, fields: Map[String, String] = Map.empty) =
    for
      response <- h.service.start(NativeClientId, startRequest(device, fields)).mapError(error => RuntimeException(error.toString))
      body <- bodyOf(response)
      parsed <- ZIO.fromEither(body.fromJson[NativeService.StartResponse]).mapError(RuntimeException(_))
    yield parsed

  private def s256(verifier: String): String =
    Base64.urlEncode(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)))

  private def completeFields(start: NativeService.StartResponse, code: String = "auth-code"): Map[String, String] =
    Map("code" -> code, "state" -> start.state, "iss" -> IssuerUrl, "blob" -> start.blob)

  private val tamper: String => String = blob => blob.dropRight(2) + (if blob.endsWith("AA") then "BB" else "AA")

  private def invalid(message: String) = Some(NativeError.InvalidRequest(message))

  // ---- start ---------------------------------------------------------------------------------

  private val startSuite = suite("start")(
    test("an address over its limit is refused with the wait, and another address still starts") {
      for
        h <- harness(clientIp = ClientIpSource.Forwarded)
        within <- ZIO.foreach(1 to SlowLimit.burst): _ =>
          h.service.start(NativeClientId, startRequest(DeviceKey()).addHeader("X-Real-IP", "203.0.113.7")).either
        refused <- failure(h.service.start(NativeClientId, startRequest(DeviceKey()).addHeader("X-Real-IP", "203.0.113.7")))
        otherAddress <- h.service.start(NativeClientId, startRequest(DeviceKey()).addHeader("X-Real-IP", "203.0.113.9")).either
        calls <- h.calls.get
      yield assertTrue(
        within.forall(_.isRight),
        refused.exists(_.isInstanceOf[NativeError.RateLimited]),
        otherAddress.isRight,
        calls.size == SlowLimit.burst + 1,
      )
    },
    test("an exhausted address is refused before the proof is read") {
      for
        h <- harness(clientIp = ClientIpSource.Forwarded)
        _ <- ZIO.foreachDiscard(1 to SlowLimit.burst)(_ =>
          h.service.start(NativeClientId, startRequest(DeviceKey()).addHeader("X-Real-IP", "203.0.113.7")),
        )
        noProof <- failure(
          h.service.start(NativeClientId, request(startPath(), Map.empty, None).addHeader("X-Real-IP", "203.0.113.7")),
        )
        calls <- h.calls.get
      yield assertTrue(noProof.exists(_.isInstanceOf[NativeError.RateLimited]), calls.size == SlowLimit.burst)
    },
    test("an exhausted address is refused before the client is looked up") {
      for
        h <- harness(clientIp = ClientIpSource.Forwarded)
        _ <- ZIO.foreachDiscard(1 to SlowLimit.burst)(_ =>
          h.service.start(NativeClientId, startRequest(DeviceKey()).addHeader("X-Real-IP", "203.0.113.7")),
        )
        unknown <- failure(
          h.service.start("nobody", startRequest(DeviceKey(), clientId = "nobody").addHeader("X-Real-IP", "203.0.113.7")),
        )
        calls <- h.calls.get
      yield assertTrue(unknown.exists(_.isInstanceOf[NativeError.RateLimited]), calls.size == SlowLimit.burst)
    },
    test(
      "the limit an edge applies without being told one is 60 a minute with a burst of 20: counting on an operator's edge, refusing on a partner's",
    ) {
      val operators = NativeStartLimit.effective(None, EdgeMode.FirstParty, ClientIpSource.Forwarded)
      val partners = NativeStartLimit.effective(None, EdgeMode.Partner, ClientIpSource.Forwarded)
      assertTrue(
        operators.map(_.limits.head.limit) == Some(60),
        operators.map(_.limits.head.windowSeconds) == Some(60),
        operators.map(_.burst) == Some(20),
        operators.map(_.mode) == Some(GuardMode.Shadow),
        partners.map(_.mode) == Some(GuardMode.Enforce),
      )
    },
    test("a limit that only counts lets every start through") {
      for
        h <- harness(clientIp = ClientIpSource.Forwarded, limit = NativeStartRateLimit.default(GuardMode.Shadow))
        results <- ZIO.foreach(1 to SlowLimit.burst + 5): _ =>
          h.service.start(NativeClientId, startRequest(DeviceKey()).addHeader("X-Real-IP", "203.0.113.7")).either
      yield assertTrue(results.forall(_.isRight))
    },
    test("a refused start burns no proof: the same proof is still good from an address the limit lets through") {
      val device = DeviceKey()
      for
        h <- harness(clientIp = ClientIpSource.Forwarded)
        _ <- ZIO.foreachDiscard(1 to SlowLimit.burst)(_ =>
          h.service.start(NativeClientId, startRequest(DeviceKey()).addHeader("X-Real-IP", "203.0.113.7")),
        )
        request = startRequest(device)
        refused <- failure(h.service.start(NativeClientId, request.addHeader("X-Real-IP", "203.0.113.7")))
        elsewhere <- h.service.start(NativeClientId, request.addHeader("X-Real-IP", "203.0.113.50")).either
      yield assertTrue(refused.exists(_.isInstanceOf[NativeError.RateLimited]), elsewhere.isRight)
    },
    test("pushes one request bound to the device key, with a challenge made from a verifier only the blob holds") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device, Map("scope" -> "openid offline_access"))
        calls <- h.calls.get
        blob <- h.blobOf(start.blob)
        pushed = calls.head
      yield assertTrue(
        calls.size == 1,
        pushed.endpoint == "par",
        pushed.clientId == NativeClientId,
        pushed.form("dpop_jkt") == List(device.thumbprint),
        pushed.form("code_challenge_method") == List("S256"),
        pushed.form("code_challenge") == List(s256(blob.codeVerifier)),
        pushed.form("redirect_uri") == List(Callback),
        pushed.form("response_type") == List("code"),
        pushed.form("state") == List(start.state),
        pushed.form("scope") == List("openid offline_access"),
        pushed.form.values.flatten.forall(!_.contains(blob.codeVerifier)),
        blob.jkt == device.thumbprint,
        blob.clientId == NativeClientId,
        blob.state == start.state,
        blob.redirectUri == Callback,
        start.clientId == NativeClientId,
        start.requestUri == "urn:ietf:params:oauth:request_uri:abc",
        start.expiresIn == 60L,
        start.authorizationEndpoint == s"$IssuerUrl/authorize",
        start.tokenEndpoint == TokenHtu,
        start.revocationEndpoint == RevokeHtu,
      )
    },
    test("the answer to a start is never cached") {
      for
        h <- harness()
        response <- h.service.start(NativeClientId, startRequest(DeviceKey()))
      yield assertTrue(response.status == Status.Ok, response.header(Header.CacheControl).contains(Header.CacheControl.NoStore))
    },
    test("a start without a proof is refused and pushes nothing") {
      for
        h <- harness()
        refused <- failure(h.service.start(NativeClientId, request(startPath(), Map.empty, None)))
        calls <- h.calls.get
      yield assertTrue(
        refused == Some(NativeError.InvalidDpopProof("request must carry a DPoP proof from the device key")),
        calls.isEmpty,
      )
    },
    // RFC 9449 §4.3 step 12 / §11.1: the start proof never reaches auth, so edge is the one that
    // remembers it. Without that an observed proof mints a pushed request for the whole `iat` window.
    test("a start proof that was already used is refused, and pushes nothing the second time") {
      val device = DeviceKey()
      val proof = device.proof(s"$EdgeUrl${startPath()}")
      for
        h <- harness()
        first <- h.service.start(NativeClientId, request(startPath(), Map.empty, Some(proof)))
        second <- failure(h.service.start(NativeClientId, request(startPath(), Map.empty, Some(proof))))
        calls <- h.calls.get
      yield assertTrue(
        first.status == Status.Ok,
        second == Some(NativeError.InvalidDpopProof("proof has already been used")),
        calls.size == 1,
      )
    },
    test("a start refused for its form has still spent its proof") {
      val device = DeviceKey()
      val proof = device.proof(s"$EdgeUrl${startPath()}")
      val unregistered = request(startPath(), Map("redirect_uri" -> "https://evil.example/cb"), Some(proof))
      for
        h <- harness()
        form <- failure(h.service.start(NativeClientId, unregistered))
        again <- failure(h.service.start(NativeClientId, unregistered))
      yield assertTrue(
        form == invalid("redirect_uri is not registered for this client"),
        again == Some(NativeError.InvalidDpopProof("proof has already been used")),
      )
    },
    test("a proof signed for another address, another method or another time is refused") {
      val device = DeviceKey()
      def attempt(proof: String) =
        for
          h <- harness()
          outcome <- failure(h.service.start(NativeClientId, request(startPath(), Map.empty, Some(proof))))
          calls <- h.calls.get
        yield outcome.exists(_.isInstanceOf[NativeError.InvalidDpopProof]) && calls.isEmpty
      for
        otherAddress <- attempt(device.proof(s"$EdgeUrl/native/start/other-app"))
        otherHost <- attempt(device.proof(s"https://elsewhere.example${startPath()}"))
        otherMethod <- attempt(device.proof(s"$EdgeUrl${startPath()}", htm = "GET"))
        tooOld <- attempt(device.proof(s"$EdgeUrl${startPath()}", iat = Instant.now().minusSeconds(600)))
        tooNew <- attempt(device.proof(s"$EdgeUrl${startPath()}", iat = Instant.now().plusSeconds(600)))
      yield assertTrue(otherAddress, otherHost, otherMethod, tooOld, tooNew)
    },
    test("more than one DPoP header is refused") {
      val device = DeviceKey()
      val twice = startRequest(device).addHeader(Header.Custom("DPoP", device.proof(s"$EdgeUrl${startPath()}")))
      for
        h <- harness()
        refused <- failure(h.service.start(NativeClientId, twice))
        calls <- h.calls.get
      yield assertTrue(refused == Some(NativeError.InvalidDpopProof("request must contain exactly one DPoP header")), calls.isEmpty)
    },
    test("a proof signed with an algorithm the policy does not allow is refused") {
      for
        h <- harness(algorithms = Set(Dpop.Algorithm.PS256))
        refused <- failure(h.service.start(NativeClientId, startRequest(DeviceKey())))
      yield assertTrue(refused.exists(_.isInstanceOf[NativeError.InvalidDpopProof]))
    },
    test("an unknown client, a web client and an edge with no native block all read as an unknown client") {
      for
        h <- harness()
        absent <- harness(native = false)
        unknown <- failure(h.service.start("nobody", startRequest(DeviceKey(), clientId = "nobody")))
        web <- failure(h.service.start(WebClientId, startRequest(DeviceKey(), clientId = WebClientId)))
        unconfigured <- failure(absent.service.start(NativeClientId, startRequest(DeviceKey())))
        calls <- h.calls.get
        absentCalls <- absent.calls.get
      yield assertTrue(
        unknown.contains(NativeError.UnknownClient),
        web.contains(NativeError.UnknownClient),
        unconfigured.contains(NativeError.UnknownClient),
        calls.isEmpty,
        absentCalls.isEmpty,
      )
    },
    test("a native client that holds no certificate credential is an unknown client") {
      val keyless = nativeClient.copy(credential = ClientCredential.ClientSecret(Secret(Array.fill(32)(3.toByte))))
      for
        h <- harness(clients = List(keyless))
        refused <- failure(h.service.start(NativeClientId, startRequest(DeviceKey())))
      yield assertTrue(refused.contains(NativeError.UnknownClient))
    },
    test("a redirect_uri the client did not register is refused") {
      for
        h <- harness()
        refused <- failure(h.service.start(NativeClientId, startRequest(DeviceKey(), Map("redirect_uri" -> "https://evil.example/cb"))))
        calls <- h.calls.get
      yield assertTrue(refused == invalid("redirect_uri is not registered for this client"), calls.isEmpty)
    },
    test("a redirect_uri left out is the registered one when there is exactly one, and an error otherwise") {
      val two = nativeClient.copy(redirectUris = Set(Callback, "https://app.example/other"))
      val none = nativeClient.copy(redirectUris = Set.empty)
      for
        single <- harness()
        several <- harness(clients = List(two))
        nothing <- harness(clients = List(none))
        used <- single.service.start(NativeClientId, startRequest(DeviceKey()))
        usedCall <- single.calls.get.map(_.head.form("redirect_uri"))
        ambiguous <- failure(several.service.start(NativeClientId, startRequest(DeviceKey())))
        named <- several.service.start(NativeClientId, startRequest(DeviceKey(), Map("redirect_uri" -> "https://app.example/other")))
        unregistered <- failure(nothing.service.start(NativeClientId, startRequest(DeviceKey())))
      yield assertTrue(
        used.status == Status.Ok,
        usedCall == List(Callback),
        ambiguous == invalid("redirect_uri is required - the client registered several"),
        named.status == Status.Ok,
        unregistered == invalid("client has no registered redirect_uri"),
      )
    },
    test("what the app says about the key, the state and the challenge is ignored: edge decides them") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device, Map("dpop_jkt" -> "app-jkt", "state" -> "app-state", "code_challenge" -> "app-challenge"))
        pushed <- h.calls.get.map(_.head)
      yield assertTrue(
        pushed.form("dpop_jkt") == List(device.thumbprint),
        pushed.form("state") == List(start.state),
        pushed.form("state") != List("app-state"),
        pushed.form("code_challenge") != List("app-challenge"),
        pushed.form("code_challenge_method") == List("S256"),
      )
    },
    test("only the listed parameters are passed on, in the listed order, whatever order the app sent them") {
      val body = "authorization_details=%5B%5D&nonce=n&scope=openid&client_id=other&client_assertion=x&request=jwt&junk=1"
      val start = rawRequest(startPath(), body, proof = Some(DeviceKey().proof(s"$EdgeUrl${startPath()}")))
      for
        h <- harness()
        _ <- h.service.start(NativeClientId, start)
        names <- h.calls.get.map(_.head.names)
      yield assertTrue(
        names == List(
          "response_type",
          "redirect_uri",
          "code_challenge",
          "code_challenge_method",
          "state",
          "dpop_jkt",
          "scope",
          "nonce",
          "authorization_details",
        ),
      )
    },
    test("a repeated resource is passed on value by value, and a repeated scope is refused") {
      def post(body: String) = rawRequest(startPath(), body, proof = Some(DeviceKey().proof(s"$EdgeUrl${startPath()}")))
      for
        h <- harness()
        _ <- h.service.start(NativeClientId, post("resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example"))
        resources <- h.calls.get.map(_.head.form("resource"))
        scope <- failure(h.service.start(NativeClientId, post("scope=a&scope=b")))
      yield assertTrue(resources == List("https://a.example", "https://b.example"), scope == invalid("scope must not be repeated"))
    },
    test("a body that is not a form is refused before anything is pushed") {
      val json = rawRequest(startPath(), """{"scope":"openid"}""", "application/json", Some(DeviceKey().proof(s"$EdgeUrl${startPath()}")))
      for
        h <- harness()
        refused <- failure(h.service.start(NativeClientId, json))
        calls <- h.calls.get
      yield assertTrue(refused == invalid("body must be application/x-www-form-urlencoded"), calls.isEmpty)
    },
    test("an answer auth gave in refusal is relayed as sent, and no blob is made") {
      val rejection = """{"error":"invalid_scope"}"""
      for
        h <- harness()
        _ <- h.answer.set(_ => json(Status.BadRequest, rejection))
        response <- h.service.start(NativeClientId, startRequest(DeviceKey()))
        body <- bodyOf(response)
      yield assertTrue(response.status == Status.BadRequest, body == rejection)
    },
    test("the blob and the lifetime end at auth's lifetime for the request_uri, or at the blob ttl when that is sooner") {
      def withLifetime(seconds: Long) =
        for
          h <- harness()
          _ <- h.answer.set(_ => json(Status.Created, s"""{"request_uri":"urn:x","expires_in":$seconds}"""))
          before <- Clock.instant
          start <- started(h, DeviceKey())
          after <- Clock.instant
          blob <- h.blobOf(start.blob)
        yield (start.expiresIn, blob.expiresAt >= before.getEpochSecond + start.expiresIn && blob.expiresAt <= after.getEpochSecond + start.expiresIn)
      for
        long <- withLifetime(3600)
        short <- withLifetime(30)
      yield assertTrue(long._1 == 600L, long._2, short._1 == 30L, short._2)
    },
    test("an answer auth gave that cannot be read as a pushed request fails the call, without handing anything on") {
      for
        h <- harness()
        _ <- h.answer.set(_ => json(Status.Created, "not json"))
        exit <- h.service.start(NativeClientId, startRequest(DeviceKey())).exit
      yield assertTrue(
        exit.causeOption.flatMap(_.failureOption).exists {
          case error: RuntimeException => error.getMessage.contains("unreadable body")
          case _ => false
        },
      )
    },
    test("an answer whose lifetime is zero fails the call") {
      for
        h <- harness()
        _ <- h.answer.set(_ => json(Status.Created, """{"request_uri":"urn:x","expires_in":0}"""))
        exit <- h.service.start(NativeClientId, startRequest(DeviceKey())).exit
      yield assertTrue(
        exit.causeOption.flatMap(_.failureOption).exists {
          case error: RuntimeException => error.getMessage == "auth's /par answered an unusable expires_in"
          case _ => false
        },
      )
    },
    // §9 / §4.3 step 10: where this edge's policy requires a nonce, a start proof carrying none is
    // refused with a fresh one, the same as the proxied path.
    test("where a nonce is required a start proof without one is refused with a fresh nonce, and a proof over that nonce is accepted") {
      val device = DeviceKey()
      val ttl = EdgeConfig.Dpop.default(nonceSalt).nonceTtl
      for
        h <- harness(requireNonce = true)
        missing <- failure(h.service.start(NativeClientId, startRequest(device)))
        now <- Clock.instant
        issued = missing.collect { case NativeError.NonceRequired(nonce) => nonce }
        stale <- failure(h.service.start(
          NativeClientId,
          request(startPath(), Map.empty, Some(device.proof(s"$EdgeUrl${startPath()}", nonce = Some("forged")))),
        ))
        accepted <- h.service.start(
          NativeClientId,
          request(startPath(), Map.empty, Some(device.proof(s"$EdgeUrl${startPath()}", nonce = issued))),
        )
        calls <- h.calls.get
      yield assertTrue(
        issued.exists(nonce => DpopNonce.verify(nonceSalt, nonce, now, ttl).isRight),
        stale.exists(_.isInstanceOf[NativeError.NonceRequired]),
        accepted.status == Status.Ok,
        calls.size == 1,
      )
    },
    test("a nonce policy applies to the start only: a proof edge merely forwards needs none") {
      val device = DeviceKey()
      for
        h <- harness(requireNonce = true)
        nonce <- Clock.instant.map(DpopNonce.issue(nonceSalt, _))
        start <- h.service.start(
          NativeClientId,
          request(startPath(), Map.empty, Some(device.proof(s"$EdgeUrl${startPath()}", nonce = Some(nonce)))),
        )
        parsed <- bodyOf(start).flatMap(text => ZIO.fromEither(text.fromJson[NativeService.StartResponse]).orDieWith(RuntimeException(_)))
        redeemed <- h.service.complete(NativeClientId, completeRequest(device, completeFields(parsed)))
        calls <- h.calls.get
      yield assertTrue(redeemed.status == Status.Ok, calls.map(_.endpoint) == List("par", "token"))
    },
  )

  // ---- complete ------------------------------------------------------------------------------

  private val completeSuite = suite("complete")(
    test("redeems the code with the sealed verifier and the registered redirect, forwarding the proof and idempotency key as sent") {
      val device = DeviceKey()
      val proof = device.proof(TokenHtu)
      for
        h <- harness()
        start <- started(h, device)
        blob <- h.blobOf(start.blob)
        appSays = completeFields(start) ++ Map("redirect_uri" -> "https://evil.example/cb", "code_verifier" -> "chosen", "client_id" -> "other")
        response <- h.service.complete(
          NativeClientId,
          request(s"/native/complete/$NativeClientId", appSays, Some(proof)).addHeader(Header.Custom("Idempotency-Key", "k-9")),
        )
        body <- bodyOf(response)
        token <- h.calls.get.map(_.last)
      yield assertTrue(
        response.status == Status.Ok,
        body.contains("access_token"),
        token.endpoint == "token",
        token.clientId == NativeClientId,
        token.names == List("grant_type", "code", "redirect_uri", "code_verifier"),
        token.form("grant_type") == List("authorization_code"),
        token.form("code") == List("auth-code"),
        token.form("code_verifier") == List(blob.codeVerifier),
        token.form("redirect_uri") == List(Callback),
        token.headers.get("DPoP").contains(proof),
        token.headers.get("Idempotency-Key").contains("k-9"),
      )
    },
    test("a proof from another key is refused, and the code is not spent") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        refused <- failure(h.service.complete(NativeClientId, completeRequest(DeviceKey(), completeFields(start))))
        calls <- h.calls.get
      yield assertTrue(
        refused == Some(NativeError.InvalidGrant("DPoP proof is signed by a different key than the one the flow started with")),
        calls.map(_.endpoint) == List("par"),
      )
    },
    test("a missing blob is an invalid request, a tampered one is an invalid grant, and neither reaches auth") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        missing <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start) - "blob")))
        altered <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("blob" -> tamper(start.blob)))))
        garbage <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("blob" -> "!!"))))
        calls <- h.calls.get
      yield assertTrue(
        missing == invalid("blob is required"),
        altered == Some(NativeError.InvalidGrant("blob is not one this edge issued")),
        garbage == Some(NativeError.InvalidGrant("blob is not one this edge issued")),
        calls.map(_.endpoint) == List("par"),
      )
    },
    test("what is missing is named in the order code, state, iss, blob") {
      val device = DeviceKey()
      def complete(h: Harness, fields: Map[String, String]) = failure(h.service.complete(NativeClientId, completeRequest(device, fields)))
      for
        h <- harness()
        start <- started(h, device)
        full = completeFields(start)
        noCode <- complete(h, full - "code")
        noState <- complete(h, Map("code" -> "c"))
        noIss <- complete(h, Map("code" -> "c", "state" -> start.state))
        noBlob <- complete(h, Map("code" -> "c", "state" -> start.state, "iss" -> IssuerUrl))
      yield assertTrue(
        noCode == invalid("code is required"),
        noState == invalid("state is required"),
        noIss == invalid("iss is required"),
        noBlob == invalid("blob is required"),
      )
    },
    test("a state that is not the one issued is an invalid grant") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        state <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("state" -> "other"))))
        calls <- h.calls.get
      yield assertTrue(
        state == Some(NativeError.InvalidGrant("state does not match the authorization request")),
        calls.map(_.endpoint) == List("par"),
      )
    },
    test("an iss that is not the authorization server the request was pushed to is an invalid grant") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        iss <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("iss" -> "https://other.example"))))
        calls <- h.calls.get
      yield assertTrue(
        iss == Some(NativeError.InvalidGrant("iss is not the authorization server the request was pushed to")),
        calls.map(_.endpoint) == List("par"),
      )
    },
    test("an iss written with a trailing slash is the same authorization server") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        response <- h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("iss" -> s"$IssuerUrl/")))
      yield assertTrue(response.status == Status.Ok)
    },
    test("where auth's issuer is not the public url the iss is held to auth's issuer, not to the public url") {
      val device = DeviceKey()
      val issuer = "https://issuer.example"
      for
        h <- harness(authIssuer = Some(url(issuer)))
        start <- started(h, device)
        publicUrl <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start))))
        named <- h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("iss" -> issuer)))
      yield assertTrue(
        publicUrl == Some(NativeError.InvalidGrant("iss is not the authorization server the request was pushed to")),
        named.status == Status.Ok,
      )
    },
    test("a blob sealed for another client is an invalid grant") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        blob <- h.blobOf(start.blob)
        foreign <- h.seal(blob.copy(clientId = "another-app"))
        otherClient <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("blob" -> foreign))))
        calls <- h.calls.get
      yield assertTrue(
        otherClient == Some(NativeError.InvalidGrant("blob was issued for another client")),
        calls.map(_.endpoint) == List("par"),
      )
    },
    test("a blob is good until the second it names and not in it") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        blob <- h.blobOf(start.blob)
        now <- Clock.instant
        atExpiry <- h.seal(blob.copy(expiresAt = now.getEpochSecond))
        lastSecond <- h.seal(blob.copy(expiresAt = now.getEpochSecond + 30))
        late <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("blob" -> atExpiry))))
        valid <- h.service.complete(NativeClientId, completeRequest(device, completeFields(start) + ("blob" -> lastSecond)))
        calls <- h.calls.get
      yield assertTrue(
        late == Some(NativeError.InvalidGrant("blob has expired")),
        valid.status == Status.Ok,
        calls.map(_.endpoint) == List("par", "token"),
      )
    },
    test("a proof addressed to the main listener rather than the mutual-TLS alias is refused") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        refused <- failure(h.service.complete(NativeClientId, completeRequest(device, completeFields(start), htu = s"$IssuerUrl/token")))
      yield assertTrue(refused.exists(_.isInstanceOf[NativeError.InvalidDpopProof]))
    },
    test("an unknown client cannot redeem") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        refused <- failure(h.service.complete(WebClientId, completeRequest(device, completeFields(start))))
      yield assertTrue(refused.contains(NativeError.UnknownClient))
    },
    test("auth's request for a nonce travels back with its header, and the retry over that nonce is forwarded unchanged") {
      val device = DeviceKey()
      for
        h <- harness()
        start <- started(h, device)
        _ <- h.answer.set: call =>
          if call.headers.get("DPoP").exists(_.nonEmpty) && call.endpoint == "token" then
            NativeAuthClient.Relayed(
              Status.BadRequest,
              Headers(Header.Custom("DPoP-Nonce", "n-1"), Header.ContentType(MediaType.application.json)),
              Chunk.fromArray("""{"error":"use_dpop_nonce"}""".getBytes(StandardCharsets.UTF_8)),
            )
          else defaultAnswer(call)
        challenged <- h.service.complete(NativeClientId, completeRequest(device, completeFields(start)))
        _ <- h.answer.set(defaultAnswer)
        retryProof = device.proof(TokenHtu, nonce = Some("n-1"))
        retried <- h.service.complete(NativeClientId, request(s"/native/complete/$NativeClientId", completeFields(start), Some(retryProof)))
        forwarded <- h.calls.get.map(_.last.headers.get("DPoP"))
      yield assertTrue(
        challenged.status == Status.BadRequest,
        challenged.rawHeader("DPoP-Nonce").contains("n-1"),
        retried.status == Status.Ok,
        forwarded.contains(retryProof),
      )
    },
  )

  // ---- token and revoke ----------------------------------------------------------------------

  private val refreshSuite = suite("token and revoke")(
    test("a refresh forwards the grant, the token, the proof and the idempotency key, and relays the answer") {
      val device = DeviceKey()
      val proof = device.proof(TokenHtu)
      val call = request(s"/native/token/$NativeClientId", Map("refresh_token" -> "rt-1"), Some(proof))
        .addHeader(Header.Custom("Idempotency-Key", "k-1"))
      for
        h <- harness()
        response <- h.service.refresh(NativeClientId, call)
        body <- bodyOf(response)
        sent <- h.calls.get.map(_.head)
      yield assertTrue(
        response.status == Status.Ok,
        body.contains("rt-2"),
        sent.endpoint == "token",
        sent.names == List("grant_type", "refresh_token"),
        sent.form("grant_type") == List("refresh_token"),
        sent.form("refresh_token") == List("rt-1"),
        sent.headers.get("DPoP").contains(proof),
        sent.headers.get("Idempotency-Key").contains("k-1"),
      )
    },
    test("a refresh passes on scope and every resource in that order, but never a client id, assertion or secret the device adds") {
      val body =
        "client_id=other&resource=https%3A%2F%2Fa.example&refresh_token=rt-1&client_assertion=x&scope=openid&resource=https%3A%2F%2Fb.example&client_secret=s"
      for
        h <- harness()
        _ <- h.service.refresh(NativeClientId, rawRefresh(body))
        sent <- h.calls.get.map(_.head)
      yield assertTrue(
        sent.names == List("grant_type", "refresh_token", "scope", "resource", "resource"),
        sent.form("resource") == List("https://a.example", "https://b.example"),
        sent.clientId == NativeClientId,
      )
    },
    test("a refresh without a proof is refused, and so is one for another grant, before auth is asked") {
      val device = DeviceKey()
      for
        h <- harness()
        noProof <- failure(h.service.refresh(NativeClientId, request(s"/native/token/$NativeClientId", Map("refresh_token" -> "rt"), None)))
        otherGrant <-
          failure(h.service.refresh(NativeClientId, refreshRequest(device, Map("grant_type" -> "client_credentials", "refresh_token" -> "rt"))))
        explicit <- h.service.refresh(NativeClientId, refreshRequest(device, Map("grant_type" -> "refresh_token", "refresh_token" -> "rt")))
        calls <- h.calls.get
      yield assertTrue(
        noProof.exists(_.isInstanceOf[NativeError.InvalidDpopProof]),
        otherGrant.contains(NativeError.UnsupportedGrantType),
        explicit.status == Status.Ok,
        calls.size == 1,
      )
    },
    test("a refresh proof addressed to the revocation alias, or to this edge's own address, is refused") {
      val device = DeviceKey()
      def refreshWith(proof: String) = request(s"/native/token/$NativeClientId", Map("refresh_token" -> "rt"), Some(proof))
      for
        h <- harness()
        revokeAlias <- failure(h.service.refresh(NativeClientId, refreshWith(device.proof(RevokeHtu))))
        edgeAddress <- failure(h.service.refresh(NativeClientId, refreshWith(device.proof(s"$EdgeUrl/native/token/$NativeClientId"))))
        calls <- h.calls.get
      yield assertTrue(
        revokeAlias.exists(_.isInstanceOf[NativeError.InvalidDpopProof]),
        edgeAddress.exists(_.isInstanceOf[NativeError.InvalidDpopProof]),
        calls.isEmpty,
      )
    },
    test("a refresh for an unknown client is an unknown client") {
      for
        h <- harness()
        refused <- failure(h.service.refresh(WebClientId, refreshRequest(DeviceKey(), Map("refresh_token" -> "rt"))))
      yield assertTrue(refused.contains(NativeError.UnknownClient))
    },
    test("a revocation forwards the token and its hint with the proof addressed to the revocation alias") {
      val device = DeviceKey()
      val proof = device.proof(RevokeHtu)
      for
        h <- harness()
        response <- h.service.revoke(
          NativeClientId,
          request(s"/native/revoke/$NativeClientId", Map("token" -> "rt-1", "token_type_hint" -> "refresh_token"), Some(proof)),
        )
        sent <- h.calls.get.map(_.head)
      yield assertTrue(
        response.status == Status.Ok,
        sent.endpoint == "revoke",
        sent.names == List("token", "token_type_hint"),
        sent.form("token") == List("rt-1"),
        sent.headers.get("DPoP").contains(proof),
      )
    },
    test("a revocation without a token, with a proof for the token alias, or for an unknown client is refused") {
      val device = DeviceKey()
      for
        h <- harness()
        noToken <- failure(h.service.revoke(NativeClientId, revokeRequest(device, Map.empty)))
        wrongAddress <- failure(h.service.revoke(NativeClientId, revokeRequest(device, Map("token" -> "rt"), htu = TokenHtu)))
        unknown <- failure(h.service.revoke(WebClientId, revokeRequest(device, Map("token" -> "rt"))))
        calls <- h.calls.get
      yield assertTrue(
        noToken == invalid("token is required"),
        wrongAddress.exists(_.isInstanceOf[NativeError.InvalidDpopProof]),
        unknown.contains(NativeError.UnknownClient),
        calls.isEmpty,
      )
    },
    test("a repeated token_type_hint is refused") {
      for
        h <- harness()
        refused <- failure(
          h.service.revoke(
            NativeClientId,
            rawRequest(s"/native/revoke/$NativeClientId", "token=t&token_type_hint=a&token_type_hint=b", proof = Some(DeviceKey().proof(RevokeHtu))),
          ),
        )
      yield assertTrue(refused == invalid("token_type_hint must not be repeated"))
    },
    test("a repeated Idempotency-Key is refused, and so are more resource values than are forwarded") {
      val device = DeviceKey()
      val twice = refreshRequest(device, Map("refresh_token" -> "rt"))
        .addHeader(Header.Custom("Idempotency-Key", "k-1"))
        .addHeader(Header.Custom("Idempotency-Key", "k-2"))
      for
        h <- harness()
        repeatedKey <- failure(h.service.refresh(NativeClientId, twice))
        tooMany <- failure(
          h.service.refresh(
            NativeClientId,
            rawRefresh("refresh_token=rt" + (1 to 17).map(n => s"&resource=https%3A%2F%2Fapi.example%2F$n").mkString),
          ),
        )
        calls <- h.calls.get
      yield assertTrue(
        repeatedKey == invalid("Idempotency-Key must not be repeated"),
        tooMany.exists(_.isInstanceOf[NativeError.InvalidRequest]),
        calls.isEmpty,
      )
    },
  )

  private val formSuite = suite("form parsing")(
    test("a parameter that may not repeat is refused when repeated") {
      for
        h <- harness()
        scope <- failure(h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt&scope=a&scope=b")))
        token <- failure(h.service.refresh(NativeClientId, rawRefresh("refresh_token=a&refresh_token=b")))
        state <- failure(h.service.complete(
          NativeClientId,
          rawRequest(s"/native/complete/$NativeClientId", "code=c&state=a&state=b&iss=i&blob=b"),
        ))
        calls <- h.calls.get
      yield assertTrue(
        scope == invalid("scope must not be repeated"),
        token == invalid("refresh_token must not be repeated"),
        state == invalid("state must not be repeated"),
        calls.isEmpty,
      )
    },
    test("sixteen resources are forwarded in order as separate fields, seventeen are refused") {
      def body(count: Int) =
        "refresh_token=rt" + (1 to count).map(n => s"&resource=https%3A%2F%2Fapi.example%2F$n").mkString
      for
        h <- harness()
        sixteen <- h.service.refresh(NativeClientId, rawRefresh(body(16)))
        forwarded <- h.calls.get.map(_.last.form("resource"))
        seventeen <- failure(h.service.refresh(NativeClientId, rawRefresh(body(17))))
        calls <- h.calls.get
      yield assertTrue(
        sixteen.status == Status.Ok,
        forwarded == (1 to 16).map(n => s"https://api.example/$n").toList,
        seventeen.exists(_.isInstanceOf[NativeError.InvalidRequest]),
        calls.size == 1,
      )
    },
    test("an empty resource is refused, and so is a name-only `=resource`") {
      for
        h <- harness()
        empty <- failure(h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt&resource=")))
        keyOnly <- failure(h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt&=resource")))
      yield assertTrue(empty == invalid("resource must not be empty"), keyOnly == invalid("resource must not be empty"))
    },
    test("`+` is a space, and an invalid percent escape stays as written") {
      for
        h <- harness()
        _ <- h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt&scope=openid+offline_access%21"))
        plus <- h.calls.get.map(_.last.form("scope"))
        _ <- h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt&scope=100%zz"))
        literal <- h.calls.get.map(_.last.form("scope"))
      yield assertTrue(plus == List("openid offline_access!"), literal == List("100%zz"))
    },
    test("an empty body, empty pairs and a name without `=` are read, not rejected") {
      for
        h <- harness()
        empty <- failure(h.service.refresh(NativeClientId, rawRefresh("")))
        pairs <- h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt&a=&&b"))
        bare <- h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt&flag"))
      yield assertTrue(empty == invalid("refresh_token is required"), pairs.status == Status.Ok, bare.status == Status.Ok)
    },
    test("the content type must be a form, whatever its case and parameters") {
      for
        h <- harness()
        charset <- h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt", "application/x-www-form-urlencoded; charset=UTF-8"))
        upper <- h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt", "APPLICATION/X-WWW-FORM-URLENCODED"))
        json <- failure(h.service.refresh(NativeClientId, rawRefresh("refresh_token=rt", "application/json")))
      yield assertTrue(
        charset.status == Status.Ok,
        upper.status == Status.Ok,
        json == invalid("body must be application/x-www-form-urlencoded"),
      )
    },
    test("a body above 16 KiB is refused") {
      for
        h <- harness()
        large <- failure(h.service.refresh(NativeClientId, rawRefresh("refresh_token=" + "a" * (20 * 1024))))
        calls <- h.calls.get
      yield assertTrue(large.exists(_.isInstanceOf[NativeError.InvalidRequest]), calls.isEmpty)
    },
  )

  def spec =
    suite("NativeService")(startSuite, completeSuite, refreshSuite, formSuite)
      .provideSomeShared[TestEnvironment & Scope](SecureRandom.live >+> SecurityService.live) @@
      TestAspect.sequential @@ TestAspect.withLiveClock @@ TestAspect.silentLogging
