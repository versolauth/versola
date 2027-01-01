package versola.edge

import com.nimbusds.jose.crypto.{ECDSASigner, RSASSASigner}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWKSet, RSAKey}
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import org.scalamock.stubs.ZIOStubs
import versola.edge.dpop.{DpopPolicyService, DpopReplayGuard, DpopVerifier}
import versola.edge.login.LoginRepository
import versola.edge.model.*
import versola.edge.revocation.TokenRevocationService
import versola.util.cel.CelEvaluator
import versola.util.http.{
  Checkpoint,
  ClientIpSource,
  DeclaredLimit,
  DeclaredOwner,
  DeclaredRateLimit,
  DeclaredRateLimitBy,
  GuardMode,
  Observability,
  RateLimitDimension,
  RateLimitPolicy,
  RateLimitScope,
  RateLimitWindow,
  RateLimiter,
}
import versola.util.revocation.RevocationKey
import versola.util.{
  DpopNonce,
  EcKeyPair,
  EnvName,
  JWT,
  MAC,
  PrivateClientCertificate,
  ReloadingCache,
  RsaKeyPair,
  Salt,
  Secret,
  SecureRandom,
  SecurityService,
  TestCertificates,
}
import zio.*
import zio.http.*
import zio.json.ast.Json
import zio.json.{DecoderOps, EncoderOps}
import zio.logging.logContext
import zio.metrics.{Metric, MetricLabel}
import zio.test.*

import java.net.InetAddress
import java.security.cert.X509Certificate
import java.security.interfaces.{ECPrivateKey, ECPublicKey, RSAPublicKey}
import java.security.{InvalidKeyException, KeyPairGenerator, PrivateKey, PublicKey}
import java.time.Instant
import java.util.{Date, UUID}
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import scala.jdk.CollectionConverters.SeqHasAsJava

object EdgeServiceProxySpec extends ZIOSpecDefault, ZIOStubs:

  private val presetId = PresetId("preset-default")
  private val clientId = ClientId("web-app")
  private val backendUrl = URL.decode("http://backend.local").toOption.get
  private val centralUrl = URL.decode("https://central.example").toOption.get

  /** The origin clients reach the edge on, and so the base of every `htu` a proof is
    * checked against. Deliberately neither the upstream's nor auth's. */
  private val edgePublicUrl = URL.decode("https://edge.example").toOption.get
  private val centralClientId = ClientId("central-admin")

  private val preset = AuthorizationPreset(
    id = presetId,
    clientId = clientId,
    description = "default",
    redirectUri = versola.util.RedirectUri("https://app.example/complete"),
    postLoginRedirectUri = versola.util.RedirectUri("https://app.example/home"),
    postLogoutRedirectUri = None,
    scope = Set("openid"),
    responseType = "code",
    uiLocales = None,
    customParameters = Map.empty,
    cookieDomain = Some("app.example"),
    cookiePath = Some("/"),
  )

  private val oauthClient = OAuthClient(
    id = clientId,
    credential = ClientCredential.ClientSecret(Secret(Array.fill(48)(1.toByte))),
    permissions = Set.empty,
    accessTokenTtl = 15.minutes,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    applicationType = ApplicationType.web,
    redirectUris = Set.empty,
  )
  private val svcClient = OAuthClient(
    id = ClientId("svc-1"),
    credential = ClientCredential.ClientSecret(Secret(Array.fill(48)(3.toByte))),
    permissions = Set.empty,
    accessTokenTtl = 15.minutes,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    applicationType = ApplicationType.web,
    redirectUris = Set.empty,
  )

  /** A client that authenticates by certificate (RFC 8705 §2), which is what makes the tokens
    * auth issues it certificate-bound (§3). */
  private val certificateMaterial = PrivateClientCertificate(TestCertificates.generate().bundle).material.toOption.get
  private val certificateClient = oauthClient.copy(
    id = ClientId("mtls-1"),
    credential = ClientCredential.MutualTls(certificateMaterial),
  )

  /** RFC 8705 §3.1 `x5t#S256` of the certificate this edge presents as [[certificateClient]]: what auth binds the tokens it
    * issues over that certificate to. */
  private val ownCertificateThumbprint = TokenBinding.thumbprint(certificateMaterial.leaf)

  /** The same of some other certificate that authenticates the client: another edge of its group, or this edge before a renewal. */
  private val otherCertificateThumbprint = TokenBinding.thumbprint(TestCertificates.generate().certificate)

  /** The preset whose sessions are [[certificateClient]]'s. */
  private val certificatePreset = preset.copy(clientId = certificateClient.id)

  /** What central currently says about this edge -- the only thing DpopVerifier reads it for.
    * Nonce required, algorithms as the metadata document defaults to. */
  private val dpopPolicy: DpopPolicyService =
    new DpopPolicyService:
      override def allowedAlgorithms: UIO[Set[versola.util.Dpop.Algorithm]] =
        ZIO.succeed(versola.util.Dpop.Algorithm.Default)
      override def requireNonce: UIO[Boolean] = ZIO.succeed(true)
      override def refreshNow: Task[Unit] = ZIO.unit

  private def overheadCount(resource: ResourceId, authCall: ProxyMetrics.AuthCall = ProxyMetrics.AuthCall.None): UIO[Long] =
    Metric.histogram("edge_proxy_overhead_seconds", ProxyMetrics.boundaries)
      .tagged(Set(MetricLabel("resource", resource.toString), MetricLabel("auth_call", authCall.label))).value.map(_.count)

  class Env:
    val secureRandom = stub[SecureRandom]
    val loginRepository = stub[LoginRepository]
    val ssoClient = stub[SSOClient]
    val jwksService = stub[JwksService]
    val sessionRepository = stub[session.EdgeSessionRepository]
    val revocationService = stub[TokenRevocationService]
    val permissionService = stub[PermissionService]
    val rateLimiter: RateLimiter = Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(RateLimiter.make()).getOrThrow())

    val resourceCache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(Map.empty[ResourceId, Resource])))
    val presetCache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(Map.empty[PresetId, AuthorizationPreset])))
    val clientCache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(Map.empty[ClientId, OAuthClient])))
    val resourceService = ResourceService.Impl(resourceCache, stub[ResourcesSyncClient])
    val clientService = OAuthClientService.Impl(presetCache, clientCache, stub[AuthorizationPresetsSyncClient], stub[OAuthClientsSyncClient])
    val celEvaluator = CelEvaluator.Impl(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(Map.empty)))

    private val keyPair =
      val gen = KeyPairGenerator.getInstance("RSA").nn
      gen.initialize(2048)
      gen.generateKeyPair().nn

    val edgeConfig = EdgeConfig(
      id = EdgeId("edge-1"),
      keyId = "kid-1",
      privateKey = keyPair.getPrivate.nn,
      security = EdgeConfig.Security(
        tokenEncryption = EdgeConfig.Security.TokenEncryption(Secret.Bytes32(Array.fill(32)(3.toByte))),
        edgeSessions = EdgeConfig.Security.EdgeSessions(Secret.Bytes32(Array.fill(32)(5.toByte)), 1.hour),
      ),
      central = EdgeConfig.CentralConfig(
        url = URL.decode("https://central.example").toOption.get,
      ),
      versolaUrl = URL.decode("https://idp.example").toOption.get,
      edgeUrl = edgePublicUrl,
      configurationCacheRefreshInterval = 5.minutes,
      dpop = Some(EdgeConfig.Dpop.default(dpopNonceSalt)),
    )

    val replayGuard = DpopReplayGuard.Impl(DpopReplayGuard.MaxSlotEntries)
    val dpopVerifier: DpopVerifier = DpopVerifier.Impl(edgeConfig, replayGuard, dpopPolicy)

    val publicKeys: JWT.PublicKeys =
      val rsaKey = RSAKey.Builder(keyPair.getPublic.asInstanceOf[RSAPublicKey]).keyID(edgeConfig.keyId).build()
      JWT.PublicKeys(JWKSet(rsaKey))

    def signToken(
        sub: String = "user-1",
        role: String = "admin",
        ttlSeconds: Long = 600,
        clientId: String = "web-app",
        tenantId: String = "default",
        roles: List[String] = Nil,
        jti: String = UUID.randomUUID().toString,
        acr: Option[String] = None,
        authTime: Option[Long] = None,
        sid: String = "sso-session-1",
        audience: List[String] = List(backendUrl.encode),
        cnfJkt: Option[String] = None,
        cnfX5t: Option[String] = None,
        family: Option[String] = None,
    ): Task[AccessToken] =
      Clock.instant.flatMap { now =>
        ZIO.attemptBlocking {
          val header = JWSHeader.Builder(JWSAlgorithm.RS256)
            .keyID(edgeConfig.keyId)
            .`type`(JOSEObjectType("at+jwt"))
            .build()
          val builder = JWTClaimsSet.Builder()
            .issuer("test")
            .subject(sub)
            .audience(audience.asJava)
            .jwtID(jti)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(ttlSeconds)))
            .claim("client_id", clientId)
            .claim("role", role)
            .claim("sid", sid)
            .claim("tenant_id", tenantId)
          family.foreach(value => builder.claim("fam", value))
          // One `cnf` claim carrying whichever bindings were asked for -- a token may be bound to both.
          val cnf = new java.util.LinkedHashMap[String, String]()
          cnfJkt.foreach(cnf.put("jkt", _))
          cnfX5t.foreach(cnf.put("x5t#S256", _))
          if !cnf.isEmpty then builder.claim("cnf", cnf)
          acr.foreach(v => builder.claim("acr", v))
          authTime.foreach(v => builder.claim("auth_time", v))
          val javaRoles = new java.util.ArrayList[String]()
          roles.foreach(javaRoles.add)
          builder.claim("roles", javaRoles)
          val jwt = SignedJWT(header, builder.build())
          jwt.sign(RSASSASigner(edgeConfig.privateKey))
          AccessToken(jwt.serialize())
        }
      }

    def setupDefaults(): UIO[Unit] =
      for
        _ <- jwksService.getPublicKeys.succeedsWith(publicKeys)
        _ <- permissionService.getAllowedEndpointsForRoles.succeedsWith(scenarioEndpointIds)
        _ <- permissionService.getAllowedEndpointsForClient.succeedsWith(scenarioEndpointIds)
        _ <- sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- sessionRepository.claimRefresh.succeedsWith(None)
        _ <- sessionRepository.findByPreviousAccessTokenId.succeedsWith(None)
        _ <- sessionRepository.releaseRefresh.succeedsWith(())
        _ <- revocationService.isRevoked.succeedsWith(false)
        _ <- withClients(oauthClient)
      yield ()

    def withResources(values: Resource*): UIO[Unit] =
      resourceCache.set(values.map(r => r.resourceId -> r).toMap)

    def withPresets(values: AuthorizationPreset*): UIO[Unit] =
      presetCache.set(values.map(p => p.id -> p).toMap)

    def withClients(values: OAuthClient*): UIO[Unit] =
      clientCache.set(values.map(c => c.id -> c).toMap)

    def buildService(
        httpClient: Client,
        security: SecurityService,
        verifier: DpopVerifier = dpopVerifier,
        sessions: session.EdgeSessionRepository = sessionRepository,
        config: EdgeConfig = edgeConfig,
        authResource: AuthResourceRouter = AuthResourceRouter.none,
    ): EdgeService =
      EdgeService.Impl(
        clientService,
        resourceService,
        celEvaluator,
        secureRandom,
        loginRepository,
        ssoClient,
        security,
        httpClient,
        config,
        sessions,
        revocationService,
        jwksService,
        permissionService,
        verifier,
        EnvName.Test("test"),
        rateLimiter,
        authResource,
      )

  /** Real crypto, except that opening an AES-GCM value fails with `failure`: the one way to make
    * the decryption itself break for a reason other than the stored value, since a key built from
    * the 32 configured bytes is always a valid AES key.
    */
  private final class FailingDecrypt(delegate: SecurityService, failure: Throwable) extends SecurityService:
    override def decryptAes256(data: Array[Byte], key: SecretKey): Task[Array[Byte]] = ZIO.fail(failure)
    override def encryptAes256(data: Array[Byte], key: SecretKey): Task[Array[Byte]] = delegate.encryptAes256(data, key)
    override def encryptRsa(data: Array[Byte], key: PublicKey): Task[Array[Byte]] = delegate.encryptRsa(data, key)
    override def decryptRsa(data: Array[Byte], key: PrivateKey): Task[Array[Byte]] = delegate.decryptRsa(data, key)
    override def mac(secret: Secret, key: Array[Byte]): Task[MAC] = delegate.mac(secret, key)
    override def hashPassword(password: Secret, salt: Salt, pepper: Secret.Bytes16): Task[MAC] =
      delegate.hashPassword(password, salt, pepper)
    override def generateRsaKeyPair: UIO[RsaKeyPair] = delegate.generateRsaKeyPair
    override def generateEcKeyPair: UIO[EcKeyPair] = delegate.generateEcKeyPair

  private val unreadableRefreshTokenPlaintext = "rt-secret-do-not-log"

  /** An expired session whose stored refresh token edge can no longer open -- sealed under another
    * `EDGE_TOKEN_ENC_KEY`, altered, truncated or empty -- sends the caller to log in instead of
    * failing the request, never calls the SSO with it, and leaks nothing of the token into the logs.
    * `stored` builds the stored bytes from a real [[SecurityService]] and the key edge is configured with.
    */
  private def unreadableRefreshTokenTest(name: String)(stored: (SecurityService, SecretKey) => Task[Array[Byte]]) =
    test(name) {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        storedBytes <- stored(security, encryptionKey)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(storedBytes)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        logged <- ZTestLogger.logOutput.map(_.map(_.message()))
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        response.header(Header.SetCookie).map(_.value) ==
          Some(EdgeSessionCookie.clear(preset.cookieDomain, preset.cookiePath)),
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
        env.sessionRepository.create.calls.isEmpty,
        !logged.exists(_.contains(unreadableRefreshTokenPlaintext)),
      )
    }

  /** An in-memory [[session.EdgeSessionRepository]] with the real repository's semantics, for the
    * tests where several requests act on one row and a canned answer per call would hide the race.
    */
  private final class FakeSessions(rows: Ref[Map[(SessionId, PresetId), (session.EdgeSessionRecord, Option[Instant])]])
    extends session.EdgeSessionRepository:
    private def live(now: Instant)(row: (session.EdgeSessionRecord, Option[Instant])) = row._1.expiresAt.isAfter(now)

    def seed(record: session.EdgeSessionRecord, lease: Option[Instant] = None): UIO[Unit] =
      rows.update(_.updated((record.publicSessionId, record.presetId), (record, lease)))

    def lease(id: AccessTokenId): UIO[Option[Instant]] =
      rows.get.map(_.values.collectFirst { case (r, lease) if r.accessTokenId == id => lease }.flatten)

    def current(sid: SessionId): UIO[Option[session.EdgeSessionRecord]] =
      rows.get.map(_.collectFirst { case ((`sid`, _), (r, _)) => r })

    override def create(record: session.EdgeSessionRecord): Task[Unit] =
      Clock.instant.flatMap: now =>
        rows.update: all =>
          val key = (record.publicSessionId, record.presetId)
          val previous = all.get(key).map(_._1.accessTokenId).filter(_ != record.accessTokenId)
          all.updated(key, (record.copy(previousAccessTokenId = previous, rotatedAt = previous.map(_ => now)), None))

    override def findByAccessTokenId(id: AccessTokenId): Task[Option[session.EdgeSessionRecord]] =
      Clock.instant.flatMap(now => rows.get.map(_.values.filter(live(now)).collectFirst { case (r, _) if r.accessTokenId == id => r }))

    override def findByPreviousAccessTokenId(id: AccessTokenId, rotatedAfter: Instant): Task[Option[session.EdgeSessionRecord]] =
      Clock.instant.flatMap(now =>
        rows.get.map(_.values.filter(live(now)).collectFirst {
          case (r, _) if r.previousAccessTokenId.contains(id) && r.rotatedAt.exists(_.isAfter(rotatedAfter)) => r
        }),
      )

    override def claimRefresh(id: AccessTokenId, now: Instant, leaseUntil: Instant): Task[Option[session.EdgeSessionRecord]] =
      rows.modify: all =>
        all.collectFirst {
          case (key, (r, lease)) if r.accessTokenId == id && live(now)((r, lease)) && lease.forall(_.isBefore(now)) => key -> r
        } match
          case Some((key, r)) => (Some(r), all.updated(key, (r, Some(leaseUntil))))
          case None => (None, all)

    override def releaseRefresh(id: AccessTokenId): Task[Unit] =
      rows.update(_.map { case (key, (r, lease)) => key -> (r, if r.accessTokenId == id then None else lease) })

    override def delete(id: AccessTokenId): Task[Unit] =
      rows.update(_.filterNot(_._2._1.accessTokenId == id))

    override def findBySessionId(sid: SessionId): Task[List[session.EdgeSessionRecord]] =
      rows.get.map(_.values.map(_._1).filter(_.publicSessionId == sid).toList)

    override def findLive(now: Instant): Task[List[session.EdgeSessionRecord]] =
      rows.get.map(_.values.map(_._1).filter(_.expiresAt.isAfter(now)).toList)

  private object FakeSessions:
    def make: UIO[FakeSessions] =
      Ref.make(Map.empty[(SessionId, PresetId), (session.EdgeSessionRecord, Option[Instant])]).map(FakeSessions(_))

  /** Polls the clock forward until every fiber is done: requests that lost a refresh race sleep
    * between lookups, and under the test clock nothing wakes them otherwise. */
  private def runClockUntilDone(fibers: Fiber[?, ?]*): UIO[Unit] =
    (ZIO.yieldNow *> TestClock.adjust(50.millis) *> ZIO.foreach(fibers)(_.poll).map(_.forall(_.isDefined)))
      .repeatUntil(identity).unit

  private val securityServiceLayer: ULayer[SecurityService] =
    SecureRandom.live >>> SecurityService.live

  /** What central's registration injects to say where an administrator's call came from (`BootstrapService.actorInjects`) reads the
    * address edge finds for the caller. */
  private val actorIpRule = InjectRule(InjectTarget.query, "actorIp", "has(request.clientIp) ? request.clientIp : ''")

  /** What reaches upstream as `actorIp` for a call shaped by `request`, on an edge configured by `configure`. */
  private def upstreamActorIp(request: Request => Request, configure: EdgeConfig => EdgeConfig) =
    val env = new Env
    for
      _ <- env.setupDefaults()
      capture <- captureUpstream()
      client <- ZIO.service[Client]
      security <- ZIO.service[SecurityService]
      _ <- env.withResources(usersResource(usersEndpoint(inject = Vector(actorIpRule))))
      token <- env.signToken()
      service = env.buildService(client, security, config = configure(env.edgeConfig))
      response <- service.proxy(
        ResourceId("users-api"),
        Path.decode("/users"),
        request(Request.get(URL.empty / "users").addCookie(sessionCookie(token))),
      )
      upstream <- capture.get
    yield (response.status, upstream.map(_.url.queryParams.getAll("actorIp")))

  private def peer(address: String)(request: Request) = request.copy(remoteAddress = Some(InetAddress.getByName(address)))

  /** The `X-Forwarded-For` and `X-Real-IP` values a resource is sent for a call shaped by `request`, on an edge configured by `configure`. */
  private def upstreamAddressFields(request: Request => Request, configure: EdgeConfig => EdgeConfig) =
    val env = new Env
    for
      _ <- env.setupDefaults()
      capture <- captureUpstream()
      client <- ZIO.service[Client]
      security <- ZIO.service[SecurityService]
      _ <- env.withResources(usersResource(usersEndpoint()))
      token <- env.signToken()
      service = env.buildService(client, security, config = configure(env.edgeConfig))
      _ <- service.proxy(
        ResourceId("users-api"),
        Path.decode("/users"),
        request(Request.get(URL.empty / "users").addCookie(sessionCookie(token))),
      )
      upstream <- capture.get
      sent = upstream.map(_.headers).getOrElse(Headers.empty)
      valuesOf = (name: String) => sent.iterator.filter(_.headerName.equalsIgnoreCase(name)).map(_.renderedValue).toList
    yield (valuesOf("X-Forwarded-For"), valuesOf("X-Real-IP"))

  /** A router that answers for the cells and records what it was asked. */
  private final class RecordingRouter(asked: Ref[List[(String, Path, Request)]], answer: Option[Response]) extends AuthResourceRouter:
    def calls: UIO[List[(String, Path, Request)]] = asked.get
    override def send(accessToken: String, restPath: Path, upstream: Request, caller: Request): Task[Option[Response]] =
      asked.update(_ :+ (accessToken, restPath, upstream)).as(answer)

  private def proxiedThrough(resource: ResourceId, answer: Option[Response]) =
    val env = new Env
    for
      _ <- env.setupDefaults()
      capture <- captureUpstream()
      client <- ZIO.service[Client]
      security <- ZIO.service[SecurityService]
      _ <- env.withResources(usersResourceNamed(resource, usersEndpoint()))
      token <- env.signToken()
      asked <- Ref.make(List.empty[(String, Path, Request)])
      router = RecordingRouter(asked, answer)
      service = env.buildService(client, security, authResource = router)
      response <- service.proxy(resource, Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token)))
      text <- response.body.asString
      calls <- router.calls
      upstream <- capture.get
    yield (response.status, text, calls, upstream, token)

  private def authResourceSuite =
    suite("the resource that is auth itself (the account page)")(
      test(
        "with cells it is answered by the person's cell: the session's token and the built request go to the router, and not to the resource's address",
      ) {
        for (status, text, calls, upstream, token) <- proxiedThrough(AuthResourceRouter.Resource, Some(Response.text("from the cell")))
        yield assertTrue(
          status == Status.Ok,
          text == "from the cell",
          calls.map(call => (call._1, call._2.encode)) == List((token, "/users")),
          calls.forall(_._3.header(Header.Authorization).isDefined),
          upstream.isEmpty,
        )
      },
      test("without cells (the router has no answer) it goes to the resource's address as before") {
        for (status, text, calls, upstream, _) <- proxiedThrough(AuthResourceRouter.Resource, None)
        yield assertTrue(status == Status.Ok, text == "ok", calls.size == 1, upstream.isDefined)
      },
      test("any other resource is never sent to a cell") {
        for (status, _, calls, upstream, _) <- proxiedThrough(ResourceId("users-api"), Some(Response.text("from the cell")))
        yield assertTrue(status == Status.Ok, calls.isEmpty, upstream.isDefined)
      },
    )

  private def clientAddressSuite =
    suite("the caller's address as a rule reads it (request.clientIp)")(
      test("under client-ip = socket it is the peer of the connection, and an actorIp the caller sent is replaced") {
        for
          (status, ips) <- upstreamActorIp(
            request => peer("203.0.113.7")(request.updateURL(_.addQueryParam("actorIp", "198.51.100.66"))),
            identity,
          )
        yield assertTrue(status == Status.Ok, ips.contains(Chunk("203.0.113.7")))
      },
      test("under client-ip = socket the forwarding header is not read, whatever a caller writes in it") {
        for
          (_, ips) <- upstreamActorIp(request => peer("203.0.113.7")(request.addHeader("X-Real-IP", "198.51.100.66")), identity)
        yield assertTrue(ips.contains(Chunk("203.0.113.7")))
      },
      test("under client-ip = forwarded it is the configured header, as the address it is, and not the peer") {
        for
          (_, ips) <- upstreamActorIp(
            request => peer("10.0.0.1")(request.addHeader("X-Forwarded-For-Edge", "2001:db8:1:2::1")),
            _.copy(clientIp = ClientIpSource.Forwarded, clientIpHeader = "X-Forwarded-For-Edge"),
          )
        yield assertTrue(ips.contains(Chunk("2001:db8:1:2::1")))
      },
      test("under client-ip = forwarded a missing or malformed header sends nothing: the peer is the proxy's, not the caller's") {
        val forwarded = (config: EdgeConfig) => config.copy(clientIp = ClientIpSource.Forwarded)
        for
          (_, missing) <- upstreamActorIp(request => peer("10.0.0.1")(request.updateURL(_.addQueryParam("actorIp", "198.51.100.66"))), forwarded)
          (_, malformed) <- upstreamActorIp(request => peer("10.0.0.1")(request.addHeader("X-Real-IP", "unknown")), forwarded)
        yield assertTrue(missing.contains(Chunk.empty), malformed.contains(Chunk.empty))
      },
      test("on the mutual-TLS listener, where the caller is a certificate, nothing is sent, and what the caller wrote is removed") {
        val certificate = TestCertificates.generate(subject = "CN=bank-a,O=Bank,C=KZ").certificate
        for
          (_, ips) <- upstreamActorIp(
            request => peer("10.0.0.1")(request.updateURL(_.addQueryParam("actorIp", "198.51.100.66")).copy(remoteCertificate = Some(certificate))),
            identity,
          )
        yield assertTrue(ips.contains(Chunk.empty))
      },
      test("a connection with no address sends nothing") {
        for (_, ips) <- upstreamActorIp(identity, identity)
        yield assertTrue(ips.contains(Chunk.empty))
      },
    )

  def spec = suite("EdgeService.proxy")(
    proxySuite,
    userInfoSessionSuite,
    rateLimitSuite,
    partnerSuite,
    consoleSessionSuite,
    revokeSessionsSuite,
  ).provideLayer(TestClient.layer ++ securityServiceLayer) @@ TestAspect.silentLogging

  private val usersEndpointId = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000401"))
  private val userByIdEndpointId = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000402"))
  private val createUserEndpointId = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000403"))
  private val currentUserEndpointId = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000404"))
  private val tenantOrderEndpointId = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000405"))

  /** Endpoints granted by `setupDefaults` so proxy-behaviour scenarios are not gated by deny-by-default authorization. */
  private val scenarioEndpointIds: Set[ResourceEndpointId] =
    Set(usersEndpointId, userByIdEndpointId, createUserEndpointId, currentUserEndpointId, tenantOrderEndpointId)

  private def usersEndpoint(
      allow: Option[String] = None,
      inject: Vector[InjectRule] = Vector.empty,
      fetchUserInfo: Boolean = false,
      stepUpCondition: Option[String] = None,
      stepUpAcr: Option[String] = None,
      maxAge: Option[Int] = None,
  ) =
    ResourceEndpoint(
      id = usersEndpointId,
      method = "GET",
      path = "/users",
      fetchUserInfo = fetchUserInfo,
      allow = allow,
      inject = inject,
      stepUpCondition = stepUpCondition,
      stepUpAcr = stepUpAcr,
      maxAge = maxAge,
      rateLimit = None,
    )

  private def userByIdEndpoint(allow: Option[String] = None, inject: Vector[InjectRule] = Vector.empty) =
    ResourceEndpoint(
      id = userByIdEndpointId,
      method = "GET",
      path = "/users/{id}",
      fetchUserInfo = false,
      allow = allow,
      inject = inject,
      stepUpCondition = None,
      stepUpAcr = None,
      maxAge = None,
      rateLimit = None,
    )

  private def currentUserEndpoint(inject: Vector[InjectRule] = Vector.empty) =
    ResourceEndpoint(
      id = currentUserEndpointId,
      method = "GET",
      path = "/users/me",
      fetchUserInfo = false,
      allow = None,
      inject = inject,
      stepUpCondition = None,
      stepUpAcr = None,
      maxAge = None,
      rateLimit = None,
    )

  private def tenantOrderEndpoint(allow: Option[String] = None, inject: Vector[InjectRule] = Vector.empty) =
    ResourceEndpoint(
      id = tenantOrderEndpointId,
      method = "GET",
      path = "/tenants/{tenantId}/orders/{orderId}",
      fetchUserInfo = false,
      allow = allow,
      inject = inject,
      stepUpCondition = None,
      stepUpAcr = None,
      maxAge = None,
      rateLimit = None,
    )

  private def createUserEndpoint(
      allow: Option[String] = None,
      inject: Vector[InjectRule] = Vector.empty,
      stepUpCondition: Option[String] = None,
      stepUpAcr: Option[String] = None,
  ) =
    ResourceEndpoint(
      id = createUserEndpointId,
      method = "POST",
      path = "/users",
      fetchUserInfo = false,
      allow = allow,
      inject = inject,
      stepUpCondition = stepUpCondition,
      stepUpAcr = stepUpAcr,
      maxAge = None,
      rateLimit = None,
    )

  private def usersResource(endpoints: ResourceEndpoint*): Resource = usersResourceNamed(ResourceId("users-api"), endpoints*)

  private def usersResourceNamed(id: ResourceId, endpoints: ResourceEndpoint*) =
    Resource(resourceId = id, resource = backendUrl, endpoints = endpoints.toVector, secret = None, audienceRateLimits = Nil)

  private def centralEndpoint() =
    ResourceEndpoint(
      id = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000501")),
      method = "GET",
      path = "/tenants",
      fetchUserInfo = false,
      allow = None,
      inject = Vector.empty,
      stepUpCondition = None,
      stepUpAcr = None,
      maxAge = None,
      rateLimit = None,
    )

  private val centralResourceSecret = Secret(Array.fill(48)(2.toByte))

  /** The central-facing resource is internal: it always carries a secret, so edge
    * authenticates to it with `Basic(resourceId, secret)` instead of forwarding
    * the caller's own token (see [[EdgeService.Impl.resolveAuthHeader]]).
    */
  private def centralResource(endpoints: ResourceEndpoint*) =
    Resource(
      resourceId = ResourceId("central"),
      resource = centralUrl,
      endpoints = endpoints.toVector,
      secret = Some(centralResourceSecret),
      audienceRateLimits = Nil,
    )

  private val accountResourceSecret = Secret(Array.fill(48)(4.toByte))

  private def accountEndpoint() =
    ResourceEndpoint(
      id = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000601")),
      method = "GET",
      path = "/settings/passkeys",
      fetchUserInfo = false,
      allow = None,
      inject = Vector(InjectRule(InjectTarget.query, "userId", "token.sub")),
      stepUpCondition = None,
      stepUpAcr = None,
      maxAge = None,
      rateLimit = None,
    )

  /** The "auth" alias proxies Account Settings to auth's additional listener. Like "central" it is
    * internal: edge authenticates with `Basic(resourceId, secret)` rather than forwarding the caller's token.
    */
  private def accountResource(endpoints: ResourceEndpoint*) =
    Resource(
      resourceId = ResourceId("auth"),
      resource = backendUrl,
      endpoints = endpoints.toVector,
      secret = Some(accountResourceSecret),
      audienceRateLimits = Nil,
    )

  private def captureUpstream(
      status: Status = Status.Ok,
      body: String = "ok",
      headers: List[(String, String)] = Nil,
  ): ZIO[TestClient, Nothing, Ref[Option[Request]]] =
    for
      capture <- Ref.make(Option.empty[Request])
      _ <- TestClient.addRoute(Method.ANY / trailing -> handler { (req: Request) =>
        capture.set(Some(req)).as(
          Response(status = status, headers = Headers(headers.map((name, value) => Header.Custom(name, value))), body = Body.fromString(body)),
        )
      })
    yield capture

  private def sessionCookie(value: String): Cookie.Request =
    Cookie.Request(EdgeSessionCookie.name, s"${presetId}:$value")

  private val dpopKeyPair =
    val generator = KeyPairGenerator.getInstance("EC").nn
    generator.initialize(Curve.P_256.toECParameterSpec)
    generator.generateKeyPair().nn
  private val dpopJwk =
    ECKey.Builder(Curve.P_256, dpopKeyPair.getPublic.asInstanceOf[ECPublicKey]).build()
  private val dpopJkt = dpopJwk.computeThumbprint().toString
  private val dpopNonceSalt = Secret.Bytes32(Array.fill(32)(7.toByte))

  /** The proof a DPoP client sends alongside its token, over this edge's public origin
    * and the path the client called, and naming the token via `ath`. A nonce is always
    * attached -- this edge always requires one -- unless a test overrides it with `None`
    * to exercise that rejection specifically.
    */
  private def dpopProof(
      accessToken: String,
      path: String,
      method: Method = Method.GET,
      jti: String = "proof-1",
      htu: Option[String] = None,
      nonce: Task[Option[String]] = Clock.instant.map(now => Some(DpopNonce.issue(dpopNonceSalt, now))),
  ): Task[String] =
    Clock.instant.zip(nonce).flatMap: (now, resolvedNonce) =>
      ZIO.attemptBlocking:
        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
          .`type`(versola.util.Dpop.JwtType)
          .jwk(dpopJwk)
          .build()
        val ath = versola.util.Base64.urlEncode(
          java.security.MessageDigest.getInstance("SHA-256").nn
            .digest(accessToken.getBytes("US-ASCII")).nn,
        )
        val claims = JWTClaimsSet.Builder()
          .claim("htm", method.name)
          .claim("htu", htu.getOrElse(s"${edgePublicUrl.encode}$path"))
          .claim("ath", ath)
          .jwtID(jti)
          .issueTime(Date.from(now))
        resolvedNonce.foreach(claims.claim("nonce", _))
        val jwt = SignedJWT(header, claims.build())
        jwt.sign(ECDSASigner(dpopKeyPair.getPrivate.asInstanceOf[ECPrivateKey]))
        jwt.serialize()

  private def dpopRequest(path: String, token: AccessToken, proof: String): Request =
    Request.get(URL.decode(path).toOption.get)
      .addHeader(Header.Custom("Authorization", s"DPoP $token"))
      .addHeader(Header.Custom("DPoP", proof))

  /** A session row with a refresh token to present, as a login leaves it. */
  private def sessionRow(env: Env, security: SecurityService, jti: String) =
    for
      encrypted <- security.encryptAes256("rt-secret".getBytes("UTF-8"), SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES"))
      now <- Clock.instant
    yield session.EdgeSessionRecord(
      publicSessionId = SessionId("sso-session-1"),
      presetId = presetId,
      accessTokenId = AccessTokenId(jti),
      encryptedRefreshToken = Some(Secret(encrypted)),
      expiresAt = now.plusSeconds(3600),
      previousAccessTokenId = None,
      encryptedAccessToken = None,
      rotatedAt = None,
    )

  private def refreshed(accessToken: AccessToken) =
    TokenResponse(
      accessToken = accessToken,
      tokenType = "Bearer",
      expiresIn = 600L,
      refreshToken = Some(RefreshToken("rt-secret")),
      refreshTokenExpiresIn = Some(7200L),
      scope = None,
      idToken = None,
    )

  private def isReauthenticate(response: Response) =
    response.status == Status.Unauthorized &&
      response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}") &&
      response.header(Header.SetCookie).map(_.value).contains(EdgeSessionCookie.clear(preset.cookieDomain, preset.cookiePath))

  private def rotatedTo(response: Response, accessToken: AccessToken) =
    response.header(Header.SetCookie).map(_.value).exists(c => c.name == EdgeSessionCookie.name && c.content == s"${presetId}:${accessToken}")

  /** What a session of the `EDGE_SESSION` cookie does when its token has to be shown to auth (`/userinfo`) and cannot pass, or
    * does not: edge refreshes it, since it holds the refresh token, where a caller's own token is left alone (RFC 8705 §6.3). */
  private val userInfoSessionSuite = suite("a cookie session asked about at auth")(
    test("a token bound to another certificate than the one this edge presents is refreshed first, and the call goes on with the new one") {
      val env = new Env
      val endpoint = usersEndpoint(inject = Vector(InjectRule(InjectTarget.header, "x-user-email", "user.email")), fetchUserInfo = true)
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        // issued over another edge's certificate, or over this edge's before it was renewed: still valid, and of no use here
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        newToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, cnfX5t = Some(ownCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
        _ <- env.sessionRepository.create.succeedsWith(())
        _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj("email" -> Json.Str("john@example.com")))
        service = env.buildService(client, security)
        response <-
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
        upstream <- capture.get
      yield assertTrue(
        ownCertificateThumbprint != otherCertificateThumbprint,
        response.status == Status.Ok,
        // one refresh, through the lease of the row the cookie's token names, as this client
        env.sessionRepository.claimRefresh.calls.map(_._1) == List(AccessTokenId("old-jti")),
        env.ssoClient.exchangeRefreshToken.calls == List((RefreshToken("rt-secret"), certificateClient.id, certificateClient.credential)),
        // auth is asked once, with the token that can pass, never with the stale one
        env.ssoClient.userInfo.calls ==
          List((newToken, SSOClient.TokenBinding.Certificate(certificateClient.id, certificateClient.credential))),
        // the rest of the request and the browser get the new token
        upstream.exists(_.header(Header.Authorization).contains(Header.Authorization.Bearer(newToken))),
        upstream.exists(_.rawHeader("x-user-email").contains("john@example.com")),
        rotatedTo(response, newToken),
      )
    },
    test("a token bound to another certificate is left alone where the endpoint asks auth nothing") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        staleToken <- env.signToken(clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        service = env.buildService(client, security)
        response <-
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.isDefined,
        env.sessionRepository.claimRefresh.calls.isEmpty,
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
        response.header(Header.SetCookie).isEmpty,
      )
    },
    test("a refresh for the binding that auth refuses ends the session, and auth is never asked about the stale token") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        // what auth answers a client it holds to the certificate of the grant (every client not registered by a group name)
        _ <- env.ssoClient.exchangeRefreshToken.failsWith(SSOClient.InvalidGrant)
        service = env.buildService(client, security)
        response <-
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
        upstream <- capture.get
      yield assertTrue(
        isReauthenticate(response),
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        env.ssoClient.userInfo.calls.isEmpty,
        // the lease is handed back, as after any refresh that did not rotate the row
        env.sessionRepository.releaseRefresh.calls == List(AccessTokenId("old-jti")),
        upstream.isEmpty,
      )
    },
    test("a token refreshed for its binding that auth refuses all the same is not refreshed again: one refresh, one call, 401") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        newToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, cnfX5t = Some(ownCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
        _ <- env.sessionRepository.create.succeedsWith(())
        _ <- env.ssoClient.userInfo.failsWith(SSOClient.UserInfoUnauthorized)
        service = env.buildService(client, security)
        response <-
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Unauthorized,
        // a request refreshes once at most: the 401 of the token it just obtained stands
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        env.ssoClient.userInfo.calls.map(_._1) == List(newToken),
        upstream.isEmpty,
        rotatedTo(response, newToken),
      )
    },
    test("a session with no refresh token whose token is bound to another certificate is sent to log in") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record.copy(encryptedRefreshToken = None)))
        service = env.buildService(client, security)
        response <-
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
      yield assertTrue(
        isReauthenticate(response),
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
        env.ssoClient.userInfo.calls.isEmpty,
      )
    },
    test("the token a refresh for the binding produced is held to the checks the first one passed: revoked, it is refused") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        newToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, cnfX5t = Some(ownCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
        _ <- env.sessionRepository.create.succeedsWith(())
        _ <- env.revocationService.isRevoked.returnsZIO((keys, _) => ZIO.succeed(keys.contains(RevocationKey.Jti(AccessTokenId("new-jti")))))
        service = env.buildService(client, security)
        response <-
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Unauthorized,
        env.ssoClient.userInfo.calls.isEmpty,
        upstream.isEmpty,
        // a revoked token is not handed to the browser: the cookie it holds is the one that leads to the login
        response.header(Header.SetCookie).isEmpty,
      )
    },
    test("two concurrent requests whose token is bound to another certificate refresh once and share the new token") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        sessions <- FakeSessions.make
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        newToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, cnfX5t = Some(ownCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- sessions.seed(record)
        gate <- Promise.make[Nothing, Unit]
        // The refresh is held open until both requests are in, so the second one meets the lease.
        _ <- env.ssoClient.exchangeRefreshToken.returnsZIO((_, _, _) => gate.await.as(refreshed(newToken)))
        _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj())
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken))
        first <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).fork
        second <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).fork
        _ <- ZIO.yieldNow.repeatUntilZIO(_ => sessions.lease(AccessTokenId("old-jti")).map(_.isDefined))
        _ <- ZIO.yieldNow.repeat(Schedule.recurs(200))
        _ <- gate.succeed(())
        _ <- runClockUntilDone(first, second)
        responses <- ZIO.foreach(List(first, second))(_.join)
      yield assertTrue(
        responses.forall(_.status == Status.Ok),
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        responses.forall(rotatedTo(_, newToken)),
        env.ssoClient.userInfo.calls.map(_._1).distinct == List(newToken),
      )
    },
    test("a /userinfo 401 is answered by one refresh and one more call, which goes on with the new token") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(preset)
        token <- env.signToken(jti = "old-jti")
        newToken <- env.signToken(jti = "new-jti")
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
        _ <- env.sessionRepository.create.succeedsWith(())
        // auth refuses the token the cookie carried (a renewal between the comparison and the call, say) and takes the new one
        _ <- env.ssoClient.userInfo.returnsZIO((asked, _) =>
          if asked == token then ZIO.fail(SSOClient.UserInfoUnauthorized) else ZIO.succeed(Json.Obj()),
        )
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token)))
        upstream <- capture.get
        error <- logContext.get.map(_.get(Observability.error))
      yield assertTrue(
        response.status == Status.Ok,
        env.ssoClient.userInfo.calls.map(_._1) == List(token, newToken),
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        upstream.exists(_.header(Header.Authorization).contains(Header.Authorization.Bearer(newToken))),
        rotatedTo(response, newToken),
        // a refusal that did not stand is not the request's outcome
        error.isEmpty,
      )
    },
    test("a second /userinfo 401 stands: one refresh, two calls, 401") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(preset)
        token <- env.signToken(jti = "old-jti")
        newToken <- env.signToken(jti = "new-jti")
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
        _ <- env.sessionRepository.create.succeedsWith(())
        _ <- env.ssoClient.userInfo.failsWith(SSOClient.UserInfoUnauthorized)
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token)))
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Unauthorized,
        env.ssoClient.userInfo.calls.map(_._1) == List(token, newToken),
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        upstream.isEmpty,
        // the row names the new token now, so the browser gets its cookie with the refusal
        rotatedTo(response, newToken),
      )
    },
    test("a refresh after a /userinfo 401 that auth refuses ends the session as an expired token's does") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(preset)
        token <- env.signToken(jti = "old-jti")
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.failsWith(SSOClient.InvalidGrant)
        _ <- env.ssoClient.userInfo.failsWith(SSOClient.UserInfoUnauthorized)
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token)))
        upstream <- capture.get
      yield assertTrue(
        isReauthenticate(response),
        env.ssoClient.userInfo.calls.size == 1,
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        env.sessionRepository.releaseRefresh.calls == List(AccessTokenId("old-jti")),
        upstream.isEmpty,
      )
    },
    // A refresh moves the session's row to the new token. A response without its cookie leaves the browser with one the
    // row no longer names: its next refresh, once the rotation window has passed, is sent to sign in.
    suite("a request that refreshed the session hands the browser the rotated cookie whatever it ends in")(
      test("a 403 from an access rule, after a refresh for the binding") {
        val env = new Env
        val endpoint = usersEndpoint(allow = Some("user.email == 'someone-else@example.com'"), fetchUserInfo = true)
        for
          _ <- env.setupDefaults()
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(endpoint))
          _ <- env.withPresets(certificatePreset)
          _ <- env.withClients(certificateClient)
          staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
          newToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, cnfX5t = Some(ownCertificateThumbprint))
          record <- sessionRow(env = env, security = security, jti = "old-jti")
          _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
          _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj("email" -> Json.Str("john@example.com")))
          service = env.buildService(client, security)
          response <-
            service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
          upstream <- capture.get
        yield assertTrue(response.status == Status.Forbidden, upstream.isEmpty, rotatedTo(response, newToken))
      },
      test("a step-up challenge, after a refresh for the binding") {
        val env = new Env
        val endpoint = usersEndpoint(fetchUserInfo = true, stepUpCondition = Some("true"), stepUpAcr = Some("urn:versola:acr:passkey"))
        for
          _ <- env.setupDefaults()
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(endpoint))
          _ <- env.withPresets(certificatePreset)
          _ <- env.withClients(certificateClient)
          staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
          newToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, cnfX5t = Some(ownCertificateThumbprint))
          record <- sessionRow(env = env, security = security, jti = "old-jti")
          _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
          _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj())
          service = env.buildService(client, security)
          response <-
            service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
          upstream <- capture.get
        yield assertTrue(
          response.status == Status.Unauthorized,
          response.rawHeader("WWW-Authenticate").exists(_.contains("insufficient_user_authentication")),
          response.header(Header.Location).isDefined,
          upstream.isEmpty,
          rotatedTo(response, newToken),
        )
      },
      test("a 403 from an access rule, after the refresh of an expired token") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(usersEndpoint(allow = Some("token.role == 'nobody'"))))
          _ <- env.withPresets(preset)
          expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
          _ <- TestClock.adjust(2.seconds)
          newToken <- env.signToken(jti = "new-jti")
          record <- sessionRow(env = env, security = security, jti = "old-jti")
          _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
          _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
          _ <- env.sessionRepository.create.succeedsWith(())
          service = env.buildService(client, security)
          response <-
            service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken)))
          upstream <- capture.get
        yield assertTrue(response.status == Status.Forbidden, upstream.isEmpty, rotatedTo(response, newToken))
      },
      test("a /userinfo 401 after the refresh of an expired token, which is not refreshed a second time") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
          _ <- env.withPresets(preset)
          expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
          _ <- TestClock.adjust(2.seconds)
          newToken <- env.signToken(jti = "new-jti")
          record <- sessionRow(env = env, security = security, jti = "old-jti")
          _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
          _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.ssoClient.userInfo.failsWith(SSOClient.UserInfoUnauthorized)
          service = env.buildService(client, security)
          response <-
            service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken)))
          upstream <- capture.get
        yield assertTrue(
          response.status == Status.Unauthorized,
          env.ssoClient.exchangeRefreshToken.calls.size == 1,
          env.ssoClient.userInfo.calls.map(_._1) == List(newToken),
          upstream.isEmpty,
          rotatedTo(response, newToken),
        )
      },
      test("a failure of the call to the resource: answered as the server answers it, with the cookie") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(usersEndpoint()))
          _ <- env.withPresets(preset)
          expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
          _ <- TestClock.adjust(2.seconds)
          newToken <- env.signToken(jti = "new-jti")
          record <- sessionRow(env = env, security = security, jti = "old-jti")
          _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
          _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
          _ <- env.sessionRepository.create.succeedsWith(())
          unreachable = client.mapZIO[Any, Throwable, Response](_ => ZIO.fail(RuntimeException("the resource is unreachable")))
          service = env.buildService(unreachable, security)
          response <-
            service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken)))
          cause <- Observability.cause.get
        yield assertTrue(
          response.status == Status.InternalServerError,
          rotatedTo(response, newToken),
          // recorded for the request's log line as the server records a failure it answers
          cause.exists(_.failureOption.exists { case error: Throwable => error.getMessage == "the resource is unreachable"; case _ => false }),
        )
      },
      test("a failure of a request that refreshed nothing is still the server's to answer") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(usersEndpoint()))
          token <- env.signToken()
          unreachable = client.mapZIO[Any, Throwable, Response](_ => ZIO.fail(RuntimeException("the resource is unreachable")))
          service = env.buildService(unreachable, security)
          result <-
            service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token))).either
        yield assertTrue(result.left.toOption.exists(_.getMessage == "the resource is unreachable"))
      },
      test("no cookie is handed to a caller that refreshed nothing: a cookie session's 403, and a header token's") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          _ <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(usersEndpoint(allow = Some("token.role == 'nobody'"))))
          _ <- env.withPresets(preset)
          token <- env.signToken()
          // a row exists that a refresh could take, were one attempted
          record <- sessionRow(env = env, security = security, jti = "any-jti")
          _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
          service = env.buildService(client, security)
          cookie <- service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token)))
          header <- service.proxy(
            ResourceId("users-api"),
            Path.decode("/users"),
            Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token)),
          )
        yield assertTrue(
          cookie.status == Status.Forbidden,
          header.status == Status.Forbidden,
          cookie.header(Header.SetCookie).isEmpty,
          header.header(Header.SetCookie).isEmpty,
          env.sessionRepository.claimRefresh.calls.isEmpty,
        )
      },
    ),
    // Two requests of one session on two edges of a group, with a token bound to neither's certificate: the other edge
    // refreshed first and this request is handed its rotation. Refreshing again here would rotate the row twice in one
    // burst and race two different cookies to the browser (see `EdgeService.userInfoFor`), so the request is answered.
    test("a rotation adopted from another edge, bound to that edge's certificate, is answered 401 without asking auth or refreshing again") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        thirdThumbprint = TokenBinding.thumbprint(TestCertificates.generate().certificate)
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(thirdThumbprint))
        // what the other edge's refresh produced: bound to its certificate, not to this edge's
        othersToken <- env.signToken(jti = "others-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        row <- sessionRow(env = env, security = security, jti = "others-jti")
        sealedToken <- security.encryptAes256(othersToken.getBytes("UTF-8"), SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES"))
        now <- Clock.instant
        // the lease is the other edge's, and its rotation is there to adopt
        _ <- env.sessionRepository.claimRefresh.succeedsWith(None)
        _ <- env.sessionRepository.findByPreviousAccessTokenId.succeedsWith(
          Some(row.copy(
            previousAccessTokenId = Some(AccessTokenId("old-jti")),
            encryptedAccessToken = Some(Secret(sealedToken)),
            rotatedAt = Some(now),
          )),
        )
        service = env.buildService(client, security)
        response <-
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(staleToken)))
        upstream <- capture.get
        error <- logContext.get.map(_.get(Observability.error))
      yield assertTrue(
        response.status == Status.Unauthorized,
        // not the end of the session: no login to go to, and the cookie the row names, for the next request to re-bind here
        response.header(Header.Location).isEmpty,
        rotatedTo(response, othersToken),
        error.map(_.code).contains("session_bound_to_other_edge"),
        env.ssoClient.userInfo.calls.isEmpty,
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
        env.sessionRepository.claimRefresh.calls.map(_._1) == List(AccessTokenId("old-jti")),
        upstream.isEmpty,
      )
    },
    test("a token from an Authorization header is never refreshed: a /userinfo 401 is a 401, Bearer or DPoP") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.withPresets(preset)
        _ <- env.ssoClient.userInfo.failsWith(SSOClient.UserInfoUnauthorized)
        // a row exists that a refresh could take, were one attempted
        record <- sessionRow(env = env, security = security, jti = "header-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        bearerToken <- env.signToken(jti = "header-jti")
        dpopToken <- env.signToken(jti = "header-jti", cnfJkt = Some(dpopJkt))
        proof <- dpopProof(dpopToken, "/users")
        service = env.buildService(client, security)
        bearer <- service.proxy(
          ResourceId("users-api"),
          Path.decode("/users"),
          Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(bearerToken)),
        )
        dpop <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", dpopToken, proof))
        upstream <- capture.get
      yield assertTrue(
        bearer.status == Status.Unauthorized,
        dpop.status == Status.Unauthorized,
        bearer.header(Header.Location).isEmpty,
        bearer.header(Header.SetCookie).isEmpty,
        env.ssoClient.userInfo.calls.size == 2,
        env.sessionRepository.claimRefresh.calls.isEmpty,
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
        upstream.isEmpty,
      )
    },
  )

  private val proxySuite = suite("scenarios")(
    test("returns 401 when EDGE_SESSION cookie is missing") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users"))
      yield assertTrue(response.status == Status.Unauthorized)
    },
    test("returns 401 for a signed, unexpired token whose jti has been revoked") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- env.revocationService.isRevoked.succeedsWith(true)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(jti = "revoked-jti", sid = "sso-session-1")
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        // Both the token and its session are offered, so a session-wide logout is caught
        // by the same lookup as a single revoked token.
        env.revocationService.isRevoked.calls.map(_._1) ==
          List(List(
            RevocationKey.Jti(AccessTokenId("revoked-jti")),
            RevocationKey.Sid(SessionId("sso-session-1")),
            RevocationKey.Sub("user-1"),
          )),
      )
    },
    test("rejects a bearer token of a logged-out session even with no edge_sessions row") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        // The bearer path never consults edge_sessions, so only the `sid` entry can stop it.
        _ <- env.revocationService.isRevoked.returnsZIO((keys, _) => ZIO.succeed(keys.contains(RevocationKey.Sid(SessionId("sso-session-1")))))
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(sid = "sso-session-1")
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        env.sessionRepository.findByAccessTokenId.calls.isEmpty,
      )
    },
    test("returns 401 for a token of a user an administrator has revoked") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        // Neither the token nor its session is named by the revocation — only the user is,
        // which is the whole point of an administrator ending their access.
        _ <- env.revocationService.isRevoked.returnsZIO((keys, _) => ZIO.succeed(keys.contains(RevocationKey.Sub("user-1"))))
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(jti = "untouched-jti", sid = "sso-session-2")
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Unauthorized)
    },
    test("checks a token against the revocation list by its own issue time, not by now") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        // A user-wide entry only covers tokens that predate it, so which token is spared
        // turns entirely on the `iat` the check is given. Passing `now` instead would make
        // every entry cover every token, locking a user out until it expired.
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- TestClock.adjust(600.seconds)
        issued <- Clock.instant
        token <- env.signToken(jti = "fresh-jti", sid = "sso-session-3")
        _ <- TestClock.adjust(60.seconds)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Ok,
        env.revocationService.isRevoked.calls.map(_._1) ==
          List(List(
            RevocationKey.Jti(AccessTokenId("fresh-jti")),
            RevocationKey.Sid(SessionId("sso-session-3")),
            RevocationKey.Sub("user-1"),
          )),
        env.revocationService.isRevoked.calls.map(_._2) == List(issued),
      )
    },
    test("returns 404 when resource alias is unknown") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken()
        request = Request.get(URL.empty / "ghost").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("ghost"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.NotFound)
    },
    test("returns 404 when endpoint method/path is unknown") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.post(URL.empty / "users", Body.empty).addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.NotFound)
    },
    test("returns 403 when allow expression evaluates to false") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(allow = Some("token.role == 'guest'"))))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("returns 403 when an allow expression reads a claim the token doesn't carry") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(allow = Some("token.subscription == 'premium'"))))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Forbidden, upstream.isEmpty)
    },
    test("returns 500 when an allow expression cannot be evaluated at all") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(allow = Some("1 / 0 == 0"))))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.InternalServerError, upstream.isEmpty)
    },
    test("returns 403 when public resource URI is absent from token audience") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(audience = List("https://another.example"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("rejects the legacy Edge resource audience format") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(audience = List(s"${env.edgeConfig.versolaUrl.encode}/resources/users-api"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("allows a public resource when its audience is mixed with Edge") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(audience =
          List(
            backendUrl.encode,
            "resource://edge",
          ),
        )
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("forwards bearer token to a public resource when client is absent from the secret cache") {
      val env = new Env
      val endpoint = usersEndpoint(
        allow = Some("token.role == 'admin'"),
        inject = Vector(InjectRule(InjectTarget.header, "x-user", "token.sub")),
      )
      for
        _ <- env.setupDefaults()
        _ <- env.withClients()
        capture <- captureUpstream(body = "users-payload")
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addHeader(Header.Custom("x-user", "attacker-controlled"))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        body <- response.body.asString
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        body == "users-payload",
        upstream.exists(_.header(Header.Authorization).contains(Header.Authorization.Bearer(token))),
        upstream.exists(_.headers.get("x-user").contains("user-1")),
        upstream.exists(_.headers.get(Header.Cookie.name).isEmpty),
      )
    },
    test("records the time edge spent before handing a request to the resource") {
      val env = new Env
      val resource = ResourceId("users-api-overhead-recorded")
      for
        _ <- env.setupDefaults()
        _ <- env.withClients()
        _ <- captureUpstream(body = "users-payload")
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResourceNamed(resource, usersEndpoint(allow = None)))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        before <- overheadCount(resource)
        response <- env.buildService(client, security).proxy(resource, Path.decode("/users"), request)
        after <- overheadCount(resource)
      yield assertTrue(response.status == Status.Ok, after - before == 1L)
    },
    test("labels the overhead of a request that asked auth for /userinfo, so the budget skips auth's latency") {
      val env = new Env
      val resource = ResourceId("users-api-overhead-userinfo")
      for
        _ <- env.setupDefaults()
        _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj())
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResourceNamed(resource, usersEndpoint(fetchUserInfo = true)))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        withUserInfo <- overheadCount(resource, ProxyMetrics.AuthCall.UserInfo)
        withoutAuth <- overheadCount(resource)
        response <- env.buildService(client, security).proxy(resource, Path.decode("/users"), request)
        afterUserInfo <- overheadCount(resource, ProxyMetrics.AuthCall.UserInfo)
        afterNone <- overheadCount(resource)
      yield assertTrue(response.status == Status.Ok, afterUserInfo - withUserInfo == 1L, afterNone == withoutAuth)
    },
    test("records no overhead for a request refused before it reached the resource") {
      val env = new Env
      val resource = ResourceId("users-api-overhead-refused")
      for
        _ <- env.setupDefaults()
        _ <- env.withClients()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResourceNamed(resource, usersEndpoint(allow = Some("false"))))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        before <- overheadCount(resource)
        response <- env.buildService(client, security).proxy(resource, Path.decode("/users"), request)
        after <- overheadCount(resource)
      yield assertTrue(response.status == Status.Forbidden, after == before)
    },
    test("refuses the request when an injected header's CEL expression reads an absent claim") {
      val env = new Env
      val endpoint = usersEndpoint(
        inject = Vector(InjectRule(InjectTarget.header, "x-optional", "token.missing")),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addHeader(Header.Custom("x-optional", "attacker-controlled"))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Forbidden,
        upstream.isEmpty,
      )
    },
    test("injects an empty value when a has()-guarded expression finds no claim") {
      val env = new Env
      val endpoint = usersEndpoint(
        inject = Vector(InjectRule(InjectTarget.header, "x-optional", "has(token.missing) ? token.missing : ''")),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addHeader(Header.Custom("x-optional", "attacker-controlled"))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.headers.get("x-optional").contains("")),
      )
    },
    test("returns 401 when access token is expired and no refresh token available") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Unauthorized)
    },
    test("returns 401 with acr_values challenge when token acr is below endpoint requirement") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level"))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("otp-level"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""error="insufficient_user_authentication"""")),
        challenge.exists(_.contains("""acr_values="passkey-level"""")),
      )
    },
    test("requires step-up when the condition reads a claim the token doesn't carry") {
      val env = new Env
      val endpoint = usersEndpoint(
        stepUpCondition = Some("token.risk_score > 50"),
        stepUpAcr = Some("passkey-level"),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("otp-level"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""acr_values="passkey-level"""")),
        upstream.isEmpty,
      )
    },
    test("returns 500 when the step-up condition cannot be evaluated at all") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("1 / 0 == 0"), stepUpAcr = Some("passkey-level"))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("passkey-level"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.InternalServerError,
        upstream.isEmpty,
      )
    },
    test("forwards upstream when token acr satisfies endpoint requirement") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level"))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("passkey-level"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("forwards upstream when token acr matches any value in a multi-value requirement") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level mfa-level"))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("mfa-level"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("returns 401 when token acr does not match any value in a multi-value requirement") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level mfa-level"))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("password-only"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""error="insufficient_user_authentication"""")),
        challenge.exists(_.contains("""acr_values="passkey-level mfa-level"""")),
      )
    },
    test("points a cookie session at the login of its preset that asks for the acr and max_age missing") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("sensitive"), maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("otp-level"), authTime = Some(now.getEpochSecond - 600))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        location = response.headers.get("Location")
      yield assertTrue(
        response.status == Status.Unauthorized,
        location.contains(s"/login/${presetId}?acr_values=sensitive&max_age=300"),
      )
    },
    test("asks the login for the endpoint's acr even when only the age is too old, so the new sign-in keeps it") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("sensitive"), maxAge = Some(300))))
        fresh <- env.signToken(acr = Some("otp-level"), authTime = Some(now.getEpochSecond))
        stale <- env.signToken(acr = Some("sensitive"), authTime = Some(now.getEpochSecond - 600))
        service = env.buildService(client, security)
        wrongAcr <- service.proxy(
          ResourceId("users-api"),
          Path.decode("/users"),
          Request.get(URL.empty / "users").addCookie(sessionCookie(fresh)),
        )
        tooOld <- service.proxy(
          ResourceId("users-api"),
          Path.decode("/users"),
          Request.get(URL.empty / "users").addCookie(sessionCookie(stale)),
        )
      yield assertTrue(
        wrongAcr.headers.get("Location").contains(s"/login/${presetId}?acr_values=sensitive"),
        tooOld.headers.get("Location").contains(s"/login/${presetId}?acr_values=sensitive&max_age=300"),
      )
    },
    test("asks the login for the age alone when the endpoint requires no acr") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(usersEndpoint(maxAge = Some(300))))
        stale <- env.signToken(authTime = Some(now.getEpochSecond - 600))
        response <- env.buildService(client, security).proxy(
          ResourceId("users-api"),
          Path.decode("/users"),
          Request.get(URL.empty / "users").addCookie(sessionCookie(stale)),
        )
      yield assertTrue(response.headers.get("Location").contains(s"/login/${presetId}?max_age=300"))
    },
    test("gives a bearer caller the challenge only, with no login URL to follow") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("sensitive"))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("otp-level"))
        request = Request.get(URL.empty / "users").addHeader(Header.Custom("Authorization", s"Bearer $token"))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.headers.get("WWW-Authenticate").exists(_.contains("""acr_values="sensitive"""")),
        response.headers.get("Location").isEmpty,
      )
    },
    test("returns 401 with max_age challenge when auth_time is older than endpoint maxAge") {
      val env = new Env
      val endpoint = usersEndpoint(maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(authTime = Some(now.getEpochSecond - 600))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""error="insufficient_user_authentication"""")),
        challenge.exists(_.contains("""max_age="300"""")),
      )
    },
    test("returns 401 with max_age challenge when auth_time claim is absent") {
      val env = new Env
      val endpoint = usersEndpoint(maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.headers.get("WWW-Authenticate").exists(_.contains("""max_age="300"""")),
      )
    },
    test("forwards upstream when auth_time is within endpoint maxAge") {
      val env = new Env
      val endpoint = usersEndpoint(maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(authTime = Some(now.getEpochSecond - 60))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("forwards upstream when auth_time equals maxAge boundary exactly") {
      val env = new Env
      val endpoint = usersEndpoint(maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(authTime = Some(now.getEpochSecond - 300))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("returns 401 with acr_values challenge when token has no acr claim") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level"))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken() // no acr claim
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""acr_values="passkey-level"""")),
      )
    },
    test("returns 401 with both acr_values and max_age in challenge when both requirements fail") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level"), maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("password-only"), authTime = Some(now.getEpochSecond - 600))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""acr_values="passkey-level"""")),
        challenge.exists(_.contains("""max_age="300"""")),
      )
    },
    test("challenge includes only acr_values when only ACR fails and max_age is satisfied") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level"), maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("password-only"), authTime = Some(now.getEpochSecond - 60))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""acr_values="passkey-level"""")),
        challenge.forall(!_.contains("max_age")),
      )
    },
    test("challenge includes only max_age when only max_age fails and ACR is satisfied") {
      val env = new Env
      val endpoint = usersEndpoint(stepUpCondition = Some("true"), stepUpAcr = Some("passkey-level"), maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("passkey-level"), authTime = Some(now.getEpochSecond - 600))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""max_age="300"""")),
        challenge.forall(!_.contains("acr_values")),
      )
    },
    test("enforces max_age independently when no stepUpCondition or stepUpAcr is set") {
      val env = new Env
      val endpoint = usersEndpoint(maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(authTime = Some(now.getEpochSecond - 600))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""max_age="300"""")),
        challenge.forall(!_.contains("acr_values")),
      )
    },
    test("passes when max_age is set with no stepUpCondition and token is fresh enough") {
      val env = new Env
      val endpoint = usersEndpoint(maxAge = Some(300))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        now <- Clock.instant
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(authTime = Some(now.getEpochSecond - 60))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("returns 401 with acr_values challenge when stepUpCondition is met and token has lower acr") {
      val env = new Env
      val endpoint = createUserEndpoint(
        stepUpCondition = Some("request.body.amount > 1000"),
        stepUpAcr = Some("mfa"),
      )
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("password"))
        body = Json.Obj("amount" -> Json.Num(1500)).toJson
        request = Request.post(URL.empty / "users", Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.application.json))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        challenge = response.headers.get("WWW-Authenticate")
      yield assertTrue(
        response.status == Status.Unauthorized,
        challenge.exists(_.contains("""error="insufficient_user_authentication"""")),
        challenge.exists(_.contains("""acr_values="mfa"""")),
      )
    },
    test("forwards request when stepUpCondition is met and token satisfies it") {
      val env = new Env
      val endpoint = createUserEndpoint(
        stepUpCondition = Some("request.body.amount > 1000"),
        stepUpAcr = Some("mfa"),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("mfa"))
        body = Json.Obj("amount" -> Json.Num(1500)).toJson
        request = Request.post(URL.empty / "users", Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.application.json))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("forwards request when stepUpCondition is not met") {
      val env = new Env
      val endpoint = createUserEndpoint(
        stepUpCondition = Some("request.body.amount > 1000"),
        stepUpAcr = Some("mfa"),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(acr = Some("password"))
        body = Json.Obj("amount" -> Json.Num(500)).toJson
        request = Request.post(URL.empty / "users", Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.application.json))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("matches parameterized path and exposes path parameters in CEL context") {
      val env = new Env
      val endpoint = userByIdEndpoint(
        allow = Some("request.path.params.id == token.sub"),
        inject = Vector(InjectRule(InjectTarget.header, "x-resource-id", "request.path.params.id")),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users" / "user-1").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users/user-1"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.headers.get("x-resource-id").contains("user-1")),
      )
    },
    test("exposes every parameter of a multi-segment template under request.path.params") {
      val env = new Env
      val endpoint = tenantOrderEndpoint(
        allow = Some("request.path.params.tenantId == 'acme' && request.path.params.orderId == '123'"),
        inject = Vector(
          InjectRule(InjectTarget.header, "x-tenant", "request.path.params.tenantId"),
          InjectRule(InjectTarget.header, "x-order", "request.path.params.orderId"),
        ),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "tenants" / "acme" / "orders" / "123").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/tenants/acme/orders/123"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.headers.get("x-tenant").contains("acme")),
        upstream.exists(_.headers.get("x-order").contains("123")),
      )
    },
    // A segment is decoded before the route hands it over: an encoded slash would add a segment to what is matched while the resource is
    // sent one segment fewer, so the endpoint the permissions were checked for is not the one it routes to.
    test("refuses a path whose segment holds a separator, so the segments matched are the segments sent") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(tenantOrderEndpoint(), userByIdEndpoint()))
        token <- env.signToken()
        service = env.buildService(client, security)
        responses <- ZIO.foreach(
          List(
            Path.root / "tenants" / "acme/orders" / "123",
            Path.root / "tenants" / "acme\\orders" / "123",
            Path.root / "tenants" / "acme%2Forders" / "123",
            Path.root / "users" / "..;x",
            Path.root / "users" / "%2e%2e",
            Path.root / "users" / "a\u0000b",
          ),
        ): path =>
          service.proxy(ResourceId("users-api"), path, Request.get(URL.empty).addCookie(sessionCookie(token)))
        upstream <- capture.get
      yield assertTrue(responses.forall(_.status == Status.NotFound), upstream.isEmpty)
    },
    test("answers a caller without a valid token 401 for a path it refuses, like any other path") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(userByIdEndpoint()))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.root / "users" / "a/b", Request.get(URL.empty))
      yield assertTrue(response.status == Status.Unauthorized)
    },
    test("still matches a segment that merely contains a dot, a space or a semicolon") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(userByIdEndpoint(inject =
          Vector(InjectRule(InjectTarget.header, "x-resource-id", "request.path.params.id")),
        )))
        token <- env.signToken()
        service = env.buildService(client, security)
        response <- service.proxy(
          ResourceId("users-api"),
          Path.root / "users" / "a.b c;d",
          Request.get(URL.empty).addCookie(sessionCookie(token)),
        )
        upstream <- capture.get
      yield assertTrue(response.status == Status.Ok, upstream.exists(_.headers.get("x-resource-id").contains("a.b c;d")))
    },
    test("reports the registered template, not the concrete path, as the metric route") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(tenantOrderEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "tenants" / "acme" / "orders" / "123").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/tenants/acme/orders/123"), request)
        routePath <- Observability.routePath.get
      yield assertTrue(
        response.status == Status.Ok,
        routePath.contains("/resources/users-api/tenants/{tenantId}/orders/{orderId}"),
      )
    },
    test("leaves the metric route at its default when no endpoint matches") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "ghosts" / "42").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        (response, routePath) <- Observability.routePath.locally(None):
          service.proxy(ResourceId("users-api"), Path.decode("/ghosts/42"), request) <*> Observability.routePath.get
      yield assertTrue(
        response.status == Status.NotFound,
        routePath.isEmpty,
      )
    },
    test("prefers a static endpoint over a parameterized one whatever the registration order") {
      val env = new Env
      val parameterized = userByIdEndpoint(inject = Vector(InjectRule(InjectTarget.header, "x-matched", "'by-id'")))
      val static = currentUserEndpoint(inject = Vector(InjectRule(InjectTarget.header, "x-matched", "'me'")))
      def matchedHeader(endpoints: ResourceEndpoint*) =
        for
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(endpoints*))
          token <- env.signToken()
          request = Request.get(URL.empty / "users" / "me").addCookie(sessionCookie(token))
          service = env.buildService(client, security)
          _ <- service.proxy(ResourceId("users-api"), Path.decode("/users/me"), request)
          upstream <- capture.get
        yield upstream.flatMap(_.headers.get("x-matched"))
      for
        _ <- env.setupDefaults()
        staticFirst <- matchedHeader(static, parameterized)
        parameterizedFirst <- matchedHeader(parameterized, static)
      yield assertTrue(
        staticFirst.contains("me"),
        parameterizedFirst.contains("me"),
      )
    },
    test("returns 403 when path parameter does not satisfy allow expression") {
      val env = new Env
      val endpoint = userByIdEndpoint(allow = Some("request.path.params.id == token.sub"))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users" / "intruder").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users/intruder"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("exposes JSON body in CEL context and forwards body injects") {
      val env = new Env
      val endpoint = createUserEndpoint(
        allow = Some("request.body.action == 'create'"),
        inject = Vector(InjectRule(InjectTarget.body, "actor", "token.sub")),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        body = Json.Obj(
          "action" -> Json.Str("create"),
          "name" -> Json.Str("Alice"),
          "actor" -> Json.Str("attacker-controlled"),
        ).toJson
        request = Request.post(URL.empty / "users", Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.application.json))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
        forwarded <- ZIO.foreach(upstream)(_.body.asString).map(_.getOrElse(""))
        parsed = forwarded.fromJson[Json.Obj].toOption
      yield assertTrue(
        response.status == Status.Ok,
        parsed.exists(_.fields.exists((k, v) => k == "actor" && v == Json.Str("user-1"))),
        parsed.exists(_.fields.count(_._1 == "actor") == 1),
        parsed.exists(_.fields.exists((k, v) => k == "name" && v == Json.Str("Alice"))),
      )
    },
    test("an endpoint with body injects refuses a body that is not JSON, so a client cannot send the field edge would overwrite") {
      val env = new Env
      val endpoint = createUserEndpoint(inject = Vector(InjectRule(InjectTarget.body, "actor", "token.sub")))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        forged = Json.Obj("actor" -> Json.Str("attacker-controlled")).toJson
        asText = Request.post(URL.empty / "users", Body.fromString(forged))
          .addHeader(Header.ContentType(MediaType.text.plain))
          .addCookie(sessionCookie(token))
        noType = Request.post(URL.empty / "users", Body.fromString(forged)).addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        text <- service.proxy(ResourceId("users-api"), Path.decode("/users"), asText)
        untyped <- service.proxy(ResourceId("users-api"), Path.decode("/users"), noType)
        upstream <- capture.get
      yield assertTrue(
        text.status == Status.UnsupportedMediaType,
        untyped.status == Status.UnsupportedMediaType,
        upstream.isEmpty,
      )
    },
    test("a JSON merge patch body is rewritten like JSON: the injected field replaces the client's") {
      val env = new Env
      val endpoint = createUserEndpoint(inject = Vector(InjectRule(InjectTarget.body, "actor", "token.sub")))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        body = Json.Obj("blockAt" -> Json.Num(70), "actor" -> Json.Str("attacker-controlled")).toJson
        request = Request.post(URL.empty / "users", Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.parseCustomMediaType("application/merge-patch+json").get))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
        forwarded <- ZIO.foreach(upstream)(_.body.asString).map(_.getOrElse(""))
        parsed = forwarded.fromJson[Json.Obj].toOption
      yield assertTrue(
        response.status == Status.Ok,
        parsed.exists(_.fields.exists((k, v) => k == "actor" && v == Json.Str("user-1"))),
        parsed.exists(_.fields.count(_._1 == "actor") == 1),
        parsed.exists(_.fields.exists((k, v) => k == "blockAt" && v == Json.Num(70))),
      )
    },
    test("a query inject replaces a parameter of the same name the client sent") {
      val env = new Env
      val endpoint = usersEndpoint(inject = Vector(InjectRule(InjectTarget.query, "adminSubject", "token.sub")))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .updateURL(_.addQueryParams(QueryParams("adminSubject" -> "attacker", "other" -> "kept")))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
        subjects = upstream.map(_.url.queryParams.queryParams("adminSubject")).getOrElse(Chunk.empty)
      yield assertTrue(
        response.status == Status.Ok,
        subjects == Chunk("user-1"),
        upstream.exists(_.url.queryParams.queryParam("other").contains("kept")),
      )
    },
    test("returns 403 when JSON body does not satisfy allow expression") {
      val env = new Env
      val endpoint = createUserEndpoint(allow = Some("request.body.action == 'create'"))
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        body = Json.Obj("action" -> Json.Str("delete")).toJson
        request = Request.post(URL.empty / "users", Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.application.json))
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    // A rule reads one value, the resource may read another: where a name occurs more than once, the rule's view is not a guess.
    test("request.query is absent for a parameter that occurs twice, so a rule that reads it is unsatisfied") {
      val env = new Env
      val endpoint = usersEndpoint(allow = Some("request.query['tenant'] == 'acme'"))
      def call(url: URL) =
        for
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          token <- env.signToken()
          request = Request.get(url).addCookie(sessionCookie(token))
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield response
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        _ <- env.withResources(usersResource(endpoint))
        once <- call((URL.empty / "users").addQueryParam("tenant", "acme"))
        twiceFirstAllowed <- call((URL.empty / "users").addQueryParam("tenant", "acme").addQueryParam("tenant", "other"))
        twiceLastAllowed <- call((URL.empty / "users").addQueryParam("tenant", "other").addQueryParam("tenant", "acme"))
        upstream <- capture.get
      yield assertTrue(
        once.status == Status.Ok,
        twiceFirstAllowed.status == Status.Forbidden,
        twiceLastAllowed.status == Status.Forbidden,
        upstream.exists(_.url.queryParams.map.get("tenant").exists(_.toList == List("acme"))),
      )
    },
    test("request.queryAll keeps every value of a parameter that occurs twice") {
      val env = new Env
      val endpoint = usersEndpoint(allow = Some("request.queryAll['tenant'].all(t, t == 'acme')"))
      def call(url: URL) =
        for
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          token <- env.signToken()
          request = Request.get(url).addCookie(sessionCookie(token))
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield response
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        _ <- env.withResources(usersResource(endpoint))
        same <- call((URL.empty / "users").addQueryParam("tenant", "acme").addQueryParam("tenant", "acme"))
        mixed <- call((URL.empty / "users").addQueryParam("tenant", "acme").addQueryParam("tenant", "other"))
      yield assertTrue(same.status == Status.Ok, mixed.status == Status.Forbidden)
    },
    test("request.headers is keyed by lower-case name, whatever case the caller wrote") {
      val env = new Env
      val endpoint = usersEndpoint(allow = Some("request.headers['x-tenant'] == 'acme' && !('X-Tenant' in request.headers)"))
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token)).addHeader("X-TENANT", "acme")
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Ok)
    },
    test("request.headers joins the lines of a field that is sent twice, in order, as the resource reads them") {
      val env = new Env
      val endpoint = usersEndpoint(allow = Some("request.headers['x-scope'] == 'read, admin'"))
      def call(lines: String*) =
        for
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          token <- env.signToken()
          request = lines.foldLeft(Request.get(URL.empty / "users").addCookie(sessionCookie(token)))((r, line) => r.addHeader("X-Scope", line))
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield response
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        _ <- env.withResources(usersResource(endpoint))
        joined <- call("read", "admin")
        reversed <- call("admin", "read")
        first <- call("read")
        last <- call("admin")
      yield assertTrue(
        joined.status == Status.Ok,
        reversed.status == Status.Forbidden,
        first.status == Status.Forbidden,
        last.status == Status.Forbidden,
      )
    },
    test("refuses a JSON body in which a name occurs twice in one object, at any depth, and sends nothing") {
      val env = new Env
      val endpoint = createUserEndpoint(allow = Some("request.body.role == 'user'"))
      def call(body: String) =
        for
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          token <- env.signToken()
          request = Request.post(URL.empty / "users", Body.fromString(body))
            .addHeader(Header.ContentType(MediaType.application.json))
            .addCookie(sessionCookie(token))
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield response
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        _ <- env.withResources(usersResource(endpoint))
        responses <- ZIO.foreach(
          List(
            """{"role":"user","role":"admin"}""",
            """{"role":"admin","role":"user"}""",
            """{"role":"user","\u0072ole":"admin"}""",
            """{"role":"user","profile":{"id":1,"id":2}}""",
            """{"role":"user","items":[{"a":1},{"b":1,"b":2}]}""",
          ),
        )(call)
        upstream <- capture.get
      yield assertTrue(responses.forall(_.status == Status.BadRequest), upstream.isEmpty)
    },
    test("refuses a body that claims to be JSON and is not, with 400") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(createUserEndpoint()))
        token <- env.signToken()
        request = Request.post(URL.empty / "users", Body.fromString("""{"role":"""))
          .addHeader(Header.ContentType(MediaType.application.json))
          .addCookie(sessionCookie(token))
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.BadRequest, upstream.isEmpty)
    },
    test("forwards a JSON body whose names are all distinct, and the same name in two different objects") {
      val env = new Env
      val endpoint = createUserEndpoint(allow = Some("request.body.role == 'user'"))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.post(URL.empty / "users", Body.fromString("""{"role":"user","a":{"id":1},"b":{"id":2},"c":[{"id":3},{"id":4}]}"""))
          .addHeader(Header.ContentType(MediaType.application.json))
          .addCookie(sessionCookie(token))
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Ok, upstream.isDefined)
    },
    test("accepts Authorization: Bearer header when EDGE_SESSION cookie is absent") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.header(Header.Authorization).contains(Header.Authorization.Bearer(token))),
      )
    },
    test("returns 401 when bearer header token is expired (no refresh attempt)") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        env.sessionRepository.findByAccessTokenId.calls.isEmpty,
      )
    },
    // Distinct from the expired-token case above: a token that fails to parse or verify at
    // all (JWT.Error other than Expired) takes the catch-all `case _` branch, which never
    // attempts a refresh even over a cookie -- there is no accessTokenId to look up by.
    test("returns 401 when bearer token is not a valid JWT at all") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer("not-a-jwt"))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        env.sessionRepository.findByAccessTokenId.calls.isEmpty,
      )
    },
    test("forwards request when user role grants access to the endpoint") {
      val env = new Env
      val endpoint = usersEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set(endpoint.id))
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        _ <- env.withClients(oauthClient)
        token <- env.signToken(tenantId = "default", roles = List("editor"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.isDefined,
        env.permissionService.getAllowedEndpointsForRoles.calls == List((TenantId.default, List(RoleId("editor")))),
        env.permissionService.getAllowedEndpointsForClient.calls.isEmpty,
      )
    },
    test("returns 403 when user role allow-list is non-empty but does not contain the endpoint") {
      val env = new Env
      val endpoint = usersEndpoint()
      val otherEndpointId = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000999"))
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set(otherEndpointId))
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(tenantId = "default", roles = List("guest"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("non-central resource is deny-by-default: returns 403 when role allowed set is empty") {
      val env = new Env
      val endpoint = usersEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set.empty)
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(tenantId = "default", roles = List("guest"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("uses client permissions when access token is a service token (sub == client_id)") {
      val env = new Env
      val endpoint = usersEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set.empty)
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set(endpoint.id))
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        _ <- env.withClients(svcClient)
        token <- env.signToken(sub = "svc-1", clientId = "svc-1")
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.isDefined,
        env.permissionService.getAllowedEndpointsForClient.calls == List((TenantId.default, ClientId("svc-1"))),
        env.permissionService.getAllowedEndpointsForRoles.calls.isEmpty,
      )
    },
    test("service token is deny-by-default: returns 403 when client allowed set is empty") {
      val env = new Env
      val endpoint = usersEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set.empty)
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(sub = "svc-1", clientId = "svc-1")
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Forbidden,
        env.permissionService.getAllowedEndpointsForClient.calls == List((TenantId.default, ClientId("svc-1"))),
      )
    },
    test("exposes request.query (first value) and request.queryAll (all values) in CEL context") {
      val env = new Env
      val endpoint = usersEndpoint(
        allow = Some("request.query['tenant'] == 'acme'"),
        inject = Vector(
          InjectRule(InjectTarget.header, "x-first-tag", "request.queryAll['tag'][0]"),
          InjectRule(InjectTarget.header, "x-second-tag", "request.queryAll['tag'][1]"),
        ),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        url = (URL.empty / "users").addQueryParam("tenant", "acme").addQueryParam("tag", "a").addQueryParam("tag", "b")
        request = Request.get(url).addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.headers.get("x-first-tag").contains("a")),
        upstream.exists(_.headers.get("x-second-tag").contains("b")),
      )
    },
    test("exposes request.headers (first value) and request.headersAll (all values) in CEL context") {
      val env = new Env
      val endpoint = usersEndpoint(
        allow = Some("request.headers['x-tenant'] == 'acme'"),
        inject = Vector(InjectRule(InjectTarget.header, "x-trace", "request.headersAll['x-trace-id'][0]")),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))
          .addHeader("x-tenant", "acme")
          .addHeader("x-trace-id", "trace-1")
          .addHeader("x-trace-id", "trace-2")
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.headers.get("x-trace").contains("trace-1")),
      )
    },
    // What the caller writes in these fields is the caller's claim, not edge's knowledge: the upstream is sent edge's own address and nothing else.
    test("sends the upstream edge's own address, whatever forwarding and connection fields the caller wrote") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))
          .addHeader("X-Forwarded-For", "198.51.100.9")
          .addHeader("X-Forwarded-Host", "forged.example")
          .addHeader("X-Forwarded-Proto", "http")
          .addHeader("X-Real-IP", "198.51.100.9")
          .addHeader("Forwarded", "for=198.51.100.9")
          .addHeader("Proxy-Authorization", "Basic Zm9vOmJhcg==")
          .addHeader("Keep-Alive", "timeout=300")
          .addHeader("TE", "trailers")
          .addHeader("Upgrade", "websocket")
          .addHeader("Connection", "keep-alive, X-Hop")
          .addHeader("X-Hop", "1")
          .addHeader("X-Request-Trace", "kept")
          .copy(remoteAddress = Some(InetAddress.getByName("203.0.113.7")))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
        sent = upstream.map(_.headers).getOrElse(Headers.empty)
        valuesOf = (name: String) => sent.iterator.filter(_.headerName.equalsIgnoreCase(name)).map(_.renderedValue).toList
      yield assertTrue(
        response.status == Status.Ok,
        valuesOf("X-Forwarded-For") == List("203.0.113.7"),
        valuesOf("X-Real-IP") == List("203.0.113.7"),
        valuesOf("X-Request-Trace") == List("kept"),
        List("Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto", "Proxy-Authorization", "Keep-Alive", "TE", "Upgrade", "X-Hop").forall(
          valuesOf(_).isEmpty,
        ),
      )
    },
    test("sends the upstream no address field when the caller's address is unknown, and none of the caller's") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))
          .addHeader("X-Forwarded-For", "198.51.100.9")
          .addHeader("X-Real-IP", "198.51.100.9")
        service = env.buildService(client, security)
        _ <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        upstream.exists(_.headers.get("x-forwarded-for").isEmpty),
        upstream.exists(_.headers.get("x-real-ip").isEmpty),
      )
    },
    test("sends the upstream the address of the header `client-ip` names, when the operator says that header is set by their proxy") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))
          .addHeader("X-Forwarded-For", "198.51.100.9, 10.0.0.1")
          .addHeader("X-Real-IP", "192.0.2.44")
          .copy(remoteAddress = Some(InetAddress.getByName("10.0.0.1")))
        service = env.buildService(
          client,
          security,
          config = env.edgeConfig.copy(clientIp = ClientIpSource.Forwarded, clientIpHeader = "X-Real-IP"),
        )
        _ <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        upstream.exists(_.headers.get("x-forwarded-for").contains("192.0.2.44")),
        upstream.exists(_.headers.get("x-real-ip").contains("192.0.2.44")),
      )
    },
    // The rate limit keys an IPv6 caller by its /64 (`v6/20010db800010002`); that is a bucket name, not an address a resource can read.
    test("sends the upstream an IPv6 caller's whole address, not the /64 key the address rate limit uses") {
      for (forwardedFor, realIp) <- upstreamAddressFields(peer("2001:db8:1:2::1"), identity)
      yield assertTrue(forwardedFor == List("2001:db8:1:2:0:0:0:1"), realIp == List("2001:db8:1:2:0:0:0:1"))
    },
    test("sends the upstream an IPv4-mapped IPv6 peer as the IPv4 address") {
      for (forwardedFor, realIp) <- upstreamAddressFields(peer("::ffff:203.0.113.7"), identity)
      yield assertTrue(forwardedFor == List("203.0.113.7"), realIp == List("203.0.113.7"))
    },
    test("sends the upstream no address when `client-ip = forwarded` finds no address in the header: the peer is the proxy's, not the caller's") {
      val forwarded = (config: EdgeConfig) => config.copy(clientIp = ClientIpSource.Forwarded, clientIpHeader = "X-Real-IP")
      for
        missing <- upstreamAddressFields(request => peer("10.0.0.1")(request.addHeader("X-Forwarded-For", "198.51.100.9")), forwarded)
        malformed <- upstreamAddressFields(request => peer("10.0.0.1")(request.addHeader("X-Real-IP", "unknown")), forwarded)
      yield assertTrue(missing == (Nil, Nil), malformed == (Nil, Nil))
    },
    test("sends the upstream no address on the mutual-TLS listener, where the caller is a certificate, and removes what the caller wrote") {
      val certificate = TestCertificates.generate(subject = "CN=bank-a,O=Bank,C=KZ").certificate
      for sent <- upstreamAddressFields(
          request => peer("10.0.0.1")(request.addHeader("X-Forwarded-For", "198.51.100.9").copy(remoteCertificate = Some(certificate))),
          identity,
        )
      yield assertTrue(sent == (Nil, Nil))
    },
    test("hands the caller none of the connection-specific or forwarding fields the upstream answered with") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream(
          headers = List(
            "Keep-Alive" -> "timeout=5",
            "Proxy-Authenticate" -> "Basic",
            "Upgrade" -> "h2c",
            "TE" -> "trailers",
            "Connection" -> "X-Hop",
            "X-Hop" -> "1",
            "Forwarded" -> "for=10.0.0.1",
            "X-Forwarded-For" -> "10.0.0.1",
            "X-Real-IP" -> "10.0.0.1",
            "X-Answer" -> "kept",
          ),
        )
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        service = env.buildService(client, security)
        response <- service.proxy(
          ResourceId("users-api"),
          Path.decode("/users"),
          Request.get(URL.empty / "users").addCookie(sessionCookie(token)),
        )
        answered = response.headers.iterator.map(_.headerName.toLowerCase).toSet
      yield assertTrue(
        response.status == Status.Ok,
        response.headers.get("x-answer").contains("kept"),
        Set("keep-alive", "proxy-authenticate", "upgrade", "te", "connection", "x-hop", "forwarded", "x-forwarded-for", "x-real-ip")
          .intersect(answered)
          .isEmpty,
      )
    },
    test("appends injected query params to upstream URL (InjectTarget.query)") {
      val env = new Env
      val endpoint = usersEndpoint(
        inject = Vector(InjectRule(InjectTarget.query, "actor", "token.sub")),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.url.queryParams.getAll("actor") == Chunk("user-1")),
      )
    },
    clientAddressSuite,
    authResourceSuite,
    // Mirrors "returns 500 when an allow expression cannot be evaluated at all", but for the
    // inject-rule evaluator: a rule that cannot be evaluated is a configuration error, so
    // it fails the whole request with 500 rather than silently omitting the header.
    test("returns 500 when an inject rule cannot be evaluated at all") {
      val env = new Env
      val endpoint = usersEndpoint(
        inject = Vector(InjectRule(InjectTarget.header, "X-Broken", "1 / 0 == 0")),
      )
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.InternalServerError, upstream.isEmpty)
    },
    test("skips allow check when expression is empty or whitespace") {
      val env = new Env
      val endpoint = usersEndpoint(allow = Some("   "))
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.isDefined,
      )
    },
    // `SameSite=Strict` lets another subdomain of the same site through, so a cookie call that changes state also has to come from an origin of ours.
    suite("a state-changing call made with the session cookie")(
      test("the origin that was refused is in the log, once, and the refusal is counted") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(createUserEndpoint()))
          _ <- env.withPresets(preset)
          token <- env.signToken()
          service = env.buildService(client, security)
          request = Request.post(URL.empty / "users", Body.empty).addCookie(sessionCookie(token)).addHeader("Origin", "https://evil.app.example")
          responses <- ZIO.foreach(1 to 3)(_ => service.proxy(ResourceId("users-api"), Path.decode("/users"), request))
          out <- ZTestLogger.logOutput
          warnings = out.filter(_.logLevel == LogLevel.Warning).map(_.message()).filter(_.contains("evil.app.example"))
          upstream <- capture.get
        yield assertTrue(responses.forall(_.status == Status.Forbidden), warnings.size == 1, warnings.head.contains("preset="), upstream.isEmpty)
      },
      test("from an origin that is not ours is refused before anything is sent, even with the right cookie") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(createUserEndpoint()))
          _ <- env.withPresets(preset)
          token <- env.signToken()
          service = env.buildService(client, security)
          responses <- ZIO.foreach(
            List(
              List("Origin" -> "https://evil.app.example"),
              List("Origin" -> "null"),
              List("Sec-Fetch-Site" -> "cross-site"),
              List("Sec-Fetch-Site" -> "same-site"),
              List("Origin" -> "https://evil.app.example", "Sec-Fetch-Site" -> "same-origin"),
            ),
          ): headers =>
            val request = headers.foldLeft(Request.post(URL.empty / "users", Body.empty).addCookie(sessionCookie(token)))((r, h) =>
              r.addHeader(h._1, h._2),
            )
            service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
          upstream <- capture.get
        yield assertTrue(responses.forall(_.status == Status.Forbidden), upstream.isEmpty)
      },
      test("from edge's own origin, the preset's app, or with no sign of where it comes from goes on") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          _ <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(createUserEndpoint()))
          _ <- env.withPresets(preset)
          token <- env.signToken()
          service = env.buildService(client, security)
          responses <- ZIO.foreach(
            List(
              List("Origin" -> "https://edge.example"),
              List("Origin" -> "https://app.example"),
              List("Origin" -> "https://app.example", "Sec-Fetch-Site" -> "same-site"),
              List("Sec-Fetch-Site" -> "same-origin"),
              List("Sec-Fetch-Site" -> "none"),
              Nil,
            ),
          ): headers =>
            val request = headers.foldLeft(Request.post(URL.empty / "users", Body.empty).addCookie(sessionCookie(token)))((r, h) =>
              r.addHeader(h._1, h._2),
            )
            service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield assertTrue(responses.forall(_.status == Status.Ok))
      },
      test("is refused when the preset of the session no longer exists and the call comes from its app") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          capture <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(createUserEndpoint()))
          token <- env.signToken()
          request = Request.post(URL.empty / "users", Body.empty).addCookie(sessionCookie(token)).addHeader("Origin", "https://app.example")
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
          upstream <- capture.get
        yield assertTrue(response.status == Status.Forbidden, upstream.isEmpty)
      },
      test("with an invalid token is still refused as cross-origin, not told about the token") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(createUserEndpoint()))
          _ <- env.withPresets(preset)
          request =
            Request.post(URL.empty / "users", Body.empty).addCookie(sessionCookie("not-a-token")).addHeader("Origin", "https://evil.app.example")
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield assertTrue(response.status == Status.Forbidden)
      },
    ),
    suite("a call that no cookie authenticated, or that only reads, is not checked for its origin")(
      test("a bearer token goes on from any origin") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          _ <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(createUserEndpoint()))
          _ <- env.withPresets(preset)
          token <- env.signToken()
          request = Request.post(URL.empty / "users", Body.empty)
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader("Origin", "https://evil.app.example")
            .addHeader("Sec-Fetch-Site", "cross-site")
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield assertTrue(response.status == Status.Ok)
      },
      test("a read with the cookie goes on from any origin") {
        val env = new Env
        for
          _ <- env.setupDefaults()
          _ <- captureUpstream()
          client <- ZIO.service[Client]
          security <- ZIO.service[SecurityService]
          _ <- env.withResources(usersResource(usersEndpoint()))
          _ <- env.withPresets(preset)
          token <- env.signToken()
          request = Request.get(URL.empty / "users").addCookie(sessionCookie(token)).addHeader("Origin", "https://evil.app.example")
          response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        yield assertTrue(response.status == Status.Ok)
      },
    ),
    test("strips upstream Set-Cookie headers from the response") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- TestClient.addRoute(Method.ANY / trailing -> handler { (_: Request) =>
          Response(status = Status.Ok, body = Body.fromString("ok"))
            .addCookie(Cookie.Response("upstream", "value"))
        })
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Ok,
        response.headers.get(Header.SetCookie.name).isEmpty,
      )
    },
    test("forwards non-EDGE_SESSION cookies upstream but removes EDGE_SESSION") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))
          .addCookie(Cookie.Request("other", "keep-me"))
        service = env.buildService(client, security)
        _ <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        upstream.exists(_.cookies.exists(c => c.name == "other" && c.content == "keep-me")),
        upstream.exists(_.cookies.forall(_.name != EdgeSessionCookie.name)),
      )
    },
    test("keeps the issuer's cookies from the upstream: its session, its device id and a sign-in in progress") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = IssuerFront.IssuerCookies.toList.sorted
          .foldLeft(Request.get(URL.empty / "users").addCookie(sessionCookie(token)))((request, name) =>
            request.addCookie(Cookie.Request(name, "v1.kz-1.issuer-owned")),
          )
          .addCookie(Cookie.Request("other", "keep-me"))
        service = env.buildService(client, security)
        _ <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        IssuerFront.IssuerCookies == Set("__Host-SSO_CONVERSATION", "__Host-SSO_SESSION", "__Host-SSO_USER_AGENT_ID", "__Secure-SSO_HANDOFF"),
        upstream.exists(_.cookies.map(_.name).toList == List("other")),
      )
    },
    test("preserves original query params on the upstream URL") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        url = (URL.empty / "users").addQueryParam("page", "1").addQueryParam("sort", "name")
        request = Request.get(url).addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        _ <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        upstream.exists(_.url.queryParams.getAll("page") == Chunk("1")),
        upstream.exists(_.url.queryParams.getAll("sort") == Chunk("name")),
      )
    },
    test("refreshes expired session via refresh token and rotates EDGE_SESSION cookie") {
      val env = new Env
      val refreshTokenValue = "rt-secret"
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256(refreshTokenValue.getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        newAccessToken <- env.signToken(jti = "new-jti", ttlSeconds = 600L)
        newTokens = TokenResponse(
          accessToken = newAccessToken,
          tokenType = "Bearer",
          expiresIn = 600L,
          refreshToken = Some(RefreshToken("new-refresh")),
          refreshTokenExpiresIn = Some(7200L),
          scope = None,
          idToken = None,
        )
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(newTokens)
        _ <- env.sessionRepository.create.succeedsWith(())
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
        setCookieHeader = response.header(Header.SetCookie).map(_.value)
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.header(Header.Authorization).contains(Header.Authorization.Bearer(newAccessToken))),
        setCookieHeader.exists(c => c.name == EdgeSessionCookie.name && c.content == s"${presetId}:${newAccessToken}"),
        env.ssoClient.exchangeRefreshToken.calls.headOption.exists(_._1 == RefreshToken(refreshTokenValue)),
        env.sessionRepository.create.calls.size == 1,
      )
    },
    test("returns 401 with Location /login/<preset> and cleared cookie when refresh fails with invalid_grant") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.failsWith(SSOClient.InvalidGrant)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        setCookieHeader = response.header(Header.SetCookie).map(_.value)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        setCookieHeader.exists(c => c.name == EdgeSessionCookie.name && c.content.isEmpty),
        setCookieHeader.flatMap(_.maxAge).contains(Duration.Zero),
      )
    },
    // A token revoked on its own would otherwise come back through the refresh: auth, whose family and session are
    // still live, grants it, and only the new token's claims were checked.
    test("does not refresh an expired cookie token that was revoked, and never presents the refresh token to auth") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        _ <- env.revocationService.isRevoked.returnsZIO((keys, _) => ZIO.succeed(keys.contains(RevocationKey.Jti(AccessTokenId("old-jti")))))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        setCookieHeader = response.header(Header.SetCookie).map(_.value)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        setCookieHeader.exists(c => c.name == EdgeSessionCookie.name && c.content.isEmpty),
        env.sessionRepository.claimRefresh.calls.isEmpty,
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
        // asked about the keys of the old token's claims
        env.revocationService.isRevoked.calls.map(_._1).headOption.contains(
          List(
            RevocationKey.Jti(AccessTokenId("old-jti")),
            RevocationKey.Sid(SessionId("sso-session-1")),
            RevocationKey.Sub("user-1"),
          ),
        ),
      )
    },
    test("does not refresh an expired cookie token whose session was revoked") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        _ <- env.revocationService.isRevoked.returnsZIO((keys, _) => ZIO.succeed(keys.contains(RevocationKey.Sid(SessionId("sso-session-1")))))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        env.sessionRepository.claimRefresh.calls.isEmpty,
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
      )
    },
    unreadableRefreshTokenTest("returns 401 and clears the cookie when the stored refresh token was sealed under another key")((security, _) =>
      security.encryptAes256(
        unreadableRefreshTokenPlaintext.getBytes("UTF-8"),
        SecretKeySpec(Array.fill(32)(7.toByte), "AES"),
      ),
    ),
    unreadableRefreshTokenTest("returns 401 and clears the cookie when the stored refresh token was altered")((security, key) =>
      security.encryptAes256(unreadableRefreshTokenPlaintext.getBytes("UTF-8"), key)
        .map(bytes => bytes.updated(bytes.length - 1, (bytes.last ^ 1).toByte)),
    ),
    unreadableRefreshTokenTest("returns 401 and clears the cookie when the stored refresh token is too short to be sealed")((_, _) =>
      ZIO.succeed(Array.fill(16)(1.toByte)),
    ),
    unreadableRefreshTokenTest("returns 401 and clears the cookie when the stored refresh token is empty")((_, _) => ZIO.succeed(Array.empty[Byte])),
    // Only an unreadable *value* means "log in again". A decryption that breaks for any other
    // reason is not the session's fault and must stay a failure, not be turned into a re-login.
    test("propagates a decryption failure that is not an unreadable value") {
      val env = new Env
      val failure = InvalidKeyException("not an AES key")
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, FailingDecrypt(security, failure))
        result <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).either
      yield assertTrue(
        result == Left(failure),
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
      )
    },
    test("returns 401 with Location /login/<preset> from cookie when no refresh token record exists") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        setCookieHeader = response.header(Header.SetCookie).map(_.value)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        setCookieHeader.exists(c => c.name == EdgeSessionCookie.name && c.content.isEmpty),
      )
    },
    // The preset lookup uses cookiePresetId (from the cookie itself), not the record's own
    // presetId, and clears the cookie with no domain/path since there is no preset left to
    // supply them.
    test("returns 401 with Location /login/<preset> when the session's preset has been removed") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(Array.fill(16)(1.toByte))),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        // No env.withPresets(preset): clientService.findPreset(record.presetId) misses.
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        response.header(Header.SetCookie).map(_.value) == Some(EdgeSessionCookie.clear(None, None)),
      )
    },
    // Distinct from the "no refresh token record exists" case above: here the session row and
    // its preset are both found, but the row itself never received a refresh token. The
    // fallback cookie then carries the preset's own domain/path, not None/None.
    test("returns 401 with the preset's cookie domain/path when the session record has no refresh token") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = None,
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        response.header(Header.SetCookie).map(_.value) ==
          Some(EdgeSessionCookie.clear(preset.cookieDomain, preset.cookiePath)),
      )
    },
    // `rotate` looks the current key set up twice (once via storeSession, once to build the
    // new cookie's claims): if it changed in between -- e.g. a JWKS reload dropped the
    // signing key -- the freshly-minted token from the OP itself can fail the second check.
    test("returns 401 when the rotated access token fails verification against a key set that changed mid-refresh") {
      val env = new Env
      val refreshTokenValue = "rt-secret"
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256(refreshTokenValue.getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        newAccessToken <- env.signToken(jti = "new-jti", ttlSeconds = 600L)
        newTokens = TokenResponse(
          accessToken = newAccessToken,
          tokenType = "Bearer",
          expiresIn = 600L,
          refreshToken = None,
          refreshTokenExpiresIn = None,
          scope = None,
          idToken = None,
        )
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(newTokens)
        _ <- env.sessionRepository.create.succeedsWith(())
        otherKeyPair = {
          val gen = KeyPairGenerator.getInstance("RSA").nn
          gen.initialize(2048)
          gen.generateKeyPair().nn
        }
        // Same key id as the real signing key, but a different key pair: the rotated token's
        // signature was made with the real key, so verifying it against this one fails.
        mismatchedKeys = JWT.PublicKeys(JWKSet(
          RSAKey.Builder(otherKeyPair.getPublic.asInstanceOf[RSAPublicKey]).keyID(env.edgeConfig.keyId).build(),
        ))
        _ <- env.jwksService.getPublicKeys.returnsZIOOnCall:
          case 1 => ZIO.succeed(env.publicKeys) // proxyInternal validating the incoming expired token
          case 2 => ZIO.succeed(env.publicKeys) // storeSession/extractTokenIds validating the rotated token
          case _ => ZIO.succeed(mismatchedKeys) // rotate's own check right after, key set has since changed
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Unauthorized)
    },
    // Any Throwable that isn't SSOClient.InvalidGrant or an Outcome propagates unchanged,
    // first out of `rotate`'s own catchAll, then out of `proxy`'s -- covering both re-raises.
    test("propagates a generic Throwable from a failed token refresh") {
      val env = new Env
      val failure = RuntimeException("sso token endpoint unreachable")
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.failsWith(failure)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        service = env.buildService(client, security)
        result <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).either
      yield assertTrue(result == Left(failure))
    },
    // Auth revokes the whole token family when a refresh token is presented twice, so two requests
    // carrying one expired cookie must produce a single refresh and share its result.
    test("two concurrent requests with the same expired cookie refresh once and share the new access token") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        sessions <- FakeSessions.make
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        _ <- sessions.seed(session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        ))
        newAccessToken <- env.signToken(jti = "new-jti", ttlSeconds = 600L)
        gate <- Promise.make[Nothing, Unit]
        newTokens = TokenResponse(newAccessToken, "Bearer", 600L, Some(RefreshToken("new-refresh")), Some(7200L), None, None)
        // The refresh is held open until both requests are in, so the second one meets the lease.
        _ <- env.ssoClient.exchangeRefreshToken.returnsZIO((_, _, _) => gate.await.as(newTokens))
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        first <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).fork
        second <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).fork
        _ <- ZIO.yieldNow.repeatUntilZIO(_ => sessions.lease(AccessTokenId("old-jti")).map(_.isDefined))
        // let the loser find the lease taken and start waiting
        _ <- ZIO.yieldNow.repeat(Schedule.recurs(200))
        _ <- gate.succeed(())
        _ <- runClockUntilDone(first, second)
        responses <- ZIO.foreach(List(first, second))(_.join)
        cookies = responses.map(_.header(Header.SetCookie).map(_.value))
      yield assertTrue(
        responses.forall(_.status == Status.Ok),
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        cookies.forall(_.exists(c => c.name == EdgeSessionCookie.name && c.content == s"${presetId}:${newAccessToken}")),
      )
    },
    test("a request arriving within the rotation window gets the winner's access token without calling auth") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        sessions <- FakeSessions.make
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        _ <- sessions.seed(session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        ))
        newAccessToken <- env.signToken(jti = "new-jti", ttlSeconds = 600L)
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(
          TokenResponse(newAccessToken, "Bearer", 600L, Some(RefreshToken("new-refresh")), Some(7200L), None, None),
        )
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        winner <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        _ <- TestClock.adjust(5.seconds)
        late <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
        lateCookie = late.header(Header.SetCookie).map(_.value)
      yield assertTrue(
        winner.status == Status.Ok,
        late.status == Status.Ok,
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        lateCookie.exists(c => c.name == EdgeSessionCookie.name && c.content == s"${presetId}:${newAccessToken}"),
        lateCookie.flatMap(_.maxAge).exists(_ > Duration.Zero),
        upstream.exists(_.header(Header.Authorization).contains(Header.Authorization.Bearer(newAccessToken))),
      )
    },
    test("a request arriving after the rotation window is sent to log in, without calling auth") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        sessions <- FakeSessions.make
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        _ <- sessions.seed(session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        ))
        newAccessToken <- env.signToken(jti = "new-jti", ttlSeconds = 600L)
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(
          TokenResponse(newAccessToken, "Bearer", 600L, Some(RefreshToken("new-refresh")), Some(7200L), None, None),
        )
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        winner <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        _ <- TestClock.adjust(11.seconds)
        late <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        winner.status == Status.Ok,
        late.status == Status.Unauthorized,
        late.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
      )
    },
    test("a refresh that fails with invalid_grant releases the lease and sends the caller to log in") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        sessions <- FakeSessions.make
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        _ <- sessions.seed(session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        ))
        _ <- env.ssoClient.exchangeRefreshToken.failsWith(SSOClient.InvalidGrant)
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        leaseAfter <- sessions.lease(AccessTokenId("old-jti"))
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        leaseAfter.isEmpty,
      )
    },
    test("a generic failure of the refresh also releases the lease and is propagated") {
      val env = new Env
      val failure = RuntimeException("sso token endpoint unreachable")
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        sessions <- FakeSessions.make
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        _ <- sessions.seed(session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        ))
        _ <- env.ssoClient.exchangeRefreshToken.failsWith(failure)
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        result <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).either
        leaseAfter <- sessions.lease(AccessTokenId("old-jti"))
      yield assertTrue(result == Left(failure), leaseAfter.isEmpty)
    },
    // Auth answering slower than the lease would let a waiter claim it while the holder's request is
    // still in flight; the holder gives up first and keeps the lease, since auth may have spent the token.
    test("an exchange with auth that outlasts its budget fails and keeps the lease") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        sessions <- FakeSessions.make
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        _ <- sessions.seed(session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        ))
        _ <- env.ssoClient.exchangeRefreshToken.returnsZIO((_, _, _) => ZIO.never)
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        fiber <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).either.fork
        _ <- runClockUntilDone(fiber)
        result <- fiber.join
        leaseAfter <- sessions.lease(AccessTokenId("old-jti"))
      yield assertTrue(
        result.left.exists(_.isInstanceOf[EdgeService.RefreshExchangeTimedOut]),
        leaseAfter.isDefined,
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
      )
    },
    // The holder of the lease may have died; waiting must end, with the lease still held, in a login
    // redirect and without ever calling auth.
    test("a request that keeps finding the lease taken gives up with Reauthenticate when the wait runs out") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.withClients(oauthClient)
        sessions <- FakeSessions.make
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        now <- Clock.instant
        _ <- sessions.seed(
          session.EdgeSessionRecord(
            publicSessionId = SessionId("sso-session-1"),
            presetId = presetId,
            accessTokenId = AccessTokenId("old-jti"),
            encryptedRefreshToken = Some(Secret(Array.fill(16)(1.toByte))),
            expiresAt = now.plusSeconds(7200),
            previousAccessTokenId = None,
            encryptedAccessToken = None,
            rotatedAt = None,
          ),
          lease = Some(now.plusSeconds(3600)),
        )
        service = env.buildService(client, security, sessions = sessions)
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        fiber <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request).fork
        _ <- runClockUntilDone(fiber)
        response <- fiber.join
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        response.header(Header.SetCookie).map(_.value) ==
          Some(EdgeSessionCookie.clear(preset.cookieDomain, preset.cookiePath)),
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
      )
    },
    test("exposes user info in CEL allow and inject rules") {
      val env = new Env
      val endpoint = usersEndpoint(
        allow = Some("user.email == 'john@example.com'"),
        inject = Vector(
          InjectRule(
            InjectTarget.header,
            "x-user-email",
            "user.email",
          ),
        ),
        fetchUserInfo = true,
      )
      for
        _ <- env.setupDefaults()
        _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj("email" -> Json.Str("john@example.com")))
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.headers.get("x-user-email").contains("john@example.com")),
        env.ssoClient.userInfo.calls.nonEmpty,
      )
    },
    // ssoClient decides what to bring to /userinfo off this, so it has to reach it
    // truthfully: a plain bearer token has no cnf claim to read a binding from.
    test("tells ssoClient a plain bearer token is bound to nothing") {
      val env = new Env
      val endpoint = usersEndpoint(fetchUserInfo = true)
      for
        _ <- env.setupDefaults()
        _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj())
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Ok,
        env.ssoClient.userInfo.calls.map(_._2) == List(SSOClient.TokenBinding.Unbound),
      )
    },
    test("tells ssoClient a DPoP-bound token is bound to a key") {
      val env = new Env
      val endpoint = usersEndpoint(fetchUserInfo = true)
      for
        _ <- env.setupDefaults()
        _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj())
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        proof <- dpopProof(token, "/users")
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
      yield assertTrue(
        response.status == Status.Ok,
        env.ssoClient.userInfo.calls.map(_._2) == List(SSOClient.TokenBinding.Key),
      )
    },
    // A refused `/userinfo` is answered by a refresh (see "a cookie session asked about at auth"); a cookie with no session
    // row behind it has nothing to refresh from, which is a session that is over.
    test("returns 401 pointing at the login when userInfo is unauthorized and the cookie has no session to refresh") {
      val env = new Env
      val endpoint = usersEndpoint(
        allow = Some("user.email == 'john@example.com'"),
        fetchUserInfo = true,
      )

      for
        _ <- env.setupDefaults()
        _ <- env.ssoClient.userInfo.failsWith(SSOClient.UserInfoUnauthorized)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        _ <- env.withPresets(preset)
        token <- env.signToken()
        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))
        service = env.buildService(client, security)

        response <- service.proxy(
          ResourceId("users-api"),
          Path.decode("/users"),
          request,
        )
        cleared = response.header(Header.SetCookie).map(_.value)
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.header(Header.Location).exists(_.url.encode == s"/login/${presetId}"),
        // no row, so nothing says which domain and path the cookie was set with: cleared as the cookie's own preset id names it
        cleared.exists(c => c.name == EdgeSessionCookie.name && c.content.isEmpty && c.maxAge.contains(Duration.Zero)),
        env.ssoClient.userInfo.calls.size == 1,
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
      )
    },
    test("returns 500 when userInfo request fails") {
      val env = new Env
      val endpoint = usersEndpoint(
        fetchUserInfo = true,
      )

      for
        _ <- env.setupDefaults()
        _ <- env.ssoClient.userInfo.failsWith(
          new RuntimeException("userinfo failed"),
        )

        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]

        _ <- env.withResources(usersResource(endpoint))

        token <- env.signToken()

        request = Request.get(URL.empty / "users")
          .addCookie(sessionCookie(token))

        service = env.buildService(client, security)

        response <- service.proxy(
          ResourceId("users-api"),
          Path.decode("/users"),
          request,
        )
      yield assertTrue(
        response.status == Status.InternalServerError,
      )
    },
    test("central alias injects Basic auth header with resource secret instead of Bearer") {
      val env = new Env
      val endpoint = centralEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set(endpoint.id))
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        _ <- env.withResources(centralResource(endpoint))
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(clientId = "central-admin", audience = List("resource://edge"))
        request = Request.get(URL.empty / "tenants").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("central"), Path.decode("/tenants"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.header(Header.Authorization).contains(
          Header.Authorization.Basic(ResourceId("central"), versola.util.Base64.urlEncode(centralResourceSecret)),
        )),
      )
    },
    test("returns 403 for an internal resource excluded by its audience") {
      val env = new Env
      val endpoint = centralEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set(endpoint.id))
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        _ <- env.withResources(centralResource(endpoint))
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(audience = List("resource://users-api"))
        request = Request.get(URL.empty / "tenants").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("central"), Path.decode("/tenants"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("central alias is deny-by-default: returns 403 when endpoint not in allowed set") {
      val env = new Env
      val endpoint = centralEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set.empty)
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        _ <- env.withResources(centralResource(endpoint))
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken()
        request = Request.get(URL.empty / "tenants").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("central"), Path.decode("/tenants"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("central alias: oauth-admin with matching endpoint permission is allowed") {
      val env = new Env
      val endpoint = centralEndpoint()
      val centralClient = OAuthClient(
        id = centralClientId,
        credential = ClientCredential.ClientSecret(Secret(Array.fill(48)(2.toByte))),
        permissions = Set.empty,
        accessTokenTtl = 15.minutes,
        requireSignedRequestObject = false,
        requirePushedAuthorizationRequests = false,
        applicationType = ApplicationType.web,
        redirectUris = Set.empty,
      )
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set(endpoint.id))
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        _ <- env.withResources(centralResource(endpoint))
        _ <- env.withClients(centralClient)
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(
          clientId = "central-admin",
          tenantId = "default",
          roles = List("oauth-admin"),
          audience = List("resource://central"),
        )
        request = Request.get(URL.empty / "tenants").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("central"), Path.decode("/tenants"), request)
      yield assertTrue(
        response.status == Status.Ok,
        env.permissionService.getAllowedEndpointsForRoles.calls ==
          List((TenantId.default, List(RoleId("oauth-admin")))),
      )
    },
    test("central alias: default-tenant roles are forwarded to permission check") {
      val env = new Env
      val endpoint = centralEndpoint()
      val centralClient = OAuthClient(
        id = centralClientId,
        credential = ClientCredential.ClientSecret(Secret(Array.fill(48)(2.toByte))),
        permissions = Set.empty,
        accessTokenTtl = 15.minutes,
        requireSignedRequestObject = false,
        requirePushedAuthorizationRequests = false,
        applicationType = ApplicationType.web,
        redirectUris = Set.empty,
      )
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set(endpoint.id))
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        _ <- env.withResources(centralResource(endpoint))
        _ <- env.withClients(centralClient)
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(
          clientId = "central-admin",
          tenantId = "default",
          roles = List("editor"),
          audience = List(backendUrl.encode, "resource://central"),
        )
        request = Request.get(URL.empty / "tenants").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("central"), Path.decode("/tenants"), request)
      yield assertTrue(
        response.status == Status.Ok,
        env.permissionService.getAllowedEndpointsForRoles.calls ==
          List((TenantId.default, List(RoleId("editor")))),
      )
    },
    test("central alias: no roles → 403") {
      val env = new Env
      val endpoint = centralEndpoint()
      val centralClient = OAuthClient(
        id = centralClientId,
        credential = ClientCredential.ClientSecret(Secret(Array.fill(48)(2.toByte))),
        permissions = Set.empty,
        accessTokenTtl = 15.minutes,
        requireSignedRequestObject = false,
        requirePushedAuthorizationRequests = false,
        applicationType = ApplicationType.web,
        redirectUris = Set.empty,
      )
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set.empty)
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        _ <- env.withResources(centralResource(endpoint))
        _ <- env.withClients(centralClient)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(
          clientId = "central-admin",
          tenantId = "default",
          roles = Nil,
        )
        request = Request.get(URL.empty / "tenants").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("central"), Path.decode("/tenants"), request)
      yield assertTrue(
        response.status == Status.Forbidden,
        env.permissionService.getAllowedEndpointsForRoles.calls ==
          List((TenantId.default, List.empty)),
      )
    },
    test("account alias (Account Settings): authorized request is forwarded to auth's additional listener with Basic auth") {
      val env = new Env
      val endpoint = accountEndpoint()
      for
        _ <- env.jwksService.getPublicKeys.succeedsWith(env.publicKeys)
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set(endpoint.id))
        _ <- env.permissionService.getAllowedEndpointsForClient.succeedsWith(Set.empty)
        _ <- env.sessionRepository.findByAccessTokenId.succeedsWith(None)
        _ <- env.revocationService.isRevoked.succeedsWith(false)
        _ <- env.withResources(accountResource(endpoint))
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(roles = List("user"), audience = List("resource://edge"))
        request = Request.get(URL.empty / "settings" / "passkeys").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("auth"), Path.decode("/settings/passkeys"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        upstream.exists(_.header(Header.Authorization).contains(
          Header.Authorization.Basic(ResourceId("auth"), versola.util.Base64.urlEncode(accountResourceSecret)),
        )),
        upstream.exists(_.url.queryParams.getAll("userId") == Chunk("user-1")),
      )
    },

    // ── RFC 9449 ──────────────────────────────────────────────────────────────
    test("forwards a DPoP-bound token's request when the proof checks out") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        proof <- dpopProof(token, "/users")
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Ok,
        // The proof is signed over this edge's own method and URI and is spent here, so
        // upstream has no use for it and never sees it.
        upstream.exists(_.rawHeader("DPoP").isEmpty),
      )
    },
    // The downgrade this exists to close: holding a key-bound token is not enough, whoever
    // presents it has to prove the key too.
    test("refuses a DPoP-bound token presented under the Bearer scheme") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.rawHeader("WWW-Authenticate").contains("""DPoP error="invalid_dpop_proof""""),
        upstream.isEmpty,
      )
    },
    // Same refusal over the session cookie, which carries a token and no proof at all.
    test("refuses a DPoP-bound token arriving in the session cookie") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
    test("refuses a DPoP-scheme request whose proof is missing") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        request = Request.get(URL.empty / "users").addHeader(Header.Custom("Authorization", s"DPoP $token"))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
    // RFC 9449 §4.3(1): a second header must not be a way to slip a proof past the first --
    // rawHeader would silently answer with just one of them.
    test("refuses a DPoP-scheme request carrying more than one DPoP header") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        proof <- dpopProof(token, "/users")
        request = dpopRequest("/users", token, proof).addHeader(Header.Custom("DPoP", proof))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
    // The htu is rebuilt from the configured public URL, so a proof made over the address a
    // forwarding hop knows this edge by does not open the door.
    test("refuses a proof made over an origin other than the configured public URL") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        proof <- dpopProof(token, "/users", htu = Some("http://internal.local/users"))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
    test("refuses a proof that has already been spent") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        proof <- dpopProof(token, "/users")
        service = env.buildService(client, security)
        first <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
        replay <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
      yield assertTrue(first.status == Status.Ok, replay.status == Status.Unauthorized)
    },
    // A proof proves possession of some key; it says nothing about a token that was never
    // bound to one, so §7.1 has the token treated as invalid rather than as a bearer token.
    test("refuses the DPoP scheme for a token that carries no cnf claim") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        proof <- dpopProof(token, "/users")
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
    // A plain bearer token is unaffected by any of this, which is what keeps the browser
    // and the existing mobile clients working.
    test("leaves a token with no cnf claim to bearer semantics") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Ok, upstream.isDefined)
    },
    // RFC 8705 §3. The certificate such a token is bound to is this edge's own -- edge is the
    // client that obtained the token -- so the session cookie, which is edge's own sealed copy
    // of it, is the one place the binding still holds.
    test("accepts a certificate-bound token out of the session cookie") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfX5t = Some("certificate-thumbprint"))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Ok, upstream.isDefined)
    },
    test("refuses a certificate-bound token presented in a header") {
      // Edge terminates no TLS of its own, so it cannot tell the client the token was bound to
      // from anyone else who came by it -- and §3 is explicit that it must not be honoured for
      // anyone else.
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfX5t = Some("certificate-thumbprint"))
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
    test("refuses a token bound to both a key and a certificate on a valid DPoP proof") {
      // The proof only shows the key half of the binding; the certificate half cannot be shown
      // to edge, so the token must not pass on the key alone (RFC 8705 §3, #452).
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt), cnfX5t = Some("certificate-thumbprint"))
        proof <- dpopProof(token, "/users")
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
    // Auth refuses `/userinfo` for a certificate-bound token to a connection that does not
    // present the certificate, so the call has to be told which binding it is proving.
    test("asks for userinfo over the client's certificate for a certificate-bound token") {
      val env = new Env
      val endpoint = usersEndpoint(
        inject = Vector(InjectRule(InjectTarget.header, "x-user-email", "user.email")),
        fetchUserInfo = true,
      )
      for
        _ <- env.setupDefaults()
        _ <- env.withClients(certificateClient)
        _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj("email" -> Json.Str("john@example.com")))
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(endpoint))
        token <- env.signToken(clientId = certificateClient.id.toString, cnfX5t = Some(ownCertificateThumbprint))
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        calls <- ZIO.succeed(env.ssoClient.userInfo.calls)
      yield assertTrue(
        response.status == Status.Ok,
        calls.map(_._2) == List(
          SSOClient.TokenBinding.Certificate(certificateClient.id, certificateClient.credential),
        ),
        // bound to the certificate this edge presents: the call can pass, so nothing is refreshed
        env.sessionRepository.claimRefresh.calls.isEmpty,
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
      )
    },
    // The one place edge sees a caller's certificate: the handshake of its own mutual-TLS listener.
    suite("a token presented over edge's mutual-TLS listener")(
      {
        val callerCertificate = TestCertificates.generate(subject = "CN=bank,O=Bank,C=KZ").certificate
        val otherCertificate = TestCertificates.generate(subject = "CN=attacker,O=Bank,C=KZ").certificate
        val callerThumbprint = TokenBinding.thumbprint(callerCertificate)

        def over(certificate: X509Certificate, token: AccessToken) =
          Request.get(URL.empty / "users")
            .addHeader(Header.Authorization.Bearer(token))
            .copy(remoteCertificate = Some(certificate))

        val withUserInfo = usersEndpoint(
          inject = Vector(InjectRule(InjectTarget.header, "x-user-email", "user.email")),
          fetchUserInfo = true,
        )

        Chunk(
          test("accepts a certificate-bound token when the caller presented the certificate it is bound to") {
            val env = new Env
            for
              _ <- env.setupDefaults()
              capture <- captureUpstream()
              client <- ZIO.service[Client]
              security <- ZIO.service[SecurityService]
              _ <- env.withResources(usersResource(usersEndpoint()))
              token <- env.signToken(cnfX5t = Some(callerThumbprint))
              service = env.buildService(client, security)
              response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), over(callerCertificate, token))
              upstream <- capture.get
            yield assertTrue(response.status == Status.Ok, upstream.isDefined)
          },
          test("refuses it when the caller presented another certificate") {
            val env = new Env
            for
              _ <- env.setupDefaults()
              capture <- captureUpstream()
              client <- ZIO.service[Client]
              security <- ZIO.service[SecurityService]
              _ <- env.withResources(usersResource(usersEndpoint()))
              token <- env.signToken(cnfX5t = Some(callerThumbprint))
              service = env.buildService(client, security)
              response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), over(otherCertificate, token))
              upstream <- capture.get
            yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
          },
          test("refuses the same token on the plain listener, where there is no certificate to compare") {
            val env = new Env
            for
              _ <- env.setupDefaults()
              capture <- captureUpstream()
              client <- ZIO.service[Client]
              security <- ZIO.service[SecurityService]
              _ <- env.withResources(usersResource(usersEndpoint()))
              token <- env.signToken(cnfX5t = Some(callerThumbprint))
              request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer(token))
              service = env.buildService(client, security)
              response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
              upstream <- capture.get
            yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
          },
          test("tells ssoClient the userinfo call is for a token whose holder edge verified, not for this edge's client") {
            val env = new Env
            for
              _ <- env.setupDefaults()
              _ <- env.ssoClient.userInfo.succeedsWith(Json.Obj("email" -> Json.Str("john@example.com")))
              _ <- captureUpstream()
              client <- ZIO.service[Client]
              security <- ZIO.service[SecurityService]
              _ <- env.withResources(usersResource(withUserInfo))
              token <- env.signToken(cnfX5t = Some(callerThumbprint))
              service = env.buildService(client, security)
              response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), over(callerCertificate, token))
            yield assertTrue(
              response.status == Status.Ok,
              env.ssoClient.userInfo.calls.map(_._2) == List(SSOClient.TokenBinding.CallerCertificate),
            )
          },
          test("does not let the certificate stand in for a key proof of a key-bound token") {
            val env = new Env
            for
              _ <- env.setupDefaults()
              capture <- captureUpstream()
              client <- ZIO.service[Client]
              security <- ZIO.service[SecurityService]
              _ <- env.withResources(usersResource(usersEndpoint()))
              token <- env.signToken(cnfJkt = Some(dpopJkt))
              service = env.buildService(client, security)
              response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), over(callerCertificate, token))
              upstream <- capture.get
            yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
          },
          test("refuses a token bound to both a key and the certificate presented") {
            val env = new Env
            for
              _ <- env.setupDefaults()
              capture <- captureUpstream()
              client <- ZIO.service[Client]
              security <- ZIO.service[SecurityService]
              _ <- env.withResources(usersResource(usersEndpoint()))
              token <- env.signToken(cnfJkt = Some(dpopJkt), cnfX5t = Some(callerThumbprint))
              service = env.buildService(client, security)
              response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), over(callerCertificate, token))
              upstream <- capture.get
            yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
          },
          test("leaves a token with no cnf claim to bearer semantics") {
            val env = new Env
            for
              _ <- env.setupDefaults()
              capture <- captureUpstream()
              client <- ZIO.service[Client]
              security <- ZIO.service[SecurityService]
              _ <- env.withResources(usersResource(usersEndpoint()))
              token <- env.signToken()
              service = env.buildService(client, security)
              response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), over(callerCertificate, token))
              upstream <- capture.get
            yield assertTrue(response.status == Status.Ok, upstream.isDefined)
          },
        )
      }*,
    ),
    // Turning the feature off must not turn the binding off with it.
    test("refuses a DPoP request when this edge has no dpop block configured") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        capture <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        proof <- dpopProof(token, "/users")
        unconfigured = DpopVerifier.Impl(
          env.edgeConfig.copy(dpop = None),
          DpopReplayGuard.Impl(DpopReplayGuard.MaxSlotEntries),
          dpopPolicy,
        )
        service = env.buildService(client, security, unconfigured)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, proof))
        upstream <- capture.get
      yield assertTrue(response.status == Status.Unauthorized, upstream.isEmpty)
    },
  )

  // ── Rate limits, shadow only ─────────────────────────────────────────────────

  private def shadowPolicy(
      name: String,
      by: List[RateLimitDimension],
      scope: RateLimitScope = RateLimitScope.EdgeWide,
  ) =
    RateLimitPolicy(
      name = name,
      by = by,
      scope = scope,
      limits = List(RateLimitWindow(limit = 1, windowSeconds = 3600)),
      mode = GuardMode.Shadow,
      burst = 1,
      cost = 1,
    )

  /** What a policy has counted so far: admitted, and would-have-been-refused. */
  private def counts(limiter: RateLimiter, policy: String): (Long, Long) =
    limiter.stats(policy).fold((0L, 0L))(s => (s.allowed, s.wouldLimit))

  private def decisions(policy: String, result: String): UIO[Double] =
    Metric.counter("edge_rate_limit_decisions_total")
      .tagged(Set(MetricLabel("policy", policy), MetricLabel("result", result))).value.map(_.count)

  /** A partner has no roles and no permissions (#962 §4): what lets a call through an endpoint of its resource is the endpoint's own
    * `allow` rule, and an endpoint without one lets nobody through. A first-party edge keeps the permission check it always had. */
  private val partnerSuite = suite("partner mode")(
    test("an endpoint with an allow rule that holds is served, and the roles and permissions are not consulted") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        upstream <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(allow = Some("token.sub == 'user-1'"))))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security, config = env.edgeConfig.copy(mode = EdgeMode.Partner))
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        reached <- upstream.get
      yield assertTrue(
        response.status == Status.Ok,
        reached.isDefined,
        env.permissionService.getAllowedEndpointsForRoles.calls.isEmpty,
        env.permissionService.getAllowedEndpointsForClient.calls.isEmpty,
      )
    },
    test("an endpoint without an allow rule is 403, whatever permissions would have let it through: deny by default") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        upstream <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(allow = None)))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security, config = env.edgeConfig.copy(mode = EdgeMode.Partner))
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        reached <- upstream.get
      yield assertTrue(response.status == Status.Forbidden, reached.isEmpty)
    },
    test("an allow rule that does not hold is 403") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(allow = Some("token.sub == 'someone-else'"))))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security, config = env.edgeConfig.copy(mode = EdgeMode.Partner))
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
    test("a first-party edge still refuses an endpoint its roles do not grant, though its allow rule holds") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set.empty)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(allow = Some("token.sub == 'user-1'"))))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        response <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Forbidden)
    },
  )

  /** `EdgeService.consoleSession`: the cookie of the partner's console, checked as a proxied call checks it, and nothing else. */
  private val consoleSessionSuite = suite("consoleSession")(
    test("a live token in the cookie is the session: its claims, the preset of the cookie and the token itself") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(clientId = "acme-console", sub = "staff-1")
        service = env.buildService(client, security)
        session <- service.consoleSession(Request.get(URL.empty / "partner").addCookie(sessionCookie(token)))
      yield assertTrue(
        session.claims.subject == "staff-1",
        session.claims.clientId == ClientId("acme-console"),
        session.presetId == presetId,
        session.accessToken == token,
        session.rotatedCookie.isEmpty,
      )
    },
    test("no cookie is no session, and a bearer token in Authorization is not a console session") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken()
        service = env.buildService(client, security)
        none <- service.consoleSession(Request.get(URL.empty / "partner")).flip
        bearer <- service.consoleSession(Request.get(URL.empty / "partner").addHeader(Header.Authorization.Bearer(token))).flip
      yield assertTrue(none == EdgeService.NoSession(None), bearer == EdgeService.NoSession(None))
    },
    test("a token that does not verify, and one that has been revoked, are no session") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        token <- env.signToken(jti = "revoked-jti")
        service = env.buildService(client, security)
        forged <- service.consoleSession(Request.get(URL.empty / "partner").addCookie(sessionCookie("not.a.token"))).flip
        _ <- env.revocationService.isRevoked.succeedsWith(true)
        revoked <- service.consoleSession(Request.get(URL.empty / "partner").addCookie(sessionCookie(token))).flip
      yield assertTrue(forged == EdgeService.NoSession(None), revoked == EdgeService.NoSession(None))
    },
    test("a console session whose token is bound to another certificate is refreshed first, and the console goes on with the new token and cookie") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        // issued over another edge's certificate of the group, or this edge's before a renewal
        staleToken <-
          env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, sub = "staff-1", cnfX5t = Some(otherCertificateThumbprint))
        newToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, sub = "staff-1", cnfX5t = Some(ownCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(newToken))
        _ <- env.sessionRepository.create.succeedsWith(())
        service = env.buildService(client, security)
        session <- service.consoleSession(Request.get(URL.empty / "partner").addCookie(sessionCookie(staleToken)))
      yield assertTrue(
        session.accessToken == newToken,
        session.claims.subject == "staff-1",
        env.sessionRepository.claimRefresh.calls.map(_._1) == List(AccessTokenId("old-jti")),
        env.ssoClient.exchangeRefreshToken.calls == List((RefreshToken("rt-secret"), certificateClient.id, certificateClient.credential)),
        session.rotatedCookie.exists(cookie => cookie.name == EdgeSessionCookie.name && cookie.content == s"${presetId}:${newToken}"),
      )
    },
    // A partner's console client has no `offline_access`, so its sessions have no refresh token (by decision): a console session belongs to
    // the edge it was signed in on, and another edge of the group sends the person to sign in, at once and without asking auth.
    test(
      "a console session bound to another certificate whose row has no refresh token is no session, with the clearing cookie, and auth is not asked",
    ) {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record.copy(encryptedRefreshToken = None)))
        service = env.buildService(client, security)
        refused <- service.consoleSession(Request.get(URL.empty / "partner").addCookie(sessionCookie(staleToken))).flip
        error <- logContext.get.map(_.get(Observability.error))
      yield assertTrue(
        refused == EdgeService.NoSession(Some(EdgeSessionCookie.clear(certificatePreset.cookieDomain, certificatePreset.cookiePath))),
        refused.asInstanceOf[EdgeService.NoSession].clear.exists(cookie => cookie.name == EdgeSessionCookie.name && cookie.content.isEmpty),
        error.map(_.code).contains("refresh_token_missing"),
        env.sessionRepository.claimRefresh.calls.map(_._1) == List(AccessTokenId("old-jti")),
        env.ssoClient.exchangeRefreshToken.calls.isEmpty,
        env.ssoClient.userInfo.calls.isEmpty,
        // the lease is handed back at once, not left to run out
        env.sessionRepository.releaseRefresh.calls == List(AccessTokenId("old-jti")),
      )
    },
    test("a console session whose refresh is another edge's rotation (bound elsewhere too) is 401 with that cookie, and is not refreshed twice") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withPresets(certificatePreset)
        _ <- env.withClients(certificateClient)
        staleToken <- env.signToken(jti = "old-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        // what the edge that took the lease produced: bound to its certificate, not to this one's
        elsewhereToken <- env.signToken(jti = "new-jti", clientId = certificateClient.id.toString, cnfX5t = Some(otherCertificateThumbprint))
        record <- sessionRow(env = env, security = security, jti = "old-jti")
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(refreshed(elsewhereToken))
        _ <- env.sessionRepository.create.succeedsWith(())
        service = env.buildService(client, security)
        refused <- service.consoleSession(Request.get(URL.empty / "partner").addCookie(sessionCookie(staleToken))).flip
      yield assertTrue(
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        refused.isInstanceOf[EdgeService.NoSession],
        // the rotation is handed to the browser, so that its next request finds the row where it moved
        refused.asInstanceOf[EdgeService.NoSession].clear.exists(_.content == s"${presetId}:${elsewhereToken}"),
      )
    },
  )

  /** `EdgeService.revokeSessions`: what a partner's administrator ends on this edge, by user, session or refresh family. */
  private val revokeSessionsSuite =
    def row(env: Env, security: SecurityService, token: AccessToken, jti: String, sid: String, preset: PresetId = presetId) =
      for
        now <- Clock.instant
        key = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        sealed_ <- security.encryptAes256(token.getBytes("UTF-8"), key)
      yield session.EdgeSessionRecord(
        publicSessionId = SessionId(sid),
        presetId = preset,
        accessTokenId = AccessTokenId(jti),
        encryptedRefreshToken = Some(Secret("rt".getBytes("UTF-8"))),
        expiresAt = now.plusSeconds(3600),
        previousAccessTokenId = None,
        encryptedAccessToken = Some(Secret(sealed_)),
        rotatedAt = None,
      )

    def setup(env: Env) =
      for
        _ <- env.setupDefaults()
        _ <- env.revocationService.revokeUser.succeedsWith(())
        _ <- env.revocationService.revokeSession.succeedsWith(())
        _ <- env.revocationService.revokeTokens.succeedsWith(())
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        sessions <- FakeSessions.make
        ann <- env.signToken(sub = "ann", jti = "ann-jti", sid = "sid-ann", family = Some("fam-ann"))
        bob <- env.signToken(sub = "bob", jti = "bob-jti", sid = "sid-bob", family = Some("fam-bob"))
        _ <- row(env, security, ann, "ann-jti", "sid-ann").flatMap(sessions.seed(_))
        _ <- row(env, security, bob, "bob-jti", "sid-bob").flatMap(sessions.seed(_))
      yield (env.buildService(client, security, sessions = sessions), sessions)

    suite("revokeSessions")(
      test("by user ends that user's sessions and puts the user on the edge's own revocation list, and no other's") {
        val env = new Env
        for
          (service, sessions) <- setup(env)
          ended <- service.revokeSessions(EdgeService.SessionRevocation.User("ann"))
          left <- sessions.findBySessionId(SessionId("sid-ann"))
          other <- sessions.findBySessionId(SessionId("sid-bob"))
        yield assertTrue(
          ended == 1,
          left.isEmpty,
          other.size == 1,
          env.revocationService.revokeUser.calls.map(_._1) == List("ann"),
          env.revocationService.revokeSession.calls.isEmpty,
        )
      },
      test("by session ends that session, by refresh family the sessions of that family") {
        val env = new Env
        for
          (service, sessions) <- setup(env)
          bySession <- service.revokeSessions(EdgeService.SessionRevocation.Session(SessionId("sid-ann")))
          byFamily <- service.revokeSessions(EdgeService.SessionRevocation.Family(RefreshTokenFamilyId("fam-bob")))
          left <- sessions.findLive(java.time.Instant.EPOCH)
          unknown <- service.revokeSessions(EdgeService.SessionRevocation.Family(RefreshTokenFamilyId("fam-nobody")))
        yield assertTrue(
          bySession == 1,
          byFamily == 1,
          unknown == 0,
          left.isEmpty,
          env.revocationService.revokeSession.calls == List(SessionId("sid-ann")),
          env.revocationService.revokeTokens.calls.size == 2,
        )
      },
      test("a session that expired is not counted, and a user with no session here is still put on the list") {
        val env = new Env
        for
          (service, _) <- setup(env)
          _ <- TestClock.adjust(2.hours)
          ended <- service.revokeSessions(EdgeService.SessionRevocation.User("ann"))
        yield assertTrue(ended == 0, env.revocationService.revokeUser.calls.map(_._1) == List("ann"))
      },
    )

  private val rateLimitSuite = suite("rate limits")(
    test("with no policy configured the limiter is inactive and the request is served as before") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream(body = "users-payload")
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        body == "users-payload",
        !env.rateLimiter.active(Checkpoint.Identity),
        !env.rateLimiter.active(Checkpoint.Route),
        env.rateLimiter.names.isEmpty,
      )
    },
    test("a policy in shadow leaves every response unchanged while the counters move") {
      val env = new Env
      val perClient = shadowPolicy("edge-shadow-client", List(RateLimitDimension.Client))
      val perEndpoint = shadowPolicy("edge-shadow-endpoint", List(RateLimitDimension.Subject), RateLimitScope.Endpoint)
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream(body = "users-payload")
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(List(perClient, perEndpoint))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        responses <- ZIO.foreach(1 to 3)(_ => service.proxy(ResourceId("users-api"), Path.decode("/users"), request))
        bodies <- ZIO.foreach(responses)(_.body.asString)
        _ <- env.rateLimiter.publish
        clientWould <- decisions("edge-shadow-client", "would_limit")
        endpointAllowed <- decisions("edge-shadow-endpoint", "allowed")
        limited <- decisions("edge-shadow-client", "limited")
      yield assertTrue(
        responses.forall(_.status == Status.Ok),
        bodies.forall(_ == "users-payload"),
        // one passes the 1-per-hour bucket, the next two would have been refused
        counts(env.rateLimiter, "edge-shadow-client") == (1L, 2L),
        counts(env.rateLimiter, "edge-shadow-endpoint") == (1L, 2L),
        clientWould == 2.0,
        endpointAllowed == 1.0,
        limited == 0.0,
      )
    },
    test("the keys are the verified token's own: another subject has its own bucket, and a token with no key for a policy is not counted") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(
          List(shadowPolicy("edge-keys-subject", List(RateLimitDimension.Subject)), shadowPolicy("edge-keys-jkt", List(RateLimitDimension.Jkt))),
        )
        service = env.buildService(client, security)
        run = (sub: String) =>
          env.signToken(sub = sub).flatMap: token =>
            service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token)))
        _ <- run("alice")
        _ <- run("bob")
        _ <- run("alice")
      yield assertTrue(
        counts(env.rateLimiter, "edge-keys-subject") == (2L, 1L),
        // a bearer-style token carries no `cnf.jkt`: the policy does not apply, it does not share one bucket among such tokens
        counts(env.rateLimiter, "edge-keys-jkt") == (0L, 0L),
        env.rateLimiter.stats("edge-keys-jkt").map(_.trackedKeys) == Some(0),
      )
    },
    test("a token that does not verify is not counted: no identity exists to key on") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(List(shadowPolicy("edge-unverified", List(RateLimitDimension.Client))))
        request = Request.get(URL.empty / "users").addHeader(Header.Authorization.Bearer("not.a.jwt"))
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(response.status == Status.Unauthorized, counts(env.rateLimiter, "edge-unverified") == (0L, 0L))
    },
    test("R2 is checked before the revocation check and before the DPoP proof records its state") {
      val env = new Env
      val policy = shadowPolicy("edge-order-r2", List(RateLimitDimension.Client))
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        log <- Ref.make(List.empty[(String, (Long, Long))])
        _ <- env.revocationService.isRevoked.returnsZIO((_, _) =>
          log.update(_ :+ ("revocation" -> counts(env.rateLimiter, "edge-order-r2"))).as(false),
        )
        recording = new DpopVerifier:
          override def verify(
              proofHeader: String,
              accessToken: String,
              boundKeyThumbprint: String,
              method: Method,
              path: Path,
          ): IO[DpopVerifier.Error, versola.util.Dpop.Proof] =
            log.update(_ :+ ("dpop" -> counts(env.rateLimiter, "edge-order-r2"))) *>
              env.dpopVerifier.verify(proofHeader, accessToken, boundKeyThumbprint, method, path)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(List(policy))
        token <- env.signToken(cnfJkt = Some(dpopJkt))
        service = env.buildService(client, security, recording)
        first <- dpopProof(token, "/users", jti = "proof-a")
        second <- dpopProof(token, "/users", jti = "proof-b")
        r1 <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, first))
        r2 <- service.proxy(ResourceId("users-api"), Path.decode("/users"), dpopRequest("/users", token, second))
        seen <- log.get
      yield assertTrue(
        r1.status == Status.Ok,
        // shadow: still served. Under enforce the second would have stopped at R2, and by these numbers that is before
        // either of the two steps that spend state or time on a request
        r2.status == Status.Ok,
        seen == List(
          "revocation" -> (1L, 0L),
          "dpop" -> (1L, 0L),
          "revocation" -> (1L, 1L),
          "dpop" -> (1L, 1L),
        ),
      )
    },
    test("R3 is checked after permissions, and before the user-info call and the upstream") {
      val env = new Env
      val policy = shadowPolicy("edge-order-r3", List(RateLimitDimension.Subject), RateLimitScope.Endpoint)
      for
        _ <- env.setupDefaults()
        log <- Ref.make(List.empty[(String, (Long, Long))])
        _ <- env.ssoClient.userInfo.returnsZIO((_, _) =>
          log.update(_ :+ ("userinfo" -> counts(env.rateLimiter, "edge-order-r3"))).as(Json.Obj()),
        )
        _ <- TestClient.addRoute(Method.ANY / trailing -> handler { (_: Request) =>
          log.update(_ :+ ("upstream" -> counts(env.rateLimiter, "edge-order-r3"))).as(Response.ok)
        })
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true)))
        _ <- env.rateLimiter.update(List(policy))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        r1 <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        r2 <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        seen <- log.get
      yield assertTrue(
        r1.status == Status.Ok,
        r2.status == Status.Ok,
        seen == List(
          "userinfo" -> (1L, 0L),
          "upstream" -> (1L, 0L),
          "userinfo" -> (1L, 1L),
          "upstream" -> (1L, 1L),
        ),
      )
    },
    test("a caller without permission for the endpoint is counted at R2 and spends nothing at R3") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- env.permissionService.getAllowedEndpointsForRoles.succeedsWith(Set.empty)
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(
          List(
            shadowPolicy("edge-denied-r2", List(RateLimitDimension.Client)),
            shadowPolicy("edge-denied-r3", List(RateLimitDimension.Subject), RateLimitScope.Endpoint),
          ),
        )
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Forbidden,
        counts(env.rateLimiter, "edge-denied-r2") == (1L, 0L),
        counts(env.rateLimiter, "edge-denied-r3") == (0L, 0L),
        env.rateLimiter.stats("edge-denied-r3").map(_.trackedKeys) == Some(0),
      )
    },
    test("an endpoint is keyed by its registered template, not the concrete path") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(), userByIdEndpoint()))
        _ <- env.rateLimiter.update(List(shadowPolicy("edge-template", Nil, RateLimitScope.Endpoint)))
        token <- env.signToken()
        service = env.buildService(client, security)
        get = (path: String) =>
          service.proxy(
            ResourceId("users-api"),
            Path.decode(path),
            Request.get(URL.decode(path).toOption.get).addCookie(sessionCookie(token)),
          )
        // two ids on one template share a bucket, another endpoint has its own
        _ <- get("/users/1")
        _ <- get("/users/2")
        _ <- get("/users")
      yield assertTrue(
        counts(env.rateLimiter, "edge-template") == (2L, 1L),
        env.rateLimiter.stats("edge-template").map(_.trackedKeys) == Some(2),
      )
    },
    test("enforce: R2 refuses with 429 and Retry-After before revocation, DPoP, user-info and the upstream, and the other client is unaffected") {
      val env = new Env
      val policy = shadowPolicy("edge-enforce-r2", List(RateLimitDimension.Client)).copy(mode = GuardMode.Enforce)
      for
        _ <- env.setupDefaults()
        upstream <- Ref.make(0)
        _ <- TestClient.addRoute(Method.ANY / trailing -> handler { (_: Request) => upstream.update(_ + 1).as(Response.ok) })
        revoked <- Ref.make(0)
        _ <- env.revocationService.isRevoked.returnsZIO((_, _) => revoked.update(_ + 1).as(false))
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(List(policy))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        first <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        second <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        body <- second.body.asString
        _ <- env.rateLimiter.publish
        limited <- decisions("edge-enforce-r2", "limited")
        upstreamCalls <- upstream.get
        revocationChecks <- revoked.get
      yield assertTrue(
        first.status == Status.Ok,
        second.status == Status.TooManyRequests,
        second.rawHeader("Retry-After").contains("3600"),
        second.rawHeader("RateLimit-Policy").contains("\"edge-enforce-r2\";q=1;w=3600"),
        second.rawHeader("RateLimit").contains("\"edge-enforce-r2\";r=0;t=3600"),
        first.rawHeader("RateLimit").isEmpty,
        // no body; the policy is named by the header, never a key or another policy
        body.isEmpty,
        // the refused call reached neither the revocation check nor the upstream
        upstreamCalls == 1,
        revocationChecks == 1,
        counts(env.rateLimiter, "edge-enforce-r2") == (1L, 0L),
        limited == 1.0,
      )
    },
    test("enforce: R3 refuses before the user-info call and the upstream; the same user on another endpoint is served") {
      val env = new Env
      val policy = shadowPolicy("edge-enforce-r3", List(RateLimitDimension.Subject), RateLimitScope.Endpoint).copy(mode = GuardMode.Enforce)
      for
        _ <- env.setupDefaults()
        userInfo <- Ref.make(0)
        upstream <- Ref.make(0)
        _ <- env.ssoClient.userInfo.returnsZIO((_, _) => userInfo.update(_ + 1).as(Json.Obj()))
        _ <- TestClient.addRoute(Method.ANY / trailing -> handler { (_: Request) => upstream.update(_ + 1).as(Response.ok) })
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint(fetchUserInfo = true), userByIdEndpoint()))
        _ <- env.rateLimiter.update(List(policy))
        token <- env.signToken()
        service = env.buildService(client, security)
        get = (path: String) =>
          service.proxy(ResourceId("users-api"), Path.decode(path), Request.get(URL.decode(path).toOption.get).addCookie(sessionCookie(token)))
        r1 <- get("/users")
        r2 <- get("/users")
        other <- get("/users/7")
        infoCalls <- userInfo.get
        upstreamCalls <- upstream.get
      yield assertTrue(
        r1.status == Status.Ok,
        r2.status == Status.TooManyRequests,
        r2.rawHeader("Retry-After").isDefined,
        other.status == Status.Ok,
        // two served calls: one user-info call (only the first call's endpoint asks) and two upstream calls
        infoCalls == 1,
        upstreamCalls == 2,
      )
    },
    test("a limit declared on an endpoint refuses that endpoint only, under the fixed name, and the smaller of it and the edge's policy wins") {
      val env = new Env
      val declared =
        DeclaredRateLimit(
          limits = List(RateLimitWindow(limit = 1, windowSeconds = 600)),
          by = DeclaredRateLimitBy.Subject,
          mode = GuardMode.Enforce,
          burst = 1,
        )
      val generous = shadowPolicy("edge-generous", List(RateLimitDimension.Subject), RateLimitScope.Endpoint)
        .copy(mode = GuardMode.Enforce, limits = List(RateLimitWindow(limit = 1000, windowSeconds = 60)), burst = 100)
      val users = usersEndpoint().copy(rateLimit = Some(declared))
      for
        _ <- env.setupDefaults()
        upstream <- Ref.make(0)
        _ <- TestClient.addRoute(Method.ANY / trailing -> handler { (_: Request) => upstream.update(_ + 1).as(Response.ok) })
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(users, userByIdEndpoint()))
        _ <- env.rateLimiter.update(
          List(generous),
          declared =
            List(DeclaredLimit(owner = DeclaredOwner.Endpoint, selector = users.template(ResourceId("users-api")), limit = declared, resource = "")),
        )
        token <- env.signToken()
        service = env.buildService(client, security)
        get = (path: String) =>
          service.proxy(ResourceId("users-api"), Path.decode(path), Request.get(URL.decode(path).toOption.get).addCookie(sessionCookie(token)))
        first <- get("/users")
        second <- get("/users")
        other <- get("/users/7")
        body <- second.body.asString
        upstreamCalls <- upstream.get
      yield assertTrue(
        first.status == Status.Ok,
        second.status == Status.TooManyRequests,
        second.rawHeader("Retry-After").contains("600"),
        second.rawHeader("RateLimit-Policy").contains("\"resource-endpoint\";q=1;w=600"),
        body.isEmpty,
        other.status == Status.Ok,
        upstreamCalls == 2,
      )
    },
    test(
      "a limit the resource sets for a client of its audience refuses that client's calls to it at R3 under resource-client, and another client is served",
    ) {
      val env = new Env
      val declared = DeclaredRateLimit(
        limits = List(RateLimitWindow(limit = 1, windowSeconds = 900)),
        mode = GuardMode.Enforce,
        burst = 1,
        by = DeclaredRateLimitBy.None,
      )
      for
        _ <- env.setupDefaults()
        upstream <- Ref.make(0)
        _ <- TestClient.addRoute(Method.ANY / trailing -> handler { (_: Request) => upstream.update(_ + 1).as(Response.ok) })
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(
          Nil,
          declared = List(DeclaredLimit(owner = DeclaredOwner.Audience, selector = "web-app", limit = declared, resource = "users-api")),
        )
        limitedToken <- env.signToken(clientId = "web-app")
        freeToken <- env.signToken(clientId = "other-app")
        service = env.buildService(client, security)
        call = (token: AccessToken) =>
          service.proxy(ResourceId("users-api"), Path.decode("/users"), Request.get(URL.empty / "users").addCookie(sessionCookie(token)))
        first <- call(limitedToken)
        second <- call(limitedToken)
        free <- call(freeToken)
        body <- second.body.asString
        upstreamCalls <- upstream.get
      yield assertTrue(
        first.status == Status.Ok,
        second.status == Status.TooManyRequests,
        second.rawHeader("RateLimit-Policy").contains("\"resource-client\";q=1;w=900"),
        body.isEmpty,
        free.status == Status.Ok,
        // the refused call never reached the upstream
        upstreamCalls == 2,
      )
    },
    test("enforce: a refusal names the policy that makes the caller wait longest and spends nothing on the others") {
      val env = new Env
      val fast = shadowPolicy("edge-enforce-fast", List(RateLimitDimension.Client)).copy(
        mode = GuardMode.Enforce,
        limits = List(RateLimitWindow(limit = 1, windowSeconds = 10)),
      )
      val slow = shadowPolicy("edge-enforce-slow", List(RateLimitDimension.Subject)).copy(mode = GuardMode.Enforce)
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(List(fast, slow))
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        _ <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
        refused <- service.proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        refused.status == Status.TooManyRequests,
        refused.rawHeader("Retry-After").contains("3600"),
      )
    },
    test("a policy in shadow still answers as before, and one switched off is ignored") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.rateLimiter.update(
          List(
            shadowPolicy("edge-mode-shadow", List(RateLimitDimension.Client)),
            shadowPolicy("edge-mode-off", List(RateLimitDimension.Client)).copy(mode = GuardMode.Off),
          ),
        )
        token <- env.signToken()
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(token))
        service = env.buildService(client, security)
        responses <- ZIO.foreach(1 to 3)(_ => service.proxy(ResourceId("users-api"), Path.decode("/users"), request))
      yield assertTrue(responses.forall(_.status == Status.Ok), env.rateLimiter.names == List("edge-mode-shadow"))
    },
    test("a refresh is not counted separately: the proxied call is") {
      val env = new Env
      for
        _ <- env.setupDefaults()
        _ <- captureUpstream()
        client <- ZIO.service[Client]
        security <- ZIO.service[SecurityService]
        _ <- env.withResources(usersResource(usersEndpoint()))
        _ <- env.withPresets(preset)
        _ <- env.rateLimiter.update(List(shadowPolicy("edge-refresh", List(RateLimitDimension.Client))))
        expiredToken <- env.signToken(jti = "old-jti", ttlSeconds = 1L)
        _ <- TestClock.adjust(2.seconds)
        encryptionKey = SecretKeySpec(env.edgeConfig.security.tokenEncryption.key, "AES")
        encryptedRefresh <- security.encryptAes256("rt-secret".getBytes("UTF-8"), encryptionKey)
        now <- Clock.instant
        record = session.EdgeSessionRecord(
          publicSessionId = SessionId("sso-session-1"),
          presetId = presetId,
          accessTokenId = AccessTokenId("old-jti"),
          encryptedRefreshToken = Some(Secret(encryptedRefresh)),
          expiresAt = now.plusSeconds(3600),
          previousAccessTokenId = None,
          encryptedAccessToken = None,
          rotatedAt = None,
        )
        _ <- env.sessionRepository.claimRefresh.succeedsWith(Some(record))
        newAccessToken <- env.signToken(jti = "new-jti", ttlSeconds = 600L)
        _ <- env.ssoClient.exchangeRefreshToken.succeedsWith(
          TokenResponse(
            accessToken = newAccessToken,
            tokenType = "Bearer",
            expiresIn = 600L,
            refreshToken = Some(RefreshToken("new-refresh")),
            refreshTokenExpiresIn = Some(7200L),
            scope = None,
            idToken = None,
          ),
        )
        _ <- env.sessionRepository.create.succeedsWith(())
        request = Request.get(URL.empty / "users").addCookie(sessionCookie(expiredToken))
        response <- env.buildService(client, security).proxy(ResourceId("users-api"), Path.decode("/users"), request)
      yield assertTrue(
        response.status == Status.Ok,
        env.ssoClient.exchangeRefreshToken.calls.size == 1,
        counts(env.rateLimiter, "edge-refresh") == (1L, 0L),
      )
    },
  )
end EdgeServiceProxySpec
