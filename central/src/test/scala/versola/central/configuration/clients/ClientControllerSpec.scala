package versola.central.configuration.clients

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.audit.TestCertAuditState
import versola.central.configuration.*
import versola.central.configuration.clients.certificates.{
  ClientCertificateIssuance,
  ClientCertificateIssuanceRepository,
  ClientCertificateIssuer,
  ClientCertificateService,
  EdgeCertificateEnrollmentRepository,
}
import versola.central.configuration.edges.{EdgeId, EdgeService}
import versola.central.configuration.permissions.Permission
import versola.central.configuration.scopes.ScopeToken
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.{CellRecord, CellRegistry}
import versola.central.{CentralConfig, TestAdminAuth, TestCentralConfig}
import versola.util.audit.AuditEvents
import versola.util.http.Observability
import versola.util.theme.{BrandColor, Mode, Shape, ThemeOverrides}
import versola.util.{Base64, Base64Url, JWT, Patch, RedirectUri, RsaKeyPair, Secret, SecureRandom, SecurityService, TestCertificates}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.time.Instant
import javax.crypto.spec.SecretKeySpec

object ClientControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private val tenantId = TenantId("tenant-a")
  private val clientId = ClientId("web-app")
  private val redirectUri1 = RedirectUri("https://example.com/callback")
  private val redirectUri2 = RedirectUri("https://example.com/alt-callback")
  private val readScope = ScopeToken("read")
  private val writeScope = ScopeToken("write")
  private val readPermission = Permission("users:read")
  private val writePermission = Permission("users:write")
  private val currentSecret = Secret(Array.fill(48)(1.toByte))
  private val previousSecret = Secret(Array.fill(48)(2.toByte))
  private val rotatedSecret = Secret(Array.fill(32)(3.toByte))

  private val config = TestCentralConfig.config
  private val syncToken = Unsafe.unsafe { unsafe ?=>
    Runtime.default.unsafe
      .run(
        JWT.serialize(
          JWT.Claims("auth", "auth", List("central"), Json.Obj()),
          1.minute,
          TestCentralConfig.authSignature,
        ),
      )
      .getOrThrowFiberFailure()
  }

  private val cellKeyPair = TestCentralConfig.newKeyPair("kz-1-key")
  private val cellSyncToken = Unsafe.unsafe { unsafe ?=>
    Runtime.default.unsafe.run(TestCentralConfig.authTokenBy(cellKeyPair, cellId = Some("kz-1"))).getOrThrowFiberFailure()
  }

  private val createRequest = CreateClientRequest(
    tenantId = tenantId,
    id = clientId,
    clientName = Map("en" -> "Web App"),
    redirectUris = Set(redirectUri1),
    allowedScopes = Set(readScope),
    permissions = Set.empty,
    accessTokenTtl = 300,
    refreshTokenTtl = Some(7776000),
    theme = "default",
    authFlow = Some(AuthFlow.default),
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = false,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    authMethod = AuthMethod.client_secret,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    generateJwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    edgeSigningKey = None,
    edgeClientCertificate = None,
    template = None,
    applicationType = None,
    issueEdgeClientCertificate = false,
    enrollEdgeClientCertificate = false,
    themeOverrides = None,
    estEnrollment = false,
    partnerId = None,
  )

  /** What the web endpoint registers the general request as: its kind recorded. */
  private def registeredAsWeb(request: CreateClientRequest): CreateClientRequest =
    request.copy(template = Some(ClientTemplate(ClientKind.web)), applicationType = Some(ApplicationType.web))

  private val updateRequest = UpdateClientRequest(
    clientId = clientId,
    clientName = Some(Map("en" -> "Updated Web App")),
    redirectUris = PatchClientRedirectUris(
      add = Set(redirectUri2),
      remove = Set(redirectUri1),
    ),
    scope = PatchClientScope(
      add = Set(writeScope),
      remove = Set(readScope),
    ),
    permissions = PatchPermissions(Set.empty, Set.empty),
    accessTokenTtl = Some(900L),
    refreshTokenTtl = None,
    theme = None,
    authFlow = None,
    otpTemplateId = None,
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = None,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = None,
    dpopSigningAlgs = None,
    dpopMinRsaKeySize = None,
    authMethod = None,
    mtlsAuth = None,
    certificateBoundAccessTokens = None,
    jwks = None,
    requireSignedRequestObject = None,
    requirePushedAuthorizationRequests = None,
    edgeSigningKey = None,
    edgeClientCertificate = None,
    applicationType = None,
    themeOverrides = None,
  )

  /** A fixed registration time, so the response carries the record's own rather than
    * whatever the clock said when the fixture was built. */
  private val registeredAt = Instant.parse("2026-02-01T09:00:00Z")

  private val clients = Vector(
    OAuthClientRecord(
      id = clientId,
      tenantId = tenantId,
      clientName = Map("en" -> "Web App"),
      redirectUris = Set(redirectUri1),
      scope = Set(readScope),
      secret = Some(currentSecret),
      previousSecret = None,
      accessTokenTtl = 5.minutes,
      refreshTokenTtl = 7776000.seconds,
      permissions = Set(readPermission),
      theme = "",
      authFlow = Some(AuthFlow.default),
      otpTemplateId = "default",
      frontChannelLogoutUri = None,
      frontChannelLogoutSessionRequired = false,
      backChannelLogoutUri = None,
      logoUri = None,
      policyUri = None,
      tosUri = None,
      consentFlow =
        Some(ConsentFlow(allowPartial = true, rememberDuration = Some(14.days), requiredScopes = Set.empty, offlineAccessOptional = false)),
      dpopBoundAccessTokens = false,
      dpopSigningAlgs = Set.empty,
      dpopMinRsaKeySize = None,
      authMethod = AuthMethod.client_secret,
      mtlsAuth = None,
      certificateBoundAccessTokens = false,
      jwks = None,
      requireSignedRequestObject = false,
      requirePushedAuthorizationRequests = false,
      edgeSigningKey = None,
      edgeClientCertificate = None,
      template = Some(ClientTemplate(ClientKind.web)),
      createdAt = registeredAt,
      themeOverrides = None,
      applicationType = ApplicationType.web,
      partnerId = None,
      approval = ClientApproval.Approved,
    ),
    OAuthClientRecord(
      id = ClientId("mobile-app"),
      tenantId = tenantId,
      clientName = Map("en" -> "Mobile App"),
      redirectUris = Set(redirectUri2),
      scope = Set(writeScope),
      secret = Some(currentSecret),
      previousSecret = Some(previousSecret),
      accessTokenTtl = 10.minutes,
      refreshTokenTtl = 7776000.seconds,
      permissions = Set(writePermission),
      theme = "",
      authFlow = Some(AuthFlow.default),
      otpTemplateId = "default",
      frontChannelLogoutUri = None,
      frontChannelLogoutSessionRequired = false,
      backChannelLogoutUri = None,
      logoUri = None,
      policyUri = None,
      tosUri = None,
      consentFlow = None,
      dpopBoundAccessTokens = false,
      dpopSigningAlgs = Set.empty,
      dpopMinRsaKeySize = None,
      authMethod = AuthMethod.client_secret,
      mtlsAuth = None,
      certificateBoundAccessTokens = false,
      jwks = None,
      requireSignedRequestObject = false,
      requirePushedAuthorizationRequests = false,
      edgeSigningKey = None,
      edgeClientCertificate = None,
      template = None,
      createdAt = registeredAt,
      themeOverrides = None,
      applicationType = ApplicationType.web,
      partnerId = None,
      approval = ClientApproval.Approved,
    ),
  )

  private val createWebRequest = CreateWebClientRequest(
    tenantId = tenantId,
    id = clientId,
    clientName = Map("en" -> "Web App"),
    redirectUris = Set(redirectUri1),
    allowedScopes = Set(readScope),
    accessTokenTtl = 300,
    refreshTokenTtl = Some(7776000),
    authFlow = Some(AuthFlow.default),
    authMethod = AuthMethod.client_secret,
    issueEdgeClientCertificate = false,
    enrollEdgeClientCertificate = false,
    themeOverrides = None,
    theme = "default",
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = false,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    generateJwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    edgeSigningKey = None,
    edgeClientCertificate = None,
    estEnrollment = false,
    partnerId = None,
  )

  private val partnerTheme =
    ThemeOverrides(brand = BrandColor.parse("#112233").toOption, shape = Some(Shape.sharp), surface = None, mode = None, background = None)

  private val createNativeRequest = CreateNativeClientRequest(
    tenantId = tenantId,
    id = ClientId("device-app"),
    clientName = Map("en" -> "Device App"),
    redirectUris = Set(redirectUri1),
    allowedScopes = Set(readScope),
    accessTokenTtl = 300,
    refreshTokenTtl = Some(7776000),
    authFlow = Some(AuthFlow.default),
    authMethod = AuthMethod.none,
    issueEdgeClientCertificate = false,
    enrollEdgeClientCertificate = false,
    themeOverrides = None,
    theme = "default",
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = None,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    mtlsAuth = None,
    edgeClientCertificate = None,
    partnerId = None,
  )

  private val createServiceRequest = CreateServiceClientRequest(
    tenantId = tenantId,
    id = ClientId("batch-job"),
    clientName = Map("en" -> "Batch Job"),
    allowedScopes = Set(readScope),
    accessTokenTtl = 300,
    authMethod = AuthMethod.client_secret,
    permissions = Set.empty,
    dpopBoundAccessTokens = false,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    generateJwks = None,
    estEnrollment = false,
  )

  private val nativeRecord = clients.head.copy(
    id = ClientId("device-app"),
    template = Some(ClientTemplate(ClientKind.device)),
    applicationType = ApplicationType.native,
  )

  private val serviceRecord = clients.head.copy(
    id = ClientId("batch-job"),
    redirectUris = Set.empty,
    authFlow = None,
    template = Some(ClientTemplate(ClientKind.service)),
  )

  /** The web endpoint has no `permissions` member: they are a service client's alone. */
  private def webJson(body: String): String =
    body.fromJson[Json.Obj].map(obj => Json.Obj(obj.fields.filterNot(_._1 == "permissions")).toJson).getOrElse(body)

  // the callers and targets of the permission ceiling: `limited` holds `users:read`, `peer` the same, `rich` also `users:write`
  private val limited = versola.central.TestClients.holding("limited", tenantId, Set(readPermission))
  private val peer = versola.central.TestClients.holding("peer", tenantId, Set(readPermission))
  private val rich = versola.central.TestClients.holding("rich", tenantId, Set(readPermission, writePermission))
  private val peerRecord = serviceRecord.copy(id = peer.id, permissions = peer.permissions)
  private val richRecord = serviceRecord.copy(id = rich.id, permissions = rich.permissions)

  private def json(method: Method, kind: String, body: String): Request =
    Request(method = method, url = URL.empty / "configuration" / "clients" / kind, body = Body.fromString(body))
      .addHeader(Header.ContentType(MediaType.application.json))

  private def refusedWith(response: Response, text: String): Task[TestResult] =
    response.body.asString.map(body => assertTrue(body.contains(text)))

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  /** The real one: the secrets of a sync answer are encrypted to a key, and the tests open them with the private half. */
  private val securityLayer: ULayer[SecurityService] = ZLayer.make[SecurityService](SecureRandom.live, SecurityService.live)

  /** No certificate is ever issued here: the controller is what is under test, and the real
    * service passes a plain registration straight through to the stubbed [[OAuthClientService]]. */
  private object NoIssuances extends ClientCertificateIssuanceRepository:
    def upsert(issuance: ClientCertificateIssuance) = ZIO.unit
    def replace(issuance: ClientCertificateIssuance) = ZIO.succeed(false)
    def find(clientId: ClientId) = ZIO.none
    def delete(clientId: ClientId) = ZIO.unit
    def expiringBefore(deadline: java.time.Instant) = ZIO.succeed(Vector.empty)
    def pastRenewalMidpoint(now: Instant, renewBefore: Duration) = ZIO.succeed(0L)

  private object Enrollments:
    def apply(): EdgeCertificateEnrollmentRepository = new EdgeCertificateEnrollmentRepository:
      def enroll(clientId: ClientId, at: Instant) = ZIO.unit
      def isEnrolled(clientId: ClientId) = ZIO.succeed(false)
      def enrolledClients = ZIO.succeed(Set.empty)
      def recordIssued(clientId: ClientId, serial: String, at: Instant, edgeId: EdgeId) = ZIO.unit
      def delete(clientId: ClientId) = ZIO.unit

  private def certificates(service: OAuthClientService): ZEnvironment[ClientCertificateService] =
    ZEnvironment[ClientCertificateService](
      ClientCertificateService.Impl(
        ClientCertificateIssuer.notConfigured,
        service,
        NoIssuances,
        Enrollments(),
        config,
        AuditEvents.noop,
        TestCertAuditState.renewalFailures(),
      ),
    )

  private def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Stub[OAuthClientService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[OAuthClientService], SecurityService) => Task[TestResult] = (_, _, _) => ZIO.succeed(assertTrue(true)),
      cells: List[CellRecord] = Nil,
      caller: String = "svc",
      known: Map[ClientId, OAuthClientRecord] = Map.empty,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        service = stub[OAuthClientService]
        resourceService = stub[versola.central.configuration.resources.ResourceService]
        edgeService = stub[versola.central.configuration.edges.EdgeService]
        estService = stub[versola.central.configuration.clients.est.ClientEstService]
        _ <- estService.states.succeedsWith(Map.empty)
        tracing <- tracingLayer.build
        security <- securityLayer.build
        securityService = security.get[SecurityService]
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            (ClientController.routes @@ versola.central.audit.TestAuditHook.middleware).provideEnvironment(
              ZEnvironment[OAuthClientService](service) ++ certificates(service) ++ ZEnvironment[
                versola.central.configuration.resources.ResourceService,
              ](resourceService) ++ ZEnvironment[CentralConfig](config) ++ tracing ++ security ++
                ZEnvironment[CellRegistry](
                  TestCentralConfig.registryOf(cells*),
                ) ++ ZEnvironment[versola.central.configuration.edges.EdgeService](edgeService) ++
                ZEnvironment[versola.central.configuration.clients.est.ClientEstService](estService) ++
                ZEnvironment[versola.central.configuration.roles.RoleService](stub[versola.central.configuration.roles.RoleService]) ++
                ZEnvironment[versola.central.users.UserService](stub[versola.central.users.UserService]) ++
                ZEnvironment[versola.central.configuration.permissions.PermissionService](
                  stub[versola.central.configuration.permissions.PermissionService],
                ) ++
                versola.central.audit.TestAuditHook.silent,
            ),
          ),
        )
        _ <- service.verifySecret.succeedsWith(true)
        _ <- service.findClientFresh.returnsZIO(id =>
          ZIO.succeed(known.get(id).orElse(Option.when(id == ClientId("svc"))(versola.central.TestClients.escalating("svc")))),
        )
        _ <- resourceService.verifySecret.succeedsWith(true)
        _ <- setup(service)
        requestWithAuth = request.headers.header(Header.Authorization) match
          case None => request.addHeader(TestAdminAuth.basicAuthHeader)
          case _ => request
        response <- client.batched(
          requestWithAuth
            .updateURL(_.addQueryParams(List(
              versola.central.audit.AuditHook.ActorIdParam -> caller,
              versola.central.audit.AuditHook.ActorClientParam -> caller,
            )))
            .addHeader(Header.Accept(MediaType.application.json)),
        )
        verifyResult <- verify(response, service, securityService)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  /** What `auth` does with a secret of the answer: opens it with its own private key (`central.private-key`). */
  private def decryptSyncedSecret(value: String, securityService: SecurityService, key: RsaKeyPair = TestCentralConfig.authKeyPair): Task[Secret] =
    for
      encrypted <- ZIO.attempt(Base64.urlDecode(value))
      decrypted <- securityService.decryptRsaHybrid(encrypted, key.privateKey)
    yield Secret(decrypted)

  private case class DecryptedSyncOAuthClientRecord(
      id: String,
      clientName: Map[String, String],
      redirectUris: Set[RedirectUri],
      scope: Set[ScopeToken],
      secret: Option[Chunk[Byte]],
      previousSecret: Option[Chunk[Byte]],
      accessTokenTtl: Duration,
      frontChannelLogoutUri: Option[String],
      frontChannelLogoutSessionRequired: Boolean,
  )

  private def decryptSyncedClient(
      client: SyncOAuthClientRecord,
      securityService: SecurityService,
  ): Task[DecryptedSyncOAuthClientRecord] =
    for
      secret <- ZIO.foreach(client.secret)(decryptSyncedSecret(_, securityService))
      previousSecret <- ZIO.foreach(client.previousSecret)(decryptSyncedSecret(_, securityService))
    yield DecryptedSyncOAuthClientRecord(
      id = client.id,
      clientName = client.clientName,
      redirectUris = client.redirectUris,
      scope = client.scope,
      secret = secret.map(Chunk.fromArray),
      previousSecret = previousSecret.map(Chunk.fromArray),
      accessTokenTtl = client.accessTokenTtl,
      frontChannelLogoutUri = client.frontChannelLogoutUri,
      frontChannelLogoutSessionRequired = client.frontChannelLogoutSessionRequired,
    )

  def spec = suite("ClientController")(
    controllerTestCase(
      description = "return tenant clients with pagination params",
      request = Request.get(
        (URL.empty / "configuration" / "clients")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "offset" -> "5", "limit" -> "10")),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantClients.succeedsWith(clients),
      verify = (response, service, _) =>
        for
          payload <- response.body.asJson[GetAllClientsResponse]
          calls = service.getTenantClients.calls
        yield assertTrue(
          calls == List((tenantId, 5, Some(10))),
          payload == GetAllClientsResponse(
            List(
              OAuthClientResponse(
                id = clientId,
                clientName = Map("en" -> "Web App"),
                redirectUris = Set(redirectUri1),
                scope = Set(readScope),
                permissions = Set(readPermission),
                secretRotation = false,
                authMethod = AuthMethod.client_secret,
                accessTokenTtl = 300L,
                refreshTokenTtl = 7776000L,
                theme = "",
                authFlow = Some(AuthFlow.default),
                otpTemplateId = "default",
                frontChannelLogoutUri = None,
                frontChannelLogoutSessionRequired = false,
                backChannelLogoutUri = None,
                logoUri = None,
                policyUri = None,
                tosUri = None,
                consentFlow = Some(
                  ConsentFlowDto(
                    allowPartial = true,
                    rememberDuration = Some(14.days.toSeconds),
                    requiredScopes = Set.empty,
                    offlineAccessOptional = false,
                  ),
                ),
                dpopBoundAccessTokens = false,
                dpopSigningAlgs = Set.empty,
                dpopMinRsaKeySize = None,
                mtlsAuth = None,
                certificateBoundAccessTokens = false,
                jwks = None,
                requireSignedRequestObject = false,
                requirePushedAuthorizationRequests = false,
                template = Some(ClientTemplate(ClientKind.web)),
                createdAt = registeredAt,
                applicationType = ApplicationType.web,
                kind = ClientKind.web,
                themeOverrides = None,
                est = None,
                partnerId = None,
                approval = ClientApproval.Approved,
              ),
              OAuthClientResponse(
                id = ClientId("mobile-app"),
                clientName = Map("en" -> "Mobile App"),
                redirectUris = Set(redirectUri2),
                scope = Set(writeScope),
                permissions = Set(writePermission),
                secretRotation = true,
                authMethod = AuthMethod.client_secret,
                accessTokenTtl = 600L,
                refreshTokenTtl = 7776000L,
                theme = "",
                authFlow = Some(AuthFlow.default),
                otpTemplateId = "default",
                frontChannelLogoutUri = None,
                frontChannelLogoutSessionRequired = false,
                backChannelLogoutUri = None,
                logoUri = None,
                policyUri = None,
                tosUri = None,
                consentFlow = None,
                dpopBoundAccessTokens = false,
                dpopSigningAlgs = Set.empty,
                dpopMinRsaKeySize = None,
                mtlsAuth = None,
                certificateBoundAccessTokens = false,
                jwks = None,
                requireSignedRequestObject = false,
                requirePushedAuthorizationRequests = false,
                template = None,
                createdAt = registeredAt,
                applicationType = ApplicationType.web,
                kind = ClientKind.web,
                themeOverrides = None,
                est = None,
                partnerId = None,
                approval = ClientApproval.Approved,
              ),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "use default offset and empty limit when pagination params are absent",
      request = Request.get(
        (URL.empty / "configuration" / "clients")
          .addQueryParam("tenantId", tenantId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantClients.succeedsWith(Vector.empty),
      verify = (response, service, _) =>
        for
          payload <- response.body.asJson[GetAllClientsResponse]
        yield assertTrue(
          service.getTenantClients.calls == List((tenantId, 0, None)),
          payload == GetAllClientsResponse(Nil),
        ),
    ),
    controllerTestCase(
      description = "return synced tenant clients with encrypted secrets for authorized service token",
      request = Request.get(
        (URL.empty / "configuration" / "clients" / "sync")
          .addQueryParam("tenantId", tenantId.toString),
      ).addHeader(Header.Authorization.Bearer(syncToken)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getClientsForSync.succeedsWith(clients),
      verify = (response, service, securityService) =>
        for
          payload <- response.body.asJson[GetOAuthClientsSyncResponse]
          decryptedClients <- ZIO.foreach(payload.clients)(decryptSyncedClient(_, securityService))
        yield assertTrue(
          service.getClientsForSync.calls == List(None),
          decryptedClients == Vector(
            DecryptedSyncOAuthClientRecord(
              id = clientId.toString,
              clientName = Map("en" -> "Web App"),
              redirectUris = Set(redirectUri1),
              scope = Set(readScope),
              secret = Some(Chunk.fromArray(currentSecret)),
              previousSecret = None,
              accessTokenTtl = 5.minutes,
              frontChannelLogoutUri = None,
              frontChannelLogoutSessionRequired = false,
            ),
            DecryptedSyncOAuthClientRecord(
              id = "mobile-app",
              clientName = Map("en" -> "Mobile App"),
              redirectUris = Set(redirectUri2),
              scope = Set(writeScope),
              secret = Some(Chunk.fromArray(currentSecret)),
              previousSecret = Some(Chunk.fromArray(previousSecret)),
              accessTokenTtl = 10.minutes,
              frontChannelLogoutUri = None,
              frontChannelLogoutSessionRequired = false,
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "encrypt the synced secrets to the caller's key only: another auth's private key opens none of them",
      request = Request.get(
        (URL.empty / "configuration" / "clients" / "sync")
          .addQueryParam("tenantId", tenantId.toString),
      ).addHeader(Header.Authorization.Bearer(syncToken)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getClientsForSync.succeedsWith(clients),
      verify = (response, _, securityService) =>
        for
          payload <- response.body.asJson[GetOAuthClientsSyncResponse]
          secrets = payload.clients.flatMap(client => client.secret.toList ++ client.previousSecret.toList)
          withOwnKey <- ZIO.foreach(secrets)(decryptSyncedSecret(_, securityService).either)
          withOthersKey <- ZIO.foreach(secrets)(decryptSyncedSecret(_, securityService, TestCentralConfig.foreignKeyPair).either)
        yield assertTrue(
          secrets.nonEmpty,
          withOwnKey.forall(_.isRight),
          withOthersKey.forall(_.isLeft),
        ),
    ),
    controllerTestCase(
      description = "seal the secrets of one answer under one wrapped key, so the caller unwraps once: every secret differs after it",
      request = Request.get(
        (URL.empty / "configuration" / "clients" / "sync")
          .addQueryParam("tenantId", tenantId.toString),
      ).addHeader(Header.Authorization.Bearer(syncToken)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getClientsForSync.succeedsWith(clients),
      verify = (response, _, _) =>
        for
          payload <- response.body.asJson[GetOAuthClientsSyncResponse]
          secrets = payload.clients.flatMap(client => client.secret.toList ++ client.previousSecret.toList).map(Base64.urlDecode)
          // 256 bytes: the session key wrapped to the 2048-bit key of the test's auth
          wrapped = secrets.map(_.take(256).toVector).distinct
          sealedParts = secrets.map(_.drop(256).toVector).distinct
        yield assertTrue(secrets.size >= 2, wrapped.size == 1, sealedParts.size == secrets.size),
    ),
    controllerTestCase(
      description =
        "encrypt the synced secrets of a registered cell to that cell's key: neither the configured auth's key nor another cell's opens them",
      request = Request.get(
        (URL.empty / "configuration" / "clients" / "sync")
          .addQueryParam("tenantId", tenantId.toString),
      ).addHeader(Header.Authorization.Bearer(cellSyncToken)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getClientsForSync.succeedsWith(clients),
      cells = List(TestCentralConfig.cellRecord("kz-1", cellKeyPair)),
      verify = (response, _, securityService) =>
        for
          payload <- response.body.asJson[GetOAuthClientsSyncResponse]
          secrets = payload.clients.flatMap(client => client.secret.toList ++ client.previousSecret.toList)
          withCellKey <- ZIO.foreach(secrets)(decryptSyncedSecret(_, securityService, cellKeyPair).either)
          withConfiguredKey <- ZIO.foreach(secrets)(decryptSyncedSecret(_, securityService, TestCentralConfig.authKeyPair).either)
          withOthersKey <- ZIO.foreach(secrets)(decryptSyncedSecret(_, securityService, TestCentralConfig.foreignKeyPair).either)
        yield assertTrue(
          secrets.nonEmpty,
          withCellKey.forall(_.isRight),
          withConfiguredKey.forall(_.isLeft),
          withOthersKey.forall(_.isLeft),
        ),
    ),
    controllerTestCase(
      description = "carry a client's theme overrides to auth in the sync response and to the console in the list",
      request = Request.get(
        (URL.empty / "configuration" / "clients" / "sync")
          .addQueryParam("tenantId", tenantId.toString),
      ).addHeader(Header.Authorization.Bearer(syncToken)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getClientsForSync.succeedsWith(Vector(clients.head.copy(themeOverrides = Some(partnerTheme)), clients(1))),
      verify = (response, _, _) =>
        for
          payload <- response.body.asJson[GetOAuthClientsSyncResponse]
        yield assertTrue(payload.clients.map(_.themeOverrides) == Vector(Some(partnerTheme), None)),
    ),
    controllerTestCase(
      description = "list a client's theme overrides",
      request = Request.get((URL.empty / "configuration" / "clients").addQueryParam("tenantId", tenantId.toString)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantClients.succeedsWith(Vector(clients.head.copy(themeOverrides = Some(partnerTheme)))),
      verify = (response, _, _) =>
        for
          payload <- response.body.asJson[GetAllClientsResponse]
        yield assertTrue(payload.clients.map(_.themeOverrides) == List(Some(partnerTheme))),
    ),
    controllerTestCase(
      description = "reject synced tenant clients request without service token",
      request = Request.get(
        (URL.empty / "configuration" / "clients" / "sync")
          .addQueryParam("tenantId", tenantId),
      ),
      expectedStatus = Status.Unauthorized,
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(service.getClientsForSync.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "create client and return encoded secret",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(createRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service =>
        service.registerClient.succeedsWith(RegisteredClient(Some(rotatedSecret), registeredAt, None)),
      verify = (response, service, _) =>
        for
          body <- response.body.asJson[CreateClientResponse]
        yield assertTrue(
          service.registerClient.calls == List((registeredAsWeb(createRequest), None, true, ClientApproval.Approved, false)),
          // The registration time is the service's, handed back as it recorded it.
          body == CreateClientResponse(Some(Base64Url.encode(rotatedSecret)), registeredAt, None),
        ),
    ),
    controllerTestCase(
      description = "create client returns 400 when both logout URIs are configured",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(createRequest.copy(
          frontChannelLogoutUri = Some("https://example.com/front-logout"),
          backChannelLogoutUri = Some("https://example.com/back-logout"),
        ).toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service, _) =>
        ZIO.succeed(
          assertTrue(service.registerClient.calls.isEmpty),
        ),
    ),
    controllerTestCase(
      description = "create client returns 409 when the client id already exists",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(createRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Conflict,
      setup = service =>
        service.registerClient.failsWith(ClientAlreadyExists(clientId)),
    ),
    controllerTestCase(
      description = "create client returns 400 when the consent screen URI is invalid",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(createRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      setup = service =>
        service.registerClient.failsWith(InvalidConsentUri("policyUri", "must be an absolute https URL")),
      verify = (response, _, _) =>
        for body <- response.body.asString
        yield assertTrue(body == "Invalid policyUri: must be an absolute https URL"),
    ),
    controllerTestCase(
      description = "create client returns 400 when the registration configuration is invalid",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(createRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      setup = service =>
        service.registerClient.failsWith(InvalidRegistrationConfiguration(clientId, "registration must start with OTP verification")),
      verify = (response, _, _) =>
        for body <- response.body.asString
        yield assertTrue(body == "Invalid registration configuration: registration must start with OTP verification"),
    ),
    controllerTestCase(
      description = "create client surfaces an unexpected failure as 500 Internal Server Error",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(createRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.InternalServerError,
      setup = service =>
        service.registerClient.failsWith(RuntimeException("boom")),
    ),
    controllerTestCase(
      description = "update client and return no content",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(updateRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.findClient.succeedsWith(clients.headOption) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(
          assertTrue(service.updateClient.calls == List((updateRequest, true, false, false))),
        ),
    ),
    controllerTestCase(
      description = "update client returns 400 when both logout URIs are configured",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(updateRequest.copy(
          frontChannelLogoutUri = Some(Patch.Modified("https://example.com/front-logout")),
          backChannelLogoutUri = Some(Patch.Modified("https://example.com/back-logout")),
        ).toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service, _) =>
        ZIO.succeed(
          assertTrue(service.updateClient.calls.isEmpty),
        ),
    ),
    controllerTestCase(
      description = "update client succeeds when setting only one logout URI",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(updateRequest.copy(
          frontChannelLogoutUri = Some(Patch.Modified("https://example.com/front-logout")),
        ).toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.findClient.succeedsWith(clients.headOption) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(
          assertTrue(service.updateClient.calls.nonEmpty),
        ),
    ),
    // Gap: isSettingValue's `case Patch.Deleted => false` branch is only reached when a logout
    // URI patch is explicitly nulled out; every other test either omits the field or sets it
    // to a value (Patch.Modified).
    controllerTestCase(
      description = "update client succeeds when clearing a single logout URI via null patch",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(updateRequest.copy(
          frontChannelLogoutUri = Some(Patch.Deleted),
        ).toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.findClient.succeedsWith(clients.headOption) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(
          assertTrue(service.updateClient.calls == List((updateRequest.copy(frontChannelLogoutUri = Some(Patch.Deleted)), true, false, false))),
        ),
    ),
    controllerTestCase(
      description = "update client returns 400 when the consent screen URI is invalid",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(updateRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      setup = service =>
        service.findClient.succeedsWith(clients.headOption) *> service.updateClient.failsWith(InvalidConsentUri(
          "policyUri",
          "must be an absolute https URL",
        )),
      verify = (response, _, _) =>
        for body <- response.body.asString
        yield assertTrue(body == "Invalid policyUri: must be an absolute https URL"),
    ),
    controllerTestCase(
      description = "update client returns 400 when the registration configuration is invalid",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(updateRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      setup = service =>
        service.findClient.succeedsWith(clients.headOption) *> service.updateClient.failsWith(InvalidRegistrationConfiguration(
          clientId,
          "registration must start with OTP verification",
        )),
      verify = (response, _, _) =>
        for body <- response.body.asString
        yield assertTrue(body == "Invalid registration configuration: registration must start with OTP verification"),
    ),
    controllerTestCase(
      description = "update client surfaces an unexpected failure as 500 Internal Server Error",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "clients" / "web",
        body = Body.fromString(webJson(updateRequest.toJson)),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.InternalServerError,
      setup = service =>
        service.findClient.succeedsWith(clients.headOption) *> service.updateClient.failsWith(RuntimeException("boom")),
    ),
    controllerTestCase(
      description = "rotate client secret and return encoded value",
      request = Request(
        method = Method.POST,
        url = (URL.empty / "configuration" / "clients" / "rotate-secret")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "clientId" -> clientId.toString)),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.rotateClientSecret.succeedsWith(rotatedSecret),
      verify = (response, service, _) =>
        for
          body <- response.body.asJson[RotateSecretResponse]
        yield assertTrue(
          service.rotateClientSecret.calls == List(clientId),
          body == RotateSecretResponse(Base64Url.encode(rotatedSecret)),
        ),
    ),
    controllerTestCase(
      description = "rotate client secret returns 409 for a native client",
      request = Request(
        method = Method.POST,
        url = (URL.empty / "configuration" / "clients" / "rotate-secret")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "clientId" -> clientId.toString)),
      ),
      expectedStatus = Status.Conflict,
      setup = service =>
        service.rotateClientSecret.failsWith(ClientHasNoSecret(clientId)),
      verify = (response, _, _) =>
        for body <- response.body.asString
        yield assertTrue(body == s"Client '$clientId' has no secret"),
    ),
    controllerTestCase(
      description = "delete previous client secret returns 409 for a native client",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "clients" / "previous-secret")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "clientId" -> clientId.toString)),
      ),
      expectedStatus = Status.Conflict,
      setup = service =>
        service.deletePreviousClientSecret.failsWith(ClientHasNoSecret(clientId)),
    ),
    controllerTestCase(
      description = "delete previous client secret",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "clients" / "previous-secret")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "clientId" -> clientId.toString)),
      ),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.deletePreviousClientSecret.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(
          assertTrue(service.deletePreviousClientSecret.calls == List(clientId)),
        ),
    ),
    controllerTestCase(
      description = "delete client",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "clients")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "clientId" -> clientId.toString)),
      ),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.deleteClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(
          assertTrue(service.deleteClient.calls == List(clientId)),
        ),
    ),

    // One registration and one update per kind of client.
    controllerTestCase(
      description = "register a web client: the kind is recorded and the application type is web",
      request = json(Method.POST, "web", createWebRequest.toJson),
      expectedStatus = Status.Created,
      setup = _.registerClient.succeedsWith(RegisteredClient(Some(rotatedSecret), registeredAt, None)),
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(
          service.registerClient.calls == List((createWebRequest.toCreateClientRequest, None, true, ClientApproval.Approved, false)),
          createWebRequest.toCreateClientRequest.template == Some(ClientTemplate(ClientKind.web)),
          createWebRequest.toCreateClientRequest.applicationType == Some(ApplicationType.web),
        )),
    ),
    controllerTestCase(
      description = "register a web client without a credential is refused: a web client is confidential",
      request = json(Method.POST, "web", createWebRequest.copy(authMethod = AuthMethod.none).toJson),
      expectedStatus = Status.BadRequest,
      verify = (response, service, _) =>
        refusedWith(response, "web client is confidential").map(_ && assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "register a web client without a redirect URI is refused",
      request = json(Method.POST, "web", createWebRequest.copy(redirectUris = Set.empty).toJson),
      expectedStatus = Status.BadRequest,
      verify = (response, service, _) =>
        refusedWith(response, "redirect URI").map(_ && assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "register a public native client: it cannot bind to a certificate or sign a request object, and DPoP is its own choice",
      request = json(Method.POST, "native", createNativeRequest.toJson),
      expectedStatus = Status.Created,
      setup = _.registerClient.succeedsWith(RegisteredClient(None, registeredAt, None)),
      verify = (_, service, _) =>
        ZIO.succeed:
          val registered = service.registerClient.calls.map(_._1)
          assertTrue(
            registered.map(_.dpopBoundAccessTokens) == List(false),
            registered.map(_.certificateBoundAccessTokens) == List(false),
            registered.map(_.requireSignedRequestObject) == List(false),
            registered.map(_.applicationType) == List(Some(ApplicationType.native)),
            registered.map(_.template) == List(Some(ClientTemplate(ClientKind.device))),
          ),
    ),
    controllerTestCase(
      description = "register a native client with a shared secret is refused",
      request = json(Method.POST, "native", createNativeRequest.copy(authMethod = AuthMethod.client_secret).toJson),
      expectedStatus = Status.BadRequest,
      verify = (response, service, _) =>
        refusedWith(response, "public (none) or fronted by edge").map(_ && assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a native request that names a setting its kind fixes (PAR) is refused, not silently overridden",
      request = json(
        Method.POST,
        "native",
        createNativeRequest.toJson.stripSuffix("}") + ""","requirePushedAuthorizationRequests":false}""",
      ),
      expectedStatus = Status.BadRequest,
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "register a service client: no redirect URIs, sign-in flow or refresh token",
      request = json(Method.POST, "service", createServiceRequest.toJson),
      expectedStatus = Status.Created,
      setup = _.registerClient.succeedsWith(RegisteredClient(Some(rotatedSecret), registeredAt, None)),
      verify = (_, service, _) =>
        ZIO.succeed:
          val registered = service.registerClient.calls.map(_._1)
          assertTrue(
            registered.map(_.redirectUris) == List(Set.empty[RedirectUri]),
            registered.map(_.authFlow) == List(None),
            registered.map(_.refreshTokenTtl) == List(None),
            registered.map(_.requirePushedAuthorizationRequests) == List(false),
            registered.map(_.template) == List(Some(ClientTemplate(ClientKind.service))),
          ),
    ),
    controllerTestCase(
      description = "register a service client that does not authenticate is refused",
      request = json(Method.POST, "service", createServiceRequest.copy(authMethod = AuthMethod.none).toJson),
      expectedStatus = Status.BadRequest,
      verify = (response, service, _) =>
        refusedWith(response, "must authenticate").map(_ && assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "update a web client at the web endpoint",
      request = json(Method.PUT, "web", UpdateWebClientRequest.of(clientId).copy(accessTokenTtl = Some(900L)).toJson),
      expectedStatus = Status.NoContent,
      setup = service => service.findClient.succeedsWith(clients.headOption) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(
          service.updateClient.calls == List((
            UpdateWebClientRequest.of(clientId).copy(accessTokenTtl = Some(900L)).toUpdateClientRequest,
            true,
            false,
            false,
          )),
        )),
    ),
    controllerTestCase(
      description = "update a native client at the web endpoint is a conflict: a client's kind cannot change",
      request = json(Method.PUT, "web", UpdateWebClientRequest.of(nativeRecord.id).copy(accessTokenTtl = Some(900L)).toJson),
      expectedStatus = Status.Conflict,
      setup = _.findClient.succeedsWith(Some(nativeRecord)),
      verify = (response, service, _) =>
        refusedWith(response, "/configuration/clients/native").map(_ && assertTrue(service.updateClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "update an unknown client at a typed endpoint is not found",
      request = json(Method.PUT, "service", UpdateServiceClientRequest.of(ClientId("missing")).toJson),
      expectedStatus = Status.NotFound,
      setup = _.findClient.succeedsWith(None),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.updateClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "update a web client cannot remove its last redirect URI",
      request = json(
        Method.PUT,
        "web",
        UpdateWebClientRequest.of(clientId).copy(redirectUris = PatchClientRedirectUris(Set.empty, Set(redirectUri1))).toJson,
      ),
      expectedStatus = Status.BadRequest,
      setup = _.findClient.succeedsWith(clients.headOption),
      verify = (response, service, _) =>
        refusedWith(response, "at least one redirect URI").map(_ && assertTrue(service.updateClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "register a web client with theme overrides: they reach the registration, and the body names them as the console sends them",
      request = json(Method.POST, "web", createWebRequest.copy(themeOverrides = Some(partnerTheme)).toJson),
      expectedStatus = Status.Created,
      setup = _.registerClient.succeedsWith(RegisteredClient(Some(rotatedSecret), registeredAt, None)),
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(
          service.registerClient.calls.map(_._1.themeOverrides) == List(Some(partnerTheme)),
          createWebRequest.copy(themeOverrides = Some(partnerTheme)).toJson.contains(""""themeOverrides":{"brand":"#112233","shape":"sharp"}"""),
        )),
    ),
    controllerTestCase(
      description = "register a native client with theme overrides",
      request = json(Method.POST, "native", createNativeRequest.copy(themeOverrides = Some(partnerTheme)).toJson),
      expectedStatus = Status.Created,
      setup = _.registerClient.succeedsWith(RegisteredClient(None, registeredAt, None)),
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(service.registerClient.calls.map(_._1.themeOverrides) == List(Some(partnerTheme)))),
    ),
    controllerTestCase(
      description = "update a web client's theme overrides; an empty value is passed on to clear them",
      request = json(
        Method.PUT,
        "web",
        UpdateWebClientRequest.of(clientId).copy(themeOverrides =
          Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)),
        ).toJson,
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.findClient.succeedsWith(clients.headOption) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(service.updateClient.calls.map(_._1.themeOverrides) == List(Some(ThemeOverrides(
          brand = None,
          shape = None,
          surface = None,
          mode = None,
          background = None,
        ))))),
    ),
    controllerTestCase(
      description = "update a native client's theme overrides",
      request = json(Method.PUT, "native", UpdateNativeClientRequest.of(nativeRecord.id).copy(themeOverrides = Some(partnerTheme)).toJson),
      expectedStatus = Status.NoContent,
      setup = service => service.findClient.succeedsWith(Some(nativeRecord)) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(service.updateClient.calls.map(_._1.themeOverrides) == List(Some(partnerTheme)))),
    ),
    controllerTestCase(
      description = "update a native client fronted by edge brings what its kind fixes up with it, whatever it was stored as",
      request = json(Method.PUT, "native", UpdateNativeClientRequest.of(nativeRecord.id).copy(accessTokenTtl = Some(3600L)).toJson),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.findClient.succeedsWith(
          Some(nativeRecord.copy(authMethod = AuthMethod.tls_client_auth, dpopBoundAccessTokens = false, requirePushedAuthorizationRequests = false)),
        ) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed:
          val sent = service.updateClient.calls.map(_._1)
          assertTrue(
            sent.map(_.dpopBoundAccessTokens) == List(Some(true)),
            sent.map(_.certificateBoundAccessTokens) == List(Some(false)),
            sent.map(_.requirePushedAuthorizationRequests) == List(Some(true)),
          ),
    ),
    controllerTestCase(
      description = "a web or native request that names permissions is refused: they are a service client's alone",
      request = json(Method.POST, "web", createWebRequest.toJson.stripSuffix("}") + ""","permissions":["users:read"]}"""),
      expectedStatus = Status.BadRequest,
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "update a service client at the service endpoint",
      request = json(Method.PUT, "service", UpdateServiceClientRequest.of(serviceRecord.id).copy(accessTokenTtl = Some(600L)).toJson),
      expectedStatus = Status.NoContent,
      setup = service => service.findClient.succeedsWith(Some(serviceRecord)) *> service.updateClient.succeedsWith(()),
      verify = (_, service, _) =>
        ZIO.succeed(assertTrue(service.updateClient.calls.map(_._1.accessTokenTtl) == List(Some(600L)))),
    ),
    // The ceiling of the role-grant guard on the permissions of a client: a client token is what holds them.
    controllerTestCase(
      description = "a service client is registered with permissions the caller holds",
      request = json(Method.POST, "service", createServiceRequest.copy(permissions = Set(readPermission)).toJson),
      expectedStatus = Status.Created,
      setup = _.registerClient.succeedsWith(RegisteredClient(Some(rotatedSecret), registeredAt, None)),
      caller = "limited",
      known = Map(limited.id -> limited),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.registerClient.calls.map(_._1.permissions) == List(Set(readPermission)))),
    ),
    controllerTestCase(
      description = "a service client is not registered with a permission the caller does not hold, and nothing is written",
      request = json(Method.POST, "service", createServiceRequest.copy(permissions = Set(readPermission, writePermission)).toJson),
      expectedStatus = Status.Forbidden,
      caller = "limited",
      known = Map(limited.id -> limited),
      verify = (response, service, _) =>
        refusedWith(response, "users:write").map(_ && assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a client is not registered with a permission by a caller that holds `access:escalate` for it: it is not held to the ceiling",
      request = json(Method.POST, "service", createServiceRequest.copy(permissions = Set(readPermission, writePermission)).toJson),
      expectedStatus = Status.Created,
      setup = _.registerClient.succeedsWith(RegisteredClient(Some(rotatedSecret), registeredAt, None)),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.registerClient.calls.size == 1)),
    ),
    controllerTestCase(
      description = "a client that is a caller is held to the permissions of its own record when it registers a client",
      request = json(Method.POST, "service", createServiceRequest.copy(permissions = Set(writePermission)).toJson),
      expectedStatus = Status.Forbidden,
      caller = "limited",
      known = Map(limited.id -> limited),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.registerClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a service client may be given a permission the caller holds",
      request = json(
        Method.PUT,
        "service",
        UpdateServiceClientRequest.of(peer.id).copy(permissions = PatchPermissions(Set(readPermission), Set.empty)).toJson,
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.findClient.succeedsWith(Some(peerRecord)) *> service.updateClient.succeedsWith(()),
      caller = "limited",
      known = Map(limited.id -> limited, peer.id -> peer),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.updateClient.calls.size == 1)),
    ),
    controllerTestCase(
      description = "a service client is not given a permission the caller does not hold",
      request = json(
        Method.PUT,
        "service",
        UpdateServiceClientRequest.of(peer.id).copy(permissions = PatchPermissions(Set(writePermission), Set.empty)).toJson,
      ),
      expectedStatus = Status.Forbidden,
      setup = service => service.findClient.succeedsWith(Some(peerRecord)) *> service.updateClient.succeedsWith(()),
      caller = "limited",
      known = Map(limited.id -> limited, peer.id -> peer),
      verify = (response, service, _) => refusedWith(response, "users:write").map(_ && assertTrue(service.updateClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a service client that holds more than the caller is not changed, even when the change names no permission",
      request = json(Method.PUT, "service", UpdateServiceClientRequest.of(rich.id).copy(accessTokenTtl = Some(600L)).toJson),
      expectedStatus = Status.Forbidden,
      setup = service => service.findClient.succeedsWith(Some(richRecord)) *> service.updateClient.succeedsWith(()),
      caller = "limited",
      known = Map(limited.id -> limited, rich.id -> rich),
      verify = (response, service, _) => refusedWith(response, "users:write").map(_ && assertTrue(service.updateClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "the secret of a client that holds more than the caller is not rotated",
      request = Request(
        method = Method.POST,
        url = (URL.empty / "configuration" / "clients" / "rotate-secret").addQueryParams(Map("clientId" -> rich.id.toString)),
      ),
      expectedStatus = Status.Forbidden,
      setup = _.rotateClientSecret.succeedsWith(rotatedSecret),
      caller = "limited",
      known = Map(limited.id -> limited, rich.id -> rich),
      verify = (response, service, _) => refusedWith(response, "users:write").map(_ && assertTrue(service.rotateClientSecret.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "the secret of a client that holds what the caller holds is rotated",
      request = Request(
        method = Method.POST,
        url = (URL.empty / "configuration" / "clients" / "rotate-secret").addQueryParams(Map("clientId" -> peer.id.toString)),
      ),
      expectedStatus = Status.Ok,
      setup = _.rotateClientSecret.succeedsWith(rotatedSecret),
      caller = "limited",
      known = Map(limited.id -> limited, peer.id -> peer),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.rotateClientSecret.calls == List(peer.id))),
    ),
    controllerTestCase(
      description = "a client that holds more than the caller is not deleted",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "clients").addQueryParams(Map("clientId" -> rich.id.toString)),
      ),
      expectedStatus = Status.Forbidden,
      setup = _.deleteClient.succeedsWith(()),
      caller = "limited",
      known = Map(limited.id -> limited, rich.id -> rich),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.deleteClient.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a client that holds more than the caller is deleted by a caller that holds `access:escalate`",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "clients").addQueryParams(Map("clientId" -> rich.id.toString)),
      ),
      expectedStatus = Status.NoContent,
      setup = _.deleteClient.succeedsWith(()),
      known = Map(rich.id -> rich),
      verify = (_, service, _) => ZIO.succeed(assertTrue(service.deleteClient.calls == List(rich.id))),
    ),
    controllerTestCase(
      description = "a client nobody has registered is not refused by the guard: the route answers for it",
      request = json(Method.PUT, "service", UpdateServiceClientRequest.of(ClientId("nobody")).copy(accessTokenTtl = Some(600L)).toJson),
      expectedStatus = Status.NotFound,
      setup = _.findClient.succeedsWith(None),
      caller = "limited",
      known = Map(limited.id -> limited),
    ),
    test("a native update request has no field for what the kind fixes, and cannot move the client's method") {
      val fixed = Set("certificateBoundAccessTokens", "requirePushedAuthorizationRequests", "requireSignedRequestObject", "authMethod", "jwks")
      val written = UpdateNativeClientRequest.of(nativeRecord.id).toJson
      assertTrue(fixed.forall(field => !written.contains(s""""$field""""))) &&
      assertTrue(UpdateNativeClientRequest.of(nativeRecord.id).toUpdateClientRequest.authMethod.isEmpty)
    },
  )
