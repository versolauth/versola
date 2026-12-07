package versola.central.configuration.resources

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestClients
import versola.central.audit.{AuditHook, TestAuditHook}
import versola.central.configuration.clients.OAuthClientService
import versola.central.configuration.permissions.PermissionService
import versola.central.configuration.roles.RoleService
import versola.central.users.UserService
import versola.central.configuration.*
import versola.central.configuration.clients.ClientId
import versola.central.configuration.edges.EdgeGroup
import versola.central.configuration.edges.EdgeGroupKind
import versola.central.configuration.edges.{EdgeId, EdgeRecord, EdgeService}
import versola.central.configuration.tenants.TenantId
import versola.central.{CentralConfig, TestAdminAuth, TestCentralConfig}
import versola.util.http.DeclaredRateLimitBy
import versola.util.http.{DeclaredRateLimit, GuardMode, Observability, RateLimitWindow}
import versola.util.{Base64Url, JWT, RsaKeyPair, Secret, SecurityService}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.{RSAPrivateKey, RSAPublicKey}
import java.util.UUID

object ResourceControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private def endpointId(value: String): ResourceEndpointId = ResourceEndpointId(UUID.fromString(value))

  private val tenantId = TenantId("tenant-a")
  private val resourceId = ResourceId("users-api")
  private val audience = List(ClientId("test-client"))
  private val usersListEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000301")
  private val usersCreateEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000302")
  private val usersMeEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000303")
  private val allow = Some("token.role == 'admin' || token.department == 'support'")
  private val denyAware = Some("token.country != 'blocked'")
  private val numericAllow = Some("request.attempt >= 1")
  private val inject = Vector(InjectRule(InjectTarget.header, "x-user", "token.sub"))

  private val createRequestBody = CreateResourceRequest(
    tenantId = tenantId,
    resourceId = resourceId,
    resource = ResourceUri("https://api.example.com"),
    audience = audience,
    endpoints = Vector(
      CreateResourceEndpointRequest(
        usersListEndpointId,
        "/users",
        "GET",
        true,
        allow,
        inject,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
      CreateResourceEndpointRequest(
        usersCreateEndpointId,
        "/users",
        "POST",
        false,
        denyAware,
        Vector.empty,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
    ),
    internal = false,
    audienceRateLimits = Nil,
    partnerId = None,
  )

  private val createRequestBodyWithNumericRule = CreateResourceRequest(
    tenantId = tenantId,
    resourceId = resourceId,
    resource = ResourceUri("https://api.example.com"),
    audience = audience,
    endpoints = Vector(
      CreateResourceEndpointRequest(
        usersListEndpointId,
        "/users",
        "GET",
        true,
        numericAllow,
        Vector.empty,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
    ),
    internal = false,
    audienceRateLimits = Nil,
    partnerId = None,
  )

  private val updateRequestBody = UpdateResourceRequest(
    resourceId = resourceId,
    resource = Some(ResourceUri("https://api.internal.example.com")),
    audience = PatchAudience(add = audience.toSet, remove = Set.empty),
    deleteEndpoints = Set(usersCreateEndpointId),
    createEndpoints = Vector(
      CreateResourceEndpointRequest(
        usersMeEndpointId,
        "/users/me",
        "GET",
        true,
        allow,
        inject,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
    ),
    audienceRateLimits = None,
  )

  private val resourceRecords = Vector(
    ResourceRecord(
      tenantId = tenantId,
      resourceId = resourceId,
      resource = createRequestBody.resource,
      audience = audience,
      endpoints = Vector(
        ResourceEndpointRecord(usersCreateEndpointId, "/users/me", "POST", false, denyAware, Vector.empty, None, None, None, rateLimit = None),
        ResourceEndpointRecord(usersListEndpointId, "/users", "GET", true, allow, inject, None, None, None, rateLimit = None),
      ),
      secret = None,
      previousSecret = None,
      audienceRateLimits = Nil,
      partnerId = None,
    ),
  )
  private val limit = DeclaredRateLimit(
    limits = List(RateLimitWindow(limit = 60, windowSeconds = 60)),
    burst = 10,
    mode = GuardMode.Enforce,
    by = DeclaredRateLimitBy.None,
  )
  private val syncSecret = Secret(Array.fill(32)(7.toByte))
  private val previousSyncSecret = Secret(Array.fill(32)(8.toByte))
  private val edgeId = EdgeId("edge-1")
  private val edgeKeyPair =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    val pair = generator.generateKeyPair()
    RsaKeyPair(
      keyId = "resource-controller-edge-key",
      publicKey = pair.getPublic.asInstanceOf[RSAPublicKey],
      privateKey = pair.getPrivate.asInstanceOf[RSAPrivateKey],
    )
  private val edgeRecord = EdgeRecord(
    edgeId,
    Some(edgeKeyPair.toPublicJwk),
    None,
    requireDpopNonce = true,
    overloadPolicy = None,
    accessLogPolicy = None,
    rateLimitPolicies = None,
    policyMeta = None,
    groupId = EdgeGroup.DefaultId,
    groupKind = EdgeGroupKind.FirstParty,
    publicUrl = None,
  )

  private val config = TestCentralConfig.config

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](Tracing.live(logAnnotated = false), OpenTelemetry.contextZIO, ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")))

  private val securityLayer: ULayer[SecurityService] =
    ZLayer.succeed(new SecurityService:
      override def encryptAes256(data: Array[Byte], key: javax.crypto.SecretKey) = ZIO.succeed(data)
      override def decryptAes256(data: Array[Byte], key: javax.crypto.SecretKey) = ZIO.succeed(data)
      override def encryptRsa(data: Array[Byte], key: java.security.PublicKey) = ZIO.dieMessage("Unused in test")
      override def decryptRsa(data: Array[Byte], key: java.security.PrivateKey) = ZIO.dieMessage("Unused in test")
      override def mac(secret: versola.util.Secret, key: Array[Byte]) = ZIO.dieMessage("Unused in test")
      override def hashPassword(password: versola.util.Secret, salt: versola.util.Salt, pepper: versola.util.Secret.Bytes16) =
        ZIO.dieMessage("Unused in test")
      override def generateRsaKeyPair = ZIO.dieMessage("Unused in test")
      override def generateEcKeyPair = ZIO.dieMessage("Unused in test"))

  private def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Stub[ResourceService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[ResourceService]) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        service = stub[ResourceService]
        edgeService = stub[EdgeService]
        clients = stub[OAuthClientService]
        permissions = stub[PermissionService]
        tracing <- tracingLayer.build
        security <- securityLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            (ResourceController.routes @@ TestAuditHook.middleware).provideEnvironment(
              ZEnvironment[ResourceService](service) ++ ZEnvironment[CentralConfig](config) ++ tracing ++ security ++
                ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[RoleService](stub[RoleService]) ++ ZEnvironment[UserService](stub[UserService]) ++
                ZEnvironment[OAuthClientService](clients) ++ ZEnvironment[PermissionService](permissions) ++
                TestAuditHook.silent,
            ),
          ),
        )
        _ <- clients.findClientFresh.succeedsWith(Some(TestClients.escalating("svc")))
        _ <- permissions.getNamedEndpoints.succeedsWith(Set.empty)
        _ <- service.findResource.succeedsWith(None)
        _ <- service.verifySecret.succeedsWith(true)
        _ <- setup(service)
        requestWithAuth = request.headers.header(Header.Authorization) match
          case None => request.addHeader(TestAdminAuth.basicAuthHeader)
          case _ => request
        response <- client.batched(
          requestWithAuth.updateURL(_.addQueryParams(List(AuditHook.ActorIdParam -> "svc", AuditHook.ActorClientParam -> "svc")))
            .addHeader(Header.Accept(MediaType.application.json)),
        )
        verifyResult <- verify(response, service)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  private def decodeJsonBody[A: JsonDecoder](response: Response): Task[A] =
    response.body.asString
      .flatMap(body => ZIO.fromEither(body.fromJson[A]))
      .mapError(message => RuntimeException(s"Failed to decode JSON: $message"))

  def spec = suite("ResourceController")(
    controllerTestCase(
      description = "return tenant resources with pagination params",
      request = Request.get(
        (URL.empty / "configuration" / "resources")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "offset" -> "1", "limit" -> "5")),
      ),
      expectedStatus = Status.Ok,
      setup = service => service.getTenantResources.succeedsWith(resourceRecords),
      verify = (response, service) =>
        for payload <- decodeJsonBody[GetAllResourcesResponse](response)
        yield assertTrue(
          service.getTenantResources.calls == List((tenantId, 1, Some(5))),
          payload == GetAllResourcesResponse(
            Vector(
              ResourceResponse(
                resourceId = resourceId,
                resource = createRequestBody.resource,
                audience = audience,
                endpoints = Vector(
                  ResourceEndpointResponse(usersListEndpointId, "GET", "/users", true, allow, inject, None, None, None, rateLimit = None),
                  ResourceEndpointResponse(
                    usersCreateEndpointId,
                    "POST",
                    "/users/me",
                    false,
                    denyAware,
                    Vector.empty,
                    None,
                    None,
                    None,
                    rateLimit = None,
                  ),
                ),
                internal = false,
                secretRotation = false,
                audienceRateLimits = Nil,
                partnerId = None,
              ),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "list the rate limit declared on an endpoint, and none for one without",
      request = Request.get((URL.empty / "configuration" / "resources").addQueryParam("tenantId", tenantId.toString)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantResources.succeedsWith(
          Vector(
            resourceRecords.head.copy(endpoints =
              Vector(
                resourceRecords.head.endpoints.head.copy(rateLimit = Some(limit)),
                resourceRecords.head.endpoints(1),
              ),
            ),
          ),
        ),
      verify = (response, _) =>
        for payload <- decodeJsonBody[GetAllResourcesResponse](response)
        yield assertTrue(payload.resources.head.endpoints.map(e => e.id -> e.rateLimit).toMap == Map(
          usersCreateEndpointId -> Some(limit),
          usersListEndpointId -> None,
        )),
    ),
    controllerTestCase(
      description = "list the limits a resource sets for its audience",
      request = Request.get((URL.empty / "configuration" / "resources").addQueryParam("tenantId", tenantId.toString)),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantResources.succeedsWith(
          Vector(resourceRecords.head.copy(audienceRateLimits = List(AudienceRateLimit(audience.head, limit)))),
        ),
      verify = (response, _) =>
        for payload <- decodeJsonBody[GetAllResourcesResponse](response)
        yield assertTrue(payload.resources.head.audienceRateLimits == List(AudienceRateLimit(audience.head, limit))),
    ),
    controllerTestCase(
      description = "use default offset and empty limit when pagination params are absent",
      request = Request.get((URL.empty / "configuration" / "resources").addQueryParam("tenantId", tenantId.toString)),
      expectedStatus = Status.Ok,
      setup = service => service.getTenantResources.succeedsWith(Vector.empty),
      verify = (response, service) =>
        for payload <- decodeJsonBody[GetAllResourcesResponse](response)
        yield assertTrue(
          service.getTenantResources.calls == List((tenantId, 0, None)),
          payload == GetAllResourcesResponse(Vector.empty),
        ),
    ),
    controllerTestCase(
      description = "create resource with endpoints",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "resources",
        body = Body.fromString(createRequestBody.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service => service.createResource.succeedsWith(Right((resourceId, None))),
      verify = (response, service) =>
        for payload <- decodeJsonBody[CreateResourceResponse](response)
        yield assertTrue(
          payload == CreateResourceResponse(resourceId, None),
          service.createResource.calls == List(createRequestBody),
        ),
    ),
    controllerTestCase(
      description = "reject malformed JSON body instead of forwarding it to the service",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "resources",
        body = Body.fromString("{not json"),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) => ZIO.succeed(assertTrue(service.createResource.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "reject edge resource id",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "resources",
        body = Body.fromString(createRequestBody.copy(resourceId = ResourceId("edge")).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      setup = service => service.createResource.succeedsWith(Left(ResourceValidationError.ReservedResourceId)),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(
          service.createResource.calls == List(createRequestBody.copy(resourceId = ResourceId("edge"))),
        )),
    ),
    controllerTestCase(
      description = "create internal resource returns the generated secret",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "resources",
        body = Body.fromString(createRequestBody.copy(internal = true).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service => service.createResource.succeedsWith(Right((resourceId, Some(syncSecret)))),
      verify = (response, service) =>
        for payload <- decodeJsonBody[CreateResourceResponse](response)
        yield assertTrue(
          payload == CreateResourceResponse(resourceId, Some(Base64Url.encode(syncSecret))),
          service.createResource.calls == List(createRequestBody.copy(internal = true)),
        ),
    ),
    controllerTestCase(
      description = "create resource with numeric ACL rule values",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "resources",
        body = Body.fromString(createRequestBodyWithNumericRule.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service => service.createResource.succeedsWith(Right((resourceId, None))),
      verify = (response, service) =>
        for payload <- decodeJsonBody[CreateResourceResponse](response)
        yield assertTrue(
          payload == CreateResourceResponse(resourceId, None),
          service.createResource.calls == List(createRequestBodyWithNumericRule),
        ),
    ),
    controllerTestCase(
      description = "create resource returns bad request when allow expression invalid",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "resources",
        body = Body.fromString(createRequestBody.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      setup = service =>
        service.createResource.succeedsWith(
          Left(ResourceValidationError.InvalidAllowExpression(usersListEndpointId, "token.foo +", "Unexpected token: EOF")),
        ),
    ),
    controllerTestCase(
      description = "update resource with endpoint replacements",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "resources",
        body = Body.fromString(updateRequestBody.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service => service.updateResource.succeedsWith(Right(())),
      verify = (_, service) => ZIO.succeed(assertTrue(service.updateResource.calls == List(updateRequestBody))),
    ),
    controllerTestCase(
      description = "delete resource",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "resources").addQueryParam("resourceId", resourceId.toString),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.deleteResource.succeedsWith(()),
      verify = (_, service) => ZIO.succeed(assertTrue(service.deleteResource.calls == List(resourceId))),
    ),
    controllerTestCase(
      description = "rotate resource secret",
      request = Request(
        method = Method.POST,
        url = (URL.empty / "configuration" / "resources" / "rotate-secret")
          .addQueryParam("resourceId", resourceId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service => service.rotateSecret.succeedsWith(syncSecret),
      verify = (response, service) =>
        for body <- response.body.asString
        yield assertTrue(
          body == s"""{"secret":"${Base64Url.encode(syncSecret)}"}""",
          service.rotateSecret.calls == List(resourceId),
        ),
    ),
    controllerTestCase(
      description = "delete previous resource secret",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "resources" / "previous-secret")
          .addQueryParam("resourceId", resourceId.toString),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.deletePreviousSecret.succeedsWith(()),
      verify = (_, service) => ZIO.succeed(assertTrue(service.deletePreviousSecret.calls == List(resourceId))),
    ),
    controllerTestCase(
      description = "return conflict when resource secret rotation is already in progress",
      request = Request(
        method = Method.POST,
        url = (URL.empty / "configuration" / "resources" / "rotate-secret")
          .addQueryParam("resourceId", resourceId.toString),
      ),
      expectedStatus = Status.Conflict,
      setup = service => service.rotateSecret.failsWith(ResourceService.SecretRotationInProgress),
    ),
    test("registry scopes resources to the edge in an edge-issued internal token") {
      for
        client <- ZIO.service[Client]
        service = stub[ResourceService]
        edgeService = stub[EdgeService]
        tracing <- tracingLayer.build
        security <- securityLayer.build
        token <- JWT.serialize(
          JWT.Claims("edge", "edge", List("central"), Json.Obj()),
          1.minute,
          JWT.Signature.Asymmetric(JWT.Algorithm.RS256, edgeKeyPair.keyId, edgeKeyPair.privateKey),
          headers = Map("edge_id" -> edgeId.toString),
        )
        _ <- edgeService.find.succeedsWith(Some(edgeRecord))
        _ <- service.getResourcesForSync.succeedsWith(resourceRecords)
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ResourceController.routes.provideEnvironment(
              ZEnvironment[ResourceService](service) ++ ZEnvironment[CentralConfig](config) ++ tracing ++ security ++
                ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[RoleService](stub[RoleService]) ++ ZEnvironment[UserService](stub[UserService]) ++
                ZEnvironment[OAuthClientService](stub[OAuthClientService]) ++ ZEnvironment[PermissionService](stub[PermissionService]),
            ),
          ),
        )
        response <- client.batched(
          Request.get(URL.empty / "configuration" / "resources" / "registry")
            .addHeader(Header.Authorization.Bearer(token)),
        )
        payload <- decodeJsonBody[GetResourcesRegistryResponse](response)
      yield assertTrue(
        response.status == Status.Ok,
        service.getResourcesForSync.calls == List(Some(edgeId)),
        payload.resources.map(_.resourceId) == resourceRecords.map(_.resourceId),
      )
    }.provideSomeLayer(TestClient.layer),
    test("registry exposes the auth resource secret only") {
      for
        client <- ZIO.service[Client]
        service = stub[ResourceService]
        edgeService = stub[EdgeService]
        tracing <- tracingLayer.build
        security <- securityLayer.build
        token <- JWT.serialize(
          JWT.Claims("auth", "auth", List("central"), Json.Obj()),
          1.minute,
          JWT.Signature.Symmetric(config.secretKey),
        )
        _ <- service.getResourcesForSync.succeedsWith(Vector(
          resourceRecords.head.copy(secret = Some(previousSyncSecret)),
          resourceRecords.head.copy(resourceId = ResourceId("auth"), secret = Some(syncSecret)),
        ))
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ResourceController.routes.provideEnvironment(
              ZEnvironment[ResourceService](service) ++ ZEnvironment[CentralConfig](config) ++ tracing ++ security ++
                ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[RoleService](stub[RoleService]) ++ ZEnvironment[UserService](stub[UserService]) ++
                ZEnvironment[OAuthClientService](stub[OAuthClientService]) ++ ZEnvironment[PermissionService](stub[PermissionService]),
            ),
          ),
        )
        response <- client.batched(
          Request.get(URL.empty / "configuration" / "resources" / "registry")
            .addHeader(Header.Authorization.Bearer(token)),
        )
        payload <- decodeJsonBody[GetResourcesRegistryResponse](response)
      yield assertTrue(
        response.status == Status.Ok,
        payload.authResourceSecret.contains(Base64Url.encode(syncSecret)),
        payload.authResourcePreviousSecret.isEmpty,
      )
    }.provideSomeLayer(TestClient.layer),
    // Edge stays on the previous secret until it is removed, and edge and auth refresh
    // their caches independently, so auth needs both halves of a rotation to accept either.
    test("registry exposes both auth resource secrets during rotation") {
      for
        client <- ZIO.service[Client]
        service = stub[ResourceService]
        edgeService = stub[EdgeService]
        tracing <- tracingLayer.build
        security <- securityLayer.build
        token <- JWT.serialize(
          JWT.Claims("auth", "auth", List("central"), Json.Obj()),
          1.minute,
          JWT.Signature.Symmetric(config.secretKey),
        )
        _ <- service.getResourcesForSync.succeedsWith(Vector(
          resourceRecords.head.copy(
            resourceId = ResourceId("auth"),
            secret = Some(syncSecret),
            previousSecret = Some(previousSyncSecret),
          ),
        ))
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ResourceController.routes.provideEnvironment(
              ZEnvironment[ResourceService](service) ++ ZEnvironment[CentralConfig](config) ++ tracing ++ security ++
                ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[RoleService](stub[RoleService]) ++ ZEnvironment[UserService](stub[UserService]) ++
                ZEnvironment[OAuthClientService](stub[OAuthClientService]) ++ ZEnvironment[PermissionService](stub[PermissionService]),
            ),
          ),
        )
        response <- client.batched(
          Request.get(URL.empty / "configuration" / "resources" / "registry")
            .addHeader(Header.Authorization.Bearer(token)),
        )
        payload <- decodeJsonBody[GetResourcesRegistryResponse](response)
      yield assertTrue(
        response.status == Status.Ok,
        payload.authResourceSecret.contains(Base64Url.encode(syncSecret)),
        payload.authResourcePreviousSecret.contains(Base64Url.encode(previousSyncSecret)),
      )
    }.provideSomeLayer(TestClient.layer),
  )
