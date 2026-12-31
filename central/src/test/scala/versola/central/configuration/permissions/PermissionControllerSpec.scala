package versola.central.configuration.permissions

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestClients
import versola.central.audit.{AuditHook, TestAuditHook}
import versola.central.configuration.*
import versola.central.configuration.clients.OAuthClientService
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.resources.ResourceEndpointId
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.roles.RoleService
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellRegistry
import versola.central.users.UserService
import versola.central.{CentralConfig, TestAdminAuth, TestCentralConfig}
import versola.util.http.Observability
import zio.*
import zio.http.*
import zio.json.*
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.util.UUID

object PermissionControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private def endpointId(value: String): ResourceEndpointId = ResourceEndpointId(UUID.fromString(value))

  private val config = TestCentralConfig.config

  private val tenantId = TenantId("tenant-a")
  private val usersRead = Permission("users:read")
  private val adminView = Permission("admin:view")
  private val usersReadListEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000101")
  private val usersReadDetailEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000102")
  private val usersReadManagedEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000103")
  private val usersReadEndpointIds = Set(usersReadListEndpointId, usersReadDetailEndpointId)

  private val permissions = Vector(
    PermissionRecord(tenantId, usersRead, Map("en" -> "Read users"), usersReadEndpointIds),
    PermissionRecord(tenantId, adminView, Map("en" -> "View admin panel"), Set.empty),
  )

  private val createRequest = CreatePermissionRequest(
    tenantId = tenantId,
    permission = usersRead,
    description = Map("en" -> "Read users"),
    endpointIds = usersReadEndpointIds,
  )

  private val updateRequest = UpdatePermissionRequest(
    tenantId = tenantId,
    permission = usersRead,
    description = PatchDescription(
      add = Map("ru" -> "Чтение пользователей"),
      delete = Set.empty,
    ),
    endpointIds = Some(usersReadEndpointIds + usersReadManagedEndpointId),
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Stub[PermissionService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[PermissionService]) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        service = stub[PermissionService]
        edgeService = stub[EdgeService]
        clients = stub[OAuthClientService]
        resourceService = stub[ResourceService]
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            (PermissionController.routes @@ TestAuditHook.middleware).provideEnvironment(
              ZEnvironment[PermissionService](service) ++ tracing ++ ZEnvironment[CentralConfig](config) ++
                ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++ ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[ResourceService](
                  resourceService,
                ) ++
                ZEnvironment[RoleService](stub[RoleService]) ++ ZEnvironment[UserService](stub[UserService]) ++
                ZEnvironment[OAuthClientService](clients) ++ TestAuditHook.silent,
            ),
          ),
        )
        _ <- resourceService.verifySecret.succeedsWith(true)
        _ <- clients.findClientFresh.succeedsWith(Some(TestClients.escalating("svc")))
        _ <- setup(service)
        requestWithAuth = request.headers.header(Header.Authorization) match
          case None => request.addHeader(TestAdminAuth.basicAuthHeader)
          case _ => request
        response <- client.batched(requestWithAuth.updateURL(_.addQueryParams(List(
          AuditHook.ActorIdParam -> "svc",
          AuditHook.ActorClientParam -> "svc",
        ))).addHeader(Header.Accept(MediaType.application.json)))
        verifyResult <- verify(response, service)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  def spec = suite("PermissionController")(
    controllerTestCase(
      description = "return tenant permissions with pagination params",
      request = Request.get(
        (URL.empty / "configuration" / "permissions")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "offset" -> "2", "limit" -> "5")),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantPermissions.succeedsWith(permissions),
      verify = (response, service) =>
        for
          payload <- response.body.asJson[GetAllPermissionsResponse]
        yield assertTrue(
          service.getTenantPermissions.calls == List((tenantId, 2, Some(5))),
          payload == GetAllPermissionsResponse(
            Vector(
              PermissionResponse(usersRead, Map("en" -> "Read users"), usersReadEndpointIds),
              PermissionResponse(adminView, Map("en" -> "View admin panel"), Set.empty),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "use default offset and empty limit when pagination params are absent",
      request = Request.get(
        (URL.empty / "configuration" / "permissions")
          .addQueryParam("tenantId", tenantId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantPermissions.succeedsWith(Vector.empty),
      verify = (response, service) =>
        for
          payload <- response.body.asJson[GetAllPermissionsResponse]
        yield assertTrue(
          service.getTenantPermissions.calls == List((tenantId, 0, None)),
          payload == GetAllPermissionsResponse(Vector.empty),
        ),
    ),
    controllerTestCase(
      description = "create permission",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "permissions",
        body = Body.fromString(createRequest.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service =>
        service.createPermission.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.createPermission.calls == List(createRequest))),
    ),
    controllerTestCase(
      description = "create permission with a multi-segment colon ID",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "permissions",
        body = Body.fromString(createRequest.copy(permission = Permission("billing:invoice:read_all")).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service =>
        service.createPermission.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.createPermission.calls.map(_.permission) == List(Permission("billing:invoice:read_all")))),
    ),
    controllerTestCase(
      description = "refuse to create a permission whose ID uses a dot, naming the rule",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "permissions",
        body = Body.fromString(createRequest.toJson.replace("users:read", "users.read")),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (response, service) =>
        for body <- response.body.asString
        yield assertTrue(service.createPermission.calls.isEmpty, body.contains("separated by ':'")),
    ),
    controllerTestCase(
      description = "refuse to update a permission whose ID uses a dot",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "permissions",
        body = Body.fromString(updateRequest.copy(permission = Permission("legacy.read")).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.updatePermission.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "update permission",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "permissions",
        body = Body.fromString(updateRequest.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.updatePermission.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.updatePermission.calls == List(updateRequest))),
    ),
    controllerTestCase(
      description = "delete permission",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "permissions")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "permission" -> adminView.toString)),
      ),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.deletePermission.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.deletePermission.calls == List((tenantId, adminView)))),
    ),
  )
