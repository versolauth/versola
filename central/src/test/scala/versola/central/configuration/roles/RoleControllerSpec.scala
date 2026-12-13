package versola.central.configuration.roles

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestClients
import versola.central.audit.{AuditHook, TestAuditHook}
import versola.central.configuration.*
import versola.central.configuration.clients.OAuthClientService
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.permissions.Permission
import versola.central.configuration.permissions.PermissionService
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellRegistry
import versola.central.users.UserService
import versola.central.{CentralConfig, TestAdminAuth, TestCentralConfig}
import versola.util.http.Observability
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

object RoleControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private val config = TestCentralConfig.config

  private val tenantId = TenantId("tenant-a")
  private val adminRole = RoleId("admin")
  private val operatorRole = RoleId("operator")
  private val usersRead = Permission("users:read")
  private val usersWrite = Permission("users:write")
  private val sessionsRead = Permission("sessions:read")

  private val roles = Vector(
    RoleRecord(
      id = adminRole,
      tenantId = tenantId,
      description = Map("en" -> "Admin role"),
      permissions = Set(usersRead, usersWrite),
      active = true,
    ),
    RoleRecord(
      id = operatorRole,
      tenantId = tenantId,
      description = Map("en" -> "Operator role"),
      permissions = Set(sessionsRead),
      active = false,
    ),
  )

  private val createRequest = CreateRoleRequest(
    tenantId = tenantId,
    id = adminRole,
    description = Map("en" -> "Admin role"),
    permissions = Set(usersRead, usersWrite),
    active = true,
  )

  private val updateRequest = UpdateRoleRequest(
    tenantId = tenantId,
    id = adminRole,
    description = PatchDescription(
      add = Map("ru" -> "Роль администратора"),
      delete = Set.empty,
    ),
    permissions = PatchPermissions(
      add = Set(sessionsRead),
      remove = Set(usersWrite),
    ),
    active = None,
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
      setup: Stub[RoleService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[RoleService]) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        service = stub[RoleService]
        edgeService = stub[EdgeService]
        resourceService = stub[ResourceService]
        clients = stub[OAuthClientService]
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            (RoleController.routes @@ TestAuditHook.middleware).provideEnvironment(
              ZEnvironment[RoleService](service) ++ tracing ++ ZEnvironment[CentralConfig](config) ++
                ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++ ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[ResourceService](
                  resourceService,
                ) ++
                ZEnvironment[UserService](stub[UserService]) ++ ZEnvironment[OAuthClientService](clients) ++
                ZEnvironment[PermissionService](stub[PermissionService]) ++ TestAuditHook.silent,
            ),
          ),
        )
        _ <- resourceService.verifySecret.succeedsWith(true)
        _ <- clients.findClientFresh.succeedsWith(Some(TestClients.escalating("svc")))
        _ <- setup(service)
        response <- client.batched(
          request
            .updateURL(_.addQueryParams(List(AuditHook.ActorIdParam -> "svc", AuditHook.ActorClientParam -> "svc")))
            .addHeader(Header.Accept(MediaType.application.json))
            .addHeader(TestAdminAuth.basicAuthHeader),
        )
        verifyResult <- verify(response, service)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  def spec = suite("RoleController")(
    controllerTestCase(
      description = "return tenant roles with pagination params",
      request = Request.get(
        (URL.empty / "configuration" / "roles")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "offset" -> "4", "limit" -> "6")),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantRoles.succeedsWith(roles),
      verify = (response, service) =>
        for
          payload <- response.body.asJson[GetAllRolesResponse]
        yield assertTrue(
          service.getTenantRoles.calls == List((tenantId, 4, Some(6))),
          payload == GetAllRolesResponse(
            Vector(
              RoleResponse(adminRole, Map("en" -> "Admin role"), Set(usersRead, usersWrite), active = true),
              RoleResponse(operatorRole, Map("en" -> "Operator role"), Set(sessionsRead), active = false),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "use default offset and empty limit when pagination params are absent",
      request = Request.get(
        (URL.empty / "configuration" / "roles")
          .addQueryParam("tenantId", tenantId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantRoles.succeedsWith(Vector.empty),
      verify = (response, service) =>
        for
          payload <- response.body.asJson[GetAllRolesResponse]
        yield assertTrue(
          service.getTenantRoles.calls == List((tenantId, 0, None)),
          payload == GetAllRolesResponse(Vector.empty),
        ),
    ),
    controllerTestCase(
      description = "create role",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "roles",
        body = Body.fromString(createRequest.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service =>
        service.createRole.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.createRole.calls == List(createRequest))),
    ),
    controllerTestCase(
      description = "create an inactive role when the body says so",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "roles",
        body = Body.fromString(createRequest.copy(active = false).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service =>
        service.createRole.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.createRole.calls == List(createRequest.copy(active = false)))),
    ),
    controllerTestCase(
      description = "create role treats a body without active as active, as every caller before the field did",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "roles",
        body = Body.fromString(
          s"""{"tenantId":"$tenantId","id":"$adminRole","description":{"en":"Admin role"},"permissions":["$usersRead","$usersWrite"]}""",
        ),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service =>
        service.createRole.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.createRole.calls == List(createRequest))),
    ),
    controllerTestCase(
      description = "reject create role with an invalid role id instead of forwarding it to the service",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "roles",
        body = Body.fromString(createRequest.copy(id = RoleId("Not A Valid Id!")).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.createRole.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "update role",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "roles",
        body = Body.fromString(updateRequest.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.updateRole.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.updateRole.calls == List(updateRequest))),
    ),
    controllerTestCase(
      description = "update role deactivates it when the body says so",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "roles",
        body = Body.fromString(updateRequest.copy(active = Some(false)).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.updateRole.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.updateRole.calls == List(updateRequest.copy(active = Some(false))))),
    ),
    controllerTestCase(
      description = "update role without active leaves the flag to the service as a no-op patch",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "roles",
        body = Body.fromString(
          s"""{"tenantId":"$tenantId","id":"$adminRole","description":{"add":{"ru":"Роль администратора"},"delete":[]},""" +
            s""""permissions":{"add":["$sessionsRead"],"remove":["$usersWrite"]}}""",
        ),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.updateRole.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.updateRole.calls == List(updateRequest))),
    ),
    controllerTestCase(
      description = "delete role",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "roles")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "roleId" -> adminRole.toString)),
      ),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.deleteRole.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.deleteRole.calls == List((tenantId, adminRole)))),
    ),
    controllerTestCase(
      description = "delete role returns 409 Conflict when it is a default role",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "roles")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "roleId" -> adminRole.toString)),
      ),
      expectedStatus = Status.Conflict,
      setup = service => service.deleteRole.failsWith(new RoleService.RoleInUseError(adminRole)),
      verify = (response, _) =>
        response.body.asString.map: body =>
          assertTrue(body.fromJson[Json.Obj].toOption.flatMap(_.get("message")).exists(_.isInstanceOf[Json.Str])),
    ),
    controllerTestCase(
      description = "delete role 409 body stays valid JSON whatever characters the message carries",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "roles")
          .addQueryParams(Map("tenantId" -> tenantId.toString, "roleId" -> adminRole.toString)),
      ),
      expectedStatus = Status.Conflict,
      setup = service => service.deleteRole.failsWith(new RoleService.RoleInUseError(RoleId("""a"b\c\nd"""))),
      verify = (response, _) =>
        response.body.asString.map: body =>
          val message = body.fromJson[Json.Obj].toOption.flatMap(_.get("message")).collect { case Json.Str(text) => text }
          assertTrue(message.exists(text => text.contains("a\"b") && text.contains("is a default role"))),
    ),
  )
