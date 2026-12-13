package versola.central.configuration.roles

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.audit.{AuditHook, AuditReportService, TestAuditHook}
import versola.central.configuration.*
import versola.central.configuration.clients.{ClientId, OAuthClientRecord, OAuthClientService}
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.permissions.{Permission, PermissionController, PermissionRecord, PermissionService}
import versola.central.configuration.resources.{
  ResourceController,
  ResourceEndpointId,
  ResourceEndpointRecord,
  ResourceId,
  ResourceRecord,
  ResourceService,
}
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellRegistry
import versola.central.users.{UpdateUserRolesRequest, UserController, UserId, UserMoving, UserService}
import versola.central.{CentralConfig, TestAdminAuth, TestCentralConfig, TestClients}
import versola.util.http.Observability
import versola.util.{EnvName, SecurityService}
import zio.*
import zio.http.*
import zio.json.*
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.util.UUID

/** Nobody grants what they do not have, through the real routes and the real [[RoleGrantGuard]], over stubbed services.
  *
  * The caller is the one edge names in `actorId` (a user, with `actorTenantId`) or `actorClientId` (a client credentials token's
  * subject is the client); what a user holds is the permissions of their active roles in the tenant of their token, what a client holds
  * is the permissions of its record. The routes run behind the audit hook, which reads the actor and refuses a call that names none.
  * The stubs answer only for the tenant the real service would be asked in, so that a guard that asked in another tenant fails.
  */
object RoleGrantEnforcementSpec extends ZIOSpecDefault, ZIOStubs:

  private val actorId = UserId(UUID.fromString("018f0f2a-1c7b-7000-8000-0000000000a1"))
  private val otherUser = UserId(UUID.fromString("018f0f2a-1c7b-7000-8000-0000000000b2"))
  private val actorTenant = TenantId("default")
  private val tenant = TenantId("tenant-a")

  private val usersRead = Permission("users:read")
  private val usersManage = Permission("users:manage")
  private val accessManage = Permission("access:manage")
  private val securityManage = Permission("security:manage")
  private val escalate = RoleGrantGuard.EscalatePermission

  private val support = RoleId("support")
  private val viewer = RoleId("viewer")
  private val admin = RoleId("oauth-admin")
  private val ghost = RoleId("ghost")
  private val customer = RoleId("customer")

  /** A role that holds `access:escalate` and what the administrator holds: `access:escalate` opens no endpoint. */
  private val operator = RoleId("operator")
  private val ordersRead = Permission("orders:read")

  /** Tenants that have defined roles besides the two of the requests, and one that has not. */
  private val third = TenantId("tenant-c")
  private val tenantWithoutRoles = TenantId("tenant-d")
  private val brokenUser = UserId(UUID.fromString("018f0f2a-1c7b-7000-8000-0000000000c3"))

  /** A user in the middle of a move between cells: neither cell answers for their roles. */
  private val movingUser = UserId(UUID.fromString("018f0f2a-1c7b-7000-8000-0000000000c4"))

  /** What the administrator holds: `users:read` and `users:manage`, through their `support` role. */
  private val held = Set(usersRead, usersManage)

  private def role(id: RoleId, permissions: Set[Permission]) =
    RoleRecord(id = id, tenantId = tenant, description = Map.empty, permissions = permissions, active = true)

  private val roles = Map(
    support -> role(support, held),
    viewer -> role(viewer, Set(usersRead)),
    admin -> role(admin, Set(usersManage, accessManage, securityManage)),
    customer -> role(customer, Set(ordersRead)),
    operator -> role(operator, held + escalate),
  )

  private def endpoint(n: Int) = ResourceEndpointId(UUID.fromString(s"018f0f2a-1c7b-7000-8000-00000000e0$n$n"))
  private val readUsers = endpoint(1)
  private val writeUsers = endpoint(2)
  private val writeRoles = endpoint(3)

  /** What each permission opens: `users:read` and `users:manage` the user endpoints, `access:manage` the role endpoint. */
  private val permissionRecords = Map(
    usersRead -> PermissionRecord(tenant, usersRead, Map.empty, Set(readUsers)),
    usersManage -> PermissionRecord(tenant, usersManage, Map.empty, Set(readUsers, writeUsers)),
    accessManage -> PermissionRecord(tenant, accessManage, Map.empty, Set(writeRoles)),
    // a permission of another resource: it opens no endpoint of central
    ordersRead -> PermissionRecord(tenant, ordersRead, Map.empty, Set(endpoint(9))),
  )

  /** The clients: `limited` holds what the administrator holds, `escalating` holds `access:escalate`. */
  private val limitedClient = "limited-client"
  private val escalatingClient = "escalating-client"
  private val clientTenant = TenantId("client-tenant")
  private val clients: Map[ClientId, OAuthClientRecord] = Map(
    ClientId(limitedClient) -> TestClients.holding(limitedClient, clientTenant, held),
    ClientId(escalatingClient) -> TestClients.holding(escalatingClient, clientTenant, Set(escalate)),
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private case class Run(
      response: Response,
      body: String,
      users: Stub[UserService],
      roleService: Stub[RoleService],
      permissions: Stub[PermissionService],
      resourceService: Stub[ResourceService],
  )

  private val centralResource = ResourceId("central")

  private def endpointRecord(id: ResourceEndpointId, method: String, path: String) =
    ResourceEndpointRecord(id, path, method, false, None, Vector.empty, None, None, None, None)

  /** The resource the permissions point into: `readUsers` is `GET /users`, `writeRoles` is `POST /configuration/roles`. */
  private val centralRecord = ResourceRecord(
    tenantId = tenant,
    resourceId = centralResource,
    resource = ResourceUri("https://central.example"),
    audience = Nil,
    endpoints = Vector(endpointRecord(readUsers, "GET", "/users"), endpointRecord(writeRoles, "POST", "/configuration/roles")),
    secret = None,
    previousSecret = None,
    audienceRateLimits = Nil,
    partnerId = None,
  )

  /** A resource of a customer: its endpoint is named by no permission. */
  private val reportsResource = ResourceId("reports-api")
  private val reportsRecord = centralRecord.copy(
    resourceId = reportsResource,
    endpoints = Vector(endpointRecord(endpoint(7), "GET", "/reports")),
  )

  /** The endpoint ids some permission already names, which includes ones the resource does not have (an id left behind by a deleted endpoint). */
  private val namedEndpoints = Set(readUsers, writeUsers, writeRoles)
  private val freshEndpoint = endpoint(7)

  private def endpointRequest(id: ResourceEndpointId, method: String, path: String) =
    CreateResourceEndpointRequest(id, path, method, false, None, Vector.empty, None, None, None, None)

  private def updateResource(
      create: Vector[CreateResourceEndpointRequest],
      url: URL = asActor(URL.empty / "configuration" / "resources"),
      delete: Set[ResourceEndpointId] = Set.empty,
      resourceId: ResourceId = centralResource,
  ) =
    Request(
      method = Method.PUT,
      url = url,
      body = Body.fromString(
        UpdateResourceRequest(
          resourceId = resourceId,
          resource = None,
          audience = PatchAudience(add = Set.empty, remove = Set.empty),
          deleteEndpoints = delete,
          createEndpoints = create,
          audienceRateLimits = None,
        ).toJson,
      ),
    ).addHeader(json)

  private def createResource(
      create: Vector[CreateResourceEndpointRequest],
      url: URL = asActor(URL.empty / "configuration" / "resources"),
  ) =
    Request(
      method = Method.POST,
      url = url,
      body = Body.fromString(
        CreateResourceRequest(
          tenantId = tenant,
          resourceId = ResourceId("new-resource"),
          resource = ResourceUri("https://new.example"),
          audience = Nil,
          endpoints = create,
          internal = false,
          audienceRateLimits = Nil,
          partnerId = None,
        ).toJson,
      ),
    ).addHeader(json)

  private def deleteResource(resourceId: ResourceId, url: URL = asActor(URL.empty / "configuration" / "resources")) =
    Request.delete(url.addQueryParams(List("resourceId" -> resourceId.toString)))

  private def deleteUser(user: UserId, url: URL = asActor(URL.empty / "users")) =
    Request.delete(url.addQueryParams(List("id" -> user.toString)))

  private def resetLimits(user: UserId, url: URL = asActor(URL.empty / "users" / "limits" / "reset")) =
    Request.post(url, Body.fromString(s"""{"userId":"$user","tenantId":"$tenant"}""")).addHeader(json)

  private def asActor(
      url: URL,
      id: Option[UserId] = Some(actorId),
      tenantId: Option[TenantId] = Some(actorTenant),
      clientId: Option[String] = None,
  ): URL =
    val params = List(
      id.map(AuditHook.ActorIdParam -> _.toString),
      tenantId.map(AuditHook.ActorTenantParam -> _.toString),
      clientId.map(AuditHook.ActorClientParam -> _),
    ).flatten
    url.addQueryParams(params)

  /** The call of a client credentials token: its subject is the client. */
  private def asClient(url: URL, client: String): URL =
    url.addQueryParams(List(
      AuditHook.ActorIdParam -> client,
      AuditHook.ActorClientParam -> client,
      AuditHook.ActorTenantParam -> clientTenant.toString,
    ))

  private def run(
      request: Request,
      userHolds: Set[Permission] = held,
      targetRoles: Map[(UserId, TenantId), List[RoleId]] = Map.empty,
      centralEndpoints: Set[ResourceEndpointId] = centralRecord.endpoints.map(_.id).toSet,
      tenantsWithRoles: Set[TenantId] = Set(actorTenant, tenant),
      /** What the permission service answers for the endpoints of the admin API; `None` reads it off the permissions. */
      openersOfCentral: Option[Set[Permission]] = None,
  ): ZIO[Scope, Throwable, Run] =
    (for
      client <- ZIO.service[Client]
      users = stub[UserService]
      roleService = stub[RoleService]
      permissionService = stub[PermissionService]
      clientService = stub[OAuthClientService]
      resources = stub[ResourceService]
      tracing <- tracingLayer.build
      _ <- TestClient.addRoutes(
        Observability.handleErrors(
          ((RoleController.routes ++ UserController.routes ++ PermissionController.routes ++ ResourceController.routes) @@ TestAuditHook.middleware).provideEnvironment(
            ZEnvironment[UserService](users) ++ ZEnvironment[RoleService](roleService) ++ ZEnvironment[ResourceService](resources) ++
              ZEnvironment[OAuthClientService](clientService) ++ ZEnvironment[PermissionService](permissionService) ++
              ZEnvironment[EdgeService](stub[EdgeService]) ++ ZEnvironment[CentralConfig](TestCentralConfig.config) ++
              ZEnvironment[EnvName](EnvName.Test("test")) ++ ZEnvironment[AuditReportService](stub[AuditReportService]) ++ tracing ++
              ZEnvironment[SecurityService](stub[SecurityService]) ++ ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++ TestAuditHook.silent,
          ),
        ),
      )
      _ <- resources.verifySecret.succeedsWith(true)
      // the administrator's roles are the ones of their token's tenant, and so is what the roles grant
      // the roles of the administrator are the ones of their token's tenant; those of a user whose credentials change are asked in each tenant
      _ <- users.getRoles.returnsZIO: (user, t) =>
        if user == brokenUser then ZIO.fail(new RuntimeException("auth is down"))
        else if user == movingUser then ZIO.fail(UserMoving)
        else if user == actorId && t == actorTenant then ZIO.succeed(List(support))
        else ZIO.succeed(targetRoles.getOrElse((user, t), Nil))
      _ <- users.updateRoles.succeedsWith(())
      _ <- roleService.getActivePermissionsForRoles.returnsZIO((t, ids) =>
        ZIO.succeed(
          if t == actorTenant && ids == Set(support) then userHolds
          else if Set(actorTenant, tenant, third).contains(t) then ids.flatMap(id => roles.get(id).toSet.flatMap(_.permissions))
          else Set.empty[Permission],
        ),
      )
      _ <- roleService.getTenantsWithRoles.succeedsWith(tenantsWithRoles)
      // a role is read in the tenant the request names
      _ <- roleService.findRole.returnsZIO((t, id) => ZIO.succeed(if t == tenant then roles.get(id) else None))
      _ <- roleService.createRole.succeedsWith(())
      _ <- roleService.updateRole.succeedsWith(())
      _ <- roleService.deleteRole.succeedsWith(())
      _ <- clientService.findClientFresh.returnsZIO(id => ZIO.succeed(clients.get(id)))
      // what a permission opens: asked for the permissions held, in the tenant of the token (of the client's record)
      _ <- permissionService.getEndpointsForPermissions.returnsZIO((t, held) =>
        ZIO.succeed(if t == actorTenant || t == clientTenant then
          permissionRecords.values.filter(r => held.contains(r.id)).flatMap(_.endpointIds).toSet
        else Set.empty),
      )
      _ <- permissionService.findPermission.returnsZIO((t, p) => ZIO.succeed(if t == tenant then permissionRecords.get(p) else None))
      _ <- permissionService.createPermission.succeedsWith(())
      _ <- permissionService.updatePermission.succeedsWith(())
      _ <- permissionService.deletePermission.succeedsWith(())
      _ <- permissionService.getPermissionsOpening.returnsZIO(ids =>
        ZIO.succeed(openersOfCentral.getOrElse(permissionRecords.values.filter(_.endpointIds.exists(ids.contains)).map(_.id).toSet)),
      )
      _ <- permissionService.getNamedEndpoints.returnsZIO(ids => ZIO.succeed(ids.intersect(namedEndpoints)))
      _ <- resources.findResource.returnsZIO(id =>
        ZIO.succeed(if id == centralResource then Some(centralRecord) else if id == reportsResource then Some(reportsRecord) else None),
      )
      _ <- resources.getCentralEndpointIds.succeedsWith(centralEndpoints)
      _ <- resources.updateResource.succeedsWith(Right(()))
      _ <- resources.createResource.succeedsWith(Right((ResourceId("new-resource"), None)))
      _ <- resources.deleteResource.succeedsWith(())
      _ <- users.patch.succeedsWith(())
      _ <- users.patchClaims.succeedsWith(())
      _ <- users.deletePasskey.succeedsWith(())
      _ <- users.resetPassword.succeedsWith(None)
      _ <- users.setPassword.succeedsWith(())
      _ <- users.delete.succeedsWith(())
      _ <- users.resetLimits.succeedsWith(())
      response <- client.batched(request.addHeader(Header.Accept(MediaType.application.json)).addHeader(TestAdminAuth.basicAuthHeader))
      body <- response.body.asString
    yield Run(response, body, users, roleService, permissionService, resources)).provideSomeLayer[Scope](TestClient.layer)

  private val json = Header.ContentType(MediaType.application.json)

  private def patchRoles(
      userId: UserId,
      add: Set[RoleId] = Set.empty,
      remove: Set[RoleId] = Set.empty,
      url: URL = asActor(URL.empty / "users" / "roles"),
      in: TenantId = tenant,
  ) =
    Request(
      method = Method.PATCH,
      url = url,
      body = Body.fromString(UpdateUserRolesRequest(userId = userId, tenantId = in, add = add, remove = remove).toJson),
    ).addHeader(json)

  private def createRole(permissions: Set[Permission], url: URL = asActor(URL.empty / "configuration" / "roles")) =
    Request(
      method = Method.POST,
      url = url,
      body = Body.fromString(
        CreateRoleRequest(tenantId = tenant, id = RoleId("new-role"), description = Map.empty, permissions = permissions, active = true).toJson,
      ),
    ).addHeader(json)

  private def updateRole(
      id: RoleId,
      add: Set[Permission] = Set.empty,
      remove: Set[Permission] = Set.empty,
      active: Option[Boolean] = None,
      url: URL = asActor(URL.empty / "configuration" / "roles"),
  ) =
    Request(
      method = Method.PUT,
      url = url,
      body = Body.fromString(
        UpdateRoleRequest(
          tenantId = tenant,
          id = id,
          description = PatchDescription(add = Map.empty, delete = Set.empty),
          permissions = PatchPermissions(add = add, remove = remove),
          active = active,
        ).toJson,
      ),
    ).addHeader(json)

  private def deleteRole(id: RoleId, url: URL = asActor(URL.empty / "configuration" / "roles")) =
    Request.delete(url.addQueryParams(List("tenantId" -> tenant.toString, "roleId" -> id.toString)))

  private def resetPassword(user: UserId, url: URL = asActor(URL.empty / "users" / "password" / "reset")) =
    Request.post(url, Body.fromString(s"""{"userId":"$user","expiresInSeconds":3600}""")).addHeader(json)

  private def setPassword(user: UserId, url: URL = asActor(URL.empty / "users" / "password" / "set")) =
    Request.post(url, Body.fromString(s"""{"userId":"$user","password":"a-new-password"}""")).addHeader(json)

  private def patchUser(user: UserId, url: URL = asActor(URL.empty / "users")) =
    Request(method = Method.PATCH, url = url, body = Body.fromString(s"""{"id":"$user","login":"new.login"}""")).addHeader(json)

  private def deletePasskey(user: UserId, url: URL = asActor(URL.empty / "users" / "passkeys")) =
    Request.delete(url.addQueryParams(List("id" -> user.toString, "credentialId" -> "cred-1")))

  private def createPermission(endpoints: Set[ResourceEndpointId], url: URL = asActor(URL.empty / "configuration" / "permissions")) =
    Request(
      method = Method.POST,
      url = url,
      body = Body.fromString(
        CreatePermissionRequest(tenantId = tenant, permission = Permission("reports:read"), description = Map.empty, endpointIds = endpoints).toJson,
      ),
    ).addHeader(json)

  private def updatePermission(
      permission: Permission,
      endpoints: Option[Set[ResourceEndpointId]],
      url: URL = asActor(URL.empty / "configuration" / "permissions"),
  ) =
    Request(
      method = Method.PUT,
      url = url,
      body = Body.fromString(
        UpdatePermissionRequest(
          tenantId = tenant,
          permission = permission,
          description = PatchDescription(add = Map("en" -> "x"), delete = Set.empty),
          endpointIds = endpoints,
        ).toJson,
      ),
    ).addHeader(json)

  private def deletePermission(permission: Permission, url: URL = asActor(URL.empty / "configuration" / "permissions")) =
    Request.delete(url.addQueryParams(List("tenantId" -> tenant.toString, "permission" -> permission.toString)))

  def spec = suite("Granting roles")(
    suite("PATCH /users/roles")(
      test("an administrator gives another user a role that grants only what they hold") {
        for r <- run(patchRoles(otherUser, add = Set(viewer)))
        yield assertTrue(r.response.status == Status.Accepted, r.users.updateRoles.calls.size == 1)
      },
      test("an administrator may not give a role that grants more than they hold, and nothing is written") {
        for r <- run(patchRoles(otherUser, add = Set(admin)))
        yield assertTrue(
          r.response.status == Status.Forbidden,
          r.users.updateRoles.calls.isEmpty,
          r.body.contains("oauth-admin"),
          r.body.contains("access:manage"),
        )
      },
      test("an administrator may not take away a role that grants more than they hold") {
        for r <- run(patchRoles(otherUser, remove = Set(admin)))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.updateRoles.calls.isEmpty)
      },
      test("one role beyond the administrator's among several refuses the whole change") {
        for r <- run(patchRoles(otherUser, add = Set(viewer, admin)))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.updateRoles.calls.isEmpty)
      },
      test("an administrator may not change their own roles, even to a role they could give another") {
        for
          granted <- run(patchRoles(actorId, add = Set(viewer)))
          removed <- run(patchRoles(actorId, remove = Set(support)))
        yield assertTrue(
          granted.response.status == Status.Forbidden,
          removed.response.status == Status.Forbidden,
          granted.users.updateRoles.calls.isEmpty,
          removed.users.updateRoles.calls.isEmpty,
        )
      },
      test("a change that names no role is not a change, for the administrator's own account too") {
        for r <- run(patchRoles(actorId))
        yield assertTrue(r.response.status == Status.Accepted)
      },
      test("a role nobody has defined is not given: what it would grant is not known, and whoever defines it later would grant it unchecked") {
        for r <- run(patchRoles(otherUser, add = Set(ghost)))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.updateRoles.calls.isEmpty, r.body.contains(ghost.toString))
      },
      test("a role nobody has defined may be taken away: it grants nothing") {
        for r <- run(patchRoles(otherUser, remove = Set(ghost)))
        yield assertTrue(r.response.status == Status.Accepted, r.users.updateRoles.calls.size == 1)
      },
      test("a role nobody has defined is given by a caller that may escalate") {
        for r <- run(patchRoles(otherUser, add = Set(ghost)), userHolds = held + escalate)
        yield assertTrue(r.response.status == Status.Accepted)
      },
      test("an administrator who is being moved between cells is refused, since what they hold cannot be read, and nothing is written") {
        for r <- run(patchRoles(otherUser, add = Set(viewer), url = asActor(URL.empty / "users" / "roles", id = Some(movingUser))))
        yield assertTrue(r.response.status == Status.Forbidden, r.body.contains("being moved"), r.users.updateRoles.calls.isEmpty)
      },
      test("an administrator whose tenant edge did not name is refused, since what they hold cannot be known") {
        for r <- run(patchRoles(otherUser, add = Set(viewer), url = asActor(URL.empty / "users" / "roles", tenantId = None)))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.updateRoles.calls.isEmpty)
      },
      test("a call that names no administrator is refused by the audit hook, before the guard") {
        for r <- run(patchRoles(actorId, add = Set(admin), url = URL.empty / "users" / "roles"))
        yield assertTrue(r.response.status == Status.Unauthorized, r.users.updateRoles.calls.isEmpty, r.users.getRoles.calls.isEmpty)
      },
      test("a subject that is neither a client nor a user id is refused by the audit hook") {
        for
          r <- run(
            Request(
              method = Method.PATCH,
              url = (URL.empty / "users" / "roles").addQueryParams(
                List(AuditHook.ActorIdParam -> "not-a-user-id", AuditHook.ActorTenantParam -> actorTenant.toString),
              ),
              body = Body.fromString(UpdateUserRolesRequest(otherUser, tenant, Set(admin), Set.empty).toJson),
            ).addHeader(json),
          )
        yield assertTrue(r.response.status == Status.Unauthorized, r.users.updateRoles.calls.isEmpty)
      },
      test("a user whose id equals the client the token was issued to is still a user, and is held to the ceiling") {
        for r <- run(patchRoles(otherUser, add = Set(admin), url = asActor(URL.empty / "users" / "roles", clientId = Some(actorId.toString))))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.updateRoles.calls.isEmpty, r.users.getRoles.calls.size == 1)
      },
      test("a client is held to the permissions of its record: a role within them is given, one beyond is refused") {
        for
          within <- run(patchRoles(otherUser, add = Set(viewer), url = asClient(URL.empty / "users" / "roles", limitedClient)))
          beyond <- run(patchRoles(otherUser, add = Set(admin), url = asClient(URL.empty / "users" / "roles", limitedClient)))
        yield assertTrue(
          within.response.status == Status.Accepted,
          within.users.updateRoles.calls.size == 1,
          beyond.response.status == Status.Forbidden,
          beyond.users.updateRoles.calls.isEmpty,
          beyond.body.contains("access:manage"),
          within.users.getRoles.calls.isEmpty,
        )
      },
      test("a client that holds access:escalate gives any role") {
        for r <- run(patchRoles(otherUser, add = Set(admin), url = asClient(URL.empty / "users" / "roles", escalatingClient)))
        yield assertTrue(r.response.status == Status.Accepted, r.users.updateRoles.calls.size == 1)
      },
      test("a client that no record names is refused, since what it holds cannot be known") {
        for r <- run(patchRoles(otherUser, add = Set(viewer), url = asClient(URL.empty / "users" / "roles", "nobody")))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.updateRoles.calls.isEmpty, r.body.contains("unknown"))
      },
      test("a user that holds access:escalate gives any role") {
        for r <- run(patchRoles(otherUser, add = Set(admin)), userHolds = held + escalate)
        yield assertTrue(r.response.status == Status.Accepted, r.users.updateRoles.calls.size == 1)
      },
      test("a user that holds access:escalate still does not change their own roles") {
        for r <- run(patchRoles(actorId, add = Set(viewer)), userHolds = held + escalate)
        yield assertTrue(r.response.status == Status.Forbidden, r.users.updateRoles.calls.isEmpty)
      },
    ),
    suite("POST /configuration/roles")(
      test("a role is created with permissions the administrator holds") {
        for r <- run(createRole(Set(usersRead)))
        yield assertTrue(r.response.status == Status.Created, r.roleService.createRole.calls.size == 1)
      },
      test("a role may not be created with a permission the administrator does not hold") {
        for r <- run(createRole(Set(usersRead, accessManage)))
        yield assertTrue(
          r.response.status == Status.Forbidden,
          r.roleService.createRole.calls.isEmpty,
          r.body.contains("access:manage"),
          !r.body.contains("users:read"),
        )
      },
      test("a client creates a role within the permissions of its record, not beyond them, and any with access:escalate") {
        val url = URL.empty / "configuration" / "roles"
        for
          within <- run(createRole(Set(usersRead), url = asClient(url, limitedClient)))
          beyond <- run(createRole(Set(accessManage), url = asClient(url, limitedClient)))
          escalating <- run(createRole(Set(accessManage), url = asClient(url, escalatingClient)))
        yield assertTrue(
          within.response.status == Status.Created,
          beyond.response.status == Status.Forbidden,
          beyond.roleService.createRole.calls.isEmpty,
          escalating.response.status == Status.Created,
          escalating.roleService.createRole.calls.size == 1,
        )
      },
    ),
    suite("PUT /configuration/roles")(
      test("a role the administrator covers is given a permission they hold") {
        for r <- run(updateRole(viewer, add = Set(usersManage)))
        yield assertTrue(r.response.status == Status.NoContent, r.roleService.updateRole.calls.size == 1)
      },
      test("a role may not be given a permission the administrator does not hold, the role they hold included") {
        for
          other <- run(updateRole(viewer, add = Set(accessManage)))
          own <- run(updateRole(support, add = Set(accessManage)))
        yield assertTrue(
          other.response.status == Status.Forbidden,
          own.response.status == Status.Forbidden,
          other.roleService.updateRole.calls.isEmpty,
          own.roleService.updateRole.calls.isEmpty,
        )
      },
      test("a role that holds more than the administrator may not be changed at all") {
        for r <- run(updateRole(admin, add = Set(usersRead)))
        yield assertTrue(r.response.status == Status.Forbidden, r.roleService.updateRole.calls.isEmpty)
      },
      test("permissions may not be taken from a role that holds more than the administrator") {
        for r <- run(updateRole(admin, remove = Set(accessManage)))
        yield assertTrue(r.response.status == Status.Forbidden, r.roleService.updateRole.calls.isEmpty, r.body.contains("access:manage"))
      },
      test("switching a role on or off is held to the same rule: a role beyond the administrator's is not theirs to activate") {
        for
          beyond <- run(updateRole(admin, active = Some(true)))
          within <- run(updateRole(viewer, active = Some(true)))
        yield assertTrue(
          beyond.response.status == Status.Forbidden,
          beyond.roleService.updateRole.calls.isEmpty,
          within.response.status == Status.NoContent,
          within.roleService.updateRole.calls.size == 1,
        )
      },
      test("a role nobody has defined holds nothing, so it may be given what the administrator holds") {
        for r <- run(updateRole(ghost, add = Set(usersRead)))
        yield assertTrue(r.response.status == Status.NoContent, r.roleService.updateRole.calls.size == 1)
      },
      test("a client holds a role to the permissions of its record, and any with access:escalate") {
        val url = URL.empty / "configuration" / "roles"
        for
          beyond <- run(updateRole(admin, add = Set(usersRead), url = asClient(url, limitedClient)))
          escalating <- run(updateRole(admin, add = Set(usersRead), url = asClient(url, escalatingClient)))
        yield assertTrue(
          beyond.response.status == Status.Forbidden,
          beyond.roleService.updateRole.calls.isEmpty,
          escalating.response.status == Status.NoContent,
          escalating.roleService.updateRole.calls.size == 1,
        )
      },
    ),
    suite("DELETE /configuration/roles")(
      test("a role the administrator covers may be deleted") {
        for r <- run(deleteRole(viewer))
        yield assertTrue(r.response.status == Status.NoContent, r.roleService.deleteRole.calls.size == 1)
      },
      test("a role that holds more than the administrator may not be deleted") {
        for r <- run(deleteRole(admin))
        yield assertTrue(r.response.status == Status.Forbidden, r.roleService.deleteRole.calls.isEmpty)
      },
      test("a client deletes a role only within the permissions of its record, any with access:escalate") {
        val url = URL.empty / "configuration" / "roles"
        for
          beyond <- run(deleteRole(admin, url = asClient(url, limitedClient)))
          within <- run(deleteRole(viewer, url = asClient(url, limitedClient)))
          escalating <- run(deleteRole(admin, url = asClient(url, escalatingClient)))
        yield assertTrue(
          beyond.response.status == Status.Forbidden,
          beyond.roleService.deleteRole.calls.isEmpty,
          within.response.status == Status.NoContent,
          escalating.response.status == Status.NoContent,
        )
      },
    ),
    suite("POST, PUT and DELETE /configuration/permissions")(
      test("a permission is created with endpoints the administrator can already call") {
        for r <- run(createPermission(Set(readUsers)))
        yield assertTrue(r.response.status == Status.Created, r.permissions.createPermission.calls.size == 1)
      },
      test("a permission may not be created with an endpoint the administrator cannot call, and nothing is written") {
        for r <- run(createPermission(Set(readUsers, writeRoles)))
        yield assertTrue(
          r.response.status == Status.Forbidden,
          r.permissions.createPermission.calls.isEmpty,
          r.body.contains(writeRoles.toString),
          !r.body.contains(readUsers.toString),
        )
      },
      test("what the administrator can call is what the permissions they hold open, asked in the tenant of their token") {
        for r <- run(createPermission(Set(readUsers)))
        yield assertTrue(r.permissions.getEndpointsForPermissions.calls == List((actorTenant, held)))
      },
      test("a permission is changed when it opens only endpoints the administrator can call, before and after") {
        for
          within <- run(updatePermission(usersRead, Some(Set(readUsers, writeUsers))))
          description <- run(updatePermission(usersRead, None))
        yield assertTrue(
          within.response.status == Status.NoContent,
          within.permissions.updatePermission.calls.size == 1,
          description.response.status == Status.NoContent,
        )
      },
      test("a permission may not be given an endpoint the administrator cannot call") {
        for r <- run(updatePermission(usersRead, Some(Set(readUsers, writeRoles))))
        yield assertTrue(r.response.status == Status.Forbidden, r.permissions.updatePermission.calls.isEmpty, r.body.contains(writeRoles.toString))
      },
      test("a permission that opens an endpoint the administrator cannot call may not be changed at all") {
        for r <- run(updatePermission(accessManage, Some(Set(readUsers))))
        yield assertTrue(r.response.status == Status.Forbidden, r.permissions.updatePermission.calls.isEmpty)
      },
      test("a permission is deleted only if it opens nothing the administrator cannot call") {
        for
          within <- run(deletePermission(usersRead))
          beyond <- run(deletePermission(accessManage))
        yield assertTrue(
          within.response.status == Status.NoContent,
          within.permissions.deletePermission.calls.size == 1,
          beyond.response.status == Status.Forbidden,
          beyond.permissions.deletePermission.calls.isEmpty,
        )
      },
      test("a client is held to the endpoints of the permissions of its record, asked in the tenant of the record") {
        val url = URL.empty / "configuration" / "permissions"
        for
          within <- run(createPermission(Set(readUsers), url = asClient(url, limitedClient)))
          beyond <- run(createPermission(Set(writeRoles), url = asClient(url, limitedClient)))
        yield assertTrue(
          within.response.status == Status.Created,
          beyond.response.status == Status.Forbidden,
          beyond.permissions.createPermission.calls.isEmpty,
          within.permissions.getEndpointsForPermissions.calls == List((clientTenant, held)),
        )
      },
      test("a caller that holds access:escalate opens any endpoint, a user and a client alike") {
        val url = URL.empty / "configuration" / "permissions"
        for
          user <- run(updatePermission(accessManage, Some(Set(writeRoles, writeUsers))), userHolds = held + escalate)
          client <- run(createPermission(Set(writeRoles), url = asClient(url, escalatingClient)))
        yield assertTrue(user.response.status == Status.NoContent, client.response.status == Status.Created)
      },
    ),
    suite("PUT /configuration/resources")(
      test("an endpoint that keeps its method and path, and a new endpoint id, are accepted") {
        for r <- run(updateResource(Vector(endpointRequest(readUsers, "GET", "/users"), endpointRequest(freshEndpoint, "GET", "/reports"))))
        yield assertTrue(r.response.status == Status.NoContent, r.resourceService.updateResource.calls.size == 1)
      },
      test("an endpoint id is not pointed at another path or method by a caller that may not escalate, and nothing is written") {
        for
          path <- run(updateResource(Vector(endpointRequest(readUsers, "GET", "/configuration/tenants"))))
          method <- run(updateResource(Vector(endpointRequest(readUsers, "POST", "/users"))))
        yield assertTrue(
          path.response.status == Status.Forbidden,
          method.response.status == Status.Forbidden,
          path.resourceService.updateResource.calls.isEmpty,
          method.resourceService.updateResource.calls.isEmpty,
          path.body.contains(readUsers.toString),
        )
      },
      test("a method that differs only in case is the same method") {
        for r <- run(updateResource(Vector(endpointRequest(readUsers, "get", " /users "))))
        yield assertTrue(r.response.status == Status.NoContent)
      },
      test("an endpoint id that a permission names and the resource does not have is not defined by a caller that may not escalate") {
        // `writeUsers` is named by `users:manage` but the resource has no such endpoint: deleted earlier, it could be defined anew anywhere
        for r <- run(updateResource(Vector(endpointRequest(writeUsers, "POST", "/configuration/tenants"))))
        yield assertTrue(r.response.status == Status.Forbidden, r.resourceService.updateResource.calls.isEmpty, r.body.contains(writeUsers.toString))
      },
      test("a new resource may not define an id that a permission names, unless the caller may escalate; a fresh id is fine") {
        for
          named <- run(createResource(Vector(endpointRequest(readUsers, "GET", "/anything"))))
          fresh <- run(createResource(Vector(endpointRequest(freshEndpoint, "GET", "/reports"))))
          escalator <- run(createResource(Vector(endpointRequest(readUsers, "GET", "/anything"))), userHolds = held + escalate)
        yield assertTrue(
          named.response.status == Status.Forbidden,
          named.resourceService.createResource.calls.isEmpty,
          named.body.contains(readUsers.toString),
          fresh.response.status == Status.Created,
          escalator.response.status == Status.Created,
        )
      },
      test("a user that holds access:escalate points an endpoint wherever they like") {
        for r <- run(updateResource(Vector(endpointRequest(readUsers, "POST", "/configuration/tenants"))), userHolds = held + escalate)
        yield assertTrue(r.response.status == Status.NoContent, r.resourceService.updateResource.calls.size == 1)
      },
      test("an endpoint that a permission names is not deleted by a caller that may not escalate, and nothing is written") {
        for
          central <- run(updateResource(Vector.empty, delete = Set(readUsers)))
          // `writeUsers` is named too, and the resource no longer has it: deleting an id is refused whether or not it is stored
          dangling <- run(updateResource(Vector.empty, delete = Set(writeUsers)))
        yield assertTrue(
          central.response.status == Status.Forbidden,
          dangling.response.status == Status.Forbidden,
          central.resourceService.updateResource.calls.isEmpty,
          dangling.resourceService.updateResource.calls.isEmpty,
          central.body.contains(readUsers.toString),
        )
      },
      test("an endpoint that no permission names is deleted, and a caller that may escalate deletes any") {
        for
          unnamed <- run(updateResource(Vector.empty, delete = Set(freshEndpoint), resourceId = reportsResource))
          escalating <- run(updateResource(Vector.empty, delete = Set(readUsers)), userHolds = held + escalate)
        yield assertTrue(
          unnamed.response.status == Status.NoContent,
          unnamed.resourceService.updateResource.calls.size == 1,
          escalating.response.status == Status.NoContent,
          escalating.resourceService.updateResource.calls.size == 1,
        )
      },
      test("a client is held to the same rule, and one that holds access:escalate is not") {
        val url = asClient(URL.empty / "configuration" / "resources", _: String)
        val repoint = Vector(endpointRequest(readUsers, "POST", "/configuration/tenants"))
        for
          limited <- run(updateResource(repoint, url(limitedClient)))
          escalating <- run(updateResource(repoint, url(escalatingClient)))
        yield assertTrue(limited.response.status == Status.Forbidden, escalating.response.status == Status.NoContent)
      },
    ),
    suite("DELETE /configuration/resources")(
      test("a resource with an endpoint that a permission names is not deleted by a caller that may not escalate, and nothing is written") {
        for r <- run(deleteResource(centralResource))
        yield assertTrue(r.response.status == Status.Forbidden, r.resourceService.deleteResource.calls.isEmpty, r.body.contains(readUsers.toString))
      },
      test("a resource whose endpoints no permission names is deleted") {
        for r <- run(deleteResource(reportsResource))
        yield assertTrue(r.response.status == Status.NoContent, r.resourceService.deleteResource.calls == List(reportsResource))
      },
      test("a caller that may escalate deletes any resource, a user and a client alike") {
        for
          user <- run(deleteResource(centralResource), userHolds = held + escalate)
          client <- run(deleteResource(centralResource, asClient(URL.empty / "configuration" / "resources", escalatingClient)))
          limited <- run(deleteResource(centralResource, asClient(URL.empty / "configuration" / "resources", limitedClient)))
        yield assertTrue(
          user.response.status == Status.NoContent,
          client.response.status == Status.NoContent,
          limited.response.status == Status.Forbidden,
        )
      },
    ),
    suite("the credentials of a user")(
      // the four routes, each as `(name, request for a target, what it wrote)`
      suite("the routes `users:credentials` holds")(
        List[(String, UserId => Request, Run => Int)](
          ("POST /users/password/reset", u => resetPassword(u), _.users.resetPassword.calls.size),
          ("POST /users/password/set", u => setPassword(u), _.users.setPassword.calls.size),
          ("PATCH /users", u => patchUser(u), _.users.patch.calls.size),
          ("DELETE /users/passkeys", u => deletePasskey(u), _.users.deletePasskey.calls.size),
          // the two of `users:manage` that lock an account out or help guess into it
          ("DELETE /users", u => deleteUser(u), _.users.delete.calls.size),
          ("POST /users/limits/reset", u => resetLimits(u), _.users.resetLimits.calls.size),
        ).map: (name, request, wrote) =>
          suite(name)(
            test("a user who holds a permission of the admin API that the caller lacks is refused, and nothing is written") {
              for r <- run(request(otherUser), targetRoles = Map((otherUser, tenant) -> List(admin)))
              yield assertTrue(
                r.response.status == Status.Forbidden,
                wrote(r) == 0,
                r.body.contains("access:manage"),
                !r.body.contains("users:manage"),
              )
            },
            test("a user who holds only what the caller holds, or only permissions of other resources, is allowed") {
              for
                same <- run(request(otherUser), targetRoles = Map((otherUser, tenant) -> List(viewer)))
                customers <- run(request(otherUser), targetRoles = Map((otherUser, tenant) -> List(customer)))
              yield assertTrue(same.response.status.isSuccess, wrote(same) == 1, customers.response.status.isSuccess, wrote(customers) == 1)
            },
            test("a user with no roles is allowed: this is what lets support reset a customer's password") {
              for r <- run(request(otherUser))
              yield assertTrue(r.response.status.isSuccess, wrote(r) == 1)
            },
            test("a caller that may escalate changes the credentials of an administrator") {
              for r <- run(request(otherUser), userHolds = Set(escalate), targetRoles = Map((otherUser, tenant) -> List(admin)))
              yield assertTrue(r.response.status.isSuccess, wrote(r) == 1)
            },
            test("a caller that holds the admin permissions of the user changes their credentials") {
              for r <- run(request(otherUser), userHolds = held ++ Set(accessManage), targetRoles = Map((otherUser, tenant) -> List(admin)))
              yield assertTrue(r.response.status.isSuccess, wrote(r) == 1)
            },
            test("a user changes their own credentials, whatever they hold") {
              for r <- run(request(actorId), targetRoles = Map((actorId, tenant) -> List(admin)))
              yield assertTrue(r.response.status.isSuccess, wrote(r) == 1)
            },
            test("the roles of the user are read in every tenant that has roles, and a failure to read them is the call's: nothing is written") {
              for
                ok <- run(request(otherUser), targetRoles = Map((otherUser, tenant) -> List(viewer)))
                broken <- run(request(brokenUser))
              yield assertTrue(
                ok.users.getRoles.calls.contains((otherUser, tenant)),
                ok.users.getRoles.calls.contains((otherUser, actorTenant)),
                broken.response.status == Status.InternalServerError,
                wrote(broken) == 0,
              )
            },
            test("a user who is being moved between cells answers 409 like any change of them, and nothing is written") {
              for moving <- run(request(movingUser))
              yield assertTrue(moving.response.status == Status.Conflict, wrote(moving) == 0)
            },
            test("a client is held to its own permissions; one that may escalate is not") {
              def as(client: String) =
                request(otherUser).updateURL(
                  _.removeQueryParams(List(AuditHook.ActorIdParam, AuditHook.ActorTenantParam))
                    .addQueryParams(List(
                      AuditHook.ActorIdParam -> client,
                      AuditHook.ActorClientParam -> client,
                      AuditHook.ActorTenantParam -> clientTenant.toString,
                    )),
                )
              for
                limited <- run(as(limitedClient), targetRoles = Map((otherUser, tenant) -> List(admin)))
                escalating <- run(as(escalatingClient), targetRoles = Map((otherUser, tenant) -> List(admin)))
              yield assertTrue(
                limited.response.status == Status.Forbidden,
                wrote(limited) == 0,
                escalating.response.status.isSuccess,
                wrote(escalating) == 1,
              )
            },
          ),
      ),
      test("a user who holds access:escalate is an administrator, though the permission opens no endpoint: refused, and the permission is named") {
        for r <- run(resetPassword(otherUser), targetRoles = Map((otherUser, tenant) -> List(operator)))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.resetPassword.calls.isEmpty, r.body.contains("access:escalate"))
      },
      test("when no permission opens the endpoints of the admin API, the call is refused, not read as nobody being an administrator") {
        for r <- run(resetPassword(otherUser), targetRoles = Map((otherUser, tenant) -> List(customer)), openersOfCentral = Some(Set.empty))
        yield assertTrue(r.response.status == Status.Forbidden, r.users.resetPassword.calls.isEmpty)
      },
      test("the roles of the target are read in every tenant that has roles: an admin role in the caller's tenant or in a third tenant refuses") {
        val tenants = Set(actorTenant, tenant, third)
        for
          inActorTenant <- run(resetPassword(otherUser), targetRoles = Map((otherUser, actorTenant) -> List(admin)), tenantsWithRoles = tenants)
          inThird <- run(resetPassword(otherUser), targetRoles = Map((otherUser, third) -> List(admin)), tenantsWithRoles = tenants)
        yield assertTrue(
          inActorTenant.response.status == Status.Forbidden,
          inActorTenant.users.resetPassword.calls.isEmpty,
          inThird.response.status == Status.Forbidden,
          inThird.users.resetPassword.calls.isEmpty,
          inThird.body.contains("access:manage"),
        )
      },
      test("a tenant that has defined no role is not asked: the target's roles are read only where roles exist") {
        for r <- run(resetPassword(otherUser), targetRoles = Map((otherUser, tenantWithoutRoles) -> List(admin)), tenantsWithRoles = Set(tenant))
        yield assertTrue(
          r.response.status.isSuccess,
          r.users.getRoles.calls.filter(_._1 == otherUser) == List((otherUser, tenant)),
        )
      },
      test(
        "a deployment that does not know the endpoints of central cannot tell who is an administrator: the call is refused, and an escalator's is not",
      ) {
        for
          refused <- run(resetPassword(otherUser), centralEndpoints = Set.empty)
          escalating <- run(resetPassword(otherUser), userHolds = Set(escalate), centralEndpoints = Set.empty)
        yield assertTrue(
          refused.response.status == Status.Forbidden,
          refused.users.resetPassword.calls.isEmpty,
          refused.body.contains("not known"),
          escalating.response.status.isSuccess,
          escalating.users.resetPassword.calls.size == 1,
        )
      },
      test("a route of `users:manage` that is not a credential does not ask for the roles of the user") {
        for r <- run(
            Request(
              method = Method.PATCH,
              url = asActor(URL.empty / "users" / "claims"),
              body = Body.fromString(s"""{"id":"$otherUser","claims":{"name":"x"}}"""),
            ).addHeader(json),
            targetRoles = Map((otherUser, tenant) -> List(admin)),
          )
        yield assertTrue(r.response.status == Status.Accepted, r.users.getRoles.calls.isEmpty)
      },
    ),
    suite("what a caller holds")(
      test("a user holds what their roles in the tenant of their token grant, and the role under change is read in the tenant of the request") {
        for r <- run(patchRoles(otherUser, add = Set(viewer)))
        yield assertTrue(
          r.users.getRoles.calls == List((actorId, actorTenant)),
          r.roleService.getActivePermissionsForRoles.calls == List((actorTenant, Set(support))),
          r.roleService.findRole.calls == List((tenant, viewer)),
        )
      },
      test("a request for another tenant reads its roles there, and what the administrator holds in their own") {
        val elsewhere = TenantId("tenant-b")
        for r <- run(patchRoles(otherUser, remove = Set(admin), in = elsewhere))
        yield assertTrue(
          // the role is not defined in tenant-b: taking it away grants nothing, so the change is accepted; the reads are the point
          r.response.status == Status.Accepted,
          r.roleService.findRole.calls == List((elsewhere, admin)),
          r.users.getRoles.calls == List((actorId, actorTenant)),
          r.roleService.getActivePermissionsForRoles.calls == List((actorTenant, Set(support))),
        )
      },
    ),
  ) @@ TestAspect.silentLogging @@ TestAspect.sequential
