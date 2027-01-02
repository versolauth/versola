package versola.central.configuration.roles

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.challenges.ChallengeSettingsRecord
import versola.central.configuration.permissions.{Permission, PermissionRecord, PermissionRepository}
import versola.central.configuration.resources.ResourceEndpointId
import versola.central.configuration.tenants.TenantId
import zio.*
import zio.test.*

import java.util.UUID

object BuiltInAccessServiceSpec extends ZIOSpecDefault, ZIOStubs:
  private val default = TenantId("default")
  private val second = TenantId("second")

  private def endpointId(n: Int) = ResourceEndpointId(UUID.fromString(f"00000000-0000-0000-0000-$n%012d"))
  private val first = endpointId(1)
  private val other = endpointId(2)
  private val added = endpointId(3)

  private val read = Permission("users:read")
  private val manage = Permission("users:manage")
  private val account = Permission("auth-settings:manage")

  private val catalog = BuiltInAccess(
    permissions = List(
      (read, Map("en" -> "View users"), Set(first, other)),
      (manage, Map("en" -> "Manage users"), Set(added)),
      (account, Map("en" -> "Own account"), Set.empty),
    ),
    roles = List(
      (RoleId("support"), Map("en" -> "Support"), List(read)),
      (ChallengeSettingsRecord.DefaultRoleId, Map("en" -> "User"), List(account)),
    ),
  )

  private class Env:
    val permissions = stub[PermissionRepository]
    val roles = stub[RoleRepository]
    val service = BuiltInAccessService.Impl(builtInAccess = catalog, permissionRepo = permissions, roleRepo = roles)

  def spec = suite("BuiltInAccessService")(
    suite("seedMissing")(
      test("gives the tenant the built-in permissions and roles, the registration role among them") {
        val env = Env()
        for
          _ <- env.permissions.findPermission.succeedsWith(None)
          _ <- env.permissions.createPermission.succeedsWith(())
          _ <- env.roles.findRole.succeedsWith(None)
          _ <- env.roles.createRole.succeedsWith(())
          _ <- env.service.seedMissing(second)
        yield assertTrue(
          env.permissions.createPermission.calls ==
            List(
              (second, read, Map("en" -> "View users"), Set(first, other)),
              (second, manage, Map("en" -> "Manage users"), Set(added)),
              (second, account, Map("en" -> "Own account"), Set.empty[ResourceEndpointId]),
            ),
          env.roles.createRole.calls ==
            List(
              (second, RoleId("support"), Map("en" -> "Support"), List(read), true),
              (second, ChallengeSettingsRecord.DefaultRoleId, Map("en" -> "User"), List(account), true),
            ),
        )
      },
      test("leaves a built-in permission and role that the tenant already has as it is") {
        val env = Env()
        val permission = PermissionRecord(second, read, Map("en" -> "edited"), Set.empty)
        val role = RoleRecord(RoleId("support"), second, Map("en" -> "edited"), Set.empty, active = false)
        for
          _ <- env.permissions.findPermission.succeedsWith(Some(permission))
          _ <- env.roles.findRole.succeedsWith(Some(role))
          _ <- env.service.seedMissing(second)
        yield assertTrue(
          env.permissions.createPermission.calls.isEmpty,
          env.permissions.upsertPermission.calls.isEmpty,
          env.roles.createRole.calls.isEmpty,
          env.roles.upsertRole.calls.isEmpty,
        )
      },
    ),
    suite("convergePermissions")(
      test("a start gives the built-in permissions of every other tenant the endpoints of this release, keeping their descriptions") {
        val env = Env()
        val behind = PermissionRecord(tenantId = second, id = read, description = Map("en" -> "Their own words"), endpointIds = Set(first))
        for
          _ <- env.permissions.upsertPermission.succeedsWith(())
          _ <- env.permissions.getAll.succeedsWith(Vector(behind))
          _ <- env.service.convergePermissions(default)
          written = env.permissions.upsertPermission.calls
        yield assertTrue(
          written.collect { case (`default`, id, description, ids) => (id, description, ids) } == catalog.permissions,
          written.filter(_._1 == second) == List((second, read, Map("en" -> "Their own words"), Set(first, other))),
        )
      },
      test("in another tenant a start takes away an endpoint its administrator added to a built-in permission") {
        val env = Env()
        val widened = PermissionRecord(tenantId = second, id = read, description = Map("en" -> "View users"), endpointIds = Set(first, other, added))
        for
          _ <- env.permissions.upsertPermission.succeedsWith(())
          _ <- env.permissions.getAll.succeedsWith(Vector(widened))
          _ <- env.service.convergePermissions(default)
        yield assertTrue(
          env.permissions.upsertPermission.calls.filter(_._1 == second) == List((second, read, Map("en" -> "View users"), Set(first, other))),
        )
      },
      test("in another tenant a start leaves alone a built-in permission that is current, one its administrator made, and one that was deleted") {
        val env = Env()
        val current = PermissionRecord(tenantId = second, id = read, description = Map("en" -> "View users"), endpointIds = Set(first, other))
        val theirOwn = PermissionRecord(tenantId = second, id = Permission("orders:read"), description = Map.empty, endpointIds = Set.empty)
        for
          _ <- env.permissions.upsertPermission.succeedsWith(())
          // every other built-in permission is absent from the tenant: deleted there
          _ <- env.permissions.getAll.succeedsWith(Vector(current, theirOwn))
          _ <- env.service.convergePermissions(default)
        yield assertTrue(!env.permissions.upsertPermission.calls.exists(_._1 == second))
      },
      test("a tenant whose permissions cannot be read fails the call: it is not left silently on the endpoints of the previous release") {
        val env = Env()
        val failure = RuntimeException("read refused")
        for
          _ <- env.permissions.upsertPermission.succeedsWith(())
          _ <- env.permissions.getAll.failsWith(failure)
          result <- env.service.convergePermissions(default).either
        yield assertTrue(result == Left(failure))
      },
    ),
  )
