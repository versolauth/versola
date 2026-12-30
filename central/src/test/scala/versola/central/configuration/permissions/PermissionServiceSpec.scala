package versola.central.configuration.permissions

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.resources.ResourceEndpointId
import versola.central.configuration.sync.SyncEvent
import versola.central.configuration.tenants.{TenantId, TenantRecord, TenantRepository}
import versola.central.configuration.{CreatePermissionRequest, PatchDescription, UpdatePermissionRequest}
import versola.util.ReloadingCache
import zio.*
import zio.prelude.EqualOps
import zio.test.*

import java.util.UUID

object PermissionServiceSpec extends ZIOSpecDefault, ZIOStubs:
  private def endpointId(value: String): ResourceEndpointId = ResourceEndpointId(UUID.fromString(value))

  private val tenantId = TenantId("tenant-a")
  private val otherTenantId = TenantId("tenant-b")
  private val readListEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000101")
  private val readDetailEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000102")
  private val readManagedEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000103")
  private val writeUpdateEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000201")
  private val tenantPermission = PermissionRecord(tenantId, Permission("users:read"), Map("en" -> "Read users"), Set(readListEndpointId))
  private val otherTenantPermission =
    PermissionRecord(otherTenantId, Permission("users:write"), Map("en" -> "Write users"), Set(writeUpdateEndpointId))

  private val createRequest = CreatePermissionRequest(
    tenantId = tenantId,
    permission = tenantPermission.id,
    description = tenantPermission.description,
    endpointIds = tenantPermission.endpointIds,
  )

  private val updateRequest = UpdatePermissionRequest(
    tenantId = tenantId,
    permission = tenantPermission.id,
    description = PatchDescription(add = Map("ru" -> "Чтение пользователей"), delete = Set.empty),
    endpointIds = Some(Set(readListEndpointId, readDetailEndpointId)),
  )

  class Env(initial: Vector[PermissionRecord] = Vector.empty):
    val cache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(initial)))
    val repository = stub[PermissionRepository]
    val tenantRepository = stub[TenantRepository]
    val service = PermissionService.Impl(cache, repository, tenantRepository)

  def spec = suite("PermissionService")(
    test("getEndpointsForPermissions is the endpoints of the named permissions in that tenant only, though another tenant has the same name") {
      val sameNameElsewhere = PermissionRecord(otherTenantId, Permission("users:read"), Map.empty, Set(writeUpdateEndpointId))
      val unheld = PermissionRecord(tenantId, Permission("users:write"), Map.empty, Set(readDetailEndpointId))
      val env = new Env(Vector(tenantPermission, sameNameElsewhere, unheld))

      for
        mine <- env.service.getEndpointsForPermissions(tenantId, Set(Permission("users:read")))
        theirs <- env.service.getEndpointsForPermissions(otherTenantId, Set(Permission("users:read")))
        none <- env.service.getEndpointsForPermissions(tenantId, Set.empty)
      yield assertTrue(mine == Set(readListEndpointId), theirs == Set(writeUpdateEndpointId), none.isEmpty)
    },
    test("getNamedEndpoints says which of the ids a permission of any tenant names") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))

      for
        named <- env.service.getNamedEndpoints(Set(readListEndpointId, writeUpdateEndpointId, readManagedEndpointId))
        nothing <- env.service.getNamedEndpoints(Set.empty)
      yield assertTrue(named == Set(readListEndpointId, writeUpdateEndpointId), nothing.isEmpty)
    },
    test("getPermissionsOpening is the names, across tenants, of the permissions that open one of the endpoints") {
      val sameNameElsewhere = PermissionRecord(otherTenantId, Permission("users:read"), Map.empty, Set(writeUpdateEndpointId))
      val env = new Env(Vector(tenantPermission, otherTenantPermission, sameNameElsewhere))

      for
        byList <- env.service.getPermissionsOpening(Set(readListEndpointId))
        byWrite <- env.service.getPermissionsOpening(Set(writeUpdateEndpointId))
        byNone <- env.service.getPermissionsOpening(Set(readManagedEndpointId))
      yield assertTrue(
        byList == Set(Permission("users:read")),
        byWrite == Set(Permission("users:read"), Permission("users:write")),
        byNone.isEmpty,
      )
    },
    test("findPermission reads the repository, not the cache") {
      val stored = tenantPermission.copy(endpointIds = Set(readDetailEndpointId))
      val env = new Env(Vector(tenantPermission))

      for
        _ <- env.repository.findPermission.succeedsWith(Some(stored))
        found <- env.service.findPermission(tenantId, tenantPermission.id)
      yield assertTrue(found == Some(stored), env.repository.findPermission.calls == List((tenantId, tenantPermission.id)))
    },
    test("getTenantPermissions returns only tenant-specific permissions") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))

      for
        result <- env.service.getTenantPermissions(tenantId, offset = 0, limit = None)
      yield assertTrue(result === Vector(tenantPermission))
    },
    test("getTenantPermissions applies pagination after filtering") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))

      for
        result <- env.service.getTenantPermissions(tenantId, offset = 0, limit = Some(1))
      yield assertTrue(result === Vector(tenantPermission))
    },
    test("createPermission delegates request fields to repository") {
      val env = new Env()

      for
        _ <- env.repository.createPermission.succeedsWith(())
        _ <- env.service.createPermission(createRequest)
      yield assertTrue(
        env.repository.createPermission.calls === List((tenantId, tenantPermission.id, tenantPermission.description, tenantPermission.endpointIds)),
      )
    },
    test("updatePermission delegates request fields to repository") {
      val env = new Env()

      for
        _ <- env.repository.updatePermission.succeedsWith(())
        _ <- env.service.updatePermission(updateRequest)
      yield assertTrue(
        env.repository.updatePermission.calls == List((tenantId, tenantPermission.id, updateRequest.description, updateRequest.endpointIds)),
      )
    },
    test("deletePermission delegates tenant and permission to repository") {
      val env = new Env()

      for
        _ <- env.repository.deletePermission.succeedsWith(())
        _ <- env.service.deletePermission(tenantId, tenantPermission.id)
      yield assertTrue(env.repository.deletePermission.calls === List((tenantId, tenantPermission.id)))
    },
    test("getPermissionsForSync returns all cached permissions when no edge is specified") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))

      for result <- env.service.getPermissionsForSync(None)
      yield assertTrue(result === Vector(tenantPermission, otherTenantPermission))
    },
    test("getPermissionsForSync filters permissions to tenants routed through the given edge") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))
      val edgeId = EdgeId("edge-1")
      val routedTenant = TenantRecord(tenantId, "Tenant A", Some(edgeId))
      val unroutedTenant = TenantRecord(otherTenantId, "Tenant B", None)

      for
        _ <- env.tenantRepository.getAll.succeedsWith(Vector(routedTenant, unroutedTenant))
        result <- env.service.getPermissionsForSync(Some(edgeId))
      yield assertTrue(result === Vector(tenantPermission))
    },
    test("getPermissionsForSync returns empty when no tenant is routed through the given edge") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))
      val edgeId = EdgeId("edge-1")
      val unroutedTenant = TenantRecord(tenantId, "Tenant A", None)

      for
        _ <- env.tenantRepository.getAll.succeedsWith(Vector(unroutedTenant))
        result <- env.service.getPermissionsForSync(Some(edgeId))
      yield assertTrue(result.isEmpty)
    },
    test("reload replaces the cache with what the repository holds") {
      val env = new Env(Vector(tenantPermission))

      for
        _ <- env.repository.getAll.succeedsWith(Vector(otherTenantPermission))
        _ <- env.service.reload
        cached <- env.cache.get
      yield assertTrue(cached == Vector(otherTenantPermission))
    },
    test("sync removes cached permission on delete event") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))

      for
        _ <- env.service.sync(SyncEvent.PermissionsUpdated(tenantId, tenantPermission.id, SyncEvent.Op.DELETE))
        cached <- env.cache.get
      yield assertTrue(cached === Vector(otherTenantPermission))
    },
    test("sync upserts fetched permission for non-delete event") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))
      val updatedPermission = tenantPermission.copy(
        description = Map("en" -> "Updated users"),
        endpointIds = Set(readManagedEndpointId),
      )

      for
        _ <- env.repository.findPermission.succeedsWith(Some(updatedPermission))
        _ <- env.service.sync(SyncEvent.PermissionsUpdated(tenantId, tenantPermission.id, SyncEvent.Op.UPDATE))
        cached <- env.cache.get
      yield assertTrue(
        env.repository.findPermission.calls === List((tenantId, tenantPermission.id)),
        cached === Vector(updatedPermission, otherTenantPermission),
      )
    },
    test("sync removes cached permission when record is missing on non-delete event") {
      val env = new Env(Vector(tenantPermission, otherTenantPermission))

      for
        _ <- env.repository.findPermission.succeedsWith(None)
        _ <- env.service.sync(SyncEvent.PermissionsUpdated(tenantId, tenantPermission.id, SyncEvent.Op.UPDATE))
        cached <- env.cache.get
      yield assertTrue(
        env.repository.findPermission.calls === List((tenantId, tenantPermission.id)),
        cached === Vector(otherTenantPermission),
      )
    },
  )
