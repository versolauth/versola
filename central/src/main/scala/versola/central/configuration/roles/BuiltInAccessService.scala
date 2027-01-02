package versola.central.configuration.roles

import versola.central.configuration.permissions.PermissionRepository
import versola.central.configuration.tenants.TenantId
import zio.{Task, ZIO, ZLayer}

trait BuiltInAccessService:

  /** Creates what the tenant does not have yet, and touches nothing it has. */
  def seedMissing(tenantId: TenantId): Task[Unit]

  /** Writes the permission catalog into `defaultTenant` and brings the built-in permissions of every other tenant to the endpoints
    * this release defines for them. A release that adds an endpoint to a permission would otherwise reach the default tenant alone,
    * and the console of every other tenant would be refused the new route by the edge.
    *
    * In another tenant only the endpoints of a permission it still has are written: its description stays, a permission its
    * administrator deleted is not created again (the roles that still name it would grant it again), a permission the administrator
    * made is not in the catalog, and no role is touched. */
  def convergePermissions(defaultTenant: TenantId): Task[Unit]

object BuiltInAccessService:
  def live: ZLayer[BuiltInAccess & PermissionRepository & RoleRepository, Nothing, BuiltInAccessService] =
    ZLayer.fromFunction(Impl(_, _, _))

  class Impl(
      builtInAccess: BuiltInAccess,
      permissionRepo: PermissionRepository,
      roleRepo: RoleRepository,
  ) extends BuiltInAccessService:

    override def seedMissing(tenantId: TenantId): Task[Unit] =
      for
        _ <- ZIO.foreachDiscard(builtInAccess.permissions): (permission, description, endpoints) =>
          permissionRepo.findPermission(tenantId, permission).flatMap:
            case Some(_) => ZIO.unit
            // two creations of the same tenant at once: the one that loses the insert finds it there
            case None => permissionRepo.createPermission(tenantId, permission, description, endpoints).catchAll(error =>
                permissionRepo.findPermission(tenantId, permission).flatMap(found => if found.isDefined then ZIO.unit else ZIO.fail(error)),
              )
        _ <- ZIO.foreachDiscard(builtInAccess.roles): (id, description, rolePermissions) =>
          roleRepo.findRole(tenantId, id).flatMap:
            case Some(_) => ZIO.unit
            case None => roleRepo.createRole(tenantId, id, description, rolePermissions, active = true).catchAll(error =>
                roleRepo.findRole(tenantId, id).flatMap(found => if found.isDefined then ZIO.unit else ZIO.fail(error)),
              )
      yield ()

    override def convergePermissions(defaultTenant: TenantId): Task[Unit] =
      val endpointsOf = builtInAccess.permissions.map((permission, _, endpoints) => permission -> endpoints).toMap
      for
        _ <- ZIO.foreachDiscard(builtInAccess.permissions): (permission, description, endpoints) =>
          permissionRepo.upsertPermission(tenantId = defaultTenant, permission = permission, description = description, endpointIds = endpoints)
        stored <- permissionRepo.getAll
        _ <- ZIO.foreachDiscard(stored.filter(_.tenantId != defaultTenant)): record =>
          endpointsOf.get(record.id) match
            case Some(endpoints) if endpoints != record.endpointIds =>
              permissionRepo.upsertPermission(
                tenantId = record.tenantId,
                permission = record.id,
                description = record.description,
                endpointIds = endpoints,
              )
            case _ => ZIO.unit
      yield ()
