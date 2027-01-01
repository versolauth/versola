package versola.central.configuration.roles

import versola.central.configuration.permissions.{Permission, PermissionRepository}
import versola.central.configuration.resources.ResourceEndpointId
import versola.central.configuration.tenants.TenantId
import zio.{Task, ZIO}

/** The permissions and roles that every tenant starts with: the permissions of central's own admin API (a `read` and a `manage` per
  * area), the roles made of them, and the role every self-registered account gets.
  *
  * The catalog itself is defined where the endpoints it names are (`BootstrapService`), which writes it again on every start into the
  * default tenant, and brings the endpoints of the built-in permissions every other tenant still has to the catalog's, so an endpoint
  * a release adds to a permission reaches all of them. A tenant that is created later gets the same catalog once, by [[seedMissing]]: what is there is left as it is, so
  * calling the creation again for a tenant that exists cannot give a role back a permission an administrator took away.
  *
  * @param permissions each permission with its description and the endpoints it opens
  * @param roles each role with its description and permissions; the registration role is among them
  */
final case class BuiltInAccess(
    permissions: List[(Permission, Map[String, String], Set[ResourceEndpointId])],
    roles: List[(RoleId, Map[String, String], List[Permission])],
):

  /** Creates what the tenant does not have yet, and touches nothing it has. */
  def seedMissing(tenantId: TenantId, permissionRepo: PermissionRepository, roleRepo: RoleRepository): Task[Unit] =
    for
      _ <- ZIO.foreachDiscard(permissions): (permission, description, endpoints) =>
        permissionRepo.findPermission(tenantId, permission).flatMap:
          case Some(_) => ZIO.unit
          // two creations of the same tenant at once: the one that loses the insert finds it there
          case None => permissionRepo.createPermission(tenantId, permission, description, endpoints).catchAll(error =>
              permissionRepo.findPermission(tenantId, permission).flatMap(found => if found.isDefined then ZIO.unit else ZIO.fail(error)),
            )
      _ <- ZIO.foreachDiscard(roles): (id, description, rolePermissions) =>
        roleRepo.findRole(tenantId, id).flatMap:
          case Some(_) => ZIO.unit
          case None => roleRepo.createRole(tenantId, id, description, rolePermissions, active = true).catchAll(error =>
              roleRepo.findRole(tenantId, id).flatMap(found => if found.isDefined then ZIO.unit else ZIO.fail(error)),
            )
    yield ()

object BuiltInAccess:
  /** The role that holds every permission: the one whoever administers a tenant is given. */
  val AdministratorRole: RoleId = RoleId("oauth-admin")

  val empty: BuiltInAccess = BuiltInAccess(Nil, Nil)
