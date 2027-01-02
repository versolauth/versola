package versola.central.configuration.roles

import versola.central.configuration.permissions.Permission
import versola.central.configuration.resources.ResourceEndpointId

/** The permissions and roles that every tenant starts with: the permissions of central's own admin API (a `read` and a `manage` per
  * area), the roles made of them, and the role every self-registered account gets.
  *
  * The catalog itself is defined where the endpoints it names are (`BootstrapService`), which writes it again on every start into the
  * default tenant, and brings the endpoints of the built-in permissions every other tenant still has to the catalog's, so an endpoint
  * a release adds to a permission reaches all of them. A tenant that is created later gets the same catalog once, by
  * [[BuiltInAccessService.seedMissing]]: what is there is left as it is, so calling the creation again for a tenant that exists cannot
  * give a role back a permission an administrator took away.
  *
  * @param permissions each permission with its description and the endpoints it opens
  * @param roles each role with its description and permissions; the registration role is among them
  */
final case class BuiltInAccess(
    permissions: List[(Permission, Map[String, String], Set[ResourceEndpointId])],
    roles: List[(RoleId, Map[String, String], List[Permission])],
)

object BuiltInAccess:
  /** The role that holds every permission: the one whoever administers a tenant is given. */
  val AdministratorRole: RoleId = RoleId("oauth-admin")

  val empty: BuiltInAccess = BuiltInAccess(Nil, Nil)
