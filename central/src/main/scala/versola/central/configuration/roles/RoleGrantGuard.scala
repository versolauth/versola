package versola.central.configuration.roles

import versola.central.audit.{AuditHook, CentralAudit}
import versola.central.configuration.clients.{ClientId, OAuthClientService}
import versola.central.configuration.permissions.{Permission, PermissionService}
import versola.central.configuration.resources.{ResourceEndpointId, ResourceId, ResourceService}
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.{
  CreatePermissionRequest,
  CreateResourceEndpointRequest,
  CreateRoleRequest,
  UpdatePermissionRequest,
  UpdateRoleRequest,
}
import versola.central.users.{UpdateUserRolesRequest, UserId, UserMoving, UserService}
import versola.util.audit.AuditContext
import versola.util.http.Observability
import zio.http.{Response, Status}
import zio.{IO, UIO, ZIO}

import scala.util.control.NoStackTrace

/** Who may give a role, and what a role may hold: nobody grants what they do not have.
  *
  * Every route of the admin API is open to whoever edge lets through for its permission, and `access:manage` (roles) and
  * `users:manage` (a user's roles) are separate permissions. Left at that, a caller who may assign roles can assign the role that
  * holds everything to themselves, and one who may edit roles can add any permission to the role they hold. So every caller, an
  * administrator (a user) and a client alike, is held to what it holds itself:
  *
  *  - a user's roles are changed only for roles whose permissions the caller holds, in either direction (granting and taking
  *    away), and a user never changes their own roles;
  *  - a role is created only with permissions the caller holds; changed or deleted only if it holds nothing the caller does not,
  *    and given only permissions the caller holds;
  *  - the roles that every new registration is given (`defaultRoles` of the challenge settings) are held to the same ceiling: only
  *    the roles that are added are checked, so a tenant whose `defaultRoles` a higher administrator set can still have its other
  *    settings changed;
  *  - a permission is created, changed or deleted only if the endpoints it opens, before and after, are endpoints the caller can
  *    already call (the endpoints of the permissions the caller holds): changing what a permission opens changes what every holder
  *    of it may do, which is granting;
  *  - the permissions of a client, which are what a token issued to the client itself may call, are granted by creating or updating
  *    the client: a client is created only with permissions the caller holds, and changed (given permissions, deleted, or handed a
  *    new credential: a rotated secret, an enrolment token) only if it holds nothing the caller does not hold, since whoever
  *    obtains the credential of a client holds its permissions;
  *  - the endpoints a permission opens are the ones its ids stand for: unless the caller may escalate, a resource's endpoint keeps its
  *    method and path, an id a permission already names is not defined anew, and an endpoint a permission names (or a resource with
  *    one) is not deleted; the endpoints of central's own resource are what tells an administrator's permissions from the others
  *    (below), so they are not shrunk by a caller who may not escalate.
  *
  *  - the credentials of a user (a password reset or set, the email, phone or login, a passkey deleted: the routes `users:credentials`
  *    holds), and the two routes of `users:manage` that lock an account out or help guess into it (`DELETE /users`, the reset of the
  *    limits), are changed only if the user holds no admin-plane permission the caller lacks: whoever changes how a user proves who they
  *    are becomes them, so a caller cannot take over (or lock out) an administrator. The admin-plane permissions are the ones that open an endpoint
  *    of central's own resource (`central`), read from the repository (a deployment where that resource is not known refuses the call
  *    instead of reading "nobody is an administrator"); what the user holds is read in every tenant that has roles, since a role of any tenant
  *    can name such a permission and edge keys the permission by name. A user with no roles, or with only the permissions of other
  *    resources, is not protected: that is what lets support reset a customer's password. A user changing their own credentials
  *    is not refused: it raises nobody's power.
  *
  * ==What this covers, and what it does not==
  * The ceiling covers the routes that grant permissions (roles, a user's roles, `defaultRoles`, the endpoints of a permission, the
  * permissions of a client), the credential routes of a client that holds permissions, and the credentials of a user who holds
  * admin-plane permissions. It does not cover the credentials of a user who holds none (by design, see above), the secrets of
  * resources, edges and partners, nor the other settings of an endpoint (`allow`, step-up, `inject`, rate limit) or the upstream of a
  * resource: they tune checks on a route that is already open to the holders of its permission and belong to `resources:manage`;
  * "no weaker than before" cannot be told of two expressions. Of the routes of `users:manage`, `PATCH /users/claims` is left out too:
  * claims describe a user and no rule of central or edge reads them to let a call through, and so are the revocation of a user's
  * sessions, user agents and refresh tokens, which only sign a user out. The text of a refusal names the permissions the target holds
  * and the caller lacks, which tells a caller with `users:credentials` who is an administrator: acceptable on an administrators' API,
  * as are the other messages of the guard, which name roles and permissions.
  *
  * Permissions are compared by name everywhere above except here: a role of a customer's tenant may hold permissions of that
  * customer's own resources, which the administrator who edits it need not hold; the credentials of a user are held to the permissions
  * that reach central itself, which is the part an attacker would take.
  *
  * This is the rule Kubernetes applies to roles and bindings: a subject creates or binds a role only if it already holds every
  * permission in it, with an explicit exception, the `escalate` and `bind` verbs. The exception here is [[EscalatePermission]]: a
  * caller that holds it is not held to the ceiling. The default `oauth-admin` role and the clients that provision a deployment hold
  * it; nobody else does unless it is given. A user holding it still does not change their own roles.
  *
  * What a user holds is the permissions of their active roles in the tenant of their token, read from the role cache, as edge reads
  * them for the user's own calls: a role that has just lost a permission is held at its old width until the cache refreshes, which
  * is the same delay edge applies. What a client holds is the permissions of its record, read from the repository. The role (or
  * permission) under change is read from the repository. A role no tenant has yet defined grants nothing and is not refused when it is
  * taken away or deleted; to give one is refused (see below). The check and the write are two steps: `RoleRepository.updateRole` locks
  * the row, but two administrators who each add a different permission to the same role after both have read it leave it holding
  * both. That is the union of two administrators' own powers, each within their own ceiling: no single caller ends up with more than
  * they could grant alone.
  *
  * ==Tenants==
  * One set of administrators runs all tenants, so there is no rule that the tenant of the token is the tenant of the request. The
  * permissions are compared by name: the caller's are those of their roles in the tenant of their token (a client's, those of its
  * record), the role under change is the one `tenantId` of the request names, read in that tenant. The names are the platform's
  * vocabulary, which is why an administrator of the default tenant who holds `access:manage` holds it for every tenant.
  *
  * ==Who is the caller==
  * The one [[AuditHook]] found: it reads the `actorId`, `actorTenantId` and `actorClientId` edge puts on every call from the verified
  * token, refuses with `401` a call that names no valid actor, and leaves the actor and the tenant of the token in the [[AuditContext]]
  * of the request. This reads them from there and parses nothing. The hook tests the user first: a `sub` that is a user id is a user,
  * otherwise a `sub` equal to the client is a client (a client credentials token's subject is the client). Edge tests the other way
  * round (`sub == client_id` is a service token, see `EdgeService.checkPermissions`); the two differ only for a subject that is both,
  * which cannot exist (a `ClientId` matches `^[a-z][a-z0-9-]*$`, a user id starts with a digit), and were one to, user-first holds
  * the call to the ceiling.
  * A request that has no actor in its context, which only a route not wrapped by the hook can be, is refused: what it holds cannot
  * be known.
  */
object RoleGrantGuard:

  /** What the checks read. */
  type Env = RoleService & UserService & OAuthClientService & PermissionService & ResourceService

  /** A caller that holds this is not held to the ceiling (`escalate` of Kubernetes RBAC). It opens no endpoint: it is held only to
    * be checked for. */
  val EscalatePermission: Permission = Permission("access:escalate")

  /** Who is behind the call and what they hold. `userId` is set for a user; `tenantId` is the tenant of their token, or of the
    * client's record. */
  private case class Caller(userId: Option[UserId], tenantId: TenantId, held: Set[Permission]):
    def escalates: Boolean = held.contains(EscalatePermission)

  /** The reason, naming the roles and permissions, which are the caller's own to see, and no secret. */
  final class Denied(val message: String) extends RuntimeException(message) with NoStackTrace

  /** The routes' answer to a refused change: `403` with the reason, recorded as the request's error (the audit log records it as
    * denied). Used as `.catchSome(RoleGrantGuard.refused)` on the handler. */
  val refused: PartialFunction[Any, UIO[Response]] =
    case denied: Denied =>
      Observability.setError("role_grant_refused", Some(denied.message.take(500))).as(Response.text(denied.message).status(Status.Forbidden))

  private val unknown = Denied("the caller is neither a client nor a user, so what they hold cannot be checked")

  /** Runs `check` for the caller behind the request, who is a user or a client; with no actor in the request's context it is refused. */
  private def forCaller[E >: Throwable](check: Caller => ZIO[Env, E, Unit]): ZIO[Env, E, Unit] =
    AuditContext.current.flatMap: state =>
      state.actor match
        case Some((kind, Some(id))) if kind == CentralAudit.Actors.Admin =>
          UserId.parse(id).fold(
            _ => ZIO.fail(unknown),
            userId =>
              for
                tenantId <- ZIO.fromOption(state.tenantId.map(TenantId(_))).orElseFail(
                  Denied("the tenant of the caller's token is unknown, so what they hold cannot be checked"),
                )
                // A caller who is being moved between cells: their roles are in a cell that does not answer for them now
                roleIds <- ZIO.serviceWithZIO[UserService](_.getRoles(userId, tenantId)).mapError:
                  case UserMoving => Denied("the caller's account is being moved between cells, so what they hold cannot be checked")
                  case error: Throwable => error
                held <- ZIO.serviceWithZIO[RoleService](_.getActivePermissionsForRoles(tenantId, roleIds.toSet))
                _ <- check(Caller(Some(userId), tenantId, held))
              yield (),
          )
        case Some((kind, Some(id))) if kind == CentralAudit.Actors.Client =>
          for
            client <- ZIO.serviceWithZIO[OAuthClientService](_.findClientFresh(ClientId(id)))
              .someOrFail(Denied("the client is unknown, so what it holds cannot be checked"))
            _ <- check(Caller(None, client.tenantId, client.permissions))
          yield ()
        case _ => ZIO.fail(unknown)

  /** What `needed` holds that `held` does not. */
  private def missing(held: Set[Permission], needed: Set[Permission]): Set[Permission] = needed -- held

  private def describe(permissions: Set[Permission]): String = permissions.toList.sorted.mkString(", ")

  /** The ceiling, for a caller that is held to it. */
  private def ceiling[E >: Throwable](caller: Caller)(check: => ZIO[Env, E, Unit]): ZIO[Env, E, Unit] =
    if caller.escalates then ZIO.unit else check

  /** `PATCH /users/roles`. */
  def checkAssignment(body: UpdateUserRolesRequest): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    val changed = body.add ++ body.remove
    for
      _ <- ZIO.fail(Denied("a user may not change their own roles")).when(caller.userId.contains(body.userId) && changed.nonEmpty)
      _ <- ZIO.unless(changed.isEmpty):
        ceiling(caller):
          refuseRoles(
            caller.held,
            body.tenantId,
            changed = changed,
            added = body.add,
            rule = "roles may be given or taken away only if they grant nothing the caller does not hold",
          )
    yield ()

  /** `POST /configuration/roles`: a role is created with permissions the caller holds. */
  def checkCreate(body: CreateRoleRequest): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller)(refuseBeyond(caller.held, body.permissions, "a role may be created only with permissions the caller holds"))

  /** `PUT /configuration/roles`: the permissions added are held by the caller, and so is everything the role holds now. */
  def checkUpdate(body: UpdateRoleRequest): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      for
        current <- currentPermissions(body.tenantId, body.id)
        _ <- refuseBeyond(caller.held, current, "a role may be changed only if it holds nothing the caller does not hold")
        _ <- refuseBeyond(caller.held, body.permissions.add, "a role may be given only permissions the caller holds")
      yield ()

  /** `DELETE /configuration/roles`. */
  def checkDelete(tenantId: TenantId, id: RoleId): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      for
        current <- currentPermissions(tenantId, id)
        _ <- refuseBeyond(caller.held, current, "a role may be deleted only if it holds nothing the caller does not hold")
      yield ()

  /** `POST /configuration/tenants`: a new tenant is created with the built-in roles, the one that holds every permission among them,
    * and a role's assignments live with the user in `auth`, where they outlast a tenant: whoever may create a tenant hands out what
    * those roles grant to every account that was ever given a role of that name there. Only a caller that may escalate does that. */
  def checkTenantCreate: ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ZIO.fail(Denied("a tenant is created with the built-in roles, which hold every permission, so only a caller that may escalate creates one"))
      .unless(caller.escalates).unit

  /** The challenge settings of a tenant: the roles that are added to `defaultRoles`, which every new registration is given, are
    * roles that grant nothing the caller does not hold. */
  def checkDefaultRoles(tenantId: TenantId, added: Set[RoleId]): ZIO[Env, Throwable, Unit] =
    if added.isEmpty then ZIO.unit
    else
      forCaller: caller =>
        ceiling(caller):
          refuseRoles(
            caller.held,
            tenantId,
            changed = added,
            added = added,
            rule = "roles given to every new registration only if they grant nothing the caller does not hold",
          )

  /** `POST /configuration/permissions`: a permission opens only endpoints the caller can call. */
  def checkPermissionCreate(body: CreatePermissionRequest): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      reachable(caller).flatMap(refuseEndpoints(_, body.endpointIds, "a permission may be created only with endpoints the caller can call"))

  /** `PUT /configuration/permissions`: the endpoints the permission opens now, and those it is given, are ones the caller can call. */
  def checkPermissionUpdate(body: UpdatePermissionRequest): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      for
        reach <- reachable(caller)
        current <- currentEndpoints(body.tenantId, body.permission)
        _ <- refuseEndpoints(reach, current, "a permission may be changed only if it opens nothing the caller cannot call")
        _ <- refuseEndpoints(reach, body.endpointIds.getOrElse(Set.empty), "a permission may be given only endpoints the caller can call")
      yield ()

  /** `DELETE /configuration/permissions`. */
  def checkPermissionDelete(tenantId: TenantId, permission: Permission): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      for
        reach <- reachable(caller)
        current <- currentEndpoints(tenantId, permission)
        _ <- refuseEndpoints(reach, current, "a permission may be deleted only if it opens nothing the caller cannot call")
      yield ()

  /** `POST /configuration/clients/web|native|service`: a client is created only with permissions the caller holds. */
  def checkClientCreate(permissions: Set[Permission]): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller)(refuseBeyond(caller.held, permissions, "a client may be created only with permissions the caller holds"))

  /** `PUT /configuration/clients/web|native|service`: the client holds nothing the caller does not, and is given only permissions the
    * caller holds. A client nobody has registered is not refused here; the route answers for it. */
  def checkClientUpdate(clientId: ClientId, added: Set[Permission]): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      for
        current <- currentClientPermissions(clientId)
        _ <- refuseBeyond(caller.held, current, "a client may be changed only if it holds nothing the caller does not hold")
        _ <- refuseBeyond(caller.held, added, "a client may be given only permissions the caller holds")
      yield ()

  /** The routes that delete a client or hand a credential for it to the caller (`DELETE /configuration/clients`, `POST
    * /configuration/clients/rotate-secret`, `POST /configuration/clients/est/enrollment-tokens`): the client holds nothing the caller
    * does not, since the credential carries its permissions. */
  def checkClientCredential(clientId: ClientId, what: String): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      currentClientPermissions(clientId).flatMap(current =>
        refuseBeyond(caller.held, current, s"a client may be $what only if it holds nothing the caller does not hold"),
      )

  /** What the client holds now, read from the repository; a client nobody has registered holds nothing. */
  private def currentClientPermissions(clientId: ClientId): ZIO[Env, Throwable, Set[Permission]] =
    ZIO.serviceWithZIO[OAuthClientService](_.findClientFresh(clientId)).map(_.fold(Set.empty[Permission])(_.permissions))

  /** `PUT /configuration/resources`: permissions name endpoints by id, and an id is only a label, so the endpoint an id stands for is
    * what a permission opens. A caller that may not escalate does not change the method or the path of an endpoint the resource
    * already has, does not define an id that a permission already names (an endpoint deleted in one request and defined again in the
    * next would otherwise be re-pointed), and does not delete an endpoint that a permission names (the set of endpoints of central's own
    * resource is what tells an administrator's permissions from the others, so it is not shrunk by a caller that may not escalate). */
  def checkResourceUpdate(
      resourceId: ResourceId,
      requested: Vector[CreateResourceEndpointRequest],
      deleted: Set[ResourceEndpointId],
  ): ZIO[Env, Throwable, Unit] =
    forCaller: caller =>
      ceiling(caller):
        for
          existing <- ZIO.serviceWithZIO[ResourceService](_.findResource(resourceId))
          stored = existing.fold(Map.empty[ResourceEndpointId, (String, String)])(
            _.endpoints.map(e => e.id -> (e.method.toUpperCase, e.path.trim)).toMap,
          )
          repointed = requested.filter(r => stored.get(r.id).exists(_ != (r.method.toUpperCase, r.path.trim))).map(_.id)
          fresh = requested.map(_.id).filterNot(stored.contains).toSet
          named <- ZIO.serviceWithZIO[PermissionService](_.getNamedEndpoints(fresh))
          namedDeleted <- ZIO.serviceWithZIO[PermissionService](_.getNamedEndpoints(deleted))
          _ <- ZIO.fail(
            Denied(
              "an endpoint of a resource keeps its method and path unless the caller may escalate; " +
                s"changed: ${repointed.map(_.toString).sorted.mkString(", ")}",
            ),
          ).when(repointed.nonEmpty)
          _ <- ZIO.fail(
            Denied(
              "an endpoint id that a permission already names is defined only by a caller that may escalate; " +
                s"named: ${named.toList.map(_.toString).sorted.mkString(", ")}",
            ),
          ).when(named.nonEmpty)
          _ <- ZIO.fail(
            Denied(
              "an endpoint that a permission names is deleted only by a caller that may escalate; " +
                s"named: ${namedDeleted.toList.map(_.toString).sorted.mkString(", ")}",
            ),
          ).when(namedDeleted.nonEmpty)
        yield ()

  /** `DELETE /configuration/resources`: a resource with an endpoint that a permission names is deleted only by a caller that may
    * escalate, for the reason a named endpoint is not deleted by an update. */
  def checkResourceDelete(resourceId: ResourceId): ZIO[Env, Throwable, Unit] = forCaller: caller =>
    ceiling(caller):
      for
        existing <- ZIO.serviceWithZIO[ResourceService](_.findResource(resourceId))
        named <- ZIO.serviceWithZIO[PermissionService](_.getNamedEndpoints(existing.fold(Set.empty[ResourceEndpointId])(_.endpoints.map(_.id).toSet)))
        _ <- ZIO.fail(
          Denied(
            "a resource with an endpoint that a permission names is deleted only by a caller that may escalate; " +
              s"named: ${named.toList.map(_.toString).sorted.mkString(", ")}",
          ),
        ).when(named.nonEmpty)
      yield ()

  /** `POST /users/password/reset`, `POST /users/password/set`, `PATCH /users`, `DELETE /users/passkeys`, and the two that lock an
    * account out or help guess into it, `DELETE /users` and `POST /users/limits/reset`: the user the change is made to holds no
    * admin-plane permission, in any tenant, that the caller lacks. A failure to read the user's roles is the call's: nothing is
    * written, and that includes a user who is being moved between cells (`UserMoving`, the route's `409`). The user's roles are
    * read in the tenants that have defined roles, a few at a time. */
  def checkUserCredentials(userId: UserId): ZIO[Env, UserMoving | Throwable, Unit] = forCaller[UserMoving | Throwable]: caller =>
    if caller.userId.contains(userId) then ZIO.unit
    else
      ceiling(caller):
        for
          adminPlane <- adminPlanePermissions
          tenants <- ZIO.serviceWithZIO[RoleService](_.getTenantsWithRoles)
          held <- ZIO.withParallelism(TenantLookups):
            ZIO.foreachPar(tenants.toList): tenant =>
              for
                roleIds <- ZIO.serviceWithZIO[UserService](_.getRoles(userId, tenant))
                permissions <- ZIO.serviceWithZIO[RoleService](_.getActivePermissionsForRoles(tenant, roleIds.toSet))
              yield permissions
          // `access:escalate` opens no endpoint and so is in no admin-plane set, but whoever holds it is an administrator all the same
          beyond = missing(caller.held, held.flatten.toSet.intersect(adminPlane + EscalatePermission))
          _ <- ZIO.fail(
            Denied(
              "the credentials of a user may be changed only if the user holds no permission of the admin API that the caller does not hold; " +
                s"not held: ${describe(beyond)}",
            ),
          ).when(beyond.nonEmpty)
        yield ()

  /** How many tenants a target's roles are read in at once. */
  private val TenantLookups = 4

  /** The permissions that open an endpoint of central's own resource. The endpoints are read from the repository: this decides who is
    * an administrator. A deployment where the resource is not known (not seeded, or no endpoints) cannot tell, and the call is refused
    * rather than read as "nobody is". */
  private def adminPlanePermissions: ZIO[Env, Throwable, Set[Permission]] =
    ZIO.serviceWithZIO[ResourceService](_.getCentralEndpointIds).flatMap: ids =>
      if ids.isEmpty then ZIO.fail(Denied("the endpoints of the admin API are not known, so what a user holds of it cannot be checked"))
      else
        ZIO.serviceWithZIO[PermissionService](_.getPermissionsOpening(ids)).filterOrFail(_.nonEmpty)(
          Denied("no permission opens the endpoints of the admin API, so what a user holds of it cannot be checked"),
        )

  /** The endpoints the permissions the caller holds open, in the tenant of their token (of the client's record). */
  private def reachable(caller: Caller): ZIO[Env, Throwable, Set[ResourceEndpointId]] =
    ZIO.serviceWithZIO[PermissionService](_.getEndpointsForPermissions(caller.tenantId, caller.held))

  /** What the permission opens now, read from the repository; a permission nobody has defined opens nothing. */
  private def currentEndpoints(tenantId: TenantId, permission: Permission): ZIO[Env, Throwable, Set[ResourceEndpointId]] =
    ZIO.serviceWithZIO[PermissionService](_.findPermission(tenantId, permission)).map(_.fold(Set.empty[ResourceEndpointId])(_.endpointIds))

  private def refuseEndpoints(reach: Set[ResourceEndpointId], needed: Set[ResourceEndpointId], rule: String): IO[Denied, Unit] =
    val beyond = needed -- reach
    ZIO.fail(Denied(s"$rule; not callable: ${beyond.toList.map(_.toString).sorted.mkString(", ")}")).when(beyond.nonEmpty).unit

  /** Refuses the roles in `changed` that hold permissions the caller does not, read from the repository, and a role in `added` that
    * nobody has defined: what it would grant is not known now, and whoever defines it later would be granting it unchecked. A role
    * that is taken away (in `changed` only) and is not defined grants nothing and is not refused. */
  private def refuseRoles(
      held: Set[Permission],
      tenantId: TenantId,
      changed: Set[RoleId],
      added: Set[RoleId],
      rule: String,
  ): ZIO[Env, Throwable, Unit] =
    ZIO.foreach(changed.toList.sorted)(id => ZIO.serviceWithZIO[RoleService](_.findRole(tenantId, id)).map(id -> _)).flatMap: roles =>
      val undefined = roles.collect { case (id, None) if added.contains(id) => id }
      val beyond = roles.flatMap((id, role) => role.map(r => id -> missing(held, r.permissions))).filter(_._2.nonEmpty)
      val reasons =
        undefined.map(id => s"role '$id' is not defined, so what it would grant cannot be checked") ++ Option.when(beyond.nonEmpty)(
          describeBeyond(beyond),
        )
      ZIO.fail(Denied(s"$rule; ${reasons.mkString("; ")}")).when(reasons.nonEmpty).unit

  private def describeBeyond(beyond: List[(RoleId, Set[Permission])]): String =
    beyond.sortBy(_._1).map((id, perms) => s"role '$id' grants ${describe(perms)}").mkString("; ")

  /** What the role holds now, read from the repository; a role nobody has defined holds nothing. */
  private def currentPermissions(tenantId: TenantId, id: RoleId): ZIO[Env, Throwable, Set[Permission]] =
    ZIO.serviceWithZIO[RoleService](_.findRole(tenantId, id)).map(_.fold(Set.empty[Permission])(_.permissions))

  private def refuseBeyond(held: Set[Permission], needed: Set[Permission], rule: String): IO[Denied, Unit] =
    val beyond = missing(held, needed)
    ZIO.fail(Denied(s"$rule; not held: ${describe(beyond)}")).when(beyond.nonEmpty).unit
