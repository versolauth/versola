package versola

import versola.central.audit.AuditRoutes.Entry
import versola.central.audit.CentralAudit
import zio.http.Method
import zio.test.*

/** The audit log of administrators' actions is only complete if every route central serves says what it means to the log (#469): a
  * controller lists only [[versola.central.audit.AuditedRoute]]s, and the app serves exactly what they build. This walks the routes
  * of the app itself and the declarations they were built from, and checks what the declarations say. */
object AuditRoutesSpec extends ZIOSpecDefault:

  private val served: List[(Method, String)] =
    PostgresCentralApp.routes.routes.map(route => (route.routePattern.method, route.routePattern.pathCodec.render)).toList

  private val declared: List[((Method, String), Entry)] =
    PostgresCentralApp.adminEndpoints.map(e => (e.route.routePattern.method, e.route.routePattern.pathCodec.render) -> e.entry)

  private def entries = declared

  def spec = suite("AuditedRoute declarations")(
    test("every route central serves on its main listener carries a declaration, none is declared twice, and none is declared without being served") {
      val declaredRoutes = declared.map(_._1)
      assertTrue(
        served.nonEmpty,
        served.toSet == declaredRoutes.toSet,
        declaredRoutes.distinct.size == declaredRoutes.size,
        served.distinct.size == served.size,
      )
    },
    test("a change is of a resource of the closed set and of an operation the method says, or of an action named by the route's last segment") {
      val wrong = entries.collect:
        case ((method, path), Entry.Change(resource, operation, _, _, _))
            if !CentralAudit.resources.contains(resource) ||
              !CentralAudit.isAdminOperation(operation) ||
              !CentralAudit.catalog.isKnown(CentralAudit.admin(resource, operation)) ||
              operation != expectedOperation(method, path) =>
          (method, path, resource, operation)
      assertTrue(wrong.isEmpty)
    },
    test("a read is never classified as a change, and a change is never a GET") {
      val gets = entries.collect { case ((Method.GET, path), entry) => path -> entry }
      assertTrue(
        gets.forall:
          case (_, _: Entry.Change) => false
          case _ => true
        ,
        entries.collect { case ((method, _), _: Entry.Read) => method }.forall(_ == Method.GET),
      )
    },
    test("a POST, PUT, PATCH or DELETE of an administrator that is not recorded is a call that stores nothing, and is named here") {
      val unrecorded = entries.collect { case ((method, path), Entry.Unrecorded) if method != Method.GET => method.name -> path }.toSet
      assertTrue(
        unrecorded == Set(
          "POST" -> "/configuration/themes/css",
          "POST" -> "/antifraud/lists/preview",
          "POST" -> "/antifraud/global/lists/preview",
        ),
      )
    },
    test("the changes that name no target are the ones of the deployment's one record, and are named here") {
      val singletons = entries.collect { case ((method, path), Entry.Change(_, _, _, _, false)) => method.name -> path }.toSet
      assertTrue(
        singletons == Set(
          "POST" -> "/antifraud/counters/reset",
          "POST" -> "/configuration/server-metadata",
          "PUT" -> "/configuration/system-settings",
          "PUT" -> "/configuration/delivery-settings",
          "DELETE" -> "/configuration/delivery-settings",
          "PUT" -> "/antifraud/settings",
          "PATCH" -> "/antifraud/settings",
          "DELETE" -> "/antifraud/settings",
        ),
      )
    },
    test("the routes that hand a secret back are the ones that record an admin.secret.revealed besides") {
      val revealing = entries.collect { case ((method, path), Entry.Change(_, _, _, true, _)) => method.name -> path }.toSet
      assertTrue(
        revealing == Set(
          "POST" -> "/configuration/clients/web",
          "POST" -> "/configuration/clients/native",
          "POST" -> "/configuration/clients/service",
          "POST" -> "/configuration/clients/rotate-secret",
          "POST" -> "/configuration/clients/est/enrollment-tokens",
          "POST" -> "/configuration/resources",
          "POST" -> "/configuration/resources/rotate-secret",
          "POST" -> "/configuration/edges",
          "POST" -> "/configuration/edges/rotate-key",
          "POST" -> "/configuration/edges/enrollment-tokens",
          "POST" -> "/configuration/partners",
          "POST" -> "/users/password/reset",
        ),
      )
    },
    test("the two reads that are events of their own are the look at a user and the query of the audit log") {
      val reads = entries.collect { case ((method, path), Entry.Read(kind, targetType)) => (method.name, path, kind.value, targetType) }.toSet
      assertTrue(
        reads == Set(
          ("GET", "/users", "admin.user.viewed", "user"),
          ("GET", "/users/audit", "admin.audit.queried", "user"),
        ),
      )
    },
    test("the routes that are exempt from the requirement of an actor are exactly these: a new one is a decision, made here") {
      val internal = entries.collect { case ((method, path), Entry.Internal) => method.name -> path }.toSet
      assertTrue(
        internal == Set(
          "GET" -> "/antifraud/policy/sync",
          "GET" -> "/antifraud/policy/lists/sync",
          "GET" -> "/configuration/authorization-detail-types/sync",
          "GET" -> "/configuration/cells/sync",
          "GET" -> "/configuration/challenges/challenge-settings/sync",
          "GET" -> "/configuration/challenges/otp-templates/sync",
          "GET" -> "/configuration/clients/sync",
          "GET" -> "/configuration/delivery-settings/sync",
          "GET" -> "/configuration/edges/registry",
          "GET" -> "/configuration/forms/sync",
          "GET" -> "/configuration/jwks/signing-keys/sync",
          "GET" -> "/configuration/jwks/sync",
          "GET" -> "/configuration/locales/sync",
          "GET" -> "/configuration/resources/registry",
          "GET" -> "/configuration/scopes/sync",
          "GET" -> "/configuration/server-metadata/sync",
          "GET" -> "/configuration/system-settings/sync",
          "GET" -> "/configuration/themes/sync",
          "POST" -> "/est/enroll",
          "POST" -> "/est/renew",
          "POST" -> "/service/configuration/sync",
          "POST" -> "/service/users/outbox/flush",
          "DELETE" -> "/service/users",
          "POST" -> "/users/registrations",
          "POST" -> "/users/lookup",
          "POST" -> "/users/home",
          "POST" -> "/users/sessions/superseded",
        ),
      )
    },
    test("only auth's callbacks and syncs, the edge-facing surface and the service tooling are internal") {
      val internal = entries.collect { case ((method, path), Entry.Internal) => method.name -> path }.toList
      assertTrue(
        internal.forall((_, path) =>
          path.endsWith("/sync") || path.endsWith("/registry") || path.endsWith("/signing-keys/sync") ||
            path.startsWith("/service/") || path.startsWith(
              "/est/",
            ) || path == "/users/registrations" || path == "/users/lookup" || path == "/users/home" ||
            path == "/users/sessions/superseded",
        ),
        // an administrator's endpoint is never internal: it would go unrecorded
        !internal.exists((_, path) => path.startsWith("/configuration/") && !path.endsWith("sync") && !path.endsWith("registry")),
      )
    },
  )

  /** `create`, `update`, `delete` by the method; an action is named by the last segment of the path. */
  private def expectedOperation(method: Method, path: String): String =
    val last = path.split('/').last
    val actions =
      Set(
        "rotate-secret",
        "renew",
        "enrollment-tokens",
        "extend",
        "revoke",
        "dpop",
        "region",
        "rotate-key",
        "active",
        "default",
        "generate",
        "reset",
        "set",
        "suspend",
        "resume",
        "approve",
        "reject",
        "move",
        "rebalance",
        "client-certificate-relay",
        "certificates-not-before",
      )
    // stopping a rebalance is the DELETE of the rebalances: an action of the cell, named so that it is not read as deleting the cell
    if method == Method.DELETE && path == "/configuration/cells/rebalances" then "action:stop-rebalance"
    // cancelling a retirement is the same: an action of the cell, not the deletion of it
    else if method == Method.DELETE && path == "/configuration/cells/retirements" then "action:cancel-retirement"
    // replacing a cell's handoff key is an action of the cell, named for what it replaces: the last segment says only `rotate`
    else if method == Method.POST && path == "/configuration/cells/handoff-key/rotate" then "action:rotate-handoff-key"
    // releasing the users of a deleted cell is an action of the cell, named for what is released: the last segment says only `release`
    else if method == Method.POST && path == "/configuration/cells/retired/release" then "action:release-users"
    // resolving a parked move is an action of the user's move, named for what it does: the last segment says only `resolve`
    else if method == Method.POST && path == "/users/moves/resolve" then "action:resolve-move"
    else if actions.contains(last) then s"action:$last"
    else
      method match
        case Method.POST => "create"
        case Method.PUT | Method.PATCH => "update"
        case Method.DELETE => "delete"
        case other => other.name
