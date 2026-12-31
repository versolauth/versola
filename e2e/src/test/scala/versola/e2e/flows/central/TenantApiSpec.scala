package versola.e2e.flows.central

import versola.e2e.support.{*, given}
import zio.*
import zio.http.Status
import zio.json.ast.Json
import zio.test.*

/** Tenant CRUD on central's admin API.
  *
  * The tenant is the root of every other configuration entity, so these cover the whole
  * lifecycle — created, listed, updated, deleted — plus what the endpoint does with an id it
  * has never seen and one that does not match its documented pattern.
  */
object TenantApiSpec extends CentralApiSpec:

  private val path = "/configuration/tenants"

  private def find(central: CentralApi): Task[Chunk[Json.Obj]] =
    central.get(path).flatMap(_.items("tenants"))

  /** The tenant listing once the write has landed. `expect` is what the test is waiting for:
    * without it a listing read straight after a write can still answer the state from before.
    */
  private def listed(central: CentralApi)(expect: Chunk[Json.Obj] => Boolean): Task[Chunk[Json.Obj]] =
    eventually(find(central))(expect)

  private val expectedRoles = Set("oauth-admin", "security", "support", "frontend-developer", "auditor", "viewer", "user")
  private val expectedPermissions =
    Set("users:read", "users:manage", "users:credentials", "access:manage", "access:escalate", "auth-settings:manage")

  def spec = suite("Central API: tenants")(
    test("a created tenant is listed with the description it was given") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        created <- central.post(path, Fixtures.tenant(id, description = "billing department"))
        listed <- listed(central)(_.exists(t => t.str("id").contains(id) && t.str("description").contains("billing department")))
        _ <- central.delete(path, "tenantId" -> id)
      yield assertTrue(created.status == Status.Created) &&
        assertTrue(listed.exists(t => t.str("id").contains(id) && t.str("description").contains("billing department")))
          .label("the new tenant must appear in the listing with its description")
    },
    test("a created tenant starts with the built-in permissions and roles, the role of self-registered accounts among them") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        _ <- central.post(path, Fixtures.tenant(id))
        // The listings are served from caches that refresh after the commit, so the built-ins show up a moment later
        roles <- eventually(central.get("/configuration/roles", "tenantId" -> id).flatMap(_.items("roles")))(rows =>
          expectedRoles.subsetOf(rows.flatMap(_.str("id")).toSet),
        )
        permissions <- eventually(central.get("/configuration/permissions", "tenantId" -> id).flatMap(_.items("permissions")))(rows =>
          expectedPermissions.subsetOf(rows.flatMap(_.str("permission")).toSet),
        )
        _ <- central.delete(path, "tenantId" -> id)
        roleIds = roles.flatMap(_.str("id")).toSet
        permissionIds = permissions.flatMap(_.str("permission")).toSet
      yield assertTrue(
        expectedRoles.subsetOf(roleIds),
        expectedPermissions.subsetOf(permissionIds),
      ).label("a new tenant must hold what the default tenant is seeded with")
    },
    test("the administrator named when the tenant is created is given oauth-admin in it") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        // A user of this case alone. Every tenant the suites create names the stand's administrator, and central delivers one event of a user at
        // a time, in order: the role of that user in this tenant would wait behind the roles of every tenant created beside it.
        login <- CentralApi.login("tenant-admin")
        admin <- central.post("/users", Json.Obj("login" -> Json.Str(login))).flatMap(_.stringAt("id"))
        _ <- central.flushUserOutbox
        created <- central.post(path, Fixtures.tenant(id).add("adminUserId", Json.Str(admin)))
        _ <- central.flushUserOutbox
        roles <-
          eventually(central.get("/users/roles", "id" -> admin, "tenantId" -> id).flatMap(_.obj).map(_.strings("roles")))(_.contains("oauth-admin"))
        unknown <- central.post(path, Fixtures.tenant(s"$id-x").add("adminUserId", Json.Str("018f0f2a-1c7b-7000-8000-00000000dead")))
        _ <- central.delete(path, "tenantId" -> id)
      yield assertTrue(created.status == Status.Created, roles.contains("oauth-admin"), unknown.status == Status.BadRequest)
        .label(
          s"the chosen user holds oauth-admin in the new tenant, and an unknown user creates no tenant: ${created.status} roles $roles ${unknown.status}",
        )
    },
    test("a tenant is listed with the profile it was created on and the key its tokens are signed with") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        _ <- central.post(path, Fixtures.tenant(id, securityProfile = Some("standard")))
        _ <- SecurityProfiles.awaitProfile(central, id, "standard")
        settings <- central.get("/configuration/challenges/challenge-settings", "tenantId" -> id).flatMap(_.obj).map(_.obj("settings"))
        listed <- listed(central)(_.exists(t => t.str("id").contains(id) && t.str("securityProfile").contains("standard")))
        tenant = listed.find(_.str("id").contains(id))
        _ <- central.delete(path, "tenantId" -> id)
      yield assertTrue(tenant.flatMap(_.str("securityProfile")).contains("standard"))
        .label("the listing must carry the profile the challenge settings hold") &&
        assertTrue(tenant.map(_.str("signingKeyId")) == settings.map(_.str("signingKeyId")))
          .label("the listing must name the same signing key the challenge settings do")
    },
    test("creation answers 201 and no body") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        created <- central.post(path, Fixtures.tenant(id))
        _ <- central.delete(path, "tenantId" -> id)
      yield assertTrue(created.status == Status.Created) &&
        assertTrue(created.body.isEmpty).label("201 must not carry a representation")
    },
    test("the seeded default tenant is present") {
      for
        central <- api
        listed <- find(central)
      yield assertTrue(listed.exists(_.str("id").contains(Fixtures.suiteTenant)))
        .label("every deployment is bootstrapped with a 'default' tenant")
    },
    test("an update replaces the description") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        _ <- central.post(path, Fixtures.tenant(id, description = "before"))
        updated <- central.put(path, Fixtures.tenant(id, description = "after"))
        listed <- listed(central)(_.exists(t => t.str("id").contains(id) && t.str("description").contains("after")))
        _ <- central.delete(path, "tenantId" -> id)
      yield assertTrue(updated.status == Status.NoContent) &&
        assertTrue(listed.exists(t => t.str("id").contains(id) && t.str("description").contains("after")))
          .label("the listing must show the new description, not the old one")
    },
    // What every other spec stands on: bootstrap creates the staged edge in the `default` group and links the `default`
    // tenant to that group, which is what has the edge sync the console's own client.
    test("bootstrap links the default tenant to the group of the edge it seeds") {
      for
        central <- api
        tenants <- central.get(path).flatMap(_.items("tenants"))
        edges <- central.get("/configuration/edges").flatMap(_.items("edges"))
        group = tenants.find(_.str("id").contains(Fixtures.defaultTenant)).flatMap(_.str("edgeGroupId"))
      yield assertTrue(group.contains("default")).label("the default tenant names the default group") &&
        assertTrue(edges.exists(edge => edge.str("id").contains("edge-default") && edge.str("groupId") == group))
          .label("and the seeded edge is in that group")
    },
    // #557: a tenant is served by a group of edges, so that it can have several edge sites.
    test("an update binds the tenant to a group of edges") {
      for
        central <- api
        tenantId <- CentralApi.id("e2e-tenant")
        groupId <- CentralApi.id("e2e-group")
        _ <- central.post("/configuration/edge-groups", Json.Obj("id" -> Json.Str(groupId), "kind" -> Json.Str("first_party")))
        _ <- central.post(path, Fixtures.tenant(tenantId))
        updated <- central.put(path, Fixtures.tenant(tenantId, edgeGroupId = Some(groupId)))
        listed <- listed(central)(_.exists(t => t.str("id").contains(tenantId) && t.str("edgeGroupId").contains(groupId)))
        _ <- central.delete(path, "tenantId" -> tenantId)
      yield assertTrue(updated.status == Status.NoContent) &&
        assertTrue(listed.exists(t => t.str("id").contains(tenantId) && t.str("edgeGroupId").contains(groupId)))
          .label("sync is scoped by the group, so the binding must be readable back")
    },
    test("a tenant is refused a partner's group and a group that does not exist") {
      for
        central <- api
        tenantId <- CentralApi.id("e2e-tenant")
        partnerGroup <- CentralApi.id("e2e-group")
        missingGroup <- CentralApi.id("e2e-group")
        _ <- central.post("/configuration/edge-groups", Json.Obj("id" -> Json.Str(partnerGroup), "kind" -> Json.Str("partner")))
        ofPartner <- central.post(path, Fixtures.tenant(tenantId, edgeGroupId = Some(partnerGroup)))
        missing <- central.post(path, Fixtures.tenant(tenantId, edgeGroupId = Some(missingGroup)))
        tenants <- central.get(path).flatMap(_.items("tenants"))
      yield assertTrue(ofPartner.status == Status.BadRequest)
        .label("a partner's edges read nothing of a tenant from central: the tenant would be served by no edge") &&
        assertTrue(missing.status == Status.BadRequest).label("a group nobody created") &&
        assertTrue(!tenants.exists(_.str("id").contains(tenantId))).label("a refused tenant is not created")
    },
    test("an unbound tenant reports no group") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        _ <- central.post(path, Fixtures.tenant(id))
        listed <- listed(central)(_.exists(_.str("id").contains(id)))
        _ <- central.delete(path, "tenantId" -> id)
      yield assertTrue(listed.find(_.str("id").contains(id)).exists(t => t.str("edgeGroupId").isEmpty))
        .label("a tenant no edge serves must not name a group")
    },
    test("a deleted tenant stops being listed") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        _ <- central.post(path, Fixtures.tenant(id))
        deleted <- central.delete(path, "tenantId" -> id)
        listed <- listed(central)(!_.exists(_.str("id").contains(id)))
      yield assertTrue(deleted.status == Status.NoContent) &&
        assertTrue(!listed.exists(_.str("id").contains(id)))
          .label("the deleted tenant must be gone from the listing")
    },
    test("deleting an unknown tenant is not an error") {
      for
        central <- api
        id <- CentralApi.id("e2e-missing")
        deleted <- central.delete(path, "tenantId" -> id)
      yield assertTrue(deleted.status == Status.NoContent)
        .label("delete is idempotent: the caller's goal is already met")
    },
    test("creating a tenant that already exists does not silently fork it") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        first <- central.post(path, Fixtures.tenant(id, description = "first"))
        second <- central.post(path, Fixtures.tenant(id, description = "second"))
        listed <- listed(central)(_.exists(_.str("id").contains(id)))
        _ <- central.delete(path, "tenantId" -> id)
      yield assertTrue(first.status == Status.Created) &&
        assertTrue(second.status != Status.Created || listed.count(_.str("id").contains(id)) == 1)
          .label("either the duplicate is rejected, or it upserts — never two rows under one id")
    },
    // The profile is fixed at creation, so of two creations of one tenant racing under different
    // profiles exactly one may land; repeated, since a single pair may not overlap at all.
    test("of two concurrent creations of a tenant under different profiles, exactly one is accepted") {
      def race(central: CentralApi) =
        for
          id <- CentralApi.id("e2e-race")
          (standard, fapi2) <- central.post(path, Fixtures.tenant(id, securityProfile = Some("standard")))
            .zipPar(central.post(path, Fixtures.tenant(id, securityProfile = Some("fapi2"))))
          winner = if standard.status == Status.Created then "standard" else "fapi2"
          stored <- eventually(SecurityProfiles.profileOf(central, id))(_.isDefined)
          _ <- central.delete(path, "tenantId" -> id)
        yield (Set(standard.status, fapi2.status), winner, stored)
      for
        central <- api
        outcomes <- ZIO.foreach(1 to 10)(_ => race(central))
      yield assertTrue(outcomes.forall(_._1 == Set(Status.Created, Status.BadRequest)))
        .label("the creation that lost the race must be refused, not stored over the one that won") &&
        assertTrue(outcomes.forall((_, winner, stored) => stored.contains(winner)))
          .label("the tenant must be on the profile of the creation that was accepted")
    },
    test("an id that breaks the documented pattern is rejected") {
      for
        central <- api
        rejected <- central.post(path, Fixtures.tenant("Not A Tenant"))
      yield assertTrue(rejected.status == Status.BadRequest)
        .label("TenantId is documented as ^[a-z][a-z0-9-]*$")
    },
    test("an id starting with a digit is rejected") {
      for
        central <- api
        rejected <- central.post(path, Fixtures.tenant("1tenant"))
      yield assertTrue(rejected.status == Status.BadRequest)
        .label("TenantId must start with a letter")
    },
    test("a body missing the required description is rejected") {
      for
        central <- api
        id <- CentralApi.id("e2e-tenant")
        rejected <- central.post(path, Json.Obj("id" -> Json.Str(id)))
      yield assertTrue(rejected.status == Status.BadRequest)
        .label("description is a required member of CreateTenantRequest")
    },
    test("a body that is not JSON at all is rejected") {
      for
        central <- api
        rejected <- central.raw(zio.http.Method.POST, path, "not json")
      yield assertTrue(rejected.status == Status.BadRequest)
    },
    test("deleting without the tenantId parameter is rejected") {
      for
        central <- api
        rejected <- central.delete(path)
      yield assertTrue(rejected.status == Status.BadRequest)
        .label("tenantId is a required query parameter")
    },
    test("an anonymous caller is refused") {
      for
        central <- api
        listed <- central.anonymous.get(path)
      yield assertTrue(listed.status == Status.Unauthorized)
    },
    test("a caller presenting the wrong secret is refused") {
      for
        central <- api
        listed <- central.withCredentials("central", "d3Jvbmctc2VjcmV0LWZvci1lMmUtdGVzdHM").get(path)
      yield assertTrue(listed.status == Status.Unauthorized)
    },
  ) @@ TestAspect.sequential @@ TestAspect.timeout(60.seconds)
