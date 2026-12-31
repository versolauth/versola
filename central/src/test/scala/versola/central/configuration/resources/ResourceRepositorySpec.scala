package versola.central.configuration.resources

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.clients.ClientId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.{InjectRule, InjectTarget, PatchAudience, ResourceUri}
import versola.util.DatabaseSpecBase
import versola.util.http.{DeclaredRateLimit, DeclaredRateLimitBy, GuardMode, RateLimitWindow}
import zio.test.*

import java.util.UUID

trait ResourceRepositorySpec extends DatabaseSpecBase[ResourceRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  private def endpointId(value: String): ResourceEndpointId = ResourceEndpointId(UUID.fromString(value))

  val tenantId = TenantId("tenant-a")
  val resourceId = ResourceId("users-api")
  val resourceUri = ResourceUri("https://api.example.com")
  val audience = List(ClientId("test-client"))
  val usersListEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000501")
  val usersDeleteEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000502")
  val usersMeEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000503")
  val usersCreateEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000504")
  val allow = Some("token.role == 'admin' || token.department == 'support'")
  val inject = Vector(InjectRule(InjectTarget.header, "x-user", "token.sub"))

  def endpointRecord(
      endpointId: ResourceEndpointId,
      method: String = "GET",
      path: String = "/users",
      fetchUserInfo: Boolean = false,
      allow: Option[String] = None,
      inject: Vector[InjectRule] = Vector.empty,
  ) = ResourceEndpointRecord(
    id = endpointId,
    path = path,
    method = method,
    fetchUserInfo = fetchUserInfo,
    allowExpression = allow,
    inject = inject,
    stepUpCondition = None,
    stepUpAcr = None,
    maxAge = None,
    rateLimit = None,
  )

  def resourceRecord(
      id: ResourceId = resourceId,
      resource: ResourceUri = resourceUri,
      resourceAudience: List[ClientId] = audience,
      endpoints: Vector[ResourceEndpointRecord] = Vector.empty,
      secret: Option[versola.util.Secret] = None,
      previousSecret: Option[versola.util.Secret] = None,
  ) =
    ResourceRecord(
      tenantId = tenantId,
      resourceId = id,
      resource = resource,
      audience = resourceAudience,
      endpoints = endpoints,
      secret = secret,
      previousSecret = previousSecret,
      audienceRateLimits = Nil,
      partnerId = None,
    )

  override def testCases(env: ResourceRepositorySpec.Env) =
    List(
      test("create and find resource") {
        for
          _ <- env.resourceRepository.createResource(
            tenantId,
            resourceId,
            resourceUri,
            audience,
            Vector(endpointRecord(usersListEndpointId, allow = allow, inject = inject)),
            None,
            None,
            Nil,
          )
          found <- env.resourceRepository.findResource(resourceId)
          all <- env.resourceRepository.getAll
        yield assertTrue(
          found == Some(resourceRecord(resourceId, endpoints = Vector(endpointRecord(usersListEndpointId, allow = allow, inject = inject)))),
          all == Vector(resourceRecord(resourceId, endpoints = Vector(endpointRecord(usersListEndpointId, allow = allow, inject = inject)))),
        )
      },
      test("an endpoint's rate limit survives the round trip through the JSON column, and an endpoint stored without one reads back with none") {
        val limit = DeclaredRateLimit(
          limits = List(RateLimitWindow(limit = 60, windowSeconds = 60)),
          burst = 10,
          by = DeclaredRateLimitBy.Client,
          mode = GuardMode.Enforce,
        )
        val limited = endpointRecord(usersListEndpointId).copy(rateLimit = Some(limit))
        val plain = endpointRecord(usersDeleteEndpointId, method = "DELETE")
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector(limited, plain), None, None, Nil)
          found <- env.resourceRepository.findResource(resourceId)
          _ <- env.resourceRepository.updateResource(
            resourceId,
            None,
            PatchAudience(Set.empty, Set.empty),
            Vector(limited.copy(rateLimit = None)),
            Set.empty,
          )
          cleared <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(
          found.map(_.endpoints.map(_.rateLimit).toSet) == Some(Set(Some(limit), None)),
          cleared.flatMap(_.endpoints.find(_.id == usersListEndpointId)).map(_.rateLimit) == Some(None),
        )
      },
      test("the limits a resource sets for its audience survive the round trip, are replaced as a whole, and a resource has none by default") {
        val limit = DeclaredRateLimit(
          limits = List(RateLimitWindow(limit = 600, windowSeconds = 60)),
          burst = 50,
          by = DeclaredRateLimitBy.Subject,
          mode = GuardMode.Enforce,
        )
        val client = audience.head
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, None, None, Nil)
          fresh <- env.resourceRepository.findResource(resourceId)
          _ <- env.resourceRepository.updateAudienceRateLimits(resourceId, List(AudienceRateLimit(client, limit)))
          set <- env.resourceRepository.findResource(resourceId)
          all <- env.resourceRepository.getAll
          _ <- env.resourceRepository.updateAudienceRateLimits(resourceId, Nil)
          cleared <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(
          fresh.map(_.audienceRateLimits) == Some(Nil),
          set.map(_.audienceRateLimits) == Some(List(AudienceRateLimit(client, limit))),
          all.flatMap(_.audienceRateLimits) == Vector(AudienceRateLimit(client, limit)),
          cleared.map(_.audienceRateLimits) == Some(Nil),
        )
      },
      test("a resource created with limits for its audience stores them in the order given, and one created without has none") {
        val limit = DeclaredRateLimit(
          limits = List(RateLimitWindow(limit = 600, windowSeconds = 60)),
          burst = 50,
          by = DeclaredRateLimitBy.Subject,
          mode = GuardMode.Enforce,
        )
        val second = ClientId("second-client")
        val limits = List(AudienceRateLimit(audience.head, limit), AudienceRateLimit(second, limit.copy(burst = 7)))
        val other = ResourceId("res-without-limits")
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience :+ second, Vector.empty, None, None, limits)
          _ <- env.resourceRepository.createResource(
            tenantId,
            other,
            ResourceUri("https://other.example.com"),
            audience,
            Vector.empty,
            None,
            None,
            Nil,
          )
          withLimits <- env.resourceRepository.findResource(resourceId)
          without <- env.resourceRepository.findResource(other)
        yield assertTrue(withLimits.map(_.audienceRateLimits) == Some(limits), without.map(_.audienceRateLimits) == Some(Nil))
      },
      test("create resource with secret") {
        val secret = Array.fill(32)(9.toByte)
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, Some(secret), None, Nil)
          found <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(found.map(_.secret.map(_.toVector)) == Some(Some(secret.toVector)))
      },
      test("initializes a public resource secret exactly once") {
        val initial = Array.fill(32)(3.toByte)
        val replacement = Array.fill(32)(4.toByte)
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, None, None, Nil)
          initialized <- env.resourceRepository.initializeSecret(resourceId, initial)
          initializedAgain <- env.resourceRepository.initializeSecret(resourceId, replacement)
          found <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(
          initialized,
          !initializedAgain,
          found.flatMap(_.secret).map(_.toVector).contains(initial.toVector),
          found.flatMap(_.previousSecret).isEmpty,
        )
      },
      test("rotate and delete previous secret") {
        val secret1 = Array.fill(32)(1.toByte)
        val secret2 = Array.fill(32)(2.toByte)
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, Some(secret1), None, Nil)
          _ <- env.resourceRepository.rotateSecret(resourceId, secret2)
          afterRotate <- env.resourceRepository.findResource(resourceId)
          _ <- env.resourceRepository.deletePreviousSecret(resourceId)
          afterDelete <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(
          afterRotate.map(_.secret.map(_.toVector)) == Some(Some(secret2.toVector)),
          afterRotate.map(_.previousSecret.map(_.toVector)) == Some(Some(secret1.toVector)),
          afterDelete.flatMap(_.previousSecret) == None,
        )
      },
      test("update resource fields and embedded endpoints") {
        for
          _ <- env.resourceRepository.createResource(
            tenantId,
            resourceId,
            resourceUri,
            audience,
            Vector(endpointRecord(usersListEndpointId), endpointRecord(usersDeleteEndpointId, method = "DELETE")),
            None,
            None,
            Nil,
          )
          _ <- env.resourceRepository.updateResource(
            resourceId = resourceId,
            resourcePatch = Some(ResourceUri("https://api.internal.example.com")),
            audiencePatch = PatchAudience(add = Set(ClientId("updated-client")), remove = audience.toSet),
            addEndpoints = Vector(
              endpointRecord(
                usersMeEndpointId,
                path = "/users/me",
                fetchUserInfo = true,
                inject = Vector(InjectRule(InjectTarget.header, "X-Trace", "'enabled'")),
              ),
              endpointRecord(usersCreateEndpointId, method = "POST"),
            ),
            deleteEndpoints = Set(usersListEndpointId, usersDeleteEndpointId),
          )
          found <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(
          found == Some(
            resourceRecord(
              resourceId,
              resource = ResourceUri("https://api.internal.example.com"),
              resourceAudience = List(ClientId("updated-client")),
              endpoints = Vector(
                endpointRecord(
                  usersMeEndpointId,
                  path = "/users/me",
                  fetchUserInfo = true,
                  inject = Vector(InjectRule(InjectTarget.header, "X-Trace", "'enabled'")),
                ),
                endpointRecord(usersCreateEndpointId, method = "POST"),
              ),
            ),
          ),
        )
      },
      test("audience patches add and remove without submitting the whole list") {
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, None, None, Nil)
          _ <- env.resourceRepository.updateResource(
            resourceId = resourceId,
            resourcePatch = None,
            audiencePatch = PatchAudience(add = Set(ClientId("provisioner")), remove = Set.empty),
            addEndpoints = Vector.empty,
            deleteEndpoints = Set.empty,
          )
          afterAdd <- env.resourceRepository.findResource(resourceId)
          // A second writer adding itself keeps what the first one added, where two callers
          // each submitting a whole list would have dropped it.
          _ <- env.resourceRepository.updateResource(
            resourceId = resourceId,
            resourcePatch = None,
            audiencePatch = PatchAudience(add = Set(ClientId("provisioner"), ClientId("other")), remove = Set.empty),
            addEndpoints = Vector.empty,
            deleteEndpoints = Set.empty,
          )
          afterSecond <- env.resourceRepository.findResource(resourceId)
          _ <- env.resourceRepository.updateResource(
            resourceId = resourceId,
            resourcePatch = None,
            audiencePatch = PatchAudience(add = Set.empty, remove = Set(ClientId("other"))),
            addEndpoints = Vector.empty,
            deleteEndpoints = Set.empty,
          )
          afterRemove <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(
          afterAdd.map(_.audience) == Some(audience :+ ClientId("provisioner")),
          afterSecond.map(_.audience) == Some(audience ++ List(ClientId("provisioner"), ClientId("other"))),
          afterRemove.map(_.audience) == Some(audience :+ ClientId("provisioner")),
        )
      },
      test("create a resource whose address the tenant already has, or whose id exists, is a conflict and changes nothing") {
        val other = ResourceId("orders-api")
        val limit = AudienceRateLimit(
          audience.head,
          DeclaredRateLimit(
            limits = List(RateLimitWindow(limit = 600, windowSeconds = 60)),
            burst = 50,
            by = DeclaredRateLimitBy.None,
            mode = GuardMode.Enforce,
          ),
        )
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, None, None, Nil)
          sameAddress <- env.resourceRepository
            .createResource(tenantId, other, resourceUri, audience, Vector.empty, None, None, List(limit))
            .either
          sameId <- env.resourceRepository
            .createResource(tenantId, resourceId, ResourceUri("https://elsewhere.example.com"), audience, Vector.empty, None, None, Nil)
            .either
          all <- env.resourceRepository.getAll
        yield assertTrue(
          sameAddress == Left(ResourceConflict(other)),
          sameId == Left(ResourceConflict(resourceId)),
          all == Vector(resourceRecord(resourceId)),
        )
      },
      test("create a resource writes the limits it sets for its audience with the resource") {
        val limit = AudienceRateLimit(
          audience.head,
          DeclaredRateLimit(
            limits = List(RateLimitWindow(limit = 600, windowSeconds = 60)),
            burst = 50,
            by = DeclaredRateLimitBy.None,
            mode = GuardMode.Enforce,
          ),
        )
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, None, None, List(limit))
          found <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(found.map(_.audienceRateLimits) == Some(List(limit)))
      },
      test("change a resource to an address another resource of the tenant has is a conflict and leaves the resource as it was") {
        val other = ResourceId("orders-api")
        val otherUri = ResourceUri("https://orders.example.com")
        for
          _ <- env.resourceRepository.createResource(tenantId, resourceId, resourceUri, audience, Vector.empty, None, None, Nil)
          _ <- env.resourceRepository.createResource(tenantId, other, otherUri, audience, Vector.empty, None, None, Nil)
          result <- env.resourceRepository
            .updateResource(other, Some(resourceUri), PatchAudience(Set.empty, Set.empty), Vector.empty, Set.empty)
            .either
          found <- env.resourceRepository.findResource(other)
        yield assertTrue(
          result == Left(ResourceConflict(other)),
          found.map(_.resource) == Some(otherUri),
        )
      },
      test("delete resource") {
        for
          _ <- env.resourceRepository.createResource(
            tenantId,
            resourceId,
            resourceUri,
            audience,
            Vector(endpointRecord(usersListEndpointId)),
            None,
            None,
            Nil,
          )
          _ <- env.resourceRepository.deleteResource(resourceId)
          found <- env.resourceRepository.findResource(resourceId)
        yield assertTrue(found.isEmpty)
      },
    )

object ResourceRepositorySpec:
  case class Env(resourceRepository: ResourceRepository)
