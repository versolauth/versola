package versola.central.configuration.resources

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.clients.ClientId
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.partners.PartnerId
import versola.central.configuration.sync.SyncEvent
import versola.central.configuration.tenants.{TenantId, TenantRecord, TenantRepository}
import versola.central.configuration.{
  CreateResourceEndpointRequest,
  CreateResourceRequest,
  InjectRule,
  InjectTarget,
  PatchAudience,
  ResourceUri,
  UpdateResourceRequest,
}
import versola.central.{CentralConfig, TestCentralConfig}
import versola.util.cel.CelEvaluator
import versola.util.http.{DeclaredRateLimit, DeclaredRateLimitBy, GuardMode, RateLimitWindow}
import versola.util.{ReloadingCache, Secret, SecureRandom, SecurityService}
import zio.*
import zio.test.*

import java.util.UUID

object ResourceServiceSpec extends ZIOSpecDefault, ZIOStubs:
  private def endpointId(value: String): ResourceEndpointId = ResourceEndpointId(UUID.fromString(value))

  private val tenantId = TenantId("tenant-a")
  private val otherTenantId = TenantId("tenant-b")
  private val resourceId = ResourceId("users-api")
  private val audience = List(ClientId("test-client"))
  private val otherResourceId = ResourceId("other-api")
  private val existingEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000401")
  private val removedEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000402")
  private val createdEndpointId = endpointId("018f0f2a-1c7b-7000-8000-000000000403")
  private val originalUri = ResourceUri("https://api.example.com")
  private val updatedUri = ResourceUri("https://api.internal.example.com")
  private val allow = Some("token.role == 'admin' || token.department == 'support'")
  private val denyAware = Some("token.country != 'blocked'")
  private val inject = Vector(InjectRule(InjectTarget.header, "x-user", "token.sub"))

  private val existingEndpoint =
    ResourceEndpointRecord(existingEndpointId, "/users", "GET", false, None, Vector.empty, None, None, None, rateLimit = None)
  private val removedEndpoint =
    ResourceEndpointRecord(removedEndpointId, "/users", "DELETE", false, None, Vector.empty, None, None, None, rateLimit = None)
  private val updatedEndpoint =
    ResourceEndpointRecord(existingEndpointId, "/users/me", "GET", true, allow, inject, None, None, None, rateLimit = None)
  private val createdEndpoint =
    ResourceEndpointRecord(createdEndpointId, "/users", "POST", false, denyAware, Vector.empty, None, None, None, rateLimit = None)
  private val resource =
    ResourceRecord(
      tenantId,
      resourceId,
      originalUri,
      audience,
      Vector(existingEndpoint, removedEndpoint),
      None,
      None,
      audienceRateLimits = Nil,
      partnerId = None,
    )
  private val otherTenantResource =
    ResourceRecord(
      otherTenantId,
      otherResourceId,
      ResourceUri("https://other.example.com"),
      audience,
      Vector.empty,
      None,
      None,
      audienceRateLimits = Nil,
      partnerId = None,
    )
  private val centralSecret = Secret(Array.fill(32)(7.toByte))
  private val previousCentralSecret = Secret(Array.fill(32)(8.toByte))
  private val centralResource = ResourceRecord(
    CentralConfig.defaultTenantId,
    ResourceId("central"),
    ResourceUri("https://central.example.com"),
    List(ClientId("central-admin")),
    Vector.empty,
    secret = Some(centralSecret),
    previousSecret = Some(previousCentralSecret),
    audienceRateLimits = Nil,
    partnerId = None,
  )

  private val createRequest = CreateResourceRequest(
    tenantId = tenantId,
    resourceId = resourceId,
    resource = originalUri,
    audience = audience,
    endpoints = Vector(
      CreateResourceEndpointRequest(
        existingEndpointId,
        "/users",
        "GET",
        false,
        allow,
        inject,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
      CreateResourceEndpointRequest(
        createdEndpointId,
        "/users",
        "POST",
        true,
        denyAware,
        Vector.empty,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
    ),
    internal = false,
    audienceRateLimits = Nil,
    partnerId = None,
  )

  private val updateRequest = UpdateResourceRequest(
    resourceId = resourceId,
    resource = Some(updatedUri),
    audience = PatchAudience(add = Set(ClientId("updated-client")), remove = Set.empty),
    deleteEndpoints = Set(removedEndpointId),
    createEndpoints = Vector(
      CreateResourceEndpointRequest(
        existingEndpointId,
        "/users/me",
        "GET",
        true,
        allow,
        inject,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
      CreateResourceEndpointRequest(
        createdEndpointId,
        "/users",
        "POST",
        false,
        denyAware,
        Vector.empty,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
        rateLimit = None,
      ),
    ),
    audienceRateLimits = None,
  )

  class Env(initial: Vector[ResourceRecord] = Vector.empty):
    val cache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(initial)))
    val repository = stub[ResourceRepository]
    val tenantRepository = stub[versola.central.configuration.tenants.TenantRepository]
    val celEvaluator = CelEvaluator.Impl(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(Map.empty)))
    val secureRandom = stub[SecureRandom]
    val securityService = stub[SecurityService]
    val config = TestCentralConfig.config
    val service = ResourceService.Impl(cache, repository, tenantRepository, celEvaluator, secureRandom, securityService, config)

  /** Builds a [[ResourceService]] through [[ResourceService.live]] itself, rather than
    * constructing [[ResourceService.Impl]] directly like [[Env]] does, so the wiring in
    * `live` (the reloading cache backed by the secret-decrypting CacheSource) is exercised.
    */
  private def liveResourceService(
      repository: ResourceRepository,
      tenantRepository: TenantRepository,
      secureRandom: SecureRandom,
      securityService: SecurityService,
  ) =
    ZLayer.make[ResourceService](
      ZLayer.succeed(repository),
      ZLayer.succeed(tenantRepository),
      ZLayer.succeed(CelEvaluator.Impl(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(Map.empty)))),
      ZLayer.succeed(secureRandom),
      ZLayer.succeed(securityService),
      ZLayer.succeed(TestCentralConfig.config),
      Scope.default,
      ResourceService.live,
    )

  def spec = suite("ResourceService")(
    test("verifySecret accepts current and previous central resource secrets") {
      val env = new Env(Vector(centralResource))
      val wrongSecret = Secret(Array.fill(32)(9.toByte))

      for
        current <- env.service.verifySecret(centralSecret)
        previous <- env.service.verifySecret(previousCentralSecret)
        wrong <- env.service.verifySecret(wrongSecret)
      yield assertTrue(current, previous, !wrong)
    },
    test("getCentralEndpointIds reads the endpoints of the `central` resource from the repository, not from the cache") {
      val stored = centralResource.copy(endpoints = Vector(existingEndpoint, removedEndpoint))
      val env = new Env(Vector(centralResource)) // the cache holds it with no endpoints

      for
        _ <- env.repository.findResource.succeedsWith(Some(stored))
        ids <- env.service.getCentralEndpointIds
      yield assertTrue(ids == Set(existingEndpointId, removedEndpointId), env.repository.findResource.calls == List(ResourceId("central")))
    },
    test("getCentralEndpointIds is empty when the `central` resource is not stored, whatever else is") {
      val env = new Env(Vector(resource))

      for
        _ <- env.repository.findResource.succeedsWith(None)
        ids <- env.service.getCentralEndpointIds
      yield assertTrue(ids.isEmpty)
    },
    test("findResource reads the repository, not the cache") {
      val env = new Env(Vector(resource))

      for
        _ <- env.repository.findResource.succeedsWith(Some(resource.copy(resource = updatedUri)))
        found <- env.service.findResource(resourceId)
      yield assertTrue(found.map(_.resource) == Some(updatedUri), env.repository.findResource.calls == List(resourceId))
    },
    test("getTenantResources returns only tenant resources") {
      val env = new Env(Vector(resource, otherTenantResource))

      for result <- env.service.getTenantResources(tenantId, offset = 0, limit = None)
      yield assertTrue(result == Vector(resource))
    },
    test("getTenantResources applies pagination after filtering") {
      val pagedResource =
        ResourceRecord(tenantId, ResourceId("paged"), updatedUri, audience, Vector.empty, None, None, audienceRateLimits = Nil, partnerId = None)
      val env = new Env(Vector(resource, pagedResource, otherTenantResource))

      for result <- env.service.getTenantResources(tenantId, offset = 1, limit = Some(1))
      yield assertTrue(result == Vector(pagedResource))
    },
    // Gap: getResourcesForSync had no coverage at all (neither branch).
    test("getResourcesForSync returns every cached resource when no edge is specified") {
      val env = new Env(Vector(resource, otherTenantResource))

      for result <- env.service.getResourcesForSync(None)
      yield assertTrue(result == Vector(resource, otherTenantResource))
    },
    test("getResourcesForSync filters resources to tenants assigned to the given edge") {
      val syncEdgeId = EdgeId("edge-1")
      val env = new Env(Vector(resource, otherTenantResource))

      for
        _ <- env.tenantRepository.getServedBy.succeedsWith(Vector(tenantId))
        result <- env.service.getResourcesForSync(Some(syncEdgeId))
      yield assertTrue(result == Vector(resource))
    },
    // #962: a partner's resource (upstream secret, endpoint rules) is not served to the operator's own edge, even in a tenant bound to it.
    test("getResourcesForSync with an edge leaves out a partner's resources, in a tenant bound to the edge too") {
      val syncEdgeId = EdgeId("edge-1")
      val partnersResource = resource.copy(resourceId = ResourceId("partner-resource"), partnerId = Some(PartnerId("acme")))
      val env = new Env(Vector(resource, partnersResource))

      for
        _ <- env.tenantRepository.getServedBy.succeedsWith(Vector(tenantId))
        forEdge <- env.service.getResourcesForSync(Some(syncEdgeId))
        forAuth <- env.service.getResourcesForSync(None)
      yield assertTrue(forEdge == Vector(resource), forAuth == Vector(resource, partnersResource))
    },
    // Gap: ResourceService.live's ZLayer wiring (the reloading cache and the
    // secret-decrypting CacheSource built on top of the repository) was never built by any
    // test; Env instantiates Impl directly with a hand-made cache instead.
    test("live decrypts resource secrets loaded from the repository through the reloading cache") {
      val liveRepository = stub[ResourceRepository]
      val liveTenantRepository = stub[TenantRepository]
      val liveSecureRandom = stub[SecureRandom]
      val liveSecurityService = stub[SecurityService]
      val encryptedSecret = Array.fill(32)(9.toByte)
      val decryptedSecret = Secret(Array.fill(32)(5.toByte))
      // Both current and previous secret are set so decryptSecrets' foreach over each one
      // (two independent closures) is actually invoked, not just skipped as None.
      val storedResource = resource.copy(secret = Some(Secret(encryptedSecret)), previousSecret = Some(Secret(encryptedSecret)))

      for
        _ <- liveRepository.getAll.succeedsWith(Vector(storedResource))
        _ <- liveSecurityService.decryptAes256.succeedsWith(decryptedSecret)
        result <- (for
          service <- ZIO.service[ResourceService]
          resources <- service.getTenantResources(tenantId, 0, None)
        yield resources).provide(liveResourceService(liveRepository, liveTenantRepository, liveSecureRandom, liveSecurityService))
      yield assertTrue(result == Vector(storedResource.copy(secret = Some(decryptedSecret), previousSecret = Some(decryptedSecret))))
    },
    test("createResource delegates resource and endpoint records to repository") {
      val env = new Env

      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(createRequest)
      yield assertTrue(
        result == Right((resourceId, None)),
        env.repository.createResource.calls == List((
          tenantId,
          resourceId,
          originalUri,
          audience,
          Vector(
            ResourceEndpointRecord(existingEndpointId, "/users", "GET", false, allow, inject, None, None, None, rateLimit = None),
            ResourceEndpointRecord(createdEndpointId, "/users", "POST", true, denyAware, Vector.empty, None, None, None, rateLimit = None),
          ),
          None,
          None,
          Nil,
        )),
      )
    },
    test("createResource answers a conflict when the id or the address is taken, and updateResource when the new address is") {
      val env = new Env

      for
        _ <- env.repository.createResource.failsWith(ResourceConflict(resourceId))
        _ <- env.repository.findResource.succeedsWith(None)
        _ <- env.repository.updateResource.failsWith(ResourceConflict(resourceId))
        created <- env.service.createResource(createRequest)
        updated <- env.service.updateResource(updateRequest.copy(resource = Some(originalUri)))
      yield assertTrue(
        created == Left(ResourceValidationError.ResourceConflict),
        updated == Left(ResourceValidationError.ResourceConflict),
        // a refused update does not go on to write the limits
        env.repository.updateAudienceRateLimits.calls.isEmpty,
      )
    },
    test("createResource stores the rate limit declared on an endpoint, and one that breaks a policy rule is refused") {
      val env = new Env
      val limit = DeclaredRateLimit(
        limits = List(RateLimitWindow(limit = 60, windowSeconds = 60)),
        burst = 10,
        by = DeclaredRateLimitBy.Subject,
        mode = GuardMode.Enforce,
      )
      def withLimit(rateLimit: DeclaredRateLimit) =
        createRequest.copy(endpoints = Vector(createRequest.endpoints.head.copy(rateLimit = Some(rateLimit))))
      for
        _ <- env.repository.createResource.succeedsWith(())
        stored <- env.service.createResource(withLimit(limit))
        burstTooHigh <- env.service.createResource(withLimit(limit.copy(burst = 61)))
        noWindow <- env.service.createResource(withLimit(limit.copy(limits = Nil)))
      yield assertTrue(
        stored == Right((resourceId, None)),
        env.repository.createResource.calls.map(_._5.head.rateLimit) == List(Some(limit)),
        burstTooHigh == Left(ResourceValidationError.InvalidRateLimit(
          existingEndpointId,
          "policy resource-endpoint: burst must not exceed the smallest limit",
        )),
        noWindow == Left(ResourceValidationError.InvalidRateLimit(
          existingEndpointId,
          "policy resource-endpoint: limits must have at least one window",
        )),
        // the refused requests reached the repository no more than the first
        env.repository.createResource.calls.size == 1,
      )
    },
    test("updateResource refuses a replacement endpoint whose rate limit breaks a rule") {
      val env = new Env
      val bad = DeclaredRateLimit(
        limits = List(RateLimitWindow(limit = 1, windowSeconds = 60)),
        burst = 2,
        by = DeclaredRateLimitBy.None,
        mode = GuardMode.Shadow,
      )
      val request = UpdateResourceRequest(
        resourceId = resourceId,
        resource = None,
        audience = PatchAudience(Set.empty, Set.empty),
        deleteEndpoints = Set.empty,
        createEndpoints = Vector(createRequest.endpoints.head.copy(rateLimit = Some(bad))),
        audienceRateLimits = None,
      )
      for
        _ <- env.repository.findResource.succeedsWith(None)
        result <- env.service.updateResource(request)
      yield assertTrue(
        result.left.exists(_.isInstanceOf[ResourceValidationError.InvalidRateLimit]),
        env.repository.updateResource.calls.isEmpty,
      )
    },
    test("createResource rejects the ids the platform's own resources have: edge, central and auth, whether or not a row of that name exists") {
      val env = new Env

      for results <- ZIO.foreach(List("edge", "central", "auth"))(id => env.service.createResource(createRequest.copy(resourceId = ResourceId(id))))
      yield assertTrue(
        results.forall(_ == Left(ResourceValidationError.ReservedResourceId)),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource rejects an invalid resource id") {
      val env = new Env
      val badRequest = createRequest.copy(resourceId = ResourceId("Users_api"))

      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidResourceId),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource generates and encrypts a secret when internal is true") {
      val env = new Env
      val rawSecret = Array.fill(32)(7.toByte)
      val encryptedSecret = Array.fill(32)(8.toByte)

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(rawSecret)
        _ <- env.securityService.encryptAes256.succeedsWith(encryptedSecret)
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(createRequest.copy(internal = true))
      yield assertTrue(
        result == Right((resourceId, Some(Secret(rawSecret)))),
        env.repository.createResource.calls.head._6 == Some(encryptedSecret),
      )
    },
    test("createResource returns error when allow expression is invalid CEL") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users",
            "GET",
            false,
            Some("token.role =="),
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )

      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(badRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_.isInstanceOf[ResourceValidationError.InvalidAllowExpression]),
        env.repository.createResource.calls.isEmpty,
      )
    },
    // Gap: pathSegments' `case "" => Vector.empty` branch (the root path, stripped of its
    // leading slash) was never reached; every other endpoint path test has segments after "/".
    test("createResource accepts the root path as a valid endpoint") {
      val env = new Env
      val request = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(request)
      yield assertTrue(
        result == Right((resourceId, None)),
        env.repository.createResource.calls.nonEmpty,
      )
    },
    test("createResource accepts endpoint paths with named path parameters") {
      val env = new Env
      val request = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/tenants/{tenantId}/orders/{orderId}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(request)
      yield assertTrue(
        result == Right((resourceId, None)),
        env.repository.createResource.calls.head._5 == Vector(
          ResourceEndpointRecord(
            existingEndpointId,
            "/tenants/{tenantId}/orders/{orderId}",
            "GET",
            false,
            None,
            Vector.empty,
            None,
            None,
            None,
            rateLimit = None,
          ),
        ),
      )
    },
    test("createResource returns error when a path parameter is malformed") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users/{}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidEndpointPath(existingEndpointId)),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource returns error when a path parameter is not a complete segment") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users/u-{id}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidEndpointPath(existingEndpointId)),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource returns error when path parameter names repeat") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users/{id}/orders/{id}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidEndpointPath(existingEndpointId)),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource returns error when two endpoints of the same method have the same path shape") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users/{id}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
          CreateResourceEndpointRequest(
            createdEndpointId,
            "/users/{userId}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.AmbiguousEndpointPath(createdEndpointId, "/users/{userId}")),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource accepts a static endpoint alongside a parameterized one of the same method") {
      val env = new Env
      val request = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users/me",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
          CreateResourceEndpointRequest(
            createdEndpointId,
            "/users/{userId}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(request)
      yield assertTrue(
        result == Right((resourceId, None)),
        env.repository.createResource.calls.nonEmpty,
      )
    },
    test("createResource returns error when endpoint path contains consecutive slashes") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users//list",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidEndpointPath(existingEndpointId)),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource returns error when endpoint path contains disallowed characters") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users/:id",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidEndpointPath(existingEndpointId)),
        env.repository.createResource.calls.isEmpty,
      )
    },
    // Gap: validateEndpoints' fold short-circuit (`case (Some(err), _) => ...`, skipping
    // validation once an earlier endpoint already failed) was never reached because every
    // existing invalid-endpoint test used a single-endpoint request.
    test("createResource stops validating endpoints once an earlier one already failed") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users/{}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
          CreateResourceEndpointRequest(
            createdEndpointId,
            "/users",
            "POST",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )
      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidEndpointPath(existingEndpointId)),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource returns error when inject expression is invalid CEL") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users",
            "GET",
            false,
            allow,
            Vector(InjectRule(InjectTarget.header, "x-bad", "(unterminated")),
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )

      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(badRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_.isInstanceOf[ResourceValidationError.InvalidInjectExpression]),
        env.repository.createResource.calls.isEmpty,
      )
    },
    // Gap: same fold short-circuit as above, but for inject rules within a single endpoint
    // (`injectCheck`'s `case (Some(err), _) => ...`) - needs 2+ inject rules, first invalid.
    test("createResource stops validating inject rules once an earlier one already failed") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users",
            "GET",
            false,
            None,
            Vector(InjectRule(InjectTarget.header, "x-bad", "(unterminated"), InjectRule(InjectTarget.header, "x-user", "token.sub")),
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )

      for result <- env.service.createResource(badRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_.isInstanceOf[ResourceValidationError.InvalidInjectExpression]),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource returns error when stepUpCondition expression is invalid CEL") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users",
            "GET",
            false,
            allow,
            Vector.empty,
            stepUpCondition = Some("request.body.amount >"),
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )

      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(badRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_.isInstanceOf[ResourceValidationError.InvalidStepUpConditionExpression]),
        env.repository.createResource.calls.isEmpty,
      )
    },
    test("createResource returns error when stepUpCondition expression does not return boolean") {
      val env = new Env
      val badRequest = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users",
            "GET",
            false,
            allow,
            Vector.empty,
            stepUpCondition = Some("'mfa'"), // string instead of boolean
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )

      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(badRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_.isInstanceOf[ResourceValidationError.InvalidStepUpConditionExpression]),
        env.repository.createResource.calls.isEmpty,
      )
    },
    // Gap: every stepUpCondition test above exercises only the error paths of the validate
    // call; the success path (`.as(Option.empty[ResourceValidationError])`) was never hit.
    test("createResource accepts endpoint with a valid boolean stepUpCondition expression") {
      val env = new Env
      val request = createRequest.copy(
        endpoints = Vector(
          CreateResourceEndpointRequest(
            existingEndpointId,
            "/users",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = Some("true"),
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )

      for
        _ <- env.repository.createResource.succeedsWith(())
        result <- env.service.createResource(request)
      yield assertTrue(
        result == Right((resourceId, None)),
        env.repository.createResource.calls.nonEmpty,
      )
    },
    test("createResource stores the limits the resource sets for its audience, and refuses one that is not valid") {
      val env = new Env
      val limit = DeclaredRateLimit(
        limits = List(RateLimitWindow(limit = 600, windowSeconds = 60)),
        burst = 50,
        mode = GuardMode.Enforce,
        by = DeclaredRateLimitBy.None,
      )
      val client = audience.head
      def with_(limits: AudienceRateLimit*) = createRequest.copy(audienceRateLimits = limits.toList)
      for
        _ <- env.repository.createResource.succeedsWith(())
        stored <- env.service.createResource(with_(AudienceRateLimit(client, limit)))
        outsider <- env.service.createResource(with_(AudienceRateLimit(ClientId("stranger"), limit)))
        twice <- env.service.createResource(with_(AudienceRateLimit(client, limit), AudienceRateLimit(client, limit)))
        burst <- env.service.createResource(with_(AudienceRateLimit(client, limit.copy(burst = 601))))
        byClient <- env.service.createResource(with_(AudienceRateLimit(client, limit.copy(by = DeclaredRateLimitBy.Client))))
      yield assertTrue(
        stored == Right((resourceId, None)),
        // written in the same statement group as the resource, not by a second call
        env.repository.createResource.calls.map(_._8) == List(List(AudienceRateLimit(client, limit))),
        env.repository.updateAudienceRateLimits.calls.isEmpty,
        outsider == Left(ResourceValidationError.InvalidAudienceRateLimit(
          ClientId("stranger"),
          "the client is not in the audience of this resource",
        )),
        twice == Left(ResourceValidationError.InvalidAudienceRateLimit(client, "the client has two limits")),
        burst == Left(ResourceValidationError.InvalidAudienceRateLimit(client, "policy resource-client: burst must not exceed the smallest limit")),
        byClient.left.exists(_.isInstanceOf[ResourceValidationError.InvalidAudienceRateLimit]),
        // only the first request reached the repository
        env.repository.createResource.calls.size == 1,
      )
    },
    test("updateResource replaces the audience limits as a whole, keeps them when absent, and drops those of a client it removes") {
      val limit = DeclaredRateLimit(
        limits = List(RateLimitWindow(limit = 600, windowSeconds = 60)),
        mode = GuardMode.Enforce,
        burst = 1,
        by = DeclaredRateLimitBy.None,
      )
      val other = ClientId("other-client")
      val both = resource.copy(
        audience = List(audience.head, other),
        audienceRateLimits = List(AudienceRateLimit(audience.head, limit), AudienceRateLimit(other, limit)),
      )
      val untouched = updateRequest.copy(audience = PatchAudience.empty, createEndpoints = Vector.empty, deleteEndpoints = Set.empty, resource = None)
      val env = new Env
      for
        _ <- env.repository.findResource.succeedsWith(Some(both))
        _ <- env.repository.updateResource.succeedsWith(())
        _ <- env.repository.updateAudienceRateLimits.succeedsWith(())
        // absent: nothing to write
        _ <- env.service.updateResource(untouched)
        // removing a client from the audience drops its limit
        _ <- env.service.updateResource(untouched.copy(audience = PatchAudience(add = Set.empty, remove = Set(other))))
        // an empty list removes them all
        _ <- env.service.updateResource(untouched.copy(audienceRateLimits = Some(Nil)))
        // a new set
        replaced = List(AudienceRateLimit(other, limit.copy(burst = 1)))
        _ <- env.service.updateResource(untouched.copy(audienceRateLimits = Some(replaced)))
        outsider <- env.service.updateResource(untouched.copy(audienceRateLimits = Some(List(AudienceRateLimit(ClientId("stranger"), limit)))))
        // a limit for a client this very request removes from the audience
        removedHere <- env.service.updateResource(
          untouched.copy(
            audience = PatchAudience(add = Set.empty, remove = Set(other)),
            audienceRateLimits = Some(List(AudienceRateLimit(other, limit))),
          ),
        )
      yield assertTrue(
        env.repository.updateAudienceRateLimits.calls == List(
          (resourceId, List(AudienceRateLimit(audience.head, limit))),
          (resourceId, Nil),
          (resourceId, replaced),
        ),
        outsider.left.exists(_.isInstanceOf[ResourceValidationError.InvalidAudienceRateLimit]),
        removedHere.left.exists(_.isInstanceOf[ResourceValidationError.InvalidAudienceRateLimit]),
      )
    },
    test("updateResource delegates patches and endpoint replacements to repository") {
      val env = new Env

      for
        _ <- env.repository.findResource.succeedsWith(Some(resource))
        _ <- env.repository.updateResource.succeedsWith(())
        result <- env.service.updateResource(updateRequest)
      yield assertTrue(
        result == Right(()),
        env.repository.updateResource.calls == List((
          resourceId,
          Some(updatedUri),
          PatchAudience(add = Set(ClientId("updated-client")), remove = Set.empty),
          Vector(updatedEndpoint, createdEndpoint),
          Set(removedEndpointId),
        )),
      )
    },
    // Gap: updateResource's own `validateEndpoints(...).flatMap { case Some(error) => ... }`
    // branch was never reached; existing update tests either succeed outright or fail via
    // findAmbiguousEndpoint (which runs only once validateEndpoints returns None).
    test("updateResource returns error when a submitted endpoint fails validation") {
      val env = new Env
      val badRequest = updateRequest.copy(
        createEndpoints = Vector(
          CreateResourceEndpointRequest(
            createdEndpointId,
            "/users/{}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
      )

      for result <- env.service.updateResource(badRequest)
      yield assertTrue(
        result == Left(ResourceValidationError.InvalidEndpointPath(createdEndpointId)),
        env.repository.findResource.calls.isEmpty,
        env.repository.updateResource.calls.isEmpty,
      )
    },
    // Gap: finalEndpointRefs' `existing.fold(Vector.empty[...])(...)` "missing resource" branch
    // was never reached; every other update test stubs findResource to return Some(...).
    test("updateResource treats a missing existing resource as having no retained endpoints") {
      val env = new Env
      val request = UpdateResourceRequest(
        resourceId = resourceId,
        resource = None,
        audience = PatchAudience.empty,
        deleteEndpoints = Set.empty,
        createEndpoints = Vector(
          CreateResourceEndpointRequest(
            createdEndpointId,
            "/users",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
        audienceRateLimits = None,
      )

      for
        _ <- env.repository.findResource.succeedsWith(None)
        _ <- env.repository.updateResource.succeedsWith(())
        result <- env.service.updateResource(request)
      yield assertTrue(
        result == Right(()),
        env.repository.updateResource.calls.nonEmpty,
      )
    },
    test("updateResource returns error when a submitted endpoint is ambiguous with one retained from the existing resource") {
      val env = new Env
      val storedParameterized =
        ResourceEndpointRecord(existingEndpointId, "/users/{id}", "GET", false, None, Vector.empty, None, None, None, rateLimit = None)
      val storedResource =
        ResourceRecord(
          tenantId,
          resourceId,
          originalUri,
          audience,
          Vector(storedParameterized),
          None,
          None,
          audienceRateLimits = Nil,
          partnerId = None,
        )
      val request = UpdateResourceRequest(
        resourceId = resourceId,
        resource = None,
        audience = PatchAudience.empty,
        deleteEndpoints = Set.empty,
        createEndpoints = Vector(
          CreateResourceEndpointRequest(
            createdEndpointId,
            "/users/{userId}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
        audienceRateLimits = None,
      )

      for
        _ <- env.repository.findResource.succeedsWith(Some(storedResource))
        _ <- env.repository.updateResource.succeedsWith(())
        result <- env.service.updateResource(request)
      yield assertTrue(
        result == Left(ResourceValidationError.AmbiguousEndpointPath(createdEndpointId, "/users/{userId}")),
        env.repository.updateResource.calls.isEmpty,
      )
    },
    test("updateResource accepts a submitted endpoint ambiguous with one it also deletes") {
      val env = new Env
      val storedParameterized =
        ResourceEndpointRecord(existingEndpointId, "/users/{id}", "GET", false, None, Vector.empty, None, None, None, rateLimit = None)
      val storedResource =
        ResourceRecord(
          tenantId,
          resourceId,
          originalUri,
          audience,
          Vector(storedParameterized),
          None,
          None,
          audienceRateLimits = Nil,
          partnerId = None,
        )
      val request = UpdateResourceRequest(
        resourceId = resourceId,
        resource = None,
        audience = PatchAudience.empty,
        deleteEndpoints = Set(existingEndpointId),
        createEndpoints = Vector(
          CreateResourceEndpointRequest(
            createdEndpointId,
            "/users/{userId}",
            "GET",
            false,
            None,
            Vector.empty,
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          ),
        ),
        audienceRateLimits = None,
      )

      for
        _ <- env.repository.findResource.succeedsWith(Some(storedResource))
        _ <- env.repository.updateResource.succeedsWith(())
        result <- env.service.updateResource(request)
      yield assertTrue(
        result == Right(()),
        env.repository.updateResource.calls.nonEmpty,
      )
    },
    test("deleteResource delegates id to repository") {
      val env = new Env

      for
        _ <- env.repository.deleteResource.succeedsWith(())
        _ <- env.service.deleteResource(resourceId)
      yield assertTrue(env.repository.deleteResource.calls == List(resourceId))
    },
    test("rotateSecret returns new secret and stores encrypted secret") {
      val env = new Env
      val rawSecret = Array.fill(32)(3.toByte)
      val encryptedSecret = Array.fill(32)(4.toByte)

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(rawSecret)
        _ <- env.securityService.encryptAes256.succeedsWith(encryptedSecret)
        _ <- env.repository.rotateSecret.succeedsWith(true)
        result <- env.service.rotateSecret(resourceId)
        rotateCall = env.repository.rotateSecret.calls.head
      yield assertTrue(
        result == Secret(rawSecret),
        rotateCall._1 == resourceId,
        rotateCall._2.sameElements(encryptedSecret),
      )
    },
    test("deletePreviousSecret delegates id to repository") {
      val env = new Env

      for
        _ <- env.repository.deletePreviousSecret.succeedsWith(())
        _ <- env.service.deletePreviousSecret(resourceId)
      yield assertTrue(env.repository.deletePreviousSecret.calls == List(resourceId))
    },
    test("rotateSecret fails when repository rejects a public or already rotating resource") {
      val env = new Env
      val rawSecret = Array.fill(32)(3.toByte)
      val encryptedSecret = Array.fill(32)(4.toByte)

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(rawSecret)
        _ <- env.securityService.encryptAes256.succeedsWith(encryptedSecret)
        _ <- env.repository.rotateSecret.succeedsWith(false)
        result <- env.service.rotateSecret(resourceId).either
      yield assertTrue(result == Left(ResourceService.SecretRotationInProgress))
    },
    test("sync removes cached resource on delete event") {
      val env = new Env(Vector(resource, otherTenantResource))

      for
        _ <- env.service.sync(SyncEvent.ResourcesUpdated(tenantId, resourceId, SyncEvent.Op.DELETE))
        cached <- env.cache.get
      yield assertTrue(cached == Vector(otherTenantResource))
    },
    test("sync upserts fetched resource for non-delete event") {
      val env = new Env(Vector(resource, otherTenantResource))
      val updatedResource =
        ResourceRecord(
          tenantId,
          resourceId,
          updatedUri,
          audience,
          Vector(updatedEndpoint, createdEndpoint),
          None,
          None,
          audienceRateLimits = Nil,
          partnerId = None,
        )

      for
        _ <- env.repository.findResource.succeedsWith(Some(updatedResource))
        _ <- env.service.sync(SyncEvent.ResourcesUpdated(tenantId, resourceId, SyncEvent.Op.UPDATE))
        cached <- env.cache.get
      yield assertTrue(
        env.repository.findResource.calls == List(resourceId),
        cached == Vector(updatedResource, otherTenantResource),
      )
    },
    test("sync removes cached resource when record is missing on non-delete event") {
      val env = new Env(Vector(resource, otherTenantResource))

      for
        _ <- env.repository.findResource.succeedsWith(None)
        _ <- env.service.sync(SyncEvent.ResourcesUpdated(tenantId, resourceId, SyncEvent.Op.UPDATE))
        cached <- env.cache.get
      yield assertTrue(
        env.repository.findResource.calls == List(resourceId),
        cached == Vector(otherTenantResource),
      )
    },
  )
