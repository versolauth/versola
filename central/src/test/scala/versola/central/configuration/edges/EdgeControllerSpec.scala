package versola.central.configuration.edges

import com.nimbusds.jose.jwk.RSAKey
import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.configuration.challenges.*
import versola.central.configuration.clients.ClientId
import versola.central.configuration.partners.{
  PartnerContact,
  PartnerId,
  PartnerLimits,
  PartnerRecord,
  PartnerRegistry,
  PartnerSettings,
  PartnerStatus,
}
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.tenants.{TenantId, TenantRecord, TenantRepository}
import versola.central.configuration.topology.CellRegistry
import versola.central.configuration.topology.{RegionId, TopologyRepository}
import versola.central.{TestAdminAuth, TestCentralConfig}
import versola.util.http.RateLimitScope
import versola.util.http.{
  AccessLogPolicy,
  GuardMode,
  InboundPolicy,
  Observability,
  OverloadPolicy,
  RateLimitDimension,
  RateLimitPolicies,
  RateLimitPolicy,
  RateLimitWindow,
}
import versola.util.{JWT, RsaKeyPair}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.{RSAPrivateKey, RSAPublicKey}

object EdgeControllerSpec extends ZIOSpecDefault, ZIOStubs:

  private val edgeId = EdgeId("edge-1")

  private val testKeyPair: RsaKeyPair =
    val gen = KeyPairGenerator.getInstance("RSA")
    gen.initialize(2048)
    val pair = gen.generateKeyPair()
    RsaKeyPair(
      keyId = "2026-04-29_18-30-00",
      publicKey = pair.getPublic.asInstanceOf[RSAPublicKey],
      privateKey = pair.getPrivate.asInstanceOf[RSAPrivateKey],
    )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Stub[EdgeService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[EdgeService]) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
      owner: Option[PartnerRecord] = None,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        edgeService = stub[EdgeService]
        resourceService = stub[ResourceService]
        tenantRepository = stub[TenantRepository]
        groupService = stub[EdgeGroupService]
        identityService = stub[EdgeIdentityService]
        partners = stub[PartnerRegistry]
        certificates = stub[EdgeCertificateRepository]
        relayService = stub[ClientCertificateRelayService]
        challengeSettings = stub[ChallengeSettingsService]
        _ <- challengeSettings.getAllSettings.succeedsWith(Vector.empty)
        _ <- partners.getAll.succeedsWith(owner.toVector)
        _ <- relayService.state.succeedsWith(
          ClientCertificateRelayService.State(edges = Vector.empty, bounds = Map.empty, latestNotBefore = Map.empty),
        )
        _ <- relayService.retire.succeedsWith(())
        _ <- partners.findByGroup.succeedsWith(owner)
        _ <- certificates.latest.succeedsWith(Map.empty)
        topology = stub[TopologyRepository]
        // The first edge is a site in a region, the others are in none.
        _ <- topology.getEdgeRegions.succeedsWith(Map(edgeId -> RegionId("almaty")))
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            EdgeController.routes.provideEnvironment(
              ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++
                ZEnvironment[EdgeGroupService](groupService) ++
                ZEnvironment[EdgeIdentityService](identityService) ++
                ZEnvironment[EdgeCertificateRepository](certificates) ++
                ZEnvironment[PartnerRegistry](partners) ++
                ZEnvironment[ResourceService](resourceService) ++
                ZEnvironment[TenantRepository](tenantRepository) ++
                ZEnvironment[TopologyRepository](topology) ++
                ZEnvironment(TestCentralConfig.config) ++
                ZEnvironment[ClientCertificateRelayService](relayService) ++
                ZEnvironment[ChallengeSettingsService](challengeSettings) ++
                tracing,
            ),
          ),
        )
        _ <- resourceService.verifySecret.succeedsWith(true)
        _ <- tenantRepository.getAll.succeedsWith(Vector.empty)
        _ <- groupService.find.succeedsWith(Some(EdgeGroupRecord(EdgeGroup.DefaultId, EdgeGroupKind.FirstParty)))
        _ <- setup(edgeService)
        response <- client.batched(request.addHeader(TestAdminAuth.basicAuthHeader))
        verifyResult <- verify(response, edgeService)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  /** The edge-facing routes authenticate with `authorizeInternal`, not the Basic header every
    * other route here uses, so these cases build their own credentials. */
  private def internalTestCase(
      description: String,
      url: URL = URL.root / "configuration" / "edges" / "registry",
      token: Stub[EdgeService] => Task[String],
      tenants: Vector[TenantRecord] = Vector.empty,
      relay: ClientCertificateRelayService.State =
        ClientCertificateRelayService.State(edges = Vector.empty, bounds = Map.empty, latestNotBefore = Map.empty),
      ownTerminator: Set[TenantId] = Set.empty,
      expectedStatus: Status,
      setup: Stub[EdgeService] => UIO[Unit] = _ => ZIO.unit,
      verify: Response => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        edgeService = stub[EdgeService]
        resourceService = stub[ResourceService]
        tenantRepository = stub[TenantRepository]
        groupService = stub[EdgeGroupService]
        identityService = stub[EdgeIdentityService]
        partners = stub[PartnerRegistry]
        certificates = stub[EdgeCertificateRepository]
        relayService = stub[ClientCertificateRelayService]
        challengeSettings = stub[ChallengeSettingsService]
        _ <- challengeSettings.getAllSettings.succeedsWith(ownTerminator.toVector.map(settingsWithHeader))
        _ <- partners.getAll.succeedsWith(Vector.empty)
        _ <- relayService.state.succeedsWith(relay)
        _ <- certificates.latest.succeedsWith(Map.empty)
        topology = stub[TopologyRepository]
        // The first edge is a site in a region, the others are in none.
        _ <- topology.getEdgeRegions.succeedsWith(Map(edgeId -> RegionId("almaty")))
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            EdgeController.routes.provideEnvironment(
              ZEnvironment[EdgeService](edgeService) ++ ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++
                ZEnvironment[EdgeGroupService](groupService) ++
                ZEnvironment[EdgeIdentityService](identityService) ++
                ZEnvironment[EdgeCertificateRepository](certificates) ++
                ZEnvironment[PartnerRegistry](partners) ++
                ZEnvironment[ResourceService](resourceService) ++
                ZEnvironment[TenantRepository](tenantRepository) ++
                ZEnvironment[TopologyRepository](topology) ++
                ZEnvironment(TestCentralConfig.config) ++
                ZEnvironment[ClientCertificateRelayService](relayService) ++
                ZEnvironment[ChallengeSettingsService](challengeSettings) ++
                tracing,
            ),
          ),
        )
        _ <- tenantRepository.getAll.succeedsWith(tenants)
        _ <- groupService.find.succeedsWith(Some(EdgeGroupRecord(EdgeGroup.DefaultId, EdgeGroupKind.FirstParty)))
        // `token` stubs `find` for `authorizeInternal`; a case that wants a particular record
        // back from it sets its own afterwards, so its setup runs second.
        raw <- token(edgeService)
        _ <- setup(edgeService)
        response <- client.batched(Request.get(url).addHeader(Header.Authorization.Bearer(raw)))
        verifyResult <- verify(response)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  /** What auth presents: signed with central's own secret key, carrying no `edge_id`, exactly
    * as auth's `CentralSyncTokenService` mints it. */
  private val authSyncToken: Stub[EdgeService] => Task[String] = _ =>
    JWT.serialize(
      claims = JWT.Claims("auth", "auth", List("central"), Json.Obj()),
      ttl = 10.minutes,
      signature = TestCentralConfig.authSignature,
    )

  /** What an edge presents: signed with its own registered key and naming itself. */
  private val edgeSyncToken: Stub[EdgeService] => Task[String] = service =>
    for
      _ <- service.find.succeedsWith(Some(edgeRecord))
      token <- JWT.serialize(
        claims = JWT.Claims("edge", "edge", List("central"), Json.Obj()),
        ttl = 10.minutes,
        signature = JWT.Signature.Asymmetric(JWT.Algorithm.PS256, testKeyPair.keyId, testKeyPair.privateKey),
        headers = Map("edge_id" -> edgeId.toString),
      )
    yield token

  private val publicJwk: Json.Obj =
    RSAKey.Builder(testKeyPair.publicKey).keyID(testKeyPair.keyId).build()
      .toJSONString.fromJson[Json.Obj].getOrElse(Json.Obj())

  private val relayBound = java.time.Instant.parse("2026-12-30T10:00:00Z")

  /** The settings of a tenant whose own TLS terminator names the client certificate in a header. */
  private def settingsWithHeader(tenantId: TenantId) = ChallengeSettingsRecord(
    tenantId = tenantId,
    phoneRegions = List.empty,
    emailRegistration = EmailRegistration.Closed,
    defaultRoles = Set(ChallengeSettingsRecord.DefaultRoleId),
    submissionLimits = SubmissionLimits.empty,
    otpLength = 6,
    otpResendAfter = 60,
    passkeySettings = PasskeySettings("localhost", "Test", List("http://localhost"), "preferred"),
    authConversationTtlSeconds = 900,
    sessionTtlSeconds = 86400,
    sessionIdleTtlSeconds = None,
    userAgentTtlSeconds = 15552000,
    ipHeader = "X-Real-IP",
    acrVocabulary = None,
    postLogoutRedirectUris = List.empty,
    requireDpopNonce = false,
    mtlsCertificateHeader = Some("X-Client-Cert"),
    mtlsCertificateEncoding = Some(MtlsCertificateEncoding.urlEncodedPem),
    signingKeyId = None,
    clientAssertionMaxLifetimeSeconds = 300,
    securityProfile = SecurityProfile.fapi2,
    logoLight = None,
    logoDark = None,
    auditSettings = AuditSettings.default,
  )

  private val edgeRecord = EdgeRecord(
    edgeId,
    Some(publicJwk),
    oldPublicKey = None,
    requireDpopNonce = true,
    overloadPolicy = None,
    accessLogPolicy = None,
    rateLimitPolicies = None,
    policyMeta = None,
    groupId = EdgeGroup.DefaultId,
    groupKind = EdgeGroupKind.FirstParty,
    publicUrl = None,
  )

  private val rateLimits = RateLimitPolicies(
    List(RateLimitPolicy(
      name = "per-client",
      by = List(RateLimitDimension.Client),
      limits = List(RateLimitWindow(limit = 100, windowSeconds = 60)),
      burst = 5,
      scope = RateLimitScope.EdgeWide,
      cost = 1,
      mode = GuardMode.Shadow,
    )),
    replicas = 1,
  )

  private def partnerOwning(groupId: EdgeGroupId) = PartnerRecord(
    id = PartnerId("acme"),
    tenantId = TenantId("tenant-a"),
    displayName = "ACME",
    logoUri = None,
    contact = PartnerContact("ops@acme.example", None),
    status = PartnerStatus.Active,
    limits = PartnerLimits(Set.empty, Set("acme.example"), None, 10, 3, 600L, 86400L, PartnerLimits.AllowedAuthMethods),
    groupId = groupId,
    consoleClientId = ClientId("acme-console"),
    settings = PartnerSettings.empty,
    reviewAt = None,
    createdAt = java.time.Instant.parse("2026-01-01T00:00:00Z"),
    version = 0L,
  )

  // lazy: it reads vals declared below it, which an object initialises in order
  private lazy val storedRecord = edgeRecord.copy(
    overloadPolicy = Some(overloadPolicy),
    rateLimitPolicies = Some(rateLimits),
    policyMeta = Some(Map(
      "overload" -> PolicySectionMeta(2, java.time.Instant.parse("2026-10-27T10:00:00Z")),
      "rateLimits" -> PolicySectionMeta(1, java.time.Instant.parse("2026-10-27T11:00:00Z")),
    )),
  )

  // the answer is read with zio-json, the codec the server writes it with (a schema codec reads a Map as an array of pairs)
  private def decoded[A: JsonDecoder](response: Response): Task[A] =
    response.body.asString.flatMap(body => ZIO.fromEither(body.fromJson[A]).mapError(error => RuntimeException(s"$error: $body")))

  private def patchFor(edge: String, body: String, params: (String, String)*): Request =
    Request(
      method = Method.PATCH,
      url =
        params.foldLeft((URL.root / "configuration" / "edges" / "policies").addQueryParam("edgeId", edge))((url, p) => url.addQueryParam(p._1, p._2)),
      body = Body.fromString(body),
    ).addHeader(Header.ContentType(MediaType.application.json))

  private def patch(body: String, params: (String, String)*): Request = patchFor(edgeId.toString, body, params*)

  private val accessLogPolicy = AccessLogPolicy(mode = Some("sampled"), successSampleRate = Some(0.1), slowMillis = None)

  private val overloadPolicy = OverloadPolicy(
    inbound = Some(InboundPolicy(
      mode = Some("enforce"),
      maxInFlight = Some(100),
      continuationShare = None,
      startShare = None,
      retryAfterSeconds = None,
      adaptive = None,
    )),
    outbound = None,
  )

  def spec = suite("EdgeController")(
    controllerTestCase(
      description = "get all edges returns 200 OK",
      request = Request.get(URL.root / "configuration" / "edges"),
      expectedStatus = Status.Ok,
      setup = service => service.getAllEdges.succeedsWith(Vector.empty),
    ),
    controllerTestCase(
      description = "get all edges maps each record's id and old-key presence",
      request = Request.get(URL.root / "configuration" / "edges"),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getAllEdges.succeedsWith(
          Vector(
            EdgeRecord(
              edgeId,
              Some(Json.Obj()),
              oldPublicKey = None,
              requireDpopNonce = true,
              overloadPolicy = None,
              accessLogPolicy = None,
              rateLimitPolicies = None,
              policyMeta = None,
              groupId = EdgeGroup.DefaultId,
              groupKind = EdgeGroupKind.FirstParty,
              publicUrl = None,
            ),
            EdgeRecord(
              EdgeId("edge-2"),
              Some(Json.Obj()),
              oldPublicKey = Some(Json.Obj()),
              requireDpopNonce = false,
              overloadPolicy = None,
              accessLogPolicy = None,
              rateLimitPolicies = None,
              policyMeta = None,
              groupId = EdgeGroup.DefaultId,
              groupKind = EdgeGroupKind.FirstParty,
              publicUrl = None,
            ),
          ),
        ),
      verify = (response, _) =>
        for body <- response.body.asJson[GetAllEdgesResponse]
        yield assertTrue(
          body.edges == List(
            EdgeResponse(
              edgeId,
              hasOldKey = false,
              requireDpopNonce = true,
              overloadPolicy = None,
              accessLogPolicy = None,
              rateLimitPolicies = None,
              groupId = EdgeGroup.DefaultId,
              policyRevisions = Map.empty,
              groupKind = EdgeGroupKind.FirstParty,
              partnerId = None,
              publicUrl = None,
              regionId = Some(RegionId("almaty")),
              certificateNotAfter = None,
              lastRenewedAt = None,
            ),
            EdgeResponse(
              EdgeId("edge-2"),
              hasOldKey = true,
              requireDpopNonce = false,
              overloadPolicy = None,
              accessLogPolicy = None,
              rateLimitPolicies = None,
              groupId = EdgeGroup.DefaultId,
              policyRevisions = Map.empty,
              groupKind = EdgeGroupKind.FirstParty,
              partnerId = None,
              publicUrl = None,
              regionId = None,
              certificateNotAfter = None,
              lastRenewedAt = None,
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "delete edge returns 204 No Content",
      request = Request.delete(
        (URL.root / "configuration" / "edges").addQueryParam("edgeId", edgeId.toString),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.deleteEdge.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.deleteEdge.calls == List(edgeId))),
    ),
    controllerTestCase(
      description = "register edge returns 201 Created with the generated key pair",
      request = Request(
        method = Method.POST,
        url = URL.root / "configuration" / "edges",
        body = Body.fromString(RegisterEdgeRequest(edgeId, groupId = None, publicUrl = None).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service => service.registerEdge.succeedsWith(testKeyPair),
      verify = (response, service) =>
        for body <- response.body.asJson[versola.central.configuration.edges.ServiceKeyResponse]
        yield assertTrue(
          service.registerEdge.calls == List((edgeId, EdgeGroup.DefaultId, None)),
          body.keyId == testKeyPair.keyId,
        ),
    ),
    controllerTestCase(
      description = "rotating the key of a partner's edge is refused: it makes its own, and replaces it when it renews its certificate",
      request = Request(
        method = Method.POST,
        url = (URL.root / "configuration" / "edges" / "rotate-key").addQueryParam("edgeId", edgeId.toString),
      ),
      expectedStatus = Status.UnprocessableEntity,
      setup = service =>
        service.findFresh.succeedsWith(Some(edgeRecord.copy(groupId = EdgeGroupId("partner-acme"), groupKind = EdgeGroupKind.Partner))),
      verify = (_, service) => ZIO.succeed(assertTrue(service.rotateEdgeKey.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "rotate edge key returns 200 OK with the rotated key pair",
      request = Request(
        method = Method.POST,
        url = (URL.root / "configuration" / "edges" / "rotate-key").addQueryParam("edgeId", edgeId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service => service.findFresh.succeedsWith(Some(edgeRecord)) *> service.rotateEdgeKey.succeedsWith(testKeyPair),
      verify = (response, service) =>
        for body <- response.body.asJson[versola.central.configuration.edges.ServiceKeyResponse]
        yield assertTrue(
          service.rotateEdgeKey.calls == List(edgeId),
          body.keyId == testKeyPair.keyId,
        ),
    ),
    controllerTestCase(
      description = "delete old edge key returns 204 No Content",
      request = Request(
        method = Method.DELETE,
        url = (URL.root / "configuration" / "edges" / "old-key").addQueryParam("edgeId", edgeId.toString),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.deleteOldEdgeKey.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.deleteOldEdgeKey.calls == List(edgeId))),
    ),
    internalTestCase(
      description = "edges registry serves every first-party edge's id and assigned tenants to auth, and no partner edge",
      token = authSyncToken,
      expectedStatus = Status.Ok,
      setup = service =>
        service.getAllEdges.succeedsWith(
          Vector(
            edgeRecord,
            EdgeRecord(
              EdgeId("edge-2"),
              Some(publicJwk),
              oldPublicKey = Some(publicJwk),
              requireDpopNonce = true,
              overloadPolicy = None,
              accessLogPolicy = None,
              rateLimitPolicies = None,
              policyMeta = None,
              groupId = EdgeGroupId("astana"),
              groupKind = EdgeGroupKind.FirstParty,
              publicUrl = None,
            ),
            // A second site of the first edge's group (#557): it serves the same tenants.
            EdgeRecord(
              EdgeId("edge-3"),
              Some(publicJwk),
              oldPublicKey = None,
              requireDpopNonce = true,
              overloadPolicy = None,
              accessLogPolicy = None,
              rateLimitPolicies = None,
              policyMeta = None,
              groupId = edgeRecord.groupId,
              groupKind = EdgeGroupKind.FirstParty,
              publicUrl = None,
            ),
            // A partner's edge is never a voucher at auth (#549): it verifies tokens itself and calls /userinfo as a client,
            // so the registry leaves it out whatever tenants point at it.
            EdgeRecord(
              EdgeId("edge-partner"),
              Some(publicJwk),
              oldPublicKey = None,
              requireDpopNonce = true,
              overloadPolicy = None,
              accessLogPolicy = None,
              rateLimitPolicies = None,
              policyMeta = None,
              groupId = EdgeGroupId("partner-acme"),
              groupKind = EdgeGroupKind.Partner,
              publicUrl = Some("https://login.acme.example"),
            ),
          ),
        ),
      tenants = Vector(
        TenantRecord(TenantId("tenant-a"), "Tenant A", edgeGroupId = Some(edgeRecord.groupId)),
        TenantRecord(TenantId("tenant-b"), "Tenant B", edgeGroupId = Some(edgeRecord.groupId)),
        TenantRecord(TenantId("tenant-c"), "Tenant C", edgeGroupId = Some(EdgeGroupId("astana"))),
        TenantRecord(TenantId("tenant-p"), "Tenant P", edgeGroupId = Some(EdgeGroupId("partner-acme"))),
        // Served by no group, and must not leak into any edge's tenantIds --
        // this is the set `EdgeCertificateTrust` checks a token's tenant against.
        TenantRecord(TenantId("tenant-d"), "Tenant D", edgeGroupId = None),
      ),
      relay = ClientCertificateRelayService.State(
        edges = Vector(
          // the permission withdrawn from one edge of the operator; nothing is stored for the other two
          EdgeCertificateRelay(EdgeId("edge-2"), relaysClientCertificates = false),
          // A partner's edge is not in the registry whatever is stored for it.
          EdgeCertificateRelay(EdgeId("edge-partner"), relaysClientCertificates = true),
        ),
        // of a listed edge, of a partner's edge and of an id no edge is registered under
        bounds = Map(edgeId -> relayBound, EdgeId("edge-partner") -> relayBound, EdgeId("edge-gone") -> relayBound),
        latestNotBefore = Map.empty,
      ),
      // tenant-b has a TLS terminator of its own; tenant-d names a header and is served by no group
      ownTerminator = Set(TenantId("tenant-b"), TenantId("tenant-d")),
      verify = response =>
        for
          raw <- response.body.asString
          body <- ZIO.fromEither(raw.fromJson[GetEdgesRegistryResponse]).mapError(new RuntimeException(_))
        yield assertTrue(
          body.edges.map(_.id) == List(edgeId, EdgeId("edge-2"), EdgeId("edge-3")),
          // What lets auth refuse a call from a real edge, with a valid certificate, that is
          // simply not the one this token's tenant is behind.
          body.edges.head.tenantIds.toSet == Set(TenantId("tenant-a"), TenantId("tenant-b")),
          body.edges(1).tenantIds == List(TenantId("tenant-c")),
          // Every edge of a group serves the group's tenants: the second site is vouched for like the first.
          body.edges(2).tenantIds.toSet == Set(TenantId("tenant-a"), TenantId("tenant-b")),
          // An edge of the operator relays unless the permission was withdrawn from that very edge.
          body.edges.map(_.relaysClientCertificates) == List(true, false, true),
          // Every bound goes to the cells, and a bound makes nothing an edge: the partner's edge and the id that is gone
          // are in no entry above.
          body.certificateBounds == List(
            EdgeCertificateBound(EdgeId("edge-gone"), relayBound),
            EdgeCertificateBound(EdgeId("edge-partner"), relayBound),
            EdgeCertificateBound(edgeId, relayBound),
          ).sortBy(_.edgeId.toString),
          // Only the tenants an edge serves that have no terminator of their own, so a tenant of another group or of none never appears.
          body.edges.head.relayTenantIds == List(TenantId("tenant-a")),
          body.edges(1).relayTenantIds == List(TenantId("tenant-c")),
          body.edges(2).relayTenantIds == List(TenantId("tenant-a")),
        ),
    ),
    // An edge has no business reading its peers' identities.
    internalTestCase(
      description = "edges registry refuses an edge, authenticated or not",
      token = edgeSyncToken,
      expectedStatus = Status.Unauthorized,
      setup = service => service.getAllEdges.succeedsWith(Vector(edgeRecord)),
      verify = response => ZIO.succeed(assertTrue(response.status == Status.Unauthorized)),
    ),
    controllerTestCase(
      description = "setting an edge's nonce requirement returns 204 No Content and records it",
      request = Request(
        method = Method.PUT,
        url = (URL.root / "configuration" / "edges" / "dpop").addQueryParam("edgeId", edgeId.toString),
        body = Body.fromString(SetEdgeDpopRequest(requireDpopNonce = false).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.find.succeedsWith(Some(edgeRecord)) *> service.setRequireDpopNonce.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.setRequireDpopNonce.calls == List((edgeId, false)))),
    ),
    // Writing policy for an edge that does not exist would be a row no edge ever reads, and a
    // console that reported success for a typo.
    controllerTestCase(
      description = "setting the nonce requirement of an unregistered edge returns 404 and writes nothing",
      request = Request(
        method = Method.PUT,
        url = (URL.root / "configuration" / "edges" / "dpop").addQueryParam("edgeId", "edge-missing"),
        body = Body.fromString(SetEdgeDpopRequest(requireDpopNonce = true).toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      setup = service => service.find.succeedsWith(None) *> service.setRequireDpopNonce.succeedsWith(()),
      verify = (_, service) => ZIO.succeed(assertTrue(service.setRequireDpopNonce.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "GET policies serves the edge's sections from the database, with their revisions",
      request = Request(method = Method.GET, url = (URL.root / "configuration" / "edges" / "policies").addQueryParam("edgeId", edgeId.toString)),
      expectedStatus = Status.Ok,
      setup = service => service.findFresh.succeedsWith(Some(storedRecord)),
      verify = (response, _) =>
        for body <- decoded[EdgePoliciesResponse](response)
        yield assertTrue(
          body.edgeId == edgeId,
          body.overload.contains(overloadPolicy),
          body.accessLog.isEmpty,
          body.rateLimits.contains(rateLimits),
          body.revisions == Map("overload" -> 2, "rateLimits" -> 1),
          body.updatedAt.keySet == Set("overload", "rateLimits"),
        ),
    ),
    controllerTestCase(
      description = "GET policies of an unregistered edge returns 404",
      request = Request(method = Method.GET, url = (URL.root / "configuration" / "edges" / "policies").addQueryParam("edgeId", "edge-missing")),
      expectedStatus = Status.NotFound,
      setup = service => service.findFresh.succeedsWith(None),
    ),
    controllerTestCase(
      description = "PATCH policies: absent sections are kept, null removes, an object replaces; the answer is the new state",
      request = patch(s"""{"overload":null,"rateLimits":${rateLimits.toJson}}"""),
      expectedStatus = Status.Ok,
      setup = service =>
        service.findFresh.succeedsWith(Some(storedRecord)) *> service.patchPolicies.succeedsWith(Some(Right(storedRecord.copy(overloadPolicy =
          None,
        )))),
      verify = (response, service) =>
        for body <- decoded[EdgePoliciesResponse](response)
        yield assertTrue(
          service.patchPolicies.calls == List((edgeId, EdgePoliciesPatch(overload = Change.Remove, rateLimits = Change.Replace(rateLimits)), false)),
          body.overload.isEmpty,
          body.rateLimits.contains(rateLimits),
        ),
    ),
    controllerTestCase(
      description = "PATCH policies with expectedRevisions passes them on, and dryRun=true says so",
      request = patch("""{"accessLog":{"mode":"full"},"expectedRevisions":{"accessLog":0}}""", "dryRun" -> "true"),
      expectedStatus = Status.Ok,
      setup = service => service.findFresh.succeedsWith(Some(storedRecord)) *> service.patchPolicies.succeedsWith(Some(Right(storedRecord))),
      verify = (_, service) =>
        ZIO.succeed(
          assertTrue(
            service.patchPolicies.calls == List(
              (
                edgeId,
                EdgePoliciesPatch(
                  accessLog = Change.Replace(AccessLogPolicy(mode = Some("full"), slowMillis = None, successSampleRate = None)),
                  expectedRevisions = Map(PolicySection.AccessLog -> 0),
                ),
                true,
              ),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "a section that does not validate is answered 400 with no body",
      request = patch(s"""{"rateLimits":${rateLimits.toJson}}"""),
      expectedStatus = Status.BadRequest,
      setup = service =>
        service.findFresh.succeedsWith(Some(storedRecord)) *>
          service.patchPolicies.succeedsWith(Some(Left(PolicyPatchError.Invalid(
            PolicySection.RateLimits,
            "policy per-client: burst must not exceed the smallest limit",
          )))),
      verify = (response, _) => response.body.asString.map(body => assertTrue(body.isEmpty)),
    ),
    controllerTestCase(
      description = "a misspelled section is refused with 400 and no body before the service is called",
      request = patch("""{"overlod":{}}"""),
      expectedStatus = Status.BadRequest,
      verify = (response, service) => response.body.asString.map(body => assertTrue(body.isEmpty, service.patchPolicies.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a rate limit set with an unknown dimension is refused as malformed with 400 and no body",
      request = patch("""{"rateLimits":{"policies":[{"name":"x","by":["ip-address"],"limits":[{"limit":1,"windowSeconds":1}]}]}}"""),
      expectedStatus = Status.BadRequest,
      verify = (response, service) => response.body.asString.map(body => assertTrue(body.isEmpty, service.patchPolicies.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a revision that has moved on is answered 409 with no body (the client reads the state again)",
      request = patch("""{"overload":{},"expectedRevisions":{"overload":1}}"""),
      expectedStatus = Status.Conflict,
      setup = service =>
        service.findFresh.succeedsWith(Some(storedRecord)) *>
          service.patchPolicies.succeedsWith(Some(Left(PolicyPatchError.Conflict(PolicySection.Overload, storedRecord)))),
      verify = (response, _) => response.body.asString.map(body => assertTrue(body.isEmpty)),
    ),
    controllerTestCase(
      description = "PATCH policies of an unregistered edge returns 404",
      request = patchFor("edge-missing", """{"overload":{}}"""),
      expectedStatus = Status.NotFound,
      setup = service => service.findFresh.succeedsWith(None) *> service.patchPolicies.succeedsWith(None),
    ),
    // The rate limits of a partner's edges are the partner's: one setting for the group, written once through the partner's own route. Two writers
    // (this one and that) would leave the edges with different limits and nobody told.
    controllerTestCase(
      description = "PATCH policies naming rateLimits for an edge of a partner's group is refused with 422 and a text that says whose setting it is",
      request = patch(s"""{"rateLimits":${rateLimits.toJson}}"""),
      expectedStatus = Status.UnprocessableEntity,
      setup =
        service => service.findFresh.succeedsWith(Some(storedRecord.copy(groupId = EdgeGroupId("partner-acme"), groupKind = EdgeGroupKind.Partner))),
      verify = (response, service) =>
        response.body.asString.map(body =>
          assertTrue(body.contains("partner's setting"), body.contains("overload and accessLog stay yours"), service.patchPolicies.calls.isEmpty),
        ),
    ),
    controllerTestCase(
      description = "PATCH policies naming rateLimits null is refused for a partner's edge too, and dryRun does not get round it",
      request = patch("""{"rateLimits":null}""", "dryRun" -> "true"),
      expectedStatus = Status.UnprocessableEntity,
      setup =
        service => service.findFresh.succeedsWith(Some(storedRecord.copy(groupId = EdgeGroupId("partner-acme"), groupKind = EdgeGroupKind.Partner))),
      verify = (_, service) => ZIO.succeed(assertTrue(service.patchPolicies.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "PATCH policies naming overload only is still the operator's for an edge of a partner's group",
      request = patch("""{"overload":{}}"""),
      expectedStatus = Status.Ok,
      setup = service =>
        service.findFresh.succeedsWith(Some(storedRecord.copy(groupId = EdgeGroupId("partner-acme"), groupKind = EdgeGroupKind.Partner))) *>
          service.patchPolicies.succeedsWith(Some(Right(storedRecord.copy(
            groupId = EdgeGroupId("partner-acme"),
            groupKind = EdgeGroupKind.Partner,
          )))),
      verify = (_, service) => ZIO.succeed(assertTrue(service.patchPolicies.calls.size == 1)),
    ),
    controllerTestCase(
      description = "GET policies of an edge of a partner's group serve the partner's rate limits and their revision, not the edge's own",
      request = Request(method = Method.GET, url = (URL.root / "configuration" / "edges" / "policies").addQueryParam("edgeId", edgeId.toString)),
      expectedStatus = Status.Ok,
      setup =
        service => service.findFresh.succeedsWith(Some(storedRecord.copy(groupId = EdgeGroupId("partner-acme"), groupKind = EdgeGroupKind.Partner))),
      owner = Some(partnerOwning(EdgeGroupId("partner-acme")).copy(rateLimits = Some(RateLimitPolicies.recommended), rateLimitsRevision = 7)),
      verify = (response, _) =>
        for body <- decoded[EdgePoliciesResponse](response)
        yield assertTrue(
          body.rateLimits.contains(RateLimitPolicies.recommended),
          body.revisions("rateLimits") == 7,
          !body.updatedAt.contains("rateLimits"),
          body.revisions("overload") == 2,
        ),
    ),
    controllerTestCase(
      description = "the recommended rate limit policies are served, all in shadow, and are a set the PATCH accepts",
      request = Request(method = Method.GET, url = URL.root / "configuration" / "edges" / "rate-limits" / "recommended"),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asJson[RateLimitPolicies]
        yield assertTrue(body == RateLimitPolicies.recommended, body.validate.isRight, body.policies.forall(_.mode == GuardMode.Shadow)),
    ),
  )
