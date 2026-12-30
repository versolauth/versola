package versola.central.configuration.edges

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.configuration.partners.PartnerRegistry
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.tenants.{TenantId, TenantRepository}
import versola.central.configuration.topology.{CellRegistry, TopologyRepository}
import versola.central.{TestAdminAuth, TestCentralConfig}
import versola.util.http.Observability
import zio.*
import zio.http.*
import zio.json.*
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.time.Instant

/** The admin API of who may relay a client certificate and which tenants take one: who may call it, what a refusal of
  * the rules looks like, and that nothing is stored without the admin credential. */
object ClientCertificateRelayEndpointsSpec extends ZIOSpecDefault, ZIOStubs:

  private val edgeId = EdgeId("edge-1")
  private val tenantId = TenantId("bank")
  private val bound = Instant.parse("2026-12-30T10:00:00Z")
  private val base = URL.root / "configuration" / "edges" / "client-certificate-relay"

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private def testCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      authorized: Boolean = true,
      setup: Stub[ClientCertificateRelayService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[ClientCertificateRelayService]) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      val relay = stub[ClientCertificateRelayService]
      val resources = stub[ResourceService]
      val edges = stub[EdgeService]
      for
        // no edge is registered: the listing then shows the ids a bound is still held for
        _ <- edges.getAllEdges.succeedsWith(Vector.empty)
        _ <- edges.deleteEdge.succeedsWith(())
        client <- ZIO.service[Client]
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            EdgeController.routes.provideEnvironment(
              ZEnvironment[EdgeService](edges) ++ ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++
                ZEnvironment[EdgeGroupService](stub[EdgeGroupService]) ++
                ZEnvironment[EdgeIdentityService](stub[EdgeIdentityService]) ++
                ZEnvironment[EdgeCertificateRepository](stub[EdgeCertificateRepository]) ++
                ZEnvironment[PartnerRegistry](stub[PartnerRegistry]) ++
                ZEnvironment[ResourceService](resources) ++
                ZEnvironment[TenantRepository](stub[TenantRepository]) ++
                ZEnvironment[TopologyRepository](stub[TopologyRepository]) ++
                ZEnvironment(TestCentralConfig.config) ++
                ZEnvironment[ClientCertificateRelayService](relay) ++
                tracing,
            ),
          ),
        )
        _ <- resources.verifySecret.succeedsWith(true)
        _ <- setup(relay)
        authed = if authorized then request.addHeader(TestAdminAuth.basicAuthHeader) else request
        response <- client.batched(authed)
        result <- verify(response, relay)
      yield assertTrue(response.status == expectedStatus) && result
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  private def put(url: URL, body: String) =
    Request(method = Method.PUT, url = url, body = Body.fromString(body)).addHeader(Header.ContentType(MediaType.application.json))

  private val edgeUrl = base.addQueryParam("edgeId", edgeId.toString)
  private val tenantUrl = (URL.root / "configuration" / "tenants" / "client-certificate-relay").addQueryParam("tenantId", tenantId.toString)
  private val boundUrl = (URL.root / "configuration" / "edges" / "certificates-not-before").addQueryParam("edgeId", edgeId.toString)
  private val permit = SetEdgeClientCertificateRelayRequest(relaysClientCertificates = true).toJson

  def spec = suite("client certificate relay endpoints")(
    testCase(
      description = "a bound held for an id with no edge is listed, as not registered",
      request = Request.get(base),
      expectedStatus = Status.Ok,
      setup = _.state.succeedsWith(ClientCertificateRelayService.State(
        edges = Vector.empty,
        bounds = Map(edgeId -> bound),
        latestNotBefore = Map.empty,
        tenantIds = Set(tenantId),
      )),
      verify = (response, _) =>
        response.body.asString.map: raw =>
          assertTrue(
            raw.fromJson[ClientCertificateRelayResponse] == Right(ClientCertificateRelayResponse(
              edges = List(EdgeClientCertificateRelay(
                edgeId = edgeId,
                registered = false,
                relaysClientCertificates = false,
                certificatesNotBefore = Some(bound),
                latestCertificateNotBefore = None,
              )),
              tenantIds = List(tenantId),
            )),
          ),
    ),
    testCase(
      description = "listing needs the admin credential",
      request = Request.get(base),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, relay) =>
        val calls = relay.state.times
        ZIO.succeed(assertTrue(calls == 0))
      ,
    ),
    testCase(
      description = "an edge is given the permission, as the body says",
      request = put(edgeUrl, permit),
      expectedStatus = Status.NoContent,
      setup = _.setEdge.succeedsWith(Some(())),
      verify = (_, relay) => ZIO.succeed(assertTrue(relay.setEdge.calls == List((edgeId, true)))),
    ),
    testCase(
      description = "a bound is put at the latest certificate when the body asks for that, and the answer says where",
      request = put(boundUrl, """{"fromLatestCertificate":true}"""),
      expectedStatus = Status.Ok,
      setup = _.setBound.succeedsWith(Some(bound)),
      verify = (response, relay) =>
        response.body.asString.map: raw =>
          assertTrue(
            raw.fromJson[EdgeCertificateBoundResponse] == Right(EdgeCertificateBoundResponse(bound)),
            relay.setBound.calls == List((edgeId, ClientCertificateRelayService.Bound.LatestCertificate)),
          ),
    ),
    testCase(
      description = "a bound is put at the time the body gives",
      request = put(boundUrl, SetEdgeCertificateBoundRequest(notBefore = Some(bound), fromLatestCertificate = None, remove = None).toJson),
      expectedStatus = Status.Ok,
      setup = _.setBound.succeedsWith(Some(bound)),
      verify = (_, relay) => ZIO.succeed(assertTrue(relay.setBound.calls == List((edgeId, ClientCertificateRelayService.Bound.At(bound))))),
    ),
    testCase(
      description = "a body that says neither where (a misspelt field) is 400 and changes nothing",
      request = put(boundUrl, s"""{"certificateNotBefore":"$bound"}"""),
      expectedStatus = Status.BadRequest,
      verify = (_, relay) =>
        val calls = relay.setBound.times
        ZIO.succeed(assertTrue(calls == 0))
      ,
    ),
    testCase(
      description = "a body that says both is 400 and changes nothing",
      request = put(boundUrl, SetEdgeCertificateBoundRequest(notBefore = Some(bound), fromLatestCertificate = Some(true), remove = None).toJson),
      expectedStatus = Status.BadRequest,
      verify = (_, relay) =>
        val calls = relay.setBound.times
        ZIO.succeed(assertTrue(calls == 0))
      ,
    ),
    testCase(
      description = "a bound that would put the edge's own certificate out is 422 with the reason",
      request = put(boundUrl, """{"fromLatestCertificate":true}"""),
      expectedStatus = Status.UnprocessableEntity,
      setup = _.setBound.failsWith(ClientCertificateRelayService.Refused("notBefore is in the future")),
      verify = (response, _) => response.body.asString.map(text => assertTrue(text.contains("future"))),
    ),
    testCase(
      description = "a bound for an edge that is not registered is 404",
      request = put(boundUrl, """{"fromLatestCertificate":true}"""),
      expectedStatus = Status.NotFound,
      setup = _.setBound.succeedsWith(None),
    ),
    testCase(
      description = "setting a bound needs the admin credential",
      request = put(boundUrl, """{"fromLatestCertificate":true}"""),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, relay) =>
        val calls = relay.setBound.times
        ZIO.succeed(assertTrue(calls == 0))
      ,
    ),
    testCase(
      description = "a bound is removed only when the body says so",
      request = put(boundUrl, """{"remove":true}"""),
      expectedStatus = Status.NoContent,
      setup = _.removeBound.succeedsWith(Some(())),
      verify = (_, relay) => ZIO.succeed(assertTrue(relay.removeBound.calls == List(edgeId))),
    ),
    testCase(
      description = "removing a bound needs the admin credential",
      request = put(boundUrl, """{"remove":true}"""),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, relay) =>
        val calls = relay.removeBound.times
        ZIO.succeed(assertTrue(calls == 0))
      ,
    ),
    testCase(
      description = "an edge that is not registered is 404",
      request = put(edgeUrl, permit),
      expectedStatus = Status.NotFound,
      setup = _.setEdge.succeedsWith(None),
    ),
    testCase(
      description = "a refusal of the rules is 422 with the reason",
      request = put(edgeUrl, permit),
      expectedStatus = Status.UnprocessableEntity,
      setup = _.setEdge.failsWith(ClientCertificateRelayService.Refused("only a first-party edge may relay client certificates")),
      verify = (response, _) => response.body.asString.map(text => assertTrue(text.contains("first-party"))),
    ),
    testCase(
      description = "deciding about an edge needs the admin credential",
      request = put(edgeUrl, permit),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, relay) =>
        val calls = relay.setEdge.times
        ZIO.succeed(assertTrue(calls == 0))
      ,
    ),
    // The record of the edge's certificates goes with the edge, so what rules them out is written first.
    testCase(
      description = "deleting an edge first rules out the certificates issued to it",
      request = Request(method = Method.DELETE, url = (URL.root / "configuration" / "edges").addQueryParam("edgeId", edgeId.toString)),
      expectedStatus = Status.NoContent,
      setup = _.retire.succeedsWith(()),
      verify = (_, relay) => ZIO.succeed(assertTrue(relay.retire.calls == List(edgeId))),
    ),
    testCase(
      description = "a tenant's consent is recorded",
      request = put(tenantUrl, SetTenantClientCertificateRelayRequest(accepts = true).toJson),
      expectedStatus = Status.NoContent,
      setup = _.setTenant.succeedsWith(Some(())),
      verify = (_, relay) => ZIO.succeed(assertTrue(relay.setTenant.calls == List((tenantId, true)))),
    ),
    testCase(
      description = "a tenant that does not exist is 404",
      request = put(tenantUrl, SetTenantClientCertificateRelayRequest(accepts = true).toJson),
      expectedStatus = Status.NotFound,
      setup = _.setTenant.succeedsWith(None),
    ),
    testCase(
      description = "a tenant that names its own certificate header is refused with 422",
      request = put(tenantUrl, SetTenantClientCertificateRelayRequest(accepts = true).toJson),
      expectedStatus = Status.UnprocessableEntity,
      setup = _.setTenant.failsWith(ClientCertificateRelayService.Refused("tenant 'bank' sets mtlsCertificateHeader")),
    ),
    testCase(
      description = "a tenant's consent needs the admin credential",
      request = put(tenantUrl, SetTenantClientCertificateRelayRequest(accepts = true).toJson),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, relay) =>
        val calls = relay.setTenant.times
        ZIO.succeed(assertTrue(calls == 0))
      ,
    ),
  )
