package versola.oauth.client

import versola.auth.TestEnvConfig
import versola.oauth.client.EdgeRegistrySyncClient.{RegisteredEdge, Registry}
import versola.oauth.client.model.TenantId
import zio.*
import zio.http.*
import zio.json.*
import zio.test.*

import java.time.Instant

/** [[EdgeRegistrySyncClient]] mirrors [[ResourceSyncClient]]: central's edges registry, ids and the
  * tenants each edge is assigned to, keyed by edge id. */
object EdgeRegistrySyncClientSpec extends ZIOSpecDefault:

  private def tokenService(client: Client): CentralSyncTokenService = new CentralSyncTokenService:
    override def getToken: UIO[String] = ZIO.dieMessage("Unused in test")
    override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] = syncRequest(request)
    override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] = client.request(request)

  private def respondWith(body: String) =
    TestClient.addRoutes(Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(body))).toRoutes)

  def spec = suite("EdgeRegistrySyncClient")(
    test("requests central's edges registry and keys the result by edge id, with each edge's tenants") {
      for
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request] { r =>
            seen.set(Some(r)).as(
              Response.json("""{"edges":[{"id":"edge-1","tenantIds":["tenant-a","tenant-b"]},{"id":"edge-2","tenantIds":[]}]}"""),
            )
          }.toRoutes,
        )
        client <- ZIO.service[Client]
        result <- EdgeRegistrySyncClient.Impl(TestEnvConfig.coreConfig, tokenService(client)).getAll
        request <- seen.get.someOrFail(new RuntimeException("no request captured"))
      yield assertTrue(
        request.method == Method.GET,
        request.url.path.encode.contains("configuration/edges/registry"),
        result == Registry.of(Map(
          "edge-1" -> RegisteredEdge.serving(Set(TenantId("tenant-a"), TenantId("tenant-b"))),
          "edge-2" -> RegisteredEdge.serving(Set.empty),
        )),
      )
    },
    test("reads what central says of relaying: the permission, the bound on certificates and the tenants that consent") {
      for
        _ <- respondWith(
          """{"edges":[{"id":"edge-1","tenantIds":["tenant-a","tenant-b"],"relaysClientCertificates":true,""" +
            """"relayTenantIds":["tenant-a"]}],"certificateBounds":[{"edgeId":"edge-1","notBefore":"2026-01-02T03:04:05Z"},""" +
            """{"edgeId":"edge-partner","notBefore":"2026-02-03T04:05:06Z"}]}""",
        )
        client <- ZIO.service[Client]
        result <- EdgeRegistrySyncClient.Impl(TestEnvConfig.coreConfig, tokenService(client)).getAll
      yield assertTrue(
        result == Registry(
          edges = Map(
            "edge-1" -> RegisteredEdge(
              tenantIds = Set(TenantId("tenant-a"), TenantId("tenant-b")),
              relaysClientCertificates = true,
              relayTenantIds = Set(TenantId("tenant-a")),
            ),
          ),
          // a bound makes nothing an edge: the second id is in no list of edges
          certificateBounds = Map(
            "edge-1" -> Instant.parse("2026-01-02T03:04:05Z"),
            "edge-partner" -> Instant.parse("2026-02-03T04:05:06Z"),
          ),
        ),
      )
    },
    // What a snapshot saved before these fields holds, and what an older central answers.
    test("a body that says nothing of relaying permits none") {
      for
        _ <- respondWith("""{"edges":[{"id":"edge-1","tenantIds":["tenant-a"]}]}""")
        client <- ZIO.service[Client]
        result <- EdgeRegistrySyncClient.Impl(TestEnvConfig.coreConfig, tokenService(client)).getAll
      yield assertTrue(
        result.edges.get("edge-1").exists(edge => !edge.relaysClientCertificates && edge.relayTenantIds.isEmpty),
        result.certificateBounds.isEmpty,
      )
    },
    test("returns an empty registry when central has no edges") {
      for
        _ <- respondWith("""{"edges":[]}""")
        client <- ZIO.service[Client]
        result <- EdgeRegistrySyncClient.Impl(TestEnvConfig.coreConfig, tokenService(client)).getAll
      yield assertTrue(result == Registry.empty)
    },
  ).provide(TestClient.layer) @@ TestAspect.silentLogging
