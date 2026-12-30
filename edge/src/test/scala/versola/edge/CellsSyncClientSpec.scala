package versola.edge

import versola.edge.model.EdgeId
import versola.util.{Secret, TestCertificates}
import zio.*
import zio.http.*
import zio.metrics.{Metric, MetricState}
import zio.test.*

import java.nio.file.{Files, Path}
import java.security.KeyPairGenerator

/** What the edge makes of central's `/edge/sync/cells`: the cells as it reaches them, and the pins of each as a trust of
  * this process's own. */
object CellsSyncClientSpec extends ZIOSpecDefault:
  private val syncToken = "sync-token"

  private val keyPair =
    val generator = KeyPairGenerator.getInstance("RSA").nn
    generator.initialize(2048)
    generator.generateKeyPair().nn

  private val config = EdgeConfig(
    id = EdgeId("edge-1"),
    keyId = "edge-key",
    privateKey = keyPair.getPrivate.nn,
    security = EdgeConfig.Security(
      tokenEncryption = EdgeConfig.Security.TokenEncryption(Secret.Bytes32(Array.fill(32)(1.toByte))),
      edgeSessions = EdgeConfig.Security.EdgeSessions(Secret.Bytes32(Array.fill(32)(2.toByte)), 1.hour),
    ),
    central = EdgeConfig.CentralConfig(URL.decode("https://central.example").toOption.get),
    versolaUrl = URL.decode("https://idp.example").toOption.get,
    edgeUrl = URL.decode("https://edge.example").toOption.get,
    configurationCacheRefreshInterval = 5.minutes,
  )

  private val centralSyncTokenService = new CentralSyncTokenService:
    override def getToken: UIO[String] = ZIO.succeed(syncToken)

  private val pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
  private val otherPem = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"

  private def cell(
      id: String,
      state: String = "open",
      internalUrl: String = "http://auth.internal:9003",
      serviceUrl: String = "http://auth.internal:9007",
      pins: String = "[]",
  ) =
    s"""{"id":"$id","regionId":"almaty","partitionId":"kz","internalUrl":"$internalUrl","serviceUrl":"$serviceUrl","mtlsUrl":"https://$id.mtls:9443","trustedCertificates":$pins,"state":"$state","weight":70}"""

  private def served(document: String) =
    for
      seen <- Ref.make(Option.empty[Request])
      _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](request => seen.set(Some(request)).as(Response.json(document))).toRoutes)
      client <- ZIO.service[Client]
      sync <- CellsSyncClient.make(client, config, centralSyncTokenService)
      topology <- sync.getAll
      request <- seen.get.someOrFail(RuntimeException("no request captured"))
    yield (topology, request)

  private def pathOf(trust: Option[ClientSSLConfig]): Option[String] =
    trust.collect { case ClientSSLConfig.FromCertFile(path) => path }

  def spec = suite("CellsSyncClient")(
    test("reads the cells, their state and the region of this edge with the sync token") {
      for (topology, request) <-
          served(s"""{"cells":[${cell("kz-1")},${cell(
              "kz-2",
              state = "draining",
            )},${cell("kz-3", state = "closed")}],"region":"almaty","retired":[]}""")
      yield assertTrue(
        request.url.path.encode.contains("edge/sync/cells"),
        request.header(Header.Authorization).contains(Header.Authorization.Bearer(syncToken)),
        topology.region.contains("almaty"),
        topology.cells.map(c => c.id -> c.state) ==
          Vector("kz-1" -> EdgeCellState.Open, "kz-2" -> EdgeCellState.Draining, "kz-3" -> EdgeCellState.Closed),
        topology.cells.forall(c => c.weight == 70 && c.partitionId == "kz" && c.trust.isEmpty),
        topology.cells.head.serviceUrl.encode == "http://auth.internal:9007",
        topology.cells.head.mtlsUrl.map(_.encode).contains("https://kz-1.mtls:9443"),
        topology.retired.isEmpty,
      )
    },
    test("the cells that were deleted are read with their heirs, and resolve to the heir when it is a cell, one step") {
      for (topology, _) <-
          served(s"""{"cells":[${cell("kz-1")}],"region":null,"retired":[{"id":"kz-0","heir":"kz-1"},{"id":"kz-8","heir":"kz-7"}]}""")
      yield assertTrue(
        topology.retired == Map("kz-0" -> "kz-1", "kz-8" -> "kz-7"),
        topology.resolve("kz-0").map(_.id).contains("kz-1"),
        topology.resolve("kz-1").map(_.id).contains("kz-1"),
        // the heir of kz-8 is no cell this edge knows, and a chain is not followed: unknown
        topology.resolve("kz-8").isEmpty,
        topology.resolve("kz-9").isEmpty,
      )
    },
    test("an answer with a state or an address this build cannot read fails the load, so the table it has is kept") {
      for
        state <- served(s"""{"cells":[${cell("kz-1", state = "paused")}],"region":null,"retired":[]}""").exit
        address <- served(s"""{"cells":[${cell("kz-1", internalUrl = "not a url")}],"region":null,"retired":[]}""").exit
        service <- served(s"""{"cells":[${cell("kz-1", serviceUrl = "not a url")}],"region":null,"retired":[]}""").exit
      yield assertTrue(state.isFailure, address.isFailure, service.isFailure)
    },
    test("a cell whose pin is a leaf is kept with its trust, and one whose pin is a certificate authority or cannot be read is not used") {
      val leaf = TestCertificates.generate().certificatePem
      val authority = TestCertificates.generate(ca = true).certificatePem
      def json(pem: String) = s"""["${pem.replace("\n", "\\n")}"]"""
      for
        (topology, _) <- served(
          s"""{"cells":[${cell("kz-1", pins = json(leaf))},${cell("kz-2", pins = json(authority))},${cell("kz-3", pins = json(pem))},${cell(
              "kz-4",
              pins = json(s"$leaf\n$authority"),
            )}],"region":null,"retired":[]}""",
        )
      yield assertTrue(
        topology.cells.map(_.id) == Vector("kz-1"),
        topology.cells.head.trust.isDefined,
        !CellsSyncClient.Pins().unusable(List(leaf)),
        CellsSyncClient.Pins().unusable(List(leaf, authority)),
        CellsSyncClient.Pins().unusable(List(pem)),
        !CellsSyncClient.Pins().unusable(Nil),
      )
    },
    test(
      "when every registered cell is refused for its pins none is used, and the table says it had cells: nothing is routed to the configured auth",
    ) {
      val authority = TestCertificates.generate(ca = true).certificatePem
      def json(pem: String) = s"""["${pem.replace("\n", "\\n")}"]"""
      for
        (topology, _) <- served(
          s"""{"cells":[${cell("kz-1", pins = json(authority))},${cell("kz-2", pins = json(pem))}],"region":null,"retired":[]}""",
        )
        count <- Metric.gauge("edge_cells_unusable").value
      yield assertTrue(
        topology.cells.isEmpty,
        topology.unusable == Set("kz-1", "kz-2"),
        CellRouting.route(topology, CellRouting.Placement, 0.0, Set.empty) == Left(CellRoutingError.Unusable(Set("kz-1", "kz-2"))),
        CellRouting.route(topology, CellRouting.ByValue("v1.kz-1.abc"), 0.0, Set.empty) == Left(CellRoutingError.Unusable(Set("kz-1", "kz-2"))),
        count == MetricState.Gauge(2.0),
      )
    },
    test("a table with no cell at all is the installation with no cells, and a usable cell leaves the count at zero") {
      for
        (empty, _) <- served("""{"cells":[],"region":null,"retired":[]}""")
        (usable, _) <- served(s"""{"cells":[${cell("kz-1")}],"region":null,"retired":[]}""")
        count <- Metric.gauge("edge_cells_unusable").value
      yield assertTrue(
        empty.unusable.isEmpty,
        CellRouting.route(empty, CellRouting.Placement, 0.0, Set.empty) == Right(None),
        usable.unusable.isEmpty,
        count == MetricState.Gauge(0.0),
      )
    },
    test("the table is asked again with the validator it was last given, and a 304 answers the cells it has; no validator, no conditional") {
      val document = s"""{"cells":[${cell("kz-1")}],"region":"almaty","retired":[]}"""
      for
        seen <- Ref.make(List.empty[Request])
        // the first answer carries a validator, the second is a 304 to it, the third (a changed table) a new validator, then no validator
        answers <- Ref.make(List(
          Response.json(document).addHeader(Header.Custom("ETag", "\"7\"")),
          Response.status(Status.NotModified),
          Response.json(s"""{"cells":[${cell("kz-1")},${cell("kz-2")}],"region":"almaty","retired":[]}""").addHeader(Header.Custom("ETag", "\"8\"")),
          Response.json(document),
          Response.json(document),
        ))
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](request =>
            seen.update(request :: _) *> answers.modify(all => (all.head, all.tail)),
          ).toRoutes,
        )
        client <- ZIO.service[Client]
        sync <- CellsSyncClient.make(client, config, centralSyncTokenService)
        first <- sync.getAll
        second <- sync.getAll
        third <- sync.getAll
        fourth <- sync.getAll
        fifth <- sync.getAll
        requests <- seen.get.map(_.reverse)
      yield assertTrue(
        requests.map(_.rawHeader("If-None-Match")) == List(None, Some("\"7\""), Some("\"7\""), Some("\"8\""), None),
        second == first,
        third.cells.map(_.id) == Vector("kz-1", "kz-2"),
        fourth.cells.map(_.id) == Vector("kz-1"),
        fifth == fourth,
      )
    },
    test("the file of pins a cell no longer has is removed one refresh later, and the file of a cell that keeps them is never") {
      val pins = CellsSyncClient.Pins()
      val old = pathOf(pins.pinned(List(pem))).map(Path.of(_)).get
      val kept = pathOf(pins.pinned(List(otherPem))).map(Path.of(_)).get
      pins.retire()
      pins.pinned(List(otherPem))
      val afterOne = (Files.exists(old), Files.exists(kept))
      pins.retire()
      pins.pinned(List(otherPem))
      pins.retire()
      assertTrue(afterOne == (true, true), !Files.exists(old), Files.exists(kept))
    },
    test("the pins of a cell become a trust file of this process's own, the same one for the same pins") {
      val pins = CellsSyncClient.Pins()
      val first = pins.pinned(List(pem, otherPem))
      val again = pins.pinned(List(otherPem, pem))
      val other = pins.pinned(List(pem))
      val written = pathOf(first).map(path => Files.readString(Path.of(path)))
      assertTrue(
        first == again,
        first != other,
        pins.pinned(Nil).isEmpty,
        written.contains(List(pem, otherPem).sorted.mkString("\n")),
        // Not a name that could be guessed and planted in a shared temporary directory.
        !pathOf(first).exists(_.contains("versola-cell-pins-")),
      )
    },
  ).provide(TestClient.layer) @@ TestAspect.silentLogging @@ TestAspect.sequential
