package versola.edge

import versola.edge.model.EdgeId
import versola.util.{Secret, TestCertificates}
import zio.*
import zio.http.*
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

  private def cell(id: String, state: String = "open", internalUrl: String = "http://auth.internal:9003", pins: String = "[]") =
    s"""{"id":"$id","regionId":"almaty","partitionId":"kz","internalUrl":"$internalUrl","mtlsUrl":"https://$id.mtls:9443","trustedCertificates":$pins,"state":"$state","weight":70}"""

  private def served(document: String) =
    for
      seen <- Ref.make(Option.empty[Request])
      _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](request => seen.set(Some(request)).as(Response.json(document))).toRoutes)
      client <- ZIO.service[Client]
      topology <- CellsSyncClient.Impl(client, config, centralSyncTokenService).getAll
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
      yield assertTrue(state.isFailure, address.isFailure)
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
        !CellsSyncClient.unusablePins(List(leaf)),
        CellsSyncClient.unusablePins(List(leaf, authority)),
        CellsSyncClient.unusablePins(List(pem)),
        !CellsSyncClient.unusablePins(Nil),
      )
    },
    test("the pins of a cell become a trust file of this process's own, the same one for the same pins") {
      val first = CellsSyncClient.pinned(List(pem, otherPem))
      val again = CellsSyncClient.pinned(List(otherPem, pem))
      val other = CellsSyncClient.pinned(List(pem))
      val written = pathOf(first).map(path => Files.readString(Path.of(path)))
      assertTrue(
        first == again,
        first != other,
        CellsSyncClient.pinned(Nil).isEmpty,
        written.contains(List(pem, otherPem).sorted.mkString("\n")),
        // Not a name that could be guessed and planted in a shared temporary directory.
        !pathOf(first).exists(_.contains("versola-cell-pins-")),
      )
    },
  ).provide(TestClient.layer) @@ TestAspect.silentLogging
