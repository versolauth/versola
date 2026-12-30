package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.topology.{CellId, CellRecord, CellState, RegionId, TopologyRepository}
import zio.*
import zio.test.*

/** The users of no cell are given the cell of the configured `auth` once that cell is registered (versolauth/versola#557). */
object DirectoryPlacementProcessorSpec extends ZIOSpecDefault, ZIOStubs:

  private val configured = CellId("kz-1")

  private def cell(cellId: CellId) =
    CellRecord(
      id = cellId,
      regionId = RegionId("almaty"),
      internalUrl = "http://auth.internal:9003",
      serviceUrl = "http://auth.internal:9007",
      mtlsUrl = None,
      trustedCertificates = Nil,
      state = CellState.Open,
      weight = 0,
      publicKeys = Nil,
    )

  private class Env(cellId: Option[CellId]):
    val users = stub[UserRepository]
    val topology = stub[TopologyRepository]
    def processor: UIO[DirectoryPlacementProcessor.Live] =
      Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]]).map(fiberRef =>
        DirectoryPlacementProcessor.Live(users = users, topology = topology, configuredCell = cellId, fiberRef = fiberRef),
      )

  def spec = suite("DirectoryPlacementProcessor")(
    test("nothing is done when the auth is configured with no cell") {
      val env = Env(None)
      for
        processor <- env.processor
        placed <- processor.place
        reads = env.topology.getCells.calls.size
        writes = env.users.placeUnplaced.calls.size
      yield assertTrue(placed == 0L, reads == 0, writes == 0)
    },
    test("nothing is written while the configured cell is not registered") {
      val env = Env(Some(configured))
      for
        _ <- env.topology.getCells.succeedsWith(Vector(cell(CellId("kz-2"))))
        processor <- env.processor
        placed <- processor.place
        writes = env.users.placeUnplaced.calls.size
      yield assertTrue(placed == 0L, writes == 0)
    },
    test("the users are given the configured cell in batches until a batch is not full, and the count is the total") {
      val env = Env(Some(configured))
      for
        _ <- env.topology.getCells.succeedsWith(Vector(cell(configured)))
        _ <- env.users.placeUnplaced.returnsZIOOnCall:
          case 1 => ZIO.succeed(DirectoryPlacementProcessor.Batch)
          case 2 => ZIO.succeed(DirectoryPlacementProcessor.Batch)
          case _ => ZIO.succeed(7)
        processor <- env.processor
        placed <- processor.place
        calls = env.users.placeUnplaced.calls
      yield assertTrue(
        placed == 2L * DirectoryPlacementProcessor.Batch + 7,
        calls == List.fill(3)((configured, DirectoryPlacementProcessor.Batch)),
      )
    },
    test("a pass with no user to place is one write that places none") {
      val env = Env(Some(configured))
      for
        _ <- env.topology.getCells.succeedsWith(Vector(cell(configured)))
        _ <- env.users.placeUnplaced.succeedsWith(0)
        processor <- env.processor
        placed <- processor.place
      yield assertTrue(placed == 0L, env.users.placeUnplaced.calls.size == 1)
    },
    test("a failure of the store is the failure of the pass, which the schedule logs and repeats") {
      val env = Env(Some(configured))
      for
        _ <- env.topology.getCells.succeedsWith(Vector(cell(configured)))
        _ <- env.users.placeUnplaced.failsWith(RuntimeException("store is down"))
        processor <- env.processor
        failed <- processor.place.either
      yield assertTrue(failed.isLeft)
    },
  )
