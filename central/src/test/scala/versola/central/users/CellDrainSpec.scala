package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.topology.{
  CellId,
  CellRecord,
  CellState,
  PartitionId,
  PartitionRecord,
  RegionId,
  RegionRecord,
  TopologyRepository,
}
import versola.util.SecureRandom
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** Emptying a draining cell (versolauth/versola#1051): who is taken, to which cell, how many at a time, and when a failed one is tried
  * again. */
object CellDrainSpec extends ZIOSpecDefault, ZIOStubs:

  private val kz = PartitionRecord(PartitionId("kz"))
  private val uz = PartitionRecord(PartitionId("uz"))
  private val almaty = RegionRecord(RegionId("almaty"), kz.id)
  private val astana = RegionRecord(RegionId("astana"), kz.id)
  private val tashkent = RegionRecord(RegionId("tashkent"), uz.id)
  private val regions = Vector(almaty, astana, tashkent)
  private val settings = UserMoveSettings()

  private def cell(id: String, region: RegionRecord, state: CellState = CellState.Open, weight: Int = 100) =
    CellRecord(
      id = CellId(id),
      regionId = region.id,
      internalUrl = s"http://$id.internal:9003",
      serviceUrl = s"http://$id.internal:9007",
      mtlsUrl = None,
      trustedCertificates = Nil,
      state = state,
      weight = weight,
      publicKeys = Nil,
    )

  private def user(n: Int) = UserId(UUID.fromString(f"00000000-0000-0000-0000-$n%012d"))

  private class Fixture(cells: Vector[CellRecord], running: Vector[CellRebalance] = Vector.empty):
    val fingerprints = Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(FakeCellFingerprints.agreeing).getOrThrow())
    val topology = stub[TopologyRepository]
    val moves = stub[UserMoveRepository]
    val rebalances = stub[CellRebalanceRepository]
    val drain: UIO[CellDrain.Live] =
      for
        _ <- topology.getCells.succeedsWith(cells)
        _ <- topology.getRegions.succeedsWith(regions)
        _ <- rebalances.running.succeedsWith(running)
        _ <- rebalances.finishIfComplete.succeedsWith(false)
        _ <- rebalances.finishIfExhausted.succeedsWith(false)
        _ <- rebalances.stop.succeedsWith(true)
        random <- ZIO.service[SecureRandom].provide(SecureRandom.live)
        fiber <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        signals <- MoveSignals.make
        last <- Ref.make(Map.empty[CellId, UserId])
      yield CellDrain.Live(settings, topology, moves, rebalances, fingerprints, random, signals, fiber, last)

    /** The cell hands out `n` users, one per call, and then has no more. */
    def hasUsers(n: Int) =
      moves.startDrain.returnsZIOOnCall:
        case call if call <= n => ZIO.some(user(call))
        case _ => ZIO.none

  private val rebalanceId = UUID.fromString("00000000-0000-7000-8000-0000000000e1")

  private def rebalanceOf(to: Option[CellId], from: String = "kz-1", id: UUID = rebalanceId) =
    CellRebalance(
      id = id,
      fromCell = CellId(from),
      toCell = to,
      requested = 10,
      started = 0,
      state = RebalanceState.Running,
      createdAt = Instant.EPOCH,
      updatedAt = Instant.EPOCH,
    )

  /** The cell has users from 1 to 99, and the store starts a move for `n` of the calls to it, one user each. */
  private def rebalanceUsers(f: Fixture, n: Int) =
    f.moves.userIdRange.succeedsWith(Some((user(1), user(99)))) *>
      f.moves.startRebalanceMove.returnsZIOOnCall:
        case call if call <= n => ZIO.succeed(RebalanceStart.Started(user(call)))
        case _ => ZIO.succeed(RebalanceStart.NotStarted)

  def spec = suite("CellDrain")(
    test("the users of a draining cell are moved to an open cell of the same partition, and to none of another partition") {
      val draining = cell("kz-1", almaty, CellState.Draining)
      val f = Fixture(Vector(draining, cell("kz-2", astana), cell("uz-1", tashkent)))
      for
        drain <- f.drain
        _ <- f.hasUsers(3)
        started <- drain.processOnce
      yield assertTrue(
        started == 3,
        f.moves.startDrain.calls.map(_._1).forall(_ == draining.id),
        f.moves.startDrain.calls.map(_._2).forall(_ == CellId("kz-2")),
      )
    },
    test("the target is picked by the weights of the open cells, from the project's random") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana, weight = 100), cell("kz-3", astana, weight = 300)))
      for
        drain <- f.drain
        _ <- TestRandom.feedDoubles(0.1, 0.5, 0.9)
        _ <- f.hasUsers(3)
        _ <- drain.processOnce
      yield assertTrue(f.moves.startDrain.calls.map(_._2).take(3) == List(CellId("kz-2"), CellId("kz-3"), CellId("kz-3")))
    },
    test("at most Parallel moves are started in a pass, and the cap is handed to the store which counts the unfinished ones") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana)))
      for
        drain <- f.drain
        _ <- f.hasUsers(100)
        started <- drain.processOnce
      yield assertTrue(
        started == settings.parallel,
        f.moves.startDrain.calls.size == settings.parallel,
        f.moves.startDrain.calls.map(_._4).forall(_ == settings.parallel),
      )
    },
    test("each start looks from the user the drain of the cell started last, and the first one from the start of the ids") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana)))
      for
        drain <- f.drain
        _ <- f.hasUsers(2)
        _ <- drain.processOnce
        points = f.moves.startDrain.calls.map(_._7)
      yield assertTrue(points.take(3) == List(UserId(UUID(0L, 0L)), user(1), user(2)))
    },
    test("with nobody left to take, or the cap already reached, the pass stops") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana)))
      for
        drain <- f.drain
        _ <- f.hasUsers(1)
        started <- drain.processOnce
        // the store answers `None` for the cap as it does for nobody
        again <- drain.processOnce
      yield assertTrue(started == 1, again == 0, f.moves.startDrain.calls.size == 3)
    },
    test("with no open cell in the partition nothing is started and the cell is reported as blocked") {
      val draining = cell("kz-1", almaty, CellState.Draining)
      val others = Vector(
        cell("kz-2", astana, CellState.Closed),
        cell("kz-3", astana, CellState.Draining),
        cell("kz-4", astana, weight = 0),
        cell("uz-1", tashkent),
      )
      val cells = draining +: others
      val f = Fixture(cells)
      for
        drain <- f.drain
        started <- drain.processOnce
      yield assertTrue(
        started == 0,
        f.moves.startDrain.calls.isEmpty,
        CellDrain.blocked(draining, cells, regions).contains(CellDrain.NoOpenCell),
        // a cell that is not being drained is never said to be blocked
        CellDrain.blocked(others(0), cells, regions).isEmpty,
        CellDrain.blocked(draining, cells :+ cell("kz-5", astana), regions).isEmpty,
      )
    },
    test("a cell that is open or closed is not drained") {
      val f = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana, CellState.Closed), cell("kz-3", astana)))
      for
        drain <- f.drain
        started <- drain.processOnce
      yield assertTrue(started == 0, f.moves.startDrain.calls.isEmpty)
    },
    test("a move that failed is offered again only RetryAfter after it did: the store is given that time") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana)))
      for
        drain <- f.drain
        _ <- TestClock.setTime(java.time.Instant.parse("2027-03-01T12:00:00Z"))
        _ <- f.hasUsers(1)
        _ <- drain.processOnce
        (_, _, _, _, now, retryBefore, _) = f.moves.startDrain.calls.head
      yield assertTrue(now == java.time.Instant.parse("2027-03-01T12:00:00Z"), retryBefore == now.minusSeconds(600))
    },
    test("every draining cell is emptied, each into the open cells of its own partition") {
      val f = Fixture(
        Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana), cell("uz-1", tashkent, CellState.Draining), cell("uz-2", tashkent)),
      )
      for
        drain <- f.drain
        _ <- f.hasUsers(8)
        _ <- drain.processOnce
        calls = f.moves.startDrain.calls.map(call => (call._1, call._2)).distinct
      yield assertTrue(calls.toSet == Set((CellId("kz-1"), CellId("kz-2")), (CellId("uz-1"), CellId("uz-2"))))
    },
    test("a target that differs from the draining cell in settings is not used, and the open cell that agrees takes the users") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana), cell("kz-3", astana)))
      for
        drain <- f.drain
        _ <- f.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
        _ <- f.hasUsers(settings.parallel * 2)
        started <- drain.processOnce
      yield assertTrue(started == settings.parallel, f.moves.startDrain.calls.map(_._2).forall(_ == CellId("kz-3")))
    },
    test("with every open cell differing, or silent, nothing is started and no user is moved") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana), cell("kz-3", astana)))
      for
        drain <- f.drain
        _ <- f.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
        _ <- f.fingerprints.set(CellId("kz-3"), None)
        _ <- f.hasUsers(8)
        started <- drain.processOnce
      yield assertTrue(started == 0, f.moves.startDrain.calls.isEmpty)
    },
    test("a cell that is not draining is not asked what it is configured with") {
      val f = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana)))
      for
        drain <- f.drain
        _ <- f.fingerprints.set(CellId("kz-1"), None)
        started <- drain.processOnce
      yield assertTrue(started == 0, f.moves.startDrain.calls.isEmpty, f.moves.startRebalanceMove.calls.isEmpty)
    },
    suite("what blocks a drain")(
      test("the names of the settings the open cells differ in are told, and a silent cell is told as cell_unavailable") {
        val draining = cell("kz-1", almaty, CellState.Draining)
        val open = cell("kz-2", astana)
        for
          fingerprints <- FakeCellFingerprints.agreeing
          _ <- fingerprints.set(open.id, Some(FakeCellFingerprints.of(Map("issuer" -> "zz", "passwords-secret" -> "yy"))))
          differ <- CellDrain.blockedBySettings(draining, Vector(open), fingerprints)
          _ <- fingerprints.set(open.id, None)
          silent <- CellDrain.blockedBySettings(draining, Vector(open), fingerprints)
          _ <- fingerprints.set(open.id, Some(FakeCellFingerprints.of(Map.empty)))
          agree <- CellDrain.blockedBySettings(draining, Vector(open), fingerprints)
          notDraining <- CellDrain.blockedBySettings(open, Vector(draining), fingerprints)
          nobody <- CellDrain.blockedBySettings(draining, Vector.empty, fingerprints)
        yield assertTrue(
          differ.contains((CellDrain.SettingsDiffer, List("issuer", "passwords-secret"))),
          silent.contains((CellDrain.CellUnavailable, Nil)),
          agree.isEmpty,
          notDraining.isEmpty,
          nobody.isEmpty,
        )
      },
      test("one open cell that agrees is enough: the drain is not blocked") {
        val draining = cell("kz-1", almaty, CellState.Draining)
        for
          fingerprints <- FakeCellFingerprints.agreeing
          _ <- fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
          blocked <- CellDrain.blockedBySettings(draining, Vector(cell("kz-2", astana), cell("kz-3", astana)), fingerprints)
        yield assertTrue(blocked.isEmpty)
      },
    ),
    suite("moving part of a cell")(
      test("the users asked for are moved to the cell named, at most Parallel at a time, by the store's rebalance, and the drain is not involved") {
        val f = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana), cell("kz-3", astana)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        for
          drain <- f.drain
          _ <- rebalanceUsers(f, 100)
          started <- drain.processOnce
          calls = f.moves.startRebalanceMove.calls
        yield assertTrue(
          started == settings.parallel,
          calls.size == settings.parallel,
          calls.forall(_._1 == rebalanceId),
          calls.forall(call => call._2 == CellId("kz-1") && call._3 == CellId("kz-2")),
          calls.forall(_._5 == settings.parallel),
          // the ends of the cell's ids are read once for the pass, not once for each of the moves it started
          f.moves.userIdRange.calls.size == 1,
          f.moves.startDrain.calls.isEmpty,
          f.rebalances.finishIfComplete.calls == List((rebalanceId, Instant.EPOCH)),
        )
      },
      test("with no cell named, the open cells of the partition take the users by their weights, from the project's random") {
        val f = Fixture(
          Vector(cell("kz-1", almaty), cell("kz-2", astana, weight = 100), cell("kz-3", astana, weight = 300), cell("uz-1", tashkent)),
          Vector(rebalanceOf(None)),
        )
        for
          drain <- f.drain
          // each start takes a roll to choose the target and another for the point
          _ <- TestRandom.feedDoubles(0.1, 0.5, 0.5, 0.5, 0.9, 0.5, 0.9, 0.5)
          _ <- rebalanceUsers(f, 4)
          _ <- drain.processOnce
        yield assertTrue(f.moves.startRebalanceMove.calls.map(_._3).take(4) == List(CellId("kz-2"), CellId("kz-3"), CellId("kz-3"), CellId("kz-3")))
      },
      test("a cell that is named and is not open takes nobody, and nothing is started") {
        val f = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana, CellState.Closed)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        for
          drain <- f.drain
          _ <- rebalanceUsers(f, 5)
          started <- drain.processOnce
        yield assertTrue(started == 0, f.moves.startRebalanceMove.calls.isEmpty)
      },
      test("a target that differs in settings, or does not answer, is not used") {
        val f = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        for
          drain <- f.drain
          _ <- rebalanceUsers(f, 5)
          _ <- f.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
          differs <- drain.processOnce
          _ <- f.fingerprints.set(CellId("kz-2"), None)
          silent <- drain.processOnce
        yield assertTrue(differs == 0, silent == 0, f.moves.startRebalanceMove.calls.isEmpty)
      },
      test("the point is taken between the smallest and the largest id of the cell, and handed to the store") {
        val smallest = UserId(UUID(1_800_000_000_000L << 16 | 0x7000L, Long.MinValue))
        val largest = UserId(UUID(1_800_000_100_000L << 16 | 0x7000L, Long.MinValue))
        val f = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        for
          drain <- f.drain
          _ <- f.moves.userIdRange.succeedsWith(Some((smallest, largest)))
          _ <- f.moves.startRebalanceMove.succeedsWith(RebalanceStart.NotStarted)
          _ <- TestRandom.feedDoubles(0.0, 0.5)
          _ <- drain.processOnce
          point = f.moves.startRebalanceMove.calls.head._8
        yield assertTrue(point.getMostSignificantBits >>> 16 == 1_800_000_050_000L, point.getLeastSignificantBits == 0L)
      },
      test("the point is uniform in time over the range and never outside it: roll 0 is the first millisecond, the largest roll the last") {
        val smallest = UserId(UUID(1_800_000_000_000L << 16 | 0x7000L, Long.MinValue))
        val largest = UserId(UUID(1_800_000_100_000L << 16 | 0x7000L, Long.MinValue))
        val points = List(0.0, 0.25, 0.5, 0.75, 0.999999).map(CellDrain.pointBetween(smallest, largest, _))
        val millis = points.map(_.getMostSignificantBits >>> 16)
        assertTrue(
          millis.head == 1_800_000_000_000L,
          millis.last <= 1_800_000_100_000L,
          millis == millis.sorted,
          millis.distinct.size == 5,
          // a cell whose ids are all one instant has one point, and a range given the wrong way round is the same range
          CellDrain.pointBetween(smallest, smallest, 0.7).getMostSignificantBits >>> 16 == 1_800_000_000_000L,
          CellDrain.pointBetween(largest, smallest, 0.0).getMostSignificantBits >>> 16 == 1_800_000_000_000L,
        )
      },
      test("a cell with nobody in it starts nothing") {
        val f = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        for
          drain <- f.drain
          _ <- f.moves.userIdRange.succeedsWith(None)
          started <- drain.processOnce
        yield assertTrue(started == 0, f.moves.startRebalanceMove.calls.isEmpty)
      },
      test(
        "a rebalance to a cell that is closed, draining or not registered any more is stopped and starts nothing, so that it does not wait for ever",
      ) {
        def of(target: Vector[CellRecord]) = Fixture(cell("kz-1", almaty) +: target, Vector(rebalanceOf(Some(CellId("kz-2")))))
        val closed = of(Vector(cell("kz-2", astana, CellState.Closed)))
        val draining = of(Vector(cell("kz-2", astana, CellState.Draining)))
        val unregistered = of(Vector(cell("kz-3", astana)))
        val open = of(Vector(cell("kz-2", astana)))
        for
          drains <- ZIO.foreach(List(closed, draining, unregistered, open))(_.drain)
          // the draining target is a cell the loop drains in the same pass: it has nobody to start
          _ <- draining.moves.startDrain.succeedsWith(None)
          _ <- ZIO.foreachDiscard(List(closed, draining, unregistered, open))(rebalanceUsers(_, 5))
          _ <- ZIO.foreachDiscard(drains)(_.processOnce)
        yield assertTrue(
          List(closed, draining, unregistered).forall(_.rebalances.stop.calls.map(_._1) == List(rebalanceId)),
          List(closed, draining, unregistered).forall(_.moves.startRebalanceMove.calls.isEmpty),
          // an open target keeps the rebalance running
          open.rebalances.stop.calls.isEmpty,
          open.moves.startRebalanceMove.calls.nonEmpty,
        )
      },
      test(
        "a rebalance is ended as exhausted only when the store says its search read the whole cell and found nobody, or the cell has nobody at all",
      ) {
        def fixture = Fixture(Vector(cell("kz-1", almaty), cell("kz-2", astana)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        val starting = fixture
        val silent = fixture
        val exhausted = fixture
        val empty = fixture
        for
          drains <- ZIO.foreach(List(starting, silent, exhausted, empty))(_.drain)
          _ <- rebalanceUsers(starting, 1)
          // the cap is reached, or the search gave up after its batches: nothing is said of the cell
          _ <- rebalanceUsers(silent, 0)
          // the cell's users are all taken, or failing
          _ <- exhausted.moves.userIdRange.succeedsWith(Some((user(1), user(99))))
          _ <- exhausted.moves.startRebalanceMove.succeedsWith(RebalanceStart.Exhausted)
          _ <- empty.moves.userIdRange.succeedsWith(None)
          _ <- ZIO.foreachDiscard(drains)(_.processOnce)
        yield assertTrue(
          starting.rebalances.finishIfExhausted.calls.isEmpty,
          silent.rebalances.finishIfExhausted.calls.isEmpty,
          exhausted.rebalances.finishIfExhausted.calls == List((rebalanceId, Instant.EPOCH)),
          empty.rebalances.finishIfExhausted.calls == List((rebalanceId, Instant.EPOCH)),
        )
      },
      test("a rebalance of a cell that is gone, or is being drained, is stopped and starts nothing: the drain takes everybody") {
        val gone = Fixture(Vector(cell("kz-2", astana)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        val draining = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana)), Vector(rebalanceOf(Some(CellId("kz-2")))))
        for
          goneDrain <- gone.drain
          drainingDrain <- draining.drain
          _ <- rebalanceUsers(gone, 5)
          _ <- rebalanceUsers(draining, 5)
          _ <- draining.hasUsers(5)
          _ <- goneDrain.processOnce
          _ <- drainingDrain.processOnce
        yield assertTrue(
          gone.rebalances.stop.calls.map(_._1) == List(rebalanceId),
          draining.rebalances.stop.calls.map(_._1) == List(rebalanceId),
          gone.moves.startRebalanceMove.calls.isEmpty,
          draining.moves.startRebalanceMove.calls.isEmpty,
        )
      },
      test("every running rebalance is carried on, each from its own cell") {
        val otherId = UUID.fromString("00000000-0000-7000-8000-0000000000e2")
        val f = Fixture(
          Vector(cell("kz-1", almaty), cell("kz-2", astana), cell("kz-3", astana)),
          Vector(rebalanceOf(Some(CellId("kz-2"))), rebalanceOf(Some(CellId("kz-2")), from = "kz-3", id = otherId)),
        )
        for
          drain <- f.drain
          _ <- rebalanceUsers(f, 100)
          _ <- drain.processOnce
        yield assertTrue(
          f.moves.startRebalanceMove.calls.map(c => (c._1, c._2)).toSet == Set((rebalanceId, CellId("kz-1")), (otherId, CellId("kz-3"))),
        )
      },
    ),
    test("a failure of the store is logged and does not stop the next pass") {
      val f = Fixture(Vector(cell("kz-1", almaty, CellState.Draining), cell("kz-2", astana)))
      for
        drain <- f.drain
        _ <- f.moves.startDrain.returnsZIOOnCall:
          case 1 => ZIO.fail(new RuntimeException("database down"))
          case _ => ZIO.none
        first <- drain.processOnce
        second <- drain.processOnce
      yield assertTrue(first == 0, second == 0, f.moves.startDrain.calls.size == 2)
    },
  ) @@ TestAspect.silentLogging
