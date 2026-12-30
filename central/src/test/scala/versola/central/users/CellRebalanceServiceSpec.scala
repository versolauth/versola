package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.topology.{CellId, CellRecord, CellState, PartitionId, RegionId, RegionRecord, TopologyRepository}
import versola.util.SecureRandom
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** Whether part of a cell may be moved out (`POST /configuration/cells/rebalance`): every refusal, and what a recorded rebalance holds. */
object CellRebalanceServiceSpec extends ZIOSpecDefault, ZIOStubs:

  private val kz = PartitionId("kz")
  private val uz = PartitionId("uz")
  private val regions = Vector(RegionRecord(RegionId("almaty"), kz), RegionRecord(RegionId("astana"), kz), RegionRecord(RegionId("tashkent"), uz))
  private val rebalanceId = UUID.fromString("00000000-0000-7000-8000-0000000000e1")

  private def cell(id: String, region: String, state: CellState = CellState.Open, weight: Int = 100) =
    CellRecord(
      id = CellId(id),
      regionId = RegionId(region),
      internalUrl = s"http://$id.internal:9003",
      serviceUrl = s"http://$id.internal:9007",
      mtlsUrl = None,
      trustedCertificates = Nil,
      state = state,
      weight = weight,
      publicKeys = Nil,
    )

  private val cells = Vector(
    cell("kz-1", "almaty"),
    cell("kz-2", "astana"),
    cell("kz-3", "astana", CellState.Draining),
    cell("kz-4", "astana", CellState.Closed),
    cell("kz-5", "astana", weight = 0),
    cell("uz-1", "tashkent"),
  )

  private def running(from: String) =
    CellRebalance(
      id = rebalanceId,
      fromCell = CellId(from),
      toCell = None,
      requested = 5,
      started = 0,
      state = RebalanceState.Running,
      createdAt = Instant.EPOCH,
      updatedAt = Instant.EPOCH,
    )

  private class Env(
      registered: Vector[CellRecord] = cells,
      rebalancing: Vector[CellRebalance] = Vector.empty,
      held: Long = 100L,
      configuredCell: Option[CellId] = None,
  ):
    val rebalances = stub[CellRebalanceRepository]
    val topology = stub[TopologyRepository]
    val users = stub[UserRepository]
    val random = stub[SecureRandom]
    val fingerprints = Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(FakeCellFingerprints.agreeing).getOrThrow())
    val service = CellRebalanceService.Impl(
      rebalances = rebalances,
      topology = topology,
      users = users,
      configuredCell = configuredCell,
      fingerprints = fingerprints,
      secureRandom = random,
    )
    val ready: UIO[Unit] =
      topology.getCells.succeedsWith(registered) *> topology.getRegions.succeedsWith(regions) *> rebalances.running.succeedsWith(rebalancing) *>
        rebalances.create.succeedsWith(true) *> random.nextUUIDv7.succeedsWith(rebalanceId) *> users.countInCellUpTo.returnsZIO((_, _, cap) =>
          ZIO.succeed(math.min(held, cap)),
        )

  private def start(env: Env, from: String, to: Option[String], count: Int) =
    env.ready *> env.service.start(CellId(from), to.map(CellId(_)), count).either

  def spec = suite("CellRebalanceService")(
    test("a rebalance to a cell named is recorded as running, with nothing started yet, and its id is answered") {
      val env = Env()
      for
        _ <- TestClock.setTime(Instant.parse("2027-02-01T10:00:00Z"))
        result <- start(env, "kz-1", Some("kz-2"), 25)
      yield assertTrue(
        result == Right(rebalanceId),
        env.rebalances.create.calls == List(
          CellRebalance(
            id = rebalanceId,
            fromCell = CellId("kz-1"),
            toCell = Some(CellId("kz-2")),
            requested = 25,
            started = 0,
            state = RebalanceState.Running,
            createdAt = Instant.parse("2027-02-01T10:00:00Z"),
            updatedAt = Instant.parse("2027-02-01T10:00:00Z"),
          ),
        ),
      )
    },
    test("with no cell named it is recorded for the open cells of the partition") {
      val env = Env()
      for result <- start(env, "kz-1", None, 3)
      yield assertTrue(result == Right(rebalanceId), env.rebalances.create.calls.map(_.toCell) == List(None))
    },
    test("a cell named that is open takes the users whatever its weight: weight only shares new users") {
      val env = Env(registered = cells.map(c => if c.id == CellId("kz-2") then c.copy(weight = 0) else c))
      for result <- start(env, "kz-1", Some("kz-2"), 3)
      yield assertTrue(result == Right(rebalanceId))
    },
    test("a count below 1 is refused, and nothing is recorded") {
      val env = Env()
      for
        zero <- start(env, "kz-1", Some("kz-2"), 0)
        negative <- start(env, "kz-1", Some("kz-2"), -4)
      yield assertTrue(
        zero == Left(RebalanceRefusal.InvalidCount),
        negative == Left(RebalanceRefusal.InvalidCount),
        env.rebalances.create.calls.isEmpty,
      )
    },
    test("a count above the users the directory places in the cell is refused with invalid_count and says so, and nothing is recorded") {
      val env = Env(held = 10L)
      for
        above <- start(env, "kz-1", Some("kz-2"), 11)
        all <- start(env, "kz-1", Some("kz-2"), 10)
      yield assertTrue(
        above == Left(RebalanceRefusal.CountAboveUsers(10L)),
        RebalanceRefusal.CountAboveUsers(10L).code == "invalid_count",
        RebalanceRefusal.CountAboveUsers(10L).message.contains("10 users"),
        // as many as the cell has is a rebalance of all of it, which is allowed
        all == Right(rebalanceId),
        env.rebalances.create.calls.size == 1,
      )
    },
    test("the users the directory has with no cell count when the cell is the one the configured auth is, and not otherwise") {
      val configured = Env(configuredCell = Some(CellId("kz-1")))
      val other = Env(configuredCell = Some(CellId("kz-2")))
      for
        _ <- start(configured, "kz-1", Some("kz-2"), 3)
        _ <- start(other, "kz-1", Some("kz-2"), 3)
      yield assertTrue(
        configured.users.countInCellUpTo.calls == List((CellId("kz-1"), true, 4L)),
        other.users.countInCellUpTo.calls == List((CellId("kz-1"), false, 4L)),
      )
    },
    test("a cell that is not registered, as the source or as the target, is refused") {
      val env = Env()
      for
        source <- start(env, "kz-9", Some("kz-2"), 3)
        target <- start(env, "kz-1", Some("kz-9"), 3)
      yield assertTrue(
        source == Left(RebalanceRefusal.UnknownCell),
        target == Left(RebalanceRefusal.UnknownCell),
        env.rebalances.create.calls.isEmpty,
      )
    },
    test("the same cell is refused") {
      val env = Env()
      for result <- start(env, "kz-1", Some("kz-1"), 3)
      yield assertTrue(result == Left(RebalanceRefusal.SameCell), env.rebalances.create.calls.isEmpty)
    },
    test("a cell of another partition is refused") {
      val env = Env()
      for result <- start(env, "kz-1", Some("uz-1"), 3)
      yield assertTrue(result == Left(RebalanceRefusal.OtherPartition), env.rebalances.create.calls.isEmpty)
    },
    test("a target that is closed or draining is refused, and so is a partition with no open cell that takes users") {
      val env = Env()
      val alone = Env(registered = cells.filter(c => c.id == CellId("kz-1") || c.id == CellId("kz-4") || c.id == CellId("kz-5")))
      for
        closed <- start(env, "kz-1", Some("kz-4"), 3)
        draining <- start(env, "kz-1", Some("kz-3"), 3)
        nobody <- start(alone, "kz-1", None, 3)
      yield assertTrue(
        closed == Left(RebalanceRefusal.TargetNotOpen),
        draining == Left(RebalanceRefusal.TargetNotOpen),
        nobody == Left(RebalanceRefusal.TargetNotOpen),
        env.rebalances.create.calls.isEmpty,
        alone.rebalances.create.calls.isEmpty,
      )
    },
    test("a cell that is being drained is not rebalanced: the drain is moving everybody") {
      val env = Env()
      for result <- start(env, "kz-3", Some("kz-2"), 3)
      yield assertTrue(result == Left(RebalanceRefusal.Draining), env.rebalances.create.calls.isEmpty)
    },
    test("a cell that has a rebalance running is refused, and another cell's rebalance does not matter") {
      val env = Env(rebalancing = Vector(running("kz-1")))
      for
        again <- start(env, "kz-1", Some("kz-2"), 3)
        other <- start(env, "kz-2", Some("kz-1"), 3)
      yield assertTrue(again == Left(RebalanceRefusal.Running), other == Right(rebalanceId), env.rebalances.create.calls.size == 1)
    },
    test("the store's guard is the second word: a rebalance recorded by another instance meanwhile is refused too") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.rebalances.create.succeedsWith(false)
        result <- env.service.start(CellId("kz-1"), Some(CellId("kz-2")), 3).either
      yield assertTrue(result == Left(RebalanceRefusal.Running))
    },
    test("cells that differ in settings are refused with the names, and a cell that does not answer is refused as unavailable") {
      val env = Env()
      for
        _ <- env.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
        differs <- start(env, "kz-1", Some("kz-2"), 3)
        _ <- env.fingerprints.set(CellId("kz-2"), None)
        silent <- start(env, "kz-1", Some("kz-2"), 3)
      yield assertTrue(
        differs == Left(RebalanceRefusal.SettingsDiffer(List("issuer"))),
        silent == Left(RebalanceRefusal.CellUnavailable(CellId("kz-2"))),
        env.rebalances.create.calls.isEmpty,
      )
    },
    test("with no cell named, one open cell that agrees is enough, and when none does the refusal says why") {
      val env = Env()
      for
        _ <- env.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
        none <- start(env, "kz-1", None, 3)
        _ <- env.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map.empty)))
        agrees <- start(env, "kz-1", None, 3)
      yield assertTrue(none == Left(RebalanceRefusal.SettingsDiffer(List("issuer"))), agrees == Right(rebalanceId))
    },
    test("the rebalances are listed as asked, and a running one is stopped by its id and answers the cell") {
      val env = Env(rebalancing = Vector(running("kz-1")))
      for
        _ <- env.rebalances.list.succeedsWith(Vector.empty)
        _ <- env.rebalances.running.succeedsWith(Vector(running("kz-1")))
        _ <- env.rebalances.stop.succeedsWith(true)
        _ <- env.service.list(20)
        from <- env.service.stop(rebalanceId)
      yield assertTrue(env.rebalances.list.calls == List(20), from == CellId("kz-1"), env.rebalances.stop.calls.map(_._1) == List(rebalanceId))
    },
    test("a rebalance that is not running, or does not exist, is not stopped") {
      val env = Env()
      for
        _ <- env.rebalances.running.succeedsWith(Vector(running("kz-1")))
        unknown <- env.service.stop(UUID.fromString("00000000-0000-7000-8000-0000000000ff")).either
        _ <- env.rebalances.stop.succeedsWith(false)
        raced <- env.service.stop(rebalanceId).either
      yield assertTrue(unknown == Left(RebalanceRefusal.NotRunning), raced == Left(RebalanceRefusal.NotRunning))
    },
  )
