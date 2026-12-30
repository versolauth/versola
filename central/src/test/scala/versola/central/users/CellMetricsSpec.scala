package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.TestCentralConfig
import versola.central.configuration.topology.{CellId, CellRecord, CellState, RegionId, TopologyRepository}
import zio.*
import zio.metrics.{Metric, MetricLabel}
import zio.test.*

import java.time.Instant
import java.util.UUID

/** The gauges an alert on a drain that does not empty is written from (versolauth/versola#557): the cells by state, and the users that remain in the cells that
  * are being emptied. Cell ids here are the ones of this spec only, because the registry of metrics is the process's. */
object CellMetricsSpec extends ZIOSpecDefault, ZIOStubs:

  private def cell(id: String, state: CellState) =
    CellRecord(CellId(id), RegionId("almaty"), s"http://$id.internal:9003", s"http://$id.internal:9007", None, Nil, state, 100, Nil)

  private def rebalance(from: String, state: RebalanceState, requested: Int) =
    CellRebalance(
      id = UUID.randomUUID(),
      fromCell = CellId(from),
      toCell = None,
      requested = requested,
      started = requested,
      state = state,
      createdAt = Instant.EPOCH,
      updatedAt = Instant.EPOCH,
    )

  private def remaining(cell: String) = Metric.gauge("central_cell_users_remaining").tagged(MetricLabel("cell", cell)).value.map(_.value)
  private def cells(state: CellState) = Metric.gauge("central_cells").tagged(MetricLabel("state", state.code)).value.map(_.value)

  private class Fixture(
      all: Vector[CellRecord],
      held: Map[String, Long],
      rebalances: Vector[CellRebalanceStatus],
      estimates: Map[String, Long] = Map.empty,
  ):
    val topology = stub[TopologyRepository]
    val users = stub[UserRepository]
    val store = stub[CellRebalanceRepository]
    val metrics: UIO[CellMetrics] =
      for
        _ <- topology.getCells.succeedsWith(all)
        _ <- users.countInCellUpTo.returnsZIO((cell, _, cap) => ZIO.succeed(held.getOrElse(cell, 0L).min(cap)))
        _ <- users.estimateInCell.returnsZIO((cell, _) => ZIO.succeed(estimates.get(cell)))
        // the store answers for the running ones only: a finished rebalance is not read
        _ <- store.listRunning.succeedsWith(rebalances.filter(_.rebalance.state == RebalanceState.Running))
        live <- ZIO.service[CellMetrics].provide(
          CellMetrics.live,
          ZLayer.succeed[TopologyRepository](topology),
          ZLayer.succeed[UserRepository](users),
          ZLayer.succeed[CellRebalanceRepository](store),
          ZLayer.succeed(TestCentralConfig.config),
        )
      yield live

  def spec = suite("CellMetrics")(
    test("central_cells counts the cells by state, and a state with none is 0") {
      val f = Fixture(
        Vector(cell("gm-a", CellState.Open), cell("gm-b", CellState.Open), cell("gm-c", CellState.Draining)),
        held = Map("gm-c" -> 5L),
        rebalances = Vector.empty,
      )
      for
        metrics <- f.metrics
        _ <- metrics.report
        open <- cells(CellState.Open)
        draining <- cells(CellState.Draining)
        closed <- cells(CellState.Closed)
      yield assertTrue(open == 2.0, draining == 1.0, closed == 0.0)
    },
    test("a draining cell reports the users the directory still places in it, and a cell that is not draining has no series of its own") {
      val f = Fixture(
        Vector(cell("dr-a", CellState.Draining), cell("dr-b", CellState.Open)),
        held = Map("dr-a" -> 1234L, "dr-b" -> 99L),
        rebalances = Vector.empty,
      )
      for
        metrics <- f.metrics
        _ <- metrics.report
        draining <- remaining("dr-a")
        // never counted: a cell that moves no users is not read
        counted = f.users.countInCellUpTo.calls.map(_._1)
      yield assertTrue(draining == 1234.0, counted == List(CellId("dr-a")))
    },
    test("a draining cell of more users than are counted reports the store's estimate of them, and a smaller cell is not estimated") {
      val f = Fixture(
        Vector(cell("dr-est", CellState.Draining), cell("dr-small", CellState.Draining)),
        held = Map("dr-est" -> 2500000L, "dr-small" -> 40L),
        rebalances = Vector.empty,
        estimates = Map("dr-est" -> 2480000L, "dr-small" -> 900000L),
      )
      for
        metrics <- f.metrics
        _ <- metrics.report
        large <- remaining("dr-est")
        small <- remaining("dr-small")
      yield assertTrue(large == 2480000.0, small == 40.0, f.users.estimateInCell.calls.map(_._1) == List(CellId("dr-est")))
    },
    test("a draining cell past the cap whose estimate is not above the cap reports the cap: the count says there are more than that") {
      val f = Fixture(
        Vector(cell("dr-stale", CellState.Draining)),
        held = Map("dr-stale" -> 2500000L),
        rebalances = Vector.empty,
        estimates = Map("dr-stale" -> 700L),
      )
      for
        metrics <- f.metrics
        _ <- metrics.report
        draining <- remaining("dr-stale")
      yield assertTrue(draining == RetiredCell.HeldCap.toDouble)
    },
    test("a draining cell of more users than are counted, with no estimate, reports the cap: the gauge never costs a count of the whole cell") {
      val f = Fixture(
        Vector(cell("dr-big", CellState.Draining)),
        held = Map("dr-big" -> 2500000L),
        rebalances = Vector.empty,
      )
      for
        metrics <- f.metrics
        _ <- metrics.report
        draining <- remaining("dr-big")
      yield assertTrue(
        draining == RetiredCell.HeldCap.toDouble,
        f.users.countInCellUpTo.calls.map(_._3) == List(RetiredCell.HeldCap + 1L),
      )
    },
    test("a cell under a rebalance reports what the rebalance has not moved, and a finished or stopped rebalance reports nothing") {
      val running = CellRebalanceStatus(rebalance("rb-a", RebalanceState.Running, requested = 100), moved = 30, failed = 5)
      val done = CellRebalanceStatus(rebalance("rb-b", RebalanceState.Done, requested = 10), moved = 10, failed = 0)
      val stopped = CellRebalanceStatus(rebalance("rb-c", RebalanceState.Stopped, requested = 10), moved = 2, failed = 0)
      val f = Fixture(
        Vector(cell("rb-a", CellState.Open), cell("rb-b", CellState.Open), cell("rb-c", CellState.Open)),
        held = Map.empty,
        rebalances = Vector(running, done, stopped),
      )
      for
        metrics <- f.metrics
        _ <- metrics.report
        moving <- remaining("rb-a")
        finished <- remaining("rb-b")
        halted <- remaining("rb-c")
      yield assertTrue(moving == 65.0, finished == 0.0, halted == 0.0)
    },
    test("a cell that stops being drained is set to 0 once, so that the alert sees an emptied cell and not a stalled one") {
      val first = Fixture(Vector(cell("fn-a", CellState.Draining)), held = Map("fn-a" -> 7L), rebalances = Vector.empty)
      for
        metrics <- first.metrics
        _ <- metrics.report
        during <- remaining("fn-a")
        // the same registry of cells: the cell is closed now, and the store of the stub answers the next read
        _ <- first.topology.getCells.succeedsWith(Vector(cell("fn-a", CellState.Closed)))
        _ <- metrics.report
        after <- remaining("fn-a")
      yield assertTrue(during == 7.0, after == 0.0)
    },
    test("a read that fails keeps the last values and does not fail the loop") {
      val f = Fixture(Vector(cell("er-a", CellState.Draining)), held = Map("er-a" -> 3L), rebalances = Vector.empty)
      for
        metrics <- f.metrics
        _ <- metrics.report
        _ <- f.topology.getCells.failsWith(new RuntimeException("the database is down"))
        _ <- metrics.report
        kept <- remaining("er-a")
      yield assertTrue(kept == 3.0)
    },
    // the gauge of the cells by state is one for the process, so the cases that read it do not overlap
  ) @@ TestAspect.sequential
