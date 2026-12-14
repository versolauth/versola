package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.topology.{CellId, CellState, TopologyRepository}
import zio.metrics.{Metric, MetricLabel}
import zio.{Ref, Schedule, UIO, URLayer, ZIO, ZLayer}

/** The two gauges of the cells that an alert on a drain that does not empty is written from (versolauth/versola#557), set from the database so that every
  * instance of central publishes the same numbers and the alert takes the maximum:
  *
  *  - `central_cells{state}`: how many cells are `open`, `closed` and `draining`;
  *  - `central_cell_users_remaining{cell}`: for a cell that is being drained, the users the directory still places in it; for a cell that a rebalance is
  *    moving users out of, what the rebalance has not moved yet ([[CellRebalanceStatus.remaining]]). Only those cells have a series, so the number of series
  *    is bounded by the number of cells; a cell that stops being drained or rebalanced is set to 0 once and is not read again.
  */
trait CellMetrics:
  def report: UIO[Unit]

object CellMetrics:
  private val cells = Metric.gauge("central_cells")
  private val remaining = Metric.gauge("central_cell_users_remaining")

  /** The rebalances looked at for the ones that are running: they are listed newest first, and a cell has at most one running, so a handful is enough. */
  private val RebalancesRead = 100

  val live: URLayer[TopologyRepository & UserRepository & CellRebalanceRepository & CentralConfig, CellMetrics] =
    ZLayer.fromZIO:
      for
        topology <- ZIO.service[TopologyRepository]
        users <- ZIO.service[UserRepository]
        rebalances <- ZIO.service[CellRebalanceRepository]
        config <- ZIO.service[CentralConfig]
        reported <- Ref.make(Set.empty[CellId])
      yield Impl(topology, users, rebalances, config, reported)

  private class Impl(
      topology: TopologyRepository,
      users: UserRepository,
      rebalances: CellRebalanceRepository,
      config: CentralConfig,
      reported: Ref[Set[CellId]],
  ) extends CellMetrics:

    override def report: UIO[Unit] =
      (for
        all <- topology.getCells
        _ <- ZIO.foreachDiscard(CellState.values)(state => cells.tagged(MetricLabel("state", state.code)).set(all.count(_.state == state).toDouble))
        moving <- rebalances.list(RebalancesRead).map(_.filter(_.rebalance.state == RebalanceState.Running))
        draining <- ZIO.foreach(all.filter(_.state == CellState.Draining)): cell =>
          users.countInCell(cell.id, withUnplaced = config.auth.cellId.contains(cell.id)).map(cell.id -> _)
        // a cell that is draining is moving everybody, which a rebalance of it is refused for, so a cell is named once
        counts = draining.toMap ++ moving.filter(status => all.exists(_.id == status.rebalance.fromCell)).map(status =>
          status.rebalance.fromCell -> status.remaining,
        ).toMap
        _ <- ZIO.foreachDiscard(counts)((cell, count) => remaining.tagged(MetricLabel("cell", cell)).set(count.toDouble))
        before <- reported.getAndSet(counts.keySet)
        // a cell that left the set has nothing remaining to report: its series ends at 0, which is not "stalled" for the alert
        _ <- ZIO.foreachDiscard(before -- counts.keySet)(cell => remaining.tagged(MetricLabel("cell", cell)).set(0.0))
      yield ()).catchAllCause(cause => ZIO.logWarningCause("the gauges of the cells could not be read, they keep the last value", cause))

  /** Publishes for as long as the application runs, and once at once so that a restart does not leave the gauges at nothing for an interval. */
  val reporting: ZLayer[CellMetrics & UserMoveSettings, Nothing, Unit] =
    ZLayer.scoped:
      for
        metrics <- ZIO.service[CellMetrics]
        settings <- ZIO.service[UserMoveSettings]
        _ <- metrics.report.repeat(Schedule.spaced(settings.cellStatusTtl)).forkScoped
      yield ()
