package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.topology.{CellId, CellState, TopologyRepository}
import zio.metrics.{Metric, MetricLabel}
import zio.{Ref, Schedule, UIO, URLayer, ZIO, ZLayer}

/** The two gauges of the cells that an alert on a drain that does not empty is written from (versolauth/versola#557), set from the database so that every
  * instance of central publishes the same numbers and the alert takes the maximum:
  *
  *  - `central_cells{state}`: how many cells are `open`, `closed` and `draining`;
  *  - `central_cell_users_remaining{cell}`: for a cell that is being drained, the users the directory still places in it, counted up to [[RetiredCell.HeldCap]] (a
  *    larger cell reports the store's estimate, [[UserRepository.estimateInCell]], which moves only when the store gathers its statistics again, and
  *    the cap when there is no estimate: whether such a cell empties is read from the moves that finish out of it); for a cell that a rebalance is
  *    moving users out of, what the rebalance has not moved yet ([[CellRebalanceStatus.remaining]]). Only those cells have a series, so the number of series
  *    is bounded by the number of cells; a cell that stops being drained or rebalanced is set to 0 once and is not read again.
  */
trait CellMetrics:
  def report: UIO[Unit]

object CellMetrics:
  private val cells = Metric.gauge("central_cells")
  private val remaining = Metric.gauge("central_cell_users_remaining")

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
        moving <- rebalances.listRunning
        draining <- ZIO.foreach(all.filter(_.state == CellState.Draining)): cell =>
          val withUnplaced = config.auth.cellId.contains(cell.id)
          users.countInCellUpTo(cell.id, withUnplaced = withUnplaced, cap = RetiredCell.HeldCap + 1L).flatMap: counted =>
            if HeldUsers.of(counted).more then
              // past the cap the store's estimate, and the cap when it has none or it cannot be read: the gauge is published either way
              users.estimateInCell(cell.id, withUnplaced = withUnplaced).map(HeldUsers.shownEstimate)
                .catchAllCause(cause => ZIO.logWarningCause(s"the estimate of the users of cell '${cell.id}' could not be read", cause).as(None))
                .map(estimate => cell.id -> estimate.getOrElse(RetiredCell.HeldCap.toLong))
            else ZIO.succeed(cell.id -> counted)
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
