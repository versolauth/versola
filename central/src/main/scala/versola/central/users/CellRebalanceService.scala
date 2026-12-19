package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.topology.{CellId, CellRecord, CellState, TopologyRepository}
import versola.util.SecureRandom
import zio.{Clock, IO, Task, ZIO, ZLayer}

import java.util.UUID

/** Why a rebalance was not recorded, or stopped: a closed set of codes, the error codes of the answer. */
enum RebalanceRefusal(val code: String, val message: String):
  case UnknownCell extends RebalanceRefusal("cell_unknown", "a cell of the request is not registered")
  case SameCell extends RebalanceRefusal("same_cell", "the target cell is the cell the users are moved out of")
  case OtherPartition extends RebalanceRefusal("other_partition", "the target cell is in another partition")
  case TargetNotOpen extends RebalanceRefusal("target_not_open", "no open cell takes the users")
  case InvalidCount extends RebalanceRefusal("invalid_count", "count must be at least 1")
  case CountAboveUsers(users: Long)
    extends RebalanceRefusal("invalid_count", s"count is more than the $users users the directory places in the cell")
  case Running extends RebalanceRefusal("rebalance_running", "a rebalance of the cell is running")
  case Draining extends RebalanceRefusal("drain_running", "the cell is being drained")
  case NotRunning extends RebalanceRefusal("rebalance_not_running", "there is no such rebalance, or it is not running")
  case SettingsDiffer(settings: List[String])
    extends RebalanceRefusal("cell_settings_differ", s"the cells differ in: ${settings.mkString(", ")}")
  case CellUnavailable(cell: CellId) extends RebalanceRefusal("cell_unavailable", s"cell '$cell' did not answer")

/** Moving part of a cell (`POST /configuration/cells/rebalance`): records that `count` users of `from` are to be moved to `to`, or to
  * the open cells of the partition by weight when there is none, which [[CellDrain]] then does with the limits of a drain. */
trait CellRebalanceService:
  /** Records the rebalance, which the drain loop takes up. */
  def start(from: CellId, to: Option[CellId], count: Int): IO[RebalanceRefusal | Throwable, UUID]

  /** The rebalances, newest first, with what became of their moves. */
  def list(limit: Int): Task[Vector[CellRebalanceStatus]]

  /** Stops a running rebalance (the moves in flight finish); the cell it was moving users out of. */
  def stop(id: UUID): IO[RebalanceRefusal | Throwable, CellId]

object CellRebalanceService:
  val live: ZLayer[
    CellRebalanceRepository & TopologyRepository & UserRepository & CentralConfig & CellFingerprints & SecureRandom,
    Nothing,
    CellRebalanceService,
  ] =
    ZLayer.fromFunction:
      (
          rebalances: CellRebalanceRepository,
          topology: TopologyRepository,
          users: UserRepository,
          config: CentralConfig,
          fingerprints: CellFingerprints,
          secureRandom: SecureRandom,
      ) =>
        Impl(
          rebalances = rebalances,
          topology = topology,
          users = users,
          configuredCell = config.auth.cellId,
          fingerprints = fingerprints,
          secureRandom = secureRandom,
        )

  /** @param configuredCell the cell id the configured `auth` has: the users the directory has with no cell are its (see [[UserPlacement]]) */
  class Impl(
      rebalances: CellRebalanceRepository,
      topology: TopologyRepository,
      users: UserRepository,
      configuredCell: Option[CellId],
      fingerprints: CellFingerprints,
      secureRandom: SecureRandom,
  ) extends CellRebalanceService:

    override def start(from: CellId, to: Option[CellId], count: Int): IO[RebalanceRefusal | Throwable, UUID] =
      for
        _ <- ZIO.fail(RebalanceRefusal.InvalidCount).when(count < 1)
        cells <- topology.getCells
        regions <- topology.getRegions
        source <- ZIO.fromOption(cells.find(_.id == from)).orElseFail(RebalanceRefusal.UnknownCell)
        _ <- ZIO.fail(RebalanceRefusal.SameCell).when(to.contains(from))
        target <- ZIO.foreach(to)(id => ZIO.fromOption(cells.find(_.id == id)).orElseFail(RebalanceRefusal.UnknownCell))
        partitionOf = regions.map(region => region.id -> region.partitionId).toMap
        _ <- ZIO.fail(RebalanceRefusal.OtherPartition)
          .unless(target.forall(cell => partitionOf.get(source.regionId).exists(partitionOf.get(cell.regionId).contains)))
        // the cell it moves out of keeps its state, but a drain of it is already moving everybody
        _ <- ZIO.fail(RebalanceRefusal.Draining).when(source.state == CellState.Draining)
        takers = CellDrain.takers(CellDrain.candidates(source, cells, regions))
        // with a target named it has to be open (weight does not matter); without, some open cell of the partition has to take users
        _ <- ZIO.fail(RebalanceRefusal.TargetNotOpen).unless(target.fold(takers.nonEmpty)(_.state == CellState.Open))
        running <- rebalances.running
        _ <- ZIO.fail(RebalanceRefusal.Running).when(running.exists(_.fromCell == from))
        _ <- agree(source, target.fold(takers)(Vector(_)))
        // more than the cell has would empty it, and then move out every user who registers later: the rebalance ends when it has started `count`
        // only "more than count" is asked, so the read stops one user past it; below that the number is exact, and it is what the refusal names
        held <- users.countInCellUpTo(from, withUnplaced = configuredCell.contains(from), cap = count.toLong + 1)
        _ <- ZIO.fail(RebalanceRefusal.CountAboveUsers(held)).when(count > held)
        now <- Clock.instant
        id <- secureRandom.nextUUIDv7
        created <- rebalances.create(
          CellRebalance(
            id = id,
            fromCell = from,
            toCell = to,
            requested = count,
            started = 0,
            state = RebalanceState.Running,
            createdAt = now,
            updatedAt = now,
          ),
        )
        // two instances recorded one at once: the store's guard refused the second
        _ <- ZIO.fail(RebalanceRefusal.Running).unless(created)
      yield id

    /** The source agrees with the target, or with at least one of the open cells (the others are left out by the drain loop). */
    private def agree(source: CellRecord, targets: Vector[CellRecord]): IO[RebalanceRefusal, Unit] =
      ZIO.foreach(targets)(target => fingerprints.check(Vector(source.id, target.id)).either).flatMap: results =>
        if results.exists(_.isRight) then ZIO.unit
        else
          results.collectFirst { case Left(refusal) => refusal } match
            case Some(FingerprintRefusal.Differ(_)) =>
              val names = results.collect { case Left(FingerprintRefusal.Differ(settings)) => settings }.flatten.distinct.sorted
              ZIO.fail(RebalanceRefusal.SettingsDiffer(names.toList))
            case Some(FingerprintRefusal.Unavailable(cell)) => ZIO.fail(RebalanceRefusal.CellUnavailable(cell))
            case None => ZIO.unit

    override def list(limit: Int): Task[Vector[CellRebalanceStatus]] = rebalances.list(limit)

    override def stop(id: UUID): IO[RebalanceRefusal | Throwable, CellId] =
      for
        known <- rebalances.running.map(_.find(_.id == id))
        rebalance <- ZIO.fromOption(known).orElseFail(RebalanceRefusal.NotRunning)
        now <- Clock.instant
        stopped <- rebalances.stop(id, now)
        _ <- ZIO.fail(RebalanceRefusal.NotRunning).unless(stopped)
      yield rebalance.fromCell
