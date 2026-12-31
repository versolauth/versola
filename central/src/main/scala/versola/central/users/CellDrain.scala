package versola.central.users

import versola.central.configuration.topology.{CellId, CellPlacement, CellRecord, CellState, RegionRecord, TopologyRepository}
import versola.util.SecureRandom
import zio.{Clock, Fiber, Random, Ref, Scope, Task, UIO, URIO, ZIO, ZLayer}

import java.time.Instant
import java.util.UUID

/** Empties the cells in state `draining` and moves part of a cell (versolauth/versola#1051): background work that takes the users
  * the directory places in a draining cell and starts a move of each, with reason `drain`, to an open cell of the same partition, and
  * does the same for the users a running rebalance asked for, with reason `rebalance`, from a cell that keeps serving. At most
  * [[UserMoveSettings.parallel]] such moves leave a cell at a time, across the instances of central
  * ([[UserMoveRepository.startDrain]], [[UserMoveRepository.startRebalanceMove]]); the moves themselves are done by
  * [[UserMoveProcessor]]. A move that failed is tried again after [[UserMoveSettings.retryAfter]].
  *
  * A target is used only when it agrees with the cell on the settings a user's rows depend on ([[CellFingerprints]]); one that
  * differs, or does not answer, is left out, and a drain with nothing left is reported by the topology answer ([[CellDrain.blocked]]).
  *
  * Where there is no open cell of the partition to take a user nothing is started, and the topology answer says so.
  */
trait CellDrain:
  def start(): URIO[Scope, Unit]
  def stop(): UIO[Unit]

object CellDrain:
  /** Said of a draining cell that no open cell of its partition could take its users. */
  val NoOpenCell = "no_open_cell"

  /** Said of a draining cell whose open cells of the partition all differ from it in settings the users' rows depend on. */
  val SettingsDiffer = "settings_differ"

  /** Said of a draining cell whose open cells of the partition did not answer what they are configured with (and so are not used). */
  val CellUnavailable = "cell_unavailable"

  val live: ZLayer[
    UserMoveSettings & TopologyRepository & UserMoveRepository & CellRebalanceRepository & CellFingerprints & SecureRandom & MoveSignals & Scope,
    Nothing,
    CellDrain,
  ] =
    ZLayer:
      ZIO.acquireRelease(
        acquire =
          for
            settings <- ZIO.service[UserMoveSettings]
            topology <- ZIO.service[TopologyRepository]
            moves <- ZIO.service[UserMoveRepository]
            rebalances <- ZIO.service[CellRebalanceRepository]
            fingerprints <- ZIO.service[CellFingerprints]
            secureRandom <- ZIO.service[SecureRandom]
            signals <- ZIO.service[MoveSignals]
            fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
            lastStarted <- Ref.make(Map.empty[CellId, UserId])
            drain: CellDrain = Live(settings, topology, moves, rebalances, fingerprints, secureRandom, signals, fiberRef, lastStarted)
          yield drain,
      )(_.stop()).tap(_.start())

  /** The cells that may take a user of `cell`: those of its partition, but itself. [[CellPlacement.pick]] then keeps the open
    * ones that take users. A cell whose region is unknown is in no partition, and so has none. */
  def candidates(cell: CellRecord, cells: Vector[CellRecord], regions: Vector[RegionRecord]): Vector[CellRecord] =
    val partitionOf = regions.map(region => region.id -> region.partitionId).toMap
    partitionOf.get(cell.regionId) match
      case None => Vector.empty
      case Some(partition) => cells.filter(other => other.id != cell.id && partitionOf.get(other.regionId).contains(partition))

  /** The cells of `candidates` that take new users: open, and with a weight. */
  def takers(candidates: Vector[CellRecord]): Vector[CellRecord] =
    candidates.filter(cell => cell.state == CellState.Open && cell.weight > 0)

  /** Why a draining cell cannot be emptied now: [[NoOpenCell]]; `None` for a cell that is not draining or can. */
  def blocked(cell: CellRecord, cells: Vector[CellRecord], regions: Vector[RegionRecord]): Option[String] =
    Option.when(cell.state == CellState.Draining && CellPlacement.pick(candidates(cell, cells, regions), 0.0).isEmpty)(NoOpenCell)

  /** Why a draining cell that has open cells to move to still cannot be emptied: none of them agrees with it in settings
    * ([[SettingsDiffer]], with the names in which they differ), or none answered ([[CellUnavailable]]). `None` when one can take its
    * users, or the cell is not draining, or there is no open cell at all (that is [[blocked]]'s). */
  def blockedBySettings(cell: CellRecord, targets: Vector[CellRecord], fingerprints: CellFingerprints): UIO[Option[(String, List[String])]] =
    if cell.state != CellState.Draining || targets.isEmpty then ZIO.none
    else
      ZIO.foreach(targets)(target => fingerprints.check(Vector(cell.id, target.id)).either).map: results =>
        if results.exists(_.isRight) then None
        else
          val names = results.collect { case Left(FingerprintRefusal.Differ(settings)) => settings }.flatten.distinct.sorted
          if names.nonEmpty then Some((SettingsDiffer, names.toList)) else Some((CellUnavailable, Nil))

  /** A point in the ids of a cell's users, uniformly random in time: UUIDv7 ids begin with the millisecond they were made at, so a
    * random instant between the first and the last user's gives an id that the users from there on are all at or after. @param roll
    * a number in `[0, 1)` */
  private[users] def pointBetween(smallest: UserId, largest: UserId, roll: Double): UserId =
    def millis(id: UserId): Long = id.getMostSignificantBits >>> 16
    val from = math.min(millis(smallest), millis(largest))
    val to = math.max(millis(smallest), millis(largest))
    val at = from + ((to - from + 1) * math.min(math.max(roll, 0.0), 0.999999999)).toLong
    UserId(UUID(at << 16, 0L))

  private[users] class Live(
      settings: UserMoveSettings,
      topology: TopologyRepository,
      moves: UserMoveRepository,
      rebalances: CellRebalanceRepository,
      fingerprints: CellFingerprints,
      secureRandom: SecureRandom,
      signals: MoveSignals,
      fiberRef: Ref[Option[Fiber.Runtime[Nothing, Unit]]],
      lastStarted: Ref[Map[CellId, UserId]],
  ) extends CellDrain:

    /** The user a drain of `cell` started last on this instance: the next start looks from there on, so that users in front of it that cannot be taken yet
      * (failed, and the retry time not reached) are not read again and again; after a restart the walk begins at the first user. */
    private def startDrainMove(cell: CellId, target: CellId, moveId: UUID, now: Instant): Task[Option[UserId]] =
      for
        point <- lastStarted.get.map(_.getOrElse(cell, UserId(UUID(0L, 0L))))
        taken <- moves.startDrain(cell, target, moveId, settings.parallel, now, now.minus(settings.retryAfter), point)
        _ <- ZIO.foreachDiscard(taken)(user => lastStarted.update(_.updated(cell, user)))
      yield taken

    /** A pass, and then a wait that ends at once when the processor ends a move on this instance ([[MoveSignals.slotFreed]]: the slot is filled by the next
      * candidate without waiting for the poll) and otherwise after [[UserMoveSettings.pollInterval]], which finds the slots other instances' processors
      * freed and the cells and rebalances that began meanwhile. How many moves leave a cell at a time is the store's to say, so a pass that is signalled
      * more often than a slot is free starts nothing and costs the reads of the topology. */
    override def start(): URIO[Scope, Unit] =
      (processOnce *> signals.awaitSlotFreed(settings.pollInterval)).forever.forkScoped.flatMap(fiber => fiberRef.set(Some(fiber)))

    override def stop(): UIO[Unit] =
      fiberRef.get.flatMap(fiber => ZIO.foreachDiscard(fiber)(_.interrupt))

    /** One pass over the draining cells and the running rebalances. @return how many moves were started */
    private[users] def processOnce: UIO[Int] =
      (for
        cells <- topology.getCells
        regions <- topology.getRegions
        drained <- ZIO.foreach(cells.filter(_.state == CellState.Draining)): cell =>
          val targets = candidates(cell, cells, regions)
          agreeing(cell, takers(targets)).flatMap: allowed =>
            startUpTo(from = cell, pick = roll => CellPlacement.pick(allowed, roll)): (target, moveId, now) =>
              startDrainMove(cell.id, target, moveId, now)
        running <- rebalances.running
        rebalanced <- ZIO.foreach(running)(rebalance(_, cells, regions))
        started = drained.sum + rebalanced.sum
        // the processor takes what was started now, not at its next poll
        _ <- ZIO.when(started > 0)(signals.workDue)
      yield started).catchAllCause(cause => ZIO.logErrorCause("cell drain failed", cause).as(0))

    /** The cells of `targets` that agree with `cell` in what the users' rows depend on; one that differs or does not answer is left out
      * (fail closed), and so is not used for a user. */
    private def agreeing(cell: CellRecord, targets: Vector[CellRecord]): UIO[Vector[CellRecord]] =
      ZIO.filter(targets)(target => fingerprints.check(Vector(cell.id, target.id)).isSuccess)

    /** Starts moves out of `from` until the pacing or the users run out, each to a target `pick` chooses by a random roll. */
    private def startUpTo(from: CellRecord, pick: Double => Option[CellId])(
        start: (CellId, UUID, Instant) => Task[Option[UserId]],
    ): Task[Int] =
      def next(started: Int): Task[Int] =
        if started >= settings.parallel then ZIO.succeed(started)
        else
          Random.nextDouble.flatMap: roll =>
            pick(roll) match
              case None => ZIO.succeed(started)
              case Some(target) =>
                (for
                  now <- Clock.instant
                  moveId <- secureRandom.nextUUIDv7
                  taken <- start(target, moveId, now)
                yield taken).flatMap:
                  case Some(_) => next(started + 1)
                  case None => ZIO.succeed(started)
      next(0)

    /** A search of the cell found nobody left to take ([[RebalanceStart.Exhausted]]): done, if none of its moves is still unfinished. */
    private def finishIfExhausted(rebalance: CellRebalance): Task[Boolean] =
      Clock.instant.flatMap(rebalances.finishIfExhausted(rebalance.id, _))

    /** One running rebalance: a cell that is gone or is being drained ends it (`stopped`: the drain takes everybody), and so does a cell it was
      * told to move users to that is not registered or not open any more (it would wait for it for ever, and a rebalance that is running
      * stops a new one of the cell); otherwise moves are started to the cell it names, or to the open cells of the partition by weight. It is `done` once
      * it has started what it was asked for, or the cell has no user left that it may take, and none of its moves is unfinished. */
    private def rebalance(rebalance: CellRebalance, cells: Vector[CellRecord], regions: Vector[RegionRecord]): Task[Int] =
      val targetOpen = rebalance.toCell.forall(to => cells.exists(cell => cell.id == to && cell.state == CellState.Open))
      cells.find(_.id == rebalance.fromCell) match
        case Some(from) if from.state != CellState.Draining && targetOpen =>
          val targets = rebalance.toCell match
            case Some(to) => cells.filter(cell => cell.id == to && cell.state == CellState.Open)
            case None => takers(candidates(from, cells, regions))
          agreeing(from, targets).flatMap: allowed =>
            // the ends of the cell's ids are read once for the pass, not for each move it starts: the point of each is drawn between them
            moves.userIdRange(from.id).flatMap:
              // nobody in the cell: nothing to start, and nobody left to take
              case None => finishIfExhausted(rebalance).as(0)
              case Some((smallest, largest)) =>
                for
                  exhausted <- Ref.make(false)
                  started <- startUpTo(
                    from = from,
                    pick = roll => if rebalance.toCell.isDefined then allowed.headOption.map(_.id) else CellPlacement.pick(allowed, roll),
                  ): (target, moveId, now) =>
                    Random.nextDouble.flatMap: roll =>
                      moves.startRebalanceMove(
                        rebalanceId = rebalance.id,
                        from = from.id,
                        to = target,
                        moveId = moveId,
                        cap = settings.parallel,
                        now = now,
                        retryBefore = now.minus(settings.retryAfter),
                        point = pointBetween(smallest, largest, roll),
                      ).flatMap:
                        case RebalanceStart.Started(user) => ZIO.some(user)
                        case RebalanceStart.Exhausted => exhausted.set(true).as(None)
                        case RebalanceStart.NotStarted => ZIO.none
                  now <- Clock.instant
                  _ <- rebalances.finishIfComplete(rebalance.id, now)
                  // the search read the whole cell and found nobody: done, unless a move of the rebalance is still unfinished
                  _ <- exhausted.get.flatMap(ZIO.when(_)(rebalances.finishIfExhausted(rebalance.id, now)))
                yield started
        case _ => Clock.instant.flatMap(rebalances.stop(rebalance.id, _)).as(0)
