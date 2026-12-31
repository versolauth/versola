package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.topology.{CellId, CellState, TopologyRepository}
import versola.util.SecureRandom
import zio.{Clock, IO, Task, ZIO, ZLayer}

import java.util.UUID

/** Why a move was not started: a closed set of codes, the error codes of the answer. */
enum MoveRefusal(val code: String, val message: String):
  case NoSuchUser extends MoveRefusal("user_not_found", "there is no such user")
  case NoCell extends MoveRefusal("user_without_cell", "the user is in no cell")
  case SourceNotRegistered extends MoveRefusal("source_cell_not_registered", "the cell the user is in is not registered")
  case TargetNotRegistered extends MoveRefusal("target_cell_not_registered", "the target cell is not registered")
  case SameCell extends MoveRefusal("same_cell", "the target cell is the cell the user is in")
  case OtherPartition extends MoveRefusal("other_partition", "the target cell is in another partition")
  case TargetDraining extends MoveRefusal("target_cell_draining", "the target cell is being drained")
  case TargetRetiring extends MoveRefusal("target_cell_retiring", "the target cell is being retired")
  case InProgress extends MoveRefusal("move_in_progress", "a move of the user is in progress")

  /** The two cells are not configured alike in the named settings (`cell_settings_differ`): the user would arrive in a cell that cannot
    * use what it was given. */
  case SettingsDiffer(settings: List[String])
    extends MoveRefusal("cell_settings_differ", s"the cells differ in: ${settings.mkString(", ")}")

  /** A cell of the move did not say what it is configured with, so the move is not started. */
  case CellUnavailable(cell: CellId) extends MoveRefusal("cell_unavailable", s"cell '$cell' did not answer")

  /** The user has no move, so there is nothing to resolve (`POST /users/moves/resolve`). */
  case NoMove extends MoveRefusal("move_not_found", "the user has no move")

  /** The user's move is not the one named: it was finished and replaced, or the id is another. */
  case MoveChanged extends MoveRefusal("move_changed", "the user's move is not the one that was named")

  /** The move is not parked at `flipped` (the target says it has no arrival to keep, and the move waits to be looked at). */
  case NotParked extends MoveRefusal("move_not_parked", "the move is not parked at flipped")

  /** The target discarded the arrival of this move for good: it refuses the arrival of this move id again, so delivering the rows again cannot help. */
  case ArrivalDiscarded extends MoveRefusal("arrival_discarded", "the target discarded the arrival of this move and refuses it again")

  /** The rows were read from the source and handed to the target again and something failed on the way: `reason` is the closed code of the step
    * ([[MoveError]]). */
  case RedeliveryFailed(reason: String) extends MoveRefusal("redelivery_failed", s"delivering the rows again failed: $reason")

object MoveRefusal:
  /** What a refusal of the cells' settings is, for a caller that only has [[FingerprintRefusal]]. */
  def of(refusal: FingerprintRefusal): MoveRefusal = refusal match
    case FingerprintRefusal.Differ(settings) => MoveRefusal.SettingsDiffer(settings)
    case FingerprintRefusal.Unavailable(cell) => MoveRefusal.CellUnavailable(cell)

/** Moving a user from the cell that holds it to another cell of the same partition, started by an administrator
  * (versolauth/versola#1051). The move itself is done by [[UserMoveProcessor]]; this only decides whether it may begin.
  */
trait UserMoveService:
  /** Records the move, which the processor takes up. */
  def start(userId: UserId, to: CellId): IO[MoveRefusal | Throwable, Unit]

  /** The moves, newest first, of `cell` (from it or to it) and of `phase`. */
  def list(cell: Option[CellId], phase: Option[MovePhase], limit: Int): Task[Vector[UserMove]]

  /** Gets a move out of the park (`POST /users/moves/resolve`): the move `moveId` of `userId` is `flipped` and the target answered that it has no arrival
    * to keep, `maxAttempts` times. [[ResolveAction.Retry]] lets the processor try now (it parks the move again if the answer is the same);
    * [[ResolveAction.Redeliver]] reads the rows from the source, which still holds the user as `leaving`, hands them to the target and finishes the move
    * ([[UserMoveProcessor.redeliver]]). Refused with [[MoveRefusal.NoMove]], [[MoveRefusal.MoveChanged]] and [[MoveRefusal.NotParked]] when the move is
    * not the parked one the request names. */
  def resolve(userId: UserId, moveId: UUID, action: ResolveAction): IO[MoveRefusal | Throwable, Unit]

object UserMoveService:
  val live: ZLayer[
    UserRepository & UserMoveRepository & TopologyRepository & SecureRandom & CellFingerprints & CellRetirementRepository & CentralConfig &
      UserMoveProcessor,
    Nothing,
    UserMoveService,
  ] =
    ZLayer.fromFunction(
      (
          users: UserRepository,
          moves: UserMoveRepository,
          topology: TopologyRepository,
          random: SecureRandom,
          fingerprints: CellFingerprints,
          retirements: CellRetirementRepository,
          config: CentralConfig,
          processor: UserMoveProcessor,
      ) =>
        Impl(
          users = users,
          moves = moves,
          topology = topology,
          secureRandom = random,
          fingerprints = fingerprints,
          retirements = retirements,
          configuredCell = config.auth.cellId,
          settings = config.userMoves,
          processor = processor,
        ),
    )

  class Impl(
      users: UserRepository,
      moves: UserMoveRepository,
      topology: TopologyRepository,
      secureRandom: SecureRandom,
      fingerprints: CellFingerprints,
      retirements: CellRetirementRepository,
      configuredCell: Option[CellId],
      settings: UserMoveSettings,
      processor: UserMoveProcessor,
  ) extends UserMoveService:
    override def start(userId: UserId, to: CellId): IO[MoveRefusal | Throwable, Unit] =
      for
        user <- users.find(userId).someOrFail(MoveRefusal.NoSuchUser)
        cells <- topology.getCells
        // a user of no cell is a user of the configured `auth`'s cell once it is registered ([[UserPlacement]]); with none, there is no source to name
        from <-
          ZIO.fromOption(UserPlacement.cellOf(stored = user.cellId, configured = configuredCell, registered = cells)).orElseFail(MoveRefusal.NoCell)
        regions <- topology.getRegions
        target <- ZIO.fromOption(cells.find(_.id == to)).orElseFail(MoveRefusal.TargetNotRegistered)
        _ <- ZIO.fail(MoveRefusal.SameCell).when(from == to)
        source <- ZIO.fromOption(cells.find(_.id == from)).orElseFail(MoveRefusal.SourceNotRegistered)
        partitionOf = regions.map(region => region.id -> region.partitionId).toMap
        // a cell whose region is not known has no partition, and no cell is in the same partition as that
        _ <- ZIO.fail(MoveRefusal.OtherPartition)
          .unless(partitionOf.get(source.regionId).exists(partitionOf.get(target.regionId).contains))
        _ <- ZIO.fail(MoveRefusal.TargetDraining).when(target.state == CellState.Draining)
        // its answers are being copied to an heir and it is then deleted: no user is moved into it
        retiring <- retirements.all
        _ <- ZIO.fail(MoveRefusal.TargetRetiring).when(retiring.exists(_.cellId == to))
        // last, so that the cheaper refusals are not answered by a call to two cells; a cell that does not answer is a refusal too.
        // Anew: one move asked for by hand is not worth believing what a cell said a minute ago, before it was restarted
        _ <- fingerprints.checkAnew(Vector(from, to)).mapError(MoveRefusal.of)
        // the row names the cell the move leaves, so that the flip, the drain and the counts find the user there; not before the refusals above
        _ <- ZIO.when(user.cellId.isEmpty)(users.place(userId, from))
        now <- Clock.instant
        // new at every start: it binds what the target is given to this move and to no earlier one
        moveId <- secureRandom.nextUUIDv7
        started <- moves.start(
          UserMove(
            userId = userId,
            fromCell = from,
            toCell = to,
            phase = MovePhase.Leaving,
            startedAt = now,
            updatedAt = now,
            attempts = 0,
            error = None,
            reason = MoveReason.Admin,
            notBefore = now,
            departedAt = None,
            moveId = moveId,
            digest = None,
            liveAt = None,
            failures = 0,
          ),
        )
        // decided again inside the transaction that records the move, under the lock of the target's row
        _ <- started match
          case MoveStart.Started => ZIO.unit
          case MoveStart.InProgress => ZIO.fail(MoveRefusal.InProgress)
          case MoveStart.TargetGone => ZIO.fail(MoveRefusal.TargetNotRegistered)
          case MoveStart.TargetRetiring => ZIO.fail(MoveRefusal.TargetRetiring)
      yield ()

    override def list(cell: Option[CellId], phase: Option[MovePhase], limit: Int): Task[Vector[UserMove]] =
      moves.list(cell, phase, limit)

    override def resolve(userId: UserId, moveId: UUID, action: ResolveAction): IO[MoveRefusal | Throwable, Unit] =
      for
        move <- moves.find(userId).someOrFail(MoveRefusal.NoMove)
        _ <- ZIO.fail(MoveRefusal.MoveChanged).when(move.moveId != moveId)
        _ <- ZIO.fail(MoveRefusal.NotParked).unless(settings.parked(move))
        _ <- action match
          case ResolveAction.Redeliver => processor.redeliver(move)
          case ResolveAction.Retry =>
            Clock.instant.flatMap(now => moves.unpark(userId = userId, moveId = moveId, now = now)).flatMap: changed =>
              // finished or replaced between the read and the write
              ZIO.fail(MoveRefusal.MoveChanged).unless(changed)
      yield ()
