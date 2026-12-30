package versola.central.users

import versola.central.configuration.topology.CellId
import zio.json.{JsonCodec, JsonDecoder, JsonEncoder}
import zio.schema.*

import java.time.Instant
import java.util.UUID

/** Where a move of a user between cells is (versolauth/versola#1051). A move is `leaving` while the source cell is told and the
  * user's rows are read, `exported` once they are, `arrived` once the target cell holds them, `flipped` once the directory names
  * the target (from here the move is never rolled back), `kept` once the target has said it keeps the arrival (from here the target is the
  * user's cell for good and its writes are served again, whatever the source does) and `done` once the source cell has dropped them. `abandoning` is a move
  * given up before the flip whose clean-up (the target forgets the arrival, the source serves the user again) is not finished:
  * entered by one guarded update, so that of two instances one abandons and the other finds it gone; `failed` is the abandoned
  * move once the clean-up is done.
  */
enum MovePhase(val code: String):
  case Leaving extends MovePhase("leaving")
  case Exported extends MovePhase("exported")
  case Arrived extends MovePhase("arrived")
  case Flipped extends MovePhase("flipped")
  case Kept extends MovePhase("kept")
  case Done extends MovePhase("done")
  case Failed extends MovePhase("failed")
  case Abandoning extends MovePhase("abandoning")

  /** Neither finished nor abandoned for good: the user's writes are refused and the processor has work. `abandoning` counts: the
    * source may still be holding the user back. */
  def unfinished: Boolean = this != Done && this != Failed

  /** The user's writes are refused and the events of its outbox wait: an unfinished move that has not been `kept`. A kept arrival is the target's for good,
    * and what is left of the move is the source dropping its copy, which a source that is down delays and which changes nothing the user can see.
    * The same holds for a move that is `abandoning` once its source has confirmed that it serves the user again, which the phase alone does not
    * say ([[UserMoveRepository.sourceReleased]]). */
  def holdsWrites: Boolean = unfinished && this != Kept

object MovePhase:
  /** The phases the processor works on, in the order a move goes through them. */
  val unfinished: Vector[MovePhase] = values.toVector.filter(_.unfinished)

  def from(code: String): Either[String, MovePhase] =
    values.find(_.code == code).toRight(s"unknown move phase '$code', expected one of ${values.map(_.code).mkString(", ")}")

  given Schema[MovePhase] = Schema.primitive[String].transformOrFail(from, phase => Right(phase.code))
  given JsonDecoder[MovePhase] = JsonDecoder.string.mapOrFail(from)
  given JsonEncoder[MovePhase] = JsonEncoder.string.contramap(_.code)

/** Who started a move: an administrator, the drain of the cell the user was in, or the rebalance of part of it. */
enum MoveReason(val code: String):
  case Admin extends MoveReason("admin")
  case Drain extends MoveReason("drain")
  case Rebalance extends MoveReason("rebalance")

object MoveReason:
  def from(code: String): Either[String, MoveReason] =
    values.find(_.code == code).toRight(s"unknown move reason '$code', expected one of ${values.map(_.code).mkString(", ")}")

  given Schema[MoveReason] = Schema.primitive[String].transformOrFail(from, reason => Right(reason.code))
  given JsonDecoder[MoveReason] = JsonDecoder.string.mapOrFail(from)
  given JsonEncoder[MoveReason] = JsonEncoder.string.contramap(_.code)

/** One row of `user_moves`.
  *
  * @param notBefore the processor leaves the move alone until then: the settle time, a backoff, or the lease of the instance
  *   working on it
  * @param departedAt when the source cell acknowledged that the user is leaving
  * @param moveId names this move at both cells: new at every start, it binds the arrival at the target to the departure at the source
  *   (an envelope of another move, or a replayed one, is refused)
  * @param digest the digest of the rows the target was last given, as the source computed it at the export; none before the first
  *   delivery. The source is asked again before the flip and a change is delivered again
  * @param liveAt the instant the source judged the rows live at, fixed by the first export and stored with the digest; given to every later
  *   export and to the completion, so that a row expiring meanwhile is no change. None before the first delivery
  * @param failures the moves of the user given up in a row, this one included once it is `failed`, not counting the ones given up because a cell was
  *   out of reach ([[MoveError.uncounted]]). The next move of the user goes on from it; a move that finishes and one an administrator starts begin at 0.
  *   At [[UserMove.BlockedAfter]] a drain or a rebalance takes the user no more
  */
case class UserMove(
    userId: UserId,
    fromCell: CellId,
    toCell: CellId,
    phase: MovePhase,
    startedAt: Instant,
    updatedAt: Instant,
    attempts: Int,
    error: Option[String],
    reason: MoveReason,
    notBefore: Instant,
    departedAt: Option[Instant],
    moveId: UUID,
    digest: Option[String],
    liveAt: Option[Instant],
    failures: Int,
)

object UserMove:
  /** The moves of a user given up in a row after which a drain or a rebalance stops taking the user: whatever keeps failing is not going to pass by
    * itself, and trying every `retry-after` for ever makes the user unavailable for a while each time. The user is then one of the cell's
    * [[MoveBlockers]], and a move an administrator starts (`POST /users/moves`) gives the user back to the drain. */
  val BlockedAfter = 3

/** The closed set of codes a move records as its `error`: what the processor says went wrong, never what a cell answered. */
object MoveError:
  val DepartFailed = "depart_failed"

  /** The source cell answered `503 depart_busy` to the departure: a write of the user's rows did not finish within the lock timeout. A wait, not a
    * failure: it does not count as an attempt of the move. */
  val DepartBusy = "depart_busy"

  /** The source cell answered `404` to the departure: it does not hold the user. */
  val SourceLacksUser = "source_lacks_user"
  val ExportFailed = "export_failed"
  val ArriveFailed = "arrive_failed"

  /** The target cell answered `409`: the user or one of its identifiers is already there. */
  val TargetHasUser = "target_has_user"

  /** The directory no longer names the source cell for the user: somebody deleted the user, or moved it. */
  val UserGone = "user_gone"
  val FlipFailed = "flip_failed"
  val CompleteFailed = "complete_failed"

  /** A cell of the move is not registered, or its address is not one. */
  val CellUnavailable = "cell_unavailable"

  /** The source cell answered `409 departure_exists`: another move of the user is leaving it. */
  val DepartureExists = "departure_exists"

  /** The target cell refused the envelope (`400`): the cell says it is not what the move named. */
  val ArriveRejected = "arrive_rejected"

  /** The target cell answered `413 too_large` to the arrival: its own word that the user's data is larger than a cell accepts, which is a document of
    * 1 MiB in a request of 3 MiB (limits of `auth`, not settings). Only that code of the cell: a `413` with none is [[ArriveBlocked]]. Repeating does
    * not change it. */
  val ArriveTooLarge = "arrive_too_large"

  /** The arrival was refused with a `413` that is not the cell's own (it carries no `too_large`): something between central and the cell, a proxy
    * with a body-size limit, refused the size of the request. Says nothing of the user's data; repeating does not change it. */
  val ArriveBlocked = "arrive_blocked"

  /** The source cell answered `413 too_large` to the export: the user's own rows, the passkeys, the roles and the core data, which the export does not
    * trim, are larger than a document may be (the export leaves out what it can, the oldest tokens and the sessions closest to expiry, first). Found before
    * anything was sent to the target; repeating does not change it. */
  val ExportTooLarge = "export_too_large"

  /** A cell answered `503 envelope_busy`: it is sealing or opening other users' envelopes and has no room for this one. A wait, not a failure: it does
    * not count as an attempt of the move (the move stays at its phase, with this code, and is asked again in a moment). */
  val EnvelopeBusy = "envelope_busy"

  /** A call to a cell was not answered within the time it is given (`user-moves.call-timeout`, `user-moves.transfer-timeout`): retried like any
    * other failure of a step, and counted. */
  val CellTimeout = "cell_timeout"

  /** The target cell found the document does not fit its configuration (a role, client or scope it does not know): often a
    * configuration that has not reached it yet, so retried like any step (and not [[permanent]]). */
  val InvalidDocument = "invalid_document"

  /** The user's rows kept changing at the source while they were handed over: the last delivery was not the last change. */
  val SourceChanged = "source_changed"

  /** After the flip: the target did not confirm that it keeps the arrival. */
  val KeepFailed = "keep_failed"

  /** The source cell does not have the user, and central released the claim the directory held for it (a registration that crashed
    * between the claim and the creation of the user): the user and its identifiers are free again. */
  val ClaimReleased = "claim_released"

  /** A cell could not be connected to, or answered that its database cannot be reached (`503 database_unavailable`): the cell is out of reach, which says
    * nothing of the user. */
  val CellUnreachable = "cell_unreachable"

  /** The target cell answered `503 arrival_timeout` to the arrival: it did not finish writing the user's rows in the time it gives a write. Its database
    * is slow or held, or the user's data takes that long. */
  val ArriveSlow = "arrive_slow"

  /** The codes of a move given up that are not counted among the user's failures in a row ([[UserMove.failures]]): a cell was out of reach or did not
    * answer, or the user is not there to move. None of them says the user cannot be moved. */
  val uncounted: Set[String] = Set(CellTimeout, CellUnavailable, CellUnreachable, UserGone, SourceLacksUser, ClaimReleased)

  /** The codes a move is abandoned at once for, at the first failure: the cell's answer is about the user's data, the two cells or the path between
    * them, and none of it changes by repeating the call. A user whose last move failed with one of these is what a drain or a rebalance cannot get past
    * ([[blocking]]). */
  val permanent: Set[String] = Set(ExportTooLarge, ArriveTooLarge, ArriveBlocked, TargetHasUser, ArriveRejected)

  /** The codes of a failed move that make its user one the drain of the cell cannot move without somebody acting: the [[permanent]] ones, and the ones a
    * move ends in when its attempts ran out on a refusal that is about the data, not the moment (the document the target does not accept). */
  val blocking: Set[String] = permanent + InvalidDocument

  val all: Set[String] =
    Set(
      ClaimReleased,
      DepartFailed,
      DepartBusy,
      SourceLacksUser,
      ExportFailed,
      ArriveFailed,
      ArriveTooLarge,
      ArriveBlocked,
      ExportTooLarge,
      EnvelopeBusy,
      CellTimeout,
      TargetHasUser,
      UserGone,
      FlipFailed,
      CompleteFailed,
      CellUnavailable,
      DepartureExists,
      ArriveRejected,
      InvalidDocument,
      SourceChanged,
      KeepFailed,
      CellUnreachable,
      ArriveSlow,
    )

/** A move as the admin API shows it. */
case class UserMoveResponse(
    userId: UserId,
    moveId: UUID,
    from: CellId,
    to: CellId,
    phase: MovePhase,
    reason: MoveReason,
    startedAt: Instant,
    updatedAt: Instant,
    attempts: Int,
    error: Option[String],
    failures: Int,
) derives JsonCodec, Schema

object UserMoveResponse:
  def of(move: UserMove): UserMoveResponse =
    UserMoveResponse(
      userId = move.userId,
      moveId = move.moveId,
      from = move.fromCell,
      to = move.toCell,
      phase = move.phase,
      reason = move.reason,
      startedAt = move.startedAt,
      updatedAt = move.updatedAt,
      attempts = move.attempts,
      error = move.error,
      failures = move.failures,
    )

case class UserMovesResponse(moves: Vector[UserMoveResponse]) derives JsonCodec

/** A user a drain or a rebalance of a cell cannot move: the last move out of the cell failed for a reason that trying again does not change, or was the
  * [[UserMove.BlockedAfter]]th given up in a row. */
case class MoveBlocker(userId: UserId, error: String) derives JsonCodec, Schema

/** The users of a cell that cannot be moved out: how many, and the first of them. */
case class MoveBlockers(users: Long, first: Vector[MoveBlocker]) derives JsonCodec, Schema

object MoveBlockers:
  val none: MoveBlockers = MoveBlockers(users = 0L, first = Vector.empty)

  /** How many of them the topology answer names. */
  val Shown = 5

case class StartUserMoveRequest(userId: UserId, cell: CellId) derives JsonCodec

/** What an operator does with a move parked at `flipped` (`POST /users/moves/resolve`): `redeliver` reads the rows from the source cell again, hands them
  * to the target and finishes the move; `retry` lets the processor try the keep now. */
enum ResolveAction(val code: String):
  case Redeliver extends ResolveAction("redeliver")
  case Retry extends ResolveAction("retry")

object ResolveAction:
  def from(code: String): Either[String, ResolveAction] =
    values.find(_.code == code).toRight(s"unknown action '$code', expected one of ${values.map(_.code).mkString(", ")}")

  given JsonDecoder[ResolveAction] = JsonDecoder.string.mapOrFail(from)
  given JsonEncoder[ResolveAction] = JsonEncoder.string.contramap(_.code)

case class ResolveUserMoveRequest(userId: UserId, moveId: UUID, action: ResolveAction) derives JsonCodec
