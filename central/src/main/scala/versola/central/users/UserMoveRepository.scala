package versola.central.users

import versola.central.configuration.topology.CellId
import zio.{Duration, Task}

import java.time.Instant
import java.util.UUID

/** What central keeps of the moves of users between cells (versolauth/versola#1051). A repository stores what it is given and
  * guards each change by the phase the caller saw: whether a move is allowed, what to do next and what a failure means are the
  * processor's to decide. Every time is the caller's (`Clock`), so that a test moves it.
  */
trait UserMoveRepository:
  def find(userId: UserId): Task[Option[UserMove]]

  /** Whether the user has a move that holds the user's writes: one whose phase does ([[MovePhase.holdsWrites]]: neither `done`, `failed`
    * nor `kept`), except a move that is `abandoning` whose source has confirmed that it serves the user again ([[sourceReleased]]). */
  def holdsWrites(userId: UserId): Task[Boolean]

  /** Stores `move`, in place of a finished or abandoned move of the same user. One row per user. In one transaction that first takes the
    * target's row in `cells` `FOR SHARE` (so that a retirement of the target, which locks it `FOR UPDATE`, is either seen here or waits for this
    * to commit and then sees the move) and reads the target's retirement under that lock: [[MoveStart.TargetGone]] when the target is not
    * registered, [[MoveStart.TargetRetiring]] when it has a retirement, and nothing stored; [[MoveStart.InProgress]], and nothing stored, when a
    * move of the user is unfinished. */
  def start(move: UserMove): Task[MoveStart]

  /** The moves the processor is to work on, the longest overdue first (by `notBefore`, then `startedAt`): unfinished, with `notBefore`
    * not after `now`. Each is leased for
    * `lease` (its `notBefore` is moved to `now + lease`), so that another instance skips it and takes it over if this one dies.
    * The rows are returned with the lease applied. */
  def claimDue(now: Instant, limit: Int, lease: Duration): Task[Vector[UserMove]]

  /** Every write below is guarded by the phase the caller saw and by the id of the move it is working on (`moveId`): an instance that
    * holds a move that has since been finished and replaced by a later move of the same user writes nothing onto the later one.
    *
    * The `notBefore` a write gives is the lease of the instance that goes on with the move in the same pass (`now + lease`, which
    * [[release]] ends if the pass stops there), the backoff of a failed step, or `now` for a write after which the move waits for no one.
    *
    * The source cell acknowledged the departure: the settle time runs until `notBefore`. `false` when the move is no longer at
    * `Leaving`, or is not the move `moveId`. */
  def markDeparted(userId: UserId, moveId: UUID, now: Instant, notBefore: Instant): Task[Boolean]

  /** Moves the move from `from` to `to` (not into `Flipped`, `Arrived` or `Abandoning`: those are [[flip]], [[arrived]] and
    * [[beginAbandon]]), with attempts and error cleared. `false` when the move is not at `from` any more: another instance got there
    * first, and nothing was changed. */
  def advance(userId: UserId, moveId: UUID, from: MovePhase, to: MovePhase, now: Instant, notBefore: Instant): Task[Boolean]

  /** A step of the move at `phase` failed: `attempts` are counted, `error` is its closed code, and nothing works on the move
    * before `notBefore`. `false` when the move is not at `phase` any more. */
  def retry(userId: UserId, moveId: UUID, phase: MovePhase, attempts: Int, error: String, now: Instant, notBefore: Instant): Task[Boolean]

  /** The delivery of the rows to the target succeeded: the move goes from `Exported` to `Arrived`, with the digest of what was
    * delivered, attempts and error cleared. `false` when the move is not at `Exported` any more. */
  def arrived(userId: UserId, moveId: UUID, digest: String, liveAt: Instant, now: Instant, notBefore: Instant): Task[Boolean]

  /** The rows were delivered to the target again, because the source had changed them: the digest of what the target holds now, and the lease renewed to
    * `notBefore`, so that a verification of several rounds does not outlast it. `false` when the move is not at `Arrived` any more. */
  def redelivered(userId: UserId, moveId: UUID, digest: String, now: Instant, notBefore: Instant): Task[Boolean]

  /** The move at `Flipped` that is parked ([[UserMoveSettings.parked]]) is due now: `notBefore` becomes `now`, the attempts and the error stay as they are, so
    * that a keep the target refuses again parks the move again at once. `false` when the move is not `Flipped` any more, or is not the move `moveId`. */
  def unpark(userId: UserId, moveId: UUID, now: Instant): Task[Boolean]

  /** The rows were handed to the target again after the flip, from the source that still holds the user as `leaving` (`POST /users/moves/resolve`): the move,
    * which stays `Flipped`, has the digest and the instant of what the target holds now, no failed attempt, and is due now. `false` when the move is not
    * `Flipped` any more, or is not the move `moveId`. */
  def redeliveredFlipped(userId: UserId, moveId: UUID, digest: String, liveAt: Instant, now: Instant): Task[Boolean]

  /** Gives up the move: from `from`, one of `Leaving`, `Exported` and `Arrived` and never `Flipped`, `Done` or `Abandoning`, to
    * `Abandoning` with `error`, due at `notBefore`. Guarded by the phase the caller saw, and by it alone: of two instances that
    * reach for the same move (one to abandon it, the other to flip it) exactly one update succeeds, and only the instance whose did
    * undoes what the move did. `false` when the move is not at `from` any more: nothing was changed. */
  def beginAbandon(userId: UserId, moveId: UUID, from: MovePhase, error: String, now: Instant, notBefore: Instant): Task[Boolean]

  /** The source cell confirmed that it serves the user again in the move `moveId`, which is `Abandoning`: from now on the move holds
    * neither the user's writes nor the events of its outbox, although it is not over until the target has forgotten the arrival. The
    * directory names the source and the move can never flip, so a write made meanwhile is made where the user stays. Nothing for a move
    * that is not `Abandoning`, or was marked before. */
  def sourceReleased(userId: UserId, moveId: UUID, now: Instant): Task[Unit]

  /** The clean-up of an abandoned move is done: `Abandoning` to `Failed`, the error as it was set. `false` when the move is not
    * `Abandoning`. */
  def abandoned(userId: UserId, moveId: UUID, now: Instant): Task[Boolean]

  /** Ends the lease an instance kept through a pass: `notBefore` becomes `now`, so that the move is due at once. Only when the move is still the
    * move `moveId`, unfinished, and `notBefore` is still `leasedUntil`, the value this instance wrote: a move another instance took over after
    * the lease ran out, or one that went into a backoff, is not changed. `false` when it was not changed. */
  def release(userId: UserId, moveId: UUID, leasedUntil: Instant, now: Instant): Task[Boolean]

  /** Renews the lease of the instance that is in the middle of a step: `notBefore` becomes `until`. Under the same guard as [[release]]: only the
    * move `moveId`, unfinished, whose `notBefore` is still `leasedUntil`. `false` when it was not changed: the step has written a lease of its own
    * since, or the move is another instance's, in a backoff or finished. */
  def renew(userId: UserId, moveId: UUID, leasedUntil: Instant, until: Instant): Task[Boolean]

  /** The flip, in one transaction: the directory row of the user is given to `move.toCell` only if it still names `move.fromCell`,
    * and the move goes from `Arrived` to `Flipped` with it, and the cell the user left is recorded as left at `now` (see
    * [[formerCells]]). Either all of it changes or none of it does. Of the move `moveId` only: [[FlipResult.NotArrived]] for another. */
  def flip(userId: UserId, moveId: UUID, now: Instant, notBefore: Instant): Task[FlipResult]

  /** The cells `userId` left at or after `since`, newest departure first, at most `limit` rows (one per departure: a user that left the
    * same cell twice has two). What a move leaves in the source cell is the user's audit history, which stays there. */
  def formerCells(userId: UserId, since: Instant, limit: Int): Task[Vector[FormerCell]]

  /** The users that left `cell` at or after `since`: the departures are read newest first and at most `cap` + 1 of them, so the cost is bounded
    * whatever a drain left behind. The number of distinct users among the first `cap` (a user that left twice counts once), the latest `left_at`,
    * and whether more departures than `cap` were there (the number is then "at least"). `None` when nobody left the cell. */
  def departuresOf(cell: CellId, since: Instant, cap: Int): Task[Option[CellDepartures]]

  /** The users that left `cell` at or after `since`, read newest first and at most `cap` rows: how many distinct users, and when the first and the last of
    * them left. What the rate of a drain is worked out from ([[UserMoveSettings.movedPerMinute]]). `None` when nobody left the cell since. */
  def departureWindow(cell: CellId, since: Instant, cap: Int): Task[Option[DepartureWindow]]

  /** Deletes at most `limit` records of departures made before `before`, the oldest first. @return how many were deleted */
  def pruneFormerCells(before: Instant, limit: Int): Task[Int]

  /** Releases at most `limit` users the directory places in a deleted cell whose release an operator ordered ([[versola.central.configuration.topology.TopologyRepository.orderRelease]];
    * a retired cell: its id is never registered again, and nothing can answer for its users): their directory row, their identifiers, so that the addresses can
    * be registered again, and the events waiting for the cell. Those users are what a cell deleted as `lost` leaves behind; the users of a deleted cell whose
    * release was not ordered are left as they are. It cannot be undone. Safe to call from several instances at once. @return how many were released */
  def releaseOrphans(limit: Int): Task[Int]

  /** The moves, newest first, of `cell` (moves from it and moves to it) and of `phase`, the ones that are not asked for left
    * unfiltered. */
  def list(cell: Option[CellId], phase: Option[MovePhase], limit: Int): Task[Vector[UserMove]]

  /** How many moves are at each of the phases that are not finished. */
  def countUnfinishedByPhase: Task[Map[MovePhase, Long]]

  /** How many unfinished moves leave each cell. */
  def unfinishedFromCounts: Task[Map[CellId, Long]]

  /** How many unfinished moves lead into each cell: a user of such a move is in no other move until it ends, so the drain of the cell
    * it leads into waits for it. */
  def unfinishedToCounts: Task[Map[CellId, Long]]

  /** Whether a move from or to `cell` is unfinished. */
  def involvesUnfinished(cell: CellId): Task[Boolean]

  /** Starts, if the pacing and the candidates allow, a move named `moveId` with reason `Drain` of one user of `from` to `to`: at most `cap`
    * moves with that reason that leave `from` are unfinished at a time, even when several instances call this; a move that is `abandoning`
    * whose source serves the user again ([[sourceReleased]]) is not counted, since only the target has something left to do for it. The user is one the
    * directory places in `from` that has no move, a `done` one, or one that failed at or before `retryBefore`, the first one in the order of the id
    * from `point` on, and from the start of the cell's ids when there is none from there on: the caller names the user it started last, so that a walk
    * bounded by [[UserMoveRepository.CandidateBounds]] batches does not stay among users that cannot be taken (failed ones the retry time has not
    * reached) in front of those that can. `None` when no move was started: `cap` is reached, or there is nobody left to take. */
  def startDrain(from: CellId, to: CellId, moveId: UUID, cap: Int, now: Instant, retryBefore: Instant, point: UserId): Task[Option[UserId]]

  /** The users the directory places in `cell` whose last move left them in it, failed for a reason that repeating does not change ([[MoveError.blocking]]):
    * how many there are, and the first `limit` of them (by user id) with the code. What a drain or a rebalance of the cell cannot get past. */
  def blockedIn(cell: CellId, limit: Int): Task[MoveBlockers]

  /** The smallest and the largest id of the users the directory places in `cell`; none when it places nobody there. Read from the two ends of the
    * (cell, user) index, however many newer users other cells have. */
  def userIdRange(cell: CellId): Task[Option[(UserId, UserId)]]

  /** Like [[startDrain]] for the rebalance `rebalanceId`, with reason `Rebalance`: at most `cap` moves with that reason that leave `from`
    * are unfinished at a time, and nothing is started once the rebalance has started what it was asked for or is no longer running.
    * The user is the first one the directory places in `from`, in the order of the id, from `point` on, and from the start of the
    * cell's ids when there is none from there on; one that has no move, a `done` one, or one that failed at or before `retryBefore` and not in this
    * very rebalance (a user whose last move of this rebalance failed is not taken again by it, [[CellRebalanceStatus.remaining]]; a drain, which has no
    * rebalance, and another rebalance may take it again).
    * The count of the rebalance is raised in the same transaction as the move is recorded. The target is read as for [[start]]: a target that is gone
    * or has a retirement starts nothing.
    *
    * The candidates are read from `point` on in batches of [[UserMoveRepository.CandidateBounds]] directory rows, at most [[UserMoveRepository.CandidateBounds]]
    * batches in a call, so that the cost of a call does not grow with the history of moves; when a call finds nobody that way it starts nothing, and the
    * next call, with another point, looks elsewhere ([[RebalanceStart.NotStarted]]). A call whose search walked the whole cell, wrap included, and found
    * nobody says so ([[RebalanceStart.Exhausted]]): that is what [[CellRebalanceRepository.finishIfExhausted]] is asked on.
    *
    * The target's row is locked only once a user is found, right before the move is recorded, so that a search of many batches does not hold it. */
  def startRebalanceMove(
      rebalanceId: UUID,
      from: CellId,
      to: CellId,
      moveId: UUID,
      cap: Int,
      now: Instant,
      retryBefore: Instant,
      point: UserId,
  ): Task[RebalanceStart]

  /** The directory has no user behind the claim of `userId` at `from`: a registration crashed after it claimed the address and before it
    * created the user. In one transaction, when the directory row names `from`, was written at or before `createdBefore` and the
    * user has no event waiting for `auth`: its identifiers and its row are deleted, and its move, which must be `abandoning`, is
    * `failed` with error [[MoveError.ClaimReleased]]. `false`, and nothing changed, otherwise (a young claim, a user that went
    * elsewhere, one with an event in the outbox, a move that is not `abandoning`). */
  def releaseClaim(userId: UserId, from: CellId, createdBefore: Instant, now: Instant): Task[Boolean]

/** What [[UserMoveRepository.startRebalanceMove]] did. */
enum RebalanceStart:
  /** A move of this user was started. */
  case Started(user: UserId)

  /** Nothing was started, and the cell has nobody the rebalance may take: the search read the whole cell, from the start of its ids to the end, and found
    * nobody (everybody has an unfinished move, or failed one in this rebalance, or failed one after the retry time). The cap or the count may be reached, the
    * target may be refused, or the cell's moves may still be unfinished: [[CellRebalanceRepository.finishIfExhausted]] decides whether that ends it. */
  case Exhausted

  /** Nothing was started, and that says nothing about the cell: the cap is reached, the rebalance is not running or has started what it was asked for, the
    * target is refused, or the search gave up after [[UserMoveRepository.CandidateBounds]] batches. */
  case NotStarted

/** What [[UserMoveRepository.start]] did. */
enum MoveStart:
  case Started

  /** A move of the user is unfinished. */
  case InProgress

  /** The target is not registered (any more). */
  case TargetGone

  /** The target has a retirement: its answers are being copied to an heir and it is then deleted. */
  case TargetRetiring

/** What [[UserMoveRepository.flip]] did. */
enum FlipResult:
  /** The directory names the target now and the move is `flipped`. */
  case Flipped

  /** The directory no longer names the source cell for the user (it was deleted or placed elsewhere): nothing changed. */
  case NotInSource

  /** The move is not at `Arrived` any more (another instance flipped it, or it was abandoned): nothing changed. */
  case NotArrived

/** A cell a user left, and when: the flip of the move that took them out of it. */
case class FormerCell(cell: CellId, leftAt: Instant)

/** What is left in a cell by the users that moved out of it: the number of users (at least that many when `more`), and when the last one left. */
case class CellDepartures(users: Long, lastLeftAt: Instant, more: Boolean)

/** The departures from a cell within a window, as [[UserMoveRepository.departureWindow]] reads them. */
case class DepartureWindow(users: Long, firstLeftAt: Instant, lastLeftAt: Instant)

object UserMoveRepository:
  /** How far one call of [[UserMoveRepository.startDrain]] or [[UserMoveRepository.startRebalanceMove]] looks for a user it may take: `batch` directory rows
    * of the cell at a time, at most `rounds` batches from its point and from the start of the cell's ids each, so that a cell whose users were all moved or
    * are all in flight costs a bounded read. */
  case class CandidateBounds(batch: Int, rounds: Int)

  val Candidates = CandidateBounds(batch = 200, rounds = 50)

  /** The most departures of one cell a read looks at: past it the number of users is "at least". */
  val DepartureCap = 10000
