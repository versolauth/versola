package versola.central.users

import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.util.{Email, Patch, Phone}
import zio.{Duration, IO, Task}

import java.time.Instant
import java.util.UUID

/** The directory of users (versolauth/versola#1041) and the outbox that carries central's changes of a user to `auth`.
  * A repository stores what it is given: which identifiers a user may hold, and under which key they are MACed, is
  * the service's to decide.
  */
trait UserRepository:
  def find(id: UserId): Task[Option[UserDirectoryRecord]]

  /** The user an identifier belongs to, in any cell. */
  def findByIdentifier(identifier: DirectoryIdentifier): Task[Option[UserDirectoryRecord]]

  /** How many users the directory places in `cell`, reading at most `cap` of them: the answer is the count, or `cap` when there are `cap` or more. Users of
    * another cell are not counted; users of no cell are, when `withUnplaced` (the cell is the one the configured `auth` is, see [[UserPlacement]]), and are
    * not otherwise. The cost is bounded by `cap`, not by the size of the cell: nothing needs the exact number of a large cell, and a count of every row of
    * one costs seconds. */
  def countInCellUpTo(cell: CellId, withUnplaced: Boolean, cap: Long): Task[Long]

  /** About how many users the directory places in `cell` (and in no cell, when `withUnplaced`), from the statistics the store keeps of the directory: no
    * row of the cell is read, so the cost does not grow with the cell. None when the store has no such number for the cell. The number is as old as
    * those statistics: after many users changed cell it stays what it was until the store gathers them again, and may be wrong by any amount until then.
    * It is for an operator to read where the exact count stops ([[countInCellUpTo]]); nothing is decided on it. */
  def estimateInCell(cell: CellId, withUnplaced: Boolean): Task[Option[Long]]

  /** How many users the directory places in each cell that was deleted (`retired_cells`), counted up to `cap` each; a deleted cell that holds none is
    * not in the answer. Those are the users of cells deleted as lost. */
  def countInRetiredCells(cap: Int): Task[Map[CellId, Long]]

  /** Gives `cell` to at most `limit` users that have none ([[UserPlacement]]); rows another transaction holds are left for the next call.
    * @return how many were given the cell */
  def placeUnplaced(cell: CellId, limit: Int): Task[Int]

  /** Gives `cell` to the user when it has none; `false` when it has one or there is no such user. */
  def place(id: UserId, cell: CellId): Task[Boolean]

  /** The kinds of identifier the user holds. */
  def identifierKinds(id: UserId): Task[Set[IdentifierKind]]

  /** Atomically stores the user with its identifiers and enqueues `event` for `auth`, under `eventId`, which the user's later events are
    * ordered after ([[UserEventIds]]). Fails with [[UserConflict]] when the id or one of the identifiers is already taken.
    */
  def create(
      user: UserDirectoryRecord,
      identifiers: List[DirectoryIdentifier],
      event: OutboxEvent,
      eventId: UUID,
  ): IO[UserConflict | Throwable, Unit]

  /** Claims `identifiers` for `candidate`, a user that does not exist yet, and answers who holds them now: the
    * candidate when none was claimed before, the owner when they already belong to one user. A claim is permanent and
    * repeating it changes nothing, so a caller that stopped half-way claims again and gets the same answer. Nothing is
    * enqueued: the caller is the `auth` that creates the user. Fails with [[UserIndexConflict]] when the identifiers
    * belong to more than one user.
    */
  def claim(identifiers: List[DirectoryIdentifier], candidate: UserDirectoryRecord): IO[UserIndexConflict | Throwable, UserDirectoryRecord]

  /** Atomically gives the user the identifiers of `set` in place of what it held of those kinds, takes away the kinds
    * of `remove`, and enqueues `event`. Fails with [[UserNotFound]] when there is no such user, or [[UserConflict]]
    * when an identifier is held by another user.
    *
    * `eventId` was drawn before the user's row was locked, so it can be older than the event of a change that took the lock first. The id
    * the event is queued under, and the `version` it carries, are therefore decided under the lock: `eventId` when it is greater than the
    * id of the user's previous event, and the next id after that one otherwise ([[UserEventIds.after]]). The cell applies a change only
    * when its version is greater than the one it has, so the events of one user reach it in the order the locks were taken.
    */
  def replaceIdentifiers(
      id: UserId,
      set: List[DirectoryIdentifier],
      remove: Set[IdentifierKind],
      event: OutboxEvent,
      eventId: UUID,
  ): IO[UserNotFound | UserConflict | Throwable, Unit]

  /** Enqueues an UpdateUserRoles outbox event, dispatched to auth in per-user FIFO order. Its id is decided under the user's lock, as for
    * [[replaceIdentifiers]].
    * Ordering behind [[create]]/[[replaceIdentifiers]] events guarantees the user exists in auth before roles are applied.
    */
  def enqueueRoleUpdate(
      userId: UserId,
      tenantId: TenantId,
      add: Set[RoleId],
      remove: Set[RoleId],
  ): Task[Unit]

  /** Removes the user and its identifiers, which may be claimed again, and enqueues the deletion for `auth`, under an id that follows the user's
    * previous event, as for [[replaceIdentifiers]]. The event
    * names the cell that held the user, as read by the removal, because the directory no longer says it. */
  def delete(id: UserId): Task[Unit]

  /** The events of the user that `auth` has not been given yet, oldest first: what the user will be there once they
    * are delivered. */
  def pendingEvents(id: UserId): Task[Vector[OutboxEvent]]

  /** Atomically claim up to `limit` due outbox rows by leasing them for `lease` (other instances skip them). The events of a
    * user that has an unfinished move (versolauth/versola#1051) are not due: they wait until the move is `done` or `failed`, and
    * are then delivered to the cell the directory names, which is the target after a move.
    * The lease is reset to a backoff value by [[rescheduleEvent]] on failure, or the row is removed on success.
    */
  def claimDueEvents(limit: Int, lease: Duration): Task[Vector[OutboxRecord]]

  /** Delete an outbox row after successful dispatch. */
  def deleteEvent(id: UUID): Task[Unit]

  /** Increment attempts and reschedule (overrides the lease set by [[claimDueEvents]]). */
  def rescheduleEvent(id: UUID, delay: Duration): Task[Unit]

  /** Holds the event back for `delay` without counting an attempt: for an event that is waiting, not failing (its user is
    * being moved). */
  def deferEvent(id: UUID, delay: Duration): Task[Unit]

  /** Move a failed event to the dead letter table and delete it from the outbox. The dead row keeps the event type, the user id, the error and the time,
    * and the event itself only where it names no identifier of a user ([[OutboxEvent.keptWhenDead]]): an email, a phone or a login is personal data
    * and is not kept past the delivery that failed.
    * @param id The event ID
    * @param error Error message describing why the event failed
    */
  def moveToDeadLetter(id: UUID, error: String): Task[Unit]

  /** Deletes at most `limit` dead events that failed before `before`. @return how many were deleted */
  def pruneDeadEvents(before: Instant, limit: Int): Task[Int]

  /** How many dead events there are. */
  def countDeadEvents: Task[Long]
