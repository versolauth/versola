package versola.user.move

import versola.user.model.UserId
import zio.Task

import java.time.Instant
import java.util.UUID

/** The rows that travel with a user, read as a document and written from one, the arrival that brought them, and the completion of
  * a departure. */
trait UserMoveRepository:
  /** The user's rows, with the refresh tokens, browser sessions (by both expiries), remembered devices and revocations that have not expired at `liveAt`, read in one repeatable-read transaction for
    * the move `moveId` the document is made for; none when this cell does not hold the user. `liveAt` is the instant the first export of the move
    * fixed, and every later export and the completion use the same one: a row that expires between two of them is then no change.
    *
    * Of the collections [[MoveShape.shape]] trims, at most [[MoveShape.MostRows]] rows are read, whatever the user has: the families of
    * refresh tokens with the newest tokens (whole families, as many as are within the bound together), the sessions a live refresh token
    * was issued in and then those furthest from expiry, the devices a live session is on and then the most recently used. The rows that
    * were not read are counted ([[MoveShape.MoveRows.notRead]]); they are the ones the shaping would give up first. */
  def read(userId: UserId, moveId: UUID, liveAt: Instant): Task[Option[MoveShape.MoveRows]]

  /** Takes the document in, in one transaction, and records the arrival (`from` is the cell that sealed it). The sessions, devices and revocations
    * of the document that have not expired at `at` (a session by both of its expiries) are written with the rows, for the user the document is for
    * and no other (a device whose id another user's row holds here is left as that row is, and the session's own is written all the same) (and widen one the cell holds already, as a
    * revocation is never narrowed):
    *
    *  - nothing of the user is here and no arrival of this move was seen: every row is inserted, the arrival is `pending`
    *    ([[UserMoveRepository.Written.Inserted]]);
    *  - the arrival of this move is `pending` and the user is here: their rows are replaced by the document's, as the purge
    *    deletes them and the insert writes them again ([[UserMoveRepository.Written.Replaced]]), which is how a move catches up
    *    with a source that changed after the export;
    *  - the arrival of this move is `discarded`: nothing is written ([[UserMoveRepository.Written.Discarded]]);
    *  - anything else, an arrival of this move that is `kept` or is `pending` with no user here included, a user that is here
    *    with no `pending` arrival of this move, an identifier, a passkey, a token or a session held by another user: nothing is written
    *    ([[UserMoveRepository.Written.Taken]]). A replay of an old envelope never resurrects or overwrites anything.
    *
    * Since the user is here again, whatever said they had left (a departure, the tombstones of their tokens and sessions) is forgotten when
    * rows are inserted. */
  def write(document: UserMoveDocument, from: String, at: Instant): Task[UserMoveRepository.Written]

  /** The arrival of the move becomes `kept`; false when this cell has no arrival of that user for that move, and for one that was
    * `discarded`: nothing of the user is here to keep. Repeating it is accepted. */
  def keep(userId: UserId, moveId: UUID, at: Instant): Task[Boolean]

  /** Removes what an abandoned move left, when the arrival of that move is `pending`: every row of the user, as a deletion
    * deletes them, with none of its side effects, and the revocations of the user; the arrival becomes `discarded` (at `at`), and
    * stays so that the envelope of the move is not taken again. The cell that sealed the arrival's envelope when it did
    * something.
    *
    * When this cell has no arrival of that user at all (the envelope of the move was sealed and is still valid, but has not been
    * written, and may be), a `discarded` arrival of the move is recorded, naming `from` as its source, so that the envelope of the move,
    * which is valid for a few minutes, is not taken after central has abandoned the move (a copy of the user nobody knows of would
    * be left here): [[write]] refuses it ([[UserMoveRepository.Written.Discarded]]). Nothing was removed then, and `None` is answered.
    * Nothing is done for an arrival of another move, or for a user that is here with none: the user is theirs. The row of an arrival
    * whose user is not here is removed by [[removeStaleArrivals]]. */
  def discard(userId: UserId, moveId: UUID, from: String, at: Instant): Task[Option[String]]

  /** The audit event the arrival of this move owes ([[UserMoveRepository.OwedArrival]]), set in the transaction that wrote or discarded the
    * rows, until [[arrivalRecorded]]. */
  def arrivalOwed(userId: UserId, moveId: UUID): Task[Option[UserMoveRepository.OwedArrival]]

  /** The event [[arrivalOwed]] answered is stored in the audit log: nothing is owed any more. */
  def arrivalRecorded(userId: UserId, moveId: UUID): Task[Unit]

  /** The audit event `user.moved_out` the completion of this departure owes, set in the transaction of the completion, until [[movedOutRecorded]]. */
  def movedOutOwed(userId: UserId, moveId: UUID): Task[Option[UserMoveRepository.MovedOut]]

  /** The event [[movedOutOwed]] answered is stored in the audit log: nothing is owed any more. */
  def movedOutRecorded(userId: UserId, moveId: UUID): Task[Unit]

  /** Removes the arrivals that are older than `olderThan` (a `pending` one only when its user is not here: it is a move in
    * progress while it is; none that still owes its audit event, which is written from the row); how many. A `kept` or `discarded` one has nothing left to guard past the life of an envelope (10 minutes,
    * `CellEnvelope.Purpose.lifetimeOf`), which `olderThan` is far beyond, so it goes whether its user is here or not. */
  def removeStaleArrivals(olderThan: Instant): Task[Int]

  /** One transaction: the departure becomes `moved`, a `departed_refresh_tokens` row is written for every refresh token and a
    * `departed_sessions` row for every browser session that travels and has not expired, and every row of the user is deleted as `DELETE /users` deletes them, without what a deletion adds. The digest
    * of the rows is recomputed in it, at `liveAt`, the instant of the export `digest` was made at, over the rows as [[MoveShape.shape]] makes
    * them travel (with `knowledge` and `maxBytes`), and compared with `digest`, the one the rows had when they were last exported. Rows that do
    * not travel are not tombstoned, are deleted with the others, and are counted in [[Completed.Moved]]. */
  def complete(
      userId: UserId,
      moveId: UUID,
      digest: String,
      liveAt: Instant,
      knowledge: MoveKnowledge,
      maxBytes: Int,
  ): Task[UserMoveRepository.Completed]

object UserMoveRepository:
  /** What the completion of a departure says of itself in the event `user.moved_out`: where the user went, whether what was written after
    * the export did not travel, and how many rows of each kind (`MoveShape.LeftOut.code`) were left out.
    *
    * @param at when the departure was completed: the time the event is stored under, which does not change while it is owed */
  case class MovedOut(cell: String, changed: Boolean, leftOut: Map[String, Int], at: Instant)

  /** The event an arrival owes: its rows were written (`user.moved_in`) or removed (`user.arrival_discarded`). */
  enum ArrivalEvent(val value: String):
    case MovedIn extends ArrivalEvent("moved_in")
    case Discarded extends ArrivalEvent("discarded")

  object ArrivalEvent:
    def parse(value: String): Option[ArrivalEvent] = values.find(_.value == value)

  /** The event an arrival owes, and the cell it came from, which the event names.
    *
    * @param at when the arrival last changed: the time the event is stored under */
  case class OwedArrival(event: ArrivalEvent, from: String, at: Instant)

  enum Written:
    /** The storage gave the write up: a statement of it did not finish in the time the storage gives one (its database is slow or held, or the user's
      * rows take that long). Nothing was written. */
    case TimedOut

    /** Nothing of the user was here: the rows are in, and the arrival is `pending`. */
    case Inserted

    /** The arrival of this move was `pending`: the user's rows are now the document's. */
    case Replaced

    /** The arrival, the user, an identifier, a passkey or a token is held already as above: nothing was written. */
    case Taken

    /** The arrival of this move was abandoned (`discarded`): nothing was written, and the envelope is of no use any more. */
    case Discarded

  enum Completed:
    /** Done now. `changed`: the rows were not what the digest said, so what was written after the export did not travel. */
    case Moved(toCell: String, tokens: Int, sessions: Int, changed: Boolean, leftOut: Map[MoveShape.LeftOut, Int])

    /** Done before: a repeat of a request whose answer was lost. Nothing was written. */
    case AlreadyMoved(toCell: String)

    /** There is no departure of that move that is `leaving`: nothing to complete. */
    case NotLeaving
