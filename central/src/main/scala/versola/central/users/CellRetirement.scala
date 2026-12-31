package versola.central.users

import versola.central.configuration.topology.CellId
import zio.json.{JsonCodec, JsonDecoder, JsonEncoder}
import zio.schema.*
import zio.{Duration, Task}

import java.time.Instant
import java.util.UUID

/** Where the retirement of a cell is: `running` while it copies, or waits to try again after a failed batch, and `failed` once
  * [[UserMoveSettings.maxAttempts]] batches in a row failed (it is then tried again only every [[UserMoveSettings.parkedFor]]). */
enum RetirementState(val code: String):
  case Running extends RetirementState("running")
  case Failed extends RetirementState("failed")

object RetirementState:
  def from(code: String): Either[String, RetirementState] =
    values.find(_.code == code).toRight(s"unknown retirement state '$code', expected one of ${values.map(_.code).mkString(", ")}")

  given Schema[RetirementState] = Schema.primitive[String].transformOrFail(from, state => Right(state.code))
  given JsonDecoder[RetirementState] = JsonDecoder.string.mapOrFail(from)
  given JsonEncoder[RetirementState] = JsonEncoder.string.contramap(_.code)

/** The closed codes a failed batch of a retirement is recorded under, and shown by in the console. Never the text of an answer. */
object RetirementError:
  /** The cell is not registered or did not answer. */
  val CellUnavailable = "cell_unavailable"

  /** The heir is not registered or did not answer. */
  val HeirUnavailable = "heir_unavailable"

  /** The cell did not hand over a batch (a refusal, an answer that could not be read, a cell with no key for the heir). */
  val ExportFailed = "export_failed"

  /** The heir did not take a batch. */
  val ImportFailed = "import_failed"

  /** All is copied and the cell could not be deleted: it holds users in the directory or is part of a move again. */
  val DeleteFailed = "delete_failed"

/** The retirement of a cell (`DELETE /configuration/cells`): the answers `moved` it keeps for what it sent away are copied to `heir`, and then
  * the cell is deleted.
  *
  * @param cursor where the walk over the cell's tombstones stands; opaque to central
  * @param copied how many tombstones were handed over so far
  * @param total how many the cell said it had when the retirement started; none when it did not say
  * @param attempts failed attempts of the batch the retirement is at
  * @param failure the closed code ([[RetirementError]]) of the last failure, none when the last attempt did not fail
  * @param notBefore nothing works on the retirement before this time: the backoff after a failure, and the lease of the instance that took it
  */
case class CellRetirement(
    id: UUID,
    cellId: CellId,
    heir: CellId,
    state: RetirementState,
    cursor: Option[String],
    copied: Long,
    total: Option[Long],
    attempts: Int,
    failure: Option[String],
    notBefore: Instant,
    startedAt: Instant,
    updatedAt: Instant,
)

/** A cell that was deleted, and the cell that answers for it now; none when it was deleted with no heir (the last of its partition, or lost): nothing
  * answers for it, and the row is only the record that its id is taken for good.
  *
  * @param releaseOrderedAt when an operator ordered the users the directory still places in the cell to be released
  *   ([[versola.central.configuration.topology.TopologyService.releaseUsers]]); none until then */
case class RetiredCell(cellId: CellId, heir: Option[CellId], retiredAt: Instant, releaseOrderedAt: Option[Instant])

/** A deleted cell as the console reads it.
  *
  * @param users how many users the directory still places in it, counted up to [[RetiredCell.HeldCap]]: the users of a cell deleted as lost, whose
  *   identifiers stay taken until they are released
  * @param usersMore there are more than `users` */
case class RetiredCellResponse(
    cellId: CellId,
    heir: Option[CellId],
    retiredAt: Instant,
    users: Long,
    usersMore: Boolean,
    releaseOrderedAt: Option[Instant],
) derives JsonCodec, Schema

/** How many users a deleted cell still holds in the directory, counted up to [[RetiredCell.HeldCap]]; `more` when there are more. */
case class HeldUsers(users: Long, more: Boolean) derives JsonCodec, Schema

object HeldUsers:
  val none: HeldUsers = HeldUsers(users = 0L, more = false)

  /** @param counted the count as it was read with a limit of `HeldCap + 1` */
  def of(counted: Long): HeldUsers = HeldUsers(users = counted.min(RetiredCell.HeldCap.toLong), more = counted > RetiredCell.HeldCap)

  /** The estimate of a cell that was counted past the cap, as it is shown ([[UserRepository.estimateInCell]]): an estimate that is not above the cap
    * contradicts the count, which is exact (the statistics are older than the count), so it is not shown. */
  def shownEstimate(estimate: Option[Long]): Option[Long] = estimate.filter(_ > RetiredCell.HeldCap)

object RetiredCell:
  /** The users of a deleted cell are counted up to this many: the number is for an operator to read, and a count of every row of a cell of millions
    * is not worth a poll of the console. */
  val HeldCap: Int = 10000

/** A retirement as the console reads it. */
case class CellRetirementResponse(
    id: UUID,
    heir: CellId,
    state: RetirementState,
    copied: Long,
    total: Option[Long],
    failure: Option[String],
    startedAt: Instant,
    updatedAt: Instant,
) derives JsonCodec, Schema

object CellRetirementResponse:
  def of(retirement: CellRetirement): CellRetirementResponse =
    CellRetirementResponse(
      id = retirement.id,
      heir = retirement.heir,
      state = retirement.state,
      copied = retirement.copied,
      total = retirement.total,
      failure = retirement.failure,
      startedAt = retirement.startedAt,
      updatedAt = retirement.updatedAt,
    )

/** What recording a retirement did. */
enum RetirementStart:
  /** The retirement is recorded. */
  case Started

  /** The cell has a retirement already. */
  case CellRetiring

  /** The heir is itself being retired: it would be deleted while it is the one that was handed the answers. */
  case HeirRetiring

  /** The cell is the heir of a retirement under way: the cell that is handing over to it needs it to stay. */
  case CellIsHeir

  /** The cell or the heir is not registered (any more). */
  case Gone

  /** The cell is not closed (any more): a cell that takes users, or is being emptied, is not handed over. Read under the lock of its row, so that a change
    * of its state made meanwhile is seen. */
  case NotClosed

/** What central keeps of the retirements under way. A repository stores what it is given: whether a retirement may begin is the service's.
  * Deleting the cell is [[versola.central.configuration.topology.TopologyRepository.retireCell]]. */
trait CellRetirementRepository:
  /** Stores `retirement` unless the rules below refuse it, in one transaction that first locks the rows of the cell and of the heir in
    * `cells`, in the order of their ids: so that it is serialised with the start of another retirement that involves either cell and with
    * [[versola.central.configuration.topology.TopologyRepository.retireCell]], and neither can be decided on what was read before the other
    * committed. Refused, with nothing stored, when the cell or the heir is not registered, the cell has a retirement already (the unique index is
    * the last guard), the heir is being retired, or the cell is the heir of a retirement under way, or the cell is not `closed` (read under the lock). */
  def create(retirement: CellRetirement): Task[RetirementStart]

  /** Every retirement under way. */
  def all: Task[Vector[CellRetirement]]

  /** Takes the retirements that are due at `now` for the instance: their `notBefore` is moved to `now + lease`, so that another instance skips
    * them until the lease is over and takes them over if the first one died. At most `limit`, the longest overdue first. */
  def claimDue(now: Instant, limit: Int, lease: Duration): Task[Vector[CellRetirement]]

  /** A batch was copied: the walk stands at `cursor` (as the cell gave it), `copied` more tombstones are counted, the failures are forgotten
    * and the retirement is due at `notBefore`. Applied only when the walk still stands at `previous`, the cursor the batch was read after: a
    * pass that outlasted its lease and finds another instance has gone on from there must not move the walk back. `false` when it is not
    * applied: the retirement is not there any more (cancelled) or the walk is not where the caller left it. */
  def advanced(id: UUID, previous: Option[String], cursor: Option[String], copiedMore: Long, now: Instant, notBefore: Instant): Task[Boolean]

  /** A step failed: `attempts` is the new count, `failure` the closed code, `state` the state it is in now. Applied only when the walk still stands at
    * `cursor`, the one the failed pass read: a pass that is not the one working on the retirement any more (another instance has gone on from there)
    * must not park it. `false` when it is not applied: the retirement is not there any more or the walk is elsewhere. */
  def failed(
      id: UUID,
      attempts: Int,
      failure: String,
      state: RetirementState,
      now: Instant,
      notBefore: Instant,
      cursor: Option[String],
  ): Task[Boolean]

  /** The pass that held the retirement ends and leaves work: it is due at `now`. Applied only when the walk still stands at `cursor`. `false` otherwise. */
  def release(id: UUID, cursor: Option[String], now: Instant): Task[Boolean]

  /** What the cell said of the size of its tombstones, once, so that progress can be shown. */
  def totalKnown(id: UUID, total: Long, now: Instant): Task[Unit]

  /** Removes the retirement; its row, when there was one. The heir keeps the tombstones already copied: they expire. */
  def cancel(id: UUID): Task[Option[CellRetirement]]
