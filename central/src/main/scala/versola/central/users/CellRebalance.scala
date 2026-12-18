package versola.central.users

import versola.central.configuration.topology.CellId
import zio.Task
import zio.json.{JsonCodec, JsonDecoder, JsonEncoder}
import zio.schema.*

import java.time.Instant
import java.util.UUID

/** Where a rebalance is: `running` while it starts moves, `done` once it has started all it was asked for, or the cell has no user left that it may
  * take, and none of its moves is unfinished, `stopped` once an operator stopped it or the cell it moves users to is no longer open (the moves in flight
  * finish). */
enum RebalanceState(val code: String):
  case Running extends RebalanceState("running")
  case Done extends RebalanceState("done")
  case Stopped extends RebalanceState("stopped")

object RebalanceState:
  def from(code: String): Either[String, RebalanceState] =
    values.find(_.code == code).toRight(s"unknown rebalance state '$code', expected one of ${values.map(_.code).mkString(", ")}")

  given Schema[RebalanceState] = Schema.primitive[String].transformOrFail(from, state => Right(state.code))
  given JsonDecoder[RebalanceState] = JsonDecoder.string.mapOrFail(from)
  given JsonEncoder[RebalanceState] = JsonEncoder.string.contramap(_.code)

/** Moving part of a cell (`POST /configuration/cells/rebalance`): `requested` users of `fromCell` go to `toCell`, or, with none, to the
  * open cells of its partition by weight as a drain does. The cell keeps its state and keeps serving.
  *
  * @param started how many moves it has started so far
  */
case class CellRebalance(
    id: UUID,
    fromCell: CellId,
    toCell: Option[CellId],
    requested: Int,
    started: Int,
    state: RebalanceState,
    createdAt: Instant,
    updatedAt: Instant,
)

/** A rebalance and what became of the moves it started: `moved` are `done`, `failed` are abandoned, and what is neither is in flight. */
case class CellRebalanceStatus(rebalance: CellRebalance, moved: Long, failed: Long):
  /** What is not moved yet: not started, or started and still on its way. A failed move is not tried again by the rebalance. */
  def remaining: Long = math.max(0L, rebalance.requested.toLong - moved - failed)

/** A rebalance as the admin API shows it. */
case class CellRebalanceResponse(
    id: UUID,
    from: CellId,
    to: Option[CellId],
    count: Int,
    moved: Long,
    failed: Long,
    remaining: Long,
    state: RebalanceState,
    startedAt: Instant,
    updatedAt: Instant,
) derives JsonCodec, Schema

object CellRebalanceResponse:
  def of(status: CellRebalanceStatus): CellRebalanceResponse =
    CellRebalanceResponse(
      id = status.rebalance.id,
      from = status.rebalance.fromCell,
      to = status.rebalance.toCell,
      count = status.rebalance.requested,
      moved = status.moved,
      failed = status.failed,
      remaining = status.remaining,
      state = status.rebalance.state,
      startedAt = status.rebalance.createdAt,
      updatedAt = status.rebalance.updatedAt,
    )

case class CellRebalancesResponse(rebalances: Vector[CellRebalanceResponse]) derives JsonCodec

case class StartCellRebalanceRequest(from: CellId, to: Option[CellId], count: Int) derives JsonCodec

/** What central keeps of the rebalances. A repository stores what it is given: whether a rebalance may begin is the service's. */
trait CellRebalanceRepository:
  /** Stores `rebalance`. `false`, and nothing stored, when a rebalance of the same cell is running. */
  def create(rebalance: CellRebalance): Task[Boolean]

  /** The rebalances, newest first, with what became of their moves: counted from the moves for a rebalance that is running, and read from what it stored
    * when it ended for a finished one (counted only for one that ended before it stored them, or with moves still unfinished). */
  def list(limit: Int): Task[Vector[CellRebalanceStatus]]

  /** The rebalances that are running, with what became of their moves so far: no finished rebalance is read or counted. */
  def listRunning: Task[Vector[CellRebalanceStatus]]

  /** The rebalances that are running. */
  def running: Task[Vector[CellRebalance]]

  /** `Running` to `Stopped`. `false` when there is no such rebalance or it is not running. The moves and failures so far are stored with it when none of its
    * moves is unfinished; otherwise they are counted when read until the last of those moves ends, and stored then ([[UserMoveRepository.advance]],
    * [[UserMoveRepository.abandoned]]), so that a later move of one of its users does not change them. */
  def stop(id: UUID, now: Instant): Task[Boolean]

  /** `Running` to `Done`, when it has started all it was asked for and none of its moves is unfinished. `false` otherwise. Stores what it moved and what failed. */
  def finishIfComplete(id: UUID, now: Instant): Task[Boolean]

  /** `Running` to `Done`, when none of its moves is unfinished, whatever it has started. For the caller that has learnt, from [[RebalanceStart.Exhausted]],
    * that the cell has no user the rebalance may still take: it was asked for more users than it could move. `false` when it is not running or has a move
    * unfinished. Stores what it moved and what failed. */
  def finishIfExhausted(id: UUID, now: Instant): Task[Boolean]
