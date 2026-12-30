package versola.central.users

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.topology.CellId
import versola.util.{DatabaseSpecBase, Email, Secret}
import zio.test.*
import zio.{Duration, Task, ZIO}

import java.time.Instant
import java.util.UUID

/** The users, cells, moments and moves that the specs of central's moves are written with ([[UserMoveRepositorySpec]],
  * [[CellRebalanceRepositorySpec]]): one stand, since a rebalance is a row and the moves it starts. */
trait UserMoveCases:

  protected def user(n: Int) = UserId(UUID.fromString(f"00000000-0000-0000-0000-$n%012d"))
  protected val u1 = user(1)
  protected val u2 = user(2)
  protected val u3 = user(3)
  protected val u4 = user(4)
  protected val u5 = user(5)
  protected val zeroId = UserId(UUID(0L, 0L))
  protected val kz1 = CellId("kz-1")
  protected val kz2 = CellId("kz-2")
  protected val kz3 = CellId("kz-3")
  protected val key = DirectoryKey.derive(Secret.Bytes32(Array.fill(32)(7.toByte)))
  protected val t0 = Instant.parse("2027-01-01T00:00:00Z")
  protected def later(seconds: Long) = t0.plusSeconds(seconds)
  protected val drainMoveId = UUID.fromString("00000000-0000-7000-8000-0000000000dd")
  protected def eventId(n: Int) = UUID.fromString(f"00000000-0000-7000-8000-$n%012d")

  protected def move(
      id: UserId,
      from: CellId = kz1,
      to: CellId = kz2,
      phase: MovePhase = MovePhase.Leaving,
      reason: MoveReason = MoveReason.Admin,
      startedAt: Instant = t0,
      notBefore: Instant = t0,
  ) =
    UserMove(
      userId = id,
      fromCell = from,
      toCell = to,
      phase = phase,
      startedAt = startedAt,
      updatedAt = startedAt,
      attempts = 0,
      error = None,
      reason = reason,
      notBefore = notBefore,
      departedAt = None,
      moveId = moveIdOf(id),
      digest = None,
      liveAt = None,
      failures = 0,
    )

  /** The id a move of `id` is given in these cases: the user's, so that each case can name it. */
  protected def moveIdOf(id: UserId) = UUID.fromString(id.toString.replace("-0000-0000-0000-", "-7000-8000-0000-"))

  /** The move of `id` given up and cleaned up: `Abandoning`, then `Failed`. */
  protected def giveUp(env: UserMoveRepositorySpec.Env, id: UserId, from: MovePhase, error: String, at: Instant) =
    env.moves.beginAbandon(userId = id, moveId = moveIdOf(id), from = from, error = error, now = at, notBefore = at) *> env.moves.abandoned(
      userId = id,
      moveId = moveIdOf(id),
      now = at,
    )

  /** The same, for a move that was started by the drain or a rebalance, which names the id of the move before it has chosen the user. */
  protected def giveUpStarted(env: UserMoveRepositorySpec.Env, id: UserId, moveId: UUID, from: MovePhase, error: String, at: Instant) =
    env.moves.beginAbandon(userId = id, moveId = moveId, from = from, error = error, now = at, notBefore = at) *> env.moves.abandoned(
      userId = id,
      moveId = moveId,
      now = at,
    )

  /** A user the directory places in `cell`, with the event of its creation queued for auth. */
  protected def placed(env: UserMoveRepositorySpec.Env, id: UserId, cell: CellId) =
    env.users.create(
      user = UserDirectoryRecord(id, Some(cell)),
      identifiers = List(key.email(Email(s"$id@example.com"))),
      event = OutboxEvent.UpsertUser(userId = id, version = eventId(1), email = None, phone = None, login = None),
      eventId = UUID.randomUUID(),
    )

  /** The move of `id`, taken through the given phases from `Leaving`. */
  protected def reach(env: UserMoveRepositorySpec.Env, id: UserId, phases: MovePhase*) =
    env.moves.start(move(id)) *> ZIO.foldLeft(phases)(MovePhase.Leaving): (from, to) =>
      (if to == MovePhase.Arrived then
         env.moves.arrived(userId = id, moveId = moveIdOf(id), digest = "digest-1", liveAt = t0, now = t0, notBefore = t0)
       else env.moves.advance(userId = id, moveId = moveIdOf(id), from = from, to = to, now = t0, notBefore = t0)).as(to)

  /** The crash of a registration: the address is claimed and no user was created, so there is no event for the cell either. */
  protected def claimed(env: UserMoveRepositorySpec.Env, id: UserId, cell: CellId, at: Instant) =
    env.users.claim(List(key.email(Email(s"$id@example.com"))), UserDirectoryRecord(id, Some(cell))).unit *>
      env.fixtures.claimWrittenAt(id, at)

  protected def rebalance(id: Int, from: CellId = kz1, to: Option[CellId] = Some(kz2), requested: Int = 2) =
    CellRebalance(
      id = UUID.fromString(f"00000000-0000-7000-8000-$id%012d"),
      fromCell = from,
      toCell = to,
      requested = requested,
      started = 0,
      state = RebalanceState.Running,
      createdAt = later(id.toLong),
      updatedAt = later(id.toLong),
    )

  /** [[UserMoveRepository.startRebalanceMove]] as the user it started, for the cases that do not care how a start that did not happen came about. */
  protected def rebalanceMove(env: UserMoveRepositorySpec.Env)(
      rebalanceId: UUID,
      from: CellId,
      to: CellId,
      moveId: UUID,
      cap: Int,
      now: Instant,
      retryBefore: Instant,
      point: UserId,
  ) =
    env.moves.startRebalanceMove(rebalanceId, from, to, moveId, cap, now, retryBefore, point).map:
      case RebalanceStart.Started(user) => Some(user)
      case _ => None

  protected def users5(env: UserMoveRepositorySpec.Env) = ZIO.foreachDiscard(1 to 5)(n => placed(env, user(n), kz1))
