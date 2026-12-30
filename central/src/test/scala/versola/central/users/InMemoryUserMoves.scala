package versola.central.users

import versola.central.configuration.topology.CellId
import zio.{Duration, Ref, Task, UIO, ZIO}

import java.time.Instant
import java.util.UUID

/** The moves and the directory rows they flip, in memory, with the behaviour [[UserMoveRepositorySpec]] holds a storage to, and a way
  * to make the process die between two writes: the one that is the `crashAt`th is not applied (or is, and the answer is lost), and
  * every write and claim after it fails until [[revive]]. Not a stub: the processor's own state machine is under test, and it reads
  * back what it wrote.
  */
final class InMemoryUserMoves private (state: Ref[InMemoryUserMoves.State], faults: Ref[InMemoryUserMoves.Faults]) extends UserMoveRepository:
  import InMemoryUserMoves.*

  /** The process dies at the `n`th write from now (counted from 1 over the calls that change something). `applied`: the write took
    * effect and only the answer was lost. */
  def crashAt(n: Int, applied: Boolean): UIO[Unit] = faults.update(f => f.copy(crash = Some(Crash(f.writes + n, applied))))

  /** The process is started again: what was stored is read back, and nothing fails. */
  val revive: UIO[Unit] = faults.update(_.copy(crash = None, dead = false))

  def place(user: UserId, cell: Option[CellId]): UIO[Unit] = state.update(s => s.copy(directory = s.directory.updated(user, cell)))

  /** The directory row of the user was written at `at`: what [[releaseClaim]] compares with its age. A user placed without this was written at the start of time. */
  def placedAt(user: UserId, at: Instant): UIO[Unit] = state.update(s => s.copy(written = s.written.updated(user, at)))

  /** The user has an event waiting for `auth`. */
  def hasPendingEvent(user: UserId): UIO[Unit] = state.update(s => s.copy(pending = s.pending + user))

  def unplace(user: UserId): UIO[Unit] = state.update(s => s.copy(directory = s.directory - user))

  def cellOf(user: UserId): UIO[Option[CellId]] = state.get.map(_.directory.get(user).flatten)

  def writes: UIO[Int] = faults.get.map(_.writes)

  private def write[A](change: State => (A, State)): Task[A] =
    faults.modify: f =>
      if f.dead then (Decision.Dead, f)
      else
        val n = f.writes + 1
        f.crash match
          case Some(Crash(`n`, applied)) => (if applied then Decision.ApplyThenDie else Decision.DieFirst, f.copy(writes = n, dead = true))
          case _ => (Decision.Apply, f.copy(writes = n))
    .flatMap:
      case Decision.Apply => state.modify(change)
      case Decision.ApplyThenDie => state.modify(change) *> ZIO.fail(Crashed)
      case Decision.DieFirst | Decision.Dead => ZIO.fail(Crashed)

  private def put(s: State, move: UserMove) = s.copy(moves = s.moves.updated(move.userId, move))

  /** The next move of a user goes on counting the failures in a row of a failed one, unless an administrator started it. */
  private def continued(s: State, move: UserMove): UserMove =
    val before = s.moves.get(move.userId).filter(m => m.phase == MovePhase.Failed && move.reason != MoveReason.Admin).fold(0)(_.failures)
    move.copy(failures = before)

  override def find(userId: UserId): Task[Option[UserMove]] = state.get.map(_.moves.get(userId))

  override def holdsWrites(userId: UserId): Task[Boolean] =
    state.get.map(s => s.moves.get(userId).exists(m => m.phase.holdsWrites && !(m.phase == MovePhase.Abandoning && s.released.contains(m.moveId))))

  override def sourceReleased(userId: UserId, moveId: UUID, now: Instant): Task[Unit] =
    write: s =>
      val abandoning = s.moves.get(userId).exists(m => m.moveId == moveId && m.phase == MovePhase.Abandoning)
      ((), if abandoning then s.copy(released = s.released + moveId) else s)

  override def start(move: UserMove): Task[MoveStart] =
    write: s =>
      if s.moves.get(move.userId).exists(_.phase.unfinished) then (MoveStart.InProgress, s) else (MoveStart.Started, put(s, continued(s, move)))

  override def claimDue(now: Instant, limit: Int, lease: Duration): Task[Vector[UserMove]] =
    faults.get.flatMap(f => ZIO.fail(Crashed).when(f.dead)) *>
      state.modify: s =>
        val due = s.moves.values.filter(m => m.phase.unfinished && !m.notBefore.isAfter(now)).toVector
          .sortBy(m => (m.notBefore, m.startedAt, m.userId.toString)).take(limit).map(_.copy(notBefore = now.plus(lease)))
        (due, due.foldLeft(s)(put))

  private def change(userId: UserId, moveId: UUID, phase: MovePhase)(update: UserMove => UserMove): Task[Boolean] =
    write: s =>
      s.moves.get(userId).filter(m => m.phase == phase && m.moveId == moveId) match
        case Some(m) => (true, put(s, update(m)))
        case None => (false, s)

  override def markDeparted(userId: UserId, moveId: UUID, now: Instant, notBefore: Instant): Task[Boolean] =
    change(userId, moveId, MovePhase.Leaving)(_.copy(departedAt = Some(now), updatedAt = now, notBefore = notBefore))

  override def advance(userId: UserId, moveId: UUID, from: MovePhase, to: MovePhase, now: Instant, notBefore: Instant): Task[Boolean] =
    change(userId, moveId, from): m =>
      m.copy(
        phase = to,
        updatedAt = now,
        attempts = 0,
        error = None,
        notBefore = notBefore,
        failures = if to == MovePhase.Done then 0 else m.failures,
      )

  override def retry(
      userId: UserId,
      moveId: UUID,
      phase: MovePhase,
      attempts: Int,
      error: String,
      now: Instant,
      notBefore: Instant,
  ): Task[Boolean] =
    change(userId, moveId, phase)(_.copy(attempts = attempts, error = Some(error), updatedAt = now, notBefore = notBefore))

  override def arrived(userId: UserId, moveId: UUID, digest: String, liveAt: Instant, now: Instant, notBefore: Instant): Task[Boolean] =
    change(userId, moveId, MovePhase.Exported)(
      _.copy(
        phase = MovePhase.Arrived,
        digest = Some(digest),
        liveAt = Some(liveAt),
        failures = 0,
        updatedAt = now,
        attempts = 0,
        error = None,
        notBefore = notBefore,
      ),
    )

  override def redelivered(userId: UserId, moveId: UUID, digest: String, now: Instant, notBefore: Instant): Task[Boolean] =
    change(userId, moveId, MovePhase.Arrived)(_.copy(digest = Some(digest), updatedAt = now, notBefore = notBefore))

  override def unpark(userId: UserId, moveId: UUID, now: Instant): Task[Boolean] =
    change(userId, moveId, MovePhase.Flipped)(_.copy(updatedAt = now, notBefore = now))

  override def redeliveredFlipped(userId: UserId, moveId: UUID, digest: String, liveAt: Instant, now: Instant): Task[Boolean] =
    change(userId, moveId, MovePhase.Flipped)(
      _.copy(digest = Some(digest), liveAt = Some(liveAt), updatedAt = now, attempts = 0, error = None, notBefore = now),
    )

  override def beginAbandon(userId: UserId, moveId: UUID, from: MovePhase, error: String, now: Instant, notBefore: Instant): Task[Boolean] =
    if from == MovePhase.Leaving || from == MovePhase.Exported || from == MovePhase.Arrived then
      change(userId, moveId, from)(_.copy(phase = MovePhase.Abandoning, error = Some(error), updatedAt = now, notBefore = notBefore))
    else ZIO.succeed(false)

  override def abandoned(userId: UserId, moveId: UUID, now: Instant): Task[Boolean] =
    change(userId, moveId, MovePhase.Abandoning): m =>
      m.copy(phase = MovePhase.Failed, updatedAt = now, failures = m.failures + (if m.error.exists(MoveError.uncounted) then 0 else 1))

  override def release(userId: UserId, moveId: UUID, leasedUntil: Instant, now: Instant): Task[Boolean] =
    write: s =>
      s.moves.get(userId).filter(m => m.moveId == moveId && m.phase.unfinished && m.notBefore == leasedUntil) match
        case Some(m) => (true, put(s, m.copy(notBefore = now)))
        case None => (false, s)

  override def renew(userId: UserId, moveId: UUID, leasedUntil: Instant, until: Instant): Task[Boolean] =
    write: s =>
      s.moves.get(userId).filter(m => m.moveId == moveId && m.phase.unfinished && m.notBefore == leasedUntil) match
        case Some(m) => (true, put(s, m.copy(notBefore = until)))
        case None => (false, s)

  override def flip(userId: UserId, moveId: UUID, now: Instant, notBefore: Instant): Task[FlipResult] =
    write: s =>
      s.moves.get(userId).filter(m => m.phase == MovePhase.Arrived && m.moveId == moveId) match
        case None => (FlipResult.NotArrived, s)
        case Some(m) if !s.directory.get(userId).flatten.contains(m.fromCell) => (FlipResult.NotInSource, s)
        case Some(m) =>
          val flipped = m.copy(phase = MovePhase.Flipped, updatedAt = now, attempts = 0, error = None, notBefore = notBefore)
          (
            FlipResult.Flipped,
            put(s, flipped).copy(
              directory = s.directory.updated(userId, Some(m.toCell)),
              former = s.former :+ ((userId, m.fromCell, now)),
            ),
          )

  override def formerCells(userId: UserId, since: Instant, limit: Int): Task[Vector[FormerCell]] =
    state.get.map(
      _.former.filter((user, _, at) => user == userId && !at.isBefore(since))
        .sortBy((_, cell, at) => (at, cell))(using Ordering[(Instant, String)].reverse)
        .take(limit).map((_, cell, at) => FormerCell(cell = cell, leftAt = at)),
    )

  override def departuresOf(cell: CellId, since: Instant, cap: Int): Task[Option[CellDepartures]] =
    state.get.map: s =>
      val rows =
        s.former.filter((_, from, at) => from == cell && !at.isBefore(since)).sortBy((_, _, at) => at)(using Ordering[Instant].reverse).take(cap + 1)
      val counted = rows.take(cap)
      counted.headOption.map((_, _, latest) =>
        CellDepartures(users = counted.map((user, _, _) => user).distinct.size.toLong, lastLeftAt = latest, more = rows.size > cap),
      )

  override def departureWindow(cell: CellId, since: Instant, cap: Int): Task[Option[DepartureWindow]] =
    state.get.map: s =>
      val newest =
        s.former.filter((_, from, at) => from == cell && !at.isBefore(since)).sortBy((_, _, at) => at)(using Ordering[Instant].reverse).take(cap)
      newest.headOption.map: (_, _, latest) =>
        DepartureWindow(users = newest.map((user, _, _) => user).distinct.size.toLong, firstLeftAt = newest.last._3, lastLeftAt = latest)

  // no cell is retired in this repository: nobody is an orphan
  override def releaseOrphans(limit: Int): Task[Int] = ZIO.succeed(0)

  override def pruneFormerCells(before: Instant, limit: Int): Task[Int] =
    write: s =>
      val doomed = s.former.filter((_, _, at) => at.isBefore(before)).sortBy((_, _, at) => at).take(limit)
      (doomed.size, s.copy(former = s.former.diff(doomed)))

  override def list(cell: Option[CellId], phase: Option[MovePhase], limit: Int): Task[Vector[UserMove]] =
    state.get.map(
      _.moves.values.toVector
        .filter(m => cell.forall(c => m.fromCell == c || m.toCell == c) && phase.forall(_ == m.phase))
        .sortBy(m => (m.startedAt, m.userId.toString))(using Ordering[(Instant, String)].reverse).take(limit),
    )

  override def countUnfinishedByPhase: Task[Map[MovePhase, Long]] =
    state.get.map(_.moves.values.filter(_.phase.unfinished).groupBy(_.phase).map((phase, moves) => phase -> moves.size.toLong))

  override def unfinishedFromCounts: Task[Map[CellId, Long]] =
    state.get.map(_.moves.values.filter(_.phase.unfinished).groupBy(_.fromCell).map((cell, moves) => cell -> moves.size.toLong))

  override def unfinishedToCounts: Task[Map[CellId, Long]] =
    state.get.map(_.moves.values.filter(_.phase.unfinished).groupBy(_.toCell).map((cell, moves) => cell -> moves.size.toLong))

  override def involvesUnfinished(cell: CellId): Task[Boolean] =
    state.get.map(_.moves.values.exists(m => m.phase.unfinished && (m.fromCell == cell || m.toCell == cell)))

  override def startDrain(from: CellId, to: CellId, moveId: UUID, cap: Int, now: Instant, retryBefore: Instant, point: UserId): Task[Option[UserId]] =
    // one step of the state, as the database's advisory lock makes it one transaction: the count and the insert cannot be told apart from a single one
    write: s =>
      val active = s.moves.values.count(m => m.fromCell == from && m.reason == MoveReason.Drain && m.phase.unfinished)
      def takable(user: UserId) =
        s.moves.get(user).forall: m =>
          m.phase == MovePhase.Done || (m.phase == MovePhase.Failed && !m.updatedAt.isAfter(retryBefore) && m.failures < UserMove.BlockedAfter)
      val candidate =
        if active >= cap then None
        else
          val takers = s.directory.collect { case (user, Some(cell)) if cell == from && takable(user) => user }.toVector.sortBy(_.toString)
          takers.find(_.toString >= point.toString).orElse(takers.headOption)
      candidate match
        case None => (None, s)
        case Some(user) =>
          val move = UserMove(
            userId = user,
            fromCell = from,
            toCell = to,
            phase = MovePhase.Leaving,
            startedAt = now,
            updatedAt = now,
            attempts = 0,
            error = None,
            reason = MoveReason.Drain,
            notBefore = now,
            departedAt = None,
            moveId = moveId,
            digest = None,
            liveAt = None,
            failures = 0,
          )
          (Some(user), put(s, continued(s, move)))

  override def blockedIn(cell: CellId, limit: Int): Task[MoveBlockers] =
    ZIO.dieMessage("the blockers of a drain are not under test with this repository")

  override def userIdRange(cell: CellId): Task[Option[(UserId, UserId)]] =
    ZIO.dieMessage("the rebalance is not under test with this repository")

  override def startRebalanceMove(
      rebalanceId: UUID,
      from: CellId,
      to: CellId,
      moveId: UUID,
      cap: Int,
      now: Instant,
      retryBefore: Instant,
      point: UserId,
  ): Task[RebalanceStart] =
    ZIO.dieMessage("the rebalance is not under test with this repository")

  override def releaseClaim(userId: UserId, from: CellId, createdBefore: Instant, now: Instant): Task[Boolean] =
    write: s =>
      val named = s.directory.get(userId).flatten.contains(from)
      val old = !s.written.getOrElse(userId, Instant.EPOCH).isAfter(createdBefore)
      s.moves.get(userId).filter(_.phase == MovePhase.Abandoning) match
        case Some(m) if named && old && !s.pending.contains(userId) =>
          (
            true,
            put(s, m.copy(phase = MovePhase.Failed, error = Some(MoveError.ClaimReleased), updatedAt = now)).copy(directory = s.directory - userId),
          )
        case _ => (false, s)

object InMemoryUserMoves:
  private case class State(
      moves: Map[UserId, UserMove],
      directory: Map[UserId, Option[CellId]],
      written: Map[UserId, Instant],
      pending: Set[UserId],
      former: Vector[(UserId, CellId, Instant)],
      released: Set[UUID],
  )
  private case class Crash(at: Int, applied: Boolean)
  private case class Faults(writes: Int, crash: Option[Crash], dead: Boolean)

  private enum Decision:
    case Apply, ApplyThenDie, DieFirst, Dead

  /** The process died. */
  case object Crashed extends RuntimeException("the process died")

  def make: UIO[InMemoryUserMoves] =
    for
      state <- Ref.make(State(
        moves = Map.empty,
        directory = Map.empty,
        written = Map.empty,
        pending = Set.empty,
        former = Vector.empty,
        released = Set.empty,
      ))
      faults <- Ref.make(Faults(writes = 0, crash = None, dead = false))
    yield InMemoryUserMoves(state, faults)
