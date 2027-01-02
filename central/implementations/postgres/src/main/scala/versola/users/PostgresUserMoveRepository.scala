package versola.users

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.topology.CellId
import versola.central.users.{
  CellDepartures,
  DepartureWindow,
  FlipResult,
  FormerCell,
  MoveBlocker,
  MoveBlockers,
  MoveError,
  MovePhase,
  MoveReason,
  MoveStart,
  RebalanceStart,
  UserId,
  UserMove,
  UserMoveRepository,
}
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.{Duration, Task, ZLayer, durationInt}

import java.time.Instant
import java.util.UUID
import scala.annotation.tailrec

class PostgresUserMoveRepository(xa: TransactorZIO, bounds: UserMoveRepository.CandidateBounds) extends UserMoveRepository, BasicCodecs:

  given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  given DbCodec[CellId] = DbCodec.StringCodec.biMap(CellId(_), identity[String])
  given DbCodec[Instant] = DbCodec.InstantCodec
  given DbCodec[MovePhase] =
    DbCodec.StringCodec.biMap(code => MovePhase.from(code).fold(message => throw IllegalStateException(message), identity), _.code)
  given DbCodec[MoveReason] =
    DbCodec.StringCodec.biMap(code => MoveReason.from(code).fold(message => throw IllegalStateException(message), identity), _.code)
  given DbCodec[UserMove] = DbCodec.derived
  given DbCodec[FormerCell] = DbCodec.derived

  private case class Ends(fromCell: CellId, toCell: CellId) derives DbCodec
  private case class PhaseCount(phase: MovePhase, total: Long) derives DbCodec
  private case class CellCount(cell: CellId, total: Long) derives DbCodec
  private case class DepartureCount(users: Long, latest: Option[Instant], rows: Long) derives DbCodec
  private case class WindowCount(users: Long, earliest: Option[Instant], latest: Option[Instant]) derives DbCodec
  private case class RebalanceProgress(requested: Int, started: Int, state: String) derives DbCodec
  private case class Blocked(userId: UserId, error: String) derives DbCodec

  /** How a walk over the cell's users ended: on a candidate, at the end of the cell's ids, or after its batches were used up. */
  private enum Walk:
    case Found(user: UserId)
    case End
    case GaveUp

  private case class Batch(found: Option[UserId], last: Option[UserId], size: Int) derives DbCodec

  /** A step of a move does not wait longer than [[PostgresUserMoveRepository.StepLockTimeout]] for a row another transaction holds (the user's row
    * of the directory, the row of a rebalance): it fails and is tried again as any failed step is. A statement that waits for a lock cannot be
    * interrupted, so without the bound an instance that is stopping could not end the lease of the move before it is gone, and the move would
    * wait out the lease. For this transaction only. */
  private def boundLockWait: Step[Int] =
    Step.update(sql"SET LOCAL lock_timeout = ${SqlLiteral(PostgresUserMoveRepository.StepLockTimeout.toMillis.toString)}")

  override def find(userId: UserId): Task[Option[UserMove]] =
    xa.connectMeasured("find-user-move"):
      sql"""SELECT user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, departed_at, move_id, digest, live_at, failures
            FROM user_moves WHERE user_id = $userId""".query[UserMove].run().headOption

  override def holdsWrites(userId: UserId): Task[Boolean] =
    xa.connectMeasured("user-move-holds-writes"):
      sql"""SELECT COUNT(*) FROM user_moves
            WHERE user_id = $userId AND phase NOT IN ('done', 'failed', 'kept')
              AND NOT (phase = 'abandoning' AND source_released_at IS NOT NULL)""".query[Long].run().head > 0

  /** The row of a new move in place of a finished or abandoned one; nothing when the move of the user is unfinished. */
  private def upsert(move: UserMove)(using DbCon): Boolean =
    // the next move of a user whose last one failed goes on counting the failures in a row; one an administrator starts counts anew, which is how a
    // user a drain no longer takes (`UserMove.BlockedAfter`) is given back to it
    val keepsFailures = move.reason != MoveReason.Admin
    sql"""INSERT INTO user_moves (user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before,
                                  departed_at, move_id, digest, live_at, failures)
          VALUES (${move.userId}, ${move.fromCell}, ${move.toCell}, ${move.phase}, ${move.startedAt}, ${move.updatedAt}, ${move.attempts},
                  ${move.error}, ${move.reason}, ${move.notBefore}, ${move.departedAt}, ${move.moveId}, ${move.digest}, ${move.liveAt}, ${move.failures})
          ON CONFLICT (user_id) DO UPDATE SET
            from_cell = EXCLUDED.from_cell, to_cell = EXCLUDED.to_cell, phase = EXCLUDED.phase, started_at = EXCLUDED.started_at,
            updated_at = EXCLUDED.updated_at, attempts = EXCLUDED.attempts, error = EXCLUDED.error, reason = EXCLUDED.reason,
            not_before = EXCLUDED.not_before, departed_at = EXCLUDED.departed_at, move_id = EXCLUDED.move_id, digest = EXCLUDED.digest, live_at = EXCLUDED.live_at,
            rebalance_id = NULL, source_released_at = NULL,
            failures = CASE WHEN $keepsFailures AND user_moves.phase = 'failed' THEN user_moves.failures ELSE 0 END
          WHERE user_moves.phase IN ('done', 'failed')""".update.run() > 0

  /** The target's row, locked `FOR SHARE`: kept until this transaction ends, so that a retirement of the target (which locks the row `FOR UPDATE`, and
    * so waits for this transaction, or has committed and is seen here) cannot be decided between this check and the move being recorded.
    * Lock order: see [[versola.central.configuration.topology.TopologyRepository.createCell]]; only this one row of `cells` is locked. */
  private def targetOf(to: CellId)(using DbCon): MoveStart =
    // the count is a statement of its own after the lock, in the same message ([[Pipeline]]); for a target that is gone it is not looked at
    val row = Step.query[String](sql"SELECT id FROM cells WHERE id = $to FOR SHARE")
    val retiring = Step.query[Long](sql"SELECT COUNT(*) FROM cell_retirements WHERE cell_id = $to")
    val found = Pipeline.run(List(row, retiring))
    if found(row).isEmpty then MoveStart.TargetGone
    else if found(retiring).head > 0 then MoveStart.TargetRetiring
    else MoveStart.Started

  /** The steps that look at the target without a lock: for a refusal before work that is not worth doing for a target that is gone or retiring. It decides
    * nothing: a target seen open here may be retired a moment later, which [[targetOf]], taken right before the move is recorded, is what guards. */
  private def targetSeen(to: CellId): (Step[Vector[String]], Step[Vector[Long]]) =
    (Step.query[String](sql"SELECT id FROM cells WHERE id = $to"), Step.query[Long](sql"SELECT COUNT(*) FROM cell_retirements WHERE cell_id = $to"))

  override def start(move: UserMove): Task[MoveStart] =
    xa.transactMeasured("start-user-move"):
      targetOf(move.toCell) match
        case MoveStart.Started => if upsert(move) then MoveStart.Started else MoveStart.InProgress
        case refused => refused

  override def claimDue(now: Instant, limit: Int, lease: Duration): Task[Vector[UserMove]] =
    val leasedUntil = now.plus(lease)
    xa.connectMeasured("claim-due-user-moves"):
      sql"""UPDATE user_moves SET not_before = $leasedUntil
            WHERE user_id IN (
              SELECT user_id FROM user_moves
              WHERE phase NOT IN ('done', 'failed') AND not_before <= $now
              ORDER BY not_before, started_at, user_id
              LIMIT $limit
              FOR UPDATE SKIP LOCKED
            )
            RETURNING user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, departed_at, move_id, digest, live_at, failures"""
        .returning[UserMove].run()

  override def markDeparted(userId: UserId, moveId: UUID, now: Instant, notBefore: Instant): Task[Boolean] =
    xa.connectMeasured("mark-user-move-departed"):
      sql"""UPDATE user_moves SET departed_at = $now, updated_at = $now, not_before = $notBefore
            WHERE user_id = $userId AND move_id = $moveId AND phase = 'leaving'""".update.run() > 0

  override def advance(userId: UserId, moveId: UUID, from: MovePhase, to: MovePhase, now: Instant, notBefore: Instant): Task[Boolean] =
    xa.transactMeasured("advance-user-move"):
      // a move that ends well ends the failures in a row: the row says so itself, not only the next move of the user
      val endsFailures = to == MovePhase.Done
      val bound = boundLockWait
      val move = Step.query[Option[UUID]](
        sql"""UPDATE user_moves SET phase = ${to.code}, updated_at = $now, attempts = 0, error = NULL, not_before = $notBefore,
                                  failures = CASE WHEN $endsFailures THEN 0 ELSE failures END
                           WHERE user_id = $userId AND move_id = $moveId AND phase = ${from.code}
                           RETURNING rebalance_id""",
      )
      // the bound on the wait and the update are one message ([[Pipeline]])
      val advanced = Pipeline.run(List(bound, move))(move)
      if to == MovePhase.Done || to == MovePhase.Failed then advanced.flatten.foreach(settleEnded)
      advanced.nonEmpty

  /** A move of the rebalance `id` has just ended, in this transaction. When the rebalance ended before it (it was stopped with moves in flight) and this was
    * the last of them, what it moved and what failed is stored now, as it is for a rebalance that ends with none in flight: counted when read, the numbers
    * of an ended rebalance would fall with each of its users that is moved again (a user has one row of `user_moves`).
    *
    * The row of the rebalance is locked first, in a statement of its own: two moves that end at once each see the other as unfinished, and so does a stop
    * that commits meanwhile; the one that takes the lock second counts in a statement that begins after the first committed. Lock order: a row of
    * `user_moves`, then the row of `cell_rebalances`, as [[startMove]] takes them. */
  private def settleEnded(id: UUID)(using DbCon): Unit =
    // One message ([[Pipeline]]): the lock, then the update as a statement of its own, which begins after the lock is held and so counts what
    // was committed while it was waited for. What the lock was taken to read (the rebalance has ended and stored nothing yet) is a condition of
    // the update: the row cannot change under the lock, so it is the same answer.
    val locked = Step.run(sql"SELECT 1 FROM cell_rebalances WHERE id = $id FOR UPDATE")
    val settle = Step.update(sql"""UPDATE cell_rebalances SET
              moved = (SELECT COUNT(*) FROM user_moves WHERE rebalance_id = $id AND phase = 'done'),
              failed = (SELECT COUNT(*) FROM user_moves WHERE rebalance_id = $id AND phase = 'failed')
            WHERE id = $id AND state <> 'running' AND moved IS NULL
              AND NOT EXISTS (SELECT 1 FROM user_moves WHERE rebalance_id = $id AND phase NOT IN ('done', 'failed'))""")
    Pipeline.run(List(locked, settle))
    ()

  override def retry(
      userId: UserId,
      moveId: UUID,
      phase: MovePhase,
      attempts: Int,
      error: String,
      now: Instant,
      notBefore: Instant,
  ): Task[Boolean] =
    xa.connectMeasured("retry-user-move"):
      sql"""UPDATE user_moves SET attempts = $attempts, error = $error, updated_at = $now, not_before = $notBefore
            WHERE user_id = $userId AND move_id = $moveId AND phase = ${phase.code}""".update.run() > 0

  override def arrived(userId: UserId, moveId: UUID, digest: String, liveAt: Instant, now: Instant, notBefore: Instant): Task[Boolean] =
    xa.connectMeasured("arrived-user-move"):
      sql"""UPDATE user_moves SET phase = 'arrived', digest = $digest, live_at = $liveAt, updated_at = $now, attempts = 0, error = NULL, not_before = $notBefore
            WHERE user_id = $userId AND move_id = $moveId AND phase = 'exported'""".update.run() > 0

  override def redelivered(userId: UserId, moveId: UUID, digest: String, now: Instant, notBefore: Instant): Task[Boolean] =
    xa.connectMeasured("redelivered-user-move"):
      sql"""UPDATE user_moves SET digest = $digest, updated_at = $now, not_before = $notBefore
            WHERE user_id = $userId AND move_id = $moveId AND phase = 'arrived'""".update.run() > 0

  override def unpark(userId: UserId, moveId: UUID, now: Instant): Task[Boolean] =
    xa.connectMeasured("unpark-user-move"):
      sql"""UPDATE user_moves SET not_before = $now, updated_at = $now
            WHERE user_id = $userId AND move_id = $moveId AND phase = 'flipped'""".update.run() > 0

  override def redeliveredFlipped(userId: UserId, moveId: UUID, digest: String, liveAt: Instant, now: Instant): Task[Boolean] =
    xa.connectMeasured("redelivered-flipped-user-move"):
      sql"""UPDATE user_moves SET digest = $digest, live_at = $liveAt, updated_at = $now, attempts = 0, error = NULL, not_before = $now
            WHERE user_id = $userId AND move_id = $moveId AND phase = 'flipped'""".update.run() > 0

  override def beginAbandon(userId: UserId, moveId: UUID, from: MovePhase, error: String, now: Instant, notBefore: Instant): Task[Boolean] =
    xa.connectMeasured("begin-abandon-user-move"):
      // the phase is named twice on purpose: what the caller saw, and the phases a move may still be given up from; a flipped
      // move is never rolled back whatever the caller believed
      sql"""UPDATE user_moves SET phase = 'abandoning', error = $error, updated_at = $now, not_before = $notBefore
            WHERE user_id = $userId AND move_id = $moveId AND phase = ${from.code} AND phase IN ('leaving', 'exported', 'arrived')""".update.run() > 0

  override def sourceReleased(userId: UserId, moveId: UUID, now: Instant): Task[Unit] =
    xa.connectMeasured("source-released-user-move"):
      sql"""UPDATE user_moves SET source_released_at = $now
            WHERE user_id = $userId AND move_id = $moveId AND phase = 'abandoning' AND source_released_at IS NULL""".update.run()
      ()

  override def abandoned(userId: UserId, moveId: UUID, now: Instant): Task[Boolean] =
    xa.transactMeasured("abandoned-user-move"):
      // a move given up because a cell was out of reach says nothing of the user, and is not one of the failures in a row
      val uncounted = MoveError.uncounted.toList.sorted
      val bound = boundLockWait
      val move = Step.query[Option[UUID]](sql"""UPDATE user_moves SET phase = 'failed', updated_at = $now,
                                failures = failures + CASE WHEN error = ANY($uncounted) THEN 0 ELSE 1 END
                         WHERE user_id = $userId AND move_id = $moveId AND phase = 'abandoning'
                         RETURNING rebalance_id""")
      // the bound on the wait and the update are one message ([[Pipeline]])
      val failed = Pipeline.run(List(bound, move))(move)
      failed.flatten.foreach(settleEnded)
      failed.nonEmpty

  override def release(userId: UserId, moveId: UUID, leasedUntil: Instant, now: Instant): Task[Boolean] =
    xa.connectMeasured("release-user-move"):
      sql"""UPDATE user_moves SET not_before = $now
            WHERE user_id = $userId AND move_id = $moveId AND phase NOT IN ('done', 'failed') AND not_before = $leasedUntil""".update.run() > 0

  override def renew(userId: UserId, moveId: UUID, leasedUntil: Instant, until: Instant): Task[Boolean] =
    xa.connectMeasured("renew-user-move"):
      sql"""UPDATE user_moves SET not_before = $until
            WHERE user_id = $userId AND move_id = $moveId AND phase NOT IN ('done', 'failed') AND not_before = $leasedUntil""".update.run() > 0

  override def flip(userId: UserId, moveId: UUID, now: Instant, notBefore: Instant): Task[FlipResult] =
    xa.transactMeasured("flip-user-move"):
      val bound = boundLockWait
      val row = Step.query[Ends](
        sql"SELECT from_cell, to_cell FROM user_moves WHERE user_id = $userId AND move_id = $moveId AND phase = 'arrived' FOR UPDATE",
      )
      // the bound on the wait and the lock are one message ([[Pipeline]]); what is written depends on the row, and follows in two more
      val ends = Pipeline.run(List(bound, row))(row).headOption
      ends match
        case None => FlipResult.NotArrived
        case Some(Ends(from, to)) =>
          val named = sql"UPDATE user_directory SET cell_id = $to WHERE user_id = $userId AND cell_id = $from".update.run()
          if named == 0 then FlipResult.NotInSource
          else
            Pipeline.run(
              List(
                Step.update(sql"""UPDATE user_moves SET phase = 'flipped', updated_at = $now, attempts = 0, error = NULL, not_before = $notBefore
                  WHERE user_id = $userId AND move_id = $moveId"""),
                // the user's audit history stays in the cell they left: the same transaction names that cell
                Step.update(sql"INSERT INTO user_former_cells (user_id, cell_id, left_at) VALUES ($userId, $from, $now)"),
              ),
            )
            FlipResult.Flipped

  override def formerCells(userId: UserId, since: Instant, limit: Int): Task[Vector[FormerCell]] =
    xa.connectMeasured("find-user-former-cells"):
      sql"""SELECT cell_id, left_at FROM user_former_cells
            WHERE user_id = $userId AND left_at >= $since ORDER BY left_at DESC, cell_id LIMIT $limit""".query[FormerCell].run()

  override def departuresOf(cell: CellId, since: Instant, cap: Int): Task[Option[CellDepartures]] =
    xa.connectMeasured("find-user-former-cell-departures"):
      // newest first by the (cell_id, left_at) index, and no more than cap + 1 rows, which are counted here and not sent to the service
      val limit = cap + 1
      sql"""WITH newest AS (
              SELECT user_id, left_at FROM user_former_cells
              WHERE cell_id = $cell AND left_at >= $since ORDER BY left_at DESC LIMIT $limit
            ), numbered AS (
              SELECT user_id, left_at, ROW_NUMBER() OVER (ORDER BY left_at DESC) AS n FROM newest
            )
            SELECT COUNT(DISTINCT user_id) FILTER (WHERE n <= $cap), MAX(left_at), COUNT(*) FROM numbered"""
        .query[DepartureCount].run().headOption.flatMap: counted =>
          counted.latest.map(latest => CellDepartures(users = counted.users, lastLeftAt = latest, more = counted.rows > cap))

  override def departureWindow(cell: CellId, since: Instant, cap: Int): Task[Option[DepartureWindow]] =
    xa.connectMeasured("find-user-departure-window"):
      // newest first by the (cell_id, left_at) index and no more than `cap` rows, so a drain that moved millions costs a bounded read
      sql"""SELECT COUNT(DISTINCT user_id), MIN(left_at), MAX(left_at)
            FROM (SELECT user_id, left_at FROM user_former_cells WHERE cell_id = $cell AND left_at >= $since ORDER BY left_at DESC LIMIT $cap) newest"""
        .query[WindowCount].run().headOption.flatMap: counted =>
          counted.earliest.zip(counted.latest).map((earliest, latest) =>
            DepartureWindow(users = counted.users, firstLeftAt = earliest, lastLeftAt = latest),
          )

  override def pruneFormerCells(before: Instant, limit: Int): Task[Int] =
    xa.connectMeasured("prune-user-former-cells"):
      sql"""DELETE FROM user_former_cells WHERE ctid IN (
              SELECT ctid FROM user_former_cells WHERE left_at < $before ORDER BY left_at LIMIT $limit)""".update.run()

  override def releaseOrphans(limit: Int): Task[Int] =
    xa.connectMeasured("release-orphaned-users"):
      // one statement, so that the rows that name the users go together with the directory row; the data-modifying parts run whether or not they are read
      // the users are found cell by cell, each by a bounded range of `user_directory_cell_idx`: joined to the cells as a set, the planner reads the
      // whole directory, on every pass and for ever after the first order, since the row of an emptied cell stays
      sql"""WITH doomed AS (
              SELECT held.user_id FROM retired_cells r
              CROSS JOIN LATERAL (
                SELECT d.user_id FROM user_directory d WHERE d.cell_id = r.cell_id LIMIT $limit FOR UPDATE SKIP LOCKED
              ) held
              WHERE r.release_ordered_at IS NOT NULL
              LIMIT $limit
            ),
            gone_identifiers AS (DELETE FROM identifier_directory WHERE user_id IN (SELECT user_id FROM doomed)),
            gone_events AS (DELETE FROM user_outbox WHERE user_id IN (SELECT user_id FROM doomed)),
            gone AS (DELETE FROM user_directory WHERE user_id IN (SELECT user_id FROM doomed) RETURNING user_id)
            SELECT COUNT(*) FROM gone""".query[Long].run().head.toInt

  override def list(cell: Option[CellId], phase: Option[MovePhase], limit: Int): Task[Vector[UserMove]] =
    xa.connectMeasured("list-user-moves"):
      (cell, phase.map(_.code)) match
        case (None, None) =>
          sql"""SELECT user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, departed_at, move_id, digest, live_at, failures
                FROM user_moves ORDER BY started_at DESC, user_id LIMIT $limit""".query[UserMove].run()
        case (Some(cell), None) =>
          sql"""SELECT user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, departed_at, move_id, digest, live_at, failures
                FROM user_moves WHERE from_cell = $cell OR to_cell = $cell
                ORDER BY started_at DESC, user_id LIMIT $limit""".query[UserMove].run()
        case (None, Some(code)) =>
          sql"""SELECT user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, departed_at, move_id, digest, live_at, failures
                FROM user_moves WHERE phase = $code ORDER BY started_at DESC, user_id LIMIT $limit""".query[UserMove].run()
        case (Some(cell), Some(code)) =>
          sql"""SELECT user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, departed_at, move_id, digest, live_at, failures
                FROM user_moves WHERE (from_cell = $cell OR to_cell = $cell) AND phase = $code
                ORDER BY started_at DESC, user_id LIMIT $limit""".query[UserMove].run()

  override def countUnfinishedByPhase: Task[Map[MovePhase, Long]] =
    xa.connectMeasured("count-user-moves-by-phase"):
      sql"""SELECT phase, COUNT(*) FROM user_moves
            WHERE phase NOT IN ('done', 'failed') GROUP BY phase""".query[PhaseCount].run()
        .map(count => count.phase -> count.total).toMap

  override def unfinishedFromCounts: Task[Map[CellId, Long]] =
    xa.connectMeasured("count-user-moves-from-cells"):
      sql"""SELECT from_cell, COUNT(*) FROM user_moves
            WHERE phase NOT IN ('done', 'failed') GROUP BY from_cell""".query[CellCount].run()
        .map(count => count.cell -> count.total).toMap

  override def unfinishedToCounts: Task[Map[CellId, Long]] =
    xa.connectMeasured("count-user-moves-to-cells"):
      sql"""SELECT to_cell, COUNT(*) FROM user_moves
            WHERE phase NOT IN ('done', 'failed') GROUP BY to_cell""".query[CellCount].run()
        .map(count => count.cell -> count.total).toMap

  override def involvesUnfinished(cell: CellId): Task[Boolean] =
    xa.connectMeasured("user-moves-involve-cell"):
      sql"""SELECT COUNT(*) FROM user_moves
            WHERE phase NOT IN ('done', 'failed') AND (from_cell = $cell OR to_cell = $cell)"""
        .query[Long].run().head > 0

  override def blockedIn(cell: CellId, limit: Int): Task[MoveBlockers] =
    val codes = MoveError.blocking.toList.sorted
    xa.connectMeasured("blocked-users-of-cell"):
      // `user_moves_failed_idx` holds the failed moves by the cell they left; the join keeps the users the directory still places there
      // the count and the first of them are one message ([[Pipeline]]), each statement with its own snapshot as when they were sent one by one
      val total = Step.query[Long](sql"""SELECT COUNT(*) FROM user_moves m JOIN user_directory d ON d.user_id = m.user_id AND d.cell_id = $cell
                        WHERE m.from_cell = $cell AND m.phase = 'failed' AND (m.error = ANY($codes) OR m.failures >= ${UserMove.BlockedAfter})""")
      val first =
        Step.query[Blocked](sql"""SELECT m.user_id, m.error FROM user_moves m JOIN user_directory d ON d.user_id = m.user_id AND d.cell_id = $cell
                        WHERE m.from_cell = $cell AND m.phase = 'failed' AND (m.error = ANY($codes) OR m.failures >= ${UserMove.BlockedAfter})
                        ORDER BY m.user_id LIMIT $limit""")
      val found = Pipeline.run(List(total, first))
      MoveBlockers(users = found(total).head, first = found(first).map(row => MoveBlocker(row.userId, row.error)))

  override def startDrain(
      from: CellId,
      to: CellId,
      moveId: UUID,
      cap: Int,
      now: Instant,
      retryBefore: Instant,
      point: UserId,
  ): Task[Option[UserId]] =
    xa.transactMeasured("start-drain-move"):
      startMove(MoveReason.Drain, rebalance = None, from, to, moveId, cap, now, retryBefore, point) match
        case RebalanceStart.Started(user) => Some(user)
        case _ => None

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
    xa.transactMeasured("start-rebalance-move"):
      startMove(MoveReason.Rebalance, Some(rebalanceId), from, to, moveId, cap, now, retryBefore, point)

  override def userIdRange(cell: CellId): Task[Option[(UserId, UserId)]] =
    xa.connectMeasured("user-id-range-of-cell"):
      // the first and the last entry of the cell in user_directory (cell_id, user_id). The range form and the order by the cell as well keep the planner off the
      // primary key: with `cell_id = $cell ORDER BY user_id [DESC] LIMIT 1` it walks the key and filters, which for a cell whose users are older than a
      // great many of another cell's reads all of those (469 ms for 4.3 million rows)
      // both ends are one message ([[Pipeline]])
      val smallest = Step.query[UserId](sql"""SELECT user_id FROM user_directory WHERE cell_id >= $cell AND cell_id <= $cell
                           ORDER BY cell_id, user_id LIMIT 1""")
      val largest = Step.query[UserId](sql"""SELECT user_id FROM user_directory WHERE cell_id >= $cell AND cell_id <= $cell
                          ORDER BY cell_id DESC, user_id DESC LIMIT 1""")
      val found = Pipeline.run(List(smallest, largest))
      found(smallest).headOption.zip(found(largest).headOption)

  /** The one place a move that is paced by cell is started, for the drain and for a rebalance: one at a time per cell across the
    * instances of central (so that the count below is the count the insert adds to), at most `cap` of this `reason` leaving the cell
    * unfinished, and the user taken in the order of the id from `point` on, wrapping to the start. */
  private def startMove(
      reason: MoveReason,
      rebalance: Option[UUID],
      from: CellId,
      to: CellId,
      moveId: UUID,
      cap: Int,
      now: Instant,
      retryBefore: Instant,
      point: UserId,
  )(using DbCon): RebalanceStart =
    val lockKey = s"drain:$from"
    // a user whose last move failed in this very rebalance is not taken again by it; the nil id is no rebalance's, so a drain skips nobody
    val thisRebalance = rebalance.getOrElse(UUID(0L, 0L))
    // One message ([[Pipeline]]), in this order: the lock of the cell's drains, the lock of the rebalance's row, then the reads that depend on being
    // held. Each is a statement of its own and takes its snapshot when it starts, after the locks before it.
    val locked = Step.run(sql"SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext($lockKey))) AS locked")
    val progress =
      rebalance.map(id => Step.query[RebalanceProgress](sql"SELECT requested, started, state FROM cell_rebalances WHERE id = $id FOR UPDATE"))
    // a move that is abandoned and whose source serves the user again costs the source nothing more: what is left of it is the target forgetting the
    // arrival, and a target that does not answer must not hold the cell's slots until it does
    val active = Step.query[Long](sql"""SELECT COUNT(*) FROM user_moves
                       WHERE from_cell = $from AND reason = ${reason.code} AND phase NOT IN ('done', 'failed')
                         AND NOT (phase = 'abandoning' AND source_released_at IS NOT NULL)""")
    // the target is looked at here without a lock, so that a target that is gone is refused before a search of the cell; the row is locked only once a user
    // is found (below), so that the search, which reads up to `rounds` batches, does not hold it against a change of the cell. The reads are sent
    // with the rest and not looked at when the rebalance or the cap already refuses.
    val (seenRow, seenRetiring) = targetSeen(to)
    val found = Pipeline.run(List(locked) ++ progress ++ List(active, seenRow, seenRetiring))
    val wanted = progress.forall: step =>
      found(step).headOption.exists(row => row.state == "running" && row.started < row.requested)
    val seen =
      if found(seenRow).isEmpty then MoveStart.TargetGone
      else if found(seenRetiring).head > 0 then MoveStart.TargetRetiring
      else MoveStart.Started
    if !wanted || found(active).head >= cap || seen != MoveStart.Started then RebalanceStart.NotStarted
    else
      // A bounded batch of the cell's directory rows from `start` on, in the order of the id, each joined to its move by the primary key, so that the cost
      // does not depend on how many moves the table has ever held (a join of the whole directory of the cell against it read all of them). The first of the
      // batch that may be moved is the candidate; when none is, the next batch begins after the batch's last row. The cell is a range and the order names it,
      // as in [[userIdRange]]: with `cell_id = $from ORDER BY user_id` the planner walks the primary key from `start` and filters, which past the last user of
      // the cell reads every newer user of every other cell.
      @tailrec def candidate(start: UserId, inclusive: Boolean, rounds: Int): Walk =
        if rounds == 0 then Walk.GaveUp
        else
          val batch = sql"""WITH nxt AS MATERIALIZED (
                              SELECT user_id FROM user_directory
                              WHERE cell_id >= $from AND cell_id <= $from AND user_id >= $start AND ($inclusive OR user_id > $start)
                              ORDER BY cell_id, user_id LIMIT ${bounds.batch}
                            )
                            SELECT (SELECT n.user_id FROM nxt n LEFT JOIN user_moves m ON m.user_id = n.user_id
                                    WHERE m.user_id IS NULL OR m.phase = 'done'
                                       OR (m.phase = 'failed' AND m.updated_at <= $retryBefore AND m.rebalance_id IS DISTINCT FROM $thisRebalance
                                           AND m.failures < ${UserMove.BlockedAfter})
                                    ORDER BY n.user_id LIMIT 1),
                                   (SELECT user_id FROM nxt ORDER BY user_id DESC LIMIT 1),
                                   (SELECT COUNT(*) FROM nxt)""".query[Batch].run().head
          batch.found match
            case Some(found) => Walk.Found(found)
            // the batch was the end of the cell's ids
            case None if batch.size < bounds.batch => Walk.End
            case None =>
              batch.last match
                case Some(last) => candidate(start = last, inclusive = false, rounds = rounds - 1)
                case None => Walk.End
      val first = UserId(UUID(0L, 0L))
      // The walk from the start of the cell's ids that ends on a short batch has read every user of the cell, so it is the one that says nobody is left; the
      // one from the point is only where to look first. A walk that used up its batches says nothing about the rest.
      val walk = candidate(start = point, inclusive = true, rounds = bounds.rounds) match
        case found: Walk.Found => found
        case _ => candidate(start = first, inclusive = true, rounds = bounds.rounds)
      walk match
        case Walk.End => RebalanceStart.Exhausted
        case Walk.GaveUp => RebalanceStart.NotStarted
        // the target's row is locked from here to the end of the transaction, so that a retirement of it is either seen now or waits for this move to be recorded
        case Walk.Found(_) if targetOf(to) != MoveStart.Started => RebalanceStart.NotStarted
        case Walk.Found(userId) =>
          val move = UserMove(
            userId = userId,
            fromCell = from,
            toCell = to,
            phase = MovePhase.Leaving,
            startedAt = now,
            updatedAt = now,
            attempts = 0,
            error = None,
            reason = reason,
            notBefore = now,
            departedAt = None,
            moveId = moveId,
            digest = None,
            liveAt = None,
            failures = 0,
          )
          if upsert(move) then
            rebalance.foreach: id =>
              Pipeline.run(
                List(
                  Step.update(sql"UPDATE user_moves SET rebalance_id = $id WHERE user_id = $userId"),
                  Step.update(sql"UPDATE cell_rebalances SET started = started + 1, updated_at = $now WHERE id = $id"),
                ),
              )
            RebalanceStart.Started(userId)
          else RebalanceStart.NotStarted

  override def releaseClaim(userId: UserId, from: CellId, createdBefore: Instant, now: Instant): Task[Boolean] =
    xa.transactMeasured("release-user-claim"):
      // The reads are one message ([[Pipeline]]): the lock of the user's directory row, then the two counts as statements of their own after it.
      val named = Step.query[UserId](sql"""SELECT user_id FROM user_directory
                        WHERE user_id = $userId AND cell_id = $from AND created_at <= $createdBefore FOR UPDATE""")
      val waiting = Step.query[Long](sql"SELECT COUNT(*) FROM user_outbox WHERE user_id = $userId")
      val abandoning = Step.query[Long](sql"SELECT COUNT(*) FROM user_moves WHERE user_id = $userId AND phase = 'abandoning'")
      val read = Pipeline.run(List(named, waiting, abandoning))
      if read(named).isEmpty || read(waiting).head > 0 || read(abandoning).head == 0 then false
      else
        val ended = Step.query[Option[UUID]](sql"""UPDATE user_moves SET phase = 'failed', error = ${MoveError.ClaimReleased}, updated_at = $now
              WHERE user_id = $userId AND phase = 'abandoning'
              RETURNING rebalance_id""")
        Pipeline
          .run(
            List(
              Step.update(sql"DELETE FROM identifier_directory WHERE user_id = $userId"),
              Step.update(sql"DELETE FROM user_directory WHERE user_id = $userId"),
              ended,
            ),
          )(ended).flatten.foreach(settleEnded)
        true

object PostgresUserMoveRepository:
  /** How long a step of a move waits for a row lock: well inside the time an instance has to stop (`VersolaApp.GracefulShutdownTimeout`), so that
    * what follows the wait, ending the lease, fits too. */
  val StepLockTimeout: Duration = 3.seconds

  val live: ZLayer[TransactorZIO, Nothing, UserMoveRepository] =
    ZLayer.fromFunction(PostgresUserMoveRepository(_, UserMoveRepository.Candidates))
