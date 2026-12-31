package versola.users

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.topology.CellId
import versola.central.users.{CellRebalance, CellRebalanceRepository, CellRebalanceStatus, RebalanceState}
import versola.util.postgres.BasicCodecs
import zio.{Task, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresCellRebalanceRepository(xa: TransactorZIO) extends CellRebalanceRepository, BasicCodecs:

  given DbCodec[CellId] = DbCodec.StringCodec.biMap(CellId(_), identity[String])
  given DbCodec[Instant] = DbCodec.InstantCodec
  given DbCodec[RebalanceState] =
    DbCodec.StringCodec.biMap(code => RebalanceState.from(code).fold(message => throw IllegalStateException(message), identity), _.code)
  given DbCodec[CellRebalance] = DbCodec.derived

  private case class Counted(rebalanceId: UUID, phase: String, total: Long) derives DbCodec

  /** A row as listed: the rebalance and what it stored when it ended; null for one that is running, or ended before the numbers were stored. */
  private case class Listed(
      id: UUID,
      fromCell: CellId,
      toCell: Option[CellId],
      requested: Int,
      started: Int,
      state: RebalanceState,
      createdAt: Instant,
      updatedAt: Instant,
      moved: Option[Long],
      failed: Option[Long],
  ) derives DbCodec:
    def rebalance: CellRebalance = CellRebalance(id, fromCell, toCell, requested, started, state, createdAt, updatedAt)

  override def create(rebalance: CellRebalance): Task[Boolean] =
    xa.connectMeasured("create-cell-rebalance"):
      // the unique index on the cell of a running rebalance is the guard: a second one is not inserted
      sql"""INSERT INTO cell_rebalances (id, from_cell, to_cell, requested, started, state, created_at, updated_at)
            VALUES (${rebalance.id}, ${rebalance.fromCell}, ${rebalance.toCell}, ${rebalance.requested}, ${rebalance.started},
                    ${rebalance.state}, ${rebalance.createdAt}, ${rebalance.updatedAt})
            ON CONFLICT DO NOTHING""".update.run() > 0

  override def list(limit: Int): Task[Vector[CellRebalanceStatus]] =
    xa.connectMeasured("list-cell-rebalances"):
      val rows = sql"""SELECT id, from_cell, to_cell, requested, started, state, created_at, updated_at, moved, failed
                       FROM cell_rebalances ORDER BY created_at DESC, id LIMIT $limit""".query[Listed].run()
      statusesOf(rows)

  override def listRunning: Task[Vector[CellRebalanceStatus]] =
    xa.connectMeasured("list-running-cell-rebalances"):
      val rows = sql"""SELECT id, from_cell, to_cell, requested, started, state, created_at, updated_at, moved, failed
                       FROM cell_rebalances WHERE state = 'running' ORDER BY created_at, id""".query[Listed].run()
      statusesOf(rows)

  /** The moves are counted for the rebalances that need it: those that are running, and those that ended with no numbers stored. */
  private def statusesOf(rows: Vector[Listed])(using DbCon): Vector[CellRebalanceStatus] =
    val unstored = rows.filter(row => row.state == RebalanceState.Running || row.moved.isEmpty || row.failed.isEmpty).map(_.id).toList
    val counts =
      if unstored.isEmpty then Vector.empty
      else
        sql"""SELECT rebalance_id, phase, COUNT(*) FROM user_moves
              WHERE rebalance_id = ANY($unstored) AND phase IN ('done', 'failed') GROUP BY rebalance_id, phase""".query[Counted].run()
    rows.map: row =>
      def of(phase: String) = counts.find(count => count.rebalanceId == row.id && count.phase == phase).fold(0L)(_.total)
      val stored = Option.when(row.state != RebalanceState.Running)(row.moved.zip(row.failed)).flatten
      val (moved, failed) = stored.getOrElse((of("done"), of("failed")))
      CellRebalanceStatus(rebalance = row.rebalance, moved = moved, failed = failed)

  override def running: Task[Vector[CellRebalance]] =
    xa.connectMeasured("running-cell-rebalances"):
      sql"""SELECT id, from_cell, to_cell, requested, started, state, created_at, updated_at
            FROM cell_rebalances WHERE state = 'running' ORDER BY created_at, id""".query[CellRebalance].run()

  /** What the rebalance moved and what failed in it, written when it leaves `running`, so that a finished one is not counted again whenever it is listed. Not
    * written while one of its moves is unfinished (a stopped rebalance lets the moves in flight finish): until the last of them ends they are counted when
    * read, and the move that ends last stores them (`PostgresUserMoveRepository.settleEnded`). */
  private def storeCounts(id: UUID)(using DbCon): Unit =
    sql"""UPDATE cell_rebalances SET
            moved = (SELECT COUNT(*) FROM user_moves WHERE rebalance_id = $id AND phase = 'done'),
            failed = (SELECT COUNT(*) FROM user_moves WHERE rebalance_id = $id AND phase = 'failed')
          WHERE id = $id AND state <> 'running'
            AND NOT EXISTS (SELECT 1 FROM user_moves WHERE rebalance_id = $id AND phase NOT IN ('done', 'failed'))""".update.run()
    ()

  override def stop(id: UUID, now: Instant): Task[Boolean] =
    xa.transactMeasured("stop-cell-rebalance"):
      val stopped = sql"UPDATE cell_rebalances SET state = 'stopped', updated_at = $now WHERE id = $id AND state = 'running'".update.run() > 0
      if stopped then storeCounts(id)
      stopped

  override def finishIfComplete(id: UUID, now: Instant): Task[Boolean] =
    xa.transactMeasured("finish-cell-rebalance"):
      val finished =
        sql"""UPDATE cell_rebalances SET state = 'done', updated_at = $now
                           WHERE id = $id AND state = 'running' AND started >= requested
                             AND NOT EXISTS (SELECT 1 FROM user_moves WHERE rebalance_id = $id AND phase NOT IN ('done', 'failed'))""".update.run() > 0
      if finished then storeCounts(id)
      finished

  override def finishIfExhausted(id: UUID, now: Instant): Task[Boolean] =
    xa.transactMeasured("finish-exhausted-cell-rebalance"):
      // that the cell has nobody left to take is the caller's to say (`UserMoveRepository.startRebalanceMove`, which has just walked the cell): a check
      // of it here would hash every user of the cell against the moves. `user_moves_open_rebalance_idx` holds the unfinished moves of a rebalance.
      val finished =
        sql"""UPDATE cell_rebalances SET state = 'done', updated_at = $now
                           WHERE id = $id AND state = 'running'
                             AND NOT EXISTS (SELECT 1 FROM user_moves WHERE rebalance_id = $id AND phase NOT IN ('done', 'failed'))""".update.run() > 0
      if finished then storeCounts(id)
      finished

object PostgresCellRebalanceRepository:
  val live: ZLayer[TransactorZIO, Nothing, CellRebalanceRepository] =
    ZLayer.fromFunction(PostgresCellRebalanceRepository(_))
