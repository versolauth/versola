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

  override def create(rebalance: CellRebalance): Task[Boolean] =
    xa.connectMeasured("create-cell-rebalance"):
      // the unique index on the cell of a running rebalance is the guard: a second one is not inserted
      sql"""INSERT INTO cell_rebalances (id, from_cell, to_cell, requested, started, state, created_at, updated_at)
            VALUES (${rebalance.id}, ${rebalance.fromCell}, ${rebalance.toCell}, ${rebalance.requested}, ${rebalance.started},
                    ${rebalance.state}, ${rebalance.createdAt}, ${rebalance.updatedAt})
            ON CONFLICT DO NOTHING""".update.run() > 0

  override def list(limit: Int): Task[Vector[CellRebalanceStatus]] =
    xa.connectMeasured("list-cell-rebalances"):
      val rebalances = sql"""SELECT id, from_cell, to_cell, requested, started, state, created_at, updated_at
                             FROM cell_rebalances ORDER BY created_at DESC, id LIMIT $limit""".query[CellRebalance].run()
      val counts =
        if rebalances.isEmpty then Vector.empty
        else
          sql"""SELECT rebalance_id, phase, COUNT(*) FROM user_moves
                WHERE rebalance_id IN (SELECT id FROM cell_rebalances ORDER BY created_at DESC, id LIMIT $limit)
                  AND phase IN ('done', 'failed') GROUP BY rebalance_id, phase""".query[Counted].run()
      rebalances.map: rebalance =>
        def of(phase: String) = counts.find(count => count.rebalanceId == rebalance.id && count.phase == phase).fold(0L)(_.total)
        CellRebalanceStatus(rebalance = rebalance, moved = of("done"), failed = of("failed"))

  override def running: Task[Vector[CellRebalance]] =
    xa.connectMeasured("running-cell-rebalances"):
      sql"""SELECT id, from_cell, to_cell, requested, started, state, created_at, updated_at
            FROM cell_rebalances WHERE state = 'running' ORDER BY created_at, id""".query[CellRebalance].run()

  override def stop(id: UUID, now: Instant): Task[Boolean] =
    xa.connectMeasured("stop-cell-rebalance"):
      sql"UPDATE cell_rebalances SET state = 'stopped', updated_at = $now WHERE id = $id AND state = 'running'".update.run() > 0

  override def finishIfComplete(id: UUID, now: Instant): Task[Boolean] =
    xa.connectMeasured("finish-cell-rebalance"):
      sql"""UPDATE cell_rebalances SET state = 'done', updated_at = $now
            WHERE id = $id AND state = 'running' AND started >= requested
              AND NOT EXISTS (SELECT 1 FROM user_moves WHERE rebalance_id = $id AND phase NOT IN ('done', 'failed'))""".update.run() > 0

  override def finishIfExhausted(id: UUID, now: Instant, retryBefore: Instant): Task[Boolean] =
    xa.connectMeasured("finish-exhausted-cell-rebalance"):
      // the candidates are those of `UserMoveRepository.startMove`; a user that fails in this rebalance is not offered to it again
      sql"""UPDATE cell_rebalances r SET state = 'done', updated_at = $now
            WHERE r.id = $id AND r.state = 'running'
              AND NOT EXISTS (SELECT 1 FROM user_moves WHERE rebalance_id = $id AND phase NOT IN ('done', 'failed'))
              AND NOT EXISTS (
                SELECT 1 FROM user_directory d LEFT JOIN user_moves m ON m.user_id = d.user_id
                WHERE d.cell_id = r.from_cell
                  AND (m.user_id IS NULL OR m.phase = 'done'
                       OR (m.phase = 'failed' AND m.updated_at <= $retryBefore AND m.rebalance_id IS DISTINCT FROM $id)))""".update.run() > 0

object PostgresCellRebalanceRepository:
  val live: ZLayer[TransactorZIO, Nothing, CellRebalanceRepository] =
    ZLayer.fromFunction(PostgresCellRebalanceRepository(_))
