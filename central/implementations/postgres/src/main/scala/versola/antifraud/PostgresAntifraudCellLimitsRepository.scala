package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.antifraud.{AntifraudCellLimits, AntifraudCellLimitsRepository, AntifraudCellOverride}
import versola.central.configuration.topology.CellId
import versola.util.postgres.BasicCodecs
import zio.{Task, ZLayer}

import java.time.Instant

class PostgresAntifraudCellLimitsRepository(xa: TransactorZIO) extends AntifraudCellLimitsRepository, BasicCodecs:

  private given DbCodec[Instant] = DbCodec.InstantCodec
  private given DbCodec[CellId] = DbCodec.StringCodec.biMap(CellId(_), identity[String])
  private given DbCodec[AntifraudCellLimits] = jsonBCodec[AntifraudCellLimits]

  override def find(cell: CellId): Task[Option[AntifraudCellLimits]] =
    xa.connectMeasured("find-antifraud-cell-limits"):
      sql"SELECT limits FROM antifraud_cell_limits WHERE cell_id = $cell".query[AntifraudCellLimits].run().headOption

  override def all: Task[List[AntifraudCellOverride]] =
    xa.connectMeasured("list-antifraud-cell-limits"):
      sql"SELECT cell_id, limits FROM antifraud_cell_limits ORDER BY cell_id".query[(CellId, AntifraudCellLimits)].run().toList
        .map((cell, limits) => AntifraudCellOverride(cellId = cell, limits = limits))

  override def put(cell: CellId, limits: AntifraudCellLimits, actor: String, at: Instant): Task[Unit] =
    xa.connectMeasured("put-antifraud-cell-limits"):
      sql"""
        INSERT INTO antifraud_cell_limits (cell_id, limits, updated_by, updated_at) VALUES ($cell, $limits, $actor, $at)
        ON CONFLICT (cell_id) DO UPDATE SET limits = EXCLUDED.limits, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
      """.update.run()
      ()

  override def delete(cell: CellId): Task[Boolean] =
    xa.connectMeasured("delete-antifraud-cell-limits"):
      sql"DELETE FROM antifraud_cell_limits WHERE cell_id = $cell".update.run() > 0

object PostgresAntifraudCellLimitsRepository:
  val live: ZLayer[TransactorZIO, Nothing, AntifraudCellLimitsRepository] =
    ZLayer.fromFunction(PostgresAntifraudCellLimitsRepository(_))
