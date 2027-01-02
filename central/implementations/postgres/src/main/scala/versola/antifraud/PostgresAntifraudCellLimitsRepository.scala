package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.antifraud.{AntifraudCellLimits, AntifraudCellLimitsRepository, AntifraudCellOverride}
import versola.central.configuration.topology.CellId
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.{Duration, Task, ZIO, ZLayer, durationInt}

import java.sql.SQLException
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

  override def put(cell: CellId, limits: AntifraudCellLimits, actor: String, at: Instant): Task[Boolean] =
    xa.transactMeasured("put-antifraud-cell-limits"):
      // The insert takes the cell's row `FOR KEY SHARE` (the foreign key), which a deletion of the cell holds `FOR UPDATE` until it commits: the wait is
      // bounded, and a cell that is gone by then is a foreign key violation, which is the answer "not registered".
      // The bound on the wait and the insert are one message ([[Pipeline]]); the violation is raised by the insert, as it was when it was sent alone.
      Pipeline.run(
        List(
          Step.update(sql"SET LOCAL lock_timeout = ${SqlLiteral(PostgresAntifraudCellLimitsRepository.LockTimeout.toMillis.toString)}"),
          Step.update(sql"""
            INSERT INTO antifraud_cell_limits (cell_id, limits, updated_by, updated_at) VALUES ($cell, $limits, $actor, $at)
            ON CONFLICT (cell_id) DO UPDATE SET limits = EXCLUDED.limits, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
          """),
        ),
      )
      true
    .catchSome:
      case error if PostgresAntifraudCellLimitsRepository.isForeignKeyViolation(error) => ZIO.succeed(false)

  override def delete(cell: CellId): Task[Boolean] =
    xa.connectMeasured("delete-antifraud-cell-limits"):
      sql"DELETE FROM antifraud_cell_limits WHERE cell_id = $cell".update.run() > 0

object PostgresAntifraudCellLimitsRepository:
  /** How long a write waits for a deletion of the cell that holds its row. */
  val LockTimeout: Duration = 3.seconds

  private val ForeignKeyViolationSqlState = "23503"

  private def isForeignKeyViolation(t: Throwable): Boolean = t match
    case sql: SQLException => sql.getSQLState == ForeignKeyViolationSqlState
    case _ => Option(t.getCause).exists(isForeignKeyViolation)

  val live: ZLayer[TransactorZIO, Nothing, AntifraudCellLimitsRepository] =
    ZLayer.fromFunction(PostgresAntifraudCellLimitsRepository(_))
