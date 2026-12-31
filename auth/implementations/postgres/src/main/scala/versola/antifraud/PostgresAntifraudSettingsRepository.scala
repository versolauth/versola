package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.json.JsonEncoder
import zio.{Duration, Task, ZLayer, durationInt}

import java.time.Instant

/** @param statementTimeout the longest one statement may take, on every method: the tuning store reads the row from a fiber
  *                         of its own, and a statement that hangs (a lock, a slow disk) would keep that fiber from ever
  *                         failing, so `antifraud_tuning_refresh_failed_total` would never move
  */
class PostgresAntifraudSettingsRepository(xa: TransactorZIO, statementTimeout: Duration = 10.seconds)
  extends AntifraudSettingsRepository,
    BasicCodecs:

  private given DbCodec[Instant] = DbCodec.InstantCodec
  private given DbCodec[Tuning] = jsonBCodec[Tuning](using Tuning.storedDecoder, JsonEncoder[Tuning])

  /** `SET LOCAL` lasts for the transaction, so a read is made in one as well. */
  /** The first statement of the message of a method ([[Pipeline]]): the limit holds for the statements that follow it in the same round trip. */
  private def timed(): Step[Unit] = Step.run(sql"SET LOCAL statement_timeout = ${SqlLiteral(s"'${statementTimeout.toMillis}ms'")}")

  private def timedRun[A](step: Step[A])(using DbCon): A = Pipeline.run(List(timed(), step))(step)

  private def bumped(): Step[Int] =
    Step.update(sql"""
      INSERT INTO af_settings_version (id, version) VALUES (1, 1)
      ON CONFLICT (id) DO UPDATE SET version = af_settings_version.version + 1
    """)

  override def replace(tuning: Option[Tuning], version: Long, at: Instant, seen: Option[Long]): Task[Boolean] =
    xa.transactMeasured("replace-antifraud-settings"):
      // The row may not exist yet, so the lock is an advisory one: of two instances that replace the copy, the second waits and then compares.
      // The limit, the lock and the read of the version are one message (the read starts when the lock is held), the write is the other.
      val lock = Step.run(sql"SELECT 1 FROM pg_advisory_xact_lock(${PostgresAntifraudSettingsRepository.LockNamespace}, 1)")
      val read = Step.query[Long](sql"SELECT version FROM af_settings WHERE id = 1")
      val stored = Pipeline.run(List(timed(), lock, read))(read).headOption.getOrElse(0L)
      if seen.exists(_ != stored) then false
      else
        val write = tuning match
          case Some(settings) =>
            Step.update(sql"""
              INSERT INTO af_settings (id, settings, updated_by, updated_at, version) VALUES (1, $settings, 'central', $at, $version)
              ON CONFLICT (id) DO UPDATE SET settings = EXCLUDED.settings, updated_by = EXCLUDED.updated_by,
                updated_at = EXCLUDED.updated_at, version = EXCLUDED.version
            """)
          case None => Step.update(sql"DELETE FROM af_settings WHERE id = 1")
        Pipeline.run(List(write, bumped()))
        true

  override def find: Task[Option[StoredTuning]] =
    xa.transactMeasured("find-antifraud-settings"):
      // Two statements, not one message: a row that does not decode as a Tuning must fail the read as magnum reports it (a `SqlException`,
      // which `AntifraudSettingsRepositorySpec` pins), and the codec failure of a [[Pipeline]] step is not wrapped so.
      Pipeline.run(List(timed()))
      sql"SELECT settings, version FROM af_settings WHERE id = 1".query[(Tuning, Long)].run().headOption.map(StoredTuning.apply.tupled)

  override def version: Task[Long] =
    xa.transactMeasured("antifraud-settings-version"):
      timedRun(Step.query[Long](sql"SELECT COALESCE(MAX(version), 0) FROM af_settings_version")).head

object PostgresAntifraudSettingsRepository:
  /** The first key of the advisory lock the replacement of the copy takes (the two-argument form, a key space of its own). */
  private[antifraud] val LockNamespace = 2301

  val live: ZLayer[TransactorZIO, Nothing, AntifraudSettingsRepository] =
    ZLayer.fromFunction(PostgresAntifraudSettingsRepository(_))
