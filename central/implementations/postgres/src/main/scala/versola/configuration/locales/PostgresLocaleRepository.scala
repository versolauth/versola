package versola.configuration.locales

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.locales.{LocaleRecord, LocaleRepository}
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.{Task, ZLayer}

class PostgresLocaleRepository(xa: TransactorZIO) extends LocaleRepository, BasicCodecs:

  given DbCodec[LocaleRecord] = DbCodec.derived

  override def getAll: Task[Vector[LocaleRecord]] =
    xa.connectMeasured("get-all-locales"):
      sql"""SELECT code, name, is_default, active FROM locales ORDER BY code""".query[LocaleRecord].run()

  override def update(add: Vector[LocaleRecord], delete: Vector[String]): Task[Unit] =
    xa.transactMeasured("update-locales"):
      if delete.nonEmpty then
        // the three deletions are one message ([[Pipeline]]). The additions stay a JDBC batch, which is one round trip already and, unlike one multi-row
        // statement, applies a code that is named twice one after the other.
        Pipeline.run(
          List(
            Step.update(sql"""DELETE FROM locales WHERE code = ANY($delete)"""),
            Step.update(sql"""UPDATE forms
              SET localizations = localizations - $delete
              WHERE jsonb_exists_any(localizations, $delete)"""),
            Step.update(sql"""UPDATE otp_templates
              SET localizations = localizations - $delete
              WHERE jsonb_exists_any(localizations, $delete)"""),
          ),
        )
      if add.nonEmpty then
        batchUpdate(add): locale =>
          sql"""INSERT INTO locales (code, name, is_default, active) VALUES (${locale.code}, ${locale.name}, ${locale.isDefault}, ${locale.active})
                ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name, active = EXCLUDED.active""".update

  override def setDefault(code: String): Task[Unit] =
    xa.transactMeasured("set-default-locale"):
      sql"""UPDATE locales SET is_default = (code = $code)""".update.run()
    .unit

object PostgresLocaleRepository:
  def live: ZLayer[TransactorZIO, Nothing, LocaleRepository] =
    ZLayer.fromFunction(PostgresLocaleRepository(_))
