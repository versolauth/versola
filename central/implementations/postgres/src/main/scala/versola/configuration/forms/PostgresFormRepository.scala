package versola.configuration.forms

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.PostgresErrors
import versola.central.configuration.forms.{BackendProperty, FormId, FormRecord, FormRepository}
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.durationInt
import zio.json.*
import zio.{Schedule, Task, ZLayer}

class PostgresFormRepository(xa: TransactorZIO) extends FormRepository, BasicCodecs:

  private val MaxVersions = 5

  given DbCodec[FormId] = DbCodec.StringCodec.biMap(FormId(_), identity[String])
  given localizationsCodec: DbCodec[Map[String, Map[String, String]]] = jsonBCodec[Map[String, Map[String, String]]]
  given propertiesCodec: DbCodec[Vector[BackendProperty]] = jsonBCodec[Vector[BackendProperty]]
  given DbCodec[FormRecord] = DbCodec.derived

  override def getAll: Task[Vector[FormRecord]] =
    xa.connectMeasured("get-all-forms"):
      sql"""SELECT id, version, active, style, js_source, js_compiled, localizations, properties FROM forms ORDER BY id, version DESC"""
        .query[FormRecord]
        .run()

  override def find(id: FormId, version: Int): Task[Option[FormRecord]] =
    xa.connectMeasured("find-form"):
      sql"""SELECT id, version, active, style, js_source, js_compiled, localizations, properties FROM forms WHERE id = $id AND version = $version"""
        .query[FormRecord]
        .run()
        .headOption

  override def upsertForm(
      id: FormId,
      style: String,
      jsSource: Option[String],
      jsCompiled: Option[String],
      localizations: Map[String, Map[String, String]],
      properties: Vector[BackendProperty],
      activate: Boolean,
  ): Task[Unit] =
    xa.transactMeasured("upsert-form"):
      val (nextVersion, isEmpty) =
        sql"""SELECT COALESCE(MAX(version), 0) + 1, COUNT(*) = 0 FROM forms WHERE id = $id"""
          .query[(Int, Boolean)]
          .run()
          .head
      val makeActive = activate || isEmpty
      // the version is read first, the rest follows in one message ([[Pipeline]]): the prune is a statement of its own after the insert, so it counts the new version
      Pipeline.run(
        Option.when(makeActive)(Step.update(sql"""UPDATE forms SET active = false WHERE id = $id""")).toList ++ List(
          Step.update(sql"""INSERT INTO forms (id, version, active, style, js_source, js_compiled, localizations, properties)
            VALUES ($id, $nextVersion, $makeActive, $style, $jsSource, $jsCompiled, $localizations, $properties)"""),
          Step.update(sql"""DELETE FROM forms WHERE id = $id AND active = false AND version NOT IN (
              SELECT version FROM forms WHERE id = $id ORDER BY version DESC LIMIT $MaxVersions
            )"""),
        ),
      )
      ()
    .retry(
      Schedule.recurWhile[Throwable](PostgresErrors.isUniqueViolation) && Schedule.recurs(10) && Schedule.exponential(10.millis).jittered,
    )

  override def setActiveVersion(id: FormId, version: Int): Task[Unit] =
    xa.transactMeasured("set-active-form-version"):
      Pipeline.run(
        List(
          Step.update(sql"""UPDATE forms SET active = false WHERE id = $id"""),
          Step.update(sql"""UPDATE forms SET active = true WHERE id = $id AND version = $version"""),
        ),
      )
    .unit

object PostgresFormRepository:
  def live: ZLayer[TransactorZIO, Nothing, FormRepository] =
    ZLayer.fromFunction(PostgresFormRepository(_))
