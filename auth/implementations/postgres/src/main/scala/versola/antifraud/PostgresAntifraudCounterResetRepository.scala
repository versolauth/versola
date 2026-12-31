package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.{Duration, Task, ZLayer, durationInt}

import java.time.Instant

class PostgresAntifraudCounterResetRepository(xa: TransactorZIO, statementTimeout: Duration = 10.seconds)
  extends AntifraudCounterResetRepository,
    BasicCodecs:
  import PostgresAntifraudCounterResetRepository.*

  private given DbCodec[Instant] = DbCodec.InstantCodec

  /** The first statement of the message of a method ([[Pipeline]]): the limit holds for the statements that follow it in the same round trip. */
  private def timed(): Step[Unit] = Step.run(sql"SET LOCAL statement_timeout = ${SqlLiteral(s"'${statementTimeout.toMillis}ms'")}")

  private def timedRun[A](step: Step[A])(using DbCon): A = Pipeline.run(List(timed(), step))(step)

  override def record(reset: CounterReset.Resolved, requestedBy: String, at: Instant): Task[Long] =
    xa.transactMeasured("record-antifraud-counter-reset"):
      // Generations have no gap and are in commit order only if they are made one at a time: a sequence would give them
      // out before the commit, and an instance that read generation 7 could miss a 6 that commits after it. The limit, the lock and
      // the insert are one message, and the insert (which reads the highest generation) starts when the lock is held.
      val lock = Step.run(sql"SELECT 1 FROM (SELECT pg_advisory_xact_lock($ResetLock)) locked")
      val insert = Step.query[Long](sql"""
        INSERT INTO af_counter_reset (generation, scope, value_type, value_hash, dest_prefix, requested_by, at)
        VALUES ((SELECT COALESCE(MAX(generation), 0) + 1 FROM af_counter_reset), ${reset.scope.toString},
                ${reset.valueType.map(_.toString)}, ${reset.valueHash}, ${reset.destPrefix}, $requestedBy, $at)
        RETURNING generation
      """)
      Pipeline.run(List(timed(), lock, insert))(insert).head

  override def latest: Task[Long] =
    xa.transactMeasured("antifraud-counter-reset-latest"):
      timedRun(Step.query[Long](sql"SELECT COALESCE(MAX(generation), 0) FROM af_counter_reset")).head

  override def since(generation: Long, limit: Int): Task[List[CounterReset]] =
    xa.transactMeasured("list-antifraud-counter-resets"):
      timedRun(Step.query[Row](sql"""
        SELECT generation, scope, value_type, value_hash, dest_prefix, requested_by, at
        FROM af_counter_reset WHERE generation > $generation ORDER BY generation LIMIT $limit
      """)).iterator.flatMap(_.toReset).toList

  private case class Row(
      generation: Long,
      scope: String,
      valueType: Option[String],
      valueHash: Option[String],
      destPrefix: Option[String],
      requestedBy: String,
      at: Instant,
  ) derives DbCodec:
    /** A row of a kind this version does not know is skipped, not fatal. */
    def toReset: Option[CounterReset] =
      CounterScope.values.find(_.toString == scope).map: s =>
        CounterReset(
          generation = generation,
          scope = s,
          valueType = valueType.flatMap(v => CounterValueType.values.find(_.toString == v)),
          valueHash = valueHash,
          destPrefix = destPrefix,
          requestedBy = requestedBy,
          at = at,
        )

object PostgresAntifraudCounterResetRepository:
  val live: ZLayer[TransactorZIO, Nothing, AntifraudCounterResetRepository] =
    ZLayer.fromFunction(PostgresAntifraudCounterResetRepository(_))

  /** Next to the locks of `PostgresAntifraudEventRepository` and `PostgresVelocityRepository`. */
  private val ResetLock = 7430004L
