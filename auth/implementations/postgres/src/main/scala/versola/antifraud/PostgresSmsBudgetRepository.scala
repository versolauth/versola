package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.{Duration, Task, ZIO, ZLayer, durationInt}

import java.time.Instant

/** @param statementTimeout the longest a statement of a charge or a prune may take; a code is sent in the middle of a sign-in
  *                         step, and a statement that hangs (a lock, a slow disk) must fail it, not hold it
  */
class PostgresSmsBudgetRepository(xa: TransactorZIO, statementTimeout: Duration = 5.seconds) extends SmsBudgetRepository, BasicCodecs:
  import PostgresSmsBudgetRepository.*
  import SmsBudgetRepository.{WindowMinutes, minuteOf}

  private val timeout = s"${statementTimeout.toMillis}ms"

  /** The first statement of the message of a method that is not a charge ([[Pipeline]]): `set_config(..., true)` is `SET LOCAL`. */
  private def limit: Step[Unit] = Step.run(sql"SELECT set_config('statement_timeout', $timeout, true)")

  override def charge(range: SmsRange, at: Instant, keep: SmsCounts => Boolean): Task[SmsCharge] =
    val minute = minuteOf(at)
    // The hour is every minute after `minute - 60`, with none cut off at the other end: a minute written by an instance whose clock is a little
    // ahead is a code that went out, and counts for an instance whose clock is behind.
    val from = minute - WindowMinutes
    // One transaction of one message and its end (two round trips; it was four statements and the end). The statements are run one after the
    // other by the database, each taking its snapshot when it begins, so what the hour is read as is what was committed when the lock
    // was given (a charge that waited for the lock reads a statement begun after it was given), as when each was sent alone:
    //  - the timeouts, in a statement of their own before the lock is asked for: in one statement with it they would not apply to its wait. A
    //    waiter holds a pool connection, so it gives up (and the step fails, with nothing sent) after the same time;
    //  - the lock of the range, held until the transaction ends;
    //  - the hour, read before the code is counted;
    //  - the code, counted in its minute.
    // The code is counted before the decision is known, and the decision (`keep`, which is the caller's and is not SQL) is made on what was read
    // before it: a code that is not kept is undone by ending the transaction with a rollback, so that a code to a closed range writes nothing.
    // The range stays locked until then, so no other charge reads what is not decided. A closed range that enforces does not get here at all (see
    // `SmsBudget.assess`), only one that is open on the last read, or in shadow.
    val timeouts = Step.run(sql"SELECT set_config('statement_timeout', $timeout, true), set_config('lock_timeout', $timeout, true)")
    val lock = Step.run(sql"SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${range.tenantId}, hashtextextended(${range.prefix}, $LockSeed)))")
    val hour = Step.query[(Long, Long)](sql"""
      SELECT COALESCE(SUM(sent), 0)::bigint, COALESCE(SUM(verified), 0)::bigint FROM af_sms_budget
      WHERE tenant_id = ${range.tenantId} AND prefix = ${range.prefix} AND minute > $from
    """)
    val count = Step.update(sql"""
      INSERT INTO af_sms_budget (tenant_id, prefix, minute, sent, verified) VALUES (${range.tenantId}, ${range.prefix}, $minute, 1, 0)
      ON CONFLICT (tenant_id, prefix, minute) DO UPDATE SET sent = af_sms_budget.sent + 1
    """)
    xa.transactMeasured("charge-sms-budget"):
      val results = Pipeline.run(List(timeouts, lock, hour, count))
      val (sent, verified) = results(hour).head
      val counts = SmsCounts(sent = sent.toInt + 1, verified = verified.toInt)
      if keep(counts) then SmsCharge(counts = counts, kept = true) else throw NotKept(counts)
    .catchSome:
      case NotKept(counts) => ZIO.succeed(SmsCharge(counts = counts, kept = false))

  override def counts(range: SmsRange, at: Instant): Task[SmsCounts] =
    xa.connectMeasured("count-sms-budget"):
      val minute = minuteOf(at)
      val (sent, verified) =
        sql"""
          SELECT COALESCE(SUM(sent), 0)::bigint, COALESCE(SUM(verified), 0)::bigint FROM af_sms_budget
          WHERE tenant_id = ${range.tenantId} AND prefix = ${range.prefix} AND minute > ${minute - WindowMinutes}
        """.query[(Long, Long)].run().head
      SmsCounts(sent = sent.toInt, verified = verified.toInt)

  override def verified(range: SmsRange, at: Instant): Task[Unit] =
    xa.connectMeasured("verify-sms-budget"):
      sql"""
        INSERT INTO af_sms_budget (tenant_id, prefix, minute, sent, verified) VALUES (${range.tenantId}, ${range.prefix}, ${minuteOf(at)}, 0, 1)
        ON CONFLICT (tenant_id, prefix, minute) DO UPDATE SET verified = af_sms_budget.verified + 1
      """.update.run()
      ()

  override def release(range: SmsRange, at: Instant): Task[Unit] =
    xa.connectMeasured("release-sms-budget"):
      sql"""
        UPDATE af_sms_budget SET sent = sent - 1
        WHERE tenant_id = ${range.tenantId} AND prefix = ${range.prefix} AND minute = ${minuteOf(at)} AND sent > 0
      """.update.run()
      ()

  override def forget(prefix: Option[String]): Task[Unit] =
    xa.transactMeasured("forget-sms-budget"):
      val delete = prefix match
        case None => Step.update(sql"DELETE FROM af_sms_budget")
        // `prefix` is digits (the caller checks): a range that starts with it or that it starts with.
        case Some(digits) => Step.update(sql"DELETE FROM af_sms_budget WHERE starts_with(prefix, $digits) OR starts_with($digits, prefix)")
      // The limit and the deletion are one message.
      Pipeline.run(List(limit, delete))
      ()

  override def prune(minute: Long, batch: Int): Task[Int] =
    xa.transactMeasured("prune-sms-budget"):
      // One instance at a time; the others have nothing to do, the rows are going anyway. The limit and the lock are one message.
      val tryLock = Step.query[Boolean](sql"SELECT pg_try_advisory_xact_lock($PruneLock)")
      val locked = Pipeline.run(List(limit, tryLock))(tryLock).head
      if !locked then 0
      else sql"DELETE FROM af_sms_budget WHERE ctid IN (SELECT ctid FROM af_sms_budget WHERE minute <= $minute LIMIT $batch)".update.run()

object PostgresSmsBudgetRepository:
  val live: ZLayer[TransactorZIO, Nothing, SmsBudgetRepository] =
    ZLayer.fromFunction(PostgresSmsBudgetRepository(_))

  /** Next to the locks of `PostgresVelocityRepository`. */
  private val PruneLock = 7430005L

  /** The seed of the hash a range's lock is taken on. */
  private[antifraud] val LockSeed = 7430006L

  /** Ends the transaction of a charge that is not kept, from inside it, so that the code counted in it is not. */
  private final case class NotKept(counts: SmsCounts) extends RuntimeException("the charge is not kept", null, false, false)
