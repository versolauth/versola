package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.postgres.BasicCodecs
import zio.{Duration, Task, ZLayer, durationInt}

import java.time.Instant

/** @param statementTimeout the longest a statement of a charge or a prune may take; a code is sent in the middle of a sign-in
  *                         step, and a statement that hangs (a lock, a slow disk) must fail it, not hold it
  */
class PostgresSmsBudgetRepository(xa: TransactorZIO, statementTimeout: Duration = 5.seconds) extends SmsBudgetRepository, BasicCodecs:
  import PostgresSmsBudgetRepository.*
  import SmsBudgetRepository.{WindowMinutes, minuteOf}

  private val timeout = s"${statementTimeout.toMillis}ms"

  override def charge(range: SmsRange, at: Instant, keep: SmsCounts => Boolean): Task[SmsCharge] =
    xa.transactMeasured("charge-sms-budget"):
      val minute = minuteOf(at)
      // The hour is every minute after `minute - 60`, with none cut off at the other end: a minute written by an instance whose clock is a little
      // ahead is a code that went out, and counts for an instance whose clock is behind.
      val from = minute - WindowMinutes
      // One transaction, and in it the lock of the range first: a statement reads what was committed when it began, so the counts a
      // charge decides on have to be read after the one before it has left (a charge that waited for the lock reads a statement
      // begun after it was given). The timeout is set in the same statement, for what follows.
      sql"""
        SELECT set_config('statement_timeout', $timeout, true),
               pg_advisory_xact_lock(hashtextextended(${range.tenantId}, hashtextextended(${range.prefix}, $LockSeed)))
      """.query[String].run()
      // The hour is read first and the code is written only where it stays counted: a request to a closed range (what a flood is made
      // of) reads and writes nothing.
      val (sent, verified) =
        sql"""
          SELECT COALESCE(SUM(sent), 0)::bigint, COALESCE(SUM(verified), 0)::bigint FROM af_sms_budget
          WHERE tenant_id = ${range.tenantId} AND prefix = ${range.prefix} AND minute > $from
        """.query[(Long, Long)].run().head
      val counts = SmsCounts(sent = sent.toInt + 1, verified = verified.toInt)
      val kept = keep(counts)
      if kept then
        sql"""
          INSERT INTO af_sms_budget (tenant_id, prefix, minute, sent, verified) VALUES (${range.tenantId}, ${range.prefix}, $minute, 1, 0)
          ON CONFLICT (tenant_id, prefix, minute) DO UPDATE SET sent = af_sms_budget.sent + 1
        """.update.run()
      SmsCharge(counts = counts, kept = kept)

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
      sql"SELECT set_config('statement_timeout', $timeout, true)".query[String].run()
      prefix match
        case None => sql"DELETE FROM af_sms_budget".update.run()
        // `prefix` is digits (the caller checks): a range that starts with it or that it starts with.
        case Some(digits) => sql"DELETE FROM af_sms_budget WHERE starts_with(prefix, $digits) OR starts_with($digits, prefix)".update.run()
      ()

  override def prune(minute: Long, batch: Int): Task[Int] =
    xa.transactMeasured("prune-sms-budget"):
      sql"SELECT set_config('statement_timeout', $timeout, true)".query[String].run()
      // One instance at a time; the others have nothing to do, the rows are going anyway.
      val locked = sql"SELECT pg_try_advisory_xact_lock($PruneLock)".query[Boolean].run().head
      if !locked then 0
      else sql"DELETE FROM af_sms_budget WHERE ctid IN (SELECT ctid FROM af_sms_budget WHERE minute <= $minute LIMIT $batch)".update.run()

object PostgresSmsBudgetRepository:
  val live: ZLayer[TransactorZIO, Nothing, SmsBudgetRepository] =
    ZLayer.fromFunction(PostgresSmsBudgetRepository(_))

  /** Next to the locks of `PostgresVelocityRepository`. */
  private val PruneLock = 7430005L

  /** The seed of the hash a range's lock is taken on. */
  private val LockSeed = 7430006L
