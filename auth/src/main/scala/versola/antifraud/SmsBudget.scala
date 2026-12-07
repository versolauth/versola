package versola.antifraud

import versola.oauth.client.model.TenantId
import zio.{Task, ZIO}

import java.time.Instant

/** A limit on how many codes may be sent to one range of phone numbers within an hour, and a breaker for a range
  * where the codes are not being used.
  *
  * SMS pumping looks like many requests to numbers of one range, almost none of which are ever verified. Both
  * signs are kept per tenant and per range (the leading digits of the number, `prefixLength` of them) over the
  * last hour, in the database of the cell ([[SmsBudgetRepository]]): every instance of a cell applies the one budget, and a restart
  * does not empty it. A range is closed when
  *   - `sentPerHour` codes were sent to it already (so that many are allowed), or
  *   - at least `minVolume` were sent and fewer than `minConversion` of them were verified.
  * It opens again by itself as the hour moves on. Both limits are off while they are 0.
  *
  * The limits are what this cell applies as they are: the stored settings, or the cell's override of them (see
  * [[AntifraudTuning]]); nothing is divided between cells.
  *
  * The hour is the minutes after the minute of the request minus sixty, each minute a row (a minute after the request is another instance's clock being ahead, and counts). What bounds the table is the
  * time (a row older than the hour is deleted, see [[prune]]) and the number of ranges: a range is the first `prefixLength`
  * digits, so there are at most 10^prefixLength of them for each tenant, each with at most sixty rows, and a row is written only
  * when a real code is sent to the range (a request that sends nothing reads). A flood of made-up numbers therefore cannot
  * grow it past that, and no cap or eviction is needed.
  */
final class SmsBudget(settings: SmsBudget.Settings, repository: SmsBudgetRepository, limits: () => SmsLimits):
  import SmsBudget.*

  private def range(tenantId: Option[TenantId], prefix: String): SmsRange =
    SmsRange(tenantId.map(identity[String]).getOrElse(""), prefix.take(settings.prefixLength))

  /** A code sent to a number with this prefix was verified. */
  def verified(tenantId: Option[TenantId], prefix: String, at: Instant): Task[Unit] =
    repository.verified(range(tenantId, prefix), at)

  /** Whether a code may be sent to a number with this prefix. With `charge` the code is counted in the same step
    * as it is allowed, so that requests arriving at once, on any instance, cannot all pass before the first is counted; without it
    * only the answer is given, for a request that sends nothing but must be answered exactly as one that does. A failure of the
    * database is a failure of the step: a budget that cannot be read is never an unlimited one. */
  def decide(tenantId: Option[TenantId], prefix: String, at: Instant, charge: Boolean, conversionBreaker: Boolean = true): Task[Decision] =
    assess(tenantId, prefix, at, charge, conversionBreaker, enforce = true).map(_.decision)

  /** [[decide]], and why a range is closed. Without `enforce` (the `shadow` mode of the tuning) a closed range is
    * answered [[Decision.WouldRefuse]] and the code is counted all the same, since it is going to be sent: the window
    * then holds what really went out, which is what the limit would have been applied to. */
  def assess(
      tenantId: Option[TenantId],
      prefix: String,
      at: Instant,
      charge: Boolean,
      conversionBreaker: Boolean,
      enforce: Boolean,
  ): Task[Verdict] =
    val limit = limits().of(prefix)
    val key = range(tenantId, prefix)
    if !limit.enabled then ZIO.succeed(Verdict(Decision.Allowed, None))
    else if charge then
      // Decided on the counts with the code in them: the counts before it are one fewer.
      def closedBefore(counts: SmsCounts): Option[Reason] = closed(counts.copy(sent = counts.sent - 1), conversionBreaker, limit)
      def charged: Task[Verdict] =
        repository.charge(key, at, counts => !enforce || closedBefore(counts).isEmpty).map: charged =>
          verdict(closedBefore(charged.counts), enforce)
      // A range that is closed already, and enforces, is what a pumping flood asks for: refused on a read without the lock, which may be a
      // moment stale. That is safe, because it only ever refuses what the hour already closed; a code that could be kept is still
      // decided under the lock. In shadow the code goes out and is counted, so it always takes the lock.
      if enforce then
        repository.counts(key, at).flatMap: counts =>
          closed(counts, conversionBreaker, limit) match
            case Some(reason) => ZIO.succeed(Verdict(Decision.Refused, Some(reason)))
            case None => charged
      else charged
    else repository.counts(key, at).map(counts => verdict(closed(counts, conversionBreaker, limit), enforce))

  private def verdict(reason: Option[Reason], enforce: Boolean): Verdict = reason match
    case None => Verdict(Decision.Allowed, None)
    case why => Verdict(if enforce then Decision.Refused else Decision.WouldRefuse, why)

  /** Gives back a code that was charged at `at` and not sent after all. */
  def release(tenantId: Option[TenantId], prefix: String, at: Instant): Task[Unit] =
    repository.release(range(tenantId, prefix), at)

  private def closed(counts: SmsCounts, conversionBreaker: Boolean, limit: SmsLimit): Option[Reason] =
    if limit.sentPerHour > 0 && counts.sent >= limit.sentPerHour then Some(Reason.Cap)
    else if conversionBreaker && limit.minVolume > 0 && counts.sent >= limit.minVolume && counts.verified < counts.sent * limit.minConversion then
      Some(Reason.Conversion)
    else None

  /** Forgets the counts of minutes that are past the hour, a batch at a time while there are batches; says how many went. */
  def prune(at: Instant, batch: Int, batches: Int): Task[Long] =
    // A minute of slack past the hour (which is the minutes after `now - 60`), so that an instance whose clock is behind still finds its last minutes.
    val before = SmsBudgetRepository.minuteOf(at) - SmsBudgetRepository.WindowMinutes - 1
    def loop(left: Int, total: Long): Task[Long] =
      repository.prune(before, batch).flatMap: deleted =>
        if deleted >= batch && left > 1 then loop(left - 1, total + deleted) else ZIO.succeed(total + deleted)
    loop(batches, 0L)

  /** Forgets the ranges that `prefix` (digits) is in or contains, of every tenant; every range for `None`. A range's budget
    * starts over: its count and the conversion that goes with it (a reset: see [[AntifraudCounters]]). */
  def forget(prefix: Option[String]): Task[Unit] = repository.forget(prefix)

object SmsBudget:
  enum Decision:
    case Allowed, Refused

    /** The range is closed, but the budget is not being enforced (`shadow`): the code goes out. */
    case WouldRefuse

  /** Why a range is closed: `sentPerHour` codes went out already, or too few of what went out was verified. */
  enum Reason(val label: String):
    case Cap extends Reason("cap")
    case Conversion extends Reason("conversion")

  case class Verdict(decision: Decision, reason: Option[Reason])

  /** What a deployment sets (`antifraud.sms-budget` of the config); the limits themselves are tuned (see [[AntifraudTuning]]).
    *
    * @param prefixLength digits of the number, country code included, that make a range; changing it starts the counts over
    */
  case class Settings(prefixLength: Int)
