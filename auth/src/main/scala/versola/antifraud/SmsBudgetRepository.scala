package versola.antifraud

import zio.Task

import java.time.Instant

/** One range of numbers of one tenant: the key the SMS budget counts by (see [[SmsBudget]]). `tenantId` is empty for a request
  * of no tenant, and `prefix` is the digits that make the range. */
case class SmsRange(tenantId: String, prefix: String)

/** Codes sent to a range, and of those the ones that were verified, over the last hour (see [[SmsBudgetRepository.Window]]). */
case class SmsCounts(sent: Int, verified: Int)

/** What [[SmsBudgetRepository.charge]] says: the counts of the hour with the charged code in them, and whether the charge was kept. */
case class SmsCharge(counts: SmsCounts, kept: Boolean)

/** Where the instances of a cell share the SMS budget (`af_sms_budget`): per range and minute, the codes sent and the codes
  * verified. The budget is one for the cell, whatever its number of instances, and it survives a restart. */
trait SmsBudgetRepository:
  /** Counts one code sent to `range` in the minute of `at` and answers the counts of the hour with it in them (the minutes after `minute - 60`; a minute after the request is a clock that is ahead, and counts); `keep` says, on those
    * counts, whether the code is counted, and where it is not nothing is written. The whole
    * of it is atomic for the range: of charges that arrive at once on any number of connections each is decided on the counts the one
    * before it left, so `keep` never sees a count that another charge is about to change. */
  def charge(range: SmsRange, at: Instant, keep: SmsCounts => Boolean): Task[SmsCharge]

  /** The counts of the hour as they are, for a request that sends nothing. */
  def counts(range: SmsRange, at: Instant): Task[SmsCounts]

  /** A code sent to `range` was verified, in the minute of `at`. */
  def verified(range: SmsRange, at: Instant): Task[Unit]

  /** Gives back a code that was charged in the minute of `at` and not sent after all. */
  def release(range: SmsRange, at: Instant): Task[Unit]

  /** Forgets the counts of the ranges that `prefix` (digits) is in or contains, of every tenant; every range for `None`. */
  def forget(prefix: Option[String]): Task[Unit]

  /** Forgets at most `batch` rows of minutes up to and including `minute`, and says how many it did;
    * 0 for an instance that does not get the lock, because another is at it. A caller repeats while it gets `batch`. */
  def prune(minute: Long, batch: Int): Task[Int]

object SmsBudgetRepository:
  /** The minutes the budget counts over. */
  val WindowMinutes = 60L

  /** The minute of `at`, as the rows have it: minutes since the epoch. */
  def minuteOf(at: Instant): Long = Math.floorDiv(at.getEpochSecond, 60L)
