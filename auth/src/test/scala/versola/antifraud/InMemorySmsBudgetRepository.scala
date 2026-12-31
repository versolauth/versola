package versola.antifraud

import zio.{Task, ZIO}

import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import scala.collection.mutable

/** A [[SmsBudgetRepository]] in memory, for the specs of what uses it. It keeps what the contract says (see
  * [[SmsBudgetRepositorySpec]], which holds the Postgres one to the same): a row per range and minute, the hour read as the minutes after
  * `now - 60` (and any later, which is a clock that is ahead), a charge decided on the counts with it in them and taken back when it is not kept. A failure can be made to
  * happen with `failing`. */
final class InMemorySmsBudgetRepository extends SmsBudgetRepository:
  import SmsBudgetRepository.{WindowMinutes, minuteOf}

  private val rows = mutable.Map.empty[(SmsRange, Long), SmsCounts]

  @volatile var failing: Boolean = false

  /** How many times `charge` was called (it is the call that takes the range's lock in Postgres). */
  val charges = AtomicInteger(0)

  private def failIfAsked[A](effect: => A): Task[A] =
    if failing then ZIO.fail(RuntimeException("the database is down")) else ZIO.attempt(synchronized(effect))

  private def hour(range: SmsRange, minute: Long, includingNow: Boolean): SmsCounts =
    rows.iterator.collect { case ((key, at), counts) if key == range && at > minute - WindowMinutes && (at != minute || includingNow) => counts }
      .foldLeft(SmsCounts(0, 0))((total, counts) => SmsCounts(sent = total.sent + counts.sent, verified = total.verified + counts.verified))

  override def charge(range: SmsRange, at: Instant, keep: SmsCounts => Boolean): Task[SmsCharge] =
    charges.incrementAndGet()
    failIfAsked:
      val minute = minuteOf(at)
      val own = rows.getOrElse((range, minute), SmsCounts(0, 0))
      val charged = own.copy(sent = own.sent + 1)
      val others = hour(range, minute, includingNow = false)
      val counts = SmsCounts(sent = others.sent + charged.sent, verified = others.verified + charged.verified)
      val kept = keep(counts)
      rows.update((range, minute), if kept then charged else own)
      SmsCharge(counts = counts, kept = kept)

  override def counts(range: SmsRange, at: Instant): Task[SmsCounts] =
    failIfAsked(hour(range, minuteOf(at), includingNow = true))

  override def verified(range: SmsRange, at: Instant): Task[Unit] =
    failIfAsked:
      val key = (range, minuteOf(at))
      val own = rows.getOrElse(key, SmsCounts(0, 0))
      rows.update(key, own.copy(verified = own.verified + 1))

  override def release(range: SmsRange, at: Instant): Task[Unit] =
    failIfAsked:
      val key = (range, minuteOf(at))
      rows.get(key).filter(_.sent > 0).foreach(own => rows.update(key, own.copy(sent = own.sent - 1)))

  override def forget(prefix: Option[String]): Task[Unit] =
    failIfAsked:
      rows.keys.toList.filter((range, _) => prefix.forall(p => range.prefix.startsWith(p) || p.startsWith(range.prefix))).foreach(rows.remove)

  override def prune(minute: Long, batch: Int): Task[Int] =
    failIfAsked:
      val gone = rows.keys.filter(_._2 <= minute).take(batch).toList
      gone.foreach(rows.remove)
      gone.size

  /** The rows there are, by range. */
  def size: Int = synchronized(rows.keys.map(_._1).toSet.size)
