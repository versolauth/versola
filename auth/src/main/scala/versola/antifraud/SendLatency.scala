package versola.antifraud

import zio.Duration

import java.util.concurrent.atomic.{AtomicLong, AtomicLongArray}

/** The last times a real code took to reach the provider, so that a fake send can wait as long as a real one does: a pumper
  * who times the answers would otherwise tell the fast ones, which are never delivered, from the rest. Lock-free, fixed
  * memory: a slot is overwritten by whichever send comes next.
  *
  * A sample is one of the last [[SendLatency.Recent]] sends, not of all that are kept: when the provider slows down or speeds up,
  * the real sends change at once, and a fake one that still drew from the hours before would stand apart by exactly that
  * change until every slot was written over. */
final class SendLatency(capacity: Int = SendLatency.Capacity, start: Long = 0L):
  private val nanos = new AtomicLongArray(capacity)
  // A long: the position only grows, and an int that wrapped negative would make the sample's index negative.
  private val written = new AtomicLong(start)

  def add(took: Duration): Unit =
    nanos.set(Math.floorMod(written.getAndIncrement(), capacity), Math.max(1L, took.toNanos))

  /** The duration of one of the most recent real sends, picked by `pick`; `None` before any was measured. */
  def sample(pick: Int): Option[Duration] =
    val position = written.get
    val n = Math.min(Math.min(position - start, SendLatency.Recent.toLong), capacity.toLong).toInt
    if n <= 0 then None
    else
      val v = nanos.get(Math.floorMod(position - 1 - Math.floorMod(pick, n), capacity))
      // A slot that was reserved by `add` but not written yet reads 0: the next sample will do.
      if v == 0L then None else Some(Duration.fromNanos(v))

object SendLatency:
  val Capacity = 256

  /** How many of the latest sends a sample is drawn from: enough to carry the spread of a send, few enough to follow the provider. */
  val Recent = 16
