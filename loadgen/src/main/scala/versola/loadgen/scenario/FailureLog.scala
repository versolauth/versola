package versola.loadgen.scenario

import versola.loadgen.metrics.StepOutcome
import versola.loadgen.protocol.{FlowName, ProtocolError, StepName}
import zio.*

/** Says which endpoint a failed step hit and why, which the failure counts alone cannot.
  *
  * Rate limited per outcome label: during an SUT outage every step fails, and a log line per
  * failure would run at the arrival rate and distort the very measurement it is explaining. Each
  * interval the first `limitPerInterval` failures of a label are logged in full; when the
  * interval ends, one line reports how many more were suppressed. A later failure reports it, and
  * so does [[FailureLog.scoped]]'s periodic tick and its shutdown, so a burst followed by silence
  * is still accounted for.
  *
  * Planned outcomes (step-up, forbidden, unauthorized) are expected branches, not failures, and
  * log nothing.
  */
final class FailureLog private (
    limitPerInterval: Int,
    interval: Duration,
    state: Ref[FailureLog.Window],
):

  def record(flow: FlowName, step: StepName, outcome: StepOutcome, error: Option[ProtocolError]): UIO[Unit] =
    (outcome, error) match
      case (StepOutcome.Failed(failed), Some(failure)) =>
        for
          now <- Clock.nanoTime
          verdict <- state.modify(_.admit(failed.label, now, interval.toNanos, limitPerInterval))
          _ <- reportSuppressed(verdict.suppressed)
          _ <- ZIO
            .logWarning(
              s"step failed: flow=${flow.value} step=${step.value} outcome=${failed.label} " +
                s"detail=${FailureLog.describe(failure)}",
            )
            .when(verdict.log)
        yield ()
      case _ => ZIO.unit

  /** Reports the suppressed counts of an interval that has ended without waiting for a failure. */
  def reportExpired: UIO[Unit] =
    for
      now <- Clock.nanoTime
      suppressed <- state.modify(_.expire(now, interval.toNanos, limitPerInterval))
      _ <- reportSuppressed(suppressed)
    yield ()

  /** Reports whatever the current interval has suppressed, ended or not. */
  def flush: UIO[Unit] =
    state.modify(_.drain(limitPerInterval)).flatMap(reportSuppressed)

  private def reportSuppressed(suppressed: List[(String, Int)]): UIO[Unit] =
    ZIO.foreachDiscard(suppressed): (label, count) =>
      ZIO.logWarning(s"step failures suppressed in the last interval: outcome=$label count=$count")

object FailureLog:
  val DefaultLimitPerInterval = 10
  val DefaultInterval: Duration = 10.seconds

  def make(limitPerInterval: Int = DefaultLimitPerInterval, interval: Duration = DefaultInterval): UIO[FailureLog] =
    Ref.make(Window(startNanos = None, counts = Map.empty)).map(FailureLog(limitPerInterval, interval, _))

  /** A log whose ended intervals are reported on a tick and whose remainder is reported when the scope closes. */
  def scoped(limitPerInterval: Int = DefaultLimitPerInterval, interval: Duration = DefaultInterval): URIO[Scope, FailureLog] =
    for
      log <- make(limitPerInterval, interval)
      _ <- log.reportExpired.repeat(Schedule.fixed(interval)).forkScoped
      _ <- ZIO.addFinalizer(log.flush)
    yield log

  /** @param log whether this failure gets its own line
    * @param suppressed per label, how many failures of the interval that just ended went unlogged
    */
  private[scenario] case class Verdict(log: Boolean, suppressed: List[(String, Int)])

  private[scenario] case class Window(startNanos: Option[Long], counts: Map[String, Int]):

    private def isExpired(nowNanos: Long, intervalNanos: Long): Boolean =
      startNanos.exists(start => nowNanos - start >= intervalNanos)

    private def overLimit(limit: Int): List[(String, Int)] =
      counts.collect { case (name, count) if count > limit => name -> (count - limit) }.toList

    def expire(nowNanos: Long, intervalNanos: Long, limit: Int): (List[(String, Int)], Window) =
      if isExpired(nowNanos, intervalNanos) then drain(limit) else (Nil, this)

    def drain(limit: Int): (List[(String, Int)], Window) =
      (overLimit(limit), Window(startNanos = None, counts = Map.empty))

    def admit(label: String, nowNanos: Long, intervalNanos: Long, limit: Int): (Verdict, Window) =
      val (opened, counted, suppressed) =
        if isExpired(nowNanos, intervalNanos) || startNanos.isEmpty then (nowNanos, Map.empty[String, Int], overLimit(limit))
        else (startNanos.getOrElse(nowNanos), counts, Nil)
      val seen = counted.getOrElse(label, 0) + 1
      (Verdict(log = seen <= limit, suppressed = suppressed), Window(Some(opened), counted.updated(label, seen)))

  def describe(error: ProtocolError): String = error match
    case ProtocolError.Transport(cause) => s"transport: ${cause.getClass.getSimpleName}: ${cause.getMessage}"
    case ProtocolError.UnexpectedStatus(expected, got, endpoint) =>
      s"unexpected-status: $endpoint expected $expected got $got"
    case ProtocolError.MalformedResponse(endpoint, detail) => s"malformed: $endpoint: $detail"
    case ProtocolError.RefreshRejected(reason) => s"refresh-rejected: $reason"
    case other => other.toString
