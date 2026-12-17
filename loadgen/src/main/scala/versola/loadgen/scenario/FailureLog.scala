package versola.loadgen.scenario

import versola.loadgen.metrics.StepOutcome
import versola.loadgen.protocol.{FlowName, ProtocolError, StepName}
import zio.*

/** Says which endpoint a failed step hit and why, which the failure counts alone cannot.
  *
  * Rate limited per outcome label: during an SUT outage every step fails, and a log line per
  * failure would run at the arrival rate and distort the very measurement it is explaining. Each
  * interval the first `limitPerInterval` failures of a label are logged in full; when the
  * interval rolls over, one line reports how many more were suppressed.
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
          _ <- ZIO.foreachDiscard(verdict.suppressed): (label, count) =>
            ZIO.logWarning(s"step failures suppressed in the last interval: outcome=$label count=$count")
          _ <- ZIO
            .logWarning(
              s"step failed: flow=${flow.value} step=${step.value} outcome=${failed.label} " +
                s"detail=${FailureLog.describe(failure)}",
            )
            .when(verdict.log)
        yield ()
      case _ => ZIO.unit

object FailureLog:
  val DefaultLimitPerInterval = 10
  val DefaultInterval: Duration = 10.seconds

  def make(limitPerInterval: Int = DefaultLimitPerInterval, interval: Duration = DefaultInterval): UIO[FailureLog] =
    Ref.make(Window(startNanos = None, counts = Map.empty)).map(FailureLog(limitPerInterval, interval, _))

  /** @param log whether this failure gets its own line
    * @param suppressed per label, how many failures of the interval that just ended went unlogged
    */
  private[scenario] case class Verdict(log: Boolean, suppressed: List[(String, Int)])

  private[scenario] case class Window(startNanos: Option[Long], counts: Map[String, Int]):

    def admit(label: String, nowNanos: Long, intervalNanos: Long, limit: Int): (Verdict, Window) =
      val expired = startNanos.exists(start => nowNanos - start >= intervalNanos)
      val (opened, counted, suppressed) =
        if expired || startNanos.isEmpty then
          val dropped = counts.collect { case (name, count) if count > limit => name -> (count - limit) }.toList
          (nowNanos, Map.empty[String, Int], dropped)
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
