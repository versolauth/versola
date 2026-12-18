package versola.loadgen.scenario

import versola.loadgen.metrics.{FailedOutcome, PlannedOutcome, StepOutcome}
import versola.loadgen.protocol.{FlowName, ProtocolError, StepName}
import zio.*
import zio.test.*

object FailureLogSpec extends ZIOSpecDefault:

  private val flow = FlowName.MobileOtp
  private val step = StepName.SubmitOtp
  private val malformed = Some(ProtocolError.MalformedResponse("/token", "no body"))
  private val failed = StepOutcome.Failed(FailedOutcome.Malformed)

  private def warnings: UIO[List[String]] =
    ZTestLogger.logOutput.map(_.filter(_.logLevel == LogLevel.Warning).map(_.message()).toList)

  def spec = suite("FailureLog")(
    test("a planned outcome logs nothing, even with an error attached") {
      for
        log <- FailureLog.make()
        _ <- log.record(flow, step, StepOutcome.Planned(PlannedOutcome.StepUp), malformed)
        lines <- warnings
      yield assertTrue(lines.isEmpty)
    },
    test("a failure logs the endpoint and the reason") {
      for
        log <- FailureLog.make()
        _ <- log.record(flow, step, failed, malformed)
        lines <- warnings
      yield assertTrue(
        lines == List(
          "step failed: flow=mobile-otp step=submit-otp outcome=malformed detail=malformed: /token: no body",
        ),
      )
    },
    test("past the limit a label is suppressed, and the next interval reports how many") {
      for
        log <- FailureLog.make(limitPerInterval = 2, interval = 10.seconds)
        _ <- ZIO.foreachDiscard(1 to 5)(_ => log.record(flow, step, failed, malformed))
        duringInterval <- warnings
        _ <- TestClock.adjust(11.seconds)
        _ <- log.record(flow, step, failed, malformed)
        afterRollover <- warnings
      yield assertTrue(
        duringInterval.size == 2,
        afterRollover.exists(_.contains("suppressed")) && afterRollover.exists(_.contains("count=3")),
      )
    },
    test("a burst followed by silence reports the suppressed count when the interval ends") {
      for
        log <- FailureLog.scoped(limitPerInterval = 2, interval = 10.seconds)
        _ <- ZIO.yieldNow
        _ <- ZIO.foreachDiscard(1 to 5)(_ => log.record(flow, step, failed, malformed))
        duringInterval <- warnings
        _ <- TestClock.adjust(11.seconds)
        afterInterval <- warnings
      yield assertTrue(
        !duringInterval.exists(_.contains("suppressed")),
        afterInterval.count(_.contains("suppressed")) == 1 && afterInterval.exists(_.contains("count=3")),
      )
    },
    test("shutdown reports what the open interval suppressed, once") {
      for
        scope <- Scope.make
        log <- scope.extend[Any](FailureLog.scoped(limitPerInterval = 2, interval = 10.seconds))
        _ <- ZIO.foreachDiscard(1 to 5)(_ => log.record(flow, step, failed, malformed))
        beforeClose <- warnings
        _ <- scope.close(Exit.unit)
        afterClose <- warnings
      yield assertTrue(
        !beforeClose.exists(_.contains("suppressed")),
        afterClose.count(_.contains("suppressed")) == 1 && afterClose.exists(_.contains("count=3")),
      )
    },
  )
