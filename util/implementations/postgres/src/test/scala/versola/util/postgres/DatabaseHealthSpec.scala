package versola.util.postgres

import zio.*
import zio.test.*

object DatabaseHealthSpec extends ZIOSpecDefault:
  private val interval = 5.seconds

  def spec = suite("DatabaseHealth")(
    test("healthy until the probes fail in a row as many times as it takes, and healthy again at the first that succeeds") {
      for
        answers <- Ref.make(true)
        health <- DatabaseHealth.watching(answers.get, interval, failures = 2)
        atStart <- health.healthy
        _ <- TestClock.adjust(interval)
        probed <- health.healthy
        _ <- answers.set(false)
        _ <- TestClock.adjust(interval)
        afterOne <- health.healthy
        _ <- TestClock.adjust(interval)
        afterTwo <- health.healthy
        _ <- TestClock.adjust(interval)
        stillDown <- health.healthy
        _ <- answers.set(true)
        _ <- TestClock.adjust(interval)
        back <- health.healthy
      yield assertTrue(atStart, probed, afterOne, !afterTwo, !stillDown, back)
    },
    // The pool may take its whole connection-timeout to say it has no connection: the answer must not wait for it.
    test("a probe that does not answer counts as failed once per interval, and its late answer is the answer of that probe") {
      for
        late <- Promise.make[Nothing, Boolean]
        health <- DatabaseHealth.watching(late.await, interval, failures = 2)
        _ <- TestClock.adjust(interval)
        started <- health.healthy
        _ <- TestClock.adjust(interval)
        afterOne <- health.healthy
        _ <- TestClock.adjust(interval)
        afterTwo <- health.healthy
        _ <- late.succeed(true)
        _ <- TestClock.adjust(interval)
        back <- health.healthy
      yield assertTrue(started, afterOne, !afterTwo, back)
    },
    test("a probe that failed alone between two that succeeded changes nothing") {
      for
        answers <- Ref.make(List(true, false, true, false, true))
        probe = answers.modify(left => (left.headOption.getOrElse(true), left.drop(1)))
        health <- DatabaseHealth.watching(probe, interval, failures = 2)
        seen <- ZIO.foreach(1 to 5)(_ => TestClock.adjust(interval) *> health.healthy)
      yield assertTrue(seen.forall(identity))
    },
  ) @@ TestAspect.silentLogging
