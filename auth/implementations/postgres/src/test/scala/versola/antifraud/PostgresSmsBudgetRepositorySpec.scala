package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.postgres.PostgresSpec
import versola.util.postgres.RoundTrips
import zio.*
import zio.test.*

import java.util.concurrent.{CountDownLatch, TimeUnit}

object PostgresSmsBudgetRepositorySpec extends PostgresSpec, SmsBudgetRepositorySpec:

  // The connections are counted, for the cases below that say how many round trips a charge makes.
  override val bootstrap = RoundTrips.transactor

  import SmsBudgetRepositorySpec.*

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.succeed(RoundTrips.shared)
      yield SmsBudgetRepositorySpec.Env(PostgresSmsBudgetRepository(xa))

  override def beforeEach(env: SmsBudgetRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect(sql"DELETE FROM af_sms_budget".update.run())
    yield ()

  override def implementationCases(env: SmsBudgetRepositorySpec.Env) =
    val repository = env.repository
    List(
      // It was four statements and the end of the transaction (the timeouts, the lock, the hour, the code): one message and the end now.
      test(
        "a charge is 2 round trips, kept or not: the timeouts, the lock, the hour and the code are one message, and the end is the commit or the rollback",
      ) {
        for
          kept <- RoundTrips.counted(repository.charge(range, t0, _ => true))
          refused <- RoundTrips.counted(repository.charge(range, t0, counts => counts.sent <= 1))
          counts <- repository.counts(range, t0)
        yield assertTrue(kept._1 == 2, kept._2.kept, refused._1 == 2, !refused._2.kept, counts == SmsCounts(1, 0))
      },
      test("charges arriving at once on many connections are each decided on what the one before left: never more kept than the limit") {
        for
          results <- ZIO.foreachPar(1 to 60)(_ => repository.charge(range, t0, counts => counts.sent <= 10))
          counts <- repository.counts(range, t0)
        yield assertTrue(
          results.count(_.kept) == 10,
          counts == SmsCounts(10, 0),
          // each kept charge was decided on a count of its own (1 to 10), each refused one on the ten and itself
          results.filter(_.kept).map(_.counts.sent).toSet == (1 to 10).toSet,
          results.filterNot(_.kept).forall(_.counts.sent == 11),
        )
      },
      test("and across the minutes of the hour, which are other rows: charges of two minutes at once do not pass the limit together") {
        for
          results <- ZIO.foreachPar(1 to 60)(i => repository.charge(range, t0.plusSeconds((i % 3) * 60L), counts => counts.sent <= 10))
          counts <- repository.counts(range, t0.plusSeconds(120))
        yield assertTrue(results.count(_.kept) == 10, counts == SmsCounts(10, 0))
      },
      test("charges of different ranges do not wait for one another's decision, and each keeps its own limit") {
        val other = range.copy(prefix = "4916")
        for
          results <- ZIO.foreachPar(1 to 40)(i => repository.charge(if i % 2 == 0 then range else other, t0, counts => counts.sent <= 5))
          a <- repository.counts(range, t0)
          b <- repository.counts(other, t0)
        yield assertTrue(results.count(_.kept) == 10, a == SmsCounts(5, 0), b == SmsCounts(5, 0))
      },
      test("a charge that fails in the decision leaves nothing counted, and the range is not locked for the next") {
        for
          failed <- repository.charge(range, t0, _ => throw RuntimeException("the decision failed")).exit
          after <- repository.counts(range, t0)
          next <- repository.charge(range, t0, _ => true)
        yield assertTrue(failed.isFailure, after == SmsCounts(0, 0), next.counts == SmsCounts(1, 0))
      },
      test(
        "a charge waits for the range's lock no longer than the timeout and then fails with nothing counted, and a charge to another range is not held up",
      ) {
        val held = CountDownLatch(1)
        // The lock of the range as `charge` takes it (the seed is that of the repository).
        val holder = ZIO.serviceWithZIO[TransactorZIO]: xa =>
          xa.transact:
            sql"SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${range.tenantId}, hashtextextended(${range.prefix}, 7430006)))".query[Int].run()
            held.countDown()
            Thread.sleep(3000)
        for
          xa <- ZIO.service[TransactorZIO]
          impatient = PostgresSmsBudgetRepository(xa, statementTimeout = 500.millis)
          fiber <- holder.fork
          _ <- ZIO.attemptBlocking(held.await(10, TimeUnit.SECONDS))
          started <- Clock.nanoTime
          blocked <- impatient.charge(range, t0, _ => true).exit
          waited <- Clock.nanoTime.map(end => (end - started).nanos)
          other <- impatient.charge(range.copy(prefix = "4916"), t0, _ => true)
          _ <- fiber.join
          counts <- repository.counts(range, t0)
        yield assertTrue(blocked.isFailure, waited < 2.seconds, other.kept, counts == SmsCounts(0, 0))
      },
      test("the table keeps its rows across a new repository over the same database: the budget is the database's, not an instance's") {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- repository.charge(range, t0, _ => true)
          restarted = PostgresSmsBudgetRepository(xa)
          counts <- restarted.counts(range, t0)
        yield assertTrue(counts == SmsCounts(1, 0))
      },
    )
