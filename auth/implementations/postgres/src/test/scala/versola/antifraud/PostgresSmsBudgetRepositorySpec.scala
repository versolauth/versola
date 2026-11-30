package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.postgres.PostgresSpec
import zio.*
import zio.test.*

object PostgresSmsBudgetRepositorySpec extends PostgresSpec, SmsBudgetRepositorySpec:

  import SmsBudgetRepositorySpec.*

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.service[TransactorZIO]
      yield SmsBudgetRepositorySpec.Env(PostgresSmsBudgetRepository(xa))

  override def beforeEach(env: SmsBudgetRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect(sql"DELETE FROM af_sms_budget".update.run())
    yield ()

  override def implementationCases(env: SmsBudgetRepositorySpec.Env) =
    val repository = env.repository
    List(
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
      test("the table keeps its rows across a new repository over the same database: the budget is the database's, not an instance's") {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- repository.charge(range, t0, _ => true)
          restarted = PostgresSmsBudgetRepository(xa)
          counts <- restarted.counts(range, t0)
        yield assertTrue(counts == SmsCounts(1, 0))
      },
    )
