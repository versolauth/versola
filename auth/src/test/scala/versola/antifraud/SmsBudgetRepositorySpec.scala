package versola.antifraud

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.DatabaseSpecBase
import zio.*
import zio.test.*

import java.time.Instant

/** What every [[SmsBudgetRepository]] promises: a charge counts the code in its minute and answers the counts of the hour with it in
  * them (the minutes after `minute - 60`, its own included), and keeps it only where `keep` says so of those counts; a check reads the
  * hour and changes nothing; a verification and a give-back change one minute; ranges and tenants are apart; forgetting is by prefix,
  * of every tenant, or of everything; pruning is by minute, in batches. What only one storage promises (that charges arriving at once on
  * several connections are each decided on what the one before it left) goes in its runner's `implementationCases`. */
trait SmsBudgetRepositorySpec extends DatabaseSpecBase[SmsBudgetRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  import SmsBudgetRepositorySpec.*

  def testCases(env: Env): List[Spec[Env & Scope, Any]] =
    val repository = env.repository
    List(
      test("a charge counts the code and answers the counts of the hour with it in them") {
        for
          first <- repository.charge(range, t0, _ => true)
          second <- repository.charge(range, t0, _ => true)
          later <- repository.charge(range, t0.plusSeconds(5 * 60), _ => true)
          read <- repository.counts(range, t0.plusSeconds(5 * 60))
        yield assertTrue(
          first == SmsCharge(SmsCounts(1, 0), kept = true),
          second == SmsCharge(SmsCounts(2, 0), kept = true),
          later == SmsCharge(SmsCounts(3, 0), kept = true),
          read == SmsCounts(3, 0),
        )
      },
      test("the hour is the sixty minutes up to the minute of the request: the minute an hour ago is out of it") {
        for
          _ <- repository.charge(range, t0, _ => true)
          _ <- repository.charge(range, t0.plusSeconds(30 * 60), _ => true)
          last <- repository.counts(range, t0.plusSeconds(59 * 60))
          past <- repository.counts(range, t0.plusSeconds(60 * 60))
          charged <- repository.charge(range, t0.plusSeconds(60 * 60), _ => true)
          gone <- repository.counts(range, t0.plusSeconds(90 * 60))
        yield assertTrue(last == SmsCounts(2, 0), past == SmsCounts(1, 0), charged.counts == SmsCounts(2, 0), gone == SmsCounts(1, 0))
      },
      test("a minute after the request is in its hour: a code written by an instance whose clock is ahead has gone out all the same") {
        for
          _ <- repository.charge(range, t0.plusSeconds(10 * 60), _ => true)
          before <- repository.counts(range, t0)
          charged <- repository.charge(range, t0, _ => true)
        yield assertTrue(before == SmsCounts(1, 0), charged.counts == SmsCounts(2, 0))
      },
      test("a charge that is not kept answers the counts it was decided on, and leaves nothing counted") {
        for
          _ <- repository.charge(range, t0, _ => true)
          refused <- repository.charge(range, t0, counts => counts.sent <= 1)
          after <- repository.counts(range, t0)
          next <- repository.charge(range, t0, _ => true)
        yield assertTrue(refused == SmsCharge(SmsCounts(2, 0), kept = false), after == SmsCounts(1, 0), next.counts == SmsCounts(2, 0))
      },
      test("a charge that is not kept in a minute with nothing counted leaves the range at zero") {
        for
          refused <- repository.charge(range, t0, _ => false)
          after <- repository.counts(range, t0)
        yield assertTrue(!refused.kept, after == SmsCounts(0, 0))
      },
      test("a check reads and does not count") {
        for
          _ <- repository.charge(range, t0, _ => true)
          _ <- ZIO.foreachDiscard(1 to 5)(_ => repository.counts(range, t0))
          after <- repository.counts(range, t0)
          empty <- repository.counts(SmsRange("tenant-a", "9999"), t0)
        yield assertTrue(after == SmsCounts(1, 0), empty == SmsCounts(0, 0))
      },
      test("a verification is counted in its minute, with or without a code sent in it, and is in the hour a charge answers") {
        for
          _ <- repository.verified(range, t0)
          _ <- repository.charge(range, t0, _ => true)
          _ <- repository.verified(range, t0)
          _ <- repository.verified(range, t0.plusSeconds(120))
          charged <- repository.charge(range, t0.plusSeconds(120), _ => true)
        yield assertTrue(charged.counts == SmsCounts(2, 3))
      },
      test("a code given back is taken from its own minute, and never below zero") {
        for
          _ <- repository.charge(range, t0, _ => true)
          _ <- repository.charge(range, t0.plusSeconds(60), _ => true)
          _ <- repository.release(range, t0)
          _ <- repository.release(range, t0)
          _ <- repository.release(range, t0.plusSeconds(600))
          counts <- repository.counts(range, t0.plusSeconds(60))
        yield assertTrue(counts == SmsCounts(1, 0))
      },
      test("ranges and tenants are apart, and a request of no tenant is a tenant of its own") {
        val other = range.copy(prefix = "4916")
        val tenantB = range.copy(tenantId = "tenant-b")
        val none = range.copy(tenantId = "")
        for
          _ <- repository.charge(range, t0, _ => true)
          _ <- repository.charge(range, t0, _ => true)
          _ <- repository.charge(other, t0, _ => true)
          _ <- repository.charge(none, t0, _ => true)
          a <- repository.counts(range, t0)
          b <- repository.counts(other, t0)
          c <- repository.counts(tenantB, t0)
          d <- repository.counts(none, t0)
        yield assertTrue(a == SmsCounts(2, 0), b == SmsCounts(1, 0), c == SmsCounts(0, 0), d == SmsCounts(1, 0))
      },
      test("forgets the ranges a prefix is in or contains, of every tenant, and every range for none") {
        val tenantB = range.copy(tenantId = "tenant-b")
        val other = range.copy(prefix = "4916")
        for
          _ <- ZIO.foreachDiscard(List(range, tenantB, other))(r => repository.charge(r, t0, _ => true))
          _ <- repository.forget(Some("4915"))
          afterPrefix <- ZIO.foreach(List(range, tenantB, other))(repository.counts(_, t0))
          _ <- repository.charge(range, t0, _ => true)
          // A longer value, the digits of a whole number, names its range.
          _ <- repository.forget(Some("491512"))
          afterLong <- repository.counts(range, t0)
          _ <- repository.forget(Some("9"))
          untouched <- repository.counts(other, t0)
          _ <- repository.forget(None)
          afterAll <- repository.counts(other, t0)
        yield assertTrue(
          afterPrefix == List(SmsCounts(0, 0), SmsCounts(0, 0), SmsCounts(1, 0)),
          afterLong == SmsCounts(0, 0),
          untouched == SmsCounts(1, 0),
          afterAll == SmsCounts(0, 0),
        )
      },
      test("prunes the minutes up to the one given and nothing after, in batches, and says how many it removed") {
        val minute = SmsBudgetRepository.minuteOf(t0)
        for
          _ <- ZIO.foreachDiscard(0 until 25)(i => repository.charge(range, t0.plusSeconds(i * 60L), _ => true))
          first <- repository.prune(minute + 9, 4)
          second <- repository.prune(minute + 9, 4)
          third <- repository.prune(minute + 9, 4)
          again <- repository.prune(minute + 9, 4)
          rest <- repository.counts(range, t0.plusSeconds(24 * 60))
        yield assertTrue((first, second, third, again) == (4, 4, 2, 0), rest == SmsCounts(15, 0))
      },
      test("several prunes at once all succeed, whoever does the work") {
        val minute = SmsBudgetRepository.minuteOf(t0)
        for
          _ <- ZIO.foreachDiscard(0 until 4)(i => repository.charge(range, t0.plusSeconds(i * 60L), _ => true))
          results <- ZIO.foreachPar(1 to 8)(_ => repository.prune(minute + 1, 100).exit)
          rest <- repository.counts(range, t0.plusSeconds(3 * 60))
        yield assertTrue(results.forall(_.isSuccess), rest == SmsCounts(2, 0))
      },
    )

object SmsBudgetRepositorySpec:
  case class Env(repository: SmsBudgetRepository)

  val t0: Instant = Instant.parse("2026-10-21T10:00:00Z")
  val range: SmsRange = SmsRange(tenantId = "tenant-a", prefix = "4915")
