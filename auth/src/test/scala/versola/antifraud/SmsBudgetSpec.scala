package versola.antifraud

import versola.oauth.client.model.TenantId
import versola.util.UnitSpecBase
import zio.ZIO
import zio.test.*

import java.time.Instant

object SmsBudgetSpec extends UnitSpecBase:

  private val t0 = Instant.parse("2026-10-21T10:00:00Z")
  private val tenant = Some(TenantId("tenant-a"))

  import SmsBudget.Decision

  private def budgetOf(
      repository: InMemorySmsBudgetRepository,
      sentPerHour: Int = 0,
      minVolume: Int = 0,
      minConversion: Double = 0.1,
      byPrefix: Map[String, SmsLimit] = Map.empty,
  ) =
    SmsBudget(AntifraudTestSettings.smsBudget, repository, () => SmsLimits(SmsLimit(sentPerHour, minVolume, minConversion), byPrefix))

  /** Charges `count` codes, as the sign-in does for real sends; those the budget refuses are not counted. */
  private def sendTo(budget: SmsBudget, prefix: String, count: Int, at: Instant = t0, tenantId: Option[TenantId] = tenant) =
    ZIO.foreachDiscard(1 to count)(_ => budget.decide(tenantId, prefix, at, charge = true))

  private def allowed(budget: SmsBudget, tenantId: Option[TenantId], prefix: String, at: Instant) =
    budget.decide(tenantId, prefix, at, charge = false).map(_ == Decision.Allowed)

  def spec = suite("SmsBudget")(
    test("without enforcing, a closed range is answered WouldRefuse with its reason, and the code that goes out is counted all the same") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 3)
      for
        answers <- ZIO.foreach(1 to 5)(_ => budget.assess(tenant, "491512", t0, charge = true, conversionBreaker = true, enforce = false))
        afterwards <- budget.assess(tenant, "491512", t0, charge = false, conversionBreaker = true, enforce = true)
      yield assertTrue(
        answers.map(_.decision) == List(Decision.Allowed, Decision.Allowed, Decision.Allowed, Decision.WouldRefuse, Decision.WouldRefuse),
        answers.drop(3).forall(_.reason.contains(SmsBudget.Reason.Cap)),
        // The window holds what went out (five), so enforcing from now on starts from the truth.
        afterwards.decision == Decision.Refused,
      )
    },
    test("says why: the cap, or too few verified of those sent") {
      val capped = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 2)
      val cold = budgetOf(InMemorySmsBudgetRepository(), minVolume = 5, minConversion = 0.5)
      for
        _ <- sendTo(capped, "491512", 2)
        _ <- sendTo(cold, "491512", 5)
        cap <- capped.assess(tenant, "491512", t0, charge = false, conversionBreaker = true, enforce = true)
        conversion <- cold.assess(tenant, "491512", t0, charge = false, conversionBreaker = true, enforce = true)
        without <- cold.assess(tenant, "491512", t0, charge = false, conversionBreaker = false, enforce = true)
      yield assertTrue(
        cap.reason.contains(SmsBudget.Reason.Cap),
        conversion.reason.contains(SmsBudget.Reason.Conversion),
        without.reason.isEmpty,
        SmsBudget.Reason.Cap.label == "cap",
        SmsBudget.Reason.Conversion.label == "conversion",
      )
    },
    test("allows everything while no limit is configured, and writes nothing") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository)
      for
        _ <- sendTo(budget, "491512", 100)
        open <- allowed(budget, tenant, "491512", t0)
        charged <- budget.decide(tenant, "491512", t0, charge = true)
      yield assertTrue(open, charged == Decision.Allowed, repository.size == 0)
    },
    test("closes a range after sentPerHour codes, and only that range of that tenant") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 5)
      for
        _ <- sendTo(budget, "491512", 5)
        same <- allowed(budget, tenant, "491512", t0)
        // The same range, other digits after the prefix: same range.
        sameRange <- allowed(budget, tenant, "491519", t0)
        otherRange <- allowed(budget, tenant, "491612", t0)
        otherTenant <- allowed(budget, Some(TenantId("tenant-b")), "491512", t0)
        noTenant <- allowed(budget, None, "491512", t0)
      yield assertTrue(!same, !sameRange, otherRange, otherTenant, noTenant)
    },
    test("a code that is refused is not counted: the range holds what was sent, and no more") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 3)
      for
        answers <- ZIO.foreach(1 to 10)(_ => budget.decide(tenant, "4915", t0, charge = true))
        counts <- repository.counts(SmsRange("tenant-a", "4915"), t0)
      yield assertTrue(answers.count(_ == Decision.Allowed) == 3, answers.drop(3).forall(_ == Decision.Refused), counts.sent == 3)
    },
    test("a range that is closed and enforcing is refused without a charge, and an open one still charges") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 2)
      for
        _ <- sendTo(budget, "4915", 2)
        chargesWhileOpen = repository.charges.get
        refused <- ZIO.foreach(1 to 5)(_ => budget.assess(tenant, "4915", t0, charge = true, conversionBreaker = true, enforce = true))
        counts <- repository.counts(SmsRange("tenant-a", "4915"), t0)
      yield assertTrue(
        chargesWhileOpen == 2,
        refused.forall(v => v.decision == Decision.Refused && v.reason.contains(SmsBudget.Reason.Cap)),
        repository.charges.get == 2,
        counts.sent == 2,
      )
    },
    test("a closed range in shadow still charges, so the window holds what went out") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 1)
      for
        _ <- ZIO.foreachDiscard(1 to 3)(_ => budget.assess(tenant, "4915", t0, charge = true, conversionBreaker = true, enforce = false))
        counts <- repository.counts(SmsRange("tenant-a", "4915"), t0)
      yield assertTrue(repository.charges.get == 3, counts.sent == 3)
    },
    test("opens again as the hour moves on") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 5)
      for
        _ <- sendTo(budget, "491512", 5, at = t0)
        within <- allowed(budget, tenant, "491512", t0.plusSeconds(59 * 60))
        after <- allowed(budget, tenant, "491512", t0.plusSeconds(61 * 60))
      yield assertTrue(!within, after)
    },
    test("closes a range that is not converting once it has enough volume, and not before") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), minVolume = 20, minConversion = 0.2)
      for
        _ <- sendTo(budget, "491512", 19)
        early <- allowed(budget, tenant, "491512", t0)
        _ <- sendTo(budget, "491512", 1)
        closed <- allowed(budget, tenant, "491512", t0).map(!_)
        _ <- ZIO.foreachDiscard(1 to 4)(_ => budget.verified(tenant, "491512", t0))
        converting <- allowed(budget, tenant, "491512", t0)
      yield assertTrue(early, closed, converting)
    },
    test("a range that converts well is never closed by volume alone") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), minVolume = 20, minConversion = 0.2)
      for
        _ <- ZIO.foreachDiscard(1 to 1000): i =>
          budget.decide(tenant, "4915", t0, charge = true) *> budget.verified(tenant, "4915", t0).when(i % 10 != 0)
        open <- allowed(budget, tenant, "4915", t0)
      yield assertTrue(open)
    },
    test("the longest prefix of `byPrefix` a number starts with decides its limit, and the default applies to the others") {
      val budget = budgetOf(
        InMemorySmsBudgetRepository(),
        sentPerHour = 100,
        byPrefix = Map("49" -> SmsLimit(sentPerHour = 2), "4915" -> SmsLimit(sentPerHour = 4)),
      )
      for
        _ <- sendTo(budget, "4915", 4)
        _ <- sendTo(budget, "4916", 2)
        _ <- sendTo(budget, "4412", 2)
        longest <- allowed(budget, tenant, "4915", t0)
        shorter <- allowed(budget, tenant, "4916", t0)
        default <- allowed(budget, tenant, "4412", t0)
      yield assertTrue(!longest, !shorter, default)
    },
    test("forgetting a prefix empties the ranges it is in or contains of every tenant, and forgetting none empties them all") {
      val other = Some(TenantId("tenant-b"))
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 1)
      for
        _ <- sendTo(budget, "4915", 1)
        _ <- sendTo(budget, "4915", 1, tenantId = other)
        _ <- sendTo(budget, "4916", 1)
        _ <- budget.forget(Some("4915"))
        a <- allowed(budget, tenant, "4915", t0)
        b <- allowed(budget, other, "4915", t0)
        c <- allowed(budget, tenant, "4916", t0)
        _ <- sendTo(budget, "4915", 1)
        // A longer value (a whole number's digits) names its range.
        _ <- budget.forget(Some("491512"))
        afterLong <- allowed(budget, tenant, "4915", t0)
        _ <- budget.forget(None)
        every <- allowed(budget, tenant, "4916", t0)
      yield assertTrue((a, b, c) == (true, true, false), afterLong, every, repository.size == 0)
    },
    test("forgets what is past the hour, and keeps the hour") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 1)
      for
        _ <- sendTo(budget, "4915", 1, at = t0)
        _ <- sendTo(budget, "4916", 1, at = t0.plusSeconds(50 * 60))
        halfAnHour <- budget.prune(t0.plusSeconds(30 * 60), batch = 100, batches = 10)
        kept = repository.size
        later <- budget.prune(t0.plusSeconds(2 * 3600), batch = 100, batches = 10)
      yield assertTrue(halfAnHour == 0L, kept == 2, later == 2L, repository.size == 0)
    },
    test("pruning goes on in batches while they come back full, and stops at the number it may make") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 100)
      for
        _ <- ZIO.foreachDiscard(1 to 10)(minute => sendTo(budget, "4915", 1, at = t0.plusSeconds(minute * 60L)))
        two <- budget.prune(t0.plusSeconds(3 * 3600), batch = 3, batches = 2)
        rest <- budget.prune(t0.plusSeconds(3 * 3600), batch = 3, batches = 10)
      yield assertTrue(two == 6L, rest == 4L)
    },
    test("a check that charges nothing neither counts nor creates a range") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 2)
      for
        _ <- ZIO.foreachDiscard(1 to 10)(_ => budget.decide(tenant, "4915", t0, charge = false))
        open <- allowed(budget, tenant, "4915", t0)
      yield assertTrue(repository.size == 0, open)
    },
    test("a code given back is not counted") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 2)
      for
        _ <- sendTo(budget, "4915", 2)
        closed <- allowed(budget, tenant, "4915", t0).map(!_)
        _ <- budget.release(tenant, "4915", t0)
        reopened <- allowed(budget, tenant, "4915", t0)
      yield assertTrue(closed, reopened)
    },
    test("requests arriving at once cannot go past the limit") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 10)
      ZIO.foreachPar(1 to 200)(_ => budget.decide(tenant, "4915", t0, charge = true)).map: results =>
        assertTrue(results.count(_ == Decision.Allowed) == 10)
    },
    test("a code given back after its minute is over is taken from its own minute") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 2)
      for
        _ <- sendTo(budget, "4915", 2, at = t0)
        _ <- budget.release(tenant, "4915", t0)
        reopened <- allowed(budget, tenant, "4915", t0.plusSeconds(90))
        // an hour later, the minute of the charge is out of the hour: a late give-back of it touches nothing that counts
        _ <- sendTo(budget, "4915", 1, at = t0.plusSeconds(3600))
        _ <- budget.release(tenant, "4915", t0)
        stillOpen <- allowed(budget, tenant, "4915", t0.plusSeconds(3600))
        _ <- sendTo(budget, "4915", 1, at = t0.plusSeconds(3600))
        closed <- allowed(budget, tenant, "4915", t0.plusSeconds(3600)).map(!_)
      yield assertTrue(reopened, stillOpen, closed)
    },
    test("the conversion breaker can be left out for a request, the hourly limit cannot") {
      val budget = budgetOf(InMemorySmsBudgetRepository(), sentPerHour = 100, minVolume = 3, minConversion = 0.5)
      for
        _ <- sendTo(budget, "4915", 3)
        withBreaker <- budget.decide(tenant, "4915", t0, charge = false, conversionBreaker = true)
        without <- budget.decide(tenant, "4915", t0, charge = false, conversionBreaker = false)
      yield assertTrue(withBreaker == Decision.Refused, without == Decision.Allowed)
    },
    test("where the database cannot be asked a code is not allowed: a charge and a check both fail, and nothing is counted") {
      val repository = InMemorySmsBudgetRepository()
      val budget = budgetOf(repository, sentPerHour = 5)
      repository.failing = true
      for
        charged <- budget.decide(tenant, "4915", t0, charge = true).exit
        checked <- budget.decide(tenant, "4915", t0, charge = false).exit
        _ = repository.failing = false
        counts <- repository.counts(SmsRange("tenant-a", "4915"), t0)
      yield assertTrue(charged.isFailure, checked.isFailure, counts.sent == 0)
    },
    test("no limit means no database: a failing one is not asked") {
      val repository = InMemorySmsBudgetRepository()
      repository.failing = true
      budgetOf(repository).decide(tenant, "4915", t0, charge = true).map(decision => assertTrue(decision == Decision.Allowed))
    },
  )
