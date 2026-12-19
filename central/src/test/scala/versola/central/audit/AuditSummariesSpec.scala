package versola.central.audit

import versola.central.audit.AuditSummaries.*
import zio.json.*
import zio.json.ast.Json
import zio.test.{Summary as _, *}

import java.time.Instant

object AuditSummariesSpec extends ZIOSpecDefault:
  private val t0 = Instant.parse("2026-11-03T00:00:00Z")
  private def at(minutes: Long) = t0.plusSeconds(minutes * 60)

  private def summary(
      ips: List[IpCount] = Nil,
      agents: List[UserAgentCount] = Nil,
      factors: List[Factor] = Nil,
      sessions: SessionCount = SessionCount(created = 0, ended = 0),
      window: Window = Window(from = t0, to = at(600), retentionFrom = t0),
  ) = Summary(
    window = window,
    byKind = Nil,
    byClient = Nil,
    ips = ips,
    userAgents = agents,
    sessions = sessions,
    countries = countriesOfIps(ips),
    factors = factors,
    high = Nil,
  )

  private def ip(n: Int, count: Long, country: Option[String] = None) =
    IpCount(ip = s"10.0.0.$n", firstSeen = at(n.toLong), lastSeen = at(n + 100L), count = count, country = country)

  def spec = suite("AuditSummaries")(
    test("nothing to add is no summary, and one summary is itself") {
      val only = summary(ips = List(ip(1, 3)))
      assertTrue(merge(Nil).isEmpty, merge(List(only)).contains(only))
    },
    test("the addresses of two cells are one list: counts add up, the first and last time widen, most used first, cut to auth's bound") {
      val one = summary(ips = (1 to TopLimit).toList.map(n => ip(n, 100L - n)))
      val two = summary(ips = (TopLimit to TopLimit + 20).toList.map(n => ip(n, 1000L - n)))
      val merged = merge(List(one, two)).map(_.ips)
      // 10.0.0.50 is in both (50 + 950), and the least used of the 70 distinct addresses are the ones left out
      assertTrue(
        merged.exists(_.size == TopLimit),
        merged.exists(_.head.count == 1000L),
        merged.exists(list => list.map(_.count) == list.map(_.count).sorted.reverse),
      )
    },
    test("an address in the most used 50 of one cell only has the count of that cell: a lower bound, never more than there is") {
      val one = summary(ips = (1 to TopLimit).toList.map(n => ip(n, 1000L)))
      val two = summary(ips = List(ip(TopLimit + 1, 5)))
      val merged = merge(List(one, two)).map(_.ips)
      assertTrue(merged.exists(_.size == TopLimit), merged.exists(!_.exists(_.ip == s"10.0.0.${TopLimit + 1}")))
    },
    test("the sessions are counts of events and add up exactly, whatever the cells share") {
      val merged = merge(List(summary(sessions = SessionCount(3, 2)), summary(sessions = SessionCount(4, 1)), summary(sessions = SessionCount(0, 5))))
      assertTrue(merged.map(_.sessions) == Some(SessionCount(created = 7, ended = 8)))
    },
    test("the countries are derived from the merged addresses, as auth derives its own from its addresses") {
      val one = summary(ips = List(ip(1, 3, Some("KZ")), ip(2, 1, Some("DE"))))
      val two = summary(ips = List(ip(1, 4, Some("KZ")), ip(3, 9, Some("RU"))))
      val merged = merge(List(one, two)).map(_.countries.map(c => (c.country, c.count)))
      assertTrue(merged == Some(List(("RU", 9L), ("KZ", 7L), ("DE", 1L))))
    },
    test("the factors are merged newest first and cut to their bound") {
      val one = summary(factors = (1 to FactorLimit).toList.map(n => Factor("account.password_changed", at(n.toLong))))
      val two = summary(factors = (1 to 10).toList.map(n => Factor("account.passkey_added", at(1000L + n))))
      val merged = merge(List(one, two)).map(_.factors)
      assertTrue(
        merged.exists(_.size == FactorLimit),
        merged.exists(_.head == Factor("account.passkey_added", at(1010))),
        merged.exists(list => list.map(_.at) == list.map(_.at).sorted.reverse),
      )
    },
    test("the window is the widest of the cells', and the history is complete from the latest start any of them has") {
      val one = summary(window = Window(from = at(10), to = at(500), retentionFrom = at(0)))
      val two = summary(window = Window(from = at(5), to = at(300), retentionFrom = at(60)))
      assertTrue(merge(List(one, two)).map(_.window) == Some(Window(from = at(5), to = at(500), retentionFrom = at(60))))
    },
    test("a summary as auth answers it is read, and one that is not is refused") {
      val ok = summary(ips = List(ip(1, 3, Some("KZ")))).toJsonAST.toOption.flatMap(_.asObject)
      assertTrue(ok.exists(obj => decode(obj).isRight), decode(Json.Obj("byKind" -> Json.Arr())).isLeft)
    },
  )
