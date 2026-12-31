package versola.e2e.flows.antifraud

import versola.e2e.support.AntifraudFixture.{AsnDatabase, CountryRules, GeoDatabase, ListEntry}
import versola.e2e.support.AntifraudInstance.Decision
import versola.e2e.support.{*, given}
import zio.*
import zio.http.{Client, Status}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.util.UUID

/** The antifraud decision of an OTP request, over HTTP, on two auth instances sharing one database.
  *
  * The unit specs prove the rules against stubs; this proves them through the wiring: the `antifraud` config block,
  * the velocity counters' flush and load through Postgres between instances, the copy of central's lists and settings and its reload,
  * the address read from the tenant's IP header, and whether a code goes out. Each case reads the decision and the outcome (`sent`, `faked`, `blocked`) from the
  * request's own `receive-http` line (`antifraud` key): outside production auth calls no SMS provider, so the outcome
  * is where a send is recorded, at the place it would be made.
  *
  * The fixture's limits: ten codes to a number and four requests from an address in an hour (see [[AntifraudFixture]]).
  * Every case has a number of its own and addresses it picked at random, so neither a rerun nor another case counts
  * against it.
  *
  * The lists and the settings are central's, so every case makes its entries through central's admin API, which is how an
  * entry reaches the lists in a deployment (`seeded`), and one changes the settings the same way, through central with
  * `If-Match`. The instances copy both from central on a poll.
  */
object AntifraudOtpSpec extends ZIOSpec[AntifraudFixture & E2EConfig & Client & OAuthClient & CentralApi]:

  override val bootstrap: ZLayer[Any, Any, AntifraudFixture & E2EConfig & Client & OAuthClient & CentralApi] =
    val clients = (E2EConfig.live ++ Client.default) >+> OAuthClient.live
    clients >+> CentralApi.live >+> AntifraudFixture.layer

  private val Path = "/challenge/phone"

  /** What one request for a code came to: the step the conversation is on afterwards and the check that was logged. */
  private case class Attempt(step: Option[ConversationStep], decision: Decision):
    def refused: Boolean = step.contains(ConversationStep.AccessDenied)
    def answeredWithCodeStep: Boolean = step.contains(ConversationStep.Otp)

  /** An address of its own, so that the line of a request can be told from the others and no count is shared. */
  private def randomIp(): String =
    val bits = UUID.randomUUID().getLeastSignificantBits
    s"10.${(bits >>> 16) & 0xff}.${(bits >>> 8) & 0xff}.${(bits & 0xff).max(3)}"

  /** Waits until `probe` answers, which is what an asynchronous effect (a log line, a reload) is awaited with. */
  private def awaited[A](what: String, timeout: Duration = 20.seconds, every: Duration = 200.millis)(probe: Task[Option[A]]): Task[A] =
    def loop: Task[A] =
      probe.flatMap:
        case Some(found) => ZIO.succeed(found)
        case None => ZIO.sleep(every) *> loop
    loop.timeoutFail(RuntimeException(s"timed out waiting for $what"))(timeout)

  private def request(instance: AntifraudInstance, s: Flows.Setup, ip: String): Task[Option[ConversationStep]] =
    val auth = instance.auth
    for
      authorize <- auth.authorize(clientId = Some(s.clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      challenge <- auth.getChallenge(cookie)
      _ <- auth.submitPhone(cookie, s.phone.get, challenge.csrf, Some(ip))
      next <- auth.getChallenge(cookie)
    yield next.step

  private def logged(instance: AntifraudInstance, ip: String): Task[List[Decision]] =
    instance.decisions.map(_.filter(d => d.ip.contains(ip) && d.path == Path))

  /** Asks `instance` for a code for the setup's number from `ip`, and returns the answer with the check the request
    * logged (the line is written when the response is done, so it is awaited). */
  private def attempt(instance: AntifraudInstance, s: Flows.Setup, ip: String): Task[Attempt] =
    for
      before <- logged(instance, ip).map(_.size)
      step <- request(instance, s, ip)
      decision <- awaited(s"the receive-http line of the request from $ip")(logged(instance, ip).map(_.drop(before).headOption))
    yield Attempt(step, decision)

  /** Asks `instance` until a request is refused, at most `max` times, a pause between them. */
  private def untilRefused(instance: AntifraudInstance, s: Flows.Setup, max: Int): Task[(Int, Option[Attempt])] =
    ZIO.iterate((0, Option.empty[Attempt]))(state => state._2.isEmpty && state._1 < max)((n, _) =>
      ZIO.sleep(700.millis) *> attempt(instance, s, randomIp()).map(a => (n + 1, Option.when(a.refused)(a))),
    )

  /** Seeds `entries` through central's admin API (`POST /antifraud/global/lists`, as an operator does) and waits until
    * `instance` enforces them: central stores them after auth validated them, and the instance copies the lists on its next
    * poll of central and reloads. A case that asks the other instance too uses [[seededOn]] with both. */
  private def seeded(instance: AntifraudInstance, s: Flows.Setup)(entries: ListEntry*): ZIO[CentralApi, Throwable, Unit] =
    seededOn(List(instance), s)(entries*)

  /** [[seeded]] for every one of `instances`: each copies and reloads the lists on its own clock, so the entry is enforced by
    * one before the other has it, and a request the other answers in between meets none of them.
    *
    * A deny entry of a network nobody else uses goes last and says when: a copy that has it has every entry made before it,
    * whereas one that falls between two of the requests would show the probe's rule with the entries after it still missing.
    * Every poll comes from another address of the network, so that the address limit does not refuse the polls before the
    * entry is there to. */
  private def seededOn(instances: List[AntifraudInstance], s: Flows.Setup)(entries: ListEntry*): ZIO[CentralApi, Throwable, Unit] =
    val bits = UUID.randomUUID().getLeastSignificantBits
    val network = s"10.${(bits >>> 8) & 0xff}.${bits & 0xff}"
    for
      central <- ZIO.service[CentralApi]
      until <- Clock.instant.map(_.plusSeconds(3600))
      // An hour is as long as a case needs, and an entry that expires is not left on the lists of the stack; a case that
      // names an expiry keeps its own.
      expiring = (entry: ListEntry) => entry.copy(expiresAt = entry.expiresAt.orElse(Some(until)))
      _ <- AntifraudFixture.seed(
        central,
        (entries.toList :+ ListEntry("deny", "cidr", s"$network.0/24", expiresAt = None, shadow = false, phone = None)).map(expiring),
      )
      _ <- ZIO.foreachDiscard(instances): instance =>
        awaited(s"${instance.name} to reload the lists", timeout = 30.seconds, every = 500.millis)(
          attempt(instance, s, s"$network.${1 + scala.util.Random.nextInt(250)}").map(a =>
            Option.when(a.decision.rules.contains("deny_list:cidr"))(()),
          ),
        )
    yield ()

  private def velocitySuite = suite("velocity across instances")(
    test("the limit on a number fires on the other instance after flush and load, and a refused request sends no code") {
      val limit = AntifraudFixture.PhoneLimitPerHour
      // Six requests in, each instance holds three. A request is refused when the count with it in exceeds the limit.
      // With what the other instance flushed loaded that is the 5th probe; alone, the instance gets there only at the 8th.
      val probes = limit - 3
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        // Alternating: neither instance holds more than half of the limit, so each lets all of them through.
        firsts <- ZIO.foreach(List(f.a, f.b, f.a, f.b, f.a, f.b))(attempt(_, s, randomIp()))
        // Whatever B is asked is counted (and let through) until B has loaded what A flushed. The probes go on, spaced
        // by more than a flush interval, until one is refused.
        fromB <- untilRefused(f.b, s, probes)
        // A learns of B's requests the same way.
        onA <- untilRefused(f.a, s, probes)
        (probed, refusal) = fromB
      yield assertTrue(
        firsts.forall(a =>
          a.answeredWithCodeStep && a.decision.decision == "Allow" && a.decision.rules.isEmpty && a.decision.outcome.contains("sent"),
        ),
      ) &&
        assertTrue(refusal.isDefined).label("B must refuse a request within the probes: the count of A reached it") &&
        assertTrue(probed < probes).label("B alone would have refused only after more probes than were made") &&
        assertTrue(
          refusal.exists(_.decision.decision == "Block"),
          refusal.exists(_.decision.rules.contains("velocity_phone_1h")),
          refusal.exists(_.decision.outcome.contains("blocked")),
        ).label("the refused request sends no code") &&
        assertTrue(onA._2.exists(_.decision.rules.contains("velocity_phone_1h"))).label("A must refuse too, from B's count")
    },
    test("a request refused for its address does not raise the count of its number") {
      val ipLimit = AntifraudFixture.IpLimitPerHour
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        busy = randomIp()
        within <- ZIO.foreach(List.range(0, ipLimit))(_ => attempt(f.a, s, busy))
        // Over the address's limit, and so refused. Counted, they would push the number far over its own limit (ten).
        refused <- ZIO.foreach(List.range(0, AntifraudFixture.PhoneLimitPerHour))(_ => attempt(f.a, s, busy))
        // The same number from an address that has no count: it has ipLimit requests counted, not more.
        other <- attempt(f.a, s, randomIp())
      yield assertTrue(
        within.forall(a => a.answeredWithCodeStep && a.decision.decision == "Allow" && a.decision.outcome.contains("sent")),
        refused.forall(a =>
          a.refused && a.decision.decision == "Block" && a.decision.rules == List("velocity_ip_1h") && a.decision.outcome.contains("blocked"),
        ),
        other.answeredWithCodeStep,
        other.decision.decision == "Allow",
        other.decision.outcome.contains("sent"),
      )
    },
  )

  private def listsSuite = suite("lists over HTTP")(
    test("an entry made through the central API is enforced by auth on the OTP request, on both instances, and sends no code") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("deny", "ip", ip, expiresAt = None, shadow = false, phone = None))
        onA <- attempt(f.a, s, ip)
        onB <- awaited("instance B to reload the lists")(attempt(f.b, s, ip).map(a => Option.when(a.refused)(a)))
      yield assertTrue(
        onA.refused,
        onA.decision.decision == "Block",
        onA.decision.rules == List("deny_list:ip"),
        onA.decision.outcome.contains("blocked"),
        onB.decision.outcome.contains("blocked"),
        onB.decision.rules == List("deny_list:ip"),
      )
    },
    test("a deny entry seeded in SQL refuses the request on both instances and sends no code") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("deny", "ip", ip, expiresAt = None, shadow = false, phone = None))
        onA <- attempt(f.a, s, ip)
        onB <- awaited("instance B to reload the lists")(attempt(f.b, s, ip).map(a => Option.when(a.refused)(a)))
      yield assertTrue(
        onA.refused,
        onA.decision.decision == "Block",
        onA.decision.rules == List("deny_list:ip"),
        onB.decision.outcome.contains("blocked"),
      )
    },
    test("a fake entry answers like a send and sends nothing, where the same number from another address gets a code") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("fake", "ip", ip, expiresAt = None, shadow = false, phone = None))
        faked <- attempt(f.a, s, ip)
        control <- attempt(f.a, s, randomIp())
      yield assertTrue(
        faked.answeredWithCodeStep,
        faked.decision.decision == "Fake",
        faked.decision.rules == List("fake_list:ip"),
        faked.decision.outcome.contains("faked"),
        control.answeredWithCodeStep,
        control.decision.decision == "Allow",
        control.decision.outcome.contains("sent"),
      )
    },
    test("an allow entry does not beat a deny entry of the same address") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(
          ListEntry("allow", "ip", ip, expiresAt = None, shadow = false, phone = None),
          ListEntry("deny", "ip", ip, expiresAt = None, shadow = false, phone = None),
        )
        denied <- attempt(f.a, s, ip)
      yield assertTrue(
        denied.refused,
        denied.decision.decision == "Block",
        denied.decision.rules.contains("deny_list:ip"),
        denied.decision.outcome.contains("blocked"),
      )
    },
    test("an allowed address inside a denied network is let through, and another address of the network is refused") {
      val bits = UUID.randomUUID().getLeastSignificantBits
      val network = s"10.${(bits >>> 8) & 0xff}.${bits & 0xff}"
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        _ <- seeded(f.a, s)(
          ListEntry("deny", "cidr", s"$network.0/24", expiresAt = None, shadow = false, phone = None),
          ListEntry("allow", "ip", s"$network.7", expiresAt = None, shadow = false, phone = None),
        )
        allowed <- attempt(f.a, s, s"$network.7")
        denied <- attempt(f.a, s, s"$network.8")
      yield assertTrue(
        allowed.answeredWithCodeStep,
        allowed.decision.decision == "Allow",
        allowed.decision.rules == List("allow_list:ip"),
        allowed.decision.outcome.contains("sent"),
        denied.refused,
        denied.decision.rules == List("deny_list:cidr"),
        denied.decision.outcome.contains("blocked"),
      )
    },
    test("a deny entry stops refusing once it has expired") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        until <- Clock.instant.map(_.plusSeconds(10))
        _ <- seeded(f.a, s)(ListEntry("deny", "ip", ip, expiresAt = Some(until), shadow = false, phone = None))
        before <- attempt(f.a, s, ip)
        // The entry stays in the snapshot until the next reload, but the lookup ignores it once its time has passed.
        after <- awaited("the entry to expire", timeout = 40.seconds, every = 1.second)(
          attempt(f.a, s, ip).map(a => Option.when(!a.refused)(a)),
        )
        now <- Clock.instant
      yield assertTrue(
        before.refused,
        before.decision.rules == List("deny_list:ip"),
        before.decision.outcome.contains("blocked"),
        !now.isBefore(until),
        after.answeredWithCodeStep,
        after.decision.decision == "Allow",
        after.decision.outcome.contains("sent"),
      )
    },
    test("a shadow entry is matched and does not enforce") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("deny", "ip", ip, shadow = true, expiresAt = None, phone = None))
        shadowed <- attempt(f.a, s, ip)
      yield assertTrue(
        shadowed.answeredWithCodeStep,
        shadowed.decision.decision == "Allow",
        shadowed.decision.rules == List("shadow_list:ip"),
        shadowed.decision.outcome.contains("sent"),
      )
    },
  )

  /** An address of the hosting network of the fixture's ASN database, one of many so that no count of an address is shared. */
  private def hostingIp(): String = s"${AsnDatabase.HostingNetwork}.${1 + scala.util.Random.nextInt(AsnDatabase.HostingEnd - 1)}"

  /** An address of the AS that a case denies: nothing else of the suite sends from it (see [[AsnDatabase]]). */
  private def deniedAsnIp(): String =
    s"${AsnDatabase.HostingNetwork}.${AsnDatabase.HostingEnd + scala.util.Random.nextInt(AsnDatabase.DeniedAsnEnd - AsnDatabase.HostingEnd)}"

  /** An address of the country that a case denies, in no AS. */
  private def deniedCountryIp(): String =
    s"${AsnDatabase.HostingNetwork}.${AsnDatabase.DeniedAsnEnd + scala.util.Random.nextInt(256 - AsnDatabase.DeniedAsnEnd)}"

  /** An address in the fixture's country database in no AS, in the country of the suite's numbers. */
  private def homeIp(): String = s"${GeoDatabase.HomeNetwork}.${1 + scala.util.Random.nextInt(250)}"

  /** The carrier's range is in another country than the suite's numbers, so the rules on the country list themselves there (as
    * shadow rules, which is how the fixture starts them) and nothing else fired. */
  private def onlyCountryShadows(decision: Decision): Boolean = decision.rules.forall(CountryRules.map(rule => s"shadow:$rule").contains)

  private def carrierIp(): String = s"${AsnDatabase.CarrierNetwork}.${1 + scala.util.Random.nextInt(250)}"

  /** Takes the seeded entries of `valueType` (`asn`, `country`) out and waits until both instances have reloaded the lists, so that the case that follows
    * meets none. A request the entry refuses takes no step of its number's limit, so the polls can use one number. */
  private def removed(f: AntifraudFixture, s: Flows.Setup, valueType: String, ip: () => String): URIO[CentralApi, Unit] =
    (ZIO.serviceWithZIO[CentralApi](AntifraudFixture.unseed(_, valueType)) *> ZIO.foreachDiscard(List(f.a, f.b))(instance =>
      awaited(s"${instance.name} to drop the $valueType entry")(attempt(instance, s, ip()).map(a => Option.when(!a.refused)(()))),
    )).orDie

  private def asnSuite = suite("the ASN of the address")(
    test("a request from a hosting network fires asn_hosting and is challenged, one from a carrier's network does not") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        hosting <- attempt(f.a, s, hostingIp())
        carrier <- attempt(f.a, s, carrierIp())
      yield assertTrue(
        // 20 is the weight of the rule, and the fixture challenges from 15.
        hosting.decision.decision == "Challenge",
        hosting.decision.rules == List("asn_hosting"),
        hosting.decision.score == 20,
        hosting.decision.outcome.contains("challenged"),
        hosting.decision.asn.contains(AsnDatabase.HostingAsn),
        hosting.decision.asnClass.contains("hosting"),
        carrier.answeredWithCodeStep,
        carrier.decision.decision == "Allow",
        onlyCountryShadows(carrier.decision),
        carrier.decision.outcome.contains("sent"),
        carrier.decision.asn.contains(AsnDatabase.CarrierAsn),
        carrier.decision.asnClass.contains("other"),
      )
    },
    test("a deny entry for an AS refuses a request from it on the other instance too, and leaves the carrier's alone") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        // The polls that wait for the entry take steps of a number's limit: they use a number of their own.
        probe <- f.nextSetup
        gone <- f.nextSetup
        result <- (for
          until <- Clock.instant.map(_.plusSeconds(120))
          _ <- seeded(f.a, probe)(ListEntry("deny", "asn", AsnDatabase.DeniedAsn.toString, expiresAt = Some(until), shadow = false, phone = None))
          denied <- attempt(f.a, s, deniedAsnIp())
          onB <- awaited("instance B to reload the lists")(attempt(f.b, s, deniedAsnIp()).map(a => Option.when(a.refused)(a)))
          carrier <- attempt(f.a, s, carrierIp())
        yield assertTrue(
          denied.refused,
          denied.decision.decision == "Block",
          denied.decision.rules.contains("deny_list:asn"),
          denied.decision.outcome.contains("blocked"),
          onB.decision.rules.contains("deny_list:asn"),
          carrier.answeredWithCodeStep,
          carrier.decision.decision == "Allow",
          onlyCountryShadows(carrier.decision),
          carrier.decision.outcome.contains("sent"),
        )).ensuring(removed(f, gone, "asn", deniedAsnIp))
      yield result
    },
    test("the event log has the AS and its class of each step, and none for an address that is in no AS") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        _ <- attempt(f.a, s, hostingIp())
        _ <- attempt(f.a, s, carrierIp())
        _ <- attempt(f.a, s, randomIp())
        expected = Set[(String, Option[Int], Option[String])](
          ("challenged", Some(AsnDatabase.HostingAsn), Some("hosting")),
          ("sent", Some(AsnDatabase.CarrierAsn), Some("other")),
          ("sent", None, None),
        )
        // The writer takes a batch about every second.
        rows <- awaited("the events to be written")(
          AntifraudFixture.eventsOf(s.clientId).map(r => Option.when(r.map((o, a, c, _) => (o, a, c)).toSet == expected)(r)),
        )
      yield assertTrue(rows.map((outcome, asn, asnClass, _) => (outcome, asn, asnClass)).toSet == expected, rows.size == 3)
    },
    test("the event log has the country of each step, from the country database, and none for an address it does not know") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        hosting <- attempt(f.a, s, hostingIp())
        carrier <- attempt(f.a, s, carrierIp())
        _ <- attempt(f.a, s, randomIp())
        expected = Set[(String, Option[String])](
          ("challenged", Some(GeoDatabase.HostingCountry)),
          ("sent", Some(GeoDatabase.CarrierCountry)),
          ("sent", None),
        )
        // The writer takes a batch about every second.
        rows <- awaited("the events to be written")(
          AntifraudFixture.eventsOf(s.clientId).map(r => Option.when(r.map((outcome, _, _, country) => (outcome, country)).toSet == expected)(r)),
        )
      yield assertTrue(
        // The country is on the request's line too, and it is the geo file's, not the one the ASN database registers the AS in.
        hosting.decision.country.contains(GeoDatabase.HostingCountry),
        carrier.decision.country.contains(GeoDatabase.CarrierCountry),
        rows.map((outcome, _, _, country) => (outcome, country)).toSet == expected,
        rows.size == 3,
      )
    },
    test("a deny entry for the country of a range refuses a request from it on the other instance too, and leaves the carrier's alone") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        // The polls that wait for the entry take steps of a number's limit: they use a number of their own.
        probe <- f.nextSetup
        gone <- f.nextSetup
        result <- (for
          until <- Clock.instant.map(_.plusSeconds(120))
          _ <- seeded(f.a, probe)(ListEntry("deny", "country", GeoDatabase.DeniedCountry, expiresAt = Some(until), shadow = false, phone = None))
          denied <- attempt(f.a, s, deniedCountryIp())
          onB <- awaited("instance B to reload the lists")(attempt(f.b, s, deniedCountryIp()).map(a => Option.when(a.refused)(a)))
          carrier <- attempt(f.a, s, carrierIp())
        yield assertTrue(
          denied.refused,
          denied.decision.decision == "Block",
          denied.decision.rules.contains("deny_list:country"),
          denied.decision.outcome.contains("blocked"),
          denied.decision.country.contains(GeoDatabase.DeniedCountry),
          onB.decision.rules.contains("deny_list:country"),
          carrier.answeredWithCodeStep,
          carrier.decision.decision == "Allow",
          onlyCountryShadows(carrier.decision),
          carrier.decision.outcome.contains("sent"),
        )).ensuring(removed(f, gone, "country", deniedCountryIp))
      yield result
    },
  )

  /** The SMS budget is kept in the cell's database, so the instances of a cell apply one. */
  private def smsBudgetSuite = suite("the SMS budget of the cell")(
    test("is one for both instances: codes sent through either count against one limit, and what the table holds is the limit") {
      val operatorId = "00000000-0000-0000-0000-0000000e2e08"
      val limit = 20
      // The fixture's tenant lets a number nobody has register, so a code to any number of the range is a real one, which is what is counted.
      def toNumber(instance: AntifraudInstance, s: Flows.Setup): Task[Option[ConversationStep]] =
        val number = f"+49152${scala.util.Random.nextLong(100_000_000L)}%08d"
        for
          authorize <- instance.auth.authorize(clientId = Some(s.clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
          cookie = authorize.conversationCookie.get
          challenge <- instance.auth.getChallenge(cookie)
          _ <- instance.auth.submitPhone(cookie, number, challenge.csrf, Some(randomIp()))
          next <- instance.auth.getChallenge(cookie)
        yield next.step
      for
        f <- ZIO.service[AntifraudFixture]
        central <- ZIO.service[CentralApi]
        operator = central.asAdmin(operatorId)
        s = f.registration
        reset = operator.post("/antifraud/counters/reset", Json.Obj("scope" -> Json.Str("budget")))
        result <- (for
          // Nothing counted in the range from before, in either instance's database (they share one).
          cleared <- reset
          put <- operator.patch(
            "/antifraud/settings",
            Json.Obj(
              "smsLimits" -> Json.Obj("default" -> Json.Obj(
                "sentPerHour" -> Json.Num(limit),
                "minVolume" -> Json.Num(0),
                "minConversion" -> Json.Num(0.1),
              )),
            ),
          )
          // Alternating until both have refused: each instance copies the settings on its own clock, and the codes sent before it has them
          // are not counted. The limit is on what the database counts, whichever instance charged it.
          asked <- ZIO.iterate((List.empty[(String, Boolean)], Set.empty[String]))((_, refusedBy) => refusedBy.size < 2)((asked, refusedBy) =>
            val instance = if asked.size % 2 == 0 then f.a else f.b
            if asked.size >= 400 then ZIO.fail(RuntimeException(s"both instances did not refuse within ${asked.size} requests"))
            else
              ZIO.sleep(100.millis) *> toNumber(instance, s).map: step =>
                val denied = step.contains(ConversationStep.AccessDenied)
                ((instance.name -> denied) :: asked, if denied then refusedBy + instance.name else refusedBy),
          ).map(_._1.reverse)
          counted <- AntifraudFixture.smsBudgetSent("4915")
          acceptedBy = (name: String) => asked.count((who, denied) => who == name && !denied)
        yield assertTrue(cleared.status.isSuccess, put.status.isSuccess).label(s"the limit is set: ${put.status} ${put.body}") &&
          assertTrue(counted == limit.toLong).label(s"the database counts exactly the limit, whichever instance sent: $counted") &&
          assertTrue(acceptedBy(f.a.name) > 0 && acceptedBy(f.b.name) > 0).label("codes went out through both instances")).ensuring(
          operator.patch("/antifraud/settings", Json.Obj("smsLimits" -> Json.Null)).ignore *> reset.ignore,
        )
      yield result
    },
  )

  /** The settings, changed through central with `If-Match`. They are one row for the whole fixture, so the change is one no
    * other case reacts to (the weight of a rule only this case fires: `watch_list:cidr`) and is put back afterwards. */
  private def settingsSuite = suite("settings over HTTP")(
    test("a change made through central with If-Match is picked up by both instances; the same If-Match again is 412 and changes nothing") {
      val operatorId = "00000000-0000-0000-0000-0000000e2e04"
      val bits = UUID.randomUUID().getLeastSignificantBits
      val network = s"10.${(bits >>> 8) & 0xff}.${bits & 0xff}"
      def someIp = s"$network.${1 + scala.util.Random.nextInt(250)}"
      def withWeight(settings: Json.Obj, weight: Option[Int]): Json.Obj =
        val weights = weight.fold(Json.Obj())(w => Json.Obj("watch_list:cidr" -> Json.Num(w)))
        Json.Obj(settings.fields.filterNot(_._1 == "ruleWeights") :+ ("ruleWeights" -> weights))
      for
        f <- ZIO.service[AntifraudFixture]
        central <- ZIO.service[CentralApi]
        operator = central.asAdmin(operatorId)
        s <- f.nextSetup
        // a watch entry on a network of its own: 20 by default, which is a challenge at the fixture's challengeAt (15).
        // Both instances answer before the change, so both must have the entry first.
        _ <- seededOn(List(f.a, f.b), s)(ListEntry("watch", "cidr", s"$network.0/24", expiresAt = None, shadow = false, phone = None))
        read <- operator.get("/antifraud/settings")
        etag <- ZIO.fromOption(read.response.headers.get("ETag")).orElseFail(RuntimeException("no ETag on the read"))
        json <- read.obj
        original = Json.Obj(json.fields.filterNot(_._1 == "version"))
        // put back on whatever version the row is at by then, whether or not the case gets that far
        restore = operator.get("/antifraud/settings").flatMap: current =>
          current.obj.flatMap: o =>
            ZIO.foreachDiscard(current.response.headers.get("ETag")): version =>
              operator
                .withHeader("If-Match", version)
                .put("/antifraud/settings", Json.Obj("settings" -> withWeight(Json.Obj(o.fields.filterNot(_._1 == "version")), None)))
        result <- (for
          beforeA <- attempt(f.a, s, someIp)
          beforeB <- attempt(f.b, s, someIp)
          // 100 is over the fixture's blockAt (50)
          changed <- operator.withHeader("If-Match", etag).put("/antifraud/settings", Json.Obj("settings" -> withWeight(original, Some(100))))
          changedJson <- changed.obj
          staleAgain <- operator.withHeader("If-Match", etag).put("/antifraud/settings", Json.Obj("settings" -> withWeight(original, Some(1))))
          afterA <- awaited("instance A to take the new weight", timeout = 30.seconds, every = 500.millis)(
            attempt(f.a, s, someIp).map(a => Option.when(a.decision.decision == "Block")(a)),
          )
          afterB <- awaited("instance B to take the new weight", timeout = 30.seconds, every = 500.millis)(
            attempt(f.b, s, someIp).map(a => Option.when(a.decision.decision == "Block")(a)),
          )
          now <- operator.get("/antifraud/settings").flatMap(_.obj)
        yield assertTrue(
          beforeA.decision.decision == "Challenge",
          beforeB.decision.decision == "Challenge",
          changed.status == Status.Ok,
          changedJson.int("version") == json.int("version").map(_ + 1),
          changed.response.headers.get("ETag").contains(s"\"${json.int("version").getOrElse(0) + 1}\""),
          staleAgain.status == Status.PreconditionFailed,
          afterA.decision.rules.contains("watch_list:cidr"),
          afterB.decision.rules.contains("watch_list:cidr"),
          // the stale change wrote nothing: the weight is the one the first change set
          now.obj("ruleWeights").flatMap(_.int("watch_list:cidr")).contains(100),
        )).ensuring(restore.ignore)
      yield result
    },
    test("a PATCH of one key leaves the others untouched and bumps the version; null removes the entry again") {
      val operatorId = "00000000-0000-0000-0000-0000000e2e05"
      for
        central <- ZIO.service[CentralApi]
        operator = central.asAdmin(operatorId)
        before <- operator.get("/antifraud/settings").flatMap(_.obj)
        patched <- operator.patch("/antifraud/settings", Json.Obj("ruleWeights" -> Json.Obj("watch_list:cidr" -> Json.Num(77))))
        patchedJson <- patched.obj
        removed <- operator.patch("/antifraud/settings", Json.Obj("ruleWeights" -> Json.Obj("watch_list:cidr" -> Json.Null)))
        removedJson <- removed.obj
        invalid <- operator.patch("/antifraud/settings", Json.Obj("blockAt" -> Json.Num(-1)))
        unknownKey <- operator.patch("/antifraud/settings", Json.Obj("blokAt" -> Json.Num(10)))
        after <- operator.get("/antifraud/settings").flatMap(_.obj)
        others = (json: Json.Obj) => json.fields.filterNot(f => f._1 == "ruleWeights" || f._1 == "version").toMap
        v = before.int("version").getOrElse(0)
      yield assertTrue(
        patched.status == Status.Ok,
        patchedJson.int("version").contains(v + 1),
        patchedJson.obj("ruleWeights").flatMap(_.int("watch_list:cidr")).contains(77),
        others(patchedJson) == others(before),
        removed.status == Status.Ok,
        removedJson.int("version").contains(v + 2),
        removedJson.obj("ruleWeights") == before.obj("ruleWeights"),
        // a patch the settings would not survive is refused and writes nothing
        invalid.status == Status.BadRequest,
        // a member the settings do not have is refused, not dropped and answered with a new version
        unknownKey.status == Status.BadRequest,
        after.int("version").contains(v + 2),
        others(after) == others(before),
      )
    },
    test("a PUT without If-Match succeeds after another writer changed the row, and replaces what that writer wrote") {
      val operatorId = "00000000-0000-0000-0000-0000000e2e06"
      for
        central <- ZIO.service[CentralApi]
        operator = central.asAdmin(operatorId)
        read <- operator.get("/antifraud/settings")
        etag <- ZIO.fromOption(read.response.headers.get("ETag")).orElseFail(RuntimeException("no ETag on the read"))
        json <- read.obj
        original = Json.Obj(json.fields.filterNot(_._1 == "version"))
        // another writer changes the row, so the version read above is stale
        other <- operator.patch("/antifraud/settings", Json.Obj("ruleWeights" -> Json.Obj("watch_list:cidr" -> Json.Num(5))))
        stale <- operator.withHeader("If-Match", etag).put("/antifraud/settings", Json.Obj("settings" -> original))
        // without a version the same desired state is written, and the other writer's key goes with what it replaced
        replaced <- operator.put("/antifraud/settings", Json.Obj("settings" -> original))
        replacedJson <- replaced.obj
        after <- operator.get("/antifraud/settings").flatMap(_.obj)
        v = json.int("version").getOrElse(0)
      yield assertTrue(
        other.status == Status.Ok,
        stale.status == Status.PreconditionFailed,
        replaced.status == Status.Ok,
        replacedJson.int("version").contains(v + 2),
        after.obj("ruleWeights") == json.obj("ruleWeights"),
        after.int("version").contains(v + 2),
      )
    },
  )

  /** What a page that can answer a challenge sends: `proof_inline`, and on the second turn the token and its solution. */
  private val Inline = Map("proof_inline" -> "1")

  /** A little over the fixture's `challenge.pause` (2 seconds): from then on the plain ask of a step left pending is honoured. */
  private val PausePassed = 2500.millis

  /** Finds the number the page would: SHA-256 of `seed:number` with `difficulty` leading zero bits. */
  private def solved(seed: String, difficulty: Int): String =
    def zeroBits(digest: Array[Byte]): Int =
      val first = digest.indexWhere(_ != 0)
      if first < 0 then digest.length * 8 else first * 8 + Integer.numberOfLeadingZeros(digest(first) & 0xff) - 24
    Iterator.from(0).map(_.toString).find: nonce =>
      zeroBits(java.security.MessageDigest.getInstance("SHA-256").nn.digest(s"$seed:$nonce".getBytes("UTF-8")).nn) >= difficulty
    .get

  /** The answer to a request sent as the page does: the JSON of the inline shape. */
  private def inlineAnswer(result: SubmitResult): Task[Json.Obj] =
    result.response.body.asString.flatMap(body => ZIO.fromEither(body.fromJson[Json.Obj]).mapError(RuntimeException(_)))

  /** The challenge in an inline answer, as the fields that answer it: the token and its solution. */
  private def answerOf(answer: Json.Obj): Task[Map[String, String]] =
    ZIO.fromOption(for
      challenge <- answer.obj("challenge")
      token <- challenge.str("token")
      params <- challenge.obj("params")
      seed <- params.str("seed")
      difficulty <- params.str("difficulty").flatMap(_.toIntOption)
    yield Map("proof_token" -> token, "proof_solution" -> solved(seed, difficulty))).orElseFail(RuntimeException(s"no challenge in $answer"))

  /** The decision a request logged on `path` from `ip`, the `nth` (from 0) such request. */
  private def line(instance: AntifraudInstance, ip: String, path: String, nth: Int): Task[Decision] =
    awaited(s"the receive-http line of request $nth to $path from $ip")(
      instance.decisions.map(_.filter(d => d.ip.contains(ip) && d.path == path).drop(nth).headOption),
    )

  private def challengeSuite = suite("challenge over HTTP")(
    test("a request that can answer is asked for a proof and sent nothing; the same request with the solution sends the code once") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("watch", "ip", ip, expiresAt = None, shadow = false, phone = None))
        auth = f.a.auth
        authorize <- auth.authorize(clientId = Some(s.clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
        cookie = authorize.conversationCookie.get
        csrf <- auth.getChallenge(cookie).map(_.csrf)
        asked <- auth.submitPhoneWith(cookie, s.phone.get, csrf, Some(ip), Inline).flatMap(inlineAnswer)
        stepAfterAsk <- auth.getChallenge(cookie).map(_.step)
        askedLine <- line(f.a, ip, Path, 0)
        answer <- answerOf(asked)
        answered <- auth.submitPhoneWith(cookie, s.phone.get, csrf, Some(ip), Inline ++ answer).flatMap(inlineAnswer)
        stepAfterAnswer <- auth.getChallenge(cookie).map(_.step)
        answeredLine <- line(f.a, ip, Path, 1)
        // The code is sent, and the wait before another (60 s) has begun: a resend is held by auth before the antifraud check is asked, so
        // it is answered with the same page, the proof it presents is not looked at and nothing is asked for (the hold is its own case below).
        replay <- auth.submitOtpResendWith(cookie, csrf, Some(ip), Inline ++ answer).flatMap(inlineAnswer)
      yield assertTrue(
        asked.obj("challenge").flatMap(_.str("kind")).contains("pow"),
        asked.str("next").isEmpty,
        stepAfterAsk.contains(ConversationStep.Credential),
        askedLine.decision == "Challenge",
        askedLine.rules.contains("watch_list:ip"),
        askedLine.outcome.contains("challenged"),
        answered.str("next").isDefined,
        stepAfterAnswer.contains(ConversationStep.Otp),
        answeredLine.decision == "Challenge",
        answeredLine.outcome.contains("sent"),
        replay.obj("challenge").isEmpty,
        replay.str("next").contains("/challenge"),
      )
    },
    test("a request that cannot answer is left on the code step with nothing sent, and asks for the code there as a resend") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("watch", "ip", ip, expiresAt = None, shadow = false, phone = None))
        auth = f.a.auth
        authorize <- auth.authorize(clientId = Some(s.clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
        cookie = authorize.conversationCookie.get
        csrf <- auth.getChallenge(cookie).map(_.csrf)
        _ <- auth.submitPhone(cookie, s.phone.get, csrf, Some(ip))
        plainStep <- auth.getChallenge(cookie).map(_.step)
        plainLine <- line(f.a, ip, Path, 0)
        // The page of that step asks for the code as a resend, from script.
        asked <- auth.submitOtpResendWith(cookie, csrf, Some(ip), Inline).flatMap(inlineAnswer)
        answer <- answerOf(asked)
        answered <- auth.submitOtpResendWith(cookie, csrf, Some(ip), Inline ++ answer).flatMap(inlineAnswer)
        askedLine <- line(f.a, ip, "/challenge/otp/resend", 0)
        sentLine <- line(f.a, ip, "/challenge/otp/resend", 1)
      yield assertTrue(
        plainStep.contains(ConversationStep.Otp),
        plainLine.decision == "Challenge",
        plainLine.outcome.contains("challenged"),
        asked.obj("challenge").isDefined,
        askedLine.outcome.contains("challenged"),
        answered.str("next").isDefined,
        sentLine.outcome.contains("sent"),
      )
    },
    test("a plain post's ask from the pending step waits the pause: the same page sooner, the code after it, one step of the limit") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        // The polls that wait for the entry to be loaded are requests for a number too, and take steps of its limit: they use
        // a number of their own, so that the one under test starts with none.
        probe <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, probe)(ListEntry("watch", "ip", ip, expiresAt = None, shadow = false, phone = None))
        auth = f.a.auth
        before <- AntifraudFixture.otpRequestSteps(s.phone.get)
        authorize <- auth.authorize(clientId = Some(s.clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
        cookie = authorize.conversationCookie.get
        csrf <- auth.getChallenge(cookie).map(_.csrf)
        _ <- auth.submitPhone(cookie, s.phone.get, csrf, Some(ip))
        // A plain post of the resend form (no script, so no proof) sooner than the pause is answered with the same page.
        _ <- auth.submitOtpResendWith(cookie, csrf, Some(ip), Map.empty)
        stepEarly <- auth.getChallenge(cookie).map(_.step)
        _ <- ZIO.sleep(PausePassed)
        _ <- auth.submitOtpResendWith(cookie, csrf, Some(ip), Map.empty)
        sentLine <- line(f.a, ip, "/challenge/otp/resend", 0)
        steps <- AntifraudFixture.otpRequestSteps(s.phone.get)
      yield assertTrue(
        before == 0,
        stepEarly.contains(ConversationStep.Otp),
        sentLine.decision == "Challenge",
        sentLine.outcome.contains("sent"),
        steps == 1,
      )
    },
    test("a resend asked for before the resend wait is over is held by auth: the same page, no code sent, no step of the limit used") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        auth = f.a.auth
        before <- AntifraudFixture.otpRequestSteps(s.phone.get)
        authorize <- auth.authorize(clientId = Some(s.clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
        cookie = authorize.conversationCookie.get
        csrf <- auth.getChallenge(cookie).map(_.csrf)
        // No list names the address or the number: the code goes out with the phone, which is the one step of the limit.
        _ <- auth.submitPhone(cookie, s.phone.get, csrf, Some(ip))
        sentLine <- line(f.a, ip, "/challenge/phone", 0)
        afterSend <- AntifraudFixture.otpRequestSteps(s.phone.get)
        // The wait between two codes (otpResendAfter, 60 s) is far from over: both asks, plain and from script, are answered with the page.
        _ <- auth.submitOtpResendWith(cookie, csrf, Some(ip), Map.empty)
        _ <- auth.submitOtpResendWith(cookie, csrf, Some(ip), Inline)
        stepAfter <- auth.getChallenge(cookie).map(_.step)
        afterResend <- AntifraudFixture.otpRequestSteps(s.phone.get)
      yield assertTrue(
        before == 0,
        sentLine.outcome.contains("sent"),
        afterSend == 1,
        stepAfter.contains(ConversationStep.Otp),
        afterResend == 1,
      ).label("a held resend sends nothing and counts nothing, whatever the page sent with it")
    },
    test("login_hint is answered the same way: the request is left on the code step, and the code is sent on the resend's solution") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("watch", "ip", ip, expiresAt = None, shadow = false, phone = None))
        auth = f.a.auth
        authorize <- auth.authorizeRaw(clientId = s.clientId, redirectUri = s.redirectUri, loginHint = s.phone, ip = Some(ip))
        cookie = authorize.conversationCookie.get
        challenged <- auth.getChallenge(cookie)
        hintLine <- line(f.a, ip, "/authorize", 0)
        asked <- auth.submitOtpResendWith(cookie, challenged.csrf, Some(ip), Inline).flatMap(inlineAnswer)
        answer <- answerOf(asked)
        answered <- auth.submitOtpResendWith(cookie, challenged.csrf, Some(ip), Inline ++ answer).flatMap(inlineAnswer)
        sentLine <- line(f.a, ip, "/challenge/otp/resend", 1)
      yield assertTrue(
        challenged.step.contains(ConversationStep.Otp),
        hintLine.decision == "Challenge",
        hintLine.outcome.contains("challenged"),
        answered.str("next").isDefined,
        sentLine.outcome.contains("sent"),
      )
    },
    test("a challenged send takes one step of the limit on codes for the number, on the credential form and on the pending step") {
      for
        f <- ZIO.service[AntifraudFixture]
        direct <- f.nextSetup
        viaPending <- f.nextSetup
        // The polls that wait for the entries to be loaded are requests for a number too, and take steps of its limit:
        // they use a number of their own, so that the two under test start with none.
        probe <- f.nextSetup
        directIp = randomIp()
        pendingIp = randomIp()
        _ <- seeded(f.a, probe)(
          ListEntry("watch", "ip", directIp, expiresAt = None, shadow = false, phone = None),
          ListEntry("watch", "ip", pendingIp, expiresAt = None, shadow = false, phone = None),
        )
        auth = f.a.auth
        before <- AntifraudFixture.otpRequestSteps(direct.phone.get) <*> AntifraudFixture.otpRequestSteps(viaPending.phone.get)
        // The credential form: asked, then answered.
        started <- auth.authorize(clientId = Some(direct.clientId), redirectUri = Some(direct.redirectUri)).assertChallengeRedirect
        cookie = started.conversationCookie.get
        csrf <- auth.getChallenge(cookie).map(_.csrf)
        asked <- auth.submitPhoneWith(cookie, direct.phone.get, csrf, Some(directIp), Inline).flatMap(inlineAnswer)
        _ <- answerOf(
          asked,
        ).flatMap(answer => auth.submitPhoneWith(cookie, direct.phone.get, csrf, Some(directIp), Inline ++ answer)).flatMap(inlineAnswer)
        directSteps <- AntifraudFixture.otpRequestSteps(direct.phone.get)
        // The step a plain post leaves: the post, the page's own ask and its answer.
        pendingStart <- auth.authorize(clientId = Some(viaPending.clientId), redirectUri = Some(viaPending.redirectUri)).assertChallengeRedirect
        pendingCookie = pendingStart.conversationCookie.get
        pendingCsrf <- auth.getChallenge(pendingCookie).map(_.csrf)
        _ <- auth.submitPhone(pendingCookie, viaPending.phone.get, pendingCsrf, Some(pendingIp))
        pendingAsked <- auth.submitOtpResendWith(pendingCookie, pendingCsrf, Some(pendingIp), Inline).flatMap(inlineAnswer)
        sent <- answerOf(pendingAsked).flatMap(answer =>
          auth.submitOtpResendWith(pendingCookie, pendingCsrf, Some(pendingIp), Inline ++ answer),
        ).flatMap(inlineAnswer)
        pendingSteps <- AntifraudFixture.otpRequestSteps(viaPending.phone.get)
      yield assertTrue(
        before == (0, 0),
        asked.obj("challenge").isDefined,
        directSteps == 1,
        sent.bool("otp").contains(true),
        pendingSteps == 1,
      )
    },
    test("a wrong solution is asked again, and the conversation stays where it was") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        ip = randomIp()
        _ <- seeded(f.a, s)(ListEntry("watch", "ip", ip, expiresAt = None, shadow = false, phone = None))
        auth = f.a.auth
        wrong <- auth.authorize(clientId = Some(s.clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
        cookie = wrong.conversationCookie.get
        csrf <- auth.getChallenge(cookie).map(_.csrf)
        asked <- auth.submitPhoneWith(cookie, s.phone.get, csrf, Some(ip), Inline).flatMap(inlineAnswer)
        token <- ZIO.fromOption(asked.obj("challenge").flatMap(_.str("token"))).orElseFail(RuntimeException("no token"))
        again <- auth.submitPhoneWith(
          cookie,
          s.phone.get,
          csrf,
          Some(ip),
          Inline ++ Map("proof_token" -> token, "proof_solution" -> "not-a-number"),
        ).flatMap(inlineAnswer)
        step <- auth.getChallenge(cookie).map(_.step)
      yield assertTrue(again.obj("challenge").isDefined, step.contains(ConversationStep.Credential))
    },
  )

  /** Sets which rules only record, through central with the admin API (a merge patch, so nothing else of the settings changes),
    * and waits until instance A lists exactly those on a request of the carrier's range, a number of its own being asked for
    * the code. The settings are one row for the whole fixture: a case that changes them puts them back with this too. */
  private def shadowing(f: AntifraudFixture, rules: List[String]): ZIO[CentralApi, Throwable, Unit] =
    for
      central <- ZIO.service[CentralApi]
      probe <- f.nextSetup
      patched <- central.asAdmin("00000000-0000-0000-0000-0000000e2e07")
        .patch("/antifraud/settings", Json.Obj("shadowRules" -> Json.Arr(rules.map(Json.Str(_))*)))
      _ <- ZIO.fail(RuntimeException(s"the settings were refused: ${patched.status} ${patched.body}")).unless(patched.status == Status.Ok)
      // Awaited: auth reads the settings again every second.
      _ <- awaited(s"instance A to shadow exactly $rules", every = 500.millis)(
        attempt(f.a, probe, carrierIp()).map: a =>
          Option.when(a.decision.rules.filter(_.startsWith("shadow:")).map(_.stripPrefix("shadow:")).toSet == rules.toSet)(()),
      )
    yield ()

  /** The two rules on the country: the address's country against the number's (`country_mismatch`) and against the tenant's
    * `phoneRegions` (`country_outside_regions`). The suite's numbers are German and its tenant's region is `DE`; the carrier's
    * range is `UZ`, the hosting range `NL`, a documentation range `DE`, and any other address has no country. */
  private def geoSuite = suite("the country of the address against the number and the tenant")(
    test(
      "as shadow rules they are listed for a request from another country and do nothing else, and are quiet at home, from an unknown country and from a hosting network",
    ) {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        abroad <- attempt(f.a, s, carrierIp())
        home <- attempt(f.a, s, homeIp())
        unknown <- attempt(f.a, s, randomIp())
        hosting <- attempt(f.a, s, hostingIp())
      yield assertTrue(
        abroad.answeredWithCodeStep,
        abroad.decision.decision == "Allow",
        abroad.decision.score == 0,
        abroad.decision.rules == CountryRules.map(rule => s"shadow:$rule"),
        abroad.decision.outcome.contains("sent"),
        abroad.decision.country.contains(GeoDatabase.CarrierCountry),
        home.decision.decision == "Allow",
        home.decision.rules.isEmpty,
        home.decision.country.contains(GeoDatabase.HomeCountry),
        home.decision.outcome.contains("sent"),
        unknown.decision.rules.isEmpty,
        unknown.decision.country.isEmpty,
        // A VPN exit says nothing about the person: only the rule on the network speaks, whose country is not the number's.
        hosting.decision.rules == List("asn_hosting"),
        hosting.decision.country.contains(GeoDatabase.HostingCountry),
      )
    },
    test("enforced, a request from another country is challenged by both rules, 20 each; home, an unknown country and a hosting network are not") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        result <- (for
          _ <- shadowing(f, Nil)
          abroad <- attempt(f.a, s, carrierIp())
          home <- attempt(f.a, s, homeIp())
          unknown <- attempt(f.a, s, randomIp())
          hosting <- attempt(f.a, s, hostingIp())
        yield assertTrue(
          // 20 each, over the fixture's challengeAt (15), under its blockAt (50).
          abroad.decision.decision == "Challenge",
          abroad.decision.score == 40,
          abroad.decision.rules == CountryRules,
          abroad.decision.outcome.contains("challenged"),
          home.answeredWithCodeStep,
          home.decision.decision == "Allow",
          home.decision.rules.isEmpty,
          home.decision.outcome.contains("sent"),
          unknown.decision.decision == "Allow",
          unknown.decision.rules.isEmpty,
          // Only asn_hosting: NL is not the number's country nor DE, and the rules do not look.
          hosting.decision.decision == "Challenge",
          hosting.decision.rules == List("asn_hosting"),
          hosting.decision.score == 20,
        )).ensuring(shadowing(f, CountryRules).orDie)
      yield result
    },
    test("each rule counts alone when the other only records: the number's country, and the tenant's regions") {
      for
        f <- ZIO.service[AntifraudFixture]
        s <- f.nextSetup
        result <- (for
          _ <- shadowing(f, List("country_outside_regions"))
          mismatch <- attempt(f.a, s, carrierIp())
          _ <- shadowing(f, List("country_mismatch"))
          outside <- attempt(f.a, s, carrierIp())
        yield assertTrue(
          mismatch.decision.decision == "Challenge",
          mismatch.decision.score == 20,
          mismatch.decision.rules == List("country_mismatch", "shadow:country_outside_regions"),
          outside.decision.decision == "Challenge",
          outside.decision.score == 20,
          outside.decision.rules == List("country_outside_regions", "shadow:country_mismatch"),
        )).ensuring(shadowing(f, CountryRules).orDie)
      yield result
    },
  )

  def spec =
    // The budget suite is last: it sends dozens of codes, and events of that number before the list suites would bring the stand past the 100
    // events from which central judges how much of the traffic a new enforcing entry matches.
    suite("Antifraud decision of an OTP request")(velocitySuite, listsSuite, settingsSuite, asnSuite, geoSuite, challengeSuite, smsBudgetSuite) @@
      TestAspect.sequential @@ TestAspect.withLiveClock @@ TestAspect.timeout(15.minutes)
