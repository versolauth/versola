package versola.central.audit

import org.scalamock.stubs.ZIOStubs
import versola.central.TestCentralConfig
import versola.central.configuration.topology.CellId
import versola.central.users.{AuthClient, FormerCell, UserId}
import versola.util.PageLimit
import versola.util.audit.*
import zio.*
import zio.json.EncoderOps
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}
import zio.test.*

import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID

object AuditReportServiceSpec extends ZIOSpecDefault, ZIOStubs:
  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val now = Instant.parse("2026-11-04T12:00:00Z")
  private val authRetentionFrom = Instant.parse("2026-10-28T00:00:00Z")
  private def at(time: String) = Instant.parse(s"2026-11-03T$time:00Z")

  private def event(n: Int, source: AuditSource, time: Instant, kind: String) = AuditEvent(
    id = UUID.fromString(f"00000000-0000-7000-8000-$n%012d"),
    at = time,
    tenantId = None,
    source = source,
    nodeId = "n",
    kind = AuditKind(kind),
    outcome = AuditOutcome.success,
    reason = None,
    severity = AuditSeverity.info,
    actorType = if source == AuditSource("auth") then ActorType.user else CentralAudit.Actors.Admin,
    actorId = Some("actor"),
    userId = Some(userId),
    clientId = None,
    sessionId = None,
    ip = None,
    userAgent = None,
    traceId = None,
    targetType = Some("user"),
    targetId = Some(userId.toString),
    details = if source == CentralAudit.Source then Json.Obj("changed" -> Json.Arr(Json.Str("claims"))) else Json.Obj(),
  )

  private val login = event(1, AuditSource("auth"), at("10:00"), "login.completed")
  private val token = event(2, AuditSource("auth"), at("09:00"), "token.issued")
  private val reset = event(3, CentralAudit.Source, at("09:30"), "admin.user-password.action:reset")
  private val claims = event(4, CentralAudit.Source, at("09:45"), "admin.user-claims.update")

  private def authPage(events: List[AuditEvent], next: Option[String]) =
    UserAuditEventsResponse(events = events.map(ReportedEvent(_, None)), nextCursor = next, retentionFrom = authRetentionFrom)

  private val authSummary = Json.Obj("byKind" -> Json.Arr(), "sessions" -> Json.Obj("created" -> Json.Num(2), "ended" -> Json.Num(1)))

  private val kz1 = CellId("kz-1")
  private val kz2 = CellId("kz-2")
  private val kz3 = CellId("kz-3")

  /** A user of no cell that left none: what a report was before cells. */
  private val noFormer = AuditSources.Cells(current = None, former = Vector.empty, omitted = false)

  private def formerOf(cell: CellId, leftAt: Instant) = FormerCell(cell = cell, leftAt = leftAt)

  private class Env(cells: AuditSources.Cells = noFormer):
    val repository = stub[CentralAuditRepository]
    val authClient = stub[AuthClient]
    val asked = Unsafe.unsafe(Ref.unsafe.make(List.empty[Instant])(using _))
    val sources: AuditSources = (user: UserId, retentionFrom: Instant) => asked.update(_ :+ retentionFrom).as(cells)
    val places = Unsafe.unsafe(Semaphore.unsafe.make(AuditReportService.MaxConcurrentReports)(using _))
    val service = AuditReportService.Impl(repository, authClient, sources, places)

  /** The two logs as lists, with fakes that answer as the real ones do: newest first by `(at, id)`, `to` inclusive, a limit, and a next
    * cursor for auth when there is more. */
  private class Logs(
      auth: List[AuditEvent],
      central: List[AuditEvent],
      cells: AuditSources.Cells = noFormer,
      former: Map[CellId, List[AuditEvent]] = Map.empty,
  ):
    val env = Env(cells)
    private val failing = Unsafe.unsafe(Ref.unsafe.make(Option.empty[Int])(using _))
    private val authCalls = Unsafe.unsafe(Ref.unsafe.make(0)(using _))
    private val formerCalls = Unsafe.unsafe(Ref.unsafe.make(Map.empty[CellId, Int])(using _))
    private val formerDown = Unsafe.unsafe(Ref.unsafe.make(Map.empty[CellId, (Int, Throwable | AuthAuditError)])(using _))

    private def desc(events: List[AuditEvent]) = events.sortBy(e => (e.at, e.id.toString))(using Ordering[(Instant, String)].reverse)

    /** All the logs together, newest first. */
    val all: List[AuditEvent] = desc(auth ++ central ++ former.values.flatten)

    /** The cell answers its first `calls` calls and fails with `error` after that. */
    def cellDownAfter(cell: CellId, calls: Int, error: Throwable | AuthAuditError): UIO[Unit] = formerDown.update(_.updated(cell, (calls, error)))

    /** How often a former cell was asked for events. */
    def callsTo(cell: CellId): UIO[Int] = formerCalls.get.map(_.getOrElse(cell, 0))

    /** Auth answers its first `calls` calls and is down after that. */
    def authDownAfter(calls: Int): UIO[Unit] = failing.set(Some(calls))

    val install: UIO[Unit] =
      for
        _ <- env.authClient.getUserAuditEvents.returnsZIO: args =>
          val query = args._2
          for
            n <- authCalls.updateAndGet(_ + 1)
            down <- failing.get
            _ <- ZIO.fail(RuntimeException("auth answered something unreadable")).when(down.exists(n > _))
          yield
            val inside = desc(auth.filter(e => query.from.forall(f => !e.at.isBefore(f)) && query.to.forall(t => !e.at.isAfter(t))))
            authPage(inside.take(query.limit), Option.when(inside.size > query.limit)("more"))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
        _ <- env.authClient.getUserAuditEventsOf.returnsZIO: args =>
          val (cell, _, query) = args
          for
            n <- formerCalls.updateAndGet(calls => calls.updated(cell, calls.getOrElse(cell, 0) + 1)).map(_(cell))
            down <- formerDown.get.map(_.get(cell))
            _ <- ZIO.foreachDiscard(down.filter(n > _._1))(failure => ZIO.fail(failure._2))
          yield
            val inside = desc(
              former.getOrElse(cell, Nil).filter(e => query.from.forall(f => !e.at.isBefore(f)) && query.to.forall(t => !e.at.isAfter(t))),
            )
            authPage(inside.take(query.limit), Option.when(inside.size > query.limit)("more"))
        _ <- env.authClient.getUserAuditSummaryOf.succeedsWith(authSummary)
        _ <- env.repository.userEvents.returnsZIO: args =>
          val (_, from, until, before, limit) = args
          ZIO.succeed(
            desc(
              central.filter(e =>
                !e.at.isBefore(from) && e.at.isBefore(until) &&
                  before.forall(k => e.at.isBefore(k.at) || (e.at == k.at && e.id.toString < k.id.toString)),
              ),
            ).take(limit),
          )
        _ <- env.repository.adminActions.succeedsWith(Nil)
      yield ()

    /** The pages of a walk that follows `nextCursor` to the end, with a bound so that a cursor that goes nowhere fails the spec. */
    def walk(pageSize: Int): ZIO[Any, Throwable, List[UserAuditReport]] =
      def next(cursor: Option[String], pages: List[UserAuditReport]): ZIO[Any, Throwable, List[UserAuditReport]] =
        env.service.userReport(userId, None, None, cursor.flatMap(AuditCursor.decode(_).toOption), Some(PageLimit(pageSize))).mapError(e =>
          RuntimeException(e.toString),
        ).flatMap: page =>
          if pages.size > 200 then ZIO.fail(RuntimeException("the walk did not end"))
          else page.nextCursor.fold(ZIO.succeed(pages :+ page))(c => next(Some(c), pages :+ page))
      authCalls.set(0) *> next(None, Nil)

  private val clock = TestClock.setTime(now)

  def spec = suite("AuditReportService")(
    test("the first page holds auth's events and central's rows newest first, with auth's summary and the administrators' actions") {
      val logs = Logs(auth = List(login, token), central = List(claims, reset))
      for
        _ <- clock
        _ <- logs.install
        report <- logs.env.service.userReport(userId, None, None, None, Some(PageLimit(10)))
      yield assertTrue(
        report.events.map(_.event.id) == List(login, claims, reset, token).map(_.id),
        report.partial.isEmpty,
        report.nextCursor.isEmpty,
        report.summary.exists(s => s.fields.map(_._1).contains("sessions") && s.fields.map(_._1).contains("adminActions")),
        // auth is asked for a few more than the page, central for one more, and neither is told a cursor
        logs.env.authClient.getUserAuditEvents.calls.head._2 == UserAuditEventsQuery(None, None, None, 10 + AuditReportService.AuthSlack),
        logs.env.repository.userEvents.calls.head._4.isEmpty,
        logs.env.repository.userEvents.calls.head._5 == 11,
      )
    },
    test("a page is never longer than the page size asked for, whatever the two logs hold") {
      val logs = Logs(
        auth = (1 to 30).toList.map(n => event(n, AuditSource("auth"), at("10:00").minusSeconds(n * 2L), "token.issued")),
        central = (1 to 30).toList.map(n => event(100 + n, CentralAudit.Source, at("10:00").minusSeconds(n * 2L + 1), "admin.user.update")),
      )
      for
        _ <- clock
        _ <- logs.install
        pages <- logs.walk(7)
      yield assertTrue(pages.forall(_.events.size <= 7), pages.init.forall(_.events.size == 7))
    },
    test("a window the caller did not name is auth's whole retained window: auth is not told one, and central's own retention bounds its rows") {
      val env = Env()
      for
        _ <- clock
        _ <- env.authClient.getUserAuditEvents.succeedsWith(authPage(Nil, None))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
        _ <- env.repository.userEvents.succeedsWith(Nil)
        _ <- env.repository.adminActions.succeedsWith(Nil)
        _ <- env.service.userReport(userId, None, None, None, None)
      yield assertTrue(
        env.authClient.getUserAuditEvents.calls.head._2 == UserAuditEventsQuery(None, None, None, PageLimit.Default + AuditReportService.AuthSlack),
        env.authClient.getUserAuditSummary.calls.head._2.isEmpty,
        env.repository.userEvents.calls.head._2 == now.minus(7, ChronoUnit.DAYS),
      )
    },
    test("a window that starts before the retention is clipped to it, and one that ends in the future ends now") {
      val env = Env()
      for
        _ <- clock
        _ <- env.authClient.getUserAuditEvents.succeedsWith(authPage(Nil, None))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
        _ <- env.repository.userEvents.succeedsWith(Nil)
        _ <- env.repository.adminActions.succeedsWith(Nil)
        report <- env.service.userReport(userId, Some(Instant.parse("2020-01-01T00:00:00Z")), Some(now.plusSeconds(86400)), None, None)
      yield assertTrue(
        report.window.from == now.minus(7, ChronoUnit.DAYS),
        report.window.to == now,
        env.authClient.getUserAuditEvents.calls.head._2.from.contains(now.minus(7, ChronoUnit.DAYS)),
        env.authClient.getUserAuditEvents.calls.head._2.to.contains(now),
      )
    },
    test("an answer of auth's that cannot be read leaves its part out like no answer at all") {
      val env = Env()
      for
        _ <- clock
        _ <- env.authClient.getUserAuditEvents.failsWith(RuntimeException("Auth response decode failed"))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
        _ <- env.repository.userEvents.succeedsWith(List(reset))
        _ <- env.repository.adminActions.succeedsWith(List(reset))
        report <- env.service.userReport(userId, None, None, None, None)
      yield assertTrue(report.partial == List("auth"), report.events.map(_.event) == List(reset))
    },
    test("more than a page of central rows inside one span of auth's are all reached by following the cursor, in order, none twice") {
      val logs = Logs(
        auth = List(login, token, event(5, AuditSource("auth"), at("08:00"), "session.ended")),
        central = (0 to 24).toList.map(n => event(100 + n, CentralAudit.Source, at("09:59").minusSeconds(n * 60L), "admin.user.update")),
      )
      for
        _ <- clock
        _ <- logs.install
        pages <- logs.walk(10)
        walked = pages.flatMap(_.events.map(_.event))
      yield assertTrue(
        walked.map(_.id) == logs.all.map(_.id),
        walked.map(_.id).distinct.size == walked.size,
        pages.size == 3,
        pages.last.nextCursor.isEmpty,
        pages.dropRight(1).forall(_.nextCursor.isDefined),
      )
    },
    test("events of the two logs interleaved across the boundary of a page come out in one order, none lost and none twice") {
      val auth = (0 to 11).toList.map(n => event(1 + n, AuditSource("auth"), at("10:00").minusSeconds(n * 90L), "token.issued"))
      val central = (0 to 11).toList.map(n => event(100 + n, CentralAudit.Source, at("10:00").minusSeconds(n * 90L + 45), "admin.user.update"))
      val logs = Logs(auth, central)
      for
        _ <- clock
        _ <- logs.install
        pages <- logs.walk(5)
        walked = pages.flatMap(_.events.map(_.event))
      yield assertTrue(
        walked.map(_.id) == logs.all.map(_.id),
        walked.map(_.id).distinct.size == walked.size,
        pages.map(_.events.size) == List(5, 5, 5, 5, 4),
      )
    },
    test("events at the same microsecond are told apart by their ids across the boundary of a page") {
      val same = at("09:00")
      val auth =
        List(1, 3, 5, 7).map(n => event(n, AuditSource("auth"), same, "login.step")) :+ event(9, AuditSource("auth"), at("08:00"), "token.issued")
      val central = List(2, 4, 6, 8).map(n => event(100 + n, CentralAudit.Source, same, "admin.user.update"))
      val logs = Logs(auth, central)
      for
        _ <- clock
        _ <- logs.install
        pages <- ZIO.foreach(List(1, 2, 3, 4))(size => logs.walk(size))
        walked = pages.map(_.flatMap(_.events.map(_.event.id)))
      yield assertTrue(walked.forall(_ == logs.all.map(_.id)), walked.forall(ids => ids.distinct.size == ids.size))
    },
    test("more events of auth at one instant than it is asked for are reached by asking for more, and the walk does not end early") {
      val same = at("09:00")
      val auth = (1 to 20).toList.map(n => event(n, AuditSource("auth"), same, "login.step"))
      val central = List(event(100, CentralAudit.Source, at("08:00"), "admin.user.update"))
      val logs = Logs(auth, central)
      for
        _ <- clock
        _ <- logs.install
        pages <- logs.walk(2)
        walked = pages.flatMap(_.events.map(_.event.id))
      yield assertTrue(walked == logs.all.map(_.id), walked.distinct.size == walked.size)
    },
    test("a page that is exactly full with nothing left has no cursor, and one with a single event more has") {
      val ten = (0 to 9).toList.map(n => event(1 + n, AuditSource("auth"), at("10:00").minusSeconds(n * 10L), "token.issued"))
      val eleven = ten :+ event(50, CentralAudit.Source, at("09:00"), "admin.user.update")
      for
        _ <- clock
        full = Logs(ten, Nil)
        _ <- full.install
        exact <- full.env.service.userReport(userId, None, None, None, Some(PageLimit(10)))
        more = Logs(eleven.filter(_.source == AuditSource("auth")), eleven.filter(_.source == CentralAudit.Source))
        _ <- more.install
        over <- more.env.service.userReport(userId, None, None, None, Some(PageLimit(10)))
        rest <- more.env.service.userReport(userId, None, None, over.nextCursor.flatMap(AuditCursor.decode(_).toOption), Some(PageLimit(10)))
      yield assertTrue(
        exact.events.size == 10,
        exact.nextCursor.isEmpty,
        over.events.size == 10,
        over.nextCursor.isDefined,
        rest.events.map(_.event.id) == List(eleven.last.id),
        rest.nextCursor.isEmpty,
        rest.summary.isEmpty,
      )
    },
    test("a page of the largest size, where auth cannot be asked for more than the page, still ends at the right event") {
      val auth = (0 to 599).toList.map(n => event(1 + n, AuditSource("auth"), at("10:00").minusSeconds(n.toLong), "token.issued"))
      val central = (0 to 4).toList.map(n => event(1000 + n, CentralAudit.Source, at("10:00").minusSeconds(n * 100L + 50), "admin.user.update"))
      val logs = Logs(auth, central)
      for
        _ <- clock
        _ <- logs.install
        pages <- logs.walk(PageLimit.Max)
        walked = pages.flatMap(_.events.map(_.event.id))
      yield assertTrue(walked == logs.all.map(_.id), walked.distinct.size == walked.size, pages.forall(_.events.size <= PageLimit.Max))
    },
    test("when auth stops answering in the middle of a walk the rest of it is central's rows alone, flagged, without repeating or losing any") {
      val auth = (0 to 9).toList.map(n => event(1 + n, AuditSource("auth"), at("10:00").minusSeconds(n * 60L), "token.issued"))
      val central = (0 to 14).toList.map(n => event(100 + n, CentralAudit.Source, at("10:00").minusSeconds(n * 60L + 30), "admin.user.update"))
      val logs = Logs(auth, central)
      for
        _ <- clock
        _ <- logs.install
        _ <- logs.authDownAfter(1)
        pages <- logs.walk(6)
        first = pages.head
        rest = pages.tail
        restIds = rest.flatMap(_.events.map(_.event.id))
        firstKey = first.events.last.event
        centralAfterFirst =
          central.filter(e => e.at.isBefore(firstKey.at) || (e.at == firstKey.at && e.id.toString < firstKey.id.toString)).sortBy(_.at)(using
            Ordering[Instant].reverse,
          )
      yield assertTrue(
        first.partial.isEmpty,
        rest.nonEmpty,
        rest.forall(_.partial == List("auth")),
        rest.flatMap(_.events).forall(_.event.source == CentralAudit.Source),
        restIds == centralAfterFirst.map(_.id),
        restIds.distinct.size == restIds.size,
        rest.forall(_.summary.isEmpty),
      )
    },
    test("the administrators' changes in the summary are the repository's, cut at their bound, and the report says when they were more") {
      def actions(n: Int) = (1 to n).toList.map(i => event(300 + i, CentralAudit.Source, at("09:30").minusSeconds(i), "admin.user.update"))
      def report(changes: List[AuditEvent]) =
        val env = Env()
        for
          _ <- clock
          _ <- env.authClient.getUserAuditEvents.succeedsWith(authPage(Nil, None))
          _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
          _ <- env.repository.userEvents.succeedsWith(Nil)
          _ <- env.repository.adminActions.succeedsWith(changes)
          report <- env.service.userReport(userId, None, None, None, None)
        yield (report, env.repository.adminActions.calls.head._4)
      for
        over <- report(actions(AuditReportService.MaxAdminActions + 1))
        at <- report(actions(AuditReportService.MaxAdminActions))
        listed = over._1.summary.flatMap(_.get("adminActions")).collect { case Json.Arr(items) => items.size }
      yield assertTrue(
        over._1.truncated,
        listed.contains(AuditReportService.MaxAdminActions),
        over._2 == AuditReportService.MaxAdminActions + 1,
        !at._1.truncated,
      )
    },
    test("a report served without auth is counted by why: an auth without the endpoint is not an outage") {
      def partials(reason: String) =
        Metric.counter("audit_report_partial_total").tagged(Set(MetricLabel("reason", reason))).value.map(_.count)
      def without(error: AuthAuditError) =
        val env = Env()
        for
          _ <- clock
          _ <- env.authClient.getUserAuditEvents.failsWith(error)
          _ <- env.authClient.getUserAuditSummary.failsWith(error)
          _ <- env.repository.userEvents.succeedsWith(Nil)
          _ <- env.repository.adminActions.succeedsWith(Nil)
          report <- env.service.userReport(userId, None, None, None, None)
        yield report
      for
        missingBefore <- partials("endpoint_missing")
        downBefore <- partials("unavailable")
        missing <- without(AuthAuditError.EndpointMissing)
        missingAfter <- partials("endpoint_missing")
        down <- without(AuthAuditError.Unavailable("auth answered 500"))
        downAfter <- partials("unavailable")
      yield assertTrue(
        missing.partial == List("auth"),
        down.partial == List("auth"),
        // once per report, not once per call to auth
        missingAfter == missingBefore + 1,
        downAfter == downBefore + 1,
      )
    },
    test("the country auth gave an address is passed on in the event and in the summary, and central's own rows have none") {
      val env = Env()
      val summary = Json.Obj(
        "ips" -> Json.Arr(Json.Obj("ip" -> Json.Str("203.0.113.7"), "count" -> Json.Num(2), "country" -> Json.Str("KZ"))),
        "countries" -> Json.Arr(Json.Obj("country" -> Json.Str("KZ"), "count" -> Json.Num(2))),
      )
      for
        _ <- clock
        _ <- env.authClient.getUserAuditEvents.succeedsWith(
          UserAuditEventsResponse(
            events = List(ReportedEvent(login, Some("KZ")), ReportedEvent(token, None)),
            nextCursor = None,
            retentionFrom = authRetentionFrom,
          ),
        )
        _ <- env.authClient.getUserAuditSummary.succeedsWith(summary)
        _ <- env.repository.userEvents.succeedsWith(List(reset))
        _ <- env.repository.adminActions.succeedsWith(List(reset))
        report <- env.service.userReport(userId, None, None, None, None)
        json <- ZIO.fromEither(report.toJsonAST).mapError(RuntimeException(_))
        events = json.asObject.flatMap(_.get("events")).collect { case Json.Arr(items) =>
          items.toList.collect { case obj: Json.Obj => obj }
        }.getOrElse(Nil)
        countryOf = (id: UUID) => events.find(_.get("id").contains(Json.Str(id.toString))).flatMap(_.get("country"))
      yield assertTrue(
        countryOf(login.id).contains(Json.Str("KZ")),
        // an event without one has no member, and so has a row of central's
        countryOf(token.id).isEmpty,
        countryOf(reset.id).isEmpty,
        report.summary.flatMap(_.get("countries")).isDefined,
        report.summary.flatMap(_.get("ips")).exists(_.toJson.contains("\"country\":\"KZ\"")),
      )
    },
    test("only four reports run at a time: a fifth waits for a place and is refused as busy when none frees in time") {
      val env = Env()
      for
        _ <- clock
        gate <- Promise.make[Nothing, Unit]
        // auth does not answer until the gate opens, so every report that got a place holds it
        _ <- env.authClient.getUserAuditEvents.returnsZIO(_ => gate.await.as(authPage(Nil, None)))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
        _ <- env.repository.userEvents.succeedsWith(Nil)
        _ <- env.repository.adminActions.succeedsWith(Nil)
        running <- ZIO.foreach(1 to AuditReportService.MaxConcurrentReports)(_ => env.service.userReport(userId, None, None, None, None).fork)
        _ <- ZIO.yieldNow.repeatN(20)
        fifth <- env.service.userReport(userId, None, None, None, None).either.fork
        _ <- ZIO.yieldNow.repeatN(20)
        _ <- TestClock.adjust(AuditReportService.WaitForPlace + 1.second)
        refused <- fifth.join
        _ <- gate.succeed(())
        served <- ZIO.foreach(running)(_.join)
        // the places are free again
        again <- env.service.userReport(userId, None, None, None, None).either
      yield assertTrue(
        refused == Left(AuditReportError.Busy),
        served.size == AuditReportService.MaxConcurrentReports,
        again.isRight,
      )
    },
    test("auth's refusal of the window is the caller's: a bad request, not a report without auth") {
      val env = Env()
      for
        _ <- clock
        _ <- env.authClient.getUserAuditEvents.failsWith(AuthAuditError.Invalid("from is before the retention"))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
        _ <- env.repository.userEvents.succeedsWith(Nil)
        _ <- env.repository.adminActions.succeedsWith(Nil)
        refused <- env.service.userReport(userId, None, None, None, None).either
      yield assertTrue(refused == Left(AuditReportError.Invalid("from is before the retention")))
    },
    test("a window that ends before it starts is refused, and nothing is asked of anyone") {
      val env = Env()
      for
        _ <- clock
        backwards <- env.service.userReport(userId, Some(at("11:00")), Some(at("10:00")), None, None).either
      yield assertTrue(
        backwards == Left(AuditReportError.Invalid("to is before from")),
        env.authClient.getUserAuditEvents.calls.isEmpty,
        env.repository.userEvents.calls.isEmpty,
      )
    },

    // ---- the cells a user left (versolauth/versola#557) ----
    test("a user with no former cell is read as before cells: one cell asked, and no call to a cell by name") {
      val logs = Logs(auth = List(login, token), central = List(claims), cells = AuditSources.Cells(Some(kz2), Vector.empty, omitted = false))
      for
        _ <- clock
        _ <- logs.install
        report <- logs.env.service.userReport(userId, None, None, None, Some(PageLimit(10)))
        asked <- logs.env.asked.get
      yield assertTrue(
        report.events.map(_.event.id) == List(login, claims, token).map(_.id),
        logs.env.authClient.getUserAuditEvents.calls.size == 1,
        logs.env.authClient.getUserAuditSummary.calls.size == 1,
        logs.env.authClient.getUserAuditEventsOf.calls.isEmpty,
        logs.env.authClient.getUserAuditSummaryOf.calls.isEmpty,
        report.cells == List(
          ReportedCell(
            cell = Some(kz2),
            current = true,
            leftAt = None,
            from = now.minus(7, ChronoUnit.DAYS),
            until = now,
            missing = None,
            summaryMissing = false,
          ),
        ),
        !report.olderCellsOmitted,
        // the departures are read for the audit retention that ends now, once
        asked == List(now.minus(7, ChronoUnit.DAYS)),
      )
    },
    test(
      "the events of a cell the user left come before those of the cell that holds them, interleaved with central's rows, none lost and none twice",
    ) {
      val left = at("08:30")
      val old1 = event(11, AuditSource("auth"), at("08:00"), "login.completed")
      val old2 = event(12, AuditSource("auth"), at("07:00"), "token.issued")
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, left)), omitted = false)
      val logs = Logs(auth = List(login, token), central = List(claims, reset), cells = cells, former = Map(kz1 -> List(old1, old2)))
      for
        _ <- clock
        _ <- logs.install
        pages <- ZIO.foreach(List(1, 2, 3, 4, 10))(size => logs.walk(size))
        walked = pages.map(_.flatMap(_.events.map(_.event.id)))
        first <- logs.env.service.userReport(userId, None, None, None, Some(PageLimit(10)))
      yield assertTrue(
        walked.forall(_ == logs.all.map(_.id)),
        walked.forall(ids => ids.distinct.size == ids.size),
        logs.all.map(_.id) == List(login, claims, reset, token, old1, old2).map(_.id),
        first.partial.isEmpty,
        first.cells.map(c => (c.cell, c.current, c.leftAt, c.missing)) == List((Some(kz2), true, None, None), (Some(kz1), false, Some(left), None)),
        // the cell that holds the user answers for the time since the user arrived, the cell they left for the time before they left it
        first.cells.map(c => (c.from, c.until)) == List((left, now), (now.minus(7, ChronoUnit.DAYS), left)),
      )
    },
    test(
      "a cell the user left is asked for the window up to the instant they left it and a margin, never past the window, and never by the user's cell",
    ) {
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30")), formerOf(kz3, now.minusSeconds(10))), omitted = false)
      val logs = Logs(auth = Nil, central = Nil, cells = cells, former = Map.empty)
      for
        _ <- clock
        _ <- logs.install
        _ <- logs.env.service.userReport(userId, None, None, None, Some(PageLimit(10)))
        _ <- logs.env.service.userReport(userId, Some(at("08:00")), Some(at("08:32")), None, Some(PageLimit(10)))
        calls = logs.env.authClient.getUserAuditEventsOf.calls
        summaries = logs.env.authClient.getUserAuditSummaryOf.calls
      yield assertTrue(
        // no bound named: up to the margin after the departure, and a departure a moment ago is up to now, not the future
        calls.filter(_._1 == kz1).map(_._3.to) == List(Some(at("08:30").plus(AuditSources.Margin.toMillis, ChronoUnit.MILLIS)), Some(at("08:32"))),
        calls.filter(_._1 == kz3).map(_._3.to).head == Some(now),
        // the window the caller named is passed on as it is
        calls.filter(_._1 == kz1).map(_._3.from) == List(None, Some(at("08:00"))),
        summaries.filter(_._1 == kz1).map(_._4) == List(Some(at("08:30").plus(AuditSources.Margin.toMillis, ChronoUnit.MILLIS)), Some(at("08:32"))),
        // the current cell is asked by the user, as before
        logs.env.authClient.getUserAuditEvents.calls.map(_._2.to) == List(None, Some(at("08:32"))),
      )
    },
    test("a cell the user left is not asked for a window that ends before their time there started or after it ended") {
      // the caller asks for 09:00 to 10:00, the user left kz-1 at 07:00: its span is over before the window starts
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("07:00"))), omitted = false)
      val logs =
        Logs(auth = List(login, token), central = Nil, cells = cells, former = Map(kz1 -> List(event(11, AuditSource("auth"), at("06:00"), "x"))))
      for
        _ <- clock
        _ <- logs.install
        report <- logs.env.service.userReport(userId, Some(at("09:00")), Some(at("10:00")), None, Some(PageLimit(10)))
      yield assertTrue(
        logs.env.authClient.getUserAuditEventsOf.calls.isEmpty,
        logs.env.authClient.getUserAuditSummaryOf.calls.isEmpty,
        report.events.map(_.event.id) == List(login, token).map(_.id),
        report.cells.map(_.missing) == List(None, None),
      )
    },
    test("more events at one instant than a page holds, in two cells at once, are all reached by following the cursor") {
      val same = at("09:00")
      val old = (1 to 12).toList.map(n => event(200 + n, AuditSource("auth"), at("08:00"), "login.step"))
      val current = (1 to 12).toList.map(n => event(n, AuditSource("auth"), same, "login.step"))
      val central =
        List(event(100, CentralAudit.Source, at("08:00"), "admin.user.update"), event(101, CentralAudit.Source, same, "admin.user.update"))
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = false)
      val logs = Logs(current, central, cells, Map(kz1 -> old))
      for
        _ <- clock
        _ <- logs.install
        pages <- ZIO.foreach(List(1, 2, 3, 5))(size => logs.walk(size))
        walked = pages.map(_.flatMap(_.events.map(_.event.id)))
      yield assertTrue(walked.forall(_ == logs.all.map(_.id)), walked.forall(ids => ids.distinct.size == ids.size))
    },
    test("two cells the user left are both read, and the report names them newest departure first") {
      val a = event(11, AuditSource("auth"), at("08:00"), "login.completed")
      val b = event(12, AuditSource("auth"), at("06:00"), "token.issued")
      val c = event(13, AuditSource("auth"), at("07:00"), "token.issued")
      val cells = AuditSources.Cells(Some(kz3), Vector(formerOf(kz2, at("08:30")), formerOf(kz1, at("07:30"))), omitted = false)
      val logs = Logs(List(login), List(claims), cells, Map(kz2 -> List(a), kz1 -> List(b, c)))
      for
        _ <- clock
        _ <- logs.install
        pages <- ZIO.foreach(List(1, 2, 7))(size => logs.walk(size))
        walked = pages.map(_.flatMap(_.events.map(_.event.id)))
        report <- logs.env.service.userReport(userId, None, None, None, None)
      yield assertTrue(
        walked.forall(_ == logs.all.map(_.id)),
        logs.all.map(_.id) == List(login, claims, a, c, b).map(_.id),
        report.cells.map(_.cell) == List(Some(kz3), Some(kz2), Some(kz1)),
        report.cells.map(c => (c.from, c.until)).tail == List(
          (now.minus(7, ChronoUnit.DAYS), at("08:30")),
          (now.minus(7, ChronoUnit.DAYS), at("07:30")),
        ),
      )
    },
    test(
      "a cell the user left that does not answer on the first page is left out of the whole walk, which says so on every page, and the other cells are complete",
    ) {
      val old = (0 to 5).toList.map(n => event(11 + n, AuditSource("auth"), at("08:00").minusSeconds(n * 60L), "login.completed"))
      val other = (0 to 5).toList.map(n => event(31 + n, AuditSource("auth"), at("06:00").minusSeconds(n * 60L), "login.completed"))
      val current = (0 to 5).toList.map(n => event(1 + n, AuditSource("auth"), at("10:00").minusSeconds(n * 60L), "token.issued"))
      val cells = AuditSources.Cells(Some(kz3), Vector(formerOf(kz2, at("08:30")), formerOf(kz1, at("06:30"))), omitted = false)
      val logs = Logs(current, Nil, cells, Map(kz2 -> old, kz1 -> other))
      def partials(reason: String) = Metric.counter("audit_report_partial_total").tagged(Set(MetricLabel("reason", reason))).value.map(_.count)
      for
        _ <- clock
        _ <- logs.install
        _ <- logs.cellDownAfter(kz2, 0, AuthAuditError.Unavailable("auth answered 503"))
        before <- partials("unavailable")
        pages <- logs.walk(4)
        after <- partials("unavailable")
        walked = pages.flatMap(_.events.map(_.event.id))
        calls <- logs.callsTo(kz2)
      yield assertTrue(
        walked == (current ++ other).sortBy(e => (e.at, e.id.toString))(using Ordering[(Instant, String)].reverse).map(_.id),
        walked.distinct.size == walked.size,
        pages.size > 1,
        pages.forall(_.cells.find(_.cell.contains(kz2)).exists(_.missing.contains(MissingReason.Unavailable))),
        pages.forall(_.cells.filterNot(_.cell.contains(kz2)).forall(_.missing.isEmpty)),
        // the current cell's part is not missing: `partial` keeps meaning that
        pages.forall(_.partial.isEmpty),
        // asked once, on the first page, and not again; counted once
        calls == 1,
        after == before + 1,
      )
    },
    test(
      "a cell the user left that stops answering in the middle of a walk is left out of the rest of it, without repeating or losing any event of the others",
    ) {
      val old = (0 to 9).toList.map(n => event(11 + n, AuditSource("auth"), at("08:00").minusSeconds(n * 60L), "login.completed"))
      val current = (0 to 9).toList.map(n => event(1 + n, AuditSource("auth"), at("10:00").minusSeconds(n * 60L), "token.issued"))
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = false)
      val logs = Logs(current, Nil, cells, Map(kz1 -> old))
      for
        _ <- clock
        _ <- logs.install
        _ <- logs.cellDownAfter(kz1, 1, RuntimeException("an answer that cannot be read"))
        pages <- logs.walk(5)
        walked = pages.flatMap(_.events.map(_.event.id))
        firstOfRest = pages.drop(1)
      yield assertTrue(
        pages.head.cells.forall(_.missing.isEmpty),
        // the first page is current events alone (newest first), so the old cell was asked once, and the next page found it unreadable
        firstOfRest.nonEmpty,
        firstOfRest.forall(_.cells.exists(c => c.cell.contains(kz1) && c.missing.contains(MissingReason.Unreadable))),
        walked.distinct.size == walked.size,
        current.map(_.id).forall(walked.contains),
      )
    },
    test("a cell that was deleted is not registered: its part is missing for good, the report goes on, and nothing is logged for it on every page") {
      val old = event(11, AuditSource("auth"), at("08:00"), "login.completed")
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = false)
      val logs = Logs(List(login), Nil, cells, Map(kz1 -> List(old)))
      for
        _ <- clock
        _ <- logs.install
        _ <- logs.cellDownAfter(kz1, 0, AuthClient.CellNotRegistered(kz1))
        pages <- logs.walk(1)
        report = pages.head
      yield assertTrue(
        report.events.map(_.event.id) == List(login.id),
        report.cells.find(_.cell.contains(kz1)).exists(_.missing.contains(MissingReason.CellDeleted)),
        report.partial.isEmpty,
        pages.size == 1,
      )
    },
    test(
      "the cell that holds the user missing, with a cell they left answering: partial says auth, the walk goes on with the former cell and central",
    ) {
      val old = (0 to 5).toList.map(n => event(11 + n, AuditSource("auth"), at("08:00").minusSeconds(n * 60L), "login.completed"))
      val central = (0 to 5).toList.map(n => event(100 + n, CentralAudit.Source, at("09:00").minusSeconds(n * 60L), "admin.user.update"))
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = false)
      val logs = Logs(List(login, token), central, cells, Map(kz1 -> old))
      for
        _ <- clock
        _ <- logs.install
        _ <- logs.authDownAfter(0)
        pages <- logs.walk(4)
        walked = pages.flatMap(_.events.map(_.event.id))
      yield assertTrue(
        walked == (central ++ old).sortBy(e => (e.at, e.id.toString))(using Ordering[(Instant, String)].reverse).map(_.id),
        walked.distinct.size == walked.size,
        pages.forall(_.partial == List("auth")),
        pages.forall(_.cells.head.missing.contains(MissingReason.Unreadable)),
        pages.forall(_.cells.tail.forall(_.missing.isEmpty)),
      )
    },
    test(
      "a cell the user left that refuses the window does not fail the report: its part is missing, as the cell that holds the user's refusal would",
    ) {
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = false)
      val logs = Logs(List(login), Nil, cells, Map.empty)
      for
        _ <- clock
        _ <- logs.install
        _ <- logs.cellDownAfter(kz1, 0, AuthAuditError.Invalid("to is before the start of the retained window"))
        report <- logs.env.service.userReport(userId, None, None, None, None)
      yield assertTrue(
        report.events.map(_.event.id) == List(login.id),
        report.cells.find(_.cell.contains(kz1)).exists(_.missing.contains(MissingReason.Unreadable)),
      )
    },
    test("the report says when the user left more cells than a report reads") {
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = true)
      val logs = Logs(List(login), Nil, cells, Map.empty)
      for
        _ <- clock
        _ <- logs.install
        report <- logs.env.service.userReport(userId, None, None, None, None)
      yield assertTrue(report.olderCellsOmitted)
    },
    test(
      "the summary is the sum of the cells': counts add up, the first and last time widen, the lists are cut to auth's bounds, and the countries follow the addresses",
    ) {
      def count(ip: String, n: Long, first: String, last: String, country: Option[String]) =
        AuditSummaries.IpCount(ip = ip, firstSeen = at(first), lastSeen = at(last), count = n, country = country)
      def summary(created: Long, ips: List[AuditSummaries.IpCount], high: List[ReportedEvent], from: Instant, retention: Instant) =
        AuditSummaries.Summary(
          window = AuditSummaries.Window(from, now, retention),
          byKind = List(AuditSummaries.KindCount("login.completed", "success", created), AuditSummaries.KindCount("token.issued", "success", 1)),
          byClient = List(AuditSummaries.ClientCount("app", created, 1)),
          ips = ips,
          userAgents = List(AuditSummaries.UserAgentCount("curl", at("01:00"), at("02:00"), 2)),
          sessions = AuditSummaries.SessionCount(created = created, ended = 1),
          countries = AuditSummaries.countriesOfIps(ips),
          factors = List(AuditSummaries.Factor("account.password_changed", at("03:00"))),
          high = high,
        )
      val here = summary(
        2,
        List(count("1.1.1.1", 3, "09:00", "10:00", Some("KZ")), count("2.2.2.2", 1, "09:30", "09:30", None)),
        List(ReportedEvent(login, None)),
        at("00:00"),
        authRetentionFrom,
      )
      val before = summary(
        5,
        List(count("1.1.1.1", 4, "05:00", "08:00", Some("KZ")), count("3.3.3.3", 9, "06:00", "07:00", Some("DE"))),
        List(ReportedEvent(token, None)),
        at("00:00").minusSeconds(60),
        authRetentionFrom.plusSeconds(3600),
      )
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = false)
      val env = Env(cells)
      for
        _ <- clock
        _ <- env.authClient.getUserAuditEvents.succeedsWith(authPage(Nil, None))
        _ <- env.authClient.getUserAuditEventsOf.succeedsWith(authPage(Nil, None))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(here.toJsonAST.toOption.flatMap(_.asObject).getOrElse(Json.Obj()))
        _ <- env.authClient.getUserAuditSummaryOf.succeedsWith(before.toJsonAST.toOption.flatMap(_.asObject).getOrElse(Json.Obj()))
        _ <- env.repository.userEvents.succeedsWith(Nil)
        _ <- env.repository.adminActions.succeedsWith(Nil)
        report <- env.service.userReport(userId, None, None, None, None)
        merged = report.summary.flatMap(_.toJsonAST.toOption).flatMap(obj => AuditSummaries.decode(obj.asInstanceOf[Json.Obj]).toOption)
      yield assertTrue(
        merged.exists(_.sessions == AuditSummaries.SessionCount(created = 7, ended = 2)),
        merged.exists(_.byKind == List(
          AuditSummaries.KindCount("login.completed", "success", 7),
          AuditSummaries.KindCount("token.issued", "success", 2),
        )),
        merged.exists(_.byClient == List(AuditSummaries.ClientCount("app", 7, 2))),
        merged.exists(_.ips.map(i => (i.ip, i.count)) == List(("3.3.3.3", 9), ("1.1.1.1", 7), ("2.2.2.2", 1))),
        merged.exists(_.ips.find(_.ip == "1.1.1.1").exists(i => i.firstSeen == at("05:00") && i.lastSeen == at("10:00"))),
        merged.exists(_.countries.map(c => (c.country, c.count)) == List(("DE", 9), ("KZ", 7))),
        merged.exists(_.userAgents.map(_.count) == List(4)),
        merged.exists(_.high.map(_.event.id) == List(login.id, token.id)),
        merged.exists(_.window == AuditSummaries.Window(at("00:00").minusSeconds(60), now, authRetentionFrom.plusSeconds(3600))),
        report.cells.forall(!_.summaryMissing),
        report.summary.exists(_.fields.map(_._1).contains("adminActions")),
      )
    },
    test("the summary of the cells that answered is served when one does not, and the report says whose summary is missing") {
      val cells = AuditSources.Cells(Some(kz2), Vector(formerOf(kz1, at("08:30"))), omitted = false)
      val env = Env(cells)
      for
        _ <- clock
        _ <- env.authClient.getUserAuditEvents.succeedsWith(authPage(Nil, None))
        _ <- env.authClient.getUserAuditEventsOf.succeedsWith(authPage(Nil, None))
        _ <- env.authClient.getUserAuditSummary.succeedsWith(authSummary)
        _ <- env.authClient.getUserAuditSummaryOf.failsWith(AuthAuditError.Unavailable("auth answered 500"))
        _ <- env.repository.userEvents.succeedsWith(Nil)
        _ <- env.repository.adminActions.succeedsWith(Nil)
        report <- env.service.userReport(userId, None, None, None, None)
      yield assertTrue(
        // one answered: its summary as it came
        report.summary.exists(_.fields.map(_._1).contains("sessions")),
        report.cells.map(c => (c.cell, c.summaryMissing, c.missing)) == List((Some(kz2), false, None), (Some(kz1), true, None)),
      )
    },
    test("a cursor that names more cells than a report reads, or an unknown reason, is not a cursor") {
      val gone = (1 to AuditSources.MaxFormerCells + 1).toList.map(n => GoneCell(CellId(s"kz-$n"), MissingReason.Unavailable))
      val tooMany = AuditCursor.encode(AuditCursor(at = now, id = userId, current = None, former = gone))
      val bad = AuditCursor.encode(AuditCursor(at = now, id = userId, current = None, former = Nil)).dropRight(2)
      val ok = AuditCursor(at = now, id = userId, current = Some(MissingReason.CellDeleted), former = gone.take(2))
      assertTrue(
        AuditCursor.decode(tooMany).isLeft,
        AuditCursor.decode(bad).isLeft,
        AuditCursor.decode(AuditCursor.encode(ok)) == Right(ok),
      )
    },
  ) @@ TestAspect.sequential
