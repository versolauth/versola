package versola.central.audit

import versola.central.audit.AuditReportService.*
import versola.central.configuration.topology.CellId
import versola.central.users.{AuthClient, UserId}
import versola.util.PageLimit
import versola.util.audit.{AuditEvent, AuditEvents}
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}

import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID

/** The per-user report: the per-user events of every cell that holds a part of the user's audit log, merged with central's own rows about the
  * user (what administrators did to them).
  *
  * `auth`'s audit log does not travel with a user that is moved, so what happened to them before a move is in the cell they left until its
  * retention ends. The sources of a report are the cell that holds the user and each cell they left within the retention ([[AuditSources]]);
  * a former cell is asked for the part of the window up to the instant the user left it, with a small margin ([[AuditSources.Margin]]).
  *
  * All the logs order by `(at, id)`, newest first, and the cursor is that key of the last event served. A page asks every source for what is
  * at or before the cursor's instant and keeps what is strictly older (so an event of the instant of the cursor is neither lost nor served
  * twice); a source that has more than it sent sets a horizon at its last event, and nothing older than the newest horizon is served, since
  * that source may hold events in between. Central's own rows are read by key. So the merged list is in order and no event of any source is
  * lost between pages.
  *
  * A source that does not answer (down, an answer that cannot be read, no such endpoint, a cell that is not registered any more) does not fail
  * the report: it says which part is missing (`cells`, and `partial: ["auth"]` for the cell that holds the user), and the rest of the walk
  * goes on without that source, which the cursor says, rather than with a hole in the middle. The administrator's own trail is still worth
  * having.
  */
trait AuditReportService:
  def userReport(
      userId: UserId,
      from: Option[Instant],
      to: Option[Instant],
      cursor: Option[AuditCursor],
      limit: Option[PageLimit],
  ): IO[AuditReportError | Throwable, UserAuditReport]

object AuditReportService:

  /** Events a source is asked for beyond the page: those of the key's own instant that an earlier page already served come back with them. */
  private[audit] val AuthSlack = 5

  /** Rows of the summary's `adminActions`. */
  private[audit] val MaxAdminActions = 100

  /** Postgres keeps microseconds: an exclusive upper bound that includes `to` itself. */
  private val Micro = 1

  private val partialReports = Metric.counter("audit_report_partial_total")

  /** Reports that run at the same time: each reads the table and asks the cells, so a few at once are served and the rest wait. */
  val MaxConcurrentReports = 4

  /** How long a report waits for one of the places before it is refused as busy. */
  val WaitForPlace: Duration = 5.seconds

  val live: ZLayer[CentralAuditRepository & AuthClient & AuditSources, Nothing, AuditReportService] =
    ZLayer.fromZIO(Semaphore.make(MaxConcurrentReports)) ++ ZLayer.environment[CentralAuditRepository & AuthClient & AuditSources] >>>
      ZLayer.fromFunction(Impl(_, _, _, _))

  /** A cell the report reads: the one that holds the user (none is named for an installation with no cell), or one the user left. */
  private enum Part:
    case Current(cell: Option[CellId])
    case Former(cell: CellId, leftAt: Instant)

  /** The sources of the walk that are left out of it, and why: what the cursor carries. */
  private case class Gone(current: Option[MissingReason], former: List[GoneCell]):
    def reasonOf(part: Part): Option[MissingReason] = part match
      case Part.Current(_) => current
      case Part.Former(cell, _) => former.find(_.cell == cell).map(_.reason)

    def has(part: Part): Boolean = reasonOf(part).isDefined

    def plus(part: Part, reason: MissingReason): Gone = part match
      case Part.Current(_) => copy(current = Some(reason))
      case Part.Former(cell, _) => copy(former = former.filterNot(_.cell == cell) :+ GoneCell(cell, reason))

  /** What one source answered in a round: its events or why not, and, on the first page, its summary (none when it was not asked). */
  private case class Fetched(part: Part, events: Either[MissingReason, UserAuditEventsResponse], summary: Option[Either[MissingReason, Json.Obj]])

  /** The span of the report, and what the cells are told of it. */
  private case class Window(lower: Instant, upper: Instant, authFrom: Option[Instant], authTo: Option[Instant], retentionFrom: Instant)

  private case class Context(userId: UserId, window: Window, position: Option[AuditCursor], pageSize: Int, parts: List[Part], omitted: Boolean)

  private[audit] class Impl(repository: CentralAuditRepository, authClient: AuthClient, sources: AuditSources, places: Semaphore)
    extends AuditReportService:

    override def userReport(
        userId: UserId,
        from: Option[Instant],
        to: Option[Instant],
        cursor: Option[AuditCursor],
        limit: Option[PageLimit],
    ): IO[AuditReportError | Throwable, UserAuditReport] =
      ZIO.scoped:
        places.withPermitScoped.timeout(WaitForPlace).flatMap:
          case None => ZIO.fail(AuditReportError.Busy)
          case Some(_) => report(userId, from, to, cursor, limit)

    private def report(
        userId: UserId,
        from: Option[Instant],
        to: Option[Instant],
        position: Option[AuditCursor],
        limit: Option[PageLimit],
    ): IO[AuditReportError | Throwable, UserAuditReport] =
      for
        now <- Clock.instant
        pageSize = limit.getOrElse(PageLimit.Default)
        retentionFrom = now.minusMillis(AuditSources.Retention.toMillis).truncatedTo(ChronoUnit.MICROS)
        upper = to.fold(now)(t => if t.isAfter(now) then now else t)
        lower = from.fold(retentionFrom)(f => if f.isBefore(retentionFrom) then retentionFrom else f)
        _ <- ZIO.fail(AuditReportError.Invalid("to is before from")).when(upper.isBefore(lower))
        // A cell is asked for the window the caller named, or for its whole retained window when it named none: its own limit of how far
        // back it goes is not central's to guess.
        window = Window(lower = lower, upper = upper, authFrom = from.map(_ => lower), authTo = to.map(_ => upper), retentionFrom = retentionFrom)
        cells <- sources.of(userId, retentionFrom)
        parts = Part.Current(cells.current) :: cells.former.toList.map(former => Part.Former(former.cell, former.leftAt))
        context = Context(userId, window, position, pageSize, parts, cells.omitted)
        gone = Gone(current = position.flatMap(_.current), former = position.fold(Nil)(_.former))
        report <- page(context, gone, asked = (pageSize + AuthSlack).min(PageLimit.Max), summaries = None)
      yield report

    /** A page of the report: the events of the sources that are not left out and the rows of central, newest first, `pageSize` of them in all.
      * `summaries` are what the sources said of the window, read with the first round of the first page. */
    private def page(
        context: Context,
        gone: Gone,
        asked: Int,
        summaries: Option[List[(Part, Either[MissingReason, Json.Obj])]],
    ): IO[AuditReportError | Throwable, UserAuditReport] =
      val first = context.position.isEmpty
      val wantsSummary = first && summaries.isEmpty
      val window = context.window
      val active = context.parts.filterNot(gone.has)
      for
        (fetched, found) <- ZIO.foreachPar(active)(fetch(context, _, asked, wantsSummary)).zipPar(
          repository.userEvents(
            context.userId,
            window.lower,
            window.upper.plus(Micro, ChronoUnit.MICROS),
            context.position.map(keyOf),
            context.pageSize + 1,
          ),
        )
        failed = fetched.collect { case Fetched(part, Left(reason), _) => part -> reason }
        _ <- ZIO.foreachDiscard(failed)((_, reason) => partialReports.tagged(Set(MetricLabel("reason", reason.code))).increment)
        goneNow = failed.foldLeft(gone)((all, failure) => all.plus(failure._1, failure._2))
        answers = fetched.collect { case Fetched(part, Right(answer), _) => part -> answer }
        summariesNow = summaries.getOrElse(if wantsSummary then fetched.flatMap(item => item.summary.map(item.part -> _)) else Nil)
        authOlder = answers.flatMap((_, answer) =>
          context.position.fold(answer.events)(p => answer.events.filter(item => isOlder(item.event.at, item.event.id, p.at, p.id))),
        )
        // What a source did not send, because of its limit, is older than the last event it sent: past that key the merge cannot say what comes next, and
        // the newest of those keys is the horizon of all.
        horizon = answers.flatMap((_, answer) =>
          Option.when(answer.nextCursor.isDefined)(answer.events.lastOption).flatten.map(item => (item.event.at, item.event.id)),
        ).reduceOption((a, b) => if isOlder(a._1, a._2, b._1, b._2) then b else a)
        candidates = ordered(authOlder ++ found.map(ReportedEvent(_, None)))
          .filter(item => horizon.forall((at, id) => !isOlder(item.event.at, item.event.id, at, id)))
        taken = candidates.take(context.pageSize)
        more = candidates.size > context.pageSize || answers.exists(_._2.nextCursor.isDefined) || found.size > context.pageSize
        // A source has more, but everything it sent is at or before the cursor's instant and was served: a larger window of its events gets past
        // them. A page with no events and no cursor would end the walk with events left unread.
        report <-
          if taken.isEmpty && more then
            if asked >= PageLimit.Max then
              ZIO.fail(IllegalStateException("audit report: more events at one instant than a page of a cell's events holds"))
            else page(context, goneNow, (asked * 2).min(PageLimit.Max), Some(summariesNow))
          else
            for
              actions <- if first then adminActions(context.userId, window.lower, window.upper).asSome else ZIO.none
            yield
              val (summary, summaryMissing) =
                if first then summaryOf(summariesNow.filterNot((part, _) => goneNow.has(part))) else (None, Set.empty[Part])
              val retentionFrom = answers.map(_._2.retentionFrom).foldLeft(window.retentionFrom)(laterOf)
              UserAuditReport(
                userId = context.userId,
                window = ReportWindow(from = window.lower, to = window.upper, retentionFrom = retentionFrom),
                summary = actions.map(done => withActions(summary, done._1)),
                events = taken,
                nextCursor = Option.when(more)(taken.lastOption).flatten.map(last => AuditCursor.encode(cursorAfter(last.event, goneNow))),
                partial = if goneNow.current.isDefined then List("auth") else Nil,
                truncated = actions.exists(_._2),
                cells = cellsOf(context, goneNow, summaryMissing),
                olderCellsOmitted = context.omitted,
              )
      yield report

    /** What one source says of the window. A source that is not asked (the span it answers for is empty) is an empty answer. */
    private def fetch(context: Context, part: Part, asked: Int, wantsSummary: Boolean): IO[AuditReportError, Fetched] =
      val window = context.window
      val to = spanEnd(part, context.position.map(_.at).orElse(window.authTo), window)
      val summaryTo = spanEnd(part, window.authTo, window)
      // Nothing of the user is in a cell before it ends: a cell asked for an empty span would refuse the window.
      val empty = to.exists(end => end.isBefore(window.lower))
      val query = UserAuditEventsQuery(window.authFrom, to, None, asked)
      val eventsCall = part match
        case Part.Current(_) => authClient.getUserAuditEvents(context.userId, query)
        case Part.Former(cell, _) => authClient.getUserAuditEventsOf(cell, context.userId, query)
      val summaryCall = part match
        case Part.Current(_) => authClient.getUserAuditSummary(context.userId, window.authFrom, summaryTo)
        case Part.Former(cell, _) => authClient.getUserAuditSummaryOf(cell, context.userId, window.authFrom, summaryTo)
      val events: IO[AuditReportError, Either[MissingReason, UserAuditEventsResponse]] =
        if empty then ZIO.succeed(Right(UserAuditEventsResponse(Nil, None, window.retentionFrom))) else answered(part, eventsCall)
      val summary: IO[AuditReportError, Option[Either[MissingReason, Json.Obj]]] =
        if !wantsSummary || summaryTo.exists(end => end.isBefore(window.lower)) then ZIO.none else answered(part, summaryCall).asSome
      events.zipPar(summary).map((events, summary) => Fetched(part, events, summary))

    /** Where the span a cell answers for ends: for the current cell where the report's window ends (a bound the caller named, else the cell's
      * own now); for a cell the user left, [[AuditSources.Margin]] after they left it, but never past the window. */
    private def spanEnd(part: Part, requested: Option[Instant], window: Window): Option[Instant] =
      part match
        case Part.Current(_) => requested
        case Part.Former(_, leftAt) =>
          val end = leftAt.plus(AuditSources.Margin.toMillis, ChronoUnit.MILLIS)
          val bound = requested.getOrElse(window.upper)
          Some(if bound.isBefore(end) then bound else end)

    /** The cells of the report with the span each answers for, and what of each is missing. */
    private def cellsOf(context: Context, gone: Gone, summaryMissing: Set[Part]): List[ReportedCell] =
      val window = context.window
      val lastLeft = context.parts.collect { case Part.Former(_, leftAt) => leftAt }.maxOption
      context.parts.map:
        case part @ Part.Current(cell) =>
          val arrived = lastLeft.filter(_.isAfter(window.lower)).fold(window.lower)(left => if left.isAfter(window.upper) then window.upper else left)
          ReportedCell(
            cell = cell,
            current = true,
            leftAt = None,
            from = arrived,
            until = window.upper,
            missing = gone.reasonOf(part),
            summaryMissing = summaryMissing.contains(part),
          )
        case part @ Part.Former(cell, leftAt) =>
          val until = if leftAt.isAfter(window.upper) then window.upper else leftAt
          ReportedCell(
            cell = Some(cell),
            current = false,
            leftAt = Some(leftAt),
            from = window.lower,
            until = if until.isBefore(window.lower) then window.lower else until,
            missing = gone.reasonOf(part),
            summaryMissing = summaryMissing.contains(part),
          )

    /** The summary of the cells that answered it, and the cells whose summary is not in it. One answer is passed on as it came; several are
      * added up ([[AuditSummaries]]), and one that cannot be read is left out. */
    private def summaryOf(answers: List[(Part, Either[MissingReason, Json.Obj])]): (Option[Json.Obj], Set[Part]) =
      val ok = answers.collect { case (part, Right(summary)) => part -> summary }
      val lacking = answers.collect { case (part, Left(_)) => part }.toSet
      ok match
        case Nil => (None, lacking)
        case (_, single) :: Nil => (Some(single), lacking)
        case several =>
          val decoded = several.map((part, summary) => part -> AuditSummaries.decode(summary))
          val readable = decoded.collect { case (_, Right(summary)) => summary }
          val unreadable = decoded.collect { case (part, Left(_)) => part }.toSet
          val merged = AuditSummaries.merge(readable).flatMap(_.toJsonAST.toOption.flatMap(_.asObject))
          (merged, lacking ++ unreadable)

    private def keyOf(cursor: AuditCursor): CentralAuditRepository.Key = CentralAuditRepository.Key(cursor.at, cursor.id)

    private def cursorAfter(event: AuditEvent, gone: Gone): AuditCursor =
      AuditCursor(at = event.at, id = event.id, current = gone.current, former = gone.former)

    /** Whether the key `(at, id)` is strictly after `(than, thanId)` in the order of all the logs: newest first, an id by its bytes. */
    private def isOlder(at: Instant, id: UUID, than: Instant, thanId: UUID): Boolean =
      at.isBefore(than) || (at == than && id.toString < thanId.toString)

    /** What a cell answered, or why it did not (the report goes on without it, and says so); the refusal of the request by the cell that holds
      * the user is the caller's. A cell the user left that refuses the window is not the caller's mistake: the span is central's to compute.
      * The reason is a closed set ([[MissingReason]]). */
    private def answered[A](part: Part, call: IO[AuthAuditError | Throwable, A]): IO[AuditReportError, Either[MissingReason, A]] =
      val label = part match
        case Part.Current(_) => "the cell that holds the user"
        case Part.Former(cell, _) => s"cell '$cell', which the user left"
      call.map(Right(_)).catchAll:
        case AuthAuditError.Invalid(message) =>
          part match
            case Part.Current(_) => ZIO.fail(AuditReportError.Invalid(message))
            case Part.Former(_, _) =>
              ZIO.logWarning(s"The audit report is served without the part of $label: it refused the window").as(Left(MissingReason.Unreadable))
        case AuthAuditError.Unavailable(reason) =>
          ZIO.logWarning(s"The audit report is served without the part of $label: $reason").as(Left(MissingReason.Unavailable))
        case AuthAuditError.EndpointMissing =>
          ZIO.logWarning(s"The audit report is served without the part of $label: it has no such endpoint").as(Left(MissingReason.EndpointMissing))
        // Deleted with its database: a state, not a fault, and not worth a line on every page.
        case _: AuthClient.CellNotRegistered => ZIO.succeed(Left(MissingReason.CellDeleted))
        // A cell answered with something central cannot read: no better than not answering, and worth a stack trace.
        case cause: Throwable =>
          ZIO.logWarningCause(s"The audit report is served without the part of $label: its answer could not be read", Cause.fail(cause))
            .as(Left(MissingReason.Unreadable))

    /** The administrators' changes to the user, and whether there were more than the bound. */
    private def adminActions(userId: UserId, from: Instant, to: Instant): Task[(List[AdminAction], Boolean)] =
      repository.adminActions(
        userId,
        from,
        to.plus(Micro, ChronoUnit.MICROS),
        MaxAdminActions + 1,
      ).map(found =>
        (
          found.take(MaxAdminActions).map: event =>
            AdminAction(
              at = event.at,
              actorId = event.actorId,
              kind = event.kind.value,
              targetType = event.targetType,
              targetId = event.targetId,
              changed = event.details.fields.collectFirst { case ("changed", Json.Arr(names)) =>
                names.collect { case Json.Str(name) => name }.toList
              }.getOrElse(Nil),
            ),
          found.size > MaxAdminActions,
        ),
      )

    /** Auth's summary, as it answered it, with the administrators' actions beside it. */
    private def withActions(authSummary: Option[Json.Obj], actions: List[AdminAction]): Json.Obj =
      val own = actions.toJsonAST.toOption.getOrElse(Json.Arr())
      Json.Obj(Chunk.fromIterable(authSummary.fold(Chunk.empty[(
          String,
          Json,
      )])(_.fields.filterNot(_._1 == "adminActions")) :+ ("adminActions" -> own)))

    private def laterOf(a: Instant, b: Instant): Instant = if a.isAfter(b) then a else b

    /** Newest first; rows of one instant by id, descending, as both stores order them. */
    private def ordered(events: List[ReportedEvent]): List[ReportedEvent] =
      events.sortBy(e => (e.event.at, e.event.id.toString))(using Ordering[(Instant, String)].reverse)
