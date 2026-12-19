package versola.util.audit

import versola.util.SecureRandom
import versola.util.http.Observability
import versola.util.http.Observability.AuthDetails
import versola.util.http.ShutdownBudget
import zio.*
import zio.json.ast.Json
import zio.logging.logContext
import zio.metrics.{Metric, MetricLabel}
import zio.telemetry.opentelemetry.tracing.Tracing

import java.time.{Instant, LocalDate, ZoneOffset}
import java.util.UUID
import scala.util.Try

/** The audit log, as the services see it: a record of what happened, which the request that made it happen may have to wait
  * for. `record` fills a draft in from the request's context and hands it to a bounded in-memory queue; a background writer
  * takes what has gathered and writes it in batches, and keeps a batch that could not be written until it can. With
  * `overflow = block` a full queue holds the request up to `blockTimeout` and then fails it (the log is the gate: an event that
  * cannot be recorded is a request that does not happen); with `drop` the event is dropped and counted. */
trait AuditEvents:
  /** Fails only with [[AuditUnavailable]], and only under `overflow = block` when the queue stayed full for `blockTimeout`: the
    * caller answers 503 `audit_unavailable` (`setError`). */
  def record(draft: AuditDraft): IO[AuditUnavailable.type, Unit]

  /** `record` that cannot fail: for a path that must not be held up by the log (an action that has already happened). Under
    * `block` it waits as `record` does and then drops the event, counted. */
  def recordBestEffort(draft: AuditDraft): UIO[Unit]

  /** Writes the event to the log's storage before it answers, and fails when it could not: for an event that something else is owed
    * until it is stored (the queue of [[record]] is memory, and a full one drops). The event is stored under `id` and `at`, which the
    * caller derives from what the event is about, so that writing it again (a caller that did not learn the first write committed) stores
    * it once: the row is keyed by `(id, at)` and a second insert does nothing. A tenant that switched its log off has no event, and the
    * call succeeds.
    *
    * An implementation with no storage of its own (a test double, [[AuditEvents.noop]]) takes the event as [[recordBestEffort]] does. */
  def recordDurably(draft: AuditDraft, id: UUID, at: Instant): Task[Unit] = recordBestEffort(draft)

/** What the services say of the tenants whose events they record: which tenant an event belongs to when its request did not say, and
  * whether the tenant keeps a log at all (the tenant's switch in its Security settings). */
trait AuditTenants:
  /** The tenant of an event that came with none, for instance from the client it names; `None` where there is no way to tell. */
  def tenantOf(event: AuditEvent): UIO[Option[String]]

  /** `false` only for a tenant that has switched its audit log off. A tenant the service does not know keeps a log. */
  def recording(tenantId: String): UIO[Boolean]

object AuditTenants:
  /** Every event belongs to the tenant it says, if any, and every tenant keeps a log. */
  object none extends AuditTenants:
    override def tenantOf(event: AuditEvent): UIO[Option[String]] = ZIO.succeed(None)

    override def recording(tenantId: String): UIO[Boolean] = ZIO.succeed(true)

/** The audit log could not take the event in time. */
case object AuditUnavailable

object AuditEvents:

  /** How long the log is kept and what a full queue does: the same for every deployment ([[Settings.standard]]), no key of the
    * config sets them.
    *
    * @param retention    how long the log is kept: a day's partition is dropped once the whole day is older than this
    * @param overflow     what a full queue does to the request: holds it ([[Overflow.block]]) or drops the event ([[Overflow.drop]])
    * @param blockTimeout how long a request waits for room in the queue under `block` before it fails
    */
  case class Settings(retention: Duration, overflow: Overflow, blockTimeout: Duration)

  object Settings:
    /** 7 days, a full queue drops the event, and `blockTimeout` is what a `block` queue waits (only a test builds one). */
    val standard: Settings = Settings(retention = 7.days, overflow = Overflow.drop, blockTimeout = 2.seconds)

  enum Overflow:
    case block, drop

  /** What is not configuration: the sizes and the pace of the writer and the maintenance.
    *
    * @param queueCapacity       events held while the writer catches up; past it a request blocks or an event is dropped
    * @param batchSize           the most events written in one round trip
    * @param flushInterval       the writer rests this long after a batch that did not fill, and between attempts at a batch that
    *                            could not be written
    * @param partitionsAhead     days of partitions created beyond today, so a maintenance run that is late does not leave the
    *                            writer without one
    * @param maintenanceInterval how often the partitions are made ahead, the old ones dropped and the default partition pruned
    * @param writeChunk          the most rows written in one transaction, by the writer and by the stop's drain alike: a batch is
    *                            written as a run of chunks, each committed on its own, so that a transaction holds a chunk's worth of
    *                            statements and what a stop cuts short is the chunk in progress and not the batch; never more than `batchSize`
    * @param reportWindow       how often the events the log dropped or refused are written to the service's log: one line per window, whatever the number
    */
  case class Sizing(
      queueCapacity: Int = 50000,
      batchSize: Int = 1000,
      flushInterval: Duration = 1.second,
      partitionsAhead: Int = 14,
      maintenanceInterval: Duration = 1.hour,
      reportWindow: Duration = 1.minute,
      writeChunk: Int = 100,
  )

  object Sizing:
    val standard: Sizing = Sizing()

  /** Records nothing. For tests of what calls it, and for a service that has no log. */
  object noop extends AuditEvents:
    override def record(draft: AuditDraft): IO[AuditUnavailable.type, Unit] = ZIO.unit

    override def recordBestEffort(draft: AuditDraft): UIO[Unit] = ZIO.unit

  /** Starts the writer and the partition maintenance; both stop with the scope, and what is still queued is written once more on
    * the way out, within a bound. `source`, `nodeId` and `catalog` are the service's: every event it records carries the first two,
    * and is rated and counted by the third. `table` is the table the service's repository writes and maintains, which the lines the
    * service logs about its partitions name (with `<table>_default`, the default partition); a service that shares its database with
    * another names its own, and passes the same constant to its repository. */
  def live(
      source: AuditSource,
      nodeId: String,
      catalog: AuditCatalog,
      table: String,
  ): ZLayer[AuditEventRepository & Settings & AuditTenants & Tracing & SecureRandom & Scope, Nothing, AuditEvents] =
    liveWith(Sizing.standard)(source, nodeId, catalog, table)

  def liveWith(
      sizing: Sizing,
  )(
      source: AuditSource,
      nodeId: String,
      catalog: AuditCatalog,
      table: String,
  ): ZLayer[AuditEventRepository & Settings & AuditTenants & Tracing & SecureRandom & Scope, Nothing, AuditEvents] =
    ZLayer.fromZIO:
      for
        repository <- ZIO.service[AuditEventRepository]
        settings <- ZIO.service[Settings]
        tenants <- ZIO.service[AuditTenants]
        tracing <- ZIO.service[Tracing]
        random <- ZIO.service[SecureRandom]
        // A back-pressure queue under `block`, so that an offer waits for room; a dropping one under `drop`, so that it does not.
        queue <- settings.overflow match
          case Overflow.block => Queue.bounded[AuditEvent](sizing.queueCapacity)
          case Overflow.drop => Queue.dropping[AuditEvent](sizing.queueCapacity)
        _ <- AuditMetrics.register(source)
        intake <- Ref.make(Intake(closed = false, inflight = 0))
        closing <- Promise.make[Nothing, Unit]
        inHand <- Ref.make(List.empty[AuditEvent])
        suspects <- Ref.make(Map.empty[UUID, Int])
        report <- EventReport.make(source, catalog, sizing.reportWindow)
        _ <- Maintenance(repository, settings, sizing, source, table).run
        // Before the writer, so that its last report is made after the writer's last drain.
        _ <- report.run
        _ <- Writer(queue, repository, sizing, source, report, intake, closing, inHand, suspects).run
      yield Impl(
        repository = repository,
        intake = intake,
        closing = closing,
        report = report,
        queue = queue,
        settings = settings,
        tenants = tenants,
        sizing = sizing,
        source = source,
        nodeId = nodeId,
        catalog = catalog,
        tracing = tracing,
        random = random,
      )

  /** Whether the service has begun to stop, and how many events are being offered to the queue: the stop waits for those before it
    * takes the last of the queue, and what is offered after it began is refused. */
  private case class Intake(closed: Boolean, inflight: Int)

  private class Impl(
      repository: AuditEventRepository,
      intake: Ref[Intake],
      closing: Promise[Nothing, Unit],
      report: EventReport,
      queue: Queue[AuditEvent],
      settings: Settings,
      tenants: AuditTenants,
      sizing: Sizing,
      source: AuditSource,
      nodeId: String,
      catalog: AuditCatalog,
      tracing: Tracing,
      random: SecureRandom,
  ) extends AuditEvents:

    override def record(draft: AuditDraft): IO[AuditUnavailable.type, Unit] =
      fill(draft).flatMap(wanted(_)(admitted(_, bestEffort = false)))

    override def recordBestEffort(draft: AuditDraft): UIO[Unit] =
      fill(draft).flatMap(wanted(_)(admitted(_, bestEffort = true))).catchAll(_ => ZIO.unit)

    override def recordDurably(draft: AuditDraft, id: UUID, at: Instant): Task[Unit] =
      fill(draft).flatMap: filled =>
        val event = filled.copy(id = id, at = at)
        wanted(event)(stored => repository.insertBatch(List(stored)) *> AuditMetrics.recorded(source, stored, catalog))

    /** An event of a tenant that has switched its log off is not recorded, and is not counted: it never was an event of the log. An
      * event that belongs to no tenant is always recorded. */
    private def wanted[E](event: AuditEvent)(record: AuditEvent => IO[E, Unit]): IO[E, Unit] =
      event.tenantId.fold(ZIO.succeed(true))(tenants.recording).flatMap(if _ then record(event) else ZIO.unit)

    /** An event is offered to the queue while the service is running; once it has begun to stop, nothing is accepted: under `block`
      * the request fails as for a queue that stayed full, otherwise the event is dropped and counted. */
    private def admitted(event: AuditEvent, bestEffort: Boolean): IO[AuditUnavailable.type, Unit] =
      intake.modify(state => if state.closed then (false, state) else (true, state.copy(inflight = state.inflight + 1))).flatMap:
        case true => enqueue(event, bestEffort).ensuring(intake.update(state => state.copy(inflight = state.inflight - 1)))
        case false =>
          if settings.overflow == Overflow.block && !bestEffort then AuditMetrics.unavailable(source) *> ZIO.fail(AuditUnavailable)
          else AuditMetrics.dropped(source) *> report.noteAll(EventReport.AfterStop, List(event))

    private def enqueue(event: AuditEvent, bestEffort: Boolean): IO[AuditUnavailable.type, Unit] =
      settings.overflow match
        case Overflow.drop =>
          queue.offer(event).flatMap:
            case true => AuditMetrics.recorded(source, event, catalog)
            case false => AuditMetrics.dropped(source) *> report.noteAll(EventReport.QueueFull, List(event))
        case Overflow.block =>
          // The size is read before the offer so that a request that had to wait is counted, whether or not it got room in time.
          queue.size.flatMap: size =>
            ZIO.when(size >= sizing.queueCapacity)(AuditMetrics.blocked(source)) *>
              waitForRoom(event).flatMap:
                case Right(Some(_)) => AuditMetrics.recorded(source, event, catalog)
                case Right(None) if bestEffort => AuditMetrics.dropped(source) *> report.noteAll(EventReport.WaitedForRoom, List(event))
                case Right(None) => AuditMetrics.unavailable(source) *> ZIO.fail(AuditUnavailable)
                case Left(_) if bestEffort => AuditMetrics.dropped(source) *> report.noteAll(EventReport.AfterStop, List(event))
                case Left(_) => AuditMetrics.unavailable(source) *> ZIO.fail(AuditUnavailable)

    /** The offer of `event`, for up to `blockTimeout` or until the service begins to stop. It runs in a daemon fiber of its own (a child
      * would be interrupted along with a caller whose interruption is only deferred by its region), interruptible whatever the caller's region, so that the timeout can end it: a caller that hands its record over inside `ZIO.uninterruptible`
      * (so that a client's disconnect cannot cancel it) would otherwise wait for room for ever, since neither `timeout` nor `raceFirst`
      * can interrupt what runs in the caller's region. The caller waits for the fiber, which ends by its own bounds; a caller that can
      * be interrupted is interrupted there, and takes the fiber with it before it returns, so that no event is queued after it. */
    private def waitForRoom(event: AuditEvent): UIO[Either[Unit, Option[Boolean]]] =
      // Forking and arranging to take the fiber along are one step. Between the two a caller that is interrupted has a fiber out that
      // nobody will interrupt: it goes on offering, and queues the event once there is room, after the caller was told it was
      // cancelled. `restore` returns to the caller's own region for the wait, so a caller that is uninterruptible still waits it out.
      ZIO.uninterruptibleMask: restore =>
        ZIO.interruptible(
          queue.offer(event).timeout(settings.blockTimeout).map(Right(_)).raceFirst(closing.await.as(Left(()))),
        ).forkDaemon.flatMap(fiber => restore(fiber.join).onInterrupt(fiber.interrupt))

    /** The event of a draft: ids and time, then the request's context, from [[AuditContext]] first and the `auth` log context
      * second, for what the draft does not say; then its tenant, from the service, when the context names none. */
    private def fill(draft: AuditDraft): UIO[AuditEvent] =
      assemble(draft).flatMap(event => withTenant(event)).flatMap(sanitize)

    private def withTenant(event: AuditEvent): UIO[AuditEvent] =
      if event.tenantId.isDefined then ZIO.succeed(event)
      else tenants.tenantOf(event).map(tenant => event.copy(tenantId = tenant))

    /** The event is made storable and bounded where it is made ([[AuditSanitizer]]); what that changed is counted by field and listed
      * in the event's details under `sanitized`, so that a cleaned or cut value is not a silent edit. */
    private def sanitize(raw: AuditEvent): UIO[AuditEvent] =
      val (clean, fields) = AuditSanitizer.run(raw)
      if fields.isEmpty then ZIO.succeed(clean)
      else
        ZIO.foreachDiscard(fields)(AuditMetrics.sanitized(source, _)).as:
          if clean.details.fields.exists(_._1 == SanitizedField) then clean
          else clean.copy(details = Json.Obj(clean.details.fields :+ (SanitizedField -> Json.Arr(Chunk.fromIterable(fields).map(Json.Str(_))))*))

    private def assemble(draft: AuditDraft): UIO[AuditEvent] =
      for
        id <- random.nextUUIDv7
        now <- Clock.instant
        auth <- logContext.get.map(_.get(Observability.auth).getOrElse(AuthDetails.empty))
        context <- AuditContext.current
        span <- tracing.getCurrentSpanContextUnsafe
      yield
        val userId = draft.userId.orElse(context.userId).orElse(auth.userId.flatMap(id => Try(UUID.fromString(id)).toOption))
        val (actorType, actorId) = draft.actor.orElse(context.actor).getOrElse(
          userId.fold((ActorType.system, None))(id => (ActorType.user, Some(id.toString))),
        )
        val target = draft.target.orElse(context.target)
        val details = draft.details.toJson
        AuditEvent(
          id = id,
          at = now,
          tenantId = context.tenantId,
          source = source,
          nodeId = nodeId,
          kind = draft.kind,
          outcome = draft.outcome,
          reason = draft.reason,
          severity = catalog.severity(draft.kind, draft.outcome),
          actorType = actorType,
          actorId = actorId,
          userId = userId,
          clientId = auth.clientId,
          // The session the request established, else the one it arrived with.
          sessionId = auth.sessionId.orElse(auth.priorSessionId),
          ip = auth.ip,
          userAgent = context.userAgent,
          traceId = Option.when(span.isValid)(span.getTraceId),
          targetType = target.map(_._1),
          targetId = target.map(_._2),
          // What a service noted it changed goes with the event unless the draft already says.
          details =
            if context.changed.isEmpty || details.contains(ChangedField) then details
            else Json.Obj(details.fields :+ (ChangedField -> Json.Arr(Chunk.fromIterable(context.changed.toList.sorted).map(Json.Str(_))))*),
        )

  /** The member of `details` that lists the fields an update changed, from [[AuditContext.setChanged]]. */
  val ChangedField = "changed"

  /** The member of `details` that lists the fields [[AuditSanitizer]] changed. */
  val SanitizedField = "sanitized"

  /** Batches tried, one `flushInterval` apart, before a batch that keeps failing is written row by row. */
  private val BatchAttempts = 3

  /** The longest rest between rounds while the database is failing. */
  private val MaxBackoff: Duration = 30.seconds

  private class Writer(
      queue: Queue[AuditEvent],
      repository: AuditEventRepository,
      sizing: Sizing,
      source: AuditSource,
      report: EventReport,
      intake: Ref[Intake],
      closing: Promise[Nothing, Unit],
      inHand: Ref[List[AuditEvent]],
      suspects: Ref[Map[UUID, Int]],
  ):

    /** What one pass over a batch that failed as a whole found: the rows the database refused for what they contain, the rows to try
      * again, whether any row was stored, and whether the pass was cut short by a failure of the database itself. */
    private case class Pass(
        refused: List[AuditEvent],
        left: List[AuditEvent],
        unexplained: List[(AuditEvent, Throwable)],
        stored: Boolean,
        stopped: Boolean,
        states: List[String],
    )

    private val noPass = Pass(refused = Nil, left = Nil, unexplained = Nil, stored = false, stopped = false, states = Nil)

    private val chunkSize = math.max(1, math.min(sizing.batchSize, sizing.writeChunk))

    /** Takes what has gathered, writes it, rests, and again. A backlog is written back to back, so the write rate is not capped at
      * one batch per interval. The rows a pass could not write go into the next batch, after a rest, so that the rows behind them in
      * the queue are written meanwhile. The batch being written is kept in `inHand` from the moment it is taken, in one uninterruptible
      * step with the take, so that a stop finds it. */
    private def loop(failing: Ref[Boolean]): UIO[Nothing] =
      def go(carried: List[AuditEvent], round: Int): UIO[Nothing] =
        for
          batch <- ZIO.uninterruptibleMask: restore =>
            val fresh =
              if carried.isEmpty then
                restore(queue.take).flatMap(first => queue.takeUpTo(sizing.batchSize - 1).map(first +: _))
              else queue.takeUpTo(math.max(sizing.batchSize - carried.size, 0))
            fresh.flatMap: taken =>
              val all = carried ++ taken.toList
              inHand.set(all).as(all)
          _ <- AuditMetrics.queueSize(source, queue)
          left <- write(batch, failing)
          _ <- inHand.set(left)
          _ <-
            if left.nonEmpty then ZIO.sleep(backoff(round))
            else ZIO.sleep(sizing.flushInterval).when(batch.size < sizing.batchSize)
          next <- go(left, if left.isEmpty then 0 else round + 1)
        yield next
      go(Nil, 0)

    /** The rows of the batch that are not stored or refused. The batch is written as a run of chunks of at most `writeChunk` rows, in
      * order, each in a transaction of its own, and `inHand` is set to the rows not yet settled after each, so that a stop finds only
      * those. A chunk that made no progress at all ends the run: the database is failing, and the chunks behind it wait for the next
      * pass with it. */
    private def write(batch: List[AuditEvent], failing: Ref[Boolean]): UIO[List[AuditEvent]] =
      def go(chunks: List[List[AuditEvent]], kept: List[AuditEvent]): UIO[List[AuditEvent]] =
        chunks match
          case Nil => ZIO.succeed(kept)
          case chunk :: rest =>
            writeChunkOf(chunk, failing).flatMap: unsettled =>
              val keptNow = kept ++ unsettled
              inHand.set(keptNow ++ rest.flatten) *>
                (if unsettled.size == chunk.size then ZIO.succeed(keptNow ++ rest.flatten) else go(rest, keptNow))
      go(batch.grouped(chunkSize).toList, Nil)

    /** The rows of the chunk that are not stored or refused. A chunk that fails is tried again, a few times, a `flushInterval` apart;
      * one that still fails is settled by [[settleAfterFailure]]. */
    private def writeChunkOf(chunk: List[AuditEvent], failing: Ref[Boolean]): UIO[List[AuditEvent]] =
      attemptBatch(chunk, failing, attempt = 1).flatMap:
        case true => recovered(failing).as(Nil)
        case false =>
          settleAfterFailure(chunk).flatMap: left =>
            (if left.size < chunk.size then recovered(failing) else ZIO.unit).as(left)

    private def backoff(round: Int): Duration =
      val rest = sizing.flushInterval.multipliedBy(1L << math.min(round, 5))
      if rest.compareTo(MaxBackoff) > 0 then MaxBackoff else rest

    /** The warning is logged once when writes start failing and once more when they recover, not for every attempt in between. It
      * names what failed and nothing the database said about it: the text of an error can quote a value a caller supplied. */
    private def attemptBatch(batch: List[AuditEvent], failing: Ref[Boolean], attempt: Int): UIO[Boolean] =
      repository.insertBatch(batch).foldCauseZIO(
        cause =>
          failing.getAndSet(true).flatMap(was =>
            ZIO.logWarning(s"could not write ${batch.size} audit events (${describe(cause)}); they are kept and tried again").unless(was),
          ) *> (
            if attempt >= BatchAttempts then ZIO.succeed(false)
            else ZIO.sleep(sizing.flushInterval) *> attemptBatch(batch, failing, attempt + 1)
          ),
        _ => ZIO.succeed(true),
      )

    private def recovered(failing: Ref[Boolean]): UIO[Unit] =
      failing.getAndSet(false).flatMap(was => ZIO.logInfo("audit events are being written again").when(was)).unit

    /** A batch that failed as a whole is halved, and each half written as a batch in its turn, so that `k` rows the database refuses
      * among `n` take about `2k log n` statements, not `n`. What a statement failed with decides what happens to its rows
      * ([[verdictOf]]): rows refused for what they contain are dropped and counted (and reported once per window by kind), a failure
      * of the database itself ends the pass and the rows left are tried again after a rest, and any other refusal keeps the row
      * until the same row has failed that way in [[SuspectLimit]] passes in which other rows were stored. A batch is one transaction,
      * so nothing of a failed batch was stored and no row is written twice. */
    private def settleAfterFailure(batch: List[AuditEvent]): UIO[List[AuditEvent]] =
      (if batch.size > 1 then bisect(batch, noPass) else settle(batch, noPass)).flatMap: pass =>
        for
          // A row that failed in a way that says nothing of it is counted only when other rows were stored in the same pass, which
          // shows the database was taking rows; otherwise it is kept without a count.
          decided <-
            if pass.stored then
              ZIO.foreach(pass.unexplained): (event, error) =>
                suspects.modify: known =>
                  val count = known.getOrElse(event.id, 0) + 1
                  if count >= SuspectLimit then ((event, error, true), known - event.id)
                  else ((event, error, false), known.updated(event.id, count))
            else ZIO.succeed(pass.unexplained.map((event, error) => (event, error, false)))
          refused = pass.refused ++ decided.collect { case (event, _, true) => event }
          states = pass.states ++ decided.collect { case (_, error, true) => sqlStates(error) }.flatten
          left = pass.left ++ decided.collect { case (event, _, false) => event }
          leftIds = left.map(_.id).toSet
          _ <- ZIO.when(refused.nonEmpty)(
            AuditMetrics.rejected(source, refused.size) *> report.noteAll(EventReport.Refused, refused) *> report.noteStates(states),
          )
          // A row that was stored or refused is forgotten.
          _ <- suspects.update(_.filter((id, _) => leftIds.contains(id)))
        yield left

    private def bisect(rows: List[AuditEvent], pass: Pass): UIO[Pass] =
      val (first, second) = rows.splitAt(rows.size / 2)
      settle(first, pass).flatMap(settle(second, _))

    private def settle(rows: List[AuditEvent], pass: Pass): UIO[Pass] =
      if rows.isEmpty then ZIO.succeed(pass)
      else if pass.stopped then ZIO.succeed(pass.copy(left = pass.left ++ rows))
      else
        repository.insertBatch(rows).foldZIO(
          failed(rows, _, pass),
          _ => ZIO.succeed(pass.copy(stored = true)),
        )

    private def failed(rows: List[AuditEvent], error: Throwable, pass: Pass): UIO[Pass] =
      verdictOf(error) match
        case Verdict.Infrastructure => ZIO.succeed(pass.copy(left = pass.left ++ rows, stopped = true))
        case _ if rows.size > 1 => bisect(rows, pass)
        case Verdict.Data =>
          ZIO.succeed(pass.copy(refused = pass.refused ++ rows, states = pass.states ++ sqlStates(error)))
        case Verdict.Other =>
          val next = pass.copy(unexplained = pass.unexplained :+ (rows.head -> error))
          // Two rows failed that way and none was stored: it is the database's, and the pass ends.
          ZIO.succeed(if !next.stored && next.unexplained.size >= 2 then next.copy(stopped = true) else next)

    /** What the service does when it stops, within [[DrainTimeout]]: nothing more is accepted, the writer is stopped, and the batch it
      * held together with what is queued is written, again and again while the repository fails, until it is stored, refused for
      * what it contains, or the time is up; what was not written then is counted. Writing the held batch again is safe whether or
      * not the statement that was interrupted had committed, since a row is written once however often it is offered. A statement the
      * transactor will not interrupt is abandoned, not waited for, so that the stop returns inside its bounds. One line says the queue
      * was drained, whatever it held. */
    private def stop(writer: Fiber[Nothing, Nothing]): UIO[Unit] =
      for
        _ <- intake.update(_.copy(closed = true))
        // The requests waiting for room are released: whatever room the drain makes is for what was queued before the stop began.
        _ <- closing.succeed(())
        _ <- within(WriterStopWait)(writer.interrupt)
        held <- inHand.getAndSet(Nil)
        pending <- Ref.make(held)
        taken <- Ref.make(held.size)
        drainFor <- ShutdownBudget.allowed(DrainTimeout)
        finished <- within(drainFor)(drainRound(pending, taken))
        rest <- queue.takeAll
        left <- pending.get.map(_ ++ rest)
        count <- taken.get.map(_ + rest.size)
        _ <- ZIO.when(left.nonEmpty)(AuditMetrics.failed(source, left.size) *> report.noteAll(EventReport.NotWritten, left))
        _ <- ZIO.logInfo(
          s"the audit queue was drained on shutdown: $count events taken, ${left.size} not written" +
            (finished match
              case Bounded.Finished(_) => ""
              case Bounded.TimedOut => s" (the write did not finish in $drainFor)"
              case Bounded.Failed => " (the write failed)"),
        )
      yield ()

    /** Writes what is pending and what has been queued since, each chunk once, until nothing is being offered, nothing is queued and
      * nothing is pending. The rows a chunk could not settle go to the end of `pending` and are tried again when the round is over,
      * a `flushInterval` later, so that they do not hold up the chunks behind them. What the queue gives up and what `pending` takes is
      * one uninterruptible step, since the bound abandons this work wherever it stands. */
    private def drainRound(pending: Ref[List[AuditEvent]], taken: Ref[Int]): UIO[Unit] =
      for
        // What was queued goes first: the rows the writer held may be waiting on the statement that was abandoned, which holds them
        // uncommitted in the database, and must not stand in front of rows that nothing holds.
        _ <- ZIO.uninterruptible:
          queue.takeAll.flatMap: queued =>
            taken.update(_ + queued.size) *> pending.update(queued.toList ++ _)
        rows <- pending.get
        _ <- ZIO.foreachDiscard(rows.grouped(chunkSize).toList)(drainChunk(_, pending))
        idle <- intake.get.map(_.inflight == 0)
        empty <- queue.size.map(_ <= 0)
        unsettled <- pending.get.map(_.nonEmpty)
        _ <-
          if idle && empty && !unsettled then ZIO.unit
          else if idle && empty then ZIO.sleep(sizing.flushInterval) *> drainRound(pending, taken)
          else ZIO.yieldNow *> drainRound(pending, taken)
      yield ()

    /** One attempt at `chunk`: the rows stored or refused leave `pending`, the rest move to its end. */
    private def drainChunk(chunk: List[AuditEvent], pending: Ref[List[AuditEvent]]): UIO[Unit] =
      def settled(left: List[AuditEvent]): UIO[Unit] =
        val ids = chunk.map(_.id).toSet
        val leftIds = left.map(_.id).toSet
        pending.update: rows =>
          rows.filterNot(event => ids.contains(event.id)) ++ rows.filter(event => leftIds.contains(event.id))
      repository.insertBatch(chunk).foldZIO(
        _ => settleAfterFailure(chunk).flatMap(settled),
        _ => settled(Nil),
      )

    val run: URIO[Scope, Unit] =
      for
        failing <- Ref.make(false)
        // Not `fork`: that would tie the writer to the fiber that builds the layer, which ends once it is built.
        fiber <- loop(failing).forkDaemon
        // The queue's size is read on a clock of its own: it is set only when the writer takes something otherwise, and a writer
        // held by a failing write takes nothing.
        _ <- (AuditMetrics.queueSize(source, queue) *> ZIO.sleep(sizing.flushInterval)).forever.forkScoped
        _ <- ZIO.addFinalizer(stop(fiber))
      yield ()

  /** What became of the work of a bounded step. */
  private enum Bounded[+A]:
    case Finished(result: A)
    case TimedOut

    /** The work died, with a defect; the cause is in the log, by class and SQLSTATE. */
    case Failed

  /** `effect`'s result if it comes within `limit`, else [[Bounded.TimedOut]], and [[Bounded.Failed]] at once if it dies, whatever the
    * interruptibility of the caller. The stop runs as a scope's finalizer, and a scope releases its finalizers uninterruptibly: there
    * `timeout` and `disconnect` cannot interrupt what they wait for, so a bound made with them is not one. Here the effect runs in a
    * fiber of its own, interruptible, and the caller waits on a promise that the effect (on any exit) or a timer completes, which holds
    * in any region. What is still running at the limit is told to stop, and left: a statement the transactor will not interrupt ends
    * when the statement does. */
  private def within[A](limit: Duration)(effect: UIO[A]): UIO[Bounded[A]] =
    for
      done <- Promise.make[Nothing, Bounded[A]]
      worker <- ZIO.interruptible(effect).foldCauseZIO(
        cause =>
          // A defect is named (classes and SQLSTATEs, never what the database said); being told to stop is not one.
          ZIO.unless(cause.isInterruptedOnly)(ZIO.logWarning(s"a step of the audit stop failed (${describe(cause)})")) *>
            done.succeed(Bounded.Failed),
        result => done.succeed(Bounded.Finished(result)),
      ).forkDaemon
      timer <- ZIO.interruptible(ZIO.sleep(limit)).flatMap(_ => done.succeed(Bounded.TimedOut)).forkDaemon
      result <- done.await
      _ <- worker.interruptFork *> timer.interruptFork
    yield result

  /** How long the stop waits for the writer to give up the statement it is in; a statement the transactor will not interrupt is
    * abandoned after this. It is not taken from [[ShutdownBudget]]; [[ShutdownBudget.Margin]] covers it. */
  val WriterStopWait: Duration = 1.second

  /** Passes in which other rows were stored and the same row failed the same unexplained way before it is refused. */
  private val SuspectLimit = 5

  /** What an error of a statement says about its rows. */
  private[audit] enum Verdict:
    /** The database refused what the rows contain: class 22 or 23, or 54000 (a value too large for an index). */
    case Data

    /** The database, not the rows: no SQLSTATE (a timeout, a connection that failed) or a class that is about the server. */
    case Infrastructure

    /** A SQLSTATE that says neither. */
    case Other

  private[audit] def verdictOf(error: Throwable): Verdict =
    val states = sqlStates(error)
    if states.exists(state => state.startsWith("22") || state.startsWith("23") || state == "54000") then Verdict.Data
    else if states.isEmpty || states.exists(state => infrastructureClasses.exists(state.startsWith)) then Verdict.Infrastructure
    else Verdict.Other

  /** The exception classes and SQLSTATEs of a cause, which say what failed without repeating what the database said. */
  private def describe(cause: Cause[Throwable]): String =
    val errors = cause.failures ++ cause.defects
    val classes = errors.map(_.getClass.getName).distinct.sorted.mkString(", ")
    val states = errors.flatMap(sqlStates).distinct.sorted
    if states.isEmpty then classes else s"$classes; SQLSTATE ${states.mkString(", ")}"

  val DrainTimeout: Duration = 5.seconds

  /** The events the log dropped or refused, written to the service's log once per window and not once per event. Each is also counted
    * (`audit_events_dropped_total`, `audit_events_rejected_total`, `audit_events_failed_total`); the line names their kinds, never their
    * rows, and the counts say how many. */
  private class EventReport(
      source: AuditSource,
      catalog: AuditCatalog,
      window: Duration,
      counts: Ref[Map[(String, String), Int]],
      states: Ref[Set[String]],
      samples: Ref[List[String]],
  ):

    /** `count` events of `kind` dropped or refused for `reason`. A kind the service did not list is reported as `other`, as in the metrics, so that
      * what a request built cannot make the line long. */
    def note(reason: String, kind: AuditKind, count: Int = 1): UIO[Unit] =
      val label = if catalog.isKnown(kind) then kind.value else AuditMetrics.UnlistedKind
      counts.update(known => known.updated((reason, label), known.getOrElse((reason, label), 0) + count))

    def noteAll(reason: String, events: Iterable[AuditEvent]): UIO[Unit] =
      ZIO.foreachDiscard(events.groupBy(_.kind).toList)((kind, group) => note(reason, kind, group.size)) *>
        // A few events by id and time, which say which requests they were without saying anything of what they carried.
        samples.update(known => (known ++ events.take(MaxSamples).map(sample)).take(MaxSamples))

    private def sample(event: AuditEvent): String =
      val kind = if catalog.isKnown(event.kind) then event.kind.value else AuditMetrics.UnlistedKind
      s"$kind ${event.id} at ${event.at}"

    /** The SQLSTATEs the database refused events with, which say why without saying what was in them. */
    def noteStates(found: Iterable[String]): UIO[Unit] = states.update(_ ++ found)

    def flush: UIO[Unit] =
      (counts.getAndSet(Map.empty) <*> states.getAndSet(Set.empty) <*> samples.getAndSet(Nil)).flatMap: (reported, sqlstates, examples) =>
        ZIO.when(reported.nonEmpty):
          val reasons = reported.groupBy(_._1._1).toList.sortBy(_._1).map: (reason, entries) =>
            val kinds = entries.toList.map((key, n) => key._2 -> n).sortBy((kind, n) => (-n, kind))
            val shown = kinds.take(MaxKindsReported).map((kind, n) => s"$kind ($n)").mkString(", ")
            val more = if kinds.size > MaxKindsReported then s" and ${kinds.size - MaxKindsReported} more kinds" else ""
            val why = if reason == EventReport.Refused && sqlstates.nonEmpty then s"; SQLSTATE ${sqlstates.toList.sorted.mkString(", ")}" else ""
            s"${entries.values.sum} $reason: $shown$more$why"
          val named = if examples.isEmpty then "" else s"; for example ${examples.mkString(", ")}"
          ZIO.logWarning(s"audit events were dropped or refused in the last ${window.render} (${source.value}): ${reasons.mkString("; ")}$named")
        .unit

    /** A report every window, and a last one when the service stops, after the writer's last drain. */
    val run: URIO[Scope, Unit] =
      ZIO.addFinalizer(flush) *> (ZIO.sleep(window) *> flush).forever.forkScoped.unit

  private object EventReport:
    val QueueFull = "dropped, the queue was full"
    val WaitedForRoom = "dropped, the queue stayed full for the block timeout"
    val Refused = "refused by the database for what they contain, not stored"
    val NotWritten = "not written before the service stopped"
    val AfterStop = "dropped, offered after the service began to stop"

    def make(source: AuditSource, catalog: AuditCatalog, window: Duration): UIO[EventReport] =
      for
        counts <- Ref.make(Map.empty[(String, String), Int])
        states <- Ref.make(Set.empty[String])
        samples <- Ref.make(List.empty[String])
      yield EventReport(source, catalog, window, counts, states, samples)

  /** The most events one line names by id and time. */
  private val MaxSamples = 5

  /** The most kinds one line names for one reason; the rest are counted as "more". */
  private val MaxKindsReported = 10

  /** The SQLSTATEs anywhere in the chain of causes and chained exceptions. */
  private[audit] def sqlStates(error: Throwable): List[String] =
    def chain(e: Throwable): List[Throwable] =
      if e == null then Nil
      else
        val next = e match
          case sql: java.sql.SQLException => Option(sql.getNextException).toList.flatMap(chain)
          case _ => Nil
        e :: chain(e.getCause) ::: next
    chain(error).collect { case sql: java.sql.SQLException if sql.getSQLState != null => sql.getSQLState }

  /** Classes of SQLSTATE that say the database, not the row, is the problem: a connection that failed (08), no resources (53),
    * an operator intervention or a shutdown (57, 58), a transaction rolled back (40), an object not in a state to be used (55), an
    * internal error (XX). */
  private val infrastructureClasses = List("08", "53", "55", "57", "58", "40", "XX")

  private class Maintenance(repository: AuditEventRepository, settings: Settings, sizing: Sizing, source: AuditSource, table: String):

    private val once: IO[Unit, Unit] =
      Clock.instant.flatMap: now =>
        val today = LocalDate.ofInstant(now, ZoneOffset.UTC)
        val limit = now.minusSeconds(settings.retention.toSeconds)
        val keepFrom = LocalDate.ofInstant(limit, ZoneOffset.UTC)
        // The gauge is read after every run, a failed one included: it is what says how long the writer can still go on.
        ownsTable.flatMap:
          case false => daysAhead(today)
          case true =>
            repository.maintainPartitions(from = today, days = sizing.partitionsAhead + 1, keepFrom = keepFrom).foldCauseZIO(
              cause => ZIO.logWarningCause("could not maintain the audit event partitions", cause) *> daysAhead(today) *> ZIO.fail(()),
              report =>
                AuditMetrics.inDefault(source, report.daysLeftInDefault.size) *>
                  ZIO.when(report.daysLeftInDefault.nonEmpty)(
                    ZIO.logWarning(
                      s"audit events of ${report.daysLeftInDefault.mkString(", ")} sit in ${table}_default, since the days had no partition when " +
                        "they were written; they are never moved, and the days get no partition until the rows are past the retention",
                    ),
                  ) *> daysAhead(today),
            ) *> prune(limit)

    /** The default partition is never dropped, so its rows past the retention are deleted here. A prune that fails is the next
      * run's; it does not fail the run, whose partitions are made. */
    private def prune(limit: Instant): UIO[Unit] =
      repository.pruneDefault(limit).foldCauseZIO(
        cause => ZIO.logWarningCause("could not delete the audit events past their retention from the default partition", cause),
        _ => ZIO.unit,
      )

    /** Whether the service may alter the table: without it every create and drop fails, so none is tried and the operator is told
      * once per run what to run. A check that itself fails (the database is down) says nothing, and the run goes on and reports
      * its own failure. */
    private val ownsTable: UIO[Boolean] =
      repository.ownership.foldZIO(
        cause => ZIO.logDebugCause("could not read the owner of the audit event table", Cause.fail(cause)).as(true),
        ownership =>
          if ownership.mayAlter then AuditMetrics.partitionOwnerMismatch(source, false).as(true)
          else
            AuditMetrics.partitionOwnerMismatch(source, true) *>
              ZIO.logError(
                s"the audit event partitions are not maintained: the table $table is owned by ${ownership.owner} and the service " +
                  s"connects as ${ownership.role}, which is neither that role nor a member of it. Run as ${ownership.owner} or a superuser: " +
                  s"ALTER TABLE $table OWNER TO ${quoted(ownership.role)}, and the same for ${table}_default. Until then no partition " +
                  s"is created or dropped, and the events of a day without a partition are written to ${table}_default. Checked again at " +
                  s"the next run, in ${sizing.maintenanceInterval.render}, or at a restart",
              ).as(false),
      )

    private def daysAhead(today: LocalDate): UIO[Unit] =
      repository.partitionDaysAhead(today).flatMap(AuditMetrics.partitionsAhead(source, _)).catchAllCause(cause =>
        ZIO.logDebugCause("could not count the audit partitions ahead", cause),
      )

    private val plainIdentifier = "[a-z_][a-z0-9_]*".r

    /** A role name as an identifier in a statement the operator copies: bare when it is plain, double-quoted otherwise. */
    private def quoted(name: String): String =
      if plainIdentifier.matches(name) then name else "\"" + name.replace("\"", "\"\"") + "\""

    /** Once before the writer starts, so its first batch finds a partition, then every interval. A run that failed (a lock that
      * could not be had in time, a database that was down) is tried again after a minute, since the writer's rows go to the
      * default partition once the days ahead are used up. */
    val run: URIO[Scope, Unit] =
      val untilDone = once.retry(Schedule.spaced(RetryInterval)).ignore
      once.either.flatMap: first =>
        (ZIO.when(first.isLeft)(ZIO.sleep(RetryInterval) *> untilDone) *> (ZIO.sleep(sizing.maintenanceInterval) *> untilDone).forever)
          .forkScoped.unit

  val RetryInterval: Duration = 1.minute

object AuditMetrics:
  private val eventsTotal = Metric.counter("audit_events_total")
  private val droppedTotal = Metric.counter("audit_events_dropped_total")
  private val blockedTotal = Metric.counter("audit_events_blocked_total")
  private val unavailableTotal = Metric.counter("audit_events_unavailable_total")
  private val failedTotal = Metric.counter("audit_events_failed_total")
  private val rejectedTotal = Metric.counter("audit_events_rejected_total")
  private val sanitizedTotal = Metric.counter("audit_events_sanitized_total")
  private val queueSizeGauge = Metric.gauge("audit_queue_size")
  private val partitionsAheadGauge = Metric.gauge("audit_partitions_ahead")
  private val inDefaultGauge = Metric.gauge("audit_events_in_default")
  private val ownerMismatchGauge = Metric.gauge("audit_partition_owner_mismatch")

  private def sourceLabel(source: AuditSource) = Set(MetricLabel("source", source.value))

  /** The counters of dropped, refused and failed events, at 0 from the start: a counter that does not exist until its first increment
    * is a series that appears with a value, and a rate over it does not see that first step. */
  def register(source: AuditSource): UIO[Unit] =
    ZIO.foreachDiscard(List(droppedTotal, blockedTotal, unavailableTotal, failedTotal, rejectedTotal))(_.tagged(sourceLabel(source)).incrementBy(0L))

  /** A field of an event [[AuditSanitizer]] changed, by a closed set of field names. */
  def sanitized(source: AuditSource, field: String): UIO[Unit] =
    sanitizedTotal.tagged(sourceLabel(source) + MetricLabel("field", field)).increment

  /** An event taken by the queue, by kind and outcome: both closed sets. */
  def recorded(source: AuditSource, event: AuditEvent, catalog: AuditCatalog): UIO[Unit] =
    // The kind is a label only if the service listed it: a kind built from a request would make the label unbounded.
    val kind = if catalog.isKnown(event.kind) then event.kind.value else UnlistedKind
    eventsTotal.tagged(sourceLabel(source) + MetricLabel("kind", kind) + MetricLabel("outcome", event.outcome.toString)).increment

  /** The `kind` label of an event whose kind its service did not list. */
  val UnlistedKind = "other"

  /** An event dropped at the queue: it was full under `drop`, stayed full for `blockTimeout` under a best-effort record, or was offered
    * after the service began to stop. */
  def dropped(source: AuditSource): UIO[Unit] = droppedTotal.tagged(sourceLabel(source)).increment

  /** A request that found the queue full and waited for room. Alert on it: the log is slower than the service. */
  def blocked(source: AuditSource): UIO[Unit] = blockedTotal.tagged(sourceLabel(source)).increment

  /** A request that was refused because the queue stayed full for `blockTimeout`. */
  def unavailable(source: AuditSource): UIO[Unit] = unavailableTotal.tagged(sourceLabel(source)).increment

  /** Events the writer had taken from the queue and could not write before the service stopped. */
  def failed(source: AuditSource, count: Int): UIO[Unit] = failedTotal.tagged(sourceLabel(source)).incrementBy(count.toLong)

  /** Events the database refused one by one for what they contain, after the batch they were in was refused; they are not retried. */
  def rejected(source: AuditSource, count: Int): UIO[Unit] = rejectedTotal.tagged(sourceLabel(source)).incrementBy(count.toLong)

  def queueSize(source: AuditSource, queue: Queue[?]): UIO[Unit] =
    // A queue that a taker is waiting on reports a negative size: an empty queue is 0.
    queue.size.flatMap(size => queueSizeGauge.tagged(sourceLabel(source)).set(math.max(size, 0).toDouble))

  /** Days after today that have a partition, as of the last maintenance run. Alert on it falling. */
  def partitionsAhead(source: AuditSource, days: Int): UIO[Unit] = partitionsAheadGauge.tagged(sourceLabel(source)).set(days.toDouble)

  /** Days whose rows sit in the default partition, as of the last run: a day ran without a partition. */
  def inDefault(source: AuditSource, days: Int): UIO[Unit] = inDefaultGauge.tagged(sourceLabel(source)).set(days.toDouble)

  /** 1 while the service's role may not alter the table: no partition can be created or dropped. The log line says what to run. */
  def partitionOwnerMismatch(source: AuditSource, mismatch: Boolean): UIO[Unit] =
    ownerMismatchGauge.tagged(sourceLabel(source)).set(if mismatch then 1.0 else 0.0)
