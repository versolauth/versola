package versola.central.users

import versola.central.CentralConfig
import versola.central.CentralConfig.UserOutboxConfig
import zio.metrics.Metric
import zio.{Cause, Clock, Duration, Fiber, Ref, Schedule, Scope, Semaphore, Task, UIO, URIO, ZIO, ZLayer}

/** Background service that polls `user_outbox`, dispatches events via [[AuthClient]],
  * deletes successful rows, and reschedules failures with exponential back-off.
  *
  * Safe to run on multiple instances: rows are atomically leased by [[UserRepository.claimDueEvents]]
  * via `SELECT ... FOR UPDATE SKIP LOCKED`, so each event is dispatched by exactly one instance.
  * If an instance crashes mid-dispatch the lease expires and another instance picks the row up.
  */
trait UserOutboxProcessor:
  def start(): URIO[Scope, Unit]
  def stop(): UIO[Unit]
  def flush(): Task[Unit]

object UserOutboxProcessor:
  /** `central_user_outbox_dead`: how many events were given up and are kept. Not zero is an event of a user `auth` never got. */
  private val deadEvents = Metric.gauge("central_user_outbox_dead")

  /** The most dead events one delete removes, so that no statement is long. */
  private[users] val PruneBatch = 1000

  /** The error of a failed delivery as it is stored with a dead event and written in the log: what failed, never what it said. The status of an
    * answer of `auth` (`Auth call failed: 500`), else the kind of the failure: a message may carry a body, a decoded value or an address, and any of
    * them may name a user. */
  private[users] def errorOf(cause: Cause[Throwable]): String =
    val failure = cause.squash
    AuthStatus.findFirstMatchIn(Option(failure.getMessage).getOrElse("")).fold(failure.getClass.getSimpleName)(found =>
      s"Auth call failed: ${found.group(1)}",
    )

  private val AuthStatus = """^Auth call failed: (\d{3})""".r

  val live: ZLayer[CentralConfig & UserRepository & AuthClient & Scope, Nothing, UserOutboxProcessor] =
    ZLayer:
      ZIO.acquireRelease(
        acquire =
          for
            config <- ZIO.service[CentralConfig]
            repo <- ZIO.service[UserRepository]
            client <- ZIO.service[AuthClient]
            fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
            processSemaphore <- Semaphore.make(1)
            processor: UserOutboxProcessor = Live(config.userOutbox, repo, client, fiberRef, processSemaphore)
          yield processor,
      )(_.stop())
        // Outside `acquire` on purpose: acquire runs uninterruptibly, and the fiber forked by
        // `start()` would inherit that, so `stop()`'s `interrupt` would wait for it forever
        // (every shutdown then ran into the 15 s `gracefulShutdownTimeout`).
        .tap(_.start())

  private[users] class Live(
      config: UserOutboxConfig,
      repo: UserRepository,
      client: AuthClient,
      fiberRef: Ref[Option[Fiber.Runtime[Nothing, Unit]]],
      processSemaphore: Semaphore,
  ) extends UserOutboxProcessor:

    private val flushRetrySchedule = Schedule.exponential(Duration.fromMillis(100)) && Schedule.recurs(3)

    override def start(): URIO[Scope, Unit] =
      // one fiber for both loops: stopping it stops both
      ZIO.collectAllParDiscard(
        List(
          ZIO.logInfo("Starting OutboxProcessor...")
            .delay(Duration.fromSeconds(20)) *>
            runOnce
              .repeat(Schedule.spaced(config.pollInterval))
              .unit,
          pruneDead.repeat(Schedule.spaced(config.deadCleanupEvery)).unit,
        ),
      )
        .forkScoped
        .flatMap(f => fiberRef.set(Some(f)))

    /** Deletes the dead events past the retention, in batches until one is not full, and reports how many are left. A failure is logged and the next
      * pass tries again. */
    private[users] def pruneDead: UIO[Unit] =
      def batches: Task[Unit] =
        Clock.instant.flatMap(now => repo.pruneDeadEvents(now.minus(config.deadRetention), PruneBatch)).flatMap: deleted =>
          if deleted >= PruneBatch then batches else ZIO.unit
      (batches *> repo.countDeadEvents.flatMap(count => deadEvents.set(count.toDouble))).catchAllCause: cause =>
        ZIO.logWarningCause("the dead events of the user outbox could not be pruned", cause)

    override def stop(): UIO[Unit] =
      for
        _ <- ZIO.logInfo("Stopping OutboxProcessor...")
        fiber <- fiberRef.get
        _ <- ZIO.foreachDiscard(fiber)(_.interrupt)
        _ <- ZIO.logInfo("OutboxProcessor stopped")
      yield ()

    override def flush(): Task[Unit] =
      processSemaphore.withPermit:
        def drain: Task[Unit] =
          processFlushOnce.flatMap:
            case (true, failed) if failed.nonEmpty =>
              ZIO.fail(new RuntimeException(s"Outbox flush failed for event(s): ${failed.mkString(", ")}"))
            case (true, _) => drain
            case (false, _) => ZIO.unit
        drain

    private def runOnce: UIO[Boolean] = processSemaphore.withPermit(processOnce)

    private[users] def processOnce: UIO[Boolean] =
      repo.claimDueEvents(config.batchSize, config.lease)
        .flatMap(events => ZIO.foreachDiscard(events)(handle(_, dispatch)).as(events.nonEmpty))
        .catchAllCause(c => ZIO.logErrorCause("user_outbox poll failed", c).as(false))

    private def processFlushOnce: Task[(Boolean, Vector[java.util.UUID])] =
      repo.claimDueEvents(config.batchSize, config.lease).flatMap: events =>
        ZIO.foreach(events)(record => handle(record, dispatchWithRetry)).map: results =>
          (events.nonEmpty, events.zip(results).collect { case (record, false) => record.id })

    private def handle(
        record: OutboxRecord,
        send: OutboxEvent => Task[Unit],
    ): Task[Boolean] =
      send(record.event)
        .foldCauseZIO(
          cause =>
            // The user is being moved to another cell: a wait, not a failure. It does not count as an attempt, so a long move
            // cannot dead-letter the event; the delay keeps it from being polled in a loop.
            if cause.failureOption.contains(AuthClient.UserLeavingCell) then
              repo.deferEvent(record.id, config.pollInterval).catchAllCause(c => ZIO.logErrorCause("defer failed", c)).as(false)
            else
              val nextAttempt = record.attempts + 1
              val recover =
                if nextAttempt >= config.maxAttempts then
                  val errorMsg = errorOf(cause)
                  // the event type, its id and the user's id: the identifiers an event carries (email, phone, login) are personal data and are not logged
                  ZIO.logError(
                    s"Outbox ${record.id} (${record.event.eventType}, user ${record.userId}) exceeded max attempts (${config.maxAttempts}): $errorMsg. Moving to dead letter.",
                  ) *>
                    repo.moveToDeadLetter(record.id, errorMsg).catchAllCause(c => ZIO.logErrorCause("moveToDeadLetter failed", c))
                else
                  val delay = backoff(nextAttempt)
                  ZIO.logWarning(
                    s"Outbox ${record.id} (${record.event.eventType}, user ${record.userId}) dispatch failed (attempt $nextAttempt): ${errorOf(cause)}",
                  ) *>
                    repo.rescheduleEvent(record.id, delay).catchAllCause(c => ZIO.logErrorCause("reschedule failed", c))
              recover.as(false)
          ,
          _ =>
            repo.deleteEvent(record.id).foldCauseZIO(
              c => ZIO.logErrorCause("delete failed", c).as(false),
              _ => ZIO.succeed(true),
            ),
        )

    private def dispatch(event: OutboxEvent): ZIO[Any, Throwable, Unit] =
      event match
        case e: OutboxEvent.UpsertUser => ifUserExists(e.userId)(client.upsertUser(e.userId, e.version, e.email, e.phone, e.login))
        case e: OutboxEvent.PatchUser => ifUserExists(e.userId)(client.patchUser(e.userId, e.version, e.email, e.phone, e.login))
        case e: OutboxEvent.UpdateUserRoles => ifUserExists(e.userId)(client.updateUserRoles(e.userId, e.tenantId, e.add, e.remove))
        case e: OutboxEvent.DeleteUser => client.deleteUserOf(e.cell, e.userId)

    /** A change for a user the directory no longer has was queued before the user was deleted. Which `auth` held the user is not
      * known any more, and sending it to the configured one would create the user there, so it is dropped. */
    private def ifUserExists(userId: UserId)(deliver: Task[Unit]): Task[Unit] =
      repo.find(userId).flatMap:
        case Some(_) => deliver
        case None => ZIO.logWarning(s"Outbox event for user $userId dropped: the user is no longer in the directory")

    private def dispatchWithRetry(event: OutboxEvent): Task[Unit] =
      dispatch(event).retry(flushRetrySchedule.whileInput((error: Throwable) => error != AuthClient.UserLeavingCell))

    private def backoff(attempts: Int): Duration =
      val seconds = math.min(math.pow(2.0, attempts).toLong, config.maxBackoff.toSeconds)
      Duration.fromSeconds(seconds)
