package versola.central.users

import versola.central.audit.{AuditSources, CentralAudit}
import versola.util.audit.{ActorType, AuditDetails, AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.DatabaseUnavailable
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}
import zio.{Cause, Clock, Duration, Fiber, IO, Ref, Schedule, Scope, Task, UIO, URIO, ZIO, ZLayer, durationInt}

import java.net.ConnectException
import java.time.Instant
import java.time.temporal.ChronoUnit
import scala.annotation.tailrec

/** Background service that carries each move of a user between cells through its phases (versolauth/versola#1051, the driver of
  * #547 addendum 3.3). A move an instance has claimed is driven through its consecutive phases in the same pass, until a step fails, it has to
  * wait (`not_before`) or it is finished; how many run at once is configuration (`user-moves`, [[UserMoveSettings]]). The move has an id (`moveId`) that both cells are given, so that the arrival at the
  * target belongs to this departure and to no other:
  *
  *  1. `leaving`: the source cell is told the user is leaving ([[AuthClient.depart]]). The answer means no write of the user's rows is
  *     in flight and none will be accepted (the cell holds the user's lock exclusively while it marks the departure), so nothing is
  *     waited for: the rows are read at once.
  *  1. `exported` and `arrived`: the user's rows are read from the source as an envelope central cannot open, with its digest, and
  *     handed to the target. The envelope is held in memory and only for as long as these two take, so a crash between them reads
  *     it again. The digest delivered is stored.
  *  1. before the flip, the source is asked again (with the `liveAt` the first export fixed) and its digest compared with the stored one.
  *     With the source's fence a difference cannot happen: it is an alarm (an error in the log and
  *     `central_user_move_redelivered_total`), and it is still delivered again (the target replaces what it holds of this move) and checked
  *     again, [[UserMoveSettings.maxRedeliveries]] times at most; then the move is abandoned as `source_changed`.
  *  1. the flip: the directory names the target, and the move is `flipped`, in one transaction ([[UserMoveRepository.flip]]).
  *     From here the move is never rolled back.
  *  1. `done`: the target is told to keep the arrival ([[AuthClient.keepArrival]]), then the source cell drops what it held
  *     ([[AuthClient.completeDeparture]], with the digest of what the target was given, so that it can say when it dropped more).
  *
  * Every step is idempotent and a phase is stored only after the step succeeded, so a crash between the two resumes by repeating
  * the step. A failure before the flip is retried `maxAttempts` times with a backoff and then abandoned; a source that keeps
  * changing is abandoned at once. Abandoning is two writes, both guarded by the phase the instance saw: the move goes to `abandoning`
  * (of two instances, one flipping and one abandoning, exactly one update succeeds), and only the instance whose update succeeded
  * undoes the move (the source serves the user again, then the target discards the arrival), after which the move is `failed`. A move
  * found `abandoning` by a later claim finishes the clean-up. A failure after the flip is retried without limit and never rolled
  * back: the target holds the user and the directory names it. The one failure after the flip that repeating cannot change, the
  * target having no arrival of the move to keep (`409 no_arrival`), is tried [[UserMoveSettings.maxAttempts]] times with the backoff
  * and then parked: the move stays `flipped` with error `keep_failed` and is tried again every [[UserMoveSettings.parkedFor]], so
  * that it shows in `GET /users/moves`, in `central_user_moves{phase="flipped"}` and in the cell's unfinished moves until an
  * operator has looked at it; it is never `failed` (which means abandoned before the flip) and never `done`.
  *
  * No database transaction is open across a call to a cell. Safe to run on several instances: moves are leased by
  * [[UserMoveRepository.claimDue]] (`FOR UPDATE SKIP LOCKED`), a step repeated by two instances is idempotent and a phase change is
  * guarded by the phase the instance saw.
  */
trait UserMoveProcessor:
  def start(): URIO[Scope, Unit]
  def stop(): UIO[Unit]

  /** What an operator asks for a move that is parked at `flipped` (`POST /users/moves/resolve`, `redeliver`): the target has no arrival to keep, and
    * the source still holds the user as `leaving`, so the rows are read from the source again (at the instant the first export fixed), handed to the
    * target as the arrival of this move, and the move is finished as the processor finishes any flipped move: keep, complete. The same calls as the
    * steps of a move are made, and a delivery that goes through is stored (the digest, no park). The caller has checked that the move is parked.
    * Fails with [[MoveRefusal.RedeliveryFailed]] (what went wrong, as the closed code a failed step is recorded under),
    * [[MoveRefusal.ArrivalDiscarded]] when the target discarded this move for good (it refuses the arrival of its id again, so delivering cannot help)
    * and [[MoveRefusal.MoveChanged]] when the move is not the stored one any more. */
  def redeliver(move: UserMove): IO[MoveRefusal | Throwable, Unit]

object UserMoveProcessor:
  val live
      : ZLayer[
        UserMoveSettings & UserMoveRepository & AuthClient & CellFingerprints & AuditEvents & MoveSignals & Scope,
        Nothing,
        UserMoveProcessor,
      ] =
    ZLayer:
      ZIO.acquireRelease(
        acquire =
          for
            settings <- ZIO.service[UserMoveSettings]
            moves <- ZIO.service[UserMoveRepository]
            client <- ZIO.service[AuthClient]
            fingerprints <- ZIO.service[CellFingerprints]
            audit <- ZIO.service[AuditEvents]
            signals <- ZIO.service[MoveSignals]
            fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
            transfers <- TransferBudget.make(settings)
            processor: UserMoveProcessor = Live(
              settings = settings,
              repo = moves,
              client = client,
              fingerprints = fingerprints,
              audit = audit,
              signals = signals,
              fiberRef = fiberRef,
              transfers = transfers,
            )
          yield processor,
      )(_.stop())
        // Outside `acquire` on purpose, as for `UserOutboxProcessor`: acquire is uninterruptible and so would be the fiber.
        .tap(_.start())

  /** The steps of a move, which say what a failure was of. */
  private[users] enum Step:
    case Depart, Export, Arrive, Verify, Flip, Keep, Complete, Cleanup

  /** The source's rows went on changing for longer than the move may chase them: not a failure of a call, and not retried. */
  private[users] case object SourceChangedError extends RuntimeException("the user's rows at the source kept changing")

  /** A move in phase `arrived` has no `liveAt`, though `arrived` is the only writer of that phase and always sets it: a row that is not one a
    * move can be in. Recorded under the code of the step ([[MoveError.ExportFailed]] for a verify), and the move goes the way of any failed step. */
  private[users] case object ArrivedWithoutInstant extends RuntimeException("the move is at `arrived` and has no recorded export instant")

  /** A call of a step was interrupted from inside it before it ended (see `at`): a failure of the step like a call that failed. */
  private[users] case object CallInterrupted extends RuntimeException("the call was interrupted before it ended")

  /** Another instance took the move over (it abandoned it, or finished the step) or the target says it discarded the arrival: this
    * instance stops, and neither retries nor records anything, because what it would write is guarded by a phase that is gone. */
  private[users] case object MoveTakenOver extends RuntimeException("the move is not at the phase this instance saw")

  /** After the flip, the target cannot keep an arrival it has no record of (`409 no_arrival`, or `409 arrival_discarded`): repeating
    * the call does not change that, so after [[UserMoveSettings.maxAttempts]] the move is parked ([[UserMoveSettings.parkedFor]]). */
  private[users] def keepNeverSucceeds(failed: StepFailed): Boolean =
    failed.step == Step.Keep && (failed.error match
      case AuthClient.CellRefused(409, Some("no_arrival" | "arrival_discarded")) => true
      case _ => false)

  /** A step that failed, and why. `at` is the move as the stored row has it while the step runs: the phase a failure is counted against,
    * which is not the one the pass began at when an earlier step of the same pass advanced the move. */
  private[users] final case class StepFailed(step: Step, error: Throwable, at: UserMove)

  /** The closed code a failed step is recorded under. */
  private[users] def errorCode(failed: StepFailed): String =
    (failed.step, failed.error) match
      case (_, _: AuthClient.CellNotRegistered) => MoveError.CellUnavailable
      case (_, SourceChangedError) => MoveError.SourceChanged
      // a call that was not answered in time says nothing of the cell's answer
      case (_, _: AuthClient.CellTimedOut) => MoveError.CellTimeout
      // the cell's own word that it has no database, and a connection that was not made: the cell is out of reach, whatever the step
      case (_, AuthClient.CellRefused(503, Some(DatabaseUnavailable.Code))) => MoveError.CellUnreachable
      case (_, error) if notConnected(error, ConnectDepth) => MoveError.CellUnreachable
      // the target's word that it gave the write of the arrival up at its own limit
      case (Step.Arrive, AuthClient.CellRefused(503, Some(ArrivalTimeout))) => MoveError.ArriveSlow
      // only the cell's own word that it has no such user: a 404 of a proxy or of a route the cell does not have says nothing of the user
      case (Step.Depart, AuthClient.CellRefused(404, Some("user_not_found"))) => MoveError.SourceLacksUser
      case (Step.Depart, AuthClient.CellRefused(409, Some("departure_exists"))) => MoveError.DepartureExists
      case (Step.Depart, AuthClient.CellRefused(503, Some("depart_busy"))) => MoveError.DepartBusy
      case (Step.Arrive, AuthClient.CellRefused(503, Some("envelope_busy"))) => MoveError.EnvelopeBusy
      case (Step.Arrive, AuthClient.CellRefused(409, _)) => MoveError.TargetHasUser
      case (Step.Arrive, AuthClient.CellRefused(400 | 413, Some("invalid_document"))) => MoveError.InvalidDocument
      // only the cell's own word that the user's data is too large: a 413 of a proxy in between says nothing of the user, only of the request
      case (Step.Arrive, AuthClient.CellRefused(413, Some("too_large"))) => MoveError.ArriveTooLarge
      case (Step.Arrive, AuthClient.CellRefused(413, _)) => MoveError.ArriveBlocked
      case (Step.Arrive, AuthClient.CellRefused(400, _)) => MoveError.ArriveRejected
      case (Step.Depart, _) => MoveError.DepartFailed
      // only the cell's own word that the user's data is too large: a 413 of a proxy says nothing of the user
      case (Step.Export | Step.Verify, AuthClient.CellRefused(413, Some("too_large"))) => MoveError.ExportTooLarge
      case (Step.Export | Step.Verify, AuthClient.CellRefused(503, Some("envelope_busy"))) => MoveError.EnvelopeBusy
      case (Step.Export | Step.Verify, _) => MoveError.ExportFailed
      case (Step.Arrive, _) => MoveError.ArriveFailed
      case (Step.Flip, _) => MoveError.FlipFailed
      case (Step.Keep, _) => MoveError.KeepFailed
      // what is left after the flip, and what is undone by an abandoned move, which keeps the code it was abandoned for
      case (Step.Complete | Step.Cleanup, _) => MoveError.CompleteFailed

  /** A failure the cell's own answer says repeating cannot change ([[MoveError.permanent]]): a move before its flip is abandoned at the first one, not
    * after [[UserMoveSettings.maxAttempts]] tries with a backoff. */
  private[users] def isPermanent(failed: StepFailed): Boolean = MoveError.permanent.contains(errorCode(failed))

  /** An arrival the target could not take whoever the user is: it did not answer in time, or it answered `503 database_unavailable`, its own
    * word that its database cannot be reached: for one when its pool gave no connection, as a target whose earlier arrivals still wait on its
    * database does while central has given those up as not answered. Either says the cell, not the user's rows, is why the arrival failed. A
    * `503` with another code is the cell's word of something else (`envelope_busy`), and one with no code is not the cell's word at all (a
    * proxy in front of it): neither is this.
    *
    * So does a connection that could not be made, refused or not answered in time: on Kubernetes a cell that cannot reach its database fails its
    * readiness and leaves the endpoints of its Service, and a call to it then does not connect. A cell that is being restarted looks the same for
    * a few seconds, and a move it catches twice is abandoned too: the person is served where they were and the move is begun again later, which
    * costs less than keeping them waiting through every attempt.
    *
    * And so does `503 arrival_timeout`, the target's word that it gave the write of this arrival up at its own limit: the write is slow there now,
    * or this user's data is more than the cell writes in that time. Central cannot tell the two apart, and waiting through every attempt helps
    * neither. Unlike the others it is counted among the failures in a row of the user ([[MoveError.uncounted]]), so a user whose arrival can never be
    * written in time stops being chosen ([[UserMove.BlockedAfter]]). */
  private[users] def unservedArrival(failed: StepFailed): Boolean =
    failed.step == Step.Arrive && (failed.error match
      case _: AuthClient.CellTimedOut => true
      case AuthClient.CellRefused(503, Some(DatabaseUnavailable.Code | ArrivalTimeout)) => true
      case other => notConnected(other, ConnectDepth))

  /** The code a cell answers an arrival with when it gave the write of it up (`MoveError.ArrivalTimeout` in auth). */
  private val ArrivalTimeout = "arrival_timeout"

  /** How far down the causes of a failure a connection that was not made is looked for: a client wraps what Netty raised once or twice. */
  private val ConnectDepth = 8

  /** Whether a failure is a connection that was not made. Netty's `ConnectTimeoutException` and its refused connection are both a
    * `ConnectException`. */
  @tailrec
  private def notConnected(error: Throwable, left: Int): Boolean =
    if error == null || left == 0 then false
    else if error.isInstanceOf[ConnectException] then true
    else notConnected(error.getCause, left - 1)

  /** A failure that is the cell saying it is busy, not that the step failed: `depart_busy` and `envelope_busy`. It is waited out and does not count as an
    * attempt (the way [[AuthClient.UserLeavingCell]] does not in the outbox), so that a cell that is busy for a while does not make a move fail. */
  private[users] def isBusy(failed: StepFailed): Boolean =
    val code = errorCode(failed)
    code == MoveError.DepartBusy || code == MoveError.EnvelopeBusy

  /** How long a busy cell is left alone before the step is asked again. */
  private[users] val BusyDelay: Duration = 2.seconds

  /** The most steps one pass takes of one move: a move has six phases, and a clean-up. */
  private[users] val MaxStepsPerPass = 12

  /** A claim the directory holds for a user the source says it has not is released only when it is older than this: a registration
    * claims the address in central and creates the user in its cell a moment later, and must never be touched meanwhile. */
  private[users] val ClaimSafetyAge: Duration = 1.hour

  private val moves = Metric.gauge("central_user_moves")

  /** Claims released because the cell the directory named had no user behind them. */
  private val claimsReleased = Metric.counter("central_user_claims_released_total")

  /** Moves that ended, by outcome and by the cell the user was leaving: a closed set, the registered cells. The alert on a drain that does not empty
    * reads it by cell. */
  private val finished = Metric.counter("central_user_moves_finished_total")

  /** Users released from the directory because the cell it placed them in was deleted as lost. */
  private val orphansReleased = Metric.counter("central_user_orphans_released_total")

  /** The source's rows were not what the target was given although the source holds the user's lock: a broken invariant, to be alerted on. */
  private val redelivered = Metric.counter("central_user_move_redelivered_total")

  /** What is kept of an export once the target has it. */
  private final case class Delivered(digest: String, liveAt: Instant)

  private[users] class Live(
      settings: UserMoveSettings,
      repo: UserMoveRepository,
      client: AuthClient,
      fingerprints: CellFingerprints,
      audit: AuditEvents,
      signals: MoveSignals,
      fiberRef: Ref[Option[Fiber.Runtime[Nothing, Unit]]],
      transfers: TransferBudget,
  ) extends UserMoveProcessor:

    override def start(): URIO[Scope, Unit] =
      // one fiber for the loops: stopping it stops them, and the moves being driven with it (they run in the scope the dispatching loop opens)
      ZIO.collectAllParDiscard(
        List(
          dispatching,
          report.repeat(Schedule.spaced(settings.pollInterval)),
          pruneFormerCells.repeat(Schedule.spaced(settings.formerCellsEvery)),
          // only for the deleted cells an operator ordered it for: with none, the statement reads an empty list of cells
          releaseOrphans.repeat(Schedule.spaced(settings.pollInterval)),
        ),
      ).forkScoped.flatMap(fiber => fiberRef.set(Some(fiber)))

    override def stop(): UIO[Unit] =
      fiberRef.get.flatMap(fiber => ZIO.foreachDiscard(fiber)(_.interrupt))

    override def redeliver(move: UserMove): IO[MoveRefusal | Throwable, Unit] =
      (for
        _ <- stillAt(Step.Arrive, move, MovePhase.Flipped)
        // the source holds the user as `leaving` from the departure until the completion: what it reads now is what the target is to hold
        exported <- transfers.transfer(at(Step.Export, move)(client.exportDeparture(move.fromCell, move.userId, move.liveAt))): exported =>
          at(Step.Arrive, move)(client.arrive(move.toCell, move.userId, move.fromCell, move.moveId, exported.envelope))
            .as(Delivered(digest = exported.digest, liveAt = exported.liveAt))
        now <- Clock.instant
        // the digest of what the target holds now, and the park is over: if the rest below fails, the processor finishes the move
        stored <- at(Step.Arrive, move)(repo.redeliveredFlipped(
          userId = move.userId,
          moveId = move.moveId,
          digest = exported.digest,
          liveAt = exported.liveAt,
          now = now,
        ))
        _ <- ZIO.fail(StepFailed(Step.Arrive, MoveTakenOver, move)).unless(stored)
        held <- Ref.make(move.notBefore)
        _ <- completing(move.copy(digest = Some(exported.digest), liveAt = Some(exported.liveAt)), held)
      yield ()).mapError: failed =>
        failed.error match
          case MoveTakenOver => MoveRefusal.MoveChanged
          case AuthClient.CellRefused(409, Some("arrival_discarded")) if failed.step == Step.Arrive => MoveRefusal.ArrivalDiscarded
          case _ => MoveRefusal.RedeliveryFailed(errorCode(failed))

    /** The loop that works: up to [[UserMoveSettings.batchSize]] moves are being driven at once by this instance, each on a fiber of its own, and a
      * move that ends makes room for the next at once, so that one slow move (a user with a great many sessions, a cell that answers slowly) holds back no
      * other. A claim that found as many as it asked for goes on without waiting; otherwise the loop waits for a signal ([[MoveSignals.workDue]]: the drain
      * loop started a move, or a full instance has room again) and for at most [[UserMoveSettings.pollInterval]], which is what finds the moves that
      * became due by the clock (a backoff that ran out, a lease that ended) and the moves another instance's drain loop started. */
    private def dispatching: UIO[Nothing] =
      ZIO.scoped:
        for
          running <- Ref.make(0)
          scope <- ZIO.scope
          loop = claimAndDrive(running, scope).flatMap(more => ZIO.unless(more)(signals.awaitWorkDue(settings.pollInterval)))
          never <- loop.forever
        yield never

    /** Claims what is due, as many as there is room for, and starts a fiber in `scope` for each. @return whether to claim again at once: the claim was full */
    private def claimAndDrive(running: Ref[Int], scope: Scope): UIO[Boolean] =
      (for
        free <- running.get.map(settings.batchSize - _)
        now <- Clock.instant
        due <- if free > 0 then repo.claimDue(now, free, settings.lease) else ZIO.succeed(Vector.empty[UserMove])
        _ <- running.update(_ + due.size)
        _ <- ZIO.foreachDiscard(due)(move => driven(move, running).forkIn(scope))
      yield free > 0 && due.size == free).catchAllCause(cause => ZIO.logErrorCause("user_moves poll failed", cause).as(false))

    /** One claimed move, to the end of its pass; then the drain loop is told a slot may be free, and the claim loop, if it was full, that it has room. */
    private def driven(move: UserMove, running: Ref[Int]): UIO[Unit] =
      drive(move).catchAllCause(cause => ZIO.logErrorCause(s"user move ${move.userId} could not be worked on", cause))
        .ensuring:
          running.modify(count => (count >= settings.batchSize, count - 1)).flatMap(wasFull =>
            ZIO.when(wasFull)(signals.workDue),
          ) *> signals.slotFreed

    /** Everything that is due, until nothing is: a move that has just made progress is due again at once. A pass that waits for all it claimed; the loop
      * that runs in a service is [[dispatching]], and this is what a test or a caller that needs the moves driven to the end of their pass uses. */
    private[users] def tick: UIO[Unit] =
      processOnce.repeatWhile(identity) *> report

    /** One pass over the moves that are due, which ends when each of them has been driven as far as it goes. @return whether there was any */
    private[users] def processOnce: UIO[Boolean] =
      (for
        now <- Clock.instant
        due <- repo.claimDue(now, settings.batchSize, settings.lease)
        _ <- ZIO
          .foreachParDiscard(due)(move =>
            drive(move).catchAllCause(cause => ZIO.logErrorCause(s"user move ${move.userId} could not be worked on", cause)),
          )
          .withParallelism(settings.batchSize)
      yield due.nonEmpty).catchAllCause(cause => ZIO.logErrorCause("user_moves poll failed", cause).as(false))

    /** Deletes the records of the cells users left once the departure is older than the audit retention: past it the user's audit history is
      * gone from that cell, and the record has nothing left to point at. In batches, so no statement is long; a pass takes at most
      * [[UserMoveSettings.MaxPruneBatches]] of them, and the table holds the departures of the last retention plus what one pass of that many
      * batches has not yet reached. A failure is logged and the next pass tries again. */
    private[users] def pruneFormerCells: UIO[Unit] =
      def batches(before: Instant, left: Int): Task[Unit] =
        if left == 0 then ZIO.unit
        else
          repo.pruneFormerCells(before, settings.formerCellsBatch).flatMap: deleted =>
            if deleted >= settings.formerCellsBatch then batches(before, left - 1) else ZIO.unit
      Clock.instant.flatMap(now => batches(now.minus(AuditSources.Retention), UserMoveSettings.MaxPruneBatches)).catchAllCause: cause =>
        ZIO.logWarningCause("the records of the cells users left could not be pruned", cause)

    /** Releases the users the directory still places in a deleted cell whose release an operator ordered ([[UserMoveRepository.releaseOrphans]]): in batches of
      * [[UserMoveSettings.formerCellsBatch]], at most [[UserMoveSettings.MaxPruneBatches]] of them in a pass, so that a cell of many users is worked off over several
      * passes and a pass never holds the instance. One line when a pass released any (an event no request owns), and the count of them. A failure is logged and
      * the next pass tries again. */
    private[users] def releaseOrphans: UIO[Unit] =
      def batches(left: Int, released: Int): Task[Int] =
        if left == 0 then ZIO.succeed(released)
        else
          repo.releaseOrphans(settings.formerCellsBatch).flatMap: count =>
            if count >= settings.formerCellsBatch then batches(left - 1, released + count) else ZIO.succeed(released + count)
      batches(UserMoveSettings.MaxPruneBatches, 0).flatMap: released =>
        orphansReleased.incrementBy(released.toLong) *>
          ZIO.logWarning(s"$released user(s) of a deleted cell were released from the directory").when(released > 0).unit
      .catchAllCause: cause =>
        ZIO.logWarningCause("the users of a deleted cell could not be released", cause)

    /** `central_user_moves{phase}`: how many moves are at each unfinished phase. A move that stays `flipped` is the alert. */
    private def report: UIO[Unit] =
      repo.countUnfinishedByPhase
        .flatMap(counts =>
          ZIO.foreachDiscard(MovePhase.unfinished)(phase =>
            moves.tagged(MetricLabel("phase", phase.code)).set(counts.getOrElse(phase, 0L).toDouble),
          ),
        )
        .catchAllCause(cause => ZIO.logWarningCause("user_moves gauge could not be read", cause))

    /** A move this instance claimed, through its consecutive phases in the same pass: until a step fails, the move was taken over by another instance
      * or is finished. The lease stays with this instance through the pass: a write that makes progress sets `not_before` to `now + lease` and not to
      * `now`, so that another instance polling meanwhile does not claim the move and run the same step. The pass goes on only when the stored move is
      * the one this pass just wrote (the same move id, still unfinished, `not_before` the lease this pass set); one that failed (a backoff), was taken
      * over (the lease of the other) or finished is left. When the pass stops at [[MaxStepsPerPass]] with the move still its own, the lease is ended
      * ([[UserMoveRepository.release]]) so that the move is due at once, as a pass that stopped after one step was. The guarded phase updates are the
      * repository's: an instance that finds the stored move changed under it simply ends here.
      *
      * A pass that is interrupted (the instance is stopping) ends its lease too, so that the instance that follows takes the move at once and
      * the user is not left unavailable for what is left of the lease. Only the lease this pass holds: one that another instance took is left
      * to run out. Every write of a lease is remembered in the same uninterruptible stretch ([[leasing]]), so that a pass interrupted in the
      * middle of a step (between the export and a slow arrival, say) knows the lease that step has already written. */
    private[users] def drive(move: UserMove): Task[Unit] =
      Ref.make(move.notBefore).flatMap: held =>
        driveHolding(move, held).onInterrupt:
          (for
            until <- held.get
            now <- Clock.instant
            _ <- repo.release(userId = move.userId, moveId = move.moveId, leasedUntil = until, now = now)
          yield ()).catchAllCause(cause =>
            ZIO.logWarningCause(s"the lease of user move ${move.userId} could not be ended as this instance stops", cause),
          )

    private def driveHolding(move: UserMove, held: Ref[Instant]): Task[Unit] =
      def next(current: UserMove, steps: Int): Task[Unit] =
        for
          leased <- renewing(current, held)(leasedStep(current, held))
          stored <- repo.find(current.userId)
          // what the pass holds now: the lease the step's last write set, or a renewal that came after it
          until <- held.get
          _ <- (leased, stored) match
            case (Some(_), Some(row)) if row.moveId == current.moveId && row.phase.unfinished && row.notBefore == until =>
              if steps < MaxStepsPerPass then next(row, steps + 1)
              else Clock.instant.flatMap(now => repo.release(userId = row.userId, moveId = row.moveId, leasedUntil = until, now = now)).unit
            case _ => ZIO.unit
        yield ()
      next(move, 1)

    /** `step`, with the lease of the pass renewed every [[UserMoveSettings.leaseRenewal]] for as long as it runs, so that a step longer than the lease (a
      * slow arrival) stays this instance's, and the lease can be short: it is then only how long a move waits for an instance that is gone. The renewal
      * is guarded by the lease the pass holds ([[UserMoveRepository.renew]]) and noted only if no write of the step set another meanwhile, so the two
      * never disagree on what the pass holds. It stops with the step: nothing renews a move that waits in a backoff or for the next pass.
      *
      * A renewal that fails is not retried before the next one is due and fails nothing: an instance that cannot reach the database loses the move when
      * the lease runs out, which is the point of it. */
    private def renewing[A](move: UserMove, held: Ref[Instant])(step: Task[A]): Task[A] =
      val renew =
        (for
          known <- held.get
          now <- Clock.instant
          until = leaseFrom(now)
          renewed <- repo.renew(userId = move.userId, moveId = move.moveId, leasedUntil = known, until = until)
          _ <- held.update(current => if current == known then until else current).when(renewed)
        yield ()).uninterruptible
          .catchAllCause(cause => ZIO.logDebugCause(s"the lease of user move ${move.userId} could not be renewed", cause))
      ZIO.scoped((ZIO.sleep(settings.leaseRenewal) *> renew).forever.forkScoped *> step)

    /** The lease a write of this pass sets: [[UserMoveSettings.lease]] from `now`, in the precision the table keeps, so that it reads back equal. */
    private def leaseFrom(now: Instant): Instant = now.plus(settings.lease).truncatedTo(ChronoUnit.MICROS)

    /** One move through whatever its phase asks for now. [[private[users]]] so that a test can hand an instance a move as another
      * instance saw it. */
    private[users] def step(move: UserMove): Task[Unit] = Ref.make(move.notBefore).flatMap(leasedStep(move, _)).unit

    /** A write that sets the lease `until`, and the note of it for [[drive]], which an interruption cannot come between: `wrote` says whether
      * the write took, and only then is the lease this pass's. */
    private def leasing[A](held: Ref[Instant], until: Instant)(write: Task[A])(wrote: A => Boolean): Task[A] =
      write.tap(result => held.set(until).when(wrote(result))).uninterruptible

    /** [[step]], and the lease the step's last write of progress set, which is what [[drive]] checks the stored move against; none when the step
      * wrote no progress (it failed, did not need to, or lost the move to another instance). */
    private def leasedStep(move: UserMove, held: Ref[Instant]): Task[Option[Instant]] =
      val run: IO[StepFailed, Option[Instant]] = move.phase match
        case MovePhase.Abandoning => cleaningUp(move).as(None)
        // the instance that gave up could not abandon the move, or died before it did
        case phase if beforeFlip(phase) && move.attempts >= settings.maxAttempts =>
          abandon(move, move.error.getOrElse(MoveError.DepartFailed), held).as(None)
        case MovePhase.Leaving if move.departedAt.isEmpty => departing(move, held)
        case MovePhase.Leaving | MovePhase.Exported => exportAndArrive(move, held)
        case MovePhase.Arrived => verifyAndFlip(move, held)
        case MovePhase.Flipped | MovePhase.Kept => completing(move, held).as(None)
        case MovePhase.Done | MovePhase.Failed => ZIO.none
      run.catchAll(failed => failure(failed, held).as(None))

    /** `effect` as a step of `move`: what it fails with is the failure of the step. So is an interruption that comes from inside it (the HTTP
      * client ends a call by interrupting it when its connection goes away under it): it is not a failure value, and left as it is it would pass
      * every handler of the step, be logged as a move that could not be worked on and leave the move leased with nothing recorded, to be tried
      * again only when the lease ran out. An interruption of this fiber itself (the instance is stopping) never reaches a handler, so it is not
      * mistaken for one. */
    private def at[A](step: Step, move: UserMove)(effect: Task[A]): IO[StepFailed, A] =
      effect.catchAllCause: cause =>
        cause.failureOrCause match
          case Left(error) => ZIO.fail(StepFailed(step, error, move))
          case Right(inner) if inner.isInterruptedOnly => ZIO.fail(StepFailed(step, CallInterrupted, move))
          case Right(defect) => ZIO.refailCause(defect)

    /** The move as it is stored now is still at `phase` with this id: an instance that lost the move to another (one abandoned it
      * while this one was about to deliver) stops before it delivers or keeps. What the target does with a discarded move id is
      * the other half ([[MoveTakenOver]]). */
    private def stillAt(step: Step, move: UserMove, phase: MovePhase): IO[StepFailed, Unit] =
      at(step, move)(repo.find(move.userId)).flatMap: stored =>
        ZIO.fail(StepFailed(step, MoveTakenOver, move)).unless(stored.exists(row => row.phase == phase && row.moveId == move.moveId)).unit

    private def departing(move: UserMove, held: Ref[Instant]): IO[StepFailed, Option[Instant]] =
      for
        _ <- at(Step.Depart, move)(client.depart(move.fromCell, move.userId, move.toCell, move.moveId))
        now <- Clock.instant
        until = leaseFrom(now)
        // the source's answer means nothing is in flight: the rows are read now, in this pass
        marked <- at(Step.Depart, move):
          leasing(held, until)(repo.markDeparted(userId = move.userId, moveId = move.moveId, now = now, notBefore = until))(identity)
      yield Option.when(marked)(until)

    /** The export is held only until the target has taken it, inside the budget of what this instance holds at a time ([[TransferBudget]]):
      * what is stored afterwards is its digest. */
    private def exportAndArrive(move: UserMove, held: Ref[Instant]): IO[StepFailed, Option[Instant]] =
      // from the first export on the stored row is `exported`, with no failed attempt of it
      val stored = move.copy(phase = MovePhase.Exported, attempts = if move.phase == MovePhase.Leaving then 0 else move.attempts)
      for
        delivered <- transfers.transfer(at(Step.Export, move)(client.exportDeparture(move.fromCell, move.userId, liveAt = None))): exported =>
          for
            advanced <-
              if move.phase == MovePhase.Leaving then advance(Step.Export, move, MovePhase.Leaving, MovePhase.Exported, held)
              else ZIO.succeed(true)
            _ <- ZIO.when(advanced):
              // a delivery that is repeated (the first was refused) is checked like a redelivery; the first is guarded by `advance`
              ZIO.when(move.phase == MovePhase.Exported)(stillAt(Step.Arrive, stored, MovePhase.Exported)) *>
                at(Step.Arrive, stored)(client.arrive(move.toCell, move.userId, move.fromCell, move.moveId, exported.envelope))
          yield Option.when(advanced)(Delivered(digest = exported.digest, liveAt = exported.liveAt))
        until <- ZIO.foreach(delivered): delivery =>
          for
            now <- Clock.instant
            until = leaseFrom(now)
            done <- at(Step.Arrive, stored):
              leasing(held, until)(repo.arrived(
                userId = move.userId,
                moveId = move.moveId,
                digest = delivery.digest,
                liveAt = delivery.liveAt,
                now = now,
                notBefore = until,
              ))(identity)
          yield Option.when(done)(until)
      yield until.flatten

    private def advance(step: Step, move: UserMove, from: MovePhase, to: MovePhase, held: Ref[Instant]): IO[StepFailed, Boolean] =
      Clock.instant.flatMap: now =>
        // a finished move is due at once and is nobody's: there is no lease to remember
        val until = if to == MovePhase.Done then now else leaseFrom(now)
        at(step, move):
          leasing(held, until)(
            repo.advance(userId = move.userId, moveId = move.moveId, from = from, to = to, now = now, notBefore = until),
          )(_ && to != MovePhase.Done)

    /** The source is asked for the rows once more and, if they are not the ones the target was given, the target is given these,
      * up to [[UserMoveSettings.maxRedeliveries]] times; then the directory is flipped. Nothing the source changes after this
      * answer reaches the target: that is the residual window, which the source reports at its completion (the digest). */
    private def verifyAndFlip(move: UserMove, held: Ref[Instant]): IO[StepFailed, Option[Instant]] =
      verify(move, delivered = move.digest, redeliveries = 0, held = held) *> flipping(move, held)

    private def verify(move: UserMove, delivered: Option[String], redeliveries: Int, held: Ref[Instant]): IO[StepFailed, Unit] =
      for
        // only the digest is asked for: the rows are read again by the source, and travel only if they are not the ones delivered
        current <- move.liveAt match
          case Some(liveAt) => at(Step.Verify, move)(client.departureDigest(move.fromCell, move.userId, liveAt))
          // `arrived` is written only with the instant the export fixed, so a row without it is not a state a move can be in: it is failed, not guessed
          case None => ZIO.fail(StepFailed(Step.Verify, ArrivedWithoutInstant, move))
        _ <-
          if delivered.contains(current) then ZIO.unit
          else if redeliveries >= settings.maxRedeliveries then ZIO.fail(StepFailed(Step.Verify, SourceChangedError, move))
          else
            for
              // The source holds the user's lock from the departure on, so its rows cannot have changed since the export: an alarm.
              _ <- ZIO.logError(
                s"user move ${move.userId} ${move.fromCell} -> ${move.toCell}: the source's rows changed after the departure (redelivery ${redeliveries + 1})",
              )
              _ <- redelivered.increment
              _ <- stillAt(Step.Arrive, move, MovePhase.Arrived)
              again <- transfers.transfer(at(Step.Verify, move)(client.exportDeparture(move.fromCell, move.userId, move.liveAt))): exported =>
                at(Step.Arrive, move)(client.arrive(move.toCell, move.userId, move.fromCell, move.moveId, exported.envelope)).as(exported.digest)
              now <- Clock.instant
              until = leaseFrom(now)
              stored <- at(Step.Arrive, move):
                leasing(held, until)(
                  repo.redelivered(userId = move.userId, moveId = move.moveId, digest = again, now = now, notBefore = until),
                )(identity)
              // not at `arrived` any more: another instance took the move over, and what it does is not undone from here
              _ <- ZIO.when(stored)(verify(move, delivered = Some(again), redeliveries = redeliveries + 1, held = held))
            yield ()
      yield ()

    private def flipping(move: UserMove, held: Ref[Instant]): IO[StepFailed, Option[Instant]] =
      for
        now <- Clock.instant
        until = leaseFrom(now)
        result <- at(Step.Flip, move):
          leasing(held, until)(repo.flip(userId = move.userId, moveId = move.moveId, now = now, notBefore = until))(_ == FlipResult.Flipped)
        flipped <- result match
          case FlipResult.Flipped => ZIO.succeed(Some(until))
          // somebody else's change of the directory: nothing is rolled forward, and what the move did is undone
          case FlipResult.NotInSource => abandon(move, MoveError.UserGone, held).as(None)
          // another instance got here first
          case FlipResult.NotArrived => ZIO.none
      yield flipped

    /** After the flip: the target is told to keep the arrival, which is recorded (`kept`: from here the target is the user's cell for good, and the user's
      * writes and events are served by it whatever the source does), and then the source is told to drop its copy (`done`). A source that is down delays only the
      * last, which is retried with a backoff, and holds nobody. */
    private def completing(move: UserMove, held: Ref[Instant]): IO[StepFailed, Unit] =
      for
        kept <-
          if move.phase == MovePhase.Kept then ZIO.succeed(move)
          else
            for
              _ <- stillAt(Step.Keep, move, MovePhase.Flipped)
              _ <- at(Step.Keep, move)(unlessGone(client.keepArrival(move.toCell, move.userId, move.moveId)))
              recorded <- advance(Step.Keep, move, MovePhase.Flipped, MovePhase.Kept, held)
              _ <- ZIO.fail(StepFailed(Step.Keep, MoveTakenOver, move)).unless(recorded)
            yield move.copy(phase = MovePhase.Kept, attempts = 0, error = None)
        // an empty digest says nothing was recorded (the row of a move that did not go through `arrived`): the source then reports
        // the rows as changed, which is the safe thing to say of rows nobody compared
        digest = kept.digest.getOrElse("")
        // a move with no recorded delivery has no instant either, and no digest to compare: any instant says "changed"
        liveAt <- kept.liveAt.fold(Clock.instant)(ZIO.succeed(_))
        _ <- at(Step.Complete, kept)(unlessGone(client.completeDeparture(kept.fromCell, kept.userId, kept.moveId, digest, liveAt)))
        done <- advance(Step.Complete, kept, MovePhase.Kept, MovePhase.Done, held)
        _ <- ZIO.when(done)(finished.tagged(MetricLabel("outcome", "done"), MetricLabel("cell", kept.fromCell)).increment)
      yield ()

    /** Gives up a move that is before its flip: the move goes to `abandoning` (guarded by the phase this instance saw, which is
      * never `flipped` or `done`), and only if that update was this instance's the move is undone: the target forgets the arrival,
      * the source serves the user again, and the move is `failed`. An instance that lost the update, because another one flipped or
      * abandoned the move first, changes nothing. */
    private def abandon(move: UserMove, error: String, held: Ref[Instant]): IO[StepFailed, Unit] =
      for
        now <- Clock.instant
        until = leaseFrom(now)
        // the clean-up follows in this pass, under the same lease as a step that makes progress
        won <- at(Step.Cleanup, move):
          leasing(held, until)(repo.beginAbandon(
            userId = move.userId,
            moveId = move.moveId,
            from = move.phase,
            error = error,
            now = now,
            notBefore = until,
          ))(identity)
        _ <- ZIO.when(won)(cleaningUp(move.copy(phase = MovePhase.Abandoning, error = Some(error))))
      yield ()

    /** The clean-up of an abandoned move, and the end of it. */
    private def cleaningUp(move: UserMove): IO[StepFailed, Unit] =
      for
        // The source first: the directory still names it and the move can never flip any more, so the user is served again at once,
        // whatever the target does. The discard at the target is retried until it succeeds, and keeps nobody unavailable meanwhile.
        _ <- at(Step.Cleanup, move)(unlessGone(client.cancelDeparture(move.fromCell, move.userId, move.moveId)))
        // Recorded before the target is asked: a target that does not answer delays the end of the move, and must not keep an
        // administrator from changing a user the source already serves.
        released <- Clock.instant
        _ <- at(Step.Cleanup, move)(repo.sourceReleased(userId = move.userId, moveId = move.moveId, now = released))
        _ <- at(
          Step.Cleanup,
          move,
        )(unlessGone(client.discardArrival(cell = move.toCell, userId = move.userId, from = move.fromCell, moveId = move.moveId)))
        now <- Clock.instant
        // the source said it has no such user (its own answer, not a failure to ask it) on every attempt: when the claim is old enough
        // to be no registration in flight, nothing is behind it, and the claim is released so that the cell can be emptied
        released <-
          if move.error.contains(MoveError.SourceLacksUser) then
            at(Step.Cleanup, move)(repo.releaseClaim(move.userId, move.fromCell, now.minus(ClaimSafetyAge), now))
          else ZIO.succeed(false)
        _ <- ZIO.when(released)(claimReleased(move))
        over <- if released then ZIO.succeed(true) else at(Step.Cleanup, move)(repo.abandoned(userId = move.userId, moveId = move.moveId, now = now))
        _ <- ZIO.when(over):
          finished.tagged(MetricLabel("outcome", "failed"), MetricLabel("cell", move.fromCell)).increment *>
            ZIO.logWarning(
              s"user move ${move.userId} ${move.fromCell} -> ${move.toCell} was abandoned: ${move.error.getOrElse(MoveError.DepartFailed)}",
            )
      yield ()

    /** The audit event of a released claim (`user.claim_released`, the system's) and its count. */
    private def claimReleased(move: UserMove): UIO[Unit] =
      claimsReleased.increment *>
        audit.recordBestEffort(
          AuditDraft(
            kind = CentralAudit.UserClaimReleased,
            outcome = AuditOutcome.success,
            reason = None,
            actor = Some((ActorType.system, None)),
            userId = Some(move.userId),
            target = Some(("user", move.userId.toString)),
            details = new AuditDetails:
              override def toJson: Json.Obj = Json.Obj("cell" -> Json.Str(move.fromCell)),
          ),
        )

    /** A cell that is not registered any more (it was removed) holds nothing to undo or to drop: its part of a move is over. */
    private def unlessGone(call: Task[Unit]): Task[Unit] =
      call.catchSome { case _: AuthClient.CellNotRegistered => ZIO.unit }

    /** A step failed: counted, scheduled again after a backoff, and abandoned when it was the last attempt before the flip (the second, of an arrival the target did not answer), or at
      * once when the source's rows will not hold still. The clean-up of an abandoned move, like a step after the flip, is retried
      * without limit. */
    private def failure(failed: StepFailed, held: Ref[Instant]): Task[Unit] =
      val move = failed.at
      val attempts = move.attempts + 1
      // `arrival_discarded` of the target says the move was abandoned (a flipped move is never discarded: that is a `keep` of
      // [[keepNeverSucceeds]]); the instance that abandoned it cleans up
      val abandonedElsewhere = failed.error == MoveTakenOver ||
        (failed.step == Step.Arrive && (failed.error match
          case AuthClient.CellRefused(409, Some("arrival_discarded")) => true
          case _ => false))
      val parked = keepNeverSucceeds(failed) && attempts >= settings.maxAttempts
      val code = if failed.step == Step.Cleanup then move.error.getOrElse(errorCode(failed)) else errorCode(failed)
      def cleanedUpLater(abandoned: IO[StepFailed, Unit]): Task[Unit] = abandoned.catchAll(failure(_, held))
      if abandonedElsewhere then ZIO.unit
      else if isBusy(failed) && failed.step != Step.Cleanup then
        // the cell is busy, which is not a failure of the step: the code is recorded so that it shows, no attempt is counted, and nothing is logged (it
        // repeats until the cell has room); the move waits a moment and asks again
        Clock.instant.flatMap: now =>
          repo.retry(
            userId = move.userId,
            moveId = move.moveId,
            phase = move.phase,
            attempts = move.attempts,
            error = code,
            now = now,
            notBefore = now.plus(BusyDelay),
          ).unit
      else if isPermanent(failed) && beforeFlip(move.phase) then
        ZIO.logWarning(
          s"user move ${move.userId} ${move.fromCell} -> ${move.toCell}: ${failed.step} was refused for good ($code), the move is abandoned",
        ) *>
          cleanedUpLater(abandon(move, code, held))
      else if failed.error == SourceChangedError then
        ZIO.logWarning(
          s"user move ${move.userId} ${move.fromCell} -> ${move.toCell}: the source changed ${settings.maxRedeliveries + 1} times in a row",
        ) *>
          cleanedUpLater(abandon(move, code, held))
      else
        // an arrival the target did not answer, or answered that it has no database to write it to: what the cell said of its settings
        // is forgotten, so the drain asks it anew before it sends it another user, and sends none while it stays silent; and the user
        // is not kept waiting through every attempt
        val silentTarget = unservedArrival(failed)
        val last = attempts >= settings.maxAttempts || (silentTarget && attempts >= settings.arrivalTimeouts)
        for
          _ <- fingerprints.forget(move.toCell).when(silentTarget)
          now <- Clock.instant
          _ <- ZIO.logWarningCause(
            s"user move ${move.userId} ${move.fromCell} -> ${move.toCell}: ${failed.step} failed (attempt $attempts, $code)",
            Cause.fail(failed.error),
          )
          _ <-
            repo.retry(
              userId = move.userId,
              moveId = move.moveId,
              phase = move.phase,
              attempts = attempts,
              error = code,
              now = now,
              notBefore = now.plus(if parked then settings.parkedFor else backoff(attempts)),
            )
          // the last attempt before the flip: the move is given up now rather than at the next claim
          _ <- ZIO.when(beforeFlip(move.phase) && last):
            cleanedUpLater(abandon(move.copy(attempts = attempts), code, held))
        yield ()

    private def beforeFlip(phase: MovePhase): Boolean =
      phase == MovePhase.Leaving || phase == MovePhase.Exported || phase == MovePhase.Arrived

    private def backoff(attempts: Int): Duration =
      Duration.fromSeconds(math.min(math.pow(2.0, attempts.toDouble).toLong, settings.maxBackoff.toSeconds))
