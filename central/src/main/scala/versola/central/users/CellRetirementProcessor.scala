package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.topology.{CellId, CellState, RetireResult, TopologyRepository}
import zio.metrics.{Metric, MetricLabel}
import zio.{Cause, Clock, Duration, Fiber, IO, Ref, Schedule, Scope, Task, UIO, URIO, ZIO, ZLayer}

/** Background service that carries each retirement of a cell through its steps (versolauth/versola#557): the answers `moved` a closed, empty cell
  * keeps for the refresh tokens, browser sessions and users it sent away are copied to its heir, and then the cell is deleted.
  *
  *  1. a batch: the cell is asked for the next batch of its tombstones after the cursor stored with the retirement ([[AuthClient.exportTombstones]]),
  *     sealed by it for the heir, which central cannot read; the heir takes it ([[AuthClient.importTombstones]]); and the cursor is stored, with the
  *     number of tombstones copied. Repeated until the cell says the batch was the last.
  *  1. the deletion: the cell is deleted, with the heir recorded for it, in one transaction ([[TopologyRepository.retireCell]]) that checks again
  *     that the cell holds no user and is part of no unfinished move and that the retirement is still there (an operator may have cancelled it),
  *     and the change is notified (`cell_change`), so that the keys of the cell stop verifying; the edges learn of it at their next sync.
  *
  * Every step is idempotent and the cursor is stored only after the heir took the batch, so a crash between the two repeats the batch, which changes
  * nothing. The cursor is stored only if it still stands where the pass read it from: a pass that outlasts its lease finds another instance has gone
  * on, and stops without moving it back. A failed step is tried again after a backoff, [[UserMoveSettings.maxAttempts]] times in a row; then the retirement is `failed` and tried
  * again only every [[UserMoveSettings.parkedFor]], so that it shows in the console and is not hammered, and a repaired cell finishes it. A retirement
  * whose cell, or whose heir, is not registered any more (deleted as lost, or the heir's registration removed) fails with `cell_unavailable` until an
  * operator cancels it. No database transaction is open across a call to a cell. Safe to run on several instances: retirements are leased by
  * [[CellRetirementRepository.claimDue]].
  *
  * The heir is chosen when the retirement starts; the cell stays closed until it ends.
  */
trait CellRetirementProcessor:
  def start(): URIO[Scope, Unit]
  def stop(): UIO[Unit]

object CellRetirementProcessor:
  val live: ZLayer[
    UserMoveSettings & CellRetirementRepository & TopologyRepository & AuthClient & CentralConfig & Scope,
    Nothing,
    CellRetirementProcessor,
  ] =
    ZLayer:
      ZIO.acquireRelease(
        acquire =
          for
            settings <- ZIO.service[UserMoveSettings]
            retirements <- ZIO.service[CellRetirementRepository]
            topology <- ZIO.service[TopologyRepository]
            client <- ZIO.service[AuthClient]
            config <- ZIO.service[CentralConfig]
            fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
            processor: CellRetirementProcessor = Live(
              settings = settings,
              repo = retirements,
              topology = topology,
              client = client,
              configuredCell = config.auth.cellId,
              fiberRef = fiberRef,
            )
          yield processor,
      )(_.stop())
        // Outside `acquire` on purpose, as for the other processors: acquire is uninterruptible and so would be the fiber.
        .tap(_.start())

  /** The steps of a retirement, which say what a failure was of. */
  private[users] enum Step:
    case Export, Import, Delete

  /** A step that failed, and why. */
  private[users] final case class StepFailed(step: Step, error: Throwable, retirement: CellRetirement)

  /** The closed code a failed step is recorded under. */
  private[users] def errorCode(failed: StepFailed): String =
    (failed.step, failed.error) match
      case (_, AuthClient.CellNotRegistered(cell)) =>
        if cell == failed.retirement.heir then RetirementError.HeirUnavailable else RetirementError.CellUnavailable
      case (Step.Export, _) => RetirementError.ExportFailed
      case (Step.Import, _) => RetirementError.ImportFailed
      case (Step.Delete, _) => RetirementError.DeleteFailed

  /** The cancellation or the deletion by another instance: this instance stops and records nothing. */
  private[users] case object Gone extends RuntimeException("the retirement is not there any more")

  /** The cursor a retirement is stored with once the last batch is copied: what is left is the deletion. Not a cursor of a cell, which are `t:`, `s:` or `u:`. */
  private[users] val Done = "done"

  /** The most batches one pass takes of one retirement, so that a retirement of a huge cell cannot hold the instance. */
  private[users] val MaxBatchesPerPass = 100

  private val retirements = Metric.gauge("central_cell_retirements")
  private val copied = Metric.counter("central_cell_retirement_tombstones_total")
  private val finished = Metric.counter("central_cell_retirements_finished_total")

  private[users] class Live(
      settings: UserMoveSettings,
      repo: CellRetirementRepository,
      topology: TopologyRepository,
      client: AuthClient,
      configuredCell: Option[CellId],
      fiberRef: Ref[Option[Fiber.Runtime[Nothing, Unit]]],
  ) extends CellRetirementProcessor:

    override def start(): URIO[Scope, Unit] =
      tick.repeat(Schedule.spaced(settings.pollInterval)).unit.forkScoped.flatMap(fiber => fiberRef.set(Some(fiber)))

    override def stop(): UIO[Unit] =
      fiberRef.get.flatMap(fiber => ZIO.foreachDiscard(fiber)(_.interrupt))

    private[users] def tick: UIO[Unit] =
      processOnce.repeatWhile(identity) *> report

    /** One pass over the retirements that are due. @return whether there was any */
    private[users] def processOnce: UIO[Boolean] =
      (for
        now <- Clock.instant
        due <- repo.claimDue(now, settings.batchSize, settings.retirementLease)
        _ <- ZIO
          .foreachParDiscard(due)(retirement =>
            drive(retirement).catchAllCause(cause => ZIO.logErrorCause(s"retirement of cell ${retirement.cellId} could not be worked on", cause)),
          )
          .withParallelism(settings.batchSize)
      yield due.nonEmpty).catchAllCause(cause => ZIO.logErrorCause("cell_retirements poll failed", cause).as(false))

    /** `central_cell_retirements{state}`: how many retirements are under way, by state. A retirement that stays `failed` is the alert. */
    private def report: UIO[Unit] =
      repo.all
        .flatMap(all =>
          ZIO.foreachDiscard(RetirementState.values)(state =>
            retirements.tagged(MetricLabel("state", state.code)).set(all.count(_.state == state).toDouble),
          ),
        )
        .catchAllCause(cause => ZIO.logWarningCause("cell_retirements gauge could not be read", cause))

    /** A retirement this instance claimed, batch after batch until the cell says it is done, a step fails, or [[MaxBatchesPerPass]] batches are
      * copied (the retirement is released, so that it is due again at once); the deletion follows the last batch. The retirement is held for the lease
      * for as long as the pass goes on (each batch stored makes it due only after [[UserMoveSettings.retirementLease]] more), so that no other instance repeats
      * the export and the import of the batch under way. */
    private[users] def drive(retirement: CellRetirement): Task[Unit] =
      def next(current: CellRetirement, batches: Int): Task[Unit] =
        if current.cursor.contains(Done) then deleting(current).catchAll(failure)
        else
          batch(current).foldZIO(
            failed => failure(failed),
            {
              case Some(after) if batches < MaxBatchesPerPass => next(after, batches + 1)
              case Some(after) => release(after)
              case None => deleting(current.copy(cursor = Some(Done))).catchAll(failure)
            },
          )
      counting(retirement) *> next(retirement, 1)

    private def release(retirement: CellRetirement): Task[Unit] =
      Clock.instant.flatMap(repo.release(retirement.id, retirement.cursor, _)).unit

    /** What the cell says it holds, once, so that the console can show progress: best effort, a cell that does not answer leaves the total unknown. */
    private def counting(retirement: CellRetirement): UIO[Unit] =
      ZIO.when(retirement.total.isEmpty && retirement.cursor.isEmpty):
        client.departuresSummary(retirement.cellId).flatMap:
          summary =>
            Clock.instant.flatMap(repo.totalKnown(retirement.id, summary.tokens + summary.sessions + summary.recentUsers, _))
            // deliberately not a failure of the retirement: the total is for a progress bar only
        .catchAllCause(cause => ZIO.logWarningCause(s"cell ${retirement.cellId} did not say how many tombstones it holds", cause))
      .unit

    private def at[A](step: Step, retirement: CellRetirement)(effect: Task[A]): IO[StepFailed, A] =
      effect.mapError(StepFailed(step, _, retirement))

    /** One batch: the cell hands it over, the heir takes it, and the cursor is stored. @return the retirement as it stands after it, or none when the cell
      * said the batch was the last, which was copied as well. */
    private def batch(retirement: CellRetirement): IO[StepFailed, Option[CellRetirement]] =
      for
        exported <- at(Step.Export, retirement)(
          client.exportTombstones(retirement.cellId, retirement.id, retirement.heir, retirement.cursor, settings.tombstoneBatch),
        )
        _ <- at(Step.Import, retirement)(
          client.importTombstones(retirement.heir, retirement.id, retirement.cellId, retirement.cursor, exported.envelope),
        )
        now <- Clock.instant
        stored <-
          at(Step.Export, retirement)(repo.advanced(
            id = retirement.id,
            previous = retirement.cursor,
            cursor = Some(exported.next.getOrElse(Done)),
            copiedMore = exported.rows.toLong,
            now = now,
            notBefore = now.plus(settings.retirementLease),
          ))
        _ <- ZIO.fail(StepFailed(Step.Export, Gone, retirement)).unless(stored)
        _ <- copied.incrementBy(exported.rows.toLong)
      yield exported.next.map(next => retirement.copy(cursor = Some(next), copied = retirement.copied + exported.rows))

    private def deleting(retirement: CellRetirement): IO[StepFailed, Unit] =
      for
        cells <- at(Step.Delete, retirement)(topology.getCells)
        _ <- ZIO.fail(StepFailed(Step.Delete, AuthClient.CellNotRegistered(retirement.cellId), retirement))
          .unless(cells.exists(_.id == retirement.cellId))
        // closed it was and closed it stays: a retirement of a cell that was opened again (by a change this build refuses) is not completed
        _ <- ZIO.fail(StepFailed(Step.Delete, IllegalStateException("the cell is not closed"), retirement))
          .unless(cells.exists(cell => cell.id == retirement.cellId && cell.state == CellState.Closed))
        now <- Clock.instant
        result <- at(Step.Delete, retirement)(
          topology.retireCell(
            retirement.cellId,
            Some(retirement.heir),
            Some(retirement.id),
            lost = false,
            unplacedHere = configuredCell.contains(retirement.cellId),
            now = now,
          ),
        )
        _ <- result match
          case RetireResult.Retired =>
            finished.tagged(MetricLabel("outcome", "retired")).increment
          // cancelled, or deleted by another instance: nothing is left to do
          case RetireResult.NoSuchRetirement | RetireResult.NoSuchCell => ZIO.unit
          case RetireResult.HeirGone => ZIO.fail(StepFailed(Step.Delete, AuthClient.CellNotRegistered(retirement.heir), retirement))
          case RetireResult.NotClosed => ZIO.fail(StepFailed(Step.Delete, IllegalStateException("the cell is not closed"), retirement))
          case RetireResult.HoldsUsers | RetireResult.MoveInProgress =>
            ZIO.fail(StepFailed(Step.Delete, IllegalStateException("the cell holds users or is part of a move again"), retirement))
          case RetireResult.HeirRetiring | RetireResult.IsHeir =>
            ZIO.fail(StepFailed(Step.Delete, IllegalStateException("the cell or its heir is part of another retirement"), retirement))
      yield ()

    /** A step failed: counted and scheduled again after a backoff, and `failed` once [[UserMoveSettings.maxAttempts]] in a row failed, from when it
      * is tried again only every [[UserMoveSettings.parkedFor]]. A retirement that was cancelled meanwhile is left. */
    private def failure(failed: StepFailed): Task[Unit] =
      if failed.error == Gone then ZIO.unit
      else
        val retirement = failed.retirement
        val attempts = retirement.attempts + 1
        val code = errorCode(failed)
        val parked = attempts >= settings.maxAttempts
        for
          now <- Clock.instant
          _ <- ZIO.logWarningCause(
            s"retirement of cell ${retirement.cellId} to ${retirement.heir}: ${failed.step} failed (attempt $attempts, $code)",
            Cause.fail(failed.error),
          )
          _ <- repo.failed(
            id = retirement.id,
            attempts = attempts,
            failure = code,
            state = if parked then RetirementState.Failed else RetirementState.Running,
            now = now,
            notBefore = now.plus(if parked then settings.parkedFor else backoff(attempts)),
            // the cursor this pass read: a failure of a pass another instance has gone on from does not park the retirement
            cursor = retirement.cursor,
          )
        yield ()

    private def backoff(attempts: Int): Duration =
      Duration.fromSeconds(math.min(math.pow(2.0, attempts.toDouble).toLong, settings.maxBackoff.toSeconds))
