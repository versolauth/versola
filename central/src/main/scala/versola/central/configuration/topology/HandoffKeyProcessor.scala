package versola.central.configuration.topology

import versola.central.CentralConfig
import versola.central.audit.CentralAudit
import versola.util.audit.AuditEvents
import versola.util.{SecureRandom, SecurityService}
import zio.metrics.Metric
import zio.{Clock, Fiber, Ref, Schedule, Scope, Task, UIO, URIO, ZIO, ZLayer}

import java.time.{Duration as JDuration, Instant}

/** Background service that rotates the handoff keys of the cells (versolauth/versola#557). Every [[HandoffKeySettings.checkEvery]], on every instance
  * of central:
  *
  *  1. for each cell whose key has signed for more than [[HandoffKeySettings.rotateEvery]] and that has no key waiting for its time, a new key is
  *     made that signs from [[HandoffKeySettings.publishFor]] from now. It is published at once, so that every cell has read it by the time it signs;
  *  1. a key that was replaced as the signing key more than [[HandoffKeySettings.keepFor]] ago is deleted (`CellHandoffKey.retired`).
  *
  * Several instances run this at once. A cell's key is added in a transaction that holds the lock of the cell's row and asks again, under the
  * lock, whether the cell is still due ([[TopologyRepository.addHandoffKey]]), so that of two instances that both saw it due one adds the key and
  * the other, which finds it, does not. A cell that fails is logged and the others go on; every failure is tried again at the next tick.
  *
  * The keys are read from the registry ([[CellRegistry]]) and not from the table: what the registry lacks of a very recent write is made good by the
  * check under the lock, and a key deleted twice is no error. Every tick sets the gauges `central_handoff_key_age_seconds` (the age of the oldest
  * signing key among the cells, 0 when there is none) and `central_handoff_cells_without_key` (registered cells with no key in force), and the
  * start of the processor is the first tick.
  *
  * Which key a cell signs with at an instant is [[CellHandoffKey.signing]], decided by whoever answers the cells sync, from the clock; nothing here
  * has to be running for a key to start signing at its `sign_from`.
  */
trait HandoffKeyProcessor:
  def start(): URIO[Scope, Unit]
  def stop(): UIO[Unit]

object HandoffKeyProcessor:
  val live: ZLayer[
    HandoffKeySettings & CellRegistry & TopologyRepository & SecurityService & SecureRandom & CentralConfig & AuditEvents & Scope,
    Nothing,
    HandoffKeyProcessor,
  ] =
    ZLayer:
      ZIO.acquireRelease(
        acquire =
          for
            settings <- ZIO.service[HandoffKeySettings]
            registry <- ZIO.service[CellRegistry]
            repository <- ZIO.service[TopologyRepository]
            security <- ZIO.service[SecurityService]
            secureRandom <- ZIO.service[SecureRandom]
            config <- ZIO.service[CentralConfig]
            audit <- ZIO.service[AuditEvents]
            fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
            processor: HandoffKeyProcessor = Live(
              settings = settings,
              registry = registry,
              repository = repository,
              security = security,
              secureRandom = secureRandom,
              config = config,
              audit = audit,
              fiberRef = fiberRef,
            )
          yield processor,
      )(_.stop())
        // Outside `acquire` on purpose, as for `UserMoveProcessor`: acquire is uninterruptible and so would be the fiber.
        .tap(_.start())

  /** Keys deleted as retired. Keys made by a rotation are `central_handoff_keys_rotated_total`, by trigger ([[HandoffKeyEvents]]). */
  private val retiredKeys = Metric.counter("central_handoff_keys_retired_total")

  /** A cell that could not be rotated, or a deletion that failed: the alert, since a key that is never replaced says nothing by itself. */
  private val failures = Metric.counter("central_handoff_key_rotation_failures_total")

  private val keyAge = Metric.gauge("central_handoff_key_age_seconds")
  private val cellsWithoutKey = Metric.gauge("central_handoff_cells_without_key")

  private[topology] class Live(
      settings: HandoffKeySettings,
      registry: CellRegistry,
      repository: TopologyRepository,
      security: SecurityService,
      secureRandom: SecureRandom,
      config: CentralConfig,
      audit: AuditEvents,
      fiberRef: Ref[Option[Fiber.Runtime[Nothing, Unit]]],
  ) extends HandoffKeyProcessor:

    override def start(): URIO[Scope, Unit] =
      tick.repeat(Schedule.spaced(settings.checkEvery)).unit.forkScoped.flatMap(fiber => fiberRef.set(Some(fiber)))

    override def stop(): UIO[Unit] =
      fiberRef.get.flatMap(fiber => ZIO.foreachDiscard(fiber)(_.interrupt))

    /** One pass: the gauges, the cells that are due, then the keys that are retired. Never fails: what could not be done is logged and tried at the next. */
    private[topology] def tick: UIO[Unit] =
      (for
        now <- Clock.instant
        snapshot <- registry.snapshot
        byCell = snapshot.handoffKeys
        _ <- report(snapshot.cells.map(_.id), byCell, now)
        // one cell at a time, each on its own: a failure of one does not stop the others
        _ <- ZIO.foreachDiscard(byCell.toVector.sortBy(_._1.toString))((cell, ofCell) => rotate(cell = cell, keys = ofCell, now = now))
        retired = byCell.values.toVector.flatMap(keys => CellHandoffKey.retired(keys = keys, now = now, keepFor = settings.keepFor))
        _ <- delete(retired).when(retired.nonEmpty)
      yield ()).catchAllCause: cause =>
        failures.increment *> ZIO.logWarningCause("the handoff keys of the cells could not be rotated", cause)

    /** The gauges: how old the oldest key in force is, and how many registered cells have none in force. */
    private def report(cells: Vector[CellId], byCell: Map[CellId, Vector[CellHandoffKey]], now: Instant): UIO[Unit] =
      val signing = cells.flatMap(cell => byCell.get(cell).flatMap(CellHandoffKey.signing(_, now)))
      val oldest = signing.map(key => JDuration.between(key.signFrom, now).getSeconds).maxOption(using Ordering.Long).getOrElse(0L).max(0L)
      keyAge.set(oldest.toDouble) *> cellsWithoutKey.set((cells.size - signing.size).toDouble)

    private def delete(retired: Vector[CellHandoffKey]): Task[Unit] =
      repository.deleteHandoffKeys(retired.map(_.keyId)) *>
        retiredKeys.incrementBy(retired.size.toLong) *>
        ZIO.foreachDiscard(retired)(HandoffKeyEvents.record(audit, CentralAudit.CellHandoffKeyRetired, _))

    private def rotate(cell: CellId, keys: Vector[CellHandoffKey], now: Instant): UIO[Unit] =
      val attempt =
        for
          key <- CellHandoffKey.generate(
            cell = cell,
            signFrom = now.plus(settings.publishFor),
            security = security,
            secureRandom = secureRandom,
            clientSecretsSecret = config.clientSecretsSecret,
          )
          added <- repository.addHandoffKey(key, current => CellHandoffKey.isDue(keys = current, now = now, rotateEvery = settings.rotateEvery))
          _ <- ZIO.when(added)(
            HandoffKeyEvents.countRotated(HandoffKeyEvents.Trigger.Schedule) *>
              HandoffKeyEvents.record(audit, CentralAudit.CellHandoffKeyRotated, key) *>
              ZIO.logInfo(s"handoff key of cell '$cell' rotated: key '${key.keyId}' signs from ${key.signFrom}, published from now"),
          )
        yield ()
      attempt.when(CellHandoffKey.isDue(keys = keys, now = now, rotateEvery = settings.rotateEvery)).unit.catchAllCause: cause =>
        failures.increment *> ZIO.logWarningCause(s"the handoff key of cell '$cell' could not be rotated", cause)
