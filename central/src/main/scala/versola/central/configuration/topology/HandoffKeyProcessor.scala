package versola.central.configuration.topology

import versola.central.CentralConfig
import versola.util.{SecureRandom, SecurityService}
import zio.metrics.Metric
import zio.{Clock, Fiber, Ref, Schedule, Scope, UIO, URIO, ZIO, ZLayer}

import java.time.Instant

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
  * Which key a cell signs with at an instant is [[CellHandoffKey.signing]], decided by whoever answers the cells sync, from the clock; nothing here
  * has to be running for a key to start signing at its `sign_from`.
  */
trait HandoffKeyProcessor:
  def start(): URIO[Scope, Unit]
  def stop(): UIO[Unit]

object HandoffKeyProcessor:
  val live: ZLayer[HandoffKeySettings & TopologyRepository & SecurityService & SecureRandom & CentralConfig & Scope, Nothing, HandoffKeyProcessor] =
    ZLayer:
      ZIO.acquireRelease(
        acquire =
          for
            settings <- ZIO.service[HandoffKeySettings]
            repository <- ZIO.service[TopologyRepository]
            security <- ZIO.service[SecurityService]
            secureRandom <- ZIO.service[SecureRandom]
            config <- ZIO.service[CentralConfig]
            fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
            processor: HandoffKeyProcessor = Live(settings, repository, security, secureRandom, config, fiberRef)
          yield processor,
      )(_.stop())
        // Outside `acquire` on purpose, as for `UserMoveProcessor`: acquire is uninterruptible and so would be the fiber.
        .tap(_.start())

  /** Keys made by the schedule, and keys it deleted. A key made on request is not counted here. */
  private val rotated = Metric.counter("central_handoff_keys_rotated_total")
  private val retiredKeys = Metric.counter("central_handoff_keys_retired_total")

  /** A cell that could not be rotated, or a deletion that failed: the alert, since a key that is never replaced says nothing by itself. */
  private val failures = Metric.counter("central_handoff_key_rotation_failures_total")

  private[topology] class Live(
      settings: HandoffKeySettings,
      repository: TopologyRepository,
      security: SecurityService,
      secureRandom: SecureRandom,
      config: CentralConfig,
      fiberRef: Ref[Option[Fiber.Runtime[Nothing, Unit]]],
  ) extends HandoffKeyProcessor:

    override def start(): URIO[Scope, Unit] =
      tick.repeat(Schedule.spaced(settings.checkEvery)).unit.forkScoped.flatMap(fiber => fiberRef.set(Some(fiber)))

    override def stop(): UIO[Unit] =
      fiberRef.get.flatMap(fiber => ZIO.foreachDiscard(fiber)(_.interrupt))

    /** One pass: the cells that are due, then the keys that are retired. Never fails: what could not be done is logged and tried at the next. */
    private[topology] def tick: UIO[Unit] =
      (for
        now <- Clock.instant
        keys <- repository.getHandoffKeys
        byCell = keys.groupBy(_.cellId)
        // one cell at a time, each on its own: a failure of one does not stop the others
        _ <- ZIO.foreachDiscard(byCell.toVector.sortBy(_._1.toString))((cell, ofCell) => rotate(cell, ofCell, now))
        retired = byCell.values.toVector.flatMap(CellHandoffKey.retired(_, now, settings.keepFor))
        _ <- repository.deleteHandoffKeys(retired.map(_.keyId)).zipRight(retiredKeys.incrementBy(retired.size.toLong)).when(retired.nonEmpty)
      yield ()).catchAllCause: cause =>
        failures.increment *> ZIO.logWarningCause("the handoff keys of the cells could not be rotated", cause)

    private def rotate(cell: CellId, keys: Vector[CellHandoffKey], now: Instant): UIO[Unit] =
      val attempt =
        for
          key <- CellHandoffKey.generate(cell, now.plus(settings.publishFor), security, secureRandom, config.clientSecretsSecret)
          added <- repository.addHandoffKey(key, current => CellHandoffKey.isDue(current, now, settings.rotateEvery))
          _ <- ZIO.when(added)(
            rotated.increment *>
              ZIO.logInfo(s"handoff key of cell '$cell' rotated: key '${key.keyId}' signs from ${key.signFrom}, published from now"),
          )
        yield ()
      attempt.when(CellHandoffKey.isDue(keys, now, settings.rotateEvery)).unit.catchAllCause: cause =>
        failures.increment *> ZIO.logWarningCause(s"the handoff key of cell '$cell' could not be rotated", cause)
