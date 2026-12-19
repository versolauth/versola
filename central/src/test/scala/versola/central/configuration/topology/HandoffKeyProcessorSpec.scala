package versola.central.configuration.topology

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestCentralConfig
import versola.central.audit.{CentralAudit, RecordedAudit}
import versola.util.{SecureRandom, SecurityService}
import zio.*
import zio.metrics.Metric
import zio.test.*

import java.time.Instant

/** The scheduled rotation of the handoff keys of the cells (versolauth/versola#557): when a key is made, that it is made once, which key signs and
  * when a key that was replaced is deleted, all by the clock and never by a sleep. */
object HandoffKeyProcessorSpec extends ZIOSpecDefault, ZIOStubs:
  private val kz1 = CellId("kz-1")
  private val kz2 = CellId("kz-2")
  private val begun = Instant.parse("2026-12-01T00:00:00Z")
  private val settings = HandoffKeySettings()

  private val security: SecurityService =
    Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(ZIO.service[SecurityService].provide(SecureRandom.live, SecurityService.live)).getOrThrow())
  private val random: SecureRandom =
    Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(ZIO.service[SecureRandom].provide(SecureRandom.live)).getOrThrow())

  private def firstKey(cell: CellId) = TestCentralConfig.handoffKeyOf(cell).copy(signFrom = begun, createdAt = begun)

  private case class Fixture(
      repository: Stub[TopologyRepository],
      keys: Ref[Vector[CellHandoffKey]],
      audit: RecordedAudit,
      processor: HandoffKeyProcessor.Live,
  )

  /** The repository the processor sees: the table, in memory, with what `addHandoffKey` promises (the cell is asked again about what it holds). */
  private def fixture(
      initial: Vector[CellHandoffKey],
      failing: Set[CellId] = Set.empty,
      unreadable: Boolean = false,
      cells: Vector[CellId] = Vector(kz1, kz2),
  ): UIO[Fixture] =
    for
      keys <- Ref.make(initial)
      fiber <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
      audit <- RecordedAudit.make
      repository = stub[TopologyRepository]
      // the processor reads the registry; the table is read by nothing here (a read of it would be a call on a stub with no answer)
      registry = new CellRegistry:
        override def all: UIO[Vector[CellRecord]] = ZIO.succeed(cells.map(cell => TestCentralConfig.cellRecord(cell.toString)))
        override def handoffKeys: UIO[Map[CellId, Vector[CellHandoffKey]]] = keys.get.map(_.groupBy(_.cellId))
        override def topology: UIO[Topology] = ZIO.dieMessage("the topology is not read by the processor")
        override def snapshot: UIO[CellRegistry.Snapshot] =
          if unreadable then ZIO.die(RuntimeException("registry broken")) else super.snapshot
        override def sync(): Task[Unit] = ZIO.unit
      _ <- repository.addHandoffKey.returnsZIO: (key, due) =>
        if failing.contains(key.cellId) then ZIO.fail(RuntimeException("lock timeout"))
        else
          keys.modify: all =>
            if due(all.filter(_.cellId == key.cellId)) then (true, all :+ key) else (false, all)
      // what the replacement on request does to the table (`TopologyRepository.replaceHandoffKeys`): every key of the cell goes and the new one is the only one
      _ <- repository.replaceHandoffKeys.returnsZIO(key => keys.modify(all => (true, all.filterNot(_.cellId == key.cellId) :+ key)))
      _ <- repository.deleteHandoffKeys.returnsZIO(ids => keys.update(_.filterNot(key => ids.contains(key.keyId))))
    yield Fixture(
      repository = repository,
      keys = keys,
      audit = audit,
      processor = HandoffKeyProcessor.Live(
        settings = settings,
        registry = registry,
        repository = repository,
        security = security,
        secureRandom = random,
        config = TestCentralConfig.config,
        audit = audit,
        fiberRef = fiber,
      ),
    )

  private def keyIdsOf(f: Fixture, cell: CellId) = f.keys.get.map(_.filter(_.cellId == cell).sortBy(_.signFrom).map(_.keyId))

  def spec = suite("HandoffKeyProcessor")(
    test("a key is made only after rotate-every, and it signs from publish-for later") {
      for
        f <- fixture(Vector(firstKey(kz1)))
        _ <- TestClock.setTime(begun.plus(29.days))
        _ <- f.processor.tick
        young <- f.keys.get
        _ <- TestClock.setTime(begun.plus(30.days).plusSeconds(1))
        _ <- f.processor.tick
        rotated <- f.keys.get
      yield assertTrue(
        young.size == 1,
        rotated.size == 2,
        rotated(1).cellId == kz1,
        rotated(1).signFrom == begun.plus(30.days).plusSeconds(1).plus(settings.publishFor),
        rotated(1).keyId != rotated(0).keyId,
        rotated(1).keyId.length == CellHandoffKey.IdLength,
      )
    },
    test("a key is not made twice while one is waiting for its time, however often the schedule runs") {
      for
        f <- fixture(Vector(firstKey(kz1)))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick.repeatN(4)
        keys <- f.keys.get
      yield assertTrue(keys.size == 2, f.repository.addHandoffKey.calls.size == 1)
    },
    test(
      "a key replaced on request while a scheduled one is waiting for its time: the waiting one goes with the rest, the new one signs, and none is made at the next tick",
    ) {
      for
        f <- fixture(Vector(firstKey(kz1)))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
        waiting <- f.keys.get
        now <- Clock.instant
        // the replacement on request, as `TopologyService.rotateHandoffKey` makes its key
        replacement <- CellHandoffKey.generate(
          cell = kz1,
          signFrom = now.minus(CellHandoffKey.NowSkew),
          security = security,
          secureRandom = random,
          clientSecretsSecret = TestCentralConfig.config.clientSecretsSecret,
        )
        replaced <- f.repository.replaceHandoffKeys(replacement)
        afterReplacement <- f.keys.get
        // the schedule runs again before the waiting key's time, and long after it would have been due again
        _ <- f.processor.tick
        _ <- TestClock.adjust(settings.publishFor.plusSeconds(1))
        _ <- f.processor.tick
        later <- f.keys.get
        signing = CellHandoffKey.signing(later, now.plus(settings.publishFor).plusSeconds(1))
      yield assertTrue(
        waiting.size == 2,
        replaced,
        afterReplacement.map(_.keyId) == Vector(replacement.keyId),
        !afterReplacement.exists(key => waiting.drop(1).map(_.keyId).contains(key.keyId)),
        later.map(_.keyId) == Vector(replacement.keyId),
        signing.map(_.keyId) == Some(replacement.keyId),
        f.repository.addHandoffKey.calls.size == 1,
      )
    },
    test("two instances that both found the cell due make one key between them") {
      for
        f <- fixture(Vector(firstKey(kz1)))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick <&> f.processor.tick
        keys <- f.keys.get
      yield assertTrue(keys.size == 2)
    },
    test("the cell signs with the old key until sign_from and with the new one from then; both are published all along") {
      for
        f <- fixture(Vector(firstKey(kz1)))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
        keys <- f.keys.get
        now <- Clock.instant
        before = CellHandoffKey.signing(keys, now)
        atSwitch = CellHandoffKey.signing(keys, keys(1).signFrom)
        justBefore = CellHandoffKey.signing(keys, keys(1).signFrom.minusMillis(1))
      yield assertTrue(
        before.map(_.keyId) == Some(keys(0).keyId),
        justBefore.map(_.keyId) == Some(keys(0).keyId),
        atSwitch.map(_.keyId) == Some(keys(1).keyId),
        keys.map(_.keyId).distinct.size == 2,
      )
    },
    test("the old key is published until keep-for after the switch, and then deleted; the new one is never") {
      for
        f <- fixture(Vector(firstKey(kz1)))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
        both <- f.keys.get
        switch = both(1).signFrom
        _ <- TestClock.setTime(switch.plus(settings.keepFor).minusSeconds(1))
        _ <- f.processor.tick
        stillThere <- f.keys.get
        _ <- TestClock.setTime(switch.plus(settings.keepFor).plusSeconds(1))
        _ <- f.processor.tick
        after <- f.keys.get
        // and the schedule goes on: a key signing for rotate-every is replaced again, and deleting what is there to delete does nothing more
        _ <- f.processor.tick
        stable <- f.keys.get
      yield assertTrue(
        stillThere.map(_.keyId) == both.map(_.keyId),
        after.map(_.keyId) == Vector(both(1).keyId),
        stable == after,
        f.repository.deleteHandoffKeys.calls == List(Vector(both(0).keyId)),
      )
    },
    test("a key that has not been replaced is not deleted however old it is") {
      for
        f <- fixture(Vector(firstKey(kz1).copy(signFrom = begun.minus(400.days))))
        _ <- TestClock.setTime(begun)
        // the cell is due, but the key of a due cell is deleted only when the new one has signed for keep-for
        _ <- f.processor.tick
        keys <- f.keys.get
        retired = CellHandoffKey.retired(keys = keys, now = begun, keepFor = settings.keepFor)
      yield assertTrue(keys.size == 2, retired.isEmpty, f.repository.deleteHandoffKeys.calls.isEmpty)
    },
    test("a cell that fails does not stop the others, and is tried again at the next tick") {
      for
        f <- fixture(Vector(firstKey(kz1), firstKey(kz2)), failing = Set(kz1))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
        first <- f.keys.get
        _ <- f.processor.tick
        second <- f.keys.get
      yield assertTrue(
        first.count(_.cellId == kz1) == 1,
        first.count(_.cellId == kz2) == 2,
        // kz-1 was tried at each tick, kz-2 was not made a second key
        f.repository.addHandoffKey.calls.count(_._1.cellId == kz1) == 2,
        second.count(_.cellId == kz2) == 2,
      )
    },
    test("the keys are made, replaced and retired with the service as the actor, naming the key and never its material") {
      for
        f <- fixture(Vector(firstKey(kz1)), cells = Vector(kz1))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
        both <- f.keys.get
        _ <- TestClock.setTime(both(1).signFrom.plus(settings.keepFor).plusSeconds(1))
        _ <- f.processor.tick
        drafts <- f.audit.drafts
      yield assertTrue(
        drafts.map(_.kind) == Vector(CentralAudit.CellHandoffKeyRotated, CentralAudit.CellHandoffKeyRetired),
        drafts.forall(_.actor == Some((CentralAudit.Actors.Service, None))),
        drafts.forall(_.target == Some(("cell", kz1.toString))),
        drafts(0).details.toJson.toString.contains(both(1).keyId),
        drafts(1).details.toJson.toString.contains(both(0).keyId),
        drafts.forall(!_.details.toJson.toString.contains("private")),
      )
    },
    test("a key made by the schedule is counted with the trigger schedule") {
      val rotated = Metric.counter("central_handoff_keys_rotated_total").tagged("trigger", "schedule")
      for
        before <- rotated.value
        f <- fixture(Vector(firstKey(kz1)), cells = Vector(kz1))
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
        after <- rotated.value
      yield assertTrue(after.count - before.count == 1.0)
    },
    test("the gauges say how old the oldest key in force is and how many cells have none") {
      val age = Metric.gauge("central_handoff_key_age_seconds")
      val without = Metric.gauge("central_handoff_cells_without_key")
      for
        // kz-1 signs since the beginning, kz-2 has no key at all
        f <- fixture(Vector(firstKey(kz1)), cells = Vector(kz1, kz2))
        _ <- TestClock.setTime(begun.plus(10.days))
        _ <- f.processor.tick
        old <- age.value
        none <- without.value
        // nothing registered has a key in force: no age, and every cell is counted
        g <- fixture(Vector.empty, cells = Vector(kz1, kz2))
        _ <- g.processor.tick
        ageOfNone <- age.value
        noneAtAll <- without.value
      yield assertTrue(old.value == 10.0 * 24 * 3600, none.value == 1.0, ageOfNone.value == 0.0, noneAtAll.value == 2.0)
    },
    test("a failure to read the keys is not a failure of the schedule, and nothing is deleted or made") {
      for
        f <- fixture(Vector(firstKey(kz1)), unreadable = true)
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
      yield assertTrue(f.repository.addHandoffKey.calls.isEmpty, f.repository.deleteHandoffKeys.calls.isEmpty)
    },
  ) @@ TestAspect.sequential
