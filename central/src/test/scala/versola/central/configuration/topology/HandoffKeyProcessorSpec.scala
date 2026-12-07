package versola.central.configuration.topology

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestCentralConfig
import versola.util.{SecureRandom, SecurityService}
import zio.*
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

  private case class Fixture(repository: Stub[TopologyRepository], keys: Ref[Vector[CellHandoffKey]], processor: HandoffKeyProcessor.Live)

  /** The repository the processor sees: the table, in memory, with what `addHandoffKey` promises (the cell is asked again about what it holds). */
  private def fixture(initial: Vector[CellHandoffKey], failing: Set[CellId] = Set.empty, unreadable: Boolean = false): UIO[Fixture] =
    for
      keys <- Ref.make(initial)
      fiber <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
      repository = stub[TopologyRepository]
      _ <- repository.getHandoffKeys.returnsZIOOnCall(_ => if unreadable then ZIO.fail(RuntimeException("database down")) else keys.get)
      _ <- repository.addHandoffKey.returnsZIO: (key, due) =>
        if failing.contains(key.cellId) then ZIO.fail(RuntimeException("lock timeout"))
        else
          keys.modify: all =>
            if due(all.filter(_.cellId == key.cellId)) then (true, all :+ key) else (false, all)
      _ <- repository.deleteHandoffKeys.returnsZIO(ids => keys.update(_.filterNot(key => ids.contains(key.keyId))))
    yield Fixture(repository, keys, HandoffKeyProcessor.Live(settings, repository, security, random, TestCentralConfig.config, fiber))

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
        retired = CellHandoffKey.retired(keys, begun, settings.keepFor)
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
    test("a failure to read the keys is not a failure of the schedule, and nothing is deleted or made") {
      for
        f <- fixture(Vector(firstKey(kz1)), unreadable = true)
        _ <- TestClock.setTime(begun.plus(31.days))
        _ <- f.processor.tick
      yield assertTrue(f.repository.addHandoffKey.calls.isEmpty, f.repository.deleteHandoffKeys.calls.isEmpty)
    },
  )
