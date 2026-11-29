package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.topology.{CellId, CellRecord, CellRegistry, CellState, RegionId, RetireResult, TopologyRepository}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** The retirement of a cell as the background job drives it (versolauth/versola#557): the batches, the stored cursor, the deletion, and what a
  * failure, a cancellation and a restart do. */
object CellRetirementProcessorSpec extends ZIOSpecDefault, ZIOStubs:

  private val id = UUID.fromString("00000000-0000-7000-8000-0000000000c1")
  private val from = CellId("kz-2")
  private val heir = CellId("kz-1")
  private val settings = UserMoveSettings()

  private val retirement = CellRetirement(
    id = id,
    cellId = from,
    heir = heir,
    state = RetirementState.Running,
    cursor = None,
    copied = 0L,
    total = Some(10L),
    attempts = 0,
    failure = None,
    notBefore = Instant.EPOCH,
    startedAt = Instant.EPOCH,
    updatedAt = Instant.EPOCH,
  )

  private def cell(cellId: CellId, state: CellState) =
    CellRecord(
      id = cellId,
      regionId = RegionId("almaty"),
      internalUrl = "http://auth.internal:9003",
      mtlsUrl = None,
      trustedCertificates = Nil,
      state = state,
      weight = 0,
      publicKeys = Nil,
    )

  private class Env:
    val repo = stub[CellRetirementRepository]
    val topology = stub[TopologyRepository]
    val client = stub[AuthClient]
    val refreshed = Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(0))
    val registry: CellRegistry = new CellRegistry:
      override def all: UIO[Vector[CellRecord]] = ZIO.succeed(Vector.empty)
      override def refreshNow: Task[Unit] = refreshed.update(_ + 1)
    def processor: UIO[CellRetirementProcessor.Live] =
      Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]]).map(CellRetirementProcessor.Live(settings, repo, topology, registry, client, _))

    /** The cell is closed and registered, the heir takes what it is given, and the store accepts what is written. */
    val ready: UIO[Unit] =
      topology.getCells.succeedsWith(Vector(cell(from, CellState.Closed), cell(heir, CellState.Open))) *>
        repo.advanced.succeedsWith(true) *> repo.failed.succeedsWith(true) *> repo.totalKnown.succeedsWith(()) *>
        client.importTombstones.succeedsWith(()) *> topology.retireCell.succeedsWith(RetireResult.Retired)

  private def exported(next: Option[String], rows: Int) =
    AuthClient.TombstoneExport(envelope = s"envelope-${next.getOrElse("last")}", next = next, rows = rows)

  def spec = suite("CellRetirementProcessor")(
    test(
      "the batches are copied one after the other, each delivered to the heir under the place it was asked at, and the cell is deleted after the last",
    ) {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.returnsZIOOnCall:
          case 1 => ZIO.succeed(exported(Some("t:AQID"), 3))
          case 2 => ZIO.succeed(exported(Some("s:AQID"), 3))
          case _ => ZIO.succeed(exported(None, 1))
        processor <- env.processor
        _ <- processor.drive(retirement)
        refreshed <- env.refreshed.get
      yield assertTrue(
        env.client.exportTombstones.calls.map(call => (call._1, call._2, call._3, call._4, call._5)) == List(
          (from, id, heir, None, settings.tombstoneBatch),
          (from, id, heir, Some("t:AQID"), settings.tombstoneBatch),
          (from, id, heir, Some("s:AQID"), settings.tombstoneBatch),
        ),
        env.client.importTombstones.calls.map(call => (call._1, call._2, call._3, call._4, call._5)) == List(
          (heir, id, from, None, "envelope-t:AQID"),
          (heir, id, from, Some("t:AQID"), "envelope-s:AQID"),
          (heir, id, from, Some("s:AQID"), "envelope-last"),
        ),
        // the cursor is stored after the heir took the batch, and the last one is stored as done, so that a restart goes to the deletion
        env.repo.advanced.calls.map(call => (call._3, call._4)) == List((Some("t:AQID"), 3L), (Some("s:AQID"), 3L), (Some("done"), 1L)),
        // each is stored only if the walk still stands where the batch was read from
        env.repo.advanced.calls.map(_._2) == List(None, Some("t:AQID"), Some("s:AQID")),
        env.topology.retireCell.calls.map(call => (call._1, call._2, call._3, call._4)) == List((from, Some(heir), Some(id), false)),
        refreshed == 1,
        env.repo.failed.calls.isEmpty,
      )
    },
    test("a retirement that was stopped starts again from the cursor it stored, and one that copied everything goes straight to the deletion") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.succeedsWith(exported(None, 2))
        processor <- env.processor
        _ <- processor.drive(retirement.copy(cursor = Some("s:AQID")))
        resumed = env.client.exportTombstones.calls.map(_._4)
        _ <- processor.drive(retirement.copy(cursor = Some("done")))
      yield assertTrue(
        resumed == List(Some("s:AQID")),
        // nothing was exported or delivered for the one that was done, and the cell is deleted
        env.client.exportTombstones.calls.size == 1,
        env.client.importTombstones.calls.size == 1,
        env.topology.retireCell.calls.size == 2,
      )
    },
    test("the size the cell reports is stored once when the retirement starts, and a cell that does not say leaves it unknown") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.succeedsWith(exported(None, 0))
        _ <- env.client.departuresSummary.succeedsWith(AuthClient.DeparturesSummary(0, 5, 3, 4, 2, None))
        processor <- env.processor
        _ <- processor.drive(retirement.copy(total = None))
        _ <- env.client.departuresSummary.failsWith(RuntimeException("down"))
        _ <- processor.drive(retirement.copy(total = None))
        _ <- processor.drive(retirement.copy(total = Some(1L)))
      yield assertTrue(
        env.repo.totalKnown.calls.map(call => (call._1, call._2)) == List((id, 9L)),
        // a total that is not known does not stop the copying
        env.topology.retireCell.calls.size == 3,
      )
    },
    test("a batch the cell does not hand over is a failed attempt of the export, tried again after a backoff, and the heir is not asked") {
      val env = Env()
      for
        _ <- env.ready
        _ <- TestClock.setTime(Instant.parse("2027-01-01T00:00:00Z"))
        _ <- env.client.exportTombstones.failsWith(AuthClient.CellRefused(503, Some("no_cell_key")))
        processor <- env.processor
        _ <- processor.drive(retirement.copy(attempts = 1))
        call = env.repo.failed.calls.head
      yield assertTrue(
        call._1 == id,
        call._2 == 2,
        call._3 == RetirementError.ExportFailed,
        call._4 == RetirementState.Running,
        call._6 == Instant.parse("2027-01-01T00:00:00Z").plusSeconds(4),
        env.client.importTombstones.calls.isEmpty,
        env.repo.advanced.calls.isEmpty,
        env.topology.retireCell.calls.isEmpty,
      )
    },
    test("a batch the heir does not take is a failed attempt of the import, and the cursor is not stored") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.succeedsWith(exported(Some("t:AQID"), 3))
        _ <- env.client.importTombstones.failsWith(AuthClient.CellRefused(400, Some("envelope_forged")))
        processor <- env.processor
        _ <- processor.drive(retirement)
      yield assertTrue(
        env.repo.failed.calls.map(_._3) == List(RetirementError.ImportFailed),
        env.repo.advanced.calls.isEmpty,
        env.topology.retireCell.calls.isEmpty,
      )
    },
    test("a cell that is not registered any more is cell_unavailable, and an heir that is not is heir_unavailable") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.failsWith(AuthClient.CellNotRegistered(from))
        processor <- env.processor
        _ <- processor.drive(retirement)
        _ <- env.client.exportTombstones.succeedsWith(exported(Some("t:AQID"), 3))
        _ <- env.client.importTombstones.failsWith(AuthClient.CellNotRegistered(heir))
        _ <- processor.drive(retirement)
      yield assertTrue(env.repo.failed.calls.map(_._3) == List(RetirementError.CellUnavailable, RetirementError.HeirUnavailable))
    },
    test("after as many failures in a row as the settings allow the retirement is failed, and tried again only after the long wait") {
      val env = Env()
      for
        _ <- env.ready
        _ <- TestClock.setTime(Instant.parse("2027-01-01T00:00:00Z"))
        _ <- env.client.exportTombstones.failsWith(RuntimeException("down"))
        processor <- env.processor
        _ <- processor.drive(retirement.copy(attempts = settings.maxAttempts - 1))
        call = env.repo.failed.calls.head
      yield assertTrue(
        call._2 == settings.maxAttempts,
        call._4 == RetirementState.Failed,
        call._6 == Instant.parse("2027-01-01T00:00:00Z").plus(settings.parkedFor),
      )
    },
    test("a retirement that was cancelled while a batch was copied is left, and no failure is recorded") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.repo.advanced.succeedsWith(false)
        _ <- env.client.exportTombstones.succeedsWith(exported(Some("t:AQID"), 3))
        processor <- env.processor
        _ <- processor.drive(retirement)
      yield assertTrue(env.repo.failed.calls.isEmpty, env.client.exportTombstones.calls.size == 1, env.topology.retireCell.calls.isEmpty)
    },
    test("a pass that outlasted its lease and finds the cursor moved by another instance stops: it goes on with no batch and records no failure") {
      val env = Env()
      for
        _ <- env.ready
        // the cursor stands somewhere else than where this pass read it from: the store does not apply the write
        _ <- env.repo.advanced.succeedsWith(false)
        _ <- env.client.exportTombstones.succeedsWith(exported(Some("s:AQID"), 3))
        processor <- env.processor
        _ <- processor.drive(retirement.copy(cursor = Some("t:AQID")))
      yield assertTrue(
        env.repo.advanced.calls.map(call => (call._2, call._3)) == List((Some("t:AQID"), Some("s:AQID"))),
        env.client.exportTombstones.calls.size == 1,
        env.repo.failed.calls.isEmpty,
        env.topology.retireCell.calls.isEmpty,
      )
    },
    test("a deletion that finds the retirement cancelled, or the cell gone, is nothing to do and nothing to refresh") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.succeedsWith(exported(None, 0))
        _ <- env.topology.retireCell.succeedsWith(RetireResult.NoSuchRetirement)
        processor <- env.processor
        _ <- processor.drive(retirement)
        _ <- env.topology.retireCell.succeedsWith(RetireResult.NoSuchCell)
        _ <- processor.drive(retirement)
        refreshed <- env.refreshed.get
      yield assertTrue(env.repo.failed.calls.isEmpty, refreshed == 0)
    },
    test("a deletion the transaction refuses is a failed attempt of the deletion: the cell holds users or a move again, or the heir is gone") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.succeedsWith(exported(None, 0))
        _ <- env.topology.retireCell.succeedsWith(RetireResult.HoldsUsers)
        processor <- env.processor
        _ <- processor.drive(retirement)
        _ <- env.topology.retireCell.succeedsWith(RetireResult.MoveInProgress)
        _ <- processor.drive(retirement)
        _ <- env.topology.retireCell.succeedsWith(RetireResult.HeirGone)
        _ <- processor.drive(retirement)
        refreshed <- env.refreshed.get
      yield assertTrue(
        env.repo.failed.calls.map(_._3) == List(RetirementError.DeleteFailed, RetirementError.DeleteFailed, RetirementError.HeirUnavailable),
        refreshed == 0,
      )
    },
    test("a cell that is not closed any more, or is not registered, is not deleted by the retirement") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.succeedsWith(exported(None, 0))
        _ <- env.topology.getCells.succeedsWith(Vector(cell(from, CellState.Open), cell(heir, CellState.Open)))
        processor <- env.processor
        _ <- processor.drive(retirement)
        _ <- env.topology.getCells.succeedsWith(Vector(cell(heir, CellState.Open)))
        _ <- processor.drive(retirement)
      yield assertTrue(
        env.topology.retireCell.calls.isEmpty,
        env.repo.failed.calls.map(_._3) == List(RetirementError.DeleteFailed, RetirementError.CellUnavailable),
      )
    },
    test("a pass copies at most a bounded number of batches, so that a retirement of a huge cell does not hold the instance; the next pass goes on") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.client.exportTombstones.succeedsWith(exported(Some("t:AQID"), 1))
        processor <- env.processor
        _ <- processor.drive(retirement)
      yield assertTrue(
        env.client.exportTombstones.calls.size == CellRetirementProcessor.MaxBatchesPerPass,
        env.topology.retireCell.calls.isEmpty,
        env.repo.failed.calls.isEmpty,
      )
    },
    test("a pass takes what is due under a lease, drives each, and a retirement that cannot be driven does not stop the others") {
      val env = Env()
      val other = retirement.copy(id = UUID.fromString("00000000-0000-7000-8000-0000000000c2"), cellId = CellId("kz-3"))
      for
        _ <- env.ready
        _ <- env.repo.claimDue.succeedsWith(Vector(retirement, other))
        _ <- env.client.exportTombstones.returnsZIO(call =>
          if call._1 == from then ZIO.die(RuntimeException("boom")) else ZIO.succeed(exported(None, 0)),
        )
        processor <- env.processor
        any <- processor.processOnce
      yield assertTrue(
        any,
        env.repo.claimDue.calls.map(call => (call._2, call._3)) == List((settings.batchSize, settings.lease)),
        env.client.exportTombstones.calls.map(_._1).toSet == Set(from, CellId("kz-3")),
      )
    },
    test("a pass over nothing says so, and a store that cannot be read is not a crash of the loop") {
      val env = Env()
      for
        _ <- env.repo.claimDue.succeedsWith(Vector.empty)
        processor <- env.processor
        none <- processor.processOnce
        _ <- env.repo.claimDue.failsWith(RuntimeException("db down"))
        broken <- processor.processOnce
      yield assertTrue(!none, !broken)
    },
  ) @@ TestAspect.silentLogging
