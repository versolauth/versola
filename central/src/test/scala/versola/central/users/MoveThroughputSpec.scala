package versola.central.users

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.configuration.topology.{
  CellId,
  CellRecord,
  CellState,
  PartitionId,
  PartitionRecord,
  RegionId,
  RegionRecord,
  TopologyRepository,
}
import versola.util.SecureRandom
import versola.util.audit.{AuditDraft, AuditEvents}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** How fast a draining cell is emptied (versolauth/versola#557): the loops of [[UserMoveProcessor]] and [[CellDrain]] as services, on the test clock, with cells
  * whose every call takes the same time. The poll interval is an hour in most of these cases, so a move that is taken up, finished or replaced by the next one
  * within the time its calls take shows that nothing waited for a poll. */
object MoveThroughputSpec extends ZIOSpecDefault, ZIOStubs:

  private val kz = PartitionRecord(PartitionId("kz"))
  private val almaty = RegionRecord(RegionId("almaty"), kz.id)
  private val source = CellId("kz-1")
  private val target = CellId("kz-2")
  private val envelope = AuthClient.DepartureExport("envelope", "digest", Instant.parse("2026-12-14T10:00:00Z"))

  /** What one call of central to a cell takes. */
  private val call = 100.millis

  /** A move makes six calls: the departure, the export, the arrival, the export again before the flip, the keep and the completion. */
  private val callsPerMove = 6

  private def cell(id: CellId, state: CellState) =
    CellRecord(id, almaty.id, s"http://$id.internal:9003", s"http://$id.internal:9007", None, Nil, state, 100, Nil)

  private def user(n: Int) = UserId(UUID.fromString(f"00000000-0000-0000-0000-$n%012d"))

  private object NoAudit extends AuditEvents:
    override def record(draft: AuditDraft) = ZIO.unit
    override def recordBestEffort(draft: AuditDraft) = ZIO.unit

  /** One instance of central: its own processor, drain loop and cells' clients, over the moves every instance shares. */
  private final class Instance(
      val client: Stub[AuthClient],
      val processor: UserMoveProcessor.Live,
      val drain: CellDrain.Live,
      val signals: MoveSignals,
  ):
    def run: URIO[Scope, Unit] = drain.start() *> processor.start()

  private def instance(moves: InMemoryUserMoves, settings: UserMoveSettings, failArrival: Boolean): UIO[Instance] =
    val client = stub[AuthClient]
    val topology = stub[TopologyRepository]
    val rebalances = stub[CellRebalanceRepository]
    for
      _ <- client.depart.returnsZIO(_ => ZIO.sleep(call))
      _ <- client.exportDeparture.returnsZIO(_ => ZIO.sleep(call).as(envelope))
      _ <- client.departureDigest.returnsZIO(_ => ZIO.sleep(call).as(envelope.digest))
      _ <- if failArrival then client.arrive.returnsZIO(_ => ZIO.sleep(call) *> ZIO.fail(AuthClient.CellRefused(503, None)))
      else client.arrive.returnsZIO(_ => ZIO.sleep(call))
      _ <- client.keepArrival.returnsZIO(_ => ZIO.sleep(call))
      _ <- client.completeDeparture.returnsZIO(_ => ZIO.sleep(call))
      _ <- client.cancelDeparture.succeedsWith(())
      _ <- client.discardArrival.succeedsWith(())
      _ <- topology.getCells.succeedsWith(Vector(cell(source, CellState.Draining), cell(target, CellState.Open)))
      _ <- topology.getRegions.succeedsWith(Vector(almaty))
      _ <- rebalances.running.succeedsWith(Vector.empty)
      fingerprints <- FakeCellFingerprints.agreeing
      random <- ZIO.service[SecureRandom].provide(SecureRandom.live)
      signals <- MoveSignals.make
      processorFiber <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
      drainFiber <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
      lastStarted <- Ref.make(Map.empty[CellId, UserId])
      transfers <- TransferBudget.make(settings)
    yield Instance(
      client = client,
      processor = UserMoveProcessor.Live(
        settings = settings,
        repo = moves,
        client = client,
        fingerprints = fingerprints,
        audit = NoAudit,
        signals = signals,
        fiberRef = processorFiber,
        transfers = transfers,
      ),
      drain = CellDrain.Live(settings, topology, moves, rebalances, fingerprints, random, signals, drainFiber, lastStarted),
      signals = signals,
    )

  /** The test clock has nothing left to wake and the fibers that were woken have run on to their next sleep: the number of sleeps does not change over a few
    * short real pauses. */
  private val settled: UIO[Unit] =
    def stable(last: Int, same: Int): UIO[Unit] =
      live(ZIO.sleep(3.millis)) *> TestClock.sleeps.map(_.size).flatMap: now =>
        if now == last && same >= 2 then ZIO.unit else stable(now, if now == last then same + 1 else 0)
    stable(-1, 0)

  /** Moves the clock one call at a time until `finished` holds. @return how many calls' worth of time it took, and the most moves out of the source that
    * were unfinished at once */
  private def advanceUntil(moves: InMemoryUserMoves, finished: UIO[Boolean], limit: Int): UIO[(Int, Long)] =
    def loop(steps: Int, peak: Long): UIO[(Int, Long)] =
      settled *> moves.unfinishedFromCounts.map(_.getOrElse(source, 0L)).orDie.flatMap: open =>
        finished.flatMap:
          case true => ZIO.succeed((steps, math.max(peak, open)))
          case false if steps >= limit => ZIO.succeed((steps, math.max(peak, open)))
          case false => TestClock.adjust(call) *> loop(steps + 1, math.max(peak, open))
    loop(0, 0L)

  private def done(moves: InMemoryUserMoves, users: Int): UIO[Boolean] =
    moves.list(None, Some(MovePhase.Done), users + 1).map(_.size >= users).orDie

  private def drainOf(users: Int, parallel: Int, instances: Int) =
    ZIO.scoped:
      val settings = UserMoveSettings().copy(parallel = parallel, pollInterval = 1.hour)
      for
        moves <- InMemoryUserMoves.make
        _ <- ZIO.foreachDiscard(1 to users)(n => moves.place(user(n), Some(source)))
        rigs <- ZIO.foreach(1 to instances)(_ => instance(moves, settings, failArrival = false))
        _ <- ZIO.foreachDiscard(rigs)(_.run)
        result <- advanceUntil(moves, done(moves, users), limit = users * callsPerMove)
        directory <- ZIO.foreach(1 to users)(n => moves.cellOf(user(n)))
      yield (result._1, result._2, directory.forall(_.contains(target)))

  def spec = suite("the speed of a drain")(
    test("a move that was started is taken up and driven to its end within the time its calls take, with no poll") {
      ZIO.scoped:
        for
          moves <- InMemoryUserMoves.make
          rig <- instance(moves, UserMoveSettings().copy(pollInterval = 1.hour), failArrival = false)
          _ <- rig.run
          _ <- settled
          now <- Clock.instant
          _ <- moves.place(user(1), Some(source))
          _ <- moves.start(
            UserMove(
              userId = user(1),
              fromCell = source,
              toCell = target,
              phase = MovePhase.Leaving,
              startedAt = now,
              updatedAt = now,
              attempts = 0,
              error = None,
              reason = MoveReason.Admin,
              notBefore = now,
              departedAt = None,
              moveId = UUID.fromString("00000000-0000-7000-8000-0000000000a1"),
              digest = None,
              liveAt = None,
              failures = 0,
            ),
          )
          _ <- rig.signals.workDue
          result <- advanceUntil(moves, done(moves, 1), limit = 20)
          elapsed <- Clock.instant.map(at => java.time.Duration.between(now, at))
        yield assertTrue(
          result._1 == callsPerMove,
          elapsed == java.time.Duration.ofMillis(call.toMillis * callsPerMove),
          rig.client.depart.calls.size == 1,
          rig.client.completeDeparture.calls.size == 1,
        )
    },
    test("a drain of N users with P moves at a time takes about N / P move times, not N polls: the freed slot is filled at once") {
      drainOf(users = 48, parallel = 12, instances = 1).map: (steps, peak, moved) =>
        val rounds = 48 / 12
        assertTrue(
          moved,
          // four rounds of six calls; a quarter more for the time a loop takes to be woken
          steps >= rounds * callsPerMove,
          steps <= rounds * callsPerMove * 5 / 4 + 2,
          peak <= 12L,
        )
    },
    test("the time a drain takes follows P: a third of the slots take three times as long") {
      for
        wide <- drainOf(users = 48, parallel = 12, instances = 1)
        narrow <- drainOf(users = 48, parallel = 4, instances = 1)
      yield assertTrue(narrow._3, narrow._1 >= 3 * wide._1 * 8 / 10, narrow._1 <= 3 * wide._1 * 12 / 10 + 2, narrow._2 <= 4L)
    },
    test("two instances of central drain a cell no faster than P at a time: the cap is the store's, and the unfinished moves never pass it") {
      drainOf(users = 48, parallel = 12, instances = 2).map: (steps, peak, moved) =>
        assertTrue(moved, peak <= 12L, steps >= (48 / 12) * callsPerMove)
    },
    test("a step that fails is tried again after its backoff and not before, however often the loops are woken") {
      ZIO.scoped:
        val settings = UserMoveSettings().copy(parallel = 4, pollInterval = 1.second)
        for
          moves <- InMemoryUserMoves.make
          _ <- moves.place(user(1), Some(source))
          rig <- instance(moves, settings, failArrival = true)
          _ <- rig.run
          // the departure, the export and the first arrival, which fails: 3 calls
          _ <- advanceUntil(moves, ZIO.succeed(false), limit = 3)
          first <- moves.find(user(1))
          firstArrivals = rig.client.arrive.calls.size
          // the failure was at 0.3 s and its backoff is 2 seconds: at 1.8 s the move has been left alone, though the failed pass woke the loops and they poll every second
          _ <- advanceUntil(moves, ZIO.succeed(false), limit = 15)
          within <- moves.find(user(1))
          withinArrivals = rig.client.arrive.calls.size
          // at 3.3 s the backoff has run out and a poll has come
          _ <- advanceUntil(moves, ZIO.succeed(false), limit = 15)
          later <- moves.find(user(1))
        yield assertTrue(
          firstArrivals == 1,
          first.map(m => (m.phase, m.attempts)).contains((MovePhase.Exported, 1)),
          withinArrivals == 1,
          within.exists(_.notBefore.isAfter(first.get.updatedAt)),
          // after the backoff and a poll the arrival is asked again, and fails again: a second attempt is counted
          rig.client.arrive.calls.size >= 2,
          later.exists(_.attempts >= 2),
        )
    },
  )
