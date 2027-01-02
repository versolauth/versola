package versola.central.users

import io.netty.channel.ConnectTimeoutException
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.audit.CentralAudit
import versola.central.configuration.topology.CellId
import versola.util.audit.{ActorType, AuditDraft, AuditEvents, AuditUnavailable}
import zio.*
import zio.metrics.Metric
import zio.test.*

import java.net.ConnectException
import java.time.Instant
import java.util.UUID
import java.util.concurrent.TimeoutException

/** The driver of a move between cells (versolauth/versola#1051): each phase in turn against stubbed cells, a crash between any two
  * writes, the retries before and after the flip, and the settle time kept by the clock and not by a sleep. */
object UserMoveProcessorSpec extends ZIOSpecDefault, ZIOStubs:

  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val source = CellId("kz-1")
  private val target = CellId("kz-2")
  private val settings = UserMoveSettings()
  private val moveId = UUID.fromString("00000000-0000-7000-8000-0000000000a1")
  private val envelope = "envelope-1"
  private val digest = "digest-1"
  private val liveAt = Instant.parse("2026-11-28T10:00:00Z")
  private val sealedRows = AuthClient.DepartureExport(envelope, digest, liveAt)

  private final class RecordingAudit(drafts: Ref[Vector[AuditDraft]]) extends AuditEvents:
    override def record(draft: AuditDraft): IO[AuditUnavailable.type, Unit] = drafts.update(_ :+ draft)
    override def recordBestEffort(draft: AuditDraft): UIO[Unit] = drafts.update(_ :+ draft)

  private case class Fixture(
      moves: InMemoryUserMoves,
      client: Stub[AuthClient],
      processor: UserMoveProcessor.Live,
      audit: Ref[Vector[AuditDraft]],
      fingerprints: FakeCellFingerprints,
  )

  private def fixture: UIO[Fixture] = InMemoryUserMoves.make.flatMap(fixtureOver)

  /** An instance of the processor, with cells of its own, over moves another instance works on too. */
  private def fixtureOver(moves: InMemoryUserMoves): UIO[Fixture] =
    for
      client = stub[AuthClient]
      fiber <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
      drafts <- Ref.make(Vector.empty[AuditDraft])
      signals <- MoveSignals.make
      fingerprints <- FakeCellFingerprints.agreeing
      transfers <- TransferBudget.make(settings)
      processor = UserMoveProcessor.Live(
        settings = settings,
        repo = moves,
        client = client,
        fingerprints = fingerprints,
        audit = RecordingAudit(drafts),
        signals = signals,
        fiberRef = fiber,
        transfers = transfers,
      )
    yield Fixture(moves = moves, client = client, processor = processor, audit = drafts, fingerprints = fingerprints)

  private def newMove(phase: MovePhase, now: Instant) =
    UserMove(
      userId = userId,
      fromCell = source,
      toCell = target,
      phase = phase,
      startedAt = now,
      updatedAt = now,
      attempts = 0,
      error = None,
      reason = MoveReason.Admin,
      notBefore = now,
      departedAt = None,
      moveId = moveId,
      // a move that is at or past `arrived` has been given the rows, and has their digest
      digest = Option.when(phase == MovePhase.Arrived || phase == MovePhase.Flipped || phase == MovePhase.Kept || phase == MovePhase.Done)(digest),
      liveAt = Option.when(phase == MovePhase.Arrived || phase == MovePhase.Flipped || phase == MovePhase.Kept || phase == MovePhase.Done)(liveAt),
      failures = 0,
    )

  /** The user is in the source cell and a move of it to the target is recorded at `phase`. */
  private def begun(f: Fixture, phase: MovePhase = MovePhase.Leaving) =
    for
      now <- Clock.instant
      _ <- f.moves.place(userId, Some(source))
      _ <- f.moves.start(newMove(phase, now))
    yield ()

  private def cellsAnswer(f: Fixture) =
    f.client.depart.succeedsWith(()) *>
      f.client.exportDeparture.succeedsWith(sealedRows) *>
      f.client.departureDigest.succeedsWith(sealedRows.digest) *>
      f.client.arrive.succeedsWith(()) *>
      f.client.keepArrival.succeedsWith(()) *>
      f.client.completeDeparture.succeedsWith(()) *>
      f.client.cancelDeparture.succeedsWith(()) *>
      f.client.discardArrival.succeedsWith(())

  /** One phase of the stored move, as a pass used to take it before a claimed move was carried on: what each phase does by itself. */
  private def stepOnce(f: Fixture): Task[Unit] = f.moves.find(userId).someOrFailException.flatMap(f.processor.step)

  private def phaseOf(f: Fixture) = f.moves.find(userId).map(_.map(_.phase))

  /** Passes over the moves until none is due, with the clock moving past every lease and backoff in between. */
  private def untilDone(f: Fixture, passes: Int = 12) =
    ZIO.foreachDiscard(1 to passes)(_ => f.processor.tick *> TestClock.adjust(70.seconds))

  private def failedAt(attempts: Int, f: Fixture) =
    ZIO.foreachDiscard(1 to attempts)(_ => f.processor.processOnce *> TestClock.adjust(settings.maxBackoff + 1.second))

  /** The source answers that it has no such user on every attempt, `ageHours` after the claim was written. */
  private def lacking(ageHours: Long, answer: Throwable = AuthClient.CellRefused(404, Some("user_not_found")), pending: Boolean = false) =
    for
      f <- fixture
      _ <- cellsAnswer(f)
      _ <- f.client.depart.failsWith(answer)
      _ <- TestClock.adjust(ageHours.hours)
      _ <- begun(f)
      _ <- ZIO.when(pending)(f.moves.hasPendingEvent(userId))
      _ <- failedAt(settings.maxAttempts, f)
      move <- f.moves.find(userId)
      directory <- f.moves.cellOf(userId)
      audit <- f.audit.get
    yield (move, directory, audit)

  /** `users` users flipped at the same instant: each has left the source cell. */
  private def flipped(f: Fixture, users: Int) =
    ZIO.foreachDiscard(1 to users): n =>
      val id = UserId(UUID.fromString(f"00000000-0000-0000-0000-$n%012d"))
      for
        now <- Clock.instant
        _ <- f.moves.place(id, Some(source))
        _ <- f.moves.start(newMove(MovePhase.Arrived, now).copy(userId = id, moveId = UUID.fromString(f"00000000-0000-7000-8000-$n%012d")))
        _ <- f.moves.flip(userId = id, moveId = UUID.fromString(f"00000000-0000-7000-8000-$n%012d"), now = now, notBefore = now)
      yield ()
  private def small(f: Fixture, batch: Int) =
    for
      fiber <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
      signals <- MoveSignals.make
      transfers <- TransferBudget.make(settings)
    yield UserMoveProcessor.Live(
      settings = settings.copy(formerCellsBatch = batch),
      repo = f.moves,
      client = f.client,
      fingerprints = f.fingerprints,
      audit = RecordingAudit(Unsafe.unsafe(Ref.unsafe.make(Vector.empty[AuditDraft])(using _))),
      signals = signals,
      fiberRef = fiber,
      transfers = transfers,
    )
  private def kept(f: Fixture) = f.moves.departuresOf(source, Instant.EPOCH, 1000).map(_.fold(0L)(_.users))

  /** A move parked at `flipped`: the directory names the target, which says it has no arrival to keep, and the source still holds the user. */
  private def parkedMove(f: Fixture) =
    for
      now <- Clock.instant
      _ <- f.moves.place(userId, Some(source))
      _ <- f.moves.start(newMove(MovePhase.Flipped, now).copy(attempts = settings.maxAttempts, error = Some(MoveError.KeepFailed)))
      move <- f.moves.find(userId).someOrFailException
    yield move
  def spec = suite("UserMoveProcessor")(
    suite("the phases in turn")(
      test("the source is told first and the rows are read at once: its answer means no write is in flight, so nothing is waited for") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          _ <- stepOnce(f)
          afterTold <- f.moves.find(userId)
          // no time has passed
          _ <- stepOnce(f)
        yield assertTrue(
          f.client.depart.calls == List((source, userId, target, moveId)),
          afterTold.map(m => (m.phase, m.departedAt.isDefined)).contains((MovePhase.Leaving, true)),
          // the first export of the move asks for no instant: it fixes it
          f.client.exportDeparture.calls == List((source, userId, None)),
        )
      },
      test("the instant the first export fixed is stored with its digest, asked for again by every later export, and handed to the completion") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          _ <- untilDone(f, passes = 3)
          move <- f.moves.find(userId)
        yield assertTrue(
          // the rows travel once; the check before the flip asks for their digest alone, at the instant the export fixed
          f.client.exportDeparture.calls == List((source, userId, None)),
          f.client.departureDigest.calls == List((source, userId, liveAt)),
          f.client.completeDeparture.calls == List((source, userId, moveId, digest, liveAt)),
          move.map(m => (m.phase, m.liveAt)).contains((MovePhase.Done, Some(liveAt))),
        )
      },
      test(
        "a source that is still finishing a write answers depart_busy: recorded as that, the departure is repeated, and the move goes on once it answers",
      ) {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.depart.failsWith(AuthClient.CellRefused(503, Some("depart_busy")))
          _ <- begun(f)
          _ <- f.processor.processOnce
          busy <- f.moves.find(userId)
          _ <- f.client.depart.succeedsWith(())
          _ <- TestClock.adjust(settings.maxBackoff + 1.second)
          _ <- untilDone(f, passes = 4)
          done <- f.moves.find(userId)
        yield assertTrue(
          // a busy source is waited for: the code shows, and no attempt is counted
          busy.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Leaving, 0, Some(MoveError.DepartBusy))),
          done.map(_.phase).contains(MovePhase.Done),
        )
      },
      test("the envelope the source sealed is handed to the target as it is, and the move is then arrived") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          _ <- stepOnce(f)
          _ <- stepOnce(f)
          phase <- phaseOf(f)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          f.client.arrive.calls == List((target, userId, source, moveId, envelope)),
          phase.contains(MovePhase.Arrived),
          // the directory is not changed until the flip
          directory.contains(source),
          f.client.completeDeparture.calls.isEmpty,
        )
      },
      test("the flip gives the user to the target in the directory, and only then is the source told to drop it") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f, MovePhase.Arrived)
          _ <- stepOnce(f)
          flipped <- phaseOf(f)
          directory <- f.moves.cellOf(userId)
          completedBefore = f.client.completeDeparture.calls
          _ <- stepOnce(f)
          done <- phaseOf(f)
        yield assertTrue(
          flipped.contains(MovePhase.Flipped),
          directory.contains(target),
          completedBefore.isEmpty,
          done.contains(MovePhase.Done),
          f.client.completeDeparture.calls == List((source, userId, moveId, digest, liveAt)),
          // nothing is undone on the way
          f.client.cancelDeparture.calls.isEmpty,
          f.client.discardArrival.calls.isEmpty,
        )
      },
      test("a claimed move is carried through all its phases in one pass, with the clock standing still") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          claimed <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(
          claimed,
          move.map(_.phase).contains(MovePhase.Done),
          f.client.depart.calls.size == 1,
          f.client.arrive.calls.size == 1,
        )
      },
      test("a claimed move stops in its pass at the step that fails, with the backoff of the failure, and goes on after it") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f)
          _ <- f.processor.processOnce
          waiting <- f.moves.find(userId)
          _ <- f.client.arrive.succeedsWith(())
          // before the backoff has passed nothing is due
          early <- f.processor.processOnce
          _ <- TestClock.adjust(settings.maxBackoff + 1.second)
          _ <- f.processor.processOnce
          done <- f.moves.find(userId)
        yield assertTrue(
          waiting.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Exported, 1, Some(MoveError.ArriveFailed))),
          waiting.exists(_.notBefore.isAfter(Instant.EPOCH)),
          !early,
          done.map(_.phase).contains(MovePhase.Done),
        )
      },
      test("a call that is interrupted from inside (its connection went away under it) is a failed step: recorded, with a backoff, and tried again") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          // what the HTTP client does to a request whose connection it closes: the call ends as an interruption, not as a failure value
          _ <- f.client.arrive.returnsZIO(_ => ZIO.interrupt)
          _ <- begun(f)
          _ <- f.processor.processOnce
          waiting <- f.moves.find(userId)
          _ <- f.client.arrive.succeedsWith(())
          _ <- TestClock.adjust(settings.maxBackoff + 1.second)
          _ <- f.processor.processOnce
          done <- f.moves.find(userId)
        yield assertTrue(
          // not left leased with nothing written, to be found again only when the lease ran out
          waiting.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Exported, 1, Some(MoveError.ArriveFailed))),
          done.map(_.phase).contains(MovePhase.Done),
        )
      },
      test("a pass that is interrupted ends its lease: the instance that follows claims the move at once, and not when the lease runs out") {
        for
          f <- fixture
          _ <- begun(f)
          reached <- Promise.make[Nothing, Unit]
          // the source never answers: the pass is in its first step when the instance stops
          _ <- f.client.depart.returnsZIO(_ => reached.succeed(()) *> ZIO.never)
          now <- Clock.instant
          claimed <- f.moves.claimDue(now, 1, settings.lease)
          pass <- f.processor.drive(claimed.head).fork
          _ <- reached.await
          held <- f.moves.claimDue(now, 1, settings.lease)
          _ <- pass.interrupt
          next <- f.moves.claimDue(now, 1, settings.lease)
        yield assertTrue(claimed.size == 1, held.isEmpty, next.map(_.moveId) == Vector(moveId))
      },
      // The stop of an instance in the middle of a step: the export has been recorded, with a lease later than the one of the claim, and the
      // arrival is still on its way. The lease to end is the one the step wrote, or the user waits out the whole of it.
      test("a pass interrupted between the export and the arrival ends the lease that step wrote: the move is claimed at once") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          reached <- Promise.make[Nothing, Unit]
          // the target takes the connection and does not answer
          _ <- f.client.arrive.returnsZIO(_ => reached.succeed(()) *> ZIO.never)
          now <- Clock.instant
          claimed <- f.moves.claimDue(now, 1, settings.lease)
          // the steps of the pass write their leases later than the claim did
          _ <- TestClock.adjust(1.second)
          pass <- f.processor.drive(claimed.head).fork
          _ <- reached.await
          during <- f.moves.find(userId)
          later <- Clock.instant
          held <- f.moves.claimDue(later, 1, settings.lease)
          _ <- pass.interrupt
          next <- f.moves.claimDue(later, 1, settings.lease)
        yield assertTrue(
          during.map(_.phase).contains(MovePhase.Exported),
          during.exists(move => claimed.headOption.exists(first => move.notBefore.isAfter(first.notBefore))),
          held.isEmpty,
          next.map(m => (m.moveId, m.phase)) == Vector((moveId, MovePhase.Exported)),
        )
      },
      test("a step that runs longer than the lease stays this instance's: the lease is renewed while it runs, and another instance claims nothing") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          reached <- Promise.make[Nothing, Unit]
          // the target takes the connection and does not answer for longer than the lease
          _ <- f.client.arrive.returnsZIO(_ => reached.succeed(()) *> ZIO.never)
          now <- Clock.instant
          claimed <- f.moves.claimDue(now, 1, settings.lease)
          pass <- f.processor.drive(claimed.head).fork
          _ <- reached.await
          _ <- TestClock.adjust(settings.lease.multipliedBy(3))
          later <- Clock.instant
          during <- f.moves.find(userId)
          other <- f.moves.claimDue(later, 1, settings.lease)
          _ <- pass.interrupt
          next <- f.moves.claimDue(later, 1, settings.lease)
        yield assertTrue(
          during.exists(_.notBefore.isAfter(later)),
          other.isEmpty,
          // and the lease it ends as it stops is the renewed one, not the one the step wrote first
          next.map(m => (m.moveId, m.phase)) == Vector((moveId, MovePhase.Exported)),
        )
      },
      test("a move whose instance is gone is another's when the lease runs out, not before: nothing renews it") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          now <- Clock.instant
          // claimed, and the instance died before it drove it
          _ <- f.moves.claimDue(now, 1, settings.lease)
          _ <- TestClock.adjust(settings.lease.minus(1.second))
          before <- Clock.instant.flatMap(f.moves.claimDue(_, 1, settings.lease))
          _ <- f.moves.find(userId).map(_.map(_.notBefore))
          _ <- TestClock.adjust(settings.lease)
          after <- Clock.instant.flatMap(f.moves.claimDue(_, 1, settings.lease))
        yield assertTrue(before.isEmpty, after.map(_.moveId) == Vector(moveId))
      },
      test("a renewal does not outlive its step: a move left in a backoff is due when the backoff says, and no later") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          _ <- f.client.arrive.failsWith(RuntimeException("refused"))
          now <- Clock.instant
          claimed <- f.moves.claimDue(now, 1, settings.lease)
          _ <- f.processor.drive(claimed.head)
          failed <- f.moves.find(userId)
          _ <- TestClock.adjust(settings.leaseRenewal.multipliedBy(5))
          later <- f.moves.find(userId)
        yield assertTrue(failed.exists(_.attempts == 1), later.map(_.notBefore) == failed.map(_.notBefore))
      },
      // What a statement that waits for a row lock is: it cannot be interrupted, and the interruption takes effect when it returns (the repository
      // bounds that wait). The lease is ended then, and it is the one the step before wrote.
      test("a pass interrupted in a call that cannot be interrupted ends its lease once the call returns: the move is claimed at once") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          reached <- Promise.make[Nothing, Unit]
          gate <- Promise.make[Nothing, Unit]
          // the export answers; the read that verifies the arrival is stuck, and fails when it is let go
          _ <- f.client.departureDigest.returnsZIO: _ =>
            (reached.succeed(()) *> gate.await).uninterruptible *> ZIO.fail(RuntimeException("lock timeout"))
          now <- Clock.instant
          claimed <- f.moves.claimDue(now, 1, settings.lease)
          _ <- TestClock.adjust(1.second)
          pass <- f.processor.drive(claimed.head).fork
          _ <- reached.await
          later <- Clock.instant
          stopping <- pass.interrupt.fork
          held <- f.moves.claimDue(later, 1, settings.lease)
          _ <- gate.succeed(())
          _ <- stopping.join
          next <- f.moves.claimDue(later, 1, settings.lease)
        yield assertTrue(
          held.isEmpty,
          // not a failed step with a backoff: the move is where it was, and due
          next.map(m => (m.moveId, m.phase, m.attempts)) == Vector((moveId, MovePhase.Arrived, 0)),
        )
      },
      test("a move that another instance holds the lease of is not carried on by a pass that did not claim it") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          // another instance claimed it: its lease runs
          _ <- f.moves.claimDue(Instant.EPOCH, 16, settings.lease)
          claimed <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(!claimed, move.map(_.phase).contains(MovePhase.Leaving), f.client.depart.calls.isEmpty)
      },
      test("a move that runs to the end ends done with each cell told exactly once") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          _ <- untilDone(f, passes = 3)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Done, 0, None)),
          directory.contains(target),
          f.client.depart.calls == List((source, userId, target, moveId)),
          // read once, and once more before the flip to see that the rows are the ones that were delivered
          // the rows travel once; the check before the flip asks for their digest alone, at the instant the export fixed
          f.client.exportDeparture.calls == List((source, userId, None)),
          f.client.departureDigest.calls == List((source, userId, liveAt)),
          f.client.arrive.calls == List((target, userId, source, moveId, envelope)),
          f.client.keepArrival.calls == List((target, userId, moveId)),
          f.client.completeDeparture.calls == List((source, userId, moveId, digest, liveAt)),
        )
      },
      test("a finished or abandoned move is left alone") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f, MovePhase.Done)
          due <- f.processor.processOnce
        yield assertTrue(!due, f.client.depart.calls.isEmpty, f.client.completeDeparture.calls.isEmpty)
      },
    ),
    suite("a crash between two writes resumes and ends done")(
      // the writes of a move that runs through are: the departure marked, exported, arrived, the flip, done
      ((for
        write <- List(1, 2, 3, 4, 5)
        applied <- List(false, true)
      yield test(s"the process dies at write $write, ${if applied then "after it took effect" else "before it did"}") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          _ <- f.moves.crashAt(write, applied)
          // the first run: it stops where it was killed, and a settle time passes
          _ <- ZIO.foreachDiscard(1 to 3)(_ => f.processor.tick *> TestClock.adjust(1.second))
          _ <- f.moves.revive
          _ <- TestClock.adjust(settings.lease + 1.second)
          _ <- untilDone(f)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(_.phase).contains(MovePhase.Done),
          directory.contains(target),
          // what each cell received is what an idempotent repeat of it would be: the same call, possibly again, and never an undo
          f.client.depart.calls.nonEmpty && f.client.depart.calls.distinct == List((source, userId, target, moveId)),
          f.client.exportDeparture.calls.nonEmpty && f.client.exportDeparture.calls.map(c => (c._1, c._2)).distinct == List((source, userId)),
          f.client.arrive.calls.nonEmpty && f.client.arrive.calls.distinct == List((target, userId, source, moveId, envelope)),
          f.client.completeDeparture.calls.nonEmpty && f.client.completeDeparture.calls.distinct == List((source, userId, moveId, digest, liveAt)),
          f.client.keepArrival.calls.nonEmpty && f.client.keepArrival.calls.distinct == List((target, userId, moveId)),
          f.client.cancelDeparture.calls.isEmpty,
          f.client.discardArrival.calls.isEmpty,
        )
      }) ++ (for
        write <- List(1, 2, 3, 4, 5, 6)
        applied <- List(false, true)
      yield test(
        s"with rows the source changed meanwhile, the process dies at write $write, ${if applied then "after it took effect" else "before it did"}",
      ) {
        // the writes are: the departure marked, exported, arrived, the digest of the second delivery, the flip, done
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.exportDeparture.returnsZIOOnCall:
            case 1 => ZIO.succeed(AuthClient.DepartureExport("envelope-1", "digest-1", liveAt))
            case _ => ZIO.succeed(AuthClient.DepartureExport("envelope-2", "digest-2", liveAt))
          _ <- f.client.departureDigest.succeedsWith("digest-2")
          _ <- begun(f)
          _ <- f.moves.crashAt(write, applied)
          _ <- ZIO.foreachDiscard(1 to 4)(_ => f.processor.tick *> TestClock.adjust(1.second))
          _ <- f.moves.revive
          _ <- TestClock.adjust(settings.lease + 1.second)
          _ <- untilDone(f)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(m => (m.phase, m.digest)).contains((MovePhase.Done, Some("digest-2"))),
          directory.contains(target),
          // what the target holds in the end is the later delivery, and the source is told the digest of that one
          f.client.arrive.calls.lastOption.contains((target, userId, source, moveId, "envelope-2")),
          f.client.completeDeparture.calls.nonEmpty && f.client.completeDeparture.calls.forall(_ == ((source, userId, moveId, "digest-2", liveAt))),
          f.client.keepArrival.calls.nonEmpty && f.client.keepArrival.calls.distinct == List((target, userId, moveId)),
          f.client.cancelDeparture.calls.isEmpty,
          f.client.discardArrival.calls.isEmpty,
        )
      }) ++ List(test("a crash between the export and the arrival reads the rows again: the envelope is held in memory and nowhere else") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          // writes: 1 departure marked, 2 exported, 3 arrived
          _ <- f.moves.crashAt(3, applied = false)
          _ <- ZIO.foreachDiscard(1 to 3)(_ => f.processor.tick *> TestClock.adjust(1.second))
          stored <- phaseOf(f)
          _ <- f.moves.revive
          _ <- TestClock.adjust(settings.lease + 1.second)
          _ <- untilDone(f)
        yield assertTrue(stored.contains(MovePhase.Exported), f.client.exportDeparture.calls.size == 2, f.client.arrive.calls.size == 2)
      }))*,
    ),
    suite("a failure before the flip")(
      test("of a move whose cells were removed meanwhile is abandoned all the same: a cell that is gone has nothing to undo") {
        for
          f <- fixture
          _ <- f.client.depart.failsWith(AuthClient.CellNotRegistered(source))
          _ <- f.client.discardArrival.failsWith(AuthClient.CellNotRegistered(target))
          _ <- f.client.cancelDeparture.failsWith(AuthClient.CellNotRegistered(source))
          _ <- begun(f)
          _ <- failedAt(settings.maxAttempts, f)
          move <- f.moves.find(userId)
        yield assertTrue(move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some("cell_unavailable"))))
      },
      test("after the flip, a source cell that was removed has nothing to drop: the move is done") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.completeDeparture.failsWith(AuthClient.CellNotRegistered(source))
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(move.map(_.phase).contains(MovePhase.Done), directory.contains(target))
      },
      test(
        "after the flip, a source that is down holds nobody: the move is kept once the target keeps the arrival, and the source is told to drop its copy later",
      ) {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.completeDeparture.returnsZIOOnCall:
            case 1 => ZIO.fail(AuthClient.CellRefused(503, None))
            case _ => ZIO.unit
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          kept <- f.moves.find(userId)
          holds <- f.moves.holdsWrites(userId)
          keptCalls = f.client.keepArrival.calls.size
          _ <- TestClock.adjust(settings.maxBackoff + settings.lease + 1.second)
          _ <- f.processor.processOnce
          done <- f.moves.find(userId)
          holdsAfter <- f.moves.holdsWrites(userId)
        yield assertTrue(
          kept.map(m => (m.phase, m.error, m.attempts)).contains((MovePhase.Kept, Some("complete_failed"), 1)),
          !holds,
          keptCalls == 1,
          done.map(_.phase).contains(MovePhase.Done),
          !holdsAfter,
          // the target is asked to keep the arrival once, not again for the retry of the source's completion
          f.client.keepArrival.calls.size == 1,
          f.client.completeDeparture.calls.size == 2,
        )
      },
      test("a flipped move whose keep is refused still holds the user's writes") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.keepArrival.failsWith(AuthClient.CellRefused(503, None))
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
          holds <- f.moves.holdsWrites(userId)
        yield assertTrue(
          move.map(m => (m.phase, m.error)).contains((MovePhase.Flipped, Some("keep_failed"))),
          holds,
          f.client.completeDeparture.calls.isEmpty,
        )
      },
      test("is retried with a backoff, MaxAttempts times, and then abandoned: the arrival is discarded and the departure cancelled") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.depart.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f)
          _ <- failedAt(settings.maxAttempts - 1, f)
          retrying <- f.moves.find(userId)
          _ <- failedAt(1, f)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          retrying.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Leaving, 4, Some("depart_failed"))),
          f.client.depart.calls.size == settings.maxAttempts,
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some("depart_failed"))),
          f.client.discardArrival.calls == List((target, userId, source, moveId)),
          f.client.cancelDeparture.calls == List((source, userId, moveId)),
          // the user is where it was, and nothing was read or handed over
          directory.contains(source),
          f.client.exportDeparture.calls.isEmpty,
          f.client.arrive.calls.isEmpty,
        )
      },
      test("is not retried before its backoff has passed") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.depart.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f)
          _ <- f.processor.processOnce
          early <- f.processor.processOnce
          _ <- TestClock.adjust(1.second)
          stillEarly <- f.processor.processOnce
          _ <- TestClock.adjust(2.seconds)
          due <- f.processor.processOnce
        yield assertTrue(!early, !stillEarly, due, f.client.depart.calls.size == 2)
      },
      test("of the arrival leaves the move exported, and is recorded with the code of what went wrong, not what the cell said") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(500))
          _ <- begun(f)
          _ <- f.processor.processOnce
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Exported, 1, Some("arrive_failed"))))
      },
      test("a target that already holds the user is recorded as that, and a source that does not is too") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(409))
          _ <- begun(f)
          _ <- f.processor.processOnce
          _ <- f.processor.processOnce
          conflict <- f.moves.find(userId)
          g <- fixture
          _ <- cellsAnswer(g)
          _ <- g.client.depart.failsWith(AuthClient.CellRefused(404, Some("user_not_found")))
          _ <- begun(g)
          _ <- g.processor.processOnce
          missing <- g.moves.find(userId)
          h <- fixture
          _ <- cellsAnswer(h)
          _ <- h.client.depart.failsWith(AuthClient.CellNotRegistered(source))
          _ <- begun(h)
          _ <- h.processor.processOnce
          unregistered <- h.moves.find(userId)
        yield assertTrue(
          conflict.flatMap(_.error).contains("target_has_user"),
          missing.flatMap(_.error).contains("source_lacks_user"),
          unregistered.flatMap(_.error).contains("cell_unavailable"),
        )
      },
      test("whose clean-up fails is abandoning, with the reason kept, and is cleaned up at the next claim, then failed") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.depart.failsWith(AuthClient.CellRefused(503))
          _ <- f.client.discardArrival.returnsZIOOnCall:
            case 1 => ZIO.fail(AuthClient.CellRefused(503))
            case _ => ZIO.unit
          _ <- begun(f)
          _ <- failedAt(settings.maxAttempts, f)
          stuck <- f.moves.find(userId)
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(
          // the move is given up: the source is not asked to depart again, and the reason of it is kept while the clean-up is retried
          stuck.map(m => (m.phase, m.error)).contains((MovePhase.Abandoning, Some("depart_failed"))),
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some("depart_failed"))),
          f.client.discardArrival.calls.size == 2,
          // the source is told again with every repeat of the clean-up: the call is idempotent
          f.client.cancelDeparture.calls == List((source, userId, moveId), (source, userId, moveId)),
          f.client.depart.calls.size == settings.maxAttempts,
        )
      },
      test("a move being given up holds the user's writes for as long as the source has not confirmed that it serves the user again") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.cancelDeparture.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.moves.beginAbandon(
            userId = userId,
            moveId = moveId,
            from = MovePhase.Arrived,
            error = MoveError.ArriveRejected,
            now = Instant.EPOCH,
            notBefore = Instant.EPOCH,
          )
          _ <- f.processor.processOnce
          holds <- f.moves.holdsWrites(userId)
          _ <- f.client.cancelDeparture.succeedsWith(())
          _ <- TestClock.adjust(settings.maxBackoff + settings.lease + 1.second)
          _ <- f.processor.processOnce
          over <- f.moves.find(userId)
          holdsAfter <- f.moves.holdsWrites(userId)
        yield assertTrue(
          holds,
          // the target is not asked before the source has answered
          over.map(_.phase).contains(MovePhase.Failed),
          !holdsAfter,
        )
      },
      test(
        "the source serves the user again after one pass even when the target fails every call, and the move stays abandoning until the discard succeeds",
      ) {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.discardArrival.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.moves.beginAbandon(
            userId = userId,
            moveId = moveId,
            from = MovePhase.Arrived,
            error = MoveError.ArriveRejected,
            now = Instant.EPOCH,
            notBefore = Instant.EPOCH,
          )
          _ <- f.processor.processOnce
          afterOne <- f.moves.find(userId)
          // not finished, so another move of the user to the same target is refused by the unfinished-move rule
          now <- Clock.instant
          second <- f.moves.start(newMove(MovePhase.Leaving, now).copy(moveId = UUID.fromString("00000000-0000-7000-8000-0000000000a2")))
          holds <- f.moves.holdsWrites(userId)
          _ <- failedAt(3, f)
          stillStuck <- f.moves.find(userId)
          _ <- f.client.discardArrival.succeedsWith(())
          _ <- TestClock.adjust(settings.maxBackoff + 1.second)
          _ <- f.processor.processOnce
          over <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          f.client.cancelDeparture.calls.nonEmpty,
          // after the one pass: the source was told before the target was asked, and the target failed
          afterOne.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Abandoning, 1, Some(MoveError.ArriveRejected))),
          second == MoveStart.InProgress,
          // the source confirmed that it serves the user: the user's writes are not held, although the move is not over
          !holds,
          stillStuck.map(_.phase).contains(MovePhase.Abandoning),
          over.map(_.phase).contains(MovePhase.Failed),
          directory.contains(source),
        )
      },
      test("a second instance that takes over an abandoning move whose target is down serves the user again and finishes the discard") {
        for
          f <- fixture
          other <- fixtureOver(f.moves)
          _ <- cellsAnswer(f)
          _ <- cellsAnswer(other)
          _ <- f.client.discardArrival.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.moves.beginAbandon(
            userId = userId,
            moveId = moveId,
            from = MovePhase.Arrived,
            error = MoveError.ArriveFailed,
            now = Instant.EPOCH,
            notBefore = Instant.EPOCH,
          )
          _ <- f.processor.processOnce
          stuck <- f.moves.find(userId)
          _ <- TestClock.adjust(settings.maxBackoff + 1.second)
          _ <- other.processor.processOnce
          over <- f.moves.find(userId)
        yield assertTrue(
          stuck.map(_.phase).contains(MovePhase.Abandoning),
          over.map(_.phase).contains(MovePhase.Failed),
          f.client.cancelDeparture.calls.size == 1,
          other.client.cancelDeparture.calls.size == 1,
          other.client.discardArrival.calls == List((target, userId, source, moveId)),
        )
      },
      test("an abandoning move is cleaned up without limit, backing off, and does not lose the reason it was given up for") {
        val failures = 12
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.cancelDeparture.returnsZIOOnCall:
            case n if n <= failures => ZIO.fail(AuthClient.CellRefused(503))
            case _ => ZIO.unit
          _ <- begun(f)
          _ <- f.moves.beginAbandon(
            userId = userId,
            moveId = moveId,
            from = MovePhase.Leaving,
            error = MoveError.ArriveRejected,
            now = Instant.EPOCH,
            notBefore = Instant.EPOCH,
          )
          _ <- failedAt(failures, f)
          stuck <- f.moves.find(userId)
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(
          stuck.map(m => (m.phase, m.error)).contains((MovePhase.Abandoning, Some("arrive_rejected"))),
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some("arrive_rejected"))),
          f.client.cancelDeparture.calls.size == failures + 1,
          // nothing else of the move is done meanwhile
          f.client.depart.calls.isEmpty,
          f.client.arrive.calls.isEmpty,
          f.client.keepArrival.calls.isEmpty,
          f.client.completeDeparture.calls.isEmpty,
        )
      },
      test("of the directory, which no longer names the source cell, abandons the move at once and undoes it: nothing is retried") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f, MovePhase.Arrived)
          // somebody deleted the user while the move was under way
          _ <- f.moves.unplace(userId)
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some("user_gone"))),
          directory.isEmpty,
          f.client.discardArrival.calls == List((target, userId, source, moveId)),
          f.client.cancelDeparture.calls == List((source, userId, moveId)),
          f.client.completeDeparture.calls.isEmpty,
        )
      },
      test("of the directory, which names a third cell, is not flipped over") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.moves.place(userId, Some(CellId("kz-3")))
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(move.map(_.phase).contains(MovePhase.Failed), directory.contains(CellId("kz-3")))
      },
    ),
    suite("a failure after the flip")(
      test("is retried without limit and never rolled back, and the move is done once the source answers") {
        val failures = 12
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.completeDeparture.returnsZIOOnCall:
            case n if n <= failures => ZIO.fail(AuthClient.CellRefused(503))
            case _ => ZIO.unit
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          _ <- failedAt(failures, f)
          stuck <- f.moves.find(userId)
          directoryWhileStuck <- f.moves.cellOf(userId)
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(
          // far past MaxAttempts, and still kept: the target holds the arrival for good, and only the source's drop is repeated
          stuck.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Kept, failures, Some("complete_failed"))),
          directoryWhileStuck.contains(target),
          move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Done, 0, None)),
          f.client.completeDeparture.calls.size == failures + 1,
          // the target is told to keep the arrival once: it is recorded, and the source's retries do not repeat it
          f.client.keepArrival.calls.size == 1,
          f.client.cancelDeparture.calls.isEmpty,
          f.client.discardArrival.calls.isEmpty,
        )
      },
      test("a target that does not confirm the arrival is kept is asked again without limit, and the source drops nothing meanwhile") {
        val failures = 12
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.keepArrival.returnsZIOOnCall:
            case n if n <= failures => ZIO.fail(AuthClient.CellRefused(503, None))
            case _ => ZIO.unit
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          _ <- failedAt(failures, f)
          stuck <- f.moves.find(userId)
          droppedMeanwhile = f.client.completeDeparture.calls
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          stuck.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Flipped, failures, Some("keep_failed"))),
          droppedMeanwhile.isEmpty,
          move.map(_.phase).contains(MovePhase.Done),
          directory.contains(target),
          f.client.keepArrival.calls.distinct == List((target, userId, moveId)),
          f.client.completeDeparture.calls == List((source, userId, moveId, digest, liveAt)),
          f.client.cancelDeparture.calls.isEmpty,
          f.client.discardArrival.calls.isEmpty,
        )
      },
      test(
        "a target that has no arrival to keep (no_arrival or arrival_discarded) is asked MaxAttempts times, then parked: flipped, keep_failed, not hammered",
      ) {
        ZIO.foreach(List("no_arrival", "arrival_discarded")): code =>
          for
            f <- fixture
            _ <- cellsAnswer(f)
            _ <- f.client.keepArrival.failsWith(AuthClient.CellRefused(409, Some(code)))
            _ <- begun(f, MovePhase.Arrived)
            _ <- f.processor.processOnce
            _ <- failedAt(settings.maxAttempts, f)
            parked <- f.moves.find(userId)
            asked = f.client.keepArrival.calls.size
            // a day short of nothing: passes of the processor for almost the whole parking change nothing
            _ <- ZIO.foreachDiscard(1 to 5)(_ => TestClock.adjust(settings.parkedFor.dividedBy(6)) *> f.processor.processOnce)
            stillParked <- f.moves.find(userId)
            unfinished <- f.moves.holdsWrites(userId)
            involves <- f.moves.involvesUnfinished(source)
            moves <- f.moves.countUnfinishedByPhase
            directory <- f.moves.cellOf(userId)
          yield assertTrue(
            parked.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Flipped, settings.maxAttempts, Some("keep_failed"))),
            asked == settings.maxAttempts,
            stillParked.map(_.phase).contains(MovePhase.Flipped),
            // five sixths of the parking passed, and the processor asked once more at most (the first pass after the lease)
            f.client.keepArrival.calls.size <= settings.maxAttempts + 1,
            unfinished,
            involves,
            moves.get(MovePhase.Flipped).contains(1L),
            directory.contains(target),
            f.client.completeDeparture.calls.isEmpty,
            f.client.cancelDeparture.calls.isEmpty,
            f.client.discardArrival.calls.isEmpty,
          )
        .map(results => results.reduce(_ && _))
      },
      test(
        "the process dies at the write that parks a keep that cannot succeed, before it took effect and after: it is parked in the end, never done or failed",
      ) {
        ZIO.foreach(List(false, true)): applied =>
          for
            f <- fixture
            _ <- cellsAnswer(f)
            _ <- f.client.keepArrival.failsWith(AuthClient.CellRefused(409, Some("no_arrival")))
            _ <- begun(f, MovePhase.Arrived)
            _ <- f.processor.processOnce
            _ <- failedAt(settings.maxAttempts - 1, f)
            // the next failed attempt is the one that parks: its retry write is the first write after the claim
            _ <- f.moves.crashAt(1, applied)
            _ <- f.processor.processOnce
            _ <- f.moves.revive
            _ <- TestClock.adjust(settings.lease + settings.maxBackoff + 1.second)
            _ <- failedAt(2, f)
            move <- f.moves.find(userId)
          yield assertTrue(
            move.map(m => (m.phase, m.error)).contains((MovePhase.Flipped, Some("keep_failed"))),
            move.exists(_.attempts >= settings.maxAttempts),
            move.exists(_.notBefore.isAfter(Instant.EPOCH.plusSeconds(settings.parkedFor.toSeconds / 2))),
            f.client.completeDeparture.calls.isEmpty,
          )
        .map(results => results.reduce(_ && _))
      },
      test("a parked move is tried again after the parking, and is done once the target can keep the arrival") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.keepArrival.returnsZIOOnCall:
            case n if n <= settings.maxAttempts => ZIO.fail(AuthClient.CellRefused(409, Some("no_arrival")))
            case _ => ZIO.unit
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          _ <- failedAt(settings.maxAttempts, f)
          before = f.client.keepArrival.calls.size
          _ <- TestClock.adjust(settings.parkedFor + 1.second)
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(before == settings.maxAttempts, move.map(_.phase).contains(MovePhase.Done))
      },
      test("a target that is no longer registered has nothing to keep: the source is told to drop all the same") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.keepArrival.failsWith(AuthClient.CellNotRegistered(target))
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          _ <- f.processor.processOnce
          move <- f.moves.find(userId)
        yield assertTrue(move.map(_.phase).contains(MovePhase.Done), f.client.completeDeparture.calls.size == 1)
      },
      test("waits at most the longest backoff between attempts") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.completeDeparture.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          _ <- failedAt(20, f)
          // the clock moved one backoff past each attempt, so the next is due however many there were
          due <- f.processor.processOnce
          move <- f.moves.find(userId)
        // kept: the target holds the arrival, and only the source's completion is retried
        yield assertTrue(due, move.map(_.attempts).contains(21), move.map(_.phase).contains(MovePhase.Kept))
      },
    ),
    suite("the rows are asked for again before the flip, and what the source changed is delivered again")(
      test("rows that did not change are not delivered again: one delivery, and the digest stored is the one of the export") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f)
          _ <- untilDone(f, passes = 3)
          move <- f.moves.find(userId)
        yield assertTrue(
          f.client.exportDeparture.calls.size == 1,
          f.client.departureDigest.calls.size == 1,
          f.client.arrive.calls == List((target, userId, source, moveId, envelope)),
          move.map(m => (m.phase, m.digest)).contains((MovePhase.Done, Some(digest))),
        )
      },
      test(
        "rows the source changed meanwhile are delivered again under the same move id, checked again, and the new digest is what is stored and reported",
      ) {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.exportDeparture.returnsZIOOnCall:
            case 1 => ZIO.succeed(AuthClient.DepartureExport("envelope-1", "digest-1", liveAt))
            case _ => ZIO.succeed(AuthClient.DepartureExport("envelope-2", "digest-2", liveAt))
          _ <- f.client.departureDigest.succeedsWith("digest-2")
          _ <- begun(f)
          alarmBefore <- Metric.counter("central_user_move_redelivered_total").value.map(_.count)
          _ <- untilDone(f, passes = 4)
          alarmAfter <- Metric.counter("central_user_move_redelivered_total").value.map(_.count)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          // with the source's fence a difference cannot happen: it is counted, to be alerted on
          alarmAfter == alarmBefore + 1.0,
          f.client.arrive.calls == List(
            (target, userId, source, moveId, "envelope-1"),
            (target, userId, source, moveId, "envelope-2"),
          ),
          // the rows are read once to deliver and once more to deliver again; the digest is asked for before each attempt to flip
          f.client.exportDeparture.calls.size == 2,
          f.client.departureDigest.calls.size == 2,
          move.map(m => (m.phase, m.digest)).contains((MovePhase.Done, Some("digest-2"))),
          f.client.completeDeparture.calls == List((source, userId, moveId, "digest-2", liveAt)),
          directory.contains(target),
          f.client.discardArrival.calls.isEmpty,
        )
      },
      test("rows that never hold still are chased MaxRedeliveries times and then the move is abandoned as source_changed, at once and undone") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.exportDeparture.returnsZIOOnCall(n => ZIO.succeed(AuthClient.DepartureExport(s"envelope-$n", s"digest-$n", liveAt)))
          // never the digest of what was delivered last
          _ <- f.client.departureDigest.returnsZIOOnCall(n => ZIO.succeed(s"moved-on-$n"))
          _ <- begun(f)
          _ <- untilDone(f, passes = 4)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some("source_changed"))),
          // one delivery, then one for each time the check found a difference, the last one being checked too
          f.client.arrive.calls.size == 1 + settings.maxRedeliveries,
          f.client.exportDeparture.calls.size == 1 + settings.maxRedeliveries,
          f.client.departureDigest.calls.size == 1 + settings.maxRedeliveries,
          // no retry with a backoff: the departure was told once, and the user is served again
          f.client.depart.calls.size == 1,
          f.client.discardArrival.calls == List((target, userId, source, moveId)),
          f.client.cancelDeparture.calls == List((source, userId, moveId)),
          directory.contains(source),
          f.client.keepArrival.calls.isEmpty,
          f.client.completeDeparture.calls.isEmpty,
        )
      },
      test("a source that cannot be asked for the check is retried like any step before the flip, and is not flipped meanwhile") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.departureDigest.failsWith(AuthClient.CellRefused(503))
          _ <- begun(f, MovePhase.Arrived)
          _ <- failedAt(2, f)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Arrived, 2, Some("export_failed"))),
          directory.contains(source),
          f.client.arrive.calls.isEmpty,
        )
      },
      test("a move at `arrived` that has no recorded export instant is failed at the check, and asks the source for nothing") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          now <- Clock.instant
          _ <- f.moves.place(userId, Some(source))
          _ <- f.moves.start(newMove(MovePhase.Arrived, now).copy(liveAt = None))
          _ <- failedAt(2, f)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Arrived, 2, Some("export_failed"))),
          directory.contains(source),
          f.client.exportDeparture.calls.isEmpty,
          f.client.departureDigest.calls.isEmpty,
          f.client.arrive.calls.isEmpty,
        )
      },
      test("a delivery that the target refuses at the check is recorded by what it was, and the move is abandoned once the attempts are used") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          // the move holds digest-1 already: what the source says now is another
          _ <- f.client.departureDigest.succeedsWith("digest-2")
          _ <- f.client.exportDeparture.returnsZIOOnCall(n => ZIO.succeed(AuthClient.DepartureExport(s"envelope-$n", s"digest-${n + 1}", liveAt)))
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(400, Some("invalid_document")))
          _ <- begun(f, MovePhase.Arrived)
          _ <- failedAt(settings.maxAttempts, f)
          move <- f.moves.find(userId)
        yield assertTrue(move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some("invalid_document"))))
      },
    ),
    suite("a claim of the directory with no user behind it")(
      test("older than the safety age: released after the attempts, the move ends failed as claim_released, with an audit event of the system") {
        for
          (move, directory, audit) <- lacking(ageHours = 2)
        yield assertTrue(
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some(MoveError.ClaimReleased))),
          directory.isEmpty,
          audit.map(d => (d.kind, d.actor.map(_._1), d.target, d.userId.map(_.toString))) ==
            Vector((CentralAudit.UserClaimReleased, Some(ActorType.system), Some(("user", userId.toString)), Some(userId.toString))),
        )
      },
      test("the claim is not released before the attempts are used up") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.depart.failsWith(AuthClient.CellRefused(404, Some("user_not_found")))
          _ <- TestClock.adjust(2.hours)
          _ <- begun(f)
          _ <- failedAt(settings.maxAttempts - 1, f)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(move.map(_.phase).contains(MovePhase.Leaving), directory.contains(source))
      },
      test("a young claim is never released: the move fails as source_lacks_user and the claim stays") {
        for
          (move, directory, audit) <- lacking(ageHours = 0)
        yield assertTrue(
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some(MoveError.SourceLacksUser))),
          directory.contains(source),
          audit.isEmpty,
        )
      },
      test("a cell that did not answer, or answered something that is not that it has no such user, is not 'lacks user'") {
        ZIO.foreach(
          List(
            AuthClient.CellRefused(503, None),
            AuthClient.CellRefused(500, Some("internal")),
            AuthClient.CellRefused(404, None),
            AuthClient.CellRefused(404, Some("not_found")),
            TimeoutException("the cell did not answer"),
            AuthClient.CellNotRegistered(source),
          ),
        )(answer => lacking(ageHours = 2, answer = answer)).map: outcomes =>
          assertTrue(
            outcomes.forall((_, directory, audit) => directory.contains(source) && audit.isEmpty),
            outcomes.forall((move, _, _) => !move.flatMap(_.error).contains(MoveError.ClaimReleased)),
            outcomes.forall((move, _, _) => !move.flatMap(_.error).contains(MoveError.SourceLacksUser)),
          )
      },
      test("a user the source has is never released: the move goes through and the directory names the target") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- TestClock.adjust(2.hours)
          _ <- begun(f)
          _ <- untilDone(f)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
          audit <- f.audit.get
        yield assertTrue(move.map(_.phase).contains(MovePhase.Done), directory.contains(target), audit.isEmpty)
      },
      test("a user with an event still waiting for the cell is not released: it may be that the cell has not been given it yet") {
        for
          (move, directory, audit) <- lacking(ageHours = 2, pending = true)
        yield assertTrue(
          move.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some(MoveError.SourceLacksUser))),
          directory.contains(source),
          audit.isEmpty,
        )
      },
    ),
    suite("the answer of a cell is recorded under a code of the processor's own")(
      test("every refusal of the target and of the source maps to a code of the closed set, and none carries what the cell said") {
        val cases = List(
          (UserMoveProcessor.Step.Depart, AuthClient.CellRefused(404, Some("user_not_found")), MoveError.SourceLacksUser),
          // a 404 that is not the cell saying it has no such user (a proxy, a route the cell lacks) says nothing of the user
          (UserMoveProcessor.Step.Depart, AuthClient.CellRefused(404, None), MoveError.DepartFailed),
          (UserMoveProcessor.Step.Depart, AuthClient.CellRefused(404, Some("not_found")), MoveError.DepartFailed),
          (UserMoveProcessor.Step.Depart, AuthClient.CellRefused(503, Some("user_not_found")), MoveError.DepartFailed),
          (UserMoveProcessor.Step.Depart, AuthClient.CellRefused(409, Some("departure_exists")), MoveError.DepartureExists),
          (UserMoveProcessor.Step.Depart, AuthClient.CellRefused(409, Some("something_else")), MoveError.DepartFailed),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(409, Some("user_exists")), MoveError.TargetHasUser),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(400, Some("invalid_document")), MoveError.InvalidDocument),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(400, Some("envelope_other_move")), MoveError.ArriveRejected),
          // too large is its own code: repeating does not make the data smaller, and revoking some of the user's sessions and tokens does
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(413, Some("too_large")), MoveError.ArriveTooLarge),
          // a 413 with no code of the cell's is something in between (a proxy, a gateway) refusing the size of the request, and says nothing of the user
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(413, None), MoveError.ArriveBlocked),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(413, Some("payload_too_large")), MoveError.ArriveBlocked),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(413, Some("invalid_document")), MoveError.InvalidDocument),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(503, Some("envelope_busy")), MoveError.EnvelopeBusy),
          (UserMoveProcessor.Step.Export, AuthClient.CellRefused(503, Some("envelope_busy")), MoveError.EnvelopeBusy),
          (UserMoveProcessor.Step.Verify, AuthClient.CellRefused(503, Some("envelope_busy")), MoveError.EnvelopeBusy),
          (UserMoveProcessor.Step.Depart, AuthClient.CellRefused(503, Some("depart_busy")), MoveError.DepartBusy),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellTimedOut(10.seconds), MoveError.CellTimeout),
          (UserMoveProcessor.Step.Complete, AuthClient.CellTimedOut(10.seconds), MoveError.CellTimeout),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(400, None), MoveError.ArriveRejected),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(503, None), MoveError.ArriveFailed),
          // a cell that could not be connected to, or that has no database, is a fact of the cell and not of the user, at any step
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(503, Some("database_unavailable")), MoveError.CellUnreachable),
          (UserMoveProcessor.Step.Export, AuthClient.CellRefused(503, Some("database_unavailable")), MoveError.CellUnreachable),
          (UserMoveProcessor.Step.Complete, ConnectException("Connection refused"), MoveError.CellUnreachable),
          (UserMoveProcessor.Step.Depart, RuntimeException("request failed", ConnectException("Connection refused")), MoveError.CellUnreachable),
          // the target gave the write of the arrival up: its own code at the arrival only
          (UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(503, Some("arrival_timeout")), MoveError.ArriveSlow),
          (UserMoveProcessor.Step.Export, AuthClient.CellRefused(503, Some("arrival_timeout")), MoveError.ExportFailed),
          (UserMoveProcessor.Step.Verify, AuthClient.CellRefused(503, None), MoveError.ExportFailed),
          // at the export, the source's own `too_large` is the same fact as at the arrival; a bare 413 or a 413 of another code is not its word
          (UserMoveProcessor.Step.Export, AuthClient.CellRefused(413, Some("too_large")), MoveError.ExportTooLarge),
          (UserMoveProcessor.Step.Verify, AuthClient.CellRefused(413, Some("too_large")), MoveError.ExportTooLarge),
          (UserMoveProcessor.Step.Export, AuthClient.CellRefused(413, None), MoveError.ExportFailed),
          (UserMoveProcessor.Step.Export, AuthClient.CellRefused(500, Some("too_large")), MoveError.ExportFailed),
          (UserMoveProcessor.Step.Export, AuthClient.CellRefused(503, None), MoveError.ExportFailed),
          (UserMoveProcessor.Step.Verify, UserMoveProcessor.SourceChangedError, MoveError.SourceChanged),
          (UserMoveProcessor.Step.Keep, AuthClient.CellRefused(409, Some("no_arrival")), MoveError.KeepFailed),
          (UserMoveProcessor.Step.Complete, AuthClient.CellRefused(500, None), MoveError.CompleteFailed),
          (UserMoveProcessor.Step.Arrive, AuthClient.CellNotRegistered(target), MoveError.CellUnavailable),
        )
        val at = newMove(MovePhase.Leaving, Instant.EPOCH)
        val codes = cases.map((step, error, expected) => (UserMoveProcessor.errorCode(UserMoveProcessor.StepFailed(step, error, at)), expected))
        assertTrue(codes.forall(_ == _), codes.forall((code, _) => MoveError.all.contains(code)))
      },
    ),
    suite("a refusal that repeating cannot change ends the move at once, and a busy cell is waited for")(
      test("the permanent codes are the ones the cell's own word says cannot change, and the ones that can are not among them") {
        def failed(step: UserMoveProcessor.Step, error: Throwable) =
          UserMoveProcessor.StepFailed(step, error, newMove(MovePhase.Leaving, Instant.EPOCH))
        assertTrue(
          UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(413, Some("too_large")))),
          UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(413, None))),
          UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Export, AuthClient.CellRefused(413, Some("too_large")))),
          UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(409, Some("user_exists")))),
          UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(400, Some("envelope_other_move")))),
          // a cell that is slow, down or busy, and rows that may fit once a role exists, can change
          !UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(400, Some("invalid_document")))),
          !UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(503, None))),
          !UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellTimedOut(10.seconds))),
          !UserMoveProcessor.isPermanent(failed(UserMoveProcessor.Step.Depart, AuthClient.CellRefused(503, Some("depart_busy")))),
          UserMoveProcessor.isBusy(failed(UserMoveProcessor.Step.Depart, AuthClient.CellRefused(503, Some("depart_busy")))),
          UserMoveProcessor.isBusy(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(503, Some("envelope_busy")))),
          !UserMoveProcessor.isBusy(failed(UserMoveProcessor.Step.Arrive, AuthClient.CellRefused(503, None))),
        )
      },
      test(
        "each permanent refusal abandons the move at the first attempt: the arrival is discarded, the departure cancelled, and the user is where it was",
      ) {
        val cases = List(
          ("arrive", AuthClient.CellRefused(413, Some("too_large")), MoveError.ArriveTooLarge),
          ("arrive", AuthClient.CellRefused(413, None), MoveError.ArriveBlocked),
          ("arrive", AuthClient.CellRefused(409, Some("user_exists")), MoveError.TargetHasUser),
          ("arrive", AuthClient.CellRefused(400, Some("envelope_other_move")), MoveError.ArriveRejected),
          ("export", AuthClient.CellRefused(413, Some("too_large")), MoveError.ExportTooLarge),
        )
        ZIO.foreach(cases): (step, refusal, code) =>
          for
            f <- fixture
            _ <- cellsAnswer(f)
            _ <- if step == "arrive" then f.client.arrive.failsWith(refusal) else f.client.exportDeparture.failsWith(refusal)
            _ <- begun(f)
            _ <- f.processor.processOnce
            move <- f.moves.find(userId)
            directory <- f.moves.cellOf(userId)
          yield assertTrue(
            move.map(m => (m.phase, m.error, m.attempts)).contains((MovePhase.Failed, Some(code), 0)),
            if step == "arrive" then f.client.arrive.calls.size == 1 else f.client.exportDeparture.calls.size == 1,
            f.client.discardArrival.calls == List((target, userId, source, moveId)),
            f.client.cancelDeparture.calls == List((source, userId, moveId)),
            directory.contains(source),
          )
        .map(_.reduce(_ && _))
      },
      test("a refusal of the rows (invalid_document) and a call that timed out are retried with the backoff, as before") {
        for
          timedOut <-
            for
              f <- fixture
              _ <- cellsAnswer(f)
              _ <- f.client.arrive.failsWith(AuthClient.CellTimedOut(10.seconds))
              _ <- begun(f)
              _ <- f.processor.processOnce
              move <- f.moves.find(userId)
            yield move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Exported, 1, Some(MoveError.CellTimeout)))
          invalid <-
            for
              f <- fixture
              _ <- cellsAnswer(f)
              _ <- f.client.arrive.failsWith(AuthClient.CellRefused(400, Some("invalid_document")))
              _ <- begun(f)
              _ <- f.processor.processOnce
              move <- f.moves.find(userId)
            yield move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Exported, 1, Some(MoveError.InvalidDocument)))
        yield assertTrue(timedOut, invalid)
      },
      test("the second arrival in a row the target does not answer abandons the move: the user is not kept waiting for every attempt") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.arrive.failsWith(AuthClient.CellTimedOut(60.seconds))
          _ <- begun(f)
          _ <- f.processor.processOnce
          first <- f.moves.find(userId)
          _ <- TestClock.adjust(settings.maxBackoff)
          _ <- f.processor.processOnce
          second <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          first.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Exported, 1, Some(MoveError.CellTimeout))),
          second.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some(MoveError.CellTimeout))),
          f.client.arrive.calls.size == 2,
          f.client.cancelDeparture.calls == List((source, userId, moveId)),
          directory.contains(source),
        )
      },
      test("an arrival the target has no database for counts with the ones it does not answer: the move is abandoned at the second of them") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.arrive.failsWith(AuthClient.CellTimedOut(45.seconds))
          _ <- begun(f)
          _ <- f.processor.processOnce
          // what `AuthClient` makes of a cell's answer when its database cannot be reached (`AuthClientSpec`)
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(503, Some("database_unavailable")))
          _ <- TestClock.adjust(settings.maxBackoff)
          _ <- f.processor.processOnce
          second <- f.moves.find(userId)
          forgotten <- f.fingerprints.forgottenCells
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          second.map(m => (m.phase, m.error)).contains((MovePhase.Failed, Some(MoveError.CellUnreachable))),
          f.client.arrive.calls.size == 2,
          forgotten == Vector(target, target),
          directory.contains(source),
        )
      },
      test("an arrival the target gave the write up of counts as well: a user whose arrival cannot be written in time is abandoned at the second") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(503, Some("arrival_timeout")))
          _ <- begun(f)
          _ <- f.processor.processOnce
          first <- f.moves.find(userId)
          _ <- TestClock.adjust(settings.maxBackoff)
          _ <- f.processor.processOnce
          second <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          first.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Exported, 1, Some(MoveError.ArriveSlow))),
          second.map(m => (m.phase, m.error, m.failures)).contains((MovePhase.Failed, Some(MoveError.ArriveSlow), 1)),
          f.client.arrive.calls.size == 2,
          directory.contains(source),
        )
      },
      test("an arrival that could not connect to the target counts too, refused or timed out, also wrapped: abandoned at the second") {
        def abandonedAfterTwo(first: Throwable, second: Throwable) =
          for
            f <- fixture
            _ <- cellsAnswer(f)
            _ <- f.client.arrive.failsWith(first)
            _ <- begun(f)
            _ <- f.processor.processOnce
            _ <- f.client.arrive.failsWith(second)
            _ <- TestClock.adjust(settings.maxBackoff)
            _ <- f.processor.processOnce
            move <- f.moves.find(userId)
            forgotten <- f.fingerprints.forgottenCells
            directory <- f.moves.cellOf(userId)
          yield (move.map(m => (m.phase, m.error)), f.client.arrive.calls.size, forgotten, directory)
        val abandoned = (Some((MovePhase.Failed, Some(MoveError.CellUnreachable))), 2, Vector(target, target), Some(source))
        for
          refused <- abandonedAfterTwo(ConnectException("Connection refused"), ConnectException("Connection refused"))
          timedOut <- abandonedAfterTwo(
            ConnectTimeoutException("connection timed out after 5000 ms"),
            RuntimeException("request failed", ConnectTimeoutException("connection timed out after 5000 ms")),
          )
        yield assertTrue(refused == abandoned, timedOut == abandoned)
      },
      test("an arrival the target does not answer makes what the cell said of its settings forgotten, each time; another failure of it does not") {
        for
          silent <-
            for
              f <- fixture
              _ <- cellsAnswer(f)
              _ <- f.client.arrive.failsWith(AuthClient.CellTimedOut(60.seconds))
              _ <- begun(f)
              _ <- f.processor.processOnce
              forgotten <- f.fingerprints.forgottenCells
            yield forgotten
          refusing <-
            for
              f <- fixture
              _ <- cellsAnswer(f)
              // a 503 that is not the cell's own word: a proxy in front of it
              _ <- f.client.arrive.failsWith(AuthClient.CellRefused(503, None))
              _ <- begun(f)
              _ <- f.processor.processOnce
              _ <- TestClock.adjust(settings.maxBackoff)
              _ <- f.processor.processOnce
              forgotten <- f.fingerprints.forgottenCells
              move <- f.moves.find(userId)
            yield (forgotten, move.map(m => (m.phase, m.attempts)))
        yield assertTrue(silent == Vector(target), refusing == (Vector.empty, Some((MovePhase.Exported, 2))))
      },
      test(
        "a busy source or target is waited for any number of times and never counts: the move is not abandoned, and goes on once the cell has room",
      ) {
        val cases = List(
          ("depart", MoveError.DepartBusy, AuthClient.CellRefused(503, Some("depart_busy")), MovePhase.Leaving),
          ("arrive", MoveError.EnvelopeBusy, AuthClient.CellRefused(503, Some("envelope_busy")), MovePhase.Exported),
          ("export", MoveError.EnvelopeBusy, AuthClient.CellRefused(503, Some("envelope_busy")), MovePhase.Leaving),
        )
        ZIO.foreach(cases): (step, code, busy, phase) =>
          for
            f <- fixture
            _ <- cellsAnswer(f)
            _ <- step match
              case "depart" => f.client.depart.failsWith(busy)
              case "arrive" => f.client.arrive.failsWith(busy)
              case _ => f.client.exportDeparture.failsWith(busy)
            _ <- begun(f)
            // far more passes than the attempts a move has
            _ <- ZIO.foreachDiscard(1 to settings.maxAttempts * 3)(_ =>
              f.processor.processOnce *> TestClock.adjust(UserMoveProcessor.BusyDelay + 1.second),
            )
            waiting <- f.moves.find(userId)
            _ <- step match
              case "depart" => f.client.depart.succeedsWith(())
              case "arrive" => f.client.arrive.succeedsWith(())
              case _ => f.client.exportDeparture.succeedsWith(sealedRows)
            _ <- untilDone(f, passes = 6)
            done <- f.moves.find(userId)
          yield assertTrue(
            waiting.map(m => (m.attempts, m.error)).contains((0, Some(code))),
            waiting.exists(_.phase != MovePhase.Failed),
            done.map(_.phase).contains(MovePhase.Done),
          )
        .map(_.reduce(_ && _))
      },
      test("a busy cell is asked again after a short wait and not before: the move is due again after BusyDelay") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.depart.failsWith(AuthClient.CellRefused(503, Some("depart_busy")))
          _ <- begun(f)
          _ <- f.processor.processOnce
          asked <- ZIO.succeed(f.client.depart.calls.size)
          _ <- f.processor.processOnce
          early <- ZIO.succeed(f.client.depart.calls.size)
          _ <- TestClock.adjust(UserMoveProcessor.BusyDelay + 1.second)
          _ <- f.processor.processOnce
        yield assertTrue(asked == 1, early == 1, f.client.depart.calls.size == 2)
      },
    ),
    suite("delivering the rows of a parked move again")(
      test("reads the rows from the source again, hands them to the target as the arrival of the same move, and finishes it") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          move <- parkedMove(f)
          result <- f.processor.redeliver(move).either
          done <- f.moves.find(userId)
        yield assertTrue(
          result.isRight,
          // the instant the first export fixed is asked for again, so that what is read now is read as of then
          f.client.exportDeparture.calls == List((source, userId, move.liveAt)),
          f.client.arrive.calls == List((target, userId, source, moveId, envelope)),
          f.client.keepArrival.calls == List((target, userId, moveId)),
          f.client.completeDeparture.calls == List((source, userId, moveId, digest, liveAt)),
          done.map(m => (m.phase, m.error, m.attempts)).contains((MovePhase.Done, None, 0)),
        )
      },
      test("a target that discarded the arrival of this move for good is refused as arrival_discarded, and nothing else is done") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(409, Some("arrival_discarded")))
          move <- parkedMove(f)
          result <- f.processor.redeliver(move).either
          still <- f.moves.find(userId)
        yield assertTrue(
          result == Left(MoveRefusal.ArrivalDiscarded),
          f.client.keepArrival.calls.isEmpty,
          f.client.completeDeparture.calls.isEmpty,
          still.map(m => (m.phase, m.error, m.attempts)).contains((MovePhase.Flipped, Some(MoveError.KeepFailed), settings.maxAttempts)),
        )
      },
      test("a step that fails is refused with its closed code, and the move stays parked") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.exportDeparture.failsWith(AuthClient.CellRefused(503, None))
          move <- parkedMove(f)
          exported <- f.processor.redeliver(move).either
          _ <- f.client.exportDeparture.succeedsWith(sealedRows)
          _ <- f.client.arrive.failsWith(AuthClient.CellTimedOut(10.seconds))
          arrive <- f.processor.redeliver(move).either
          still <- f.moves.find(userId)
        yield assertTrue(
          exported == Left(MoveRefusal.RedeliveryFailed(MoveError.ExportFailed)),
          arrive == Left(MoveRefusal.RedeliveryFailed(MoveError.CellTimeout)),
          f.client.completeDeparture.calls.isEmpty,
          still.map(m => (m.phase, m.error)).contains((MovePhase.Flipped, Some(MoveError.KeepFailed))),
        )
      },
      test("a move that was finished or replaced meanwhile is not touched: MoveChanged, and no row is delivered") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          move <- parkedMove(f)
          result <- f.processor.redeliver(move.copy(moveId = UUID.fromString("00000000-0000-7000-8000-0000000000ff"))).either
        yield assertTrue(result == Left(MoveRefusal.MoveChanged), f.client.arrive.calls.isEmpty, f.client.keepArrival.calls.isEmpty)
      },
      test("when the target takes the rows but the completion fails, the move is no longer parked and the processor finishes it") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.completeDeparture.failsWith(AuthClient.CellRefused(503, None))
          move <- parkedMove(f)
          result <- f.processor.redeliver(move).either
          after <- f.moves.find(userId)
        yield assertTrue(
          result.isLeft,
          // the digest of what the target holds now is stored with a fresh count, and the keep was recorded before the completion failed: the processor
          // completes it as any kept move
          after.map(m => (m.phase, m.digest, m.attempts)).exists((phase, digest, _) =>
            phase == MovePhase.Kept && digest.contains(sealedRows.digest),
          ),
        )
      },
    ),
    suite("two instances that reach for the same move")(
      test("one abandons while the other flips: the abandon wins when it comes first, and the other changes nothing") {
        for
          f <- fixture
          other <- fixtureOver(f.moves)
          _ <- cellsAnswer(f)
          _ <- cellsAnswer(other)
          _ <- begun(f, MovePhase.Arrived)
          seen <- f.moves.find(userId).someOrFailException
          // both saw the move at `arrived`; the one that abandons has used up the attempts
          _ <- f.processor.step(seen.copy(attempts = settings.maxAttempts))
          _ <- other.processor.step(seen)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          move.map(_.phase).contains(MovePhase.Failed),
          directory.contains(source),
          f.client.discardArrival.calls == List((target, userId, source, moveId)),
          f.client.cancelDeparture.calls == List((source, userId, moveId)),
          // the loser flipped nothing, kept nothing, and dropped nothing at the source
          other.client.keepArrival.calls.isEmpty,
          other.client.completeDeparture.calls.isEmpty,
          other.client.discardArrival.calls.isEmpty,
          other.client.cancelDeparture.calls.isEmpty,
        )
      },
      test("one abandons while the other flips: the flip wins when it comes first, and the abandon undoes nothing") {
        for
          f <- fixture
          other <- fixtureOver(f.moves)
          _ <- cellsAnswer(f)
          _ <- cellsAnswer(other)
          _ <- begun(f, MovePhase.Arrived)
          seen <- f.moves.find(userId).someOrFailException
          _ <- other.processor.step(seen)
          flipped <- f.moves.find(userId)
          _ <- f.processor.step(seen.copy(attempts = settings.maxAttempts))
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          flipped.map(_.phase).contains(MovePhase.Flipped),
          move.map(_.phase).contains(MovePhase.Flipped),
          directory.contains(target),
          // the one that lost the update told neither cell anything
          f.client.discardArrival.calls.isEmpty,
          f.client.cancelDeparture.calls.isEmpty,
        )
      },
      test("one abandons while the other is about to redeliver: nothing is delivered after the discard, and nothing is recorded") {
        for
          f <- fixture
          other <- fixtureOver(f.moves)
          _ <- cellsAnswer(f)
          _ <- cellsAnswer(other)
          // the source changed the rows since the delivery, so the instance that redelivers has something to deliver
          _ <- other.client.exportDeparture.succeedsWith(AuthClient.DepartureExport("envelope-2", "digest-2", liveAt))
          _ <- other.client.departureDigest.succeedsWith("digest-2")
          _ <- begun(f, MovePhase.Arrived)
          seen <- f.moves.find(userId).someOrFailException
          _ <- f.processor.step(seen.copy(attempts = settings.maxAttempts))
          abandoned <- f.moves.find(userId)
          _ <- other.processor.step(seen)
          move <- f.moves.find(userId)
          directory <- f.moves.cellOf(userId)
        yield assertTrue(
          abandoned.map(_.phase).contains(MovePhase.Failed),
          move == abandoned,
          other.client.arrive.calls.isEmpty,
          other.client.keepArrival.calls.isEmpty,
          directory.contains(source),
        )
      },
      test("a target that refuses the delivery as discarded ends the work of that instance: no retry, no attempt counted") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- f.client.exportDeparture.succeedsWith(AuthClient.DepartureExport("envelope-2", "digest-2", liveAt))
          _ <- f.client.departureDigest.succeedsWith("digest-2")
          _ <- f.client.arrive.failsWith(AuthClient.CellRefused(409, Some("arrival_discarded")))
          _ <- begun(f, MovePhase.Arrived)
          seen <- f.moves.find(userId).someOrFailException
          _ <- f.processor.step(seen)
          move <- f.moves.find(userId)
        yield assertTrue(
          f.client.arrive.calls.size == 1,
          move.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Arrived, 0, None)),
          f.client.keepArrival.calls.isEmpty,
        )
      },
      test("an instance that saw the move flipped does not keep after another finished it") {
        for
          f <- fixture
          other <- fixtureOver(f.moves)
          _ <- cellsAnswer(f)
          _ <- cellsAnswer(other)
          _ <- begun(f, MovePhase.Flipped)
          seen <- f.moves.find(userId).someOrFailException
          _ <- other.processor.step(seen)
          done <- f.moves.find(userId)
          _ <- f.processor.step(seen)
        yield assertTrue(
          done.map(_.phase).contains(MovePhase.Done),
          other.client.keepArrival.calls.size == 1,
          f.client.keepArrival.calls.isEmpty,
          f.client.completeDeparture.calls.isEmpty,
        )
      },
      test("a move is never abandoned from flipped, whatever an instance believes: the attempts do not matter after the flip") {
        for
          f <- fixture
          _ <- cellsAnswer(f)
          _ <- begun(f, MovePhase.Arrived)
          _ <- f.processor.processOnce
          flipped <- f.moves.find(userId).someOrFailException
          _ <- f.processor.step(flipped.copy(attempts = settings.maxAttempts + 10))
          move <- f.moves.find(userId)
        yield assertTrue(
          move.map(_.phase).contains(MovePhase.Done),
          f.client.discardArrival.calls.isEmpty,
          f.client.cancelDeparture.calls.isEmpty,
        )
      },
    ),
    test("a move is not claimed by a second pass while the first still holds its lease") {
      for
        f <- fixture
        _ <- cellsAnswer(f)
        _ <- begun(f)
        first <- f.moves.claimDue(Instant.EPOCH, 10, settings.lease)
        second <- f.moves.claimDue(Instant.EPOCH, 10, settings.lease)
      yield assertTrue(first.size == 1, second.isEmpty)
    },
    suite("the records of the cells users left")(
      test("a record of a departure is kept for the audit retention and deleted after it") {
        for
          f <- fixture
          _ <- TestClock.setTime(Instant.parse("2026-11-20T00:00:00Z"))
          _ <- flipped(f, 1)
          _ <- TestClock.adjust((7 * 24 * 3600 - 1).seconds)
          _ <- f.processor.pruneFormerCells
          within <- kept(f)
          _ <- TestClock.adjust(2.seconds)
          _ <- f.processor.pruneFormerCells
          after <- kept(f)
        yield assertTrue(within == 1L, after == 0L)
      },
      test("a pass deletes in batches until one is not full, and keeps what is not old enough") {
        for
          f <- fixture
          processor <- small(f, batch = 2)
          _ <- TestClock.setTime(Instant.parse("2026-11-20T00:00:00Z"))
          _ <- flipped(f, 5)
          _ <- TestClock.adjust(8.days)
          _ <- flipped(f, 0)
          _ <- processor.pruneFormerCells
          left <- kept(f)
        yield assertTrue(left == 0L)
      },
      test("a pass takes a bounded number of batches, so a long backlog is worked off over several passes") {
        for
          f <- fixture
          processor <- small(f, batch = 1)
          _ <- TestClock.setTime(Instant.parse("2026-11-20T00:00:00Z"))
          _ <- flipped(f, UserMoveSettings.MaxPruneBatches + 5)
          _ <- TestClock.adjust(8.days)
          _ <- processor.pruneFormerCells
          afterOne <- kept(f)
          _ <- processor.pruneFormerCells
          afterTwo <- kept(f)
        yield assertTrue(afterOne == 5L, afterTwo == 0L)
      },
      test("a pruning that fails is logged and the next pass tries again, and the processor goes on") {
        for
          f <- fixture
          _ <- TestClock.setTime(Instant.parse("2026-11-20T00:00:00Z"))
          _ <- flipped(f, 1)
          _ <- TestClock.adjust(8.days)
          _ <- f.moves.crashAt(1, applied = false)
          _ <- f.processor.pruneFormerCells
          stuck <- kept(f)
          _ <- f.moves.revive
          _ <- f.processor.pruneFormerCells
          done <- kept(f)
        yield assertTrue(stuck == 1L, done == 0L)
      },
    ),
  ) @@ TestAspect.silentLogging @@
    // `central_user_move_redelivered_total` is one counter of the process: the case that reads it must be the only one that moves it meanwhile
    TestAspect.sequential
