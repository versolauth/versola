package versola.central.users

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.topology.CellId
import versola.util.{DatabaseSpecBase, Email, Secret}
import zio.test.*
import zio.{Duration, Task, ZIO}

import java.time.Instant
import java.util.UUID

/** What central keeps of the moves of users between cells (versolauth/versola#1051), held to by every storage. */
trait UserMoveRepositorySpec extends DatabaseSpecBase[UserMoveRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  private def user(n: Int) = UserId(UUID.fromString(f"00000000-0000-0000-0000-$n%012d"))
  private val u1 = user(1)
  private val u2 = user(2)
  private val u3 = user(3)
  private val u4 = user(4)
  private val u5 = user(5)
  private val zeroId = UserId(UUID(0L, 0L))
  private val kz1 = CellId("kz-1")
  private val kz2 = CellId("kz-2")
  private val kz3 = CellId("kz-3")
  private val key = DirectoryKey.derive(Secret.Bytes32(Array.fill(32)(7.toByte)))
  private val t0 = Instant.parse("2027-01-01T00:00:00Z")
  private def later(seconds: Long) = t0.plusSeconds(seconds)
  private val drainMoveId = UUID.fromString("00000000-0000-7000-8000-0000000000dd")
  private def eventId(n: Int) = UUID.fromString(f"00000000-0000-7000-8000-$n%012d")

  private def move(
      id: UserId,
      from: CellId = kz1,
      to: CellId = kz2,
      phase: MovePhase = MovePhase.Leaving,
      reason: MoveReason = MoveReason.Admin,
      startedAt: Instant = t0,
      notBefore: Instant = t0,
  ) =
    UserMove(
      userId = id,
      fromCell = from,
      toCell = to,
      phase = phase,
      startedAt = startedAt,
      updatedAt = startedAt,
      attempts = 0,
      error = None,
      reason = reason,
      notBefore = notBefore,
      departedAt = None,
      moveId = moveIdOf(id),
      digest = None,
      liveAt = None,
    )

  /** The id a move of `id` is given in these cases: the user's, so that each case can name it. */
  private def moveIdOf(id: UserId) = UUID.fromString(id.toString.replace("-0000-0000-0000-", "-7000-8000-0000-"))

  /** The move of `id` given up and cleaned up: `Abandoning`, then `Failed`. */
  private def giveUp(env: UserMoveRepositorySpec.Env, id: UserId, from: MovePhase, error: String, at: Instant) =
    env.moves.beginAbandon(userId = id, moveId = moveIdOf(id), from = from, error = error, now = at, notBefore = at) *> env.moves.abandoned(
      userId = id,
      moveId = moveIdOf(id),
      now = at,
    )

  /** The same, for a move that was started by the drain or a rebalance, which names the id of the move before it has chosen the user. */
  private def giveUpStarted(env: UserMoveRepositorySpec.Env, id: UserId, moveId: UUID, from: MovePhase, error: String, at: Instant) =
    env.moves.beginAbandon(userId = id, moveId = moveId, from = from, error = error, now = at, notBefore = at) *> env.moves.abandoned(
      userId = id,
      moveId = moveId,
      now = at,
    )

  /** A user the directory places in `cell`, with the event of its creation queued for auth. */
  private def placed(env: UserMoveRepositorySpec.Env, id: UserId, cell: CellId) =
    env.users.create(
      user = UserDirectoryRecord(id, Some(cell)),
      identifiers = List(key.email(Email(s"$id@example.com"))),
      event = OutboxEvent.UpsertUser(userId = id, version = eventId(1), email = None, phone = None, login = None),
      eventId = UUID.randomUUID(),
    )

  /** The move of `id`, taken through the given phases from `Leaving`. */
  private def reach(env: UserMoveRepositorySpec.Env, id: UserId, phases: MovePhase*) =
    env.moves.start(move(id)) *> ZIO.foldLeft(phases)(MovePhase.Leaving): (from, to) =>
      (if to == MovePhase.Arrived then
         env.moves.arrived(userId = id, moveId = moveIdOf(id), digest = "digest-1", liveAt = t0, now = t0, notBefore = t0)
       else env.moves.advance(userId = id, moveId = moveIdOf(id), from = from, to = to, now = t0, notBefore = t0)).as(to)

  /** The crash of a registration: the address is claimed and no user was created, so there is no event for the cell either. */
  private def claimed(env: UserMoveRepositorySpec.Env, id: UserId, cell: CellId, at: Instant) =
    env.users.claim(List(key.email(Email(s"$id@example.com"))), UserDirectoryRecord(id, Some(cell))).unit *>
      env.fixtures.claimWrittenAt(id, at)

  private def rebalance(id: Int, from: CellId = kz1, to: Option[CellId] = Some(kz2), requested: Int = 2) =
    CellRebalance(
      id = UUID.fromString(f"00000000-0000-7000-8000-$id%012d"),
      fromCell = from,
      toCell = to,
      requested = requested,
      started = 0,
      state = RebalanceState.Running,
      createdAt = later(id.toLong),
      updatedAt = later(id.toLong),
    )

  /** [[UserMoveRepository.startRebalanceMove]] as the user it started, for the cases that do not care how a start that did not happen came about. */
  private def rebalanceMove(env: UserMoveRepositorySpec.Env)(
      rebalanceId: UUID,
      from: CellId,
      to: CellId,
      moveId: UUID,
      cap: Int,
      now: Instant,
      retryBefore: Instant,
      point: UserId,
  ) =
    env.moves.startRebalanceMove(rebalanceId, from, to, moveId, cap, now, retryBefore, point).map:
      case RebalanceStart.Started(user) => Some(user)
      case _ => None

  private def users5(env: UserMoveRepositorySpec.Env) = ZIO.foreachDiscard(1 to 5)(n => placed(env, user(n), kz1))

  /** The cells kz-1, kz-2 and kz-3 are registered for the length of each case: a move is started only to a cell that is. */
  override def testCases(env: UserMoveRepositorySpec.Env) =
    cases(env).map(_ @@ TestAspect.around(env.fixtures.registerCells(kz1, kz2, kz3), env.fixtures.removeCells(kz1, kz2, kz3).orDie))

  private def cases(env: UserMoveRepositorySpec.Env) =
    List(
      test("a started move is stored as it was given, and there is one row per user") {
        for
          started <- env.moves.start(move(u1))
          found <- env.moves.find(u1)
          other <- env.moves.find(u2)
          unfinished <- env.moves.holdsWrites(u1)
          unfinishedOther <- env.moves.holdsWrites(u2)
        yield assertTrue(started == MoveStart.Started, found.contains(move(u1)), other.isEmpty, unfinished, !unfinishedOther)
      },
      test("a move that is kept holds nothing: the user's writes are served, the move is still unfinished, and the outbox of the user is delivered") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          flippedHolds <- env.moves.holdsWrites(u1)
          held <- env.users.claimDueEvents(10, Duration.fromSeconds(0))
          kept <-
            env.moves.advance(userId = u1, moveId = moveIdOf(u1), from = MovePhase.Flipped, to = MovePhase.Kept, now = later(2), notBefore = later(2))
          keptHolds <- env.moves.holdsWrites(u1)
          stillUnfinished <- env.moves.involvesUnfinished(kz1)
          released <- env.users.claimDueEvents(10, Duration.fromSeconds(0))
          found <- env.moves.find(u1)
        yield assertTrue(
          flippedHolds,
          held.isEmpty,
          kept,
          !keptHolds,
          stillUnfinished,
          released.map(_.userId) == Vector(u1),
          found.map(_.phase).contains(MovePhase.Kept),
        )
      },
      test(
        "the users the directory places in a deleted cell are released, with their identifiers and the events waiting for the cell, in batches; the others are left",
      ) {
        val lost = CellId("move-spec-lost")
        val orphans = List(u1, u2, u3)
        for
          _ <- ZIO.foreachDiscard(orphans)(placed(env, _, lost))
          _ <- placed(env, u4, kz1)
          _ <- env.fixtures.deleted(lost)
          held <- env.users.countInRetiredCells(2)
          _ <- env.fixtures.releaseOrdered(lost)
          first <- env.moves.releaseOrphans(2)
          second <- env.moves.releaseOrphans(2)
          third <- env.moves.releaseOrphans(2)
          left <- ZIO.foreach(List(u1, u2, u3, u4))(env.users.find)
          events <- ZIO.foreach(List(u1, u2, u3, u4))(env.users.pendingEvents)
          claimedAgain <- env.users.claim(List(key.email(Email(s"$u1@example.com"))), UserDirectoryRecord(u5, Some(kz1)))
        yield assertTrue(
          first == 2,
          second == 1,
          third == 0,
          left.map(_.isDefined) == List(false, false, false, true),
          events.map(_.isEmpty) == List(true, true, true, false),
          // the address of a released user is free again
          claimedAgain.id == u5,
          // counted up to the cap, before any was released
          held.get(lost).contains(2L),
        )
      },
      test("the users of a deleted cell are left until their release is ordered: the deletion alone releases nobody") {
        val lost = CellId("move-spec-lost")
        for
          _ <- placed(env, u1, lost)
          _ <- env.fixtures.deleted(lost)
          before <- env.moves.releaseOrphans(10)
          kept <- env.users.find(u1)
          taken <- env.users.claim(List(key.email(Email(s"$u1@example.com"))), UserDirectoryRecord(u5, Some(kz1)))
          held <- env.users.countInRetiredCells(10)
          _ <- env.fixtures.releaseOrdered(lost)
          after <- env.moves.releaseOrphans(10)
          gone <- env.users.find(u1)
          emptied <- env.users.countInRetiredCells(10)
        yield assertTrue(
          before == 0,
          kept.isDefined,
          // the address is still its owner's
          taken.id == u1,
          held.get(lost).contains(1L),
          after == 1,
          gone.isEmpty,
          // a deleted cell that holds nobody is not in the answer
          !emptied.contains(lost),
        )
      },
      test("with no deleted cell, nobody is released") {
        for
          _ <- placed(env, u1, kz1)
          released <- env.moves.releaseOrphans(10)
          row <- env.users.find(u1)
        yield assertTrue(released == 0, row.isDefined)
      },
      test("a move of a user whose move is unfinished is not started, and the move is left as it was") {
        for
          _ <- env.moves.start(move(u1))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(1),
            notBefore = later(1),
          )
          again <- env.moves.start(move(u1, to = kz3, startedAt = later(5)))
          found <- env.moves.find(u1)
        yield assertTrue(again == MoveStart.InProgress, found.map(_.toCell).contains(kz2), found.map(_.phase).contains(MovePhase.Exported))
      },
      test("a finished or abandoned move is replaced by the next one of the user") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          _ <-
            env.moves.advance(userId = u1, moveId = moveIdOf(u1), from = MovePhase.Flipped, to = MovePhase.Done, now = later(2), notBefore = later(2))
          afterDone <- env.moves.start(move(u1, from = kz2, to = kz1, startedAt = later(10)))
          second <- env.moves.find(u1)
          _ <- giveUp(env, u1, MovePhase.Leaving, MoveError.DepartFailed, later(11))
          afterFailed <- env.moves.start(move(u1, from = kz2, to = kz3, startedAt = later(20)))
          third <- env.moves.find(u1)
        yield assertTrue(
          afterDone == MoveStart.Started,
          second.map(m => (m.fromCell, m.toCell, m.phase)).contains((kz2, kz1, MovePhase.Leaving)),
          afterFailed == MoveStart.Started,
          third.map(m => (m.toCell, m.startedAt, m.error)).contains((kz3, later(20), None)),
        )
      },
      test("a phase changes only from the phase the caller saw, and a change clears the attempts and the error") {
        for
          _ <- env.moves.start(move(u1))
          _ <-
            env.moves.retry(
              userId = u1,
              moveId = moveIdOf(u1),
              phase = MovePhase.Leaving,
              attempts = 2,
              error = MoveError.ExportFailed,
              now = later(1),
              notBefore = later(9),
            )
          wrong <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Exported,
            to = MovePhase.Arrived,
            now = later(2),
            notBefore = later(2),
          )
          afterWrong <- env.moves.find(u1)
          right <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(3),
            notBefore = later(3),
          )
          afterRight <- env.moves.find(u1)
        yield assertTrue(
          !wrong,
          afterWrong.map(m => (m.phase, m.attempts, m.error)).contains((MovePhase.Leaving, 2, Some(MoveError.ExportFailed))),
          right,
          afterRight.map(m => (m.phase, m.attempts, m.error, m.updatedAt, m.notBefore)).contains((MovePhase.Exported, 0, None, later(3), later(3))),
        )
      },
      test("a move is started only to a cell that is registered") {
        for
          gone <- env.moves.start(move(u1, to = CellId("kz-not-registered")))
          found <- env.moves.find(u1)
        yield assertTrue(gone == MoveStart.TargetGone, found.isEmpty)
      },
      test("a write of an instance that holds an earlier move of the user, finished and replaced by a later one, changes nothing of the later one") {
        val earlier = UUID.fromString("00000000-0000-7000-8000-0000000000e1")
        for
          _ <- placed(env, u1, kz1)
          _ <- env.moves.start(move(u1))
          _ <-
            env.moves.advance(userId = u1, moveId = moveIdOf(u1), from = MovePhase.Leaving, to = MovePhase.Done, now = later(1), notBefore = later(1))
          later1 <- env.moves.start(move(u1, from = kz1, to = kz3, startedAt = later(5)))
          advanced <-
            env.moves.advance(userId = u1, moveId = earlier, from = MovePhase.Leaving, to = MovePhase.Exported, now = later(6), notBefore = later(6))
          retried <-
            env.moves.retry(
              userId = u1,
              moveId = earlier,
              phase = MovePhase.Leaving,
              attempts = 1,
              error = MoveError.DepartFailed,
              now = later(6),
              notBefore = later(60),
            )
          departed <- env.moves.markDeparted(userId = u1, moveId = earlier, now = later(6), notBefore = later(7))
          abandoning <- env.moves.beginAbandon(
            userId = u1,
            moveId = earlier,
            from = MovePhase.Leaving,
            error = MoveError.UserGone,
            now = later(6),
            notBefore = later(6),
          )
          released <- env.moves.release(userId = u1, moveId = earlier, leasedUntil = later(5), now = later(6))
          found <- env.moves.find(u1)
        yield assertTrue(
          later1 == MoveStart.Started,
          !advanced,
          !retried,
          !departed,
          !abandoning,
          !released,
          found.map(m => (m.phase, m.attempts, m.error, m.toCell, m.notBefore)).contains((MovePhase.Leaving, 0, None, kz3, t0)),
        )
      },
      test("the flip, the arrival and the clean-up of an earlier move leave the later move of the user as it is") {
        val earlier = UUID.fromString("00000000-0000-7000-8000-0000000000e1")
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          flipped <- env.moves.flip(userId = u1, moveId = earlier, now = later(1), notBefore = later(1))
          arrived <- env.moves.arrived(userId = u1, moveId = earlier, digest = "digest-2", liveAt = later(1), now = later(1), notBefore = later(1))
          redelivered <- env.moves.redelivered(userId = u1, moveId = earlier, digest = "digest-2", now = later(1), notBefore = later(61))
          abandoned <- env.moves.abandoned(userId = u1, moveId = earlier, now = later(1))
          found <- env.moves.find(u1)
          row <- env.users.find(u1)
        yield assertTrue(
          flipped == FlipResult.NotArrived,
          !arrived,
          !redelivered,
          !abandoned,
          found.map(_.phase).contains(MovePhase.Arrived),
          row.flatMap(_.cellId).contains(kz1),
        )
      },
      test("a drain finds the user to move behind more users with an unfinished move than one batch of candidates holds") {
        val behind = env.bounds.batch * 2 + 5
        for
          _ <- ZIO.foreachDiscard(1 to behind + 1)(n => placed(env, user(n), kz1))
          _ <- ZIO.foreachDiscard(1 to behind)(n => env.moves.start(move(user(n), to = kz3)))
          taken <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 1, now = later(1), retryBefore = t0, point = zeroId)
        yield assertTrue(taken.contains(user(behind + 1)))
      },
      test("a failure is counted against the phase it was at: a move that has moved on is not touched") {
        for
          _ <- reach(env, u1, MovePhase.Exported)
          stale <-
            env.moves.retry(
              userId = u1,
              moveId = moveIdOf(u1),
              phase = MovePhase.Leaving,
              attempts = 1,
              error = MoveError.DepartFailed,
              now = later(1),
              notBefore = later(2),
            )
          current <-
            env.moves.retry(
              userId = u1,
              moveId = moveIdOf(u1),
              phase = MovePhase.Exported,
              attempts = 1,
              error = MoveError.ArriveFailed,
              now = later(1),
              notBefore = later(30),
            )
          found <- env.moves.find(u1)
        yield assertTrue(
          !stale,
          current,
          found.map(m => (m.attempts, m.error, m.notBefore)).contains((1, Some(MoveError.ArriveFailed), later(30))),
        )
      },
      test("abandoning is two guarded writes: to abandoning, only from the phase the caller saw, then to failed, keeping the error") {
        for
          _ <- env.moves.start(move(u1))
          wrong <- env.moves.beginAbandon(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Arrived,
            error = MoveError.UserGone,
            now = later(1),
            notBefore = later(1),
          )
          afterWrong <- env.moves.find(u1)
          right <- env.moves.beginAbandon(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            error = MoveError.ArriveFailed,
            now = later(2),
            notBefore = later(5),
          )
          abandoning <- env.moves.find(u1)
          stillUnfinished <- env.moves.holdsWrites(u1)
          twice <- env.moves.beginAbandon(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            error = MoveError.UserGone,
            now = later(3),
            notBefore = later(3),
          )
          finished <- env.moves.abandoned(userId = u1, moveId = moveIdOf(u1), now = later(6))
          failed <- env.moves.find(u1)
          unfinished <- env.moves.holdsWrites(u1)
          again <- env.moves.abandoned(userId = u1, moveId = moveIdOf(u1), now = later(7))
        yield assertTrue(
          !wrong,
          afterWrong.map(_.phase).contains(MovePhase.Leaving),
          right,
          abandoning.map(m => (m.phase, m.error, m.updatedAt, m.notBefore)).contains((
            MovePhase.Abandoning,
            Some(MoveError.ArriveFailed),
            later(2),
            later(5),
          )),
          // an abandoning move is not over: the user is still held back, and its events wait
          stillUnfinished,
          // the second reach for the same move changes nothing, and does not replace the error
          !twice,
          finished,
          failed.map(m => (m.phase, m.error, m.updatedAt)).contains((MovePhase.Failed, Some(MoveError.ArriveFailed), later(6))),
          !unfinished,
          !again,
        )
      },
      test("a move that is flipped, done, failed or abandoning is never given up: the flip is not rolled back") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          flipped <- env.moves.beginAbandon(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Flipped,
            error = MoveError.UserGone,
            now = later(2),
            notBefore = later(2),
          )
          _ <-
            env.moves.advance(userId = u1, moveId = moveIdOf(u1), from = MovePhase.Flipped, to = MovePhase.Done, now = later(3), notBefore = later(3))
          done <- env.moves.beginAbandon(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Done,
            error = MoveError.UserGone,
            now = later(4),
            notBefore = later(4),
          )
          found <- env.moves.find(u1)
        yield assertTrue(!flipped, !done, found.map(_.phase).contains(MovePhase.Done))
      },
      test("of two instances, one that flips and one that abandons, exactly one wins, and the loser changes nothing") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          // abandoning first: the flip finds the move gone
          abandonedFirst <- env.moves.beginAbandon(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Arrived,
            error = MoveError.UserGone,
            now = later(1),
            notBefore = later(1),
          )
          flipLost <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(2), notBefore = later(2))
          directory <- env.users.find(u1)
          _ <- placed(env, u2, kz1)
          _ <- reach(env, u2, MovePhase.Exported, MovePhase.Arrived)
          // flipping first: the abandon finds the move gone
          flipWon <- env.moves.flip(userId = u2, moveId = moveIdOf(u2), now = later(1), notBefore = later(1))
          abandonLost <- env.moves.beginAbandon(
            userId = u2,
            moveId = moveIdOf(u2),
            from = MovePhase.Arrived,
            error = MoveError.UserGone,
            now = later(2),
            notBefore = later(2),
          )
          flippedMove <- env.moves.find(u2)
        yield assertTrue(
          abandonedFirst,
          flipLost == FlipResult.NotArrived,
          directory.contains(UserDirectoryRecord(u1, Some(kz1))),
          flipWon == FlipResult.Flipped,
          !abandonLost,
          flippedMove.map(_.phase).contains(MovePhase.Flipped),
        )
      },
      test("arriving stores the digest of what was delivered and moves on from exported only; delivering again replaces it at arrived only") {
        for
          _ <- env.moves.start(move(u1))
          early <- env.moves.arrived(userId = u1, moveId = moveIdOf(u1), digest = "digest-1", liveAt = later(1), now = later(1), notBefore = later(1))
          earlyRedelivery <- env.moves.redelivered(userId = u1, moveId = moveIdOf(u1), digest = "digest-x", now = later(1), notBefore = later(61))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(2),
            notBefore = later(2),
          )
          _ <-
            env.moves.retry(
              userId = u1,
              moveId = moveIdOf(u1),
              phase = MovePhase.Exported,
              attempts = 3,
              error = MoveError.ArriveFailed,
              now = later(3),
              notBefore = later(3),
            )
          arrived <-
            env.moves.arrived(userId = u1, moveId = moveIdOf(u1), digest = "digest-1", liveAt = later(0), now = later(4), notBefore = later(5))
          found <- env.moves.find(u1)
          redelivered <- env.moves.redelivered(userId = u1, moveId = moveIdOf(u1), digest = "digest-2", now = later(6), notBefore = later(66))
          afterRedelivery <- env.moves.find(u1)
          again <- env.moves.arrived(userId = u1, moveId = moveIdOf(u1), digest = "digest-3", liveAt = later(7), now = later(7), notBefore = later(7))
        yield assertTrue(
          !early,
          !earlyRedelivery,
          arrived,
          found.map(m => (m.phase, m.digest, m.attempts, m.error, m.notBefore)).contains((MovePhase.Arrived, Some("digest-1"), 0, None, later(5))),
          // the instant the source judged the rows live at is stored with the digest it belongs to, and a redelivery keeps it
          found.flatMap(_.liveAt).contains(later(0)),
          afterRedelivery.flatMap(_.liveAt).contains(later(0)),
          redelivered,
          afterRedelivery.map(m => (m.phase, m.digest, m.updatedAt, m.notBefore)).contains((
            MovePhase.Arrived,
            Some("digest-2"),
            later(6),
            later(66),
          )),
          !again,
        )
      },
      test(
        "a parked move is made due by unpark, with its attempts and error as they were; another move, or one that is not flipped, is not touched",
      ) {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          _ <- env.moves.retry(
            userId = u1,
            moveId = moveIdOf(u1),
            phase = MovePhase.Flipped,
            attempts = 7,
            error = MoveError.KeepFailed,
            now = later(2),
            notBefore = later(21600),
          )
          otherMove <- env.moves.unpark(u1, UUID.randomUUID(), later(10))
          unchanged <- env.moves.find(u1)
          unparked <- env.moves.unpark(u1, moveIdOf(u1), later(10))
          found <- env.moves.find(u1)
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Flipped,
            to = MovePhase.Done,
            now = later(11),
            notBefore = later(11),
          )
          afterDone <- env.moves.unpark(u1, moveIdOf(u1), later(12))
        yield assertTrue(
          !otherMove,
          unchanged.map(_.notBefore).contains(later(21600)),
          unparked,
          found.map(m => (m.phase, m.attempts, m.error, m.notBefore)).contains((MovePhase.Flipped, 7, Some(MoveError.KeepFailed), later(10))),
          !afterDone,
        )
      },
      test("a redelivery after the flip stores what the target holds now, clears the failed attempts and makes the move due, still flipped") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          _ <- env.moves.retry(
            userId = u1,
            moveId = moveIdOf(u1),
            phase = MovePhase.Flipped,
            attempts = 7,
            error = MoveError.KeepFailed,
            now = later(2),
            notBefore = later(21600),
          )
          otherMove <- env.moves.redeliveredFlipped(u1, UUID.randomUUID(), "digest-9", later(8), later(10))
          done <- env.moves.redeliveredFlipped(u1, moveIdOf(u1), "digest-2", later(8), later(10))
          found <- env.moves.find(u1)
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Flipped,
            to = MovePhase.Done,
            now = later(11),
            notBefore = later(11),
          )
          afterDone <- env.moves.redeliveredFlipped(u1, moveIdOf(u1), "digest-3", later(12), later(12))
        yield assertTrue(
          !otherMove,
          done,
          found.map(m => (m.phase, m.digest, m.liveAt, m.attempts, m.error, m.notBefore)).contains(
            (MovePhase.Flipped, Some("digest-2"), Some(later(8)), 0, None, later(10)),
          ),
          !afterDone,
        )
      },
      test(
        "the users a cell cannot move out are those the directory still places there whose last move failed for a reason that repeating does not change",
      ) {
        for
          _ <- ZIO.foreachDiscard(List(u1, u2, u3))(placed(env, _, kz1))
          _ <- placed(env, user(4), kz1)
          _ <- placed(env, user(5), kz2)
          _ <- ZIO.foreachDiscard(List(user(5), u1, u2, u3, user(4)))(id => env.moves.start(move(id)))
          _ <- giveUp(env, u1, MovePhase.Leaving, MoveError.ArriveTooLarge, later(1))
          // a reason that repeating may change
          _ <- giveUp(env, u2, MovePhase.Leaving, MoveError.DepartFailed, later(1))
          _ <- giveUp(env, u3, MovePhase.Leaving, MoveError.TargetHasUser, later(1))
          // invalid_document is one a drain cannot get past either, until the cell lacks nothing
          _ <- giveUp(env, user(4), MovePhase.Leaving, MoveError.InvalidDocument, later(1))
          // the directory places this user in another cell, so it is not a user of this cell
          _ <- giveUp(env, user(5), MovePhase.Leaving, MoveError.ArriveRejected, later(1))
          all <- env.moves.blockedIn(kz1, 10)
          one <- env.moves.blockedIn(kz1, 1)
          none <- env.moves.blockedIn(kz3, 10)
        yield assertTrue(
          all.users == 3L,
          all.first.map(b => (b.userId, b.error)) == Vector(
            (u1, MoveError.ArriveTooLarge),
            (u3, MoveError.TargetHasUser),
            (user(4), MoveError.InvalidDocument),
          ),
          one.users == 3L,
          one.first.map(_.userId) == Vector(u1),
          none == MoveBlockers.none,
        )
      },
      test("an abandoning move is claimed like any unfinished one, and counted by phase and by cell") {
        for
          _ <- env.moves.start(move(u1))
          _ <- env.moves.beginAbandon(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            error = MoveError.DepartFailed,
            now = later(1),
            notBefore = later(2),
          )
          early <- env.moves.claimDue(later(1), limit = 10, lease = Duration.fromSeconds(60))
          due <- env.moves.claimDue(later(2), limit = 10, lease = Duration.fromSeconds(60))
          byPhase <- env.moves.countUnfinishedByPhase
          fromCells <- env.moves.unfinishedFromCounts
          involved <- env.moves.involvesUnfinished(kz2)
        yield assertTrue(
          early.isEmpty,
          due.map(m => (m.userId, m.phase)) == Vector((u1, MovePhase.Abandoning)),
          byPhase == Map(MovePhase.Abandoning -> 1L),
          fromCells == Map(kz1 -> 1L),
          involved,
        )
      },
      test("every move has its own id, kept with the row, and the next move of the user has another") {
        val next = UUID.fromString("00000000-0000-7000-8000-0000000000aa")
        for
          _ <- env.moves.start(move(u1))
          first <- env.moves.find(u1)
          _ <- giveUp(env, u1, MovePhase.Leaving, MoveError.DepartFailed, later(1))
          _ <- env.moves.start(move(u1, startedAt = later(2)).copy(moveId = next))
          second <- env.moves.find(u1)
        yield assertTrue(first.map(_.moveId).contains(moveIdOf(u1)), second.map(m => (m.moveId, m.digest)).contains((next, None)))
      },
      test("the source cell's acknowledgement is stored once, and the move waits the settle time") {
        for
          _ <- env.moves.start(move(u1))
          marked <- env.moves.markDeparted(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(3))
          found <- env.moves.find(u1)
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(4),
            notBefore = later(4),
          )
          late <- env.moves.markDeparted(userId = u1, moveId = moveIdOf(u1), now = later(5), notBefore = later(7))
        yield assertTrue(marked, found.map(m => (m.departedAt, m.notBefore, m.phase)).contains((Some(later(1)), later(3), MovePhase.Leaving)), !late)
      },
      test("the flip gives the directory row to the target and moves the move to flipped, together") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          result <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          directory <- env.users.find(u1)
          found <- env.moves.find(u1)
        yield assertTrue(
          result == FlipResult.Flipped,
          directory.contains(UserDirectoryRecord(u1, Some(kz2))),
          found.map(_.phase).contains(MovePhase.Flipped),
        )
      },
      test("the flip is refused when the directory names another cell than the source, and neither the row nor the move changes") {
        for
          _ <- placed(env, u1, kz3)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          result <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          directory <- env.users.find(u1)
          found <- env.moves.find(u1)
        yield assertTrue(
          result == FlipResult.NotInSource,
          directory.contains(UserDirectoryRecord(u1, Some(kz3))),
          found.map(_.phase).contains(MovePhase.Arrived),
        )
      },
      test("the flip is refused when the user is no longer in the directory") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.users.delete(u1)
          result <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          directory <- env.users.find(u1)
          found <- env.moves.find(u1)
        yield assertTrue(result == FlipResult.NotInSource, directory.isEmpty, found.map(_.phase).contains(MovePhase.Arrived))
      },
      test("the flip happens once: a move that is not arrived is not flipped, and a flipped one is not flipped again") {
        for
          _ <- placed(env, u1, kz1)
          _ <- env.moves.start(move(u1))
          early <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
          directoryEarly <- env.users.find(u1)
          _ <- reach(env, u2, MovePhase.Exported, MovePhase.Arrived)
          _ <- placed(env, u2, kz1)
          first <- env.moves.flip(userId = u2, moveId = moveIdOf(u2), now = later(2), notBefore = later(2))
          second <- env.moves.flip(userId = u2, moveId = moveIdOf(u2), now = later(3), notBefore = later(3))
          none <- env.moves.flip(userId = u3, moveId = moveIdOf(u3), now = later(3), notBefore = later(3))
        yield assertTrue(
          early == FlipResult.NotArrived,
          directoryEarly.contains(UserDirectoryRecord(u1, Some(kz1))),
          first == FlipResult.Flipped,
          second == FlipResult.NotArrived,
          none == FlipResult.NotArrived,
        )
      },
      test("the flip records the cell the user left, when, and a flip that does not happen records none") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- placed(env, u2, kz3)
          _ <- reach(env, u2, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.start(move(u3))
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(10), notBefore = later(10))
          notInSource <- env.moves.flip(userId = u2, moveId = moveIdOf(u2), now = later(11), notBefore = later(11))
          notArrived <- env.moves.flip(userId = u3, moveId = moveIdOf(u3), now = later(12), notBefore = later(12))
          left <- env.moves.formerCells(u1, t0, 10)
          leftBySecond <- env.moves.formerCells(u2, t0, 10)
          leftByThird <- env.moves.formerCells(u3, t0, 10)
        yield assertTrue(
          notInSource == FlipResult.NotInSource,
          notArrived == FlipResult.NotArrived,
          left == Vector(FormerCell(kz1, later(10))),
          leftBySecond.isEmpty,
          leftByThird.isEmpty,
        )
      },
      test("the former cells of a user are the departures at or after the instant asked, newest first, as many as asked") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(10), notBefore = later(10))
          // the user goes back to the first cell and leaves it again: two departures of kz-1 and one of kz-2
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Flipped,
            to = MovePhase.Done,
            now = later(10),
            notBefore = later(10),
          )
          _ <- env.moves.start(move(u1, from = kz2, to = kz1, startedAt = later(20)))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(20),
            notBefore = later(20),
          )
          _ <- env.moves.arrived(userId = u1, moveId = moveIdOf(u1), digest = "digest-2", liveAt = later(20), now = later(20), notBefore = later(20))
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(30), notBefore = later(30))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Flipped,
            to = MovePhase.Done,
            now = later(30),
            notBefore = later(30),
          )
          _ <- env.moves.start(move(u1, from = kz1, to = kz3, startedAt = later(40)))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(40),
            notBefore = later(40),
          )
          _ <- env.moves.arrived(userId = u1, moveId = moveIdOf(u1), digest = "digest-3", liveAt = later(40), now = later(40), notBefore = later(40))
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(50), notBefore = later(50))
          all <- env.moves.formerCells(u1, t0, 10)
          recent <- env.moves.formerCells(u1, later(30), 10)
          bounded <- env.moves.formerCells(u1, t0, 2)
          other <- env.moves.formerCells(u2, t0, 10)
        yield assertTrue(
          all == Vector(FormerCell(kz1, later(50)), FormerCell(kz2, later(30)), FormerCell(kz1, later(10))),
          recent == Vector(FormerCell(kz1, later(50)), FormerCell(kz2, later(30))),
          bounded == Vector(FormerCell(kz1, later(50)), FormerCell(kz2, later(30))),
          other.isEmpty,
        )
      },
      test("the departures of a cell are the users that left it since the instant, each once, with when the last one left, and no other cell's") {
        for
          _ <- placed(env, u1, kz1)
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(10), notBefore = later(10))
          _ <- placed(env, u2, kz1)
          _ <- reach(env, u2, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u2, moveId = moveIdOf(u2), now = later(20), notBefore = later(20))
          // u1 goes back to kz-1 and leaves it again
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Flipped,
            to = MovePhase.Done,
            now = later(20),
            notBefore = later(20),
          )
          _ <- env.moves.start(move(u1, from = kz2, to = kz1, startedAt = later(30)))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(30),
            notBefore = later(30),
          )
          _ <- env.moves.arrived(userId = u1, moveId = moveIdOf(u1), digest = "digest-2", liveAt = later(30), now = later(30), notBefore = later(30))
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(40), notBefore = later(40))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Flipped,
            to = MovePhase.Done,
            now = later(40),
            notBefore = later(40),
          )
          _ <- env.moves.start(move(u1, from = kz1, to = kz3, startedAt = later(50)))
          _ <- env.moves.advance(
            userId = u1,
            moveId = moveIdOf(u1),
            from = MovePhase.Leaving,
            to = MovePhase.Exported,
            now = later(50),
            notBefore = later(50),
          )
          _ <- env.moves.arrived(userId = u1, moveId = moveIdOf(u1), digest = "digest-3", liveAt = later(50), now = later(50), notBefore = later(50))
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(60), notBefore = later(60))
          cap = 100
          all <- env.moves.departuresOf(kz1, t0, cap)
          late <- env.moves.departuresOf(kz1, later(25), cap)
          second <- env.moves.departuresOf(kz2, t0, cap)
          none <- env.moves.departuresOf(kz1, later(100), cap)
          nobody <- env.moves.departuresOf(kz3, t0, cap)
        yield assertTrue(
          // u1 left kz-1 twice and counts once; the departure at 10 is before the instant of `late` and the one of u2 too
          all.contains(CellDepartures(users = 2, lastLeftAt = later(60), more = false)),
          late.contains(CellDepartures(users = 1, lastLeftAt = later(60), more = false)),
          second.contains(CellDepartures(users = 1, lastLeftAt = later(40), more = false)),
          none.isEmpty,
          nobody.isEmpty,
        )
      },
      test("a read of the departures of a cell looks at no more than the cap, and says when there were more") {
        val users = (1 to 5).toList.map(n => user(n))
        for
          _ <- ZIO.foreachDiscard(users.zipWithIndex): (id, n) =>
            val at = later(10L + n)
            placed(
              env,
              id,
              kz1,
            ) *> reach(env, id, MovePhase.Exported, MovePhase.Arrived) *> env.moves.flip(userId = id, moveId = moveIdOf(id), now = at, notBefore = at)
          within <- env.moves.departuresOf(kz1, t0, 5)
          capped <- env.moves.departuresOf(kz1, t0, 3)
          one <- env.moves.departuresOf(kz1, t0, 1)
        yield assertTrue(
          // exactly the cap is not more than the cap
          within.contains(CellDepartures(users = 5, lastLeftAt = later(14), more = false)),
          // the newest three are counted, and the answer says there were more
          capped.contains(CellDepartures(users = 3, lastLeftAt = later(14), more = true)),
          one.contains(CellDepartures(users = 1, lastLeftAt = later(14), more = true)),
        )
      },
      test(
        "the window of the departures of a cell gives how many users left within it and when the first and the last of them did, and reads no more than the cap",
      ) {
        val users = (1 to 5).toList.map(n => user(n))
        for
          _ <- ZIO.foreachDiscard(users.zipWithIndex): (id, n) =>
            val at = later(100L + 10 * n)
            placed(
              env,
              id,
              kz1,
            ) *> reach(env, id, MovePhase.Exported, MovePhase.Arrived) *> env.moves.flip(userId = id, moveId = moveIdOf(id), now = at, notBefore = at)
          all <- env.moves.departureWindow(kz1, t0, 100)
          since <- env.moves.departureWindow(kz1, later(115), 100)
          capped <- env.moves.departureWindow(kz1, t0, 3)
          other <- env.moves.departureWindow(kz2, t0, 100)
          after <- env.moves.departureWindow(kz1, later(1000), 100)
        yield assertTrue(
          all.contains(DepartureWindow(users = 5, firstLeftAt = later(100), lastLeftAt = later(140))),
          // the departures at 100 and 110 are before the start of the window
          since.contains(DepartureWindow(users = 3, firstLeftAt = later(120), lastLeftAt = later(140))),
          // the newest three, so that the span is the span of those
          capped.contains(DepartureWindow(users = 3, firstLeftAt = later(120), lastLeftAt = later(140))),
          other.isEmpty,
          after.isEmpty,
        )
      },
      test("pruning deletes the departures before the instant, the oldest first, as many as the limit, and keeps the rest") {
        for
          _ <- ZIO.foreachDiscard(List((u1, 10L), (u2, 20L), (u3, 30L))): (id, at) =>
            placed(env, id, kz1) *> reach(
              env,
              id,
              MovePhase.Exported,
              MovePhase.Arrived,
            ) *> env.moves.flip(userId = id, moveId = moveIdOf(id), now = later(at), notBefore = later(at))
          first <- env.moves.pruneFormerCells(later(25), 1)
          afterFirst <- env.moves.departuresOf(kz1, t0, 100)
          second <- env.moves.pruneFormerCells(later(25), 5)
          third <- env.moves.pruneFormerCells(later(25), 5)
          kept <- env.moves.formerCells(u3, t0, 10)
          gone <- env.moves.formerCells(u1, t0, 10)
        yield assertTrue(
          first == 1,
          afterFirst.contains(CellDepartures(users = 2, lastLeftAt = later(30), more = false)),
          second == 1,
          third == 0,
          kept == Vector(FormerCell(kz1, later(30))),
          gone.isEmpty,
        )
      },
      test("only the unfinished moves that are due are claimed, oldest first, and each is leased") {
        for
          _ <- env.moves.start(move(u1, startedAt = t0))
          _ <- env.moves.start(move(u2, startedAt = later(1), notBefore = later(100)))
          _ <- env.moves.start(move(u3, startedAt = later(2)))
          _ <- giveUp(env, u3, MovePhase.Leaving, MoveError.DepartFailed, later(3))
          claimed <- env.moves.claimDue(later(10), limit = 10, lease = Duration.fromSeconds(60))
          leasedAgain <- env.moves.claimDue(later(20), limit = 10, lease = Duration.fromSeconds(60))
          afterLease <- env.moves.claimDue(later(71), limit = 10, lease = Duration.fromSeconds(60))
          afterNotBefore <- env.moves.claimDue(later(101), limit = 10, lease = Duration.fromSeconds(60))
        yield assertTrue(
          claimed.map(_.userId) == Vector(u1),
          // the lease is taken until `now + lease`, so another instance finds nothing, and takes it over once it ran out
          leasedAgain.isEmpty,
          afterLease.map(_.userId) == Vector(u1),
          afterNotBefore.map(_.userId) == Vector(u2),
        )
      },
      test("a move is claimed at most once at a time: instances that claim together are given disjoint moves") {
        val users = (1 to 12).map(user)
        for
          _ <- ZIO.foreachDiscard(users)(id => env.moves.start(move(id)))
          claims <- ZIO.foreachPar(1 to 4)(_ => env.moves.claimDue(later(1), limit = 12, lease = Duration.fromSeconds(60)))
          ids = claims.flatten.map(_.userId)
        yield assertTrue(ids.size == 12, ids.distinct.size == 12)
      },
      test("the limit of a claim is kept") {
        for
          _ <- ZIO.foreachDiscard(1 to 5)(n => env.moves.start(move(user(n), startedAt = later(n))))
          claimed <- env.moves.claimDue(later(10), limit = 2, lease = Duration.fromSeconds(60))
        yield assertTrue(claimed.map(_.userId) == Vector(user(1), user(2)))
      },
      test("moves are listed newest first, of a cell (from it or to it), of a phase, up to the limit") {
        for
          _ <- env.moves.start(move(u1, from = kz1, to = kz2, startedAt = t0))
          _ <- env.moves.start(move(u2, from = kz2, to = kz3, startedAt = later(1)))
          _ <- env.moves.start(move(u3, from = kz3, to = kz1, startedAt = later(2)))
          _ <- giveUp(env, u2, MovePhase.Leaving, MoveError.DepartFailed, later(3))
          all <- env.moves.list(None, None, 10)
          ofKz2 <- env.moves.list(Some(kz2), None, 10)
          failed <- env.moves.list(None, Some(MovePhase.Failed), 10)
          failedOfKz1 <- env.moves.list(Some(kz1), Some(MovePhase.Failed), 10)
          limited <- env.moves.list(None, None, 2)
        yield assertTrue(
          all.map(_.userId) == Vector(u3, u2, u1),
          ofKz2.map(_.userId) == Vector(u2, u1),
          failed.map(_.userId) == Vector(u2),
          failedOfKz1.isEmpty,
          limited.map(_.userId) == Vector(u3, u2),
        )
      },
      test("the unfinished moves are counted by phase, by the cell they leave, and by whether a cell is part of one") {
        for
          _ <- env.moves.start(move(u1, from = kz1, to = kz2))
          _ <- env.moves.start(move(u2, from = kz1, to = kz3))
          _ <- env.moves.start(move(u3, from = kz2, to = kz3))
          _ <- env.moves.advance(userId = u2, moveId = moveIdOf(u2), from = MovePhase.Leaving, to = MovePhase.Exported, now = t0, notBefore = t0)
          _ <- giveUp(env, u3, MovePhase.Leaving, MoveError.DepartFailed, t0)
          byPhase <- env.moves.countUnfinishedByPhase
          fromCells <- env.moves.unfinishedFromCounts
          kz1Involved <- env.moves.involvesUnfinished(kz1)
          kz2Involved <- env.moves.involvesUnfinished(kz2)
          kz3Involved <- env.moves.involvesUnfinished(kz3)
          kz9Involved <- env.moves.involvesUnfinished(CellId("kz-9"))
        yield assertTrue(
          byPhase == Map(MovePhase.Leaving -> 1L, MovePhase.Exported -> 1L),
          fromCells == Map(kz1 -> 2L),
          kz1Involved,
          kz2Involved,
          // the move to kz-3 that is unfinished is u2's; the abandoned one of u3 is not
          kz3Involved,
          !kz9Involved,
        )
      },
      test("a move that is over, one way or the other, does not make a cell a part of an unfinished move") {
        for
          _ <- env.moves.start(move(u1, from = kz1, to = kz2))
          _ <- giveUp(env, u1, MovePhase.Leaving, MoveError.DepartFailed, t0)
          involved <- env.moves.involvesUnfinished(kz2)
        yield assertTrue(!involved)
      },
      test("the events of a user with an unfinished move wait, and are claimed once the move is done or abandoned") {
        for
          _ <- placed(env, u1, kz1)
          _ <- placed(env, u2, kz1)
          _ <- env.moves.start(move(u1))
          whileMoving <- env.users.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- env.users.rescheduleEvent(whileMoving.head.id, Duration.fromSeconds(0))
          _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
          _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = t0, notBefore = t0)
          flipped <- env.users.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- env.moves.advance(userId = u1, moveId = moveIdOf(u1), from = MovePhase.Flipped, to = MovePhase.Done, now = t0, notBefore = t0)
          afterDone <- env.users.claimDueEvents(10, Duration.fromSeconds(0))
        yield assertTrue(
          // the user of no move is served meanwhile
          whileMoving.map(_.userId) == Vector(u2),
          flipped.map(_.userId) == Vector(u2),
          afterDone.map(_.userId).contains(u1),
        )
      },
      test("a pending event stays queued in order behind a move that was abandoned, and is then claimed") {
        for
          _ <- placed(env, u1, kz1)
          _ <- env.moves.start(move(u1))
          held <- env.users.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- giveUp(env, u1, MovePhase.Leaving, MoveError.DepartFailed, t0)
          released <- env.users.claimDueEvents(10, Duration.fromSeconds(0))
        yield assertTrue(held.isEmpty, released.map(_.userId) == Vector(u1))
      },
      suite("the drain of a cell")(
        test("a user of the cell that has no move is taken, to the target given, with the reason drain") {
          for
            _ <- placed(env, u1, kz1)
            _ <- placed(env, u2, kz2)
            taken <- env.moves.startDrain(kz1, kz3, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = zeroId)
            found <- env.moves.find(u1)
            other <- env.moves.find(u2)
            nobody <- env.moves.startDrain(kz1, kz3, drainMoveId, cap = 4, now = later(2), retryBefore = t0, point = zeroId)
          yield assertTrue(
            taken.contains(u1),
            found.map(m => (m.fromCell, m.toCell, m.reason, m.phase, m.startedAt, m.notBefore, m.moveId, m.digest)).contains(
              (kz1, kz3, MoveReason.Drain, MovePhase.Leaving, later(1), later(1), drainMoveId, None),
            ),
            // only the cell's own users; the one move of the user is in progress
            other.isEmpty,
            nobody.isEmpty,
          )
        },
        test("at most cap moves with the reason drain leave the cell at a time, and a finished one makes room") {
          for
            _ <- ZIO.foreachDiscard(1 to 5)(n => placed(env, user(n), kz1))
            first <- ZIO.foreach(1 to 4)(_ => env.moves.startDrain(kz1, kz2, drainMoveId, cap = 2, now = later(1), retryBefore = t0, point = zeroId))
            _ <- giveUpStarted(env, first.flatten.head, drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(2))
            afterOne <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 2, now = later(3), retryBefore = t0, point = zeroId)
          yield assertTrue(first.flatten.size == 2, afterOne.isDefined)
        },
        test("moves of an administrator are not counted against the pacing, nor are moves out of another cell") {
          for
            _ <- ZIO.foreachDiscard(1 to 4)(n => placed(env, user(n), kz1))
            _ <- env.moves.start(move(user(10), from = kz1, reason = MoveReason.Admin))
            _ <- env.moves.start(move(user(11), from = kz2, reason = MoveReason.Drain))
            started <-
              ZIO.foreach(1 to 4)(_ => env.moves.startDrain(kz1, kz3, drainMoveId, cap = 2, now = later(1), retryBefore = t0, point = zeroId))
          yield assertTrue(started.flatten.size == 2)
        },
        test("instances that drain together keep to the cap") {
          for
            _ <- ZIO.foreachDiscard(1 to 12)(n => placed(env, user(n), kz1))
            started <-
              ZIO.foreachPar(1 to 8)(_ => env.moves.startDrain(kz1, kz2, drainMoveId, cap = 3, now = later(1), retryBefore = t0, point = zeroId))
            unfinished <- env.moves.unfinishedFromCounts
          yield assertTrue(started.flatten.size == 3, started.flatten.distinct.size == 3, unfinished == Map(kz1 -> 3L))
        },
        test("a user whose last move is done is taken again, and one whose move failed only after the retry time") {
          for
            _ <- placed(env, u1, kz1)
            _ <- placed(env, u2, kz1)
            _ <- reach(env, u1, MovePhase.Exported, MovePhase.Arrived)
            _ <- env.moves.flip(userId = u1, moveId = moveIdOf(u1), now = later(1), notBefore = later(1))
            _ <- env.moves.advance(
              userId = u1,
              moveId = moveIdOf(u1),
              from = MovePhase.Flipped,
              to = MovePhase.Done,
              now = later(2),
              notBefore = later(2),
            )
            // u1 is in kz-2 now; the directory is put back so that it is in the cell again
            _ <- env.users.delete(u1)
            _ <- placed(env, u1, kz1)
            _ <- env.moves.start(move(u2))
            _ <- giveUp(env, u2, MovePhase.Leaving, MoveError.ArriveFailed, later(100))
            // u2 failed at 100: not tried before 100 + retry; u1 is done and taken at once
            early <- env.moves.startDrain(kz1, kz3, drainMoveId, cap = 4, now = later(101), retryBefore = later(101 - 600), point = zeroId)
            tooEarly <- env.moves.startDrain(kz1, kz3, drainMoveId, cap = 4, now = later(102), retryBefore = later(102 - 600), point = zeroId)
            retryTime <- env.moves.startDrain(kz1, kz3, drainMoveId, cap = 4, now = later(701), retryBefore = later(101), point = zeroId)
            retried <- env.moves.find(u2)
          yield assertTrue(
            early.contains(u1),
            tooEarly.isEmpty,
            retryTime.contains(u2),
            retried.map(m => (m.phase, m.reason, m.attempts, m.error, m.toCell)).contains((MovePhase.Leaving, MoveReason.Drain, 0, None, kz3)),
          )
        },
        test("a drain that is given a point takes the first user from there on, and wraps to the start of the cell's ids when there is none") {
          for
            _ <- placed(env, u1, kz1)
            _ <- placed(env, u2, kz1)
            _ <- placed(env, u3, kz1)
            fromSecond <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = u2)
            fromThird <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 4, now = later(2), retryBefore = t0, point = u3)
            wrapped <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 4, now = later(3), retryBefore = t0, point = u3)
          yield assertTrue(fromSecond.contains(u2), fromThird.contains(u3), wrapped.contains(u1))
        },
        test(
          "a drain whose point is past a long run of users that cannot be taken yet finds the user after them, which a walk from the start does not",
        ) {
          val blocked = env.bounds.batch * env.bounds.rounds + 5
          // the ids are ordered: the first `blocked` users have a move that failed at the retry time, the last one has none
          def id(n: Int) = UserId(UUID(0L, n.toLong))
          for
            _ <- ZIO.foreachDiscard(1 to blocked)(n =>
              placed(env, id(n), kz1) *> env.moves.start(move(id(n))) *> giveUp(env, id(n), MovePhase.Leaving, MoveError.ArriveFailed, later(100)),
            )
            last = id(blocked + 1)
            _ <- placed(env, last, kz1)
            fromStart <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 4, now = later(101), retryBefore = later(101 - 600), point = zeroId)
            fromLast <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 4, now = later(102), retryBefore = later(102 - 600), point = last)
          yield assertTrue(fromStart.isEmpty, fromLast.contains(last))
        },
        test("a user with an unfinished move of an administrator is left to it") {
          for
            _ <- placed(env, u1, kz1)
            _ <- env.moves.start(move(u1, to = kz3))
            taken <- env.moves.startDrain(kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = zeroId)
            found <- env.moves.find(u1)
          yield assertTrue(taken.isEmpty, found.map(m => (m.toCell, m.reason)).contains((kz3, MoveReason.Admin)))
        },
      ),
      test("when more are due than the limit, the longest overdue are claimed (by their due time, then their start)") {
        for
          _ <- env.moves.start(move(u1, startedAt = t0, notBefore = later(5)))
          _ <- env.moves.start(move(u2, startedAt = later(1), notBefore = t0))
          _ <- env.moves.start(move(u3, startedAt = later(2), notBefore = t0))
          claimed <- env.moves.claimDue(later(10), limit = 2, lease = Duration.fromSeconds(60))
        yield assertTrue(claimed.map(_.userId).toSet == Set(u2, u3))
      },
      suite("a claim with no user behind it")(
        test(
          "older than the given time, with the move abandoning: the user's identifiers and row are deleted and the move is failed as claim_released",
        ) {
          for
            _ <- claimed(env, u1, kz1, t0)
            _ <- env.moves.start(move(u1))
            _ <- env.moves.beginAbandon(
              userId = u1,
              moveId = moveIdOf(u1),
              from = MovePhase.Leaving,
              error = MoveError.SourceLacksUser,
              now = later(1),
              notBefore = later(1),
            )
            released <- env.moves.releaseClaim(u1, kz1, createdBefore = later(10), now = later(11))
            user <- env.users.find(u1)
            owner <- env.users.findByIdentifier(key.email(Email(s"$u1@example.com")))
            found <- env.moves.find(u1)
          yield assertTrue(
            released,
            user.isEmpty,
            owner.isEmpty,
            found.map(m => (m.phase, m.error, m.updatedAt)).contains((MovePhase.Failed, Some(MoveError.ClaimReleased), later(11))),
          )
        },
        test("a young claim is left as it is") {
          for
            _ <- claimed(env, u1, kz1, later(20))
            _ <- env.moves.start(move(u1))
            _ <- env.moves.beginAbandon(
              userId = u1,
              moveId = moveIdOf(u1),
              from = MovePhase.Leaving,
              error = MoveError.SourceLacksUser,
              now = later(1),
              notBefore = later(1),
            )
            released <- env.moves.releaseClaim(u1, kz1, createdBefore = later(10), now = later(11))
            user <- env.users.find(u1)
            owner <- env.users.findByIdentifier(key.email(Email(s"$u1@example.com")))
            found <- env.moves.find(u1)
          yield assertTrue(!released, user.nonEmpty, owner.nonEmpty, found.map(_.phase).contains(MovePhase.Abandoning))
        },
        test("a user the directory places in another cell, or whose move is not abandoning, is left as it is") {
          for
            _ <- claimed(env, u1, kz2, t0)
            _ <- env.moves.start(move(u1))
            _ <- env.moves.beginAbandon(
              userId = u1,
              moveId = moveIdOf(u1),
              from = MovePhase.Leaving,
              error = MoveError.SourceLacksUser,
              now = later(1),
              notBefore = later(1),
            )
            elsewhere <- env.moves.releaseClaim(u1, kz1, createdBefore = later(10), now = later(11))
            _ <- claimed(env, u2, kz1, t0)
            _ <- env.moves.start(move(u2))
            leaving <- env.moves.releaseClaim(u2, kz1, createdBefore = later(10), now = later(11))
            nobody <- env.moves.releaseClaim(u3, kz1, createdBefore = later(10), now = later(11))
            user1 <- env.users.find(u1)
            user2 <- env.users.find(u2)
          yield assertTrue(!elsewhere, !leaving, !nobody, user1.nonEmpty, user2.nonEmpty)
        },
        test("a user with an event still waiting for the cell is left as it is: the cell may not have been given it yet") {
          for
            _ <- placed(env, u1, kz1)
            _ <- env.fixtures.claimWrittenAt(u1, t0)
            _ <- env.moves.start(move(u1))
            _ <- env.moves.beginAbandon(
              userId = u1,
              moveId = moveIdOf(u1),
              from = MovePhase.Leaving,
              error = MoveError.SourceLacksUser,
              now = later(1),
              notBefore = later(1),
            )
            released <- env.moves.releaseClaim(u1, kz1, createdBefore = later(10), now = later(11))
            user <- env.users.find(u1)
          yield assertTrue(!released, user.nonEmpty)
        },
      ),
      suite("the rebalance of a cell")(
        test("the smallest and the largest id of the users of a cell are found, and none for a cell with nobody") {
          for
            _ <- users5(env)
            _ <- placed(env, user(9), kz2)
            range <- env.moves.userIdRange(kz1)
            none <- env.moves.userIdRange(kz3)
          yield assertTrue(range.contains((user(1), user(5))), none.isEmpty)
        },
        test("the ends of a cell's ids are found when the users of another cell have many larger ids, and many smaller ones") {
          for
            _ <- ZIO.foreachDiscard(10 to 40)(n => placed(env, user(n), kz2))
            _ <- ZIO.foreachDiscard(3 to 5)(n => placed(env, user(n), kz1))
            _ <- ZIO.foreachDiscard(41 to 60)(n => placed(env, user(n), kz3))
            oldest <- env.moves.userIdRange(kz1)
            middle <- env.moves.userIdRange(kz2)
            newest <- env.moves.userIdRange(kz3)
          yield assertTrue(oldest.contains((user(3), user(5))), middle.contains((user(10), user(40))), newest.contains((user(41), user(60))))
        },
        test(
          "a move is started from the point given on, in the order of the id, with the reason rebalance, and the count of the rebalance is raised",
        ) {
          val r = rebalance(1)
          for
            _ <- users5(env)
            created <- env.rebalances.create(r)
            first <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(3))
            second <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(2), retryBefore = t0, point = user(3))
            third <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(3), retryBefore = t0, point = user(3))
            found <- env.moves.find(user(3))
            listed <- env.rebalances.list(10)
          yield assertTrue(
            created,
            first.contains(user(3)),
            second.contains(user(4)),
            // asked for two: no third
            third.isEmpty,
            found.map(m => (m.fromCell, m.toCell, m.reason, m.phase)).contains((kz1, kz2, MoveReason.Rebalance, MovePhase.Leaving)),
            listed.map(l => (l.rebalance.started, l.moved, l.failed)) == Vector((2, 0L, 0L)),
          )
        },
        test("with nobody from the point on, the search wraps to the start of the cell's ids") {
          val r = rebalance(1, requested = 2)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            first <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(5))
            second <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(2), retryBefore = t0, point = user(5))
          yield assertTrue(first.contains(user(5)), second.contains(user(1)))
        },
        test("users with an unfinished move, and users whose last move failed less than retryAfter ago, are skipped") {
          val r = rebalance(1, requested = 5)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- env.moves.start(move(user(1), to = kz3))
            _ <- env.moves.start(move(user(2), to = kz3))
            _ <- giveUp(env, user(2), MovePhase.Leaving, MoveError.DepartFailed, later(100))
            taken <- ZIO.foreach(1 to 5)(n =>
              rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(200 + n), retryBefore = later(100 - 1), point = user(1)),
            )
          yield assertTrue(taken.flatten == Vector(user(3), user(4), user(5)))
        },
        test("a failed move is offered again once retryAfter has passed") {
          val r = rebalance(1, requested = 5)
          for
            _ <- placed(env, user(1), kz1)
            _ <- env.rebalances.create(r)
            _ <- env.moves.start(move(user(1), to = kz3))
            _ <- giveUp(env, user(1), MovePhase.Leaving, MoveError.DepartFailed, later(100))
            taken <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(800), retryBefore = later(200), point = user(1))
          yield assertTrue(taken.contains(user(1)))
        },
        test("a user whose last move failed in this rebalance is not offered again by it, and is by the next one") {
          val r = rebalance(1, requested = 5)
          val next = rebalance(2, requested = 5)
          for
            _ <- ZIO.foreachDiscard(1 to 2)(n => placed(env, user(n), kz1))
            _ <- env.rebalances.create(r)
            first <- rebalanceMove(env)(r.id, kz1, kz2, moveIdOf(user(1)), cap = 9, now = later(1), retryBefore = t0, point = user(1))
            _ <- giveUpStarted(env, user(1), moveIdOf(user(1)), MovePhase.Leaving, MoveError.ArriveFailed, later(2))
            // the retry time has passed, and still the rebalance that saw it fail leaves it alone: the next candidate is the other user, then nobody
            second <-
              rebalanceMove(env)(r.id, kz1, kz2, moveIdOf(user(2)), cap = 9, now = later(900), retryBefore = later(800), point = user(1))
            _ <- giveUpStarted(env, user(2), moveIdOf(user(2)), MovePhase.Leaving, MoveError.ArriveFailed, later(901))
            third <-
              rebalanceMove(env)(r.id, kz1, kz2, UUID.randomUUID(), cap = 9, now = later(1800), retryBefore = later(1700), point = user(1))
            // a cell has one running rebalance at a time
            _ <- env.rebalances.stop(r.id, later(1799))
            _ <- env.rebalances.create(next)
            other <- rebalanceMove(env)(
              next.id,
              kz1,
              kz2,
              UUID.randomUUID(),
              cap = 9,
              now = later(1801),
              retryBefore = later(1700),
              point = user(1),
            )
          yield assertTrue(first.contains(user(1)), second.contains(user(2)), third.isEmpty, other.contains(user(1)))
        },
        test("a target that is not registered, or has a retirement, takes nobody, and the cell is not said to be exhausted for it") {
          val r = rebalance(1, requested = 5)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            gone <- env.moves.startRebalanceMove(r.id, kz1, CellId("kz-9"), drainMoveId, cap = 9, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.fixtures.retiring(kz2)
            retiring <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(2), retryBefore = t0, point = user(1))
            open <- env.moves.startRebalanceMove(r.id, kz1, kz3, drainMoveId, cap = 9, now = later(3), retryBefore = t0, point = user(1))
            listed <- env.rebalances.list(10)
          yield assertTrue(
            gone == RebalanceStart.NotStarted,
            retiring == RebalanceStart.NotStarted,
            open == RebalanceStart.Started(user(1)),
            listed.map(_.rebalance.started) == Vector(1),
          )
        },
        test("at most cap moves of the rebalance leave the cell at a time") {
          val r = rebalance(1, requested = 5)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            started <- ZIO.foreach(1 to 5)(_ =>
              rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 2, now = later(1), retryBefore = t0, point = user(1)),
            )
          yield assertTrue(started.flatten.size == 2)
        },
        test("instances that start moves together do not start more than the cap, or than were asked for") {
          val r = rebalance(1, requested = 3)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            started <- ZIO.foreachPar(1 to 8)(_ =>
              rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(1), retryBefore = t0, point = user(1)),
            )
            listed <- env.rebalances.list(10)
          yield assertTrue(started.flatten.size == 3, started.flatten.distinct.size == 3, listed.map(_.rebalance.started) == Vector(3))
        },
        test(
          "a rebalance that has started fewer than it was asked for ends as done once the search finds nobody left to take and no move is unfinished",
        ) {
          val r = rebalance(1, requested = 5)
          for
            _ <- placed(env, user(1), kz1)
            _ <- placed(env, user(2), kz1)
            _ <- env.rebalances.create(r)
            _ <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(2), retryBefore = t0, point = user(1))
            // both are taken: the search finds nobody, but their moves are unfinished
            whileMoving <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(3), retryBefore = t0, point = user(1))
            notEnded <- env.rebalances.finishIfExhausted(r.id, later(3))
            // both fail in this rebalance, which then offers neither again
            _ <- giveUpStarted(env, user(1), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(4))
            _ <- giveUpStarted(env, user(2), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(4))
            nobody <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(5), retryBefore = later(3), point = user(1))
            ended <- env.rebalances.finishIfExhausted(r.id, later(5))
            listed <- env.rebalances.list(10)
          yield assertTrue(
            whileMoving == RebalanceStart.Exhausted,
            !notEnded,
            nobody == RebalanceStart.Exhausted,
            ended,
            listed.map(l => (l.rebalance.state, l.moved, l.failed)) == Vector((RebalanceState.Done, 0L, 2L)),
          )
        },
        test(
          "the search says the cell is exhausted only when it read all of it: a user it may take, one that failed in the rebalance, and a cell it gave up on",
        ) {
          val r = rebalance(1, requested = 5)
          for
            _ <- placed(env, user(1), kz1)
            _ <- placed(env, user(2), kz1)
            _ <- env.rebalances.create(r)
            _ <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(1), retryBefore = t0, point = user(1))
            _ <- giveUpStarted(env, user(1), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(2))
            // user 2 has no move: there is a candidate, but the cap is reached, so nothing is started and nothing is said of the cell
            fromPoint <-
              env.moves.startRebalanceMove(r.id, kz1, kz2, moveIdOf(user(2)), cap = 0, now = later(3), retryBefore = later(2), point = user(2))
            _ <- env.moves.startRebalanceMove(r.id, kz1, kz2, moveIdOf(user(2)), cap = 9, now = later(4), retryBefore = later(2), point = user(1))
            _ <- giveUpStarted(env, user(2), moveIdOf(user(2)), MovePhase.Leaving, MoveError.DepartFailed, later(5))
            // both failed in this rebalance: it offers neither again, from whatever point it looks
            nobodyFromStart <-
              env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(6), retryBefore = later(5), point = user(1))
            nobodyFromEnd <-
              env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(6), retryBefore = later(5), point = user(2))
            ended <- env.rebalances.finishIfExhausted(r.id, later(7))
            again <- env.rebalances.finishIfExhausted(r.id, later(8))
          yield assertTrue(
            fromPoint == RebalanceStart.NotStarted,
            nobodyFromStart == RebalanceStart.Exhausted,
            nobodyFromEnd == RebalanceStart.Exhausted,
            ended,
            !again,
          )
        },
        test(
          "a candidate beyond the batches one call reads is not exhaustion: nothing is started, the call says so, and the rebalance is not ended",
        ) {
          val r = rebalance(1, requested = 5)
          val behind = env.bounds.batch * env.bounds.rounds
          for
            _ <- ZIO.foreachDiscard(1 to behind + 1)(n => placed(env, user(n), kz1))
            _ <- ZIO.foreachDiscard(1 to behind)(n => env.moves.start(move(user(n), to = kz3)))
            _ <- env.rebalances.create(r)
            // the user that may be taken is the last, further than `rounds` batches from either the point or the start
            gaveUp <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(1), retryBefore = t0, point = user(1))
            // from a point next to it, the search finds it
            found <- env.moves.startRebalanceMove(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(3), retryBefore = t0, point = user(behind + 1))
          yield assertTrue(gaveUp == RebalanceStart.NotStarted, found == RebalanceStart.Started(user(behind + 1)))
        },
        test("a rebalance that is stopped, done, or unknown starts nothing") {
          val r = rebalance(1)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            stopped <- env.rebalances.stop(r.id, later(1))
            afterStop <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(2), retryBefore = t0, point = user(1))
            unknown <-
              rebalanceMove(env)(UUID.randomUUID(), kz1, kz2, drainMoveId, cap = 4, now = later(2), retryBefore = t0, point = user(1))
            stoppedAgain <- env.rebalances.stop(r.id, later(3))
          yield assertTrue(stopped, afterStop.isEmpty, unknown.isEmpty, !stoppedAgain)
        },
        test("a cell has one running rebalance at a time, and another once it is stopped") {
          for
            first <- env.rebalances.create(rebalance(1))
            second <- env.rebalances.create(rebalance(2))
            otherCell <- env.rebalances.create(rebalance(3, from = kz2, to = None))
            running <- env.rebalances.running
            _ <- env.rebalances.stop(rebalance(1).id, later(5))
            afterStop <- env.rebalances.create(rebalance(4))
          yield assertTrue(first, !second, otherCell, running.map(_.fromCell).toSet == Set(kz1, kz2), afterStop)
        },
        test("it is done when it has started what it was asked for and none of its moves is unfinished, and the moved and failed ones are counted") {
          val r = rebalance(1, requested = 2)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            whileMoving <- env.rebalances.finishIfComplete(r.id, later(2))
            _ <- env.moves.advance(
              userId = user(1),
              moveId = drainMoveId,
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(3),
              notBefore = later(3),
            )
            _ <- giveUpStarted(env, user(2), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(3))
            finished <- env.rebalances.finishIfComplete(r.id, later(4))
            again <- env.rebalances.finishIfComplete(r.id, later(5))
            listed <- env.rebalances.list(10)
          yield assertTrue(
            !whileMoving,
            finished,
            !again,
            listed.map(l => (l.rebalance.state, l.moved, l.failed, l.remaining)) == Vector((RebalanceState.Done, 1L, 1L, 0L)),
          )
        },
        test("what a rebalance moved and what failed in it reads the same after it ended as before, with the moves no longer counted") {
          val r = rebalance(1, requested = 2)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.moves.advance(
              userId = user(1),
              moveId = drainMoveId,
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(3),
              notBefore = later(3),
            )
            _ <- giveUpStarted(env, user(2), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(3))
            before <- env.rebalances.list(10)
            running <- env.rebalances.listRunning
            _ <- env.rebalances.finishIfComplete(r.id, later(4))
            // the user's next move takes it out of a running rebalance's count (above); a finished one keeps what it stored
            _ <- env.moves.start(move(user(1), from = kz2, to = kz1, startedAt = later(5)))
            after <- env.rebalances.list(10)
            noneRunning <- env.rebalances.listRunning
          yield assertTrue(
            before.map(l => (l.moved, l.failed)) == Vector((1L, 1L)),
            running == before,
            after.map(l => (l.rebalance.state, l.moved, l.failed)) == Vector((RebalanceState.Done, 1L, 1L)),
            noneRunning.isEmpty,
          )
        },
        test("a rebalance that is stopped stores what it moved when none of its moves is unfinished, and counts them while one is") {
          val r = rebalance(1, requested = 3)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.moves.advance(
              userId = user(1),
              moveId = drainMoveId,
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(2),
              notBefore = later(2),
            )
            stopped <- env.rebalances.stop(r.id, later(3))
            // the move of user 2 is still in flight: it finishes after the stop, and the listing follows it
            whileInFlight <- env.rebalances.list(10)
            _ <- giveUpStarted(env, user(2), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(4))
            afterwards <- env.rebalances.list(10)
          yield assertTrue(
            stopped,
            whileInFlight.map(l => (l.rebalance.state, l.moved, l.failed)) == Vector((RebalanceState.Stopped, 1L, 0L)),
            afterwards.map(l => (l.moved, l.failed)) == Vector((1L, 1L)),
          )
        },
        test(
          "a rebalance stopped with a move in flight stores its numbers when that move ends: a later move of one of its users does not change them",
        ) {
          val r = rebalance(1, requested = 3)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.moves.advance(
              userId = user(1),
              moveId = drainMoveId,
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(2),
              notBefore = later(2),
            )
            _ <- env.rebalances.stop(r.id, later(3))
            // the move of user 2 was in flight at the stop and fails now: the last move of the rebalance has ended
            _ <- giveUpStarted(env, user(2), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(4))
            ended <- env.rebalances.list(10)
            // both users are moved again, by an administrator: their rows of the moves are no longer the rebalance's
            _ <- env.moves.start(move(user(1), from = kz2, to = kz1, startedAt = later(5)))
            _ <- env.moves.start(move(user(2), from = kz1, to = kz2, startedAt = later(5)))
            afterwards <- env.rebalances.list(10)
          yield assertTrue(
            ended.map(l => (l.rebalance.state, l.moved, l.failed)) == Vector((RebalanceState.Stopped, 1L, 1L)),
            afterwards.map(l => (l.moved, l.failed)) == Vector((1L, 1L)),
          )
        },
        test(
          "a rebalance stopped with two moves in flight stores its numbers only when the last of them ends, and counts the one that ended as done",
        ) {
          val r = rebalance(1, requested = 3)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.rebalances.stop(r.id, later(2))
            _ <- giveUpStarted(env, user(2), drainMoveId, MovePhase.Leaving, MoveError.DepartFailed, later(3))
            // user 2 is moved again while the move of user 1 is still in flight: nothing was stored yet, so the failure is no longer counted
            _ <- env.moves.start(move(user(2), from = kz1, to = kz2, startedAt = later(4)))
            oneInFlight <- env.rebalances.list(10)
            _ <- env.moves.advance(
              userId = user(1),
              moveId = drainMoveId,
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(5),
              notBefore = later(5),
            )
            _ <- env.moves.start(move(user(1), from = kz2, to = kz1, startedAt = later(6)))
            afterwards <- env.rebalances.list(10)
          yield assertTrue(
            oneInFlight.map(l => (l.moved, l.failed)) == Vector((0L, 0L)),
            afterwards.map(l => (l.moved, l.failed)) == Vector((1L, 0L)),
          )
        },
        test("a rebalance that is stopped with nothing in flight keeps the numbers it stopped with") {
          val r = rebalance(1, requested = 3)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.moves.advance(
              userId = user(1),
              moveId = drainMoveId,
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(2),
              notBefore = later(2),
            )
            before <- env.rebalances.list(10)
            _ <- env.rebalances.stop(r.id, later(3))
            _ <- env.moves.start(move(user(1), from = kz2, to = kz1, startedAt = later(5)))
            after <- env.rebalances.list(10)
          yield assertTrue(
            before.map(l => (l.moved, l.failed)) == Vector((1L, 0L)),
            after.map(l => (l.rebalance.state, l.moved, l.failed)) == Vector((RebalanceState.Stopped, 1L, 0L)),
          )
        },
        test("it is not done while it has started fewer than it was asked for") {
          val r = rebalance(1, requested = 3)
          for
            _ <- users5(env)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.moves.advance(
              userId = user(1),
              moveId = moveIdOf(user(1)),
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(3),
              notBefore = later(3),
            )
            finished <- env.rebalances.finishIfComplete(r.id, later(4))
          yield assertTrue(!finished)
        },
        test("the next move of a user takes it out of the rebalance's count") {
          val r = rebalance(1, requested = 1)
          for
            _ <- placed(env, user(1), kz1)
            _ <- env.rebalances.create(r)
            _ <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 4, now = later(1), retryBefore = t0, point = user(1))
            _ <- env.moves.advance(
              userId = user(1),
              moveId = moveIdOf(user(1)),
              from = MovePhase.Leaving,
              to = MovePhase.Done,
              now = later(2),
              notBefore = later(2),
            )
            _ <- env.moves.start(move(user(1), from = kz2, to = kz1, startedAt = later(3)))
            listed <- env.rebalances.list(10)
          yield assertTrue(listed.map(l => (l.moved, l.failed)) == Vector((0L, 0L)))
        },
      ),
    )

object UserMoveRepositorySpec:
  /** What the cases need of the store that its own methods cannot produce: a directory row written at a given time. */
  trait Fixtures:
    def claimWrittenAt(user: UserId, at: Instant): Task[Unit]

    /** Registers the cells, closed, in a partition and a region of their own. */
    def registerCells(cells: CellId*): Task[Unit]

    /** Removes the cells (and the retirements of them) that [[registerCells]] registered. */
    def removeCells(cells: CellId*): Task[Unit]

    /** Records a retirement of the cell under way, with an heir that is not registered. */
    def retiring(cell: CellId): Task[Unit]

    /** Records the cell as deleted, with no heir: its id is taken and nothing answers for it (what [[UserMoveRepositorySpec.Fixtures.removeCells]] also takes away). */
    def deleted(cell: CellId): Task[Unit]

    /** Records that an operator ordered the users of the deleted cell to be released. */
    def releaseOrdered(cell: CellId): Task[Unit]

  /** `bounds` are those `moves` was built with: a spec reads them to put more users in the way than one search looks at, and a small pair keeps that cheap. */
  case class Env(
      moves: UserMoveRepository,
      users: UserRepository,
      rebalances: CellRebalanceRepository,
      fixtures: Fixtures,
      bounds: UserMoveRepository.CandidateBounds,
  )
