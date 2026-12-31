package versola.central.users

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.topology.CellId
import versola.util.{DatabaseSpecBase, Email, Secret}
import zio.test.*
import zio.{Duration, Task, ZIO}

import java.time.Instant
import java.util.UUID

/** What [[CellRebalanceRepository]] is held to, whichever storage keeps it (versolauth/versola#557): a rebalance is created once per cell at
  * a time, counts the moves it started and how they ended, is stopped, and ends when nobody is left to take. The moves themselves are
  * [[UserMoveRepository]]'s, so the stand is the one of [[UserMoveRepositorySpec]]: its `Env` and its fixtures. */
trait CellRebalanceRepositorySpec extends DatabaseSpecBase[UserMoveRepositorySpec.Env], UserMoveCases:
  self: ZIOSpec[TransactorZIO] =>

  /** The cells kz-1, kz-2 and kz-3 are registered for the length of each case: a move is started only to a cell that is. */
  override def testCases(env: UserMoveRepositorySpec.Env) =
    cases(env).map(_ @@ TestAspect.around(env.fixtures.registerCells(kz1, kz2, kz3), env.fixtures.removeCells(kz1, kz2, kz3).orDie))

  private def cases(env: UserMoveRepositorySpec.Env) =
    List(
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
        test("a user given up as many times in a row as a rebalance puts up with is not offered, however long ago the last was") {
          val r = rebalance(1, requested = 5)
          for
            _ <- placed(env, user(1), kz1)
            _ <- env.rebalances.create(r)
            _ <- ZIO.foreachDiscard(1 to UserMove.BlockedAfter): n =>
              env.moves.start(move(user(1), to = kz3, reason = MoveReason.Drain)) *>
                giveUp(env, user(1), MovePhase.Leaving, MoveError.DepartFailed, later(100L + n))
            taken <- rebalanceMove(env)(r.id, kz1, kz2, drainMoveId, cap = 9, now = later(90000), retryBefore = later(89400), point = user(1))
          yield assertTrue(taken.isEmpty)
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
        test("a rebalance is stored as it was given, and the list is the newest first and no longer than the limit asked for") {
          val first = rebalance(1)
          val second = rebalance(2, from = kz2, to = None, requested = 7)
          val third = rebalance(3, from = kz3, to = Some(kz1))
          for
            _ <- ZIO.foreachDiscard(List(first, second, third))(env.rebalances.create)
            all <- env.rebalances.list(10)
            two <- env.rebalances.list(2)
            running <- env.rebalances.running
          yield assertTrue(
            all.map(_.rebalance) == Vector(third, second, first),
            all.forall(status => status.moved == 0L && status.failed == 0L),
            two.map(_.rebalance.id) == Vector(third.id, second.id),
            running.toSet == Set(first, second, third),
          )
        },
        test("a rebalance that was stopped or is done is not among the running ones, and is still listed") {
          val stopped = rebalance(1)
          val live = rebalance(2, from = kz2, to = None)
          for
            _ <- env.rebalances.create(stopped)
            _ <- env.rebalances.create(live)
            _ <- env.rebalances.stop(stopped.id, later(9))
            running <- env.rebalances.running
            listedRunning <- env.rebalances.listRunning
            all <- env.rebalances.list(10)
          yield assertTrue(
            running.map(_.id) == Vector(live.id),
            listedRunning.map(_.rebalance.id) == Vector(live.id),
            all.map(l => (l.rebalance.id, l.rebalance.state)) ==
              Vector((live.id, RebalanceState.Running), (stopped.id, RebalanceState.Stopped)),
            all.find(_.rebalance.id == stopped.id).map(_.rebalance.updatedAt).contains(later(9)),
          )
        },
      ),
    )
