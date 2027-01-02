package versola.central.users

import zio.*
import zio.test.*

import java.time.Instant

/** The settings of the moves: what is refused at start, and the observed rate of a drain. */
object UserMoveSettingsSpec extends ZIOSpecDefault:

  private val now = Instant.parse("2026-12-14T10:00:00Z")
  private def ago(seconds: Long) = now.minusSeconds(seconds)

  def spec = suite("UserMoveSettings")(
    suite("problem")(
      test("the defaults are usable, and parallel is within the ceiling") {
        assertTrue(
          UserMoveSettings.problem(UserMoveSettings()).isEmpty,
          UserMoveSettings().parallel >= 8,
          UserMoveSettings().parallel <= 16,
          UserMoveSettings().batchSize >= UserMoveSettings().parallel,
        )
      },
      test("parallel from 1 to the ceiling is accepted, and outside it is refused with the name of the key") {
        val ok = List(1, UserMoveSettings.MaxParallel).map(parallel =>
          UserMoveSettings.problem(UserMoveSettings().copy(parallel = parallel, batchSize = 64)),
        )
        val refused = List(0, -1, UserMoveSettings.MaxParallel + 1).map(parallel =>
          UserMoveSettings.problem(UserMoveSettings().copy(parallel = parallel, batchSize = 64)),
        )
        assertTrue(ok.forall(_.isEmpty), refused.forall(_.exists(_.contains("user-moves.parallel"))))
      },
      test("a batch smaller than parallel is refused: the instance could never drive the moves a cell is allowed") {
        assertTrue(UserMoveSettings.problem(UserMoveSettings().copy(parallel = 12, batchSize = 8)).exists(_.contains("user-moves.batch-size")))
      },
      test("a lease that is not longer than two renewals is refused, and one that is longer is accepted; the default is") {
        val settings = UserMoveSettings().copy(leaseRenewal = Duration.fromSeconds(10))
        assertTrue(
          UserMoveSettings.problem(UserMoveSettings()).isEmpty,
          UserMoveSettings.problem(settings.copy(lease = Duration.fromSeconds(20))).exists(_.contains("user-moves.lease")),
          UserMoveSettings.problem(settings.copy(lease = Duration.fromSeconds(21))).isEmpty,
          UserMoveSettings.problem(settings.copy(leaseRenewal = Duration.Zero)).exists(_.contains("user-moves.lease-renewal")),
        )
      },
      test("the lease does not depend on how long a transfer may take: a step is kept by its renewals, not by the length of the lease") {
        val slow = UserMoveSettings().copy(transferTimeout = Duration.fromSeconds(600), callTimeout = Duration.fromSeconds(60))
        assertTrue(UserMoveSettings.problem(slow).isEmpty, slow.retirementLease.compareTo(Duration.fromSeconds(1260)) > 0)
      },
      test("fewer than one unanswered arrival before a move is abandoned is refused") {
        assertTrue(
          UserMoveSettings.problem(UserMoveSettings(arrivalTimeouts = 0)).exists(_.contains("user-moves.arrival-timeouts")),
          UserMoveSettings.problem(UserMoveSettings(arrivalTimeouts = 1)).isEmpty,
        )
      },
      test("a budget of exports in memory that does not hold one export is refused: no user could be moved") {
        val one = TransferBudget.MaxExportBytes
        assertTrue(
          UserMoveSettings.problem(UserMoveSettings(transferMemoryBytes = one - 1)).exists(_.contains("user-moves.transfer-memory-bytes")),
          UserMoveSettings.problem(UserMoveSettings(transferMemoryBytes = one)).isEmpty,
        )
      },
      test("a poll interval that is not positive is refused") {
        assertTrue(UserMoveSettings.problem(UserMoveSettings().copy(pollInterval = Duration.Zero)).exists(_.contains("user-moves.poll-interval")))
      },
    ),
    suite("movedPerMinute")(
      test("is the users that left over the time since the first of them, per minute") {
        // 120 users in the last 120 seconds: 60 a minute
        val rate = UserMoveSettings.movedPerMinute(Some(DepartureWindow(users = 120, firstLeftAt = ago(120), lastLeftAt = ago(1))), now)
        assertTrue(rate.contains(60.0))
      },
      test("looks no further back than the window the repository read: a first departure at the start of it is the whole window") {
        val rate = UserMoveSettings.movedPerMinute(Some(DepartureWindow(users = 300, firstLeftAt = ago(300), lastLeftAt = ago(0))), now)
        assertTrue(rate.contains(60.0))
      },
      test("the first users to leave are not a rate of thousands a minute: the span is at least 30 seconds") {
        val rate = UserMoveSettings.movedPerMinute(Some(DepartureWindow(users = 1, firstLeftAt = ago(0), lastLeftAt = ago(0))), now)
        assertTrue(rate.contains(2.0))
      },
      test("is unknown when nobody left in the window") {
        assertTrue(UserMoveSettings.movedPerMinute(None, now).isEmpty)
      },
      test("is unknown when the last user left more than two minutes ago: the cell is not moving users now, and no estimate is made from before") {
        val stale = UserMoveSettings.movedPerMinute(Some(DepartureWindow(users = 100, firstLeftAt = ago(280), lastLeftAt = ago(121))), now)
        val fresh = UserMoveSettings.movedPerMinute(Some(DepartureWindow(users = 100, firstLeftAt = ago(280), lastLeftAt = ago(119))), now)
        assertTrue(stale.isEmpty, fresh.isDefined)
      },
    ),
  )
