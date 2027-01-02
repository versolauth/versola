package versola.user.move

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.revocation.{PostgresAuthRevocationRepository, RevocationCause}
import versola.util.postgres.{RoundTrips, Step}
import versola.util.revocation.{Revocation, RevocationKey}
import zio.*
import zio.test.*

import java.sql.SQLException
import java.time.Instant
import java.util.UUID
import java.util.concurrent.{CountDownLatch, TimeUnit}

/** What [[UserWriteFence]] promises of the database, with two connections: that the departure a move's start committed while a writer waited
  * for the lock is the one the writer reads, and what it costs in round trips (see [[RoundTrips]]).
  *
  * It is only the storage's: the behaviour a repository is held to is in the abstract specs, and what the fence does to each of them is run by
  * the runner of each. */
object PostgresUserWriteFenceSpec extends ZIOSpec[TransactorZIO]:

  override val bootstrap = RoundTrips.transactor

  private val user = UUID.fromString("00000000-0000-0000-0000-0000000000c1")
  private val other = UUID.fromString("00000000-0000-0000-0000-0000000000c2")
  private val moveId = UUID.fromString("00000000-0000-0000-0000-0000000000d1")
  private val now = Instant.parse("2026-12-01T10:00:00Z")
  private val Wait = 10.seconds

  private def clean = ZIO.succeed(RoundTrips.shared).flatMap: xa =>
    xa.connect(sql"TRUNCATE TABLE user_departures, auth_revocations".update.run())

  private def leave(xa: TransactorZIO, who: UUID, state: DepartureState) =
    xa.connect:
      sql"""INSERT INTO user_departures (user_id, to_cell, move_id, state, at)
            VALUES ($who, 'kz-2', $moveId, ${state.value}, $now)""".update.run()

  /** The start of a move as it is made: the exclusive lock, the row, and the transaction still open until `release`. */
  private def holdingBegin(xa: TransactorZIO, entered: CountDownLatch, release: CountDownLatch) =
    xa.transact:
      UserWriteFence.lockExclusively(user)
      sql"""INSERT INTO user_departures (user_id, to_cell, move_id, state, at)
            VALUES ($user, 'kz-2', $moveId, ${DepartureState.Leaving.value}, $now)""".update.run()
      entered.countDown()
      release.await(Wait.toSeconds, TimeUnit.SECONDS)
      ()

  private def holdingFence(xa: TransactorZIO, entered: CountDownLatch, release: CountDownLatch, who: UUID) =
    UserWriteFence.transactMeasured(xa, "hold-the-fence")(who)({
      entered.countDown()
      release.await(Wait.toSeconds, TimeUnit.SECONDS)
      ()
    })

  private def revocationOf(key: String): Revocation = Revocation(key = RevocationKey.Jti(key), expiresAt = now.plusSeconds(60), issuedBefore = None)

  private def revocationStep(key: String, who: UUID) =
    PostgresAuthRevocationRepository.upsertStepForUser(
      revocation = revocationOf(key),
      cause = RevocationCause.Revoke,
      tenantId = None,
      userId = versola.user.model.UserId(who),
    )

  private def revocations(xa: TransactorZIO) = xa.connect(sql"SELECT count(*) FROM auth_revocations".query[Long].run().head)

  private def stillRunning(fiber: Fiber[?, ?]) = ZIO.sleep(500.millis) *> fiber.poll.map(_.isEmpty)

  def spec = (suite("UserWriteFence on Postgres")(
    suite("the lock and the departure read")(
      test(
        "ONE statement that takes the lock and reads the departure in a subquery does not see the row of the move it waited for: why they are two",
      ) {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          holder <- holdingBegin(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          writer <- xa.transact:
            sql"""SELECT pg_advisory_xact_lock_shared(${UserWriteFence.LockNamespace}, hashtext(${user.toString})) IS NOT NULL,
                         (SELECT state FROM user_departures WHERE user_id = $user)""".query[(Boolean, Option[String])].run().head
          .fork
          waiting <- stillRunning(writer)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          seen <- writer.join
          committed <- xa.connect(sql"SELECT state FROM user_departures WHERE user_id = $user".query[String].run().headOption)
        // The begin has committed `leaving`, and the statement that waited for it read the table as it was before.
        yield assertTrue(waiting, seen == (true, None), committed.contains("leaving"))
      },
      test("the fence, the lock and the read sent as one message, sees the row of the move it waited for, and writes nothing") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          holder <- holdingBegin(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          // The write is sent in the same message as the fence and is undone with the refused transaction.
          writer <- UserWriteFence.transactWith(xa, "late-write")(user)(revocationStep("late", user))(_ => ()).either.fork
          waiting <- stillRunning(writer)
          during <- revocations(xa)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          result <- writer.join
          after <- revocations(xa)
        yield assertTrue(waiting, during == 0L, result == Left(DepartureRefusal.Leaving), after == 0L)
      },
      test("the lock timeout bounds the wait for the fence only: once the exclusive lock is held the transaction has none") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          after <- xa.transact:
            UserWriteFence.lockExclusively(user)
            sql"SELECT current_setting('lock_timeout')".query[String].run().head
        yield assertTrue(after == "0")
      },
      test("a user who has moved is refused with the cell, and a user who is neither is served") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          _ <- leave(xa, user, DepartureState.Moved)
          moved <- UserWriteFence.transactMeasured(xa, "moved")(user)(()).either
          served <- UserWriteFence.transactMeasured(xa, "served")(other)(()).either
        yield assertTrue(moved == Left(DepartureRefusal.Moved("kz-2")), served == Right(()))
      },
      test("a transaction of two users is refused when either of them is leaving, and takes the locks of both") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          _ <- leave(xa, other, DepartureState.Leaving)
          refused <- UserWriteFence.transactMeasuredOfTwo(xa, "two")(user, other)(()).either
          served <- UserWriteFence.transactMeasuredOfTwo(xa, "two")(user, user)(()).either
        yield assertTrue(refused == Left(DepartureRefusal.Leaving), served == Right(()))
      },
      test("two writers of one user hold the shared fence together: neither waits for the other") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          holder <- holdingFence(xa, entered, release, user).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          second <- UserWriteFence.transactMeasured(xa, "second")(user)(()).timeoutFail("second writer waited")(5.seconds)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
        yield assertTrue(second == ())
      },
    ),
    suite("a statement sent with the fence that fails")(
      test("is the refusal when the user is leaving, and is the failure itself when not") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          broken = Step.run(sql"SELECT 1 / 0")
          served <- UserWriteFence.transactWith(xa, "broken")(user)(broken)(_ => ()).either
          _ <- leave(xa, user, DepartureState.Leaving)
          refused <- UserWriteFence.transactWith(xa, "broken")(user)(broken)(_ => ()).either
        yield assertTrue(served.left.exists(_.isInstanceOf[SQLException]), refused == Left(DepartureRefusal.Leaving))
      },
    ),
    suite("round trips (the executions of a statement, and the commit; the BEGIN travels with the first)")(
      test("the fence alone is one message and a commit") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          counted <- RoundTrips.counted(UserWriteFence.transactMeasured(xa, "alone")(user)(()))
        yield assertTrue(counted._1 == 2)
      },
      test("the fence of two users is still one message") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          counted <- RoundTrips.counted(UserWriteFence.transactMeasuredOfTwo(xa, "two")(user, other)(()))
        yield assertTrue(counted._1 == 2)
      },
      test("a write sent with the fence adds no round trip") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          counted <- RoundTrips.counted(UserWriteFence.transactWith(xa, "write")(user)(revocationStep("one", user))(_ => ()))
          written <- revocations(xa)
        yield assertTrue(counted._1 == 2, written == 1L)
      },
      test("a refused transaction is the message and the rollback") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          _ <- leave(xa, user, DepartureState.Leaving)
          counted <- RoundTrips.counted(UserWriteFence.transactWith(xa, "write")(user)(revocationStep("one", user))(_ => ()).either)
          written <- revocations(xa)
        yield assertTrue(counted._1 == 2, counted._2 == Left(DepartureRefusal.Leaving), written == 0L)
      },
    ),
  ) @@ TestAspect.before(clean) @@ TestAspect.after(clean) @@ TestAspect.sequential @@ TestAspect.withLiveClock)
