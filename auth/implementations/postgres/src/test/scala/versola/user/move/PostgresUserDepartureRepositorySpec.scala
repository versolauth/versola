package versola.user.move

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.json.JsonBDbCodec
import versola.auth.model.{CredentialDeviceType, CredentialId, PasskeyRecord}
import versola.oauth.challenge.passkey.PostgresPasskeyRepository
import versola.oauth.challenge.password.PostgresPasswordRepository
import versola.oauth.challenge.password.model.PasswordChangeEffect
import versola.oauth.client.model.{AuthMethodRef, ClientId, ScopeToken}
import versola.oauth.revocation.PostgresAuthRevocationRepository
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.PostgresSessionRepository
import versola.oauth.session.model.{ClientEntry, PublicSessionId, RefreshTokenFamilyId, RefreshTokenRecord, SessionRecord, UserAgentId}
import versola.user.model.UserId
import versola.user.move.UserMoveDocument.*
import versola.user.move.UserMoveRepository.Written
import versola.user.move.UserMoveRepositorySpec.*
import versola.util.MAC
import versola.util.postgres.{BasicCodecs, PostgresSpec, RoundTrips}
import versola.util.revocation.{Revocation as RevocationRecord, RevocationKey}
import versola.util.{Salt, Secret}
import zio.json.EncoderOps
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}
import zio.test.*
import zio.{Chunk, Clock, Fiber, Task, ZIO, ZLayer, durationInt}

import java.time.Instant
import java.util.UUID
import java.util.concurrent.{CountDownLatch, TimeUnit}

/** [[UserDepartureRepositorySpec]] on Postgres, and what only this storage has: the locks the start of a move and the import of a tombstone wait for. */
object PostgresUserDepartureRepositorySpec extends PostgresSpec, UserDepartureRepositorySpec, PostgresMoveStand:

  /** What the fence is: an advisory lock, which only this storage has. Taken here by a transaction that holds it open on latches, so that a case
    * can say what waits for what. */
  private val Wait = 10.seconds

  private def holdingFence(xa: TransactorZIO, entered: CountDownLatch, release: CountDownLatch) =
    UserWriteFence.transactMeasured(xa, "hold-the-fence")(userOne)({
      entered.countDown()
      release.await(Wait.toSeconds, TimeUnit.SECONDS)
      ()
    })

  /** A transaction that holds the lock of the user as the start of a move does, with the departure written and not yet committed. */
  private def holdingBegin(xa: TransactorZIO, entered: CountDownLatch, release: CountDownLatch) =
    xa.transact:
      UserWriteFence.lockExclusively(userOne)
      sql"""INSERT INTO user_departures (user_id, to_cell, move_id, state, at)
            VALUES ($userOne, ${"kz-2"}, $moveOne, ${DepartureState.Leaving.value}, $now)""".update.run()
      entered.countDown()
      release.await(Wait.toSeconds, TimeUnit.SECONDS)
      ()

  /** A transaction that holds the arrival lock of the user as the writing of an arrival does, with the user inserted and not yet committed. */
  private def holdingArrival(xa: TransactorZIO, entered: CountDownLatch, release: CountDownLatch) =
    xa.transact:
      PostgresUserMoveRepository.lockArrival(userOne)
      sql"INSERT INTO users (id, claims) VALUES ($userOne, '{}'::jsonb)".update.run()
      entered.countDown()
      release.await(Wait.toSeconds, TimeUnit.SECONDS)
      ()

  private def stillRunning(fiber: Fiber[?, ?]) = ZIO.sleep(500.millis) *> fiber.poll.map(_.isEmpty)

  override def implementationCases(env: Env) =
    List(
      test(
        "what the departures send is counted: the start of a move is its lock and row in one message and the notification, the reads are one message each",
      ) {
        val counting = PostgresUserDepartureRepository(RoundTrips.shared)
        val rows = TombstoneRows(Nil, Nil, List(Tombstone.User(userTwo, "kz-3", now.plusSeconds(3600))), None)
        for
          begun <- RoundTrips.counted(counting.begin(UserId(userOne), "kz-2", moveOne, now))
          again <- RoundTrips.counted(counting.begin(UserId(userOne), "kz-2", moveTwo, now))
          snapshot <- RoundTrips.counted(counting.snapshot(now.minusSeconds(60)))
          summary <- RoundTrips.counted(counting.summary(now.minusSeconds(60)))
          imported <- RoundTrips.counted(counting.importTombstones(rows, now))
        yield assertTrue(
          // the lock with the insert, the notification, the commit
          begun == (3, true),
          // the lock with the insert (which writes nothing), the commit
          again == (2, false),
          snapshot._1 == 1,
          snapshot._2.users == Set(UserId(userOne)),
          summary._1 == 1,
          summary._2.leaving == 1L,
          // the lock, the rows and the notification, the commit
          imported._1 == 2,
        )
      },
      test("a batch of tombstones is imported in the same round trips whatever it holds: 2500 of each kind as one of each") {
        val counting = PostgresUserDepartureRepository(RoundTrips.shared)
        def id(n: Int) = Chunk.fromArray(Array.fill[Byte](30)(9) ++ Array((n >> 8).toByte, n.toByte))
        def batch(from: Int, size: Int) =
          TombstoneRows(
            tokens = (from until from + size).toList.map(n => Tombstone.Token(id(n), "kz-3", "app", now.plusSeconds(100), now)),
            sessions =
              (from until from + size).toList.map(n => Tombstone.Session(id(10000 + n), s"v1.kz-1.sid-$n", "kz-3", now.plusSeconds(100), now)),
            users = (from until from + size).toList.map(n => Tombstone.User(UUID(7L, n.toLong), "kz-3", now.plusSeconds(100))),
            next = None,
          )
        for
          small <- RoundTrips.counted(counting.importTombstones(batch(from = 0, size = 1), now))
          large <- RoundTrips.counted(counting.importTombstones(batch(from = 1, size = 2500), now))
          tokens <- env.fixtures.tombstones
          sessions <- env.fixtures.sessionTombstones
          users <- env.fixtures.departedUsers
        yield assertTrue(small._1 == large._1, tokens.size == 2501, sessions.size == 2501, users.size == 2501)
      },
      test("the import of a user's tombstone waits for the arrival lock of that user and then stores nothing for the user who arrived") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val rows = TombstoneRows(
          Nil,
          Nil,
          List(Tombstone.User(userOne, "kz-3", now.plusSeconds(3600)), Tombstone.User(userTwo, "kz-3", now.plusSeconds(3600))),
          None,
        )
        for
          xa <- ZIO.service[TransactorZIO]
          holder <- holdingArrival(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          imported <- env.departures.importTombstones(rows, now).fork
          waiting <- stillRunning(imported)
          during <- env.fixtures.departedUsers
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          _ <- imported.join
          after <- env.fixtures.departedUsers
          away <- env.departures.findAway(UserId(userOne))
        yield assertTrue(waiting, during.isEmpty, after.map(_._1) == List(userTwo), away.isEmpty)
      } @@ TestAspect.withLiveClock,
      test("the start of a move waits for a writer that holds the user's fence, and returns when it has finished") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          holder <- holdingFence(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          begun <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now).fork
          waiting <- stillRunning(begun)
          notYet <- env.departures.find(UserId(userOne))
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          result <- begun.join
          found <- env.departures.find(UserId(userOne))
        yield assertTrue(waiting, notYet.isEmpty, result, found.map(_.state).contains(DepartureState.Leaving))
      } @@ TestAspect.withLiveClock,
      test("the start of a move fails with the lock timeout while a writer holds the fence, writes nothing, and succeeds once it is released") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          holder <- holdingFence(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          busy <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now).either
          none <- env.departures.find(UserId(userOne))
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          again <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
        yield assertTrue(busy == Left(DepartureBusy), none.isEmpty, again)
      } @@ TestAspect.withLiveClock,
      test("a writer that starts while the start of a move holds the lock waits, and is then refused with nothing written") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          holder <- holdingBegin(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          writer <- env.revocations.revoke(
            RevocationRecord(key = RevocationKey.Jti("late"), expiresAt = now.plusSeconds(60), issuedBefore = None),
            RevocationCause.Revoke,
            None,
            Some(UserId(userOne)),
          ).either.fork
          waiting <- stillRunning(writer)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          result <- writer.join
          written <- env.fixtures.revocations
        yield assertTrue(waiting, result == Left(DepartureRefusal.Leaving), written == 0)
      } @@ TestAspect.withLiveClock,
    )
