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

object PostgresUserMoveRepositorySpec extends PostgresSpec, UserMoveRepositorySpec, PostgresMoveStand:

  private val Wait = 10.seconds

  /** A writer of the user's rows as far as the fence is concerned: it holds the SHARED side, with no departure read, so that it can sit there
    * while the user is `leaving` (a writer that finds that is refused and lets go at once). */
  private def holdingSharedFence(xa: TransactorZIO, entered: CountDownLatch, release: CountDownLatch) =
    xa.transact:
      sql"SELECT 1 FROM pg_advisory_xact_lock_shared(${UserWriteFence.LockNamespace}, hashtext(${userOne.toString}))".query[Int].run()
      entered.countDown()
      release.await(Wait.toSeconds, TimeUnit.SECONDS)
      ()

  /** A plain connection that holds the row lock of the user's row for `hold` and then commits: what the purge of the user's rows waits for. */
  private def holdingUserRow(xa: TransactorZIO, entered: CountDownLatch, hold: Long) =
    xa.transact:
      sql"SELECT 1 FROM users WHERE id = ${userOne} FOR UPDATE".query[Int].run()
      entered.countDown()
      Thread.sleep(hold)
      ()

  private def stillRunning(fiber: Fiber[?, ?]) = ZIO.sleep(500.millis) *> fiber.poll.map(_.isEmpty)

  /** What only this storage promises: the sequence that gives `user_passwords` its ids is moved past the ids a user arrives with, or the
    * next password written in this cell would be given one of them. */
  override def implementationCases(env: Env) =
    List(
      test("the rows of a user are read for a move in one message: nine tables, one round trip and the commit") {
        for
          _ <- env.fixtures.seed(documentOne)
          counted <- RoundTrips.counted(PostgresUserMoveRepository(RoundTrips.shared).read(UserId(userOne), moveOne, now))
          plain <- env.moves.read(UserId(userOne), moveOne, now).map(_.map(_.document))
        yield assertTrue(counted._1 == 2, counted._2.isDefined, counted._2.map(_.document) == plain)
      },
      test("an arrival asks everything it decides from in one message, the clash included, and one that is refused sends nothing more") {
        val counting = PostgresUserMoveRepository(RoundTrips.shared)
        for
          _ <- env.fixtures.seed(documentOne)
          taken <- RoundTrips.counted(counting.write(documentOne.copy(roles = Nil), "kz-1", now))
        yield assertTrue(taken == (2, Written.Taken))
      },
      test("the arrival of a user is two messages and the commit, whether the user is new or is replaced: the decision, then every row") {
        val counting = PostgresUserMoveRepository(RoundTrips.shared)
        for
          _ <- TestClock.setTime(now)
          inserted <- RoundTrips.counted(counting.write(documentOne, "kz-1", now))
          replaced <- RoundTrips.counted(counting.write(documentOne, "kz-1", now))
          rows <- env.fixtures.rowsOf(userOne)
        yield assertTrue(inserted == (3, Written.Inserted), replaced == (3, Written.Replaced), rows > 0)
      },
      test("the completion of a move is two messages and the commit: the lock with the rows, then the tombstones, the deletion and the new state") {
        val counting = PostgresUserMoveRepository(RoundTrips.shared)
        val roomy = 64 * 1024 * 1024
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(liveOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          counted <- RoundTrips.counted(counting.complete(UserId(userOne), moveOne, digestOf(liveOne), now, knowsAll, roomy))
          rows <- env.fixtures.rowsOf(userOne)
        yield assertTrue(counted._1 == 3, counted._2.isInstanceOf[UserMoveRepository.Completed.Moved], rows == 0)
      },
      test("keeping an arrival is its lock and its update in one message, and discarding one is a message that reads and one that writes") {
        val counting = PostgresUserMoveRepository(RoundTrips.shared)
        for
          written <- env.moves.write(documentOne, "kz-1", now)
          discarded <- RoundTrips.counted(counting.discard(UserId(userOne), moveOne, "kz-1", now))
          rows <- env.fixtures.rowsOf(userOne)
          nothing <- RoundTrips.counted(counting.discard(UserId(userTwo), moveTwo, "kz-1", now))
          again <- env.moves.write(documentOne.copy(moveId = moveTwo), "kz-1", now)
          kept <- RoundTrips.counted(counting.keep(UserId(userOne), moveTwo, now))
        yield assertTrue(
          written == Written.Inserted,
          // the lock and the reads, the deletions and the new state, the commit
          discarded == (3, Some("kz-1")),
          rows == 0,
          nothing == (3, None),
          again == Written.Inserted,
          kept == (2, true),
        )
      },
      test("a write the fence refuses is counted in auth_user_write_refused_total by the state of the user, and one it lets through is not") {
        def counted(state: String) = Metric.counter("auth_user_write_refused_total").tagged(MetricLabel("state", state)).value.map(_.count)
        def write = env.revocations.revoke(
          RevocationRecord(key = RevocationKey.Jti("counted"), expiresAt = now.plusSeconds(60), issuedBefore = None),
          RevocationCause.Revoke,
          None,
          Some(UserId(userOne)),
        ).either
        for
          xa <- ZIO.service[TransactorZIO]
          fixtures = PostgresDepartureFixtures(xa)
          leavingBefore <- counted("leaving")
          movedBefore <- counted("moved")
          served <- write
          leavingServed <- counted("leaving")
          _ <- fixtures.leaving(UserId(userOne))
          _ <- write
          leavingAfter <- counted("leaving")
          _ <- fixtures.moved(UserId(userOne), "kz-2")
          _ <- write
          movedAfter <- counted("moved")
        yield assertTrue(served.isRight, leavingServed == leavingBefore, leavingAfter == leavingBefore + 1.0, movedAfter == movedBefore + 1.0)
      },
      test(
        "a write into a table with no reference to users cannot commit once the start of a move has returned: refresh token, passkey, password, revocation",
      ) {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          token <- PostgresSessionRepository(xa).createRefreshToken(
            versola.util.MAC(Array.fill(32)(5.toByte)),
            None,
            RefreshTokenRecord(
              familyId = RefreshTokenFamilyId("family"),
              sessionId = versola.util.MAC(Array.fill(32)(6.toByte)),
              publicSessionId = PublicSessionId("public"),
              userId = UserId(userOne),
              clientId = ClientId("app"),
              audience = Nil,
              authorizationDetails = None,
              scope = Set(ScopeToken("read")),
              issuedAt = now,
              expiresAt = now.plusSeconds(3600),
              requestedClaims = None,
              uiLocales = None,
              nonce = None,
              amr = Set(AuthMethodRef.pwd),
              authTime = now,
              acr = None,
              cnf = None,
            ),
            None,
          ).either
          passkey <- PostgresPasskeyRepository(xa).insert(
            PasskeyRecord(
              id = CredentialId(Array.fill(32)(7.toByte)),
              userId = UserId(userOne),
              publicKey = Array.fill(16)(8.toByte),
              signatureCounter = 0L,
              deviceType = CredentialDeviceType.MultiDevice,
              backedUp = true,
              backupEligible = true,
              transports = Nil,
              attestationObject = None,
              clientDataJson = None,
              aaguid = None,
              name = None,
              lastUsedAt = None,
              createdAt = now,
              updatedAt = now,
            ),
          ).either
          password <- PostgresPasswordRepository(xa).createTemporary(
            UserId(userOne),
            Secret(Array.fill(16)(9.toByte)),
            Salt(Array.fill(16)(10.toByte)),
            now.plusSeconds(60),
            PasswordChangeEffect.Untouched,
          ).either
          revocation <- env.revocations.revoke(
            RevocationRecord(key = RevocationKey.Jti("after"), expiresAt = now.plusSeconds(60), issuedBefore = None),
            RevocationCause.Revoke,
            None,
            Some(UserId(userOne)),
          ).either
          rows <- env.fixtures.rowsOf(userOne)
          revocations <- env.fixtures.revocations
        yield assertTrue(
          token == Left(DepartureRefusal.Leaving),
          passkey == Left(DepartureRefusal.Leaving),
          password == Left(DepartureRefusal.Leaving),
          revocation == Left(DepartureRefusal.Leaving),
          rows == 0,
          revocations == 0,
        )
      },
      test(
        "a session the repository ended before the export is not carried, and one that is live is: ended by a logout, a force-logout, a forgotten device",
      ) {
        def session(n: Int, publicId: String) =
          SessionRecord(
            userId = UserId(userOne),
            clients = List(ClientEntry(appClient, now)),
            userAgentId = UserAgentId(agentOne.id),
            createdAt = now,
            amr = Map.empty,
            publicId = PublicSessionId(publicId),
            expiresAt = now,
          )
        def macOf(n: Int) = MAC(Array.fill(32)(n.toByte))
        val terms = RevocationTerms(RevocationCause.Logout, ttl = 10.minutes, tenantId = None, ttlByClient = Map(appClient -> 5.minutes))
        for
          _ <- TestClock.setTime(now)
          xa <- ZIO.service[TransactorZIO]
          sessions = PostgresSessionRepository(xa)
          _ <- env.fixtures.seed(documentOne.copy(sessions = Nil, userAgents = Nil))
          _ <- ZIO.foreachDiscard(List(1, 2, 3, 4))(n => sessions.create(macOf(n), session(n, s"v1.kz-1.live-$n"), 1.hour, Some(30.minutes), None))
          _ <- sessions.invalidate(macOf(1), terms)
          _ <- sessions.invalidateByPublicId(PublicSessionId("v1.kz-1.live-2"), terms)
          _ <- sessions.invalidateByPublicIdForUser(PublicSessionId("v1.kz-1.live-3"), UserId(userOne), terms)
          _ <- TestClock.adjust(1.second)
          document <- Clock.instant.flatMap(at => env.moves.read(UserId(userOne), moveOne, at).map(_.map(_.document))).someOrFail("no document")
        yield assertTrue(document.sessions.map(_.publicId) == List("v1.kz-1.live-4"))
      },
      test("a session ended at the new cell after the move is not usable there, and the document that carried it cannot bring it back") {
        val terms = RevocationTerms(RevocationCause.Logout, ttl = 10.minutes, tenantId = None, ttlByClient = Map(appClient -> 5.minutes))
        val carried = MAC(sessionOne.id.toArray)
        for
          _ <- TestClock.setTime(now)
          xa <- ZIO.service[TransactorZIO]
          sessions = PostgresSessionRepository(xa)
          written <- env.moves.write(liveOne, "kz-2", now)
          before <- sessions.findSession(carried)
          // the session can be ended here once the arrival is kept (until then the user's rows are not written to), and a redelivery of
          // the same envelope is not taken after that: the ended session is not written again
          _ <- env.moves.keep(UserId(userOne), moveOne, now)
          ended <- sessions.invalidate(carried, terms)
          after <- sessions.findSession(carried)
          again <- env.moves.write(liveOne, "kz-2", now)
          stillGone <- sessions.findSession(carried)
        yield assertTrue(
          written == Written.Inserted,
          before.map(_.publicId.toString).contains(sessionOne.publicId),
          // its authentication time, factors and clients are the source's
          before.exists(_.createdAt == sessionOne.createdAt),
          before.exists(_.clients.map(_.clientId.toString) == sessionOne.clients.map(_.clientId)),
          ended.isDefined,
          after.isEmpty,
          again == Written.Taken,
          stillGone.isEmpty,
        )
      },
      test("an arrival whose write waits past the limit of a statement is given up as timed out, and leaves nothing that keeps the next one") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        // the arrival lock of the user, held by another transaction: what a write that central has given up and the cell has not looks like
        def holding(xa: TransactorZIO) =
          xa.transact:
            PostgresUserMoveRepository.lockArrival(userOne)
            entered.countDown()
            release.await(10, TimeUnit.SECONDS)
            ()
        for
          xa <- ZIO.service[TransactorZIO]
          holder <- holding(xa).fork
          _ <- ZIO.attemptBlocking(entered.await(10, TimeUnit.SECONDS))
          timedOut <- PostgresUserMoveRepository(xa, arrivalWriteTimeout = 300.millis).write(documentOne, "kz-1", now)
          rows <- env.fixtures.rowsOf(userOne)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          after <- env.moves.write(documentOne, "kz-1", now)
        yield assertTrue(timedOut == Written.TimedOut, rows == 0, after == Written.Inserted)
      },
      test("a completion waits for a writer that holds the user's fence, and finishes with the move when it has let go") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val roomy = 64 * 1024 * 1024
        for
          _ <- TestClock.setTime(now)
          xa <- ZIO.service[TransactorZIO]
          _ <- env.fixtures.seed(liveOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          holder <- holdingSharedFence(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          completing <- env.moves.complete(UserId(userOne), moveOne, digestOf(liveOne), now, knowsAll, roomy).fork
          waiting <- stillRunning(completing)
          during <- env.fixtures.rowsOf(userOne)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          result <- completing.join
          after <- env.fixtures.rowsOf(userOne)
        yield assertTrue(waiting, during > 0, result.isInstanceOf[UserMoveRepository.Completed.Moved], after == 0)
      } @@ TestAspect.withLiveClock,
      test("the discarding of an arrival waits for a writer that holds the user's fence, and removes the rows when it has let go") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          written <- env.moves.write(documentOne, "kz-1", now)
          holder <- holdingSharedFence(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          discarding <- env.moves.discard(UserId(userOne), moveOne, "kz-1", now).fork
          waiting <- stillRunning(discarding)
          during <- env.fixtures.rowsOf(userOne)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          result <- discarding.join
          after <- env.fixtures.rowsOf(userOne)
        yield assertTrue(written == Written.Inserted, waiting, during > 0, result.contains("kz-1"), after == 0)
      } @@ TestAspect.withLiveClock,
      test("a completion that waits for the user's fence past the lock timeout fails with it, and leaves the rows and the departure as they were") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val roomy = 64 * 1024 * 1024
        for
          _ <- TestClock.setTime(now)
          xa <- ZIO.service[TransactorZIO]
          _ <- env.fixtures.seed(liveOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          before <- env.fixtures.rowsOf(userOne)
          holder <- holdingSharedFence(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          failed <- env.moves.complete(UserId(userOne), moveOne, digestOf(liveOne), now, knowsAll, roomy).either
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          after <- env.fixtures.rowsOf(userOne)
          departure <- env.departures.find(UserId(userOne))
        yield assertTrue(
          failed.left.exists(UserWriteFence.isLockTimeout(_)),
          before > 0,
          after == before,
          departure.map(_.state).contains(DepartureState.Leaving),
        )
      } @@ TestAspect.withLiveClock,
      test("a completion that waits for a row lock after it has the fence is not bounded by the lock timeout, and finishes with the move") {
        val entered = CountDownLatch(1)
        val roomy = 64 * 1024 * 1024
        for
          _ <- TestClock.setTime(now)
          xa <- ZIO.service[TransactorZIO]
          _ <- env.fixtures.seed(liveOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          // longer than the 2 s lock timeout of the fence
          holder <- holdingUserRow(xa, entered, hold = 3000).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          result <- env.moves.complete(UserId(userOne), moveOne, digestOf(liveOne), now, knowsAll, roomy).either
          _ <- holder.join
          after <- env.fixtures.rowsOf(userOne)
        yield assertTrue(result.exists(_.isInstanceOf[UserMoveRepository.Completed.Moved]), after == 0)
      } @@ TestAspect.withLiveClock,
      test("the discarding of an arrival that waits for a row lock after it has the fence is not bounded by the lock timeout, and removes the rows") {
        val entered = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          written <- env.moves.write(documentOne, "kz-1", now)
          holder <- holdingUserRow(xa, entered, hold = 3000).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          result <- env.moves.discard(UserId(userOne), moveOne, "kz-1", now).either
          _ <- holder.join
          after <- env.fixtures.rowsOf(userOne)
        yield assertTrue(written == Written.Inserted, result == Right(Some("kz-1")), after == 0)
      } @@ TestAspect.withLiveClock,
      test("a password written after an import is given an id past the ones the import kept") {
        for
          xa <- ZIO.service[TransactorZIO]
          written <- env.moves.write(documentOne.copy(passwords = documentOne.passwords.map(p => p.copy(id = p.id + 1000))), "kz-1", now)
          next <- xa.connect(
            sql"""INSERT INTO user_passwords (user_id, password, salt, created_at, expires_at)
                  VALUES (${userOne}, ${Chunk.fill[Byte](8)(1)}, ${Chunk.fill[Byte](8)(2)}, ${now}, NULL) RETURNING id""".query[Long].run().head,
          )
        yield assertTrue(written == Written.Inserted, next > 1009L)
      },
    )
