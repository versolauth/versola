package versola.oauth.session

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.oauth.client.model.{AuthMethodRef, ScopeToken}
import versola.oauth.model.UserAgentData
import versola.oauth.revocation.PostgresAuthRevocationRepository
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.model.{PriorSession, RefreshTokenFamilyId, RefreshTokenRecord}
import versola.user.model.UserId
import versola.user.move.PostgresDepartureFixtures
import versola.util.MAC
import versola.util.postgres.PostgresSpec
import versola.util.postgres.RoundTrips
import versola.util.revocation.{Revocation, RevocationKey}
import zio.*
import zio.test.*

import java.util.UUID

object PostgresSessionRepositorySpec extends PostgresSpec, SessionRepositorySpec:

  // The connections are counted, for the cases of `implementationCases` that say how many round trips a path of a request makes.
  override val bootstrap = RoundTrips.transactor

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.succeed(RoundTrips.shared)
      yield SessionRepositorySpec.Env(
        PostgresSessionRepository(xa),
        PostgresAuthRevocationRepository(xa),
        key =>
          xa.connect(
            sql"SELECT user_id FROM auth_revocations WHERE revoked_key = ${key.encoded}".query[Option[UUID]].run().headOption.flatten.map(UserId(_)),
          ),
        PostgresDepartureFixtures(xa),
      )

  override def beforeEach(env: SessionRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect:
        sql"TRUNCATE TABLE users, user_agents, sso_sessions, refresh_tokens, auth_revocations, user_departures CASCADE".update.run()
        sql"""INSERT INTO users (id, claims) VALUES (${(userId1: UUID)}, '{}'::jsonb), (${(userId2: UUID)}, '{}'::jsonb)""".update.run()
        sql"""
          INSERT INTO user_agents (id, user_id, platform, created_at, expires_at)
          VALUES
            (${(userAgentId1: UUID)}, ${(userId1: UUID)}, 'desktop', TIMESTAMP '2020-01-01 00:00:00+00', TIMESTAMP '2100-01-01 00:00:00+00'),
            (${(userAgentId2: UUID)}, ${(userId2: UUID)}, 'desktop', TIMESTAMP '2020-01-01 00:00:00+00', TIMESTAMP '2100-01-01 00:00:00+00')
        """.update.run()
    yield ()

  // ── what a request pays the database on the paths the fence is on ──────────────────────────────────────────────────────────────────────
  //
  // The count is of round trips as `RoundTrips` counts them: each execution of a statement (a message of several is one), and the end of the
  // transaction; the `BEGIN` travels with the first statement. Before the fence was one message the same paths made (statements + the end):
  // rotation 4+1, first token 3+1, session touch 3+1, sign-in without a session before it 3+1, with one 1+5+1, device touch 1+3+1, revoke of a
  // token 3+1, logout 1+1+5+1, family deleted 5+1, family revoked 1+6+1.

  private def tokenRecord(now: java.time.Instant, family: String = "family-rt") = RefreshTokenRecord(
    familyId = RefreshTokenFamilyId(family),
    sessionId = sessionId1,
    publicSessionId = publicId1,
    userId = userId1,
    clientId = clientId1,
    audience = List.empty,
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
  )

  private val tokenOne = MAC(Array.fill(32)(41.toByte))
  private val tokenTwo = MAC(Array.fill(32)(42.toByte))
  private val tokenThree = MAC(Array.fill(32)(43.toByte))

  override def implementationCases(env: SessionRepositorySpec.Env) =
    val repository = env.repository
    List(
      test("a first refresh token is the message of the fence with its insert, and the end: 2 round trips") {
        for
          now <- Clock.instant
          counted <- RoundTrips.counted(repository.createRefreshToken(tokenOne, None, tokenRecord(now), None))
          found <- repository.findToken(tokenOne)
        yield assertTrue(counted._1 == 2, found.isDefined)
      },
      test("a rotation is the fence, the lock of the family and the exchange in one message, and the end: 2 round trips") {
        for
          now <- Clock.instant
          _ <- repository.createRefreshToken(tokenOne, None, tokenRecord(now), None)
          counted <- RoundTrips.counted(repository.createRefreshToken(tokenTwo, Some(tokenOne), tokenRecord(now), None))
          old <- repository.findToken(tokenOne)
          current <- repository.findToken(tokenTwo)
        yield assertTrue(counted._1 == 2, old.isEmpty, current.isDefined)
      },
      test("a rotation of a token that was exchanged already is refused as that, and costs the same: nothing is left written") {
        for
          now <- Clock.instant
          _ <- repository.createRefreshToken(tokenOne, None, tokenRecord(now), None)
          _ <- repository.createRefreshToken(tokenTwo, Some(tokenOne), tokenRecord(now), None)
          counted <- RoundTrips.counted(repository.createRefreshToken(tokenThree, Some(tokenOne), tokenRecord(now), None).either)
          third <- repository.findToken(tokenThree)
        yield assertTrue(counted._1 == 2, counted._2.isLeft, third.isEmpty)
      },
      test("the tokens of a user at a client are revoked in the same round trips whether they are of one family or of four") {
        val terms = RevocationTerms(cause = RevocationCause.OfflineAccessRevoked, ttl = 15.minutes, tenantId = None, ttlByClient = Map.empty)
        def token(n: Int) = MAC(Array.fill(32)((60 + n).toByte))
        for
          now <- Clock.instant
          _ <- repository.createRefreshToken(token(0), None, tokenRecord(now, "family-0"), None)
          one <- RoundTrips.counted(repository.revokeRefreshTokensByUserAndClient(userId1, clientId1, terms))
          _ <- ZIO.foreachDiscard(1 to 4)(n => repository.createRefreshToken(token(n), None, tokenRecord(now, s"family-$n"), None))
          four <- RoundTrips.counted(repository.revokeRefreshTokensByUserAndClient(userId1, clientId1, terms))
          left <- ZIO.foreach((0 to 4).toList)(n => repository.findToken(token(n)))
        yield assertTrue(one._2.size == 1, four._2.size == 4, one._1 == four._1, left.forall(_.isEmpty))
      },
      test("the touch of a session a request found is the fence with the update, and the end: 2 round trips") {
        for
          _ <- repository.create(sessionId1, session1, ttl, Some(10.minutes), None)
          counted <- RoundTrips.counted(repository.touch(sessionId1, userId1, clientId2, Some(10.minutes)))
          found <- repository.findSession(sessionId1)
        yield assertTrue(counted._1 == 2, found.exists(_.clients.exists(_.clientId == clientId2)))
      },
      test(
        "a session made by a sign-in is 2 round trips, and one that ends the session before it is 3: the owner and the clients of the prior are read in the fence's message",
      ) {
        for
          first <- RoundTrips.counted(repository.create(sessionId1, session1, ttl, None, None))
          second <- RoundTrips.counted(
            repository.create(sessionId2, session1.copy(publicId = publicId3), ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded))),
          )
          prior <- repository.findSession(sessionId1)
          now <- repository.findSession(sessionId2)
        yield assertTrue(first._1 == 2, second._1 == 3, prior.isEmpty, now.isDefined)
      },
      test(
        "a sign-in over the session of another user takes both fences and is 5 round trips instead of 3, the first transaction having been rolled back (the account switch of a device is rare)",
      ) {
        for
          _ <- repository.create(sessionId1, session1, ttl, None, None)
          counted <- RoundTrips.counted(repository.create(sessionId2, session2, ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded))))
          prior <- repository.findSession(sessionId1)
          now <- repository.findSession(sessionId2)
        yield assertTrue(counted._1 == 5, prior.isEmpty, now.isDefined)
      },
      test("the touch of a device is 2 round trips when it is the user's own, and the end of a refused one is the rollback") {
        for
          xa <- ZIO.succeed(RoundTrips.shared)
          agents = PostgresUserAgentRepository(xa)
          data = UserAgentData(userAgent = None, userId = userId1, details = versola.oauth.session.model.UserAgentDetails.parse(None))
          counted <- RoundTrips.counted(agents.touch(userAgentId1, data, 1.hour))
        yield assertTrue(counted._1 == 2, counted._2)
      },
      test("the revocation of a token of a user is 2 round trips") {
        for
          now <- Clock.instant
          xa <- ZIO.succeed(RoundTrips.shared)
          counted <- RoundTrips.counted(
            PostgresAuthRevocationRepository(xa).revoke(
              Revocation(key = RevocationKey.Jti("one"), expiresAt = now.plusSeconds(60), issuedBefore = None),
              RevocationCause.Revoke,
              None,
              Some(userId1),
            ),
          )
        yield assertTrue(counted._1 == 2)
      },
      test(
        "the end of a session whose user the caller read is the fence with both updates, the record of the revocation, and the end: 3 round trips",
      ) {
        for
          _ <- repository.create(sessionId1, session1, ttl, None, None)
          counted <- RoundTrips.counted(repository.invalidateByPublicIdOwned(publicId1, userId1, terms))
          byId <- repository.create(sessionId3, session1.copy(publicId = publicId3), ttl, None, None) *>
            RoundTrips.counted(repository.invalidateOwned(sessionId3, userId1, terms))
        yield assertTrue(counted._1 == 3, counted._2.isDefined, byId._1 == 3, byId._2.isDefined)
      },
      test("the end of a session by the public id alone adds the read of its user: 4 round trips") {
        for
          _ <- repository.create(sessionId1, session1, ttl, None, None)
          counted <- RoundTrips.counted(repository.invalidateByPublicId(publicId1, terms))
        yield assertTrue(counted._1 == 4, counted._2.isDefined)
      },
      test("the end of a session by the public id for a user is 3 round trips") {
        for
          _ <- repository.create(sessionId1, session1, ttl, None, None)
          counted <- RoundTrips.counted(repository.invalidateByPublicIdForUser(publicId1, userId1, terms))
        yield assertTrue(counted._1 == 3, counted._2)
      },
      test("a family deleted is the fence, the lock, the update and the record in one message, and the end: 2 round trips") {
        for
          now <- Clock.instant
          _ <- repository.createRefreshToken(tokenOne, None, tokenRecord(now), None)
          counted <- RoundTrips.counted(repository.deleteByFamily(RefreshTokenFamilyId("family-rt"), userId1, terms))
          found <- repository.findToken(tokenOne)
        yield assertTrue(counted._1 == 2, found.isEmpty)
      },
      test(
        "a family revoked by a retired token, for the owner the caller read, is the fence with the lock and the read of the family, the update with the record, and the end: 3 round trips",
      ) {
        for
          now <- Clock.instant
          _ <- repository.createRefreshToken(tokenOne, None, tokenRecord(now), None)
          _ <- repository.createRefreshToken(tokenTwo, Some(tokenOne), tokenRecord(now), None)
          counted <- RoundTrips.counted(repository.revokeFamily(userId1, tokenOne, clientId1, terms))
          found <- repository.findToken(tokenTwo)
        yield assertTrue(counted._1 == 3, counted._2.isDefined, found.isEmpty)
      },
      test("a refused write costs the message and the rollback, in each of these: nothing is left written") {
        for
          now <- Clock.instant
          _ <- env.departures.leaving(userId1)
          rotation <- RoundTrips.counted(repository.createRefreshToken(tokenOne, None, tokenRecord(now), None).either)
          touch <- RoundTrips.counted(repository.touch(sessionId1, userId1, clientId2, None).either)
          stored <- repository.findToken(tokenOne)
        yield assertTrue(
          rotation._1 == 2,
          rotation._2 == Left(versola.user.move.DepartureRefusal.Leaving),
          touch._1 == 2,
          touch._2 == Left(versola.user.move.DepartureRefusal.Leaving),
          stored.isEmpty,
        )
      },
    )
