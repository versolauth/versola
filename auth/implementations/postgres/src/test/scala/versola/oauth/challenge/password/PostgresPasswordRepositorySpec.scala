package versola.oauth.challenge.password

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.oauth.challenge.password.model.PasswordChangeEffect
import versola.oauth.revocation.PostgresAuthRevocationRepository
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.PostgresSessionRepository
import versola.user.move.PostgresDepartureFixtures
import versola.util.postgres.{PostgresSpec, RoundTrips}
import zio.test.*
import zio.{Clock, ZIO, ZLayer, durationInt}

import java.util.UUID

object PostgresPasswordRepositorySpec extends PostgresSpec, PasswordRepositorySpec:

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.service[TransactorZIO]
      yield PasswordRepositorySpec.Env(
        PostgresPasswordRepository(xa),
        PostgresSessionRepository(xa),
        PostgresAuthRevocationRepository(xa),
        PostgresDepartureFixtures(xa),
      )

  override def beforeEach(env: PasswordRepositorySpec.Env) =
    ZIO.serviceWithZIO[TransactorZIO] { xa =>
      xa.connect:
        sql"TRUNCATE TABLE users, user_agents, sso_sessions, refresh_tokens, user_passwords, auth_revocations, user_departures CASCADE".update.run()
        // The accounts and user agents the sessions of the cases belong to: what the case's own rows reference,
        // not what the repository under test writes.
        sql"""INSERT INTO users (id, claims) VALUES (${(userId1: UUID)}, '{}'::jsonb), (${(userId2: UUID)}, '{}'::jsonb)""".update.run()
        sql"""
          INSERT INTO user_agents (id, user_id, platform, created_at, expires_at)
          VALUES
            (${(userAgentId1: UUID)}, ${(userId1: UUID)}, 'desktop', TIMESTAMP '2020-01-01 00:00:00+00', TIMESTAMP '2100-01-01 00:00:00+00'),
            (${(userAgentId2: UUID)}, ${(userId2: UUID)}, 'desktop', TIMESTAMP '2020-01-01 00:00:00+00', TIMESTAMP '2100-01-01 00:00:00+00')
        """.update.run()
    }.unit

  override def implementationCases(env: PasswordRepositorySpec.Env) =
    List(
      test("a password is stored in two messages: the fence with the history lock and the history, then every write; a temporary one in one") {
        val counting = PostgresPasswordRepository(RoundTrips.shared)
        for
          now <- Clock.instant
          first <- RoundTrips.counted(
            counting.create(
              userId = userId1,
              password = pass(1),
              salt = salt(1),
              historySize = 1,
              numDifferent = 1,
              expectedHead = None,
              change = PasswordChangeEffect.Untouched,
            ),
          )
          head <- env.repository.list(userId1).map(_.map(_.id).maxOption)
          // with a history to prune: the same two messages
          second <- RoundTrips.counted(
            counting.create(
              userId = userId1,
              password = pass(2),
              salt = salt(2),
              historySize = 1,
              numDifferent = 1,
              expectedHead = head,
              change = PasswordChangeEffect.Untouched,
            ),
          )
          temporary <- RoundTrips.counted(
            counting.createTemporary(userId1, pass(3), salt(3), now.plusSeconds(3600), PasswordChangeEffect.Untouched),
          )
          stored <- env.repository.list(userId1)
        yield assertTrue(
          first._1 == 3,
          second._1 == 3,
          temporary._1 == 2,
          stored.count(_.expiresAt.isEmpty) == 1,
          stored.count(_.expiresAt.isDefined) == 1,
        )
      },
      test("a change that refuses earlier tokens or ends every session is in the message of the write: still two messages and the commit") {
        val counting = PostgresPasswordRepository(RoundTrips.shared)
        val terms = RevocationTerms(RevocationCause.Logout, ttl = 10.minutes, tenantId = None, ttlByClient = Map.empty)
        def create(n: Int, expectedHead: Option[Long], change: PasswordChangeEffect) =
          RoundTrips.counted(counting.create(
            userId1,
            pass(n),
            salt(n),
            historySize = 3,
            numDifferent = 1,
            expectedHead = expectedHead,
            change = change,
          ))
        for
          refused <- create(1, None, PasswordChangeEffect.RefuseEarlierTokens(terms))
          head <- env.repository.list(userId1).map(_.map(_.id).maxOption)
          ended <- create(2, head, PasswordChangeEffect.EndAllSessions(terms))
        yield assertTrue(refused._1 == 3, ended._1 == 3, ended._2.isEmpty)
      },
    )
