package versola.oauth.session

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.user.move.PostgresDepartureFixtures
import versola.util.postgres.{PostgresSpec, RoundTrips}
import zio.test.*
import zio.{ZIO, ZLayer}

import java.util.UUID

object PostgresUserAgentRepositorySpec extends PostgresSpec, UserAgentRepositorySpec:

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
      yield UserAgentRepositorySpec.Env(PostgresUserAgentRepository(xa), PostgresSessionRepository(xa), PostgresDepartureFixtures(xa))

  override def beforeEach(env: UserAgentRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect:
        sql"TRUNCATE TABLE users, user_agents, sso_sessions, refresh_tokens, user_departures CASCADE".update.run()
        sql"""INSERT INTO users (id, claims) VALUES (${(userId1: UUID)}, '{}'::jsonb), (${(userId2: UUID)}, '{}'::jsonb)""".update.run()
    yield ()

  override def implementationCases(env: UserAgentRepositorySpec.Env) =
    List(
      test("a new user agent is written in one message with the fence, and the commit") {
        val counting = PostgresUserAgentRepository(RoundTrips.shared)
        for
          created <- RoundTrips.counted(counting.create(userAgentId1, data1, ttl))
          stored <- env.repository.find(userAgentId1)
        yield assertTrue(created._1 == 2, stored.isDefined)
      },
      test("forgetting a user agent sends its three statements with the fence: one message and the commit") {
        val counting = PostgresUserAgentRepository(RoundTrips.shared)
        for
          _ <- env.repository.create(userAgentId1, data1, ttl)
          forgotten <- RoundTrips.counted(counting.forget(userAgentId1, userId1))
          absent <- RoundTrips.counted(counting.forget(userAgentId1, userId1))
        yield assertTrue(forgotten == (2, true), absent == (2, false))
      },
    )
