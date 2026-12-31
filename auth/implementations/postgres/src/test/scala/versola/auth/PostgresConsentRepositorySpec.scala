package versola.auth

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.oauth.consent.{ConsentRepositorySpec, PostgresConsentRepository}
import versola.user.move.PostgresDepartureFixtures
import versola.util.postgres.{PostgresSpec, RoundTrips}
import zio.test.*
import zio.{ZIO, ZLayer}

object PostgresConsentRepositorySpec extends PostgresSpec, ConsentRepositorySpec:

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
      yield ConsentRepositorySpec.Env(PostgresConsentRepository(xa), PostgresDepartureFixtures(xa))

  override def implementationCases(env: ConsentRepositorySpec.Env) =
    List(
      test("a consent is stored in one message with the fence, and the commit; so is its deletion") {
        val counting = PostgresConsentRepository(RoundTrips.shared)
        for
          stored <- RoundTrips.counted(counting.upsert(record1))
          deleted <- RoundTrips.counted(counting.delete(userId1, clientId1))
          found <- env.repository.find(userId1, clientId1)
        yield assertTrue(stored._1 == 2, deleted._1 == 2, found.isEmpty)
      },
    )

  override def beforeEach(env: ConsentRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect(sql"TRUNCATE TABLE user_consents, user_departures".update.run())
      _ <- xa.connect(
        sql"""INSERT INTO users (id, claims)
              VALUES
                ('00000000-0000-7000-8000-000000000001'::uuid, '{}'::jsonb),
                ('00000000-0000-7000-8000-000000000002'::uuid, '{}'::jsonb)
              ON CONFLICT (id) DO NOTHING""".update.run(),
      )
    yield ()
