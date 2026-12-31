package versola.oauth.challenge.passkey

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.user.move.PostgresDepartureFixtures
import versola.util.postgres.{PostgresSpec, RoundTrips}
import zio.test.*
import zio.{ZIO, ZLayer}

object PostgresPasskeyRepositorySpec extends PostgresSpec, PasskeyRepositorySpec:

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.service[TransactorZIO]
      yield PasskeyRepositorySpec.Env(PostgresPasskeyRepository(xa), PostgresDepartureFixtures(xa))

  override def implementationCases(env: PasskeyRepositorySpec.Env) =
    List(
      test("a duplicate credential still fails as the insert's own error when the insert travels with the fence, and writes nothing") {
        for
          _ <- env.repository.insert(record(credId1, userId1))
          again <- env.repository.insert(record(credId1, userId1)).either
          rows <- env.repository.listByUser(userId1)
        yield assertTrue(again.left.exists(_.isInstanceOf[java.sql.SQLException]), rows.size == 1)
      },
      test("a passkey is written, used, renamed and deleted each in one message with the fence, and the commit") {
        val counting = PostgresPasskeyRepository(RoundTrips.shared)
        for
          inserted <- RoundTrips.counted(counting.insert(record(credId1, userId1)))
          used <- RoundTrips.counted(counting.updateUsage(credId1, userId1, 1L, baseInstant.plusSeconds(1)))
          renamed <- RoundTrips.counted(counting.rename(credId1, userId1, None))
          deleted <- RoundTrips.counted(counting.deleteByUser(credId1, userId1))
        yield assertTrue(inserted._1 == 2, used == (2, true), renamed._1 == 2, deleted._1 == 2)
      },
    )

  override def beforeEach(env: PasskeyRepositorySpec.Env) =
    ZIO.serviceWithZIO[TransactorZIO] { xa =>
      xa.connect(sql"TRUNCATE TABLE passkeys, user_departures".update.run())
    }.unit
