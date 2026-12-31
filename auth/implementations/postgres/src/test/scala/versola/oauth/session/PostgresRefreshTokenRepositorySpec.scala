package versola.oauth.session

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.{DbCodec, sql}
import versola.oauth.revocation.PostgresAuthRevocationRepository
import versola.user.model.UserId
import versola.user.move.PostgresDepartureFixtures
import versola.util.MAC
import versola.util.postgres.PostgresSpec
import zio.{ZIO, ZLayer}

import java.util.UUID

object PostgresRefreshTokenRepositorySpec extends PostgresSpec, RefreshTokenRepositorySpec:

  private given DbCodec[MAC] = DbCodec.ByteArrayCodec.biMap(MAC(_), identity[Array[Byte]])

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
      yield RefreshTokenRepositorySpec.Env(
        PostgresSessionRepository(xa),
        token => xa.connect(sql"SELECT xmin::text FROM refresh_tokens WHERE id = $token".query[String].run().headOption),
        PostgresAuthRevocationRepository(xa),
        key =>
          xa.connect(
            sql"SELECT user_id FROM auth_revocations WHERE revoked_key = ${key.encoded}".query[Option[UUID]].run().headOption.flatten.map(UserId(_)),
          ),
        PostgresDepartureFixtures(xa),
      )

  override def beforeEach(env: RefreshTokenRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect(sql"TRUNCATE TABLE refresh_tokens, auth_revocations, user_departures".update.run())
    yield ()
