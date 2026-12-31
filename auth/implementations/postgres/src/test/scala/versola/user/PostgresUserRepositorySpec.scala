package versola.user

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.*
import versola.oauth.client.model.TenantId
import versola.oauth.revocation.PostgresAuthRevocationRepository
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.user.UserRepositorySpec
import versola.role.model.RoleId
import versola.user.move.PostgresDepartureFixtures
import versola.util.postgres.{PostgresSpec, RoundTrips}
import zio.json.ast.Json
import zio.test.*
import zio.{ZIO, ZLayer, durationInt}

object PostgresUserRepositorySpec extends PostgresSpec, UserRepositorySpec:

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
      yield UserRepositorySpec.Env(PostgresUserRepository(xa), PostgresAuthRevocationRepository(xa), PostgresDepartureFixtures(xa))

  override def beforeEach(env: UserRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect(sql"TRUNCATE TABLE users, auth_revocations, user_departures CASCADE".update.run())
    yield ()

  override def implementationCases(env: UserRepositorySpec.Env) =
    List(
      test(
        "a new account and its roles are one statement, and a fenced write of a user is one message with the fence: each is a round trip and the commit",
      ) {
        val counting = PostgresUserRepository(RoundTrips.shared)
        val tenant = TenantId("tenant-1")
        val terms = RevocationTerms(cause = RevocationCause.RolesChanged, ttl = 1.hour, tenantId = None, ttlByClient = Map.empty)
        for
          registered <- RoundTrips.counted(counting.register(userId1, Left(email1), tenant, Set(RoleId("role-a"))))
          registeredNew <- RoundTrips.counted(counting.registerNew(userId2, Left(email2), tenant, Set(RoleId("role-a"), RoleId("role-b"))))
          patched <- RoundTrips.counted(counting.patchClaims(userId1, Json.Obj("name" -> Json.Str("A"))))
          verified <- RoundTrips.counted(counting.markVerified(userId1, Left(email1)))
          added <- RoundTrips.counted(counting.updateRoles(userId1, tenant, Set(RoleId("role-c")), Set(RoleId("role-b")), terms))
          deleted <- RoundTrips.counted(counting.delete(userId1))
          roles <- env.userRepository.findRolesByUser(userId2)
        yield assertTrue(
          registered._1 == 2,
          registeredNew._1 == 2,
          roles.values.flatten.toSet == Set(RoleId("role-a"), RoleId("role-b")),
          patched._1 == 2,
          verified._1 == 2,
          // the fence with the deletion and the insert; the user held no role to remove, so no refusal of tokens follows
          added._1 == 2,
          deleted._1 == 2,
        )
      },
    )
