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
import versola.util.postgres.{BasicCodecs, PostgresSpec}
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

object PostgresUserMoveRepositorySpec extends PostgresSpec, UserMoveRepositorySpec, BasicCodecs:

  private given DbCodec[Instant] = DbCodec.InstantCodec
  private given DbCodec[Chunk[Byte]] = DbCodec.ByteArrayCodec.biMap(Chunk.fromArray, _.toArray)

  private def textArray(value: Option[List[String]]): Frag =
    sql"(SELECT ARRAY(SELECT jsonb_array_elements_text(v.j)) FROM (SELECT ${value.map(list => Json.Arr(list.map(Json.Str(_))*).toJson)}::jsonb AS j) v WHERE v.j IS NOT NULL)"

  private def textArray(value: List[String]): Frag = textArray(Some(value))

  private def jsonbArray(value: Option[List[Json]]): Frag =
    sql"(SELECT ARRAY(SELECT jsonb_array_elements(v.j)) FROM (SELECT ${value.map(list => Json.Arr(list*).toJson)}::jsonb AS j) v WHERE v.j IS NOT NULL)"

  private given JsonBDbCodec[Json] = jsonBCodec[Json]

  /** The rows as the document says, written by plain SQL, so that nothing about what the repository reads depends on what it writes. */
  private class PostgresFixtures(xa: TransactorZIO) extends Fixtures:
    override def seed(document: UserMoveDocument): Task[Unit] =
      xa.transact:
        val u = document.user
        val userId = document.userId
        sql"""INSERT INTO users (id, email, phone, login, claims, ui_locales, last_version)
              VALUES (${u.id}, ${u.email}, ${u.phone}, ${u.login}, ${u.claims.toJson}::jsonb, ${textArray(
            u.uiLocales,
          )}, ${u.lastVersion})""".update.run()
        document.passwords.foreach: p =>
          sql"""INSERT INTO user_passwords (id, user_id, password, salt, created_at, expires_at)
                VALUES (${p.id}, $userId, ${p.password}, ${p.salt}, ${p.createdAt}, ${p.expiresAt})""".update.run()
        // As the rows of this table are in a cell that has been running: the sequence is past them.
        sql"SELECT setval(pg_get_serial_sequence('user_passwords', 'id'), GREATEST(nextval(pg_get_serial_sequence('user_passwords', 'id')), ${document.passwords.map(_.id).maxOption.getOrElse(0L)}))"
          .query[Long].run()
        document.passkeys.foreach: p =>
          sql"""INSERT INTO passkeys (id, user_id, public_key, signature_counter, device_type, backed_up, backup_eligible, transports,
                                      attestation_object, client_data_json, aaguid, name, last_used_at, created_at, updated_at)
                VALUES (${p.id}, $userId, ${p.publicKey}, ${p.signatureCounter}, ${p.deviceType}, ${p.backedUp}, ${p.backupEligible},
                        ${textArray(p.transports)}, ${p.attestationObject}, ${p.clientDataJson}, ${p.aaguid}, ${p.name}, ${p.lastUsedAt},
                        ${p.createdAt}, ${p.updatedAt})""".update.run()
        document.roles.foreach: r =>
          sql"INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($userId, ${r.tenantId}, ${r.roleId})".update.run()
        document.consents.foreach: c =>
          sql"""INSERT INTO user_consents (user_id, client_id, scope, granted_at, expires_at)
                VALUES ($userId, ${c.clientId}, ${textArray(c.scope)}, ${c.grantedAt}, ${c.expiresAt})""".update.run()
        document.refreshTokens.foreach: t =>
          sql"""INSERT INTO refresh_tokens (id, family_id, rotated_at, idempotency_key, retired_by_carry_over, session_id, public_session_id, user_id, client_id,
                                            audience, scope, issued_at, expires_at, requested_claims, ui_locales, nonce, acr, amr, auth_time,
                                            cnf, authorization_details)
                VALUES (${t.id}, ${t.familyId}, ${t.rotatedAt}, ${t.idempotencyKey}, ${t.retiredByCarryOver}, ${t.sessionId}, ${t.publicSessionId}, $userId, ${t.clientId},
                        ${textArray(t.audience)}, ${textArray(t.scope)}, ${t.issuedAt}, ${t.expiresAt}, ${t.requestedClaims.map(_.toJson)}::jsonb,
                        ${textArray(t.uiLocales)}, ${t.nonce}, ${t.acr}, ${t.amr.toJson}::jsonb, ${t.authTime}, ${t.cnf.map(_.toJson)}::jsonb,
                        ${jsonbArray(t.authorizationDetails)})""".update.run()
        document.userAgents.foreach: a =>
          sql"""INSERT INTO user_agents (id, user_id, platform, os, browser, version, raw, created_at, expires_at)
                VALUES (${a.id}, $userId, ${a.platform}, ${a.os}, ${a.browser}, ${a.version}, ${a.raw}, ${a.createdAt}, ${a.expiresAt})"""
            .update.run()
        document.sessions.foreach: ss =>
          sql"""INSERT INTO sso_sessions (id, public_id, clients, user_id, user_agent_id, created_at, amr, expires_at, idle_expires_at)
                VALUES (${ss.id}, ${ss.publicId}, ${ss.clients.toJson}::jsonb, $userId, ${ss.userAgentId}, ${ss.createdAt}, ${ss.amr.toJson}::jsonb,
                        ${ss.expiresAt}, ${ss.idleExpiresAt})""".update.run()
        document.revocations.foreach: r =>
          sql"""INSERT INTO auth_revocations (revoked_key, revoked_at, expires_at, issued_before, cause, tenant_id, user_id)
                VALUES (${r.key}, NOW(), ${r.expiresAt}, ${r.issuedBefore}, ${r.cause}, ${r.tenantId}, $userId)""".update.run()
      .unit

    override def rowsOf(userId: UUID): Task[Int] =
      xa.connect:
        sql"""SELECT (SELECT COUNT(*) FROM users WHERE id = $userId)
                   + (SELECT COUNT(*) FROM user_passwords WHERE user_id = $userId)
                   + (SELECT COUNT(*) FROM passkeys WHERE user_id = $userId)
                   + (SELECT COUNT(*) FROM user_roles WHERE user_id = $userId)
                   + (SELECT COUNT(*) FROM user_consents WHERE user_id = $userId)
                   + (SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $userId)
                   + (SELECT COUNT(*) FROM sso_sessions WHERE user_id = $userId)
                   + (SELECT COUNT(*) FROM user_agents WHERE user_id = $userId)""".query[Long].run().head.toInt

    override def revocations: Task[Int] =
      xa.connect(sql"SELECT COUNT(*) FROM auth_revocations".query[Long].run().head.toInt)

    override def seedRevocation(revocation: Revocation, userId: Option[UUID]): Task[Unit] =
      xa.connect(
        sql"""INSERT INTO auth_revocations (revoked_key, revoked_at, expires_at, issued_before, cause, tenant_id, user_id)
              VALUES (${revocation.key}, NOW(), ${revocation.expiresAt}, ${revocation.issuedBefore}, ${revocation.cause}, ${revocation.tenantId}, $userId)"""
          .update.run(),
      ).unit

    override def revocationUsers: Task[Map[String, Option[UUID]]] =
      xa.connect(sql"SELECT revoked_key, user_id FROM auth_revocations".query[(String, Option[UUID])].run().toMap)

    override def tombstones: Task[List[(Chunk[Byte], String, Instant)]] =
      xa.connect(sql"SELECT id, to_cell, expires_at FROM departed_refresh_tokens ORDER BY id".query[(Chunk[Byte], String, Instant)].run().toList)

    override def tombstoneClients: Task[List[(Chunk[Byte], String, String)]] =
      xa.connect(sql"SELECT id, to_cell, client_id FROM departed_refresh_tokens ORDER BY id".query[(Chunk[Byte], String, String)].run().toList)

    override def tombstoneMovedAt(id: Chunk[Byte], toCell: String, clientId: String, expiresAt: Instant, movedAt: Instant): Task[Unit] =
      xa.connect(
        sql"""INSERT INTO departed_refresh_tokens (id, to_cell, client_id, expires_at, moved_at)
              VALUES ($id, $toCell, $clientId, $expiresAt, $movedAt)""".update.run(),
      ).unit

    override def tombstoneMoments: Task[Map[Chunk[Byte], Instant]] =
      xa.connect(sql"SELECT id, moved_at FROM departed_refresh_tokens".query[(Chunk[Byte], Instant)].run().toMap)

    override def sessionTombstoneMoments: Task[Map[Chunk[Byte], Instant]] =
      xa.connect(sql"SELECT id, moved_at FROM departed_sessions".query[(Chunk[Byte], Instant)].run().toMap)

    override def sessionTombstones: Task[List[(Chunk[Byte], String, Instant)]] =
      xa.connect(sql"SELECT id, to_cell, expires_at FROM departed_sessions ORDER BY id".query[(Chunk[Byte], String, Instant)].run().toList)

    override def sessionTombstoneMovedAt(id: Chunk[Byte], publicId: String, toCell: String, expiresAt: Instant, movedAt: Instant): Task[Unit] =
      xa.connect(
        sql"""INSERT INTO departed_sessions (id, public_id, to_cell, expires_at, moved_at)
              VALUES ($id, $publicId, $toCell, $expiresAt, $movedAt)""".update.run(),
      ).unit

    override def movedUser(userId: UUID, toCell: String, at: Instant): Task[Unit] =
      xa.connect(
        sql"""INSERT INTO user_departures (user_id, to_cell, move_id, state, at)
              VALUES ($userId, $toCell, ${UUID.randomUUID()}, ${DepartureState.Moved.value}, $at)""".update.run(),
      ).unit

    override def departedUsers: Task[List[(UUID, String, Instant)]] =
      xa.connect(sql"SELECT user_id, to_cell, expires_at FROM departed_users ORDER BY user_id".query[(UUID, String, Instant)].run().toList)

    override def departedUsersInsert(userId: UUID, toCell: String, expiresAt: Instant): Task[Unit] =
      xa.connect(
        sql"""INSERT INTO departed_users (user_id, to_cell, expires_at) VALUES ($userId, $toCell, $expiresAt)
              ON CONFLICT (user_id) DO UPDATE SET to_cell = excluded.to_cell, expires_at = excluded.expires_at""".update.run(),
      ).unit

    override def sessionTombstoneNames: Task[List[(Chunk[Byte], String, String)]] =
      xa.connect(sql"SELECT id, public_id, to_cell FROM departed_sessions ORDER BY id".query[(Chunk[Byte], String, String)].run().toList)

    override def arrival(userId: UUID): Task[Option[(UUID, String, String)]] =
      xa.connect(sql"SELECT move_id, from_cell, state FROM user_arrivals WHERE user_id = $userId".query[(UUID, String, String)].run().headOption)

    override def seedArrival(userId: UUID, moveId: UUID, from: String, state: String, at: Instant): Task[Unit] =
      xa.connect(
        sql"""INSERT INTO user_arrivals (user_id, move_id, from_cell, state, at) VALUES ($userId, $moveId, $from, $state, $at)
              ON CONFLICT (user_id) DO UPDATE SET move_id = excluded.move_id, from_cell = excluded.from_cell, state = excluded.state, at = excluded.at"""
          .update.run(),
      ).unit

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
      yield Env(PostgresUserMoveRepository(xa), PostgresUserDepartureRepository(xa), PostgresAuthRevocationRepository(xa), PostgresFixtures(xa))

  override def beforeEach(env: Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect(
        sql"""TRUNCATE TABLE users, user_passwords, passkeys, user_roles, user_consents, refresh_tokens, sso_sessions,
                                          user_agents, user_departures, departed_refresh_tokens, departed_sessions, departed_users, user_arrivals, auth_revocations CASCADE""".update.run(),
      )
    yield ()

  /** What only this storage promises: the sequence that gives `user_passwords` its ids is moved past the ids a user arrives with, or the
    * next password written in this cell would be given one of them. */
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
          document <- Clock.instant.flatMap(at => env.moves.read(UserId(userOne), moveOne, at)).someOrFail("no document")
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
          ended <- sessions.invalidate(carried, terms)
          after <- sessions.findSession(carried)
          // a redelivery of the same envelope is not taken once the arrival is kept: the ended session is not written again
          _ <- env.moves.keep(UserId(userOne), moveOne, now)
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
