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
import versola.util.DatabaseSpecBase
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

/** The stand of the two specs of a user's move on Postgres ([[PostgresUserMoveRepositorySpec]], [[PostgresUserDepartureRepositorySpec]]): the
  * repositories on one transactor, the rows a repository cannot write, and the tables emptied before every case. */
trait PostgresMoveStand extends DatabaseSpecBase[Env], BasicCodecs:
  self: PostgresSpec =>

  protected given DbCodec[Instant] = DbCodec.InstantCodec
  protected given DbCodec[Chunk[Byte]] = DbCodec.ByteArrayCodec.biMap(Chunk.fromArray, _.toArray)

  protected def textArray(value: Option[List[String]]): Frag =
    sql"(SELECT ARRAY(SELECT jsonb_array_elements_text(v.j)) FROM (SELECT ${value.map(list => Json.Arr(list.map(Json.Str(_))*).toJson)}::jsonb AS j) v WHERE v.j IS NOT NULL)"

  protected def textArray(value: List[String]): Frag = textArray(Some(value))

  protected def jsonbArray(value: Option[List[Json]]): Frag =
    sql"(SELECT ARRAY(SELECT jsonb_array_elements(v.j)) FROM (SELECT ${value.map(list => Json.Arr(list*).toJson)}::jsonb AS j) v WHERE v.j IS NOT NULL)"

  protected given JsonBDbCodec[Json] = jsonBCodec[Json]

  /** The rows as the document says, written by plain SQL, so that nothing about what the repository reads depends on what it writes. */
  protected class PostgresFixtures(xa: TransactorZIO) extends Fixtures:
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

    override def seedDeparture(userId: UUID, toCell: String, moveId: UUID, state: String, at: Instant): Task[Unit] =
      xa.connect(
        sql"""INSERT INTO user_departures (user_id, to_cell, move_id, state, at) VALUES ($userId, $toCell, $moveId, $state, $at)""".update.run(),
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
