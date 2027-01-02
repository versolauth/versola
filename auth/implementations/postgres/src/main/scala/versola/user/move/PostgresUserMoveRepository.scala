package versola.user.move

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.TenantId
import versola.oauth.revocation.PostgresAuthRevocationRepository
import versola.user.PostgresUserRepository
import versola.user.model.UserId
import versola.user.move.MoveStateCodecs.given
import versola.user.move.UserMoveDocument.*
import versola.user.move.UserMoveRepository.{ArrivalEvent, Completed, MovedOut, OwedArrival, Written}
import versola.util.postgres.{BasicCodecs, Fragments, Pipeline, Results, Step}
import versola.util.revocation.{Revocation as RevocationRecord, RevocationKey}
import zio.json.*
import zio.json.ast.Json
import zio.{Chunk, Clock, Duration, Task, ZIO, ZLayer}

import java.sql.SQLException
import java.time.Instant
import java.util.UUID
import scala.annotation.tailrec

/** The rows of a user as a [[UserMoveDocument]] and back. The array columns travel as JSON arrays (`to_jsonb` on the way out,
  * rebuilt on the way in), which keeps a NULL array apart from an empty one without a codec for each element type. */
class PostgresUserMoveRepository(xa: TransactorZIO, arrivalWriteTimeout: Duration = PostgresUserMoveRepository.ArrivalWriteTimeout)
  extends UserMoveRepository,
    BasicCodecs:

  private given DbCodec[Instant] = DbCodec.InstantCodec
  private given DbCodec[Chunk[Byte]] = DbCodec.ByteArrayCodec.biMap(Chunk.fromArray, _.toArray)
  private given DbCodec[Json] = jsonBCodec[Json]
  private given DbCodec[Json.Obj] = jsonBCodec[Json.Obj]
  private given strings: DbCodec[List[String]] = jsonBCodec[List[String]]
  private given jsons: DbCodec[List[Json]] = jsonBCodec[List[Json]]
  private given DbCodec[User] = DbCodec.derived[User]
  private given DbCodec[Password] = DbCodec.derived[Password]
  private given DbCodec[Passkey] = DbCodec.derived[Passkey]
  private given DbCodec[Role] = DbCodec.derived[Role]
  private given DbCodec[Consent] = DbCodec.derived[Consent]
  private given DbCodec[RefreshToken] = DbCodec.derived[RefreshToken]
  private given DbCodec[Revocation] = DbCodec.derived[Revocation]
  private given clients: DbCodec[List[SessionClient]] = jsonBCodec[List[SessionClient]]
  private given DbCodec[Session] = DbCodec.derived[Session]
  private given DbCodec[UserAgent] = DbCodec.derived[UserAgent]

  /** The rows of the user for the move `moveId`, those refresh tokens that have not expired at `liveAt` (all of them with none). */
  private def readRows(userId: UUID, moveId: UUID, liveAt: Option[Instant])(using DbCon): Option[MoveShape.MoveRows] =
    val (steps, rowsOf) = readSteps(userId = userId, moveId = moveId, liveAt = liveAt)
    rowsOf(Pipeline.run(steps))

  /** [[readRows]] as steps and the reading of their results, for a transaction that sends them in one message with a statement of its own. */
  private def readSteps(userId: UUID, moveId: UUID, liveAt: Option[Instant]): (List[Step[?]], Results => Option[MoveShape.MoveRows]) =
    // Nine tables, one message ([[Pipeline]]): a user is read twice in a move (the export, and the check before the completion), and a cell
    // that is drained reads every user it holds. Each statement is the one that was sent alone before, so the rows and their order, and with
    // them the digest of the document, are the same.
    val user = Step.query[User](sql"SELECT id, email, phone, login, claims, to_jsonb(ui_locales), last_version FROM users WHERE id = $userId")
    val passwords =
      Step.query[Password](sql"SELECT id, password, salt, created_at, expires_at FROM user_passwords WHERE user_id = $userId ORDER BY id")
    val passkeys = Step.query[Passkey](sql"""SELECT id, public_key, signature_counter, device_type, backed_up, backup_eligible, to_jsonb(transports),
                                                    attestation_object, client_data_json, aaguid, name, last_used_at, created_at, updated_at
                                             FROM passkeys WHERE user_id = $userId ORDER BY created_at, id""")
    val roles = Step.query[Role](sql"SELECT tenant_id, role_id FROM user_roles WHERE user_id = $userId ORDER BY tenant_id, role_id")
    val consents = Step.query[Consent](
      sql"SELECT client_id, to_jsonb(scope), granted_at, expires_at FROM user_consents WHERE user_id = $userId ORDER BY client_id",
    )
    // The three collections that a user can fill without bound are read up to `MoveShape.MostRows` rows each, the rows the shaping gives
    // up last, and the rest is only counted: a user with tens of thousands of tokens must not be read whole to be told that most of them
    // do not travel. Under the bound the rows and their order are what they were, and so is the digest.
    val most = MoveShape.MostRows
    val liveToken = sql"user_id = $userId AND ($liveAt::timestamptz IS NULL OR expires_at > $liveAt::timestamptz)"
    // Whole families, the ones with the newest tokens first, for as long as their rows together are within the bound: every row is given
    // the newest instant of its family, and then the count of the rows of its family and of every family before it. Windows over one read
    // of the user's rows and no join, so that the time does not depend on a plan: with 70 000 tokens it is a tenth of a second.
    val refreshTokens = Step.query[RefreshToken](
      sql"""SELECT id, family_id, rotated_at, idempotency_key, COALESCE(retired_by_carry_over, FALSE), session_id, public_session_id, client_id,
                   to_jsonb(audience), to_jsonb(scope), issued_at, expires_at, requested_claims, to_jsonb(ui_locales),
                   nonce, acr, amr, auth_time, cnf, to_jsonb(authorization_details)
            FROM (
              SELECT families.*, COUNT(*) OVER (ORDER BY newest DESC, family_id DESC) AS upto
              FROM (SELECT *, MAX(issued_at) OVER (PARTITION BY family_id) AS newest FROM refresh_tokens WHERE $liveToken) AS families
            ) AS ranked
            WHERE upto <= $most
            ORDER BY issued_at, id""",
    )
    val allTokens = Step.query[Long](sql"SELECT COUNT(*) FROM refresh_tokens WHERE $liveToken")
    // A session is carried if it is usable at `liveAt` by both of its expiries: one that ended (expired in place, or idle) is not,
    // and a logout or an administrator's force-logout ends a session by setting `expires_at`, so what it ended does not come back.
    val liveSession = sql"""user_id = $userId AND ($liveAt::timestamptz IS NULL OR
                              (expires_at > $liveAt::timestamptz AND (idle_expires_at IS NULL OR idle_expires_at > $liveAt::timestamptz)))"""
    // Those a live refresh token was issued in first, then the furthest from expiry (the sooner of the two). The sessions and the session
    // ids of the tokens are read as one set and a session is marked where a token names it: again a window and no join.
    val sessions = Step.query[Session](sql"""SELECT id, public_id, clients, user_agent_id, created_at, amr, expires_at, idle_expires_at
                                             FROM (
                                               SELECT * FROM (
                                                 SELECT found.*, BOOL_OR(marks) OVER (PARTITION BY id) AS held
                                                 FROM (
                                                   SELECT id, public_id, clients, user_agent_id, created_at, amr, expires_at, idle_expires_at, FALSE AS marks
                                                   FROM sso_sessions WHERE $liveSession
                                                   UNION ALL
                                                   SELECT session_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, TRUE
                                                   FROM refresh_tokens WHERE $liveToken
                                                 ) AS found
                                               ) AS marked
                                               WHERE NOT marks
                                               ORDER BY held DESC, LEAST(expires_at, COALESCE(idle_expires_at, expires_at)) DESC, public_id DESC
                                               LIMIT $most
                                             ) AS kept
                                             ORDER BY created_at, id""")
    val allSessions = Step.query[Long](sql"SELECT COUNT(*) FROM sso_sessions WHERE $liveSession")
    // Every remembered device that is still remembered, with or without a live session: it is what recognises the browser at the next sign-in.
    // Those a live session is on first, then the most recently used.
    val liveAgent = sql"user_id = $userId AND ($liveAt::timestamptz IS NULL OR expires_at > $liveAt::timestamptz)"
    val userAgents = Step.query[UserAgent](sql"""SELECT id, platform, os, browser, version, raw, created_at, expires_at
                                                 FROM (
                                                   SELECT * FROM (
                                                     SELECT found.*, BOOL_OR(marks) OVER (PARTITION BY id) AS used
                                                     FROM (
                                                       SELECT id, platform, os, browser, version, raw, created_at, expires_at, FALSE AS marks
                                                       FROM user_agents WHERE $liveAgent
                                                       UNION ALL
                                                       SELECT user_agent_id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, TRUE
                                                       FROM sso_sessions WHERE $liveSession
                                                     ) AS found
                                                   ) AS marked
                                                   WHERE NOT marks
                                                   ORDER BY used DESC, GREATEST(expires_at, created_at) DESC, id DESC
                                                   LIMIT $most
                                                 ) AS kept
                                                 ORDER BY created_at, id""")
    val allAgents = Step.query[Long](sql"SELECT COUNT(*) FROM user_agents WHERE $liveAgent")
    // The revocations of the user that still refuse something: a token revoked here must stay revoked where the user goes.
    val revocations = Step.query[Revocation](sql"""SELECT revoked_key, expires_at, issued_before, cause, tenant_id
                                                   FROM auth_revocations
                                                   WHERE user_id = $userId AND ($liveAt::timestamptz IS NULL OR expires_at > $liveAt::timestamptz)
                                                   ORDER BY revoked_key""")
    val steps: List[Step[?]] =
      List(user, passwords, passkeys, roles, consents, refreshTokens, sessions, userAgents, revocations, allTokens, allSessions, allAgents)
    def notRead(rows: Results, all: Step[Vector[Long]], read: Int): Int = (rows(all).headOption.getOrElse(0L) - read).max(0L).toInt
    val build: Results => Option[MoveShape.MoveRows] = rows =>
      rows(user).headOption.map: found =>
        val document = UserMoveDocument(
          version = Version,
          userId = userId,
          moveId = moveId,
          user = found,
          passwords = rows(passwords).toList,
          passkeys = rows(passkeys).toList,
          roles = rows(roles).toList,
          consents = rows(consents).toList,
          refreshTokens = rows(refreshTokens).toList,
          sessions = rows(sessions).toList,
          userAgents = rows(userAgents).toList,
          revocations = rows(revocations).toList,
        )
        MoveShape.MoveRows(
          document = document,
          notRead = Map(
            MoveShape.LeftOut.TokenOverCap -> notRead(rows, allTokens, document.refreshTokens.size),
            MoveShape.LeftOut.SessionOverCap -> notRead(rows, allSessions, document.sessions.size),
            MoveShape.LeftOut.UserAgentOverCap -> notRead(rows, allAgents, document.userAgents.size),
          ).filter(_._2 > 0),
        )
    (steps, build)

  override def read(userId: UserId, moveId: UUID, liveAt: Instant): Task[Option[MoveShape.MoveRows]] =
    // One snapshot for every table: a write that lands between two reads must not be half in the document.
    xa.repeatableRead.transactMeasured("read-user-for-move")(readRows(userId, moveId, Some(liveAt)))

  // A text[] rebuilt from the JSON array a document carries; NULL for a NULL. `j` is a column of a one-row subquery so that the
  // array is built from it once and a NULL gives no row, which a scalar subquery reads as NULL.
  private def textArray(value: Option[List[String]]): Frag =
    sql"(SELECT ARRAY(SELECT jsonb_array_elements_text(v.j)) FROM (SELECT $value::jsonb AS j) v WHERE v.j IS NOT NULL)"

  private def textArray(value: List[String]): Frag = textArray(Some(value))

  private def jsonbArray(value: Option[List[Json]]): Frag =
    sql"(SELECT ARRAY(SELECT jsonb_array_elements(v.j)) FROM (SELECT $value::jsonb AS j) v WHERE v.j IS NOT NULL)"

  private val NextPasswordId = sql"nextval(pg_get_serial_sequence('user_passwords', 'id'))"

  /** The values of a row, or of a list, put together with `separator`. */
  private def joined(parts: Seq[Frag], separator: Frag): Frag = Fragments.joined(parts, separator)

  private val Comma: Frag = sql", "

  /** `(a, b, c)` for the values of a list of a statement's `IN`. */
  private def listOf[A: DbCodec](values: Seq[A]): Frag = joined(values.map(value => sql"$value"), Comma)

  /** The questions whether an identifier, a passkey, a token or a session of the document is held by a user other than the one it is for:
    * one for the identifiers and one for each kind of row, and the rows of a kind in groups of [[PostgresUserMoveRepository.IdsPerQuery]].
    * A row in any answer is a clash. None depends on what the transaction reads, so they are sent with its lock ([[Pipeline]]). */
  private def clashes(document: UserMoveDocument): List[Step[Vector[Int]]] =
    val user = document.user
    val id = document.userId
    val identifiers = List(
      user.email.map(email => sql"email = $email"),
      user.phone.map(phone => sql"phone = $phone"),
      user.login.map(login => sql"login = $login"),
    ).flatten
    def anyOf(ids: Seq[Chunk[Byte]])(held: Frag => Frag): List[Frag] =
      ids.grouped(PostgresUserMoveRepository.IdsPerQuery).map(group => held(listOf(group))).toList
    val identifierHeld =
      if identifiers.isEmpty then Nil else List(sql"SELECT 1 FROM users WHERE id <> $id AND (${joined(identifiers, sql" OR ")}) LIMIT 1")
    // The same session id, or the same public id, held by another user: the two lists of a group are asked together.
    val sessionHeld = document.sessions.grouped(PostgresUserMoveRepository.IdsPerQuery / 2).toList.map: group =>
      val ids = listOf(group.map(_.id))
      val publicIds = listOf(group.map(_.publicId))
      sql"SELECT 1 FROM sso_sessions WHERE user_id <> $id AND (id IN ($ids) OR public_id IN ($publicIds)) LIMIT 1"
    (identifierHeld ++
      anyOf(document.passkeys.map(_.id))(ids => sql"SELECT 1 FROM passkeys WHERE user_id <> $id AND id IN ($ids) LIMIT 1") ++
      anyOf(document.refreshTokens.map(_.id))(ids => sql"SELECT 1 FROM refresh_tokens WHERE user_id <> $id AND id IN ($ids) LIMIT 1") ++
      sessionHeld).map(Step.query[Int])

  /** The arrival of a user: the move, the cell it came from and its state, when there is one. */
  private def arrivalOf(userId: UUID): Step[Vector[(UUID, String, ArrivalState)]] =
    Step.query[(UUID, String, ArrivalState)](sql"SELECT move_id, from_cell, state FROM user_arrivals WHERE user_id = $userId")

  private def presenceOf(userId: UUID): Step[Vector[Int]] = Step.query[Int](sql"SELECT 1 FROM users WHERE id = $userId")

  /** One import or discard of a user at a time: what is read after it and what is written after that are one decision. It is the first
    * statement of the message that reads, and each statement after it starts once it is held. */
  private def lock(userId: UUID): Step[Unit] = PostgresUserMoveRepository.arrivalLock(userId)

  private def recordArrival(userId: UUID, moveId: UUID, from: String, state: ArrivalState, at: Instant, owed: Option[ArrivalEvent]): Step[Int] =
    Step.update(sql"""INSERT INTO user_arrivals (user_id, move_id, from_cell, state, at, audit_owed)
                      VALUES ($userId, $moveId, $from, $state, $at, $owed)
                      ON CONFLICT (user_id) DO UPDATE
                      SET move_id = excluded.move_id, from_cell = excluded.from_cell, state = excluded.state, at = excluded.at,
                          audit_owed = excluded.audit_owed""")

  /** The questions whether a password id of the document is held by a password of another user (the user's own are being replaced when this
    * matters, so they are not counted). Independent of what the transaction writes, so they are sent with the lock and the clashes. */
  private def passwordIdsTaken(document: UserMoveDocument): List[Step[Vector[Int]]] =
    val userId = document.userId
    document.passwords.map(_.id).grouped(PostgresUserMoveRepository.IdsPerQuery).toList.map: ids =>
      Step.query[Int](sql"SELECT 1 FROM user_passwords WHERE user_id <> $userId AND id IN (${listOf(ids)}) LIMIT 1")

  /** The ids of `user_passwords` are a sequence of this cell, so those of another cell may be taken here by someone else's
    * password: the rows keep their ids when all are free (and the sequence is moved past them, or a later password would be
    * given one of them), and are given new ones, in the order they had, when one is not. What the ids are for is that order.
    *
    * The statements are returned and not run: the arrival sends all of them in one message ([[Pipeline]]), each starting when the one before it
    * is done, so that a row finds the user it belongs to. `passwordIdsFree` is the answer of [[passwordIdsTaken]], asked in the message before. */
  private def insertSteps(document: UserMoveDocument, at: Instant, passwordIdsFree: Boolean): List[Step[?]] =
    val userId = document.userId
    val user = document.user
    val insertUser = Step.update(
      sql"""INSERT INTO users (id, email, phone, login, claims, ui_locales, last_version)
            VALUES (${user.id}, ${user.email}, ${user.phone}, ${user.login}, ${user.claims}, ${textArray(user.uiLocales)}, ${user.lastVersion})
         """,
    )
    // The sequence is moved past the copied ids before any is inserted: a `create-password` of this cell that runs while the rows are being
    // written draws from the sequence, and must not be given an id that is about to be taken. (`setval` is not transactional, so it is
    // visible to it at once, and it never lowers the sequence.)
    val moveSequence: List[Step[?]] =
      if passwordIdsFree && document.passwords.nonEmpty then
        val highest = document.passwords.map(_.id).max
        List(Step.run(sql"SELECT setval(pg_get_serial_sequence('user_passwords', 'id'), GREATEST($NextPasswordId, $highest))"))
      else Nil
    // Every kind is written in statements of several rows, which are a few round trips where a row each is thousands. The rows keep the
    // order the document has them in, which is what the ids of the passwords are for.
    def insertAll[A](rows: Seq[A], perStatement: Int)(table: Frag)(values: A => Frag): List[Step[Int]] =
      rows.grouped(perStatement).toList.map: group =>
        Step.update(sql"$table VALUES ${joined(group.map(values), Comma)}")
    val passwords = insertAll(document.passwords.sortBy(_.id), perStatement = 500)(
      sql"INSERT INTO user_passwords (id, user_id, password, salt, created_at, expires_at)",
    ): password =>
      val id = if passwordIdsFree then sql"${password.id}" else NextPasswordId
      sql"($id, $userId, ${password.password}, ${password.salt}, ${password.createdAt}, ${password.expiresAt})"
    val passkeys = insertAll(document.passkeys, perStatement = 300)(
      sql"""INSERT INTO passkeys (id, user_id, public_key, signature_counter, device_type, backed_up, backup_eligible, transports,
                                  attestation_object, client_data_json, aaguid, name, last_used_at, created_at, updated_at)""",
    ): passkey =>
      sql"""(${passkey.id}, $userId, ${passkey.publicKey}, ${passkey.signatureCounter}, ${passkey.deviceType}, ${passkey.backedUp},
             ${passkey.backupEligible}, ${textArray(passkey.transports)}, ${passkey.attestationObject}, ${passkey.clientDataJson},
             ${passkey.aaguid}, ${passkey.name}, ${passkey.lastUsedAt}, ${passkey.createdAt}, ${passkey.updatedAt})"""
    val roles = insertAll(document.roles, perStatement = 1000)(sql"INSERT INTO user_roles (user_id, tenant_id, role_id)"): role =>
      sql"($userId, ${role.tenantId}, ${role.roleId})"
    val consents =
      insertAll(document.consents, perStatement = 500)(sql"INSERT INTO user_consents (user_id, client_id, scope, granted_at, expires_at)"): consent =>
        sql"($userId, ${consent.clientId}, ${textArray(consent.scope)}, ${consent.grantedAt}, ${consent.expiresAt})"
    val refreshTokens = insertAll(document.refreshTokens, perStatement = 300)(
      sql"""INSERT INTO refresh_tokens (id, family_id, rotated_at, idempotency_key, retired_by_carry_over, session_id, public_session_id, user_id, client_id,
                                        audience, scope, issued_at, expires_at, requested_claims, ui_locales, nonce, acr, amr, auth_time,
                                        cnf, authorization_details)""",
    ): token =>
      sql"""(${token.id}, ${token.familyId}, ${token.rotatedAt}, ${token.idempotencyKey}, ${token.retiredByCarryOver}, ${token.sessionId}, ${token.publicSessionId},
             $userId, ${token.clientId}, ${textArray(token.audience)}, ${textArray(token.scope)}, ${token.issuedAt}, ${token.expiresAt},
             ${token.requestedClaims}, ${textArray(token.uiLocales)}, ${token.nonce}, ${token.acr}, ${token.amr}, ${token.authTime},
             ${token.cnf}, ${jsonbArray(token.authorizationDetails)})"""
    // A device another user's row holds the id of here is left as that row is: a browser used by two users on two cells has one id in both,
    // and what a move brings never overwrites a row of someone else.
    val agents = document.userAgents.filter(_.expiresAt.isAfter(at))
    val userAgents = agents.grouped(500).toList.map: group =>
      val rows = group.map: agent =>
        sql"""(${agent.id}, $userId, ${agent.platform}, ${agent.os}, ${agent.browser}, ${agent.version}, ${agent.raw}, ${agent.createdAt},
               ${agent.expiresAt})"""
      Step.update(
        sql"""INSERT INTO user_agents (id, user_id, platform, os, browser, version, raw, created_at, expires_at)
              VALUES ${joined(rows, Comma)}
              ON CONFLICT (id) DO NOTHING""",
      )
    // The session is written for the user of the document and no other, and only while both expiries are ahead of `at`: one that ran out in
    // transit is not brought in. Its ids, `auth_time` (`created_at`), `amr`, clients and expiries are the source's, so that it is the same session.
    val sessions = insertAll(
      document.sessions.filter(session => session.expiresAt.isAfter(at) && session.idleExpiresAt.forall(_.isAfter(at))),
      perStatement = 500,
    )(sql"INSERT INTO sso_sessions (id, public_id, clients, user_id, user_agent_id, created_at, amr, expires_at, idle_expires_at)"): session =>
      sql"""(${session.id}, ${session.publicId}, ${session.clients}, $userId, ${session.userAgentId}, ${session.createdAt}, ${session.amr},
             ${session.expiresAt}, ${session.idleExpiresAt})"""
    insertUser :: moveSequence ++ passwords ++ passkeys ++ roles ++ consents ++ refreshTokens ++ userAgents ++ sessions

  /** The revocations of the document that have not expired, written as the revocation service writes them: an entry the cell holds
    * already is widened and never narrowed (a replace must not drop what was recorded here since the export), and the feed an edge pulls
    * and the cache of every replica learn of them through the same table. A key this build does not decode is not written (the
    * document was checked when it was decoded). */
  private def revocationSteps(document: UserMoveDocument, at: Instant): List[Step[Int]] =
    val carried = document.revocations.filter(_.expiresAt.isAfter(at)).flatMap: revocation =>
      RevocationKey.decode(revocation.key).map: key =>
        PostgresAuthRevocationRepository.Carried(
          revocation = RevocationRecord(key = key, expiresAt = revocation.expiresAt, issuedBefore = revocation.issuedBefore),
          cause = revocation.cause,
          tenantId = revocation.tenantId.map(TenantId(_)),
        )
    PostgresAuthRevocationRepository.upsertCarriedSteps(carried, UserId(document.userId))

  override def write(document: UserMoveDocument, from: String, at: Instant): Task[Written] =
    writing(document, from, at).catchSome:
      case failure if PostgresUserMoveRepository.isStatementTimeout(failure) => ZIO.succeed(Written.TimedOut)

  private def writing(document: UserMoveDocument, from: String, at: Instant): Task[Written] =
    xa.transactMeasured("write-user-from-move"):
      val userId = document.userId
      // No statement of the arrival runs, or waits for a lock, longer than this: central gives an arrival up after a while, and a statement that went on
      // waiting would keep its connection from the next arrival (a held database then exhausts the pool). `set_config(..., true)` is `SET LOCAL`.
      val bounded = Step.query[String](sql"SELECT set_config('statement_timeout', ${arrivalWriteTimeout.toMillis.toString}, true)")
      // Everything the decision is made from is asked in one message, behind the lock: nothing of it depends on another answer. The clash
      // is asked whether or not the decision comes to need it; its questions are index probes.
      val presence = presenceOf(userId)
      val arrival = arrivalOf(userId)
      val held = clashes(document)
      // The same for the ids of the passwords: asked in this message and not after the user's row was written, which is when it was asked
      // before, since nothing but a password of another user can take an id between the two (and then the insert fails on it as it did).
      val taken = passwordIdsTaken(document)
      val found = Pipeline.run(bounded :: lock(userId) :: presence :: arrival :: held ++ taken)
      val present = found(presence).nonEmpty
      def clash = held.exists(found(_).nonEmpty)
      val passwordIdsFree = !taken.exists(found(_).nonEmpty)
      found(arrival).headOption match
        // The same move again. Only a `pending` arrival whose user is here is brought up to date: a `kept` one is done with, and a
        // `pending` one with no user here means the user was deleted or moved on since, which an old envelope must not undo.
        case Some((moveId, _, state)) if moveId == document.moveId =>
          if state == ArrivalState.Pending && present && !clash then
            // The user's rows go and come again in one message: the second message of the arrival.
            Pipeline.run(
              PostgresUserRepository.purgeSteps(userId) ++ insertSteps(
                document = document,
                at = at,
                passwordIdsFree = passwordIdsFree,
              ) ++ revocationSteps(document, at) :+
                Step.update(sql"UPDATE user_arrivals SET from_cell = $from, at = $at WHERE user_id = $userId"),
            )
            Written.Replaced
          // The move was abandoned: its envelope, still valid for a few minutes, is not taken again.
          else if state == ArrivalState.Discarded then Written.Discarded
          else Written.Taken
        // Another move than the one seen, or none: a user that is here has no `pending` arrival of this move, and is not overwritten.
        case _ =>
          if present || clash then Written.Taken
          else
            def forget(ids: Seq[Chunk[Byte]])(statement: Frag => Frag): List[Step[Int]] =
              ids.grouped(PostgresUserMoveRepository.IdsPerQuery).toList.map(group => Step.update(statement(listOf(group))))
            // Everything the arrival writes is one message: the rows, the revocations and what is forgotten, the arrival and the notification.
            Pipeline.run(
              insertSteps(document = document, at = at, passwordIdsFree = passwordIdsFree) ++ revocationSteps(document, at) ++ List(
                // The user is here, so whatever said they had left (an earlier move out of this cell) no longer holds.
                Step.update(sql"DELETE FROM user_departures WHERE user_id = $userId"),
                // ... and so does a tombstone an earlier retirement of another cell handed over for them (`departed_users`).
                Step.update(sql"DELETE FROM departed_users WHERE user_id = $userId"),
              ) ++
                forget(document.refreshTokens.map(_.id))(ids => sql"DELETE FROM departed_refresh_tokens WHERE id IN ($ids)") ++
                forget(document.sessions.map(_.id))(ids => sql"DELETE FROM departed_sessions WHERE id IN ($ids)") ++
                List(recordArrival(
                  userId = userId,
                  moveId = document.moveId,
                  from = from,
                  state = ArrivalState.Pending,
                  at = at,
                  owed = Some(ArrivalEvent.MovedIn),
                )) ++
                // The user is here and not served yet (the arrival is `pending`): the view of [[UserDepartures]] learns of them.
                PostgresUserDepartureRepository.notifications(users = List(userId), tokens = false, sessions = false),
            )
            Written.Inserted

  override def keep(userId: UserId, moveId: UUID, at: Instant): Task[Boolean] =
    xa.transactMeasured("keep-user-arrival"):
      // An arrival that was abandoned has nothing of the user left to keep.
      val kept = Step.update(sql"""UPDATE user_arrivals SET state = ${ArrivalState.Kept}, at = $at
                                   WHERE user_id = $userId AND move_id = $moveId AND state <> ${ArrivalState.Discarded}""")
      Pipeline.run(List(lock(userId), kept))(kept) > 0

  override def discard(userId: UserId, moveId: UUID, from: String, at: Instant): Task[Option[String]] =
    xa.transactMeasured("discard-user-arrival"):
      val arrival = arrivalOf(userId)
      val presence = presenceOf(userId)
      // The arrival lock first, then the user's fence exclusively (see [[UserWriteFence]]): a transaction that deletes a user's rows holds the
      // user's fence, so the steps of a writer that is about to be refused (a pending arrival reads as `leaving`) never run beside the
      // deletion below. This order is the only one in which the two are taken together: no transaction takes the fence and then the arrival
      // lock. The `lock_timeout` bounds the wait for the fence only: the row-lock waits after it are not bounded, and a cycle is broken by the
      // deadlock detector.
      val found = Pipeline.run(lock(userId) :: UserWriteFence.lockExclusivelySteps(userId) ++ List(arrival, presence))
      found(arrival).headOption match
        case Some((arrived, source, ArrivalState.Pending)) if arrived == moveId =>
          Pipeline.run(
            PostgresUserRepository.purgeSteps(userId) ++ List(
              // Their revocations came with the rows and go with them; the cell the user stays in still holds its own.
              Step.update(sql"DELETE FROM auth_revocations WHERE user_id = $userId"),
              Step.update(sql"""UPDATE user_arrivals SET state = ${ArrivalState.Discarded}, at = $at, audit_owed = ${ArrivalEvent.Discarded}
                                WHERE user_id = $userId"""),
            ),
          )
          Some(source)
        // This move was done with (kept) or abandoned already.
        case Some((arrived, _, _)) if arrived == moveId => None
        // Another move's arrival, or the user is here by other means: theirs, and a write of this move is refused as taken.
        case _ if found(presence).nonEmpty => None
        // Nothing here: the envelope of the move may still be written, and is refused from now on. The row of an earlier move that the user
        // has left is replaced (it only remembers that move, whose envelope is long past).
        case _ =>
          Pipeline.run(List(recordArrival(userId = userId, moveId = moveId, from = from, state = ArrivalState.Discarded, at = at, owed = None)))
          None

  override def arrivalOwed(userId: UserId, moveId: UUID): Task[Option[OwedArrival]] =
    xa.connectMeasured("read-user-arrival-owed"):
      sql"SELECT audit_owed, from_cell, at FROM user_arrivals WHERE user_id = $userId AND move_id = $moveId AND audit_owed IS NOT NULL"
        .query[(ArrivalEvent, String, Instant)].run().headOption.map((event, from, at) => OwedArrival(event = event, from = from, at = at))

  override def arrivalRecorded(userId: UserId, moveId: UUID): Task[Unit] =
    xa.transactMeasured("record-user-arrival-owed"):
      sql"UPDATE user_arrivals SET audit_owed = NULL WHERE user_id = $userId AND move_id = $moveId".update.run()
      ()

  override def movedOutOwed(userId: UserId, moveId: UUID): Task[Option[MovedOut]] =
    xa.connectMeasured("read-user-moved-out-owed"):
      sql"SELECT to_cell, moved_out_audit, at FROM user_departures WHERE user_id = $userId AND move_id = $moveId AND moved_out_audit IS NOT NULL"
        .query[(String, String, Instant)].run().headOption.flatMap: (cell, stored, at) =>
          stored.fromJson[PostgresUserMoveRepository.MovedOutAudit].toOption.map(audit =>
            MovedOut(cell = cell, changed = audit.changed, leftOut = audit.leftOut, at = at),
          )

  override def movedOutRecorded(userId: UserId, moveId: UUID): Task[Unit] =
    xa.transactMeasured("record-user-moved-out-owed"):
      sql"UPDATE user_departures SET moved_out_audit = NULL WHERE user_id = $userId AND move_id = $moveId".update.run()
      ()

  override def removeStaleArrivals(olderThan: Instant): Task[Int] =
    xa.transactMeasured("remove-stale-user-arrivals"):
      // An arrival is remembered so that the envelope of its move is not taken again, and past `olderThan` (a day, an envelope lives minutes)
      // there is none to take, whether the user is here or not: a `kept` or `discarded` row goes with no look at `users`. A `pending` one is
      // the move still in progress while its user is here, and is removed once the user is not. A row whose audit event is still owed stays: the
      // event is written from it, and the row is all that remembers it.
      sql"""DELETE FROM user_arrivals
            WHERE at < $olderThan
              AND audit_owed IS NULL
              AND (state <> ${ArrivalState.Pending} OR NOT EXISTS (SELECT 1 FROM users WHERE users.id = user_arrivals.user_id))"""
        .update.run()

  override def complete(
      userId: UserId,
      moveId: UUID,
      digest: String,
      liveAt: Instant,
      knowledge: MoveKnowledge,
      maxBytes: Int,
  ): Task[Completed] =
    Clock.instant.flatMap: now =>
      // One snapshot for the digest and the deletion: a row changed in between is a failure to retry, not a row lost unseen.
      xa.repeatableRead.transactMeasured("complete-user-departure"):
        // The user's fence, exclusively (see [[UserWriteFence]]): a transaction that deletes a user's rows holds the user's fence, so the steps of a
        // writer that is about to be refused (they are sent with its fence, and run before the refusal is seen) never run beside this deletion, and
        // the two cannot wait for each other's row locks. The `lock_timeout` it sets bounds the wait for the fence only: the row-lock waits after it
        // and the commit are not bounded, and a cycle is broken by the deadlock detector. The snapshot of this transaction is taken before the
        // lock is granted, which loses nothing: the departure is `leaving` and committed, so no writer of this user can commit a row any more.
        // The lock and the rows are one message ([[Pipeline]]): the rows are read by statements that start after the lock is held, in the
        // snapshot the transaction took with the first of them, so they are the rows the check below is made on. A completion that finds
        // nothing to complete has read them for nothing, which is an index probe of each table for a call that is rare.
        val departure = Step.query[(String, DepartureState, UUID)](
          sql"SELECT to_cell, state, move_id FROM user_departures WHERE user_id = $userId FOR UPDATE",
        )
        val (rowQueries, rowsOf) = readSteps(userId = userId, moveId = moveId, liveAt = Some(liveAt))
        val read = Pipeline.run(UserWriteFence.lockExclusivelySteps(userId) ++ (departure :: rowQueries))
        read(departure).headOption match
          case None => Completed.NotLeaving
          // Another move's completion is not this one's.
          case Some((_, _, departing)) if departing != moveId => Completed.NotLeaving
          case Some((toCell, DepartureState.Moved, _)) => Completed.AlreadyMoved(toCell)
          case Some((toCell, _, _)) =>
            val rows = rowsOf(read)
            // What travelled is what the export shaped: the rows as they are now, shaped the same way. A document that no longer fits at all
            // cannot be what travelled, so it is "changed", and its unusable rows are what is left out.
            val exact = rows.flatMap(row => MoveShape.shape(row, knowledge, maxBytes))
            val shaped = exact.orElse(rows.map(row => MoveShape.unusable(row, knowledge)))
            // A user who is gone, or rows that are not what was exported, are both "changed": what travelled is not what is here.
            val changed = !exact.map(travelling => UserMoveDocument.digest(travelling.document)).contains(digest)
            // Only a token that travels answers `moved`: to any other the new cell is no better than this one.
            // Written in multi-row statements, a chunk at a time, and all of them in one message with the deletion of the rows and the
            // new state ([[Pipeline]]): none of these statements reads what another of them wrote.
            val tokens = shaped.map(_.document.refreshTokens).getOrElse(Nil).filter(_.expiresAt.isAfter(now)).distinctBy(_.id)
              .grouped(PostgresUserMoveRepository.TombstonesPerStatement).toList.map: group =>
                // A row of this cell's own completion is the latest word about the token, whatever an import stored: it replaces it.
                val rows = group.map(token => sql"(${token.id}, $toCell, ${token.clientId}, ${token.expiresAt}, $now)")
                sql"""INSERT INTO departed_refresh_tokens (id, to_cell, client_id, expires_at, moved_at)
                      VALUES ${joined(rows, Comma)}
                      ON CONFLICT (id) DO UPDATE
                      SET to_cell = excluded.to_cell, client_id = excluded.client_id, expires_at = excluded.expires_at,
                          moved_at = excluded.moved_at"""
              .map(Step.update)
            // The same for a browser session that travels: its cookie is answered `moved`, and the edge sends the request to `toCell`.
            val travellingSessions = shaped.map(_.document.sessions).getOrElse(Nil).filter(_.expiresAt.isAfter(now)).distinctBy(_.id)
            val sessions = travellingSessions.grouped(PostgresUserMoveRepository.TombstonesPerStatement).toList.map: group =>
              val rows = group.map(session => sql"(${session.id}, ${session.publicId}, $toCell, ${session.expiresAt}, $now)")
              sql"""INSERT INTO departed_sessions (id, public_id, to_cell, expires_at, moved_at)
                    VALUES ${joined(rows, Comma)}
                    ON CONFLICT (id) DO UPDATE
                    SET public_id = excluded.public_id, to_cell = excluded.to_cell, expires_at = excluded.expires_at,
                        moved_at = excluded.moved_at"""
            .map(Step.update)
            // The event the completion owes is written with it, and cleared when it is recorded.
            val owed = PostgresUserMoveRepository.MovedOutAudit(
              changed = changed,
              leftOut = shaped.fold(Map.empty[String, Int])(_.leftOut.map((kind, count) => kind.code -> count)),
            ).toJson
            val moved = Step.update(sql"""UPDATE user_departures SET state = ${DepartureState.Moved}, at = $now, moved_out_audit = $owed
                                          WHERE user_id = $userId""")
            // The tombstones above are what a request with a token or a session cookie of the user is answered `moved` from: the notification
            // is the last statement of the message, as it was the call after it.
            val written = Pipeline.run(
              tokens ++ sessions ++ PostgresUserRepository.purgeSteps(userId) ++ (moved ::
                PostgresUserDepartureRepository.notifications(users = List(userId), tokens = tokens.nonEmpty, sessions = sessions.nonEmpty)),
            )
            Completed.Moved(
              toCell = toCell,
              tokens = tokens.map(written(_)).sum,
              sessions = travellingSessions.size,
              changed = changed,
              leftOut = shaped.fold(Map.empty)(_.leftOut),
            )

object PostgresUserMoveRepository:
  /** The most ids a statement of the arrival names: one parameter each, far under the limit of a statement's parameters. */
  private val IdsPerQuery = 5000

  /** The most tombstones a statement of the completion writes: five parameters each. */
  private val TombstonesPerStatement = 1000

  /** The details of the event a completion owes, as stored in `user_departures.moved_out_audit`. */
  private[move] case class MovedOutAudit(changed: Boolean, leftOut: Map[String, Int]) derives JsonCodec

  /** The lock of a user's arrival: `pg_advisory_xact_lock(hashtext(<user id>))`, the one-argument form, held until the transaction ends. It
    * is taken by the writing of an arrival, its keeping and its discarding, and by the import of a retired cell's tombstones for a user
    * ([[PostgresUserDepartureRepository.importTombstones]]), so that the import's check "this cell holds no such user" and its insert are
    * not interleaved with an arrival of that user. */
  def lockArrival(userId: UUID)(using DbCon): Unit =
    Pipeline.run(List(arrivalLock(userId)))
    ()

  /** [[lockArrival]] as a step, for a transaction that sends its first reads with it. */
  def arrivalLock(userId: UUID): Step[Unit] = Step.run(sql"SELECT 1 FROM pg_advisory_xact_lock(hashtext(${userId.toString}))")

  /** The arrival locks of several users, in the order of their keys (`hashtext` of the id): a transaction that holds several waits for no
    * other that holds one of them while asking for an earlier one, so two of them cannot wait for each other, whether or not two users
    * share a key. The arrival itself holds one lock of this kind and takes no other of the `UserWriteFence` or family namespaces after it
    * (those are two-argument keys, a key space of their own), so it cannot be part of a cycle with this. */
  def lockArrivalsSteps(userIds: Seq[UUID]): List[Step[?]] =
    if userIds.isEmpty then Nil
    else
      // One statement for all of them: the keys are made and sorted by the database, and the locks are taken in that order (the sort and the
      // DISTINCT keep the subquery from being flattened into the call). One parameter, however many users.
      val ids: String = userIds.map(_.toString).distinct.toList.toJson
      List(Step.run(sql"""SELECT count(pg_advisory_xact_lock(keys.key)) FROM (
              SELECT DISTINCT hashtext(t.id) AS key FROM jsonb_array_elements_text($ids::jsonb) AS t(id) ORDER BY key
            ) keys"""))

  /** How long one statement of an arrival's write may take, a wait for a lock included: under the time central gives an arrival by default (45 s), so
    * that the cell has let go of the statement, and of its connection, before central asks again. */
  val ArrivalWriteTimeout: Duration = Duration.fromSeconds(30)

  private val QueryCanceled = "57014"
  private val CauseDepth = 10

  /** Whether `t`, or what caused it, is the database cancelling a statement that ran past `statement_timeout`. */
  @tailrec
  def isStatementTimeout(t: Throwable, depth: Int = 0): Boolean =
    if t == null || depth >= CauseDepth then false
    else
      t match
        case sql: SQLException if sql.getSQLState == QueryCanceled => true
        case other => isStatementTimeout(other.getCause, depth + 1)

  def live: ZLayer[TransactorZIO, Nothing, UserMoveRepository] =
    ZLayer.fromFunction((xa: TransactorZIO) => PostgresUserMoveRepository(xa))
