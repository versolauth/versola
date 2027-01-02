package versola.oauth.session

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.json.JsonBDbCodec
import com.augustnagro.magnum.pg.{PgCodec, SqlArrayCodec}
import versola.oauth.client.model.{Acr, AuthMethodRef, AuthorizationDetail, ClientId, PassedAuthFactor, PassedFactorRecord, ResourceUri, ScopeToken}
import versola.oauth.model.{AccessToken, Cnf, Nonce, RefreshToken}
import versola.oauth.model.{Nonce, RefreshToken}
import versola.oauth.revocation.{PostgresAuthRevocationRepository, RevocationTerms}
import versola.oauth.session.model.{
  ClientEntry,
  EndedSession,
  PriorSession,
  PublicSessionId,
  RefreshAlreadyExchanged,
  RefreshTokenFamilyId,
  RefreshTokenRecord,
  RevokedFamily,
  SessionId,
  SessionRecord,
  StoredSession,
  UserAgentId,
}
import versola.oauth.session.model.{
  ClientEntry,
  PriorSession,
  PublicSessionId,
  RefreshAlreadyExchanged,
  RefreshTokenRecord,
  RevokedFamily,
  SessionId,
  SessionRecord,
  UserAgentId,
}
import versola.oauth.userinfo.model.RequestedClaims
import versola.user.model.UserId
import versola.user.move.UserWriteFence.{FencedUser, FencedUsers}
import versola.user.move.{DepartureRefusal, UserWriteFence}
import versola.util.MAC
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import versola.util.revocation.{Revocation, RevocationKey}
import zio.json.*
import zio.{Clock, Duration, IO, Task, ZIO, ZLayer}

import java.sql.{Connection, SQLException}
import java.time.Instant
import java.util.UUID
import scala.annotation.tailrec

class PostgresSessionRepository(xa: TransactorZIO)
  extends SessionRepository, BasicCodecs:

  import PgCodec.ListCodec
  import SqlArrayCodec.ListSqlArrayCodec

  // ── shared codecs ─────────────────────────────────────────────────────────
  given DbCodec[MAC] = DbCodec.ByteArrayCodec.biMap(MAC(_), identity[Array[Byte]])
  given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  given DbCodec[ClientId] = DbCodec.StringCodec.biMap(ClientId(_), identity[String])

  // ── session codecs ────────────────────────────────────────────────────────
  given DbCodec[PublicSessionId] = DbCodec.StringCodec.biMap(PublicSessionId(_), identity[String])
  given DbCodec[UserAgentId] = DbCodec.UUIDCodec.biMap(UserAgentId(_), identity[UUID])
  given amrSessionCodec: DbCodec[Map[PassedAuthFactor, PassedFactorRecord]] =
    jsonBCodec[Map[PassedAuthFactor, PassedFactorRecord]]
  given clientEntriesDbCodec: DbCodec[List[ClientEntry]] = jsonBCodec[List[ClientEntry]]
  given DbCodec[SessionRecord] = DbCodec.derived[SessionRecord]
  given DbCodec[EndedSession] = DbCodec.derived[EndedSession]

  // ── refresh-token codecs ──────────────────────────────────────────────────
  given DbCodec[RefreshTokenFamilyId] = DbCodec.StringCodec.biMap(RefreshTokenFamilyId(_), identity[String])
  given SqlArrayCodec[ClientId] = SqlArrayCodec.StringSqlArrayCodec.asInstanceOf[SqlArrayCodec[ClientId]]
  given DbCodec[ScopeToken] = DbCodec.StringCodec.biMap(ScopeToken(_), identity[String])
  given listStringDbCodec: DbCodec[List[String]] = PgCodec.SeqCodec[String].biMap(_.toList, _.toSeq)
  given listClientIdDbCodec: DbCodec[List[ClientId]] =
    PgCodec.SeqCodec[String].biMap(_.map(ClientId(_)).toList, _.map(identity[String]))
  given listResourceUriDbCodec: DbCodec[List[ResourceUri]] =
    PgCodec.SeqCodec[String].biMap(_.map(ResourceUri(_)).toList, _.map(identity[String]))
  given DbCodec[Nonce] = DbCodec.StringCodec.biMap(Nonce(_), identity[String])
  given DbCodec[RequestedClaims] = jsonCodec[RequestedClaims]
  given DbCodec[Set[AuthMethodRef]] = jsonBCodec[Set[AuthMethodRef]]
  given DbCodec[Acr] = DbCodec.StringCodec.biMap(Acr(_), identity[String])
  given DbCodec[Cnf] = jsonBCodec[Cnf]
  given JsonBDbCodec[AuthorizationDetail] = jsonBCodec
  // The column is a nullable array; the model's `Option[List[...]]` maps onto it directly via
  // the generic `DbCodec.OptionCodec` (NULL <-> None) wrapping this element codec.
  given listAuthorizationDetailDbCodec: DbCodec[List[AuthorizationDetail]] =
    PgCodec.SeqCodec[AuthorizationDetail].biMap(_.toList, _.toSeq)
  given DbCodec[RefreshTokenRecord] = DbCodec.derived[RefreshTokenRecord]

  // ── SessionRepository ─────────────────────────────────────────────────────

  override def create(
      id: MAC.Of[SessionId],
      session: SessionRecord,
      ttl: Duration,
      idleTtl: Option[Duration],
      priorSession: Option[PriorSession],
  ): IO[Throwable | DepartureRefusal, Unit] =
    // The prior session's tokens are ended or carried over here too, and they are the rows of the prior session's user, who is another one when a
    // different user signs in on the device: then both fences are taken (sorted by id, see [[UserWriteFence]]). Which user that is, is read in
    // the round trip of the fence of the signing-in user, and almost always is that same user; the one case that is not is the transaction
    // started again with both (the account switch of a device, which is rare).
    Clock.instant.flatMap: now =>
      val idleExpiresAt = idleTtl.map(t => now.plusSeconds(t.toSeconds))
      def write(priorClients: List[ClientEntry], revoked: Option[Step[Int]])(using DbCon): Unit =
        val clients = (session.clients ++ priorClients).distinctBy(_.clientId)
        // The new session and the ending of the prior one are one message: two or three statements, one round trip.
        Pipeline.run(List(insertSession(id, session, clients, now, ttl, idleExpiresAt)) ++ priorSession.map(endPrior(id, _, now)) ++ revoked)
        ()
      priorSession match
        case None =>
          // Nothing to read first: the session is written in the message of the fence.
          val clients = session.clients.distinctBy(_.clientId)
          UserWriteFence.transactWith(xa, "create-session")(session.userId)(insertSession(id, session, clients, now, ttl, idleExpiresAt))(_ => ())
        case Some(prior) =>
          val ownerStep = Step.query[UserId](sql"SELECT user_id FROM sso_sessions WHERE id = ${prior.id}")
          // The new session continues the same browser session as the prior one (step-up, idle-slide re-issue): carry over the RPs already
          // registered on it so none of them miss a later logout notification because of the rotation. Only when the same user is signed in:
          // a different user (an account switch) starts with their own clients, since the previous user's RPs would otherwise be told about,
          // and logged out by, their logout.
          val priorClientsStep =
            Step.query[List[ClientEntry]](sql"SELECT clients FROM sso_sessions WHERE id = ${prior.id} AND user_id = ${session.userId}")
          UserWriteFence
            .transactWith(xa, "create-session")(session.userId)(ownerStep, priorClientsStep): results =>
              // A prior session that is gone has no owner.
              results(ownerStep).headOption.filter(_ != session.userId) match
                case Some(other) => throw PostgresSessionRepository.OtherOwner(other)
                case None => write(results(priorClientsStep).headOption.getOrElse(Nil), revoked = None)
            .catchSome:
              case PostgresSessionRepository.OtherOwner(other) =>
                // The session of another user ends here for good, so the access tokens issued under it are refused from now on, as after a
                // logout: read while it is still live, and recorded in the message that ends it. One that had already ended recorded its own.
                val endedStep = Step.query[(PublicSessionId, List[ClientEntry])](
                  sql"SELECT public_id, clients FROM sso_sessions WHERE id = ${prior.id} AND user_id = $other AND expires_at > $now",
                )
                UserWriteFence.transactWithOfTwo(xa, "create-session-of-two-users")(session.userId, other)(priorClientsStep, endedStep): results =>
                  val revoked = prior match
                    case PriorSession.Invalidate(_, revocation) =>
                      results(endedStep).headOption.map: (publicId, clients) =>
                        PostgresAuthRevocationRepository.upsertStepForUser(
                          revocation = sessionRevocation(publicId, clients, now, revocation),
                          cause = revocation.cause,
                          tenantId = revocation.tenantId,
                          userId = other,
                        )
                    case _: PriorSession.MigrateTokens => None
                  write(results(priorClientsStep).headOption.getOrElse(Nil), revoked)

  private def insertSession(
      id: MAC.Of[SessionId],
      session: SessionRecord,
      clients: List[ClientEntry],
      now: Instant,
      ttl: Duration,
      idleExpiresAt: Option[Instant],
  ): Step[Int] =
    Step.update(sql"""
      INSERT INTO sso_sessions (id, public_id, clients, user_id, user_agent_id, created_at, amr, expires_at, idle_expires_at)
      VALUES (
        $id,
        ${session.publicId},
        $clients,
        ${session.userId},
        ${session.userAgentId},
        ${session.createdAt},
        ${session.amr},
        ${now.plusSeconds(ttl.toSeconds)},
        $idleExpiresAt
      )
    """)

  private def endPrior(id: MAC.Of[SessionId], prior: PriorSession, now: Instant): Step[Int] =
    prior match
      case PriorSession.Invalidate(prior, _) =>
        // Single data-modifying CTE: expire the prior session, then expire only the
        // refresh tokens that belonged to it (RETURNING short-circuits the second
        // statement when the prior session was already expired).
        Step.update(sql"""
          WITH expired_prior AS (
            UPDATE sso_sessions SET expires_at = $now WHERE id = $prior AND expires_at > $now RETURNING id
          )
          UPDATE refresh_tokens SET expires_at = $now WHERE session_id IN (SELECT id FROM expired_prior)
        """)
      case PriorSession.MigrateTokens(prior, amr, authTime, acr) =>
        Step.update(sql"""
          WITH expired_prior AS (
            UPDATE sso_sessions SET expires_at = $now WHERE id = $prior AND expires_at > $now RETURNING id
          )
          UPDATE refresh_tokens
          SET session_id = $id, amr = $amr, auth_time = $authTime, acr = $acr
          WHERE session_id IN (SELECT id FROM expired_prior) AND expires_at > $now
        """)

  override def findSession(id: MAC.Of[SessionId]): Task[Option[SessionRecord]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-session"):
        sql"""
          SELECT user_id, clients, user_agent_id, created_at, amr, public_id, expires_at
          FROM sso_sessions
          WHERE id = $id
            AND expires_at > $now
            AND (idle_expires_at IS NULL OR idle_expires_at > $now)
        """.query[SessionRecord].run().headOption

  override def touch(id: MAC.Of[SessionId], userId: UserId, clientId: ClientId, idleTtl: Option[Duration]): IO[Throwable | DepartureRefusal, Unit] =
    Clock.instant.flatMap: now =>
      val touched = touchStep(id, userId, clientId, idleTtl.map(ttl => now.plusSeconds(ttl.toSeconds)), now)
      UserWriteFence.transactWith(xa, "touch-session")(userId)(touched)(_ => ())

  /** The one write of [[touch]], sent in the round trip of the fence. It names the user, so that it cannot touch another's row. */
  private def touchStep(id: MAC.Of[SessionId], userId: UserId, clientId: ClientId, idleExpiresAt: Option[Instant], now: Instant): Step[Int] =
    val joined = List(ClientEntry(clientId, now))
    Step.update(sql"""
      UPDATE sso_sessions
      SET idle_expires_at = CASE WHEN idle_expires_at IS NOT NULL AND $idleExpiresAt::timestamptz IS NOT NULL
                                 THEN $idleExpiresAt::timestamptz ELSE idle_expires_at END,
          clients = CASE WHEN clients @> jsonb_build_array(jsonb_build_object('clientId', $clientId)) THEN clients ELSE clients || $joined::jsonb END
      WHERE id = $id AND user_id = $userId AND expires_at > $now
    """)

  override def findByUserId(userId: UserId): Task[List[StoredSession]] =
    for
      now <- Clock.instant
      result <- xa.connectMeasured("find-sessions-by-user"):
        sql"""
          SELECT user_id, clients, user_agent_id, created_at, amr, public_id, expires_at, idle_expires_at
          FROM sso_sessions
          WHERE
            user_id = $userId
            AND expires_at > $now
            AND (idle_expires_at IS NULL OR idle_expires_at > $now)
          ORDER BY created_at DESC
        """.query[(SessionRecord, Option[Instant])].run().toList
    yield result.map(StoredSession(_, _))

  override def findEndedByUserId(userId: UserId): Task[List[EndedSession]] =
    for
      now <- Clock.instant
      result <- xa.connectMeasured("find-ended-sessions-by-user"):
        sql"""
          SELECT public_id, user_agent_id
          FROM sso_sessions
          WHERE
            user_id = $userId
            AND (expires_at <= $now OR idle_expires_at <= $now)
          ORDER BY created_at DESC
        """.query[EndedSession].run().toList
    yield result

  /** Atomically expires all active sessions and refresh tokens for the given user.
    *
    * Reaches refresh_tokens by user_id directly rather than through the session ids just
    * expired above: a refresh token's expiry is fixed at issuance rather than tied to its
    * session's, so a token can still be live long after its session expired on its own, and
    * force-logout has to revoke those too, not only the ones under a still-active session.
    */
  override def invalidateByUserId(userId: UserId, revocation: RevocationTerms): IO[Throwable | DepartureRefusal, List[SessionRecord]] =
    Clock.instant.flatMap: now =>
      val (steps, ended) = endAllSteps(userId = userId, now = now, revocation = revocation)
      UserWriteFence.transactWith(xa, "invalidate-sessions-by-user")(userId)(steps*)(_(ended).toList)

  /** The statements of [[invalidateByUserId]], so that a change which has to sign the user out everywhere (an administrator's password
    * reset) sends them in its own transaction, in one message with its other writes: the change and the sessions ending commit together
    * or not at all. The step that reads is the one that gives the sessions ended. */
  private[versola] def endAllSteps(userId: UserId, now: Instant, revocation: RevocationTerms): (List[Step[?]], Step[Vector[SessionRecord]]) =
    // Bounded at this call's own `now`, the instant the sessions end: a token the user obtains by
    // logging in again afterwards is issued after it and keeps working.
    val bound = PostgresAuthRevocationRepository.upsertUserStep(userId, now, revocation)
    val ended = Step.query[SessionRecord](sql"""
      WITH expired AS (
        UPDATE sso_sessions
        SET expires_at = $now
        WHERE user_id = $userId AND expires_at > $now
        RETURNING user_id, clients, user_agent_id, created_at, amr, public_id, expires_at
      ),
      revoked_tokens AS (
        UPDATE refresh_tokens SET expires_at = $now
        WHERE user_id = $userId AND expires_at > $now
      )
      SELECT user_id, clients, user_agent_id, created_at, amr, public_id, expires_at FROM expired
    """)
    (List(bound, ended), ended)

  override def revokeRefreshTokensByUserAndClient(
      userId: UserId,
      clientId: ClientId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, List[RefreshTokenFamilyId]] =
    Clock.instant.flatMap: now =>
      val live = sql"""
        SELECT DISTINCT family_id FROM refresh_tokens
        WHERE user_id = $userId AND client_id = $clientId AND expires_at > $now AND rotated_at IS NULL
      """
      // The families of the first round are asked with the fence, in its round trip.
      val liveFirst = Step.query[RefreshTokenFamilyId](live)
      UserWriteFence.transactWith(xa, "revoke-refresh-tokens-by-user-and-client")(userId)(liveFirst): found =>
        def liveFamilies: Set[RefreshTokenFamilyId] = live.query[RefreshTokenFamilyId].run().toSet

        // The locks of the families, in their order, and the update behind them: one message ([[Pipeline]]). The update is a statement of
        // its own after the locks, so it starts once all of them are held.
        def expireLive(toLock: List[RefreshTokenFamilyId]): Set[RefreshTokenFamilyId] =
          val expired = Step.query[RefreshTokenFamilyId](sql"""
            UPDATE refresh_tokens SET expires_at = $now
            WHERE user_id = $userId AND client_id = $clientId AND expires_at > $now AND rotated_at IS NULL
            RETURNING family_id
          """)
          Pipeline.run(toLock.map(lockFamilyByIdStep) :+ expired)(expired).toSet

        // Every family is locked before the update, in a fixed order so two of these cannot wait on each
        // other: a rotation in flight either commits first, and has its successor expired below, or waits and
        // finds its token dead. Without it the family could end up refused at `/userinfo` through `fam:` and
        // still refreshable, which is the state the lock exists to rule out (see `deleteByFamily`).
        //
        // A family whose first row landed between the lookup and the update is expired without having been
        // locked, and a rotation racing it could still leave a successor; so the update is read back, and a
        // round is run again for every family it ended that was not locked, which locks it and expires what
        // may have been added since. Each round can only find families newer than the last, so it ends; the
        // bound is for a grant storm that keeps creating them, after which the remainder is left to the
        // family-level `fam:` record alone.
        @tailrec
        def revokeLocked(
            live: Set[RefreshTokenFamilyId],
            locked: Set[RefreshTokenFamilyId],
            ended: Set[RefreshTokenFamilyId],
            roundsLeft: Int,
        ): Set[RefreshTokenFamilyId] =
          val toLock = (live -- locked).toList.sortBy(identity[String])
          val expired = expireLive(toLock)
          val unlocked = expired -- locked -- toLock
          if unlocked.isEmpty || roundsLeft == 0 then ended ++ expired
          else revokeLocked(live = liveFamilies, locked = locked ++ toLock, ended = ended ++ expired, roundsLeft = roundsLeft - 1)

        val families = revokeLocked(
          live = found(liveFirst).toSet,
          locked = Set.empty,
          ended = Set.empty,
          roundsLeft = PostgresSessionRepository.MaxRevokeRounds,
        ).toList.sortBy(identity[String])
        revokeFamiliesTokens(families, now, revocation)
        families

  /** What a user's own password change does when they ask to be signed out elsewhere: ends every session of
    * the user but `keep` and every refresh token not held under it, and records `sid:` for each session ended.
    * Runs in the caller's transaction, the password's, so a password is never changed without its sessions
    * ending or the reverse. The refresh tokens are reached by `user_id` rather than through the sessions, as
    * force-logout reaches them: one routinely outlives its session, and the one an intruder kept after their
    * session expired is the one that has to go.
    *
    * Returns the sessions ended, for the caller to tell their relying parties. */
  private[versola] def endOtherSessions(
      keep: PublicSessionId,
      now: Instant,
      revocation: RevocationTerms,
  )(using DbCon, FencedUser): List[SessionRecord] =
    val userId = UserWriteFence.fenced
    // The sessions ended and the families to lock are two reads of what the call is about, neither depending on the other: one message,
    // the update first as it was.
    val endedStep = Step.query[SessionRecord](sql"""
      UPDATE sso_sessions
      SET expires_at = $now
      WHERE user_id = $userId AND public_id <> $keep AND expires_at > $now
      RETURNING user_id, clients, user_agent_id, created_at, amr, public_id, expires_at
    """)
    // Locked first, as in `revokeRefreshTokensByUserAndClient`: this is the intruder's own refresh being
    // raced, and a rotation that commits after the update's snapshot would leave its successor live.
    val familiesStep = Step.query[RefreshTokenFamilyId](sql"""
      SELECT DISTINCT family_id FROM refresh_tokens
      WHERE user_id = $userId AND public_session_id <> $keep AND expires_at > $now
    """)
    val found = Pipeline.run(List(endedStep, familiesStep))
    val ended = found(endedStep).toList
    val families = found(familiesStep).toList.sortBy(identity[String])
    // The locks, the update behind them and the records of the sessions ended (known now) are one message ([[Pipeline]]).
    val records = ended.map: record =>
      PostgresAuthRevocationRepository.upsertStepForUser(
        revocation = sessionRevocation(record.publicId, record.clients, now, revocation),
        cause = revocation.cause,
        tenantId = revocation.tenantId,
        userId = userId,
      )
    Pipeline.run(
      families.map(lockFamilyByIdStep) ++ (Step.update(sql"""
        UPDATE refresh_tokens SET expires_at = $now
        WHERE user_id = $userId AND public_session_id <> $keep AND expires_at > $now
      """) :: records),
    )
    ended

  override def findRefreshTokensByUserId(userId: UserId): Task[List[RefreshTokenRecord]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-refresh-tokens-by-user"):
        sql"""
          SELECT family_id, session_id, public_session_id, user_id, client_id,
                 audience, authorization_details, scope, issued_at,
                 expires_at, requested_claims, ui_locales, nonce,
                 amr, auth_time, acr, cnf
          FROM refresh_tokens
          WHERE user_id = $userId AND expires_at > $now AND rotated_at IS NULL
          ORDER BY issued_at DESC
        """.query[RefreshTokenRecord].run().toList

  /** The `sid` claim of an access token is the session's public id, which is what the row names. */
  private def revokeSession(publicId: PublicSessionId, clients: List[ClientEntry], now: Instant, revocation: RevocationTerms)(using
      DbCon,
      FencedUser,
  ): Unit =
    PostgresAuthRevocationRepository.upsertForUser(
      sessionRevocation(publicId, clients, now, revocation),
      revocation.cause,
      revocation.tenantId,
    )
    ()

  /** [[revokeSession]] for every session ended at once, in one batch. */
  private def revokeSessions(ended: List[SessionRecord], now: Instant, revocation: RevocationTerms)(using DbCon, FencedUser): Unit =
    PostgresAuthRevocationRepository.upsertAll(
      ended.map(record => sessionRevocation(record.publicId, record.clients, now, revocation)),
      revocation.cause,
      revocation.tenantId,
    )

  private def sessionRevocation(publicId: PublicSessionId, clients: List[ClientEntry], now: Instant, revocation: RevocationTerms): Revocation =
    Revocation(
      key = RevocationKey.Sid(publicId),
      // The clients the session served bound its tokens, not the longest-lived client there is.
      expiresAt = now.plus(revocation.ttlOfSession(clients.map(_.clientId))),
      issuedBefore = None,
    )

  override def invalidate(id: MAC.Of[SessionId], revocation: RevocationTerms): IO[Throwable | DepartureRefusal, Option[SessionRecord]] =
    // The user is not known until the session is read: the owner is looked up first, by the session or, for one already swept, by a token
    // issued under it, and the write is made under the fence of that user. Nothing found is nothing to end.
    xa.connectMeasured("find-session-owner-by-id"):
      sql"""SELECT user_id FROM sso_sessions WHERE id = $id
            UNION ALL SELECT user_id FROM refresh_tokens WHERE session_id = $id LIMIT 1""".query[UserId].run().headOption
    .flatMap:
      case None => ZIO.none
      case Some(owner) => invalidateOwned(id, owner, revocation)

  override def invalidateOwned(
      id: MAC.Of[SessionId],
      owner: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[SessionRecord]] =
    Clock.instant.flatMap: now =>
      // Both writes are named by the user the fence is taken for, so that nothing of another user is written, whoever the caller took for the owner.
      val session = Step.query[SessionRecord](sql"""
        UPDATE sso_sessions
        SET expires_at = $now
        WHERE id = $id
          AND user_id = $owner
          AND expires_at > $now
          AND (idle_expires_at IS NULL OR idle_expires_at > $now)
        RETURNING user_id, clients, user_agent_id, created_at, amr, public_id, expires_at
      """)
      val tokens = Step.update(sql"UPDATE refresh_tokens SET expires_at = $now WHERE session_id = $id AND user_id = $owner")
      UserWriteFence.transactWith(xa, "invalidate-session")(owner)(session, tokens): results =>
        val ended = results(session).headOption
        ended.foreach(record => revokeSession(record.publicId, record.clients, now, revocation))
        ended

  override def invalidateByPublicId(
      publicId: PublicSessionId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[(MAC.Of[SessionId], SessionRecord)]] =
    // The user is not known until the session is read: looked up first, and the write is made under the fence of that user.
    xa.connectMeasured("find-session-owner-by-public-id"):
      sql"SELECT user_id FROM sso_sessions WHERE public_id = $publicId".query[UserId].run().headOption
    .flatMap:
      case None => ZIO.none
      case Some(owner) => invalidateByPublicIdOwned(publicId, owner, revocation)

  override def invalidateByPublicIdOwned(
      publicId: PublicSessionId,
      owner: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[(MAC.Of[SessionId], SessionRecord)]] =
    Clock.instant.flatMap: now =>
      // The tokens are those of the session the public id names, found in the statement itself, so that nothing has to be read between the two.
      val session = Step.query[(MAC, SessionRecord)](sql"""
        UPDATE sso_sessions
        SET expires_at = $now
        WHERE public_id = $publicId AND user_id = $owner
        RETURNING id, user_id, clients, user_agent_id, created_at, amr, public_id, expires_at
      """)
      val tokens = Step.update(sql"""
        UPDATE refresh_tokens SET expires_at = $now
        WHERE user_id = $owner AND session_id IN (SELECT id FROM sso_sessions WHERE public_id = $publicId AND user_id = $owner)
      """)
      UserWriteFence.transactWith(xa, "invalidate-session-by-public-id")(owner)(session, tokens): results =>
        val ended = results(session).headOption
        ended.foreach((_, record) => revokeSession(record.publicId, record.clients, now, revocation))
        ended

  override def invalidateByPublicIdForUser(
      publicId: PublicSessionId,
      userId: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Boolean] =
    Clock.instant.flatMap: now =>
      val session = Step.query[List[ClientEntry]](sql"""
        UPDATE sso_sessions
        SET expires_at = $now
        WHERE public_id = $publicId AND user_id = $userId
        RETURNING clients
      """)
      val tokens = Step.update(sql"""
        UPDATE refresh_tokens SET expires_at = $now
        WHERE user_id = $userId AND session_id IN (SELECT id FROM sso_sessions WHERE public_id = $publicId AND user_id = $userId)
      """)
      UserWriteFence.transactWith(xa, "invalidate-session-by-public-id-for-user")(userId)(session, tokens): results =>
        val ended = results(session).headOption
        ended.foreach(clients => revokeSession(publicId, clients, now, revocation))
        ended.isDefined

  // ── refresh token methods ─────────────────────────────────────────────────

  /** Serialises every rotation and revocation of the family `token` belongs to, for the rest of
    * the transaction.
    *
    * An advisory lock rather than a row lock on the family's live tip -- the one row both
    * operations have to go through -- because `WHERE rotated_at IS NULL FOR UPDATE` cannot lock
    * that row reliably. At READ COMMITTED a rotation committing while the lock is waited for
    * makes the row stop matching, and Postgres then skips it: the waiter proceeds having locked
    * nothing, and its family-wide update can run beside a later rotation whose successor its
    * snapshot never sees. A lock that names a key instead of a row has nothing to lose that way.
    *
    * Transaction-level, so it is released on commit or rollback and is safe behind a connection
    * pooler in transaction mode -- unlike session-level `pg_advisory_lock`, whose lifetime would
    * outlive the transaction and so leak across a pooler's server-connection reuse.
    *
    * An unknown token leaves the second key NULL, which takes no lock. Nothing is lost: the
    * caller's own statements find no row either way.
    */
  private def lockFamilyStep(token: MAC.Of[RefreshToken]): Step[Unit] =
    Step.run(sql"""
      SELECT 1 FROM pg_advisory_xact_lock(
        ${PostgresSessionRepository.RefreshTokenFamilyLockNamespace},
        (SELECT hashtext(family_id) FROM refresh_tokens WHERE id = $token)
      )
    """)

  /** As [[lockFamilyStep]], for a caller that already holds the family id and so needs no row to
    * resolve it. The same namespace and the same `hashtext(family_id)` key, so it contends
    * with the token-addressed form: a rotation locking through its predecessor and a
    * revocation locking by id exclude each other.
    *
    * Unlike [[lockFamilyStep]] the key is never NULL, so a family with no rows left still locks --
    * which is what a caller naming a family nothing has inserted into yet depends on.
    */
  private def lockFamilyByIdStep(familyId: RefreshTokenFamilyId): Step[Unit] =
    Step.run(sql"""
      SELECT 1 FROM pg_advisory_xact_lock(
        ${PostgresSessionRepository.RefreshTokenFamilyLockNamespace},
        hashtext($familyId)
      )
    """)

  override def createRefreshToken(
      refreshToken: MAC.Of[RefreshToken],
      previous: Option[MAC.Of[RefreshToken]],
      record: RefreshTokenRecord,
      idempotencyKey: Option[MAC],
  ): IO[Throwable | RefreshAlreadyExchanged | DepartureRefusal, Unit] =
    writeRefreshToken(refreshToken, previous, record, idempotencyKey, retiredByCarryOver = false)

  override def createRefreshTokenInPlaceOfCarried(
      refreshToken: MAC.Of[RefreshToken],
      previous: MAC.Of[RefreshToken],
      record: RefreshTokenRecord,
      idempotencyKey: Option[MAC],
  ): IO[Throwable | RefreshAlreadyExchanged | DepartureRefusal, Unit] =
    writeRefreshToken(refreshToken, Some(previous), record, idempotencyKey, retiredByCarryOver = true)

  private def writeRefreshToken(
      refreshToken: MAC.Of[RefreshToken],
      previous: Option[MAC.Of[RefreshToken]],
      record: RefreshTokenRecord,
      idempotencyKey: Option[MAC],
      retiredByCarryOver: Boolean,
  ): IO[Throwable | RefreshAlreadyExchanged | DepartureRefusal, Unit] =
    Clock.instant.flatMap: now =>
      // The lock of the family and the write are sent in the round trip of the fence (see [[UserWriteFence.transactWith]]): a rotation is
      // BEGIN + one message + COMMIT. A user who turns out to be leaving has the message rolled back with the transaction.
      val write: Step[Int] = previous match
        case None =>
          // A fresh chain: the family starts here, under the id the caller generated for it.
          Step.update(sql"""
            INSERT INTO refresh_tokens (
              id, family_id, session_id, public_session_id, user_id, client_id,
              audience, authorization_details, scope, issued_at, expires_at, requested_claims,
              ui_locales, nonce, amr, auth_time, acr, cnf
            )
            VALUES (
              $refreshToken,
              ${record.familyId},
              ${record.sessionId},
              ${record.publicSessionId},
              ${record.userId},
              ${record.clientId},
              ${record.audience},
              ${record.authorizationDetails},
              ${record.scope},
              ${record.issuedAt},
              ${record.expiresAt},
              ${record.requestedClaims},
              ${record.uiLocales}::text[],
              ${record.nonce},
              ${record.amr},
              ${record.authTime},
              ${record.acr},
              ${record.cnf}
            )
          """)

        case Some(previousToken) =>
          // Retire the predecessor, move the idempotency key onto it, and insert the
          // successor -- one statement.
          //
          // The successor's family comes off the row being retired, not off `record`: the
          // caller's copy was read before the lock was taken, this one is read under it.
          //
          // `retired`'s row lock is what orders two rotations of the same token against each
          // other: the second blocks there and then matches no row. Ordering a rotation
          // against a revocation is the family lock's job (see `lockFamilyStep`), not this row's.
          // Nothing here has to be kept alive to be lockable -- which is why the root needs
          // no expiry bump and is retained on the same terms as any other retired generation.
          // The successor's `expires_at` is whatever `record` carries: the caller passes the
          // predecessor's absolute expiry, so rotating never extends a family's lifetime.
          //
          // `expires_at` on the retired row is not "when this token stops working" --
          // rotated_at already means that -- it is how long the row survives the cleanup
          // sweep so a replay of this generation still resolves to its family.
          Step.update(sql"""
            WITH retired AS (
              UPDATE refresh_tokens
              SET rotated_at = $now,
                  expires_at = ${now.plus(PostgresSessionRepository.ReplayDetectionWindow)},
                  idempotency_key = $idempotencyKey,
                  retired_by_carry_over = $retiredByCarryOver
              WHERE id = $previousToken AND rotated_at IS NULL AND expires_at > $now
              RETURNING family_id
            ),
            cleared AS (
              -- A key names the family's latest exchange and no other, so recognising it is
              -- the same as asking whether the chain has moved on. Clearing it from wherever
              -- it sat before is what lets a client retry more than once: each retry carries
              -- the key forward, while any exchange under a different key -- the client
              -- finally getting through -- strands the old one and takes reuse detection
              -- back. Disjoint from `retired`'s target row by construction.
              UPDATE refresh_tokens
              SET idempotency_key = NULL
              WHERE family_id = (SELECT family_id FROM retired)
                AND id <> $previousToken
                AND idempotency_key IS NOT NULL
            )
            INSERT INTO refresh_tokens (
              id, family_id, session_id, public_session_id, user_id, client_id,
              audience, authorization_details, scope, issued_at, expires_at, requested_claims,
              ui_locales, nonce, amr, auth_time, acr, cnf
            )
            SELECT
              $refreshToken,
              retired.family_id,
              ${record.sessionId},
              ${record.publicSessionId},
              ${record.userId},
              ${record.clientId},
              ${record.audience},
              ${record.authorizationDetails},
              ${record.scope},
              ${record.issuedAt},
              ${record.expiresAt},
              ${record.requestedClaims},
              ${record.uiLocales}::text[],
              ${record.nonce},
              ${record.amr},
              ${record.authTime},
              ${record.acr},
              ${record.cnf}
            FROM retired
          """)
      // The lock comes first and serialises this rotation with every revocation of the family (see `lockFamilyStep`), so it is sent before the write.
      val steps: List[Step[?]] = previous.toList.map(lockFamilyStep) :+ write
      UserWriteFence.transactWith(xa, "create-refresh-token")(record.userId)(steps*): results =>
        // Nothing retired means nothing inserted: the token was already exchanged, either
        // earlier or by a concurrent request that just released the row lock.
        if previous.isDefined && results(write) == 0 then throw PostgresSessionRepository.RotationLost
        ()
      .catchSome {
        case PostgresSessionRepository.RotationLost =>
          ZIO.fail(RefreshAlreadyExchanged())
        case e: Throwable if PostgresSessionRepository.isSerializationOrUniqueViolationFailure(e) =>
          ZIO.fail(RefreshAlreadyExchanged())
      }

  override def findSessionOwner(publicId: PublicSessionId): Task[Option[UserId]] =
    xa.connectMeasured("find-session-owner"):
      sql"SELECT user_id FROM sso_sessions WHERE public_id = $publicId".query[UserId].run().headOption

  override def findRetiredTokenOwner(token: MAC.Of[RefreshToken], clientId: ClientId): Task[Option[UserId]] =
    xa.connectMeasured("find-retired-refresh-token-owner"):
      sql"SELECT user_id FROM refresh_tokens WHERE id = $token AND client_id = $clientId AND rotated_at IS NOT NULL"
        .query[UserId].run().headOption

  override def findToken(token: MAC.Of[RefreshToken]): Task[Option[RefreshTokenRecord]] =
    for
      now <- Clock.instant
      result <- xa.connectMeasured("find-refresh-token"):
        sql"""
          SELECT family_id, session_id, public_session_id, user_id, client_id,
                 audience, authorization_details, scope, issued_at,
                 expires_at, requested_claims, ui_locales, nonce,
                 amr, auth_time, acr, cnf
          FROM refresh_tokens
          WHERE id = $token AND expires_at > $now AND rotated_at IS NULL"""
          .query[RefreshTokenRecord]
          .run()
          .headOption
    yield result

  override def findIdempotentRetry(
      token: MAC.Of[RefreshToken],
      clientId: ClientId,
      idempotencyKey: MAC,
  ): Task[Option[(MAC.Of[RefreshToken], RefreshTokenRecord)]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-idempotent-refresh-retry"):
        // `exchanged` is the row the key names: the family's latest exchange, since a key is
        // only ever on one. Requiring the presented token to share its family stops a leaked
        // key from being usable on its own, and scoping to the client stops one client from
        // reaching into another's chain.
        //
        // `presented` and `exchanged` are both gated on `expires_at > now`, unlike the family
        // lookup in `revokeFamily`: this query *grants* the caller the live tip, so how long
        // that grant remains available has to be the recorded `ReplayDetectionWindow`, not
        // whatever the cleanup sweep's cadence happens to be. A row past its `expires_at` is
        // physically present until swept, but must stop being honoured now.
        sql"""
          SELECT tip.id, tip.family_id, tip.session_id, tip.public_session_id, tip.user_id,
                 tip.client_id, tip.audience, tip.authorization_details, tip.scope,
                 tip.issued_at, tip.expires_at, tip.requested_claims, tip.ui_locales,
                 tip.nonce, tip.amr, tip.auth_time, tip.acr, tip.cnf
          FROM refresh_tokens presented
          JOIN refresh_tokens exchanged
            ON exchanged.family_id = presented.family_id
           AND exchanged.idempotency_key = $idempotencyKey
           AND exchanged.rotated_at IS NOT NULL
           AND exchanged.expires_at > $now
          JOIN refresh_tokens tip
            ON tip.family_id = presented.family_id
           AND tip.rotated_at IS NULL
           AND tip.expires_at > $now
          WHERE presented.id = $token AND presented.client_id = $clientId
            AND presented.expires_at > $now
        """
          .query[(MAC.Of[RefreshToken], RefreshTokenRecord)]
          .run()
          .headOption

  override def findCarriedRetirementTip(
      token: MAC.Of[RefreshToken],
      clientId: ClientId,
  ): Task[Option[(MAC.Of[RefreshToken], RefreshTokenRecord)]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-carried-refresh-token-tip"):
        // The presented row has to be a bound one (`cnf`) that carry-over retired, and still inside the window a retired row is kept for
        // (the same gate as `findIdempotentRetry`: this grants the caller the live tip). A row an ordinary rotation or a revocation
        // ended, and every bearer row, matches nothing here and is a replay as before.
        sql"""
          SELECT tip.id, tip.family_id, tip.session_id, tip.public_session_id, tip.user_id,
                 tip.client_id, tip.audience, tip.authorization_details, tip.scope,
                 tip.issued_at, tip.expires_at, tip.requested_claims, tip.ui_locales,
                 tip.nonce, tip.amr, tip.auth_time, tip.acr, tip.cnf
          FROM refresh_tokens presented
          JOIN refresh_tokens tip
            ON tip.family_id = presented.family_id
           AND tip.rotated_at IS NULL
           AND tip.expires_at > $now
          WHERE presented.id = $token AND presented.client_id = $clientId
            AND presented.rotated_at IS NOT NULL
            AND presented.retired_by_carry_over IS TRUE
            AND presented.cnf IS NOT NULL
            AND presented.expires_at > $now
        """
          .query[(MAC.Of[RefreshToken], RefreshTokenRecord)]
          .run()
          .headOption

  /** `fam:<family>` is written under the same lock and in the same transaction as the expiry, so a
    * family cannot end without the record that its access tokens must stop being accepted too. */
  private def revokeFamilyTokens(family: RefreshTokenFamilyId, now: Instant, revocation: RevocationTerms)(using
      DbCon,
      FencedUser,
  ): Unit =
    PostgresAuthRevocationRepository.upsertForUser(familyRevocation(family, now, revocation), revocation.cause, revocation.tenantId)
    ()

  /** [[revokeFamilyTokens]] for every family ended at once, in one batch. */
  private def revokeFamiliesTokens(families: List[RefreshTokenFamilyId], now: Instant, revocation: RevocationTerms)(using
      DbCon,
      FencedUser,
  ): Unit =
    PostgresAuthRevocationRepository.upsertAll(
      families.map(familyRevocation(_, now, revocation)),
      revocation.cause,
      revocation.tenantId,
    )

  private def familyRevocation(family: RefreshTokenFamilyId, now: Instant, revocation: RevocationTerms): Revocation =
    Revocation(
      key = RevocationKey.Fam(family),
      expiresAt = now.plus(revocation.ttl),
      issuedBefore = None,
    )

  // `owner` is the user of the retired token, which never changes, as the caller read it: the fence of the user is taken before the family's
  // lock (see [[UserWriteFence]]), and a token that is not a retired one of that user and client finds nothing to revoke.
  override def revokeFamily(
      owner: UserId,
      token: MAC.Of[RefreshToken],
      clientId: ClientId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[RevokedFamily]] =
    Clock.instant.flatMap: now =>
      // The lock is taken before the family is even read (the first two statements are one message with the fence), so everything below runs
      // on a snapshot no rotation of this family can still be about to change: one in flight either commits first -- and has its freshly
      // inserted successor expired by the update below -- or waits, and then finds the token it meant to rotate already dead.
      val lock = lockFamilyStep(token)
      val family = Step.query[(RefreshTokenFamilyId, UserId)](sql"""
        SELECT family_id, user_id
        FROM refresh_tokens
        WHERE id = $token AND client_id = $clientId AND user_id = $owner AND rotated_at IS NOT NULL
      """)
      UserWriteFence.transactWith(xa, "revoke-refresh-token-family")(owner)(lock, family): found =>
        found(family).headOption.map: (family, userId) =>
          // The update and the record of the family are one message: two statements, one round trip.
          Pipeline.run(
            List(
              Step.update(sql"""
                UPDATE refresh_tokens
                SET expires_at = $now
                WHERE family_id = $family AND expires_at > $now
              """),
              PostgresAuthRevocationRepository.upsertStepForUser(
                familyRevocation(family, now, revocation),
                revocation.cause,
                revocation.tenantId,
                userId,
              ),
            ),
          )

          // The access tokens the family issued are not enumerated, because they cannot be:
          // the rows name no token, and a generation that has rotated away or been swept
          // would be missing from any list built here. The caller pushes the family instead,
          // which every one of them carries as its `fam` claim.
          RevokedFamily(userId = userId, familyId = family)

  override def renewBoundToken(
      token: MAC.Of[RefreshToken],
      userId: UserId,
      scope: Option[Set[ScopeToken]],
      cnf: Option[Cnf],
  ): IO[Throwable | DepartureRefusal, Boolean] =
    Clock.instant.flatMap: now =>
      // Only a refresh that writes is behind the fence of the user; the one that changes no row is a read, as before.
      if scope.isEmpty && cnf.isEmpty then
        xa.connectMeasured("renew-bound-refresh-token"):
          sql"""
            SELECT 1 FROM refresh_tokens
            WHERE id = $token AND rotated_at IS NULL AND expires_at > $now
          """.query[Int].run().nonEmpty
      else
        // What the refresh writes is one update; it is sent in the message of the fence ([[UserWriteFence.transactWith]]).
        val assignment: Option[Frag] = (scope, cnf) match
          case (Some(narrowed), Some(rebound)) => Some(sql"scope = $narrowed, cnf = $rebound")
          case (Some(narrowed), None) => Some(sql"scope = $narrowed")
          case (None, Some(rebound)) => Some(sql"cnf = $rebound")
          case (None, None) => None // unreachable: a refresh that changes nothing is the read above
        assignment match
          case None => ZIO.succeed(false)
          case Some(set) =>
            // A sender-constrained token is not rotated: a copy of it is inert without the private
            // key, so there is no chain to advance and no predecessor to retire. Its expiry is
            // fixed at issuance and is not written here -- extending it on every use was the
            // single largest source of WAL for a bound grant, and never HOT.
            //
            // `scope` is carried only when this refresh narrowed the grant: this row is the
            // grant's only record, so a narrowing that is not persisted here is one the next
            // refresh silently undoes. A refresh that named no scope leaves the stored value
            // already correct, so nothing is written at all.
            //
            // Both branches still test `rotated_at IS NULL AND expires_at > now`: revocation works
            // by setting `expires_at` to now, so the row the caller read a moment ago may have been
            // revoked since. The writing branch gets that from its WHERE clause (a concurrent
            // revocation holds the row lock, and the UPDATE re-evaluates the predicate after it).
            // The read-only branch repeats the check as a plain SELECT, deliberately not
            // FOR SHARE/FOR UPDATE, which would dirty the page and WAL-log a lock. What remains is
            // the instant between this read and the response, which no check can close and which
            // only affects an access token that is short-lived and denied by family on revocation.
            //
            // `cnf` is carried only when this refresh re-bound the grant to another certificate (a
            // client registered by an edge-group name, RFC 8705 §7.1). It is written by the same
            // statement, under the same predicate, so a grant revoked since the read is not re-bound.
            // Not compared with the thumbprint the caller read: two edges of a group refreshing at once
            // both authenticate the client, the later write stands, and failing the earlier one would
            // end a session for a race neither edge can avoid.
            val renew = Step.update(sql"""
              UPDATE refresh_tokens
              SET $set
              WHERE id = $token AND rotated_at IS NULL AND expires_at > $now
            """)
            UserWriteFence.transactWith(xa, "renew-bound-refresh-token")(userId)(renew)(_(renew) > 0)

  override def deleteByFamily(
      familyId: RefreshTokenFamilyId,
      userId: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Unit] =
    Clock.instant.flatMap: now =>
      // The same lock rotation takes, for the same reason `revokeFamily` takes it: without
      // it this update only expires the rows its snapshot can see, and an exchange or
      // rotation committing afterward leaves the family a live member. That member outlives
      // the `fam` deny-list entry, so the grant this call is meant to end stays refreshable.
      // All of it, the fence included, is one message.
      val lock = lockFamilyByIdStep(familyId)
      val expire = Step.update(sql"""
        UPDATE refresh_tokens SET expires_at = $now
        WHERE family_id = $familyId AND expires_at > $now
      """)
      val record =
        PostgresAuthRevocationRepository.upsertStepForUser(familyRevocation(familyId, now, revocation), revocation.cause, revocation.tenantId, userId)
      UserWriteFence.transactWith(xa, "delete-refresh-token-family")(userId)(lock, expire, record)(_ => ()).unit

object PostgresSessionRepository:
  def live: ZLayer[TransactorZIO, Throwable, SessionRepository] =
    ZLayer.fromFunction(PostgresSessionRepository(_))

  /** Namespace (first key) for the transaction-level advisory lock that serialises rotation
    * against revocation within one refresh token family. Advisory-lock keys are global to the
    * entire database, so this must be unique DB-wide: the only other one is
    * `PostgresPasswordRepository.PasswordHistoryLockNamespace` (92). It is `237` (the issue
    * number) by the same convention.
    *
    * The second key is derived from `family_id` via `hashtext`, which is 32-bit, so two families
    * can collide and briefly serialize each other. Like the password-history lock, that costs a
    * short wait and never correctness. Cross-version instability of `hashtext` does not matter
    * here either: the lock never outlives a transaction, and every contending transaction asks
    * the same server for the same value at the same time.
    */
  private val RefreshTokenFamilyLockNamespace: Int = 237

  /** How many times `revokeRefreshTokensByUserAndClient` locks and expires again after finding a family it had not
    * locked. One round is the normal case; a second one happens only when a grant for the same user and client
    * was being created at that very moment. */
  private val MaxRevokeRounds: Int = 3

  /** Signals a rotation that lost its race, from inside the transaction body. */
  private case object RotationLost extends RuntimeException("refresh token already exchanged")

  /** Signals, from inside the transaction of `create`, that the prior session belongs to a user whose fence it does not hold. */
  private final case class OtherOwner(owner: UserId) extends RuntimeException("the prior session of another user", null, false, false)

  /** The guaranteed *minimum* time a retired token's row survives rotation so a replay of that
    * generation still resolves to its family -- not a cutoff, because the two callers that read
    * a retired row treat expiry past this point differently:
    *
    *   - `findIdempotentRetry` *grants* the caller the family's live tip, so it is strict:
    *     `presented`/`exchanged` are gated on `expires_at > now`, and a row past that instant is
    *     refused even if the cleanup sweep hasn't reclaimed it yet.
    *   - `revokeFamily`'s own family lookup *takes access away*, so it is best-effort: it carries
    *     no expiry check at all and keeps working for as long as the row physically exists.
    *     Detecting a replay late and revoking anyway is strictly safer than not revoking, so
    *     there is nothing to gain from cutting it off at exactly this window -- how far past it
    *     detection still works is however long the cleanup sweep takes to physically delete the
    *     row, not a value this code promises.
    *
    * Independent of refresh_token_ttl on purpose: that value fixes how long a token chain can
    * live in total, not how far back a replay has to be detectable. Once the row is gone, both
    * callers fall back to a plain invalid_grant with no revocation -- the pre-fix behavior --
    * which is an accepted trade-off for keeping the table's steady-state size bounded by
    * rotation frequency times this window rather than times the (typically much longer)
    * refresh-token TTL.
    *
    * The case this exists for is an attacker rotating a stolen token before the legitimate
    * client wakes up and presents the one it still holds -- that presentation is the only
    * signal the chain leaked. 24h covers the common absence pattern (overnight, a closed
    * laptop) at a bounded cost: retained rows per family are window / refresh interval, so
    * this is ~1 row/family/day at an hourly refresh cadence rather than ~90 at the full
    * refresh-token TTL. A client that goes quiet for longer than this loses guaranteed
    * detection for that gap; if that matters, retaining a narrow tombstone (id, family_id,
    * user_id, client_id, issued_at) instead of the full row would make a much longer window
    * cheap.
    */
  private val ReplayDetectionWindow: Duration = Duration.fromSeconds(24 * 3600)

  private val SerializationFailureSqlState = "40001"
  private val UniqueViolationSqlState = "23505"
  private val MaxCauseDepth = 10

  private[session] def isSerializationOrUniqueViolationFailure(t: Throwable, depth: Int = 0): Boolean =
    depth < MaxCauseDepth && (t match
      case sql: SQLException =>
        sql.getSQLState == SerializationFailureSqlState || sql.getSQLState == UniqueViolationSqlState
      case _ => Option(t.getCause).exists(isSerializationOrUniqueViolationFailure(_, depth + 1)))
