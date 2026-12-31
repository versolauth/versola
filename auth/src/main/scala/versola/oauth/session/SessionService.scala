package versola.oauth.session

import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.model.SessionCookie
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.model.{
  PublicSessionId,
  RefreshTokenFamilyId,
  RefreshTokenRecord,
  SessionId,
  SessionInfo,
  SessionRecord,
  SessionUnderUserAgent,
  UserAgentDetails,
  UserAgentId,
  UserAgentRecord,
  UserDevice,
}
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, UserDepartures}
import versola.util.{CoreConfig, MAC, Secret, SecurityService}
import zio.http.Cookie
import zio.{Clock, Duration, IO, Task, UIO, ZIO, ZLayer}

/** What ends a session or a refresh token fails with [[DepartureRefusal]] when the user is leaving this cell or has left it
  * ([[SessionRepository]] checks inside its transaction); the caller answers it as its endpoint answers a user that is not served here. */
trait SessionService:
  def find(rawId: SessionId): Task[Option[SessionInfo]]

  /** The user of a session named by its public id; none when this cell has no such session. */
  def findOwner(publicId: PublicSessionId): Task[Option[UserId]]

  /** What a silent authorization writes on a session it answers from: the idle expiry slid by `idleTtl` when given, and `clientId` registered
    * (see [[SessionRepository.touch]]). Nothing is written, and no transaction opened, when there is nothing to write: no idle window to
    * slide and the client already on the session. Fails with [[DepartureRefusal]] when the user is leaving this cell or has left it: a
    * touch that writes is checked by the fence inside its transaction, and one that has nothing to write by a read of the user's departure
    * (one query by the key of the table, no transaction), so that a user who is leaving is not answered a silent authorization from
    * the session that is still stored. */
  def touch(session: SessionInfo, clientId: ClientId, idleTtl: Option[Duration]): IO[Throwable | DepartureRefusal, Unit]

  /** The cookie a browser is given the first time it presents the cookie of a session that moved here with its user: the same session
    * under the routing key of this cell, so that its next request is routed straight here and the cell it came from is not asked again. The
    * attributes are the session cookie's (`__Host-`, `Secure`, `HttpOnly`, `Path=/`, `SameSite`), and its life the session's remaining one.
    *
    * Only for a cookie that verifies, names another cell than this one, and names a session this cell holds and has not ended: anything else
    * is none, and no cookie is made for a session this cell does not know. `presented` is the content of the cookie as the request carried it. */
  def homeCookie(presented: String): Task[Option[Cookie.Response]]

  /** The stored id of the session a cookie presented to this cell names, and the user's cell when that session moved away with its user, for a
    * cookie that names no live session here: `Moved` only when this cell holds a tombstone of that very session (see
    * [[versola.user.move.UserDepartures.refuseSession]]). Unknown and expired cookies fail with nothing, as they always have. */
  def refuseMoved(rawId: SessionId): IO[Throwable | DepartureRefusal, Unit]

  /** The same by the public id (`sid`) of a session, for an RP-initiated logout that carries only an `id_token_hint` and no session cookie:
    * `Moved` only when this cell holds no live session with that `sid` and holds a tombstone of one that moved. The caller asks only with the
    * `sid` of an ID token it has verified (signature and issuer), which is the secret the answer is given for; anything else is none. */
  def refuseMovedSid(publicId: PublicSessionId): IO[Throwable | DepartureRefusal, Unit]

  /** Atomically invalidates the session resolved by either its public id or raw id,
   *  returning the session that was invalidated so callers (e.g. logout) can use its
   *  data without a separate lookup.
   *
   *  The three ways of ending sessions below also record the revocation of the access tokens
   *  issued under them, in the same transaction, with `cause` as the reason (see
   *  [[versola.util.revocation.Revocation]]): ending a session is what makes the tokens issued
   *  under it unacceptable, and the two must not come apart. */
  def invalidate(id: Either[PublicSessionId, SessionId], cause: RevocationCause): IO[Throwable | DepartureRefusal, Option[SessionInfo]]

  /** [[invalidate]] for a caller that has just read the session's user (`owner`) from the same identifier: the repository does not read it again.
   *  An `owner` that is not the session's ends nothing. */
  def invalidateOwned(
      id: Either[PublicSessionId, SessionId],
      owner: UserId,
      cause: RevocationCause,
  ): IO[Throwable | DepartureRefusal, Option[SessionInfo]]

  /** Invalidates a public session id only when it belongs to the supplied user. */
  def invalidateForUser(publicId: PublicSessionId, userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, Boolean]

  /** Lists all active sessions of a user, one per user agent (device/browser) that
   *  created them, enriched with its details, so callers (e.g. controllers) never
   *  need to query [[UserAgentRepository]] themselves. */
  def listByUser(userId: UserId): Task[List[SessionUnderUserAgent]]

  /** Every remembered user agent of a user with the live session under it, if any -- the
   *  signed-out ones carry the ids of their ended sessions instead. A live session whose
   *  user agent row is gone is listed with `userAgent = None`. */
  def listDevicesByUser(userId: UserId): Task[List[UserDevice]]

  /** Forgets one of the user's user agents together with its sessions and their refresh tokens
   *  (see [[UserAgentRepository.forget]]). `false` when it is not this user's. */
  def forgetUserAgent(userId: UserId, userAgentId: UserAgentId): IO[Throwable | DepartureRefusal, Boolean]

  /** Invalidates every active session of a user (admin-panel force-logout), returning
   *  each session's record so callers (e.g. [[versola.oauth.logout.LogoutService]]) can
   *  fan out back-channel logout to its participating clients without a separate lookup. */
  def invalidateAllByUser(userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, List[SessionRecord]]

  /** Every currently-live refresh token issued to a user, for admin-panel display. Not
   *  derived from [[listByUser]]'s sessions: a refresh token's expiry is fixed at issuance
   *  and independent of a session's, so a token routinely outlives the session it
   *  was issued under and must still be listed once that session is gone. */
  def listRefreshTokensByUser(userId: UserId): Task[List[RefreshTokenRecord]]

  /** Revokes the offline access one client holds for a user (admin-panel action): every live
   *  refresh token the client was issued for them expires now, and so do the access tokens those
   *  grants issued (`fam:` is recorded with them). The user's sessions stay. Returns the families
   *  ended. */
  def revokeRefreshTokensByUserAndClient(userId: UserId, clientId: ClientId): IO[Throwable | DepartureRefusal, List[RefreshTokenFamilyId]]

object SessionService:
  def live = ZLayer.fromFunction(Impl(_, _, _, _, _, _))

  class Impl(
      repository: SessionRepository,
      securityService: SecurityService,
      config: CoreConfig,
      userAgentRepository: UserAgentRepository,
      configuration: OAuthConfigurationService,
      departures: UserDepartures,
  ) extends SessionService:

    /** A session entry is bounded by the longest TTL of the clients the session served, which the
      * repository reads off the session it ends; a user entry, whose clients are not known, by the
      * widest of every client (see [[RevocationTerms.ttlOfSession]]). */
    private def sessionTerms(cause: RevocationCause): UIO[RevocationTerms] =
      configuration.accessTokenTtls.map(RevocationTerms.widest(cause, _))

    override def findOwner(publicId: PublicSessionId): Task[Option[UserId]] =
      repository.findSessionOwner(publicId)

    override def find(rawId: SessionId): Task[Option[SessionInfo]] =
      for
        mac <- macOf(rawId)
        opt <- repository.findSession(mac)
      yield opt.map(SessionInfo(mac, _))

    private def macOf(rawId: SessionId): Task[MAC.Of[SessionId]] =
      securityService.mac(Secret(rawId), config.security.sessionsSecret)

    override def touch(session: SessionInfo, clientId: ClientId, idleTtl: Option[Duration]): IO[Throwable | DepartureRefusal, Unit] =
      if idleTtl.isEmpty && session.record.clients.exists(_.clientId == clientId) then departures.refuse(session.record.userId)
      else repository.touch(session.id, session.record.userId, clientId, idleTtl)

    override def homeCookie(presented: String): Task[Option[Cookie.Response]] =
      (config.cellId, SessionCookie.cellOf(presented)) match
        case (Some(own), Some(named)) if named != own =>
          SessionCookie.parse(presented, config.security.sessionCookieSecret) match
            case Left(_) => ZIO.none
            case Right(rawId) =>
              find(rawId).zipWith(Clock.instant):
                case (Some(info), now) =>
                  Some(
                    SessionCookie(
                      value = rawId,
                      ttl = Duration.fromInterval(now, info.record.expiresAt),
                      secret = config.security.sessionCookieSecret,
                      cell = Some(own),
                    ),
                  )
                case (None, _) => None
        case _ => ZIO.none

    override def refuseMoved(rawId: SessionId): IO[Throwable | DepartureRefusal, Unit] =
      macOf(rawId).flatMap(departures.refuseSession)

    override def refuseMovedSid(publicId: PublicSessionId): IO[Throwable | DepartureRefusal, Unit] =
      repository.findSessionOwner(publicId).flatMap:
        case Some(_) => ZIO.unit
        case None => departures.refuseSessionOf(publicId)

    override def listByUser(userId: UserId): Task[List[SessionUnderUserAgent]] =
      liveSessions(userId).map(_._1)

    /** The live sessions with their user agents, and every remembered user agent of the user. */
    private def liveSessions(userId: UserId): Task[(List[SessionUnderUserAgent], List[UserAgentRecord])] =
      for
        stored <- repository.findByUserId(userId)
        agents <- userAgentRepository.findByUserId(userId)
        agentById = agents.map(agent => agent.id -> agent).toMap
      yield
        val sessions = stored.map: stored =>
          val session = stored.record
          val agent = agentById.get(session.userAgentId)
          val details = agent.fold(UserAgentDetails.parse(None))(a => UserAgentDetails(a.platform, a.os, a.browser, a.version))
          SessionUnderUserAgent(
            publicId = session.publicId,
            clients = session.clients,
            createdAt = session.createdAt,
            platform = details.platform,
            os = details.os,
            browser = details.browser,
            version = details.version,
            expiresAt = session.expiresAt,
            idleExpiresAt = stored.idleExpiresAt,
            userAgent = agent,
          )
        (sessions, agents)

    override def listDevicesByUser(userId: UserId): Task[List[UserDevice]] =
      for
        (sessions, agents) <- liveSessions(userId)
        ended <- repository.findEndedByUserId(userId)
      yield
        val signedIn = sessions.map: session =>
          UserDevice(userAgent = session.userAgent, session = Some(session), endedSessionIds = Nil)
        val signedOut = agents.filterNot(agent => sessions.exists(_.userAgent.exists(_.id == agent.id))).map: agent =>
          UserDevice(
            userAgent = Some(agent),
            session = None,
            endedSessionIds = ended.filter(_.userAgentId == agent.id).map(_.publicId),
          )
        // Signed-in devices lead, newest session first; the signed-out ones follow, most recently remembered first.
        signedIn ++ signedOut

    override def forgetUserAgent(userId: UserId, userAgentId: UserAgentId): IO[Throwable | DepartureRefusal, Boolean] =
      userAgentRepository.forget(userAgentId, userId)

    override def invalidate(id: Either[PublicSessionId, SessionId], cause: RevocationCause): IO[Throwable | DepartureRefusal, Option[SessionInfo]] =
      sessionTerms(cause).flatMap: terms =>
        id match
          case Left(publicId) =>
            repository.invalidateByPublicId(publicId, terms).map(_.map(SessionInfo(_, _)))
          case Right(rawId) =>
            for
              mac <- macOf(rawId)
              record <- repository.invalidate(mac, terms)
            yield record.map(SessionInfo(mac, _))

    override def invalidateOwned(
        id: Either[PublicSessionId, SessionId],
        owner: UserId,
        cause: RevocationCause,
    ): IO[Throwable | DepartureRefusal, Option[SessionInfo]] =
      sessionTerms(cause).flatMap: terms =>
        id match
          case Left(publicId) =>
            repository.invalidateByPublicIdOwned(publicId, owner, terms).map(_.map(SessionInfo(_, _)))
          case Right(rawId) =>
            for
              mac <- macOf(rawId)
              record <- repository.invalidateOwned(mac, owner, terms)
            yield record.map(SessionInfo(mac, _))

    override def invalidateForUser(publicId: PublicSessionId, userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, Boolean] =
      sessionTerms(cause).flatMap(repository.invalidateByPublicIdForUser(publicId, userId, _))

    override def invalidateAllByUser(userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, List[SessionRecord]] =
      sessionTerms(cause).flatMap(repository.invalidateByUserId(userId, _))

    override def listRefreshTokensByUser(userId: UserId): Task[List[RefreshTokenRecord]] =
      repository.findRefreshTokensByUserId(userId)

    override def revokeRefreshTokensByUserAndClient(
        userId: UserId,
        clientId: ClientId,
    ): IO[Throwable | DepartureRefusal, List[RefreshTokenFamilyId]] =
      for
        client <- configuration.find(clientId)
        ttls <- configuration.accessTokenTtls
        // The client's own TTL bounds what its grants issued; a client this deployment no longer knows could
        // have had any, so the widest stands in for it.
        terms = client match
          case Some(client) => RevocationTerms.forFamily(client, RevocationCause.OfflineAccessRevoked)
          case None => RevocationTerms.widest(RevocationCause.OfflineAccessRevoked, ttls)
        families <- repository.revokeRefreshTokensByUserAndClient(userId, clientId, terms)
      yield families
