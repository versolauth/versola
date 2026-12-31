package versola.oauth.logout

import versola.audit.AuditSupport.*
import versola.audit.AuthAuditDetails
import versola.audit.AuthAuditKinds
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, OAuthClientRecord, TenantId}
import versola.oauth.revocation.RevocationCause
import versola.oauth.session.SessionService
import versola.oauth.session.model.{PublicSessionId, SessionId, SessionInfo, SessionRecord, UserAgentId}
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, UserDepartures}
import versola.util.CoreConfig
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import zio.*
import zio.http.URL
import zio.json.ast.Json

import java.time.Instant

trait LogoutService:
  /** Fails with a [[DepartureRefusal]] when the session is the one of a user who is leaving this cell: nothing is ended then, as
    * a session ended after the user's rows were exported would leave the copy the other cell holds live (versolauth/versola#1051). */
  def logout(
      identifier: Either[PublicSessionId, SessionId],
      postLogoutRedirectUri: Option[URL],
      state: Option[String],
  ): IO[Throwable | DepartureRefusal, LogoutService.LogoutResult]

  /** Admin-panel force-logout: invalidates every active session of a user and notifies,
    * via back-channel logout, every client that participated in each one. There is no
    * browser to redirect here, so unlike [[logout]] this produces no front-channel URIs.
    *
    * This and the two below fail with a [[DepartureRefusal]] when the user is leaving this cell or has left it: [[SessionService]]
    * refuses inside the transaction that ends the sessions, whether or not the caller asked before. */
  def invalidateAllSessions(userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, Unit]

  /** Ends one of the user's sessions (admin-panel action) the way [[logout]] would, relying
    * parties included. `false` when the session is not the user's or no longer live: knowing
    * a session id is not enough to end it, since ids travel in front-channel logout URLs. */
  def invalidateSession(publicId: PublicSessionId, userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, Boolean]

  /** Tells the relying parties of sessions that another change ended in its own transaction (the user's
    * password change, which ends their other sessions and records the revocations with it) and records
    * `session.ended` for each, as [[logout]] does for the one it ends. Nothing is ended here. */
  def announceEnded(sessions: List[SessionRecord], cause: RevocationCause): Task[Unit]

  /** Forgets one of the user's user agents (admin-panel "Forget device"): its live session ends the
    * way [[invalidateSession]] ends it, relying parties included, then the user agent, any earlier
    * session of it and their refresh tokens go. `false` when the user agent is not the user's. */
  def forgetUserAgent(userId: UserId, userAgentId: UserAgentId): IO[Throwable | DepartureRefusal, Boolean]

object LogoutService:
  case class LogoutResult(
      logoutUris: List[URL],
      postLogoutRedirectUri: Option[URL],
      state: Option[String],
      /** The first client of the session, as the confirmation page takes it: the one whose theme dresses the page. */
      clientId: Option[ClientId],
  )

  private val BackChannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

  val live = ZLayer.fromFunction(Impl(_, _, _, _, _, _))

  class Impl(
      sessionService: SessionService,
      configuration: OAuthConfigurationService,
      config: CoreConfig,
      outbox: BackChannelOutbox,
      audit: AuditEvents,
      departures: UserDepartures,
  ) extends LogoutService:

    /** `session.ended`: who ended it is the request's context (the user of an RP's logout, the administrator behind a call from
      * central), `cause` which of the ways it was. */
    private def auditEnded(cause: String, session: SessionRecord): Task[Unit] =
      audit.log(
        AuditDraft(
          kind = AuthAuditKinds.SessionEnded,
          outcome = AuditOutcome.success,
          reason = None,
          actor = None,
          userId = Some(session.userId),
          target = None,
          details = AuthAuditDetails.SessionEnded(cause = cause, clients = session.clients.size),
        ),
      )

    override def logout(
        identifier: Either[PublicSessionId, SessionId],
        postLogoutRedirectUri: Option[URL],
        state: Option[String],
    ): IO[Throwable | DepartureRefusal, LogoutResult] =
      for
        owner <- identifier match
          case Left(publicId) => sessionService.findOwner(publicId)
          case Right(rawId) => sessionService.find(rawId).map(_.map(_.record.userId))
        _ <- ZIO.foreachDiscard(owner)(departures.refuse)
        result <- end("rp_logout", RevocationCause.Logout, identifier, postLogoutRedirectUri, state, owner)
      yield result

    /** `auditCause` is what the audit log says ended the session; `revocation` is why the access
      * tokens issued under it stop being accepted, recorded with the session ending. */
    private def end(
        auditCause: String,
        revocation: RevocationCause,
        identifier: Either[PublicSessionId, SessionId],
        postLogoutRedirectUri: Option[URL],
        state: Option[String],
        knownOwner: Option[UserId],
    ): IO[Throwable | DepartureRefusal, LogoutResult] =
      for
        // The user read to ask whether they are leaving is not read again; a session already swept has none, and is found by its tokens.
        session <- knownOwner match
          case Some(owner) => sessionService.invalidateOwned(identifier, owner, revocation)
          case None => sessionService.invalidate(identifier, revocation)

        result <- session match
          // No session means there is no client to validate the redirect against; drop it
          // rather than passing it through unvalidated, which would be an open redirect.
          case None =>
            ZIO.succeed(LogoutResult(Nil, None, state, clientId = None))
          case Some(session) =>
            for
              sessionParticipants <- sessionClients(session.record.clients.map(_.clientId))
              logoutUris = sessionParticipants.flatMap(frontChannelLogoutUri(_, session.record.publicId)).distinct
              redirect <- postLogoutRedirectUri match
                case None => ZIO.none
                case Some(uri) => ZIO.succeed(uri).whenZIO(allowedRedirect(sessionParticipants, uri))
              _ <- sendBackChannelLogouts(sessionParticipants, session.record)
            yield LogoutResult(logoutUris, redirect, state, session.record.clients.headOption.map(_.clientId))
        // After the session is gone and the relying parties are told: the event is queued, and a full queue does not undo any of it.
        _ <- ZIO.foreachDiscard(session)(info => auditEnded(auditCause, info.record))
      yield result

    /** Ending every session a user has is one event per endpoint rather than one per session:
      * a logout token carrying a `sub` and no `sid` asks the RP to end all of that user's
      * sessions (OIDC Back-Channel Logout §2.4), so a user with five sessions across two
      * clients costs one or two deliveries instead of ten — and the RP records one revocation
      * instead of five.
      */
    override def invalidateSession(publicId: PublicSessionId, userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, Boolean] =
      sessionService.listByUser(userId).map(_.exists(_.publicId == publicId)).flatMap:
        case false => ZIO.succeed(false)
        case true => end(cause.code, cause, Left(publicId), None, None, None).as(true)

    override def announceEnded(sessions: List[SessionRecord], cause: RevocationCause): Task[Unit] =
      ZIO.foreachDiscard(sessions): session =>
        for
          participants <- sessionClients(session.clients.map(_.clientId))
          _ <- sendBackChannelLogouts(participants, session)
          _ <- auditEnded(cause.code, session)
        yield ()

    override def forgetUserAgent(userId: UserId, userAgentId: UserAgentId): IO[Throwable | DepartureRefusal, Boolean] =
      sessionService.listDevicesByUser(userId).map(_.find(_.userAgent.exists(_.id == userAgentId))).flatMap:
        case None => ZIO.succeed(false)
        case Some(device) =>
          ZIO.foreachDiscard(device.session)(session =>
            end("user_agent_forgotten", RevocationCause.UserAgentForgotten, Left(session.publicId), None, None, None),
          ) *>
            sessionService.forgetUserAgent(userId, userAgentId)

    override def invalidateAllSessions(userId: UserId, cause: RevocationCause): IO[Throwable | DepartureRefusal, Unit] =
      for
        sessions <- sessionService.invalidateAllByUser(userId, cause)
        // Stamped here, once, rather than left to each delivery: the RP bounds the
        // revocation at this instant, so a token issued after it is one the user obtained by
        // logging in again and must keep working. Deliveries are forked and sign their own
        // `iat` whenever a worker gets to them, which would put that boundary after a login
        // that beat them to it and lock the user out for an access token's lifetime — and
        // would give two endpoints two different boundaries for one administrative action.
        occurredAt <- Clock.instant
        participants <- sessionClients(sessions.flatMap(_.clients.map(_.clientId)).distinct)
        _ <- ZIO.foreachDiscard(byEndpoint(participants)):
          case (uri, tenantId, audience) => sendUserLogout(uri, tenantId, audience, userId, occurredAt)
        // Queued once the sessions are gone and the relying parties are told: a full queue undoes none of it.
        _ <- ZIO.foreachDiscard(sessions)(auditEnded(cause.code, _))
      yield ()

    /** Resolves the RPs that actually participated in this SSO session (tracked via
      * `SessionRecord.clients`, populated at issuance and on silent re-authorization),
      * rather than every client registered under the tenant. */
    private def sessionClients(clientIds: List[ClientId]): Task[List[OAuthClientRecord]] =
      ZIO.foreach(clientIds)(configuration.find).map(_.flatten)

    // TODO: `frontChannelLogoutSessionRequired` is currently ignored and session parameters are
    // always sent; the field is kept in the model/API for a future per-client toggle.
    private def frontChannelLogoutUri(client: OAuthClientRecord, sessionId: PublicSessionId): Option[URL] =
      client.frontChannelLogoutUri
        .map: uri =>
          uri.addQueryParams(List(
            "iss" -> config.jwt.issuer,
            "sid" -> sessionId,
          ))

    /** Guards against open redirects per OIDC RP-Initiated Logout §2: the target must
      * exactly match one of the `post_logout_redirect_uris` registered for the tenant
      * of a client participating in the session (unlike authorization redirect URIs,
      * origin-matching is not sufficient here). */
    private def allowedRedirect(clients: List[OAuthClientRecord], target: URL): UIO[Boolean] =
      clients.headOption match
        case None =>
          ZIO.succeed(false)
        case Some(client) =>
          configuration.getPostLogoutRedirectUris(client.tenantId)
            .map(_.contains(target))

    /** Groups the clients that registered a back-channel endpoint by that endpoint, dropping
      * those that registered none.
      *
      * Clients sharing an endpoint are one delivery, not several: every client behind the
      * same edge registers that edge's URI, and the edge would receive the same event once
      * per client and act on it once. Which clients it covers travels in the token's `aud`.
      *
      * Grouped by tenant as well as endpoint, because one token is signed with one tenant's
      * key: clients of two tenants behind one edge cannot share a token whose `kid` belongs
      * to only one of them.
      */
    private def byEndpoint(clients: List[OAuthClientRecord]): List[(URL, TenantId, NonEmptyChunk[ClientId])] =
      clients
        .flatMap(client => client.backChannelLogoutUri.map(uri => (uri, client.tenantId) -> client.id))
        .groupMap(_._1)(_._2)
        .toList
        .flatMap: (key, ids) =>
          val (uri, tenantId) = key
          NonEmptyChunk.fromIterableOption(ids).map((uri, tenantId, _))

    /** OIDC Back-Channel Logout (spec §2.4): the deliveries are handed to the outbox rather
      * than made here, so a slow or unreachable RP never delays or fails the user's own
      * logout response. */
    private def sendBackChannelLogouts(clients: List[OAuthClientRecord], session: SessionRecord): UIO[Unit] =
      ZIO.foreachDiscard(byEndpoint(clients)):
        case (uri, tenantId, audience) => sendBackChannelLogout(uri, tenantId, audience, session)

    private def sendBackChannelLogout(
        uri: URL,
        tenantId: TenantId,
        audience: NonEmptyChunk[ClientId],
        session: SessionRecord,
    ): UIO[Unit] =
      send(
        uri,
        tenantId,
        audience,
        session.userId.toString,
        Json.Obj(
          "sid" -> Json.Str(session.publicId),
          "events" -> Json.Obj(BackChannelLogoutEvent -> Json.Obj()),
        ),
      )

    private def sendUserLogout(
        uri: URL,
        tenantId: TenantId,
        audience: NonEmptyChunk[ClientId],
        userId: UserId,
        occurredAt: Instant,
    ): UIO[Unit] =
      send(
        uri,
        tenantId,
        audience,
        userId.toString,
        Json.Obj(
          // `toe`, the time the event occurred, as distinct from `iat`, the time this token
          // was signed (RFC 8417 §2.2). Only a `sub`-wide event needs it: it is the boundary
          // the RP bounds the revocation at, and the two instants differ by however long the
          // delivery took to run.
          "toe" -> Json.Num(occurredAt.getEpochSecond),
          "events" -> Json.Obj(BackChannelLogoutEvent -> Json.Obj()),
        ),
      )

    private def send(
        uri: URL,
        tenantId: TenantId,
        audience: NonEmptyChunk[ClientId],
        subject: String,
        customClaims: Json.Obj,
    ): UIO[Unit] =
      outbox.submit(BackChannelOutbox.Delivery(
        audience = audience,
        tenantId = tenantId,
        uri = uri,
        subject = subject,
        customClaims = customClaims,
      ))
