package versola.user

import versola.audit.AuditSupport.log
import versola.audit.{AuthActors, AuthAuditDetails, AuthAuditKinds}
import versola.auth.model.Password
import versola.oauth.challenge.password.PasswordService
import versola.oauth.challenge.password.model.{DeliveryChannel, PasswordChangeEffect, PasswordReuseError}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, TenantId}
import versola.oauth.clientauth.ClientAssertionRepository
import versola.oauth.conversation.limit.{ChallengeThrottleRepository, SubmissionLimiter}
import versola.oauth.handoff.CellHandoff
import versola.oauth.logout.LogoutService
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.revoke.AccessTokenRevocationService
import versola.oauth.session.SessionService
import versola.oauth.session.model.PublicSessionId
import versola.role.model.RoleId
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.audit.{ActorType, AuditDetails, AuditDraft, AuditEvents, AuditKind, AuditOutcome}
import versola.util.{Email, Phone}
import zio.json.ast.Json
import zio.{Clock, IO, ZIO, ZLayer}

/** What an administrator does to an account, as central tells this cell ([[UserController]]): each method is the whole action, what it
  * changes, whom it tells and what it records. The actor of what is recorded is the administrator the request names, as noted in the
  * request's context by the controller, or the `central` service where the action is the effect of a decision central recorded
  * (the account removed, its roles changed).
  *
  * Every method fails with a [[DepartureRefusal]], having changed nothing, when the user is leaving this cell or has left it. */
trait UserAdministration:

  /** Everything the account can still act with goes in one purge, and the relying parties of its sessions are told first: a back-channel
    * logout is sent while the sessions are still readable, since the purge takes them with it. Idempotent: central's outbox may deliver
    * it again behind an upsert that was already in flight. */
  def delete(userId: UserId): IO[Throwable | DepartureRefusal, Unit]

  def changeClaims(userId: UserId, claims: Json.Obj): IO[Throwable | DepartureRefusal, Unit]

  /** A role in a token is a right, not a hint: taking one away refuses the tokens that still carry it, in the transaction that removes
    * it. Adding one revokes nothing, and the refresh token is not touched either, which is how the user gets a token with the roles they
    * hold now. */
  def changeRoles(userId: UserId, tenantId: TenantId, add: Set[RoleId], remove: Set[RoleId]): IO[Throwable | DepartureRefusal, Unit]

  /** With `sessionId` ends that one session of the user; without it, every session. `superseded` is central saying that a sign-in in
    * another cell replaced the session: it is taken only for a session this cell itself handed a sign-in over from. */
  def endSessions(
      userId: UserId,
      sessionId: Option[PublicSessionId],
      superseded: Boolean,
  ): IO[Throwable | DepartureRefusal, UserAdministration.SessionsEnded]

  /** Revokes the offline access one client holds for the user: its live refresh tokens expire now, and so do the access tokens those
    * grants already issued (the client's back channel is told). The user's sessions stay, so this is not a logout. */
  def revokeOfflineAccess(userId: UserId, clientId: ClientId): IO[Throwable | DepartureRefusal, Unit]

  /** Forgets what the limiter counted against the user, by id and by the identifiers named. */
  def resetLimits(userId: UserId, tenantId: TenantId, email: Option[Email], phone: Option[Phone]): IO[Throwable, Unit]

  /** A temporary password, delivered over `channel`; the plaintext only where the channel shows it ([[PasswordService.resetPassword]]).
    * Every session of the user ends with it, and their relying parties are told afterwards, best effort, as after any logout. */
  def resetPassword(
      userId: UserId,
      expiresInSeconds: Option[Long],
      channel: Option[DeliveryChannel],
  ): IO[Throwable | DepartureRefusal, Option[Password]]

  /** The tokens issued before the change are refused, recorded with the password; sessions and refresh tokens stay. `false`, with
    * nothing stored or recorded, when the password is one of the user's last ones: the history refuses it, as it refuses the user's own
    * change. */
  def setPassword(userId: UserId, password: Password): IO[Throwable | DepartureRefusal, Boolean]

object UserAdministration:

  enum SessionsEnded:
    case Ended

    /** The session is not the user's, or is no longer live. */
    case NotFound

    /** Central said a sign-in elsewhere replaced the session, and this cell handed no sign-in over from it. */
    case NotHandedOver

  val live: ZLayer[
    UserRepository & LogoutService & SessionService & ChallengeThrottleRepository & PasswordService & AuditEvents & OAuthConfigurationService &
      AccessTokenRevocationService & ClientAssertionRepository,
    Nothing,
    UserAdministration,
  ] = ZLayer.fromFunction(Impl(_, _, _, _, _, _, _, _, _))

  private val asService = Some((AuthActors.service, Some("central")))

  class Impl(
      users: UserRepository,
      logout: LogoutService,
      sessions: SessionService,
      throttle: ChallengeThrottleRepository,
      passwords: PasswordService,
      audit: AuditEvents,
      configuration: OAuthConfigurationService,
      revocations: AccessTokenRevocationService,
      assertions: ClientAssertionRepository,
  ) extends UserAdministration:

    override def delete(userId: UserId): IO[Throwable | DepartureRefusal, Unit] =
      for
        _ <- logout.invalidateAllSessions(userId, RevocationCause.UserDeleted)
        _ <- users.delete(userId)
        _ <- audited(AuthAuditKinds.AccountDeleted, userId, AuthAuditDetails.Account(via = "admin", detail = None), asService)
      yield ()

    override def changeClaims(userId: UserId, claims: Json.Obj): IO[Throwable | DepartureRefusal, Unit] =
      users.patchClaims(userId, claims) *>
        audited(AuthAuditKinds.AccountClaimsUpdated, userId, AuthAuditDetails.ClaimsUpdated(claims.fields.map(_._1).toList.sorted), None)

    override def changeRoles(userId: UserId, tenantId: TenantId, add: Set[RoleId], remove: Set[RoleId]): IO[Throwable | DepartureRefusal, Unit] =
      for
        terms <- configuration.accessTokenTtls.map(RevocationTerms.widest(RevocationCause.RolesChanged, _))
        _ <- users.updateRoles(userId = userId, tenantId = tenantId, add = add, remove = remove, revocation = terms)
        _ <- audited(
          AuthAuditKinds.AccountRolesUpdated,
          userId,
          AuthAuditDetails.RolesUpdated(
            tenantId = tenantId.toString,
            added = add.toList.map(_.toString).sorted,
            removed = remove.toList.map(_.toString).sorted,
          ),
          asService,
        )
      yield ()

    override def endSessions(
        userId: UserId,
        sessionId: Option[PublicSessionId],
        superseded: Boolean,
    ): IO[Throwable | DepartureRefusal, SessionsEnded] =
      sessionId match
        case None => logout.invalidateAllSessions(userId, RevocationCause.AdminRevoked).as(SessionsEnded.Ended)
        case Some(publicId) =>
          // Central says a sign-in elsewhere replaced the session on the word of the cell where that sign-in finished. It is taken only
          // for a session this cell itself handed a sign-in over from (`CellHandoff.HandedSessions`): otherwise a cell could have any
          // session ended by naming it.
          val handedOver =
            if superseded then assertions.isRecorded(clientId = CellHandoff.HandedSessions, jti = CellHandoff.handedSessionKey(userId, publicId))
            else ZIO.succeed(true)
          handedOver.flatMap:
            case false => ZIO.succeed(SessionsEnded.NotHandedOver)
            case true =>
              logout
                .invalidateSession(publicId, userId, if superseded then RevocationCause.Superseded else RevocationCause.AdminRevoked)
                .map(ended => if ended then SessionsEnded.Ended else SessionsEnded.NotFound)

    override def revokeOfflineAccess(userId: UserId, clientId: ClientId): IO[Throwable | DepartureRefusal, Unit] =
      for
        families <- sessions.revokeRefreshTokensByUserAndClient(userId, clientId)
        client <- configuration.find(clientId)
        now <- Clock.instant
        // The record is already committed; the push is for what checks a JWT on its own signature. A client this deployment no longer
        // knows has no back channel to tell.
        _ <- ZIO.foreachDiscard(client): client =>
          ZIO.foreachDiscard(families): family =>
            revocations.announceFamily(client = client, family = family, subject = userId.toString, expiresAt = now.plus(client.accessTokenTtl))
        _ <- audited(
          AuthAuditKinds.TokenRevoked,
          userId,
          AuthAuditDetails.TokenRevoked(
            tokenType = "refresh_token",
            jti = None,
            refreshPrefix = None,
            cause = "admin_revoked",
            count = Some(families.size),
          ),
          None,
        )
      yield ()

    override def resetLimits(userId: UserId, tenantId: TenantId, email: Option[Email], phone: Option[Phone]): IO[Throwable, Unit] =
      // By the key the limiter counts under (see [[SubmissionLimiter.key]]).
      val subjects = (List(userId.toString) ++ email.map(_.toString) ++ phone.map(_.toString)).map(SubmissionLimiter.key).distinct
      ZIO.foreachDiscard(subjects)(throttle.deleteAllForSubject(tenantId, _)) *>
        audited(AuthAuditKinds.AccountLimitsReset, userId, AuthAuditDetails.Account(via = "admin", detail = None), None)

    override def resetPassword(
        userId: UserId,
        expiresInSeconds: Option[Long],
        channel: Option[DeliveryChannel],
    ): IO[Throwable | DepartureRefusal, Option[Password]] =
      for
        reset <- passwords.resetPassword(userId, expiresInSeconds, channel)
        _ <- logout.announceEnded(reset.endedSessions, RevocationCause.PasswordChanged)
        _ <- audited(AuthAuditKinds.AccountPasswordReset, userId, AuthAuditDetails.Account(via = "admin", detail = channel.map(_.toString)), None)
      yield reset.password

    override def setPassword(userId: UserId, password: Password): IO[Throwable | DepartureRefusal, Boolean] =
      for
        terms <- configuration.accessTokenTtls.map(RevocationTerms.widest(RevocationCause.PasswordChanged, _))
        set <- passwords
          .setPassword(userId, password, PasswordChangeEffect.RefuseEarlierTokens(terms))
          .as(true)
          .catchAll:
            case _: PasswordReuseError => ZIO.succeed(false)
            case refusal: DepartureRefusal => ZIO.fail(refusal)
            case failure: Throwable => ZIO.fail(failure)
        _ <- ZIO.when(set)(audited(AuthAuditKinds.AccountPasswordSet, userId, AuthAuditDetails.Account(via = "admin", detail = None), None))
      yield set

    private def audited(kind: AuditKind, userId: UserId, details: AuditDetails, actor: Option[(ActorType, Option[String])]) =
      audit.log(
        AuditDraft(
          kind = kind,
          outcome = AuditOutcome.success,
          reason = None,
          actor = actor,
          userId = Some(userId),
          target = Some(("user", userId.toString)),
          details = details,
        ),
      )
