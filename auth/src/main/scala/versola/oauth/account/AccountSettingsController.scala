package versola.oauth.account

import versola.audit.AuditSupport.*
import versola.audit.AuthAuditDetails
import versola.audit.AuthAuditKinds
import versola.auth.model.{CredentialId, PasskeyName}
import versola.oauth.challenge.passkey.{PasskeyRepository, WebAuthnError, WebAuthnService}
import versola.oauth.challenge.password.PasswordService
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.conversation.ConversationRenderService.StepView
import versola.oauth.conversation.{ConversationRenderService, UiLocales}
import versola.oauth.revocation.RevocationCause
import versola.oauth.session.SessionService
import versola.oauth.session.model.PublicSessionId
import versola.user.UserRepository
import versola.user.model.{UserId, UserRecord}
import versola.user.move.{DepartureRefusal, DepartureResponses, UserDepartures}
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.{BadRequest, Controller, Observability, Unauthorized}
import versola.util.{Base64, CoreConfig, Email, Phone, Secret}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.tracing.Tracing

import java.security.MessageDigest
import scala.util.control.NoStackTrace

/** The self-service Security page and APIs, exposed only on auth's additional listener.
    * Edge authenticates and authorizes the caller, performs configured step-up checks, then
    * authenticates to this resource with Basic credentials and overwrites the caller headers.
    */
object AccountSettingsController extends Controller:
  type Env = Tracing & CoreConfig & OAuthConfigurationService & SessionService &
    PasskeyRepository & WebAuthnService & UserRepository & ConversationRenderService &
    PasswordService & AccountSettingsService & AuditEvents & UserDepartures

  /** How long an unfinished enrollment ceremony stays usable. */
  private val enrollmentTtl = 5.minutes

  def routes: Routes[Env, Throwable] = Routes(
    pageRoute,
    revokeSessionRoute,
    renamePasskeyRoute,
    deletePasskeyRoute,
    changePasswordRoute,
    startPasskeyEnrollmentRoute,
    finishPasskeyEnrollmentRoute,
  ).handleErrorZIO:
    // A user who is leaving this cell is not served (versolauth/versola#1051): `503` with `Retry-After`, as any endpoint of auth says it.
    case Away(refusal) =>
      Observability.setError(refusal match
        case DepartureRefusal.Leaving => "user_leaving"
        case DepartureRefusal.Moved(_) => "moved").as(DepartureResponses.of(refusal))
    // A user this cell does not hold has no page here and nothing is written for them: an empty page would say "no sessions, no password"
    // of a person who has both in their own cell, and a passkey enrolled here would be one they cannot sign in with.
    case Absent => Observability.setError(UserNotFound).as(Response.json(s"""{"error":"$UserNotFound"}""").status(Status.NotFound))
    case other => Observability.errorResponse(other)

  /** The `error` of the `404` every route here answers for a user this cell does not hold. */
  val UserNotFound = "user_not_found"

  /** The user is not one of this cell's; carried as far as [[routes]], which answers it. */
  private case object Absent extends RuntimeException with NoStackTrace

  /** A user who is leaving, or has left, is not served here; carried as far as [[routes]], which answers it. */
  private final case class Away(refusal: DepartureRefusal) extends RuntimeException with NoStackTrace

  /** Asked before the user's rows are read or changed: the user is one this cell holds and is not leaving it. A user who is not here is
    * asked about once more, so that one who left between the two reads is answered as moved and not as unknown. */
  private def present(userId: UserId): ZIO[UserDepartures & UserRepository, Throwable, UserRecord] =
    val refused = away(ZIO.serviceWithZIO[UserDepartures](_.refuse(userId)))
    refused *> ZIO.serviceWithZIO[UserRepository](_.find(userId)).flatMap:
      case Some(user) => ZIO.succeed(user)
      case None => refused *> ZIO.fail(Absent)

  /** A write the repository refused because the user's move began after [[present]] was asked: the answer is the same. */
  private def away[R, A](effect: ZIO[R, Throwable | DepartureRefusal, A]): ZIO[R, Throwable, A] =
    effect.mapError:
      case refusal: DepartureRefusal => Away(refusal)
      case failure: Throwable => failure

  val pageRoute: Route[Env, Throwable] =
    Method.GET / "settings" -> handler { (request: Request) =>
      for
        _ <- authorizeResource(request)
        userId <- request.queryZIO[UserId]("userId")
        user <- present(userId)
        clientId <- request.queryZIO[ClientId]("clientId")
        sessionId <- request.queryZIO[PublicSessionId]("sessionId")
        view <- accountView(user, clientId, sessionId)
        requestedLocales <- request.queryZIO[Option[String]]("ui_locales")
        uiLocales = UiLocales.resolve(request, hints = requestedLocales.fold(List.empty[String])(UiLocales.split))
        response <- ZIO.serviceWithZIO[ConversationRenderService](_.renderAccount(clientId, view, uiLocales))
      yield response
    }

  /** Revocation is scoped atomically to the caller. Knowledge of another session's id
    * is not sufficient because it travels in front-channel logout URLs and RP access logs.
    * Revoking the caller's own session is refused by edge's access rule for this endpoint
    * (see `BootstrapService.accountAllowExpression`), so this route no longer needs the
    * caller's own `sid` - only which session to invalidate. */
  val revokeSessionRoute: Route[Env, Throwable] =
    Method.DELETE / "settings" / "sessions" -> handler { (request: Request) =>
      for
        _ <- authorizeResource(request)
        body <- request.bodyAs[RevokeSessionRequest]
        _ <- present(body.userId)
        response <-
          away(ZIO.serviceWithZIO[SessionService](_.invalidateForUser(body.targetSessionId, body.userId, RevocationCause.UserRevoked))).flatMap:
            case true =>
              // The session's own record is gone with it, so the number of relying parties is not known here: 0 says "not known".
              ZIO.serviceWithZIO[AuditEvents](
                _.log(
                  AuditDraft(
                    kind = AuthAuditKinds.SessionEnded,
                    outcome = AuditOutcome.success,
                    reason = None,
                    actor = None,
                    userId = Some(body.userId),
                    target = None,
                    details = AuthAuditDetails.SessionEnded(cause = "user_revoked", clients = 0),
                  ),
                ),
              ).as(Response.status(Status.NoContent))
            case false => Observability.setError("session_not_found").as(Response.status(Status.NoContent))
      yield response
    }

  /** A refusal carries a stable `error` code instead of prose: the Security page picks the
    * translation by it, so the wording stays with the page and follows the visitor's language. */
  val changePasswordRoute: Route[Env, Throwable] =
    Method.PATCH / "settings" / "password" -> handler { (request: Request) =>
      for
        _ <- authorizeResource(request)
        body <- request.bodyAs[ChangePasswordRequest]
        _ <- present(body.userId)
        result <- ZIO.serviceWithZIO[AccountSettingsService](
          _.changePassword(
            userId = body.userId,
            clientId = body.clientId,
            currentPassword = body.currentPassword,
            newPassword = body.newPassword,
            otherSessions =
              if body.revokeOtherSessions.contains(true) then OtherSessions.End(body.sessionId.filter(_.nonEmpty).map(PublicSessionId(_)))
              else OtherSessions.Keep,
          ),
        ).either
        response <- result match
          case Right(_) => ZIO.succeed(Response.status(Status.NoContent))
          case Left(error: ChangePasswordError) => Observability.setError(error.code).as(changePasswordRefusal(error))
          case Left(refusal: DepartureRefusal) => ZIO.fail(Away(refusal))
          case Left(error: Throwable) => ZIO.fail(error)
      yield response
    }

  val renamePasskeyRoute: Route[Env, Throwable] =
    Method.PATCH / "settings" / "passkeys" -> handler { (request: Request) =>
      for
        _ <- authorizeResource(request)
        body <- request.bodyAs[RenamePasskeyRequest]
        _ <- present(body.userId)
        _ <- away(ZIO.serviceWithZIO[PasskeyRepository](_.rename(body.credentialId, body.userId, body.name)))
      yield Response.status(Status.NoContent)
    }

  val deletePasskeyRoute: Route[Env, Throwable] =
    Method.DELETE / "settings" / "passkeys" -> handler { (request: Request) =>
      for
        _ <- authorizeResource(request)
        body <- request.bodyAs[DeletePasskeyRequest]
        _ <- present(body.userId)
        _ <- away(ZIO.serviceWithZIO[PasskeyRepository](_.deleteByUser(body.credentialId, body.userId)))
        _ <- ZIO.serviceWithZIO[AuditEvents](
          _.log(
            AuditDraft(
              kind = AuthAuditKinds.AccountPasskeyRemoved,
              outcome = AuditOutcome.success,
              reason = None,
              actor = None,
              userId = Some(body.userId),
              target = None,
              details = AuthAuditDetails.Passkey(credentialPrefix = Some(body.credentialId.toString.take(9)), deviceType = None),
            ),
          ),
        )
      yield Response.status(Status.NoContent)
    }

  /** Hands the browser the `navigator.credentials.create()` options plus the signed ceremony
    * ticket it must echo back on completion (see [[PasskeyEnrollmentTicket]]). */
  val startPasskeyEnrollmentRoute: Route[Env, Throwable] =
    Method.POST / "settings" / "passkeys" / "register" / "start" -> handler { (request: Request) =>
      for
        _ <- authorizeResource(request)
        body <- request.bodyAs[StartEnrollmentRequest]
        user <- present(body.userId)
        config <- ZIO.service[CoreConfig]
        settings <- ZIO.serviceWithZIO[OAuthConfigurationService](_.getPasskeySettings(body.clientId))
          .someOrFail(BadRequest("passkeys are not enabled"))
        accountName = user.passkeyAccountName.getOrElse(settings.rpName)
        displayName = user.nameClaim.getOrElse(accountName)
        ceremony <- ZIO.serviceWithZIO[WebAuthnService](_.startRegistration(settings, body.userId, accountName, displayName))
        now <- Clock.instant
        ticket = PasskeyEnrollmentTicket.serialize(
          PasskeyEnrollmentTicket(body.userId, now.plus(enrollmentTtl), ceremony.request),
          config.security.conversationCookieSecret,
        )
      yield Response.json(StartEnrollmentResponse(ceremony.publicKeyOptions, ticket).toJson)
    }

  val finishPasskeyEnrollmentRoute: Route[Env, Throwable] =
    Method.POST / "settings" / "passkeys" / "register" / "finish" -> handler { (request: Request) =>
      for
        _ <- authorizeResource(request)
        body <- request.bodyAs[FinishEnrollmentRequest]
        _ <- present(body.userId)
        ticket <- parseAndValidatePasskeyTicket(body)
        record <- ZIO.serviceWithZIO[WebAuthnService](
          _.finishRegistration(body.clientId, body.userId, ticket.request, body.response.toJson, Some(body.name)),
        ).tapError {
          // The move began after the check above: answered as that check answers it (see `routes`), not as a failed ceremony.
          case WebAuthnError.UserAway(_) => ZIO.unit
          case error => Observability.setError("enroll_failed", Some(error.getMessage))
        }.mapError {
          case WebAuthnError.UserAway(refusal) => Away(refusal)
          case error => BadRequest(error.getMessage)
        }
        _ <- ZIO.serviceWithZIO[AuditEvents](
          _.log(
            AuditDraft(
              kind = AuthAuditKinds.AccountPasskeyEnrolled,
              outcome = AuditOutcome.success,
              reason = None,
              actor = None,
              userId = Some(body.userId),
              target = None,
              details = AuthAuditDetails.Passkey(credentialPrefix = Some(record.id.toString.take(9)), deviceType = Some(record.deviceType.toString)),
            ),
          ),
        )
      yield Response.json(passkeyView(record.id, record.name, record.backedUp, record.lastUsedAt, record.createdAt).toJson)
    }

  /** Authenticates edge's Basic credentials for this resource, whose secret is synced
    * encrypted from central rather than configured statically (see [[OAuthConfigurationService]]). */
  private def authorizeResource(request: Request): ZIO[OAuthConfigurationService, Throwable, Unit] =
    ZIO.serviceWithZIO[OAuthConfigurationService] { service =>
      service.accountResourceSecrets.flatMap:
        case Nil => ZIO.fail(Unauthorized)
        case secrets => authorizeBasic(request, secrets) *> noteUserAgent(request)
    }

  private def parseAndValidatePasskeyTicket(
      body: FinishEnrollmentRequest,
  ): ZIO[CoreConfig, Throwable, PasskeyEnrollmentTicket] =
    for
      config <- ZIO.service[CoreConfig]
      now <- Clock.instant
      ticket <- ZIO.fromEither(PasskeyEnrollmentTicket.parse(body.ticket, config.security.conversationCookieSecret, now))
        .tapError(reason => Observability.setError("invalid_ceremony", Some(reason)))
        .mapError(BadRequest(_))
      // The ticket is authenticated but not bound to a session: reject one minted for
      // another user rather than enrolling their credential under this caller.
      _ <- ZIO.fail(Unauthorized).unless(ticket.userId == body.userId)
    yield ticket

  /** Accepts any secret central currently reports for this resource: during a rotation that
    * is both the new one and the one being rotated out, since edge switches over only when
    * the previous secret is removed and the two services refresh their caches independently. */
  private def authorizeBasic(request: Request, expectedSecrets: List[Secret]): IO[Unauthorized.type, Unit] =
    request.header(Header.Authorization) match
      case Some(Header.Authorization.Basic(username, password)) if username == "auth" =>
        for
          provided <- ZIO.fromEither(Secret.fromBase64Url(password.stringValue)).orElseFail(Unauthorized)
          _ <- ZIO.fail(Unauthorized).unless(expectedSecrets.exists(MessageDigest.isEqual(provided, _)))
        yield ()
      case _ => ZIO.fail(Unauthorized)

  private def changePasswordRefusal(error: ChangePasswordError): Response =
    val (status, retryAfter) = error match
      case ChangePasswordError.TooManyAttempts(retryAfter) => (Status.TooManyRequests, retryAfter)
      case _ => (Status.BadRequest, None)
    val response = Response.json(ChangePasswordRefusal(error.code, retryAfter).toJson).status(status)
    retryAfter.fold(response)(seconds => response.addHeader(Header.RetryAfter.ByDuration(seconds.seconds)))

  private def accountView(
      user: UserRecord,
      clientId: ClientId,
      sessionId: PublicSessionId,
  ): ZIO[
    SessionService & PasskeyRepository & PasswordService & OAuthConfigurationService,
    Throwable,
    StepView.AccountSettings,
  ] =
    val userId = user.id
    for
      sessions <- listSessions(userId, sessionId)
      passkeys <- listPasskeys(userId)
      passkeySettings <- ZIO.serviceWithZIO[OAuthConfigurationService](_.getPasskeySettings(clientId))
      hasPassword <- ZIO.serviceWithZIO[PasswordService](_.hasPassword(userId))
      passwordRegex <- ZIO.serviceWithZIO[OAuthConfigurationService](_.getPasswordRegex)
    yield StepView.AccountSettings(
      user = accountUser(user),
      sessions = sessions,
      passkeys = passkeys,
      passkeysEnabled = passkeySettings.isDefined,
      hasPassword = hasPassword,
      passwordRegex = passwordRegex,
    )

  /** The name is the user's own `name` claim; the email or phone number is masked as on the consent card, so the
    * page can be open on a screen someone else sees. A user with neither is not named at all. */
  private def accountUser(record: UserRecord): Option[StepView.AccountUser] =
    val name = record.nameClaim.map(_.trim)
    val identifier = record.email.map(Email.mask).orElse(record.phone.map(Phone.mask))
    Option.when(name.isDefined || identifier.isDefined)(StepView.AccountUser(name = name, identifier = identifier))

  private def listSessions(userId: UserId, sessionId: PublicSessionId): ZIO[SessionService, Throwable, List[StepView.AccountSession]] =
    ZIO.serviceWithZIO[SessionService](_.listByUser(userId)).map:
      _.map: session =>
        StepView.AccountSession(
          id = session.publicId,
          platform = session.platform,
          os = session.os,
          browser = session.browser,
          version = session.version,
          createdAt = session.createdAt,
          expiresAt = session.expiresAt,
          current = sessionId == session.publicId,
        )

  private def listPasskeys(userId: UserId): ZIO[PasskeyRepository, Throwable, List[StepView.AccountPasskey]] =
    ZIO.serviceWithZIO[PasskeyRepository](_.listByUser(userId)).map:
      _.map(record => passkeyView(record.id, record.name, record.backedUp, record.lastUsedAt, record.createdAt)).toList

  private def passkeyView(
      id: CredentialId,
      name: Option[PasskeyName],
      backedUp: Boolean,
      lastUsedAt: Option[java.time.Instant],
      createdAt: java.time.Instant,
  ): StepView.AccountPasskey =
    StepView.AccountPasskey(
      id = Base64.urlEncode(id),
      name = name,
      backedUp = backedUp,
      lastUsedAt = lastUsedAt,
      createdAt = createdAt,
    )

  /** `userId` is the edge-injected caller context (needed to scope the revocation to the
    * caller's own account). `targetSessionId` is the id of the session to invalidate,
    * chosen by the caller in the UI. */
  private case class RevokeSessionRequest(
      userId: UserId,
      targetSessionId: PublicSessionId,
  ) derives JsonCodec

  private case class RenamePasskeyRequest(
      userId: UserId,
      credentialId: CredentialId,
      name: Option[PasskeyName],
  ) derives JsonCodec

  private case class DeletePasskeyRequest(
      userId: UserId,
      credentialId: CredentialId,
  ) derives JsonCodec

  /** Carries only the caller context: the ceremony itself is derived from the client's
    * passkey settings, so the browser sends an otherwise empty JSON object. */
  private case class StartEnrollmentRequest(
      userId: UserId,
      clientId: ClientId,
  ) derives JsonCodec

  private case class StartEnrollmentResponse(publicKeyOptions: String, ticket: String) derives JsonCodec

  /** `response` is the authenticator's registration response, kept as raw JSON: the WebAuthn
    * library parses and verifies it, so nothing here interprets its shape. */
  private case class FinishEnrollmentRequest(
      userId: UserId,
      clientId: ClientId,
      ticket: String,
      response: Json,
      name: PasskeyName,
  ) derives JsonCodec

  /** `revokeOtherSessions` is the user's choice and optional, absent meaning no: the Security page that does
    * not send it, and every client written before it existed, keep the old behaviour. `sessionId` is the
    * edge-injected caller context, like `userId`: the session the request was made from, the one that stays.
    * Empty when the token has none. */
  private case class ChangePasswordRequest(
      userId: UserId,
      clientId: ClientId,
      currentPassword: String,
      newPassword: String,
      revokeOtherSessions: Option[Boolean],
      sessionId: Option[String],
  ) derives JsonCodec

  private case class ChangePasswordRefusal(error: String, retryAfterSeconds: Option[Long]) derives JsonCodec
