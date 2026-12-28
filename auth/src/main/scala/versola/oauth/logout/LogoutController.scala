package versola.oauth.logout

import versola.oauth.AuthMetrics
import versola.oauth.conversation.{ConversationRenderService, UiLocales}
import versola.oauth.jwks.JwksService
import versola.oauth.model.{SessionCookie, State}
import versola.oauth.session.SessionService
import versola.oauth.session.model.{PublicSessionId, SessionId, SessionInfo}
import versola.user.move.{DepartureRefusal, DepartureResponses}
import versola.util.http.{Controller, MovedReplay, Observability}
import versola.util.{Base64, CoreConfig, FormDecoder, JWT}
import zio.*
import zio.http.*
import zio.json.*
import zio.telemetry.opentelemetry.tracing.Tracing

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

object LogoutController extends Controller:
  type Env = Tracing & LogoutService & ConversationRenderService & CoreConfig & JwksService & SessionService

  private case class LogoutHintClaims(
      sid: PublicSessionId,
      sub: String,
      iss: String,
      aud: List[String],
  ) derives JsonDecoder

  def routes: Routes[Env, Throwable] = Routes(
    getLogoutRoute,
    postLogoutRoute,
  )

  // RP-initiated logout: renders the confirmation page for a plain session cookie, or logs out
  // immediately when `id_token_hint` identifies the same session (no confirmation needed since the
  // hint proves the RP already knows who is being logged out).
  val getLogoutRoute: Route[Env, Throwable] =
    Method.GET / "logout" -> handler { (request: Request) =>
      for
        postLogoutRedirectUri <- request.queryZIO[Option[URL]]("post_logout_redirect_uri")
        state <- request.queryZIO[Option[State]]("state")
        idTokenHint <- request.queryZIO[Option[String]]("id_token_hint")
        requestedLocales <- request.queryZIO[Option[String]]("ui_locales")
        uiLocales = UiLocales.resolve(request, hints = requestedLocales.fold(List.empty[String])(UiLocales.split))
        config <- ZIO.service[CoreConfig]
        sessionId = sessionIdFromCookie(request, config)
        _ <- Observability.setRouteLabel(
          "flow",
          (sessionId, idTokenHint) match
            case (Some(_), Some(_)) => "hint"
            case (Some(_), None) => "cookie"
            case (None, Some(_)) => "hint"
            case (None, None) => "anonymous",
        )
        renderService <- ZIO.service[ConversationRenderService]
        hint <- resolveHint(idTokenHint)
        // Without either identifier there is no session to terminate and no client to validate
        // the redirect against, so it is dropped rather than passed through unvalidated; still
        // respond 200 OK per OIDC Front-Channel Logout, just without any logout iframes.
        response <- (sessionId, hint) match
          case (Some(rawId), None) =>
            ZIO.serviceWithZIO[SessionService](_.find(rawId)).flatMap {
              case Some(info) =>
                val redirect = postLogoutRedirectUri.map(_.encode)
                setSessionAuth(info) *>
                  renderService.renderLogoutConfirm(info, csrfToken(rawId, redirect, state, config), redirect, state, uiLocales)
              case None =>
                gone(rawId, request)(
                  Observability.setError("session_not_found") *> renderService.renderLogout(List.empty, None, state, uiLocales, None),
                )
            }
          case (Some(rawId), Some(hintId)) =>
            ZIO.serviceWithZIO[SessionService](_.find(rawId)).flatMap {
              case Some(info) if info.record.publicId == hintId =>
                setSessionAuth(info) *> performLogout(Right(rawId), postLogoutRedirectUri, state, renderService, uiLocales)
              case Some(info) =>
                confirmUnmatchedHint(rawId, info, postLogoutRedirectUri.map(_.encode), state, config, renderService, uiLocales)
              // The cookie names a session that is gone: there is nothing left to end, and the page says so.
              case None =>
                gone(rawId, request)(
                  Observability.setError("hint_mismatch") *> renderService.renderLogout(List.empty, None, state, uiLocales, None),
                )
            }
          case (None, Some(hintId)) =>
            goneByHint(hintId, request)(performLogout(Left(hintId), postLogoutRedirectUri, state, renderService, uiLocales))
          case (None, None) => renderService.renderLogout(List.empty, None, state, uiLocales, None)
        answer <- withHomeCookie(request, response)
      yield answer
    }

  // Submission of the confirmation page: the logout parameters travel in the form body, signed by
  // the token minted on GET, so the query string is not consulted here beyond the locale the form was submitted with. `id_token_hint` is still
  // accepted via the query string for RPs that POST their logout request directly.
  val postLogoutRoute: Route[Env, Throwable] =
    Method.POST / "logout" -> handler { (request: Request) =>
      for
        postLogoutRedirectUri <- request.queryZIO[Option[URL]]("post_logout_redirect_uri")
        state <- request.queryZIO[Option[State]]("state")
        idTokenHint <- request.queryZIO[Option[String]]("id_token_hint")
        uiLocales = UiLocales.resolve(request)
        config <- ZIO.service[CoreConfig]
        sessionId = sessionIdFromCookie(request, config)
        _ <- Observability.setRouteLabel(
          "flow",
          (sessionId, idTokenHint) match
            case (Some(_), Some(_)) => "hint"
            case (Some(_), None) => "confirm"
            case (None, Some(_)) => "hint"
            case (None, None) => "anonymous",
        )
        renderService <- ZIO.service[ConversationRenderService]
        hint <- resolveHint(idTokenHint)
        response <- (sessionId, hint) match
          // The session survives an unverified confirmation, so the signed-out page must not be
          // rendered here: it would tell the user they are logged out while their session and
          // cookie are still live.
          case (Some(rawId), None) =>
            request.formAs[LogoutConfirmSubmission].foldZIO(
              _ => Observability.setError("invalid_submission").as(Response.forbidden),
              submission =>
                val expected = csrfToken(rawId, submission.postLogoutRedirectUri, submission.state, config)
                if matches(submission.csrfToken, expected) then
                  ZIO.serviceWithZIO[SessionService](_.find(rawId)).flatMap {
                    case Some(info) =>
                      setSessionAuth(info) *>
                        performLogout(
                          Right(rawId),
                          submission.postLogoutRedirectUri.flatMap(URL.decode(_).toOption),
                          submission.state,
                          renderService,
                          uiLocales,
                        )
                    case None =>
                      performLogout(
                        Right(rawId),
                        submission.postLogoutRedirectUri.flatMap(URL.decode(_).toOption),
                        submission.state,
                        renderService,
                        uiLocales,
                      )
                  }
                else
                  Observability.setError("csrf_mismatch").as(Response.forbidden),
            )
          case (Some(rawId), Some(hintId)) =>
            ZIO.serviceWithZIO[SessionService](_.find(rawId)).flatMap {
              case Some(info) if info.record.publicId == hintId =>
                setSessionAuth(info) *> performLogout(Right(rawId), postLogoutRedirectUri, state, renderService, uiLocales)
              case Some(info) =>
                confirmUnmatchedHint(rawId, info, postLogoutRedirectUri.map(_.encode), state, config, renderService, uiLocales)
              // The cookie names a session that is gone: there is nothing left to end, and the page says so.
              case None =>
                gone(rawId, request)(
                  Observability.setError("hint_mismatch") *> renderService.renderLogout(List.empty, None, state, uiLocales, None),
                )
            }
          case (None, Some(hintId)) => performLogout(Left(hintId), postLogoutRedirectUri, state, renderService, uiLocales)
          case (None, None) => renderService.renderLogout(List.empty, None, state, uiLocales, None)
        answer <- withHomeCookie(request, response)
      yield answer
    }

  /** The session cookie names no live session here. When it names one that moved away with its user, and an edge in front will send the
    * request again to the cell it went to ([[MovedReplay]]), the answer is `421 moved` with that cell: the cookie is the secret this is
    * answered for, and no request without a valid one is told where a user is. Otherwise, and for any other unknown or expired cookie, it is
    * `otherwise`: the page that says there is nothing left to end, which a browser with no edge in front sees. */
  private def gone(rawId: SessionId, request: Request)(otherwise: Task[Response]): ZIO[SessionService, Throwable, Response] =
    if !request.headers.get(MovedReplay.Header).contains(MovedReplay.Value) then otherwise
    else
      ZIO.serviceWithZIO[SessionService](_.refuseMoved(rawId)).foldZIO(
        {
          case DepartureRefusal.Moved(cell) =>
            Observability.setError("moved") *> AuthMetrics.movedAnswered("logout") *>
              ZIO.succeed(DepartureResponses.moved(cell).addHeader(Header.CacheControl.NoStore))
          case DepartureRefusal.Leaving => otherwise
          case failure: Throwable => ZIO.fail(failure)
        },
        _ => otherwise,
      )

  /** A logout that carries only an `id_token_hint` (verified: its signature and issuer, as [[resolveHint]] checks them) whose `sid` names a session that
    * moved away with its user, when an edge in front will send the request again to the cell it went to ([[MovedReplay]]): `421 moved` with that
    * cell, so that the carried session is ended where it lives and not left alive. Without the cookie the edge routes the request by the `sid` of the
    * hint, which still names the cell that issued it.
    *
    * Acceptable because the answer goes only to the holder of a valid ID token of that very session, who has the session's `sid` already and is told
    * a cell id that the same ID token's holder could be told by the cell that holds the session; a forged, unverified or foreign hint never gets here
    * ([[resolveHint]] drops it), and a `sid` this cell has a live session for, or has no tombstone of, is `otherwise`: exactly what it answered
    * before. */
  private def goneByHint[R](
      hintId: PublicSessionId,
      request: Request,
  )(otherwise: ZIO[R, Throwable, Response]): ZIO[R & SessionService, Throwable, Response] =
    if !request.headers.get(MovedReplay.Header).contains(MovedReplay.Value) then otherwise
    else
      ZIO.serviceWithZIO[SessionService](_.refuseMovedSid(hintId)).foldZIO(
        {
          case DepartureRefusal.Moved(cell) =>
            Observability.setError("moved") *> AuthMetrics.movedAnswered("logout") *>
              ZIO.succeed(DepartureResponses.moved(cell).addHeader(Header.CacheControl.NoStore))
          case DepartureRefusal.Leaving => otherwise
          case failure: Throwable => ZIO.fail(failure)
        },
        _ => otherwise,
      )

  /** The first time the browser presents the cookie of a session that moved here with its user, it is given the same session under this
    * cell's routing key (see [[SessionService.homeCookie]]), so that the confirmation it is shown posts here and not to the cell the session
    * left. Not when the answer already sets the session cookie (the logout ended it and expired it). */
  private def withHomeCookie(request: Request, response: Response): ZIO[SessionService, Throwable, Response] =
    request.cookie(SessionCookie.name) match
      case None => ZIO.succeed(response)
      case Some(presented) =>
        ZIO.serviceWithZIO[SessionService](_.homeCookie(presented.content)).map:
          case Some(cookie) if !response.headers(Header.SetCookie).exists(_.value.name == SessionCookie.name) => response.addCookie(cookie)
          case _ => response

  /** OIDC RP-Initiated Logout 1.0 §2: the OP MUST ask the End-User whether to log out if the supplied ID Token does not belong
    * to the current OP session with the RP. The `sid` of an ID token the RP still holds is that of an earlier session once the
    * user has stepped up (each step-up issues a new one), so the hint matches no live session, yet the session cookie names a
    * live one: it is ended only on the End-User's confirmation, the way a logout request with no hint is. The signed-out page
    * would say the user is logged out while the session and its cookie are untouched.
    */
  private def confirmUnmatchedHint(
      rawId: SessionId,
      info: SessionInfo,
      redirect: Option[String],
      state: Option[State],
      config: CoreConfig,
      renderService: ConversationRenderService,
      uiLocales: Option[List[String]],
  ): Task[Response] =
    // Not a failure: a hint from before a step-up is expected, and the user is asked, so no error is recorded.
    setSessionAuth(info) *>
      renderService.renderLogoutConfirm(info, csrfToken(rawId, redirect, state, config), redirect, state, uiLocales)

  private def sessionIdFromCookie(request: Request, config: CoreConfig): Option[SessionId] =
    request.cookie(SessionCookie.name)
      .flatMap(cookie => SessionCookie.parse(cookie.content, config.security.sessionCookieSecret).toOption)

  private def performLogout(
      identifier: Either[PublicSessionId, SessionId],
      redirect: Option[URL],
      state: Option[State],
      render: ConversationRenderService,
      uiLocales: Option[List[String]],
  ): RIO[LogoutService, Response] =
    for
      ended <- ZIO.serviceWithZIO[LogoutService](_.logout(identifier, redirect, state)).either
      response <- ended match
        // A user who is leaving this cell keeps the session: try again in a moment (versolauth/versola#1051).
        // A person asked for this, so the answer is a page with a way to try again and not the JSON of the protocol endpoints.
        case Left(DepartureRefusal.Leaving) =>
          Observability.setError("user_leaving") *> render.renderLogoutUnavailable(uiLocales, DepartureRefusal.RetryAfterSeconds)
        // read by the edge in front, which asks the cell the user is in
        case Left(refusal: DepartureRefusal.Moved) => Observability.setError("user_leaving").as(DepartureResponses.of(refusal))
        case Left(failure: Throwable) => ZIO.fail(failure)
        case Right(result) =>
          render.renderLogout(result.logoutUris, result.postLogoutRedirectUri, result.state, uiLocales, result.clientId)
            .map(_.addCookie(SessionCookie.expired))
    yield response

  private def setSessionAuth(info: SessionInfo): UIO[Unit] =
    Observability.setSessionId(info.record.publicId) *>
      Observability.setUserId(info.record.userId.toString) *>
      Observability.setUserAgentId(info.record.userAgentId.toString)

  private def resolveHint(token: Option[String]): RIO[JwksService & CoreConfig, Option[PublicSessionId]] = token match
    case None => ZIO.none
    case Some(value) =>
      for
        config <- ZIO.service[CoreConfig]
        claims <- sessionIdFromIdToken(value)
      yield claims.filter(_.iss == config.jwt.issuer).filter(_.aud.nonEmpty).map(_.sid)

  // OIDC RP-Initiated Logout 1.0 §2: the OP SHOULD accept an expired ID token as the hint. The
  // signature and type are still verified; only `exp` is waived, and only here. The ID token's
  // lifetime is the access-token TTL, so an RP that was idle for an hour would otherwise have
  // its logout silently ignored.
  private def sessionIdFromIdToken(token: String): RIO[JwksService, Option[LogoutHintClaims]] =
    ZIO.serviceWithZIO[JwksService](_.getPublicKeys).flatMap: keys =>
      JWT.deserialize[LogoutHintClaims](token, keys, JWT.Type.JWT, validateExpiry = false).option

  private case class LogoutConfirmSubmission(
      csrfToken: String,
      postLogoutRedirectUri: Option[String],
      state: Option[State],
  )

  private given FormDecoder[LogoutConfirmSubmission] = (form: Form) =>
    for
      csrfToken <- FormDecoder.single(form, "csrf_token", Right(_))
      redirect <- FormDecoder.optional(form, "post_logout_redirect_uri", Right(_))
      state <- FormDecoder.optional(form, "state", s => Right(State(s)))
    yield LogoutConfirmSubmission(csrfToken, redirect, state)

  /** Binds the confirmation token to the logout parameters, so the form can resubmit them without
    * the server keeping any per-request state: altering either value invalidates the token. Parts
    * are length-prefixed so a boundary cannot be shifted to forge the same MAC input. */
  private def csrfToken(id: SessionId, redirectUri: Option[String], state: Option[String], config: CoreConfig): String =
    val canonical = List("logout-confirm", Base64.urlEncode(id), redirectUri.getOrElse(""), state.getOrElse(""))
      .map(part => s"${part.length}:$part")
      .mkString
    val mac = Array.ofDim[Byte](32)
    org.apache.commons.codec.digest.Blake3
      .initKeyedHash(config.security.sessionCookieSecret)
      .update(canonical.getBytes(StandardCharsets.UTF_8))
      .doFinalize(mac)
    Base64.urlEncode(mac)

  private def matches(submitted: String, expected: String): Boolean =
    MessageDigest.isEqual(submitted.getBytes(StandardCharsets.UTF_8), expected.getBytes(StandardCharsets.UTF_8))
