package versola.oauth.authorize

import versola.audit.AuditSupport.*
import versola.audit.{AuditSupport, AuthActors, AuthAuditDetails, AuthAuditKinds, ClientAuthFailures}
import versola.oauth.AuthMetrics
import versola.oauth.authorize.model.{AuthorizeErrorResponse, AuthorizeRequest, AuthorizeResponse, Error, ResponseTypeEntry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.clientauth.ClientAssertionRepository
import versola.oauth.conversation.model.AuthId
import versola.oauth.conversation.{ConversationController, ConversationRenderService, ConversationRouter, UiLocales}
import versola.oauth.handoff.CellHandoff
import versola.oauth.model.{AuthorizationCode, ConversationCookie, HandoffCookie, SessionCookie}
import versola.oauth.session.SessionService
import versola.oauth.session.model.SupersededSession
import versola.user.move.DepartureResponses
import versola.util.CoreConfig
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome, AuditUnavailableException}
import versola.util.http.{Controller, MovedReplay, Observability}
import zio.*
import zio.http.*
import zio.json.*
import zio.prelude.NonEmptySet
import zio.telemetry.opentelemetry.tracing.Tracing

object AuthorizeEndpointController extends Controller:
  type Env = Tracing & AuthorizeRequestParser & AuthorizeEndpointService & AuthorizationResponseService &
    OAuthConfigurationService & CoreConfig & AuditEvents & ClientAuthFailures & CellHandoff & ClientAssertionRepository &
    ConversationRouter & ConversationRenderService & SessionService

  def routes: Routes[Env, Throwable] = Routes(
    getAuthorizeRoute,
    postAuthorizeRoute,
    handoffRoute,
    handedSubmissionRoute,
    registeredRoute,
  )

  /** The seal the browser presents: the handoff cookie and nothing else. A query parameter of the old name is ignored, as are all
    * the others; no cookie is a seal that is not there, [[CellHandoff.Refused.Malformed]]. */
  private def presented(request: Request): String =
    request.cookie(HandoffCookie.name).map(_.content).getOrElse("")

  /** Every answer of the routes that open a seal says the browser may drop the cookie it came with, taken or refused, and a failure
    * too: a seal is used once, and there is nothing to be kept for the next request. A failure is answered as the middleware answers it for any
    * route (what a sign-in that could not be started at `/authorize` is answered with, `Observability.errorResponse`), with the cookie expired,
    * and not left to it, which would send the browser away with the cookie it can no longer use. Unless the answer itself sets a handoff cookie,
    * for the cell it hands the sign-in on to: the browser takes the last line of a name, and that one must not be undone. */
  private def expiring[R](answer: ZIO[R, Throwable, Response]): ZIO[R, Throwable, Response] =
    answer.foldCauseZIO(
      cause =>
        if cause.isInterruptedOnly then ZIO.failCause(cause)
        else Observability.errorResponse(cause.failureOption.getOrElse(cause.squash)).map(_.addCookie(HandoffCookie.expired)),
      response =>
        ZIO.succeed:
          if response.headers(Header.SetCookie).exists(_.value.name == HandoffCookie.name) then response
          else response.addCookie(HandoffCookie.expired),
    )

  /** A sign-in another cell took and sealed for this one, because this cell holds the user of the address typed there
    * (`CellHandoff`, versolauth/versola#1046). The parameters inside are validated as those of any authorization
    * request and the request starts as at `/authorize`, with the address as the login hint. A refused seal is answered as
    * [[handoffRefused]] says: the page of a sign-in that cannot go on where an honest browser may have brought it, a plain `400`
    * for what only a malformed or forged request is.
    *
    * A request with no handoff cookie but with the conversation cookie is the browser asking again for a page this cell has already
    * answered (a refresh, or back and forward): the first request took the seal, started the conversation the cookie is of, and
    * expired the handoff cookie. It is sent on to that conversation's current step, `303 /challenge`, which is what the page the
    * person was looking at is. Nothing is opened or started for it. */
  val handoffRoute: Route[Env, Throwable] =
    Method.GET / "challenge" / "handoff" -> handler { (request: Request) =>
      expiring:
        if resumes(request) then resumeResponse
        else
          handedIn[CellHandoff.Payload, Unit](
            request,
            taken = HandedSeals,
            handed = true,
            open = ZIO.serviceWithZIO[CellHandoff](_.open(presented(request))),
            params = _.params,
            superseded = _.superseded,
            // Made to be followed by the submission it was sealed with; a GET has none.
            accepts = opened => Either.cond(opened.payload.submission.isEmpty, (), CellHandoff.Refused.Submission),
          )((_, _, _, started) => ZIO.succeed(started))
    }

  /** No handoff cookie and the conversation cookie: the page this cell has already answered, asked for again. */
  private def resumes(request: Request): Boolean =
    request.cookie(HandoffCookie.name).isEmpty && request.cookie(ConversationCookie.name).isDefined

  private def resumeResponse: UIO[Response] =
    ZIO.succeed(Response.seeOther(URL.root / "challenge").addHeader(Header.CacheControl.NoStore))

  /** What the three routes that take a seal do with it, in this order: it is opened and checked to be what the route takes (`accepts`),
    * its parameters are validated as those of an authorization request, it is taken once, and the request starts as at `/authorize`. No
    * check is skipped or reordered by the route.
    *
    * @param taken what the id of the seal is recorded under
    * @param open the seal the browser presented, opened
    * @param accepts what else the seal must be for this route, and what it is refused as otherwise; its result is what `finish` is given
    * @param finish what answers a sign-in that has started, given the accepted seal, the conversation's id and client, and the redirect to its first step
    */
  private def handedIn[P, A](
      request: Request,
      taken: String,
      handed: Boolean,
      open: ZIO[CellHandoff, CellHandoff.Refused, CellHandoff.Opened[P]],
      params: P => Map[String, List[String]],
      superseded: P => Option[SupersededSession],
      accepts: CellHandoff.Opened[P] => Either[CellHandoff.Refused, A],
  )(
      finish: (A, AuthId, ClientId, Response) => ZIO[ConversationRouter & ConversationRenderService & OAuthConfigurationService, Throwable, Response],
  ): ZIO[Env, Throwable, Response] =
    open.foldZIO(
      refused => handoffRefused(refused, request, Known.Unopened),
      opened =>
        accepts(opened) match
          case Left(refused) => handoffRefused(refused, request, Known.Sealed(params(opened.payload)))
          case Right(accepted) =>
            answered:
              ZIO.serviceWithZIO[AuthorizeRequestParser](_.validate(params(opened.payload).view.mapValues(Chunk.fromIterable).toMap, request))
                .flatMap: authorizeRequest =>
                  // Taken once the request is known to be one this cell would start, and before anything is started for it.
                  recordTaken(taken, opened)
                    .flatMap:
                      case false => handoffRefused(CellHandoff.Refused.Replayed, request, Known.Validated(authorizeRequest))
                      case true =>
                        authorizeAnd(authorizeRequest, par = false, handed = handed): (authId, started) =>
                          superseding(authId, superseded(opened.payload)) *>
                            finish(accepted, authId, authorizeRequest.clientId, started)
                    // The seal is gone and the person cannot present it again: a failure to take it or to start what it was for is a sign-in that cannot
                    // go on. The failure is recorded as the middleware records any, the person is shown the page. What `answered` has an answer for is
                    // not a failure of this kind.
                    .catchAllCause: cause =>
                      cause.failureOption match
                        case Some(_: Error) => ZIO.failCause(cause)
                        case _ if cause.isInterruptedOnly => ZIO.failCause(cause)
                        case _ =>
                          Observability.errorResponse(cause.failureOption.getOrElse(cause.squash)) *>
                            expiredPage(request, Known.Validated(authorizeRequest)),
    )

  /** The session the browser had in the first cell, written on the conversation started for the sign-in handed here. */
  private def superseding(authId: AuthId, superseded: Option[SupersededSession]): ZIO[ConversationRouter, Throwable, Unit] =
    ZIO.foreachDiscard(superseded)(session => ZIO.serviceWithZIO[ConversationRouter](_.supersedes(authId, session)))

  /** What is known of the sign-in a refused seal was for, which is all the page that answers it may be made of. */
  private enum Known:
    /** The seal could not be opened: at most the first cell's conversation cookie, if the browser still has it, says anything. */
    case Unopened

    /** The seal was opened (its signature is a cell's) but not accepted, and its parameters are not yet checked against this cell's clients. */
    case Sealed(params: Map[String, List[String]])

    /** The seal was opened and its request validated: the client is this cell's and the redirect URI is one it registered. */
    case Validated(request: AuthorizeRequest)

  /** A seal that is not taken is counted and recorded, and its cookie is dropped by [[expiring]]. What the person is shown depends on who can
    * have brought it:
    *   - the page of a sign-in that cannot go on ([[expiredPage]]) for what an honest browser can arrive with: [[CellHandoff.Refused.Expired]] (it was a
    *     slow browser or a sleeping laptop), [[CellHandoff.Refused.Replayed]] (a refresh or the back button after the seal was taken, with no running
    *     conversation to return to), [[CellHandoff.Refused.Elsewhere]] (a routing that changed while the seal was in flight) and
    *     [[CellHandoff.Refused.AnotherBrowser]] (the cookie of the first cell was lost on the way). The page says nothing that is not already
    *     the person's: a sign-in has to be started again, and, where the client is known, the way back to the client;
    *     [[CellHandoff.Refused.Malformed]] (no handoff cookie, or one the browser cut or a proxy changed) and [[CellHandoff.Refused.Forged]]
    *     (a seal that does not verify) get it too: a person who reaches this route with one is looking at a blank `400` otherwise, and the page
    *     is made of nothing the request carries but the verified conversation cookie, so garbage sent here learns nothing from it;
    *     [[CellHandoff.Refused.Submission]] (a seal made to carry a submission, opened by a GET, which a browser that follows a link or reloads
    *     can do) gets it as well;
    *   - a bare `400` for what only a request that was not made by a cell produces: for another use, not a cell, a seal
    *     that carries no submission where a POST needs one.
    *
    * [[CellHandoff.Refused.Elsewhere]] is also decided from the routing key in front of the seal, which anyone can write: a request with
    * a key of another cell and nothing else gets the same page, one that is made only of what the browser's own conversation cookie says. */
  private def handoffRefused(refused: CellHandoff.Refused, request: Request, known: Known): ZIO[Env, Throwable, Response] =
    AuthMetrics.authorizeError("handoff_refused") *> AuthMetrics.handoffRefused(refused.code) *>
      Observability.setError("handoff_refused", Some(refused.reason)) *>
      (refused match
        case CellHandoff.Refused.Expired | CellHandoff.Refused.Replayed | CellHandoff.Refused.Elsewhere | CellHandoff.Refused.AnotherBrowser |
            CellHandoff.Refused.Malformed | CellHandoff.Refused.Forged | CellHandoff.Refused.Submission =>
          expiredPage(request, known)
        case _ => ZIO.succeed(Response.badRequest))

  /** The page of a sign-in that cannot go on (`ConversationController`'s answer to a conversation that is gone), with the status that one has.
    * It names the client, and offers the way back to it (the redirect to the client's registered `redirect_uri` with `login_required`), only
    * where the client is known and not made up:
    *   - a request this cell validated ([[Known.Validated]]): its own client, redirect URI, state, response mode and `ui_locales`;
    *   - an opened seal that is not accepted ([[Known.Sealed]]): the same once its parameters validate;
    *   - a seal that could not be opened ([[Known.Unopened]]): the first cell's conversation cookie, if it is still there and verifies;
    *   - otherwise the generic page, with no client's theme and no link.
    * A `redirect_uri` is never taken from anything that is not checked: a seal's is validated first, and a cookie's was when it was issued. */
  private def expiredPage(request: Request, known: Known): ZIO[Env, Throwable, Response] =
    for
      render <- ZIO.service[ConversationRenderService]
      validated <- known match
        case Known.Validated(authorizeRequest) => ZIO.some(authorizeRequest)
        case Known.Sealed(params) =>
          ZIO.serviceWithZIO[AuthorizeRequestParser](_.validate(params.view.mapValues(Chunk.fromIterable).toMap, request)).option
        case Known.Unopened => ZIO.none
      cookie <- known match
        case Known.Unopened =>
          ZIO.serviceWith[CoreConfig](_.security.conversationCookieSecret).map: secret =>
            request.cookie(ConversationCookie.name).flatMap(cookie => ConversationCookie.parse(cookie.content, secret).toOption)
        case _ => ZIO.none
      response <- (validated, cookie) match
        case (Some(authorizeRequest), _) =>
          render.renderExpired(
            authorizeRequest.clientId,
            authorizeRequest.redirectUri.encode,
            authorizeRequest.state.map(identity[String]),
            authorizeRequest.responseMode,
            UiLocales.resolve(request, hints = authorizeRequest.uiLocales.getOrElse(Nil)),
          )
        case (None, Some(cookie)) =>
          render.renderExpired(cookie.clientId, cookie.redirectUri, cookie.state, cookie.effectiveResponseMode, UiLocales.resolve(request))
        case (None, None) => render.renderExpiredUnknown(UiLocales.resolve(request))
    yield response

  /** What the id of a seal of the purpose `handoff` (a sign-in, a submission or an address) is recorded under in the store of client assertions,
    * which is a set of values taken once until they expire and nothing more. No client id has a space, so no assertion of a client shares the name. */
  private val HandedSeals = "cell handoff"

  /** Records the id of a seal that was opened, for as long as the seal could still be opened. `false` when it was recorded before. */
  private def recordTaken[A](namespace: String, opened: CellHandoff.Opened[A]): ZIO[ClientAssertionRepository, Throwable, Boolean] =
    ZIO.serviceWithZIO[ClientAssertionRepository](_.recordIfAbsent(clientId = namespace, jti = opened.jti, expiresAt = opened.expiresAt))

  /** A login and password, or a passkey with no address typed, that another cell took for a user this cell holds
    * (`CellHandoff`, versolauth/versola#1048): the first cell answered the POST with a `307` here, and this is the
    * browser repeating it. The request starts as at `/authorize` and the submission is checked in the conversation it
    * starts, so the person is not asked twice.
    *
    * The seal is what stands in for the CSRF token of a conversation this cell never had. It is refused unless the
    * browser presents the conversation cookie it was sealed with (the first cell's, which a page of another site cannot
    * put there), and it is taken once, so a passkey assertion that was captured is not good a second time.
    *
    * A script's submit (`submitInline`) follows the `307` with `fetch` and ends up here: an answer that is not JSON is written as the page,
    * which the page of [[handoffRefused]] is, so a refused seal ends on it and not on a blank one.
    */
  val handedSubmissionRoute: Route[Env, Throwable] =
    Method.POST / "challenge" / "handoff" -> handler { (request: Request) =>
      expiring:
        handedIn[CellHandoff.Payload, CellHandoff.Submission](
          request,
          taken = HandedSeals,
          handed = false,
          open = ZIO.serviceWithZIO[CellHandoff](_.open(presented(request))),
          params = _.params,
          superseded = _.superseded,
          accepts = opened =>
            for
              submission <- opened.payload.submission.toRight(CellHandoff.Refused.NotASubmission)
              _ <- Either.cond(
                request.cookie(ConversationCookie.name).exists(cookie => CellHandoff.sameCookie(submission, cookie.content)),
                (),
                CellHandoff.Refused.AnotherBrowser,
              )
            yield submission,
        ): (submission, authId, clientId, started) =>
          ConversationController.handed(request, authId, clientId, submission.passkeyRequest).map(withStartedCookie(_, started))
    }

  /** What a registration's seal is recorded under in the store of client assertions, apart from the submissions'. */
  private val HandedRegistrations = "cell registration"

  /** A registration another cell verified and sealed for this one, which takes users (`CellHandoff.sealRegistration`,
    * versolauth/versola#1052): the browser arrives by the redirect of the cell where the code was typed. The seal is refused
    * unless it is this cell's to open, for a registration, unexpired, and the browser presents the conversation cookie it was
    * sealed with; it is taken once. The authorization request inside is validated as any other and starts a conversation, in
    * which the credential step is already passed and the user is registered by the ordinary path
    * (`ConversationRouter.submitRegistered`).
    *
    * With no handoff cookie and the conversation cookie, as for [[handoffRoute]]: `303 /challenge`, the conversation this cell started
    * when it took the seal.
    */
  val registeredRoute: Route[Env, Throwable] =
    Method.GET / "challenge" / "registration" -> handler { (request: Request) =>
      expiring:
        if resumes(request) then resumeResponse
        else
          handedIn[CellHandoff.RegistrationPayload, CellHandoff.Registered](
            request,
            taken = HandedRegistrations,
            handed = true,
            open = ZIO.serviceWithZIO[CellHandoff](_.openRegistration(presented(request))),
            params = _.params,
            superseded = _.superseded,
            accepts = opened =>
              for
                _ <- Either.cond(
                  request.cookie(ConversationCookie.name).exists(cookie => CellHandoff.sameCookie(opened.payload.cookie, cookie.content)),
                  (),
                  CellHandoff.Refused.AnotherBrowser,
                )
                registered <- opened.payload.registered.toRight(CellHandoff.Refused.Forged)
              yield registered,
          ): (registered, authId, clientId, started) =>
            ConversationController.registered(request, authId, clientId, registered).map(withStartedCookie(_, started))
    }

  /** The cookie of the conversation this cell started, unless the answer already ends it. */
  private def withStartedCookie(response: Response, started: Response): Response =
    val ended = response.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name)
    if ended then response else started.headers(Header.SetCookie).foldLeft(response)((r, cookie) => r.addHeader(cookie))

  val getAuthorizeRoute = authorize(Method.GET)
  val postAuthorizeRoute = authorize(Method.POST)

  def authorize(method: Method): Route[Env, Throwable] =
    method / "authorize" -> handler { (request: Request) =>
      answered:
        for
          parser <- ZIO.service[AuthorizeRequestParser]
          parsedRequest <- parser.parse(request)
          // A pushed request was consumed by the parse and cannot be sent again: its session cookie is read as no session instead.
          follow = followsMoved(request) && !pushed(request)
          response <- authorizeAnd(parsedRequest, pushed(request), followMoved = follow)((_, started) => ZIO.succeed(started))
          answer <- withHomeCookie(request, response)
        yield answer
    }

  /** Whether an edge in front of this cell will send the request again to the cell a `421 moved` names ([[MovedReplay]]). */
  private def followsMoved(request: Request): Boolean =
    request.headers.get(MovedReplay.Header).contains(MovedReplay.Value)

  /** The first time the browser presents the cookie of a session that moved here with its user, it is given the same session under this
    * cell's routing key (see [[SessionService.homeCookie]]), so that its next request is sent here and not to the cell the session left. */
  private def withHomeCookie(request: Request, response: Response): ZIO[SessionService, Throwable, Response] =
    request.cookie(SessionCookie.name) match
      case None => ZIO.succeed(response)
      case Some(presented) =>
        ZIO.serviceWithZIO[SessionService](_.homeCookie(presented.content)).map:
          case Some(cookie) if !response.headers(Header.SetCookie).exists(_.value.name == SessionCookie.name) => response.addCookie(cookie)
          case _ => response

  /** The answer to an authorization request that failed: a `400` where there is no client to tell, the client's redirect
    * URI with the error where there is. */
  private def answered[R](result: ZIO[R, Throwable | Error, Response]) =
    result
      .catchSome {
        case Error.BadRequest =>
          AuthMetrics.authorizeError("invalid_request") *>
            auditFailure("invalid_request", None) *>
            (Observability.setError("invalid_request", Some(Error.BadRequest.description))
              .as(Response.badRequest(Error.BadRequest.description)))

        case error: Error.InvalidRequestObject =>
          // RFC 9101 §6.2: an object that fails verification must be reported as
          // `invalid_request_object`, not as an undifferentiated 400 -- that is the only
          // thing that lets a client tell this apart from Error.BadRequest above.
          AuthMetrics.authorizeError(Error.InvalidRequestObject.error) *>
            auditFailure(error.error, None) *>
            (Observability.setError(error.error, error.logDescription)
              .as(Response.json(
                AuthorizeErrorResponse(Error.InvalidRequestObject.error, Error.InvalidRequestObject.description).toJson,
              ).status(Status.BadRequest)))

        case error: Error.RedirectError =>
          for
            config <- ZIO.service[CoreConfig]
            responseService <- ZIO.service[AuthorizationResponseService]
            _ <- AuthMetrics.authorizeError(error.error.toString)
            _ <- Observability.setError(error.error, Some(error.errorDescription))
            _ <- auditFailure(error.error.toString, Some(error.clientId))
            redirect <- responseService.redirect(
              error.clientId,
              error.uri,
              error.responseMode,
              error.errorParams(config.jwt.issuer),
            )
          yield Response.seeOther(redirect)
      }

  /** RFC 9126 §4: a pushed request is redeemed at `/authorize` by its `request_uri`. */
  private def pushed(request: Request): Boolean = request.url.queryParams.hasQueryParam("request_uri")

  /** `authorize.request`, failed: the request never became a conversation. Anyone can send one, so it is counted per client, address and
    * reason and written once a minute with `count` (see `ClientAuthFailures`). What the request asked for is not known when it did not
    * parse, so the details name only whether it was pushed. */
  private def auditFailure(reason: String, clientId: Option[String]): ZIO[ClientAuthFailures, Nothing, Unit] =
    ZIO.foreachDiscard(clientId)(Observability.setClientId) *>
      ZIO.serviceWithZIO[ClientAuthFailures](
        _.refused(
          kind = AuthAuditKinds.AuthorizeRequest,
          outcome = AuditOutcome.failure,
          clientId = clientId,
          reason = reason,
          details = AuthAuditDetails.AuthorizeRequest(
            responseType = Nil,
            scope = Nil,
            resource = Nil,
            prompt = Nil,
            acrValues = Nil,
            par = false,
            count = None,
          ),
        ),
      )

  /** `authorize.request`, succeeded: a conversation was started or a code issued silently. It is every sign-in's first line. */
  private def auditSuccess(request: AuthorizeRequest, par: Boolean): ZIO[AuditEvents, AuditUnavailableException.type, Unit] =
    ZIO.serviceWithZIO[AuditEvents](
      _.log(
        AuditDraft(
          kind = AuthAuditKinds.AuthorizeRequest,
          outcome = AuditOutcome.success,
          reason = None,
          actor = Some((AuthActors.client, Some(request.clientId))),
          userId = None,
          target = None,
          details = AuthAuditDetails.AuthorizeRequest(
            responseType = request.responseType.toList.map(_.toString).sorted,
            scope = request.scope.toList.map(_.toString).sorted,
            resource = request.resources.map(_.toString),
            prompt = request.prompt.toList.map(_.toString).sorted,
            acrValues = request.acrValues.toList.flatMap(_.toList).map(_.toString),
            par = par,
            count = None,
          ),
        ),
      ),
    ).unit

  private def authorizeAndRedirect(request: AuthorizeRequest, par: Boolean) =
    authorizeAnd(request, par)((_, started) => ZIO.succeed(started))

  /** @param handed the request was handed here by another cell, which has chosen where the address goes
    * @param onStarted what answers a request that started a conversation, given its id and the redirect to its first
    *   step, which carries its cookie
    */
  private def authorizeAnd[R](request: AuthorizeRequest, par: Boolean, handed: Boolean = false, followMoved: Boolean = false)(
      onStarted: (AuthId, Response) => ZIO[R, Throwable, Response],
  ) =
    for
      authService <- ZIO.service[AuthorizeEndpointService]
      configService <- ZIO.service[OAuthConfigurationService]
      responseService <- ZIO.service[AuthorizationResponseService]
      config <- ZIO.service[CoreConfig]
      authConversationTtl <- configService.getAuthConversationTtl(request.clientId)
      started = (current: AuthorizeRequest) =>
        (if handed then authService.authorizeHanded(current) else authService.authorize(current)).tap(AuthMetrics.authorizeOutcome)
      // With no edge in front to send the request again to the cell a moved session went to, the cookie is read as no session at all (below).
      first <- started(request)
      answered <- first match
        case AuthorizeResponse.SessionMoved(_) if !followMoved => started(request.copy(sessionId = None))
        case other => ZIO.succeed(other)
      // A request sent on to the cell its session moved to is recorded there, by the cell that answers it.
      audited = answered match
        case AuthorizeResponse.SessionMoved(_) => ZIO.unit
        case _ => auditSuccess(request, par)
      response <- audited.as(answered).flatMap:
        case AuthorizeResponse.Authorized(code, idToken) =>
          responseService.redirect(
            request.clientId,
            request.redirectUri,
            request.responseMode,
            AuthorizeRedirect.successParams(AuthorizationCode.present(code), request.state, idToken, config.jwt.issuer),
          ).map(Response.seeOther)

        // No cookie: the conversation this cell started is over, the home cell starts its own.
        case AuthorizeResponse.HandedOff(seal) =>
          ZIO.succeed(Response.seeOther(CellHandoff.location).addCookie(HandoffCookie(seal, CellHandoff.Lifetime)))

        // The session cookie names a session that moved with its user (versolauth/versola#1051). The cookie is the secret this is answered for: no
        // request without a valid one is told where a user is. An edge in front sends the request again to the cell named, once. With none in
        // front, a browser cannot follow a 421, so the request was run again as if it carried no session (above) and starts a new sign-in, as
        // one with an unknown cookie does.
        case AuthorizeResponse.SessionMoved(cell) =>
          if followMoved then
            Observability.setError("moved") *> AuthMetrics.movedAnswered("authorize") *>
              ZIO.succeed(DepartureResponses.moved(cell).addHeader(Header.CacheControl.NoStore))
          else ZIO.fail(IllegalStateException("a moved session was not read as no session"))

        case AuthorizeResponse.Initialize(authId) =>
          onStarted(
            authId,
            Response.seeOther(URL.root / "challenge")
              .addCookie(
                ConversationCookie.responseCookie(
                  ConversationCookie(
                    authId,
                    request.clientId,
                    redirectUri = request.redirectUri.encode,
                    state = request.state,
                    responseMode = Some(request.responseMode),
                    useFragment = None,
                  ),
                  authConversationTtl,
                  config.security.conversationCookieSecret,
                  config.cellId,
                ),
              ),
          )
    yield response
