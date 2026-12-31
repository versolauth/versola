package versola.oauth.authorize

import versola.audit.AuditSupport.*
import versola.audit.{AuditSupport, AuthActors, AuthAuditDetails, AuthAuditKinds, ClientAuthFailures}
import versola.oauth.AuthMetrics
import versola.oauth.authorize.model.{AuthorizeErrorResponse, AuthorizeRequest, AuthorizeResponse, Error, ResponseTypeEntry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.conversation.ConversationRouter
import versola.oauth.conversation.model.{AuthId, ConversationRecord}
import versola.oauth.handoff.{CellHandoff, CellRegistry, HandoffDirective}
import versola.oauth.model.{AuthorizationCode, ConversationCookie, SessionCookie}
import versola.oauth.session.SessionService
import versola.user.move.DepartureResponses
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome, AuditUnavailableException}
import versola.util.http.{Controller, MovedReplay, Observability}
import versola.util.{ClientIp, CoreConfig, Email, Phone, RoutingKey}
import zio.*
import zio.http.*
import zio.json.*
import zio.prelude.NonEmptySet
import zio.telemetry.opentelemetry.tracing.Tracing

object AuthorizeEndpointController extends Controller:
  type Env = Tracing & AuthorizeRequestParser & AuthorizeEndpointService & AuthorizationResponseService &
    OAuthConfigurationService & CoreConfig & AuditEvents & ClientAuthFailures & CellHandoff & CellRegistry & ConversationRouter &
    SessionService

  def routes: Routes[Env, Throwable] = Routes(
    getAuthorizeRoute,
    postAuthorizeRoute,
  )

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
          // The address the tenant's header names, which a seal carries to the cell that takes the sign-in: the request that cell is posted has edge's own.
          ipHeader <- ZIO.serviceWithZIO[OAuthConfigurationService](_.getIpHeader(parsedRequest.clientId))
          response <- authorizeAnd(
            request = parsedRequest,
            par = pushed(request),
            origin = Origin.Browser(followMoved = follow, forwarded = HandoffDirective.forwarded(request)),
            ip = ClientIp.fromRequest(request, ipHeader),
          )((_, started) => ZIO.succeed(started))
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
  private[authorize] def answered[R](result: ZIO[R, Throwable | Error, Response]) =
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

  /** Where a request to `/authorize` came from. */
  private[authorize] enum Origin:
    /** The client's browser, directly or through an edge.
      *
      * @param followMoved an edge in front sends the request again to the cell a `421 moved` names ([[MovedReplay]])
      * @param forwarded the edge makes the second hop of a handoff ([[HandoffDirective.forwarded]]); only then is the answer to a request that
      *   belongs to another cell a directive, and not the client's `temporarily_unavailable`
      */
    case Browser(followMoved: Boolean, forwarded: Boolean)

    /** Handed here by another cell, which has chosen where the address goes. */
    case Handed

  /** @param origin where the request came from
    * @param ip the address of the client by the tenant's header, which a seal made for this request carries to the cell that takes it
    * @param onStarted what answers a request that started a conversation, given its id and the redirect to its first
    *   step, which carries its cookie
    */
  private[authorize] def authorizeAnd[R](
      request: AuthorizeRequest,
      par: Boolean,
      origin: Origin,
      ip: Option[String],
  )(
      onStarted: (AuthId, Response) => ZIO[R, Throwable, Response],
  ) =
    val handed = origin == Origin.Handed
    val (followMoved, forwarded) = origin match
      case Origin.Browser(followMoved, forwarded) => (followMoved, forwarded)
      case Origin.Handed => (false, false)
    for
      authService <- ZIO.service[AuthorizeEndpointService]
      configService <- ZIO.service[OAuthConfigurationService]
      responseService <- ZIO.service[AuthorizationResponseService]
      config <- ZIO.service[CoreConfig]
      authConversationTtl <- configService.getAuthConversationTtl(request.clientId)
      registry <- ZIO.service[CellRegistry]
      started = (current: AuthorizeRequest) =>
        (if handed then authService.authorizeHanded(current) else authService.authorize(current)).tap(AuthMetrics.authorizeOutcome)
      // With no edge in front to send the request again to the cell a moved session went to, the cookie is read as no session at all (below).
      first <- started(request)
      // A `Left` is the answer already: the directive of a request that is handed to another cell.
      handled <- first match
        case AuthorizeResponse.SessionMoved(_) if !followMoved => started(request.copy(sessionId = None)).map(Right(_))
        // The session lives in another cell, which this one hands the request to (purpose `sso`) if an edge makes the second hop and central lists the
        // cell. Otherwise it is read as no session, which is what an unknown cookie is, and the sign-in goes on here.
        case AuthorizeResponse.SessionElsewhere(cell) =>
          val signIn = started(request.copy(sessionId = None, sessionCell = None)).map(Right(_))
          // The one cell is asked for, only here: the table of every cell is not made for a request that has no session elsewhere.
          registry.find(cell).flatMap:
            // A session of a cell central does not list is read as no session, as before; it is counted so that an operator can see it happen.
            case None => AuthMetrics.handoffCellUnknown(CellHandoff.Purpose.Sso.wire) *> signIn
            case Some(_) if !forwarded => AuthMetrics.handoffUnforwarded(CellHandoff.Purpose.Sso.wire) *> signIn
            case Some(_) =>
              sealFor(
                purpose = CellHandoff.Purpose.Sso,
                home = cell,
                params = request.parameters,
                pushed = par,
                conversation = None,
                ip = ip,
              ).flatMap:
                // A request that goes wrong on the second hop has no page to return to (`prompt=none` in a hidden frame, for one): the client is told, as for any request
                // that started at `/authorize`.
                case Some(seal) =>
                  unavailableRedirect(request).map(redirect =>
                    Left(HandoffDirective.response(cell = cell, seal = seal, replay = false, fallback = Some(redirect.encode))),
                  )
                case None => signIn
        // The address the request named is a user of another cell: the request is sealed for it, and the edge makes the second hop.
        case AuthorizeResponse.HandedOff(home, credential, authId, conversation) =>
          auditSuccess(request, par) *>
            handOffAuthorize(request, par, forwarded, home, credential, authId, conversation, ip).map(Left(_))
        case other => ZIO.succeed(Right(other))
      response <- handled match
        case Left(directive) => ZIO.succeed(directive)
        case Right(answered) => respond(request, par, followMoved, answered, authConversationTtl, config, responseService)(onStarted)
    yield response

  private def respond[R](
      request: AuthorizeRequest,
      par: Boolean,
      followMoved: Boolean,
      answered: AuthorizeResponse,
      authConversationTtl: Duration,
      config: CoreConfig,
      responseService: AuthorizationResponseService,
  )(
      onStarted: (AuthId, Response) => ZIO[R, Throwable, Response],
  ): ZIO[AuditEvents & R, Throwable, Response] =
    // A request sent on to the cell its session moved to is recorded there, by the cell that answers it.
    val audited = answered match
      case AuthorizeResponse.SessionMoved(_) => ZIO.unit
      case _ => auditSuccess(request, par)
    audited.as(answered).flatMap:
      case AuthorizeResponse.Authorized(code, idToken) =>
        responseService.redirect(
          request.clientId,
          request.redirectUri,
          request.responseMode,
          AuthorizeRedirect.successParams(AuthorizationCode.present(code), request.state, idToken, config.jwt.issuer),
        ).map(Response.seeOther)

      case _: (AuthorizeResponse.HandedOff | AuthorizeResponse.SessionElsewhere) =>
        ZIO.fail(IllegalStateException("a handoff was not answered with its directive"))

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

  /** The seal for `home`, or none when this cell has no key to sign with: nothing can be handed over then, which is recorded as `handoff_key_missing`
    * and left to the caller to answer. */
  private def sealFor(
      purpose: CellHandoff.Purpose,
      home: RoutingKey.CellId,
      params: Map[String, List[String]],
      pushed: Boolean,
      conversation: Option[ConversationRecord],
      ip: Option[String],
  ): ZIO[CellHandoff & OAuthConfigurationService, Throwable, Option[String]] =
    ZIO.serviceWithZIO[OAuthConfigurationService](_.find(ClientId(params.get("client_id").flatMap(_.headOption).getOrElse("")))).flatMap: client =>
      val exact = CellHandoff.withRegisteredRedirect(params, client.fold(Set.empty[String])(_.redirectUris))
      sealWith(purpose, home, exact, pushed, conversation, ip)

  private def sealWith(
      purpose: CellHandoff.Purpose,
      home: RoutingKey.CellId,
      params: Map[String, List[String]],
      pushed: Boolean,
      conversation: Option[ConversationRecord],
      ip: Option[String],
  ): ZIO[CellHandoff, Throwable, Option[String]] =
    ZIO.serviceWithZIO[CellHandoff](
      _.seal(
        CellHandoff.Sealing(
          to = home,
          purpose = purpose,
          params = params,
          pushed = pushed,
          uiLocale = None,
          inline = false,
          cookie = None,
          body = None,
          passkeyRequest = None,
          registered = None,
          conversation = conversation,
          ip = ip,
        ),
      ),
    ).map(Some(_)).catchSome:
      case noKey: CellHandoff.NoKey => Observability.setError("handoff_key_missing", Some(noKey.getMessage)).as(None)

  /** The redirect to the client with `error=temporarily_unavailable`: what a request that started at `/authorize` is answered with when it cannot be handed to
    * the cell it belongs to, and what an edge that cannot make the second hop answers with ([[HandoffForward.Directive.fallback]]). */
  private def unavailableRedirect(request: AuthorizeRequest): ZIO[AuthorizationResponseService & CoreConfig, Throwable, URL] =
    val unavailable = Error.TemporarilyUnavailable(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode)
    for
      config <- ZIO.service[CoreConfig]
      responseService <- ZIO.service[AuthorizationResponseService]
      redirect <-
        responseService.redirect(unavailable.clientId, unavailable.uri, unavailable.responseMode, unavailable.errorParams(config.jwt.issuer))
    yield redirect

  /** The answer to a request whose `login_hint` is an address of a user of another cell. The client's own `error=temporarily_unavailable`, as the
    * redirect the edge answers with when it cannot hand the sign-in over ([[HandoffForward.Directive.fallback]]); and the answer itself, where no
    * edge makes the second hop (counted as `auth_handoff_unforwarded_total`) or this cell has no key to seal with. The conversation this cell
    * started was never given to a browser, and is ended with the handoff. */
  private def handOffAuthorize(
      request: AuthorizeRequest,
      par: Boolean,
      forwarded: Boolean,
      home: RoutingKey.CellId,
      credential: Either[Email, Phone],
      authId: AuthId,
      conversation: ConversationRecord,
      ip: Option[String],
  ): ZIO[CellHandoff & ConversationRouter & AuthorizationResponseService & CoreConfig & OAuthConfigurationService, Throwable, Response] =
    for
      redirect <- unavailableRedirect(request)
      // the failed outcome is the closed code set where the decision was made (handoff_unforwarded, handoff_key_missing), not the client's error; the
      // conversation this request started was never given to a browser, so it is ended here as it is when the request is handed
      refuse = ZIO.serviceWithZIO[ConversationRouter](_.end(authId, conversation)) *> ZIO.succeed(Response.seeOther(redirect))
      response <-
        if !forwarded then
          AuthMetrics.handoffUnforwarded(CellHandoff.Purpose.Authorize.wire) *> Observability.setError("handoff_unforwarded") *> refuse
        else
          sealFor(
            purpose = CellHandoff.Purpose.Authorize,
            home = home,
            params = CellHandoff.paramsOf(conversation, Some(credential)),
            pushed = par,
            conversation = Some(conversation),
            ip = ip,
          ).flatMap:
            case None => refuse
            case Some(seal) =>
              ZIO.serviceWithZIO[ConversationRouter](_.end(authId, conversation)) *>
                ZIO.succeed(HandoffDirective.response(cell = home, seal = seal, replay = false, fallback = Some(redirect.encode)))
    yield response
