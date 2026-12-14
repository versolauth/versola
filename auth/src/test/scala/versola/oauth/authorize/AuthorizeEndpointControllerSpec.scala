package versola.oauth.authorize

import org.scalamock.stubs.Stub
import versola.audit.{AuthActors, AuthAudit, AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents, ClientAuthFailures, ImmediateClientAuthFailures}
import versola.auth.TestEnvConfig
import versola.auth.model.Password
import versola.oauth.authorize.model.Prompt
import versola.oauth.authorize.model.{AuthorizeRequest, AuthorizeResponse, Error, ResponseMode, ResponseTypeEntry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{AuthMethodRef, ClientId, PassedFactorRecord, ScopeToken, TenantId}
import versola.oauth.conversation.model.AuthId
import versola.oauth.conversation.{
  ConversationRenderService,
  ConversationResult,
  ConversationRouter,
  ConversationRouterSpec,
  LoginPasswordSubmission,
  PasskeyAssertionSubmission,
}
import versola.oauth.handoff.{CellHandoff, CellInfo, CellRegistry}
import versola.oauth.model.{AuthorizationCode, CodeChallenge, CodeChallengeMethod, ConversationCookie, SessionCookie}
import versola.oauth.session.SessionService
import versola.oauth.session.model.{PublicSessionId, SessionId, SupersededSession}
import versola.user.model.{Login, UserId}
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.{HandoffForward, MovedReplay, NoopTracing, Observability}
import versola.util.{Email, Phone, RoutingKey, UnitSpecBase}
import zio.*
import zio.http.*
import zio.json.*
import zio.logging.LogFilter
import zio.logging.LogFormat.{cause, label, level, line, logAnnotation, quoted, space}
import zio.metrics.{Metric, MetricLabel}
import zio.prelude.NonEmptySet
import zio.test.*

import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue

object AuthorizeEndpointControllerSpec extends UnitSpecBase:

  val clientId = ClientId("test-client")
  val redirectUri = URL.decode("https://example.com/callback").toOption.get
  val authId = AuthId(UUID.fromString("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
  val authCode = AuthorizationCode(Array.fill(16)(1.toByte))
  val config = TestEnvConfig.coreConfig

  val baseRequest: AuthorizeRequest = AuthorizeRequest(
    clientId = clientId,
    redirectUri = redirectUri,
    scope = Set(ScopeToken("openid")),
    state = None,
    codeChallenge = Some(CodeChallenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")),
    codeChallengeMethod = Some(CodeChallengeMethod.S256),
    responseType = NonEmptySet(ResponseTypeEntry.Code),
    responseMode = ResponseMode.Query,
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    userAgent = None,
    userAgentCookie = None,
    prompt = Set.empty,
    maxAge = None,
    acrValues = None,
    sessionId = None,
    loginHint = None,
    idTokenHint = None,
    resources = Nil,
    authorizationDetails = None,
    dpopJkt = None,
    ip = None,
    sessionCell = None,
  )

  case class Services(
      parser: Stub[AuthorizeRequestParser],
      authService: Stub[AuthorizeEndpointService],
      configService: Stub[OAuthConfigurationService],
      handoff: Stub[CellHandoff],
      registry: Stub[CellRegistry],
      router: Stub[ConversationRouter],
      sessions: Stub[SessionService],
  )

  def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Services => UIO[Unit] = _ => ZIO.unit,
      verify: Response => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
      verifyAudit: List[AuditDraft] => TestResult = _ => assertCompletes,
      audit: CapturingAuditEvents = CapturingAuditEvents.shared(),
      verifyServices: Services => TestResult = _ => assertCompletes,
      verifyLogs: List[String] => TestResult = _ => assertCompletes,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        parser = stub[AuthorizeRequestParser]
        authService = stub[AuthorizeEndpointService]
        configService = stub[OAuthConfigurationService]
        handoff = stub[CellHandoff]
        registry = stub[CellRegistry]
        router = stub[ConversationRouter]
        sessions = stub[SessionService]
        responseService = AuthorizationResponseService.Impl(config, configService, TestEnvConfig.jwksService)
        tracing <- NoopTracing.layer.build
        services = Services(parser, authService, configService, handoff, registry, router, sessions)
        _ <- registry.all.succeedsWith(Nil)
        _ <- configService.find.succeedsWith(None)
        _ <- TestClient.addRoutes(
          Observability.middleware(Observability.handleErrors(AuthorizeEndpointController.routes))
            .provideEnvironment(
              ZEnvironment(parser) ++
                ZEnvironment(authService) ++
                ZEnvironment(configService) ++
                ZEnvironment[AuthorizationResponseService](responseService) ++
                ZEnvironment(config) ++
                ZEnvironment[AuditEvents](audit) ++
                ZEnvironment[ClientAuthFailures](ImmediateClientAuthFailures(audit)) ++
                ZEnvironment[CellHandoff](handoff) ++
                ZEnvironment[CellRegistry](registry) ++
                ZEnvironment(router) ++
                ZEnvironment(sessions) ++
                tracing,
            ),
        )
        _ <- setup(services)
        response <- client.batched(request)
        verifyResult <- verify(response)
        drafts <- audit.recorded
        logs <- ZTestLogger.logOutput.map(_.map(entry => entry.call(loggedFormat.toJsonLogger)).toList)
      yield assertTrue(response.status == expectedStatus) && verifyResult && verifyAudit(drafts) && verifyServices(services) && verifyLogs(logs)
    }.provideSomeLayer(TestClient.layer ++ ZTestLogger.default) @@ TestAspect.silentLogging

  /** The log lines of a request, rendered with what carries its outcome: the error it was recorded with and the cause of an unexpected failure. */
  private val loggedFormat =
    List(
      label("message", quoted(line)),
      (space + label("stack_trace", cause)).filter(LogFilter.causeNonEmpty),
      logAnnotation(Observability.error),
    ).reduce(_ |-| _)

  private val otherCell = RoutingKey.CellId.parse("kz-2").toOption.get
  private val hintedEmail = Email("user@example.com")

  /** The request as an edge that makes the second hop of a handoff forwards it. */
  private def forwarded(request: Request): Request = request.addHeader(Header.Custom(HandoffForward.Header, HandoffForward.Value))

  /** A request at `/authorize` that the parser reads as `request_` and the service answers as `setup` says. */
  private def handoffCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Services => UIO[Unit],
      request_ : AuthorizeRequest = baseRequest,
      verify: Response => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
      verifyServices: Services => TestResult = _ => assertCompletes,
      verifyLogs: List[String] => TestResult = _ => assertCompletes,
  ) =
    controllerTestCase(
      description = description,
      request = request,
      expectedStatus = expectedStatus,
      setup = services =>
        services.parser.parse.succeedsWith(request_) *> services.configService.getAuthConversationTtl.succeedsWith(
          zio.Duration.fromSeconds(900),
        ) *> services.configService.getIpHeader.succeedsWith("X-Real-IP") *>
          setup(services),
      verify = verify,
      verifyServices = verifyServices,
      verifyLogs = verifyLogs,
    )

  val spec = suite("AuthorizeEndpointController")(
    // versolauth/versola#1051: the session cookie names a session that moved to another cell with its user.
    suite("a session that moved with its user")(
      controllerTestCase(
        description = "is answered 421 moved with the cell, never cached, when an edge in front will send the request again; nothing is started",
        request = Request.get(URL.root / "authorize").addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.MisdirectedRequest,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest.copy(sessionId = Some(SessionId(Array.fill(32)(1.toByte)))))
            _ <- services.configService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.SessionMoved("kz-2"))
          yield (),
        verify = resp =>
          resp.body.asString.map(body =>
            assertTrue(
              body == """{"error":"moved","cell":"kz-2"}""",
              resp.header(Header.CacheControl).isDefined,
              resp.header(Header.SetCookie).isEmpty,
              resp.header(Header.Location).isEmpty,
            ),
          ),
        verifyServices = services => assertTrue(services.authService.authorize.calls.size == 1),
      ),
      controllerTestCase(
        description = "with no edge in front is a new sign-in, as for an unknown cookie: the request is run again as if it carried no session",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest.copy(sessionId = Some(SessionId(Array.fill(32)(1.toByte)))))
            _ <- services.configService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ = services.authService.authorize.returns:
              case request if request.sessionId.isDefined => ZIO.succeed(AuthorizeResponse.SessionMoved("kz-2"))
              case _ => ZIO.succeed(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp =>
          ZIO.succeed(
            assertTrue(
              resp.header(Header.Location).exists(_.url.path.encode.contains("challenge")),
              resp.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name),
            ),
          ),
        verifyServices = services => assertTrue(services.authService.authorize.calls.map(_.sessionId.isDefined) == List(true, false)),
      ),
      controllerTestCase(
        description = "is a new sign-in too for a pushed request, which was consumed and cannot be sent again, even with the header",
        request = Request.get((URL.root / "authorize").addQueryParam("request_uri", "urn:ietf:params:oauth:request_uri:abc"))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest.copy(sessionId = Some(SessionId(Array.fill(32)(1.toByte)))))
            _ <- services.configService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ = services.authService.authorize.returns:
              case request if request.sessionId.isDefined => ZIO.succeed(AuthorizeResponse.SessionMoved("kz-2"))
              case _ => ZIO.succeed(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp => ZIO.succeed(assertTrue(resp.status == Status.SeeOther)),
        verifyServices = services => assertTrue(services.authService.authorize.calls.map(_.sessionId.isDefined) == List(true, false)),
      ),
      controllerTestCase(
        description = "no 421 is answered for a request with no session that moved: the header alone changes nothing",
        request = Request.get(URL.root / "authorize").addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp => ZIO.succeed(assertTrue(resp.header(Header.Location).exists(_.url.path.encode.contains("challenge")))),
      ),
      controllerTestCase(
        description = "the browser is given the session under this cell's routing key the first time it presents the cookie of another cell",
        request = Request.get(URL.root / "authorize")
          .addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request(SessionCookie.name, "v1.kz-1.abc.def")))),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
            _ <- services.sessions.homeCookie.succeedsWith(
              Some(SessionCookie(SessionId(Array.fill(32)(1.toByte)), 1.hour, config.security.sessionCookieSecret, config.cellId)),
            )
          yield (),
        verify = resp =>
          ZIO.succeed(
            assertTrue(
              resp.headers(Header.SetCookie).count(_.value.name == SessionCookie.name) == 1,
              resp.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name),
            ),
          ),
        verifyServices = services => assertTrue(services.sessions.homeCookie.calls == List("v1.kz-1.abc.def")),
      ),
      controllerTestCase(
        description = "no session cookie is made when this cell holds no such session, and none when the request carries no session cookie",
        request = Request.get(URL.root / "authorize")
          .addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request(SessionCookie.name, "v1.kz-1.abc.def")))),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
            _ <- services.sessions.homeCookie.succeedsWith(None)
          yield (),
        verify = resp => ZIO.succeed(assertTrue(!resp.headers(Header.SetCookie).exists(_.value.name == SessionCookie.name))),
      ),
    ),
    suite("GET /authorize")(
      controllerTestCase(
        description = "returns BadRequest when parser fails with BadRequest",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.BadRequest,
        setup = _.parser.parse.failsWith(Error.BadRequest),
        verify = resp =>
          resp.body.asString.map(body => assertTrue(body.contains(Error.BadRequest.description))),
      ),
      controllerTestCase(
        description = "returns invalid_request_object in the body when the request object fails verification",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.BadRequest,
        setup = _.parser.parse.failsWith(Error.InvalidRequestObject("jti replayed")),
        verify = resp =>
          resp.body.asString.map(body =>
            assertTrue(body.contains(s"\"error\":\"${Error.InvalidRequestObject.error}\"")),
          ),
      ),
      controllerTestCase(
        description = "redirects to /challenge and sets cookie on Initialize response",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.path.encode.contains("challenge")),
            resp.header(Header.SetCookie).isDefined,
          )),
      ),
      controllerTestCase(
        description = "a plain /authorize with a login hint does not take the handed path",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest.copy(loginHint = Some(Left(versola.util.Email("user@example.com")))))
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verifyServices = services => assertTrue(services.authService.authorizeHanded.calls.isEmpty, services.authService.authorize.calls.size == 1),
      ),
      controllerTestCase(
        // The redirect carries the code the way the token endpoint reads it back: as the routed
        // string when it was issued under a cell, with the key no client is expected to strip.
        description = "places a code issued under a cell on the redirect with its routing key",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(
              AuthorizeResponse.Authorized(AuthorizationCode.issue(Some(TestEnvConfig.cellId), Array.fill(32)(1.toByte)), None),
            )
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.encode.contains(s"code=v1.${TestEnvConfig.cellId}.")),
          )),
      ),
      controllerTestCase(
        description = "redirects to redirect_uri with code on Authorized response",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Authorized(authCode, None))
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.encode.startsWith("https://example.com/callback")),
            resp.header(Header.Location).exists(_.url.encode.contains("code=")),
          )),
      ),
    ),
    // versolauth/versola#557: a sign-in that belongs to another cell is handed to it by the edge that forwards the request.
    suite("a sign-in that belongs to another cell")(
      handoffCase(
        description =
          "an address in login_hint that another cell holds is sealed for it and answered to the forwarding edge as a 421 directive with the client's redirect as the fallback",
        request = forwarded(Request.get(URL.root / "authorize")),
        expectedStatus = Status.MisdirectedRequest,
        setup = services =>
          services.authService.authorize.succeedsWith(AuthorizeResponse.HandedOff(
            otherCell,
            Left(hintedEmail),
            authId,
            ConversationRouterSpec.initialRecord,
          )) *>
            services.handoff.seal.succeedsWith("the.sealed.jws") *> services.router.end.succeedsWith(true),
        verify = resp =>
          for
            directive <- resp.body.asString.map(_.fromJson[HandoffForward.Directive])
          yield assertTrue(
            directive.map(d => (d.error, d.cell, d.seal, d.replay)) == Right(("handoff", "kz-2", "the.sealed.jws", false)),
            directive.exists(_.fallback.exists(f => f.startsWith("https://example.com/callback?") && f.contains("error=temporarily_unavailable"))),
            resp.header(Header.CacheControl).exists(_.renderedValue.contains("no-store")),
            // the browser gets no cookie from a request that is handed to another cell
            resp.headers(Header.SetCookie).isEmpty,
          ),
        verifyServices = services =>
          val sealing = services.handoff.seal.calls.head
          assertTrue(
            services.handoff.seal.calls.size == 1,
            sealing.purpose == CellHandoff.Purpose.Authorize,
            sealing.to == otherCell,
            sealing.params("login_hint") == List("user@example.com"),
            sealing.params("client_id") == List(ConversationRouterSpec.initialRecord.clientId: String),
            !sealing.pushed,
            // no conversation cookie of this cell exists to be bound to
            sealing.cookie.isEmpty && sealing.body.isEmpty,
            sealing.conversation.contains(ConversationRouterSpec.initialRecord),
            // the conversation this cell started was never given to a browser: it is ended
            services.router.end.calls.size == 1,
          ),
      ),
      handoffCase(
        description = "a pushed request is sealed as pushed",
        request = forwarded(Request.get(URL.decode("/authorize?request_uri=urn:ietf:params:oauth:request_uri:abc").toOption.get)),
        expectedStatus = Status.MisdirectedRequest,
        setup = services =>
          services.authService.authorize.succeedsWith(AuthorizeResponse.HandedOff(
            otherCell,
            Left(hintedEmail),
            authId,
            ConversationRouterSpec.initialRecord,
          )) *>
            services.handoff.seal.succeedsWith("the.sealed.jws") *> services.router.end.succeedsWith(true),
        verifyServices = services => assertTrue(services.handoff.seal.calls.head.pushed),
      ),
      handoffCase(
        description =
          "a request that no forwarding edge carried is not given a directive: the client is told temporarily_unavailable, nothing is sealed, and the conversation, which no browser holds, is ended",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          services.authService.authorize.succeedsWith(AuthorizeResponse.HandedOff(
            otherCell,
            Left(hintedEmail),
            authId,
            ConversationRouterSpec.initialRecord,
          )) *> services.router.end.succeedsWith(true),
        verify = resp =>
          ZIO.succeed(
            assertTrue(
              resp.header(Header.Location).exists(h =>
                h.renderedValue.startsWith("https://example.com/callback?") && h.renderedValue.contains("error=temporarily_unavailable"),
              ),
              resp.headers(Header.SetCookie).isEmpty,
            ),
          ),
        verifyServices = services => assertTrue(services.handoff.seal.calls.isEmpty, services.router.end.calls.size == 1),
        verifyLogs = logs => assertTrue(logs.exists(_.contains("handoff_unforwarded"))),
      ),
      handoffCase(
        description =
          "a cell with no key to sign with answers the client temporarily_unavailable and ends the conversation that no browser holds: nothing is handed over",
        request = forwarded(Request.get(URL.root / "authorize")),
        expectedStatus = Status.SeeOther,
        setup = services =>
          services.authService.authorize.succeedsWith(AuthorizeResponse.HandedOff(
            otherCell,
            Left(hintedEmail),
            authId,
            ConversationRouterSpec.initialRecord,
          )) *>
            services.handoff.seal.failsWith(CellHandoff.NoKey("kz-1")) *> services.router.end.succeedsWith(true),
        verify = resp =>
          ZIO.succeed(assertTrue(resp.header(Header.Location).exists(h =>
            h.renderedValue.startsWith("https://example.com/callback?") && h.renderedValue.contains("error=temporarily_unavailable"),
          ))),
        verifyServices = services => assertTrue(services.router.end.calls.size == 1),
        verifyLogs = logs => assertTrue(logs.exists(_.contains("handoff_key_missing"))),
      ),
      handoffCase(
        description =
          "a session that lives in another cell hands the request to it as an sso directive, with the request as it was made and the client\'s temporarily_unavailable redirect as the fallback",
        request = forwarded(Request.get(URL.root / "authorize")),
        expectedStatus = Status.MisdirectedRequest,
        setup = services =>
          services.registry.all.succeedsWith(List(CellInfo("kz-2", "open", 100, "kz", Nil, Nil))) *>
            services.authService.authorize.succeedsWith(AuthorizeResponse.SessionElsewhere(otherCell)) *>
            services.handoff.seal.succeedsWith("the.sealed.jws"),
        request_ = baseRequest.copy(prompt = Set(Prompt.consent), maxAge = Some(60L)),
        verify = resp =>
          resp.body.asString.map(_.fromJson[HandoffForward.Directive]).map: directive =>
            assertTrue(
              directive.map(d => (d.error, d.cell, d.seal, d.replay)) == Right(("handoff", "kz-2", "the.sealed.jws", false)),
              // a request that goes wrong on the second hop has no page to return to: the client is told, as for any request that starts at /authorize
              directive.toOption.flatMap(_.fallback).exists(url =>
                url.startsWith("https://example.com/callback?") && url.contains("error=temporarily_unavailable"),
              ),
            ),
        verifyServices = services =>
          val sealing = services.handoff.seal.calls.head
          assertTrue(
            sealing.purpose == CellHandoff.Purpose.Sso,
            sealing.params("client_id") == List("test-client"),
            sealing.params("prompt") == List("consent"),
            sealing.params("max_age") == List("60"),
            sealing.cookie.isEmpty && sealing.conversation.isEmpty,
            // nothing was started here: the request is not answered a second time
            services.authService.authorize.calls.size == 1,
          ),
      ),
      handoffCase(
        description =
          "with no forwarding edge a session in another cell is read as no session, which is what an unknown cookie is: the request is run again without it",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          services.registry.all.succeedsWith(List(CellInfo("kz-2", "open", 100, "kz", Nil, Nil))) *>
            ZIO.succeed(
              services.authService.authorize.returns(call =>
                ZIO.succeed(if call.sessionId.isDefined then AuthorizeResponse.SessionElsewhere(otherCell) else AuthorizeResponse.Initialize(authId)),
              ),
            ),
        request_ = baseRequest.copy(sessionId = Some(SessionId(Array.fill(32)(1.toByte))), sessionCell = Some(otherCell)),
        verifyServices = services =>
          assertTrue(
            services.handoff.seal.calls.isEmpty,
            services.authService.authorize.calls.size == 2,
            services.authService.authorize.calls.last.sessionId.isEmpty,
            services.authService.authorize.calls.last.sessionCell.isEmpty,
          ),
      ),
      handoffCase(
        description =
          "a session in a cell central does not list is read as no session too, even with the forwarding edge: nothing is sealed for an unknown cell",
        request = forwarded(Request.get(URL.root / "authorize")),
        expectedStatus = Status.SeeOther,
        setup = services =>
          services.registry.all.succeedsWith(List(CellInfo("kz-3", "open", 100, "kz", Nil, Nil))) *>
            ZIO.succeed(
              services.authService.authorize.returns(call =>
                ZIO.succeed(if call.sessionId.isDefined then AuthorizeResponse.SessionElsewhere(otherCell) else AuthorizeResponse.Initialize(authId)),
              ),
            ),
        request_ = baseRequest.copy(sessionId = Some(SessionId(Array.fill(32)(1.toByte))), sessionCell = Some(otherCell)),
        // counted, so that an operator can see sessions of a cell central does not list (at least: the counter is the process's)
        verify = _ =>
          Metric.counter("auth_handoff_cell_unknown_total").tagged(MetricLabel("purpose", "sso")).value.map(value => assertTrue(value.count >= 1.0)),
        verifyServices = services => assertTrue(services.handoff.seal.calls.isEmpty, services.authService.authorize.calls.size == 2),
      ),
      handoffCase(
        description = "a cell with no key for an sso seal goes on with the sign-in here, without the session",
        request = forwarded(Request.get(URL.root / "authorize")),
        expectedStatus = Status.SeeOther,
        setup = services =>
          services.registry.all.succeedsWith(List(CellInfo("kz-2", "open", 100, "kz", Nil, Nil))) *>
            services.handoff.seal.failsWith(CellHandoff.NoKey("kz-1")) *>
            ZIO.succeed(
              services.authService.authorize.returns(call =>
                ZIO.succeed(if call.sessionId.isDefined then AuthorizeResponse.SessionElsewhere(otherCell) else AuthorizeResponse.Initialize(authId)),
              ),
            ),
        request_ = baseRequest.copy(sessionId = Some(SessionId(Array.fill(32)(1.toByte))), sessionCell = Some(otherCell)),
        verifyServices = services => assertTrue(services.authService.authorize.calls.size == 2),
        verifyLogs = logs => assertTrue(logs.exists(_.contains("handoff_key_missing"))),
      ),
      handoffCase(
        description = "a request whose parameters are over what a seal may carry is answered to the client as invalid_request, and starts nothing",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          services.authService.authorize.failsWith(Error.ParametersTooLarge(clientId, redirectUri, None, ResponseMode.Query)),
        verify = resp =>
          ZIO.succeed(assertTrue(resp.header(Header.Location).exists(h =>
            h.renderedValue.startsWith("https://example.com/callback?") && h.renderedValue.contains("error=invalid_request"),
          ))),
        verifyLogs = logs => assertTrue(logs.exists(_.contains("invalid_request"))),
      ),
    ),
    suite("POST /authorize")(
      controllerTestCase(
        description = "returns BadRequest when parser fails with BadRequest",
        request = Request.post(URL.root / "authorize", Body.empty),
        expectedStatus = Status.BadRequest,
        setup = _.parser.parse.failsWith(Error.BadRequest),
        verify = resp =>
          resp.body.asString.map(body => assertTrue(body.contains(Error.BadRequest.description))),
      ),
      controllerTestCase(
        description = "returns invalid_request_object in the body when the request object fails verification",
        request = Request.post(URL.root / "authorize", Body.empty),
        expectedStatus = Status.BadRequest,
        setup = _.parser.parse.failsWith(Error.InvalidRequestObject("jti replayed")),
        verify = resp =>
          resp.body.asString.map(body =>
            assertTrue(body.contains(s"\"error\":\"${Error.InvalidRequestObject.error}\"")),
          ),
      ),
      controllerTestCase(
        description = "redirects to /challenge and sets cookie on Initialize response",
        request = Request.post(URL.root / "authorize", Body.empty),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.path.encode.contains("challenge")),
            resp.header(Header.SetCookie).isDefined,
          )),
      ),
      controllerTestCase(
        description = "redirects to redirect_uri with code on Authorized response",
        request = Request.post(URL.root / "authorize", Body.empty),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Authorized(authCode, None))
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.encode.startsWith("https://example.com/callback")),
            resp.header(Header.Location).exists(_.url.encode.contains("code=")),
          )),
      ),
    ),
    suite("audit log (authorize.request)")(
      controllerTestCase(
        description = "a request that starts a conversation records authorize.request success with what it asked for; the client is the actor",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest.copy(
              scope = Set(ScopeToken("profile"), ScopeToken("openid")),
              prompt = Set(Prompt.login),
            ))
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verifyAudit = drafts =>
          assertTrue(
            drafts.map(d => (d.kind, d.outcome, d.reason)) == List((AuthAuditKinds.AuthorizeRequest, AuditOutcome.success, None)),
            drafts.head.actor == Some((AuthActors.client, Some(clientId: String))),
            drafts.head.details == AuthAuditDetails.AuthorizeRequest(
              responseType = List("Code"),
              scope = List("openid", "profile"),
              resource = Nil,
              prompt = List("login"),
              acrValues = Nil,
              par = false,
              count = None,
            ),
          ),
      ),
      controllerTestCase(
        description = "a request redeeming a pushed request_uri is recorded as pushed",
        request = Request.get((URL.root / "authorize").addQueryParam("request_uri", "urn:ietf:params:oauth:request_uri:abc")),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verifyAudit = drafts => assertTrue(drafts.map(_.details).collect { case d: AuthAuditDetails.AuthorizeRequest => d.par } == List(true)),
      ),
      controllerTestCase(
        description = "a request that does not parse records authorize.request failure invalid_request",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.BadRequest,
        setup = _.parser.parse.failsWith(Error.BadRequest),
        verifyAudit = drafts =>
          assertTrue(drafts.map(d => (d.kind, d.outcome, d.reason)) == List((
            AuthAuditKinds.AuthorizeRequest,
            AuditOutcome.failure,
            Some("invalid_request"),
          ))),
      ),
      controllerTestCase(
        description = "a request object that fails verification records invalid_request_object",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.BadRequest,
        setup = _.parser.parse.failsWith(Error.InvalidRequestObject("jti replayed")),
        verifyAudit = drafts =>
          assertTrue(
            drafts.map(_.reason) == List(Some(Error.InvalidRequestObject.error)),
            // what the log tells is the code, not the reason the object was refused
            !drafts.head.details.toJson.toString.contains("jti replayed"),
          ),
      ),
      controllerTestCase(
        description = "an error returned to the client by redirect is still a failure, with the client it was returned to",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          services.parser.parse.failsWith(Error.StateInvalid(clientId, redirectUri, ResponseMode.Query)) *>
            services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900)),
        verifyAudit = drafts =>
          assertTrue(
            drafts.map(d => (d.outcome, d.reason)) == List((AuditOutcome.failure, Some("invalid_request"))),
            drafts.head.actor == Some((AuthActors.client, Some(clientId: String))),
          ),
      ),
      controllerTestCase(
        description = "a request that starts a conversation does so whatever the state of the audit queue: the conversation cookie is set",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        audit = CapturingAuditEvents.shared(unavailable = true),
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp => ZIO.succeed(assertTrue(resp.header(Header.SetCookie).nonEmpty)),
      ),
    ),
  )
