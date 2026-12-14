package versola.oauth.authorize

import org.scalamock.stubs.Stub
import versola.audit.{AuthActors, AuthAudit, AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents, ClientAuthFailures, ImmediateClientAuthFailures}
import versola.auth.TestEnvConfig
import versola.auth.model.Password
import versola.oauth.authorize.model.Prompt
import versola.oauth.authorize.model.{AuthorizeRequest, AuthorizeResponse, Error, ResponseMode, ResponseTypeEntry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{AuthMethodRef, ClientId, PassedFactorRecord, ScopeToken, TenantId}
import versola.oauth.clientauth.ClientAssertionRepository
import versola.oauth.conversation.model.AuthId
import versola.oauth.conversation.{
  ConversationRenderService,
  ConversationResult,
  ConversationRouter,
  ConversationRouterSpec,
  LoginPasswordSubmission,
  PasskeyAssertionSubmission,
}
import versola.oauth.handoff.CellHandoff
import versola.oauth.model.{AuthorizationCode, CodeChallenge, CodeChallengeMethod, ConversationCookie, HandoffCookie, SessionCookie}
import versola.oauth.session.SessionService
import versola.oauth.session.model.{PublicSessionId, SessionId, SupersededSession}
import versola.user.model.{Login, UserId}
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.{MovedReplay, NoopTracing, Observability}
import versola.util.{Email, Phone, UnitSpecBase}
import zio.*
import zio.http.*
import zio.logging.LogFilter
import zio.logging.LogFormat.{cause, label, level, line, logAnnotation, quoted, space}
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
  )

  case class Services(
      parser: Stub[AuthorizeRequestParser],
      authService: Stub[AuthorizeEndpointService],
      configService: Stub[OAuthConfigurationService],
      handoff: Stub[CellHandoff],
      assertions: Stub[ClientAssertionRepository],
      router: Stub[ConversationRouter],
      renderService: Stub[ConversationRenderService],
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
      expiresHandoff: Boolean = false,
      verifyLogs: List[String] => TestResult = _ => assertCompletes,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        parser = stub[AuthorizeRequestParser]
        authService = stub[AuthorizeEndpointService]
        configService = stub[OAuthConfigurationService]
        handoff = stub[CellHandoff]
        assertions = stub[ClientAssertionRepository]
        router = stub[ConversationRouter]
        renderService = stub[ConversationRenderService]
        sessions = stub[SessionService]
        responseService = AuthorizationResponseService.Impl(config, configService, TestEnvConfig.jwksService)
        tracing <- NoopTracing.layer.build
        services = Services(parser, authService, configService, handoff, assertions, router, renderService, sessions)
        // the page of a sign-in that cannot go on, as the renderer answers it: the marker says which data it was made of
        _ <- renderService.renderExpired.succeedsWith(Response.text(ExpiredKnownPage))
        _ <- renderService.renderExpiredUnknown.succeedsWith(Response.text(ExpiredUnknownPage))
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
                ZEnvironment(assertions) ++
                ZEnvironment(router) ++
                ZEnvironment(renderService) ++
                ZEnvironment(sessions) ++
                tracing,
            ),
        )
        _ <- setup(services)
        response <- client.batched(request)
        verifyResult <- verify(response)
        drafts <- audit.recorded
        logs <- ZTestLogger.logOutput.map(_.map(entry => entry.call(loggedFormat.toJsonLogger)).toList)
      yield assertTrue(response.status == expectedStatus) && verifyResult && verifyAudit(drafts) && verifyServices(services) &&
        verifyLogs(logs) &&
        // a route that opens a seal says on every answer, taken or refused, that the cookie it came in is to be dropped
        assertTrue(!expiresHandoff || response.headers(Header.SetCookie).map(_.renderedValue).toList.contains(ExpiredHandoffLine))
    }.provideSomeLayer(TestClient.layer ++ ZTestLogger.default) @@ TestAspect.silentLogging

  /** The log lines of a request, rendered with what carries its outcome: the error it was recorded with and the cause of an unexpected failure. */
  private val loggedFormat =
    List(
      label("message", quoted(line)),
      (space + label("stack_trace", cause)).filter(LogFilter.causeNonEmpty),
      logAnnotation(Observability.error),
    ).reduce(_ |-| _)

  /** A conversation cookie the first cell issued, which this cell verifies with the secret it shares. */
  private val firstCellsConversationCookie =
    ConversationCookie.responseCookie(
      ConversationCookie(
        authId,
        clientId,
        redirectUri = "https://example.com/callback",
        state = Some("st-1"),
        responseMode = None,
        useFragment = None,
      ),
      zio.Duration.fromSeconds(900),
      config.security.conversationCookieSecret,
      None,
    ).content

  private val ExpiredKnownPage = "page:conversation-expired:client-known"
  private val ExpiredUnknownPage = "page:conversation-expired:generic"

  /** The page that is expected, or its absence: what the renderer was asked for. */
  private def pageOf(services: Services, known: Boolean) =
    assertTrue(
      services.renderService.renderExpired.calls.nonEmpty == known,
      services.renderService.renderExpiredUnknown.calls.nonEmpty == !known,
    )

  private def noPage(services: Services) =
    assertTrue(services.renderService.renderExpired.calls.isEmpty, services.renderService.renderExpiredUnknown.calls.isEmpty)

  private def bareBody(resp: Response) = resp.body.asString.map(body => assertTrue(body.isEmpty))

  private def body(expected: String)(resp: Response) = resp.body.asString.map(body => assertTrue(body == expected))

  /** What the first cell put in the handoff cookie, and the line the home cell drops it with. */
  private val sealedValue = "v1.kz-1.sealed"
  private val ExpiredHandoffLine = "__Secure-SSO_HANDOFF=; Path=/challenge; Max-Age=0; Secure; HTTPOnly; SameSite=Lax"

  private def withCookies(request: Request, handoff: Option[String], conversation: Option[String]): Request =
    val all = handoff.map(Cookie.Request(HandoffCookie.name, _)).toList ++ conversation.map(Cookie.Request(ConversationCookie.name, _)).toList
    NonEmptyChunk.fromIterableOption(all).fold(request)(cookies => request.addHeader(Header.Cookie(cookies)))

  private def handoffGet(handoff: Option[String] = Some(sealedValue), conversation: Option[String] = None, query: String = "") =
    withCookies(Request.get(URL.decode(s"/challenge/handoff$query").toOption.get), handoff, conversation)

  private def opened[A](payload: A, jti: String) = CellHandoff.Opened(payload = payload, jti = jti, expiresAt = Instant.ofEpochSecond(1000L))

  private val handedCookie = "first-cells-conversation-cookie"
  private val handedTrace = ConcurrentLinkedQueue[String]()
  private val supersededSession =
    SupersededSession(
      userId = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000c1")),
      sessionId = PublicSessionId("kz-0.first-cells-session"),
    )

  private def submission(cookie: String, passkeyRequest: Option[String] = None) =
    CellHandoff.Submission(cookie = CellHandoff.cookieDigest(cookie), passkeyRequest = passkeyRequest)

  private def payload(submission: Option[CellHandoff.Submission], superseded: Option[SupersededSession] = None) =
    CellHandoff.Payload(
      params = Map("client_id" -> List("test-client")),
      submission = submission,
      superseded = superseded,
    )

  /** What an honest browser can arrive with, a tampered seal and a missing cookie included, gets the page of a sign-in that cannot go on, and only
    * what a request that no cell made can carry (another use, not a cell) is a bare 400; both expire the cookie and record why. These are the refusals that are made when the seal is opened. */
  private def refusedAtOpen =
    List(
      (CellHandoff.Refused.Expired, true),
      (CellHandoff.Refused.Elsewhere, true),
      (CellHandoff.Refused.Malformed, true),
      (CellHandoff.Refused.Forged, true),
      (CellHandoff.Refused.Submission, true),
      (CellHandoff.Refused.Purpose, false),
      (CellHandoff.Refused.NotACell, false),
    ).map: (reason, page) =>
      controllerTestCase(
        description = s"a seal refused as ${reason.code} is answered with ${
            if page then "the generic expired page" else "a bare 400"
          }, the cookie expired and the reason recorded",
        request = handoffGet(),
        expectedStatus = if page then Status.Ok else Status.BadRequest,
        setup = _.handoff.open.failsWith(reason),
        expiresHandoff = true,
        verify = if page then body(ExpiredUnknownPage) else bareBody,
        verifyServices = services =>
          (if page then pageOf(services, known = false) else noPage(services)) &&
            assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.authService.authorizeHanded.calls.isEmpty),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("handoff_refused") && log.contains(reason.reason))),
      )

  /** The browser repeating a submission at the cell the first cell sent it to.
    *
    * @param opened whether the seal opens for this cell
    * @param taken what the store of seals answers to this one: true the first time
    * @param cookie the conversation cookie the browser presents
    */
  def handedTestCase(
      description: String,
      payload: CellHandoff.Payload,
      expectedStatus: Status,
      form: Form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> "first-cells-csrf"),
      cookie: Option[String] = Some(handedCookie),
      handoffCookie: Option[String] = Some(sealedValue),
      opened: Boolean = true,
      refused: CellHandoff.Refused = CellHandoff.Refused.Elsewhere,
      taken: Boolean = true,
      trace: ConcurrentLinkedQueue[String] = ConcurrentLinkedQueue[String](),
      verify: Response => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
      verifyServices: Services => TestResult = _ => assertCompletes,
      verifyLogs: List[String] => TestResult = _ => assertCompletes,
  ) =
    val request = withCookies(
      Request.post(URL.root / "challenge" / "handoff", Body.fromURLEncodedForm(form)),
      handoff = handoffCookie,
      conversation = cookie,
    )
    controllerTestCase(
      description = description,
      request = request,
      expectedStatus = expectedStatus,
      expiresHandoff = true,
      setup = services =>
        for
          _ <- if opened then services.handoff.open.succeedsWith(CellHandoff.Opened(payload, "sub-1", Instant.ofEpochSecond(1000L)))
          else services.handoff.open.failsWith(refused)
          _ <- services.assertions.recordIfAbsent.succeedsWith(taken)
          _ <- services.parser.validate.succeedsWith(baseRequest)
          _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
          _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
          _ <- services.configService.getPasswordRegex.succeedsWith(".*")
          _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          _ = services.router.supersedes.returnsWith(ZIO.succeed(trace.add("supersedes")).unit)
          _ = services.router.submitHanded.returnsWith(
            ZIO.succeed(trace.add("submitHanded")).as(
              (ConversationResult.RenderStep(ConversationRouterSpec.initialRecord.step), ConversationRouterSpec.initialRecord),
            ),
          )
          _ <- services.renderService.renderSubmit.succeedsWith(Response.seeOther(URL.root / "challenge"))
        yield (),
      verify = verify,
      verifyServices = verifyServices,
      verifyLogs = verifyLogs,
    )

  private val registeredCodeVerified = PassedFactorRecord(Instant.ofEpochSecond(500L), Set(AuthMethodRef.otp, AuthMethodRef.sms))
  private val registeredTenant = TenantId("tenant-1")
  private val handedRegistration =
    CellHandoff.Registered(credential = Right(Phone("+15551234567")), verified = registeredCodeVerified, tenantId = registeredTenant)

  private def registrationPayload(
      superseded: Option[SupersededSession] = None,
      email: Option[Email] = None,
      phone: Option[Phone] = Some(Phone("+15551234567")),
  ) =
    CellHandoff.RegistrationPayload(
      params = Map("client_id" -> List("test-client")),
      cookie = CellHandoff.cookieDigest(handedCookie),
      email = email,
      phone = phone,
      verified = registeredCodeVerified,
      tenantId = registeredTenant,
      superseded = superseded,
    )

  /** The browser arriving at the cell that takes users, with the verified registration the first cell sealed.
    *
    * @param opened what opening the seal answers: the payload, or why not
    * @param taken what the store of seals answers to this one: true the first time
    * @param cookie the conversation cookie the browser presents
    */
  def registeredTestCase(
      description: String,
      expectedStatus: Status,
      opened: Either[CellHandoff.Refused, CellHandoff.RegistrationPayload] = Right(registrationPayload()),
      cookie: Option[String] = Some(handedCookie),
      handoffCookie: Option[String] = Some(sealedValue),
      taken: Boolean = true,
      validated: Either[Error, AuthorizeRequest] = Right(baseRequest),
      trace: ConcurrentLinkedQueue[String] = ConcurrentLinkedQueue[String](),
      verify: Response => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
      verifyServices: Services => TestResult = _ => assertCompletes,
      verifyLogs: List[String] => TestResult = _ => assertCompletes,
  ) =
    val request = withCookies(Request.get(URL.root / "challenge" / "registration"), handoff = handoffCookie, conversation = cookie)
    controllerTestCase(
      description = description,
      request = request,
      expectedStatus = expectedStatus,
      expiresHandoff = true,
      setup = services =>
        for
          _ <- opened.fold(
            services.handoff.openRegistration.failsWith(_),
            payload => services.handoff.openRegistration.succeedsWith(CellHandoff.Opened(payload, "reg-1", Instant.ofEpochSecond(1000L))),
          )
          _ <- services.assertions.recordIfAbsent.succeedsWith(taken)
          _ <- validated.fold(services.parser.validate.failsWith(_), services.parser.validate.succeedsWith(_))
          _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
          _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
          _ <- services.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId))
          _ = services.router.supersedes.returnsWith(ZIO.succeed(trace.add("supersedes")).unit)
          _ = services.router.submitRegistered.returnsWith(
            ZIO.succeed(trace.add("submitRegistered")).as(
              (ConversationResult.RenderStep(ConversationRouterSpec.initialRecord.step), ConversationRouterSpec.initialRecord),
            ),
          )
          _ <- services.renderService.renderSubmit.succeedsWith(Response.seeOther(URL.root / "challenge"))
        yield (),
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
        description =
          "redirects to the bare handoff path with the seal in the handoff cookie when the hinted address belongs to a user of another cell",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.HandedOff("v1.kz-2.sealed"))
          yield (),
        verify = resp =>
          ZIO.succeed(
            assertTrue(
              resp.header(Header.Location).map(_.url.encode).contains("/challenge/handoff"),
              resp.headers(Header.SetCookie).map(_.renderedValue).toList ==
                List("__Secure-SSO_HANDOFF=v1.kz-2.sealed; Path=/challenge; Max-Age=60; Secure; HTTPOnly; SameSite=Lax"),
            ),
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
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.path.encode.contains("challenge")),
            resp.header(Header.SetCookie).isDefined,
          )),
      ),
      // versolauth/versola#1046: a sign-in another cell sealed for this one.
      controllerTestCase(
        description = "a handoff sealed for this cell is validated as an authorization request and starts the conversation here",
        request = handoffGet(),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(
              opened(
                CellHandoff.Payload(
                  params = Map("client_id" -> List("test-client"), "login_hint" -> List("user@example.com")),
                  submission = None,
                  superseded = None,
                ),
                jti = "adr-1",
              ),
            )
            _ <- services.assertions.recordIfAbsent.succeedsWith(true)
            _ <- services.parser.validate.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.path.encode.contains("challenge")),
            resp.header(Header.SetCookie).isDefined,
          )),
        // versolauth/versola#1052: it was sent here by a cell that has chosen, so the hinted address is not sent on by asking
        // central again.
        verifyServices = services =>
          assertTrue(
            services.authService.authorizeHanded.calls == List(baseRequest),
            services.authService.authorize.calls.isEmpty,
            // the seal is taken once, under the id it carries, for as long as it could still be opened
            services.assertions.recordIfAbsent.calls == List(("cell handoff", "adr-1", Instant.ofEpochSecond(1000L))),
            services.handoff.open.calls == List(sealedValue),
          ),
        expiresHandoff = true,
      ),
      controllerTestCase(
        description = "a handoff whose hinted address this cell is told to hand on is answered with the new handoff cookie, which it does not expire",
        request = handoffGet(),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(opened(payload(submission = None, superseded = None), "adr-1"))
            _ <- services.assertions.recordIfAbsent.succeedsWith(true)
            _ <- services.parser.validate.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.authService.authorizeHanded.succeedsWith(AuthorizeResponse.HandedOff("v1.kz-3.sealed"))
          yield (),
        verify = resp =>
          ZIO.succeed(
            assertTrue(
              resp.header(Header.Location).map(_.url.encode).contains("/challenge/handoff"),
              // the one cookie the answer sets, for the third cell: expiring the one this cell was handed would drop it too
              resp.headers(Header.SetCookie).map(_.renderedValue).toList ==
                List("__Secure-SSO_HANDOFF=v1.kz-3.sealed; Path=/challenge; Max-Age=60; Secure; HTTPOnly; SameSite=Lax"),
            ),
          ),
      ),
      controllerTestCase(
        description = "a plain /authorize with a login hint does not take the handed path",
        request = Request.get(URL.root / "authorize"),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.parser.parse.succeedsWith(baseRequest.copy(loginHint = Some(Left(versola.util.Email("user@example.com")))))
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verifyServices = services => assertTrue(services.authService.authorizeHanded.calls.isEmpty, services.authService.authorize.calls.size == 1),
      ),
      controllerTestCase(
        description = "a handoff that names the session the browser had in the first cell records it on the conversation it starts",
        request = handoffGet(),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(opened(payload(submission = None, superseded = Some(supersededSession)), "adr-1"))
            _ <- services.assertions.recordIfAbsent.succeedsWith(true)
            _ <- services.parser.validate.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId))
            _ <- services.router.supersedes.succeedsWith(())
          yield (),
        verifyServices = services => assertTrue(services.router.supersedes.calls == List((authId, supersededSession))),
      ),
      controllerTestCase(
        description = "a handoff that names no session records none",
        request = handoffGet(),
        expectedStatus = Status.SeeOther,
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(opened(payload(submission = None, superseded = None), "adr-1"))
            _ <- services.assertions.recordIfAbsent.succeedsWith(true)
            _ <- services.parser.validate.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verifyServices = services => assertTrue(services.router.supersedes.calls.isEmpty),
      ),
      // The seal is taken before the sign-in exists: a start that fails after it cannot be retried, the seal cannot be presented again. The person is shown
      // the page of a sign-in that cannot go on (the status it has everywhere), with the client the request was for, and the failure is recorded as any is.
      controllerTestCase(
        description =
          "a handoff whose sign-in cannot be started after its seal was taken is answered with the expired page of its client, the handoff cookie expired and the cause recorded",
        request = handoffGet(),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(opened(payload(submission = None, superseded = None), "adr-1"))
            _ <- services.assertions.recordIfAbsent.succeedsWith(true)
            _ <- services.parser.validate.succeedsWith(baseRequest)
            _ <- services.configService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
            _ <- services.authService.authorizeHanded.failsWith(RuntimeException("the conversation could not be written"))
          yield (),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.size == 1,
            services.renderService.renderExpired.calls == List((clientId, "https://example.com/callback", None, ResponseMode.Query, None)),
          ) && pageOf(services, known = true),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("the conversation could not be written") && log.contains("receive-http"))),
        expiresHandoff = true,
      ),
      controllerTestCase(
        description =
          "a handoff whose seal cannot be recorded as taken is answered with the expired page too, the handoff cookie expired and the cause recorded",
        request = handoffGet(),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(opened(payload(submission = None, superseded = None), "adr-1"))
            _ <- services.assertions.recordIfAbsent.failsWith(RuntimeException("the store is down"))
            _ <- services.parser.validate.succeedsWith(baseRequest)
          yield (),
        verifyServices = services => assertTrue(services.authService.authorizeHanded.calls.isEmpty) && pageOf(services, known = true),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("the store is down") && log.contains("receive-http"))),
        expiresHandoff = true,
      ),
      controllerTestCase(
        description =
          "a handoff that is not this cell's to open is answered with the generic expired page, which has no client to name, and starts nothing",
        request = handoffGet(handoff = Some("v1.kz-2.sealed")),
        expectedStatus = Status.Ok,
        setup = _.handoff.open.failsWith(CellHandoff.Refused.Elsewhere),
        expiresHandoff = true,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty) && pageOf(services, known = false),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("handoff_refused") && log.contains("sealed for another cell"))),
      ),
      controllerTestCase(
        description = "a handoff whose parameters this cell does not accept is answered like any authorization request that does not parse",
        request = handoffGet(),
        expectedStatus = Status.BadRequest,
        setup = services =>
          services.handoff.open.succeedsWith(
            opened(CellHandoff.Payload(params = Map.empty, submission = None, superseded = None), "adr-1"),
          ) *>
            services.parser.validate.failsWith(Error.BadRequest),
        expiresHandoff = true,
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty) && noPage(services),
      ),
      // single use for the address seal too: the same id is taken once
      controllerTestCase(
        description = "an address seal that was presented before is answered with the expired page of its client, and starts nothing",
        request = handoffGet(),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("handoff_refused") && log.contains("presented before"))),
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(opened(payload(submission = None, superseded = Some(supersededSession)), "adr-1"))
            _ <- services.assertions.recordIfAbsent.succeedsWith(false)
            _ <- services.parser.validate.succeedsWith(baseRequest)
          yield (),
        expiresHandoff = true,
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls == List(("cell handoff", "adr-1", Instant.ofEpochSecond(1000L))),
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.supersedes.calls.isEmpty,
          ) && pageOf(services, known = true),
      ),
      // the cookie is the only place the seal is read from
      controllerTestCase(
        description = "reads the seal from the handoff cookie only: a handoff parameter in the query is treated as no seal at all",
        request = handoffGet(handoff = None, query = "?handoff=v1.kz-1.sealed&registration=v1.kz-1.sealed"),
        expectedStatus = Status.Ok,
        setup = _.handoff.open.failsWith(CellHandoff.Refused.Malformed),
        expiresHandoff = true,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.handoff.open.calls == List("")) && pageOf(services, known = false),
      ),
      controllerTestCase(
        description = "ignores a handoff parameter in the query when the cookie is there: the cookie's value is what is opened",
        request = handoffGet(query = "?handoff=v1.kz-1.from-the-query"),
        expectedStatus = Status.Ok,
        setup = _.handoff.open.failsWith(CellHandoff.Refused.Forged),
        expiresHandoff = true,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.handoff.open.calls == List(sealedValue)) && pageOf(services, known = false),
      ),
      suite("a seal refused when it is opened")(refusedAtOpen*),
      controllerTestCase(
        description =
          "an expired seal is answered with the page of the client of the first cell's conversation when the browser still presents its cookie",
        request = handoffGet(conversation = Some(firstCellsConversationCookie)),
        expectedStatus = Status.Ok,
        setup = _.handoff.open.failsWith(CellHandoff.Refused.Expired),
        expiresHandoff = true,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(
            services.renderService.renderExpired.calls ==
              List((clientId, "https://example.com/callback", Some("st-1"), ResponseMode.Query, None)),
            services.parser.validate.calls.isEmpty,
          ),
      ),
      controllerTestCase(
        description = "a conversation cookie that does not verify names no client: the generic page, with nothing taken from the cookie",
        request = handoffGet(conversation = Some("not-a-cookie-of-this-deployment")),
        expectedStatus = Status.Ok,
        setup = _.handoff.open.failsWith(CellHandoff.Refused.Expired),
        expiresHandoff = true,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => pageOf(services, known = false),
      ),
      // a refresh of the page the handoff was answered with: the first request took the seal and expired the cookie, the conversation cookie
      // is the home cell's own
      controllerTestCase(
        description = "sends a request with no handoff cookie but with the conversation cookie to the conversation it belongs to, and opens nothing",
        request = handoffGet(handoff = None, conversation = Some("home-cells-conversation")),
        expectedStatus = Status.SeeOther,
        verify = resp => ZIO.succeed(assertTrue(resp.header(Header.Location).map(_.url.encode).contains("/challenge"))),
        expiresHandoff = true,
        verifyServices = services =>
          assertTrue(
            services.handoff.open.calls.isEmpty,
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
          ),
      ),
      controllerTestCase(
        description = "a request with no handoff cookie and no conversation cookie is refused as malformed, with the generic expired page",
        request = handoffGet(handoff = None),
        expectedStatus = Status.Ok,
        setup = _.handoff.open.failsWith(CellHandoff.Refused.Malformed),
        expiresHandoff = true,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.handoff.open.calls == List("")) && pageOf(services, known = false),
      ),
      controllerTestCase(
        description =
          "a refresh with a handoff cookie still present opens it again, and a seal that was taken is replayed, not a second sign-in: the expired page",
        request = handoffGet(conversation = Some("home-cells-conversation")),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        setup = services =>
          for
            _ <- services.handoff.open.succeedsWith(opened(payload(submission = None), "adr-1"))
            _ <- services.assertions.recordIfAbsent.succeedsWith(false)
            _ <- services.parser.validate.succeedsWith(baseRequest)
          yield (),
        expiresHandoff = true,
        verifyServices = services => assertTrue(services.authService.authorizeHanded.calls.isEmpty) && pageOf(services, known = true),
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
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Authorized(authCode, None))
          yield (),
        verify = resp =>
          ZIO.succeed(assertTrue(
            resp.header(Header.Location).exists(_.url.encode.startsWith("https://example.com/callback")),
            resp.header(Header.Location).exists(_.url.encode.contains("code=")),
          )),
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
            _ <- services.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId))
          yield (),
        verify = resp => ZIO.succeed(assertTrue(resp.header(Header.SetCookie).nonEmpty)),
      ),
    ),
    // versolauth/versola#1048: a submission another cell took and sent here with a 307.
    suite("POST /challenge/handoff")(
      handedTestCase(
        description = "refuses a seal that carries no submission, and starts nothing: a seal of the wrong kind for the method is a bare 400",
        payload = payload(submission = None),
        expectedStatus = Status.BadRequest,
        verify = bareBody,
        verifyServices = services =>
          assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.authService.authorize.calls.isEmpty) && noPage(services),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("handoff_refused") && log.contains("not to carry a submission"))),
      ),
      handedTestCase(
        description =
          "reads the seal from the handoff cookie only: no cookie is no seal, whatever the query says, and a refresh is not answered with the conversation",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        handoffCookie = None,
        opened = false,
        refused = CellHandoff.Refused.Malformed,
        expectedStatus = Status.Ok,
        verify = body(ExpiredUnknownPage),
        verifyServices = services =>
          assertTrue(
            services.handoff.open.calls == List(""),
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.router.submitHanded.calls.isEmpty,
          ) && pageOf(services, known = false),
      ),
      handedTestCase(
        description = "refuses a request that carries no conversation cookie, with the expired page of the client the seal names",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        cookie = None,
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.authService.authorize.calls.isEmpty) &&
            pageOf(services, known = true),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("handoff_refused") && log.contains("not the browser"))),
      ),
      handedTestCase(
        description = "refuses a request whose conversation cookie is not the one the seal was made with",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        cookie = Some("another-browsers-cookie"),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.authService.authorize.calls.isEmpty) &&
            pageOf(services, known = true),
      ),
      handedTestCase(
        description = "refuses a seal that was presented before with the expired page, and does not authorize the request",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        taken = false,
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls == List(("cell handoff", "sub-1", Instant.ofEpochSecond(1000L))),
            services.authService.authorize.calls.isEmpty,
            services.router.submitHanded.calls.isEmpty,
          ) && pageOf(services, known = true),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("handoff_refused") && log.contains("presented before"))),
      ),
      handedTestCase(
        description = "refuses a seal that is not this cell's to open, with the generic expired page",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        opened = false,
        expectedStatus = Status.Ok,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty) && pageOf(services, known = false),
      ),
      handedTestCase(
        description = "refuses an expired seal with the generic expired page when no conversation cookie of the first cell says whose it was",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        opened = false,
        refused = CellHandoff.Refused.Expired,
        expectedStatus = Status.Ok,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty) && pageOf(services, known = false),
        verifyLogs = logs => assertTrue(logs.exists(log => log.contains("handoff_refused") && log.contains("expired"))),
      ),
      handedTestCase(
        description =
          "refuses an expired seal with the page of the client of the first cell's conversation, when its cookie is still presented and verifies",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        cookie = Some(firstCellsConversationCookie),
        opened = false,
        refused = CellHandoff.Refused.Expired,
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(
            services.renderService.renderExpired.calls ==
              List((clientId, "https://example.com/callback", Some("st-1"), ResponseMode.Query, None)),
            services.parser.validate.calls.isEmpty,
          ),
      ),
      handedTestCase(
        description = "refuses a seal made for another use with a bare 400, whatever cookie the browser holds",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        cookie = Some(firstCellsConversationCookie),
        opened = false,
        refused = CellHandoff.Refused.Purpose,
        expectedStatus = Status.BadRequest,
        verify = bareBody,
        verifyServices = services => noPage(services),
      ),
      handedTestCase(
        description =
          "a tampered seal on the repeated submission is answered with the expired page of the first cell's client, and nothing is taken or started",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        cookie = Some(firstCellsConversationCookie),
        opened = false,
        refused = CellHandoff.Refused.Forged,
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.router.submitHanded.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
          ) && pageOf(services, known = true),
      ),
      handedTestCase(
        description = "starts the request and has the conversation it starts check the login and password, whose CSRF token is not looked at",
        payload = payload(submission = Some(submission(cookie = handedCookie))),
        expectedStatus = Status.SeeOther,
        verify = resp => ZIO.succeed(assertTrue(resp.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name))),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls == List(("cell handoff", "sub-1", Instant.ofEpochSecond(1000L))),
            services.authService.authorize.calls.size == 1,
            services.router.submitHanded.calls == List(
              (authId, LoginPasswordSubmission(Login("user"), Password("s3cret"), "first-cells-csrf"), None, None, None),
            ),
          ),
      ),
      handedTestCase(
        description = "records the session the browser had in the first cell on the conversation it starts, before the submission is checked",
        payload = payload(submission = Some(submission(cookie = handedCookie)), superseded = Some(supersededSession)),
        trace = handedTrace,
        expectedStatus = Status.SeeOther,
        verifyServices = services =>
          assertTrue(
            services.router.supersedes.calls == List((authId, supersededSession)),
            services.router.submitHanded.calls.size == 1,
            handedTrace.toArray.toList == List("supersedes", "submitHanded"),
          ),
      ),
      handedTestCase(
        description = "records no session when the seal names none",
        payload = payload(submission = Some(submission(cookie = handedCookie)), superseded = None),
        expectedStatus = Status.SeeOther,
        verifyServices = services => assertTrue(services.router.supersedes.calls.isEmpty, services.router.submitHanded.calls.size == 1),
      ),
      handedTestCase(
        description = "records no session when the seal is refused, so a replayed seal ends nothing",
        payload = payload(submission = Some(submission(cookie = handedCookie)), superseded = Some(supersededSession)),
        taken = false,
        expectedStatus = Status.Ok,
        verifyServices = services => assertTrue(services.router.supersedes.calls.isEmpty),
      ),
      handedTestCase(
        description = "records no session when the cookie is not the one the seal was made with",
        payload = payload(submission = Some(submission(cookie = handedCookie)), superseded = Some(supersededSession)),
        cookie = Some("another-browsers-cookie"),
        expectedStatus = Status.Ok,
        verifyServices = services => assertTrue(services.router.supersedes.calls.isEmpty),
      ),
      handedTestCase(
        description = "has the conversation it starts check a passkey with the request the seal carries",
        payload = payload(submission = Some(submission(cookie = handedCookie, passkeyRequest = Some("""{"challenge":"c"}""")))),
        form = Form.fromStrings("response" -> """{"id":"cred-1"}""", "csrf" -> "first-cells-csrf"),
        expectedStatus = Status.SeeOther,
        verify = resp => ZIO.succeed(assertTrue(resp.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name))),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls == List(("cell handoff", "sub-1", Instant.ofEpochSecond(1000L))),
            services.router.submitHanded.calls == List(
              (authId, PasskeyAssertionSubmission("""{"id":"cred-1"}""", "first-cells-csrf"), Some("""{"challenge":"c"}"""), None, None),
            ),
          ),
      ),
    ),
    // versolauth/versola#1052: a verified registration another cell handed to this one, which takes users.
    suite("GET /challenge/registration")(
      registeredTestCase(
        description = "starts the request here and has the conversation it starts take the registration, with the cookie of that conversation",
        expectedStatus = Status.SeeOther,
        verify = resp => ZIO.succeed(assertTrue(resp.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name))),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls == List(("cell registration", "reg-1", Instant.ofEpochSecond(1000L))),
            services.authService.authorizeHanded.calls == List(baseRequest),
            services.authService.authorize.calls.isEmpty,
            services.router.submitRegistered.calls == List((authId, handedRegistration, None, None)),
          ),
      ),
      registeredTestCase(
        description = "sends a request with no handoff cookie but with the conversation cookie to the conversation it belongs to, and opens nothing",
        handoffCookie = None,
        expectedStatus = Status.SeeOther,
        verify = resp => ZIO.succeed(assertTrue(resp.header(Header.Location).map(_.url.encode).contains("/challenge"))),
        verifyServices = services =>
          assertTrue(
            services.handoff.openRegistration.calls.isEmpty,
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.submitRegistered.calls.isEmpty,
          ),
      ),
      registeredTestCase(
        description = "a request with no handoff cookie and no conversation cookie is refused as malformed, with the generic expired page",
        handoffCookie = None,
        cookie = None,
        opened = Left(CellHandoff.Refused.Malformed),
        expectedStatus = Status.Ok,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.handoff.openRegistration.calls == List("")) && pageOf(services, known = false),
      ),
      registeredTestCase(
        description = "records the session the browser had in the first cell before the registration is taken",
        opened = Right(registrationPayload(superseded = Some(supersededSession))),
        trace = ConcurrentLinkedQueue[String](),
        expectedStatus = Status.SeeOther,
        verifyServices = services => assertTrue(services.router.supersedes.calls == List((authId, supersededSession))),
      ),
      registeredTestCase(
        description = "refuses a seal that is not this cell's to open with the generic expired page, and starts nothing",
        opened = Left(CellHandoff.Refused.Elsewhere),
        expectedStatus = Status.Ok,
        verify = body(ExpiredUnknownPage),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.submitRegistered.calls.isEmpty,
          ) && pageOf(services, known = false),
      ),
      registeredTestCase(
        description = "refuses a seal made for another use with a bare 400",
        opened = Left(CellHandoff.Refused.Purpose),
        expectedStatus = Status.BadRequest,
        verify = bareBody,
        verifyServices = services => assertTrue(services.router.submitRegistered.calls.isEmpty) && noPage(services),
      ),
      registeredTestCase(
        description = "refuses a request that carries no conversation cookie with the expired page of the client the seal names",
        cookie = None,
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.submitRegistered.calls.isEmpty,
          ) && pageOf(services, known = true),
      ),
      registeredTestCase(
        description = "refuses a request whose conversation cookie is not the one the seal was made with, and does not take the seal",
        cookie = Some("another-browsers-cookie"),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.submitRegistered.calls.isEmpty,
            services.router.supersedes.calls.isEmpty,
          ) && pageOf(services, known = true),
      ),
      registeredTestCase(
        description =
          "refuses a request of another browser with the generic page when the request in the seal does not validate here: no client is named that was not checked",
        cookie = Some("another-browsers-cookie"),
        validated = Left(Error.BadRequest),
        expectedStatus = Status.Ok,
        verify = body(ExpiredUnknownPage),
        verifyServices = services => assertTrue(services.router.submitRegistered.calls.isEmpty) && pageOf(services, known = false),
      ),
      registeredTestCase(
        description = "refuses a seal that was presented before, and registers nobody",
        taken = false,
        opened = Right(registrationPayload(superseded = Some(supersededSession))),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls == List(("cell registration", "reg-1", Instant.ofEpochSecond(1000L))),
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.submitRegistered.calls.isEmpty,
            services.router.supersedes.calls.isEmpty,
          ) && pageOf(services, known = true),
      ),
      registeredTestCase(
        description = "a seal that carries no credential, or two, is a seal no cell made: the expired page, and nothing registered",
        opened = Right(registrationPayload(phone = None)),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        verifyServices = services => assertTrue(services.router.submitRegistered.calls.isEmpty) && pageOf(services, known = true),
      ),
      registeredTestCase(
        description = "answers a request this cell does not accept like any authorization request that does not parse, and registers nobody",
        validated = Left(Error.BadRequest),
        expectedStatus = Status.BadRequest,
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.router.submitRegistered.calls.isEmpty,
          ),
      ),
    ),
    suite("GET /challenge/handoff with a submission seal")(
      controllerTestCase(
        description =
          "is refused with the expired page of its client, not a bare 400: a browser that follows a link or reloads can send it; it is not spent and the cookie is expired",
        request = handoffGet(),
        expectedStatus = Status.Ok,
        verify = body(ExpiredKnownPage),
        setup = services =>
          services.handoff.open.succeedsWith(opened(payload(submission = Some(submission(cookie = handedCookie))), "sub-1")) *>
            services.parser.validate.succeedsWith(baseRequest),
        expiresHandoff = true,
        // refused before the id is taken: a seal that is no use here is not spent
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty) && pageOf(services, known = true),
      ),
    ),
  )
