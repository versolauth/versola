package versola.oauth.authorize

import org.scalamock.stubs.Stub
import versola.audit.{CapturingAuditEvents, ClientAuthFailures, ImmediateClientAuthFailures}
import versola.auth.TestEnvConfig
import versola.oauth.authorize.model.{AuthorizeResponse, Error}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{AuthMethodRef, PassedFactorRecord, TenantId}
import versola.oauth.clientauth.ClientAssertionRepository
import versola.oauth.conversation.model.AuthId
import versola.oauth.conversation.{
  ConversationRenderService,
  ConversationResult,
  ConversationRouter,
  ConversationRouterSpec,
  EmailSubmission,
  InlineStep,
  LoginPasswordSubmission,
  PasskeyAssertionSubmission,
}
import versola.oauth.handoff.{CellHandoff, CellRegistry}
import versola.oauth.model.{ConversationCookie, SessionCookie}
import versola.oauth.session.SessionService
import versola.oauth.session.model.{PublicSessionId, SessionId, SupersededSession}
import versola.user.model.UserId
import versola.util.audit.AuditEvents
import versola.util.http.{HandoffForward, NoopTracing, Observability}
import versola.util.{Base64, Email, RoutingKey, UnitSpecBase}
import zio.*
import zio.http.*
import zio.json.*
import zio.metrics.{Metric, MetricLabel}
import zio.test.*

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID

/** `POST /cell/handoff`, the intake of a sign-in that another cell handed to this one through an edge (versolauth/versola#557).
  *
  * The checks are in the order the controller makes them, and each has a case that passes next to the case that refuses:
  * the seal (`CellHandoffSpec` has its own), the browser (the cookie digest), the body (the body digest), the request's parameters, and the single use. */
object CellHandoffControllerSpec extends UnitSpecBase:
  import AuthorizeEndpointControllerSpec.{authId, baseRequest, config}

  case class Services(
      handoff: Stub[CellHandoff],
      assertions: Stub[ClientAssertionRepository],
      parser: Stub[AuthorizeRequestParser],
      authService: Stub[AuthorizeEndpointService],
      configService: Stub[OAuthConfigurationService],
      router: Stub[ConversationRouter],
      renderService: Stub[ConversationRenderService],
      registry: Stub[CellRegistry],
  )

  private val ExpiredKnownPage = "page:conversation-expired:client-known"
  private val ExpiredUnknownPage = "page:conversation-expired:generic"

  /** A conversation cookie the first cell issued, which this cell verifies with the secret it shares. */
  private val firstCellsCookie =
    ConversationCookie.responseCookie(
      ConversationCookie(
        authId,
        baseRequest.clientId,
        redirectUri = "https://example.com/callback",
        state = Some("st-1"),
        responseMode = None,
        useFragment = None,
      ),
      Duration.fromSeconds(900),
      config.security.conversationCookieSecret,
      None,
    ).content

  private val form = "login=user&password=s3cret&csrf=first-cells-csrf"
  private val formBytes = Chunk.fromArray(form.getBytes(StandardCharsets.UTF_8))
  private val passkeyForm = "response=%7B%7D&csrf=first-cells-csrf"
  private val passkeyRequest = """{"challenge":"c"}"""
  private val verified = PassedFactorRecord(Instant.ofEpochSecond(500L), Set(AuthMethodRef.otp, AuthMethodRef.sms))
  private val tenant = TenantId("tenant-1")
  private val superseded = SupersededSession(
    userId = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000c1")),
    sessionId = PublicSessionId("kz-0.first-cells-session"),
  )

  private def payload(
      cookie: Option[String] = Some(CellHandoff.cookieDigest(firstCellsCookie)),
      body: Option[String] = None,
      passkey: Option[String] = None,
      registered: Option[CellHandoff.RegisteredPayload] = None,
      inline: Boolean = false,
      pushed: Boolean = false,
      uiLocale: Option[String] = None,
      superseded: Option[SupersededSession] = None,
      ip: Option[String] = None,
  ) =
    CellHandoff.Payload(
      params = Map("client_id" -> List("test-client")),
      pushed = pushed,
      uiLocale = uiLocale,
      inline = inline,
      cookie = cookie,
      body = body,
      passkeyRequest = passkey,
      registered = registered,
      superseded = superseded,
      ip = ip,
    )

  private def opened(purpose: CellHandoff.Purpose, payload: CellHandoff.Payload) =
    CellHandoff.Opened(purpose = purpose, payload = payload, jti = "jti-1", expiresAt = Instant.ofEpochSecond(1000L))

  private def envelope(seal: String = "the.seal.jws", body: Option[String] = None) =
    HandoffForward.Envelope(seal = seal, body = body.map(text => Base64.urlEncode(text.getBytes(StandardCharsets.UTF_8))))

  private def intake(
      sent: HandoffForward.Envelope,
      conversation: Option[String] = Some(firstCellsCookie),
      more: List[Cookie.Request] = Nil,
  ): Request =
    val cookies = conversation.map(Cookie.Request(ConversationCookie.name, _)).toList ++ more
    val request = Request.post(URL.root / "cell" / "handoff", Body.fromString(sent.toJson)).addHeader(Header.ContentType(MediaType.application.json))
    NonEmptyChunk.fromIterableOption(cookies).fold(request)(all => request.addHeader(Header.Cookie(all)))

  private def refusedHeader(response: Response): Option[String] = response.headers.get(HandoffForward.RefusedHeader)

  /** One request at the intake, with the seal `open` answers (a refusal, or what it opens to) and what the rest of the cell answers to it.
    *
    * @param taken what the store of seals answers to this one: true the first time
    * @param validated what the parser answers to the parameters in the seal
    * @param started what starting the request answers
    */
  def intakeCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      open: Either[CellHandoff.Refused, CellHandoff.Opened],
      taken: Boolean = true,
      validated: Either[Error, versola.oauth.authorize.model.AuthorizeRequest] = Right(baseRequest),
      started: Services => UIO[Unit] = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
      verify: Response => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
      verifyServices: Services => TestResult = _ => assertCompletes,
      copies: Int = 1,
      verifyAll: List[Response] => TestResult = _ => assertCompletes,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        services = Services(
          handoff = stub[CellHandoff],
          assertions = stub[ClientAssertionRepository],
          parser = stub[AuthorizeRequestParser],
          authService = stub[AuthorizeEndpointService],
          configService = stub[OAuthConfigurationService],
          router = stub[ConversationRouter],
          renderService = stub[ConversationRenderService],
          registry = stub[CellRegistry],
        )
        responseService = AuthorizationResponseService.Impl(config, services.configService, TestEnvConfig.jwksService)
        audit = CapturingAuditEvents.shared()
        sessions = stub[SessionService]
        tracing <- NoopTracing.layer.build
        _ <- services.renderService.renderExpired.succeedsWith(Response.text(ExpiredKnownPage))
        _ <- services.renderService.renderExpiredUnknown.succeedsWith(Response.text(ExpiredUnknownPage))
        _ <- TestClient.addRoutes(
          Observability.middleware(Observability.handleErrors(CellHandoffController.routes))
            .provideEnvironment(
              ZEnvironment(services.parser) ++
                ZEnvironment(services.authService) ++
                ZEnvironment(services.configService) ++
                ZEnvironment[AuthorizationResponseService](responseService) ++
                ZEnvironment(config) ++
                ZEnvironment[AuditEvents](audit) ++
                ZEnvironment[ClientAuthFailures](ImmediateClientAuthFailures(audit)) ++
                ZEnvironment[CellHandoff](services.handoff) ++
                ZEnvironment[CellRegistry](services.registry) ++
                ZEnvironment(services.assertions) ++
                ZEnvironment(services.router) ++
                ZEnvironment(services.renderService) ++
                ZEnvironment(sessions) ++
                tracing,
            ),
        )
        _ <- services.registry.find.succeedsWith(None)
        _ <- open.fold(services.handoff.open.failsWith(_), services.handoff.open.succeedsWith(_))
        // of several copies of one request the store of seals answers true to the first to ask and false to the others, as it does where it is atomic
        _ <-
          if copies > 1 then Ref.make(true).map(first => services.assertions.recordIfAbsent.returnsWith(first.getAndSet(false))).unit
          else services.assertions.recordIfAbsent.succeedsWith(taken)
        _ <- validated.fold(services.parser.validate.failsWith(_), services.parser.validate.succeedsWith(_))
        _ <- services.configService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
        _ <- services.configService.getIpHeader.succeedsWith("X-Real-IP")
        _ <- services.configService.getPasswordRegex.succeedsWith(".*")
        _ <- services.configService.getPhoneRegions.succeedsWith(Nil)
        _ <- started(services)
        _ <- services.router.supersedes.succeedsWith(())
        _ <- services.router.end.succeedsWith(true)
        _ <- services.router.submitHanded.succeedsWith(
          (ConversationResult.RenderStep(ConversationRouterSpec.initialRecord.step), ConversationRouterSpec.initialRecord),
        )
        _ <- services.router.submitRegistered.succeedsWith(
          (ConversationResult.RenderStep(ConversationRouterSpec.initialRecord.step), ConversationRouterSpec.initialRecord),
        )
        _ <- services.renderService.renderSubmit.succeedsWith(Response.seeOther(URL.root / "challenge"))
        responses <- ZIO.foreachPar(List.fill(copies)(()))(_ => client.batched(request))
        response = responses.head
        result <- verify(response)
      yield
        (if copies == 1 then assertTrue(response.status == expectedStatus) else assertCompletes) && result && verifyServices(services) && verifyAll(
          responses,
        )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  private def body(expected: String)(response: Response) = response.body.asString.map(text => assertTrue(text == expected))

  private val startedCookie = (response: Response) => response.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name)

  /** What an honest browser can arrive with, a tampered seal included, gets the page of a sign-in that cannot go on; only what a request that no edge
    * made can carry is a bare 400. Either way the refusal is said in a header, for the edge to count, and nothing is taken or started. */
  private def refusedAtOpen =
    List(
      (CellHandoff.Refused.Expired, true),
      (CellHandoff.Refused.Elsewhere, true),
      (CellHandoff.Refused.Malformed, true),
      (CellHandoff.Refused.Forged, true),
      (CellHandoff.Refused.Purpose, false),
      (CellHandoff.Refused.NotACell, false),
      (CellHandoff.Refused.TooLarge, false),
    ).map: (reason, page) =>
      intakeCase(
        description = s"a seal refused as ${reason.code} is answered with ${
            if page then "the expired page of its client" else if reason == CellHandoff.Refused.TooLarge then "a bare 413" else "a bare 400"
          } and the code in the refusal header",
        request = intake(envelope()),
        expectedStatus =
          if page then Status.Ok else if reason == CellHandoff.Refused.TooLarge then Status.RequestEntityTooLarge else Status.BadRequest,
        open = Left(reason),
        verify = response =>
          (if page then body(ExpiredKnownPage)(response) else response.body.asString.map(text => assertTrue(text.isEmpty))).map(shape =>
            shape && assertTrue(
              refusedHeader(response).contains(reason.code),
              response.header(Header.CacheControl).exists(_.renderedValue.contains("no-store")),
            ),
          ),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.authService.authorize.calls.isEmpty,
            services.parser.validate.calls.isEmpty,
          ),
      )

  val spec = suite("CellHandoffController")(
    suite("an address")(
      intakeCase(
        description =
          "starts the request here with its address as the login hint (of an address seal alone), as at /authorize, takes the seal once and sends the browser to the step with the cookie of the conversation",
        request = intake(envelope()),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Address, payload(superseded = Some(superseded)))),
        verify = response =>
          ZIO.succeed(
            assertTrue(
              response.header(Header.Location).map(_.url.encode).contains("/challenge"),
              startedCookie(response),
              refusedHeader(response).isEmpty,
            ),
          ),
        verifyServices = services =>
          assertTrue(
            services.handoff.open.calls == List("the.seal.jws"),
            services.assertions.recordIfAbsent.calls.map(c => (c._1, c._2)) == List(("cell handoff", "jti-1")),
            // the request is validated as any authorization request, and handed: this cell does not ask central where the address goes
            services.parser.validate.calls.size == 1,
            services.authService.authorizeHanded.calls.size == 1 && services.authService.authorize.calls.isEmpty,
            // the session the browser had in the first cell is written on the conversation this one starts
            services.router.supersedes.calls == List((authId, superseded)),
          ),
      ),
      intakeCase(
        description = "answers a script in the shape it reads: the redirect as data, with the cookie the answer sets",
        request = intake(envelope()),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Address, payload(inline = true))),
        verify = response =>
          response.body.asString.map(text =>
            assertTrue(
              text.fromJson[InlineStep] == Right(InlineStep(next = Some("/challenge"), challenge = None, otp = false)),
              startedCookie(response),
            ),
          ),
      ),
      intakeCase(
        description = "takes the browser's own conversation cookie as the one the seal was made for, and records nothing for a seal made for another",
        request = intake(envelope(), conversation = Some("another-browsers-cookie")),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        verify = response => body(ExpiredKnownPage)(response).map(_ && assertTrue(refusedHeader(response).contains("another_browser"))),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.supersedes.calls.isEmpty,
          ),
      ),
      intakeCase(
        description = "refuses a request that carries no conversation cookie as another browser, and starts nothing",
        request = intake(envelope(), conversation = None),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("another_browser"))),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.authService.authorizeHanded.calls.isEmpty),
      ),
      intakeCase(
        description = "refuses a seal that was presented before with the expired page of its client, and starts nothing",
        request = intake(envelope()),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        taken = false,
        verify = response => body(ExpiredKnownPage)(response).map(_ && assertTrue(refusedHeader(response).contains("replayed"))),
        verifyServices = services => assertTrue(services.authService.authorizeHanded.calls.isEmpty, services.router.supersedes.calls.isEmpty),
      ),
      intakeCase(
        description = "refuses a request that carries a body: an address seal has none to replay",
        request = intake(envelope(body = Some(form))),
        expectedStatus = Status.BadRequest,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("body"))),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.authService.authorizeHanded.calls.isEmpty),
      ),
    ),
    suite("a submission")(
      intakeCase(
        description =
          "has the conversation it starts check the login and password from the body the browser sent, whose CSRF token is not looked at, and the locale the form was submitted in",
        request = intake(envelope(body = Some(form))),
        expectedStatus = Status.SeeOther,
        open = Right(opened(
          CellHandoff.Purpose.Submission,
          payload(body = Some(CellHandoff.bodyDigest(formBytes)), uiLocale = Some("kk"), superseded = Some(superseded)),
        )),
        started = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verify = response => ZIO.succeed(assertTrue(startedCookie(response))),
        verifyServices = services =>
          assertTrue(
            // started as a request that was handed here, so that it is not handed on; the address is not in it
            services.authService.authorizeHanded.calls.size == 1 && services.authService.authorize.calls.isEmpty,
            services.router.submitHanded.calls.map(c => (c._1, c._2, c._3, c._4)) ==
              List((
                authId,
                LoginPasswordSubmission(versola.user.model.Login("user"), versola.auth.model.Password("s3cret"), "first-cells-csrf"),
                None,
                Some("kk"),
              )),
            // before the submission is checked
            services.router.supersedes.calls == List((authId, superseded)),
          ),
      ),
      intakeCase(
        description = "has a passkey checked with the assertion request the seal carries",
        request = intake(envelope(body = Some(passkeyForm))),
        expectedStatus = Status.SeeOther,
        open = Right(
          opened(
            CellHandoff.Purpose.Submission,
            payload(
              body = Some(CellHandoff.bodyDigest(Chunk.fromArray(passkeyForm.getBytes(StandardCharsets.UTF_8)))),
              passkey = Some(passkeyRequest),
            ),
          ),
        ),
        started = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verifyServices = services =>
          assertTrue(
            services.router.submitHanded.calls.size == 1,
            services.router.submitHanded.calls.head._2.isInstanceOf[PasskeyAssertionSubmission],
            services.router.submitHanded.calls.head._3.contains(passkeyRequest),
          ),
      ),
      intakeCase(
        description =
          "refuses a body that is not the one the seal was made for, however well the seal is signed: a changed password is not sent on, and the seal is not spent",
        request = intake(envelope(body = Some(form.replace("s3cret", "other")))),
        expectedStatus = Status.BadRequest,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("body"))),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.submitHanded.calls.isEmpty,
          ),
      ),
      intakeCase(
        description = "refuses a request that carries no body: a submission is the body it was made for",
        request = intake(envelope()),
        expectedStatus = Status.BadRequest,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("body"))),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.router.submitHanded.calls.isEmpty),
      ),
      intakeCase(
        description = "refuses the right body with the wrong conversation cookie: another browser, and the seal is not spent",
        request = intake(envelope(body = Some(form)), conversation = Some("another-browsers-cookie")),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("another_browser"))),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.router.submitHanded.calls.isEmpty),
      ),
      intakeCase(
        description = "refuses a body that is not base64url as malformed, before the seal is opened for it",
        request = Request.post(
          URL.root / "cell" / "handoff",
          Body.fromString(HandoffForward.Envelope(seal = "the.seal.jws", body = Some("not base64!")).toJson),
        ).addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request(ConversationCookie.name, firstCellsCookie)))),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("malformed"))),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.router.submitHanded.calls.isEmpty),
      ),
    ),
    suite("what the seal says and the request does not")(
      intakeCase(
        description = "two requests that present one seal at once start exactly one sign-in: the other is refused as presented before",
        request = intake(envelope(body = Some(form))),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        started = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
        copies = 2,
        verifyAll = responses =>
          assertTrue(
            responses.map(_.status).sortBy(_.code) == List(Status.Ok, Status.SeeOther),
            responses.count(startedCookie) == 1,
            responses.count(response => refusedHeader(response).contains("replayed")) == 1,
          ),
        verifyServices = services =>
          assertTrue(
            services.authService.authorizeHanded.calls.size == 1,
            services.router.submitHanded.calls.size == 1,
          ),
      ),
      intakeCase(
        description = "uses the address of the client the seal carries, and not any header of the request the edge posted",
        request = intake(envelope(body =
          Some(form),
        )).addHeader(Header.Custom("X-Real-IP", "203.0.113.99")).addHeader(Header.Custom("X-Forwarded-For", "203.0.113.98")),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes)), ip = Some("198.51.100.7")))),
        started = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verifyServices = services => assertTrue(services.router.submitHanded.calls.map(_._5) == List(Some("198.51.100.7"))),
      ),
      intakeCase(
        description = "has a seal without an address read none, whatever the request says",
        request = intake(envelope(body = Some(form))).addHeader(Header.Custom("X-Real-IP", "203.0.113.99")),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        started = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verifyServices = services => assertTrue(services.router.submitHanded.calls.map(_._5) == List(None)),
      ),
      intakeCase(
        description = "uses the address the seal carries for a registration as well",
        request = intake(envelope()).addHeader(Header.Custom("X-Real-IP", "203.0.113.99")),
        expectedStatus = Status.SeeOther,
        open = Right(
          opened(
            CellHandoff.Purpose.Registration,
            payload(
              registered = Some(CellHandoff.RegisteredPayload(Some(Email("user@example.com")), None, verified, tenant)),
              ip = Some("198.51.100.7"),
            ),
          ),
        ),
        verifyServices = services => assertTrue(services.router.submitRegistered.calls.map(_._4) == List(Some("198.51.100.7"))),
      ),
      intakeCase(
        description = "reads the session cookie of this cell as no session for a seal of an address, so that it never answers with a code",
        request = intake(envelope()),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        validated = Right(baseRequest.copy(
          sessionId = Some(SessionId(Array.fill(32)(1.toByte))),
          sessionCell = Some(RoutingKey.CellId.parse("kz-1").toOption.get),
        )),
        verifyServices = services =>
          assertTrue(services.authService.authorizeHanded.calls.map(r => (r.sessionId, r.sessionCell)) == List((None, None))),
      ),
      intakeCase(
        description = "reads the session cookie of this cell as no session for a submission whose cookie names another cell",
        request = intake(envelope(body = Some(form))),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        validated = Right(baseRequest.copy(
          sessionId = Some(SessionId(Array.fill(32)(1.toByte))),
          sessionCell = Some(RoutingKey.CellId.parse("kz-9").toOption.get),
        )),
        started = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verifyServices = services =>
          assertTrue(services.authService.authorizeHanded.calls.map(r => (r.sessionId, r.sessionCell)) == List((None, None))),
      ),
      intakeCase(
        description = "keeps the session cookie for a seal of the browser's session (sso), which is what it is for",
        request = intake(envelope()),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Sso, payload(cookie = None))),
        validated = Right(baseRequest.copy(sessionId = Some(SessionId(Array.fill(32)(1.toByte))), sessionCell = None)),
        started = _.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verifyServices = services => assertTrue(services.authService.authorize.calls.map(_.sessionId.isDefined) == List(true)),
      ),
      intakeCase(
        description = "reads the body as a form whatever type the envelope claims: no multipart is parsed",
        request = Request.post(
          URL.root / "cell" / "handoff",
          Body.fromString(s"""{"seal":"the.seal.jws","body":"${Base64.urlEncode(
              form.getBytes(StandardCharsets.UTF_8),
            )}","contentType":"multipart/form-data; boundary=x"}"""),
        ).addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request(ConversationCookie.name, firstCellsCookie)))),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Submission, payload(body = Some(CellHandoff.bodyDigest(formBytes))))),
        started = _.authService.authorizeHanded.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verifyServices = services =>
          assertTrue(
            services.router.submitHanded.calls.map(_._2) ==
              List(LoginPasswordSubmission(versola.user.model.Login("user"), versola.auth.model.Password("s3cret"), "first-cells-csrf")),
          ),
      ),
    ),
    suite("a registration")(
      intakeCase(
        description =
          "validates the request without a login hint, even from a seal that carries one: the conversation must not begin knowing the user of an address that is held by now",
        request = intake(envelope()),
        expectedStatus = Status.SeeOther,
        open = Right(
          opened(
            CellHandoff.Purpose.Registration,
            payload(registered = Some(CellHandoff.RegisteredPayload(Some(Email("user@example.com")), None, verified, tenant))).copy(
              params = Map("client_id" -> List("test-client"), "login_hint" -> List("user@example.com")),
            ),
          ),
        ),
        verifyServices = services => assertTrue(services.parser.validate.calls.map(_._1.keySet) == List(Set("client_id"))),
      ),
      intakeCase(
        description =
          "starts the request here and has the conversation it starts take what the first cell verified, with the cookie of that conversation",
        request = intake(envelope()),
        expectedStatus = Status.SeeOther,
        open = Right(
          opened(
            CellHandoff.Purpose.Registration,
            payload(
              registered = Some(CellHandoff.RegisteredPayload(Some(Email("user@example.com")), None, verified, tenant)),
              superseded = Some(superseded),
            ),
          ),
        ),
        verify = response => ZIO.succeed(assertTrue(startedCookie(response))),
        verifyServices = services =>
          assertTrue(
            services.router.submitRegistered.calls.map(c => (c._1, c._2)) ==
              List((authId, CellHandoff.Registered(credential = Left(Email("user@example.com")), verified = verified, tenantId = tenant))),
            services.router.supersedes.calls == List((authId, superseded)),
          ),
      ),
      intakeCase(
        description = "answers a script in the shape it reads",
        request = intake(envelope()),
        expectedStatus = Status.Ok,
        open = Right(
          opened(
            CellHandoff.Purpose.Registration,
            payload(inline = true, registered = Some(CellHandoff.RegisteredPayload(Some(Email("user@example.com")), None, verified, tenant))),
          ),
        ),
        verify = response =>
          response.body.asString.map(text => assertTrue(text.fromJson[InlineStep].exists(_.next.contains("/challenge")), startedCookie(response))),
      ),
      intakeCase(
        description = "refuses a request whose conversation cookie is not the one the seal was made with, and takes nothing",
        request = intake(envelope(), conversation = Some("another-browsers-cookie")),
        expectedStatus = Status.Ok,
        open = Right(
          opened(
            CellHandoff.Purpose.Registration,
            payload(registered = Some(CellHandoff.RegisteredPayload(Some(Email("user@example.com")), None, verified, tenant))),
          ),
        ),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("another_browser"))),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.isEmpty, services.router.submitRegistered.calls.isEmpty),
      ),
      intakeCase(
        description = "a seal that carries no credential, or two, is one no cell made: refused, and nobody is registered",
        request = intake(envelope()),
        expectedStatus = Status.Ok,
        open =
          Right(opened(CellHandoff.Purpose.Registration, payload(registered = Some(CellHandoff.RegisteredPayload(None, None, verified, tenant))))),
        verifyServices = services => assertTrue(services.router.submitRegistered.calls.isEmpty),
      ) @@ TestAspect.silentLogging,
    ),
    suite("a request that was handed whole")(
      intakeCase(
        description =
          "an authorize seal is started with its address as the login hint and needs no cookie of the browser's: there was none in the first cell",
        request = intake(envelope(), conversation = None),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Authorize, payload(cookie = None, pushed = true, superseded = Some(superseded)))),
        verify = response => ZIO.succeed(assertTrue(startedCookie(response))),
        verifyServices = services =>
          assertTrue(
            services.authService.authorizeHanded.calls.size == 1,
            services.router.supersedes.calls == List((authId, superseded)),
            services.router.submitHanded.calls.isEmpty,
          ),
      ),
      intakeCase(
        description =
          "an sso seal is started as at /authorize with the browser's own session cookie, which an edge forwards with the request, and is not handed on",
        request = intake(envelope(), conversation = None, more = List(Cookie.Request(SessionCookie.name, "browsers-session-cookie"))),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Sso, payload(cookie = None, pushed = true))),
        started = _.authService.authorize.succeedsWith(AuthorizeResponse.Initialize(authId)),
        verify = response => ZIO.succeed(assertTrue(startedCookie(response))),
        verifyServices = services =>
          assertTrue(
            services.authService.authorize.calls.size == 1 && services.authService.authorizeHanded.calls.isEmpty,
            // the session cookie of the browser is in the request the parameters are validated with
            services.parser.validate.calls.head._2.cookie(SessionCookie.name).map(_.content).contains("browsers-session-cookie"),
            // nothing of the first cell is written on the conversation
            services.router.supersedes.calls.isEmpty,
          ),
      ),
      intakeCase(
        description =
          "a sign-in that would be handed on again is not: no directive is made at the second hop, and the client is told temporarily_unavailable",
        request = intake(envelope(), conversation = None),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Authorize, payload(cookie = None))),
        started = _.authService.authorizeHanded.succeedsWith(
          AuthorizeResponse.HandedOff(
            home = RoutingKey.CellId.parse("kz-3").toOption.get,
            credential = Left(Email("user@example.com")),
            authId = authId,
            conversation = ConversationRouterSpec.initialRecord,
          ),
        ),
        verify = response =>
          ZIO.succeed(
            assertTrue(
              response.header(Header.Location).exists(h =>
                h.renderedValue.startsWith("https://example.com/callback?") && h.renderedValue.contains("error=temporarily_unavailable"),
              ),
              response.headers(Header.SetCookie).isEmpty,
            ),
          ),
        verifyServices = services => assertTrue(services.handoff.seal.calls.isEmpty),
      ),
      intakeCase(
        description = "a session in a third cell is read as no session at the second hop: the request is run again without it, and not handed on",
        request = intake(envelope(), conversation = None),
        expectedStatus = Status.SeeOther,
        open = Right(opened(CellHandoff.Purpose.Sso, payload(cookie = None))),
        started = services =>
          ZIO.succeed(
            services.authService.authorize.returns(call =>
              ZIO.succeed(if call.sessionId.isDefined then AuthorizeResponse.SessionElsewhere(RoutingKey.CellId.parse("kz-3").toOption.get)
              else AuthorizeResponse.Initialize(authId)),
            ),
          ),
        verifyServices = services => assertTrue(services.handoff.seal.calls.isEmpty),
      ),
    ),
    suite("the request's parameters")(
      intakeCase(
        description =
          "are validated as those of any authorization request: one this cell does not accept is answered as at /authorize, and the seal is not spent",
        request = intake(envelope()),
        expectedStatus = Status.BadRequest,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        validated = Left(Error.BadRequest),
        verifyServices = services =>
          assertTrue(
            services.assertions.recordIfAbsent.calls.isEmpty,
            services.authService.authorizeHanded.calls.isEmpty,
            services.router.supersedes.calls.isEmpty,
          ),
      ),
      intakeCase(
        description =
          "a sign-in that cannot be started after its seal was taken is answered with the expired page of its client, and the cause is recorded",
        request = intake(envelope()),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        started = _.authService.authorizeHanded.failsWith(RuntimeException("database is down")),
        verify = body(ExpiredKnownPage),
        verifyServices = services => assertTrue(services.assertions.recordIfAbsent.calls.size == 1, services.router.supersedes.calls.isEmpty),
      ),
    ),
    suite("the body of the intake")(
      intakeCase(
        description = "that is not JSON is refused as malformed, and no seal is opened",
        request = Request.post(URL.root / "cell" / "handoff", Body.fromString("not json")),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("malformed"))),
        verifyServices = services => assertTrue(services.handoff.open.calls.isEmpty),
      ),
      intakeCase(
        description = "that has no seal is refused as malformed",
        request = Request.post(URL.root / "cell" / "handoff", Body.fromString("""{"body":null}""")),
        expectedStatus = Status.Ok,
        open = Right(opened(CellHandoff.Purpose.Address, payload())),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("malformed"))),
        verifyServices = services => assertTrue(services.handoff.open.calls.isEmpty),
      ),
      intakeCase(
        description = "that is over what an edge sends is refused as too large before it is read, and no seal is opened",
        request = intake(envelope(body = Some("x" * HandoffForward.MaxEnvelopeBytes))),
        expectedStatus = Status.RequestEntityTooLarge,
        open = Right(opened(CellHandoff.Purpose.Submission, payload())),
        verify = response => ZIO.succeed(assertTrue(refusedHeader(response).contains("too_large"))),
        verifyServices = services => assertTrue(services.handoff.open.calls.isEmpty),
      ),
    ),
    suite("a seal refused when it is opened")(refusedAtOpen*),
  )
