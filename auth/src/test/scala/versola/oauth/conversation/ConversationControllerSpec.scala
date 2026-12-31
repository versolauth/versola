package versola.oauth.conversation

import org.scalamock.stubs.Stub
import versola.antifraud.Challenge
import versola.auth.TestEnvConfig
import versola.auth.model.{OtpCode, PasskeyName, Password}
import versola.oauth.authorize.AuthorizationResponseService
import versola.oauth.authorize.model.ResponseMode
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{AuthFlow, AuthMethodRef, ClientId, PassedFactorRecord, PhoneRegion, ScopeToken, TenantId}
import versola.oauth.conversation.model.{AuthId, ConversationRecord, ConversationStep, Error}
import versola.oauth.handoff.CellHandoff
import versola.oauth.jwks.JwksService
import versola.oauth.model.{CodeChallenge, CodeChallengeMethod, ConversationCookie}
import versola.user.model.Login
import versola.util.http.{ControllerSpec, HandoffForward, NoopTracing, Observability}
import versola.util.{Email, Phone, RoutingKey, UnitSpecBase}
import zio.*
import zio.http.*
import zio.internal.stacktracer.SourceLocation
import zio.json.*
import zio.metrics.{Metric, MetricLabel}
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.time.Instant
import java.util.UUID

object ConversationControllerSpec extends UnitSpecBase:
  type Service = ConversationRouter

  val authId = AuthId(UUID.fromString("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
  val clientId = ClientId("test-client")
  val email = Email("test@example.com")
  val phone = Phone("+12025551234")
  val otpCode = OtpCode("123456")
  val conversationCookie = Header.Cookie(
    NonEmptyChunk(
      Cookie.Request(
        ConversationCookie.name,
        ConversationCookie.responseCookie(
          ConversationCookie(
            authId,
            clientId,
            redirectUri = "https://example.com/callback",
            state = Some("test-state"),
            responseMode = Some(ResponseMode.Query),
            useFragment = None,
          ),
          Duration.Zero,
          TestEnvConfig.coreConfig.security.conversationCookieSecret,
          cell = None,
        ).content,
      ),
    ),
  )

  val conversationResult = ConversationResult.RenderStep(
    ConversationStep.Otp(
      real = Some(ConversationStep.Otp.Real(otpCode)),
      timesRequested = 1,
      timesSubmitted = 0,
      factorIndex = 0,
      rateLimitExceeded = false,
      lockedSeconds = 0,
      lastSentAt = None,
    ),
  )

  val record = ConversationRecord(
    clientId = ClientId("test-client"),
    redirectUri = URL.decode("https://example.com/callback").toOption.get,
    scope = Set(ScopeToken("openid")),
    codeChallenge = Some(CodeChallenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")),
    codeChallengeMethod = Some(CodeChallengeMethod.S256),
    state = None,
    userId = None,
    credential = None,
    step = ConversationStep.Otp(
      real = None,
      timesRequested = 1,
      timesSubmitted = 0,
      factorIndex = 0,
      rateLimitExceeded = false,
      lockedSeconds = 0,
      lastSentAt = None,
    ),
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    responseType = zio.prelude.NonEmptySet(versola.oauth.authorize.model.ResponseTypeEntry.Code),
    responseMode = versola.oauth.authorize.model.ResponseMode.Query,
    userEmail = None,
    userPhone = None,
    userLogin = None,
    userClaims = None,
    authFlow = AuthFlow.default,
    registrationFlow = None,
    registrationStep = None,
    userAgent = None,
    userAgentCookie = None,
    version = 0,
    amr = Map.empty,
    needsPasswordChange = false,
    targetAcr = None,
    csrfToken = "test-csrf",
    priorSessionId = None,
    resources = Nil,
    authorizationDetails = None,
    grantedScope = None,
    promptConsent = false,
    dpopJkt = None,
  )

  def successfulSubmitTestCase(
      description: String,
      request: Request,
      submission: (AuthId, Submission, Option[String], Option[String]),
      ipHeader: String = "X-Real-IP",
      expectedLocation: String = "/challenge",
      scripted: Boolean = false,
  )(using
      loc: SourceLocation,
      trace: Trace,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        formService <- ConversationRenderService.live
          .build
          .provideSome[zio.Scope](
            ZLayer.succeed(TestEnvConfig.coreConfig),
            ZLayer.succeed(configuration),
            ZLayer.succeed(TestEnvConfig.jwksService),
            ZLayer.succeed(stub[CodeAlternativeService]),
            AuthorizationResponseService.live,
          )

        tracing <- NoopTracing.layer.build

        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes
              .provideEnvironment(
                ZEnvironment(router)
                  ++ ZEnvironment(TestEnvConfig.coreConfig)
                  ++ ZEnvironment(configuration)
                  ++ formService
                  ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
              ),
          ),
        )
        _ <- configuration.getPhoneRegions.succeedsWith(List.empty)
        _ <- configuration.getPasswordRegex.succeedsWith(".*")
        _ <- configuration.getIpHeader.succeedsWith(ipHeader)
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.submit.succeedsWith((conversationResult, record))

        response <- client.batched(request)

        submitCalls = router.submit.calls
        body <- response.body.asString
      yield
        // A script gets the redirect as data, a plain form the redirect itself.
        (if scripted then
           assertTrue(response.status == Status.Ok, body.fromJson[InlineStep] == Right(InlineStep(Some(expectedLocation), None, otp = true)))
         else assertTrue(response.status == Status.SeeOther, response.header(Header.Location).map(_.url.encode).contains(expectedLocation))) &&
          assertTrue(submitCalls == List(submission))
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  /** A submit a page's script sent (`proof_inline`): the redirect comes back as data, or the challenge to answer. */
  def scriptSubmitTestCase(
      description: String,
      result: ConversationResult.Render,
      expected: InlineStep,
      setCookies: Option[List[String]],
      proofFields: (String, String)*,
  )(using
      loc: SourceLocation,
      trace: Trace,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        formService <- ConversationRenderService.live
          .build
          .provideSome[zio.Scope](
            ZLayer.succeed(TestEnvConfig.coreConfig),
            ZLayer.succeed(configuration),
            ZLayer.succeed(TestEnvConfig.jwksService),
            ZLayer.succeed(stub[CodeAlternativeService]),
            AuthorizationResponseService.live,
          )
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes
              .provideEnvironment(
                ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ formService ++ ZEnvironment(
                  stub[CellHandoff],
                ) ++ tracing,
              ),
          ),
        )
        _ <- configuration.getPhoneRegions.succeedsWith(List.empty)
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.submit.succeedsWith((result, record))
        response <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "phone",
            body = Body.fromURLEncodedForm(Form.fromStrings(Seq("phone" -> phone, "csrf" -> "") ++ proofFields*)),
          ).addHeader(conversationCookie),
        )
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        response.header(Header.Location).isEmpty,
        body.fromJson[InlineStep] == Right(expected),
        // what the answer sets is what a plain submit's would have set: the script's fetch keeps it, and the page then follows `next`
        setCookies.forall(_ == response.headers(Header.SetCookie).map(_.renderedValue).toList),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  def rejectedSubmitTestCase(
      description: String,
      request: Request,
      passwordRegex: String = "^[0-9]+$",
  )(using
      loc: SourceLocation,
      trace: Trace,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        formService <- ConversationRenderService.live
          .build
          .provideSome[zio.Scope](
            ZLayer.succeed(TestEnvConfig.coreConfig),
            ZLayer.succeed(configuration),
            ZLayer.succeed(TestEnvConfig.jwksService),
            ZLayer.succeed(stub[CodeAlternativeService]),
            AuthorizationResponseService.live,
          )

        tracing <- NoopTracing.layer.build

        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes
              .provideEnvironment(
                ZEnvironment(router)
                  ++ ZEnvironment(TestEnvConfig.coreConfig)
                  ++ ZEnvironment(configuration)
                  ++ formService
                  ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
              ),
          ),
        )
        _ <- configuration.getPasswordRegex.succeedsWith(passwordRegex)
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))

        response <- client.batched(request)
        submitCalls = router.submit.calls
      yield assertTrue(
        response.status == Status.BadRequest,
        submitCalls.isEmpty,
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  private val home = RoutingKey.CellId.parse("kz-2").toOption.get
  private val handedEmail = Email("user@example.com")
  private val registered = CellHandoff.Registered(
    credential = Left(handedEmail),
    verified = PassedFactorRecord(at = Instant.ofEpochSecond(1_000L), methods = Set(AuthMethodRef.otp)),
    tenantId = TenantId("tenant-1"),
  )
  private val kept = record.copy(version = 3)
  private val ForwardedHeader = Header.Custom(HandoffForward.Header, HandoffForward.Value)

  /** What a request that hands a sign-in over left behind, to be asserted on. */
  final case class Handed(
      response: Response,
      text: String,
      router: Stub[ConversationRouter],
      handoff: Stub[CellHandoff],
      render: Stub[ConversationRenderService],
      body: Chunk[Byte],
  )

  /** A submission that the router answers with `result`, which names a cell that holds the sign-in (`ConversationController.handOver`).
    *
    * @param forwarded whether the request carries the header an edge that makes the second hop adds
    * @param seal what sealing answers
    * @param written what keeping the conversation answers, when it is reached
    */
  def handOverTestCase(
      description: String,
      target: URL,
      form: Form,
      result: ConversationResult.Render,
      forwarded: Boolean,
      seal: Either[Throwable, String],
      written: Boolean,
      unforwarded: Option[String] = None,
  )(verify: Handed => TestResult)(using
      loc: SourceLocation,
      trace: Trace,
  ) =
    test(description) {
      val body = Body.fromURLEncodedForm(form)
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        handoff = stub[CellHandoff]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(renderService) ++
                ZEnvironment(handoff) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getPasswordRegex.succeedsWith(".*")
        _ <- configuration.getPhoneRegions.succeedsWith(List.empty)
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.submit.succeedsWith((result, record))
        _ <- seal.fold(handoff.seal.failsWith(_), handoff.seal.succeedsWith(_))
        _ <- router.keep.succeedsWith(written)
        _ <- renderService.renderSubmit.succeedsWith(Response.seeOther(URL.root / "challenge"))
        bytes <- body.asChunk
        counted = (purpose: String) => Metric.counter("auth_handoff_unforwarded_total").tagged(MetricLabel("purpose", purpose)).value.map(_.count)
        before <- ZIO.foreach(unforwarded.toList)(counted)
        request = Request.post(url = target, body = body).addHeader(conversationCookie)
        response <- client.batched(if forwarded then request.addHeader(ForwardedHeader) else request)
        text <- response.body.asString
        after <- ZIO.foreach(unforwarded.toList)(counted)
      yield verify(Handed(response, text, router, handoff, renderService, bytes)) &&
        // a request that no edge forwarded is counted, by the purpose its seal would have had
        assertTrue(after.zip(before).forall((a, b) => a - b == 1.0))
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  private def directiveOf(response: Response) = response.body.asString.map(_.fromJson[HandoffForward.Directive])

  /** Each of the three is refused alike without an edge that forwards: a 421 shown to a browser is a dead end, and nobody would follow it. */
  private def unforwardedCases =
    List(
      (
        "a login and password",
        URL.empty / "challenge" / "login-password",
        Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)),
        "submission",
      ),
      (
        "an address",
        URL.empty / "challenge" / "email",
        Form.fromStrings("email" -> handedEmail, "csrf" -> ""),
        ConversationResult.Handoff(home, ConversationResult.Handoff.Address(credential = Left(handedEmail), conversation = kept)),
        "address",
      ),
      (
        "a registration",
        URL.empty / "challenge" / "otp",
        Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ConversationResult.Handoff(home, ConversationResult.Handoff.Registration(registered = registered, conversation = kept)),
        "registration",
      ),
    ).map: (what, target, form, result, purpose) =>
      handOverTestCase(
        description =
          s"$what for another cell, from a request that no forwarding edge carried, gets no directive: the step's service unavailable, nothing sealed, the conversation as it was",
        target = target,
        form = form,
        result = result,
        forwarded = false,
        seal = Right("the.sealed.jws"),
        written = true,
        unforwarded = Some(purpose),
      ) { handed =>
        assertTrue(
          handed.response.status == Status.SeeOther,
          handed.handoff.seal.calls.isEmpty,
          handed.router.keep.calls.isEmpty && handed.router.end.calls.isEmpty,
          handed.render.renderSubmit.calls.map(_._1) == List(ConversationResult.ServiceUnavailable),
        )
      }

  val spec = suite("ConversationController")(
    scriptSubmitTestCase(
      description = "a script's submit gets the redirect as data instead of a 303, and is told that a code was sent",
      result = conversationResult,
      expected = InlineStep(next = Some("/challenge"), challenge = None, otp = true),
      setCookies = None,
      ProofInput.InlineField -> "1",
    ),
    scriptSubmitTestCase(
      description = "a script's submit that left the code step pending is not told that a code was sent",
      result = ConversationResult.RenderStep(
        ConversationStep.Otp(
          real = None,
          timesRequested = 0,
          timesSubmitted = 0,
          factorIndex = 0,
          rateLimitExceeded = false,
          lockedSeconds = 0,
          lastSentAt = None,
        ),
      ),
      expected = InlineStep(next = Some("/challenge"), challenge = None, otp = false),
      setCookies = None,
      ProofInput.InlineField -> "1",
    ),
    scriptSubmitTestCase(
      description = "a script's submit that was asked for a proof gets the challenge to answer, and nothing else",
      result = ConversationResult.Challenged(Challenge("pow", "tok.en", 16, Map("seed" -> "abc", "difficulty" -> "16"))),
      expected = InlineStep(next = None, challenge = Some(InlineChallenge("pow", "tok.en", Map("seed" -> "abc", "difficulty" -> "16"))), otp = false),
      setCookies = None,
      ProofInput.InlineField -> "1",
    ),
    successfulSubmitTestCase(
      description = "a plain submit is redirected as ever, and carries no proof",
      request = Request.post(
        url = URL.empty / "challenge" / "phone",
        body = Body.fromURLEncodedForm(Form.fromStrings("phone" -> phone, "csrf" -> "")),
      ).addHeader(conversationCookie),
      submission = (authId, PhoneSubmission(phone, ProofInput.NoScript, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "a submit sent from script says so",
      request = Request.post(
        url = URL.empty / "challenge" / "phone",
        body = Body.fromURLEncodedForm(Form.fromStrings("phone" -> phone, "csrf" -> "", ProofInput.InlineField -> "1")),
      ).addHeader(conversationCookie),
      submission = (authId, PhoneSubmission(phone, ProofInput.Asked, ""), None, None),
      scripted = true,
    ),
    successfulSubmitTestCase(
      description = "a submit made again with the token and its solution carries both, for a resend as for a phone",
      request = Request.post(
        url = URL.empty / "challenge" / "otp" / "resend",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("csrf" -> "", ProofInput.InlineField -> "1", ProofInput.TokenField -> "payload.mac", ProofInput.SolutionField -> "4711"),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, OtpResendSubmission(ProofInput.Answered("payload.mac", "4711"), ""), None, None),
      scripted = true,
    ),
    successfulSubmitTestCase(
      description = "submit email",
      request = Request.post(
        url = URL.empty / "challenge" / "email",
        body = Body.fromURLEncodedForm(
          Form(FormField.Text("email", email, MediaType.text.plain), FormField.Text("csrf", "", MediaType.text.plain)),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, EmailSubmission(email, ProofInput.NoScript, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit phone",
      request = Request.post(
        url = URL.empty / "challenge" / "phone",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("phone" -> phone, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, PhoneSubmission(phone, ProofInput.NoScript, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit otp",
      request = Request.post(
        url = URL.empty / "challenge" / "otp",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, OtpSubmission(otpCode, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit otp resend",
      request = Request.post(
        url = URL.empty / "challenge" / "otp" / "resend",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, OtpResendSubmission(ProofInput.NoScript, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit forwards ui_locale from query param, and the redirect to the next step carries it",
      request = Request.post(
        url = (URL.empty / "challenge" / "otp").addQueryParam("ui_locale", "ru"),
        body = Body.fromURLEncodedForm(
          Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, OtpSubmission(otpCode, ""), Some("ru"), None),
      expectedLocation = "/challenge?ui_locale=ru",
    ),
    successfulSubmitTestCase(
      description = "submit ignores a malformed ui_locale",
      request = Request.post(
        url = (URL.empty / "challenge" / "otp").addQueryParam("ui_locale", "ru;Domain=evil.test"),
        body = Body.fromURLEncodedForm(
          Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, OtpSubmission(otpCode, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit reads the tenant-configured header (X-Real-IP) as the throttle ip",
      request = Request.post(
        url = URL.empty / "challenge" / "otp",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie).addHeader("X-Real-IP", "9.9.9.9"),
      submission = (authId, OtpSubmission(otpCode, ""), None, Some("9.9.9.9")),
    ),
    successfulSubmitTestCase(
      description = "submit reads the tenant-configured header (X-Forwarded-For), taking the rightmost value, not one the client wrote on the left",
      request = Request.post(
        url = URL.empty / "challenge" / "otp",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie).addHeader("X-Forwarded-For", "7.7.7.7, 10.0.0.1"),
      submission = (authId, OtpSubmission(otpCode, ""), None, Some("10.0.0.1")),
      ipHeader = "X-Forwarded-For",
    ),
    successfulSubmitTestCase(
      description = "submit passes no ip when the configured header is absent from the request",
      request = Request.post(
        url = URL.empty / "challenge" / "otp",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, OtpSubmission(otpCode, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit passes no ip when the configured header does not match any request header",
      request = Request.post(
        url = URL.empty / "challenge" / "otp",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        ),
      ).addHeader(conversationCookie).addHeader("X-Real-IP", "9.9.9.9"),
      submission = (authId, OtpSubmission(otpCode, ""), None, None),
      ipHeader = "X-Forwarded-For",
    ),
    successfulSubmitTestCase(
      description = "submit login-password",
      request = Request.post(
        url = URL.empty / "challenge" / "login-password",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, LoginPasswordSubmission(Login("user"), Password("s3cret"), ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit passkey assertion",
      request = Request.post(
        url = URL.empty / "challenge" / "passkey",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("response" -> "{\"id\":\"cred-1\"}", "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, PasskeyAssertionSubmission("{\"id\":\"cred-1\"}", ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit passkey enroll",
      request = Request.post(
        url = URL.empty / "challenge" / "passkey" / "enroll",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("response" -> "{\"id\":\"cred-1\"}", "name" -> "My Phone", "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, PasskeyEnrollSubmission("{\"id\":\"cred-1\"}", PasskeyName("My Phone"), ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit passkey skip",
      request = Request.post(
        url = URL.empty / "challenge" / "passkey" / "skip",
        body = Body.fromURLEncodedForm(Form.fromStrings("csrf" -> "")),
      ).addHeader(conversationCookie),
      submission = (authId, PasskeySkipSubmission(""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit set-password",
      request = Request.post(
        url = URL.empty / "challenge" / "set-password",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("password" -> "s3cret!", "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, SetPasswordSubmission(Password("s3cret!"), ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit consent allow with the selected scope",
      request = Request.post(
        url = URL.empty / "challenge" / "consent",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("scope" -> "profile email", "csrf" -> ""),
        ),
      ).addHeader(conversationCookie),
      submission = (authId, ConsentAllowSubmission(Set(ScopeToken("profile"), ScopeToken("email")), ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit consent allow with no scope selected",
      request = Request.post(
        url = URL.empty / "challenge" / "consent",
        body = Body.fromURLEncodedForm(Form.fromStrings("csrf" -> "")),
      ).addHeader(conversationCookie),
      submission = (authId, ConsentAllowSubmission(Set.empty, ""), None, None),
    ),
    successfulSubmitTestCase(
      description = "submit consent deny",
      request = Request.post(
        url = URL.empty / "challenge" / "consent" / "deny",
        body = Body.fromURLEncodedForm(Form.fromStrings("csrf" -> "")),
      ).addHeader(conversationCookie),
      submission = (authId, ConsentDenySubmission(""), None, None),
    ),
    // versolauth/versola#557: a sign-in that belongs to another cell is handed to it by the edge that forwards the request.
    suite("a sign-in that another cell holds")(
      handOverTestCase(
        description =
          "a login and password for a user of another cell is answered to the edge as a 421 directive that replays the body, sealed over the request's own conversation cookie",
        target = URL.empty / "challenge" / "login-password",
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = true,
      ) { handed =>
        val sealing = handed.handoff.seal.calls.head
        assertTrue(
          handed.response.status == Status.MisdirectedRequest,
          handed.response.header(Header.CacheControl).contains(Header.CacheControl.NoStore),
          // the browser is given nothing: no cookie, no redirect
          handed.response.headers(Header.SetCookie).isEmpty && handed.response.header(Header.Location).isEmpty,
          handed.handoff.seal.calls.size == 1,
          sealing.purpose == CellHandoff.Purpose.Submission,
          sealing.to == home,
          sealing.cookie.contains(conversationCookie.value.head.content),
          sealing.body.contains(handed.body),
          sealing.passkeyRequest.isEmpty,
          !sealing.inline,
          sealing.conversation.contains(record),
          // the conversation stays, under a new version: the person is where they were if the other cell cannot take the sign-in
          handed.router.keep.calls == List((authId, record)),
          handed.router.end.calls.isEmpty,
          handed.render.renderSubmit.calls.isEmpty,
        )
      },
      handOverTestCase(
        description = "the directive names the cell and the seal, replays the body for a submission, and has no fallback",
        target = URL.empty / "challenge" / "login-password",
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = true,
      )(handed =>
        assertTrue(
          handed.text.fromJson[HandoffForward.Directive] ==
            Right(HandoffForward.Directive(error = "handoff", cell = "kz-2", seal = "the.sealed.jws", replay = true, fallback = None)),
        ),
      ),
      handOverTestCase(
        description = "the directive for an address or a registration does not replay a body: the other cell is sent the seal and what it carries",
        target = URL.empty / "challenge" / "email",
        form = Form.fromStrings("email" -> handedEmail, "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Address(credential = Left(handedEmail), conversation = kept)),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = true,
      )(handed => assertTrue(handed.text.fromJson[HandoffForward.Directive].exists(directive => !directive.replay && directive.fallback.isEmpty))),
      handOverTestCase(
        description = "carries the passkey request the result names, and the locale the form submitted",
        target = (URL.empty / "challenge" / "login-password").addQueryParam("ui_locale", "ru"),
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(Some("""{"challenge":"c"}"""))),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = true,
      ) { handed =>
        val sealing = handed.handoff.seal.calls.head
        assertTrue(sealing.passkeyRequest.contains("""{"challenge":"c"}"""), sealing.uiLocale.contains("ru"))
      },
      handOverTestCase(
        description =
          "an address that another cell holds is sealed as an address, with the address as the login hint, the conversation as it stands and no body to replay",
        target = URL.empty / "challenge" / "email",
        form = Form.fromStrings("email" -> handedEmail, "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Address(credential = Left(handedEmail), conversation = kept)),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = true,
      ) { handed =>
        val sealing = handed.handoff.seal.calls.head
        assertTrue(
          handed.response.status == Status.MisdirectedRequest,
          sealing.purpose == CellHandoff.Purpose.Address,
          sealing.params("login_hint") == List(handedEmail: String),
          sealing.cookie.contains(conversationCookie.value.head.content),
          sealing.body.isEmpty,
          !sealing.inline,
          sealing.conversation.contains(kept),
          handed.router.keep.calls == List((authId, kept)),
        )
      },
      handOverTestCase(
        description = "an address a script submitted is sealed as one, so that the cell it is handed to answers in the shape the script reads",
        target = URL.empty / "challenge" / "email",
        form = Form.fromStrings("email" -> handedEmail, "csrf" -> "", ProofInput.InlineField -> "1"),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Address(credential = Left(handedEmail), conversation = kept)),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = true,
      ) { handed =>
        // the directive is the edge's and is not shaped for a script: it is the same 421 as for a form
        assertTrue(
          handed.handoff.seal.calls.head.inline,
          handed.response.status == Status.MisdirectedRequest,
          handed.response.header(Header.Location).isEmpty,
        )
      },
      handOverTestCase(
        description =
          "the code of a registration this cell does not take is sealed with what was verified, over the conversation as it stands, and not replayed",
        target = URL.empty / "challenge" / "otp",
        form = Form.fromStrings("code" -> otpCode.toString, "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Registration(registered = registered, conversation = kept)),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = true,
      ) { handed =>
        val sealing = handed.handoff.seal.calls.head
        assertTrue(
          handed.response.status == Status.MisdirectedRequest,
          sealing.purpose == CellHandoff.Purpose.Registration,
          sealing.registered.contains(registered),
          // the credential is in `registered`; as the login hint it would start the conversation knowing the user of a held address, and skip the check
          !sealing.params.contains("login_hint"),
          sealing.body.isEmpty,
          sealing.cookie.contains(conversationCookie.value.head.content),
          sealing.conversation.contains(kept),
          handed.router.keep.calls == List((authId, kept)),
        )
      },
      suite("from a request that no forwarding edge carried")(unforwardedCases*),
      handOverTestCase(
        description = "keeps its conversation and answers the step's service unavailable when this cell has no key to seal with",
        target = URL.empty / "challenge" / "login-password",
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)),
        forwarded = true,
        seal = Left(CellHandoff.NoKey("kz-1")),
        written = true,
      ) { handed =>
        assertTrue(
          handed.response.status == Status.SeeOther,
          handed.router.keep.calls.isEmpty,
          handed.render.renderSubmit.calls.map(_._1) == List(ConversationResult.ServiceUnavailable),
        )
      },
      handOverTestCase(
        description =
          "keeps its conversation and answers the step's service unavailable when the conversation has been handed over as often as one may be, and counts it",
        target = URL.empty / "challenge" / "login-password",
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)),
        forwarded = true,
        seal = Left(CellHandoff.BudgetExhausted),
        written = true,
      ) { handed =>
        assertTrue(
          handed.response.status == Status.SeeOther,
          handed.router.keep.calls.isEmpty,
          handed.render.renderSubmit.calls.map(_._1) == List(ConversationResult.ServiceUnavailable),
        )
      },
      handOverTestCase(
        description =
          "answers a passkey assertion that was handed over before as the conversation that has ended: nothing is sealed twice, and the conversation is not written again",
        target = URL.empty / "challenge" / "login-password",
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(Some("""{"challenge":"c"}"""))),
        forwarded = true,
        seal = Left(CellHandoff.AssertionUsed),
        written = true,
      ) { handed =>
        assertTrue(handed.router.keep.calls.isEmpty, handed.render.renderSubmit.calls.isEmpty, handed.response.status != Status.MisdirectedRequest)
      },
      handOverTestCase(
        description = "gets no directive when another request has written the conversation first: one submission, one seal",
        target = URL.empty / "challenge" / "login-password",
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)),
        forwarded = true,
        seal = Right("the.sealed.jws"),
        written = false,
      ) { handed =>
        assertTrue(
          handed.response.status == Status.SeeOther,
          handed.response.header(Header.Location).map(_.url.encode).contains("/challenge"),
          handed.render.renderSubmit.calls.map(_._1) == List(ConversationResult.WriteConflict),
        )
      },
      handOverTestCase(
        description = "a seal that cannot be made for any other reason is a failure, and the conversation is not written",
        target = URL.empty / "challenge" / "login-password",
        form = Form.fromStrings("login" -> "user", "password" -> "s3cret", "csrf" -> ""),
        result = ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)),
        forwarded = true,
        seal = Left(IllegalStateException("a seal of 300000 characters is over what an edge sends")),
        written = true,
      ) { handed =>
        assertTrue(handed.response.status == Status.InternalServerError, handed.router.keep.calls.isEmpty)
      } @@ TestAspect.silentLogging,
    ),
    test("GET /challenge sends the render service's ETag when If-None-Match is present") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.succeedsWith(Some(record))
        _ <- renderService.renderStep.succeedsWith(Response.text("<html>Step</html>"))

        response <- client.batched(
          Request.get(URL.empty / "challenge")
            .addHeader(conversationCookie)
            .addHeader(Header.IfNoneMatch.ETags(NonEmptyChunk("\"abc\""))),
        )
        calls = renderService.renderStep.calls
      yield assertTrue(
        response.status == Status.Ok,
        calls == List((record, Some("\"abc\""), None)),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge renders conversation expired when the lookup fails with ConversationExpired") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.failsWith(Error.ConversationExpired)
        _ <- renderService.renderExpired.succeedsWith(Response.text("<html>Expired</html>"))

        response <- client.batched(Request.get(URL.empty / "challenge").addHeader(conversationCookie))
        body <- response.body.asString
      yield assertTrue(response.status == Status.Ok, body == "<html>Expired</html>")
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge returns 400 when the lookup fails with a plain Error") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.failsWith(Error.BadRequest)

        response <- client.batched(Request.get(URL.empty / "challenge").addHeader(conversationCookie))
      yield assertTrue(response.status == Status.BadRequest)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge surfaces an unexpected failure as 500") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.failsWith(new RuntimeException("boom"))

        response <- client.batched(Request.get(URL.empty / "challenge").addHeader(conversationCookie))
      yield assertTrue(response.status == Status.InternalServerError)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("POST /challenge renders conversation expired when submit fails with ConversationExpired") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.submit.failsWith(Error.ConversationExpired)
        _ <- renderService.renderExpired.succeedsWith(Response.text("<html>Expired</html>"))

        response <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "email",
            body = Body.fromURLEncodedForm(Form.fromStrings("email" -> email, "csrf" -> "")),
          ).addHeader(conversationCookie),
        )
        body <- response.body.asString
      yield assertTrue(response.status == Status.Ok, body == "<html>Expired</html>")
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    // #962 review: a client gone from the sync (a suspended partner's) ends its users' conversations as expired ones, not as a failure
    test("a client that is gone from the sync ends the conversation as an expired one, on a submit and on the read of the step") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(None)
        _ <- renderService.renderExpired.succeedsWith(Response.text("<html>Expired</html>"))

        submitted <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "email",
            body = Body.fromURLEncodedForm(Form.fromStrings("email" -> email, "csrf" -> "")),
          ).addHeader(conversationCookie),
        )
        read <- client.batched(Request.get(URL.empty / "challenge").addHeader(conversationCookie))
        submittedBody <- submitted.body.asString
        readBody <- read.body.asString
      yield assertTrue(
        submitted.status == Status.Ok,
        read.status == Status.Ok,
        submittedBody == "<html>Expired</html>",
        readBody == "<html>Expired</html>",
        // nothing of the conversation is touched for a client that is not there
        router.submit.calls.isEmpty,
        router.getConversation.calls.isEmpty,
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("POST /challenge sends an expired submit on to /challenge in the language it was submitted in") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.submit.failsWith(Error.ConversationExpired)

        response <- client.batched(
          Request.post(
            url = (URL.empty / "challenge" / "email").addQueryParam("ui_locale", "ru"),
            body = Body.fromURLEncodedForm(Form.fromStrings("email" -> email, "csrf" -> "")),
          ).addHeader(conversationCookie),
        )
      yield assertTrue(
        response.status == Status.SeeOther,
        response.header(Header.Location).map(_.url.encode).contains("/challenge?ui_locale=ru"),
        renderService.renderExpired.calls.isEmpty,
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("POST /challenge surfaces an unexpected submit failure as 500") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.submit.failsWith(new RuntimeException("boom"))

        response <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "email",
            body = Body.fromURLEncodedForm(Form.fromStrings("email" -> email, "csrf" -> "")),
          ).addHeader(conversationCookie),
        )
      yield assertTrue(response.status == Status.InternalServerError)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge/passkey/options returns 400 when the router yields no options") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- router.startPasskeyOptions.succeedsWith(None)

        response <- client.batched(Request.get(URL.empty / "challenge" / "passkey" / "options").addHeader(conversationCookie))
      yield assertTrue(
        response.status == Status.BadRequest,
        response.headers.get(Header.CacheControl).contains(Header.CacheControl.NoStore),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge/passkey/options returns 500 with no-store when the lookup fails with ServiceUnavailable") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- router.startPasskeyOptions.failsWith(Error.ServiceUnavailable)

        response <- client.batched(Request.get(URL.empty / "challenge" / "passkey" / "options").addHeader(conversationCookie))
      yield assertTrue(
        response.status == Status.InternalServerError,
        response.headers.get(Header.CacheControl).contains(Header.CacheControl.NoStore),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("POST /challenge renders service unavailable when conversation lookup fails") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.submit.failsWith(Error.ServiceUnavailable)
        _ <- renderService.renderServiceUnavailable.succeedsWith(Response.text("<html>Unavailable</html>"))

        response <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "email",
            body = Body.fromURLEncodedForm(Form.fromStrings("email" -> email, "csrf" -> "test-csrf")),
          ).addHeader(conversationCookie),
        )
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        body == "<html>Unavailable</html>",
        renderService.renderServiceUnavailable.calls == List((clientId, "https://example.com/callback", Some("test-state"), ResponseMode.Query, None)),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge renders step") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.succeedsWith(Some(record))
        _ <- renderService.renderStep.succeedsWith(Response.text("<html>Step</html>"))

        response <- client.batched(Request.get(URL.empty / "challenge").addHeader(conversationCookie))
      yield assertTrue(
        response.status == Status.Ok,
        response.headers.get(Header.ContentType).exists(_.mediaType == MediaType.text.plain), // text() defaults to text/plain in tests
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge renders conversation expired when the record is missing") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.succeedsWith(None)
        _ <- renderService.renderExpired.succeedsWith(Response.text("<html>Expired</html>"))

        response <- client.batched(Request.get(URL.empty / "challenge").addHeader(conversationCookie))
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        body == "<html>Expired</html>",
        renderService.renderExpired.calls == List((clientId, "https://example.com/callback", Some("test-state"), ResponseMode.Query, None)),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge renders conversation expired in the language of the request") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.succeedsWith(None)
        _ <- renderService.renderExpired.succeedsWith(Response.text("<html>Expired</html>"))

        response <- client.batched(
          Request.get((URL.empty / "challenge").addQueryParam("ui_locale", "ru"))
            .addHeader(conversationCookie)
            .addHeader(Header.AcceptLanguage.parse("de, fr;q=0.8").toOption.get),
        )
      yield assertTrue(
        renderService.renderExpired.calls == List(
          (clientId, "https://example.com/callback", Some("test-state"), ResponseMode.Query, Some(List("ru", "de", "fr"))),
        ),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge renders service unavailable when conversation lookup fails") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- router.getConversation.failsWith(Error.ServiceUnavailable)
        _ <- renderService.renderServiceUnavailable.succeedsWith(Response.text("<html>Unavailable</html>"))

        response <- client.batched(Request.get(URL.empty / "challenge").addHeader(conversationCookie))
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        body == "<html>Unavailable</html>",
        renderService.renderServiceUnavailable.calls == List((clientId, "https://example.com/callback", Some("test-state"), ResponseMode.Query, None)),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge/passkey/options returns options") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- router.startPasskeyOptions.succeedsWith(Some("{\"opt\":1}"))

        response <- client.batched(Request.get(URL.empty / "challenge" / "passkey" / "options").addHeader(conversationCookie))
      yield assertTrue(
        response.status == Status.Ok,
        response.headers.get(Header.ContentType).exists(_.mediaType == MediaType.application.json),
        response.headers.get(Header.CacheControl).contains(Header.CacheControl.NoStore),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge/passkey/options returns 410 with no-store when conversation expired") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- router.startPasskeyOptions.failsWith(Error.ConversationExpired)

        response <- client.batched(Request.get(URL.empty / "challenge" / "passkey" / "options").addHeader(conversationCookie))
      yield assertTrue(
        response.status == Status.Gone,
        response.headers.get(Header.CacheControl).contains(Header.CacheControl.NoStore),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge/passkey/options returns 500 with no-store on unexpected failure") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- router.startPasskeyOptions.failsWith(new RuntimeException("boom"))

        response <- client.batched(Request.get(URL.empty / "challenge" / "passkey" / "options").addHeader(conversationCookie))
      yield assertTrue(
        response.status == Status.InternalServerError,
        response.headers.get(Header.CacheControl).contains(Header.CacheControl.NoStore),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("reject password that fails the configured regex, once the request itself is well-formed") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- configuration.getPasswordRegex.succeedsWith("^[0-9]+$")

        response <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "password",
            body = Body.fromURLEncodedForm(Form.fromStrings("password" -> "abc", "csrf" -> "")),
          ).addHeader(conversationCookie),
        )
      yield assertTrue(response.status == Status.BadRequest, router.submit.calls.isEmpty)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("reject a phone number that doesn't match any configured prefix, once the request itself is well-formed") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("GB", "+44", 10, "7\\d{9}", true)))

        response <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "phone",
            body = Body.fromURLEncodedForm(Form.fromStrings("phone" -> phone, "csrf" -> "")),
          ).addHeader(conversationCookie),
        )
      yield assertTrue(response.status == Status.BadRequest, router.submit.calls.isEmpty)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("accepts a password when the configured regex is invalid, failing open") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        _ <- configuration.getIpHeader.succeedsWith("X-Real-IP")
        _ <- configuration.find.succeedsWith(Some(TestEnvConfig.mtlsClient(clientId)))
        _ <- configuration.getPasswordRegex.succeedsWith("[") // invalid regex syntax
        _ <- router.submit.succeedsWith((conversationResult, record))
        _ <- renderService.renderSubmit.succeedsWith(Response.seeOther(URL.decode("/challenge").toOption.get))

        response <- client.batched(
          Request.post(
            url = URL.empty / "challenge" / "password",
            body = Body.fromURLEncodedForm(Form.fromStrings("password" -> "abc", "csrf" -> "")),
          ).addHeader(conversationCookie),
        )
      yield assertTrue(response.status == Status.SeeOther, router.submit.calls.nonEmpty)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge with no conversation cookie is answered with the page of a conversation that expired, not a bare 400") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- renderService.renderExpiredUnknown.succeedsWith(Response.text("conversation-expired"))
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        response <- client.batched(Request.get(URL.empty / "challenge"))
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        body.contains("conversation-expired"),
        renderService.renderExpiredUnknown.calls.size == 1,
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    test("GET /challenge with a malformed conversation cookie is rejected with 400") {
      for
        client <- ZIO.service[Client]
        router = stub[ConversationRouter]
        configuration = stub[OAuthConfigurationService]
        renderService = stub[ConversationRenderService]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            ConversationController.routes.provideEnvironment(
              ZEnvironment(router) ++ ZEnvironment(TestEnvConfig.coreConfig) ++ ZEnvironment(configuration) ++ ZEnvironment(
                renderService,
              ) ++ ZEnvironment(stub[CellHandoff]) ++ tracing,
            ),
          ),
        )
        response <- client.batched(
          Request.get(URL.empty / "challenge").addHeader(
            Header.Cookie(NonEmptyChunk(Cookie.Request(ConversationCookie.name, "not-a-valid-cookie"))),
          ),
        )
      yield assertTrue(response.status == Status.BadRequest)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
    rejectedSubmitTestCase(
      description = "reject login-password violating configured password regex",
      request = Request.post(
        url = URL.empty / "challenge" / "login-password",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("login" -> "user", "password" -> "abc"),
        ),
      ).addHeader(conversationCookie),
    ),
    rejectedSubmitTestCase(
      description = "reject password violating configured password regex",
      request = Request.post(
        url = URL.empty / "challenge" / "password",
        body = Body.fromURLEncodedForm(
          Form.fromStrings("password" -> "abc"),
        ),
      ).addHeader(conversationCookie),
    ),
  )
