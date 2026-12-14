package versola.oauth.conversation

import versola.auth.model.{OtpCode, PasskeyName, Password}
import versola.oauth.AuthMetrics
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, PhoneRegion, ScopeToken}
import versola.oauth.conversation.model.{AuthId, ConversationRecord, ConversationStep, Error}
import versola.oauth.handoff.{CellHandoff, HandoffDirective}
import versola.oauth.model.ConversationCookie
import versola.user.model.Login
import versola.util.http.{Controller, Observability}
import versola.util.{ClientIp, CoreConfig, Email, FormDecoder, Phone, RoutingKey}
import zio.*
import zio.http.*
import zio.json.*
import zio.schema.*
import zio.telemetry.opentelemetry.tracing.Tracing

object ConversationController extends Controller:
  type Env = Tracing & ConversationRouter & ConversationRenderService & CoreConfig & OAuthConfigurationService & CellHandoff

  def routes: Routes[Env, Throwable] = Routes(
    getFormRoute,
    submitEmailRoute,
    submitPhoneRoute,
    submitPasswordRoute,
    submitLoginPasswordRoute,
    submitOtpRoute,
    submitResendOtpRoute,
    getPasskeyOptionsRoute,
    submitPasskeyAssertionRoute,
    submitPasskeyEnrollRoute,
    submitPasskeySkipRoute,
    submitPasskeyUnavailableRoute,
    submitSetPasswordRoute,
    submitConsentRoute,
    submitConsentDenyRoute,
  )

  val getFormRoute =
    Method.GET / "challenge" -> handler { (request: Request) =>
      // A browser with no conversation cookie at all (it was never here, or the cookie is gone) is shown the page of a conversation that has
      // ended, with no client's theme or link: nothing is known of the sign-in. A cookie that is there and does not verify stays a `400`.
      if request.cookie(ConversationCookie.name).isEmpty then
        ZIO.serviceWithZIO[ConversationRenderService](_.renderExpiredUnknown(UiLocales.resolve(request)))
      else step(request)
    }

  private def step(
      request: Request,
  ): ZIO[ConversationRouter & ConversationRenderService & CoreConfig & OAuthConfigurationService, Throwable, Response] =
    (
      for
        router <- ZIO.service[ConversationRouter]
        formService <- ZIO.service[ConversationRenderService]
        cookie <- extractCookie(request)
        _ <- Observability.setAuth(cookie.authId.toString, cookie.clientId)
        // A client that is gone from the sync (a suspended partner's) ends the conversations of its users cleanly, as an expired one,
        // instead of reaching the steps that assume the client is there.
        _ <- ZIO.serviceWithZIO[OAuthConfigurationService](_.find(cookie.clientId)).someOrFail(Error.ConversationExpired)
        record <- router.getConversation(cookie.authId)
        response <- record match
          case None =>
            formService.renderExpired(
              cookie.clientId,
              cookie.redirectUri,
              cookie.state,
              cookie.effectiveResponseMode,
              UiLocales.resolve(request),
            )
          case Some(record) =>
            val ifNoneMatch = request.headers.get(Header.IfNoneMatch)
            formService.renderStep(
              record.copy(uiLocales = UiLocales.resolve(request, hints = record.uiLocales.getOrElse(Nil))),
              ifNoneMatch.map(_.renderedValue),
            )
      yield response
    ).catchAll {
      case Error.ConversationExpired => expiredResponse(request)
      case Error.ServiceUnavailable => serviceUnavailableResponse(request)
      case _: Error => ZIO.succeed(Response.badRequest)
      case ex: Throwable => ZIO.fail(ex)
    }

  val submitEmailRoute =
    submit[EmailSubmission](Method.POST / "challenge" / "email")

  val submitPhoneRoute =
    submit[PhoneSubmission](Method.POST / "challenge" / "phone")

  val submitPasswordRoute =
    submit[PasswordSubmission](Method.POST / "challenge" / "password")

  val submitLoginPasswordRoute =
    submit[LoginPasswordSubmission](Method.POST / "challenge" / "login-password")

  val submitOtpRoute =
    submit[OtpSubmission](Method.POST / "challenge" / "otp")

  val submitResendOtpRoute =
    submit[OtpResendSubmission](Method.POST / "challenge" / "otp" / "resend")

  /** GET /challenge/passkey/options — starts a discoverable assertion and returns the
    * PublicKeyCredentialRequestOptions JSON for `navigator.credentials.get()`.
    *
    * This route is only ever called via `fetch` by the credential form's JS, never as a
    * top-level navigation. On expiry/unavailability we must not return the HTML terminal
    * page with a 200 status — the caller would try to JSON-parse it as the options payload.
    * Instead we signal these conditions with distinct non-2xx statuses so the client can
    * navigate to `/challenge` itself and let the server render the proper terminal screen.
    */
  val getPasskeyOptionsRoute =
    Method.GET / "challenge" / "passkey" / "options" -> handler { (request: Request) =>
      (for
        router <- ZIO.service[ConversationRouter]
        cookie <- extractCookie(request)
        _ <- Observability.setAuth(cookie.authId.toString, cookie.clientId)
        options <- router.startPasskeyOptions(cookie.authId).someOrFail(Error.BadRequest)
      yield Response.json(options)).catchAll {
        case Error.ConversationExpired => ZIO.succeed(Response.status(Status.Gone))
        case Error.ServiceUnavailable => ZIO.succeed(Response.status(Status.InternalServerError))
        case _: Error => ZIO.succeed(Response.badRequest)
        // Handled locally (rather than re-failed to the global `Observability.handleErrors`
        // error mapper) so the resulting 500 still carries `no-store` below — this route's
        // response is never safe to cache, including on unexpected failure.
        case ex: Throwable => Observability.cause.set(Some(Cause.fail(ex))).as(Response.internalServerError)
      }.map(_.addHeader(Header.CacheControl.NoStore))
    }

  val submitPasskeyAssertionRoute =
    submit[PasskeyAssertionSubmission](Method.POST / "challenge" / "passkey")

  val submitPasskeyEnrollRoute =
    submit[PasskeyEnrollSubmission](Method.POST / "challenge" / "passkey" / "enroll")

  val submitPasskeySkipRoute =
    submit[PasskeySkipSubmission](Method.POST / "challenge" / "passkey" / "skip")

  val submitPasskeyUnavailableRoute =
    submit[PasskeyUnavailableSubmission](Method.POST / "challenge" / "passkey" / "unavailable")

  val submitSetPasswordRoute =
    submit[SetPasswordSubmission](Method.POST / "challenge" / "set-password")

  val submitConsentRoute =
    submit[ConsentAllowSubmission](Method.POST / "challenge" / "consent")

  val submitConsentDenyRoute =
    submit[ConsentDenySubmission](Method.POST / "challenge" / "consent" / "deny")

  private def submit[Body <: Submission: FormDecoder](
      pattern: RoutePattern[Unit],
  ): Route[ConversationRouter & ConversationRenderService & CoreConfig & OAuthConfigurationService & CellHandoff, Throwable] =
    pattern -> handler { (request: Request) =>
      (for
        router <- ZIO.service[ConversationRouter]
        conversationRenderService <- ZIO.service[ConversationRenderService]
        cookie <- extractCookie(request)
        _ <- Observability.setAuth(cookie.authId.toString, cookie.clientId)
        // as for the read of the step: a client that is gone ends the conversation as an expired one, not as a failure
        _ <- ZIO.serviceWithZIO[OAuthConfigurationService](_.find(cookie.clientId)).someOrFail(Error.ConversationExpired)
        ipHeader <- ZIO.serviceWithZIO[OAuthConfigurationService](_.getIpHeader(cookie.clientId))
        ip = ClientIp.fromRequest(request, ipHeader)
        _ <- ZIO.foreachDiscard(ip)(Observability.setIp)

        // Read once, as it may be sealed for another cell (`handOver`), and the form read from the same bytes.
        raw <- request.body.asChunk.orElseFail(Error.BadRequest)
        body <- request.copy(body = Body.fromChunk(raw)).formAs[Body]
          .tapError(msg => ZIO.logWarning(s"Couldn't parse request body: $msg"))
          .orElseFail(Error.BadRequest)

        _ <- ZIO.fail(Error.BadRequest)
          .unlessZIO(validate(cookie.clientId, body))
          .tapError(msg => ZIO.logWarning(s"Request validation failed: $msg"))

        uiLocale = UiLocales.submitted(request)
        (result, record) <- router.submit(cookie.authId, body, uiLocale, ip)
        inline = body match
          case request: CodeRequest => request.proof != ProofInput.NoScript
          case _ => false
        response <- result match
          // Handed to the edge that forwards the request, which makes the second hop; the answer is not the browser's and is not shaped for a script.
          case ConversationResult.Handoff(home, credential, conversation) =>
            handOver(
              request = request,
              authId = cookie.authId,
              record = conversation,
              home = home,
              purpose = CellHandoff.Purpose.Address,
              credential = Some(credential),
              registered = None,
              passkeyRequest = None,
              inline = inline,
              raw = raw,
              uiLocale = uiLocale,
              ip = ip,
            )
          case ConversationResult.Elsewhere(home, passkeyRequest) =>
            handOver(
              request = request,
              authId = cookie.authId,
              record = record,
              home = home,
              purpose = CellHandoff.Purpose.Submission,
              credential = None,
              registered = None,
              passkeyRequest = passkeyRequest,
              inline = inline,
              raw = raw,
              uiLocale = uiLocale,
              ip = ip,
            )
          case ConversationResult.RegistrationElsewhere(home, registered, conversation) =>
            handOver(
              request = request,
              authId = cookie.authId,
              record = conversation,
              home = home,
              purpose = CellHandoff.Purpose.Registration,
              credential = Some(registered.credential),
              registered = Some(registered),
              passkeyRequest = None,
              inline = inline,
              raw = raw,
              uiLocale = uiLocale,
              ip = ip,
            )
          case rendered => conversationRenderService.renderSubmit(rendered, record, uiLocale)
      yield result match
        case _: (ConversationResult.Handoff | ConversationResult.Elsewhere | ConversationResult.RegistrationElsewhere) => response
        case _ =>
          body match
            case request: CodeRequest if request.proof != ProofInput.NoScript => forScript(result, response)
            case _ => response
      )
        .catchAll {
          case Error.ConversationExpired => expiredResponse(request)
          case Error.ServiceUnavailable => serviceUnavailableResponse(request)
          case _: Error => ZIO.succeed(Response.badRequest)
          case ex: Throwable => ZIO.fail(ex)
        }
    }

  /** The answer to a request whose sign-in another cell holds: the directive `421` for the edge that forwarded it, which makes the second hop with the
    * seal (`HandoffDirective`); the browser never sees it. The seal is bound to the conversation cookie this request came with, which the other
    * cell checks against the browser's own.
    *
    * The conversation stays (`ConversationRouter.keep`): where the other cell cannot take the sign-in, the person has the step they were on, and
    * what is typed again is answered as it was. Of two requests that hand over the same thing at once only the one that writes the new version is
    * sent on.
    *
    * A request that did not come through an edge that forwards gets no directive: there is nobody to follow it, and a `421` shown to a browser is a
    * dead end. It is the step's "service unavailable", counted as `auth_handoff_unforwarded_total`, and the conversation stays as it was. */
  private def handOver(
      request: Request,
      authId: AuthId,
      record: ConversationRecord,
      home: RoutingKey.CellId,
      purpose: CellHandoff.Purpose,
      credential: Option[Either[Email, Phone]],
      registered: Option[CellHandoff.Registered],
      passkeyRequest: Option[String],
      inline: Boolean,
      raw: Chunk[Byte],
      uiLocale: Option[String],
      ip: Option[String],
  ): ZIO[CellHandoff & ConversationRouter & ConversationRenderService & OAuthConfigurationService, Throwable | Error, Response] =
    for
      render <- ZIO.service[ConversationRenderService]
      // The redirect URI as the client registered it, which is what the cell that takes the request accepts (`CellHandoff.withRegisteredRedirect`).
      client <- ZIO.serviceWithZIO[OAuthConfigurationService](_.find(record.clientId))
      registeredRedirects = client.fold(Set.empty[String])(_.redirectUris)
      cookie <- ZIO.fromOption(request.cookie(ConversationCookie.name)).orElseFail(Error.BadRequest)
      response <-
        if !HandoffDirective.forwarded(request) then
          AuthMetrics.handoffUnforwarded(purpose.wire) *>
            Observability.setError("handoff_unforwarded") *>
            render.renderSubmit(ConversationResult.ServiceUnavailable, record, uiLocale)
        else
          for
            made <- ZIO.serviceWithZIO[CellHandoff](
              _.seal(
                CellHandoff.Sealing(
                  to = home,
                  purpose = purpose,
                  // The address is the login hint of an `address` seal only: the conversation that starts for it knows its user. A registration carries the credential it verified
                  // in `registered`, and a conversation that began knowing the user would skip the check that the address is not held (a held address is refused).
                  params = CellHandoff.withRegisteredRedirect(
                    CellHandoff.paramsOf(record, credential.filter(_ => purpose == CellHandoff.Purpose.Address)),
                    registeredRedirects,
                  ),
                  pushed = false,
                  uiLocale = uiLocale,
                  inline = inline,
                  cookie = Some(cookie.content),
                  // What a submission is sealed with is its body, which the other cell is sent with the seal and checks against the digest.
                  body = Option.when(purpose.replaysBody)(raw),
                  passkeyRequest = passkeyRequest,
                  registered = registered,
                  conversation = Some(record),
                  ip = ip,
                ),
              ),
            ).either
            answer <- made match
              // This cell has no key it may sign a handoff with: nothing is sent and the conversation stays, as for a directory that does not answer.
              case Left(noKey: CellHandoff.NoKey) =>
                Observability.setError("handoff_key_missing", Some(noKey.getMessage)) *>
                  render.renderSubmit(ConversationResult.ServiceUnavailable, record, uiLocale)
              // The conversation has been handed over as often as one may be, or a passkey assertion that was handed once is presented again: nothing is sent.
              case Left(CellHandoff.BudgetExhausted) =>
                AuthMetrics.handoffBudget(purpose.wire) *> Observability.setError("handoff_budget") *>
                  render.renderSubmit(ConversationResult.ServiceUnavailable, record, uiLocale)
              case Left(CellHandoff.AssertionUsed) =>
                Observability.setError("handoff_assertion_used") *> ZIO.fail(Error.ConversationExpired)
              case Left(failure) => ZIO.fail(failure)
              case Right(seal) =>
                ZIO.serviceWithZIO[ConversationRouter](_.keep(authId, record)).flatMap:
                  case true =>
                    ZIO.succeed(HandoffDirective.response(cell = home, seal = seal, replay = purpose.replaysBody, fallback = None))
                  case false =>
                    Observability.setError("write_conflict") *> render.renderSubmit(ConversationResult.WriteConflict, record, uiLocale)
          yield answer
    yield response

  /** A registration another cell verified and handed to this one, for the conversation `authId` this cell has just started for it
    * (`AuthorizeEndpointController.registeredRoute`). `ip` is the sealed address of the client. */
  def registered(
      request: Request,
      authId: AuthId,
      clientId: ClientId,
      registered: CellHandoff.Registered,
      inline: Boolean,
      ip: Option[String],
  ): ZIO[ConversationRouter & ConversationRenderService, Throwable, Response] =
    (for
      router <- ZIO.service[ConversationRouter]
      conversationRenderService <- ZIO.service[ConversationRenderService]
      _ <- Observability.setAuth(authId.toString, clientId)
      // The address the first cell read from the client's request, which is sealed: the request of this one is the edge's own.
      _ <- ZIO.foreachDiscard(ip)(Observability.setIp)
      uiLocale = UiLocales.submitted(request)
      (result, record) <- router.submitRegistered(authId, registered, uiLocale, ip)
      response <- conversationRenderService.renderSubmit(result, record, uiLocale)
    yield if inline then forScript(result, response) else response).catchAll:
      case _: Error => Observability.setError("invalid_request", Some("a handed registration could not be taken")).as(Response.badRequest)
      case failure: Throwable => ZIO.fail(failure)

  /** A submission another cell handed to this one, for the conversation `authId` this cell has just started for it
    * (`AuthorizeEndpointController.handedSubmissionRoute`). The form is the one the first cell's page posted: a login
    * and password, or, when the seal carried an assertion request, a passkey. */
  def handed(
      request: Request,
      authId: AuthId,
      clientId: ClientId,
      passkeyRequest: Option[String],
      ip: Option[String],
  ): ZIO[ConversationRouter & ConversationRenderService & OAuthConfigurationService, Throwable, Response] =
    (for
      router <- ZIO.service[ConversationRouter]
      conversationRenderService <- ZIO.service[ConversationRenderService]
      _ <- Observability.setAuth(authId.toString, clientId)
      // The address the first cell read from the client's request, which is sealed: the request of this one is the edge's own.
      _ <- ZIO.foreachDiscard(ip)(Observability.setIp)
      body <- (passkeyRequest match
        case None => request.formAs[LoginPasswordSubmission]
        case Some(_) => request.formAs[PasskeyAssertionSubmission]
      )
        .tapError(msg => ZIO.logWarning(s"Couldn't parse the body of a handed submission: $msg"))
        .orElseFail(Error.BadRequest)
      _ <- ZIO.fail(Error.BadRequest).unlessZIO(validate(clientId, body))
      uiLocale = UiLocales.submitted(request)
      (result, record) <- router.submitHanded(authId, body, passkeyRequest, uiLocale, ip)
      response <- conversationRenderService.renderSubmit(result, record, uiLocale)
    yield response).catchAll:
      // The conversation is seconds old and its cookie is not in this request: there is no page of it to show for a form
      // that cannot be read or a request that is gone.
      case _: Error => Observability.setError("invalid_request", Some("a handed submission could not be taken")).as(Response.badRequest)
      case failure: Throwable => ZIO.fail(failure)

  /** The answer to a script's submit: a challenge to answer, or the redirect the browser would have followed as data (a
    * cross-origin one, to the client's own redirect URI, could not be followed by `fetch`), with the cookies it sets. */
  private def forScript(result: ConversationResult.Render, response: Response): Response =
    result match
      case ConversationResult.Challenged(challenge) =>
        json(InlineStep(next = None, challenge = Some(InlineChallenge(challenge.kind, challenge.token, challenge.params)), otp = false))
      case _ => inlineAnswer(Some(result), response)

  /** The answer to a script's submit as data, for a request that was handed to this cell and has no result of its own to look at (a sign-in
    * started here from the address the script submitted): the redirect the browser would have followed, with the cookies it sets. */
  def inlineAnswer(result: Option[ConversationResult.Render], response: Response): Response =
    response.header(Header.Location) match
      case Some(location) if response.status == Status.SeeOther =>
        val sent = result match
          case Some(ConversationResult.RenderStep(otp: ConversationStep.Otp)) => !otp.pending
          case _ => false
        json(InlineStep(next = Some(location.renderedValue), challenge = None, otp = sent), response.removeHeader(Header.Location))
      case _ => response

  private def json(step: InlineStep, base: Response = Response.ok): Response =
    base
      .copy(status = Status.Ok, body = Body.fromString(step.toJson))
      .addHeader(Header.ContentType(MediaType.application.json))
      .addHeader(Header.CacheControl.NoStore)

  /** Validate submission payloads against tenant config using the trusted clientId from the signed
   *  cookie. Runs against the in-memory cache — no DB call required.
   */
  private def validate(clientId: ClientId, submission: Submission): URIO[OAuthConfigurationService, Boolean] =
    submission match
      case submitted: PhoneSubmission =>
        ZIO.serviceWithZIO[OAuthConfigurationService](_.getPhoneRegions(clientId))
          .map(regions => PhoneRegion.allows(regions, submitted.phone))

      case submitted: PasswordSubmission =>
        ZIO.serviceWithZIO[OAuthConfigurationService](_.getPasswordRegex)
          .map(regex => scala.util.Try(submitted.password.matches(regex)).getOrElse(true))

      case submitted: LoginPasswordSubmission =>
        ZIO.serviceWithZIO[OAuthConfigurationService](_.getPasswordRegex)
          .map(regex => scala.util.Try(submitted.password.matches(regex)).getOrElse(true))

      case submitted: SetPasswordSubmission =>
        ZIO.serviceWithZIO[OAuthConfigurationService](_.getPasswordRegex)
          .map(regex => scala.util.Try(submitted.password.matches(regex)).getOrElse(true))

      case _ =>
        ZIO.succeed(true)

  private def extractCookie(
      request: Request,
  ): ZIO[CoreConfig, Error, ConversationCookie] =
    ZIO.serviceWith[CoreConfig](_.security.conversationCookieSecret).flatMap: secret =>
      request.cookie(ConversationCookie.name) match
        case Some(cookie) =>
          ZIO.fromEither(ConversationCookie.parse(cookie.content, secret))
            .tapError(msg => ZIO.logWarning(s"Couldn't parse conversation cookie: $msg"))
            .orElseFail(Error.BadRequest)
        case None =>
          ZIO.fail(Error.BadRequest)
            .tapError(msg => ZIO.logWarning(s"Conversation cookie is missing"))

  /** A submit that finds its conversation gone is sent on to `GET /challenge`, which renders the
    * expired page, so that a reload of it keeps the language the user submitted in.
    */
  private def expiredResponse(request: Request): ZIO[ConversationRenderService & CoreConfig, Throwable, Response] =
    for
      formService <- ZIO.service[ConversationRenderService]
      cookie <- extractCookie(request)
      submitted = UiLocales.submitted(request).filter(_ => request.method == Method.POST)
      response <- submitted match
        case Some(_) =>
          ZIO.succeed(Response.seeOther(UiLocales.withLocale(URL.root.copy(path = Path.root / "challenge"), submitted)))
        case None =>
          formService.renderExpired(
            cookie.clientId,
            cookie.redirectUri,
            cookie.state,
            cookie.effectiveResponseMode,
            UiLocales.resolve(request),
          )
    yield response

  private def serviceUnavailableResponse(request: Request): ZIO[ConversationRenderService & CoreConfig, Throwable, Response] =
    for
      formService <- ZIO.service[ConversationRenderService]
      cookie <- extractCookie(request)
      response <- formService.renderServiceUnavailable(
        cookie.clientId,
        cookie.redirectUri,
        cookie.state,
        cookie.effectiveResponseMode,
        UiLocales.resolve(request),
      )
    yield response

  /** The optional proof fields of a request for a code, the same on every form that sends one. */
  private def proofInput(form: Form): IO[String, ProofInput] =
    for
      inline <- FormDecoder.optional[String](form, ProofInput.InlineField, Right(_))
      token <- FormDecoder.optional[String](form, ProofInput.TokenField, Right(_))
      solution <- FormDecoder.optional[String](form, ProofInput.SolutionField, Right(_))
    yield (token, solution) match
      case (Some(token), Some(solution)) => ProofInput.Answered(token, solution)
      case _ => if inline.isDefined then ProofInput.Asked else ProofInput.NoScript

  given FormDecoder[PhoneSubmission] = (form: Form) =>
    for
      phone <- FormDecoder.single[Phone](form, "phone", Phone.parse)
      proof <- proofInput(form)
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield PhoneSubmission(phone, proof, csrf)

  given FormDecoder[EmailSubmission] = (form: Form) =>
    for
      email <- FormDecoder.single[Email](form, "email", Email.from)
      proof <- proofInput(form)
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield EmailSubmission(email, proof, csrf)

  given FormDecoder[OtpResendSubmission] = (form: Form) =>
    for
      proof <- proofInput(form)
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield OtpResendSubmission(proof, csrf)

  given FormDecoder[OtpSubmission] = (form: Form) =>
    for
      code <- FormDecoder.single[OtpCode](form, "code", code => Right(OtpCode(code)))
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield OtpSubmission(code, csrf)

  given FormDecoder[PasswordSubmission] = (form: Form) =>
    for
      password <- FormDecoder.single[String](form, "password", Right(_))
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield PasswordSubmission(Password(password), csrf)

  given FormDecoder[LoginPasswordSubmission] = (form: Form) =>
    for
      login <- FormDecoder.single[String](form, "login", Right(_))
      password <- FormDecoder.single[String](form, "password", Right(_))
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield LoginPasswordSubmission(Login(login), Password(password), csrf)

  given FormDecoder[PasskeyAssertionSubmission] = (form: Form) =>
    for
      response <- FormDecoder.single[String](form, "response", Right(_))
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield PasskeyAssertionSubmission(response, csrf)

  given FormDecoder[PasskeyEnrollSubmission] = (form: Form) =>
    for
      response <- FormDecoder.single[String](form, "response", Right(_))
      name <- FormDecoder.single[PasskeyName](form, "name", PasskeyName.from)
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield PasskeyEnrollSubmission(response, name, csrf)

  given FormDecoder[PasskeySkipSubmission] = (form: Form) =>
    FormDecoder.single[String](form, "csrf", Right(_)).map(PasskeySkipSubmission(_))

  given FormDecoder[PasskeyUnavailableSubmission] = (form: Form) =>
    FormDecoder.single[String](form, "csrf", Right(_)).map(PasskeyUnavailableSubmission(_))

  given FormDecoder[SetPasswordSubmission] = (form: Form) =>
    for
      password <- FormDecoder.single[String](form, "password", Right(_))
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield SetPasswordSubmission(Password(password), csrf)

  given FormDecoder[ConsentAllowSubmission] = (form: Form) =>
    for
      // A space-delimited list, matching how scope travels everywhere else in OAuth. Empty is
      // legitimate: the client may have requested only optional scopes and the user deselected
      // all of them.
      scope <- FormDecoder.optional[Set[ScopeToken]](form, "scope", value => Right(ScopeToken.parseTokens(value).filter(_.nonEmpty)))
      csrf <- FormDecoder.single[String](form, "csrf", Right(_))
    yield ConsentAllowSubmission(scope.getOrElse(Set.empty), csrf)

  given FormDecoder[ConsentDenySubmission] = (form: Form) =>
    FormDecoder.single[String](form, "csrf", Right(_)).map(ConsentDenySubmission(_))
