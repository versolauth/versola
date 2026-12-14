package versola.oauth.conversation

import versola.auth.model.{OtpCode, PasskeyName, Password}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, PhoneRegion, ScopeToken}
import versola.oauth.conversation.model.{AuthId, ConversationRecord, ConversationStep, Error}
import versola.oauth.handoff.CellHandoff
import versola.oauth.model.{ConversationCookie, HandoffCookie}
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

        body <- request.formAs[Body]
          .tapError(msg => ZIO.logWarning(s"Couldn't parse request body: $msg"))
          .orElseFail(Error.BadRequest)

        _ <- ZIO.fail(Error.BadRequest)
          .unlessZIO(validate(cookie.clientId, body))
          .tapError(msg => ZIO.logWarning(s"Request validation failed: $msg"))

        uiLocale = UiLocales.submitted(request)
        (result, record) <- router.submit(cookie.authId, body, uiLocale, ip)
        response <- result match
          case ConversationResult.Elsewhere(home, passkeyRequest) =>
            sendOn(request, cookie.authId, record, home, passkeyRequest, uiLocale)
          case ConversationResult.RegistrationElsewhere(home, registered, conversation) =>
            sendRegistrationOn(request, cookie.authId, conversation, home, registered, uiLocale)
          case rendered => conversationRenderService.renderSubmit(rendered, record, uiLocale)
      yield body match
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

  /** The answer to a submission whose user another cell holds (versolauth/versola#1048): a `307`, which has the
    * browser repeat the same POST, body and all, at the home cell, with the request sealed in the handoff cookie. Nothing of the
    * submission is in the seal. The conversation cookie stays: the seal is bound to it, and the home cell replaces it.
    *
    * RFC 9700 §4.12 says an authorization server must not answer a request that may carry the user's credentials with a `307`,
    * because the browser then sends the credentials to wherever it is redirected, which may be the client. The redirect here is to
    * `/challenge/handoff` of the same origin and the same authorization server, which is where this cell's own steps are: nothing is
    * disclosed to another party, and the repeat of the body is the point, as the person is not asked for it twice.
    *
    * The seal is made first and the conversation ended after: a request too large for a cookie stays where it
    * is, on the step's "service unavailable", and of two requests that submit the same thing at once the one that did
    * not end the conversation gets no redirect. */
  private def sendOn(
      request: Request,
      authId: AuthId,
      record: ConversationRecord,
      home: RoutingKey.CellId,
      passkeyRequest: Option[String],
      uiLocale: Option[String],
  ): ZIO[CellHandoff & ConversationRouter & ConversationRenderService, Throwable | Error, Response] =
    for
      cookie <- ZIO.fromOption(request.cookie(ConversationCookie.name)).orElseFail(Error.BadRequest)
      render <- ZIO.service[ConversationRenderService]
      response <- ZIO.serviceWithZIO[CellHandoff](_.sealSubmission(record, home, cookie.content, passkeyRequest)).foldZIO(
        {
          case _: CellHandoff.TooLarge =>
            Observability.setError("handoff_too_large") *> render.renderSubmit(ConversationResult.HandoffTooLarge, record, uiLocale)
          // This cell has no key it may sign a handoff with: nothing is sent and the conversation stays, as for a directory that does not answer.
          case noKey: CellHandoff.NoKey =>
            Observability.setError("handoff_key_missing", Some(noKey.getMessage)) *>
              render.renderSubmit(ConversationResult.ServiceUnavailable, record, uiLocale)
          case failure => ZIO.fail(failure)
        },
        seal =>
          ZIO.serviceWithZIO[ConversationRouter](_.end(authId, record)).flatMap:
            case true =>
              ZIO.succeed(
                Response
                  .redirect(UiLocales.withLocale(CellHandoff.location, uiLocale), isPermanent = false)
                  .copy(status = Status.TemporaryRedirect)
                  .addCookie(HandoffCookie(seal, CellHandoff.Lifetime))
                  .addHeader(Header.CacheControl.NoStore),
              )
            case false =>
              Observability.setError("write_conflict") *> render.renderSubmit(ConversationResult.WriteConflict, record, uiLocale),
      )
    yield response

  /** The answer to the code that verified an address for a registration this cell does not take (versolauth/versola#1052): a `303`
    * to the cell that does, with the verified registration sealed in the handoff cookie. A GET, and not the `307` that repeats a submission
    * as [[sendOn]] has it, because nothing of the code form is needed there: what it proved is in the seal. The cookie stays, as
    * there: the seal is bound to it, and the other cell replaces it.
    *
    * The seal is made first and the conversation ended after, as in [[sendOn]]. A cell with no key it may sign with, or a request too
    * large for a cookie, leaves the conversation where it is, on the step's "service unavailable". */
  private def sendRegistrationOn(
      request: Request,
      authId: AuthId,
      record: ConversationRecord,
      home: RoutingKey.CellId,
      registered: CellHandoff.Registered,
      uiLocale: Option[String],
  ): ZIO[CellHandoff & ConversationRouter & ConversationRenderService, Throwable | Error, Response] =
    for
      cookie <- ZIO.fromOption(request.cookie(ConversationCookie.name)).orElseFail(Error.BadRequest)
      render <- ZIO.service[ConversationRenderService]
      response <- ZIO.serviceWithZIO[CellHandoff](_.sealRegistration(record, registered, home, cookie.content)).foldZIO(
        {
          case _: CellHandoff.TooLarge =>
            Observability.setError("handoff_too_large") *> render.renderSubmit(ConversationResult.HandoffTooLarge, record, uiLocale)
          case noKey: CellHandoff.NoKey =>
            Observability.setError("handoff_key_missing", Some(noKey.getMessage)) *>
              render.renderSubmit(ConversationResult.ServiceUnavailable, record, uiLocale)
          case failure => ZIO.fail(failure)
        },
        seal =>
          ZIO.serviceWithZIO[ConversationRouter](_.end(authId, record)).flatMap:
            case true =>
              ZIO.succeed(
                Response
                  .seeOther(UiLocales.withLocale(CellHandoff.registrationLocation, uiLocale))
                  .addCookie(HandoffCookie(seal, CellHandoff.Lifetime))
                  .addHeader(Header.CacheControl.NoStore),
              )
            case false =>
              Observability.setError("write_conflict") *> render.renderSubmit(ConversationResult.WriteConflict, record, uiLocale),
      )
    yield response

  /** A registration another cell verified and handed to this one, for the conversation `authId` this cell has just started for it
    * (`AuthorizeEndpointController.registeredRoute`). */
  def registered(
      request: Request,
      authId: AuthId,
      clientId: ClientId,
      registered: CellHandoff.Registered,
  ): ZIO[ConversationRouter & ConversationRenderService & OAuthConfigurationService, Throwable, Response] =
    (for
      router <- ZIO.service[ConversationRouter]
      conversationRenderService <- ZIO.service[ConversationRenderService]
      _ <- Observability.setAuth(authId.toString, clientId)
      ipHeader <- ZIO.serviceWithZIO[OAuthConfigurationService](_.getIpHeader(clientId))
      ip = ClientIp.fromRequest(request, ipHeader)
      _ <- ZIO.foreachDiscard(ip)(Observability.setIp)
      uiLocale = UiLocales.submitted(request)
      (result, record) <- router.submitRegistered(authId, registered, uiLocale, ip)
      response <- conversationRenderService.renderSubmit(result, record, uiLocale)
    yield response).catchAll:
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
  ): ZIO[ConversationRouter & ConversationRenderService & OAuthConfigurationService, Throwable, Response] =
    (for
      router <- ZIO.service[ConversationRouter]
      conversationRenderService <- ZIO.service[ConversationRenderService]
      _ <- Observability.setAuth(authId.toString, clientId)
      ipHeader <- ZIO.serviceWithZIO[OAuthConfigurationService](_.getIpHeader(clientId))
      ip = ClientIp.fromRequest(request, ipHeader)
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
      case _ =>
        response.header(Header.Location) match
          case Some(location) if response.status == Status.SeeOther =>
            val sent = result match
              case ConversationResult.RenderStep(otp: ConversationStep.Otp) => !otp.pending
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
