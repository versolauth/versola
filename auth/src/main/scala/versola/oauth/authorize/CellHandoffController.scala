package versola.oauth.authorize

import versola.oauth.AuthMetrics
import versola.oauth.authorize.model.{AuthorizeRequest, Error}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.clientauth.ClientAssertionRepository
import versola.oauth.conversation.model.AuthId
import versola.oauth.conversation.{ConversationController, ConversationRenderService, ConversationRouter, UiLocales}
import versola.oauth.handoff.CellHandoff
import versola.oauth.model.ConversationCookie
import versola.oauth.session.model.SupersededSession
import versola.util.http.{Controller, HandoffForward, Observability}
import versola.util.{Base64, CoreConfig}
import zio.*
import zio.http.*
import zio.json.*
import zio.telemetry.opentelemetry.tracing.Tracing

import java.nio.charset.StandardCharsets
import scala.util.Try

/** The intake of a sign-in that another cell hands to this one (`POST /cell/handoff`, `CellHandoff`).
  *
  * An edge that forwards the request of the browser to the cell that took it is answered by that cell with a directive, and makes this second hop:
  * it posts the seal the cell made, and for a submission the body the browser sent, here, and relays the answer to the browser unchanged. The
  * cookies the browser presented are forwarded with it, which is how a seal that is bound to the browser's conversation cookie is checked.
  *
  * Served on the cell's service address only (the additional listener). It is not among the routes an edge proxies from the outside and not among the mutual-TLS routes: the
  * seal is what authorizes it, and nothing outside the deployment has a route to the service address.
  *
  * What is checked, in this order, and what each refusal is ([[CellHandoff.Refused]]): the seal (signature under the key of the cell that made
  * it, audience this cell, expiry, purpose); for a conversation's steps that it is the browser the conversation was started in (the cookie digest);
  * for a submission that the body is the one the seal was made for (the body digest); the parameters of the request as any authorization request's;
  * and finally that the seal is taken once. No check is skipped or reordered by the purpose.
  *
  * A request that comes here has no `X-Versola-Forward-Handoff` header (an edge adds it to what it forwards to the cell the browser reached, not to
  * this hop). A sign-in that this cell would have to hand on is therefore refused as `handoff_unforwarded`: a sign-in is handed once. */
object CellHandoffController extends Controller:
  type Env = AuthorizeEndpointController.Env & ClientAssertionRepository & ConversationRenderService & ConversationRouter

  def routes: Routes[Env, Throwable] = Routes(intakeRoute)

  val intakeRoute: Route[Env, Throwable] =
    Method.POST / "cell" / "handoff" -> handler((request: Request) => take(request))

  /** What the person is shown for what is not taken: [[expiredPage]] where an honest browser can have brought it, a bare `400` for what only a
    * request that was not made by an edge, from a cell's seal, produces. */
  private def refusal(refused: CellHandoff.Refused, request: Request, known: Known): ZIO[Env, Throwable, Response] =
    AuthMetrics.authorizeError("handoff_refused") *> AuthMetrics.handoffRefused(refused.code) *>
      Observability.setError("handoff_refused", Some(refused.reason)) *>
      (refused match
        case CellHandoff.Refused.Expired | CellHandoff.Refused.Replayed | CellHandoff.Refused.Elsewhere | CellHandoff.Refused.AnotherBrowser |
            CellHandoff.Refused.Malformed | CellHandoff.Refused.Forged =>
          expiredPage(request, known)
        // What no honest edge sends: too large is `413`, as a body over the limit is on every route of this auth, the rest a bare `400`.
        case CellHandoff.Refused.TooLarge => ZIO.succeed(Response.status(Status.RequestEntityTooLarge))
        case _ => ZIO.succeed(Response.badRequest)
      ).map(_.addHeader(HandoffForward.RefusedHeader, refused.code).addHeader(Header.CacheControl.NoStore))

  /** What is known of the sign-in a refused seal was for, which is all the page that answers it may be made of. */
  private enum Known:
    /** The seal could not be opened: at most the conversation cookie of the browser, if it has it, says anything. */
    case Unopened

    /** The seal was opened (its signature is a cell's) but not accepted, and its parameters are not yet checked against this cell's clients. */
    case Sealed(params: Map[String, List[String]])

    /** The seal was opened and its request validated: the client is this cell's and the redirect URI is one it registered. */
    case Validated(request: AuthorizeRequest)

  /** The page of a sign-in that cannot go on, with the client's theme and the way back to it (the redirect to the client's registered `redirect_uri`)
    * only where the client is known and not made up: a request this cell validated, an opened seal whose parameters validate, or the verified
    * conversation cookie. A `redirect_uri` is never taken from anything that is not checked. */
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
            clientId = authorizeRequest.clientId,
            redirectUri = authorizeRequest.redirectUri.encode,
            state = authorizeRequest.state.map(identity[String]),
            responseMode = authorizeRequest.responseMode,
            uiLocales = UiLocales.resolve(request, hints = authorizeRequest.uiLocales.getOrElse(Nil)),
          )
        case (None, Some(cookie)) =>
          render.renderExpired(
            clientId = cookie.clientId,
            redirectUri = cookie.redirectUri,
            state = cookie.state,
            responseMode = cookie.effectiveResponseMode,
            uiLocales = UiLocales.resolve(request),
          )
        case (None, None) => render.renderExpiredUnknown(UiLocales.resolve(request))
    yield response

  /** Records the id of a seal that was opened, for as long as the seal could still be opened. `false` when it was recorded before. */
  private def recordTaken(opened: CellHandoff.Opened): ZIO[ClientAssertionRepository, Throwable, Boolean] =
    ZIO.serviceWithZIO[ClientAssertionRepository](_.recordIfAbsent(
      clientId = CellHandoff.HandedSeals,
      jti = opened.jti,
      expiresAt = opened.expiresAt,
    ))

  /** The body of the intake, read as a stream bounded by [[HandoffForward.MaxEnvelopeBytes]] and decoded. */
  private def envelope(request: Request): IO[CellHandoff.Refused, HandoffForward.Envelope] =
    for
      _ <- ZIO.fail(CellHandoff.Refused.TooLarge).when(request.body.knownContentLength.exists(_ > HandoffForward.MaxEnvelopeBytes))
      bytes <- request.body.asStream.take(HandoffForward.MaxEnvelopeBytes.toLong + 1).runCollect.orElseFail(CellHandoff.Refused.Malformed)
      _ <- ZIO.fail(CellHandoff.Refused.TooLarge).when(bytes.length > HandoffForward.MaxEnvelopeBytes)
      decoded <-
        ZIO.fromEither(String(bytes.toArray, StandardCharsets.UTF_8).fromJson[HandoffForward.Envelope]).orElseFail(CellHandoff.Refused.Malformed)
    yield decoded

  /** The request the browser made, as this cell is to take it: what the edge posted carries the body, which is always read as a form (the content type of
    * the envelope is not asked, so no other type is ever parsed, as multipart is), and the locale the person picked on the page, which is a query
    * parameter and does not come with the body. Everything else (cookies, user agent, the address the edge saw) is the
    * intake request's, which the edge builds from the browser's. */
  private def replayed(request: Request, body: Option[Chunk[Byte]], uiLocale: Option[String]): Request =
    val located = request.updateURL(UiLocales.withLocale(_, uiLocale.filter(UiLocales.isValid)))
    body.fold(located): bytes =>
      val typed = MediaType.application.`x-www-form-urlencoded`
      located.copy(body = Body.fromChunk(bytes).contentType(typed)).removeHeader(Header.ContentType).addHeader(Header.ContentType(typed))

  private def take(request: Request): ZIO[Env, Throwable, Response] =
    envelope(request).foldZIO(
      refused => refusal(refused, request, Known.Unopened),
      sent =>
        ZIO.serviceWithZIO[CellHandoff](_.open(sent.seal)).foldZIO(
          refused => refusal(refused, request, Known.Unopened),
          opened => accepted(request, sent, opened),
        ),
    )

  /** What the seal is for, after the checks that need no state: the browser it was made for and, for a submission, the body. */
  private def accepted(request: Request, sent: HandoffForward.Envelope, opened: CellHandoff.Opened): ZIO[Env, Throwable, Response] =
    val payload = opened.payload
    val decoded: Either[CellHandoff.Refused, Option[Chunk[Byte]]] =
      sent.body match
        case None => Right(None)
        case Some(encoded) => Try(Chunk.fromArray(Base64.urlDecode(encoded))).toEither.map(Some(_)).left.map(_ => CellHandoff.Refused.Malformed)
    val checked: Either[CellHandoff.Refused, Option[Chunk[Byte]]] =
      for
        body <- decoded
        _ <- Either.cond(
          !opened.purpose.bindsCookie ||
            (for
              digest <- payload.cookie
              cookie <- request.cookie(ConversationCookie.name)
            yield CellHandoff.sameCookie(digest, cookie.content)).contains(true),
          (),
          CellHandoff.Refused.AnotherBrowser,
        )
        // A submission is the body it was made for and nothing else; no other purpose is sent one.
        _ <- Either.cond(
          if opened.purpose.replaysBody then (for digest <- payload.body; bytes <- body yield CellHandoff.sameBody(digest, bytes)).contains(true)
          else body.isEmpty,
          (),
          CellHandoff.Refused.BodyMismatch,
        )
      yield body
    checked match
      case Left(refused) => refusal(refused, request, Known.Sealed(payload.params))
      case Right(body) => start(replayed(request, body, payload.uiLocale), opened)

  private def start(request: Request, opened: CellHandoff.Opened): ZIO[Env, Throwable, Response] =
    val payload = opened.payload
    // A registration is of the credential it carries (`registered`), whoever holds it by now: a login hint would start the conversation knowing the user of that
    // address, which no check that the address is not held would then run for.
    val params = if opened.purpose == CellHandoff.Purpose.Registration then payload.params - "login_hint" else payload.params
    ZIO.serviceWithZIO[AuthorizeRequestParser](_.validate(params.view.mapValues(Chunk.fromIterable).toMap, request)).foldZIO(
      {
        // The request is not one this cell would start, and is answered as the request at `/authorize` is: an error of the client's, or a plain 400.
        case error: Error => AuthorizeEndpointController.answered(ZIO.fail(error))
        case failure => ZIO.fail(failure)
      },
      validated =>
        // Only a seal made for the session of the browser (`sso`) may be answered from the session cookie this request brings, which is the browser's: for
        // every other purpose the sign-in starts as a new one, whatever session cookie the browser holds, so that no cookie of this cell makes a code of
        // an address, a submission, a registration or a request that was handed here.
        val authorizeRequest = if opened.purpose == CellHandoff.Purpose.Sso then validated else validated.copy(sessionId = None, sessionCell = None)
        // The address of the client is the one the first cell sealed: this request comes from the edge.
        ZIO.foreachDiscard(opened.payload.ip)(Observability.setIp) *>
          // Taken once the request is known to be one this cell would start, and before anything is started for it.
          recordTaken(opened).flatMap:
            case false => refusal(CellHandoff.Refused.Replayed, request, Known.Validated(authorizeRequest))
            case true =>
              AuthMetrics.handoffTaken(opened.purpose.wire) *>
                AuthorizeEndpointController.answered(finish(request, opened, authorizeRequest))
                  // The seal is gone and the person cannot present it again: a failure to start what it was for is a sign-in that cannot go on.
                  .catchAllCause: cause =>
                    cause.failureOption match
                      case _ if cause.isInterruptedOnly => ZIO.failCause(cause)
                      case _ =>
                        Observability.errorResponse(cause.failureOption.getOrElse(cause.squash)) *>
                          expiredPage(request, Known.Validated(authorizeRequest)),
    )

  /** Starts the sign-in as `/authorize` does and goes on with it as the purpose says. */
  private def finish(request: Request, opened: CellHandoff.Opened, authorizeRequest: AuthorizeRequest): ZIO[Env, Throwable | Error, Response] =
    val payload = opened.payload
    opened.purpose match
      // A sign-in from an address that a user of this cell holds: the conversation starts with the address as its login hint, and the browser is sent
      // to it (`303 /challenge`).
      case CellHandoff.Purpose.Address =>
        authorized(
          authorizeRequest = authorizeRequest,
          pushed = payload.pushed,
          origin = AuthorizeEndpointController.Origin.Handed,
          superseded = payload.superseded,
          ip = payload.ip,
        ): (_, _, started) =>
          ZIO.succeed(if payload.inline then ConversationController.inlineAnswer(None, started) else started)
      // What a person typed that names a user of this cell: checked in the conversation that starts, so that they are not asked twice.
      case CellHandoff.Purpose.Submission =>
        authorized(
          authorizeRequest = authorizeRequest,
          pushed = payload.pushed,
          origin = AuthorizeEndpointController.Origin.Handed,
          superseded = payload.superseded,
          ip = payload.ip,
        ): (authId, clientId, started) =>
          ConversationController.handed(
            request = request,
            authId = authId,
            clientId = clientId,
            passkeyRequest = payload.passkeyRequest,
            ip = payload.ip,
          ).map(withStartedCookie(_, started))
      // What another cell verified, for a registration this cell takes.
      case CellHandoff.Purpose.Registration =>
        payload.registered.flatMap(_.registered) match
          case None => ZIO.fail(IllegalStateException("a registration seal carries no registration"))
          case Some(registered) =>
            authorized(
              authorizeRequest = authorizeRequest,
              pushed = payload.pushed,
              origin = AuthorizeEndpointController.Origin.Handed,
              superseded = payload.superseded,
              ip = payload.ip,
            ): (authId, clientId, started) =>
              ConversationController.registered(request, authId, clientId, registered, payload.inline, payload.ip).map(withStartedCookie(_, started))
      // The request as it was made, for the cell the browser's session lives in, which starts it as at `/authorize`: the session cookie is the browser's, and the
      // request has been handed once, so it is not handed on.
      case CellHandoff.Purpose.Authorize | CellHandoff.Purpose.Sso =>
        val asAuthorize = opened.purpose == CellHandoff.Purpose.Authorize
        authorized(
          authorizeRequest = authorizeRequest,
          pushed = payload.pushed,
          origin =
            if asAuthorize then AuthorizeEndpointController.Origin.Handed
            else AuthorizeEndpointController.Origin.Browser(followMoved = false, forwarded = false),
          superseded = payload.superseded.filter(_ => asAuthorize),
          ip = payload.ip,
        )((_, _, started) => ZIO.succeed(started))

  private def authorized(
      authorizeRequest: AuthorizeRequest,
      pushed: Boolean,
      origin: AuthorizeEndpointController.Origin,
      superseded: Option[SupersededSession],
      ip: Option[String],
  )(
      finish: (AuthId, ClientId, Response) => ZIO[Env, Throwable, Response],
  ): ZIO[Env, Throwable | Error, Response] =
    AuthorizeEndpointController.authorizeAnd(
      request = authorizeRequest,
      par = pushed,
      origin = origin,
      ip = ip,
    ): (authId, started) =>
      ZIO.foreachDiscard(superseded)(session => ZIO.serviceWithZIO[ConversationRouter](_.supersedes(authId, session))) *>
        finish(authId, authorizeRequest.clientId, started)

  /** The cookie of the conversation this cell started, unless the answer already ends it. */
  private def withStartedCookie(response: Response, started: Response): Response =
    val ended = response.headers(Header.SetCookie).exists(_.value.name == ConversationCookie.name)
    if ended then response else started.headers(Header.SetCookie).foldLeft(response)((r, cookie) => r.addHeader(cookie))
