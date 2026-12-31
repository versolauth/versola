package versola.e2e.support

import com.nimbusds.jose.crypto.{ECDSAVerifier, RSASSAVerifier}
import com.nimbusds.jose.jwk.{ECKey, JWKSet, RSAKey}
import com.nimbusds.jwt.SignedJWT
import zio.*
import zio.http.*
import zio.http.Header.Authorization
import zio.json.*
import zio.json.ast.Json

import scala.annotation.targetName

/** Result of a successful [[OAuthClient.authorize]] call.
  *
  * @param response           the raw HTTP response (for status / location assertions)
  * @param verifier           PKCE code verifier — pass to [[OAuthClient.token]]
  * @param state              opaque state value echoed back by the server
  * @param conversationCookie the __Host-SSO_CONVERSATION cookie value — pass to challenge endpoints
  */
extension (response: Response)
  def location: String = response.header(Header.Location).map(_.url.encode).getOrElse("")

case class AuthorizeResult(
    response: Response,
    verifier: String,
    state: String,
    conversationCookie: Option[String],
):
  val location: String = response.location

  def assertRedirectTo(path: String): Task[AuthorizeResult] =
    if response.status == Status.SeeOther && location.contains(path) then ZIO.succeed(this)
    else ZIO.fail(RuntimeException(s"Expected redirect to '$path', got status=${response.status} location=$location"))

  def assertChallengeRedirect: Task[AuthorizeResult] = assertRedirectTo("/challenge")

  def assertCodeRedirect: Task[String] =
    if response.status != Status.SeeOther then
      ZIO.fail(RuntimeException(s"Expected 303 code redirect, got status=${response.status}"))
    else
      ZIO.fromEither(URL.decode(location)).flatMap: url =>
        url.queryZIO[String]("code")
          .orElseFail(RuntimeException(s"Expected code in redirect location, got: $location"))

  def assertErrorRedirect(expectedError: String): Task[Unit] =
    if response.status != Status.SeeOther then
      ZIO.fail(RuntimeException(s"Expected 303 error redirect, got status=${response.status}"))
    else
      ZIO.fromEither(URL.decode(location)).flatMap: url =>
        url.queryZIO[String]("error").flatMap: actualError =>
          if actualError == expectedError then ZIO.unit
          else ZIO.fail(RuntimeException(s"Expected error='$expectedError', got error='$actualError'"))

  /** JARM (`response_mode=query.jwt`/`jwt`): the whole response is one signed JWT carried as
    * the `response` query parameter, rather than individual parameters. Returns that JWT.
    */
  def assertJarmQueryRedirect: Task[String] =
    if response.status != Status.SeeOther then
      ZIO.fail(RuntimeException(s"Expected 303 JARM redirect, got status=${response.status}"))
    else
      ZIO.fromEither(URL.decode(location)).flatMap: url =>
        url.queryZIO[String]("response")
          .orElseFail(RuntimeException(s"Expected 'response' JWT in redirect query, got: $location"))

  /** Assert a 303 fragment-error redirect (hybrid / implicit flow): error is in `#error=…`, not `?error=…`. */
  def assertFragmentErrorRedirect(expectedError: String): Task[Unit] =
    if response.status != Status.SeeOther then
      ZIO.fail(RuntimeException(s"Expected 303 fragment error redirect, got status=${response.status}"))
    else
      val fragmentPart = location.dropWhile(_ != '#').drop(1)
      if fragmentPart.isEmpty then
        ZIO.fail(RuntimeException(s"Expected fragment in redirect location, got: $location"))
      else
        val params = fragmentPart.split('&').collect:
          case s if s.contains('=') =>
            val i = s.indexOf('=')
            s.substring(0, i) -> java.net.URLDecoder.decode(s.substring(i + 1), "UTF-8")
        .toMap
        params.get("error") match
          case Some(actual) if actual == expectedError => ZIO.unit
          case Some(actual) =>
            ZIO.fail(RuntimeException(s"Expected fragment error='$expectedError', got '$actual'; location=$location"))
          case None =>
            ZIO.fail(RuntimeException(s"No 'error' param in fragment; location=$location"))

extension (task: Task[AuthorizeResult])
  def assertRedirectTo(path: String): Task[AuthorizeResult] = task.flatMap(_.assertRedirectTo(path))
  def assertChallengeRedirect: Task[AuthorizeResult] = task.flatMap(_.assertChallengeRedirect)
  def assertCodeRedirect: Task[String] = task.flatMap(_.assertCodeRedirect)
  def assertErrorRedirect(expectedError: String): Task[Unit] = task.flatMap(_.assertErrorRedirect(expectedError))
  def assertFragmentErrorRedirect(expectedError: String): Task[Unit] = task.flatMap(_.assertFragmentErrorRedirect(expectedError))
  def assertJarmQueryRedirect: Task[String] = task.flatMap(_.assertJarmQueryRedirect)

case class ChallengeResult(response: Response, html: String):
  val step: Option[ConversationStep] = ConversationStep.fromHtml(html)
  val csrf: String = """"csrf"\s*:\s*"([^"]+)"""".r
    .findFirstMatchIn(html)
    .map(_.group(1))
    .getOrElse(throw RuntimeException("CSRF token not found in challenge HTML"))

  def assertStep(expected: ConversationStep): Task[ChallengeResult] =
    step.assertIs(expected).as(this)

extension (task: Task[ChallengeResult])
  def assertStep(expected: ConversationStep): Task[ChallengeResult] = task.flatMap(_.assertStep(expected))

sealed trait TokenResult:
  def response: Response
  def success: Task[TokenResult.Success] = this match
    case s: TokenResult.Success => ZIO.succeed(s)
    case TokenResult.Failure(resp, body) => ZIO.fail(RuntimeException(s"Expected token success but got: status=${resp.status} body=$body"))

object TokenResult:
  case class Success(
      response: Response,
      accessToken: String,
      tokenType: String,
      expiresIn: Long,
      refreshToken: Option[String],
      idToken: Option[String],
      /** RFC 6749 §5.1: the scope actually granted, present when it differs from the request. */
      scope: Option[String],
      /** RFC 9396 §7: the authorization details granted, echoed back when the grant carries any. */
      authorizationDetails: Option[Json.Arr],
  ) extends TokenResult

  case class Failure(response: Response, body: String) extends TokenResult

  private case class Raw(
      access_token: String,
      token_type: String,
      expires_in: Long,
      refresh_token: Option[String],
      id_token: Option[String],
      scope: Option[String],
      authorization_details: Option[Json.Arr],
  ) derives JsonDecoder

  def parse(response: Response): Task[TokenResult] =
    response.body.asString.map: body =>
      if response.status.isSuccess then
        body.fromJson[Raw].fold(
          err => Failure(response, s"JSON parse error [$err] body=$body"),
          raw =>
            Success(
              response,
              raw.access_token,
              raw.token_type,
              raw.expires_in,
              raw.refresh_token,
              raw.id_token,
              raw.scope,
              raw.authorization_details,
            ),
        )
      else Failure(response, body)

extension (task: Task[TokenResult])
  @targetName("tokenSuccess")
  def success: Task[TokenResult.Success] = task.flatMap(_.success)

sealed trait UserinfoResult:
  def response: Response
  def success: Task[UserinfoResult.Success] = this match
    case s: UserinfoResult.Success => ZIO.succeed(s)
    case UserinfoResult.Failure(resp, body) => ZIO.fail(RuntimeException(s"Expected userinfo success but got: status=${resp.status} body=$body"))

object UserinfoResult:
  case class Success(
      response: Response,
      sub: java.util.UUID,
      email: Option[String],
      name: Option[String],
      givenName: Option[String],
      familyName: Option[String],
      phoneNumber: Option[String],
      emailVerified: Option[Boolean],
      phoneVerified: Option[Boolean],
  ) extends UserinfoResult

  case class Failure(response: Response, body: String) extends UserinfoResult

  private case class Raw(
      sub: String,
      email: Option[String],
      name: Option[String],
      @jsonField("given_name") givenName: Option[String],
      @jsonField("family_name") familyName: Option[String],
      @jsonField("phone_number") phoneNumber: Option[String],
      @jsonField("email_verified") emailVerified: Option[Boolean],
      @jsonField("phone_number_verified") phoneVerified: Option[Boolean],
  ) derives JsonDecoder

  def parse(response: Response): Task[UserinfoResult] =
    response.body.asString.flatMap: body =>
      if response.status.isSuccess then
        body.fromJson[Raw].fold(
          err => ZIO.succeed(Failure(response, s"JSON parse error [$err] body=$body")),
          raw =>
            ZIO.attempt(java.util.UUID.fromString(raw.sub))
              .map(uuid =>
                Success(response, uuid, raw.email, raw.name, raw.givenName, raw.familyName, raw.phoneNumber, raw.emailVerified, raw.phoneVerified),
              )
              .orElse(ZIO.succeed(Failure(response, s"sub is not a valid UUID: ${raw.sub}"))),
        )
      else ZIO.succeed(Failure(response, body))

extension (task: Task[UserinfoResult])
  @targetName("userinfoSuccess")
  def success: Task[UserinfoResult.Success] = task.flatMap(_.success)

sealed trait IntrospectResult:
  def response: Response
  def success: Task[IntrospectResult.Success] = this match
    case s: IntrospectResult.Success => ZIO.succeed(s)
    case IntrospectResult.Failure(resp, body) =>
      ZIO.fail(RuntimeException(s"Expected introspect success but got: status=${resp.status} body=$body"))

object IntrospectResult:
  case class Success(response: Response, active: Boolean, cnf: Option[Json.Obj]) extends IntrospectResult
  case class Failure(response: Response, body: String) extends IntrospectResult

  private case class Raw(active: Boolean, cnf: Option[Json.Obj]) derives JsonDecoder

  def parse(response: Response): Task[IntrospectResult] =
    response.body.asString.map: body =>
      if response.status.isSuccess then
        body.fromJson[Raw].fold(
          err => Failure(response, s"JSON parse error [$err] body=$body"),
          raw => Success(response, raw.active, raw.cnf),
        )
      else Failure(response, body)

extension (task: Task[IntrospectResult])
  @targetName("introspectSuccess")
  def success: Task[IntrospectResult.Success] = task.flatMap(_.success)

sealed trait RegisterClientResult:
  def response: Response
  def success: Task[RegisterClientResult.Success] = this match
    case s: RegisterClientResult.Success => ZIO.succeed(s)
    case RegisterClientResult.Failure(resp, body) =>
      ZIO.fail(RuntimeException(s"Expected registerClient success but got: status=${resp.status} body=$body"))

object RegisterClientResult:
  /** `secret` is empty for a native (public) client - central issues none.
    *
    * `privateKey` is the key central generated where `generateJwks` asked for one, and is
    * absent otherwise. Readable here and nowhere else: central stores only its public half.
    */
  case class Success(response: Response, secret: String, privateKey: Option[zio.json.ast.Json])
    extends RegisterClientResult
  case class Failure(response: Response, body: String) extends RegisterClientResult

  private case class Raw(secret: Option[String], privateKey: Option[zio.json.ast.Json]) derives JsonDecoder

  def parse(response: Response): Task[RegisterClientResult] =
    response.body.asString.map: body =>
      if response.status.isSuccess then
        body.fromJson[Raw].fold(
          err => Failure(response, s"JSON parse error [$err] body=$body"),
          raw => Success(response, raw.secret.getOrElse(""), raw.privateKey),
        )
      else Failure(response, body)

extension (task: Task[RegisterClientResult])
  @targetName("registerClientSuccess")
  def success: Task[RegisterClientResult.Success] = task.flatMap(_.success)

/** Result of [[OAuthClient.registerAuthorizationDetailType]] — a `Failure` carries the raw
  * JSON body (e.g. an `InvalidSchema` validation error) for tests that assert on rejection.
  */
sealed trait RegisterAuthorizationDetailTypeResult:
  def response: Response
  def success: Task[Unit] = this match
    case RegisterAuthorizationDetailTypeResult.Success(_) => ZIO.unit
    case RegisterAuthorizationDetailTypeResult.Failure(resp, body) =>
      ZIO.fail(RuntimeException(s"Expected registerAuthorizationDetailType success but got: status=${resp.status} body=$body"))

object RegisterAuthorizationDetailTypeResult:
  case class Success(response: Response) extends RegisterAuthorizationDetailTypeResult
  case class Failure(response: Response, body: String) extends RegisterAuthorizationDetailTypeResult

  def parse(response: Response): Task[RegisterAuthorizationDetailTypeResult] =
    if response.status.isSuccess then ZIO.succeed(Success(response))
    else response.body.asString.map(Failure(response, _))

extension (task: Task[RegisterAuthorizationDetailTypeResult])
  @targetName("registerAuthorizationDetailTypeSuccess")
  def success: Task[Unit] = task.flatMap(_.success)

/** Result of [[OAuthClient.pushAuthorizationRequest]] (RFC 9126). A `Failure` keeps the parsed
  * `error` code, since `/par` reports validation failures to the client directly rather than
  * redirecting them back to the redirect URI.
  */
sealed trait PushedAuthorizationResult:
  def response: Response
  def success: Task[PushedAuthorizationResult.Success] = this match
    case s: PushedAuthorizationResult.Success => ZIO.succeed(s)
    case PushedAuthorizationResult.Failure(resp, body, _) =>
      ZIO.fail(RuntimeException(s"Expected /par success but got: status=${resp.status} body=$body"))

object PushedAuthorizationResult:
  case class Success(response: Response, requestUri: String, expiresIn: Long, verifier: String, state: String)
    extends PushedAuthorizationResult
  case class Failure(response: Response, body: String, error: Option[String]) extends PushedAuthorizationResult

  private case class RawSuccess(request_uri: String, expires_in: Long) derives JsonDecoder
  private case class RawError(error: String) derives JsonDecoder

  def parse(response: Response, verifier: String, state: String): Task[PushedAuthorizationResult] =
    response.body.asString.map: body =>
      if response.status.isSuccess then
        body.fromJson[RawSuccess].fold(
          err => Failure(response, s"JSON parse error [$err] body=$body", None),
          raw => Success(response, raw.request_uri, raw.expires_in, verifier, state),
        )
      else Failure(response, body, body.fromJson[RawError].toOption.map(_.error))

extension (task: Task[PushedAuthorizationResult])
  @targetName("pushedAuthorizationSuccess")
  def success: Task[PushedAuthorizationResult.Success] = task.flatMap(_.success)

case class SubmitResult(response: Response):
  val location: String = response.location

  /** `__Host-SSO_SESSION` cookie set by the server when an auth conversation finishes. */
  val sessionCookie: Option[String] =
    response.headers.getAll(Header.SetCookie)
      .collectFirst { case h if h.value.name == "__Host-SSO_SESSION" => h.value.content }

  def assertRedirect: Task[String] =
    if response.status == Status.SeeOther then
      ZIO.fromEither(URL.decode(location)).flatMap: url =>
        url.queryZIO[String]("code")
          .orElseFail(RuntimeException(s"Expected code in redirect location, got: $location"))
    else ZIO.fail(RuntimeException(s"Expected redirect with code, got status=${response.status} location=$location"))

  /** Like [[assertRedirect]], but for hybrid/implicit flows (OIDC Core §3.3) where `code`
    * (and `id_token`) travel in the URL FRAGMENT rather than the query string.
    */
  def assertFragmentRedirect: Task[(String, String)] =
    if response.status != Status.SeeOther then
      ZIO.fail(RuntimeException(s"Expected 303 fragment redirect, got status=${response.status} location=$location"))
    else
      val fragmentPart = location.dropWhile(_ != '#').drop(1)
      if fragmentPart.isEmpty then
        ZIO.fail(RuntimeException(s"Expected fragment in redirect location, got: $location"))
      else
        val params = fragmentPart.split('&').collect:
          case s if s.contains('=') =>
            val i = s.indexOf('=')
            s.substring(0, i) -> java.net.URLDecoder.decode(s.substring(i + 1), "UTF-8")
        .toMap
        (params.get("code"), params.get("id_token")) match
          case (Some(code), Some(idToken)) => ZIO.succeed((code, idToken))
          case _ => ZIO.fail(RuntimeException(s"Expected 'code' and 'id_token' in fragment, got: $location"))

  /** JARM (`response_mode=query.jwt`/`jwt`): the finished conversation's whole response is one
    * signed JWT carried as the `response` query parameter. Returns that JWT.
    */
  def assertJarmQueryRedirect: Task[String] =
    if response.status != Status.SeeOther then
      ZIO.fail(RuntimeException(s"Expected 303 JARM redirect, got status=${response.status} location=$location"))
    else
      ZIO.fromEither(URL.decode(location)).flatMap: url =>
        url.queryZIO[String]("response")
          .orElseFail(RuntimeException(s"Expected 'response' JWT in redirect query, got: $location"))

extension (task: Task[SubmitResult])
  def assertRedirect: Task[String] = task.flatMap(_.assertRedirect)
  def assertFragmentRedirect: Task[(String, String)] = task.flatMap(_.assertFragmentRedirect)
  @targetName("assertJarmQueryRedirectSubmitResult")
  def assertJarmQueryRedirect: Task[String] = task.flatMap(_.assertJarmQueryRedirect)

  /** Like [[assertRedirect]], but when the redirect goes to `/challenge` it
    * fetches the current challenge step and includes it in the failure message.
    */
  def assertRedirect(client: OAuthClient, cookie: String): Task[String] =
    task.flatMap: result =>
      if result.response.status == Status.SeeOther then
        ZIO.fromEither(URL.decode(result.location)).flatMap: url =>
          url.queryZIO[String]("code").orElse:
            if result.location.contains("/challenge") then
              client.getChallenge(cookie).flatMap: challenge =>
                ZIO.fail(RuntimeException(
                  s"Expected code but got redirect to challenge: step=${challenge.step.map(_.toString).getOrElse("unknown")}",
                ))
            else
              ZIO.fail(RuntimeException(s"Expected code in redirect location, got: ${result.location}"))
      else
        ZIO.fail(RuntimeException(
          s"Expected redirect with code, got status=${result.response.status} location=${result.location}",
        ))

extension (task: Task[Response])
  /** Assert the response is a 303 redirect to the redirect_uri carrying an authorization code. */
  @targetName("assertCodeRedirectResponse")
  def assertCodeRedirect: Task[String] =
    task.flatMap: response =>
      if response.status != Status.SeeOther then
        ZIO.fail(RuntimeException(s"Expected 303 code redirect, got status=${response.status}"))
      else
        ZIO.fromEither(URL.decode(response.location)).flatMap: url =>
          url.queryZIO[String]("code")
            .orElseFail(RuntimeException(s"Expected code in redirect location, got: ${response.location}"))

  /** Assert the response is a 303 error redirect and that the OAuth `error` param matches. */
  @targetName("assertErrorRedirectResponse")
  def assertErrorRedirect(expectedError: String): Task[Unit] =
    task.flatMap: response =>
      if response.status != Status.SeeOther then
        ZIO.fail(RuntimeException(s"Expected 303 error redirect, got status=${response.status}"))
      else
        ZIO.fromEither(URL.decode(response.location)).flatMap: url =>
          url.queryZIO[String]("error").flatMap: actualError =>
            if actualError == expectedError then ZIO.unit
            else ZIO.fail(RuntimeException(s"Expected error='$expectedError', got error='$actualError'"))

/** The caller identity edge injects into every Account Settings call after it has
  * authenticated the user and performed the configured step-up checks.
  */
case class AccountCaller(userId: java.util.UUID, clientId: String, sessionId: String):
  private[support] def query: List[(String, String)] =
    List("userId" -> userId.toString, "clientId" -> clientId, "sessionId" -> sessionId)

  /** The caller fields every body-carrying route expects, plus the route's own payload. */
  private[support] def bodyWith(extra: (String, Json)*): Json.Obj =
    Json.Obj(
      Chunk[(String, Json)](
        "userId" -> Json.Str(userId.toString),
        "clientId" -> Json.Str(clientId),
      ) ++ Chunk.fromIterable(extra),
    )

/** Raw outcome of an Account Settings call — status assertions are the point of most
  * of these tests, so the body is never interpreted eagerly.
  */
case class AccountResult(response: Response, body: String):
  val status: Status = response.status

  def json: Task[Json.Obj] =
    ZIO.fromEither(body.fromJson[Json.Obj])
      .mapError(error => RuntimeException(s"Expected a JSON object [$error]: $body"))

  /** The `sessions` or `passkeys` array of a list response. */
  def items(field: String): Task[Chunk[Json.Obj]] =
    json.flatMap(array(_, field))

  /** The `step` object of the `window.__VERSOLA_FORM__` config inlined into the account page:
    * the page resolves its data server-side, so this is what the form renders from.
    */
  def formStep: Task[Json.Obj] =
    for
      line <- ZIO.fromOption(body.linesIterator.find(_.contains(AccountResult.formMarker)))
        .orElseFail(RuntimeException(s"No inlined form config in: $body"))
      raw = line.trim.stripPrefix(AccountResult.formMarker).stripSuffix(";")
      config <- ZIO.fromEither(raw.fromJson[Json.Obj])
        .mapError(error => RuntimeException(s"Inlined form config is not a JSON object [$error]: $raw"))
      step <- ZIO.fromOption(config.fields.collectFirst { case ("step", obj: Json.Obj) => obj })
        .orElseFail(RuntimeException(s"Inlined form config carries no 'step' object: $raw"))
    yield step

  /** The `sessions` or `passkeys` array of the account page's inlined form config. */
  def formItems(field: String): Task[Chunk[Json.Obj]] =
    formStep.flatMap(array(_, field))

  private def array(obj: Json.Obj, field: String): Task[Chunk[Json.Obj]] =
    ZIO.fromOption(obj.fields.collectFirst { case (name, value) if name == field => value })
      .orElseFail(RuntimeException(s"Missing '$field' in: $body"))
      .flatMap:
        case Json.Arr(elements) => ZIO.succeed(elements.collect { case obj: Json.Obj => obj })
        case _ => ZIO.fail(RuntimeException(s"'$field' is not an array in: $body"))

object AccountResult:
  private val formMarker = "window.__VERSOLA_FORM__ = "

/** Thin HTTP client for e2e tests.
  *
  * Intentionally does NOT follow redirects — each hop is its own assertion.
  * Cookies are threaded explicitly so tests can inspect every step.
  */
final class OAuthClient(client: Client, config: E2EConfig):

  private val centralAuthorization = Authorization.Basic("central", config.resourceSecret)
  private val edgeAuthorization = Authorization.Basic("edge", config.edgeInternalSecret)

  /** Central's management API, as the caller this client registers clients through -- for a
    * spec that needs a tenant of its own, see [[SecurityProfiles.withTenant]]. */
  def central: CentralApi = CentralApi(client, config, Some("central" -> config.resourceSecret))

  /** Where the edge receives security event tokens — what a client registers as its
    * back-channel logout URI so that logouts and revocations reach it.
    */
  val edgeBackChannelLogoutUri: String = s"${config.edgeUrl}/logout/backchannel"

  /** Adds the client certificate the tenant's proxy would have forwarded (RFC 8705 §6.5).
    *
    * There is no TLS handshake in these tests and there would not be one in production
    * either — `auth` sits behind the proxy that terminated mTLS and only ever sees its
    * header, so sending that header is the whole of what a client certificate means here.
    */
  /** The issuer identifier the staged `auth` runs with, which is also the base of every
    * endpoint URL -- what RFC 7523 §3 requires an assertion's `aud` to name. */
  val issuer: String = config.authUrl

  /** The cell the staged `auth` is configured as (`cell-id`), named at the front of the opaque
    * values it issues and in the `cell` JOSE header parameter of its access tokens. */
  val cellId: String = config.authCellId

  /** RFC 8705 §5: `auth`'s own mutual-TLS listener and the PEM material `MutualTlsListenerSpec`
    * presents to it -- see [[E2EConfig]]'s own doc comment on where these come from. */
  val authMutualTlsUrl: String = config.authMutualTlsUrl
  val authMutualTlsClientCertificate: String = config.authMutualTlsClientCertificate
  val authMutualTlsClientKey: String = config.authMutualTlsClientKey
  val authMutualTlsTrustedCertificates: String = config.authMutualTlsTrustedCertificates

  private def withCertificate(request: Request, certificate: Option[String]): Request =
    certificate.fold(request)(request.addHeader(OAuthClient.mtlsCertificateHeader, _))

  /** GET /authorize — generates PKCE + state, starts a new conversation, extracts the
    * __Host-SSO_CONVERSATION cookie, and returns everything the caller needs for subsequent steps.
    */
  def authorize(
      scope: String = "openid",
      clientId: Option[String] = None,
      redirectUri: Option[String] = None,
      /** RFC 9396 §2: the raw JSON value of the `authorization_details` request parameter. */
      authorizationDetails: Option[String] = None,
      /** OIDC Core §5.5: the raw JSON value of the `claims` request parameter. */
      claims: Option[String] = None,
      /** The `User-Agent` header the browser would send; auth stores it, parsed, with the user agent
        * the sign-in creates. None sends the HTTP client's own. */
      userAgent: Option[String] = None,
  ): Task[AuthorizeResult] =
    val effectiveClientId = clientId.getOrElse(config.clientId)
    val effectiveRedirectUri = redirectUri.getOrElse(config.redirectUri)
    val (verifier, challenge) = PkceHelper.generate()
    val state = java.util.UUID.randomUUID().toString
    for
      base <- ZIO.fromEither(URL.decode(s"${config.authUrl}/authorize")).mapError(new RuntimeException(_))
      url = base.addQueryParams(List(
        "response_type" -> "code",
        "client_id" -> effectiveClientId,
        "redirect_uri" -> effectiveRedirectUri,
        "scope" -> scope,
        "state" -> state,
        "code_challenge" -> challenge,
        "code_challenge_method" -> "S256",
      ) ++ authorizationDetails.map("authorization_details" -> _) ++ claims.map("claims" -> _))
      request = userAgent.fold(Request.get(url))(ua => Request.get(url).addHeader(Header.Custom("User-Agent", ua)))
      response <- Client.batched(request).provide(ZLayer.succeed(client))
      cookie <- ZIO.fromOption(OAuthClient.extractConversationCookie(response))
        // The answer's own words say why (an unknown client, a redirect URI, a limit): the status alone does not, and CI keeps no log of auth.
        .orElse(response.body.asString.orElseSucceed("").flatMap: body =>
          ZIO.fail(new RuntimeException(
            s"No __Host-SSO_CONVERSATION cookie in /authorize response (status=${response.status}, " +
              s"location=${response.header(Header.Location).map(_.url.encode)}, body=${body.take(600)})",
          )))
    yield AuthorizeResult(response, verifier, state, Some(cookie))

  /** GET /authorize — raw variant with full control over which parameters are sent.
    * Generates PKCE and state internally; use the returned [[AuthorizeResult]] to access the verifier and cookie.
    * Pass `omitCodeChallenge = true` to omit `code_challenge` from the request (e.g. to test missing-challenge errors).
    * Pass `requestUri` to redeem a pushed authorization request (RFC 9126) instead of sending
    * the authorization parameters directly; only `client_id` and `request_uri` are then sent.
    * Pass `codeChallengeMethod = None` or an unsupported value to test PKCE method errors.
    */
  def authorizeRaw(
      clientId: String,
      redirectUri: String,
      scope: Option[String] = Some("openid"),
      responseType: Option[String] = Some("code"),
      omitCodeChallenge: Boolean = false,
      codeChallengeMethod: Option[String] = Some("S256"),
      prompt: Option[String] = None,
      maxAge: Option[Long] = None,
      /** The `max_age` exactly as sent, for a value that is not a number; wins over `maxAge`. */
      maxAgeRaw: Option[String] = None,
      sessionCookie: Option[String] = None,
      acrValues: Option[String] = None,
      idTokenHint: Option[String] = None,
      /** OIDC Core §3.1.2.1 hints a client may send and a server is free to ignore. */
      uiLocales: Option[String] = None,
      loginHint: Option[String] = None,
      requestUri: Option[String] = None,
      omitClientId: Boolean = false,
      /** RFC 9396 §2: the raw JSON value of the `authorization_details` request parameter. */
      authorizationDetails: Option[String] = None,
      /** OIDC Core §3.3.2.11: required whenever `response_type` includes `id_token` (hybrid/implicit). */
      nonce: Option[String] = None,
      /** RFC 9101 §4: a signed JWT carrying the request parameters by value, in place of
        * sending them as separate query parameters. Mutually exclusive with `requestUri`. */
      request: Option[String] = None,
      /** JARM (Financial-grade API JWT Secured Authorization Response Mode): e.g. `"jwt"`,
        * `"query.jwt"`, `"fragment.jwt"`.
        */
      responseMode: Option[String] = None,
      /** The address the tenant's IP header (`X-Forwarded-For`) carries, which the antifraud rules key on. */
      ip: Option[String] = None,
      /** Further request headers, as the caller in front of the cell would add them. */
      extraHeaders: List[(String, String)] = Nil,
  ): Task[AuthorizeResult] =
    val (verifier, challenge) = PkceHelper.generate()
    val state = java.util.UUID.randomUUID().toString
    for
      base <- ZIO.fromEither(URL.decode(s"${config.authUrl}/authorize")).mapError(new RuntimeException(_))
      params = requestUri.fold(
        List(
          "client_id" -> Some(clientId),
          "redirect_uri" -> Some(redirectUri),
          "scope" -> scope,
          "response_type" -> responseType,
          "code_challenge" -> (if omitCodeChallenge then None else Some(challenge)),
          "code_challenge_method" -> (if omitCodeChallenge then None else codeChallengeMethod),
          "state" -> Some(state),
          "prompt" -> prompt,
          "max_age" -> maxAgeRaw.orElse(maxAge.map(_.toString)),
          "acr_values" -> acrValues,
          "id_token_hint" -> idTokenHint,
          "ui_locales" -> uiLocales,
          "login_hint" -> loginHint,
          "authorization_details" -> authorizationDetails,
          "nonce" -> nonce,
          "request" -> request,
          "response_mode" -> responseMode,
        ),
      )(uri =>
        List(
          "client_id" -> (if omitClientId then None else Some(clientId)),
          "request_uri" -> Some(uri),
        ),
      ).collect { case (k, Some(v)) => k -> v }
      req = ip.fold(Request.get(base.addQueryParams(params)))(address =>
        Request.get(base.addQueryParams(params)).addHeader(Header.Custom("X-Forwarded-For", address)),
      )
      reqWithSession = sessionCookie.fold(req)(sc =>
        req.addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request("__Host-SSO_SESSION", sc)))),
      )
      reqWithHeaders = extraHeaders.foldLeft(reqWithSession)((request, header) => request.addHeader(Header.Custom(header._1, header._2)))
      response <- Client.batched(reqWithHeaders).provide(ZLayer.succeed(client))
    yield AuthorizeResult(response, verifier, state, OAuthClient.extractConversationCookie(response))

  /** POST /par — pushes an authorization request per RFC 9126, returning a `request_uri`
    * reference for redemption at `/authorize`. Authenticates with HTTP Basic.
    */
  def pushAuthorization(
      clientId: String,
      clientSecret: String,
      redirectUri: String,
      scope: String = "openid",
      responseType: String = "code",
      extraParams: Map[String, String] = Map.empty,
      useBasicAuth: Boolean = true,
      /** RFC 7523 §2.2: what a caller that registered a key set authenticates with instead of
        * a secret and Basic, neither of which are then sent. */
      assertion: Option[String] = None,
      /** RFC 9449 §10.1: a proof sent to `/par`, which binds the authorization code to its key. */
      dpop: Option[DpopProver] = None,
  ): Task[PushedAuthorizationResult] =
    val (verifier, challenge) = PkceHelper.generate()
    val state = java.util.UUID.randomUUID().toString
    // `client_id` is always required in the pushed body per RFC 9126 §2.1, even when the
    // client authenticates with HTTP Basic. When authenticating with client_secret_post
    // instead, `client_secret` must travel in the same body — a client must not combine
    // both authentication methods in a single request.
    val formParams = Map(
      "client_id" -> clientId,
      "response_type" -> responseType,
      "redirect_uri" -> redirectUri,
      "scope" -> scope,
      "state" -> state,
      "code_challenge" -> challenge,
      "code_challenge_method" -> "S256",
    ) ++ (if useBasicAuth || assertion.nonEmpty then Map.empty else Map("client_secret" -> clientSecret)) ++
      assertion.fold(Map.empty)(value =>
        Map("client_assertion_type" -> AssertionSigner.Type, "client_assertion" -> value),
      ) ++ extraParams
    val req0 = Request.post(s"${config.authUrl}/par", formBody(formParams))
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    val req = if useBasicAuth && assertion.isEmpty then req0.addHeader(Authorization.Basic(clientId, clientSecret)) else req0
    for
      // The issuer is what auth compares `htu` against, not the inbound request's own URL.
      proofed <- dpop.fold(ZIO.succeed(req))(prover =>
        prover.proof(Method.POST, s"${config.authUrl}/par")
          .map(proof => req.addHeader(Header.Custom("DPoP", proof))),
      )
      result <- Client.batched(proofed).provide(ZLayer.succeed(client))
        .flatMap(PushedAuthorizationResult.parse(_, verifier, state))
    yield result

  /** Issues an arbitrary HTTP method against /par — used to test method-not-allowed handling. */
  def parRaw(method: Method): Task[Response] =
    val req = Request(method = method, url = URL.decode(s"${config.authUrl}/par").toOption.get)
    Client.batched(req).provide(ZLayer.succeed(client))

  /** GET /challenge — fetches the current challenge form HTML and parses the step meta tag. */
  /** GET /challenge. `uiLocale` is the `ui_locale` the redirect from the previous submit carried. */
  def getChallenge(cookie: String, uiLocale: Option[String] = None): Task[ChallengeResult] =
    Client.batched(
      Request.get(s"${config.authUrl}/challenge${uiLocale.fold("")(l => s"?ui_locale=${encode(l)}")}")
        .addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request("__Host-SSO_CONVERSATION", cookie)))),
    ).provide(ZLayer.succeed(client))
      .flatMap(resp => resp.body.asString.map(ChallengeResult(resp, _)))

  /** POST /challenge/email — submits an email credential to start the OTP flow. */
  def submitEmail(cookie: String, email: String, csrf: String): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/email", Map("email" -> email, "csrf" -> csrf), cookie)
      .map(SubmitResult(_))

  /** POST /challenge/phone — submits a phone credential to start the OTP flow. `ip` is sent in the header the
    * suite's tenant reads the client's address from (`X-Forwarded-For`, see [[upsertChallengeSettings]]), which the
    * antifraud rules key on. */
  def submitPhone(cookie: String, phone: String, csrf: String, ip: Option[String] = None): Task[SubmitResult] =
    submitPhoneWith(cookie, phone, csrf, ip, Map.empty)

  /** [[submitPhone]] with more form fields: what a page that can answer a challenge adds (`proof_inline`, `proof_token`, `proof_solution`). */
  def submitPhoneWith(cookie: String, phone: String, csrf: String, ip: Option[String], extra: Map[String, String]): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/phone", Map("phone" -> phone, "csrf" -> csrf) ++ extra, cookie, ip.map("X-Forwarded-For" -> _).toList)
      .map(SubmitResult(_))

  /** POST /challenge/otp/resend, with the fields of [[submitPhoneWith]]. */
  def submitOtpResendWith(cookie: String, csrf: String, ip: Option[String], extra: Map[String, String]): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/otp/resend", Map("csrf" -> csrf) ++ extra, cookie, ip.map("X-Forwarded-For" -> _).toList)
      .map(SubmitResult(_))

  /** POST /challenge/otp — submits an OTP code (always "123456" in non-prod). */
  def submitOtp(cookie: String, code: String, csrf: String): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/otp", Map("code" -> code, "csrf" -> csrf), cookie)
      .map(SubmitResult(_))

  /** POST /challenge/password — submits the password of a user the conversation already knows. */
  def submitPassword(cookie: String, password: String, csrf: String): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/password", Map("password" -> password, "csrf" -> csrf), cookie)
      .map(SubmitResult(_))

  /** POST /challenge/set-password — submits a new password when the conversation requires it. */
  def submitSetPassword(cookie: String, password: String, csrf: String): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/set-password", Map("password" -> password, "csrf" -> csrf), cookie)
      .map(SubmitResult(_))

  /** GET /challenge/passkey/options — starts a discoverable assertion ceremony and returns the
    * raw `PublicKeyCredentialRequestOptions` JSON body for `navigator.credentials.get()`.
    */
  def getPasskeyOptions(cookie: String): Task[Response] =
    Client.batched(
      Request.get(s"${config.authUrl}/challenge/passkey/options")
        .addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request("__Host-SSO_CONVERSATION", cookie)))),
    ).provide(ZLayer.succeed(client))

  /** POST /challenge/passkey — submits a signed assertion to log in with a passkey. */
  def submitPasskeyAssertion(cookie: String, response: String, csrf: String): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/passkey", Map("response" -> response, "csrf" -> csrf), cookie)
      .map(SubmitResult(_))

  /** POST /challenge/passkey/unavailable — what the passkey-only form sends when the browser
    * could not produce a passkey.
    */
  def submitPasskeyUnavailable(cookie: String, csrf: String): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/passkey/unavailable", Map("csrf" -> csrf), cookie)
      .map(SubmitResult(_))

  /** POST /challenge/login-password — submits login + password in a single step. */
  def submitLoginPassword(cookie: String, login: String, password: String, csrf: String): Task[SubmitResult] =
    formPost(
      s"${config.authUrl}/challenge/login-password",
      Map("login" -> login, "password" -> password, "csrf" -> csrf),
      cookie,
    ).map(SubmitResult(_))

  /** POST /challenge/consent — grants `scope` (space-delimited, as everywhere else in OAuth). */
  def submitConsent(cookie: String, scope: Set[String], csrf: String): Task[SubmitResult] =
    formPost(
      s"${config.authUrl}/challenge/consent",
      Map("scope" -> scope.mkString(" "), "csrf" -> csrf),
      cookie,
    ).map(SubmitResult(_))

  /** POST /challenge/consent/deny — refuses the grant. `uiLocale` is the language the user
    * switched the form to, which the form sends as the `ui_locale` query parameter.
    */
  def denyConsent(cookie: String, csrf: String, uiLocale: Option[String] = None): Task[SubmitResult] =
    formPost(s"${config.authUrl}/challenge/consent/deny${uiLocale.fold("")(l => s"?ui_locale=${encode(l)}")}", Map("csrf" -> csrf), cookie)
      .map(SubmitResult(_))

  /** POST /token — exchanges authorization code for tokens.
    *
    * `dpop` binds the issued access token to that key (RFC 9449 §5): the proof goes over this
    * endpoint, carries no `ath` — there is no token yet to compute one over — and the `cnf.jkt`
    * it leaves in the token is what every resource server afterwards demands a proof against.
    */
  /** Registers a public (`authMethod: none`) client in the suite tenant and syncs it to auth.
    *
    * A public client is the one a `standard` tenant still holds to PKCE, so it is what a test
    * about a refused missing `code_challenge` has to use -- the suite's default clients are
    * confidential and may omit it.
    */
  def registerPublicClient(redirectUri: String): Task[String] =
    for
      clientId <- CentralApi.id("e2e-public")
      _ <- registerClient(
        clientId,
        "Public client",
        Set(redirectUri),
        authFlow = Some(Flows.loginPasswordAuthFlow),
        authMethod = "none",
      ).success
      _ <- syncConfiguration()
    yield clientId

  def token(
      code: String,
      verifier: String,
      clientId: Option[String] = None,
      clientSecret: Option[String] = None,
      redirectUri: Option[String] = None,
      dpop: Option[DpopProver] = None,
      /** RFC 8705: the client certificate the tenant's proxy forwarded, if any. */
      certificate: Option[String] = None,
      /** RFC 7523 §2.2: what a client that registered a key set authenticates with instead of
        * a secret, which it then does not send. */
      assertion: Option[String] = None,
      /** RFC 7636: send no `code_verifier`, as a client that sent no `code_challenge` must. */
      omitVerifier: Boolean = false,
  ): Task[TokenResult] =
    val effectiveClientId = clientId.getOrElse(config.clientId)
    val effectiveClientSecret = clientSecret
      .orElse(Option.when(assertion.nonEmpty)(""))
      .getOrElse(throw IllegalArgumentException("clientSecret must be provided for token requests"))
    val effectiveRedirectUri = redirectUri.getOrElse(config.redirectUri)
    val body = formBody(Map(
      "grant_type" -> "authorization_code",
      "code" -> code,
      "redirect_uri" -> effectiveRedirectUri,
    ) ++ (if omitVerifier then Map.empty else Map("code_verifier" -> verifier)) ++ assertion.fold(Map.empty)(value =>
      Map(
        "client_assertion_type" -> AssertionSigner.Type,
        "client_assertion" -> value,
        "client_id" -> effectiveClientId,
      ),
    ))
    val req0 = Request.post(s"${config.authUrl}/token", body)
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    val req =
      if assertion.isEmpty then req0.addHeader(Authorization.Basic(effectiveClientId, effectiveClientSecret)) else req0
    for
      // The issuer is what auth compares `htu` against, not the inbound request's own URL.
      proofed <- dpop.fold(ZIO.succeed(req))(prover =>
        prover.proof(Method.POST, s"${config.authUrl}/token")
          .map(proof => req.addHeader(Header.Custom("DPoP", proof))),
      )
      result <- Client.batched(withCertificate(proofed, certificate)).provide(ZLayer.succeed(client)).flatMap(TokenResult.parse)
    yield result

  /** POST /token — refreshes an access token.
    *
    * `idempotencyKey` travels as the `Idempotency-Key` header
    * (draft-ietf-httpapi-idempotency-key-header), which marks a repeat of an exchange the
    * client never saw the response to as such, rather than as a replay of a spent token.
    */
  def refresh(
      refreshToken: String,
      clientId: Option[String] = None,
      clientSecret: Option[String] = None,
      scope: Option[String] = None,
      idempotencyKey: Option[String] = None,
      /** RFC 8705 §3: a certificate-bound grant is only refreshable over the same certificate. */
      certificate: Option[String] = None,
  ): Task[TokenResult] =
    val effectiveClientId = clientId.getOrElse(config.clientId)
    val effectiveClientSecret = clientSecret.getOrElse(throw IllegalArgumentException("clientSecret must be provided for token requests"))
    val body = formBody(Map(
      "grant_type" -> "refresh_token",
      "refresh_token" -> refreshToken,
    ) ++ scope.map("scope" -> _))
    val req = Request.post(s"${config.authUrl}/token", body)
      .addHeader(Authorization.Basic(effectiveClientId, effectiveClientSecret))
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    val withKey = idempotencyKey.fold(req)(req.addHeader("Idempotency-Key", _))
    Client.batched(withCertificate(withKey, certificate)).provide(ZLayer.succeed(client)).flatMap(TokenResult.parse)

  /** POST /token — obtains a token for the client itself (RFC 6749 §4.4).
    *
    * `resources` (RFC 8707) travel as a single comma-joined `resource` field, which is how
    * zio-http presents repeated form fields to the server; pass `Some(Nil)` to send the
    * parameter empty. `authorizationDetails` is the raw RFC 9396 JSON array.
    */
  def clientCredentials(
      clientId: String,
      clientSecret: String,
      scope: Option[String] = None,
      resources: Option[List[String]] = None,
      authorizationDetails: Option[String] = None,
      useBasicAuth: Boolean = true,
      /** RFC 8705: the client certificate the tenant's proxy forwarded, if any. A client
        * that registered an mTLS subject holds no secret, so it pairs this with
        * `useBasicAuth = false` and names itself in `client_id` alone. */
      certificate: Option[String] = None,
      /** RFC 7523 §2.2: an assertion this client signed with a registered key, which is the
        * whole credential -- paired with `useBasicAuth = false`, since presenting a secret
        * beside it is two authentication methods in one request. */
      assertion: Option[String] = None,
      /** RFC 9449 §5: binds the issued access token to this key, the same way `token` does for
        * the authorization code grant. */
      dpop: Option[DpopProver] = None,
  ): Task[TokenResult] =
    // With `useBasicAuth = false` the client only names itself, in `client_id`, and sends
    // no secret at all - the one way a public client can present itself at /token.
    val body = formBody(
      Map("grant_type" -> "client_credentials")
        ++ scope.map("scope" -> _)
        ++ resources.map("resource" -> _.mkString(","))
        ++ authorizationDetails.map("authorization_details" -> _)
        ++ assertion.fold(Map.empty)(value =>
          Map("client_assertion_type" -> AssertionSigner.Type, "client_assertion" -> value),
        )
        ++ (if useBasicAuth then Map.empty else Map("client_id" -> clientId)),
    )
    val req0 = Request.post(s"${config.authUrl}/token", body)
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    val req = if useBasicAuth then req0.addHeader(Authorization.Basic(clientId, clientSecret)) else req0
    for
      // The issuer is what auth compares `htu` against, not the inbound request's own URL.
      proofed <- dpop.fold(ZIO.succeed(req))(prover =>
        prover.proof(Method.POST, s"${config.authUrl}/token")
          .map(proof => req.addHeader(Header.Custom("DPoP", proof))),
      )
      result <- Client.batched(withCertificate(proofed, certificate)).provide(ZLayer.succeed(client))
        .flatMap(TokenResult.parse)
    yield result

  /** POST /introspect — introspects a token (access or refresh) per RFC 7662. */
  def introspect(
      token: String,
      clientId: Option[String] = None,
      clientSecret: Option[String] = None,
      /** RFC 8705 §2.1: what a caller that registered an mTLS subject authenticates with. */
      certificate: Option[String] = None,
      /** RFC 7523 §2.2: what a caller that registered a key set authenticates with instead of
        * a secret, which it then does not send. */
      assertion: Option[String] = None,
  ): Task[IntrospectResult] =
    val effectiveClientId = clientId.getOrElse(config.clientId)
    val effectiveClientSecret = clientSecret
      .orElse(Option.when(assertion.nonEmpty)(""))
      .getOrElse(throw IllegalArgumentException("clientSecret must be provided for introspection requests"))
    val body = formBody(
      Map("token" -> token)
        ++ assertion.fold(Map.empty)(value =>
          Map(
            "client_assertion_type" -> AssertionSigner.Type,
            "client_assertion" -> value,
            "client_id" -> effectiveClientId,
          ),
        ),
    )
    val req0 = Request.post(s"${config.authUrl}/introspect", body)
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    val req = if assertion.isEmpty then req0.addHeader(Authorization.Basic(effectiveClientId, effectiveClientSecret)) else req0
    Client.batched(withCertificate(req, certificate)).provide(ZLayer.succeed(client)).flatMap(IntrospectResult.parse)

  /** POST /revoke — revokes a token per RFC 7009. The endpoint answers 200 whether or not
    * the token existed, so the response is returned for the caller to assert on.
    */
  def revoke(
      token: String,
      clientId: String,
      clientSecret: String,
      tokenTypeHint: Option[String] = None,
      /** RFC 8705 §2.1: what a caller that registered an mTLS subject authenticates with. */
      certificate: Option[String] = None,
      /** RFC 7523 §2.2: what a caller that registered a key set authenticates with instead of
        * a secret, which it then does not send. */
      assertion: Option[String] = None,
  ): Task[Response] =
    val body = formBody(
      Map("token" -> token) ++ tokenTypeHint.map("token_type_hint" -> _)
        ++ assertion.fold(Map.empty)(value =>
          Map(
            "client_assertion_type" -> AssertionSigner.Type,
            "client_assertion" -> value,
            "client_id" -> clientId,
          ),
        ),
    )
    val req0 = Request.post(s"${config.authUrl}/revoke", body)
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    val req = if assertion.isEmpty then req0.addHeader(Authorization.Basic(clientId, clientSecret)) else req0
    Client.batched(withCertificate(req, certificate)).provide(ZLayer.succeed(client))

  /** POST /revoke with an arbitrary form body, bypassing [[revoke]]'s required `token` field --
    * lets tests exercise malformed requests, e.g. one missing `token` entirely.
    */
  def revokeRaw(fields: Map[String, String], clientId: String, clientSecret: String): Task[Response] =
    val req = Request.post(s"${config.authUrl}/revoke", formBody(fields))
      .addHeader(Authorization.Basic(clientId, clientSecret))
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    Client.batched(req).provide(ZLayer.succeed(client))

  /** GET /logout?id_token_hint=… — ends the session the id token names (OIDC RP-Initiated
    * Logout §2). No cookie is sent, so the hint alone identifies the session and auth logs it
    * out without asking the user to confirm.
    */
  def logoutWithIdTokenHint(idToken: String): Task[Response] =
    for
      base <- ZIO.fromEither(URL.decode(s"${config.authUrl}/logout")).mapError(RuntimeException(_))
      url = base.addQueryParam("id_token_hint", idToken)
      response <- Client.batched(Request.get(url)).provide(ZLayer.succeed(client))
    yield response

  /** GET /logout?id_token_hint=… with the browser's `__Host-SSO_SESSION` cookie, as an RP sends a logout request on behalf of a user
    * whose browser holds a session. The hint may name a session other than the cookie's (an ID token issued before a later
    * sign-in), which auth has to ask the user about rather than act on.
    */
  def logoutWithSessionAndHint(sessionCookie: String, idToken: String): Task[Response] =
    for
      base <- ZIO.fromEither(URL.decode(s"${config.authUrl}/logout")).mapError(RuntimeException(_))
      request = Request.get(base.addQueryParam("id_token_hint", idToken))
        .addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request("__Host-SSO_SESSION", sessionCookie))))
      response <- Client.batched(request).provide(ZLayer.succeed(client))
    yield response

  /** GET /permissions/me on the edge — an edge endpoint that authenticates the caller's
    * access token, so it answers 401 for a token the edge has been told to reject.
    */
  def edgePermissions(accessToken: String): Task[Response] =
    val req = Request.get(s"${config.edgeUrl}/permissions/me")
      .addHeader(Authorization.Bearer(accessToken))
    Client.batched(req).provide(ZLayer.succeed(client))

  /** POST /par — pushes an authorization request (RFC 9126). Generates PKCE + state internally
    * and authenticates the client with HTTP Basic, as `/token` does.
    */
  def pushAuthorizationRequest(
      clientId: String,
      clientSecret: String,
      redirectUri: String,
      scope: String = "openid",
      responseType: String = "code",
      authorizationDetails: Option[String] = None,
      /** RFC 8705 §2.1: what a caller that registered an mTLS subject authenticates with. */
      certificate: Option[String] = None,
  ): Task[PushedAuthorizationResult] =
    val (verifier, challenge) = PkceHelper.generate()
    val state = java.util.UUID.randomUUID().toString
    val fields = Map(
      "client_id" -> clientId,
      "redirect_uri" -> redirectUri,
      "response_type" -> responseType,
      "scope" -> scope,
      "state" -> state,
      "code_challenge" -> challenge,
      "code_challenge_method" -> "S256",
    ) ++ authorizationDetails.map("authorization_details" -> _)
    val req = Request.post(s"${config.authUrl}/par", formBody(fields))
      .addHeader(Authorization.Basic(clientId, clientSecret))
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    Client.batched(withCertificate(req, certificate)).provide(ZLayer.succeed(client))
      .flatMap(PushedAuthorizationResult.parse(_, verifier, state))

  /** GET /authorize?request_uri=… — redeems a pushed request (RFC 9126 §4). The `client_id` is
    * sent alongside the `request_uri`, which is the only other parameter the AS accepts here.
    */
  def authorizePushed(
      clientId: String,
      pushed: PushedAuthorizationResult.Success,
  ): Task[AuthorizeResult] =
    for
      base <- ZIO.fromEither(URL.decode(s"${config.authUrl}/authorize")).mapError(new RuntimeException(_))
      url = base.addQueryParams(List("client_id" -> clientId, "request_uri" -> pushed.requestUri))
      response <- Client.batched(Request.get(url)).provide(ZLayer.succeed(client))
    yield AuthorizeResult(response, pushed.verifier, pushed.state, OAuthClient.extractConversationCookie(response))

  /** POST /users — registers a new user via the Central API, returns the generated user ID. */
  /** POST /configuration/partners -- the operator creates a partner (its group, console client and first edge). Answers the
    * status and the body. */
  def createPartner(body: Json.Obj): Task[(Status, String)] =
    val req = Request.post(s"${config.centralUrl}/configuration/partners", Body.fromString(body.toJson))
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap(resp => resp.body.asString.map(resp.status -> _))

  def registerUser(email: Option[String] = None, login: Option[String] = None, phone: Option[String] = None): Task[java.util.UUID] =
    val fields = List(
      email.map("email" -> Json.Str(_)),
      login.map("login" -> Json.Str(_)),
      phone.map("phone" -> Json.Str(_)),
    ).flatten
    val body = Body.fromString(Json.Obj(fields*).toJson)
    val req = Request.post(s"${config.centralUrl}/users", body)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      resp.body.asString.flatMap: bodyStr =>
        if resp.status.isSuccess then
          ZIO.fromEither(bodyStr.fromJson[OAuthClient.CreateUserResponseBody])
            .mapError(err => RuntimeException(s"Failed to parse registerUser response [$err]: $bodyStr"))
            .flatMap(r =>
              ZIO.attempt(java.util.UUID.fromString(r.id))
                .mapError(err => RuntimeException(s"registerUser: id is not a UUID [${r.id}]: $err")),
            )
        else
          ZIO.fail(RuntimeException(s"registerUser failed: status=${resp.status} body=$bodyStr"))

  /** GET /users?phone=... — checks the Central user index for a phone credential. */
  def userExistsByPhone(phone: String): Task[Boolean] =
    findUsers("phone", phone).map(_.nonEmpty)

  /** GET /users?email=... — checks the Central user index for an email credential. */
  def userExistsByEmail(email: String): Task[Boolean] =
    findUsers("email", email).map(_.nonEmpty)

  /** GET /users?email=... — the ids of the Central users the index holds for an address, however its letters are cased. */
  def userIdsByEmail(email: String): Task[List[String]] =
    findUsers("email", email).map(_.map(_.id).toList)

  /** GET /users?phone=... — resolves the canonical Central user id for a phone credential. */
  def findUserIdByPhone(phone: String): Task[Option[java.util.UUID]] =
    findUsers("phone", phone).map(_.headOption.map(u => java.util.UUID.fromString(u.id)))

  /** Waits for an auth-created registration to reach the Central user index. */
  def awaitUserByPhone(phone: String): Task[Boolean] =
    awaitUser(userExistsByPhone(phone), s"phone=$phone")

  private def findUsers(queryName: String, value: String): Task[Vector[OAuthClient.UserSearchRecordBody]] =
    for
      base <- ZIO.fromEither(URL.decode(s"${config.centralUrl}/users"))
        .mapError(error => RuntimeException(s"Invalid Central users URL: $error"))
      response <- Client.batched(
        Request.get(base.addQueryParam(queryName, value)).addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query)),
      ).provide(ZLayer.succeed(client))
      body <- response.body.asString
      users <- if response.status.isSuccess then
        ZIO.fromEither(body.fromJson[OAuthClient.UserSearchResponseBody])
          .mapError(error => RuntimeException(s"Failed to parse Central user search response [$error]"))
      else
        ZIO.fail(RuntimeException(s"Central user search failed: status=${response.status}"))
    yield users.users

  private def awaitUser(exists: Task[Boolean], credential: String): Task[Boolean] =
    exists.flatMap: found =>
      if found then ZIO.succeed(true)
      else ZIO.fail(RuntimeException(s"User with $credential is not yet present in Central"))
    .retry(Schedule.spaced(100.millis) && Schedule.recurs(100))

  /** DELETE /service/users — deletes a user via the Central service API (non-prod only). */
  def deleteUser(userId: java.util.UUID): Task[Unit] =
    val req = Request.delete(s"${config.centralUrl}/service/users?id=$userId")
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: body =>
          ZIO.fail(RuntimeException(s"deleteUser failed: status=${resp.status} body=$body"))

  /** DELETE /users/sessions — ends every session a user has, the way an administrator does
    * it from the console.
    */
  def invalidateUserSessions(userId: java.util.UUID): Task[Unit] =
    val req = Request.delete(s"${config.centralUrl}/users/sessions?userId=$userId")
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: body =>
          ZIO.fail(RuntimeException(s"invalidateUserSessions failed: status=${resp.status} body=$body"))

  /** POST /users/password/set — sets a permanent password for a user (non-prod only).
    *
    * An administrator's set refuses the access tokens the user holds from before it (`sub:` bounded at the
    * change), and `iat` is whole seconds, so a token issued in the second of the change cannot be told
    * from one issued before it and is refused too. A test that signs the user in right after would see its
    * own token refused at `/userinfo` about half the time; the call therefore returns once that second is
    * over. This is a clock boundary, not a propagation delay.
    *
    * Inside [[OAuthClient.waitingOnceForPasswordChanges]] the call returns at once and the block waits a
    * single time at its end, for the last change made in it.
    */
  def setUserPassword(userId: java.util.UUID, password: String): Task[Unit] =
    val body = Body.fromString(
      Json.Obj("userId" -> Json.Str(userId.toString), "password" -> Json.Str(password)).toJson,
    )
    val req = Request.post(s"${config.centralUrl}/users/password/set", body)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then passwordChanged
      else
        resp.body.asString.flatMap: bodyStr =>
          ZIO.fail(RuntimeException(s"setUserPassword failed: status=${resp.status} body=$bodyStr"))

  /** When this client last changed a user's password, in `System.nanoTime`; zero before the first change. */
  private val lastPasswordChange = java.util.concurrent.atomic.AtomicLong(0L)

  /** Notes a password change, and waits out its second unless the caller has asked to wait once for
    * several (see [[OAuthClient.waitingOnceForPasswordChanges]]). */
  private def passwordChanged: UIO[Unit] =
    ZIO.succeed(lastPasswordChange.set(java.lang.System.nanoTime())) *>
      OAuthClient.passwordChangeWaitDeferred.get.flatMap(deferred => awaitPasswordChangeSecond.unless(deferred).unit)

  /** Returns once a second has passed since this client's last password change: at once when it already
    * has, or when there was none. */
  def awaitPasswordChangeSecond: UIO[Unit] =
    ZIO.suspendSucceed:
      val last = lastPasswordChange.get
      val remaining = if last == 0L then 0L else 1.second.toNanos - (java.lang.System.nanoTime() - last)
      ZIO.sleep(Duration.fromNanos(remaining)).withClock(Clock.ClockLive).when(remaining > 0).unit

  /** POST /users/password/reset on the `show` channel (non-prod only) — issues a temporary password and
    * returns it. Refuses the user's earlier access tokens like [[setUserPassword]], and the caller waits
    * out the second of the change for the same reason. */
  def resetUserPassword(userId: java.util.UUID): Task[String] =
    val body =
      Body.fromString(Json.Obj("userId" -> Json.Str(userId.toString), "expiresInSeconds" -> Json.Num(3600), "channel" -> Json.Str("show")).toJson)
    val req = Request.post(s"${config.centralUrl}/users/password/reset", body)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      resp.body.asString.flatMap: bodyStr =>
        if !resp.status.isSuccess then ZIO.fail(RuntimeException(s"resetUserPassword failed: status=${resp.status} body=$bodyStr"))
        else
          ZIO.fromEither(bodyStr.fromJson[Json.Obj]).mapError(error => RuntimeException(s"unparsable reset response [$error]: $bodyStr"))
            .flatMap(obj =>
              ZIO.fromOption(obj.fields.collectFirst { case ("password", Json.Str(value)) => value })
                .orElseFail(RuntimeException(s"no password in the reset response: $bodyStr")),
            ) <* passwordChanged

  /** PATCH /users/roles — grants tenant roles to a user. The update travels through the
    * Central user outbox, so call [[flushUserOutbox]] before signing the user in.
    */
  def assignUserRoles(userId: java.util.UUID, roles: Set[String], tenantId: String = Fixtures.suiteTenant): Task[Unit] =
    val body = Body.fromString(
      Json.Obj(
        "userId" -> Json.Str(userId.toString),
        "tenantId" -> Json.Str(tenantId),
        "add" -> Json.Arr(Chunk.fromIterable(roles.map(Json.Str(_)))),
        "remove" -> Json.Arr(),
      ).toJson,
    )
    val req = Request.patch(s"${config.centralUrl}/users/roles", body)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: bodyStr =>
          ZIO.fail(RuntimeException(s"assignUserRoles failed: status=${resp.status} body=$bodyStr"))

  /** PATCH /users/roles — takes tenant roles away from a user. Travels through the Central user outbox like
    * [[assignUserRoles]], so call [[flushUserOutbox]] for auth to apply it.
    */
  def removeUserRoles(userId: java.util.UUID, roles: Set[String], tenantId: String = Fixtures.suiteTenant): Task[Unit] =
    val body = Body.fromString(
      Json.Obj(
        "userId" -> Json.Str(userId.toString),
        "tenantId" -> Json.Str(tenantId),
        "add" -> Json.Arr(),
        "remove" -> Json.Arr(Chunk.fromIterable(roles.map(Json.Str(_)))),
      ).toJson,
    )
    val req = Request.patch(s"${config.centralUrl}/users/roles", body)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: bodyStr =>
          ZIO.fail(RuntimeException(s"removeUserRoles failed: status=${resp.status} body=$bodyStr"))

  /** POST /configuration/clients/{web,native,service} — registers a new OAuth client via the Central API,
    * at the endpoint of the kind the arguments describe (see [[ClientEndpoints]]).
    * Authenticates with the central resource secret.
    */
  def registerClient(
      clientId: String,
      clientName: String,
      redirectUris: Set[String],
      tenantId: String = Fixtures.suiteTenant,
      allowedScopes: Set[String] = Set("openid"),
      authFlow: Option[zio.json.ast.Json] = None,
      consentFlow: Option[zio.json.ast.Json] = None,
      backChannelLogoutUri: Option[String] = None,
      authMethod: String = "client_secret",
      /** RFC 8705 §2.1: the certificate subject this client authenticates by, instead of a
        * secret. Build it with `Fixtures.mutualTlsAuth`. */
      mtlsAuth: Option[zio.json.ast.Json] = None,
      /** RFC 8705 §3: binds this client's tokens to the certificate they were issued over,
        * for a client that authenticates by secret. Implied by `mtlsAuth`. Mandatory at
        * decode time on `CreateClientRequest`, unlike `mtlsAuth`, since it isn't itself an
        * `Option`. */
      certificateBoundAccessTokens: Boolean = false,
      /** RFC 7523 §2.2: the public keys this client signs its assertions with, instead of
        * authenticating by secret. Build it with `AssertionSigner.jwks`. */
      jwks: Option[zio.json.ast.Json] = None,
      /** Ask central to generate the `private_key_jwt` key pair under this algorithm instead
        * of registering one, for the caller that holds none. The private half comes back as
        * `RegisterClientResult.Success.privateKey`. Mutually exclusive with `jwks`. */
      generateJwks: Option[String] = None,
      /** RFC 9101 §10.5: the client states its authorization request in a request object it
        * signed. Needs `jwks`, which registration enforces. */
      requireSignedRequestObject: Boolean = false,
      /** RFC 9126 §6.2: the client pushes its authorization request to `/par` first. */
      requirePushedAuthorizationRequests: Boolean = false,
      /** The private half of a key in `jwks`, which central hands to the edge fronting this
        * client so it can authenticate and sign as it. Build it with
        * `AssertionSigner.privateJwk`. */
      edgeSigningKey: Option[zio.json.ast.Json] = None,
      /** RFC 8705 §2: the certificate an edge fronting this client presents at the TLS
        * handshake, private key included, as a single PEM. Build it with
        * `EdgeCertificate.edgeClientCertificate`. */
      edgeClientCertificate: Option[String] = None,
      /** RFC 9449 §5.2: every token issued to this client is bound to a proof key, rather than
        * DPoP staying opt-in per request. Mandatory at decode time, like the other two
        * protections here, since it isn't an `Option` on `CreateClientRequest`. */
      dpopBoundAccessTokens: Boolean = false,
      /** RFC 9449 §5.1: the signing algorithms this client's proofs may use, narrowing what
        * the metadata document advertises. Empty registers no narrowing. */
      dpopSigningAlgs: Set[String] = Set.empty,
      /** The modulus an RSA proof key from this client must reach; `None` leaves the RFC 7518
        * §3.3 floor auth applies to every client. */
      dpopMinRsaKeySize: Option[Int] = None,
      /** #440: central issues the certificate the edge fronting this client presents, from its
        * own CA, and registers the client `tls_client_auth` by its subject. Leaves out
        * `mtlsAuth` and `edgeClientCertificate`, which the issued certificate supplies. */
      issueEdgeClientCertificate: Boolean = false,
      /** #463: the edge fronting this client generates its own key and enrols for a certificate;
        * central stores neither. Leaves out `mtlsAuth` and `edgeClientCertificate`. */
      enrollEdgeClientCertificate: Boolean = false,
      /** Seconds; absent takes central's default (180 days). */
      refreshTokenTtl: Option[Int] = None,
      /** The partner that owns the client. Consent exists only on a partner's client (owner decision, 2026-11-13): a `consentFlow`
        * without one is refused, and a partner's client always has one. */
      partnerId: Option[String] = None,
      /** OIDC Registration §2: absent is a web client; `native` with `tls_client_auth` is an app fronted by edge. */
      applicationType: Option[String] = None,
  ): Task[RegisterClientResult] =
    val flat = OAuthClient.RegisterClientBody(
      tenantId = tenantId,
      id = clientId,
      clientName = Map("en" -> clientName),
      redirectUris = redirectUris,
      allowedScopes = allowedScopes,
      audience = List.empty,
      permissions = Set.empty,
      accessTokenTtl = 3600,
      refreshTokenTtl = refreshTokenTtl,
      theme = "default",
      authFlow = authFlow,
      consentFlow = consentFlow,
      otpTemplateId = "default",
      frontChannelLogoutUri = None,
      frontChannelLogoutSessionRequired = false,
      backChannelLogoutUri = backChannelLogoutUri,
      authMethod = authMethod,
      mtlsAuth = mtlsAuth,
      certificateBoundAccessTokens = certificateBoundAccessTokens,
      dpopBoundAccessTokens = dpopBoundAccessTokens,
      jwks = jwks,
      generateJwks = generateJwks,
      requireSignedRequestObject = requireSignedRequestObject,
      requirePushedAuthorizationRequests = requirePushedAuthorizationRequests,
      edgeSigningKey = edgeSigningKey,
      edgeClientCertificate = edgeClientCertificate,
      dpopSigningAlgs = dpopSigningAlgs,
      dpopMinRsaKeySize = dpopMinRsaKeySize,
      issueEdgeClientCertificate = issueEdgeClientCertificate,
      enrollEdgeClientCertificate = enrollEdgeClientCertificate,
      estEnrollment = false,
      partnerId = partnerId,
      applicationType = applicationType,
    ).toJson
    val (kindPath, typed) = ClientEndpoints.registration(flat.fromJson[Json.Obj].getOrElse(Json.Obj()))
    val req = Request.post(s"${config.centralUrl}$kindPath", Body.fromString(typed.toJson))
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap(RegisterClientResult.parse).tap:
      case _: RegisterClientResult.Success => redirectUris.headOption.fold(ZIO.unit)(awaitKnownToAuth(clientId, _))
      case _: RegisterClientResult.Failure => ZIO.unit

  /** Waits until auth serves the client that central has just registered.
    *
    * Registration writes central's database only. Auth learns of the client when it reloads from
    * central's configuration cache, and central refreshes that cache from a Postgres notification,
    * so a reload that runs before the notification is processed misses the client and `/token`
    * answers `invalid_client` for it. `/token` cannot tell the two cases apart (its answer is the
    * same for an unknown client and for wrong credentials), but `/authorize` can: an unknown client
    * is a `400` with no redirect, a known one always redirects (to the challenge, or to the
    * registered redirect URI with an error). What is awaited is that redirect, so no credentials
    * are needed and no token is issued. Each attempt asks auth to reload again, because a reload
    * that ran too early is not repeated on its own. Bounded at ten seconds; on a timeout this
    * fails and names the client, since an assertion about a client auth never served proves nothing. */
  private def awaitKnownToAuth(clientId: String, redirectUri: String): Task[Unit] =
    val probe =
      for
        _ <- syncConfiguration()
        result <- authorizeRaw(clientId, redirectUri)
        _ <- ZIO.fail(RuntimeException(s"auth does not serve client $clientId yet"))
          .unless(result.response.status.isRedirection)
      yield ()
    probe.retry(Schedule.spaced(100.millis) && Schedule.recurs(100))
      .timeout(10.seconds)
      .withClock(Clock.ClockLive)
      .someOrFail(RuntimeException(s"auth did not serve client $clientId (redirect URI $redirectUri) within 10 seconds of its registration"))
      .unit

  /** PUT /configuration/clients — patches a registered client through the Central API.
    *
    * The body is an `UpdateClientRequest`, whose three mandatory patches `Fixtures.clientUpdate`
    * already fills in as no-ops, so a caller names only the member it is changing.
    */
  def updateClient(body: Json.Obj): Task[Unit] =
    def attempt(kindPath: String, typed: Json.Obj) =
      val req = Request.put(s"${config.centralUrl}$kindPath", Body.fromString(typed.toJson))
        .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
        .addHeader(Header.ContentType(MediaType.application.json))
      Client.batched(req).provide(ZLayer.succeed(client))
    // The update names a client, not its kind: the first endpoint that does not call it another's.
    ZIO.foldLeft(ClientEndpoints.updates(body))(Option.empty[Response]):
      case (done @ Some(resp), _) if resp.status != Status.Conflict => ZIO.succeed(done)
      case (_, (kindPath, typed)) => attempt(kindPath, typed).asSome
    .map(_.get).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: responseBody =>
          ZIO.fail(RuntimeException(s"updateClient failed: status=${resp.status} body=$responseBody"))

  /** POST /configuration/resources — registers a protected resource via the Central API, so
    * that `resource` (RFC 8707) can name it and introspection can resolve it for `audience`.
    * `resource` must be an absolute URI with no path, query or fragment.
    */
  def registerResource(
      resourceId: String,
      resource: String,
      audience: Set[String],
      tenantId: String = Fixtures.suiteTenant,
      internal: Boolean = false,
  ): Task[Unit] =
    val body = Body.fromString(
      Json.Obj(
        "tenantId" -> Json.Str(tenantId),
        "resourceId" -> Json.Str(resourceId),
        "resource" -> Json.Str(resource),
        "audience" -> Json.Arr(Chunk.fromIterable(audience.map(Json.Str(_)))),
        "endpoints" -> Json.Arr(),
        "internal" -> Json.Bool(internal),
        "audienceRateLimits" -> Json.Arr(),
      ).toJson,
    )
    val req = Request.post(s"${config.centralUrl}/configuration/resources", body)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: bodyStr =>
          ZIO.fail(RuntimeException(s"registerResource failed: status=${resp.status} body=$bodyStr"))

  /** POST /configuration/authorization-detail-types — registers an RFC 9396 authorization detail
    * type via the Central API. `schema` is the raw JSON Schema (as a JSON string) that requested
    * `authorization_details` entries of this `typeName` must validate against.
    */
  def registerAuthorizationDetailType(
      typeName: String,
      schema: String,
      tenantId: String = Fixtures.suiteTenant,
  ): Task[RegisterAuthorizationDetailTypeResult] =
    val body = Body.fromString(
      // Field names/shape mirror central's CreateAuthorizationDetailTypeRequest DTO.
      // `schema` is inlined verbatim so an invalid-JSON-Schema fixture round-trips as-is.
      s"""{"tenantId":"$tenantId","type":"$typeName","description":{},"schema":$schema}""",
    )
    val req = Request.post(s"${config.centralUrl}/configuration/authorization-detail-types", body)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap(RegisterAuthorizationDetailTypeResult.parse)

  /** DELETE /configuration/authorization-detail-types — removes an RFC 9396 authorization detail type. */
  def deleteAuthorizationDetailType(
      typeName: String,
      tenantId: String = Fixtures.suiteTenant,
  ): Task[Unit] =
    val req = Request.delete(
      s"${config.centralUrl}/configuration/authorization-detail-types?tenantId=$tenantId&type=$typeName",
    ).addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: body =>
          ZIO.fail(RuntimeException(s"deleteAuthorizationDetailType failed: status=${resp.status} body=$body"))

  /** GET /configuration/server-metadata — reads the current Central server metadata document. */
  def serverMetadata: Task[Json.Obj] =
    val req = Request.get(s"${config.centralUrl}/configuration/server-metadata")
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      resp.body.asString.flatMap: body =>
        if resp.status.isSuccess then
          ZIO.fromEither(body.fromJson[Json.Obj])
            .mapError(error => RuntimeException(s"Failed to parse server metadata [$error]: $body"))
        else
          ZIO.fail(RuntimeException(s"serverMetadata failed: status=${resp.status} body=$body"))

  /** Waits for the metadata cache to reflect an authorization-detail type write. */
  def awaitAuthorizationDetailTypeInMetadata(typeName: String, expected: Boolean): Task[Unit] =
    def check: Task[Unit] =
      serverMetadata.flatMap: metadata =>
        val supportedTypes = metadata.get("authorization_details_types_supported")
          .flatMap(_.as[Set[String]].toOption)
          .getOrElse(Set.empty)
        val actual = supportedTypes.contains(typeName)
        if actual == expected then ZIO.unit
        else
          ZIO.fail(RuntimeException(
            s"Expected authorization detail type '$typeName' metadata presence=$expected, got $actual",
          ))
    check.retry(Schedule.spaced(100.millis) && Schedule.recurs(100))

  /** POST /service/users/outbox/flush — forces central to dispatch all pending user-outbox events to auth (non-prod only). */
  def flushUserOutbox(): Task[Unit] =
    val req = Request.post(s"${config.centralUrl}/service/users/outbox/flush", Body.empty)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req)
      .provide(ZLayer.succeed(client))
      .flatMap: resp =>
        if resp.status.isSuccess then ZIO.unit
        else
          resp.body.asString.flatMap: body =>
            ZIO.fail(RuntimeException(s"flushUserOutbox failed: status=${resp.status} body=$body"))

  /** POST /service/configuration/sync — asks central to make auth reload all configuration caches (non-prod only).
    * Central proxies this to auth using an internal service token.
    */
  def syncConfiguration(): Task[Unit] =
    val req = Request.post(s"${config.centralUrl}/service/configuration/sync", Body.empty)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req)
      .provide(ZLayer.succeed(client))
      .flatMap: resp =>
        if resp.status.isSuccess then ZIO.unit
        else
          resp.body.asString.flatMap: body =>
            ZIO.fail(RuntimeException(s"syncConfiguration failed: status=${resp.status} body=$body"))

  /** POST /service/configuration/sync — makes edge reload its client/preset caches from
    * central immediately (non-prod only), instead of waiting for
    * `configurationCacheRefreshInterval`. Call this right after registering or updating a
    * client that a test needs edge to recognize straight away, e.g. one it back-channel
    * logs out through.
    *
    * Retried on a 5xx: the sync makes the edge call central over a pooled connection, and one
    * that central closed while it sat idle surfaces here as a 500 on the first attempt.
    */
  def syncEdgeConfiguration(): Task[Unit] =
    val req = Request.post(s"${config.edgeUrl}/service/configuration/sync", Body.empty)
      .addHeader(edgeAuthorization)
    val post = Client.batched(req).provide(ZLayer.succeed(client))
    post
      .repeat(Schedule.spaced(500.millis) *> Schedule.recurUntil[Response](!_.status.isServerError))
      .timeout(5.seconds)
      .someOrElseZIO(post)
      .withClock(Clock.ClockLive)
      .flatMap: resp =>
        if resp.status.isSuccess then ZIO.unit
        else
          resp.body.asString.flatMap: body =>
            ZIO.fail(RuntimeException(s"syncEdgeConfiguration failed: status=${resp.status} body=$body"))

  /** PUT /configuration/challenges/challenge-settings — sets the ACR vocabulary and the
    * mutual-TLS termination settings for a tenant (non-prod only).
    *
    * All other fields are overwritten with minimal test-safe defaults.
    * Call [[syncConfiguration]] afterwards to make Auth reload the cache.
    */
  def upsertChallengeSettings(
      tenantId: String = Fixtures.suiteTenant,
      acrVocabulary: Map[String, List[String]] = Map.empty,
      /** RFC 8705 §6.5: the header this tenant's reverse proxy puts the client certificate
        * it terminated mTLS for into. `None` is a tenant behind a proxy that terminates
        * none, so `auth` never looks for a certificate. */
      mtlsCertificateHeader: Option[String] = None,
      /** `urlEncodedPem` (nginx) or `base64Der` (Traefik) — never independent of the header
        * for a real proxy, which is why the two travel together. */
      mtlsCertificateEncoding: Option[String] = None,
      /** The JWKS key this tenant's tokens are signed with. `None` clears the selection,
        * which puts the tenant back on auth's own configured private key. */
      signingKeyId: Option[String] = None,
      /** The tenant's accepted phone regions as a JSON array; `[]` accepts any E.164 number for sign-in
        * and lets none register. The default is the German mobiles the suite's users have, with
        * registration on, because registering a phone number is the country's say. */
      phoneRegions: String = OAuthClient.germanMobileRegion,
      /** The tenant's email self-registration policy as a JSON object. The default is `open` with
        * no blocked domain, so the suite's flows keep registering unknown addresses. */
      emailRegistration: String = OAuthClient.openEmailRegistration,
      /** The role ids a self-registered account gets, as a JSON array; central wants at least one. */
      defaultRoles: String = """["user"]""",
      /** The tenant's logo for the light and the dark colour scheme. Sent as null when `None`, which clears the
        * stored file (central keeps what an omitted field says), so every call leaves the tenant on exactly
        * these two. Central takes both or neither. */
      logoLight: Option[String] = None,
      logoDark: Option[String] = None,
      /** The tenant's limits on codes asked for one credential, as a JSON array of `{"maxAttempts", "windowSeconds"}`.
        * None (the default) is no limit, and then nothing is recorded; a limit too high to be reached is what a spec that
        * counts the steps of it wants. */
      otpRequestLimits: String = "[]",
      /** The tenant's limits on password attempts, in the same form; none by default. The ban applies when the longest
        * window is exceeded and lasts `banDurationSeconds`. */
      passwordSubmitLimits: String = "[]",
      banDurationSeconds: Int = 0,
  ): Task[Unit] =
    val vocabJson =
      if acrVocabulary.isEmpty then "null"
      else
        acrVocabulary.map { case (k, vs) =>
          s""""$k": [${vs.map(v => s""""$v"""").mkString(",")}]"""
        }.mkString("{", ",", "}")
    val bodyStr =
      s"""{
         |  "tenantId": "$tenantId",
         |  "phoneRegions": $phoneRegions,
         |  "emailRegistration": $emailRegistration,
         |  "defaultRoles": $defaultRoles,
         |  "submissionLimits": {"otpRequest":$otpRequestLimits,"otpSubmit":[],"passwordSubmit":$passwordSubmitLimits,"passkeyAssertion":[],"banDurationSeconds":$banDurationSeconds},
         |  "otpLength": 6,
         |  "otpResendAfter": 60,
         |  "passkeySettings": {"rpId":"localhost","rpName":"Versola","origins":["http://localhost:3000"],"userVerification":"preferred"},
         |  "ipHeader": "X-Forwarded-For",
         |  "acrVocabulary": $vocabJson,
         |  "mtlsCertificateHeader": ${mtlsCertificateHeader.fold("null")(h => s"\"$h\"")},
         |  "mtlsCertificateEncoding": ${mtlsCertificateEncoding.fold("null")(e => s"\"$e\"")},
         |  "signingKeyId": ${signingKeyId.fold("null")(k => s"\"$k\"")},
         |  "logoLight": ${logoLight.fold("null")(url => s"\"$url\"")},
         |  "logoDark": ${logoDark.fold("null")(url => s"\"$url\"")}
         |}""".stripMargin
    val req = Request.put(s"${config.centralUrl}/configuration/challenges/challenge-settings", Body.fromString(bodyStr))
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
      .addHeader(Header.ContentType(MediaType.application.json))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: body =>
          ZIO.fail(RuntimeException(s"upsertChallengeSettings failed: status=${resp.status} body=$body"))

  /** POST /configuration/jwks/generate — has central generate a keypair for `alg`, publish
    * the public half and keep the private one. Answers the new `kid`.
    */
  def generateJwksKey(alg: String): Task[String] =
    val req = Request.post(s"${config.centralUrl}/configuration/jwks/generate?alg=$alg", Body.empty)
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      resp.body.asString.flatMap: body =>
        if resp.status.isSuccess then
          ZIO.fromOption(body.fromJson[Json.Obj].toOption.flatMap(_.fields.collectFirst { case ("kid", Json.Str(k)) => k }))
            .orElseFail(RuntimeException(s"generateJwksKey answered no 'kid': $body"))
        else ZIO.fail(RuntimeException(s"generateJwksKey failed: status=${resp.status} body=$body"))

  /** DELETE /configuration/jwks — removes a key by `kid`. Refused while a tenant still signs
    * with it, so a test has to release the selection first.
    */
  def deleteJwksKey(kid: String): Task[Unit] =
    val req = Request.delete(s"${config.centralUrl}/configuration/jwks?kid=$kid")
      .addHeader(centralAuthorization).updateURL(_.addQueryParams(E2EActor.query))
    Client.batched(req).provide(ZLayer.succeed(client)).flatMap: resp =>
      if resp.status.isSuccess then ZIO.unit
      else
        resp.body.asString.flatMap: body =>
          ZIO.fail(RuntimeException(s"deleteJwksKey failed: status=${resp.status} body=$body"))

  /** GET /userinfo — fetches claims for a bearer token.
    *
    * @param certificate the client certificate the tenant's proxy would have forwarded. RFC
    *   8705 §3 makes it part of presenting a certificate-bound token: the resource endpoint
    *   compares its thumbprint against the token's `cnf.x5t#S256`, so a bound token sent
    *   without one is refused.
    */
  def userinfo(accessToken: String, certificate: Option[String] = None): Task[UserinfoResult] =
    Client.batched(
      withCertificate(
        Request.get(s"${config.authUrl}/userinfo")
          .addHeader(Authorization.Bearer(accessToken)),
        certificate,
      ),
    ).provide(ZLayer.succeed(client)).flatMap(UserinfoResult.parse)

  /** POST /userinfo with the access token only as a form field of the body (RFC 6750 §2.2). Not an
    * accepted way to present it: the token is read from the `Authorization` header alone. */
  def userinfoTokenInBodyOnly(accessToken: String): Task[UserinfoResult] =
    Client.batched(
      Request
        .post(
          s"${config.authUrl}/userinfo",
          Body.fromURLEncodedForm(Form.fromStrings("access_token" -> accessToken)),
        )
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`)),
    ).provide(ZLayer.succeed(client)).flatMap(UserinfoResult.parse)

  /** GET /userinfo under the `DPoP` scheme (RFC 9449 §7.1), with a proof naming this endpoint
    * and the token it accompanies. The scheme travels unparsed, the way edge sends it.
    */
  def userinfoDpop(accessToken: String, prover: DpopProver): Task[UserinfoResult] =
    for
      proof <- prover.proof(Method.GET, s"${config.authUrl}/userinfo", accessToken = Some(accessToken))
      response <- Client.batched(
        Request.get(s"${config.authUrl}/userinfo")
          .addHeader(Authorization.Unparsed("DPoP", accessToken))
          .addHeader(Header.Custom("DPoP", proof)),
      ).provide(ZLayer.succeed(client))
      result <- UserinfoResult.parse(response)
    yield result

  // ── Account Settings (auth's additional listener) ──────────────────────────

  /** The Basic credentials edge presents to auth's Account Settings resource. */
  val accountCredentials: (String, String) = ("auth", config.accountResourceSecret)

  /** GET /settings — renders the Security page. */
  def accountPage(
      caller: AccountCaller,
      credentials: Option[(String, String)] = Some(accountCredentials),
  ): Task[AccountResult] =
    accountRequest(Method.GET, "/settings", caller.query, None, credentials)

  /** DELETE /settings/sessions — revokes another session of the same user. */
  def revokeAccountSession(
      caller: AccountCaller,
      targetSessionId: String,
      credentials: Option[(String, String)] = Some(accountCredentials),
  ): Task[AccountResult] =
    accountRequest(
      Method.DELETE,
      "/settings/sessions",
      Nil,
      Some(caller.bodyWith("targetSessionId" -> Json.Str(targetSessionId))),
      credentials,
    )

  /** PATCH /settings/passkeys — renames a passkey; `None` clears the name. */
  def renameAccountPasskey(
      caller: AccountCaller,
      credentialId: String,
      name: Option[String],
      credentials: Option[(String, String)] = Some(accountCredentials),
  ): Task[AccountResult] =
    accountRequest(
      Method.PATCH,
      "/settings/passkeys",
      Nil,
      Some(
        caller.bodyWith(
          "credentialId" -> Json.Str(credentialId),
          "name" -> name.fold(Json.Null)(Json.Str(_)),
        ),
      ),
      credentials,
    )

  /** DELETE /settings/passkeys — removes a passkey. */
  def deleteAccountPasskey(
      caller: AccountCaller,
      credentialId: String,
      credentials: Option[(String, String)] = Some(accountCredentials),
  ): Task[AccountResult] =
    accountRequest(
      Method.DELETE,
      "/settings/passkeys",
      Nil,
      Some(caller.bodyWith("credentialId" -> Json.Str(credentialId))),
      credentials,
    )

  /** PATCH /settings/password — changes the caller's password, proving the current one. */
  def changeAccountPassword(
      caller: AccountCaller,
      currentPassword: String,
      newPassword: String,
      credentials: Option[(String, String)] = Some(accountCredentials),
  ): Task[AccountResult] =
    accountRequest(
      Method.PATCH,
      "/settings/password",
      Nil,
      Some(caller.bodyWith("currentPassword" -> Json.Str(currentPassword), "newPassword" -> Json.Str(newPassword))),
      credentials,
    )

  /** POST /settings/passkeys/register/start — obtains creation options plus the ceremony ticket. */
  def startPasskeyEnrollment(
      caller: AccountCaller,
      credentials: Option[(String, String)] = Some(accountCredentials),
  ): Task[AccountResult] =
    accountRequest(Method.POST, "/settings/passkeys/register/start", Nil, Some(caller.bodyWith()), credentials)

  /** POST /settings/passkeys/register/finish — verifies the authenticator response and enrolls. */
  def finishPasskeyEnrollment(
      caller: AccountCaller,
      ticket: String,
      response: Json,
      name: String,
      credentials: Option[(String, String)] = Some(accountCredentials),
  ): Task[AccountResult] =
    accountRequest(
      Method.POST,
      "/settings/passkeys/register/finish",
      Nil,
      Some(
        caller.bodyWith(
          "ticket" -> Json.Str(ticket),
          "response" -> response,
          "name" -> Json.Str(name),
        ),
      ),
      credentials,
    )

  private def accountRequest(
      method: Method,
      path: String,
      query: List[(String, String)],
      body: Option[Json],
      credentials: Option[(String, String)],
  ): Task[AccountResult] =
    for
      base <- ZIO.fromEither(URL.decode(s"${config.authAdditionalUrl}$path")).mapError(new RuntimeException(_))
      baseRequest = Request(
        method = method,
        url = base.addQueryParams(query),
        body = body.fold(Body.empty)(json => Body.fromString(json.toJson)),
      )
      withBody = body.fold(baseRequest)(_ => baseRequest.addHeader(Header.ContentType(MediaType.application.json)))
      request = credentials.fold(withBody)((user, secret) => withBody.addHeader(Authorization.Basic(user, secret)))
      response <- Client.batched(request).provide(ZLayer.succeed(client))
      text <- response.body.asString
    yield AccountResult(response, text)

  // ── Account Settings through the edge proxy ────────────────────────────────
  //
  // Edge authenticates the caller from the access token and injects `userId`/`clientId`/
  // `sessionId` itself, so these helpers send only the route's own payload — exactly what
  // the browser sends.

  /** GET /resources/auth/settings — the account page as the browser loads it through edge. */
  def edgeAccountPage(accessToken: Option[String]): Task[AccountResult] =
    edgeAccountRequest(Method.GET, "/settings", None, accessToken)

  /** DELETE /resources/auth/settings/sessions — revokes another session of the caller. */
  def edgeRevokeAccountSession(accessToken: Option[String], targetSessionId: String): Task[AccountResult] =
    edgeAccountRequest(
      Method.DELETE,
      "/settings/sessions",
      Some(Json.Obj("targetSessionId" -> Json.Str(targetSessionId))),
      accessToken,
    )

  /** PATCH /resources/auth/settings/passkeys — renames a passkey; `None` clears the name. */
  def edgeRenameAccountPasskey(
      accessToken: Option[String],
      credentialId: String,
      name: Option[String],
  ): Task[AccountResult] =
    edgeAccountRequest(
      Method.PATCH,
      "/settings/passkeys",
      Some(
        Json.Obj(
          "credentialId" -> Json.Str(credentialId),
          "name" -> name.fold(Json.Null)(Json.Str(_)),
        ),
      ),
      accessToken,
    )

  /** DELETE /resources/auth/settings/passkeys — removes a passkey. */
  def edgeDeleteAccountPasskey(accessToken: Option[String], credentialId: String): Task[AccountResult] =
    edgeAccountRequest(
      Method.DELETE,
      "/settings/passkeys",
      Some(Json.Obj("credentialId" -> Json.Str(credentialId))),
      accessToken,
    )

  /** PATCH /resources/auth/settings/password — changes the caller's password through edge. */
  def edgeChangePassword(
      accessToken: Option[String],
      currentPassword: String,
      newPassword: String,
      revokeOtherSessions: Option[Boolean] = None,
  ): Task[AccountResult] =
    edgeAccountRequest(
      Method.PATCH,
      "/settings/password",
      Some(
        Json.Obj(
          Chunk[(String, Json)](
            "currentPassword" -> Json.Str(currentPassword),
            "newPassword" -> Json.Str(newPassword),
          ) ++ Chunk.fromIterable(revokeOtherSessions.map(flag => "revokeOtherSessions" -> Json.Bool(flag))),
        ),
      ),
      accessToken,
    )

  /** POST /resources/auth/settings/passkeys/register/start — obtains creation options plus the ticket. */
  def edgeStartPasskeyEnrollment(accessToken: Option[String]): Task[AccountResult] =
    edgeAccountRequest(Method.POST, "/settings/passkeys/register/start", Some(Json.Obj()), accessToken)

  /** POST /resources/auth/settings/passkeys/register/finish — verifies the response and enrolls. */
  def edgeFinishPasskeyEnrollment(
      accessToken: Option[String],
      ticket: String,
      response: Json,
      name: String,
  ): Task[AccountResult] =
    edgeAccountRequest(
      Method.POST,
      "/settings/passkeys/register/finish",
      Some(
        Json.Obj(
          "ticket" -> Json.Str(ticket),
          "response" -> response,
          "name" -> Json.Str(name),
        ),
      ),
      accessToken,
    )

  private def edgeAccountRequest(
      method: Method,
      path: String,
      body: Option[Json],
      accessToken: Option[String],
  ): Task[AccountResult] =
    for
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}/resources/auth$path")).mapError(new RuntimeException(_))
      baseRequest = Request(
        method = method,
        url = url,
        body = body.fold(Body.empty)(json => Body.fromString(json.toJson)),
      )
      withBody = body.fold(baseRequest)(_ => baseRequest.addHeader(Header.ContentType(MediaType.application.json)))
      request = accessToken.fold(withBody)(token => withBody.addHeader(Authorization.Bearer(token)))
      response <- Client.batched(request).provide(ZLayer.succeed(client))
      text <- response.body.asString
    yield AccountResult(response, text)

  // ── Discovery & JWKS ───────────────────────────────────────────────────────

  /** Auth's public base URL — what the discovery document must advertise its endpoints on. */
  val authBaseUrl: String = config.authUrl

  /** GET `path` (with its query) on auth's internal audit endpoints, as central would call them: with a token signed by central's service
    * key (`service-key` of central's `env.conf`) for the cell the staged auth is, which is how a spec reaches an endpoint that only
    * central is meant to call (versolauth/versola#1050). `Authenticated.No` sends no token and `Authenticated.WrongKey` one signed
    * with a key of its own that auth does not trust. */
  def auditGet(path: String, authenticated: OAuthClient.Authenticated = OAuthClient.Authenticated.Yes): Task[Response] =
    for
      token <- authenticated match
        case OAuthClient.Authenticated.Yes => CellIdentity.stagedCentral(config).flatMap(_.centralToken(config.authCellId)).asSome
        case OAuthClient.Authenticated.WrongKey =>
          CellIdentity.generate("e2e-not-central").flatMap(_.centralToken(config.authCellId)).asSome
        case OAuthClient.Authenticated.No => ZIO.none
      url <- ZIO.fromEither(URL.decode(s"${config.authAdditionalUrl}$path")).mapError(RuntimeException(_))
      request = Request(method = Method.GET, url = url)
      response <- Client.batched(token.fold(request)(t => request.addHeader(Authorization.Bearer(t)))).provide(ZLayer.succeed(client))
    yield response

  /** Auth's diagnostics base URL (`DPORT`) -- `/metrics`, `/liveness`, `/readiness`. */
  val authDiagnosticsBaseUrl: String = config.authDiagnosticsUrl

  /** Issues an unauthenticated request at an arbitrary URL, so tests can check that an
    * endpoint a metadata document advertises is actually served (anything but a 404).
    */
  def probe(method: Method, url: String): Task[Response] =
    for
      target <- ZIO.fromEither(URL.decode(url)).mapError(new RuntimeException(_))
      response <- Client.batched(Request(method = method, url = target)).provide(ZLayer.succeed(client))
    yield response

  /** GET /.well-known/openid-configuration — auth's OIDC discovery document (OIDC Discovery
    * 1.0 §4). Unrelated to [[serverMetadata]], which reads central's admin configuration API.
    */
  def discoveryDocument: Task[Json.Obj] =
    probe(Method.GET, s"${config.authUrl}/.well-known/openid-configuration")
      .flatMap(parseJsonObject("discovery document", _))

  /** GET the published JWK Set (RFC 7517) — auth's own endpoint by default, or whichever URL
    * the discovery document advertises as `jwks_uri`.
    */
  def jwks(url: String = s"${config.authUrl}/.well-known/jwks.json"): Task[Json.Obj] =
    probe(Method.GET, url).flatMap(parseJsonObject("JWK Set", _))

  /** Verifies a JWT the way a relying party does: resolve the signing key in `jwkSet` by the
    * token header's `kid`, require the JWK to name the same `alg` the header does, and check
    * the signature with it.
    *
    * Fails when the token is unparseable or the set holds no usable key for it; answers
    * `false` only when the signature itself does not verify.
    */
  def verifyJwtSignature(token: String, jwkSet: Json.Obj): Task[Boolean] =
    ZIO.attempt:
      val jwt = SignedJWT.parse(token)
      val keyId = jwt.getHeader.getKeyID
      val key = Option(JWKSet.parse(jwkSet.toJson).getKeyByKeyId(keyId))
        .getOrElse(throw RuntimeException(s"JWK Set has no key with kid='$keyId'"))
      if key.getAlgorithm != jwt.getHeader.getAlgorithm then
        throw RuntimeException(
          s"JWK for kid='$keyId' declares alg=${key.getAlgorithm}, token header names ${jwt.getHeader.getAlgorithm}",
        )
      key match
        case rsa: RSAKey => jwt.verify(RSASSAVerifier(rsa.toRSAPublicKey))
        // A tenant signing with ES256 publishes an EC key, and a relying party that could
        // only verify RSA would reject its tokens rather than report them unverified.
        case ec: ECKey => jwt.verify(ECDSAVerifier(ec.toECPublicKey))
        case other => throw RuntimeException(s"Unsupported key type '${other.getKeyType}' for kid='$keyId'")

  /** POST /token with an arbitrary form — used to probe which `grant_type` values the endpoint
    * accepts, which the typed helpers above cannot express.
    */
  def tokenRaw(fields: Map[String, String], clientId: String, clientSecret: String): Task[Response] =
    val req = Request.post(s"${config.authUrl}/token", formBody(fields))
      .addHeader(Authorization.Basic(clientId, clientSecret))
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    Client.batched(req).provide(ZLayer.succeed(client))

  /** POST /token with a form that repeats a field, which a `Map` cannot hold: the request RFC 6749 §3.2 forbids and §5.2 answers with
    * `invalid_request`. */
  def tokenRawRepeated(fields: List[(String, String)], clientId: String, clientSecret: String): Task[Response] =
    val req = Request.post(s"${config.authUrl}/token", Body.fromString(fields.map((k, v) => s"${encode(k)}=${encode(v)}").mkString("&")))
      .addHeader(Authorization.Basic(clientId, clientSecret))
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
    Client.batched(req).provide(ZLayer.succeed(client))

  private def parseJsonObject(what: String, response: Response): Task[Json.Obj] =
    response.body.asString.flatMap: body =>
      if response.status.isSuccess then
        ZIO.fromEither(body.fromJson[Json.Obj])
          .mapError(error => RuntimeException(s"$what is not a JSON object [$error]: $body"))
      else ZIO.fail(RuntimeException(s"$what request failed: status=${response.status} body=$body"))

  // ── helpers ────────────────────────────────────────────────────────────────

  private def formPost(url: String, fields: Map[String, String], cookie: String, headers: List[(String, String)] = Nil): Task[Response] =
    val req = headers.foldLeft(
      Request.post(url, formBody(fields))
        .addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request("__Host-SSO_CONVERSATION", cookie))))
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`)),
    ) { case (request, (name, value)) => request.addHeader(Header.Custom(name, value)) }
    Client.batched(req).provide(ZLayer.succeed(client))

  private def formBody(fields: Map[String, String]): Body =
    val encoded = fields.map { case (k, v) => s"${encode(k)}=${encode(v)}" }.mkString("&")
    Body.fromString(encoded)

  private def encode(s: String): String =
    java.net.URLEncoder.encode(s, "UTF-8")

object OAuthClient:

  /** Set while a block changes several passwords and waits out the clock second once, at its end. */
  private val passwordChangeWaitDeferred: FiberRef[Boolean] =
    Unsafe.unsafe(unsafe ?=> FiberRef.unsafe.make(false))

  /** Runs `setup` with [[OAuthClient.setUserPassword]] and [[OAuthClient.resetUserPassword]] returning at
    * once, then waits a single time until a second has passed since the last change made in it.
    *
    * For a setup that changes the passwords of several users before any of them signs in: every change but
    * the last is already older than the last one, so one wait covers them all. The e2e bootstrap sets seven
    * passwords in each spec's JVM; waiting after each cost seven seconds a spec, some eleven minutes a run.
    * Not for a block in which a user signs in between two changes -- that sign-in needs the wait before it.
    */
  def waitingOnceForPasswordChanges[R, E, A](setup: ZIO[R & OAuthClient, E, A]): ZIO[R & OAuthClient, E, A] =
    passwordChangeWaitDeferred.locally(true)(setup) <* ZIO.serviceWithZIO[OAuthClient](_.awaitPasswordChangeSecond)

  /** Whether, and how, a call to an internal endpoint authenticates. */
  enum Authenticated:
    case Yes, No, WrongKey

  /** `+49` and eleven digits starting 15, 16 or 17: the numbers the suite's users are given. */
  val germanMobileRegion: String =
    """[{"region":"DE","dialCode":"+49","length":11,"regex":"1[5-7]\\d{9}","registration":true}]"""

  /** Any email domain registers; nothing is blocked. */
  val openEmailRegistration: String =
    """{"mode":"open","domains":[],"blockSubaddress":false}"""

  val openEmailRegistrationJson: zio.json.ast.Json =
    zio.json.ast.Json.Obj(
      "mode" -> zio.json.ast.Json.Str("open"),
      "domains" -> zio.json.ast.Json.Arr(),
      "blockSubaddress" -> zio.json.ast.Json.Bool(false),
    )

  /** Creates the suite's `standard` tenant first -- see [[SecurityProfiles]]. */
  val live: ZLayer[Client & E2EConfig, Nothing, OAuthClient] =
    ZLayer.fromZIO:
      for
        client <- ZIO.service[Client]
        config <- ZIO.service[E2EConfig]
        _ <- SecurityProfiles.ensureSuiteTenant(CentralApi(client, config, Some("central" -> config.resourceSecret))).orDie
      yield OAuthClient(client, config)

  /** The header the bootstrap configures the default tenant to read a client certificate
    * from (see `Flows.layer`). ingress-nginx's name for it, so the fixture matches the
    * pairing a deployment is most likely to use.
    */
  val mtlsCertificateHeader: String = "ssl-client-cert"

  private[support] def extractConversationCookie(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie)
      .collectFirst { case h if h.value.name == "__Host-SSO_CONVERSATION" => h.value.content }

  private[support] case class CreateUserResponseBody(id: String) derives JsonDecoder

  private[support] case class UserSearchResponseBody(
      users: Vector[UserSearchRecordBody],
  ) derives JsonDecoder

  private[support] case class UserSearchRecordBody(
      id: String,
      email: Option[String],
      phone: Option[String],
      login: Option[String],
      claims: zio.json.ast.Json.Obj,
  ) derives JsonDecoder

  /** Minimal mirror of `CreateClientRequest` for e2e JSON serialisation. */
  private[support] case class RegisterClientBody(
      tenantId: String,
      id: String,
      clientName: Map[String, String],
      redirectUris: Set[String],
      allowedScopes: Set[String],
      audience: List[String],
      permissions: Set[String],
      accessTokenTtl: Int,
      refreshTokenTtl: Option[Int],
      theme: String,
      authFlow: Option[zio.json.ast.Json],
      consentFlow: Option[zio.json.ast.Json],
      otpTemplateId: String,
      frontChannelLogoutUri: Option[String],
      frontChannelLogoutSessionRequired: Boolean,
      backChannelLogoutUri: Option[String],
      authMethod: String,
      mtlsAuth: Option[zio.json.ast.Json],
      certificateBoundAccessTokens: Boolean,
      dpopBoundAccessTokens: Boolean,
      jwks: Option[zio.json.ast.Json],
      generateJwks: Option[String],
      requireSignedRequestObject: Boolean,
      requirePushedAuthorizationRequests: Boolean,
      dpopSigningAlgs: Set[String],
      dpopMinRsaKeySize: Option[Int],
      edgeSigningKey: Option[zio.json.ast.Json],
      edgeClientCertificate: Option[String],
      applicationType: Option[String],
      issueEdgeClientCertificate: Boolean,
      enrollEdgeClientCertificate: Boolean,
      estEnrollment: Boolean,
      partnerId: Option[String] = None,
  ) derives JsonEncoder
