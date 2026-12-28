package versola.e2e.support

import zio.*
import zio.http.*
import zio.http.Header.Authorization
import zio.json.*
import zio.json.ast.Json

/** How a caller authenticates itself to the edge.
  *
  * Edge accepts either the browser's `EDGE_SESSION` cookie or a bearer token, and the two are
  * not interchangeable: only the cookie carries a preset id, and only the cookie path can
  * refresh an expired token. Tests that care about the difference say which one they mean.
  */
enum EdgeAuth:
  case Bearer(accessToken: String)

  /** RFC 9449 §7.1: the token under the `DPoP` scheme, with the proof that goes with it. */
  case Dpop(accessToken: String, proof: String)
  case Session(content: String)
  case None

/** Thin HTTP client for the edge's own surface: the web login it drives on a browser's
  * behalf, the logout endpoints, and the resource proxy.
  *
  * Redirects are never followed — each hop is its own assertion, the same way [[OAuthClient]]
  * treats the authorization flow.
  */
final class EdgeApi(client: Client, config: E2EConfig):

  private val edgeAuthorization = Authorization.Basic("edge", config.edgeInternalSecret)

  /** Where the edge expects the authorization code to come back to, and therefore what a
    * preset must register as its `redirectUri` and its client as a redirect URI.
    */
  val completeUri: String = s"${config.edgeUrl}/complete"

  /** The origin clients reach this edge on, and therefore what a DPoP proof's `htu` is
    * compared against -- edge derives it from its own configured public URL, never from the
    * inbound `Host`.
    */
  val baseUrl: String = config.edgeUrl

  /** The URL a proxied call lands on, which is the `htu` a proof for it has to carry. */
  def proxyUrl(resourceId: String, path: String): String =
    s"${config.edgeUrl}/resources/$resourceId$path"

  /** The URL of one of edge's native-app endpoints (`start`, `complete`, `token`, `revoke`), which is the `htu`
    * of the proof a device signs for it. */
  def nativeUrl(endpoint: String, clientId: String): String =
    s"${config.edgeUrl}/native/$endpoint/$clientId"

  /** GET /login/{presetId} — the entry point a first-party app links to. Answers a 303 to the
    * OP's `/authorize`, having minted and stored the PKCE verifier and state itself.
    */
  def login(presetId: String, params: (String, String)*): Task[Response] =
    send(Method.GET, s"/login/$presetId", params, None, EdgeAuth.None)

  /** GET /complete — the OP's redirect back. Carries either `code`+`state` or `error`+`state`;
    * both parameters are optional here so a test can present neither, or only one.
    */
  def complete(params: (String, String)*): Task[Response] =
    send(Method.GET, "/complete", params, None, EdgeAuth.None)

  /** `/complete` as the browser that began the login sends it: the `EDGE_LOGIN_<state>` cookie `/login`
    * set comes back with the callback. A callback taken to another browser is `callback.copy(loginCookie = None)`
    * -- or the cookie of a different login.
    */
  def complete(callback: EdgeCallback): Task[Response] =
    completeWith(callback.loginCookie, "code" -> callback.code, "state" -> callback.state)

  /** `/complete` carrying `cookie`, the login cookie of whichever browser the test says is calling. */
  def completeWith(cookie: Option[(String, String)], params: (String, String)*): Task[Response] =
    send(Method.GET, "/complete", params, None, EdgeAuth.None, cookie.toList)

  /** POST /native/{endpoint}/{clientId} -- what an app's SDK calls on edge. The form is sent urlencoded and the proof,
    * if any, in the `DPoP` header exactly as signed: edge relays both to auth untouched. */
  def native(
      endpoint: String,
      clientId: String,
      form: List[(String, String)],
      proof: Option[String],
      headers: List[(String, String)] = Nil,
  ): Task[Response] =
    for
      url <- ZIO.fromEither(URL.decode(nativeUrl(endpoint, clientId))).mapError(RuntimeException(_))
      base = Request.post(url, formBody(form)).addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
      withProof = proof.fold(base)(value => base.addHeader(Header.Custom("DPoP", value)))
      request = headers.foldLeft(withProof)((current, header) => current.addHeader(header._1, header._2))
      response <- Client.batched(request).provide(ZLayer.succeed(client))
    yield response

  /** GET /logout/{presetId} — hands the browser on to the OP's RP-initiated logout. */
  def logout(presetId: String): Task[Response] =
    send(Method.GET, s"/logout/$presetId", Nil, None, EdgeAuth.None)

  /** GET /logout/frontchannel — invoked by the OP in a hidden iframe with `iss`/`sid`, or
    * first-party by the browser with no parameters at all.
    */
  def frontChannelLogout(
      iss: Option[String] = scala.None,
      sid: Option[String] = scala.None,
      session: EdgeAuth = EdgeAuth.None,
  ): Task[Response] =
    val params = List(iss.map("iss" -> _), sid.map("sid" -> _)).flatten
    send(Method.GET, "/logout/frontchannel", params, None, session)

  /** POST /logout/backchannel — the OP calling server-to-server with a signed logout token. */
  def backChannelLogout(logoutToken: Option[String]): Task[Response] =
    val form = logoutToken.map("logout_token" -> _).toList
    for
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}/logout/backchannel")).mapError(RuntimeException(_))
      request = Request.post(url, formBody(form))
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
      response <- Client.batched(request).provide(ZLayer.succeed(client))
    yield response

  /** GET /permissions/me — what the console reads to decide which affordances to show. */
  def permissions(auth: EdgeAuth, resources: List[String] = Nil): Task[ApiResult] =
    send(Method.GET, "/permissions/me", resources.map("resource" -> _), None, auth)
      .flatMap(ApiResult.of)

  /** A call through the resource proxy, exactly as the browser makes it. */
  def proxy(
      method: Method,
      resourceId: String,
      path: String,
      auth: EdgeAuth,
      body: Option[Json] = scala.None,
      query: List[(String, String)] = Nil,
      headers: List[(String, String)] = Nil,
      rawJson: Option[String] = scala.None,
  ): Task[ApiResult] =
    for
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}/resources/$resourceId$path"))
        .mapError(RuntimeException(_))
      // `rawJson` is sent as written: a `Json` value cannot say what a parser would make of a name that occurs twice
      text = rawJson.orElse(body.map(json => zio.json.EncoderOps(json).toJson))
      base = Request(
        method = method,
        url = url.addQueryParams(query),
        body = text.fold(Body.empty)(Body.fromString(_)),
      )
      withType = text.fold(base)(_ => base.addHeader(Header.ContentType(MediaType.application.json)))
      withHeaders = headers.foldLeft(withType)((request, header) => request.addHeader(header._1, header._2))
      response <- Client.batched(authenticate(withHeaders, auth)).provide(ZLayer.succeed(client))
      result <- ApiResult.of(response)
    yield result

  /** [[proxy]] for a DPoP-bound token: a proof for this very call, and one retry when edge
    * answers with the nonce it wants signed into it (RFC 9449 §9). */
  def proxyDpop(
      method: Method,
      resourceId: String,
      path: String,
      session: ProvisionerSession,
      body: Option[Json] = scala.None,
      query: List[(String, String)] = Nil,
  ): Task[ApiResult] =
    // `htu` carries no query string (RFC 9449 §4.2), so the proof is the same for any `query`.
    val htu = proxyUrl(resourceId, path)
    def call(nonce: Option[String]) =
      session.prover.proof(method, htu, accessToken = Some(session.token), nonce = nonce)
        .flatMap(proof => proxy(method, resourceId, path, EdgeAuth.Dpop(session.token, proof), body, query))
    call(scala.None).flatMap(first =>
      DpopProver.nonceOf(first.response) match
        case scala.None => ZIO.succeed(first)
        case Some(nonce) => call(Some(nonce)),
    )

  /** POST /service/configuration/sync — makes edge reload its client, preset, resource,
    * role and permission caches from central at once, instead of waiting out
    * `configurationCacheRefreshInterval`. Every fixture a test registers in central has to
    * be followed by one of these before the edge will act on it.
    *
    * Retried on a 5xx: the sync makes the edge call central over a pooled connection, and one
    * that central closed while it sat idle surfaces here as a 500 on the first attempt.
    */
  def syncConfiguration: Task[Unit] =
    for
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}/service/configuration/sync"))
        .mapError(RuntimeException(_))
      post = Client.batched(Request.post(url, Body.empty).addHeader(edgeAuthorization))
        .provide(ZLayer.succeed(client))
      response <- post
        .repeat(Schedule.spaced(500.millis) *> Schedule.recurUntil[Response](!_.status.isServerError))
        .timeout(5.seconds)
        .someOrElseZIO(post)
        .withClock(Clock.ClockLive)
      _ <- ZIO.unless(response.status.isSuccess)(
        response.body.asString.flatMap(body =>
          ZIO.fail(RuntimeException(s"edge sync failed: status=${response.status} body=$body")),
        ),
      )
    yield ()

  /** Drives everything up to the OP's redirect back, without letting the edge consume the
    * result. Tests that check what `/complete` does with a callback — replayed, mismatched,
    * tampered with — need the parameters in hand before the edge sees them.
    *
    * The redirect chain is walked by hand rather than by a redirect-following client, because
    * the state and conversation cookies have to be carried across hops that belong to two
    * different origins.
    */
  def authorize(
      auth: OAuthClient,
      presetId: String,
      login: String,
      password: String,
      returnTo: Option[String] = None,
      consent: Option[Set[String]] = None,
      emailOtp: Boolean = false,
  ): Task[EdgeCallback] =
    for
      started <- this.login(presetId, returnTo.map("return_to" -> _).toList*)
      authorizeUrl <- ZIO.fromOption(started.header(Header.Location).map(_.url.encode))
        .orElseFail(RuntimeException(s"/login/$presetId did not redirect (status=${started.status})"))
      authorized <- auth.probe(Method.GET, authorizeUrl)
      conversation <- ZIO.fromOption(OAuthClient.extractConversationCookie(authorized))
        .orElseFail(RuntimeException(s"the OP started no conversation (status=${authorized.status})"))
      challenge <- auth.getChallenge(conversation)
      // `emailOtp`: the client's flow is an email and a code (the fixed one of the test stack), after which the operator holds the email as verified
      submitted <-
        if emailOtp then
          auth.submitEmail(conversation, login, challenge.csrf) *>
            auth.getChallenge(conversation).flatMap(step => auth.submitOtp(conversation, "123456", step.csrf))
        else auth.submitLoginPassword(conversation, login, password, challenge.csrf)
      // a client with a consent flow (a partner's) stops the conversation on the consent screen, which the user grants
      afterConsent <- (submitted.response.header(Header.Location).map(_.url.encode), consent) match
        case (Some("/challenge"), Some(scope)) =>
          auth.getChallenge(conversation).flatMap(step => auth.submitConsent(conversation, scope, step.csrf))
        case _ => ZIO.succeed(submitted)
      back <- ZIO.fromOption(afterConsent.response.header(Header.Location).map(_.url.encode))
        .orElseFail(RuntimeException(s"the OP did not redirect back (status=${afterConsent.response.status})"))
      backUrl <- ZIO.fromEither(URL.decode(back)).mapError(RuntimeException(_))
      code <- ZIO.fromOption(backUrl.queryParams.getAll("code").headOption)
        .orElse(
          // where the conversation stands says why it did not end: the step it asks for next
          auth.getChallenge(conversation).either.flatMap(step =>
            ZIO.fail(RuntimeException(
              s"the OP returned no authorization code: $back (the conversation is at: ${step.fold(_.getMessage, ok => ok.step.toString.take(800))})",
            )),
          ),
        )
      state <- ZIO.fromOption(backUrl.queryParams.getAll("state").headOption)
        .orElseFail(RuntimeException(s"the OP returned no state: $back"))
    yield EdgeCallback(code, state, EdgeApi.loginCookie(started))

  /** The browser leg of a native sign-in, straight against auth (edge is not on it): the request pushed by
    * `/native/start` is redeemed at `authorization_endpoint` by `client_id` and `request_uri`, the user signs in
    * with login and password, and the redirect to the app's link is read without being followed -- an App Link
    * has no server to reach. */
  def nativeAuthorize(
      auth: OAuthClient,
      authorizationEndpoint: String,
      clientId: String,
      requestUri: String,
      login: String,
      password: String,
  ): Task[NativeCallback] =
    def enc(value: String) = java.net.URLEncoder.encode(value, "UTF-8")
    for
      authorized <- auth.probe(Method.GET, s"$authorizationEndpoint?client_id=${enc(clientId)}&request_uri=${enc(requestUri)}")
      conversation <- ZIO.fromOption(OAuthClient.extractConversationCookie(authorized))
        .orElseFail(RuntimeException(s"the OP started no conversation (status=${authorized.status})"))
      challenge <- auth.getChallenge(conversation)
      submitted <- auth.submitLoginPassword(conversation, login, password, challenge.csrf)
      back <- ZIO.fromOption(submitted.response.header(Header.Location).map(_.url.encode))
        .orElseFail(RuntimeException(s"the OP did not redirect back (status=${submitted.response.status})"))
      backUrl <- ZIO.fromEither(URL.decode(back)).mapError(RuntimeException(_))
      parameter = (name: String) =>
        ZIO.fromOption(backUrl.queryParams.getAll(name).headOption).orElseFail(RuntimeException(s"the redirect carries no '$name': $back"))
      code <- parameter("code")
      state <- parameter("state")
      iss <- parameter("iss")
    yield NativeCallback(redirect = back, code = code, state = state, iss = iss)

  /** Signs a user in the way a browser does, all the way to the `EDGE_SESSION` cookie. */
  def browserLogin(
      auth: OAuthClient,
      presetId: String,
      login: String,
      password: String,
      consent: Option[Set[String]] = None,
      emailOtp: Boolean = false,
  ): Task[EdgeSession] =
    for
      callback <- authorize(auth, presetId, login, password, consent = consent, emailOtp = emailOtp)
      completed <- complete(callback)
      cookie <- ZIO.fromOption(EdgeApi.sessionCookie(completed))
        .orElseFail(RuntimeException(s"/complete set no EDGE_SESSION cookie (status=${completed.status})"))
    yield EdgeSession(cookie, completed)

  private def authenticate(request: Request, auth: EdgeAuth): Request =
    auth match
      case EdgeAuth.Bearer(token) => request.addHeader(Authorization.Bearer(token))
      // zio-http has no `DPoP` case, so the scheme travels unparsed with the token as its
      // parameters -- the shape `EdgeService.extractAccessToken` matches on.
      case EdgeAuth.Dpop(token, proof) =>
        request
          .addHeader(Authorization.Unparsed("DPoP", token))
          .addHeader(Header.Custom("DPoP", proof))
      case EdgeAuth.Session(content) =>
        request.addHeader(Header.Cookie(NonEmptyChunk(Cookie.Request(EdgeApi.sessionCookieName, content))))
      case EdgeAuth.None => request

  private def send(
      method: Method,
      path: String,
      query: Seq[(String, String)],
      body: Option[Json],
      auth: EdgeAuth,
      cookies: List[(String, String)] = Nil,
  ): Task[Response] =
    for
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}$path")).mapError(RuntimeException(_))
      base = Request(
        method = method,
        url = url.addQueryParams(query.toList),
        body = body.fold(Body.empty)(json => Body.fromString(zio.json.EncoderOps(json).toJson)),
      )
      withCookies = NonEmptyChunk.fromIterableOption(cookies.map((name, value) => Cookie.Request(name, value)))
        .fold(base)(chunk => base.addHeader(Header.Cookie(chunk)))
      response <- Client.batched(authenticate(withCookies, auth)).provide(ZLayer.succeed(client))
    yield response

  private def formBody(fields: List[(String, String)]): Body =
    Body.fromString(
      fields
        .map((name, value) => s"${java.net.URLEncoder.encode(name, "UTF-8")}=${java.net.URLEncoder.encode(value, "UTF-8")}")
        .mkString("&"),
    )

/** The parameters the OP hands back to the edge's `/complete`, with the `EDGE_LOGIN_<state>` cookie `/login`
  * set on the browser that began the login. */
case class EdgeCallback(code: String, state: String, loginCookie: Option[(String, String)])

/** Where a native sign-in ended: the redirect to the app's link and the parameters it carries. */
case class NativeCallback(redirect: String, code: String, state: String, iss: String)

/** What the browser keeps after a completed edge login. */
case class EdgeSession(cookie: String, response: Response):
  /** The `<presetId>:<accessToken>` cookie split into its halves — the proxy reads both. */
  val presetId: String = cookie.takeWhile(_ != ':')
  val accessToken: String = cookie.dropWhile(_ != ':').drop(1)
  val auth: EdgeAuth = EdgeAuth.Session(cookie)

  /** `x5t#S256` of the access token's `cnf`, or `None` for a token bound to no certificate. Reads the token as a JWT whose
    * payload is base64url JSON, as the staged auth issues it. */
  def certificateThumbprint: Task[Option[String]] =
    for
      payload <- ZIO.attempt(String(java.util.Base64.getUrlDecoder.decode(accessToken.split('.')(1)), "UTF-8"))
      json <- ZIO.fromEither(payload.fromJson[Json.Obj]).mapError(RuntimeException(_))
    yield json.get("cnf").flatMap(_.asObject).flatMap(_.get("x5t#S256")).flatMap(_.asString)

object EdgeApi:
  val sessionCookieName = "EDGE_SESSION"
  val loginCookiePrefix = "EDGE_LOGIN_"

  /** The `EDGE_LOGIN_<state>` cookie a `/login` response sets, as the (name, value) a browser would send back. */
  def loginCookie(response: Response): Option[(String, String)] =
    response.headers.getAll(Header.SetCookie)
      .collectFirst { case header if header.value.name.startsWith(loginCookiePrefix) => header.value.name -> header.value.content }

  val live: ZLayer[Client & E2EConfig, Nothing, EdgeApi] =
    ZLayer.fromFunction(EdgeApi(_, _))

  /** The `EDGE_SESSION` value a response sets, or `None` when it sets none. A logout clears
    * the cookie by setting it empty, which this reports as an empty string rather than as
    * absent — the difference is exactly what a logout test asserts on.
    */
  def sessionCookie(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie)
      .collectFirst { case header if header.value.name == sessionCookieName => header.value.content }
