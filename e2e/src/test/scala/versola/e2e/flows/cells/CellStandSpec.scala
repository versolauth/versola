package versola.e2e.flows.cells

import versola.e2e.support.{*, given}
import zio.*
import zio.http.{Body, Client, Header, MediaType, Method, QueryParams, Request, Response, Status, URL}
import zio.json.*
import zio.json.ast.Json
import zio.stream.ZStream
import zio.test.*

import java.net.URLEncoder
import java.util.Base64

/** Two cells behind one central and one edge (versolauth/versola#547, #604): what each cell issues names it, the
  * directory in central keeps one user for an address whichever cell is asked (#1041), and the staged edge, told the
  * cells, serves a sign-in and its calls through the cell table (#559).
  *
  * Not here, because nothing in front of the cells routes a browser to the second one yet: a sign-in that reaches cell
  * 2 through the edge, and the handoff of an address held by another cell. Cell 2 is reached by its own address.
  */
// TODO(versolauth/versola#557): the cases below still describe the browser-carried handoff (the `__Secure-SSO_HANDOFF` cookie, the `307`
// to `/challenge/handoff` and `/challenge/registration`), which no longer exists. They must assert instead: the browser is answered by edge
// with what the target cell answered (`303 /challenge` and the target's conversation cookie), never a `421` or a directive; the first cell keeps
// its conversation; a seal presented twice, or by another browser (conversation cookie), or with another body, is refused with the expired page
// and `X-Versola-Handoff-Refused`; and `/cell/handoff` is not reachable through the issuer's address.
object CellStandSpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & EdgeFixture & UpstreamStub & E2EConfig & Client & CellStand]:

  // In non-prod the OTP is always the first N digits of "1234567890"; default length is 6.
  private val fixedOtp = "123456"

  private val UpstreamPort = 9116

  /** `cells-refresh-interval` of the stand's cells: the default, 15 seconds. The stand's generated configs are not edited to shorten it. */
  private val CellsRefreshInterval: Duration = 15.seconds

  /** What a poll, central's own cache notification and the requests of the test may add to one interval. */
  private val RefreshMargin: Duration = 15.seconds

  /** The user id edge would add for the operator who changes the antifraud settings. */
  private val Operator = "00000000-0000-0000-0000-0000000e2e05"

  private val config = EdgeFixture.Config(
    resourceId = "e2e-cell-stand",
    resourceUri = UpstreamStub.uriOn(UpstreamPort),
    endpoints = List(
      EdgeFixture.Endpoint(
        name = "items",
        method = "GET",
        path = "/items",
        permitted = true,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      // The endpoint that makes the edge show the session's token to auth: with cells registered, to the cell the
      // token's header names.
      EdgeFixture.Endpoint(
        name = "profile",
        method = "GET",
        path = "/profile",
        permitted = true,
        fetchUserInfo = true,
        allow = None,
        inject = List(Fixtures.inject("header", "X-User-Sub", "user.sub")),
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
    ),
    scopes = Set("openid", "email", "offline_access"),
    presetScope = Set("openid", "offline_access"),
    postLogoutRedirectUri = None,
    cookiePath = None,
    awaitProxyReady = true,
    privateKeyJwt = false,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    mutualTls = false,
    nativeApp = false,
    issuedCertificate = false,
    enrolledCertificate = false,
    groupCertificate = None,
  )

  // The fixture first and the stand after it: the stand's registration of the cells is what the edge is told last.
  override val bootstrap: ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & EdgeFixture & UpstreamStub & E2EConfig & Client & CellStand] =
    val base = E2EConfig.live ++ Client.default
    val clients = base >>> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)
    val fixture = (clients ++ UpstreamStub.liveOn(UpstreamPort)) >+> EdgeFixture.layer(config)
    base ++ ((base ++ fixture) >+> CellStand.layer)

  override val aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] =
    Chunk(TestAspect.withLiveClock, TestAspect.sequential)

  private val stand = ZIO.service[CellStand]

  /** The issuer's address as a browser has it once it is an edge's: the staged edge, which serves the pages of a
    * sign-in and sends each request to its cell. Only those pages are there; a code is exchanged at the cell. */
  private val front: ZIO[E2EConfig & Client, Nothing, CellStand.Cell] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
    yield CellStand.Cell("front", OAuthClient(client, config.copy(authUrl = config.edgeUrl)), config.edgeUrl, config.edgeUrl)

  private def segment(jwt: String, index: Int): Task[Json.Obj] =
    for
      text <- ZIO.attempt(String(Base64.getUrlDecoder.decode(jwt.split('.')(index)), "UTF-8"))
      json <- ZIO.fromEither(text.fromJson[Json.Obj]).mapError(RuntimeException(_))
    yield json

  private def cellHeader(accessToken: String): Task[Option[String]] = segment(accessToken, 0).map(_.str("cell"))

  private def subject(accessToken: String): Task[Option[String]] = segment(accessToken, 1).map(_.str("sub"))

  /** What a registration by email at `cell` ends in. */
  private case class Registered(code: String, cookie: Option[String], tokens: TokenResult.Success)

  /** The email-and-code conversation of `setup` at `cell` up to the code step's answer. */
  private def submitCode(
      cell: CellStand.Cell,
      setup: Flows.Setup,
      email: String,
  ): RIO[CellStand & E2EConfig & Client, (AuthorizeResult, SubmitResult)] =
    ZIO.serviceWithZIO[CellStand]: s =>
      // An address nobody holds is registered in the cell central names for it (versolauth/versola#1052): for a user of
      // cell 2, cell 2 is the one cell that takes users while the address is typed.
      if cell.id == s.second.id then s.whileOnlySecondTakesUsers(codeSubmitted(cell, setup, email))
      else codeSubmitted(cell, setup, email)

  /** The cookie a cell hands a sign-in over with: set by the first cell, sent back by the browser to the redirect, expired by the home cell. */
  private val HandoffCookie = "__Secure-SSO_HANDOFF"

  /** What a browser sends to the issuer: the conversation cookie and the handoff cookie it holds, when it holds them. */
  private def withCookies(request: Request, conversation: Option[String], handoff: Option[String]): Request =
    val held = conversation.map(value => s"__Host-SSO_CONVERSATION=$value").toList ++ handoff.map(value => s"$HandoffCookie=$value").toList
    if held.isEmpty then request else request.addHeader(Header.Custom("Cookie", held.mkString("; ")))

  /** A GET at `location` through edge, with the cookies the browser holds. */
  private def got(location: String, conversation: Option[String], handoff: Option[String]): ZIO[E2EConfig & Client, Throwable, Response] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}$location")).mapError(RuntimeException(_))
      response <- client.batched(withCookies(Request.get(url), conversation, handoff))
    yield response

  /** What a browser does with a redirect of the issuer: a GET at the address through edge, with the conversation cookie it
    * holds, when it holds one, and the handoff cookie the redirecting answer `from` set, when it set one. */
  /** A `claims` request (OIDC Core §5.5) whose one value is `length` characters: what makes an authorization request large. */
  private def largeClaims(length: Int): String =
    s"""{"userinfo":{"email":{"value":"${"a" * length}"}}}"""

  private def visited(from: Response, cookie: Option[String]): ZIO[E2EConfig & Client, Throwable, Response] =
    got(from.location, cookie, handoffCookieOf(from))

  /** The conversation cookie a response sets, when it sets one. */
  private def conversationCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
    }

  /** The handoff cookie a response sets, when it sets one (the one expiring it has no value). */
  private def handoffCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == HandoffCookie && h.value.content.nonEmpty => h.value.content
    }

  /** The device cookie a response sets, when it sets one. */
  private def deviceCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == "__Host-SSO_USER_AGENT_ID" && h.value.content.nonEmpty => h.value.content
    }

  /** Cell 2's diagnostics listener, which `CellStand` starts it on (as `CellOutageSpec` has it). */
  private val SecondMetrics = "http://localhost:9052/metrics"

  /** `auth_handoff_refused_total{reason}` of both cells of the stand, from their diagnostics endpoints: what was refused, by the reason it is
    * counted under, whichever cell the seal was for. A line of the exposition is `name{labels} value timestamp`, so the value is the first
    * number after the labels; a counter that was never incremented has no line and counts as 0. */
  private def refusedHandoffs(front: CellStand.Cell, reason: String): ZIO[E2EConfig, Throwable, Double] =
    def of(url: String): Task[Double] =
      for
        response <- front.auth.probe(Method.GET, url)
        body <- response.body.asString
        _ <- ZIO.fail(RuntimeException(s"$url answered ${response.status}")).unless(response.status.isSuccess)
      yield body.linesIterator
        .filter(line => line.startsWith("auth_handoff_refused_total") && line.contains(s"""reason="$reason""""))
        .flatMap(line => line.drop(line.lastIndexOf('}') + 1).trim.split(' ').headOption.flatMap(_.toDoubleOption))
        .sum
    for
      config <- ZIO.service[E2EConfig]
      first <- of(s"${config.authDiagnosticsUrl}/metrics")
      second <- of(SecondMetrics)
    yield first + second

  /** The same once it has moved from `before`: the diagnostics endpoint serves a snapshot the service publishes on an interval, so a count is
    * read a moment after the request it counts. Awaited with a bound; what comes back is the count then, for the caller to compare exactly. */
  private def refusedHandoffsAfter(front: CellStand.Cell, reason: String, before: Double): ZIO[E2EConfig, Throwable, Double] =
    refusedHandoffs(front, reason)
      .repeat(Schedule.recurUntil[Double](_ > before) && Schedule.spaced(250.millis) && Schedule.recurs(60))
      .map(_._1)

  /** The answer is the page of a sign-in that cannot go on, with the status every such page has (the step is in the config the page carries), and the handoff
    * cookie is dropped. `ofClient`: the seal was opened, so the client it names is known and the page offers the way back to it (the redirect
    * to the client with `login_required`); otherwise it is the generic page, with nothing of a client. */
  private def expiredPage(response: Response, ofClient: Boolean): Task[TestResult] =
    response.body.asString.map: body =>
      assertTrue(response.status == Status.Ok, body.contains("conversation-expired"))
        .label(s"the expired page: ${response.status} ${body.take(60)}") &&
        assertTrue(
          body.contains("login_required") == ofClient,
        ).label(s"with the way back to the client only where the client is known ($ofClient)") &&
        assertTrue(handoffCookieExpired(response)).label("and the handoff cookie is dropped")

  /** The `Set-Cookie` lines of a response as the issuer wrote them. */
  private def setCookieLines(response: Response): List[String] =
    response.headers.toList.filter(_.headerName.equalsIgnoreCase("set-cookie")).map(_.renderedValue)

  /** The `kid` in the header of the seal in a handoff cookie value (`v1.<cell>.<jws>`). */
  private def kidOf(cookieValue: String): Option[String] =
    cookieValue.split("\\.", 3).lift(2).flatMap(_.split('.').headOption)
      .flatMap(header => String(Base64.getUrlDecoder.decode(header), "UTF-8").fromJson[Json.Obj].toOption)
      .flatMap(_.str("kid"))

  /** The attributes (lower case) of the line that sets the handoff cookie, and its value. */
  private def handoffCookieLine(response: Response): Option[(String, List[String])] =
    setCookieLines(response).find(_.startsWith(s"$HandoffCookie=")).map: line =>
      val parts = line.split(';').toList.map(_.trim)
      (parts.head.drop(HandoffCookie.length + 1), parts.tail.map(_.toLowerCase))

  /** The answer drops the handoff cookie: the home cell does so on every answer of the two routes. */
  private def handoffCookieExpired(response: Response): Boolean =
    handoffCookieLine(response).exists((value, attributes) => value.isEmpty && attributes.contains("max-age=0"))

  /** The first cell's answer carries the handoff cookie for `home`: a compact JWS behind the routing key, with the attributes it must have. */
  private def handoffCookieIssued(response: Response, home: CellStand.Cell): TestResult =
    val line = handoffCookieLine(response)
    val prefix = s"v1.${home.id}."
    val attributes = line.map(_._2).getOrElse(Nil)
    assertTrue(
      line.exists(_._1.startsWith(prefix)),
    ).label(s"the handoff cookie's routing key names ${home.id}: ${line.map(_._1.take(prefix.length + 8))}") &&
    assertTrue(line.exists(_._1.drop(prefix.length).split('.').length == 3)).label("and the value is a compact JWS") &&
    assertTrue(
      attributes.contains("path=/challenge"),
      attributes.contains("httponly"),
      attributes.contains("secure"),
      attributes.contains("samesite=lax"),
      attributes.contains("max-age=60"),
    ).label(s"with Path=/challenge, HttpOnly, Secure, SameSite=Lax, Max-Age=60: $attributes")

  /** The redirect of an answer is the bare path of `path`: nothing of the address and no seal in the URL. */
  private def bareLocation(response: Response, path: String): TestResult =
    val location = response.location
    assertTrue(location == path || location.startsWith(s"$path?ui_locale=")).label(s"the location is the bare $path: $location") &&
    assertTrue(
      !location.contains("handoff="),
      !location.contains("registration="),
      !location.contains("v1."),
    ).label(s"and carries no seal: $location")

  /** The address typed at `cell` on a new sign-in: the request, the cookie of its conversation, and the answer to the address. */
  private def typedAt(cell: CellStand.Cell, setup: Flows.Setup, email: String): Task[(AuthorizeResult, String, SubmitResult)] =
    for
      authorize <- cell.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      typed <- cell.auth.submitEmail(cookie, email, card.csrf)
    yield (authorize, cookie, typed)

  /** The answer sends the sign-in to `cell`: the handoff route and the cookie whose routing key names it. */
  private def handedTo(cell: CellStand.Cell, answer: Response): Boolean =
    answer.location.startsWith("/challenge/handoff") && handoffCookieOf(answer).exists(_.startsWith(s"v1.${cell.id}."))

  /** The same for a registration handed to `cell`. */
  private def registrationHandedTo(cell: CellStand.Cell, answer: Response): Boolean =
    answer.location.startsWith("/challenge/registration") && handoffCookieOf(answer).exists(_.startsWith(s"v1.${cell.id}."))

  /** What an answer shows of where it sends the browser, without the seal: the status, the location, the cell the routing key names. */
  private def shapeOf(answer: SubmitResult): (Status, String, Option[String]) =
    (answer.response.status, answer.location, handoffCookieOf(answer.response).map(_.split('.').take(2).mkString(".")))

  /** The conversation of `setup` at `cell` up to the code step's answer. An address nobody holds may be sent to another cell
    * than the one it was typed at, which a browser follows (versolauth/versola#1052): the code is then asked, and typed, there; and a
    * cell that takes no users hands the registration, once the code is verified, to one that does, which a browser follows as well.
    * What is returned is the last answer of the browser, which is the redirect with the code when the sign-in has finished. */
  private def codeSubmitted(
      cell: CellStand.Cell,
      setup: Flows.Setup,
      email: String,
  ): RIO[E2EConfig & Client, (AuthorizeResult, SubmitResult)] =
    for
      (authorize, cookie, typed) <- typedAt(cell, setup, email)
      browser <- front
      // Where the code is asked: here, or at the cell the address was sent to.
      (asked, held) <-
        if handoffCookieOf(typed.response).isDefined then
          visited(typed.response, None).flatMap: arrived =>
            ZIO.fromOption(conversationCookieOf(arrived)).orElseFail(RuntimeException(s"the handoff was not taken: ${arrived.status}"))
              .map(next => (browser.auth, next))
        else ZIO.succeed((cell.auth, cookie))
      otp <- asked.getChallenge(held).assertStep(ConversationStep.Otp)
      submitted <- asked.submitOtp(held, fixedOtp, otp.csrf)
      finished <-
        if submitted.location.startsWith("/challenge/registration") then
          visited(submitted.response, Some(held)).map(SubmitResult(_))
        else ZIO.succeed(submitted)
    yield (authorize, finished)

  private def register(cell: CellStand.Cell, setup: Flows.Setup, email: String): RIO[CellStand & E2EConfig & Client, Registered] =
    for
      s <- stand
      (authorize, submitted) <- submitCode(cell, setup, email)
      code <- submitted.assertRedirect
      // The code names the cell that issued it, which is the one that took the registration.
      issuer = List(cell, s.second, s.first).find(known => code.startsWith(s"v1.${known.id}.")).getOrElse(s.first)
      tokens <- issuer.auth.token(
        code,
        authorize.verifier,
        clientId = Some(setup.clientId),
        clientSecret = Some(setup.clientSecret),
        redirectUri = Some(setup.redirectUri),
      ).success
    yield Registered(code, authorize.conversationCookie, tokens)

  /** A user of cell 2 who signs in with a login and a password. */
  private case class LoginUser(userId: java.util.UUID, sub: Option[String], login: String, password: String)

  /** Registers a user at cell 2 and gives it a login and a password through central, which sets both in the cell that
    * holds the user. The login travels by central's outbox, so a sign-in at cell 2 is repeated, within a bound, until
    * cell 2 knows the login. */
  private def loginUserOfSecond(s: CellStand): ZIO[OAuthClient & CentralApi & CellStand & E2EConfig & Client, Throwable, LoginUser] =
    loginUserOf(s, s.second)

  /** The same for a user of `cell`. */
  private def loginUserOf(s: CellStand, cell: CellStand.Cell): ZIO[OAuthClient & CentralApi & CellStand & E2EConfig & Client, Throwable, LoginUser] =
    loginUserOfCell(s, cell, [R, A] => (effect: ZIO[R, Throwable, A]) => effect)

  /** The same, where `registering` makes `cell` the one cell that takes users for as long as the registration lasts (a cell that is not one of
    * the stand's two, which [[CellStand.Doomed.takesUsers]] does for the third). */
  private def loginUserOfCell(
      s: CellStand,
      cell: CellStand.Cell,
      registering: [R, A] => ZIO[R, Throwable, A] => ZIO[R, Throwable, A],
  ): ZIO[OAuthClient & CentralApi & CellStand & E2EConfig & Client, Throwable, LoginUser] =
    for
      auth <- ZIO.service[OAuthClient]
      central <- ZIO.service[CentralApi]
      setup <- s.nextRegistration
      registered <- registering(register(cell, setup, setup.email.get))
      sub <- subject(registered.tokens.accessToken)
      userId <- ZIO.fromOption(sub).mapBoth(_ => RuntimeException("the token has no sub"), java.util.UUID.fromString)
      login <- CentralApi.login("cell")
      password = "Cell-Stand-Pass-2!"
      patched <- central.patch("/users", Json.Obj("id" -> Json.Str(userId.toString), "login" -> Json.Str(login)))
      _ <- ZIO.fail(RuntimeException(s"central refused the login: ${patched.status} ${patched.body}")).unless(patched.status.isSuccess)
      _ <- auth.flushUserOutbox()
      _ <- auth.setUserPassword(userId, password)
      user = LoginUser(userId, sub, login, password)
      _ <- signInAt(cell, s.loginClient, user).retry(Schedule.spaced(200.millis) && Schedule.recurs(50))
    yield user

  /** A sign-in with the login and password at `cell` itself, to its tokens. */
  private def signInAt(
      cell: CellStand.Cell,
      client: CellStand.RegisteredClient,
      user: LoginUser,
      scope: String = "openid",
  ): Task[TokenResult.Success] =
    for
      authorize <- cell.auth.authorize(scope = scope, clientId = Some(client.clientId), redirectUri = Some(client.redirectUri))
        .assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      code <- cell.auth.submitLoginPassword(cookie, user.login, user.password, card.csrf).flatMap(_.assertRedirect)
      tokens <- cell.auth.token(
        code,
        authorize.verifier,
        clientId = Some(client.clientId),
        clientSecret = Some(client.clientSecret),
        redirectUri = Some(client.redirectUri),
      ).success
    yield tokens

  /** What a browser does with the `307` a cell answers a submission with: the same POST, with the same form, at the
    * address it names, through edge, with the handoff cookie that answer set; `cookie` is the conversation cookie the
    * browser holds, when it holds one. */
  private def repeated(sentOn: SubmitResult, form: Map[String, String], cookie: Option[String]): ZIO[E2EConfig & Client, Throwable, SubmitResult] =
    posted(sentOn.location, form, cookie, handoffCookieOf(sentOn.response))

  /** A POST of `form` at `location` through edge, with the cookies the browser holds. */
  private def posted(
      location: String,
      form: Map[String, String],
      cookie: Option[String],
      handoff: Option[String],
  ): ZIO[E2EConfig & Client, Throwable, SubmitResult] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}$location")).mapError(RuntimeException(_))
      body = form.map((name, value) => s"${URLEncoder.encode(name, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}").mkString("&")
      request = Request.post(url, Body.fromString(body)).addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
      response <- client.batched(withCookies(request, cookie, handoff))
    yield SubmitResult(response)

  /** What a browser sends besides its cookies, about as much as a desktop Chrome does: part of the header budget the cookies share. */
  private val BrowserHeaders: List[(String, String)] = List(
    "User-Agent" -> "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept" -> "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    "Accept-Language" -> "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7,kk;q=0.6",
    "Accept-Encoding" -> "gzip, deflate, br, zstd",
    "Origin" -> "https://auth.example.test",
    "Referer" -> "https://auth.example.test/challenge?ui_locale=ru",
    "sec-ch-ua" -> "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
    "sec-ch-ua-mobile" -> "?0",
    "sec-ch-ua-platform" -> "\"macOS\"",
    "Sec-Fetch-Site" -> "same-origin",
    "Sec-Fetch-Mode" -> "navigate",
    "Sec-Fetch-Dest" -> "document",
    "Upgrade-Insecure-Requests" -> "1",
  )

  /** A POST of `form` at `location` through edge with the browser's own cookies as one `Cookie` header and the headers a browser adds to them. */
  private def postedAsBrowser(
      location: String,
      form: Map[String, String],
      cookies: List[(String, String)],
  ): ZIO[E2EConfig & Client, Throwable, SubmitResult] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}$location")).mapError(RuntimeException(_))
      body = form.map((name, value) => s"${URLEncoder.encode(name, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}").mkString("&")
      request = Request.post(url, Body.fromString(body))
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
        .addHeaders(zio.http.Headers(BrowserHeaders.map((name, value) => Header.Custom(name, value))))
        .addHeader(Header.Custom("Cookie", cookies.map((name, value) => s"$name=$value").mkString("; ")))
      response <- client.batched(request)
    yield SubmitResult(response)

  /** The sign-in of `user` typed at cell 1 with the largest `claims` request, in steps of 50 characters down from `from`, whose seal fits the cookie: the
    * conversation cookie of cell 1, the card, the answer and the seal the answer set. A request too large to be sealed leaves the conversation where it
    * is and sets no handoff cookie ([[CellHandoff.MaxLength]]). */
  private def nearTheCap(
      front: CellStand.Cell,
      client: CellStand.RegisteredClient,
      user: LoginUser,
      from: Int,
  ): Task[(String, ChallengeResult, SubmitResult, String)] =
    for
      authorize <- front.auth.authorize(
        clientId = Some(client.clientId),
        redirectUri = Some(client.redirectUri),
        claims = Some(largeClaims(from)),
      ).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      typed <- front.auth.submitLoginPassword(cookie, user.login, user.password, card.csrf)
      found <- handoffCookieOf(typed.response) match
        case Some(seal) => ZIO.succeed((cookie, card, typed, seal))
        case None if from > 500 => nearTheCap(front, client, user, from - 50)
        case None => ZIO.fail(RuntimeException(s"no request was handed over, down to 500 characters of claims: ${typed.response.status}"))
    yield found

  /** The first page of a sign-in with the login client through edge: placed in cell 1, on the credential card. */
  private def placed(front: CellStand.Cell, client: CellStand.RegisteredClient): Task[(AuthorizeResult, String, ChallengeResult)] =
    for
      authorize <- front.auth.authorize(clientId = Some(client.clientId), redirectUri = Some(client.redirectUri)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
    yield (authorize, cookie, card)

  /** A browser's sign-in at `cell` with a login and a password: the session cookie it was given, and what the code it ended in issued. */
  private case class BrowserSession(cookie: String, tokens: TokenResult.Success, idToken: String, claims: Json.Obj):
    def sid: Option[String] = claims.str("sid")

  private def browserSignIn(
      cell: CellStand.Cell,
      client: CellStand.RegisteredClient,
      user: LoginUser,
      scope: String = "openid",
  ): Task[BrowserSession] =
    for
      authorize <- cell.auth.authorize(scope = scope, clientId = Some(client.clientId), redirectUri = Some(client.redirectUri))
        .assertChallengeRedirect
      conversation = authorize.conversationCookie.get
      card <- cell.auth.getChallenge(conversation).assertStep(ConversationStep.Credential)
      submitted <- cell.auth.submitLoginPassword(conversation, user.login, user.password, card.csrf)
      code <- submitted.assertRedirect
      cookie <- ZIO.fromOption(submitted.sessionCookie).orElseFail(RuntimeException(s"${cell.id} set no session cookie"))
      tokens <- cell.auth.token(
        code,
        authorize.verifier,
        clientId = Some(client.clientId),
        clientSecret = Some(client.clientSecret),
        redirectUri = Some(client.redirectUri),
      ).success
      idToken <- ZIO.fromOption(tokens.idToken).orElseFail(RuntimeException("the token response carries no id_token"))
      claims <- segment(idToken, 1)
    yield BrowserSession(cookie, tokens, idToken, claims)

  /** `/authorize` with `prompt=none` and the browser's session cookie, as the browser sends it. */
  private def silently(
      at: CellStand.Cell,
      client: CellStand.RegisteredClient,
      cookie: String,
      extraHeaders: List[(String, String)],
  ): Task[AuthorizeResult] =
    at.auth.authorizeRaw(
      clientId = client.clientId,
      redirectUri = client.redirectUri,
      prompt = Some("none"),
      sessionCookie = Some(cookie),
      extraHeaders = extraHeaders,
    )

  /** The session cookie a response sets, when it sets one that is not the one dropping it. */
  private def sessionCookieSet(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == "__Host-SSO_SESSION" && h.value.content.nonEmpty => h.value.content
    }

  /** The code of the redirect that answers a silent request, exchanged at `cell`. */
  private def exchanged(cell: CellStand.Cell, client: CellStand.RegisteredClient, answer: AuthorizeResult): Task[TokenResult.Success] =
    for
      code <- answer.assertCodeRedirect
      tokens <- cell.auth.token(
        code,
        answer.verifier,
        clientId = Some(client.clientId),
        clientSecret = Some(client.clientSecret),
        redirectUri = Some(client.redirectUri),
      ).success
    yield tokens

  private def codeOf(answer: AuthorizeResult): Option[String] =
    URL.decode(answer.location).toOption.flatMap(_.queryParams.getAll("code").headOption)

  private def errorOf(answer: AuthorizeResult): Option[String] =
    URL.decode(answer.location).toOption.flatMap(_.queryParams.getAll("error").headOption)

  private def sentTo(cell: CellStand.Cell, result: SubmitResult): Boolean =
    result.response.status == Status.TemporaryRedirect && handedTo(cell, result.response)

  /** Asks central to move the user to `cell` and waits, within a bound, until the move is done: central does it in the
    * background, a phase at a time, and the user's record names the cell and the move. */
  private def moved(central: CentralApi, userId: String, cell: String): Task[Json.Obj] =
    for
      started <- central.post("/users/move", Json.Obj("userId" -> Json.Str(userId), "cell" -> Json.Str(cell)))
      _ <- ZIO.fail(RuntimeException(s"central did not start the move: ${started.status} ${started.body}"))
        .unless(started.status == Status.Accepted)
      record <- central.get("/users", "id" -> userId).flatMap(_.items("users")).map(_.headOption)
        .repeat(
          Schedule.recurUntil[Option[Json.Obj]](_.exists(user =>
            user.str("cell").contains(cell) && user.get("move").flatMap(_.asObject).flatMap(_.str("phase")).contains("done"),
          )) && Schedule.spaced(500.millis) && Schedule.recurs(120),
        ).map(_._1)
      user <- ZIO.fromOption(record).orElseFail(RuntimeException("central lost the user"))
      _ <- ZIO.fail(RuntimeException(s"the move did not finish within a minute: ${user.toJson}"))
        .unless(user.get("move").flatMap(_.asObject).flatMap(_.str("phase")).contains("done"))
    yield user

  /** What the topology says of a cell. */
  private def cellOfTopology(central: CentralApi, id: String): Task[Json.Obj] =
    central.get("/configuration/topology").flatMap(_.items("cells")).flatMap: cells =>
      ZIO.fromOption(cells.find(_.str("id").contains(id))).orElseFail(RuntimeException(s"the topology has no cell $id"))

  /** The audit report of a user, as central serves it (`GET /users/audit`): the first page, which holds all the events of a few sign-ins. */
  private def auditOf(central: CentralApi, userId: java.util.UUID): Task[Json.Obj] =
    central.get("/users/audit", "id" -> userId.toString, "limit" -> "200").flatMap: result =>
      ZIO.fail(RuntimeException(s"central did not serve the audit report: ${result.status} ${result.body}")).unless(result.status == Status.Ok) *>
        result.obj

  /** The report once `ready` holds of it: a cell writes its audit events in the background, so the newest are in the report a moment after the call that made them. */
  private def auditWhen(central: CentralApi, userId: java.util.UUID, what: String)(ready: Json.Obj => Boolean): Task[Json.Obj] =
    auditOf(central, userId).repeat(Schedule.recurUntil[Json.Obj](ready) && Schedule.spaced(500.millis) && Schedule.recurs(40)).map(_._1).flatMap:
      report =>
        ZIO.fail(RuntimeException(s"the report never held $what: ${report.toJson}")).unless(ready(report)).as(report)

  /** The cell of a report by its id. */
  private def reportedCell(report: Json.Obj, id: String): Option[Json.Obj] = report.objs("cells").find(_.str("cell").contains(id))

  /** The instants of a report's events of `kind`, newest first as the report has them. */
  private def instantsOf(report: Json.Obj, kind: String): List[java.time.Instant] =
    report.objs("events").filter(_.str("kind").contains(kind)).flatMap(_.str("at")).map(java.time.Instant.parse(_)).toList

  private def newestFirst(report: Json.Obj): Boolean =
    val all = report.objs("events").flatMap(_.str("at")).map(java.time.Instant.parse(_)).toList
    all == all.sorted.reverse

  private def number(of: Json.Obj, name: String): Option[Long] =
    of.get(name).flatMap(_.asNumber).map(_.value.longValue)

  private case class IdTokenSid(sid: String) derives JsonDecoder

  private case class EnrollmentStart(publicKeyOptions: String, ticket: String) derives JsonDecoder

  /** Enrolls a passkey for `user` at cell 2, with the session of a sign-in there. */
  private def enrollPasskeyAtSecond(s: CellStand, user: LoginUser): Task[TestAuthenticator.Credential] =
    for
      tokens <- signInAt(s.second, s.loginClient, user)
      idToken <- ZIO.fromOption(tokens.idToken).orElseFail(RuntimeException("the token response carries no id_token"))
      claims <- segment(idToken, 1)
      sid <- ZIO.fromOption(claims.str("sid")).orElseFail(RuntimeException("the id_token has no sid"))
      caller = AccountCaller(user.userId, s.loginClient.clientId, sid)
      started <- s.second.auth.startPasskeyEnrollment(caller)
      ceremony <- ZIO.fromEither(started.body.fromJson[EnrollmentStart])
        .mapError(error => RuntimeException(s"unexpected enrollment start [$error]: ${started.body}"))
      credential <- TestAuthenticator.create(ceremony.publicKeyOptions, Flows.passkeyOrigin)
      finished <- s.second.auth.finishPasskeyEnrollment(caller, ceremony.ticket, credential.responseJson, "Cell stand passkey")
      _ <- ZIO.fail(RuntimeException(s"cell 2 did not enroll the passkey: ${finished.status} ${finished.body}")).unless(finished.status.isSuccess)
    yield credential

  // ── the issuer's own endpoints, through edge only (versolauth/versola#547, #1044) ─────────────────────────────────────────────────

  /** The code a sign-in through the issuer's address (edge) ends in, and the verifier it was started with: the browser is placed at the open cell and,
    * for a user of another cell, handed over to it (the POST is repeated where the cell sends it). Nothing here names a cell. */
  private def issuerCode(
      front: CellStand.Cell,
      client: CellStand.RegisteredClient,
      user: LoginUser,
      scope: String,
  ): ZIO[E2EConfig & Client, Throwable, (String, String)] =
    for
      authorize <-
        front.auth.authorize(scope = scope, clientId = Some(client.clientId), redirectUri = Some(client.redirectUri)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      typed <- front.auth.submitLoginPassword(cookie, user.login, user.password, card.csrf)
      form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
      finished <- if handoffCookieOf(typed.response).isDefined then repeated(typed, form, Some(cookie)) else ZIO.succeed(typed)
      code <- finished.assertRedirect
    yield (code, authorize.verifier)

  /** A sign-in through the issuer's address, and the code exchanged at the issuer's address. */
  private def issuerTokens(
      front: CellStand.Cell,
      client: CellStand.RegisteredClient,
      user: LoginUser,
      scope: String = "openid offline_access",
      dpop: Option[DpopProver] = None,
  ): ZIO[E2EConfig & Client, Throwable, TokenResult.Success] =
    issuerCode(front, client, user, scope).flatMap: (code, verifier) =>
      front.auth.token(
        code,
        verifier,
        clientId = Some(client.clientId),
        clientSecret = Some(client.clientSecret),
        redirectUri = Some(client.redirectUri),
        dpop = dpop,
      ).success

  /** A form POST at `base` + `path` with the client's Basic credentials, whatever it is answered: the status and the body as the caller sees them. */
  private def formPosted(
      base: String,
      path: String,
      form: List[(String, String)],
      client: CellStand.RegisteredClient,
      headers: List[(String, String)],
  ): ZIO[Client, Throwable, (Status, String)] =
    for
      http <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"$base$path")).mapError(RuntimeException(_))
      body = form.map((name, value) => s"${URLEncoder.encode(name, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}").mkString("&")
      request = Request.post(url, Body.fromString(body))
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
        .addHeader(Header.Authorization.Basic(client.clientId, client.clientSecret))
        .addHeaders(zio.http.Headers(headers.map((name, value) => Header.Custom(name, value))))
      response <- http.batched(request)
      text <- response.body.asString
    yield (response.status, text)

  /** A sign-in through the issuer's address whose code is exchanged with a DPoP proof (RFC 9449), and the access token it returns. The proof names the
    * issuer as the cells know it: `jwt.issuer` is the same in every cell, and is the staged `auth`'s address in this stand (as the comment of
    * `CellStand.launch` says of the mutual-TLS listener); in a deployment it is the issuer's own address, which is edge's. The request goes through edge. */
  private def issuerBoundToken(
      front: CellStand.Cell,
      client: CellStand.RegisteredClient,
      user: LoginUser,
      prover: DpopProver,
  ): ZIO[E2EConfig & Client, Throwable, String] =
    for
      config <- ZIO.service[E2EConfig]
      (code, verifier) <- issuerCode(front, client, user, "openid offline_access")
      proof <- prover.proof(Method.POST, s"${config.authUrl}/token")
      answered <- formPosted(
        front.url,
        "/token",
        List("grant_type" -> "authorization_code", "code" -> code, "code_verifier" -> verifier, "redirect_uri" -> client.redirectUri),
        client,
        List("DPoP" -> proof),
      )
      _ <- ZIO.fail(RuntimeException(s"the bound exchange was refused: ${answered._1} ${answered._2}")).unless(answered._1 == Status.Ok)
      token <- ZIO.fromOption(answered._2.fromJson[Json.Obj].toOption.flatMap(_.str("access_token"))).orElseFail(RuntimeException("no access token"))
    yield token

  /** `/userinfo` at the issuer's address under the `DPoP` scheme, with a proof that names the issuer (see [[issuerBoundToken]]) and the token. */
  private def issuerUserinfoDpop(
      front: CellStand.Cell,
      accessToken: String,
      prover: DpopProver,
  ): ZIO[E2EConfig & Client, Throwable, (Status, String)] =
    for
      config <- ZIO.service[E2EConfig]
      http <- ZIO.service[Client]
      proof <- prover.proof(Method.GET, s"${config.authUrl}/userinfo", accessToken = Some(accessToken))
      url <- ZIO.fromEither(URL.decode(s"${front.url}/userinfo")).mapError(RuntimeException(_))
      response <- http.batched(
        Request.get(url).addHeader(Header.Authorization.Unparsed("DPoP", accessToken)).addHeader(Header.Custom("DPoP", proof)),
      )
      text <- response.body.asString
    yield (response.status, text)

  private def tokenError(result: TokenResult): Option[String] = result match
    case TokenResult.Failure(_, body) => body.fromJson[Json.Obj].toOption.flatMap(_.str("error"))
    case _: TokenResult.Success => None

  /** `/userinfo` through the issuer until it refuses the token: a revocation reaches the replicas of a cell by notification. */
  private def awaitUserinfoRefused(front: CellStand.Cell, accessToken: String): Task[Status] =
    front.auth.userinfo(accessToken).map(_.response.status)
      .repeat(Schedule.spaced(200.millis) && Schedule.recurUntil[Status](_ == Status.Unauthorized))
      .map(_._2)
      .timeoutFail(RuntimeException("the issuer still honours the access token it was told to revoke"))(15.seconds)

  /** What a client does with its tokens at the issuer's address, for a user of `owner`: exchange a code, rotate, introspect, ask userinfo (Bearer and
    * DPoP), replay and revoke. */
  private def issuerEndpointsOf(owner: CellStand.Cell) =
    for
      s <- stand
      front <- front
      user <- loginUserOf(s, owner)
      client = s.loginClient
      some = (Some(client.clientId), Some(client.clientSecret))
      first <- issuerTokens(front, client, user)
      rt1 <- ZIO.fromOption(first.refreshToken).orElseFail(RuntimeException("the issuer returned no refresh token"))
      firstCell <- cellHeader(first.accessToken)
      second <- front.auth.refresh(rt1, clientId = some._1, clientSecret = some._2).success
      rt2 <- ZIO.fromOption(second.refreshToken).orElseFail(RuntimeException("the rotation returned no refresh token"))
      secondCell <- cellHeader(second.accessToken)
      introspectedRefresh <- front.auth.introspect(rt2, clientId = some._1, clientSecret = some._2).success
      // Access-token introspection is scoped to the resources the caller holds, which a login client does not: what matters here is that the
      // issuer answers as the cell does.
      introspectedAccess <- front.auth.introspect(second.accessToken, clientId = some._1, clientSecret = some._2).success
      atTheCell <- owner.auth.introspect(second.accessToken, clientId = some._1, clientSecret = some._2).success
      info <- front.auth.userinfo(second.accessToken).success
      prover <- DpopProver.make
      bound <- issuerBoundToken(front, client, user, prover)
      boundCnf <- segment(bound, 1).map(_.get("cnf").flatMap(_.asObject).flatMap(_.str("jkt")))
      boundInfo <- issuerUserinfoDpop(front, bound, prover)
      boundWithoutProof <- front.auth.userinfo(bound).map(_.response.status)
      // The first token was rotated away: presenting it again is a replay.
      replayed <- front.auth.refresh(rt1, clientId = some._1, clientSecret = some._2)
      // Revocation, of an access token and of a refresh token, through the issuer.
      third <- issuerTokens(front, client, user)
      rt3 <- ZIO.fromOption(third.refreshToken).orElseFail(RuntimeException("the issuer returned no refresh token"))
      revokedAccess <- front.auth.revoke(third.accessToken, client.clientId, client.clientSecret, tokenTypeHint = Some("access_token"))
      refusedAfterRevoke <- awaitUserinfoRefused(front, third.accessToken)
      revokedRefresh <- front.auth.revoke(rt3, client.clientId, client.clientSecret, tokenTypeHint = Some("refresh_token"))
      refreshAfterRevoke <- front.auth.refresh(rt3, clientId = some._1, clientSecret = some._2)
      introspectedAfterRevoke <- front.auth.introspect(rt3, clientId = some._1, clientSecret = some._2).success
    yield assertTrue(firstCell.contains(owner.id), first.refreshToken.exists(_.startsWith(s"v1.${owner.id}.")))
      .label(
        s"a code exchanged at the issuer: the access token names ${owner.id} in its header, the refresh token carries its routing key: $firstCell ${first.refreshToken}",
      ) &&
      assertTrue(rt2 != rt1, rt2.startsWith(s"v1.${owner.id}."), secondCell.contains(owner.id))
        .label(s"the rotation at the issuer is answered by ${owner.id}: $rt2 $secondCell") &&
      assertTrue(introspectedRefresh.active).label("the refresh token introspects as active at the issuer") &&
      assertTrue(introspectedAccess.active == atTheCell.active)
        .label(s"the issuer introspects the access token as the cell does: ${introspectedAccess.active} against ${atTheCell.active}") &&
      assertTrue(info.sub == user.userId).label(s"userinfo with Bearer at the issuer: ${info.sub}") &&
      assertTrue(boundCnf.contains(prover.jkt), boundInfo._1 == Status.Ok, boundInfo._2.contains(user.userId.toString))
        .label(s"a DPoP-bound token is asked at userinfo with its proof at the issuer: $boundCnf") &&
      assertTrue(boundWithoutProof != Status.Ok).label(s"the bound token is refused at the issuer without a proof: $boundWithoutProof") &&
      assertTrue(tokenError(replayed).contains("invalid_grant"), replayed.response.status == Status.BadRequest)
        .label(s"the old refresh token replayed at the issuer is invalid_grant: ${replayed.response.status}") &&
      assertTrue(revokedAccess.status.isSuccess, refusedAfterRevoke == Status.Unauthorized)
        .label(s"a revoked access token is refused at the issuer: ${revokedAccess.status} then $refusedAfterRevoke") &&
      assertTrue(revokedRefresh.status.isSuccess, tokenError(refreshAfterRevoke).contains("invalid_grant"), !introspectedAfterRevoke.active)
        .label(
          s"a revoked refresh token is invalid_grant and inactive at the issuer: ${revokedRefresh.status} ${tokenError(refreshAfterRevoke)} ${introspectedAfterRevoke.active}",
        )

  /** What the issuer does for a user of `from` who is moved to `to` while a client holds tokens of the cell it left: the client sees none of the move. */
  private def issuerAfterMove(from: CellStand.Cell, to: CellStand.Cell) =
    for
      s <- stand
      central <- ZIO.service[CentralApi]
      front <- front
      user <- loginUserOf(s, from)
      client = s.loginClient
      some = (Some(client.clientId), Some(client.clientSecret))
      held <- issuerTokens(front, client, user)
      rt1 <- ZIO.fromOption(held.refreshToken).orElseFail(RuntimeException("no refresh token"))
      toRevoke <- issuerTokens(front, client, user)
      forIntrospection <- issuerTokens(front, client, user)
      rt3 <- ZIO.fromOption(forIntrospection.refreshToken).orElseFail(RuntimeException("no refresh token"))
      forRevoke <- issuerTokens(front, client, user)
      rt4 <- ZIO.fromOption(forRevoke.refreshToken).orElseFail(RuntimeException("no refresh token"))
      // A code issued before the move and not yet exchanged.
      (code, verifier) <- issuerCode(front, client, user, "openid offline_access")
      _ <- moved(central, user.userId.toString, to.id)
      // Refresh with a token of the cell the user left: the client is answered by the new cell, and nothing of the move is in the answer.
      refreshed <- formPosted(front.url, "/token", List("grant_type" -> "refresh_token", "refresh_token" -> rt1), client, Nil)
      refreshedJson = refreshed._2.fromJson[Json.Obj].toOption
      newRefresh = refreshedJson.flatMap(_.str("refresh_token"))
      newAccess = refreshedJson.flatMap(_.str("access_token"))
      newCell <- ZIO.foreach(newAccess)(cellHeader).map(_.flatten)
      newSub <- ZIO.foreach(newAccess)(subject).map(_.flatten)
      introspected <- front.auth.introspect(rt3, clientId = some._1, clientSecret = some._2).success
      info <- front.auth.userinfo(held.accessToken).map(_.response.status)
      revokedAccess <- front.auth.revoke(toRevoke.accessToken, client.clientId, client.clientSecret, tokenTypeHint = Some("access_token"))
      refusedAfterRevoke <- awaitUserinfoRefused(front, toRevoke.accessToken)
      revokedRefresh <- front.auth.revoke(rt4, client.clientId, client.clientSecret, tokenTypeHint = Some("refresh_token"))
      refreshAfterRevoke <- front.auth.refresh(rt4, clientId = some._1, clientSecret = some._2)
      introspectedAfterRevoke <- front.auth.introspect(rt4, clientId = some._1, clientSecret = some._2).success
      // The code issued before the move, exchanged after it.
      exchanged <- formPosted(
        front.url,
        "/token",
        List(
          "grant_type" -> "authorization_code",
          "code" -> code,
          "code_verifier" -> verifier,
          "redirect_uri" -> client.redirectUri,
        ),
        client,
        Nil,
      )
    yield assertTrue(refreshed._1 == Status.Ok, !refreshed._2.contains("\"cell\""), !refreshed._2.contains("moved"))
      .label(s"refresh at the issuer after the move is answered, with no cell and no 421: ${refreshed._1} ${refreshed._2.take(200)}") &&
      assertTrue(
        newRefresh.exists(_.startsWith(s"v1.${to.id}.")),
        newCell.contains(to.id),
        newSub.contains(user.userId.toString),
      ).label(s"the new tokens name the new cell ${to.id}: $newRefresh $newCell") &&
      assertTrue(introspected.active).label("a refresh token of the old cell introspects as active at the issuer after the move") &&
      assertTrue(info == Status.Ok).label(s"userinfo at the issuer with an access token of the old cell after the move: $info") &&
      assertTrue(revokedAccess.status.isSuccess, refusedAfterRevoke == Status.Unauthorized)
        .label(s"revoke at the issuer after the move: ${revokedAccess.status}, then userinfo $refusedAfterRevoke") &&
      assertTrue(revokedRefresh.status.isSuccess, tokenError(refreshAfterRevoke).contains("invalid_grant"), !introspectedAfterRevoke.active)
        .label(s"a refresh token revoked at the issuer after the move: ${revokedRefresh.status} ${tokenError(refreshAfterRevoke)}") &&
      assertTrue(
        exchanged._1 == Status.BadRequest,
        exchanged._2.contains("invalid_grant"),
        !exchanged._2.contains("\"cell\""),
        !exchanged._2.contains("moved"),
      )
        .label(
          s"a code issued before the move is gone with the user's rows of the cell it left: invalid_grant at the issuer, never a 421 or a cell: ${exchanged._1} ${exchanged._2.take(200)}",
        )

  def spec = suite("Two cells")(
    // The body limit is set by a middleware of the auth application (`RequestBodyLimits`), which a unit spec cannot see wired in: a build that drops it
    // would have every route take a body of any size.
    test("a running auth refuses a request body over 100 KiB with 413 on a route of its own, and takes one under it") {
      for
        s <- stand
        client <- ZIO.service[Client]
        // A refused body is not read to its end, so the cell closes that connection: these two are sent on connections of their own, and not on
        // one the other cases of this suite would be handed next.
        alone = (request: Request) => ZIO.serviceWithZIO[Client](_.batched(request)).provide(Client.default)
        url <- ZIO.fromEither(URL.decode(s"${s.first.url}/token")).mapError(RuntimeException(_))
        form = Header.ContentType(MediaType.application.`x-www-form-urlencoded`)
        over <- alone(Request.post(url, Body.fromString(s"grant_type=authorization_code&code=${"a" * (120 * 1024)}")).addHeader(form))
        // Not declared: a stream of the same size is cut at the limit as well.
        overStreamed <- alone(
          Request.post(
            url,
            Body.fromStreamChunked(ZStream.fromChunk(Chunk.fromArray(s"grant_type=authorization_code&code=${"a" * (120 * 1024)}".getBytes("UTF-8")))),
          )
            .addHeader(form),
        )
        under <- client.batched(Request.post(url, Body.fromString("grant_type=authorization_code&code=not-a-code")).addHeader(form))
      yield assertTrue(over.status == Status.RequestEntityTooLarge).label(s"120 KiB with a declared length: ${over.status}") &&
        assertTrue(over.header(Header.Connection).contains(Header.Connection.Close)).label("the refused request's connection is closed") &&
        assertTrue(overStreamed.status == Status.RequestEntityTooLarge).label(s"120 KiB streamed: ${overStreamed.status}") &&
        assertTrue(under.status != Status.RequestEntityTooLarge).label(s"a small body reaches the route: ${under.status}")
    },
    // The arrival of a moved user takes a larger body than the rest (`UserMoveController.MaxArrivalBody`). The user is given many sign-ins at cell 2, each of
    // which leaves a session and a refresh token in the document that travels; the sign-ins number what the document needs to be over 100 KiB as JSON
    // (a session and a token are about a kilobyte together, their ids being arrays of bytes), which is an estimate and not a measurement.
    test("a user whose data is over 100 KiB moves: the arrival is not cut at the limit of the other routes") {
      val signIns = 200
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        user <- loginUserOfSecond(s)
        issued <- ZIO.foreachPar(1 to signIns)(_ => signInAt(s.second, s.loginClient, user, scope = "openid offline_access"))
          .withParallelism(8)
        oldest <- ZIO.fromOption(issued.headOption.flatMap(_.refreshToken)).orElseFail(RuntimeException("cell 2 issued no refresh token"))
        record <- moved(central, user.userId.toString, s.first.id)
        // The new cell holds the user and takes a refresh token the old cell issued, which came with the document.
        atNew <- s.first.auth.refresh(oldest, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret))
      yield assertTrue(record.str("cell").contains(s.first.id)).label(s"the directory names cell 1: ${record.toJson}") &&
        assertTrue(atNew.isInstanceOf[TokenResult.Success]).label(s"cell 1 takes a refresh token of the move: $atNew")
    },
    test("what a cell issues names that cell, and a value of one cell is nothing to the other") {
      for
        s <- stand
        setup <- s.nextRegistration
        registered <- register(s.second, setup, setup.email.get)
        prefix = s"v1.${s.second.id}."
        cell <- cellHeader(registered.tokens.accessToken)
        userinfo <- s.second.auth.userinfo(registered.tokens.accessToken).success
        sub <- subject(registered.tokens.accessToken)
        // A second sign-in of the same user at cell 2, whose code is shown to cell 1: the other cell has its own
        // database, so the code is one it never issued.
        (authorize, submitted) <- submitCode(s.second, setup, setup.email.get)
        code <- submitted.assertRedirect
        elsewhere <- s.first.auth.token(
          code,
          authorize.verifier,
          clientId = Some(setup.clientId),
          clientSecret = Some(setup.clientSecret),
          redirectUri = Some(setup.redirectUri),
        )
      yield assertTrue(registered.code.startsWith(prefix)).label(s"the code of cell 2 starts with $prefix, got ${registered.code}") &&
        assertTrue(registered.cookie.exists(_.startsWith(prefix))).label("the conversation cookie of cell 2 names it") &&
        assertTrue(cell.contains(s.second.id)).label(s"the access token's header names cell 2, got $cell") &&
        assertTrue(sub.contains(userinfo.sub.toString)).label("cell 2 answers userinfo for its user") &&
        assertTrue(elsewhere.response.status == Status.BadRequest).label(s"cell 1 does not take a code of cell 2: ${elsewhere.response.status}")
    },
    test("an address a user of cell 2 holds does not make a second account in cell 1, and central finds the one user") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        setup <- s.nextRegistration
        email = setup.email.get
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        // The same address at cell 1: the directory answers that cell 2 holds its user, so cell 1 sends no code and
        // creates nothing; it sends the browser to cell 2 (the next case follows it there).
        authorize <- s.first.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
        credential <- s.first.auth.getChallenge(authorize.conversationCookie.get).assertStep(ConversationStep.Credential)
        atOther <- s.first.auth.submitEmail(authorize.conversationCookie.get, email, credential.csrf)
        found <- central.get("/users", "email" -> email).flatMap(_.items("users"))
        // Signing in again at cell 2 is the same user: the claim answered the same id.
        again <- register(s.second, setup, email)
        subAgain <- subject(again.tokens.accessToken)
      yield assertTrue(handedTo(s.second, atOther.response))
        .label(s"cell 1 does not go on with the sign-in but hands it to cell 2: ${atOther.response.status} ${atOther.location}") &&
        assertTrue(
          found.flatMap(_.str("id")) == Chunk.fromIterable(sub),
        ).label(s"central finds one user for the address, the one of cell 2: $found") &&
        assertTrue(subAgain == sub).label("a second sign-in at cell 2 is the same user")
    },
    test("an address nobody holds becomes a user of the cell that took the registration") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        one <- s.nextRegistration
        two <- s.nextRegistration
        atFirst <- register(s.first, one, one.email.get)
        atSecond <- register(s.second, two, two.email.get)
        firstCell <- cellHeader(atFirst.tokens.accessToken)
        secondCell <- cellHeader(atSecond.tokens.accessToken)
        firstSub <- subject(atFirst.tokens.accessToken)
        secondSub <- subject(atSecond.tokens.accessToken)
        foundFirst <- central.get("/users", "email" -> one.email.get).flatMap(_.items("users"))
        foundSecond <- central.get("/users", "email" -> two.email.get).flatMap(_.items("users"))
      yield assertTrue(firstCell.contains(s.first.id), secondCell.contains(s.second.id)) &&
        assertTrue(foundFirst.flatMap(_.str("id")) == Chunk.fromIterable(firstSub)).label("central's directory has the user of cell 1") &&
        assertTrue(foundSecond.flatMap(_.str("id")) == Chunk.fromIterable(secondSub)).label("and the user of cell 2")
    },
    // Phase 2 step 3: central's own directory says which cell holds a user, and its calls about the user go there.
    test("central reads a user of cell 2 from cell 2 and deletes it there, which frees the address") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        setup <- s.nextRegistration
        email = setup.email.get
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        id <- ZIO.fromOption(sub).orElseFail(RuntimeException("the token has no sub"))
        found <- central.get("/users", "id" -> id).flatMap(_.items("users"))
        deleted <- central.delete("/users", "id" -> id)
        after <- central.get("/users", "email" -> email).flatMap(_.items("users"))
        // The account is gone from cell 2 and its address is nobody's: the same address registers as a new user.
        again <- register(s.second, setup, email)
        subAgain <- subject(again.tokens.accessToken)
      yield assertTrue(found.flatMap(_.str("email")) == Chunk(email)).label(s"central shows the address cell 2 holds: $found") &&
        assertTrue(deleted.status.isSuccess).label(s"central deletes the user: ${deleted.status} ${deleted.body}") &&
        assertTrue(after.isEmpty).label("the directory no longer has the address") &&
        assertTrue(subAgain.nonEmpty && subAgain != sub).label("the address registers again as another user")
    },
    // The antifraud policy is central's, one for every cell: each cell copies it on a poll and enforces its copy.
    test("a change of the antifraud settings made in central reaches every cell, which the status of each cell says") {
      // The version of the settings each cell holds, by cell; a cell that did not answer has none.
      def versions(central: CentralApi): Task[Map[String, Option[Long]]] =
        central.get("/antifraud/status").flatMap(_.items("cells")).map: cells =>
          cells.flatMap: cell =>
            cell.str("cell").map: id =>
              id -> cell.get("status").collect { case status: Json.Obj => status }
                .flatMap(_.get("tuning")).collect { case tuning: Json.Obj => tuning }
                .flatMap(_.get("version")).collect { case Json.Num(version) => version.longValue }
          .toMap
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        read <- central.get("/antifraud/settings").flatMap(_.obj)
        settings = Json.Obj(read.fields.filterNot((name, _) => name == "version"))
        // The same settings again: nothing changes for the suite, and the version moves, as with every write.
        written <- central.asAdmin(Operator).put("/antifraud/settings", Json.Obj("settings" -> settings))
        version <- written.obj.map(_.get("version").collect { case Json.Num(version) => version.longValue })
        // Awaited: each instance asks central every `antifraud.tuning.refresh-interval` (5 s) and rereads its copy after.
        reached <- versions(central)
          .repeat(Schedule.spaced(500.millis) *> Schedule.recurUntil[Map[String, Option[Long]]](_.values.forall(_ == version)))
          .timeout(40.seconds)
          .someOrElseZIO(versions(central))
      yield assertTrue(written.status.isSuccess).label(s"central stores the settings: ${written.status} ${written.body}") &&
        assertTrue(version.exists(_ > 0)).label("the write has a version") &&
        assertTrue(reached.keySet == Set(s.first.id, s.second.id)).label(s"the status lists both cells: $reached") &&
        assertTrue(reached.values.forall(_ == version)).label(s"both cells hold version $version: $reached")
    },
    // versolauth/versola#1052: the limits on codes sent are a limit of a cell. The settings are what every cell applies, as they are, and a
    // cell may have an override that central puts into the settings it answers that cell with; the budget is counted in the cell's database.
    test(
      "an override of the SMS limits set for cell 2 is enforced by cell 2 and not by cell 1, survives a restart of cell 2, and goes when it is deleted",
    ) {
      val settings = "/antifraud/settings"
      val cellLimits = "/antifraud/settings/cells"
      // What the cell is given: the least limit the settings accept (a limit of fewer than 20 codes is refused as a mistake).
      val limit = 20
      // The page the conversation is on, as its step says (a page that has no form, the refusal's, has no token to read).
      def stepOf(client: Client, cell: CellStand.Cell, cookie: String): Task[(Option[ConversationStep], String)] =
        client.batched(
          Request.get(s"${cell.url}/challenge").addHeader(Header.Custom("Cookie", s"__Host-SSO_CONVERSATION=$cookie")),
        ).flatMap(_.body.asString).map(html => (ConversationStep.fromHtml(html), html))
      def askForCode(cell: CellStand.Cell, setup: Flows.Setup): ZIO[Client, Throwable, Option[ConversationStep]] =
        for
          client <- ZIO.service[Client]
          authorize <- cell.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
          cookie <- ZIO.fromOption(authorize.conversationCookie).orElseFail(RuntimeException(s"${cell.id} set no conversation cookie"))
          challenge <- cell.auth.getChallenge(cookie)
          _ <- cell.auth.submitPhone(cookie, setup.phone.get, challenge.csrf)
          next <- stepOf(client, cell, cookie)
          _ <-
            ZIO.fail(RuntimeException(s"${cell.id} answered a request for a code with an unknown page: ${next._2.take(500)}")).when(next._1.isEmpty)
        yield next._1
      def refused(step: Option[ConversationStep]) = step.contains(ConversationStep.AccessDenied)
      // Asked until the answer is `wanted` (what an asynchronous copy of central's policy is awaited with), at most `max` times.
      def untilAnswered(
          cell: CellStand.Cell,
          setup: Flows.Setup,
          wanted: Boolean,
          max: Int,
      ): ZIO[Client, Throwable, (Int, Option[ConversationStep])] =
        ZIO.iterate((0, Option.empty[ConversationStep]))(state => state._1 < max && (state._1 == 0 || refused(state._2) != wanted))((n, _) =>
          ZIO.sleep(250.millis).when(n > 0) *> askForCode(cell, setup).map(step => (n + 1, step)),
        )
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        operator = central.asAdmin(Operator)
        read <- central.get(settings).flatMap(_.obj)
        original = Json.Obj(read.fields.filterNot((name, _) => name == "version"))
        // Put back as they were: the stack is shared by the specs of a run, and the next run finds what was there.
        restore = operator.put(settings, Json.Obj("settings" -> original)).ignore *>
          operator.deleteWithBody(cellLimits, Json.Obj("cellId" -> Json.Str(s.second.id))).ignore *>
          operator.post("/antifraud/counters/reset", Json.Obj("scope" -> Json.Str("budget"))).ignore
        result <- (for
          // `shadow` lets every code go out, whatever the limits say; the limits are in force in `enforce`.
          enforced <- operator.patch(settings, Json.Obj("mode" -> Json.Str("enforce")))
          // A budget of nothing sent: whatever an earlier run left in the last hour, in either cell.
          cleared <- operator.post("/antifraud/counters/reset", Json.Obj("scope" -> Json.Str("budget")))
          put <- operator.put(
            cellLimits,
            Json.Obj(
              "cellId" -> Json.Str(s.second.id),
              "limits" -> Json.Obj(
                "smsLimits" -> Json.Obj(
                  "default" -> Json.Obj("sentPerHour" -> Json.Num(limit), "minVolume" -> Json.Num(0), "minConversion" -> Json.Num(0.1)),
                  "byPrefix" -> Json.Obj(),
                ),
              ),
            ),
          )
          listed <- central.get(cellLimits).flatMap(_.obj)
          // Cell 1 was told nothing: the same number, as often, is sent a code every time (cell 1 is the only cell that takes users, so a number
          // nobody holds is registered, and its code sent, here).
          atFirst <- ZIO.foreach(List.range(0, limit + 5))(_ => askForCode(s.first, s.phoneRegistration))
          // A number nobody holds is registered in the cell central names for it, and sent its code there: with cell 2 the only cell that takes
          // users, that is cell 2 whichever cell is asked.
          (askedAtSecond, closedAtSecond, afterRestart, deleted, reopened) <- s.whileOnlySecondTakesUsers(
            for
              // Cell 2 copies the override on its next poll of central and applies it on its next refresh: asked until it refuses a code.
              closing <- untilAnswered(s.second, s.phoneRegistration, wanted = true, max = 200)
              // The budget is the cell's database's: a restart of the process empties no memory that was keeping it.
              _ <- (s.stopSecond *> s.startSecond).foldCauseZIO(cause => s.startSecond *> ZIO.failCause(cause), _ => ZIO.unit)
              afterRestart <- askForCode(s.second, s.phoneRegistration)
              // Taken away: cell 2 applies the settings again, and its next requests go out.
              deleted <- operator.deleteWithBody(cellLimits, Json.Obj("cellId" -> Json.Str(s.second.id)))
              reopening <- untilAnswered(s.second, s.phoneRegistration, wanted = false, max = 200)
            yield (closing._1, closing._2, afterRestart, deleted, reopening._2),
          )
          again <- operator.deleteWithBody(cellLimits, Json.Obj("cellId" -> Json.Str(s.second.id)))
        yield assertTrue(enforced.status.isSuccess).label(s"the settings are put in force: ${enforced.status} ${enforced.body}") &&
          assertTrue(cleared.status.isSuccess).label(s"the budget is cleared: ${cleared.status} ${cleared.body}") &&
          assertTrue(put.status.isSuccess).label(s"central stores the override: ${put.status} ${put.body}") &&
          assertTrue(listed.objs("cells").exists(_.str("cellId").contains(s.second.id))).label(s"the override is listed: $listed") &&
          assertTrue(refused(closedAtSecond)).label(s"cell 2 refuses a code once it has the override ($askedAtSecond requests)") &&
          assertTrue(atFirst.forall(step => !refused(step))).label(s"cell 1 applies the settings, which have no limit: $atFirst") &&
          assertTrue(refused(afterRestart)).label(s"the budget survives the restart of cell 2: $afterRestart") &&
          assertTrue(deleted.status == Status.NoContent).label(s"the override is deleted: ${deleted.status} ${deleted.body}") &&
          assertTrue(!refused(reopened)).label("cell 2 sends codes again once the override is gone") &&
          assertTrue(again.status == Status.NotFound).label(s"a second delete finds none: ${again.status}")).ensuring(restore)
      yield result
    },
    // Phase 2 step 4 (versolauth/versola#1044): the pages of a sign-in behind edge.
    test("through edge a new sign-in is placed and finished at one cell, and a returning browser goes to the cell of its session") {
      for
        s <- stand
        config <- ZIO.service[E2EConfig]
        client <- ZIO.service[Client]
        front <- front
        // A new sign-in, every page of it through edge: placed in the open cell and continued there by the
        // conversation cookie. Its code names the cell it is exchanged at.
        fresh <- s.nextRegistration
        (authorize, submitted) <- submitCode(front, fresh, fresh.email.get)
        placedCode <- submitted.assertRedirect
        placed <- s.first.auth.token(
          placedCode,
          authorize.verifier,
          clientId = Some(fresh.clientId),
          clientSecret = Some(fresh.clientSecret),
          redirectUri = Some(fresh.redirectUri),
        ).success
        placedCell <- cellHeader(placed.accessToken)
        // A user of cell 2, signed in at cell 2 itself: the browser now holds cell 2's session cookie.
        returning <- s.nextRegistration
        (_, atHome) <- submitCode(s.second, returning, returning.email.get)
        session <- ZIO.fromOption(atHome.sessionCookie).orElseFail(RuntimeException("cell 2 set no session cookie"))
        // The same browser comes back through edge: the session cookie's key sends it to cell 2, which knows the
        // session and answers with a code of its own.
        (verifier, challenge) = PkceHelper.generate()
        authorizeUrl <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}/authorize")).mapError(RuntimeException(_))
        resumed <- client.batched(
          Request.get(
            authorizeUrl.addQueryParams(
              List(
                "response_type" -> "code",
                "client_id" -> returning.clientId,
                "redirect_uri" -> returning.redirectUri,
                "scope" -> "openid",
                "state" -> "s",
                "code_challenge" -> challenge,
                "code_challenge_method" -> "S256",
              ).map((name, value) => QueryParams(name -> value)).reduce(_ ++ _),
            ),
          ).addHeader(Header.Custom("Cookie", s"__Host-SSO_SESSION=$session")),
        )
        location = resumed.headers.get("Location").getOrElse("")
        resumedCode <- ZIO.fromOption(URL.decode(location).toOption.flatMap(_.queryParams.getAll("code").headOption))
          .orElseFail(RuntimeException(s"edge did not answer with a code: ${resumed.status} $location"))
        tokens <- s.second.auth.token(
          resumedCode,
          verifier,
          clientId = Some(returning.clientId),
          clientSecret = Some(returning.clientSecret),
          redirectUri = Some(returning.redirectUri),
        ).success
        resumedCell <- cellHeader(tokens.accessToken)
        notServed <- ZIO.foreach(List("users/claims", "token", "userinfo"))(path =>
          client.batched(Request.get(URL.decode(s"${config.edgeUrl}/$path").toOption.get)).map(_.status),
        )
      yield assertTrue(placedCode.startsWith(s"v1.${s.first.id}."), placedCell.contains(s.first.id))
        .label(s"a new sign-in through edge is placed in the open cell: $placedCode") &&
        assertTrue(session.startsWith(s"v1.${s.second.id}.")).label(s"cell 2's session cookie names it: $session") &&
        assertTrue(resumedCode.startsWith(s"v1.${s.second.id}."), resumedCell.contains(s.second.id))
          .label(s"the returning browser was sent to cell 2: $resumedCode") &&
        // The issuer's client endpoints are served by edge since the issuer is one address (`IssuerEndpoints`): `/userinfo` without a token is the cell's
        // own 401, and `/token` is a POST. A path edge does not serve, and a method it does not serve, are still its 404.
        assertTrue(notServed == List(Status.NotFound, Status.NotFound, Status.Unauthorized))
          .label(s"edge serves the issuer's endpoints, and nothing else of the cell's: $notServed")
    },
    // Phase 2 step 5 (versolauth/versola#1046): a sign-in handed to the cell that holds the address.
    test("a user of cell 2 whose sign-in was placed in cell 1 is handed to cell 2 once the address is typed, and finishes there") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistration
        email = setup.email.get
        // The user exists in cell 2.
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        // A new browser, through edge: nothing says who it is, so the sign-in is placed in the open cell, cell 1.
        authorize <- front.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
        firstCookie = authorize.conversationCookie.get
        credential <- front.auth.getChallenge(firstCookie).assertStep(ConversationStep.Credential)
        // The address typed is not cell 1's: it asks the directory and sends the browser on with the sign-in sealed.
        typed <- front.auth.submitEmail(firstCookie, email, credential.csrf)
        handoff = typed.location
        // The browser follows it with the handoff cookie, still holding cell 1's cookie: edge goes by the cell the handoff cookie names.
        taken <- visited(typed.response, Some(firstCookie))
        secondCookie <- ZIO.fromOption(
          taken.headers.getAll(Header.SetCookie).collectFirst {
            case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
          },
        ).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${taken.status}"))
        // Cell 2 knows the user: the address is not asked again, the browser is at the code step.
        otp <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Otp)
        code <- front.auth.submitOtp(secondCookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(setup.clientId),
          clientSecret = Some(setup.clientSecret),
          redirectUri = Some(setup.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
      yield assertTrue(firstCookie.startsWith(s"v1.${s.first.id}.")).label(s"the sign-in was placed in cell 1: $firstCookie") &&
        assertTrue(typed.response.status == Status.SeeOther, handedTo(s.second, typed.response))
          .label(s"cell 1 hands the sign-in to cell 2: ${typed.response.status} $handoff") &&
        bareLocation(typed.response, "/challenge/handoff") &&
        handoffCookieIssued(typed.response, s.second) &&
        assertTrue(!handoff.contains(email.takeWhile(_ != '@'))).label("the address is not in the URL of the handoff") &&
        assertTrue(handoffCookieExpired(taken)).label(s"cell 2 expires the handoff cookie on its answer: ${setCookieLines(taken).map(_.take(60))}") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), code.startsWith(s"v1.${s.second.id}."))
          .label(s"the sign-in continues and finishes in cell 2: $secondCookie $code") &&
        assertTrue(subAgain == sub).label("as the user cell 2 holds, with the PKCE of the request that was placed in cell 1")
    },
    // The key a cell seals a hand-over with is replaced on request (versolauth/versola#557): central makes a new one and deletes the old at once, and
    // nothing tells the cells: every cell polls the cells sync, every `cells-refresh-interval` (15 seconds unless the cell's config says otherwise,
    // and the stand's generated configs do not). So the test waits for the poll, which is what the operator waits for, and no more than one
    // interval and a margin: until then a seal made by cell 1 is signed with the key that is gone and is refused.
    test(
      "a cell's handoff key replaced on request: its next seal names the new key and is taken by the other cell, and a seal of the old key is not",
    ) {
      for
        s <- stand
        front <- front
        central <- ZIO.service[CentralApi]
        setup <- s.nextRegistration
        email = setup.email.get
        // The user exists in cell 2.
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        // A sign-in handed over under the key cell 1 has now: which key signed the seal is in its header, and the seal is kept unspent.
        (_, _, before) <- typedAt(front, setup, email)
        oldSeal <-
          ZIO.fromOption(handoffCookieOf(before.response)).orElseFail(RuntimeException(s"cell 1 set no handoff cookie: ${before.response.status}"))
        rotated <- central.post("/configuration/cells/handoff-key/rotate", Json.Obj("cellId" -> Json.Str(s.first.id)))
        newKeyId <- rotated.obj.map(_.str("keyId"))
        rotatedAt <- Clock.instant
        // Polled, not slept for: a sign-in is typed at cell 1 once a second until the seal it hands over is signed with the new key.
        attempt = typedAt(front, setup, email).map: typedOnce =>
          (typedOnce, handoffCookieOf(typedOnce._3.response))
        polled <- attempt
          .repeat(
            Schedule.recurUntil[((AuthorizeResult, String, SubmitResult), Option[String])](_._2.flatMap(kidOf) == newKeyId) &&
              Schedule.spaced(1.second),
          )
          .timeout(CellsRefreshInterval + RefreshMargin)
          .someOrFail(RuntimeException(s"cell 1 still signed with the old key $CellsRefreshInterval and $RefreshMargin after the key was replaced"))
        appliedAt <- Clock.instant
        ((authorize, firstCookie, typed), signed, _) = polled
        newSeal <- ZIO.fromOption(signed).orElseFail(RuntimeException(s"cell 1 set no handoff cookie: ${typed.response.status}"))
        taken <- visited(typed.response, Some(firstCookie))
        secondCookie <- ZIO.fromOption(conversationCookieOf(taken)).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${taken.status}"))
        otp <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Otp)
        code <- front.auth.submitOtp(secondCookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(setup.clientId),
          clientSecret = Some(setup.clientSecret),
          redirectUri = Some(setup.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
        // The seal made under the old key, kept from before: the key is gone from the cells' lists, so it is not taken. Cell 2 counts why it refused
        // it: `forged` (a signature none of the keys it knows made), and not `expired`, which a seal that waited too long would be. The seal is a
        // minute long and was made before the key was replaced, which is within the poll above and the sign-in after it.
        forgedBefore <- refusedHandoffs(front, "forged")
        expiredBefore <- refusedHandoffs(front, "expired")
        refused <- got(before.location, None, Some(oldSeal))
        forgedAfter <- refusedHandoffsAfter(front, "forged", forgedBefore)
        expiredAfter <- refusedHandoffs(front, "expired")
        refusedPage <- expiredPage(refused, ofClient = false)
      yield assertTrue(rotated.status == Status.Ok).label(s"central replaces the key: ${rotated.status} ${rotated.body}") &&
        assertTrue(
          newKeyId.exists(_.nonEmpty),
          !rotated.body.contains("privateKey"),
        ).label(s"and answers the id of the new key only: ${rotated.body}") &&
        assertTrue(java.time.Duration.between(rotatedAt, appliedAt).compareTo(CellsRefreshInterval + RefreshMargin) <= 0)
          .label(s"the new key was in use within the refresh interval and a margin: $rotatedAt to $appliedAt") &&
        assertTrue(kidOf(oldSeal).exists(_.nonEmpty), kidOf(newSeal) == newKeyId, kidOf(oldSeal) != kidOf(newSeal))
          .label(s"the kid in the header of the seal changed: ${kidOf(oldSeal)} then ${kidOf(newSeal)}, central named $newKeyId") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), code.startsWith(s"v1.${s.second.id}."))
          .label(s"cell 2 takes the seal made under the new key and the sign-in finishes there: $secondCookie $code") &&
        assertTrue(subAgain == sub).label("as the user cell 2 holds") &&
        refusedPage.label(
          "a seal made under the replaced key is refused with the page of a sign-in that cannot go on, with nothing of a client: the browser holds no conversation to take it from",
        ) &&
        assertTrue(forgedAfter == forgedBefore + 1, expiredAfter == expiredBefore)
          .label(s"as forged, and not as expired: forged $forgedBefore to $forgedAfter, expired $expiredBefore to $expiredAfter")
    },
    test("a seal is taken once, a refresh after it goes back to the conversation, and the old shape in the URL is dead") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistration
        email = setup.email.get
        _ <- register(s.second, setup, email)
        (_, firstCookie, typed) <- typedAt(front, setup, email)
        seal <-
          ZIO.fromOption(handoffCookieOf(typed.response)).orElseFail(RuntimeException(s"cell 1 set no handoff cookie: ${typed.response.status}"))
        taken <- visited(typed.response, Some(firstCookie))
        secondCookie <- ZIO.fromOption(conversationCookieOf(taken)).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${taken.status}"))
        // The same seal a second time, from a browser that holds nothing else: it was spent.
        replayedBefore <- refusedHandoffs(front, "replayed")
        replayed <- got(typed.location, None, Some(seal))
        replayedAfter <- refusedHandoffsAfter(front, "replayed", replayedBefore)
        replayedPage <- expiredPage(replayed, ofClient = true)
        // A refresh of the page after the handoff was taken: the browser holds the conversation of cell 2 and no handoff cookie.
        refreshed <- got(typed.location, Some(secondCookie), None)
        refreshedRegistration <- got("/challenge/registration", Some(secondCookie), None)
        // The seal of a sign-in that was not taken, in the places the old shape carried it.
        (_, _, unspent) <- typedAt(front, setup, email)
        fresh <- ZIO.fromOption(handoffCookieOf(unspent.response)).orElseFail(RuntimeException("cell 1 set no handoff cookie"))
        queryOnly <- got(s"/challenge/handoff?handoff=$fresh", None, None)
        queryWithConversation <- got(s"/challenge/handoff?handoff=$fresh", Some(secondCookie), None)
        registrationQueryOnly <- got(s"/challenge/registration?registration=$fresh", None, None)
        registrationQueryWithConversation <- got(s"/challenge/registration?registration=$fresh", Some(secondCookie), None)
        queryOnlyPage <- expiredPage(queryOnly, ofClient = false)
        registrationQueryOnlyPage <- expiredPage(registrationQueryOnly, ofClient = false)
      yield assertTrue(handoffCookieExpired(taken)).label("the home cell expires the handoff cookie on the answer that takes it") &&
        replayedPage.label(
          "a seal presented twice is refused with the page of a sign-in that cannot go on, as the browser has no conversation to go back to",
        ) &&
        assertTrue(replayedAfter == replayedBefore + 1).label(s"and counted as replayed: $replayedBefore to $replayedAfter") &&
        assertTrue(refreshed.status == Status.SeeOther, refreshed.location == "/challenge")
          .label(s"a refresh of the handoff page lands on the conversation: ${refreshed.status} ${refreshed.location}") &&
        assertTrue(refreshedRegistration.status == Status.SeeOther, refreshedRegistration.location == "/challenge")
          .label(s"the same for the registration page: ${refreshedRegistration.status} ${refreshedRegistration.location}") &&
        queryOnlyPage.label(
          "a seal in the query with no cookie is not taken: it is a seal that is not there, answered with the page of a sign-in that cannot go on and nothing of a client",
        ) &&
        assertTrue(
          queryWithConversation.status == Status.SeeOther,
          queryWithConversation.location == "/challenge",
          conversationCookieOf(queryWithConversation).isEmpty,
        ).label(
          s"with a conversation cookie only it is the fallback and starts nothing: ${queryWithConversation.status} ${queryWithConversation.location}",
        ) &&
        registrationQueryOnlyPage.label("the registration query is dead too, with the same page") &&
        assertTrue(
          registrationQueryWithConversation.status == Status.SeeOther,
          registrationQueryWithConversation.location == "/challenge",
          conversationCookieOf(registrationQueryWithConversation).isEmpty,
        ).label(s"and the fallback starts nothing: ${registrationQueryWithConversation.status} ${registrationQueryWithConversation.location}")
    },
    test("a handoff with a large authorization request goes through edge and finishes, and one over the cap is not handed over") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistration
        email = setup.email.get
        _ <- register(s.second, setup, email)
        // A `claims` request of about 1500 characters (`state` is held to 128): the handoff used to carry it in the URL, where a seal
        // of that size was refused with 414.
        authorize <- front.auth.authorize(
          clientId = Some(setup.clientId),
          redirectUri = Some(setup.redirectUri),
          claims = Some(largeClaims(1500)),
        ).assertChallengeRedirect
        firstCookie = authorize.conversationCookie.get
        card <- front.auth.getChallenge(firstCookie).assertStep(ConversationStep.Credential)
        typed <- front.auth.submitEmail(firstCookie, email, card.csrf)
        taken <- visited(typed.response, Some(firstCookie))
        secondCookie <- ZIO.fromOption(conversationCookieOf(taken)).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${taken.status}"))
        otp <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Otp)
        code <- front.auth.submitOtp(secondCookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
        // Over the cap of a cookie (3400 characters of value): nothing is sent and the conversation stays.
        large <- front.auth.authorize(
          clientId = Some(setup.clientId),
          redirectUri = Some(setup.redirectUri),
          claims = Some(largeClaims(3000)),
        ).assertChallengeRedirect
        largeCookie = large.conversationCookie.get
        largeCard <- front.auth.getChallenge(largeCookie).assertStep(ConversationStep.Credential)
        refused <- front.auth.submitEmail(largeCookie, email, largeCard.csrf)
        kept <- front.auth.getChallenge(largeCookie).assertStep(ConversationStep.Credential)
      yield assertTrue(handedTo(s.second, typed.response), typed.response.status == Status.SeeOther)
        .label(s"a request with claims of 1500 characters is handed to cell 2: ${typed.response.status} ${typed.location}") &&
        bareLocation(typed.response, "/challenge/handoff") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}.")).label(s"and the sign-in finishes in cell 2: $code") &&
        assertTrue(handoffCookieOf(refused.response).isEmpty, !refused.location.contains("/challenge/handoff"))
          .label(s"claims of 3000 characters are not handed over: ${refused.response.status} ${refused.location}") &&
        assertTrue(kept.csrf.nonEmpty).label("and the conversation of the first cell is still there to be used")
    },
    // The home cell is sent the handoff cookie (up to 3400 characters) with every other cookie the browser holds for the issuer, and edge and auth read a request
    // header block of at most 8192 bytes (zio-http's default). A browser that holds a session in cell 1, its device cookie and an edge session is the worst the
    // stand can make: if the seal near the cap is not taken, the sizes are in the label and no limit is raised for it.
    test("a submission handed over with a seal near the cap, from a browser that holds its other cookies too, is taken through edge") {
      for
        s <- stand
        front <- front
        // A browser with a session in cell 1: its cookie, the device cookie that sign-in gave it, and an edge session made of a token of it.
        first <- s.nextRegistration
        (authorized, signedIn) <- submitCode(s.first, first, first.email.get)
        session <- ZIO.fromOption(signedIn.sessionCookie).orElseFail(RuntimeException("cell 1 set no session cookie"))
        firstCode <- signedIn.assertRedirect
        held <- s.first.auth.token(
          firstCode,
          authorized.verifier,
          clientId = Some(first.clientId),
          clientSecret = Some(first.clientSecret),
          redirectUri = Some(first.redirectUri),
        ).success
        device <- ZIO.fromOption(deviceCookieOf(signedIn.response)).orElseFail(RuntimeException("cell 1 set no device cookie"))
        user <- loginUserOfSecond(s)
        (firstCookie, card, typed, seal) <- nearTheCap(front, s.loginClient, user, from = 2400)
        cookies = List(
          "__Host-SSO_CONVERSATION" -> firstCookie,
          HandoffCookie -> seal,
          "__Host-SSO_SESSION" -> session,
          "__Host-SSO_USER_AGENT_ID" -> device,
          "EDGE_SESSION" -> s"e2e-cell-stand:${held.accessToken}",
        )
        sizes = cookies.map((name, value) => s"$name=${name.length + 1 + value.length}").mkString(", ")
        headerBytes = cookies.map((name, value) => name.length + 1 + value.length).sum + 2 * (cookies.size - 1) +
          BrowserHeaders.map((name, value) => name.length + 2 + value.length + 2).sum
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        finished <- postedAsBrowser(typed.location, form, cookies)
        code <- finished.assertRedirect
      yield assertTrue(sentTo(s.second, typed)).label(s"handed to cell 2: ${typed.response.status} ${typed.location}") &&
        assertTrue(seal.length >= 3150, seal.length <= 3400).label(s"the seal is close to the cap: ${seal.length} of 3400 characters") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."))
          .label(
            s"cell 2 took it and finished the sign-in, with about $headerBytes bytes of cookies and browser headers (cookie sizes: $sizes): ${finished.response.status}",
          )
    },
    test("a handed-over sign-in lands on the first factor of the client's flow: a password, where the flow asks for one first") {
      for
        s <- stand
        auth <- ZIO.service[OAuthClient]
        front <- front
        setup <- s.nextRegistration
        email = setup.email.get
        password = "Cell-Stand-Pass-1!"
        // A user of cell 2, with a password an administrator set: central sets it in the cell that holds the user.
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        userId <- ZIO.fromOption(sub).mapBoth(_ => RuntimeException("the token has no sub"), java.util.UUID.fromString)
        _ <- auth.setUserPassword(userId, password)
        // Through edge with the client whose flow is an email and then a password: placed in cell 1.
        pw = s.passwordClient
        authorize <- front.auth.authorize(clientId = Some(pw.clientId), redirectUri = Some(pw.redirectUri)).assertChallengeRedirect
        firstCookie = authorize.conversationCookie.get
        credential <- front.auth.getChallenge(firstCookie).assertStep(ConversationStep.Credential)
        typed <- front.auth.submitEmail(firstCookie, email, credential.csrf)
        taken <- visited(typed.response, Some(firstCookie))
        secondCookie <- ZIO.fromOption(
          taken.headers.getAll(Header.SetCookie).collectFirst {
            case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
          },
        ).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${taken.status} ${typed.location}"))
        // Cell 2 asks for what its flow asks first: the password, with no code in between and the address not asked again.
        step <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Password)
        code <- front.auth.submitPassword(secondCookie, password, step.csrf).flatMap(_.assertRedirect)
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(pw.clientId),
          clientSecret = Some(pw.clientSecret),
          redirectUri = Some(pw.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
      yield assertTrue(firstCookie.startsWith(s"v1.${s.first.id}."), handedTo(s.second, typed.response))
        .label(s"placed in cell 1 and handed to cell 2: ${typed.location}") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), code.startsWith(s"v1.${s.second.id}."))
          .label("the password was asked and checked in cell 2") &&
        assertTrue(subAgain == sub).label("and the sign-in is the user cell 2 holds")
    },
    test("a request with a login_hint of a user of cell 2, placed in cell 1, is answered with the redirect to cell 2 and goes on there") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistration
        email = setup.email.get
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        // No address is typed: the client names it. The request is placed in cell 1, which does not hold it.
        hinted <- front.auth.authorizeRaw(clientId = setup.clientId, redirectUri = setup.redirectUri, loginHint = Some(email))
        taken <- visited(hinted.response, None)
        secondCookie <- ZIO.fromOption(
          taken.headers.getAll(Header.SetCookie).collectFirst {
            case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
          },
        ).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${taken.status} ${hinted.location}"))
        otp <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Otp)
        code <- front.auth.submitOtp(secondCookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
        tokens <- s.second.auth.token(
          code,
          hinted.verifier,
          clientId = Some(setup.clientId),
          clientSecret = Some(setup.clientSecret),
          redirectUri = Some(setup.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
      yield assertTrue(hinted.response.status == Status.SeeOther, handedTo(s.second, hinted.response))
        .label(s"cell 1 answers the request itself with the redirect to cell 2: ${hinted.response.status} ${hinted.location}") &&
        bareLocation(hinted.response, "/challenge/handoff") &&
        handoffCookieIssued(hinted.response, s.second) &&
        assertTrue(handoffCookieExpired(taken)).label("cell 2 expires the handoff cookie on its answer") &&
        assertTrue(hinted.conversationCookie.isEmpty).label("and sets no cookie of a conversation that is over") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), subAgain == sub).label("the sign-in goes on and finishes in cell 2")
    },
    // versolauth/versola#1052: an address nobody holds belongs to a cell too, chosen by central, so that being sent on
    // does not say that an address is registered.
    test("an address nobody holds is sent to the cell central names for it from either cell, and registers there; held or not looks the same") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistration
        emails <- ZIO.foreach(List.range(0, 12))(_ => CentralApi.email("placed"))
        // Typed at one cell: on with the sign-in there (the address is that cell's), or sent to the other.
        typedAt = (cell: CellStand.Cell, email: String) =>
          for
            authorize <- cell.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
            cookie = authorize.conversationCookie.get
            card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
            typed <- cell.auth.submitEmail(cookie, email, card.csrf)
          yield (authorize, typed)
        cellFor = (asked: CellStand.Cell, other: CellStand.Cell, typed: SubmitResult) =>
          if handedTo(other, typed.response) then other.id else asked.id
        result <- s.whileSecondTakesUsers:
          for
            // Every address, asked at both cells, before anybody holds it.
            placed <- ZIO.foreach(emails): email =>
              for
                (_, atFirst) <- typedAt(s.first, email)
                (_, atSecond) <- typedAt(s.second, email)
              yield (
                email,
                cellFor(s.first, s.second, atFirst),
                cellFor(s.second, s.first, atSecond),
                atFirst.response.status,
                atSecond.response.status,
              )
            // One that central gave to cell 2: typed in cell 1, it is sent on and the registration is made in cell 2.
            (email, _, _, _, _) <- ZIO.fromOption(placed.find(_._2 == s.second.id))
              .orElseFail(RuntimeException(s"none of ${emails.size} addresses was placed in cell 2: $placed"))
            (authorize, typed) <- typedAt(s.first, email)
            taken <- visited(typed.response, None)
            secondCookie <- ZIO.fromOption(
              taken.headers.getAll(Header.SetCookie).collectFirst {
                case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
              },
            ).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${taken.status} ${typed.location}"))
            otp <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Otp)
            code <- front.auth.submitOtp(secondCookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
            tokens <- s.second.auth.token(
              code,
              authorize.verifier,
              clientId = Some(setup.clientId),
              clientSecret = Some(setup.clientSecret),
              redirectUri = Some(setup.redirectUri),
            ).success
            registeredIn <- cellHeader(tokens.accessToken)
            // The same address again, now that cell 2 holds it: cell 1 answers exactly as it did when nobody held it.
            (_, again) <- typedAt(s.first, email)
          yield (placed, typed, code, registeredIn, again)
        (placed, typed, code, registeredIn, again) = result
      yield assertTrue(placed.forall((_, first, second, _, _) => first == second))
        .label(s"both cells name the same cell for an address: ${placed.map(p => (p._2, p._3))}") &&
        assertTrue(placed.map(_._2).toSet == Set(s.first.id, s.second.id)).label("and over a dozen addresses both cells are named") &&
        assertTrue(placed.forall((_, _, _, first, second) => first == Status.SeeOther && second == Status.SeeOther))
          .label("each answer is the same 303, whichever it is") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), registeredIn.contains(s.second.id))
          .label(s"the registration was made in the cell central named: $code") &&
        assertTrue(shapeOf(again) == shapeOf(typed))
          .label(s"held or not, cell 1 answers alike: ${shapeOf(typed)} then ${shapeOf(again)}")
    },
    // versolauth/versola#1052: a cell that does not take users is sent a held address and an unheld one alike, and a registration
    // that is verified there is made in a cell that does.
    test("a closed cell is sent a held address and an unheld one alike, and an unheld one registers in the open cell") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        front <- front
        heldSetup <- s.nextRegistration
        setup <- s.nextRegistration
        heldEmail = heldSetup.email.get
        // A user of cell 2, made while it takes users.
        _ <- register(s.second, heldSetup, heldEmail)
        result <- s.whileSecondClosedAtFullWeight:
          for
            // (a) the held address, typed in the open cell: sent to cell 2, which holds the user, and shown the code step.
            (_, _, heldTyped) <- typedAt(s.first, heldSetup, heldEmail)
            heldArrived <- visited(heldTyped.response, None)
            heldCookie <- ZIO.fromOption(
              conversationCookieOf(heldArrived),
            ).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${heldArrived.status}"))
            heldStep <- front.auth.getChallenge(heldCookie).assertStep(ConversationStep.Otp)
            // (b) addresses nobody holds, until one is sent to the closed cell: bounded, and a failure says how many were tried.
            found <- ZIO.iterate((0, Option.empty[(String, AuthorizeResult, SubmitResult)]))(state => state._2.isEmpty && state._1 < 40):
              case (tries, _) =>
                for
                  email <- CentralApi.email("closed")
                  (authorize, _, typed) <- typedAt(s.first, setup, email)
                yield (tries + 1, Option.when(handedTo(s.second, typed.response))((email, authorize, typed)))
            (tries, chosen) = found
            (email, authorize, typed) <- ZIO.fromOption(chosen)
              .orElseFail(RuntimeException(s"none of $tries unheld addresses was sent to the closed cell"))
            arrived <- visited(typed.response, None)
            cookie <-
              ZIO.fromOption(conversationCookieOf(arrived)).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${arrived.status}"))
            step <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Otp)
            // The code is typed in the closed cell, which refuses to register and hands the verified registration to the open one.
            typedCode <- front.auth.submitOtp(cookie, fixedOtp, step.csrf)
            registration <- visited(typedCode.response, Some(cookie))
            code <- SubmitResult(registration).assertRedirect
            tokens <- s.first.auth.token(
              code,
              authorize.verifier,
              clientId = Some(setup.clientId),
              clientSecret = Some(setup.clientSecret),
              redirectUri = Some(setup.redirectUri),
            ).success
            issuedBy <- cellHeader(tokens.accessToken)
            sub <- subject(tokens.accessToken)
            inDirectory <- central.get("/users", "email" -> email).flatMap(_.items("users"))
            // The same address again: the closed cell sends it straight to the open cell, and the open cell asks for its code itself.
            (_, _, atClosed) <- typedAt(s.second, setup, email)
            (_, againCookie, atOpen) <- typedAt(s.first, setup, email)
            againStep <- s.first.auth.getChallenge(againCookie).assertStep(ConversationStep.Otp)
          yield (tries, heldTyped, heldStep, typed, step, typedCode, code, issuedBy, sub, inDirectory, atClosed, atOpen, againStep)
        (tries, heldTyped, heldStep, typed, step, typedCode, code, issuedBy, sub, inDirectory, atClosed, atOpen, againStep) = result
      yield assertTrue(handedTo(s.second, heldTyped.response), handedTo(s.second, typed.response))
        .label(s"a held address and an unheld one are both sent to the closed cell (after $tries tries): ${heldTyped.location} ${typed.location}") &&
        assertTrue(shapeOf(heldTyped) == shapeOf(typed))
          .label(s"and the answer to either has the same shape: ${shapeOf(heldTyped)} and ${shapeOf(typed)}") &&
        assertTrue(heldStep.getClass == step.getClass).label("both are shown the code step") &&
        assertTrue(registrationHandedTo(s.first, typedCode.response), typedCode.response.status == Status.SeeOther)
          .label(s"the code verified in the closed cell is handed to the open one: ${typedCode.response.status} ${typedCode.location}") &&
        bareLocation(typedCode.response, "/challenge/registration") &&
        handoffCookieIssued(typedCode.response, s.first) &&
        assertTrue(code.startsWith(s"v1.${s.first.id}."), issuedBy.contains(s.first.id))
          .label(s"the tokens are issued in the open cell: $code $issuedBy") &&
        assertTrue(inDirectory.flatMap(_.str("cell")) == Chunk(s.first.id), inDirectory.flatMap(_.str("id")) == Chunk.fromIterable(sub))
          .label(s"the directory says the user is the open cell's: $inDirectory") &&
        assertTrue(handedTo(
          s.first,
          atClosed.response,
        )).label(s"a second sign-in with the address goes from the closed cell straight to the open one: ${atClosed.location}") &&
        assertTrue(!atOpen.location.contains("/challenge/handoff"), againStep.csrf.nonEmpty)
          .label(s"and in the open cell it stays and asks for the code: ${atOpen.location}")
    },
    test(
      "a registration handed to a cell creates a user only: an address a user holds by the time the seal is taken is refused, and that user is left as it is",
    ) {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        front <- front
        setup <- s.nextRegistration
        other <- s.nextRegistration
        result <- s.whileSecondClosedAtFullWeight:
          for
            // An address that is sent to the closed cell, whose verified registration it hands to cell 1.
            found <- ZIO.iterate((0, Option.empty[(String, SubmitResult)]))(state => state._2.isEmpty && state._1 < 40):
              case (tries, _) =>
                for
                  email <- CentralApi.email("handed")
                  (_, _, typed) <- typedAt(s.first, setup, email)
                yield (tries + 1, Option.when(handedTo(s.second, typed.response))((email, typed)))
            (tries, chosen) = found
            (email, typed) <- ZIO.fromOption(chosen).orElseFail(RuntimeException(s"none of $tries unheld addresses was sent to the closed cell"))
            arrived <- visited(typed.response, None)
            cookie <-
              ZIO.fromOption(conversationCookieOf(arrived)).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${arrived.status}"))
            step <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Otp)
            typedCode <- front.auth.submitOtp(cookie, fixedOtp, step.csrf)
            // The registration is sealed by cell 2 and waits in the browser; meanwhile another browser registers the same address at cell 1.
            holder <- register(s.first, other, email)
            holderSub <- subject(holder.tokens.accessToken)
            // The seal is taken now: the address is held.
            refused <- visited(typedCode.response, Some(cookie))
            afterwards <- central.get("/users", "email" -> email).flatMap(_.items("users"))
          yield (tries, typedCode, refused, holderSub, afterwards)
        (tries, typedCode, refused, holderSub, afterwards) = result
      yield assertTrue(registrationHandedTo(s.first, typedCode.response))
        .label(s"cell 2 handed the verified registration to cell 1 (after $tries tries): ${typedCode.location}") &&
        assertTrue(!refused.location.contains("code="), !refused.location.startsWith(setup.redirectUri))
          .label(s"cell 1 refuses it: no authorization code is issued: ${refused.status} ${refused.location}") &&
        assertTrue(afterwards.flatMap(_.str("id")) == Chunk.fromIterable(holderSub))
          .label(s"the address is still the one user that registered it: $afterwards")
    },
    // versolauth/versola#1048: what names the user only when it is submitted is repeated in the cell that holds the user.
    test("a login and password typed where the sign-in was placed are checked in the cell that holds the user, once, and not asked twice") {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        // A new browser through edge: placed in cell 1, which does not hold the login.
        (authorize, firstCookie, card) <- placed(front, s.loginClient)
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        typed <- front.auth.submitLoginPassword(firstCookie, user.login, user.password, card.csrf)
        // The browser repeats the POST where it was sent, still holding cell 1's cookie: cell 2 checks it and finishes.
        finished <- repeated(typed, form, Some(firstCookie))
        code <- finished.assertRedirect
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(s.loginClient.clientId),
          clientSecret = Some(s.loginClient.clientSecret),
          redirectUri = Some(s.loginClient.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
        // The same request a second time: the seal was taken.
        again <- repeated(typed, form, Some(firstCookie))
        againPage <- expiredPage(again.response, ofClient = true)
      yield assertTrue(firstCookie.startsWith(s"v1.${s.first.id}.")).label(s"the sign-in was placed in cell 1: $firstCookie") &&
        assertTrue(sentTo(s.second, typed)).label(s"cell 1 has the browser repeat the POST at cell 2: ${typed.response.status} ${typed.location}") &&
        bareLocation(typed.response, "/challenge/handoff") &&
        handoffCookieIssued(typed.response, s.second) &&
        assertTrue(
          !setCookieLines(typed.response).exists(_.startsWith("__Host-SSO_CONVERSATION=")),
        ).label("the conversation cookie of cell 1 is left alone: the seal is bound to it") &&
        assertTrue(handoffCookieExpired(finished.response)).label("cell 2 expires the handoff cookie on its answer") &&
        assertTrue(!typed.location.contains(user.login), !typed.location.contains(user.password))
          .label("neither the login nor the password is in the address") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), subAgain == user.sub)
          .label(s"cell 2 signed its user in, with the PKCE of the request placed in cell 1: $code") &&
        againPage.label("a seal is taken once: the second time is the page of a sign-in that cannot go on")
    },
    // The bootstrap administrator is made by the configured auth only: a further cell that made one too would check the password against it
    // and refuse, never asking central where the administrator lives.
    test("the administrator signs in from either cell: a sign-in placed in the cell that does not hold them is handed over") {
      def typedAtCell(cell: CellStand.Cell, client: CellStand.RegisteredClient, config: E2EConfig) =
        for
          authorize <- cell.auth.authorize(clientId = Some(client.clientId), redirectUri = Some(client.redirectUri)).assertChallengeRedirect
          cookie = authorize.conversationCookie.get
          card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
          typed <- cell.auth.submitLoginPassword(cookie, config.adminLogin, config.adminPassword, card.csrf)
        yield (cookie, typed)
      for
        s <- stand
        config <- ZIO.service[E2EConfig]
        // Placed in cell 2, which does not hold the administrator (central seeds it in the cell of the configured auth, cell 1).
        (cookie, atSecond) <- typedAtCell(s.second, s.loginClient, config)
        form = Map("login" -> config.adminLogin, "password" -> config.adminPassword)
        // The browser repeats the POST at cell 1, which holds the administrator, and is not sent on again.
        atFirst <- repeated(atSecond, form, Some(cookie))
        // Placed in cell 1, the administrator's own cell: nothing to hand over.
        (_, direct) <- typedAtCell(s.first, s.loginClient, config)
      yield assertTrue(sentTo(s.first, atSecond)).label(
        s"cell 2 hands the sign-in to cell 1: ${atSecond.response.status} ${atSecond.location}",
      ) &&
        assertTrue(!sentTo(s.second, atFirst), !sentTo(s.first, atFirst))
          .label(s"cell 1 answers it itself: ${atFirst.response.status} ${atFirst.location}") &&
        assertTrue(!sentTo(s.second, direct)).label(s"placed in cell 1 it is not handed to cell 2: ${direct.response.status} ${direct.location}")
    },
    test("a submission handed over is refused without the cookie of the browser it was made in, and that does not spend it") {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        (_, firstCookie, card) <- placed(front, s.loginClient)
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        typed <- front.auth.submitLoginPassword(firstCookie, user.login, user.password, card.csrf)
        // Posted with the handoff cookie from somewhere that holds no conversation, and from a browser that holds another one.
        bare <- repeated(typed, form, None)
        (_, otherCookie, _) <- placed(front, s.loginClient)
        other <- repeated(typed, form, Some(otherCookie))
        // Posted with no handoff cookie at all, with and without a conversation cookie.
        unsealed <- posted(typed.location, form, Some(firstCookie), None)
        nothing <- posted(typed.location, form, None, None)
        // Followed as a link, without the handoff cookie: there is no submission to check, and the browser's own conversation goes on.
        followed <- got(typed.location, Some(firstCookie), None)
        // The browser it was made in is still served.
        finished <- repeated(typed, form, Some(firstCookie))
        code <- finished.assertRedirect
        barePage <- expiredPage(bare.response, ofClient = true)
        otherPage <- expiredPage(other.response, ofClient = true)
        unsealedPage <- expiredPage(unsealed.response, ofClient = true)
        nothingPage <- expiredPage(nothing.response, ofClient = false)
      yield assertTrue(sentTo(s.second, typed)).label(s"handed to cell 2: ${typed.response.status} ${typed.location}") &&
        // An honest browser that lost the first cell's cookie gets the page (the seal was opened, so its client is known). With no seal, the client is
        // known only from the browser's own conversation cookie, which every cell verifies: without it the page is the generic one.
        barePage.label("no cookie") &&
        otherPage.label("another conversation's cookie") &&
        unsealedPage.label("no handoff cookie, and the conversation cookie names the client") &&
        nothingPage.label("no cookie at all: the generic page") &&
        assertTrue(followed.status == Status.SeeOther, followed.location == "/challenge")
          .label(s"a GET of it with the conversation cookie only goes back to the conversation: ${followed.status} ${followed.location}") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}.")).label("and the refusals did not spend the seal")
    },
    test("a wrong password for a login of cell 2 and a login nobody holds end the same way: the credential card, no sign-in") {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        // The right login of cell 2 with a wrong password: handed over, and refused there.
        (_, firstCookie, card) <- placed(front, s.loginClient)
        wrong = "Wrong-Pass-9!"
        typed <- front.auth.submitLoginPassword(firstCookie, user.login, wrong, card.csrf)
        refused <- repeated(typed, Map("login" -> user.login, "password" -> wrong, "csrf" -> card.csrf), Some(firstCookie))
        // A login nobody holds: central names a cell for it all the same, this one or the other.
        nobody <- CentralApi.login("nobody")
        (_, unknownCookie, unknownCard) <- placed(front, s.loginClient)
        unknown <- front.auth.submitLoginPassword(unknownCookie, nobody, wrong, unknownCard.csrf)
        ended <-
          if unknown.response.status == Status.TemporaryRedirect then
            repeated(unknown, Map("login" -> nobody, "password" -> wrong, "csrf" -> unknownCard.csrf), Some(unknownCookie))
          else ZIO.succeed(unknown)
      yield assertTrue(sentTo(s.second, typed)).label(s"the login of cell 2 is handed over: ${typed.response.status}") &&
        assertTrue(refused.response.status == Status.SeeOther, refused.location.startsWith("/challenge"))
          .label(s"cell 2 refuses the wrong password on its own credential card: ${refused.response.status} ${refused.location}") &&
        assertTrue(unknown.response.status == Status.SeeOther || sentTo(s.second, unknown))
          .label(s"a login nobody holds is answered here or sent on, as a held one is: ${unknown.response.status}") &&
        assertTrue(ended.response.status == Status.SeeOther, ended.location.startsWith("/challenge"))
          .label(s"and ends on a credential card like the wrong password did: ${ended.response.status} ${ended.location}")
    },
    test("a passkey used with no address typed where the sign-in was placed is verified in the cell that holds the user, with one touch") {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        passkey <- enrollPasskeyAtSecond(s, user)
        // Through edge: cell 1 issues the assertion request, the authenticator answers it for the user of cell 2.
        (authorize, firstCookie, card) <- placed(front, s.loginClient)
        options <- front.auth.getPasskeyOptions(firstCookie).flatMap(_.body.asString)
        assertion <- TestAuthenticator.get(passkey, options, Flows.passkeyOrigin, user.userId)
        form = Map("response" -> assertion.toJson, "csrf" -> card.csrf)
        submitted <- front.auth.submitPasskeyAssertion(firstCookie, assertion.toJson, card.csrf)
        // Cell 2 verifies the same assertion against the request cell 1 issued, which came sealed.
        finished <- repeated(submitted, form, Some(firstCookie))
        code <- finished.assertRedirect
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(s.loginClient.clientId),
          clientSecret = Some(s.loginClient.clientSecret),
          redirectUri = Some(s.loginClient.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
        // The assertion a second time, as somebody who captured the request would send it.
        again <- repeated(submitted, form, Some(firstCookie))
        againPage <- expiredPage(again.response, ofClient = true)
      yield assertTrue(sentTo(
        s.second,
        submitted,
      )).label(s"cell 1 hands the assertion to cell 2: ${submitted.response.status} ${submitted.location}") &&
        bareLocation(submitted.response, "/challenge/handoff") &&
        handoffCookieIssued(submitted.response, s.second) &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), subAgain == user.sub).label(s"cell 2 signed its user in: $code") &&
        againPage.label("the assertion is not good twice: the second time is the page of a sign-in that cannot go on")
    },
    test("a sign-in handed to cell 2 ends the session the browser had in cell 1 once it has finished there, and not before") {
      for
        s <- stand
        front <- front
        // A user of cell 1, signed in there: the browser holds cell 1's session cookie, and a client holds a token of it.
        first <- s.nextRegistration
        (authorized, signedIn) <- submitCode(s.first, first, first.email.get)
        session <- ZIO.fromOption(signedIn.sessionCookie).orElseFail(RuntimeException("cell 1 set no session cookie"))
        firstCode <- signedIn.assertRedirect
        held <- s.first.auth.token(
          firstCode,
          authorized.verifier,
          clientId = Some(first.clientId),
          clientSecret = Some(first.clientSecret),
          redirectUri = Some(first.redirectUri),
        ).success
        other <- loginUserOfSecond(s)
        // The same browser is asked to sign in again (`prompt=login`): its session cookie sends the request to cell 1,
        // whose card takes another user, and the user typed is cell 2's.
        again <- front.auth.authorizeRaw(
          clientId = s.loginClient.clientId,
          redirectUri = s.loginClient.redirectUri,
          prompt = Some("login"),
          sessionCookie = Some(session),
        ).assertChallengeRedirect
        firstCookie = again.conversationCookie.get
        card <- front.auth.getChallenge(firstCookie).assertStep(ConversationStep.Credential)
        wrong = "Wrong-Pass-9!"
        typed <- front.auth.submitLoginPassword(firstCookie, other.login, wrong, card.csrf)
        // A wrong password: handed over and refused in cell 2. Nothing has finished, so the session in cell 1 stays.
        refused <- repeated(typed, Map("login" -> other.login, "password" -> wrong, "csrf" -> card.csrf), Some(firstCookie))
        secondCookie <- ZIO.fromOption(
          refused.response.headers.getAll(Header.SetCookie).collectFirst {
            case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
          },
        ).orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${refused.response.status}"))
        untouched <- s.first.auth.userinfo(held.accessToken).map(_.response.status)
        // The right password, on cell 2's own card now: the sign-in finishes there.
        retry <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Credential)
        code <- front.auth.submitLoginPassword(secondCookie, other.login, other.password, retry.csrf).flatMap(_.assertRedirect)
        // Awaited: cell 2 tells central, central tells cell 1, which ends the session and with it the tokens it issued.
        ended <- s.first.auth.userinfo(held.accessToken).map(_.response.status)
          .repeat(Schedule.spaced(200.millis) && Schedule.recurUntil[Status](_ == Status.Unauthorized))
          .map(_._2)
          .timeoutFail(RuntimeException("cell 1 still honours a token of the session that was replaced"))(15.seconds)
        // And the cookie of that session signs nobody in any more.
        resumed <- s.first.auth.authorizeRaw(clientId = first.clientId, redirectUri = first.redirectUri, sessionCookie = Some(session))
      yield assertTrue(firstCookie.startsWith(s"v1.${s.first.id}.")).label(s"the session cookie sent the request to cell 1: $firstCookie") &&
        assertTrue(sentTo(s.second, typed)).label(s"the user typed is cell 2's: ${typed.response.status} ${typed.location}") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), untouched == Status.Ok)
          .label(s"a sign-in that did not finish leaves the session in cell 1 alone: $untouched") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), ended == Status.Unauthorized)
          .label(s"once it has finished in cell 2, the session in cell 1 is ended: $ended") &&
        assertTrue(resumed.location.contains("/challenge")).label(s"and its cookie asks for a sign-in again: ${resumed.location}")
    },
    test("with the cells registered the staged edge signs a user in and makes its calls at the cell the values name") {
      for
        s <- stand
        auth <- ZIO.service[OAuthClient]
        edge <- ZIO.service[EdgeApi]
        f <- ZIO.service[EdgeFixture]
        // The sign-in's code carries the key of cell 1, the only open cell, so the exchange is routed by it.
        session <- edge.browserLogin(auth, f.presetId, f.login, f.password)
        cell <- cellHeader(session.accessToken)
        items <- edge.proxy(Method.GET, f.resourceId, "/items", session.auth)
        // /userinfo at the cell of the token's header.
        profile <- edge.proxy(Method.GET, f.resourceId, "/profile", session.auth)
      yield assertTrue(cell.contains(s.first.id)).label(s"the session's token is of cell 1, got $cell") &&
        assertTrue(items.status == Status.Ok).label(s"the edge proxies for the session: ${items.status}") &&
        assertTrue(profile.status == Status.Ok).label(s"the edge asked userinfo at the token's cell: ${profile.status} ${profile.body}")
    },
    // versolauth/versola#1051: a user changes its cell. Central drives the move; the cells hand the rows to each other sealed.
    test(
      "a user moved to another cell signs in there with the same password and passkey; its refresh token is answered moved by the old cell and replaced by the new one",
    ) {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        front <- front
        user <- loginUserOfSecond(s)
        passkey <- enrollPasskeyAtSecond(s, user)
        before <- signInAt(s.second, s.loginClient, user, scope = "openid offline_access")
        carried <- ZIO.fromOption(before.refreshToken).orElseFail(RuntimeException("cell 2 issued no refresh token"))
        // Two access tokens of the user at cell 2; one is revoked there before the move (RFC 7009), the other stays as a control.
        kept <- signInAt(s.second, s.loginClient, user, scope = "openid offline_access")
        keptAtOld <- s.second.auth.userinfo(kept.accessToken).map(_.response.status)
        revoked <- s.second.auth.revoke(
          before.accessToken,
          clientId = s.loginClient.clientId,
          clientSecret = s.loginClient.clientSecret,
          tokenTypeHint = Some("access_token"),
        )
        // Awaited: a revocation reaches the replicas of a cell by notification, typically within a second.
        refusedAtOld <- s.second.auth.userinfo(before.accessToken).map(_.response.status)
          .repeat(Schedule.spaced(200.millis) && Schedule.recurUntil[Status](_ == Status.Unauthorized))
          .map(_._2)
          .timeoutFail(RuntimeException("cell 2 still honours the access token it was told to revoke"))(15.seconds)
        record <- moved(central, user.userId.toString, s.first.id)
        // The record of the revocation went with the user: the token is refused by the cell the user lives in now, and a token
        // that was not revoked, issued by the other cell, is honoured there, so the refusal is the record's and not the signature's.
        // Asked at /userinfo, which answers by the same list of revocations as /introspect and needs no right over the token
        // (the stand's client has no resource, so /introspect answers it `active: false` for any token). Awaited: the record
        // reaches the replica's list by notification.
        revokedUserinfo <- s.first.auth.userinfo(before.accessToken).map(_.response.status)
          .repeat(Schedule.spaced(200.millis) && Schedule.recurUntil[Status](_ == Status.Unauthorized))
          .map(_._2)
          .timeoutFail(RuntimeException("cell 1 still honours the access token that was revoked at cell 2"))(15.seconds)
        keptUserinfo <- s.first.auth.userinfo(kept.accessToken).map(_.response.status)
        // The old cell does not have the token any more, and says where it went.
        atOld <- s.second.auth.refresh(carried, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret))
        oldAnswer = atOld match
          case TokenResult.Failure(response, body) => (response.status.code, body)
          case _: TokenResult.Success => (200, "")
        // The new cell takes the token cell 2 issued, once, and answers with one of its own.
        atNew <- s.first.auth.refresh(carried, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret)).success
        own <- ZIO.fromOption(atNew.refreshToken).orElseFail(RuntimeException("cell 1 answered a carried token with no refresh token"))
        newCell <- cellHeader(atNew.accessToken)
        newSub <- subject(atNew.accessToken)
        again <- s.first.auth.refresh(own, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret)).success
        // Through edge, as a browser: the sign-in is placed in cell 1, which now holds the login and its password.
        (authorize, cookie, card) <- placed(front, s.loginClient)
        code <- front.auth.submitLoginPassword(cookie, user.login, user.password, card.csrf).flatMap(_.assertRedirect)
        byPassword <- s.first.auth.token(
          code,
          authorize.verifier,
          clientId = Some(s.loginClient.clientId),
          clientSecret = Some(s.loginClient.clientSecret),
          redirectUri = Some(s.loginClient.redirectUri),
        ).success
        passwordSub <- subject(byPassword.accessToken)
        // The passkey enrolled in cell 2, used in cell 1 with no address typed.
        (_, passkeyCookie, passkeyCard) <- placed(front, s.loginClient)
        options <- front.auth.getPasskeyOptions(passkeyCookie).flatMap(_.body.asString)
        assertion <- TestAuthenticator.get(passkey, options, Flows.passkeyOrigin, user.userId)
        byPasskey <- front.auth.submitPasskeyAssertion(passkeyCookie, assertion.toJson, passkeyCard.csrf)
        passkeyCode <- byPasskey.assertRedirect
        // Typed at cell 2 itself, the login is another cell's now: the browser is sent to cell 1.
        atSecond <- s.second.auth.authorize(clientId = Some(s.loginClient.clientId), redirectUri = Some(s.loginClient.redirectUri))
          .assertChallengeRedirect
        secondCard <- s.second.auth.getChallenge(atSecond.conversationCookie.get).assertStep(ConversationStep.Credential)
        typedAtSecond <- s.second.auth.submitLoginPassword(atSecond.conversationCookie.get, user.login, user.password, secondCard.csrf)
        old <- cellOfTopology(central, s.second.id)
      yield assertTrue(record.str("cell").contains(s.first.id)).label(s"the directory names cell 1: ${record.toJson}") &&
        assertTrue(revoked.status.isSuccess, refusedAtOld == Status.Unauthorized)
          .label(s"cell 2 revoked the access token: ${revoked.status}, userinfo then ${refusedAtOld}") &&
        assertTrue(revokedUserinfo == Status.Unauthorized)
          .label(s"cell 1 refuses the token revoked at cell 2 before the move: userinfo $revokedUserinfo") &&
        assertTrue(keptAtOld == Status.Ok, keptUserinfo == Status.Ok)
          .label(s"the token that was not revoked is honoured by cell 2 before the move and by cell 1 after it: $keptAtOld, $keptUserinfo") &&
        assertTrue(oldAnswer._1 == 421, oldAnswer._2.contains("\"moved\""), oldAnswer._2.contains(s.first.id))
          .label(s"cell 2 answers the carried token with moved and the cell: $oldAnswer") &&
        assertTrue(own != carried, own.startsWith(s"v1.${s.first.id}."), newCell.contains(s.first.id), newSub == user.sub)
          .label(s"cell 1 replaced the carried token with one of its own: $own") &&
        assertTrue(again.refreshToken.nonEmpty).label("the replacement is refreshed at cell 1 like any token of it") &&
        assertTrue(code.startsWith(s"v1.${s.first.id}."), passwordSub == user.sub).label(s"the password signs the user in at cell 1: $code") &&
        assertTrue(passkeyCode.startsWith(s"v1.${s.first.id}.")).label(s"the passkey signs the user in at cell 1: $passkeyCode") &&
        assertTrue(sentTo(s.first, typedAtSecond))
          .label(s"cell 2 no longer holds the user and hands it on: ${typedAtSecond.response.status} ${typedAtSecond.location}") &&
        assertTrue(number(old, "tokens").exists(_ >= 1)).label(s"cell 2 reports the tokens it still answers moved for: ${old.toJson}")
    },
    // The sign-in was placed in the cell the user has left (an older tab, a bookmark): a passkey names the user and no address is typed.
    test("a passkey of a moved user, placed in the old cell, is handed over to the cell the user is in") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        user <- loginUserOfSecond(s)
        passkey <- enrollPasskeyAtSecond(s, user)
        _ <- moved(central, user.userId.toString, s.first.id)
        authorize <- s.second.auth.authorize(clientId = Some(s.loginClient.clientId), redirectUri = Some(s.loginClient.redirectUri))
          .assertChallengeRedirect
        cookie = authorize.conversationCookie.get
        card <- s.second.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
        options <- s.second.auth.getPasskeyOptions(cookie).flatMap(_.body.asString)
        assertion <- TestAuthenticator.get(passkey, options, Flows.passkeyOrigin, user.userId)
        submitted <- s.second.auth.submitPasskeyAssertion(cookie, assertion.toJson, card.csrf)
      yield assertTrue(submitted.response.status != Status.ServiceUnavailable)
        .label(s"the old cell does not answer service unavailable: ${submitted.response.status}") &&
        assertTrue(sentTo(s.first, submitted))
          .label(s"the old cell hands the passkey sign-in to cell 1: ${submitted.response.status} ${submitted.location}")
    },
    // versolauth/versola#1051: a browser session travels with its user.
    test(
      "a browser session of a user moved to another cell goes on there: the same session, answered silently by the new cell through edge, with the old sid and a cookie of its own; a session ended before the move stays ended",
    ) {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        front <- front
        user <- loginUserOfSecond(s)
        // The user signs in in a browser at cell 2, twice: two sessions, two cookies of cell 2. The second is ended there by a logout before the move.
        live <- browserSignIn(s.second, s.loginClient, user)
        ended <- browserSignIn(s.second, s.loginClient, user)
        loggedOut <- s.second.auth.logoutWithSessionAndHint(ended.cookie, ended.idToken)
        // Awaited: ending the session is in the answer's own transaction, so it is ended by now; the bound is for the front-channel page only.
        refusedBefore <- silently(s.second, s.loginClient, ended.cookie, Nil)
        servedBefore <- silently(s.second, s.loginClient, live.cookie, Nil)
        record <- moved(central, user.userId.toString, s.first.id)
        // The browser comes back through edge with the cookie of cell 2: the cell answers `moved`, and edge asks cell 1, which holds the session.
        resumed <- silently(front, s.loginClient, live.cookie, Nil)
        resumedTokens <- exchanged(s.first, s.loginClient, resumed)
        resumedClaims <- ZIO.fromOption(resumedTokens.idToken).orElseFail(RuntimeException("no id_token")).flatMap(segment(_, 1))
        homeCookie = sessionCookieSet(resumed.response)
        // With the cookie of cell 1 the next request goes straight to cell 1.
        next <- ZIO.fromOption(homeCookie).orElseFail(RuntimeException(s"cell 1 gave the browser no cookie: ${resumed.response.status}"))
          .flatMap(cookie => silently(front, s.loginClient, cookie, Nil))
        nextTokens <- exchanged(s.first, s.loginClient, next)
        // A session ended at cell 2 before the move is not revived: not by the old cell, not by the new one, not through edge.
        endedThroughEdge <- silently(front, s.loginClient, ended.cookie, Nil)
        endedAtNew <- silently(s.first, s.loginClient, ended.cookie, Nil)
        // Only a request that presents the session cookie is told where the user is, and only when an edge will follow it.
        stranger <- silently(s.second, s.loginClient, s"v1.${s.second.id}.AAAA.BBBB", List("X-Versola-Follow-Moved" -> "1"))
        noCookie <- s.second.auth.authorizeRaw(
          clientId = s.loginClient.clientId,
          redirectUri = s.loginClient.redirectUri,
          prompt = Some("none"),
          extraHeaders = List("X-Versola-Follow-Moved" -> "1"),
        )
        withoutEdge <- s.second.auth.authorizeRaw(
          clientId = s.loginClient.clientId,
          redirectUri = s.loginClient.redirectUri,
          sessionCookie = Some(live.cookie),
        )
        followed <- silently(s.second, s.loginClient, live.cookie, List("X-Versola-Follow-Moved" -> "1"))
        followedBody <- followed.response.body.asString
        // RP-initiated logout with the ID token issued before the move, and the cookie of cell 1: the carried session is ended there.
        loggedOutAtNew <- front.auth.logoutWithSessionAndHint(homeCookie.get, live.idToken)
        afterLogout <- silently(front, s.loginClient, homeCookie.get, Nil)
        // And the cookie it was issued under, of cell 2, leads to the same end: cell 2 says `moved`, and cell 1 has nothing left.
        afterLogoutOld <- silently(front, s.loginClient, live.cookie, Nil)
        // The access token the carried session issued is refused once its `sid` is revoked at cell 1 (awaited: the record reaches the replica's list).
        revokedUserinfo <- s.first.auth.userinfo(resumedTokens.accessToken).map(_.response.status)
          .repeat(Schedule.spaced(200.millis) && Schedule.recurUntil[Status](_ == Status.Unauthorized))
          .map(_._2)
          .timeoutFail(RuntimeException("cell 1 still honours a token of the session that was ended by a logout with the old sid"))(15.seconds)
      yield assertTrue(record.str("cell").contains(s.first.id)).label(s"the directory names cell 1: ${record.toJson}") &&
        assertTrue(live.cookie.startsWith(s"v1.${s.second.id}."), live.sid.exists(_.startsWith(s"v1.${s.second.id}.")))
          .label(s"before the move the session and its sid name cell 2: ${live.cookie} ${live.sid}") &&
        assertTrue(loggedOut.status == Status.Ok, errorOf(refusedBefore) == Some("login_required"), servedBefore.response.status == Status.SeeOther)
          .label(s"a session ended at cell 2 is no session before the move: ${errorOf(refusedBefore)}") &&
        assertTrue(resumed.response.status == Status.SeeOther, resumedTokens.accessToken.nonEmpty)
          .label(
            s"edge sent the request again to cell 1, which answered with a code and no sign-in: ${resumed.response.status} ${resumed.location}",
          ) &&
        assertTrue(codeOf(resumed).exists(_.startsWith(s"v1.${s.first.id}.")))
          .label(s"the code is cell 1's: ${resumed.location}") &&
        assertTrue(homeCookie.exists(_.startsWith(s"v1.${s.first.id}.")))
          .label(s"the browser holds a session cookie of cell 1 now: $homeCookie") &&
        assertTrue(resumedClaims.str("sid") == live.sid, resumedClaims.str("sid").exists(_.startsWith(s"v1.${s.second.id}.")))
          .label(s"the sid is the one the ID token issued before the move carries: ${resumedClaims.str("sid")} was ${live.sid}") &&
        assertTrue(
          resumedClaims.get("auth_time") == live.claims.get("auth_time"),
          resumedClaims.get("amr") == live.claims.get("amr"),
        ).label(s"auth_time and amr are the session's, unchanged: ${resumedClaims.get("auth_time")} ${resumedClaims.get("amr")}") &&
        assertTrue(codeOf(next).exists(_.startsWith(s"v1.${s.first.id}.")), nextTokens.accessToken.nonEmpty)
          .label(s"the next request goes to cell 1 with its own cookie: ${next.location}") &&
        assertTrue(
          errorOf(endedThroughEdge) == Some("login_required"),
          errorOf(endedAtNew) == Some("login_required"),
        ).label(s"a session ended before the move is not revived: ${errorOf(endedThroughEdge)} ${errorOf(endedAtNew)}") &&
        assertTrue(
          stranger.response.status == Status.SeeOther,
          errorOf(stranger) == Some("login_required"),
          noCookie.response.status == Status.SeeOther,
          errorOf(noCookie) == Some("login_required"),
        ).label(
          s"a cookie that is not a session's, or none, is told nothing of where the user is: ${stranger.response.status} ${noCookie.response.status}",
        ) &&
        assertTrue(withoutEdge.response.status == Status.SeeOther, withoutEdge.location.contains("/challenge"))
          .label(
            s"with no edge in front a browser is sent to a new sign-in, not to an error page: ${withoutEdge.response.status} ${withoutEdge.location}",
          ) &&
        assertTrue(followed.response.status == Status.MisdirectedRequest, followedBody.contains(s""""cell":"${s.first.id}""""))
          .label(s"with the cookie and an edge to follow it, cell 2 answers moved and the cell: ${followed.response.status} $followedBody") &&
        assertTrue(
          loggedOutAtNew.status == Status.Ok,
          errorOf(afterLogout) == Some("login_required"),
          errorOf(afterLogoutOld) == Some("login_required"),
          revokedUserinfo == Status.Unauthorized,
        ).label(
          s"a logout with the old sid and the ID token of before the move ends the carried session: ${loggedOutAtNew.status} ${errorOf(afterLogout)} ${errorOf(afterLogoutOld)} $revokedUserinfo",
        )
    },
    // versolauth/versola#557: a drained cell is deleted, and its answers go to an heir cell.
    test(
      "a cell that was drained and deleted is answered for by its heir: a carried browser session and ID token, and a refresh token and access token of a user the heir holds or a third cell does",
    ) {
      ZIO.scoped:
        for
          s <- stand
          central <- ZIO.service[CentralApi]
          edge <- ZIO.service[EdgeApi]
          front <- front
          d <- s.doomed
          id = d.cell.id
          // Two users of the doomed cell, each signed in in a browser with offline access: a session, an ID token, a refresh token, an access token.
          one <- loginUserOfCell(s, d.cell, d.takesUsers)
          two <- loginUserOfCell(s, d.cell, d.takesUsers)
          oneBrowser <- browserSignIn(d.cell, s.loginClient, one, scope = "openid offline_access")
          twoBrowser <- browserSignIn(d.cell, s.loginClient, two, scope = "openid offline_access")
          oneRefresh <- ZIO.fromOption(oneBrowser.tokens.refreshToken).orElseFail(RuntimeException("no refresh token for the first user"))
          twoRefresh <- ZIO.fromOption(twoBrowser.tokens.refreshToken).orElseFail(RuntimeException("no refresh token for the second user"))
          // The first user moves to cell 1, which will be the heir (the open cell), the second to cell 2, a third cell.
          _ <- moved(central, one.userId.toString, s.first.id)
          _ <- moved(central, two.userId.toString, s.second.id)
          _ <- d.closed
          answering <- cellOfTopology(central, id)
          // Two users left the cell inside the audit retention: their history is in its database, which the deletion destroys, and says so.
          deleting <- central.delete("/configuration/cells", "cellId" -> id, "discardAudit" -> "true")
          deletingBody <- deleting.obj
          // The retirement is carried out in the background: awaited, within a bound, until the cell is gone and the heir is recorded.
          topology <- central.get("/configuration/topology").flatMap(_.obj)
            .repeat(
              Schedule.recurUntil[Json.Obj](topology => !topology.objs("cells").exists(_.str("id").contains(id))) &&
                Schedule.spaced(500.millis) && Schedule.recurs(240),
            ).map(_._1)
          _ <- ZIO.fail(RuntimeException(s"the retirement of cell $id did not finish within two minutes: ${topology.toJson}"))
            .when(topology.objs("cells").exists(_.str("id").contains(id)))
          retired = topology.objs("retiredCells").find(_.str("cellId").contains(id))
          // What is left of the cell is stopped, and the edge is told the cells as they are now.
          _ <- d.stop
          _ <- edge.syncConfiguration
          // An id of a deleted cell is not registered again.
          again <- central.post(
            "/configuration/cells",
            Json.Obj(
              "id" -> Json.Str(id),
              "regionId" -> Json.Str("e2e-stand-region"),
              "internalUrl" -> Json.Str(d.cell.url),
              "trustedCertificates" -> Json.Arr(),
              "state" -> Json.Str("closed"),
              "weight" -> Json.Num(0),
              "publicKeys" -> Json.Arr(),
            ),
          )
          // Through edge, with the cookies issued by the deleted cell: the first user's session lives in the heir, which serves it; the second user's
          // lives in cell 2, which the heir names from the tombstone it was given, and edge follows once.
          resumedOne <- silently(front, s.loginClient, oneBrowser.cookie, Nil)
          resumedTwo <- silently(front, s.loginClient, twoBrowser.cookie, Nil)
          homeOne = sessionCookieSet(resumedOne.response)
          homeTwo = sessionCookieSet(resumedTwo.response)
          // The access tokens the deleted cell issued, at the heir: the first user is the heir's, the second is where the tombstone says.
          userinfoOne <- s.first.auth.userinfo(oneBrowser.tokens.accessToken).map(_.response.status)
          userinfoTwo <- s.first.auth.userinfo(twoBrowser.tokens.accessToken)
          userinfoTwoBody <- userinfoTwo.response.body.asString
          // The refresh tokens, at the heir (the edge has no `/token` for a browser client): the first user's is served by the heir and replaced, the
          // old one is then refused; the second user's is answered `moved` with cell 2 from the imported tombstone and served there.
          atHeirOne <-
            s.first.auth.refresh(oneRefresh, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret)).success
          oneAgain <- s.first.auth.refresh(oneRefresh, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret))
          atHeirTwo <- s.first.auth.refresh(twoRefresh, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret))
          atThirdTwo <-
            s.second.auth.refresh(twoRefresh, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret)).success
          twoAgain <- s.second.auth.refresh(twoRefresh, clientId = Some(s.loginClient.clientId), clientSecret = Some(s.loginClient.clientSecret))
          madeUp <- s.first.auth.refresh(
            s"v1.$id.${Base64.getUrlEncoder.withoutPadding.encodeToString(Array.fill[Byte](32)(7))}",
            clientId = Some(s.loginClient.clientId),
            clientSecret = Some(s.loginClient.clientSecret),
          )
          // RP-initiated logout with the ID token issued before the move and no cookie, through edge: routed to the heir by the `sid`, which ends the
          // carried session where it lives, at the heir for the first user and, by `moved` and one follow, at cell 2 for the second.
          loggedOutOne <- front.auth.logoutWithIdTokenHint(oneBrowser.idToken)
          loggedOutTwo <- front.auth.logoutWithIdTokenHint(twoBrowser.idToken)
          afterOne <- ZIO.foreach(homeOne)(cookie => silently(front, s.loginClient, cookie, Nil))
          afterTwo <- ZIO.foreach(homeTwo)(cookie => silently(front, s.loginClient, cookie, Nil))
          afterOldOne <- silently(front, s.loginClient, oneBrowser.cookie, Nil)
          afterOldTwo <- silently(front, s.loginClient, twoBrowser.cookie, Nil)
        yield assertTrue(number(answering, "tokens").exists(_ >= 2), number(answering, "sessions").exists(_ >= 2))
          .label(s"the cell reports the tokens and sessions it answers for: ${answering.toJson}") &&
          assertTrue(deleting.status == Status.Accepted, deletingBody.str("heir").contains(s.first.id), deletingBody.str("retirementId").nonEmpty)
            .label(s"the cell has an heir, the open cell, and is being retired: ${deleting.status} ${deleting.body}") &&
          assertTrue(retired.flatMap(_.str("heir")).contains(s.first.id)).label(s"the heir is recorded for the deleted cell: ${topology.toJson}") &&
          assertTrue(again.status == Status.Conflict).label(s"the id of a deleted cell is not registered again: ${again.status} ${again.body}") &&
          assertTrue(
            resumedOne.response.status == Status.SeeOther,
            codeOf(resumedOne).exists(_.startsWith(s"v1.${s.first.id}.")),
            homeOne.exists(_.startsWith(s"v1.${s.first.id}.")),
          ).label(s"the session of the deleted cell is served by the heir: ${resumedOne.response.status} ${resumedOne.location}") &&
          assertTrue(
            resumedTwo.response.status == Status.SeeOther,
            codeOf(resumedTwo).exists(_.startsWith(s"v1.${s.second.id}.")),
            homeTwo.exists(_.startsWith(s"v1.${s.second.id}.")),
          ).label(s"the session of a user of a third cell: the heir says moved and edge follows once to cell 2: ${resumedTwo.location}") &&
          assertTrue(atHeirOne.refreshToken.exists(_.startsWith(s"v1.${s.first.id}.")), oneAgain.isInstanceOf[TokenResult.Failure])
            .label(s"the heir replaces the old refresh token of its user with its own, and the old one is refused after: $oneAgain") &&
          assertTrue(
            atHeirTwo match
              case TokenResult.Failure(response, body) => response.status.code == 421 && body.contains(s.second.id)
              case _: TokenResult.Success => false,
            atThirdTwo.refreshToken.exists(_.startsWith(s"v1.${s.second.id}.")),
            twoAgain.isInstanceOf[TokenResult.Failure],
          ).label(s"the heir answers moved for the token of a user of a third cell, which serves it once: $atHeirTwo") &&
          assertTrue(
            madeUp match
              case TokenResult.Failure(response, body) => response.status == Status.BadRequest && body.contains("invalid_grant")
              case _: TokenResult.Success => false,
          ).label(s"a made-up token with the deleted cell's prefix gets the ordinary invalid_grant: $madeUp") &&
          assertTrue(
            userinfoOne == Status.Ok,
            userinfoTwo.response.status == Status.MisdirectedRequest,
            userinfoTwoBody.contains(s""""cell":"${s.second.id}""""),
          ).label(
            s"an access token of the deleted cell: served for the heir's user, moved for the third cell's: $userinfoOne ${userinfoTwo.response.status} $userinfoTwoBody",
          ) &&
          assertTrue(loggedOutOne.status == Status.Ok, loggedOutTwo.status == Status.Ok)
            .label(s"the logouts with only the ID token through edge are answered: ${loggedOutOne.status} ${loggedOutTwo.status}") &&
          assertTrue(
            afterOne.flatMap(errorOf).contains("login_required"),
            afterTwo.flatMap(errorOf).contains("login_required"),
            errorOf(afterOldOne).contains("login_required"),
            errorOf(afterOldTwo).contains("login_required"),
          ).label(
            s"the carried sessions are ended where they live, by the ID token alone: ${afterOne.flatMap(errorOf)} ${afterTwo.flatMap(errorOf)} ${errorOf(afterOldOne)} ${errorOf(afterOldTwo)}",
          )
    },
    test("an edge session of a user moved to another cell goes on: userinfo is asked again at the cell the old one names") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        auth <- ZIO.service[OAuthClient]
        edge <- ZIO.service[EdgeApi]
        f <- ZIO.service[EdgeFixture]
        // A user the directory places in cell 1 (the fixture's own user was made before there were cells, and is in none).
        user <- loginUserOf(s, s.first)
        // The role that permits the fixture's endpoints: it travels with the user.
        _ <- auth.assignUserRoles(user.userId, Set(f.roleId))
        _ <- auth.flushUserOutbox()
        session <- edge.browserLogin(auth, f.presetId, user.login, user.password)
        before <- edge.proxy(Method.GET, f.resourceId, "/profile", session.auth)
        record <- moved(central, user.userId.toString, s.second.id)
        // The session's token still names cell 1, which answers moved; the edge asks cell 2, which holds the user now.
        profile <- edge.proxy(Method.GET, f.resourceId, "/profile", session.auth)
      yield assertTrue(before.status == Status.Ok).label(s"the session works before the move: ${before.status}") &&
        assertTrue(record.str("cell").contains(s.second.id)).label(s"the directory names cell 2: ${record.toJson}") &&
        assertTrue(profile.status == Status.Ok).label(s"the edge got userinfo from the user's new cell: ${profile.status} ${profile.body}")
    },
    // versolauth/versola#557: the audit log stays in the cell a user left, and the report reads it from there.
    test("the audit of a user that was moved holds the events of the cell they left and of the one that holds them, in order, and names both cells") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        user <- loginUserOfSecond(s)
        _ <- signInAt(s.second, s.loginClient, user)
        record <- moved(central, user.userId.toString, s.first.id)
        _ <- signInAt(s.first, s.loginClient, user)
        report <- auditWhen(central, user.userId, "a sign-in of each cell")(r =>
          reportedCell(r, s.second.id).flatMap(_.str("leftAt")).map(java.time.Instant.parse(_)).exists(left =>
            instantsOf(r, "login.completed").exists(!_.isBefore(left)),
          ),
        )
        former = reportedCell(report, s.second.id)
        current = reportedCell(report, s.first.id)
        leftAt = former.flatMap(_.str("leftAt")).map(java.time.Instant.parse(_))
        logins = instantsOf(report, "login.completed")
      yield assertTrue(record.str("cell").contains(s.first.id)).label(s"the user moved to cell 1: ${record.toJson}") &&
        assertTrue(
          current.exists(_.bool("current").contains(true)),
          former.exists(_.bool("current").contains(false)),
          leftAt.isDefined,
          former.exists(_.get("missing").forall(_ == Json.Null)),
          current.exists(_.get("missing").forall(_ == Json.Null)),
          report.get("partial").contains(Json.Arr()),
        ).label(s"the report names both cells, the one that holds the user and the one they left: ${report.objs("cells").map(_.toJson)}") &&
        // events before the instant the user left cell 2 exist in cell 2's database alone: the user was never in cell 1 until then
        assertTrue(
          leftAt.exists(left => logins.exists(_.isBefore(left))),
          leftAt.exists(left => logins.exists(!_.isBefore(left))),
          newestFirst(report),
        ).label(s"the events of both cells are in the report, newest first: $logins left ${leftAt}")
    },
    test("with the cell a user left not answering, the report is served with that part named missing, and complete again when the cell is back") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        user <- loginUserOfSecond(s)
        _ <- signInAt(s.second, s.loginClient, user)
        _ <- moved(central, user.userId.toString, s.first.id)
        _ <- signInAt(s.first, s.loginClient, user)
        whole <- auditWhen(central, user.userId, "a sign-in of each cell")(r =>
          reportedCell(r, s.second.id).flatMap(_.str("leftAt")).map(java.time.Instant.parse(_)).exists(left =>
            instantsOf(r, "login.completed").exists(!_.isBefore(left)),
          ),
        )
        // cell 2 is the one the user left and the one this stand can stop; it is started again whatever happens
        without <- (s.stopSecond *> auditOf(central, user.userId)).ensuring(s.startSecond.orDie)
        again <- auditOf(central, user.userId)
        missingBefore = reportedCell(without, s.second.id).flatMap(_.str("missing"))
        loginsOf = (report: Json.Obj) => instantsOf(report, "login.completed").size
      yield assertTrue(
        missingBefore.contains("unavailable"),
        reportedCell(without, s.first.id).exists(_.get("missing").forall(_ == Json.Null)),
        // the part that is missing is not the cell that holds the user: `partial` keeps saying that one
        without.get("partial").contains(Json.Arr()),
        loginsOf(without) < loginsOf(whole),
        loginsOf(without) >= 1,
        newestFirst(without),
      ).label(s"the report without cell 2: ${without.objs("cells").map(_.toJson)}, ${loginsOf(without)} of ${loginsOf(whole)} sign-ins") &&
        assertTrue(
          reportedCell(again, s.second.id).exists(_.get("missing").forall(_ == Json.Null)),
          loginsOf(again) == loginsOf(whole),
        ).label(s"the report is whole again with cell 2 back: ${loginsOf(again)} of ${loginsOf(whole)}")
    },
    test(
      "a cell users moved out of holds their audit history: deleting it is refused with the number of users and until when, and goes through when the request says so, after which the report says the cell is gone",
    ) {
      ZIO.scoped:
        for
          s <- stand
          central <- ZIO.service[CentralApi]
          d <- s.doomed
          id = d.cell.id
          one <- loginUserOfCell(s, d.cell, d.takesUsers)
          _ <- signInAt(d.cell, s.loginClient, one)
          _ <- moved(central, one.userId.toString, s.first.id)
          _ <- d.closed
          listed <- cellOfTopology(central, id)
          refused <- central.delete("/configuration/cells", "cellId" -> id)
          refusedBody <- refused.obj
          stillThere <- cellOfTopology(central, id)
          before <- auditOf(central, one.userId)
          deleting <- central.delete("/configuration/cells", "cellId" -> id, "discardAudit" -> "true")
          // carried out in the background when the partition has an heir: awaited, within a bound, until the cell is gone
          topology <- central.get("/configuration/topology").flatMap(_.obj)
            .repeat(
              Schedule.recurUntil[Json.Obj](topology => !topology.objs("cells").exists(_.str("id").contains(id))) &&
                Schedule.spaced(500.millis) && Schedule.recurs(240),
            ).map(_._1)
          after <- auditOf(central, one.userId)
          _ <- d.stop
          history = listed.get("auditHistory").flatMap(_.asObject)
        yield assertTrue(
          // the stand's doomed cells share an id when the random numbers do, and the history of an earlier one's users is kept until it expires: at least this user
          history.exists(h => number(h, "users").exists(_ >= 1L)),
          history.exists(_.str("keptUntil").exists(until => java.time.Instant.parse(until).isAfter(java.time.Instant.now))),
        ).label(s"the cells list tells the console what the cell holds before the request: ${listed.toJson}") &&
          assertTrue(
            refused.status == Status.Conflict,
            refusedBody.str("error").contains("cell_holds_audit"),
            number(refusedBody, "users") == history.flatMap(number(_, "users")),
            refusedBody.str("keptUntil").isDefined,
            stillThere.str("id").contains(id),
          ).label(s"the deletion is refused with the numbers and the cell stays: ${refused.status} ${refused.body}") &&
          assertTrue(reportedCell(before, id).exists(_.get("missing").forall(_ == Json.Null)))
            .label(s"until then the report reads the cell: ${before.objs("cells").map(_.toJson)}") &&
          assertTrue(deleting.status == Status.Accepted || deleting.status == Status.NoContent)
            .label(s"the deletion goes through with the flag: ${deleting.status} ${deleting.body}") &&
          assertTrue(!topology.objs("cells").exists(_.str("id").contains(id)))
            .label("the cell is gone") &&
          assertTrue(reportedCell(after, id).exists(_.str("missing").contains("cell_deleted")), after.get("partial").contains(Json.Arr()))
            .label(s"the report says the history before the move was in the deleted cell: ${after.objs("cells").map(_.toJson)}")
    },
    // The issuer is one address: a client reaches the cells through edge and needs nothing else (versolauth/versola#547, #1044).
    test("a user of cell 1 at the issuer's address: code exchange, rotation, introspection, userinfo with and without DPoP, replay and revocation") {
      stand.flatMap(s => issuerEndpointsOf(s.first))
    },
    test("a user of cell 2 at the issuer's address: code exchange, rotation, introspection, userinfo with and without DPoP, replay and revocation") {
      stand.flatMap(s => issuerEndpointsOf(s.second))
    },
    test("a token of the client_credentials grant, asked at the issuer's address, names a cell and is introspected and revoked there") {
      for
        s <- stand
        front <- front
        auth <- ZIO.service[OAuthClient]
        clientId = s"issuer-cc-${java.util.UUID.randomUUID().toString.replace("-", "").take(8)}"
        registered <-
          auth.registerClient(clientId, "Issuer client credentials", Set("http://localhost:3000"), allowedScopes = Set("openid", "email")).success
        resource = s"https://$clientId.example.test"
        _ <- auth.registerResource(s"res-$clientId", resource, audience = Set(clientId))
        _ <- auth.syncConfiguration()
        // Read by the cells on their own interval: asked until the cell the issuer placed the request at knows the client.
        token <- front.auth.clientCredentials(clientId, registered.secret, scope = Some("email"), resources = Some(List(resource))).success
          .retry(Schedule.spaced(1.second) && Schedule.recurs(40))
        cell <- cellHeader(token.accessToken)
        active <- front.auth.introspect(token.accessToken, Some(clientId), Some(registered.secret)).success
        revoked <- front.auth.revoke(token.accessToken, clientId, registered.secret, tokenTypeHint = Some("access_token"))
        inactive <- front.auth.introspect(token.accessToken, Some(clientId), Some(registered.secret)).success
          .repeat(Schedule.spaced(200.millis) && Schedule.recurUntil[IntrospectResult.Success](!_.active))
          .map(_._2)
          .timeoutFail(RuntimeException("the issuer still reports the revoked access token active"))(15.seconds)
      yield assertTrue(cell.contains(s.first.id)).label(s"the token names the cell the request was placed at: $cell") &&
        assertTrue(active.active).label("the token introspects as active at the issuer") &&
        assertTrue(revoked.status.isSuccess, !inactive.active).label(s"revoked at the issuer and then inactive: ${revoked.status}")
    },
    test(
      "a user of cell 2 moved to cell 1: tokens issued before the move are refreshed, introspected, asked at userinfo and revoked at the issuer, and the client sees nothing of the move",
    ) {
      stand.flatMap(s => issuerAfterMove(s.second, s.first))
    },
    test(
      "a user of cell 1 moved to cell 2: tokens issued before the move are refreshed, introspected, asked at userinfo and revoked at the issuer, and the client sees nothing of the move",
    ) {
      stand.flatMap(s => issuerAfterMove(s.first, s.second))
    },
    test("a /token request with two code parameters is refused by the cell, as when sent to the cell, and is not routed by either of the values") {
      val request = List(
        "grant_type" -> "authorization_code",
        "code" -> "v1.local-2.first",
        "code" -> "v1.local.second",
        "code_verifier" -> ("v" * 43),
        "redirect_uri" -> "http://localhost:3000",
      )
      for
        s <- stand
        front <- front
        viaIssuer <- formPosted(front.url, "/token", request, s.loginClient, Nil)
        atCell <- formPosted(s.first.url, "/token", request, s.loginClient, Nil)
      yield assertTrue(viaIssuer._1 == Status.BadRequest, atCell._1 == Status.BadRequest)
        .label(s"refused: ${viaIssuer._1} at the issuer, ${atCell._1} at the cell") &&
        assertTrue(viaIssuer._2 == atCell._2).label(s"the issuer relays the cell's refusal: ${viaIssuer._2} against ${atCell._2}")
    },
    test("a draining cell is emptied into the open cell of its partition, and a user of it signs in there") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        user <- loginUserOfSecond(s)
        // Central moves a few users at a time; awaited until the directory places nobody in cell 2 and no move is under way.
        emptied <- s.whileSecondDrains:
          cellOfTopology(central, s.second.id)
            .repeat(
              Schedule.recurUntil[Json.Obj](cell => number(cell, "users").contains(0L) && number(cell, "moving").contains(0L)) &&
                Schedule.spaced(1.second) && Schedule.recurs(240),
            ).map(_._1)
        _ <- ZIO.fail(RuntimeException(s"cell 2 was not emptied within four minutes: ${emptied.toJson}"))
          .unless(number(emptied, "users").contains(0L) && number(emptied, "moving").contains(0L))
        record <- central.get("/users", "id" -> user.userId.toString).flatMap(_.items("users")).map(_.headOption)
        tokens <- signInAt(s.first, s.loginClient, user)
        sub <- subject(tokens.accessToken)
      yield assertTrue(number(emptied, "users").contains(0L), number(emptied, "moving").contains(0L))
        .label(s"cell 2 was emptied: ${emptied.toJson}") &&
        assertTrue(record.flatMap(_.str("cell")).contains(s.first.id)).label(s"the directory names cell 1 for its user: ${record.map(_.toJson)}") &&
        assertTrue(sub == user.sub).label("the user signs in at cell 1 with the password it had in cell 2")
    },
  )
