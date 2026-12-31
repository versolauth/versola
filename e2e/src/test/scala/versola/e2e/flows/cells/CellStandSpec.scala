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
  * directory in central keeps one user for an address whichever cell is asked (#1041), the staged edge, told the
  * cells, serves a sign-in and its calls through the cell table (#559), and a sign-in that belongs to another cell is carried
  * there by edge (versolauth/versola#557).
  *
  * A browser is `front`, the issuer's address, which is edge's: a sign-in placed in one cell whose user is held by the other is answered with
  * what the other cell answers, and never with a `421`, a directive or a seal. What only a cell can be asked is asked at its own address:
  * [[asEdge]] is a cell reached as an edge reaches it (with `X-Versola-Forward-Handoff`), which answers with the directive an edge acts on; the seal in
  * it is presented to the cell's intake (`POST /cell/handoff`) as an edge posts it, to show what the intake refuses.
  */
object CellStandSpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & EdgeFixture & UpstreamStub & E2EConfig & Client & CellStand]:

  // In non-prod the OTP is always the first N digits of "1234567890"; default length is 6.
  private val fixedOtp = "123456"

  private val UpstreamPort = 9118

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
    yield CellStand.Cell("front", OAuthClient(client, config.copy(authUrl = config.edgeUrl)), config.edgeUrl, config.edgeUrl, config.edgeUrl)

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
      s.takesUsers(cell)(codeSubmitted(cell, setup, email))

  /** The request header an edge adds to what it forwards to a cell: the cell may then answer a sign-in that belongs to another cell with a `421`
    * directive, because an edge acts on it (versolauth/versola#557). */
  private val ForwardHeader = "X-Versola-Forward-Handoff"

  /** Set by a cell that refused a seal, to a code of a closed set. */
  private val RefusedHeader = "X-Versola-Handoff-Refused"

  /** The cookie the seal of a handed sign-in was once carried in: no cell sets it any more. */
  private val RetiredHandoffCookie = "__Secure-SSO_HANDOFF"

  /** What a browser sends to the issuer: the conversation cookie it holds, when it holds one. */
  private def withConversation(request: Request, conversation: Option[String]): Request =
    conversation.fold(request)(value => request.addHeader(Header.Custom("Cookie", s"__Host-SSO_CONVERSATION=$value")))

  private def withHeaders(request: Request, headers: List[(String, String)]): Request =
    headers.foldLeft(request)((r, header) => r.addHeader(Header.Custom(header._1, header._2)))

  /** A GET at `location` through edge, with the conversation cookie the browser holds. */
  private def got(
      location: String,
      conversation: Option[String],
      headers: List[(String, String)] = Nil,
  ): ZIO[E2EConfig & Client, Throwable, Response] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}$location")).mapError(RuntimeException(_))
      response <- client.batched(withHeaders(withConversation(Request.get(url), conversation), headers))
    yield response

  /** A `claims` request (OIDC Core §5.5) whose one value is `length` characters: what makes an authorization request large. */
  private def largeClaims(length: Int): String =
    s"""{"userinfo":{"email":{"value":"${"a" * length}"}}}"""

  /** The conversation cookie a response sets, when it sets one. */
  private def conversationCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
    }

  /** The handoff cookie a response sets, when it sets one: none does any more. */
  private def retiredHandoffCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == RetiredHandoffCookie => h.value.content
    }

  /** The device cookie a response sets, when it sets one. */
  private def deviceCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == "__Host-SSO_USER_AGENT_ID" && h.value.content.nonEmpty => h.value.content
    }

  /** The diagnostics listener of cell 2 (which `CellStand` starts it on, as `CellOutageSpec` has it). */
  private val SecondMetrics = "http://localhost:9052/metrics"

  /** The sum of the samples of the counter `name` whose labels include `labels`, from the exposition at `url`. A line is `name{labels} value
    * timestamp`, so the value is the first number after the labels; a counter that was never incremented has no line and counts as 0. */
  private def counterAt(url: String, name: String, labels: Map[String, String]): ZIO[Client, Throwable, Double] =
    for
      client <- ZIO.service[Client]
      target <- ZIO.fromEither(URL.decode(url)).mapError(RuntimeException(_))
      response <- client.batched(Request.get(target))
      body <- response.body.asString
      _ <- ZIO.fail(RuntimeException(s"$url answered ${response.status}")).unless(response.status.isSuccess)
    yield body.linesIterator
      .filter(line =>
        (line.startsWith(s"$name{") || line.startsWith(s"$name ")) && labels.forall((label, value) => line.contains(s"""$label="$value"""")),
      )
      .flatMap(line =>
        line.drop(if line.contains('}') then line.lastIndexOf('}') + 1 else name.length).trim.split(' ').headOption.flatMap(_.toDoubleOption),
      )
      .sum

  /** The same over both cells of the stand: whichever cell counted it. */
  private def cellsCounter(name: String, labels: Map[String, String]): ZIO[E2EConfig & Client, Throwable, Double] =
    for
      config <- ZIO.service[E2EConfig]
      first <- counterAt(s"${config.authDiagnosticsUrl}/metrics", name, labels)
      second <- counterAt(SecondMetrics, name, labels)
    yield first + second

  private def edgeCounter(name: String, labels: Map[String, String]): ZIO[E2EConfig & Client, Throwable, Double] =
    ZIO.serviceWithZIO[E2EConfig](config => counterAt(s"${config.edgeDiagnosticsUrl}/metrics", name, labels))

  /** The count a test starts from. The diagnostics endpoint serves a snapshot the service publishes every second, so a read made right after another
    * test's requests can miss what that test counted, and the difference this test measures would then include it: the read waits out one publication. */
  private def baseline[R](read: ZIO[R, Throwable, Double]): ZIO[R, Throwable, Double] =
    ZIO.sleep(1200.millis) *> read

  /** The value `read` gives once it has reached `atLeast`: the diagnostics endpoint serves a snapshot the service publishes on an interval, so a count
    * is read a moment after the request it counts. Awaited with a bound; what comes back is the count then, for the caller to compare exactly. */
  private def awaited[R](read: ZIO[R, Throwable, Double], atLeast: Double): ZIO[R, Throwable, Double] =
    read.repeat(Schedule.recurUntil[Double](_ >= atLeast) && Schedule.spaced(250.millis) && Schedule.recurs(60)).map(_._1)

  /** The answer is the page of a sign-in that cannot go on, with the status every such page has (the step is in the config the page carries), and the
    * cell says why it refused (`X-Versola-Handoff-Refused`). `ofClient`: the client is known to the cell (from the seal, which it opened, or from the
    * verified conversation cookie), so the page offers the way back to it (the redirect to the client with `login_required`); otherwise it is the
    * generic page, with nothing of a client. */
  private def expiredPage(response: Response, ofClient: Boolean, code: String): Task[TestResult] =
    response.body.asString.map: body =>
      assertTrue(response.status == Status.Ok, body.contains("conversation-expired"))
        .label(s"the expired page: ${response.status} ${body.take(60)}") &&
        assertTrue(
          body.contains("login_required") == ofClient,
        ).label(s"with the way back to the client only where the client is known ($ofClient)") &&
        assertTrue(response.rawHeader(RefusedHeader).contains(code)).label(s"and $RefusedHeader says $code: ${response.rawHeader(RefusedHeader)}") &&
        assertTrue(conversationCookieOf(response).isEmpty).label("and starts no conversation")

  /** What no edge sends is a bare refusal with an empty body, no cookie, and the cell's reason in the header: `400` (a body that is not the one the seal was
    * made for), `413` (too large). */
  private def bareRefusal(response: Response, status: Status, code: String): Task[TestResult] =
    response.body.asString.map: body =>
      assertTrue(response.status == status, body.isEmpty, response.rawHeader(RefusedHeader).contains(code), conversationCookieOf(response).isEmpty)
        .label(s"a bare $status for $code: ${response.status} '${body.take(60)}' ${response.rawHeader(RefusedHeader)}")

  /** The purpose a seal says it is for, read without verifying anything: what a test asserts about the shape. */
  private def purposeOf(seal: String): Option[String] =
    seal.split('.').lift(1)
      .flatMap(part => scala.util.Try(String(Base64.getUrlDecoder.decode(part), "UTF-8")).toOption)
      .flatMap(_.fromJson[Json.Obj].toOption)
      .flatMap(_.str("purpose"))

  /** The `Set-Cookie` lines of a response as the issuer wrote them. */
  private def setCookieLines(response: Response): List[String] =
    response.headers.toList.filter(_.headerName.equalsIgnoreCase("set-cookie")).map(_.renderedValue)

  /** The `kid` in the header of a seal (a compact JWS). */
  private def kidOf(seal: String): Option[String] =
    seal.split('.').headOption
      .flatMap(header => String(Base64.getUrlDecoder.decode(header), "UTF-8").fromJson[Json.Obj].toOption)
      .flatMap(_.str("kid"))

  /** What an answer of the issuer shows a browser must show nothing of the handoff: not the `421` or its directive, no seal anywhere (body, headers,
    * redirect), and no cookie of the retired kind. */
  private def nothingOfTheHandoff(response: Response): Task[TestResult] =
    response.body.asString.map: body =>
      assertTrue(response.status != Status.MisdirectedRequest).label(s"no 421 reaches the browser: ${response.status}") &&
        assertTrue(!body.contains("\"seal\""), !body.contains("\"error\":\"handoff\"")).label(s"no directive in the body: ${body.take(80)}") &&
        assertTrue(retiredHandoffCookieOf(response).isEmpty).label(s"no handoff cookie: ${setCookieLines(response).map(_.take(40))}") &&
        assertTrue(
          !response.location.contains("handoff"),
          !response.location.contains("seal"),
          response.rawHeader(ForwardHeader).isEmpty,
          response.rawHeader(RefusedHeader).isEmpty,
        ).label(s"nothing of it in the redirect or the headers: ${response.location}")

  /** The same sign-in's answer is the target cell's own: a redirect to `/challenge` with the conversation cookie of `cell`. */
  private def tookBy(cell: CellStand.Cell, answer: Response): Boolean =
    answer.status == Status.SeeOther && answer.location.startsWith("/challenge") && conversationCookieOf(
      answer,
    ).exists(_.startsWith(s"v1.${cell.id}."))

  /** A cell as an edge reaches it: the same cell, with the header an edge adds to what it forwards. What such a cell answers to a sign-in of another
    * cell is the directive (`421`) an edge acts on; for calls that must look as if edge had forwarded them, and nothing else (the real edge is `front`). */
  private def asEdge(cell: CellStand.Cell): ZIO[E2EConfig & Client, Nothing, CellStand.Cell] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
    yield cell.copy(auth = OAuthClient(client.addHeader(Header.Custom(ForwardHeader, "1")), config.copy(authUrl = cell.url)))

  /** What a cell answers an edge with (`HandoffForward.Directive`). */
  private case class Directive(error: String, cell: String, seal: String, replay: Boolean, fallback: Option[String]) derives JsonDecoder

  /** The answer must be the `421` directive of a handoff. */
  private def directiveOf(response: Response): Task[Directive] =
    for
      body <- response.body.asString
      _ <- ZIO.fail(
        RuntimeException(s"expected the 421 directive, got ${response.status}: ${body.take(300)}"),
      ).unless(response.status == Status.MisdirectedRequest)
      directive <- ZIO.fromEither(body.fromJson[Directive]).mapError(error => RuntimeException(s"not a directive [$error]: ${body.take(300)}"))
    yield directive

  private def formEncoded(form: Map[String, String]): String =
    form.map((name, value) => s"${URLEncoder.encode(name, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}").mkString("&")

  /** What an edge posts to the intake of `cell`: the seal, and for a submission the body it was made for. The cell is reached by its service address,
    * as the edge reaches it, with the conversation cookie the browser presented. */
  private def presented(
      cell: CellStand.Cell,
      seal: String,
      cookie: Option[String],
      body: Option[Map[String, String]] = None,
      cookies: List[(String, String)] = Nil,
  ): ZIO[Client, Throwable, Response] =
    for
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${cell.serviceUrl}/cell/handoff")).mapError(RuntimeException(_))
      envelope = Json.Obj(
        List[(String, Json)]("seal" -> Json.Str(seal)) ++
          body.map(form => "body" -> Json.Str(Base64.getUrlEncoder.withoutPadding.encodeToString(formEncoded(form).getBytes("UTF-8"))))*,
      )
      held = cookie.map(value => "__Host-SSO_CONVERSATION" -> value).toList ++ cookies
      post = Request.post(url, Body.fromString(envelope.toJson)).addHeader(Header.ContentType(MediaType.application.json))
      request = if held.isEmpty then post else post.addHeader(Header.Custom("Cookie", held.map((name, value) => s"$name=$value").mkString("; ")))
      response <- client.batched(request)
    yield response

  /** The address typed at `cell` on a new sign-in: the request, the cookie of its conversation, and the answer to the address. Where `cell` is the issuer's
    * address (edge) and the address is a user's of another cell, the answer is that cell's own: its step and its conversation cookie. */
  private def typedAt(cell: CellStand.Cell, setup: Flows.Setup, email: String): Task[(AuthorizeResult, String, SubmitResult)] =
    for
      authorize <- cell.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      typed <- cell.auth.submitEmail(cookie, email, card.csrf)
    yield (authorize, cookie, typed)

  /** The directive a cell, reached as an edge reaches it, answers to an address of a user of another cell typed on a sign-in placed there: the request,
    * the cookie of the conversation, and the directive with its seal. */
  private def directiveForAddress(marked: CellStand.Cell, setup: Flows.Setup, email: String): Task[(AuthorizeResult, String, Directive)] =
    for
      (authorize, cookie, typed) <- typedAt(marked, setup, email)
      directive <- directiveOf(typed.response)
    yield (authorize, cookie, directive)

  /** The address typed on new sign-ins through `front` until one was placed in `placedIn` and was answered by `to`, which is where edge placed it
    * and the cell the address belongs to (bounded: edge places a new sign-in in either of two cells that take users, or in the one). */
  private def typedUntil(
      front: CellStand.Cell,
      setup: Flows.Setup,
      email: String,
      placedIn: CellStand.Cell,
      to: CellStand.Cell,
  ): Task[(AuthorizeResult, SubmitResult)] =
    typedAt(front, setup, email).flatMap: (authorize, cookie, typed) =>
      if cookie.startsWith(s"v1.${placedIn.id}.") && tookBy(to, typed.response) then ZIO.succeed((authorize, typed))
      else ZIO.fail(RuntimeException(s"the sign-in was placed at ${cookie.take(14)} and answered ${typed.response.status} ${typed.location}"))
    .retry(Schedule.recurs(40))

  /** A request pushed through `front` with `claims`, redeemed at the issuer, and the address typed by a user of cell 2: what the answer was, the code
    * cell 2 finished the sign-in with after the code step, and the subject of the tokens it exchanged for (with the verifier of the pushed request). */
  private def pushedAndHanded(
      s: CellStand,
      front: CellStand.Cell,
      setup: Flows.Setup,
      email: String,
      claims: String,
  ): RIO[E2EConfig & Client, (SubmitResult, String, String)] =
    for
      pushed <- front.auth.pushAuthorization(setup.clientId, setup.clientSecret, setup.redirectUri, extraParams = Map("claims" -> claims)).success
      authorized <- front.auth.authorizeRaw(clientId = setup.clientId, redirectUri = setup.redirectUri, requestUri = Some(pushed.requestUri))
        .flatMap(_.assertChallengeRedirect)
      cookie <- ZIO.fromOption(authorized.conversationCookie).orElseFail(RuntimeException("no conversation was begun for the pushed request"))
      card <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      typed <- front.auth.submitEmail(cookie, email, card.csrf)
      secondCookie <- ZIO.fromOption(conversationCookieOf(typed.response))
        .orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${typed.response.status} ${typed.location}"))
      otp <- front.auth.getChallenge(secondCookie).assertStep(ConversationStep.Otp)
      code <- front.auth.submitOtp(secondCookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
      tokens <- s.second.auth.token(
        code,
        pushed.verifier,
        clientId = Some(setup.clientId),
        clientSecret = Some(setup.clientSecret),
        redirectUri = Some(setup.redirectUri),
      ).success
      sub <- subject(tokens.accessToken)
    yield (typed, code, sub.getOrElse(""))

  /** `par.max-request-size` of the stand's `auth` configuration (the stock stand: 8192), which says how large a request can be pushed and so which of the
    * cases about size can run. The cells of the stand are started on the same file. */
  private val parMaxRequestSize: Int =
    scala.util.Try(
      "(?s)par\\s*\\{[^}]*?max-request-size\\s*=\\s*(\\d+)".r
        .findFirstMatchIn(java.nio.file.Files.readString(java.nio.file.Path.of(sys.env.getOrElse("AUTH_ENV_CONF", "../auth/dev/env.conf"))))
        .map(_.group(1).toInt),
    ).toOption.flatten.getOrElse(8192)

  /** What an answer shows of where it sends the browser: the status, the location, the cell whose conversation cookie it sets. */
  private def shapeOf(answer: SubmitResult): (Status, String, Option[String]) =
    (answer.response.status, answer.location, conversationCookieOf(answer.response).map(_.split('.').take(2).mkString(".")))

  /** The conversation of `setup` at `cell` up to the code step's answer. At the issuer's address an address that belongs to another cell is answered with
    * that cell's step and its conversation cookie (edge carried the sign-in over), and the code is asked, and typed, there; and a cell that takes no users
    * hands the registration, once the code is verified, to one that does, which edge carries over too, so the last answer is the redirect with the code
    * when the sign-in has finished. */
  private def codeSubmitted(
      cell: CellStand.Cell,
      setup: Flows.Setup,
      email: String,
  ): RIO[E2EConfig & Client, (AuthorizeResult, SubmitResult)] =
    for
      (authorize, cookie, typed) <- typedAt(cell, setup, email)
      held = conversationCookieOf(typed.response).getOrElse(cookie)
      otp <- cell.auth.getChallenge(held).assertStep(ConversationStep.Otp)
      submitted <- cell.auth.submitOtp(held, fixedOtp, otp.csrf)
    yield (authorize, submitted)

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
  private case class LoginUser(userId: java.util.UUID, sub: Option[String], login: String, password: String, setup: Flows.Setup)

  /** Registers a user at cell 2 and gives it a login and a password through central, which sets both in the cell that
    * holds the user. The login travels by central's outbox, so a sign-in at cell 2 is repeated, within a bound, until
    * cell 2 knows the login. */
  private def loginUserOfSecond(s: CellStand): ZIO[OAuthClient & CentralApi & CellStand & E2EConfig & Client, Throwable, LoginUser] =
    loginUserOf(s, s.second)

  /** The same for a user of `cell`. */
  private def loginUserOf(s: CellStand, cell: CellStand.Cell): ZIO[OAuthClient & CentralApi & CellStand & E2EConfig & Client, Throwable, LoginUser] =
    loginUserOfCell(s, cell, s.takesUsers(cell))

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
      setup <- s.nextRegistrationAt(cell, registering)
      registered <- registering(register(cell, setup, setup.email.get))
      sub <- subject(registered.tokens.accessToken)
      userId <- ZIO.fromOption(sub).mapBoth(_ => RuntimeException("the token has no sub"), java.util.UUID.fromString)
      login <- CentralApi.login("cell")
      password = "Cell-Stand-Pass-2!"
      patched <- central.patch("/users", Json.Obj("id" -> Json.Str(userId.toString), "login" -> Json.Str(login)))
      _ <- ZIO.fail(RuntimeException(s"central refused the login: ${patched.status} ${patched.body}")).unless(patched.status.isSuccess)
      _ <- auth.flushUserOutbox()
      _ <- auth.setUserPassword(userId, password)
      user = LoginUser(userId, sub, login, password, setup)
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

  /** A POST of `form` at `location` through edge, with the conversation cookie the browser holds. */
  private def posted(
      location: String,
      form: Map[String, String],
      cookie: Option[String],
      headers: List[(String, String)] = Nil,
  ): ZIO[E2EConfig & Client, Throwable, SubmitResult] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}$location")).mapError(RuntimeException(_))
      request = Request.post(url, Body.fromString(formEncoded(form))).addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
      response <- client.batched(withHeaders(withConversation(request, cookie), headers))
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
      request = Request.post(url, Body.fromString(formEncoded(form)))
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
        .addHeaders(zio.http.Headers(BrowserHeaders.map((name, value) => Header.Custom(name, value))))
        .addHeader(Header.Custom("Cookie", cookies.map((name, value) => s"$name=$value").mkString("; ")))
      response <- client.batched(request)
    yield SubmitResult(response)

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

  /** The role that carries the permission edge asks for on the account page (`auth-settings:manage`). */
  private val AccountRole = "user"

  /** The sessions of the account page `auth` serves through edge, as ids, and the status: the page is what edge answers, whichever cell it asked. */
  private def accountSessions(auth: OAuthClient, accessToken: String): Task[(Status, String, Chunk[String])] =
    for
      page <- auth.edgeAccountPage(Some(accessToken))
      sessions <- if page.status == Status.Ok then page.formItems("sessions") else ZIO.succeed(Chunk.empty[Json.Obj])
    yield (page.status, page.body, sessions.flatMap(_.str("id")))

  /** A user of `cell` who holds the role of the account page, and the tokens of a sign-in at that cell with the session id of it. */
  private def accountUserOf(
      s: CellStand,
      cell: CellStand.Cell,
  ): ZIO[OAuthClient & CentralApi & CellStand & E2EConfig & Client, Throwable, (LoginUser, String, String)] =
    for
      auth <- ZIO.service[OAuthClient]
      user <- loginUserOf(s, cell)
      _ <- auth.assignUserRoles(user.userId, Set(AccountRole))
      _ <- auth.flushUserOutbox()
      tokens <- signInAt(cell, s.loginClient, user)
      sid <- tokens.idToken.fold(ZIO.fail(RuntimeException("no id_token")))(segment(_, 1)).map(_.str("sid"))
      session <- ZIO.fromOption(sid).orElseFail(RuntimeException("the id_token has no sid"))
    yield (user, tokens.accessToken, session)

  /** What the topology says of a cell that was deleted. */
  private def retiredOfTopology(central: CentralApi, id: String): Task[Json.Obj] =
    central.get("/configuration/topology").flatMap(_.items("retiredCells")).flatMap: cells =>
      ZIO.fromOption(cells.find(_.str("cellId").contains(id))).orElseFail(RuntimeException(s"the topology has no deleted cell $id"))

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
      // A user of another cell is signed in by that cell: edge carries the submission there, and the answer is the redirect with its code.
      code <- front.auth.submitLoginPassword(cookie, user.login, user.password, card.csrf).flatMap(_.assertRedirect)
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

  /** A refresh at the issuer's address with a DPoP proof for `/token`: the status and the body as the client sees them. */
  private def issuerRefreshDpop(
      front: CellStand.Cell,
      client: CellStand.RegisteredClient,
      refreshToken: String,
      prover: DpopProver,
  ): ZIO[E2EConfig & Client, Throwable, (Status, String)] =
    for
      config <- ZIO.service[E2EConfig]
      proof <- prover.proof(Method.POST, s"${config.authUrl}/token")
      answered <- formPosted(
        front.url,
        "/token",
        List("grant_type" -> "refresh_token", "refresh_token" -> refreshToken),
        client,
        List("DPoP" -> proof),
      )
    yield answered

  /** A user of `from` holds a DPoP-bound grant and is moved to `to`. The first refresh after the move is the one that carries the token over; the same
    * refresh token sent again (a client that lost the answer) is answered again, from the token that replaced it, and the family is not revoked. */
  private def issuerBoundRefreshRepeatedAfterMove(from: CellStand.Cell, to: CellStand.Cell) =
    for
      s <- stand
      central <- ZIO.service[CentralApi]
      front <- front
      user <- loginUserOf(s, from)
      client = s.loginClient
      prover <- DpopProver.make
      // The proof names the issuer as the cells know it (see [[issuerBoundToken]]), which `front.auth` would not: it names edge's address.
      config <- ZIO.service[E2EConfig]
      (code, verifier) <- issuerCode(front, client, user, "openid offline_access")
      proof <- prover.proof(Method.POST, s"${config.authUrl}/token")
      exchanged <- formPosted(
        front.url,
        "/token",
        List("grant_type" -> "authorization_code", "code" -> code, "code_verifier" -> verifier, "redirect_uri" -> client.redirectUri),
        client,
        List("DPoP" -> proof),
      )
      _ <- ZIO.fail(RuntimeException(s"the bound exchange was refused: ${exchanged._1} ${exchanged._2}")).unless(exchanged._1 == Status.Ok)
      held <- ZIO.fromOption(exchanged._2.fromJson[Json.Obj].toOption).orElseFail(RuntimeException("no token answer"))
      rt1 <- ZIO.fromOption(held.str("refresh_token")).orElseFail(RuntimeException("no refresh token"))
      accessToken <- ZIO.fromOption(held.str("access_token")).orElseFail(RuntimeException("no access token"))
      heldCnf <- segment(accessToken, 1).map(_.get("cnf").flatMap(_.asObject).flatMap(_.str("jkt")))
      _ <- moved(central, user.userId.toString, to.id)
      first <- issuerRefreshDpop(front, client, rt1, prover)
      second <- issuerRefreshDpop(front, client, rt1, prover)
      refreshOf = (answer: (Status, String)) => answer._2.fromJson[Json.Obj].toOption.flatMap(_.str("refresh_token"))
      // The first refresh carries the grant over: the token of the new cell is the one given. The repeat is answered from the tip of the family, which is
      // renewed in place for a bound token, so the client keeps the token it presented (the one of the cell it left) and is not given another.
      next <- ZIO.fromOption(refreshOf(first)).orElseFail(RuntimeException(s"no refresh token in the answer: ${first._2.take(200)}"))
      alive <- front.auth.introspect(next, clientId = Some(client.clientId), clientSecret = Some(client.clientSecret)).success
      third <- issuerRefreshDpop(front, client, next, prover)
    yield assertTrue(heldCnf.contains(prover.jkt)).label(s"the grant held before the move is bound to the client's key: $heldCnf") &&
      assertTrue(first._1 == Status.Ok, second._1 == Status.Ok)
        .label(
          s"the refresh token of the cell the user left, sent twice after the move, is answered both times: ${first._1} ${second._1} ${second._2.take(200)}",
        ) &&
      assertTrue(next.startsWith(s"v1.${to.id}."))
        .label(s"the first answer carries a refresh token of ${to.id}: $next") &&
      assertTrue(refreshOf(second).contains(rt1))
        .label(s"the repeat is answered with the token the client presented, renewed in place: ${refreshOf(second)}") &&
      assertTrue(alive.active, third._1 == Status.Ok)
        .label(s"the family is alive after the repeat: active ${alive.active}, a further refresh ${third._1} ${third._2.take(200)}")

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
        setup <- s.nextRegistrationAt(s.second)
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
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        // The same address at cell 1: the directory answers that cell 2 holds its user, so cell 1 sends no code and
        // creates nothing; it answers an edge with the directive for cell 2 (the cases below follow it through edge).
        marked <- asEdge(s.first)
        (_, _, atOther) <- typedAt(marked, setup, email)
        directive <- directiveOf(atOther.response)
        found <- central.get("/users", "email" -> email).flatMap(_.items("users"))
        // Signing in again at cell 2 is the same user: the claim answered the same id.
        again <- register(s.second, setup, email)
        subAgain <- subject(again.tokens.accessToken)
      yield assertTrue(directive.cell == s.second.id, directive.error == "handoff")
        .label(s"cell 1 does not go on with the sign-in but hands it to cell 2, in the directive an edge carries out: $directive") &&
        assertTrue(
          found.flatMap(_.str("id")) == Chunk.fromIterable(sub),
        ).label(s"central finds one user for the address, the one of cell 2: $found") &&
        assertTrue(subAgain == sub).label("a second sign-in at cell 2 is the same user")
    },
    test("an address claimed in cell 2 before its code is confirmed in cell 1 is sent to cell 2 to sign in again, and no second user is made") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        setup <- s.nextRegistrationAt(s.first)
        email = setup.email.get
        marked <- asEdge(s.first)
        // The address is nobody's: cell 1 sends its code and waits for it.
        (_, cookie, typed) <- typedAt(marked, setup, email)
        held = conversationCookieOf(typed.response).getOrElse(cookie)
        otp <- marked.auth.getChallenge(held).assertStep(ConversationStep.Otp)
        // Meanwhile the same address is registered by another sign-in, and its user is moved to cell 2.
        registered <- register(s.first, setup, email)
        sub <- subject(registered.tokens.accessToken)
        userId <- ZIO.fromOption(sub).orElseFail(RuntimeException("the token has no sub"))
        record <- moved(central, userId, s.second.id)
        // The code of the first sign-in is right, and cell 2 holds the address now: cell 1 creates nothing and answers an edge with the directive
        // for cell 2, sealed as an address typed there, so cell 2 asks for a code of its own.
        submitted <- marked.auth.submitOtp(held, fixedOtp, otp.csrf)
        directive <- directiveOf(submitted.response)
        found <- central.get("/users", "email" -> email).flatMap(_.items("users"))
      yield assertTrue(record.str("cell").contains(s.second.id)).label(s"the directory names cell 2: ${record.toJson}") &&
        assertTrue(directive.cell == s.second.id, directive.error == "handoff", !directive.replay)
          .label(s"cell 1 hands the sign-in to cell 2: $directive") &&
        assertTrue(purposeOf(directive.seal).contains("address"))
          .label("as an address typed, which carries no verified code, and not as a registration") &&
        assertTrue(found.flatMap(_.str("id")) == Chunk.fromIterable(sub)).label(s"central finds the one user, of cell 2: $found")
    },
    test("an address nobody holds becomes a user of the cell that took the registration") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        one <- s.nextRegistrationAt(s.first)
        two <- s.nextRegistrationAt(s.second)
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
        setup <- s.nextRegistrationAt(s.second)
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
        returning <- s.nextRegistrationAt(s.second)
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
    // versolauth/versola#557: a sign-in that belongs to another cell is carried there by edge, over the network between them. The browser is never
    // given a seal, a redirect to a handoff route, a cookie, or a `421`: it is answered with what the other cell answered.
    test(
      "an address typed at the issuer by a user of cell 2, whose sign-in was placed in cell 1, is answered with cell 2's step and conversation cookie and nothing of the handoff, and cell 1 keeps its conversation",
    ) {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        // The user exists in cell 2.
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        takenBefore <- baseline(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "address")))
        sealedBefore <- baseline(cellsCounter("auth_handoff_seal_chars_count", Map("kind" -> "address")))
        relayedBefore <- baseline(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "relayed")))
        secondsBefore <- baseline(edgeCounter("edge_issuer_handoff_seconds_count", Map.empty))
        // A new browser, through edge: nothing says who it is, so the sign-in is placed in the open cell, cell 1. The address typed is not cell 1's.
        (authorize, firstCookie, typed) <- typedAt(front, setup, email)
        secondCookie <- ZIO.fromOption(conversationCookieOf(typed.response))
          .orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${typed.response.status} ${typed.location}"))
        clean <- nothingOfTheHandoff(typed.response)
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
        // Cell 1 kept its conversation: what the person typed there can be answered again.
        kept <- front.auth.getChallenge(firstCookie).assertStep(ConversationStep.Credential)
        takenAfter <- awaited(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "address")), takenBefore + 1)
        sealedAfter <- awaited(cellsCounter("auth_handoff_seal_chars_count", Map("kind" -> "address")), sealedBefore + 1)
        relayedAfter <- awaited(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "relayed")), relayedBefore + 1)
        secondsAfter <- awaited(edgeCounter("edge_issuer_handoff_seconds_count", Map.empty), secondsBefore + 1)
      yield assertTrue(firstCookie.startsWith(s"v1.${s.first.id}.")).label(s"the sign-in was placed in cell 1: $firstCookie") &&
        assertTrue(typed.response.status == Status.SeeOther, tookBy(s.second, typed.response))
          .label(s"the browser is answered as cell 2 answers: ${typed.response.status} ${typed.location}") &&
        clean &&
        assertTrue(!typed.location.contains(email.takeWhile(_ != '@'))).label("the address is not in the redirect") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), code.startsWith(s"v1.${s.second.id}."))
          .label(s"the sign-in continues and finishes in cell 2: $secondCookie $code") &&
        assertTrue(subAgain == sub).label("as the user cell 2 holds, with the PKCE of the request that was placed in cell 1") &&
        assertTrue(kept.csrf.nonEmpty).label("cell 1 keeps its conversation") &&
        assertTrue(takenAfter == takenBefore + 1).label(s"auth_handoff_taken_total{purpose=address}: $takenBefore to $takenAfter") &&
        assertTrue(sealedAfter == sealedBefore + 1).label(s"auth_handoff_seal_chars{kind=address} counted the seal: $sealedBefore to $sealedAfter") &&
        assertTrue(relayedAfter == relayedBefore + 1).label(s"edge_issuer_handoff_total{outcome=relayed}: $relayedBefore to $relayedAfter") &&
        assertTrue(secondsAfter == secondsBefore + 1).label(s"edge_issuer_handoff_seconds timed the hop: $secondsBefore to $secondsAfter")
    },
    // The key a cell seals a hand-over with is replaced on request (versolauth/versola#557): central makes a new one and deletes the old at once, and
    // nothing tells the cells: every cell polls the cells sync, every `cells-refresh-interval` (15 seconds unless the cell's config says otherwise,
    // and the stand's generated configs do not). So the test waits for the poll, which is what the operator waits for, and no more than one
    // interval and a margin: until then a seal made by cell 1 is signed with the key that is gone and is refused. The seals are read from the directive
    // cell 1 answers an edge with, and presented to cell 2 as the edge does.
    test(
      "a cell's handoff key replaced on request: its next seal names the new key and is taken by the other cell, and a seal of the old key is not",
    ) {
      for
        s <- stand
        marked <- asEdge(s.first)
        central <- ZIO.service[CentralApi]
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        // The user exists in cell 2.
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        // A sign-in handed over under the key cell 1 has now: which key signed the seal is in its header, and the seal is kept unspent.
        (_, oldCookie, before) <- directiveForAddress(marked, setup, email)
        rotated <- central.post("/configuration/cells/handoff-key/rotate", Json.Obj("cellId" -> Json.Str(s.first.id)))
        newKeyId <- rotated.obj.map(_.str("keyId"))
        rotatedAt <- Clock.instant
        // Polled, not slept for: a sign-in is typed at cell 1 once a second until the seal it hands over is signed with the new key.
        polled <- directiveForAddress(marked, setup, email)
          .repeat(Schedule.recurUntil[(AuthorizeResult, String, Directive)]((_, _, directive) =>
            kidOf(directive.seal) == newKeyId,
          ) && Schedule.spaced(1.second))
          .timeout(CellsRefreshInterval + RefreshMargin)
          .someOrFail(RuntimeException(s"cell 1 still signed with the old key $CellsRefreshInterval and $RefreshMargin after the key was replaced"))
        appliedAt <- Clock.instant
        (authorize, newCookie, now, _) = polled
        taken <- presented(s.second, now.seal, Some(newCookie))
        secondCookie <- ZIO.fromOption(conversationCookieOf(taken)).orElseFail(RuntimeException(s"cell 2 did not take the seal: ${taken.status}"))
        otp <- s.second.auth.getChallenge(secondCookie).assertStep(ConversationStep.Otp)
        code <- s.second.auth.submitOtp(secondCookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(setup.clientId),
          clientSecret = Some(setup.clientSecret),
          redirectUri = Some(setup.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
        // The seal made under the old key, kept from before: the key is gone from the cells' lists, so it is not taken. Cell 2 counts why it refused
        // it: `forged` (a signature none of the keys it knows made), and not `expired`, which a seal that waited too long would be. The seal is 15
        // seconds long, with a leeway, and the page it is refused with is the one of a sign-in that cannot go on.
        forgedBefore <- baseline(cellsCounter("auth_handoff_refused_total", Map("reason" -> "forged")))
        expiredBefore <- baseline(cellsCounter("auth_handoff_refused_total", Map("reason" -> "expired")))
        refused <- presented(s.second, before.seal, Some(oldCookie))
        forgedAfter <- awaited(cellsCounter("auth_handoff_refused_total", Map("reason" -> "forged")), forgedBefore + 1)
        expiredAfter <- cellsCounter("auth_handoff_refused_total", Map("reason" -> "expired"))
        refusedPage <- expiredPage(refused, ofClient = true, code = "forged")
      yield assertTrue(rotated.status == Status.Ok).label(s"central replaces the key: ${rotated.status} ${rotated.body}") &&
        assertTrue(
          newKeyId.exists(_.nonEmpty),
          !rotated.body.contains("privateKey"),
        ).label(s"and answers the id of the new key only: ${rotated.body}") &&
        assertTrue(java.time.Duration.between(rotatedAt, appliedAt).compareTo(CellsRefreshInterval + RefreshMargin) <= 0)
          .label(s"the new key was in use within the refresh interval and a margin: $rotatedAt to $appliedAt") &&
        assertTrue(kidOf(before.seal).exists(_.nonEmpty), kidOf(now.seal) == newKeyId, kidOf(before.seal) != kidOf(now.seal))
          .label(s"the kid in the header of the seal changed: ${kidOf(before.seal)} then ${kidOf(now.seal)}, central named $newKeyId") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), code.startsWith(s"v1.${s.second.id}."))
          .label(s"cell 2 takes the seal made under the new key and the sign-in finishes there: $secondCookie $code") &&
        assertTrue(sub == subAgain).label("as the user cell 2 holds") &&
        refusedPage.label("a seal made under the replaced key is refused with the page of a sign-in that cannot go on, as forged") &&
        assertTrue(forgedAfter == forgedBefore + 1, expiredAfter == expiredBefore)
          .label(s"counted as forged, and not as expired: forged $forgedBefore to $forgedAfter, expired $expiredBefore to $expiredAfter")
    },
    // A seal is single use and is bound to the browser it was made for and, for a submission, to the body. These are checked at the intake of the cell, which
    // is what an edge posts to, so they are presented as an edge would: the directive cell 1 answers with is the seal, and the cookie and the body are what
    // the browser sent.
    test(
      "a seal is single use, bound to the conversation cookie and to the body: the same envelope again, with another cookie or with another body is refused at the cell's intake: the expired page for another cookie and a second use, a bare 400 for another body, all with X-Versola-Handoff-Refused",
    ) {
      for
        s <- stand
        marked <- asEdge(s.first)
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        _ <- register(s.second, setup, email)
        user <- loginUserOfSecond(s)
        anotherBefore <- baseline(cellsCounter("auth_handoff_refused_total", Map("reason" -> "another_browser")))
        bodyBefore <- baseline(cellsCounter("auth_handoff_refused_total", Map("reason" -> "body")))
        replayedBefore <- baseline(cellsCounter("auth_handoff_refused_total", Map("reason" -> "replayed")))
        // An address: bound to the conversation cookie of the browser it was typed in.
        (_, cookie, address) <- directiveForAddress(marked, setup, email)
        (_, otherCookie, _) <- placed(marked, s.loginClient)
        withOther <- presented(s.second, address.seal, Some(otherCookie))
        withNone <- presented(s.second, address.seal, None)
        // The refusals above did not spend it: the browser it was made in is served, once.
        taken <- presented(s.second, address.seal, Some(cookie))
        again <- presented(s.second, address.seal, Some(cookie))
        // A password submission: bound to the body it was made for, as well.
        (_, formCookie, card) <- placed(marked, s.loginClient)
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        submitted <- marked.auth.submitLoginPassword(formCookie, user.login, user.password, card.csrf)
        submission <- directiveOf(submitted.response)
        otherBody <- presented(s.second, submission.seal, Some(formCookie), Some(form.updated("password", "Another-Pass-1!")))
        noBody <- presented(s.second, submission.seal, Some(formCookie), None)
        bodyOfAnother <- presented(s.second, submission.seal, Some(otherCookie), Some(form))
        finished <- presented(s.second, submission.seal, Some(formCookie), Some(form))
        code <- SubmitResult(finished).assertRedirect
        submissionAgain <- presented(s.second, submission.seal, Some(formCookie), Some(form))
        anotherAfter <- awaited(cellsCounter("auth_handoff_refused_total", Map("reason" -> "another_browser")), anotherBefore + 3)
        bodyAfter <- awaited(cellsCounter("auth_handoff_refused_total", Map("reason" -> "body")), bodyBefore + 2)
        replayedAfter <- awaited(cellsCounter("auth_handoff_refused_total", Map("reason" -> "replayed")), replayedBefore + 2)
        withOtherPage <- expiredPage(withOther, ofClient = true, code = "another_browser")
        withNonePage <- expiredPage(withNone, ofClient = true, code = "another_browser")
        againPage <- expiredPage(again, ofClient = true, code = "replayed")
        otherBodyPage <- bareRefusal(otherBody, Status.BadRequest, "body")
        noBodyPage <- bareRefusal(noBody, Status.BadRequest, "body")
        bodyOfAnotherPage <- expiredPage(bodyOfAnother, ofClient = true, code = "another_browser")
        submissionAgainPage <- expiredPage(submissionAgain, ofClient = true, code = "replayed")
      yield assertTrue(address.replay == false, submission.replay, submission.cell == s.second.id)
        .label(s"an address is sealed without a body and a submission with one: ${address.replay} ${submission.replay}") &&
        withOtherPage.label("an address presented with another conversation's cookie") &&
        withNonePage.label("an address presented with no cookie") &&
        assertTrue(tookBy(s.second, taken)).label(s"the refusals did not spend the seal: ${taken.status} ${taken.location}") &&
        againPage.label("the same seal a second time") &&
        otherBodyPage.label("a submission presented with another body") &&
        noBodyPage.label("a submission presented with no body") &&
        bodyOfAnotherPage.label("a submission presented with the right body and another conversation's cookie") &&
        assertTrue(
          code.startsWith(s"v1.${s.second.id}."),
        ).label(s"the right cookie and body are served, and the refusals did not spend the seal: $code") &&
        submissionAgainPage.label("the same submission a second time") &&
        assertTrue(anotherAfter == anotherBefore + 3).label(s"counted as another_browser: $anotherBefore to $anotherAfter") &&
        assertTrue(bodyAfter == bodyBefore + 2).label(s"counted as body: $bodyBefore to $bodyAfter") &&
        assertTrue(replayedAfter == replayedBefore + 2).label(s"counted as replayed: $replayedBefore to $replayedAfter")
    },
    // The seal no longer travels through the browser, and the routes and the cookie it used are gone; the intake is on the cell's service address only.
    test(
      "the issuer's address does not serve the intake of a handoff or the retired routes, and a handoff cookie a browser still holds is not taken",
    ) {
      for
        s <- stand
        front <- front
        marked <- asEdge(s.first)
        client <- ZIO.service[Client]
        config <- ZIO.service[E2EConfig]
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        _ <- register(s.second, setup, email)
        (_, cookie, address) <- directiveForAddress(marked, setup, email)
        // A real seal and a real cookie, posted to the intake at the issuer's address, which is edge's: not a route there, whatever method.
        url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}/cell/handoff")).mapError(RuntimeException(_))
        envelope = Json.Obj("seal" -> Json.Str(address.seal)).toJson
        posted <- client.batched(
          withConversation(Request.post(url, Body.fromString(envelope)).addHeader(Header.ContentType(MediaType.application.json)), Some(cookie)),
        )
        fetched <- client.batched(Request.get(url))
        // The same seal under a path that climbs out of `/challenge` to the intake, in the spellings a client can send: edge forwards what is under
        // `/challenge` to a cell, and a cell that read `..` as a step up would serve the intake from the outside.
        climbing <- ZIO.foreach(
          List(
            "/challenge/../cell/handoff",
            "/challenge/%2e%2e/cell/handoff",
            "/challenge/%2E%2E/cell/handoff",
            "/challenge/./../cell/handoff",
            "/challenge/..%2fcell/handoff",
            "/challenge/%2e%2e%2fcell%2fhandoff",
            "//cell/handoff",
            "/challenge//../cell/handoff",
          ),
        ): path =>
          for
            climbUrl <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}$path")).mapError(RuntimeException(_))
            answer <- client.batched(
              withConversation(
                Request.post(climbUrl, Body.fromString(envelope)).addHeader(Header.ContentType(MediaType.application.json)),
                Some(cookie),
              ),
            )
          yield (path, answer.status, answer.rawHeader(RefusedHeader), conversationCookieOf(answer))
        // The retired routes of the browser-carried handoff, with the conversation cookie and with the cookie it was carried in.
        retired <- ZIO.foreach(List("/challenge/handoff", "/challenge/registration")): path =>
          for
            plain <- got(path, Some(cookie))
            withCookie <- got(path, None, List("Cookie" -> s"__Host-SSO_CONVERSATION=$cookie; $RetiredHandoffCookie=${address.seal}"))
          yield (path, plain.status, withCookie.status)
        // Nothing was spent: the seal is taken at the cell.
        taken <- presented(s.second, address.seal, Some(cookie))
      yield assertTrue(posted.status == Status.NotFound, fetched.status == Status.NotFound)
        .label(s"/cell/handoff is not served at the issuer's address: POST ${posted.status}, GET ${fetched.status}") &&
        assertTrue(climbing.forall((_, status, refused, started) => status == Status.NotFound && refused.isEmpty && started.isEmpty))
          .label(s"no spelling of a path that climbs to /cell/handoff reaches it: $climbing") &&
        assertTrue(retired.forall((_, plain, withCookie) => plain == Status.NotFound && withCookie == Status.NotFound))
          .label(s"the retired routes are gone, with or without the old cookie: $retired") &&
        assertTrue(tookBy(s.second, taken)).label(s"and the seal that was posted at edge was not taken by anything: ${taken.status}")
    },
    // A cell has two addresses. The one a client and a browser are sent to serves the OAuth and OpenID Connect surface only: what central and an edge
    // ask of a cell is on its additional listener, which is never published, so no credential is needed to be refused at the published one.
    test("a cell's own address serves none of the routes central and an edge call: they are on its service address only") {
      val serviceRoutes = List(
        Method.POST -> "/cell/handoff",
        Method.GET -> "/cell/fingerprints",
        Method.PUT -> "/users",
        Method.GET -> "/users/claims",
        Method.POST -> "/users/departures",
        Method.POST -> "/users/arrivals",
        Method.GET -> "/users/departures/summary",
        Method.POST -> "/cell/tombstones/import",
        Method.POST -> "/antifraud/lists/check",
        Method.POST -> "/service/configuration/sync",
        Method.GET -> "/settings",
      )
      def asked(base: String) =
        ZIO.serviceWithZIO[Client]: client =>
          ZIO.foreach(serviceRoutes): (method, path) =>
            ZIO.fromEither(URL.decode(s"$base$path")).mapError(RuntimeException(_)).flatMap: url =>
              client.batched(Request(method = method, url = url, body = Body.fromString("{}"))).map(answer => (s"$method $path", answer.status))
      for
        s <- stand
        published <- ZIO.foreach(List(s.first, s.second))(cell => asked(cell.url))
        // The same requests at the service address find a route, and are refused for what they lack: nobody authenticated them.
        service <- asked(s.second.serviceUrl)
      yield assertTrue(published.flatten.forall((_, status) => status == Status.NotFound))
        .label(s"no service route at the address clients are sent to: ${published.flatten.filterNot((_, status) => status == Status.NotFound)}") &&
        assertTrue(service.forall((_, status) => status != Status.NotFound))
          .label(s"each of them is a route at the service address: ${service.filter((_, status) => status == Status.NotFound)}")
    },
    // What the change exists for: the seal used to ride in a cookie capped at 3400 characters (about 2.4 KiB of request parameters), and a client whose request
    // was larger could not sign in a user of another cell. The seal now goes from cell to cell through edge, in a body. The request is pushed (RFC 9126), as
    // a client of the default `fapi2` profile does, and the sign-in is placed in cell 1; its claims are the part that makes it large (`state` is held to 128).
    // The stand's `par.max-request-size` is 8192, so 6 KiB is the largest round size the transports admit here.
    test(
      "a pushed request with 2 KiB of claims (under the old cap) and with 6 KiB (far above it) is handed to cell 2 through edge and finishes there",
    ) {
      for
        s <- stand
        front <- front
        results <- ZIO.foreach(List(2 * 1024, 6 * 1024)): length =>
          for
            setup <- s.nextRegistrationAt(s.second)
            email = setup.email.get
            registered <- register(s.second, setup, email)
            sub <- subject(registered.tokens.accessToken)
            handed <- pushedAndHanded(s, front, setup, email, largeClaims(length))
          yield (length, handed, sub)
      yield assertTrue(
        results.forall { case (_, (typed, code, subAgain), sub) =>
          tookBy(s.second, typed.response) && code.startsWith(s"v1.${s.second.id}.") && sub.contains(subAgain)
        },
      ).label(s"each size was handed to cell 2 and finished there, as the user it holds: ${results.map((length, handed, _) =>
          (length, handed._1.response.status, handed._2.take(14)),
        )}")
    },
    // Where the stand's PAR limit is raised (see `.stand-557/hs-run.sh`): 20 KiB of claims, which no seal in a cookie could carry. Ignored with the stock stand.
    test("a pushed request with 20 KiB of claims is handed to cell 2 through edge and finishes there") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        (typed, code, subAgain) <- pushedAndHanded(s, front, setup, email, largeClaims(20 * 1024))
      yield assertTrue(tookBy(s.second, typed.response), code.startsWith(s"v1.${s.second.id}."), sub.contains(subAgain))
        .label(s"20 KiB of claims were handed to cell 2: ${typed.response.status} ${typed.location}")
    } @@ (if parMaxRequestSize >= 40 * 1024 then TestAspect.identity else TestAspect.ignore),
    // The parameters of a request are held to 128 KiB where cells are used, so that none is too large to be sent: the cell refuses the request where the
    // client is told, with `invalid_request` in the redirect to it. The pushed form is as large as a request body may be (100 KiB, `RequestBodyLimits`), and
    // it weighs more as the JSON a seal carries because every control character of the value is written as six; and a request just under is taken.
    test("a pushed request whose parameters are over 128 KiB is refused with invalid_request, and one of 60 KiB is handed over") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        // Just under: the claims, 60 KiB.
        (typed, code, subAgain) <- pushedAndHanded(s, front, setup, email, largeClaims(60 * 1024))
        // Over: a `nonce` of 30000 control characters is 90000 bytes of form (`%01` each) and 180000 of JSON (`\u0001` each).
        over <- front.auth.pushAuthorization(
          setup.clientId,
          setup.clientSecret,
          setup.redirectUri,
          extraParams = Map("nonce" -> ("\u0001" * 30000)),
        ).success
        refused <- front.auth.authorizeRaw(clientId = setup.clientId, redirectUri = setup.redirectUri, requestUri = Some(over.requestUri))
      yield assertTrue(tookBy(s.second, typed.response), code.startsWith(s"v1.${s.second.id}."), sub.contains(subAgain))
        .label(s"60 KiB of claims are handed over: ${typed.response.status}") &&
        assertTrue(refused.response.status == Status.SeeOther, errorOf(refused).contains("invalid_request"), refused.conversationCookie.isEmpty)
          .label(s"over 128 KiB is refused to the client: ${refused.response.status} ${refused.location}")
    } @@ (if parMaxRequestSize >= 100 * 1024 then TestAspect.identity else TestAspect.ignore),
    // The cookies the browser holds for the issuer all go to the first cell, and the second hop is posted to the other with them (rebuilt, less edge's own
    // session) and the body; edge and auth read a request header block of at most 8192 bytes (zio-http's default). A browser that holds a session in cell 1,
    // its device cookie and an edge session is the worst the stand can make, and the request is a large one (a GET: the server reads a request line of at most 4096 bytes, so what is larger is pushed, in the cases above): if it is not taken, the sizes are in the
    // label and no limit is raised for it.
    test(
      "a login and password submitted from a browser that holds its other cookies too, for a request with 2 KiB of claims, are taken by cell 2 through edge",
    ) {
      for
        s <- stand
        front <- front
        // A browser with a session in cell 1: its cookie, the device cookie that sign-in gave it, and an edge session made of a token of it.
        first <- s.nextRegistrationAt(s.first)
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
        large <- front.auth.authorize(
          clientId = Some(s.loginClient.clientId),
          redirectUri = Some(s.loginClient.redirectUri),
          claims = Some(largeClaims(2 * 1024)),
        ).assertChallengeRedirect
        firstCookie = large.conversationCookie.get
        card <- front.auth.getChallenge(firstCookie).assertStep(ConversationStep.Credential)
        cookies = List(
          "__Host-SSO_CONVERSATION" -> firstCookie,
          "__Host-SSO_SESSION" -> session,
          "__Host-SSO_USER_AGENT_ID" -> device,
          "EDGE_SESSION" -> s"e2e-cell-stand:${held.accessToken}",
        )
        sizes = cookies.map((name, value) => s"$name=${name.length + 1 + value.length}").mkString(", ")
        headerBytes = cookies.map((name, value) => name.length + 1 + value.length).sum + 2 * (cookies.size - 1) +
          BrowserHeaders.map((name, value) => name.length + 2 + value.length + 2).sum
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        finished <- postedAsBrowser("/challenge/login-password", form, cookies)
        code <- finished.assertRedirect
        clean <- nothingOfTheHandoff(finished.response)
      yield assertTrue(code.startsWith(s"v1.${s.second.id}."))
        .label(
          s"cell 2 took it and finished the sign-in, with about $headerBytes bytes of cookies and browser headers (cookie sizes: $sizes): ${finished.response.status}",
        ) && clean
    },
    test("a handed-over sign-in lands on the first factor of the client's flow: a password, where the flow asks for one first") {
      for
        s <- stand
        auth <- ZIO.service[OAuthClient]
        front <- front
        setup <- s.nextRegistrationAt(s.second)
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
        secondCookie <- ZIO.fromOption(conversationCookieOf(typed.response))
          .orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${typed.response.status} ${typed.location}"))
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
      yield assertTrue(firstCookie.startsWith(s"v1.${s.first.id}."), tookBy(s.second, typed.response))
        .label(s"placed in cell 1 and answered by cell 2: ${typed.response.status} ${typed.location}") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), code.startsWith(s"v1.${s.second.id}."))
          .label("the password was asked and checked in cell 2") &&
        assertTrue(subAgain == sub).label("and the sign-in is the user cell 2 holds")
    },
    test("a request with a login_hint of a user of cell 2, placed in cell 1, is answered by cell 2 through edge, and goes on there") {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        registered <- register(s.second, setup, email)
        sub <- subject(registered.tokens.accessToken)
        takenBefore <- baseline(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "authorize")))
        // No address is typed: the client names it. The request is placed in cell 1, which does not hold it; `/authorize` has no page to go back to.
        hinted <- front.auth.authorizeRaw(clientId = setup.clientId, redirectUri = setup.redirectUri, loginHint = Some(email))
        secondCookie <- ZIO.fromOption(hinted.conversationCookie)
          .orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${hinted.response.status} ${hinted.location}"))
        clean <- nothingOfTheHandoff(hinted.response)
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
        takenAfter <- awaited(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "authorize")), takenBefore + 1)
      yield assertTrue(tookBy(s.second, hinted.response))
        .label(s"cell 1 answers the request with what cell 2 answers: ${hinted.response.status} ${hinted.location}") &&
        clean &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}.")).label(s"the conversation is cell 2's: $secondCookie") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), subAgain == sub).label("the sign-in goes on and finishes in cell 2") &&
        assertTrue(takenAfter == takenBefore + 1).label(s"auth_handoff_taken_total{purpose=authorize}: $takenBefore to $takenAfter")
    },
    // versolauth/versola#1052: an address nobody holds belongs to a cell too, chosen by central, so that being sent on does not say that an address is
    // registered. With both cells taking users, a new sign-in through edge is placed in either; whichever it is, the answer to an address is the same.
    test(
      "an address nobody holds is sent to the cell central names for it whichever cell the sign-in was placed in, and registers there; held or not looks the same",
    ) {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistration
        emails <- ZIO.foreach(List.range(0, 12))(_ => CentralApi.email("placed"))
        // The cell an address is typed to, as the answer says: the cell whose conversation it sets, else the one the sign-in was placed in.
        cellOf = (placed: String, typed: SubmitResult) => conversationCookieOf(typed.response).getOrElse(placed).split('.')(1)
        result <- s.whileSecondTakesUsers:
          for
            // Every address, typed twice, before anybody holds it: each time the sign-in is placed afresh, in either cell.
            placed <- ZIO.foreach(emails): email =>
              for
                (_, firstPlaced, firstTyped) <- typedAt(front, setup, email)
                (_, secondPlaced, secondTyped) <- typedAt(front, setup, email)
              yield (
                email,
                cellOf(firstPlaced, firstTyped),
                cellOf(secondPlaced, secondTyped),
                firstTyped.response.status,
                secondTyped.response.status,
              )
            // One that central gave to cell 2: typed until the sign-in is placed in cell 1, it is sent on and the registration is made in cell 2.
            (email, _, _, _, _) <- ZIO.fromOption(placed.find(_._2 == s.second.id))
              .orElseFail(RuntimeException(s"none of ${emails.size} addresses was placed in cell 2: $placed"))
            sentOn <- typedUntil(front, setup, email, s.first, s.second)
            (authorize, typed) = sentOn
            secondCookie <- ZIO.fromOption(conversationCookieOf(typed.response))
              .orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${typed.response.status} ${typed.location}"))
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
            // The same address again, now that cell 2 holds it, from a sign-in placed in cell 1: cell 1 answers exactly as it did when nobody held it.
            sentAgain <- typedUntil(front, setup, email, s.first, s.second)
            (_, again) = sentAgain
          yield (placed, typed, code, registeredIn, again)
        (placed, typed, code, registeredIn, again) = result
      yield assertTrue(placed.forall((_, first, second, _, _) => first == second))
        .label(s"whichever cell the sign-in was placed in, the same cell is named for an address: ${placed.map(p => (p._2, p._3))}") &&
        assertTrue(placed.map(_._2).toSet == Set(s.first.id, s.second.id)).label("and over a dozen addresses both cells are named") &&
        assertTrue(placed.forall((_, _, _, first, second) => first == Status.SeeOther && second == Status.SeeOther))
          .label("each answer is the same 303, whichever it is") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), registeredIn.contains(s.second.id))
          .label(s"the registration was made in the cell central named: $code") &&
        assertTrue(shapeOf(again) == shapeOf(typed))
          .label(s"held or not, cell 1 answers alike: ${shapeOf(typed)} then ${shapeOf(again)}")
    },
    // versolauth/versola#1052: a cell that does not take users is sent a held address and an unheld one alike, and a registration that is verified there is
    // made in a cell that does: edge carries it there, as the browser's own answer.
    test("a closed cell is sent a held address and an unheld one alike, and an unheld one registers in the open cell") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        front <- front
        marked <- asEdge(s.second)
        heldSetup <- s.nextRegistrationAt(s.second)
        setup <- s.nextRegistration
        heldEmail = heldSetup.email.get
        // A user of cell 2, made while it takes users.
        _ <- register(s.second, heldSetup, heldEmail)
        result <- s.whileSecondClosedAtFullWeight:
          for
            // (a) the held address, typed in the open cell: sent to cell 2, which holds the user, and shown the code step.
            (_, _, heldTyped) <- typedAt(front, heldSetup, heldEmail)
            heldCookie <- ZIO.fromOption(conversationCookieOf(heldTyped.response))
              .orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${heldTyped.response.status}"))
            heldStep <- front.auth.getChallenge(heldCookie).assertStep(ConversationStep.Otp)
            // (b) addresses nobody holds, until one is sent to the closed cell: bounded, and a failure says how many were tried.
            found <- ZIO.iterate((0, Option.empty[(String, AuthorizeResult, SubmitResult)]))(state => state._2.isEmpty && state._1 < 40):
              case (tries, _) =>
                for
                  email <- CentralApi.email("closed")
                  (authorize, _, typed) <- typedAt(front, setup, email)
                yield (tries + 1, Option.when(tookBy(s.second, typed.response))((email, authorize, typed)))
            (tries, chosen) = found
            (email, authorize, typed) <- ZIO.fromOption(chosen)
              .orElseFail(RuntimeException(s"none of $tries unheld addresses was sent to the closed cell"))
            cookie <- ZIO.fromOption(conversationCookieOf(typed.response)).orElseFail(RuntimeException("cell 2 set no conversation cookie"))
            step <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Otp)
            // The code is typed in the closed cell, which refuses to register and hands the verified registration to the open one: edge carries it there,
            // and the answer the browser has is the open cell's own, the redirect with the code.
            registrationBefore <- baseline(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "registration")))
            registration <- front.auth.submitOtp(cookie, fixedOtp, step.csrf)
            clean <- nothingOfTheHandoff(registration.response)
            code <- registration.assertRedirect
            registrationAfter <- awaited(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "registration")), registrationBefore + 1)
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
            // The same address again: the closed cell sends it straight to the open cell (what an edge would carry there), and the open cell asks for its code itself.
            (_, _, atClosed) <- typedAt(marked, setup, email)
            directive <- directiveOf(atClosed.response)
            (_, againCookie, atOpen) <- typedAt(front, setup, email)
            againStep <- front.auth.getChallenge(conversationCookieOf(atOpen.response).getOrElse(againCookie)).assertStep(ConversationStep.Otp)
          yield (
            tries,
            heldTyped,
            heldStep,
            typed,
            step,
            clean,
            code,
            issuedBy,
            sub,
            inDirectory,
            directive,
            atOpen,
            againStep,
            registrationBefore,
            registrationAfter,
          )
        (
          tries,
          heldTyped,
          heldStep,
          typed,
          step,
          clean,
          code,
          issuedBy,
          sub,
          inDirectory,
          directive,
          atOpen,
          againStep,
          registrationBefore,
          registrationAfter,
        ) = result
      yield assertTrue(tookBy(s.second, heldTyped.response), tookBy(s.second, typed.response))
        .label(s"a held address and an unheld one are both sent to the closed cell (after $tries tries): ${heldTyped.location} ${typed.location}") &&
        assertTrue(shapeOf(heldTyped) == shapeOf(typed))
          .label(s"and the answer to either has the same shape: ${shapeOf(heldTyped)} and ${shapeOf(typed)}") &&
        assertTrue(heldStep.getClass == step.getClass).label("both are shown the code step") &&
        clean &&
        assertTrue(code.startsWith(s"v1.${s.first.id}."), issuedBy.contains(s.first.id))
          .label(s"the verified registration was made in the open cell, whose code the browser has: $code $issuedBy") &&
        assertTrue(registrationAfter == registrationBefore + 1)
          .label(s"auth_handoff_taken_total{purpose=registration}: $registrationBefore to $registrationAfter") &&
        assertTrue(inDirectory.flatMap(_.str("cell")) == Chunk(s.first.id), inDirectory.flatMap(_.str("id")) == Chunk.fromIterable(sub))
          .label(s"the directory says the user is the open cell's: $inDirectory") &&
        assertTrue(directive.cell == s.first.id, directive.error == "handoff")
          .label(s"a second sign-in with the address goes from the closed cell straight to the open one: $directive") &&
        assertTrue(!atOpen.location.contains("handoff"), againStep.csrf.nonEmpty)
          .label(s"and in the open cell it stays and asks for the code: ${atOpen.location}")
    },
    test(
      "a registration handed to a cell creates a user only: an address a user holds by the time the seal is taken is refused, and that user is left as it is",
    ) {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        front <- front
        marked <- asEdge(s.second)
        setup <- s.nextRegistration
        other <- s.nextRegistration
        result <- s.whileSecondClosedAtFullWeight:
          for
            // An address that is sent to the closed cell, whose verified registration it hands to cell 1.
            found <- ZIO.iterate((0, Option.empty[(String, SubmitResult)]))(state => state._2.isEmpty && state._1 < 40):
              case (tries, _) =>
                for
                  email <- CentralApi.email("handed")
                  (_, _, typed) <- typedAt(front, setup, email)
                yield (tries + 1, Option.when(tookBy(s.second, typed.response))((email, typed)))
            (tries, chosen) = found
            (email, _) <- ZIO.fromOption(chosen).orElseFail(RuntimeException(s"none of $tries unheld addresses was sent to the closed cell"))
            // The same sign-in at the closed cell as an edge reaches it: the address is that cell's by central's naming, so it asks for the code there, and
            // the answer to the code is the registration sealed for cell 1.
            (_, cookie, _) <- typedAt(marked, setup, email)
            step <- marked.auth.getChallenge(cookie).assertStep(ConversationStep.Otp)
            typedCode <- marked.auth.submitOtp(cookie, fixedOtp, step.csrf)
            registration <- directiveOf(typedCode.response)
            // The registration is sealed by cell 2 and waits; meanwhile another browser registers the same address at cell 1.
            holder <- register(front, other, email)
            holderSub <- subject(holder.tokens.accessToken)
            // The seal is taken now: the address is held.
            refused <- presented(s.first, registration.seal, Some(cookie))
            afterwards <- central.get("/users", "email" -> email).flatMap(_.items("users"))
          yield (tries, registration, refused, holderSub, afterwards)
        (tries, registration, refused, holderSub, afterwards) = result
      yield assertTrue(registration.cell == s.first.id, purposeOf(registration.seal).contains("registration"))
        .label(
          s"cell 2 sealed the verified registration for cell 1 (after $tries tries): the purpose is ${purposeOf(registration.seal)}, $registration",
        ) &&
        assertTrue(!refused.location.contains("code="), !refused.location.startsWith(setup.redirectUri))
          .label(s"cell 1 refuses it: no authorization code is issued: ${refused.status} ${refused.location}") &&
        assertTrue(afterwards.flatMap(_.str("id")) == Chunk.fromIterable(holderSub))
          .label(s"the address is still the one user that registered it: $afterwards")
    },
    // versolauth/versola#1048: what names the user only when it is submitted is repeated in the cell that holds the user, with the body the browser sent.
    test(
      "a login and password typed where the sign-in was placed are checked once in the cell that holds the user, by the body edge replays, and not asked twice",
    ) {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        takenBefore <- baseline(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "submission")))
        relayedBefore <- baseline(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "relayed")))
        // A new browser through edge: placed in cell 1, which does not hold the login.
        (authorize, firstCookie, card) <- placed(front, s.loginClient)
        // One POST: cell 1 answers edge with the directive, edge posts the seal and this body to cell 2, and the browser is answered by cell 2.
        typed <- front.auth.submitLoginPassword(firstCookie, user.login, user.password, card.csrf)
        clean <- nothingOfTheHandoff(typed.response)
        code <- typed.assertRedirect
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(s.loginClient.clientId),
          clientSecret = Some(s.loginClient.clientSecret),
          redirectUri = Some(s.loginClient.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
        // Cell 1 kept its conversation: the same POST again is sealed afresh and answered the same way, which is how a person whose first try did not
        // arrive tries again.
        again <- front.auth.submitLoginPassword(firstCookie, user.login, user.password, card.csrf).flatMap(_.assertRedirect)
        takenAfter <- awaited(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "submission")), takenBefore + 2)
        relayedAfter <- awaited(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "relayed")), relayedBefore + 2)
      yield assertTrue(firstCookie.startsWith(s"v1.${s.first.id}.")).label(s"the sign-in was placed in cell 1: $firstCookie") &&
        clean &&
        assertTrue(
          !typed.location.contains(user.login),
          !typed.location.contains(user.password),
          !setCookieLines(typed.response).exists(_.contains(user.password)),
        ).label("neither the login nor the password is in the redirect or a cookie") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), subAgain == user.sub)
          .label(s"cell 2 signed its user in, with the PKCE of the request placed in cell 1: $code") &&
        assertTrue(again.startsWith(s"v1.${s.second.id}.")).label(s"a second try is answered as the first: $again") &&
        assertTrue(takenAfter == takenBefore + 2).label(s"auth_handoff_taken_total{purpose=submission}: $takenBefore to $takenAfter") &&
        assertTrue(relayedAfter == relayedBefore + 2).label(s"edge_issuer_handoff_total{outcome=relayed}: $relayedBefore to $relayedAfter")
    },
    // The bootstrap administrator is made by the configured auth only: a further cell that made one too would check the password against it
    // and refuse, never asking central where the administrator lives.
    test("the administrator signs in from either cell: a sign-in placed in the cell that does not hold them is handed over by edge") {
      def submitted(front: CellStand.Cell, client: CellStand.RegisteredClient, config: E2EConfig) =
        for
          authorize <- front.auth.authorize(clientId = Some(client.clientId), redirectUri = Some(client.redirectUri)).assertChallengeRedirect
          cookie = authorize.conversationCookie.get
          card <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
          answer <- front.auth.submitLoginPassword(cookie, config.adminLogin, config.adminPassword, card.csrf)
        yield (cookie, answer)
      for
        s <- stand
        config <- ZIO.service[E2EConfig]
        front <- front
        // Placed in cell 2, which does not hold the administrator (central seeds it in the cell of the configured auth, cell 1): the only cell edge places in.
        (cookieAtSecond, atSecond) <- s.whileOnlySecondTakesUsers(submitted(front, s.loginClient, config))
        // Placed in cell 1, the administrator's own cell: nothing to hand over.
        (cookieAtFirst, atFirst) <- submitted(front, s.loginClient, config)
        _ <- ZIO.unit
      yield assertTrue(cookieAtSecond.startsWith(s"v1.${s.second.id}.")).label(s"the sign-in was placed in cell 2: $cookieAtSecond") &&
        // The administrator's sign-in goes on to a further step in either cell (not to a code), so what is asserted is which cell answered it.
        assertTrue(
          atSecond.response.status == Status.SeeOther,
          conversationCookieOf(atSecond.response).exists(_.startsWith(s"v1.${s.first.id}.")),
        ).label(
          s"edge carried the submission to cell 1, which took the sign-in and answers with its own conversation: ${atSecond.response.status} ${atSecond.location}",
        ) &&
        assertTrue(
          cookieAtFirst.startsWith(s"v1.${s.first.id}."),
          atFirst.response.status == Status.SeeOther,
          conversationCookieOf(atFirst.response).forall(_.startsWith(s"v1.${s.first.id}.")),
        )
          .label(s"placed in cell 1 it is answered there, with nothing handed over: ${atFirst.response.status} ${atFirst.location}")
    },
    test("a wrong password for a login of cell 2 and a login nobody holds end the same way: the credential card, no sign-in") {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        // The right login of cell 2 with a wrong password: carried to cell 2 by edge, and refused there.
        (_, firstCookie, card) <- placed(front, s.loginClient)
        wrong = "Wrong-Pass-9!"
        refused <- front.auth.submitLoginPassword(firstCookie, user.login, wrong, card.csrf)
        // A login nobody holds: central names a cell for it all the same, this one or the other.
        nobody <- CentralApi.login("nobody")
        (_, unknownCookie, unknownCard) <- placed(front, s.loginClient)
        unknown <- front.auth.submitLoginPassword(unknownCookie, nobody, wrong, unknownCard.csrf)
        refusedCard <- front.auth.getChallenge(conversationCookieOf(refused.response).getOrElse(firstCookie)).assertStep(ConversationStep.Credential)
        unknownCard2 <-
          front.auth.getChallenge(conversationCookieOf(unknown.response).getOrElse(unknownCookie)).assertStep(ConversationStep.Credential)
        clean <- nothingOfTheHandoff(refused.response)
      yield assertTrue(refused.response.status == Status.SeeOther, refused.location.startsWith("/challenge"))
        .label(s"cell 2 refuses the wrong password on its own credential card: ${refused.response.status} ${refused.location}") &&
        assertTrue(conversationCookieOf(refused.response).exists(_.startsWith(s"v1.${s.second.id}.")))
          .label("the card is cell 2's: the browser holds its conversation now") &&
        clean &&
        assertTrue(unknown.response.status == Status.SeeOther, unknown.location.startsWith("/challenge"))
          .label(
            s"a login nobody holds is answered here or by the cell it was sent to, as a held one is: ${unknown.response.status} ${unknown.location}",
          ) &&
        assertTrue(refusedCard.csrf.nonEmpty, unknownCard2.csrf.nonEmpty).label("and both end on a credential card")
    },
    test(
      "a passkey used with no address typed where the sign-in was placed is verified in the cell that holds the user, with one touch, and is not good twice",
    ) {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        passkey <- enrollPasskeyAtSecond(s, user)
        // Through edge: cell 1 issues the assertion request, the authenticator answers it for the user of cell 2.
        (authorize, firstCookie, card) <- placed(front, s.loginClient)
        options <- front.auth.getPasskeyOptions(firstCookie).flatMap(_.body.asString)
        assertion <- TestAuthenticator.get(passkey, options, Flows.passkeyOrigin, user.userId)
        // Cell 2 verifies the same assertion against the request cell 1 issued, which came sealed.
        submitted <- front.auth.submitPasskeyAssertion(firstCookie, assertion.toJson, card.csrf)
        clean <- nothingOfTheHandoff(submitted.response)
        code <- submitted.assertRedirect
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(s.loginClient.clientId),
          clientSecret = Some(s.loginClient.clientSecret),
          redirectUri = Some(s.loginClient.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
        // The assertion a second time, as somebody who captured the request would send it with the cookie of the same browser.
        again <- front.auth.submitPasskeyAssertion(firstCookie, assertion.toJson, card.csrf)
      yield clean &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), subAgain == user.sub).label(s"cell 2 signed its user in: $code") &&
        assertTrue(again.response.status != Status.SeeOther || !again.location.contains("code="))
          .label(s"the assertion is not good twice: the second time is ${again.response.status} ${again.location}")
    },
    test("a sign-in handed to cell 2 ends the session the browser had in cell 1 once it has finished there, and not before") {
      for
        s <- stand
        front <- front
        // A user of cell 1, signed in there: the browser holds cell 1's session cookie, and a client holds a token of it.
        first <- s.nextRegistrationAt(s.first)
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
        // A wrong password: carried to cell 2 and refused there. Nothing has finished, so the session in cell 1 stays.
        refused <- front.auth.submitLoginPassword(firstCookie, other.login, wrong, card.csrf)
        secondCookie <- ZIO.fromOption(conversationCookieOf(refused.response))
          .orElseFail(RuntimeException(s"cell 2 did not take the handoff: ${refused.response.status}"))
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
        assertTrue(tookBy(s.second, refused.response)).label(s"the user typed is cell 2's: ${refused.response.status} ${refused.location}") &&
        assertTrue(secondCookie.startsWith(s"v1.${s.second.id}."), untouched == Status.Ok)
          .label(s"a sign-in that did not finish leaves the session in cell 1 alone: $untouched") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), ended == Status.Unauthorized)
          .label(s"once it has finished in cell 2, the session in cell 1 is ended: $ended") &&
        assertTrue(resumed.location.contains("/challenge")).label(s"and its cookie asks for a sign-in again: ${resumed.location}")
    },
    // A cell reached with no edge in front of it (no `X-Versola-Forward-Handoff`) makes no seal that nobody would carry: it refuses the step with the closed
    // code `handoff_unforwarded` and keeps its conversation, and a request that started at `/authorize` is answered with the client's own error.
    test(
      "a request that reaches a cell without the forward header, for a user of another cell, gets no seal and no directive: the step is unavailable, and the conversation stays",
    ) {
      for
        s <- stand
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        _ <- register(s.second, setup, email)
        addressBefore <- baseline(cellsCounter("auth_handoff_unforwarded_total", Map("purpose" -> "address")))
        authorizeBefore <- baseline(cellsCounter("auth_handoff_unforwarded_total", Map("purpose" -> "authorize")))
        // Typed at cell 1 by its own address, as a browser with no edge would.
        (_, cookie, typed) <- typedAt(s.first, setup, email)
        page <- typed.response.body.asString
        clean <- nothingOfTheHandoff(typed.response)
        kept <- s.first.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
        // The same address as a login hint: the client is told, as its own error, and no conversation is begun.
        hinted <- s.first.auth.authorizeRaw(clientId = setup.clientId, redirectUri = setup.redirectUri, loginHint = Some(email))
        hintedBody <- hinted.response.body.asString
        addressAfter <- awaited(cellsCounter("auth_handoff_unforwarded_total", Map("purpose" -> "address")), addressBefore + 1)
        authorizeAfter <- awaited(cellsCounter("auth_handoff_unforwarded_total", Map("purpose" -> "authorize")), authorizeBefore + 1)
      yield clean &&
        assertTrue(typed.response.status != Status.SeeOther || !typed.location.startsWith("/challenge/handoff"))
          .label(s"nothing is handed over: ${typed.response.status} ${typed.location}") &&
        assertTrue(conversationCookieOf(typed.response).isEmpty).label("no cell took the sign-in") &&
        assertTrue(kept.csrf.nonEmpty).label(s"the conversation stays on the credential step: ${page.take(60)}") &&
        assertTrue(hinted.response.status == Status.SeeOther, errorOf(hinted).contains("temporarily_unavailable"), hinted.conversationCookie.isEmpty)
          .label(s"a login hint is answered with the client's own error: ${hinted.response.status} ${hinted.location} $hintedBody") &&
        assertTrue(addressAfter == addressBefore + 1).label(s"auth_handoff_unforwarded_total{purpose=address}: $addressBefore to $addressAfter") &&
        assertTrue(
          authorizeAfter == authorizeBefore + 1,
        ).label(s"auth_handoff_unforwarded_total{purpose=authorize}: $authorizeBefore to $authorizeAfter")
    },
    // Edge removes the header from what a client sends and adds its own to what it forwards, so a client that sends it gets what any client gets: the answer
    // of the other cell, and never the directive. Where a client could make a seal reach it, it would be a seal for a request the client itself made, and
    // nothing more (it is bound to the browser's cookie and, for a submission, to the body), but there is no such path.
    test("a client that sends the forward header through edge is answered as any client is: no seal, no directive, no 421") {
      for
        s <- stand
        front <- front
        // The address registered here is a user of cell 2 (the one registration of this case: two in a row, while the stand's topology changes between them,
        // race with the cells' own view of it).
        user <- loginUserOfSecond(s)
        setup = user.setup
        email = setup.email.get
        // An address, with the header as a client would send it, and as a value that is not the edge's.
        answers <- ZIO.foreach(List("1", "0", "true")): value =>
          for
            authorize <- front.auth.authorizeRaw(
              clientId = setup.clientId,
              redirectUri = setup.redirectUri,
              loginHint = Some(email),
              extraHeaders = List(ForwardHeader -> value),
            )
            clean <- nothingOfTheHandoff(authorize.response)
          yield (value, authorize.response.status, conversationCookieOf(authorize.response), clean)
        // A submission posted with it, and a request that edge does not hand over (`/logout`), with it.
        (_, cookie, card) <- placed(front, s.loginClient)
        submitted <- posted(
          "/challenge/login-password",
          Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf),
          Some(cookie),
          List(ForwardHeader -> "1"),
        )
        submittedClean <- nothingOfTheHandoff(submitted.response)
        logout <- got("/logout", None, List(ForwardHeader -> "1"))
        logoutClean <- nothingOfTheHandoff(logout)
        code <- submitted.assertRedirect
      yield assertTrue(answers.forall((_, status, cookie, _) => status == Status.SeeOther && cookie.exists(_.startsWith(s"v1.${s.second.id}."))))
        .label(s"a login hint with the header is answered by cell 2 whatever the value: ${answers.map(a => (a._1, a._2))}") &&
        answers.map(_._4).reduce(_ && _) &&
        submittedClean &&
        assertTrue(code.startsWith(s"v1.${s.second.id}.")).label("a submission with it is answered by cell 2 as one without") &&
        logoutClean
    },
    // A session another cell holds (versolauth/versola#557, purpose `sso`): the request is handed to the cell that holds the session, which starts it from
    // its own session, with no new sign-in. Through edge it is only a pushed request that reaches the other cell with the cookie, since edge routes any other
    // request by the cookie itself, so the pushed request is what is carried here.
    test(
      "a pushed request that reaches a cell with the session cookie of another cell is answered by that cell from its session, with no new sign-in, and the pushed request survives the hop",
    ) {
      for
        s <- stand
        front <- front
        user <- loginUserOfSecond(s)
        session <- browserSignIn(s.second, s.loginClient, user)
        takenBefore <- baseline(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "sso")))
        // The request is pushed at cell 1 (as its `request_uri` names), and the browser comes with the session cookie of cell 2: edge routes by the pushed request.
        pushed <- s.first.auth.pushAuthorization(s.loginClient.clientId, s.loginClient.clientSecret, s.loginClient.redirectUri).success
        answer <- front.auth.authorizeRaw(
          clientId = s.loginClient.clientId,
          redirectUri = s.loginClient.redirectUri,
          requestUri = Some(pushed.requestUri),
          sessionCookie = Some(session.cookie),
        )
        clean <- nothingOfTheHandoff(answer.response)
        code <- ZIO.fromOption(codeOf(answer)).orElseFail(RuntimeException(s"no code: ${answer.response.status} ${answer.location}"))
        tokens <- s.second.auth.token(
          code,
          pushed.verifier,
          clientId = Some(s.loginClient.clientId),
          clientSecret = Some(s.loginClient.clientSecret),
          redirectUri = Some(s.loginClient.redirectUri),
        ).success
        sub <- subject(tokens.accessToken)
        takenAfter <- awaited(cellsCounter("auth_handoff_taken_total", Map("purpose" -> "sso")), takenBefore + 1)
        stateBack = URL.decode(answer.location).toOption.flatMap(_.queryParams.getAll("state").headOption)
      yield clean &&
        assertTrue(answer.response.status == Status.SeeOther, answer.conversationCookie.isEmpty)
          .label(s"no new sign-in was begun: ${answer.response.status} ${answer.location}") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), sub == user.sub).label(s"the code is cell 2's, for the user of the session: $code") &&
        assertTrue(stateBack.contains(pushed.state)).label(s"the pushed request's own state came back: $stateBack") &&
        assertTrue(takenAfter == takenBefore + 1).label(s"auth_handoff_taken_total{purpose=sso}: $takenBefore to $takenAfter")
    },
    // The request cell 2 is posted comes from edge, so no header of it is the client's: the address by the tenant's header is what cell 1 read, and travels in
    // the seal. Edge writes `X-Real-IP` itself (the peer address, which on this stand is the loopback for every request, so it cannot be told from the address
    // cell 2 would see on its own), so what the stand shows is that the audit event of the sign-in that finishes in cell 2 has an address at all.
    test("a handed submission's audit event carries the address of the client as cell 1 read it") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        front <- front
        user <- loginUserOfSecond(s)
        (_, firstCookie, card) <- placed(front, s.loginClient)
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        typed <- posted("/challenge/login-password", form, Some(firstCookie), Nil)
        code <- typed.assertRedirect
        report <- auditWhen(central, user.userId, "the login of the handed sign-in")(r =>
          r.objs("events").count(_.str("kind").contains("login.completed")) >= 2,
        )
        logins = report.objs("events").filter(_.str("kind").contains("login.completed")).toList
        newest = logins.headOption
      yield assertTrue(code.startsWith(s"v1.${s.second.id}."))
        .label(s"the sign-in finished in cell 2: $code") &&
        assertTrue(newest.flatMap(_.str("ip")).exists(_.nonEmpty))
          .label(s"the audit event of the handed sign-in has the client's address: ${newest.map(_.toJson)}")
    },
    // The session cookie that comes with the second hop is the browser's, and a session of the cell that takes the hop is not what the sign-in it starts may be
    // answered from, whatever the seal was made for: only the seal of the session (`sso`) is answered from it.
    test(
      "a handed address, submission or registration starts a new sign-in whatever session cookie of the target cell the browser holds, and never answers with a code",
    ) {
      for
        s <- stand
        marked <- asEdge(s.first)
        // A user of cell 2 with a session in cell 2: the browser holds its cookie.
        held <- s.nextRegistrationAt(s.second)
        (_, signedIn) <- submitCode(s.second, held, held.email.get)
        session <- ZIO.fromOption(signedIn.sessionCookie).orElseFail(RuntimeException("cell 2 set no session cookie"))
        unforwardedBefore <- baseline(cellsCounter("auth_handoff_unforwarded_total", Map("purpose" -> "sso")))
        // An address of that user typed on a sign-in placed in cell 1, which seals it for cell 2.
        (_, cookie, address) <- directiveForAddress(marked, held, held.email.get)
        taken <- presented(s.second, address.seal, Some(cookie), None, List("__Host-SSO_SESSION" -> session))
        // A login and password: the same.
        user <- loginUserOfSecond(s)
        userSession <- browserSignIn(s.second, s.loginClient, user)
        (_, formCookie, card) <- placed(marked, s.loginClient)
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        submitted <- marked.auth.submitLoginPassword(formCookie, user.login, user.password, card.csrf)
        submission <- directiveOf(submitted.response)
        finished <- presented(s.second, submission.seal, Some(formCookie), Some(form), List("__Host-SSO_SESSION" -> userSession.cookie))
        unforwardedAfter <- cellsCounter("auth_handoff_unforwarded_total", Map("purpose" -> "sso"))
      yield assertTrue(
        taken.status == Status.SeeOther,
        !taken.location.contains("code="),
        taken.location.startsWith("/challenge"),
        conversationCookieOf(taken).isDefined,
      )
        .label(
          s"an address handed to the cell that holds the browser's session starts a sign-in, not an answer from the session: ${taken.status} ${taken.location}",
        ) &&
        assertTrue(finished.status == Status.SeeOther, conversationCookieOf(finished).isDefined || SubmitResult(finished).location.contains("code="))
          .label(s"a submission is checked in the sign-in it starts: ${finished.status} ${SubmitResult(finished).location}") &&
        assertTrue(
          unforwardedAfter == unforwardedBefore,
        ).label(s"no unforwarded sso is counted by what the intake started: $unforwardedBefore to $unforwardedAfter")
    },
    test(
      "a request that reaches a cell with the session cookie of another cell gets the directive for that cell, which takes it with the cookie once, and without it starts a sign-in",
    ) {
      for
        s <- stand
        marked <- asEdge(s.first)
        user <- loginUserOfSecond(s)
        session <- browserSignIn(s.second, s.loginClient, user)
        // The same cookie at cell 1, as edge reaches it with no pushed request to route by.
        directed <- marked.auth.authorizeRaw(
          clientId = s.loginClient.clientId,
          redirectUri = s.loginClient.redirectUri,
          sessionCookie = Some(session.cookie),
        )
        directive <- directiveOf(directed.response)
        // The browser's cookies go with the seal: its session is what cell 2 starts the request from.
        silent <- presented(s.second, directive.seal, None, None, List("__Host-SSO_SESSION" -> session.cookie))
        code <- ZIO.fromOption(URL.decode(silent.location).toOption.flatMap(_.queryParams.getAll("code").headOption))
          .orElseFail(RuntimeException(s"no code: ${silent.status} ${silent.location}"))
        // The seal is single use.
        again <- presented(s.second, directive.seal, None, None, List("__Host-SSO_SESSION" -> session.cookie))
        againPage <- expiredPage(again, ofClient = true, code = "replayed")
        // Another seal of the same request, with no session cookie: it is not a session of cell 2 any more, and a sign-in begins.
        other <- marked.auth.authorizeRaw(
          clientId = s.loginClient.clientId,
          redirectUri = s.loginClient.redirectUri,
          sessionCookie = Some(session.cookie),
        ).flatMap(r => directiveOf(r.response))
        fresh <- presented(s.second, other.seal, None)
      yield assertTrue(directive.cell == s.second.id, !directive.replay)
        .label(s"the cell that holds the session is named, with no body to replay: $directive") &&
        // a request that goes wrong on the second hop has no page to return to (`prompt=none` in a hidden frame): the client is told, as at any /authorize
        assertTrue(directive.fallback.exists(url => url.startsWith(s.loginClient.redirectUri) && url.contains("error=temporarily_unavailable")))
          .label(s"the directive carries the client's temporarily_unavailable redirect as its fallback: ${directive.fallback}") &&
        assertTrue(silent.status == Status.SeeOther, code.nonEmpty, conversationCookieOf(silent).isEmpty)
          .label(s"cell 2 answers from its session with a code, and starts no conversation: ${silent.status} ${silent.location}") &&
        againPage.label("the seal is taken once") &&
        assertTrue(tookBy(s.second, fresh)).label(s"without the session cookie cell 2 begins a sign-in: ${fresh.status} ${fresh.location}")
    },
    // The second hop fails: edge answers the browser, cell 1 keeps its conversation (the seal was never taken), and the person tries again, which works
    // once the cell is back. A request that started at `/authorize` has no page to return to, so it is answered with the client's own error.
    test(
      "when the second hop fails edge answers 503 or, for an /authorize request, the client's temporarily_unavailable, cell 1 keeps its conversation, and the retry succeeds once cell 2 is back",
    ) {
      for
        s <- stand
        front <- front
        setup <- s.nextRegistrationAt(s.second)
        email = setup.email.get
        _ <- register(s.second, setup, email)
        user <- loginUserOfSecond(s)
        (authorize, firstCookie, card) <- placed(front, s.loginClient)
        form = Map("login" -> user.login, "password" -> user.password, "csrf" -> card.csrf)
        unreachableBefore <- baseline(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "unreachable")))
        retriedBefore <- baseline(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "retried")))
        // Cell 2 does not answer; cell 1 does. Started again whatever happens below.
        down <- s.stopSecond.foldCauseZIO(cause => s.startSecond *> ZIO.failCause(cause), _ => ZIO.unit) *>
          (for
            // A submission: edge cannot reach the cell that holds the user, and says so as it does for any cell that is not there.
            refused <- front.auth.submitLoginPassword(firstCookie, user.login, user.password, card.csrf)
            refusedBody <- refused.response.body.asString
            // A request that started at `/authorize`: the client's own redirect, with the error it knows.
            hinted <- front.auth.authorizeRaw(clientId = setup.clientId, redirectUri = setup.redirectUri, loginHint = Some(email))
            // Cell 1 kept the conversation: the person has the step they were on.
            kept <- front.auth.getChallenge(firstCookie).assertStep(ConversationStep.Credential)
            clean <- nothingOfTheHandoff(refused.response)
          yield (refused, refusedBody, hinted, kept, clean)).exit
        _ <- s.startSecond
        outcome <- ZIO.done(down)
        (refused, refusedBody, hinted, kept, clean) = outcome
        // The same submission again, with the same cookie and the same form: sealed afresh, carried over, and answered by cell 2. Edge may set a cell that
        // did not answer aside for a while, which is the only reason to try more than once; the bound is that window and the time the cell takes to start.
        finished <- front.auth.submitLoginPassword(firstCookie, user.login, user.password, card.csrf)
          .repeat(Schedule.spaced(1.second) *> Schedule.recurUntil[SubmitResult](_.response.status == Status.SeeOther))
          .timeoutFail(RuntimeException("the submission was not taken by cell 2 once it was back"))(5.minutes)
        code <- finished.assertRedirect
        tokens <- s.second.auth.token(
          code,
          authorize.verifier,
          clientId = Some(s.loginClient.clientId),
          clientSecret = Some(s.loginClient.clientSecret),
          redirectUri = Some(s.loginClient.redirectUri),
        ).success
        subAgain <- subject(tokens.accessToken)
        unreachableAfter <- awaited(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "unreachable")), unreachableBefore + 2)
        retriedAfter <- awaited(edgeCounter("edge_issuer_handoff_total", Map("outcome" -> "retried")), retriedBefore + 2)
      yield clean &&
        assertTrue(refused.response.status == Status.ServiceUnavailable, conversationCookieOf(refused.response).isEmpty)
          .label(s"edge answers a submission it cannot hand over with its 503: ${refused.response.status} ${refusedBody.take(80)}") &&
        assertTrue(hinted.response.status == Status.SeeOther, errorOf(hinted).contains("temporarily_unavailable"), hinted.conversationCookie.isEmpty)
          .label(s"an /authorize request is sent back to the client with temporarily_unavailable: ${hinted.response.status} ${hinted.location}") &&
        assertTrue(hinted.location.startsWith(setup.redirectUri)).label(s"to the client's own redirect URI: ${hinted.location}") &&
        assertTrue(kept.csrf.nonEmpty).label("cell 1 kept the conversation of the failed submission") &&
        assertTrue(code.startsWith(s"v1.${s.second.id}."), subAgain == user.sub).label(s"the retry is taken by cell 2: $code") &&
        assertTrue(
          unreachableAfter == unreachableBefore + 2,
        ).label(s"edge_issuer_handoff_total{outcome=unreachable}: $unreachableBefore to $unreachableAfter") &&
        assertTrue(retriedAfter == retriedBefore + 2).label(s"and the connection was tried again once each time: $retriedBefore to $retriedAfter")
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
        // Typed at cell 2 itself, the login is another cell's now: cell 2 answers an edge with the directive for cell 1.
        markedSecond <- asEdge(s.second)
        (_, atSecondCookie, secondCard) <- placed(markedSecond, s.loginClient)
        typedAtSecond <- markedSecond.auth.submitLoginPassword(atSecondCookie, user.login, user.password, secondCard.csrf)
        handedAtSecond <- directiveOf(typedAtSecond.response)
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
        assertTrue(handedAtSecond.cell == s.first.id, handedAtSecond.replay)
          .label(s"cell 2 no longer holds the user and hands the submission on to cell 1: $handedAtSecond") &&
        assertTrue(number(old, "tokens").exists(_ >= 1)).label(s"cell 2 reports the tokens it still answers moved for: ${old.toJson}")
    },
    // The sign-in was placed in the cell the user has left (an older tab, a bookmark): a passkey names the user and no address is typed.
    test("a passkey of a moved user, placed in the old cell, is handed over to the cell the user is in (an edge is told so)") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        user <- loginUserOfSecond(s)
        passkey <- enrollPasskeyAtSecond(s, user)
        _ <- moved(central, user.userId.toString, s.first.id)
        markedSecond <- asEdge(s.second)
        (_, cookie, card) <- placed(markedSecond, s.loginClient)
        options <- markedSecond.auth.getPasskeyOptions(cookie).flatMap(_.body.asString)
        assertion <- TestAuthenticator.get(passkey, options, Flows.passkeyOrigin, user.userId)
        submitted <- markedSecond.auth.submitPasskeyAssertion(cookie, assertion.toJson, card.csrf)
        directive <- directiveOf(submitted.response)
      yield assertTrue(submitted.response.status != Status.ServiceUnavailable)
        .label(s"the old cell does not answer service unavailable: ${submitted.response.status}") &&
        assertTrue(directive.cell == s.first.id, directive.replay)
          .label(s"the old cell hands the passkey sign-in to cell 1, with the assertion to be replayed: $directive")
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
              "serviceUrl" -> Json.Str(d.cell.serviceUrl),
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
          // The cookies name a cell that is gone. A cell that has not yet read that central dropped it still hands the request to it, and edge, which has, answers the
          // client's own temporarily_unavailable (the retry is the answer); once the cells agree, it is read as no session: login_required. Awaited, within a bound.
          afterOldOne <- silently(front, s.loginClient, oneBrowser.cookie, Nil)
            .repeat(
              Schedule.recurUntil[AuthorizeResult](errorOf(_).contains("login_required")) && Schedule.spaced(500.millis) && Schedule.recurs(60),
            ).map(_._1)
          afterOldTwo <- silently(front, s.loginClient, twoBrowser.cookie, Nil)
            .repeat(
              Schedule.recurUntil[AuthorizeResult](errorOf(_).contains("login_required")) && Schedule.spaced(500.millis) && Schedule.recurs(60),
            ).map(_._1)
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
    // versolauth/versola#557: a cell whose database is gone is deleted as lost, and its users stay in the directory until an operator releases them.
    test(
      "the users of a cell deleted as lost keep their addresses until an operator orders their release, after which the address registers as a new user",
    ) {
      ZIO.scoped:
        for
          s <- stand
          central <- ZIO.service[CentralApi]
          edge <- ZIO.service[EdgeApi]
          d <- s.doomed
          id = d.cell.id
          lost <- loginUserOfCell(s, d.cell, d.takesUsers)
          email <- ZIO.fromOption(lost.setup.email).orElseFail(RuntimeException("the registration setup has no email"))
          // The cell is gone with its database: closed as a deletion asks, stopped, and deleted as lost although the directory places a user in it.
          _ <- d.closed
          _ <- d.stop
          deleted <- central.delete("/configuration/cells", "cellId" -> id, "lost" -> "true")
          _ <- edge.syncConfiguration
          held <- retiredOfTopology(central, id)
          // Only a deleted cell has users to release.
          registered <- central.post("/configuration/cells/retired/release", Json.Obj("cellId" -> Json.Str(s.first.id)))
          // The deletion alone releases nobody. Central's loop looks every second (`user-moves.poll-interval`): several of its passes are let go by,
          // which is the one way to see that something does not happen.
          _ <- ZIO.sleep(4.seconds)
          kept <- central.get("/users", "id" -> lost.userId.toString).flatMap(_.items("users"))
          stillHeld <- retiredOfTopology(central, id)
          ordered <- central.post("/configuration/cells/retired/release", Json.Obj("cellId" -> Json.Str(id)))
          orderedBody <- ordered.obj
          // Released in the background, in batches: awaited, within a bound, until the cell holds nobody.
          released <- retiredOfTopology(central, id)
            .repeat(
              Schedule.recurUntil[Json.Obj](cell => number(cell, "users").contains(0L)) && Schedule.spaced(500.millis) && Schedule.recurs(120),
            ).map(_._1)
          gone <- central.get("/users", "id" -> lost.userId.toString).flatMap(_.items("users"))
          // Ordered again: nothing changes, and the answer is the same kind.
          again <- central.post("/configuration/cells/retired/release", Json.Obj("cellId" -> Json.Str(id)))
          // The address is free: it registers, as a user the directory did not have. Typed at the issuer's address, because central names a cell
          // for an address nobody holds by a hash over every registered cell: about one address in a hundred is cell 2's although it takes no
          // users, and a cell reached directly does not hand a sign-in on.
          entry <- front
          anew <- register(entry, lost.setup, email)
          sub <- subject(anew.tokens.accessToken)
          found <- central.get("/users", "email" -> email).flatMap(_.items("users"))
        yield assertTrue(deleted.status == Status.NoContent).label(s"the cell is deleted as lost: ${deleted.status} ${deleted.body}") &&
          assertTrue(
            number(held, "users").exists(_ >= 1L),
            held.get("usersMore").contains(Json.Bool(false)),
            held.str("releaseOrderedAt").isEmpty,
          ).label(s"the deleted cell says what it still holds: ${held.toJson}") &&
          assertTrue(registered.status == Status.NotFound).label(s"a registered cell has no users to release: ${registered.status}") &&
          assertTrue(kept.map(_.str("id")).toList == List(Some(lost.userId.toString)), number(stillHeld, "users") == number(held, "users"))
            .label(s"until it is ordered the user stays in the directory: ${kept.map(_.toJson)} ${stillHeld.toJson}") &&
          assertTrue(ordered.status == Status.Accepted, number(orderedBody, "users") == number(held, "users"))
            .label(s"the order is accepted with the number of users: ${ordered.status} ${ordered.body}") &&
          assertTrue(number(released, "users").contains(0L), released.str("releaseOrderedAt").isDefined, gone.isEmpty)
            .label(s"the user is released from the directory: ${released.toJson} ${gone.map(_.toJson)}") &&
          assertTrue(again.status == Status.Accepted).label(s"ordering it again is accepted: ${again.status}") &&
          assertTrue(
            sub.exists(_ != lost.userId.toString),
            found.map(_.str("id")).toList == List(sub),
            found.forall(user => user.str("cell").exists(cell => cell == s.first.id || cell == s.second.id)),
          ).label(s"the address registers again as a new user of a cell that is there: $sub ${found.map(_.toJson)}")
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
    test(
      "a user of cell 2 moved to cell 1 with a DPoP-bound grant: the refresh token sent twice after the move is answered both times and the family stays alive",
    ) {
      stand.flatMap(s => issuerBoundRefreshRepeatedAfterMove(s.second, s.first))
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
    test(
      "the account page through edge is a person's own: a user of cell 2 reads theirs, a user of cell 1 theirs, and neither sees the other's session",
    ) {
      for
        s <- stand
        auth <- ZIO.service[OAuthClient]
        (one, oneToken, oneSession) <- accountUserOf(s, s.first)
        (two, twoToken, twoSession) <- accountUserOf(s, s.second)
        oneCell <- cellHeader(oneToken)
        twoCell <- cellHeader(twoToken)
        (oneStatus, _, oneSessions) <- accountSessions(auth, oneToken)
        (twoStatus, twoBody, twoSessions) <- accountSessions(auth, twoToken)
      yield assertTrue(oneCell.contains(s.first.id), twoCell.contains(s.second.id)).label(s"the tokens name the cells: $oneCell $twoCell") &&
        assertTrue(twoStatus == Status.Ok, twoSessions.contains(twoSession), !twoSessions.contains(oneSession))
          .label(s"a resident of cell 2 reads their own page: $twoStatus ${twoSessions.mkString(",")}") &&
        assertTrue(oneStatus == Status.Ok, oneSessions.contains(oneSession), !oneSessions.contains(twoSession))
          .label(s"a resident of cell 1 reads their own page: $oneStatus ${oneSessions.mkString(",")}")
    },
    test("a user moved to the other cell while their session is live still gets their own account page through edge, never a 421") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        auth <- ZIO.service[OAuthClient]
        (user, token, session) <- accountUserOf(s, s.first)
        (before, _, sessionsBefore) <- accountSessions(auth, token)
        record <- moved(central, user.userId.toString, s.second.id)
        // The token still names cell 1, which now answers `moved` for the user: edge asks the cell it names.
        (after, body, sessionsAfter) <- accountSessions(auth, token)
        // And once more: the answer does not depend on which of the two reads it is.
        (again, _, _) <- accountSessions(auth, token)
      yield assertTrue(record.str("cell").contains(s.second.id)).label(s"the directory names cell 2: ${record.toJson}") &&
        assertTrue(before == Status.Ok, sessionsBefore.contains(session)).label(s"the page before the move: $before") &&
        assertTrue(after == Status.Ok, again == Status.Ok, after != Status.MisdirectedRequest)
          .label(s"after the move the page is served, not a 421: $after $again ${body.take(200)}") &&
        assertTrue(sessionsAfter.contains(session)).label(s"the session came with the user to cell 2: ${sessionsAfter.mkString(",")}")
    },
    test("the account page of a user the cell the token names does not hold is that cell's 404, passed on as it is") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        auth <- ZIO.service[OAuthClient]
        (user, token, _) <- accountUserOf(s, s.second)
        // Central deletes the user in the cell that holds it; the token, which edge verifies by signature, still names that cell.
        deleted <- central.delete("/users", "id" -> user.userId.toString)
        page <- auth.edgeAccountPage(Some(token))
      yield assertTrue(deleted.status.isSuccess).label(s"central deleted the user: ${deleted.status} ${deleted.body}") &&
        assertTrue(page.status == Status.NotFound && page.body.contains("user_not_found"))
          .label(s"the cell's own answer for a person it does not hold: ${page.status} ${page.body.take(200)}")
    },
    test("a move to a registered cell that does not answer is refused up front, and the user is served by the cell they are in, tokens intact") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        user <- loginUserOf(s, s.first)
        tokens <- signInAt(s.first, s.loginClient, user)
        refused <- (s.stopSecond *>
          central.post(
            "/users/move",
            Json.Obj("userId" -> Json.Str(user.userId.toString), "cell" -> Json.Str(s.second.id)),
          )).ensuring(s.startSecond.orDie)
        record <- central.get("/users", "id" -> user.userId.toString).flatMap(_.items("users")).map(_.headOption)
        info <- s.first.auth.userinfo(tokens.accessToken)
        again <- signInAt(s.first, s.loginClient, user)
        moves <- central.get("/users/moves", "cell" -> s.first.id).flatMap(_.items("moves"))
      yield assertTrue(refused.status == Status.ServiceUnavailable, refused.body.contains("cell_unavailable"))
        .label(s"the move is refused while the target is silent: ${refused.status} ${refused.body}") &&
        assertTrue(record.flatMap(_.str("cell")).contains(s.first.id)).label(s"the directory still names cell 1: ${record.map(_.toJson)}") &&
        assertTrue(info.isInstanceOf[UserinfoResult.Success]).label(s"the access token still works at cell 1: $info") &&
        assertTrue(again.accessToken.nonEmpty).label("the user signs in at cell 1") &&
        assertTrue(!moves.exists(_.str("userId").contains(user.userId.toString))).label(s"no move was recorded: ${moves.map(_.toJson)}")
    },
  )
