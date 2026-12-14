package versola.e2e.flows.cells

import versola.e2e.support.{*, given}
import zio.*
import zio.http.{Body, Client, Header, MediaType, Request, Response, Status, URL}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.lang.System as JavaSystem
import java.net.URLEncoder
import java.nio.file.{Files, Path, StandardOpenOption}
import java.util.{Base64, UUID}

/** An installation that ran with one `auth` and no cells becomes one with cells (versolauth/versola#557): the `auth` is given a `cell-id`, restarted,
  * and its cell is registered. What was issued, and where users were claimed, before that must keep working.
  *
  * NOT RUN IN THE ORDINARY E2E PASS. The run needs a restart of central and auth in the middle, so it is two runs of this spec, selected by
  * `ADOPTION_PHASE` (`before`, `after`, `mixed`, which needs `ADOPTION_B_URL`, and the two `wrong-*` phases, each on a stack where only one of central and auth has the cell id), with the state carried in the file
  * `ADOPTION_STATE` names. Whoever runs it starts the stack, runs a phase, restarts central and auth as the phase list below says, and runs the next. Without those two variables the spec holds one ignored test and nothing that can fail.
  *
  *  - `before`: central and auth started from configs without `auth.cell-id` / `cell-id`, no cell registered. Users are made (one by self-registration,
  *    two through central's admin API), each signs in through the edge's issuer address, and what was issued is saved to the file.
  *  - `after`: central and auth restarted from configs with the cell id. The spec registers the cell, opens it, and checks what the procedure promises,
  *    then starts the second cell and moves a user that predates the cells to it.
  *
  * Each check writes one `PASS`/`FAIL` line with what was observed to `<ADOPTION_STATE without .json>-report.txt`.
  */
object CellAdoptionSpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & CellAdoptionSpec.Held]:

  /** What the phases share besides the file: the scope the second cell lives in, the stand once it was made, and notes between checks. */
  final case class Held(scope: Scope, stand: Ref[Option[CellStand]], notes: Ref[Map[String, String]])

  /** A client as a spec uses it at `/authorize` and `/token`. */
  final case class AppClient(id: String, secret: String) derives JsonCodec

  /** A user of before the cells and the values it was issued, as a client holds them. */
  final case class Kept(
      name: String,
      userId: String,
      how: String,
      email: Option[String],
      phone: Option[String],
      login: Option[String],
      password: String,
      client: String,
      sessionCookie: Option[String],
      accessToken: String,
      refreshToken: Option[String],
      idToken: Option[String],
      unexchangedCode: Option[String],
      codeVerifier: Option[String],
  ) derives JsonCodec

  final case class Saved(clients: Map[String, AppClient], users: List[Kept], adminId: String) derives JsonCodec:
    def user(name: String): Kept = users.find(_.name == name).getOrElse(throw RuntimeException(s"no $name in the state file"))

  private val Redirect = "http://localhost:3000"
  private val FixedOtp = "123456"
  private val Offline = "openid offline_access"
  private val PasswordFor = (suffix: String) => s"Adoption-$suffix-1!"

  private val wrongOrder: Boolean = Option(JavaSystem.getenv("ADOPTION_PHASE")).exists(_.startsWith("wrong-"))

  /** Central's API as the stand's own caller, without `CentralApi.live`, which makes the suite's tenant and so needs central to reach `auth`: the two
    * wrong orders are the ones in which it cannot. */
  private val plainCentral: ZLayer[E2EConfig & Client, Nothing, CentralApi & OAuthClient] =
    ZLayer.fromFunction((config: E2EConfig, client: Client) => CentralApi(client, config, Some("central" -> config.resourceSecret))) ++
      ZLayer.fromFunction((config: E2EConfig, client: Client) => OAuthClient(client, config))

  override val bootstrap: ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & Held] =
    val base = E2EConfig.live ++ Client.default
    (if wrongOrder then base >+> (plainCentral ++ EdgeApi.live) else base >+> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)) ++
      ZLayer.scoped(for
        scope <- ZIO.scope
        stand <- Ref.make(Option.empty[CellStand])
        notes <- Ref.make(Map.empty[String, String])
      yield Held(scope, stand, notes))

  override val aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] = Chunk(TestAspect.withLiveClock, TestAspect.sequential)

  def spec =
    (Option(JavaSystem.getenv("ADOPTION_PHASE")), Option(JavaSystem.getenv("ADOPTION_STATE"))) match
      case (Some("before"), Some(path)) => suite("Cell adoption, before the cells")(Before.run(path))
      case (Some("after"), Some(path)) => suite("Cell adoption, after the cells")(After.tests(path)*)
      case (Some("wrong-central-without-cell-id"), Some(path)) =>
        suite("Wrong order: auth has a cell id, central has none")(Wrong.centralWithoutCellId(path))
      case (Some("wrong-auth-without-cell-id"), Some(path)) =>
        suite("Wrong order: central has the cell id and the cell, auth has none")(Wrong.authWithoutCellId(path))
      case (Some("mixed"), Some(path)) => suite("Cell adoption, an instance with a cell id and one without, side by side")(Mixed.tests(path)*)
      case _ =>
        suite("Cell adoption")(
          test("needs ADOPTION_PHASE=before|after, ADOPTION_STATE and a restart between the phases: see the header of this spec") {
            assertCompletes
          } @@ TestAspect.ignore,
        )

  // ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

  private def reportPath(state: String): Path = Path.of(state.stripSuffix(".json") + "-report.txt")

  private def note(state: String, line: String): UIO[Unit] =
    (ZIO.attemptBlocking(
      Files.writeString(reportPath(state), line + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND),
    ) *> Console.printLine(line)).orDie.unit

  private def check[R](state: String, name: String)(body: ZIO[R, Throwable, (Boolean, String)]): URIO[R, TestResult] =
    body
      .catchAll(error => ZIO.succeed((false, s"error: ${Option(error.getMessage).getOrElse(error.toString).take(600)}")))
      .flatMap((ok, detail) => note(state, s"$name ${if ok then "PASS" else "FAIL"}: $detail").as(assertTrue(ok).label(s"$name: $detail")))

  private def segment(jwt: String, index: Int): Task[Json.Obj] =
    for
      text <- ZIO.attempt(String(Base64.getUrlDecoder.decode(jwt.split('.')(index)), "UTF-8"))
      json <- ZIO.fromEither(text.fromJson[Json.Obj]).mapError(RuntimeException(_))
    yield json

  /** The routing key of an opaque value, or none: `v1.<cell>.` in front, or not. */
  private def keyOf(value: String): String =
    if value.startsWith("v1.") then value.split('.').take(2).mkString(".") + ".*" else "unprefixed"

  /** What a token response shows of where its values were issued. */
  private def described(tokens: TokenResult.Success): Task[String] =
    for
      header <- segment(tokens.accessToken, 0)
      sid <- ZIO.foreach(tokens.idToken)(segment(_, 1).map(_.str("sid")))
    yield s"access cell header=${header.str("cell").getOrElse("none")}, refresh=${tokens.refreshToken.map(keyOf).getOrElse("-")}, sid=${sid.flatten.map(keyOf).getOrElse("-")}"

  private def failed(result: TokenResult): String = result match
    case TokenResult.Failure(response, body) => s"${response.status.code} ${body.take(200)}"
    case _: TokenResult.Success => "success"

  private def errorCode(body: String): String = body.fromJson[Json.Obj].toOption.flatMap(_.str("error")).getOrElse(body.take(80))

  private val front: ZIO[E2EConfig & Client, Nothing, OAuthClient] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
    yield OAuthClient(client, config.copy(authUrl = config.edgeUrl))

  private val HandoffCookie = "__Secure-SSO_HANDOFF"

  private def withCookies(request: Request, conversation: Option[String], handoff: Option[String]): Request =
    val held = conversation.map(value => s"__Host-SSO_CONVERSATION=$value").toList ++ handoff.map(value => s"$HandoffCookie=$value").toList
    if held.isEmpty then request else request.addHeader(Header.Custom("Cookie", held.mkString("; ")))

  private def handoffCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == HandoffCookie && h.value.content.nonEmpty => h.value.content
    }

  private def conversationCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == "__Host-SSO_CONVERSATION" && h.value.content.nonEmpty => h.value.content
    }

  private def sessionCookieOf(response: Response): Option[String] =
    response.headers.getAll(Header.SetCookie).collectFirst {
      case h if h.value.name == "__Host-SSO_SESSION" && h.value.content.nonEmpty => h.value.content
    }

  /** What a browser does with a redirect of the issuer: a GET through edge with the cookies it holds. */
  private def visited(from: Response, conversation: Option[String]): ZIO[E2EConfig & Client, Throwable, Response] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}${from.location}")).mapError(RuntimeException(_))
      response <- client.batched(withCookies(Request.get(url), conversation, handoffCookieOf(from)))
    yield response

  /** The same POST at the address a `307` names, through edge, with the handoff cookie that answer set. */
  private def repeated(sentOn: SubmitResult, form: Map[String, String], conversation: String): ZIO[E2EConfig & Client, Throwable, SubmitResult] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      url <- ZIO.fromEither(URL.decode(s"${config.edgeUrl}${sentOn.location}")).mapError(RuntimeException(_))
      body = form.map((name, value) => s"${URLEncoder.encode(name, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}").mkString("&")
      request = Request.post(url, Body.fromString(body)).addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
      response <- client.batched(withCookies(request, Some(conversation), handoffCookieOf(sentOn.response)))
    yield SubmitResult(response)

  /** The end of a sign-in at the issuer's address: the code, the verifier it was started with, and the session cookie the browser got. */
  private final case class Signed(code: String, verifier: String, sessionCookie: Option[String])

  /** The steps that follow a password for the administrator: set a new password, give the code; up to a few of them. */
  private def steps(issuer: OAuthClient, cookie: String, answered: SubmitResult, newPassword: String, left: Int = 4): Task[SubmitResult] =
    if !answered.location.startsWith("/challenge") || left == 0 then ZIO.succeed(answered)
    else
      issuer.getChallenge(cookie).flatMap: challenge =>
        challenge.step match
          case Some(ConversationStep.SetPassword) =>
            issuer.submitSetPassword(cookie, newPassword, challenge.csrf).flatMap(steps(issuer, cookie, _, newPassword, left - 1))
          case Some(ConversationStep.Otp) =>
            issuer.submitOtp(cookie, FixedOtp, challenge.csrf).flatMap(steps(issuer, cookie, _, newPassword, left - 1))
          case other => ZIO.fail(RuntimeException(s"the administrator's sign-in stopped at ${other.map(_.value)}"))

  /** Login and password, through edge (or at `at`, an `auth` itself); a sign-in handed to another cell is followed. `newPassword`: the steps after the password (the
    * administrator's: a new password on the first sign-in, then a code) are answered, with this password and the fixed code. */
  private def signInPassword(
      client: AppClient,
      login: String,
      password: String,
      scope: String,
      at: Option[OAuthClient] = None,
      newPassword: Option[String] = None,
  ): RIO[E2EConfig & Client, Signed] =
    for
      issuer <- at.fold(front)(ZIO.succeed(_))
      authorize <- issuer.authorize(scope = scope, clientId = Some(client.id), redirectUri = Some(Redirect)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- issuer.getChallenge(cookie).assertStep(ConversationStep.Credential)
      typed <- issuer.submitLoginPassword(cookie, login, password, card.csrf)
      handed <-
        if handoffCookieOf(typed.response).isDefined then
          repeated(typed, Map("login" -> login, "password" -> password, "csrf" -> card.csrf), cookie)
        else ZIO.succeed(typed)
      finished <- newPassword.fold(ZIO.succeed(handed))(steps(issuer, cookie, handed, _))
      code <- finished.assertRedirect
    yield Signed(code, authorize.verifier, finished.sessionCookie)

  /** An address or a number and then the code, through edge; a handoff and a registration step are followed. */
  private def signInCode(
      client: AppClient,
      scope: String,
      submit: (OAuthClient, String, String) => Task[SubmitResult],
  ): RIO[E2EConfig & Client, Signed] =
    for
      issuer <- front
      authorize <- issuer.authorize(scope = scope, clientId = Some(client.id), redirectUri = Some(Redirect)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      card <- issuer.getChallenge(cookie).assertStep(ConversationStep.Credential)
      typed <- submit(issuer, cookie, card.csrf)
      held <-
        if handoffCookieOf(typed.response).isDefined then
          visited(typed.response, None).flatMap(arrived =>
            ZIO.fromOption(conversationCookieOf(arrived)).orElseFail(RuntimeException(s"the handoff was not taken: ${arrived.status}")),
          )
        else ZIO.succeed(cookie)
      otp <- issuer.getChallenge(held).assertStep(ConversationStep.Otp)
      submitted <- issuer.submitOtp(held, FixedOtp, otp.csrf)
      finished <-
        if submitted.location.startsWith("/challenge/registration") then visited(submitted.response, Some(held)).map(SubmitResult(_))
        else ZIO.succeed(submitted)
      code <- finished.assertRedirect
    yield Signed(code, authorize.verifier, finished.sessionCookie.orElse(submitted.sessionCookie))

  private def byEmail(client: AppClient, email: String, scope: String = Offline) =
    signInCode(client, scope, (issuer, cookie, csrf) => issuer.submitEmail(cookie, email, csrf))

  private def byPhone(client: AppClient, phone: String, scope: String = Offline) =
    signInCode(client, scope, (issuer, cookie, csrf) => issuer.submitPhone(cookie, phone, csrf))

  private def exchanged(client: AppClient, signed: Signed, at: Option[OAuthClient] = None): RIO[E2EConfig & Client, TokenResult.Success] =
    at.fold(front)(ZIO.succeed(_)).flatMap(
      _.token(signed.code, signed.verifier, clientId = Some(client.id), clientSecret = Some(client.secret), redirectUri = Some(Redirect)).success,
    )

  /** The administrator through the console's own login (`/login/central-admin` of edge, the conversation at `auth`, `/complete` of edge). */
  private def consoleLogin(edge: EdgeApi, auth: OAuthClient, login: String, password: String, newPassword: String): Task[String] =
    for
      started <- edge.login("central-admin")
      authorizeUrl <-
        ZIO.fromOption(started.header(Header.Location).map(_.url.encode)).orElseFail(RuntimeException(s"/login/central-admin: ${started.status}"))
      authorized <- auth.probe(zio.http.Method.GET, authorizeUrl)
      conversation <- ZIO.fromOption(conversationCookieOf(authorized)).orElseFail(RuntimeException(s"no conversation: ${authorized.status}"))
      challenge <- auth.getChallenge(conversation)
      submitted <- auth.submitLoginPassword(conversation, login, password, challenge.csrf)
      answered <- steps(auth, conversation, submitted, newPassword)
      back <- ZIO.fromEither(URL.decode(answered.location)).mapError(RuntimeException(_))
      code <- ZIO.fromOption(back.queryParams.getAll("code").headOption).orElseFail(RuntimeException(s"no code: ${answered.location}"))
      state <- ZIO.fromOption(back.queryParams.getAll("state").headOption).orElseFail(RuntimeException(s"no state: ${answered.location}"))
      completed <- edge.complete(EdgeCallback(code, state, EdgeApi.loginCookie(started)))
      cookie <- ZIO.fromOption(EdgeApi.sessionCookie(completed)).orElseFail(RuntimeException(s"/complete set no session: ${completed.status}"))
    yield cookie

  private def centralUser(central: CentralApi, id: String): Task[Option[Json.Obj]] =
    central.get("/users", "id" -> id).flatMap(_.items("users")).map(_.headOption)

  /** What central's API says of the user's cell, and what the directory row stores. */
  private def placement(central: CentralApi, id: String): Task[String] =
    for
      user <- centralUser(central, id)
      stored <- CentralDatabase.storedCell(UUID.fromString(id))
    yield s"api cell=${user.flatMap(_.str("cell")).getOrElse("none")}, stored cell_id=${stored.fold("no row")(_.getOrElse("null"))}"

  /** What `/userinfo` and `/introspect` at the issuer's address say of an access token: the status, and who or whether active. */
  private def probed(client: AppClient, accessToken: String, sub: String): RIO[E2EConfig & Client, String] =
    for
      issuer <- front
      userinfo <- issuer.userinfo(accessToken)
      introspected <- issuer.introspect(accessToken, Some(client.id), Some(client.secret))
    yield
      val info = userinfo match
        case UserinfoResult.Success(_, who, _, _, _, _, _, _, _) => s"200 (right user=${who.toString == sub})"
        case UserinfoResult.Failure(response, body) => s"${response.status.code} ${errorCode(body)}"
      val active = introspected match
        case IntrospectResult.Success(_, active, _) => s"200 active=$active"
        case IntrospectResult.Failure(response, body) => s"${response.status.code} ${errorCode(body)}"
      s"/userinfo $info, /introspect $active"

  /** `/introspect` of a refresh token at the issuer's address: the one token a login client may introspect (an access token is introspected only by a
    * resource it is for, so it answers inactive to a client that holds none). */
  private def introspectedRefresh(client: AppClient, refreshToken: String): RIO[E2EConfig & Client, String] =
    front.flatMap(_.introspect(refreshToken, Some(client.id), Some(client.secret))).map:
      case IntrospectResult.Success(_, active, _) => s"refresh token /introspect 200 active=$active"
      case IntrospectResult.Failure(response, body) => s"refresh token /introspect ${response.status.code} ${errorCode(body)}"

  private def readSaved(state: String): Task[Saved] =
    ZIO.attemptBlocking(Files.readString(Path.of(state))).flatMap(text => ZIO.fromEither(text.fromJson[Saved]).mapError(RuntimeException(_)))

  private def subOf(accessToken: String): Task[String] = segment(accessToken, 1).map(_.str("sub").getOrElse(""))

  // ── phase before ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

  private object Before:
    def run(state: String) =
      test("users sign in at the issuer's address with no cell anywhere, and what they were issued is kept") {
        for
          auth <- ZIO.service[OAuthClient]
          central <- ZIO.service[CentralApi]
          edge <- ZIO.service[EdgeApi]
          config <- ZIO.service[E2EConfig]
          _ <- auth.upsertChallengeSettings(
            acrVocabulary = Map(Acr.OtpLevel -> List("otp"), Acr.PasswordLevel -> List("password")),
            mtlsCertificateHeader = Some(OAuthClient.mtlsCertificateHeader),
            mtlsCertificateEncoding = Some("urlEncodedPem"),
          )
          topology <- central.get("/configuration/topology").flatMap(_.obj)
          noCells = topology.objs("cells").isEmpty
          suffix = UUID.randomUUID().toString.replace("-", "").take(8)
          clients <- ZIO.foreach(
            List(
              "login" -> Flows.loginPasswordAuthFlow,
              "email" -> Flows.emailOtpAuthFlow,
              "phone" -> Flows.phoneOtpAuthFlow,
            ),
          ): (kind, flow) =>
            val id = s"adoption-$kind-$suffix"
            auth.registerClient(
              id,
              s"Adoption $kind",
              Set(Redirect),
              allowedScopes = Set("openid", "email", "offline_access"),
              authFlow = Some(flow),
            ).success.map(registered => kind -> AppClient(id, registered.secret))
          byKind = clients.toMap
          _ <- auth.syncEdgeConfiguration()

          // U2 and U3: made through central's admin API; U2 has the three identifiers.
          u2 = (
            s"u2-$suffix@example.test",
            f"+49151${UUID.randomUUID().getLeastSignificantBits.abs % 100_000_000L}%08d",
            s"adoption-u2-$suffix",
          )
          u3Login = s"adoption-u3-$suffix"
          password = PasswordFor(suffix)
          u2Id <- auth.registerUser(email = Some(u2._1), login = Some(u2._3), phone = Some(u2._2))
          u3Id <- auth.registerUser(login = Some(u3Login))
          _ <- auth.flushUserOutbox()
          _ <- auth.setUserPassword(u2Id, password)
          _ <- auth.setUserPassword(u3Id, password)
          retry = Schedule.spaced(200.millis) && Schedule.recurs(50)

          // U2: a browser session, a refresh token, an access token, and a code not yet exchanged, which the session gives with no new login.
          signed2 <- signInPassword(byKind("login"), u2._3, password, Offline).retry(retry)
          tokens2 <- exchanged(byKind("login"), signed2)
          session2 <- ZIO.fromOption(signed2.sessionCookie).orElseFail(RuntimeException("the sign-in of U2 set no session cookie"))
          issuer <- front
          silent <- issuer.authorizeRaw(
            clientId = byKind("login").id,
            redirectUri = Redirect,
            scope = Some(Offline),
            prompt = Some("none"),
            sessionCookie = Some(session2),
          )
          silentCode = URL.decode(silent.location).toOption.flatMap(_.queryParams.getAll("code").headOption)

          // U3: the user that is moved after the transition.
          signed3 <- signInPassword(byKind("login"), u3Login, password, Offline)
          tokens3 <- exchanged(byKind("login"), signed3)

          // U1: self-registered by email at the issuer's address.
          u1Email = s"adoption-u1-$suffix@example.test"
          signed1 <- byEmail(byKind("email"), u1Email)
          tokens1 <- exchanged(byKind("email"), signed1)
          u1Id <- subOf(tokens1.accessToken)

          // the bootstrap administrator, which `auth` made when it started with no cell
          admin <- central.get("/users", "login" -> config.adminLogin).flatMap(_.items("users")).map(_.headOption)
          adminId = admin.flatMap(_.str("id")).getOrElse("")
          adminSigned <-
            signInPassword(byKind("login"), config.adminLogin, config.adminPassword, Offline, newPassword = Some(config.adminNewPassword)).either
          adminConsole <- consoleLogin(edge, auth, config.adminLogin, config.adminNewPassword, config.adminNewPassword).either

          d1 <- described(tokens1)
          d2 <- described(tokens2)
          d3 <- described(tokens3)
          p1 <- placement(central, u1Id)
          p2 <- placement(central, u2Id.toString)
          p3 <- placement(central, u3Id.toString)
          pa <- placement(central, adminId)
          _ <- note(state, s"before: cells registered=${topology.objs("cells").size}; the first token of each client")
          _ <- note(
            state,
            s"before: U1 (self-registered by email through the issuer) $p1; $d1; session cookie=${signed1.sessionCookie.map(keyOf).getOrElse("absent")}",
          )
          _ <- note(
            state,
            s"before: U2 (admin API: email+phone+login, login sign-in) $p2; $d2; code=${silentCode.map(keyOf).getOrElse("absent")}; session cookie=${keyOf(session2)}",
          )
          _ <- note(state, s"before: U3 (admin API: login) $p3; $d3")
          _ <- note(
            state,
            s"before: bootstrap administrator $pa; sign-in at the issuer (login, password, code)=${adminSigned.fold(_.getMessage.take(200), _ => "ok")}; console login=${adminConsole.fold(_.getMessage.take(200), _ => "ok")}",
          )
          saved = Saved(
            clients = byKind,
            adminId = adminId,
            users = List(
              Kept(
                "U1",
                u1Id,
                "self-registered by email",
                Some(u1Email),
                None,
                None,
                password,
                "email",
                signed1.sessionCookie,
                tokens1.accessToken,
                tokens1.refreshToken,
                tokens1.idToken,
                None,
                None,
              ),
              Kept(
                "U2",
                u2Id.toString,
                "admin API",
                Some(u2._1),
                Some(u2._2),
                Some(u2._3),
                password,
                "login",
                Some(session2),
                tokens2.accessToken,
                tokens2.refreshToken,
                tokens2.idToken,
                silentCode,
                Some(silent.verifier),
              ),
              Kept(
                "U3",
                u3Id.toString,
                "admin API",
                None,
                None,
                Some(u3Login),
                password,
                "login",
                signed3.sessionCookie,
                tokens3.accessToken,
                tokens3.refreshToken,
                tokens3.idToken,
                None,
                None,
              ),
            ),
          )
          _ <- ZIO.attemptBlocking(Files.writeString(Path.of(state), saved.toJsonPretty))
        yield assertTrue(noCells, tokens1.refreshToken.nonEmpty, tokens2.refreshToken.nonEmpty, tokens3.refreshToken.nonEmpty, silentCode.nonEmpty)
          .label("no cell is registered, and each user holds a session, a refresh token and an access token, and U2 a code not yet exchanged")
      }

  // ── phase after ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

  private object After:
    private def secondStand: ZIO[Held & E2EConfig & Client & OAuthClient & CentralApi & EdgeApi, Throwable, CellStand] =
      ZIO.serviceWithZIO[Held]: held =>
        held.stand.get.flatMap:
          case Some(stand) => ZIO.succeed(stand)
          case None =>
            held.scope.extend[E2EConfig & Client & OAuthClient & CentralApi & EdgeApi](CellStand.joined).tap(stand => held.stand.set(Some(stand)))

    private def noted(key: String): URIO[Held, Option[String]] = ZIO.serviceWithZIO[Held](_.notes.get.map(_.get(key)))
    private def keep(key: String, value: String): URIO[Held, Unit] = ZIO.serviceWithZIO[Held](_.notes.update(_ + (key -> value)))

    /** Asks central to move the user and waits, within a bound, until the move is done (the user's record names the cell and the move phase). */
    private def moved(central: CentralApi, userId: String, cell: String): Task[Json.Obj] =
      for
        started <- central.post("/users/move", Json.Obj("userId" -> Json.Str(userId), "cell" -> Json.Str(cell)))
        _ <-
          ZIO.fail(RuntimeException(s"central did not start the move: ${started.status} ${started.body}")).unless(started.status == Status.Accepted)
        record <- centralUser(central, userId)
          .repeat(
            Schedule.recurUntil[Option[Json.Obj]](_.exists(user =>
              user.str("cell").contains(cell) && user.get("move").flatMap(_.asObject).flatMap(_.str("phase")).contains("done"),
            )) && Schedule.spaced(500.millis) && Schedule.recurs(120),
          ).map(_._1)
        user <- ZIO.fromOption(record).orElseFail(RuntimeException("central lost the user"))
      yield user

    private def codeOf(answer: AuthorizeResult): Option[String] =
      URL.decode(answer.location).toOption.flatMap(_.queryParams.getAll("code").headOption)

    private def errorOf(answer: AuthorizeResult): Option[String] =
      URL.decode(answer.location).toOption.flatMap(_.queryParams.getAll("error").headOption)

    /** `/authorize?prompt=none` through edge with a session cookie: what the browser's silent request is answered with. */
    private def silent(client: AppClient, cookie: String, at: Option[OAuthClient] = None): RIO[E2EConfig & Client, AuthorizeResult] =
      at.fold(front)(ZIO.succeed(_)).flatMap(_.authorizeRaw(
        clientId = client.id,
        redirectUri = Redirect,
        scope = Some(Offline),
        prompt = Some("none"),
        sessionCookie = Some(cookie),
      ))

    private def asClient(saved: Saved, user: Kept): AppClient = saved.clients(user.client)

    private def cellRows(central: CentralApi, ids: List[String]): Task[List[(String, Option[String])]] =
      ZIO.foreach(ids)(id => CentralDatabase.storedCell(UUID.fromString(id)).map(stored => id -> stored.flatten))

    def tests(state: String): List[Spec[OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & Held, Any]] =
      val saved = readSaved(state)
      val firstCell = "local-1"
      List(
        test("0. restarted with the cell id and the cell not yet registered: the rows still name no cell, a sign-in and a refresh work") {
          check(state, "0") {
            for
              s <- saved
              central <- ZIO.service[CentralApi]
              topology <- central.get("/configuration/topology").flatMap(_.obj)
              rows <- ZIO.foreach(s.users)(user => placement(central, user.userId).map(user.name -> _))
              u2 = s.user("U2")
              signed <- signInPassword(asClient(s, u2), u2.login.get, u2.password, Offline).either
              fresh <- ZIO.foreach(signed.toOption)(exchanged(asClient(s, u2), _)).either
              refreshed <- ZIO.foreach(fresh.toOption.flatten.flatMap(_.refreshToken))(token =>
                front.flatMap(_.refresh(token, clientId = Some(asClient(s, u2).id), clientSecret = Some(asClient(s, u2).secret))),
              ).either
              freshDescribed <- ZIO.foreach(fresh.toOption.flatten)(described).either
              ok = topology.objs("cells").isEmpty && signed.isRight && refreshed.toOption.flatten.exists(_.isInstanceOf[TokenResult.Success])
            yield (
              ok,
              s"cells registered=${topology.objs("cells").size}; rows: ${rows.map((n, p) => s"$n $p").mkString(" | ")}; a fresh sign-in of U2=${signed.fold(_.getMessage.take(150), _ => "ok")} " +
                s"issued ${freshDescribed.fold(_.getMessage, _.getOrElse("-"))}; its refresh token exchanged=${refreshed.fold(_.getMessage.take(150), _.fold("-")(failed))}",
            )
          }
        },
        test("a. the cell is registered and opened: the directory rows of users of no cell get it") {
          check(state, "a") {
            for
              s <- saved
              central <- ZIO.service[CentralApi]
              edge <- ZIO.service[EdgeApi]
              config <- ZIO.service[E2EConfig]
              ids = s.users.map(_.userId) :+ s.adminId
              start <- Clock.nanoTime
              _ <- CellStand.registerFirstCell(config, central, edge)
              registered <- Clock.nanoTime
              immediateApi <- ZIO.foreach(ids.take(1))(id => centralUser(central, id).map(_.flatMap(_.str("cell")).getOrElse("absent")))
              immediateStored <- cellRows(central, ids)
              placedAt <- cellRows(central, ids)
                .repeat(Schedule.recurUntil[List[(
                    String,
                    Option[String],
                )]](_.forall(_._2.contains(firstCell))) && Schedule.spaced(250.millis) && Schedule.recurs(240))
                .map(_._1)
              end <- Clock.nanoTime
              _ <- keep("registeredAt", registered.toString)
              ok = placedAt.forall(_._2.contains(firstCell))
            yield (
              ok,
              s"registration call took ${(registered - start) / 1000000} ms; right after it the API says cell=${immediateApi.mkString} and the rows store " +
                s"${immediateStored.map(_._2.getOrElse("null")).mkString(",")}; every row stores $firstCell ${(end - registered) / 1000000} ms after the registration (${ids.size} rows)",
            )
          }
        },
        test("c. the authorization code of before the cells, never exchanged, is exchanged") {
          check(state, "c") {
            for
              s <- saved
              u2 = s.user("U2")
              issuer <- front
              result <- issuer.token(
                u2.unexchangedCode.get,
                u2.codeVerifier.get,
                clientId = Some(asClient(s, u2).id),
                clientSecret = Some(asClient(s, u2).secret),
                redirectUri = Some(Redirect),
              )
              described <- result match
                case ok: TokenResult.Success => described(ok)
                case other => ZIO.succeed(failed(other))
            yield (result.isInstanceOf[TokenResult.Success], s"code ${keyOf(u2.unexchangedCode.get)} -> $described")
          }
        },
        test("b. the refresh token, access token and revocation of before the cells, through the issuer") {
          check(state, "b") {
            for
              s <- saved
              issuer <- front
              u1 = s.user("U1")
              u2 = s.user("U2")
              c1 = asClient(s, u1)
              c2 = asClient(s, u2)
              userinfo <- issuer.userinfo(u2.accessToken)
              introspected <- issuer.introspect(u2.accessToken, Some(c2.id), Some(c2.secret))
              introspectedAs = introspected match
                case IntrospectResult.Success(_, active, _) => s"active=$active"
                case IntrospectResult.Failure(response, body) => s"${response.status.code} ${body.take(120)}"
              userinfoAs = userinfo match
                case UserinfoResult.Success(_, sub, _, _, _, _, _, _, _) => s"200 sub=${if sub.toString == u2.userId then "U2" else "other"}"
                case UserinfoResult.Failure(response, body) => s"${response.status.code} ${body.take(120)}"
              refreshActive <- introspectedRefresh(c2, u2.refreshToken.get)
              refreshed <- issuer.refresh(u2.refreshToken.get, clientId = Some(c2.id), clientSecret = Some(c2.secret))
              refreshedAs <- refreshed match
                case ok: TokenResult.Success => described(ok)
                case other => ZIO.succeed(failed(other))
              again <- issuer.refresh(u2.refreshToken.get, clientId = Some(c2.id), clientSecret = Some(c2.secret))
              // revocation of U1's tokens: the refresh token, then the access token
              revokedRefresh <- issuer.revoke(u1.refreshToken.get, c1.id, c1.secret, tokenTypeHint = Some("refresh_token"))
              afterRevoke <- issuer.refresh(u1.refreshToken.get, clientId = Some(c1.id), clientSecret = Some(c1.secret))
              revokedAccess <- issuer.revoke(u1.accessToken, c1.id, c1.secret, tokenTypeHint = Some("access_token"))
              refusedAfter <- issuer.userinfo(u1.accessToken).map(_.response.status)
                .repeat(Schedule.spaced(200.millis) && Schedule.recurUntil[Status](_ == Status.Unauthorized) && Schedule.recurs(75))
                .map(_._2)
              ok = refreshed.isInstanceOf[TokenResult.Success] && !again.isInstanceOf[TokenResult.Success] &&
                userinfo.isInstanceOf[UserinfoResult.Success] && introspected.isInstanceOf[IntrospectResult.Success] &&
                revokedRefresh.status.isSuccess && !afterRevoke.isInstanceOf[TokenResult.Success] && revokedAccess.status.isSuccess &&
                refusedAfter == Status.Unauthorized
            yield (
              ok,
              s"(order: old access token first, then the refresh, then its replay, which revokes the family) U2 refresh token ${keyOf(u2.refreshToken.get)} exchanged: ${
                  if refreshed.isInstanceOf[TokenResult.Success] then s"200, new tokens: $refreshedAs" else refreshedAs
                }; " +
                s"the old one again: ${failed(again)}; U2's old access token ${keyOf(u2.accessToken)}: /userinfo $userinfoAs, /introspect $introspectedAs (inactive is what a client that is no resource is told of an access token); the old refresh token before its exchange: $refreshActive; " +
                s"U1 /revoke refresh token: ${revokedRefresh.status.code}, then refreshing it: ${failed(afterRevoke)}; /revoke access token: ${revokedAccess.status.code}, " +
                s"then /userinfo: ${refusedAfter.code}",
            )
          }
        },
        test("d. the browser session of before the cells is single sign-on at a new /authorize") {
          check(state, "d") {
            for
              s <- saved
              u2 = s.user("U2")
              answer <- silent(asClient(s, u2), u2.sessionCookie.get)
              u3 = s.user("U1")
              answer1 <- ZIO.foreach(u3.sessionCookie)(silent(asClient(s, u3), _))
              tokens <- ZIO.foreach(codeOf(answer))(code =>
                front.flatMap(_.token(
                  code,
                  answer.verifier,
                  clientId = Some(asClient(s, u2).id),
                  clientSecret = Some(asClient(s, u2).secret),
                  redirectUri = Some(Redirect),
                )),
              )
              tokenAs = tokens.fold("-")(failed)
              tokensDescribed <- tokens match
                case Some(ok: TokenResult.Success) => described(ok)
                case _ => ZIO.succeed(tokenAs)
            yield (
              codeOf(answer).isDefined,
              s"U2: status ${answer.response.status.code}, code=${codeOf(answer).map(keyOf).getOrElse("absent")}, error=${errorOf(answer).getOrElse("absent")}, exchanged: $tokensDescribed; " +
                s"U1 (session cookie ${u3.sessionCookie.map(keyOf).getOrElse("absent")}): ${answer1.fold("no cookie kept")(a =>
                    s"code=${codeOf(a).map(keyOf).getOrElse("absent")} error=${errorOf(a).getOrElse("absent")}",
                  )}",
            )
          }
        },
        test("e. a fresh sign-in of users of before the cells, by each identifier, and the administrator's") {
          check(state, "e") {
            for
              s <- saved
              config <- ZIO.service[E2EConfig]
              edge <- ZIO.service[EdgeApi]
              auth <- ZIO.service[OAuthClient]
              u1 = s.user("U1")
              u2 = s.user("U2")
              email2 <- byEmail(s.clients("email"), u2.email.get).flatMap(exchanged(s.clients("email"), _)).flatMap(t =>
                described(t).zip(subOf(t.accessToken)),
              ).either
              phone2 <- byPhone(s.clients("phone"), u2.phone.get).flatMap(exchanged(s.clients("phone"), _)).flatMap(t =>
                described(t).zip(subOf(t.accessToken)),
              ).either
              login2 <- signInPassword(s.clients("login"), u2.login.get, u2.password, Offline).flatMap(exchanged(s.clients("login"), _)).flatMap(t =>
                described(t).zip(subOf(t.accessToken)),
              ).either
              email1 <- byEmail(s.clients("email"), u1.email.get).flatMap(exchanged(s.clients("email"), _)).flatMap(t =>
                described(t).zip(subOf(t.accessToken)),
              ).either
              admin <- signInPassword(
                s.clients("login"),
                config.adminLogin,
                config.adminNewPassword,
                Offline,
                newPassword = Some(config.adminNewPassword),
              ).flatMap(exchanged(s.clients("login"), _)).flatMap(t => described(t).zip(subOf(t.accessToken))).either
              console <- consoleLogin(edge, auth, config.adminLogin, config.adminNewPassword, config.adminNewPassword).either
              line = (label: String, result: Either[Throwable, (String, String)], expected: String) =>
                (
                  result.exists(_._2 == expected),
                  s"$label=${result.fold(e => s"FAILED ${e.getMessage.take(160)}", (d, sub) => s"ok (right user=${sub == expected}; $d)")}",
                )
              parts = List(
                line("U2 by email", email2, u2.userId),
                line("U2 by phone", phone2, u2.userId),
                line("U2 by login", login2, u2.userId),
                line("U1 by email", email1, u1.userId),
                line("administrator by login at the issuer", admin, s.adminId),
              )
              // The console's client asks for a passkey to be enrolled after the password and the code: the WebAuthn ceremony is not driven here, so
              // what is checked is that the sign-in gets as far as that step, which is where it stopped before the cells too.
              consoleOk = console.isRight || console.left.exists(_.getMessage.contains("passkey-enroll"))
            yield (
              parts.forall(_._1) && consoleOk,
              parts.map(
                _._2,
              ).mkString("; ") + s"; the administrator through the console login (edge /login/central-admin, password, code)=${console.fold(
                  e =>
                    (if e.getMessage.contains("passkey-enroll") then "reaches the passkey-enroll step, the ceremony is not driven: " else "FAILED ") + e.getMessage.take(200),
                  _ => "ok, EDGE_SESSION set",
                )}",
            )
          }
        },
        test("f. a user registered after the cells is placed in the cell and issued values that name it") {
          check(state, "f") {
            for
              s <- saved
              central <- ZIO.service[CentralApi]
              email = s"adoption-after-${UUID.randomUUID().toString.take(8)}@example.test"
              signed <- byEmail(s.clients("email"), email)
              tokens <- exchanged(s.clients("email"), signed)
              id <- subOf(tokens.accessToken)
              where <- placement(central, id)
              d <- described(tokens)
            yield (
              where.contains(s"stored cell_id=$firstCell") && d.contains(s"cell header=$firstCell") && keyOf(signed.code) == s"v1.$firstCell.*",
              s"$where; $d; code=${keyOf(signed.code)}; session cookie=${signed.sessionCookie.map(keyOf).getOrElse("absent")}",
            )
          }
        },
        test("g. cell 2 starts and a user of before the cells is moved to it: its old values follow the move or fail") {
          check(state, "g") {
            for
              s <- saved
              central <- ZIO.service[CentralApi]
              stand <- secondStand
              u3 = s.user("U3")
              c3 = asClient(s, u3)
              issuer <- front
              before <- probed(c3, u3.accessToken, u3.userId)
              refreshBefore <- introspectedRefresh(c3, u3.refreshToken.get)
              record <- moved(central, u3.userId, stand.second.id)
              rowAfter <- placement(central, u3.userId)
              // the old access token first, then the unprefixed refresh token, then the access token again, and the old session cookie, through edge
              afterMove <- probed(c3, u3.accessToken, u3.userId)
              refreshAfterMove <- introspectedRefresh(c3, u3.refreshToken.get)
              refreshed <- issuer.refresh(u3.refreshToken.get, clientId = Some(c3.id), clientSecret = Some(c3.secret))
              refreshedAs <- refreshed match
                case ok: TokenResult.Success => described(ok)
                case other => ZIO.succeed(failed(other))
              afterRefresh <- probed(c3, u3.accessToken, u3.userId)
              newAccess <- refreshed match
                case ok: TokenResult.Success => probed(c3, ok.accessToken, u3.userId)
                case _ => ZIO.succeed("-")
              session <- silent(c3, u3.sessionCookie.get)
              // a sign-in of the moved user through edge, which hands it over to cell 2
              signed <- signInPassword(c3, u3.login.get, u3.password, Offline).either
              fresh <- ZIO.foreach(signed.toOption)(exchanged(c3, _)).either
              freshAs <- ZIO.foreach(fresh.toOption.flatten)(described).either
              ok = record.str("cell").contains(stand.second.id) && refreshed.isInstanceOf[TokenResult.Success] && afterMove.startsWith(
                "/userinfo 200",
              ) &&
                codeOf(session).isDefined && fresh.exists(_.nonEmpty)
            yield (
              ok,
              s"move to ${stand.second.id} done ($rowAfter); old unprefixed refresh token via the issuer: ${
                  if refreshed.isInstanceOf[TokenResult.Success] then s"200, $refreshedAs" else refreshedAs
                }; " +
                s"old access token before the move: $before; old $refreshBefore; right after the move: $afterMove; $refreshAfterMove; after the refresh above: $afterRefresh; the access token the refresh issued: $newAccess; old session cookie /authorize prompt=none: status ${session.response.status.code}, code=${codeOf(session).map(keyOf).getOrElse("absent")}, error=${errorOf(session).getOrElse("absent")}; " +
                s"sign-in of the moved user at the issuer: ${signed.fold(_.getMessage.take(200), _ => "code")}, exchange: ${fresh.fold(_.getMessage.take(200), _.fold("-")(_ => "ok"))} ${freshAs.fold(_.getMessage, _.getOrElse("-"))}",
            )
          }
        },
        test("h. cell 2 drains: the moved user of before the cells returns to cell 1 and signs in") {
          check(state, "h") {
            for
              s <- saved
              central <- ZIO.service[CentralApi]
              stand <- secondStand
              u3 = s.user("U3")
              emptied <- stand.whileSecondDrains:
                central.get("/configuration/topology").flatMap(_.items("cells"))
                  .map(_.find(_.str("id").contains(stand.second.id)).get)
                  .repeat(
                    Schedule.recurUntil[Json.Obj](cell =>
                      cell.get("users").flatMap(_.asNumber).exists(_.value.longValue == 0L) &&
                        cell.get("moving").flatMap(_.asNumber).exists(_.value.longValue == 0L),
                    ) && Schedule.spaced(1.second) && Schedule.recurs(240),
                  ).map(_._1)
              row <- placement(central, u3.userId)
              signed <- signInPassword(asClient(s, u3), u3.login.get, u3.password, Offline).flatMap(exchanged(asClient(s, u3), _)).flatMap(t =>
                described(t).zip(subOf(t.accessToken)),
              ).either
            yield (
              row.contains(s"stored cell_id=$firstCell") && signed.exists(_._2 == u3.userId),
              s"cell 2 emptied (${emptied.toJson.take(200)}); U3 $row; sign-in: ${signed.fold(e => s"FAILED ${e.getMessage.take(200)}", (d, sub) => s"ok (right user=${sub == u3.userId}; $d)")}",
            )
          }
        },
        test("i. the counts of the Cells screen agree with the directory") {
          check(state, "i") {
            for
              central <- ZIO.service[CentralApi]
              stand <- secondStand
              cells <- central.get("/configuration/topology").flatMap(_.items("cells"))
              counts <- CentralDatabase.storedCellCounts
              shown =
                cells.map(cell => cell.str("id").getOrElse("?") -> cell.get("users").flatMap(_.asNumber).map(_.value.longValue).getOrElse(-1L)).toMap
              stored = counts.collect { case (Some(cell), n) => cell -> n }
              unplaced = counts.getOrElse(None, 0L)
              agree = shown.forall((cell, n) => stored.getOrElse(cell, 0L) == n) && unplaced == 0L
            yield (agree, s"the console shows users per cell $shown; the directory stores $stored with $unplaced rows of no cell")
          }
        },
        test("j. the audit report of a user of before the cells still reads") {
          check(state, "j") {
            for
              s <- saved
              central <- ZIO.service[CentralApi]
              reports <- ZIO.foreach(List("U1", "U2", "U3"))(name =>
                central.get("/users/audit", "id" -> s.user(name).userId, "limit" -> "200").flatMap(result =>
                  if result.status == Status.Ok then
                    result.obj.map(report =>
                      name -> s"200, ${report.objs("events").size} events, cells=${report.objs("cells").flatMap(_.str("cell")).mkString(",")}, partial=${report.get("partial").map(_.toJson).getOrElse("-")}",
                    )
                  else ZIO.succeed(name -> s"${result.status.code} ${result.body.take(160)}"),
                ),
              )
            yield (reports.forall(_._2.startsWith("200")), reports.map((n, r) => s"$n $r").mkString("; "))
          }
        },
        test("k. values issued now by the cell-aware auth are kept for the side-by-side phase") {
          check(state, "k") {
            for
              s <- saved
              u2 = s.user("U2")
              c2 = asClient(s, u2)
              signed <- signInPassword(c2, u2.login.get, u2.password, Offline)
              tokens <- exchanged(c2, signed)
              session <- ZIO.fromOption(signed.sessionCookie).orElseFail(RuntimeException("no session cookie"))
              silentAnswer <- silent(c2, session)
              kept = Kept(
                "U2",
                u2.userId,
                "issued by the auth with a cell id",
                u2.email,
                u2.phone,
                u2.login,
                u2.password,
                "login",
                Some(session),
                tokens.accessToken,
                tokens.refreshToken,
                tokens.idToken,
                codeOf(silentAnswer),
                Some(silentAnswer.verifier),
              )
              _ <- ZIO.attemptBlocking(Files.writeString(
                Path.of(state + ".after.json"),
                Saved(clients = s.clients, users = List(kept), adminId = s.adminId).toJsonPretty,
              ))
            yield (
              kept.refreshToken.exists(_.startsWith("v1.")) && kept.unexchangedCode.exists(_.startsWith("v1.")),
              s"refresh=${kept.refreshToken.map(keyOf).getOrElse("absent")}, code=${kept.unexchangedCode.map(keyOf).getOrElse("absent")}, session cookie=${keyOf(session)}",
            )
          }
        },
      )

  // ── phase mixed: a rolling restart, the instance that was restarted with the cell id and the one that was not, on one database ──────

  private object Mixed:
    def tests(state: String): List[Spec[OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & Held, Any]] =
      val saved = ZIO.attemptBlocking(Files.readString(Path.of(state + ".after.json"))).flatMap(text =>
        ZIO.fromEither(text.fromJson[Saved]).mapError(RuntimeException(_)),
      )
      // B: the instance with no cell id, at its own address; A: the one with `cell-id`, the staged auth
      val withoutCell: ZIO[E2EConfig & Client, Throwable, OAuthClient] =
        for
          config <- ZIO.service[E2EConfig]
          client <- ZIO.service[Client]
          url <- ZIO.fromOption(Option(JavaSystem.getenv("ADOPTION_B_URL"))).orElseFail(RuntimeException("ADOPTION_B_URL is not set"))
        yield OAuthClient(client, config.copy(authUrl = url))
      def silentAt(at: OAuthClient, client: AppClient, cookie: String) =
        at.authorizeRaw(clientId = client.id, redirectUri = Redirect, scope = Some(Offline), prompt = Some("none"), sessionCookie = Some(cookie))
      def codeIn(answer: AuthorizeResult) = URL.decode(answer.location).toOption.flatMap(_.queryParams.getAll("code").headOption)
      List(
        test("m1. values issued by the instance with a cell id are taken by the instance without one") {
          check(state, "m1") {
            for
              s <- saved
              b <- withoutCell
              u = s.user("U2")
              c = s.clients("login")
              exchange <-
                b.token(u.unexchangedCode.get, u.codeVerifier.get, clientId = Some(c.id), clientSecret = Some(c.secret), redirectUri = Some(Redirect))
              refresh <- b.refresh(u.refreshToken.get, clientId = Some(c.id), clientSecret = Some(c.secret))
              userinfo <- b.userinfo(u.accessToken).map(_.response.status)
              introspected <- b.introspect(u.accessToken, Some(c.id), Some(c.secret))
              session <- silentAt(b, c, u.sessionCookie.get)
              exchangeAs <- exchange match
                case ok: TokenResult.Success => described(ok)
                case other => ZIO.succeed(failed(other))
              refreshAs <- refresh match
                case ok: TokenResult.Success => described(ok)
                case other => ZIO.succeed(failed(other))
            yield (
              exchange.isInstanceOf[TokenResult.Success] && refresh.isInstanceOf[TokenResult.Success] && userinfo == Status.Ok && codeIn(
                session,
              ).isDefined,
              s"prefixed code exchanged at the instance without a cell id: $exchangeAs; prefixed refresh token: $refreshAs; prefixed access token /userinfo ${userinfo.code}, /introspect ${introspected match
                  case IntrospectResult.Success(_, active, _) => s"active=$active"
                  case IntrospectResult.Failure(response, body) => s"${response.status.code} ${errorCode(body)}"
                }; prefixed session cookie /authorize prompt=none: ${session.response.status.code} code=${codeIn(session).map(keyOf).getOrElse("absent")} error=${URL.decode(session.location).toOption.flatMap(_.queryParams.getAll("error").headOption).getOrElse("absent")}",
            )
          }
        },
        test("m2. values issued by the instance without a cell id are taken by the instance with one") {
          check(state, "m2") {
            for
              s <- saved
              a <- ZIO.service[OAuthClient]
              b <- withoutCell
              u = s.user("U2")
              c = s.clients("login")
              first <- signInPassword(c, u.login.get, u.password, Offline, at = Some(b))
              tokens <- exchanged(c, first, at = Some(b))
              second <- signInPassword(c, u.login.get, u.password, Offline, at = Some(b))
              session <- ZIO.fromOption(first.sessionCookie).orElseFail(RuntimeException("no session cookie at the instance without a cell id"))
              viaCode <- a.token(second.code, second.verifier, clientId = Some(c.id), clientSecret = Some(c.secret), redirectUri = Some(Redirect))
              viaRefresh <- a.refresh(tokens.refreshToken.get, clientId = Some(c.id), clientSecret = Some(c.secret))
              userinfo <- a.userinfo(tokens.accessToken).map(_.response.status)
              viaSession <- silentAt(a, c, session)
              codeAs <- viaCode match
                case ok: TokenResult.Success => described(ok)
                case other => ZIO.succeed(failed(other))
              refreshAs <- viaRefresh match
                case ok: TokenResult.Success => described(ok)
                case other => ZIO.succeed(failed(other))
            yield (
              viaCode.isInstanceOf[TokenResult.Success] && viaRefresh.isInstanceOf[TokenResult.Success] && userinfo == Status.Ok && codeIn(
                viaSession,
              ).isDefined,
              s"issued unprefixed (refresh=${tokens.refreshToken.map(keyOf).getOrElse("absent")}, code=${keyOf(second.code)}, session cookie=${keyOf(session)}); at the instance with a cell id: code exchanged: $codeAs; refresh token: $refreshAs; access token /userinfo ${userinfo.code}; session cookie /authorize prompt=none: ${viaSession.response.status.code} code=${codeIn(viaSession).map(keyOf).getOrElse("absent")}",
            )
          }
        },
      )

  // ── the two wrong orders that need a stack of their own ──────────────────────────────────────

  private object Wrong:
    private def users(central: CentralApi): Task[String] =
      central.get("/users", "login" -> "admin").map(api => s"GET /users?login=admin answers ${api.status.code} ${api.body.take(60)}")

    private def stored: Task[String] = CentralDatabase.storedCellCounts.map(_.map((cell, n) => s"${cell.getOrElse("null")}=$n").mkString(", "))

    /** `auth` was restarted with a cell id and central was not given `auth.cell-id`. */
    def centralWithoutCellId(state: String) =
      test("registering the cell is refused while central does not know that its auth is that cell, and central cannot reach auth") {
        check(state, "w1") {
          for
            central <- ZIO.service[CentralApi]
            edge <- ZIO.service[EdgeApi]
            config <- ZIO.service[E2EConfig]
            api <- users(central)
            rows <- stored
            attempt <- CellStand.registerFirstCell(config, central, edge).either
            topology <- central.get("/configuration/topology").flatMap(_.obj)
          yield (
            attempt.isLeft && topology.objs("cells").isEmpty,
            s"central talking to auth: $api; directory rows by stored cell: $rows. Registering the cell: ${attempt.fold(_.getMessage.take(500), _ => "accepted")}. Cells registered after: ${topology.objs("cells").size}",
          )
        }
      }

    /** Central has `auth.cell-id` and the cell is registered; this `auth` was never given a cell id. */
    def authWithoutCellId(state: String) =
      test("the cell is registered while its auth has no cell id: central places the rows it holds, and cannot reach auth") {
        check(state, "w2") {
          for
            central <- ZIO.service[CentralApi]
            edge <- ZIO.service[EdgeApi]
            config <- ZIO.service[E2EConfig]
            api <- users(central)
            rowsBefore <- stored
            attempt <- CellStand.registerFirstCell(config, central, edge).either
            start <- Clock.nanoTime
            placed <- CentralDatabase.storedCellCounts
              .repeat(Schedule.recurUntil[Map[
                Option[String],
                Long,
              ]](counts => !counts.contains(None)) && Schedule.spaced(250.millis) && Schedule.recurs(240))
              .map(_._1)
            end <- Clock.nanoTime
            after <- users(central)
          yield (
            attempt.isRight && !placed.contains(None),
            s"central talking to auth: $api; rows before: $rowsBefore. Registering the cell: ${attempt.fold(_.getMessage.take(500), _ => "accepted")}. Rows placed ${(end - start) / 1000000} ms later: ${placed.map(
                (cell, n) => s"${cell.getOrElse("null")}=$n",
              ).mkString(", ")}; $after",
          )
        }
      }
