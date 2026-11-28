package versola.edge

import io.opentelemetry.api
import versola.edge.model.EdgeId
import versola.util.Secret
import zio.*
import zio.http.*
import zio.metrics.{Metric, MetricLabel}
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.net.ConnectException
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

/** The pages of a sign-in served by edge (versolauth/versola#1044): which cell a browser's request is sent to by what
  * it carries, what is served and what is not, and what is passed on. */
object IssuerFrontSpec extends ZIOSpecDefault:

  private def url(value: String) = URL.decode(value).toOption.get

  private def cell(id: String, state: EdgeCellState = EdgeCellState.Open, weight: Int = 100) =
    EdgeCell(id, "almaty", "kz", url(s"http://auth.internal:9003/$id"), None, None, state, weight)

  // One open cell, so that placement has one answer; the second is reached only by what names it.
  private val topology = CellTopology(Vector(cell("kz-1"), cell("kz-2", EdgeCellState.Closed, 0)), region = None)

  private def b64(json: String) = Base64.getUrlEncoder.withoutPadding.encodeToString(json.getBytes("UTF-8"))

  private def idTokenOf(sid: String) = s"${b64("""{"alg":"RS256"}""")}.${b64(s"""{"sid":"$sid"}""")}.c2ln"

  private def routing(path: String, cookies: Map[String, String] = Map.empty, query: Map[String, String] = Map.empty) =
    IssuerFront.routingOf(path.split('/').toList, cookies.get, query.get)

  private def where(routing: CellRouting, cells: CellTopology = topology) =
    IssuerFront.cellOf(cells, routing, 0.0, Set.empty).map(_.map(_.id))

  private val keyPair =
    val gen = KeyPairGenerator.getInstance("RSA").nn
    gen.initialize(2048)
    gen.generateKeyPair().nn

  private def config(mode: EdgeMode = EdgeMode.FirstParty) = EdgeConfig(
    id = EdgeId("edge-1"),
    keyId = "kid-1",
    privateKey = keyPair.getPrivate.nn,
    security = EdgeConfig.Security(
      tokenEncryption = EdgeConfig.Security.TokenEncryption(Secret.Bytes32(Array.fill(32)(3.toByte))),
      edgeSessions = EdgeConfig.Security.EdgeSessions(Secret.Bytes32(Array.fill(32)(5.toByte)), 1.hour),
    ),
    central = EdgeConfig.CentralConfig(url = url("https://central.example")),
    versolaUrl = url("https://idp.example"),
    versolaInternalUrl = Some(url("http://auth.internal:9003/configured")),
    versolaInternalTrustedCertificates = Set.empty,
    edgeUrl = url("https://edge.example"),
    configurationCacheRefreshInterval = 5.minutes,
    mode = mode,
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](Tracing.live(logAnnotated = false), OpenTelemetry.contextZIO, ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")))

  private def table(value: CellTopology): CellTable = new CellTable:
    override def current = ZIO.succeed(value)
    override def refreshNow = ZIO.unit
    private val health = CellHealthBook()
    override def aside = health.aside
    override def didNotServe(cell: String) = health.didNotServe(cell)
    override def placementMoved(from: String) = health.placementMoved(from)

  /** The requests that reached a cell, newest first, and the front as a function of a request. `answer` is what the
    * cell named by the first path segment answers. */
  private def front(cells: CellTopology, mode: EdgeMode = EdgeMode.FirstParty)(answer: String => Response) =
    frontOf(table(cells), mode, unreachable = Set.empty)(answer).map((seen, call, _) => (seen, call))

  /** The same, with the table given so that a test reads what it learned, and the cells named in `unreachable` not answering at all
    * (the connection fails: nothing reaches them, so nothing is in `seen` for them). */
  private def frontOf(cells: CellTable, mode: EdgeMode = EdgeMode.FirstParty, unreachable: Set[String])(answer: String => Response) =
    for
      seen <- Ref.make(List.empty[Request])
      _ <- TestClient.addRoutes(
        Handler.fromFunctionZIO[Request](request => seen.update(request :: _).as(answer(request.url.path.segments.headOption.getOrElse("")))).toRoutes,
      )
      client <- ZIO.service[Client]
      tracing <- tracingLayer.build
      environment = ZEnvironment[CellTable](cells) ++ ZEnvironment[IssuerFront.Upstream](
        IssuerFront.Upstream(refusing(client, unreachable)),
      ) ++ ZEnvironment[EdgeConfig](config(mode)) ++ tracing
      call = (request: Request) => IssuerFront.routes.sandbox.runZIO(request).provideEnvironment(environment ++ ZEnvironment(Scope.global))
    yield (seen, call, cells)

  /** A client whose connections to the cells in `unreachable` (the first segment of the path) fail, as a refused connection does. */
  private def refusing(client: Client, unreachable: Set[String]): Client =
    client.transform(
      client.bodyEncoder,
      client.bodyDecoder,
      new ZClient.Driver[Any, Scope, Throwable]:
        def request(
            version: Version,
            method: Method,
            url: URL,
            headers: Headers,
            body: Body,
            sslConfig: Option[ClientSSLConfig],
            proxy: Option[Proxy],
        )(using trace: Trace): ZIO[Scope, Throwable, Response] =
          if url.path.segments.headOption.exists(unreachable.contains) then ZIO.fail(ConnectException("connection refused"))
          else client.driver.request(version, method, url, headers, body, sslConfig, proxy)

        def socket[Env1 <: Any](version: Version, url: URL, headers: Headers, app: WebSocketApp[Env1])(using
            trace: Trace,
            ev: Scope =:= Scope,
        ): ZIO[Env1 & Scope, Throwable, Response] =
          client.driver.socket(version, url, headers, app),
    )

  private val unavailable = Response.status(Status.ServiceUnavailable)

  /** `auth` telling a user who is leaving its cell to come back (versolauth/versola#1051): the cell is serving. */
  private val leaving = Response.status(Status.ServiceUnavailable).addHeader(Header.RetryAfter.ByDuration(5.seconds))

  private val ok = (cell: String) => Response.text(cell)

  private def rolls = TestRandom.feedDoubles(List.fill(20)(0.0)*)

  private val both = CellTopology(Vector(cell("kz-1"), cell("kz-2")), region = None)

  private def hosts(seen: Ref[List[Request]]) = seen.get.map(_.reverse.map(_.url.path.segments.headOption.getOrElse("")))

  private def form(fields: (String, String)*) =
    Body.fromURLEncodedForm(Form(fields.map(FormField.simpleField(_, _))*))

  private def post(path: String, fields: (String, String)*) =
    Request.post(url(s"https://idp.example/$path"), form(fields*)).addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))

  def spec = suite("IssuerFront")(
    suite("which cell")(
      test("a step of a sign-in goes to the cell of its conversation cookie") {
        assertTrue(
          where(routing("challenge/otp", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-2.abc.def"))) == Right(Some("kz-2")),
          // no cookie yet, or one from before cells: a new request, and the configured auth
          where(routing("challenge")) == Right(Some("kz-1")),
          where(routing("challenge", cookies = Map("__Host-SSO_CONVERSATION" -> "abc.def"))) == Right(None),
        )
      },
      test("a sign-in handed to another cell goes to the cell the handoff names, whatever cookie the browser still holds") {
        assertTrue(
          where(routing(
            "challenge/handoff",
            query = Map("handoff" -> "v1.kz-2.sealed"),
            cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-1.abc.def"),
          )) == Right(Some("kz-2")),
          // the parameter means nothing on another page
          where(routing(
            "challenge/otp",
            query = Map("handoff" -> "v1.kz-2.sealed"),
            cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-1.abc.def"),
          )) == Right(Some("kz-1")),
        )
      },
      test("a registration handed to another cell goes to the cell the registration names, whatever cookie the browser still holds") {
        assertTrue(
          where(routing(
            "challenge/registration",
            query = Map("registration" -> "v1.kz-2.sealed"),
            cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-1.abc.def"),
          )) == Right(Some("kz-2")),
          // without the parameter it is a step of the conversation the cookie names
          where(routing("challenge/registration", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-2.abc.def"))) == Right(Some("kz-2")),
          // the parameter means nothing on another page, and the handoff parameter means nothing on this one
          where(routing(
            "challenge/otp",
            query = Map("registration" -> "v1.kz-2.sealed"),
            cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-1.abc.def"),
          )) == Right(Some("kz-1")),
          where(routing(
            "challenge/registration",
            query = Map("handoff" -> "v1.kz-2.sealed"),
            cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-1.abc.def"),
          )) == Right(Some("kz-1")),
        )
      },
      test("an authorization request goes to the cell of its request_uri, else of the browser's session, else is placed") {
        assertTrue(
          where(routing("authorize", query = Map("request_uri" -> "urn:ietf:params:oauth:request_uri:v1.kz-2.abc"))) == Right(Some("kz-2")),
          where(routing("authorize", cookies = Map("__Host-SSO_SESSION" -> "v1.kz-2.abc.def"))) == Right(Some("kz-2")),
          // the request_uri wins: it is where the pushed request is
          where(
            routing(
              "authorize",
              query = Map("request_uri" -> "urn:ietf:params:oauth:request_uri:v1.kz-1.abc"),
              cookies = Map("__Host-SSO_SESSION" -> "v1.kz-2.abc.def"),
            ),
          ) == Right(Some("kz-1")),
          where(routing("authorize")) == Right(Some("kz-1")),
        )
      },
      test("a logout goes to the cell of the session cookie, else of the sid of the ID token hint") {
        assertTrue(
          where(routing("logout", cookies = Map("__Host-SSO_SESSION" -> "v1.kz-2.abc.def"))) == Right(Some("kz-2")),
          where(routing("logout", query = Map("id_token_hint" -> idTokenOf("v1.kz-2.AAAA")))) == Right(Some("kz-2")),
          where(routing("logout", query = Map("id_token_hint" -> "not-a-token"))) == Right(Some("kz-1")),
        )
      },
      test("a key that names no cell, or does not spell one, is placed like a request with none: auth answers it") {
        assertTrue(
          where(routing("challenge", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-9.abc.def"))) == Right(Some("kz-1")),
          where(routing("authorize", cookies = Map("__Host-SSO_SESSION" -> "v1.kz-1"))) == Right(Some("kz-1")),
          where(routing("challenge", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.KZ.abc.def"))) == Right(Some("kz-1")),
        )
      },
      test("with no cell registered everything goes to the configured auth, and with none open a new request has nowhere to go") {
        val shut = CellTopology(Vector(cell("kz-1", EdgeCellState.Draining)), None)
        assertTrue(
          where(routing("challenge", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-2.abc.def")), CellTopology.empty) == Right(None),
          where(routing("authorize"), CellTopology.empty) == Right(None),
          where(routing("authorize"), shut) == Left(CellRoutingError.NoOpenCell),
          // what names the draining cell still reaches it
          where(routing("challenge", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-1.abc.def")), shut) == Right(Some("kz-1")),
        )
      },
    ),
    suite("forwarding")(
      test("the request is sent to the cell as it came, with the caller's cookies and body, and the answer is relayed whole") {
        for
          (seen, call) <- front(topology)(_ =>
            Response.text("page").status(Status.Ok).addHeader(Header.Custom("Set-Cookie", "__Host-SSO_CONVERSATION=v1.kz-2.x.y; Path=/challenge")),
          )
          response <- call(
            post(
              "challenge/otp?ui_locales=ru",
              "code" -> "123456",
              "csrf" -> "t",
            ).addHeader(Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-2.abc.def")),
          )
          sent <- seen.get.map(_.head)
          body <- sent.body.asString
          answer <- response.body.asString
        yield assertTrue(
          sent.url.path.encode == "/kz-2/challenge/otp",
          sent.url.queryParams.getAll("ui_locales").toList == List("ru"),
          sent.method == Method.POST,
          body.contains("code=123456") && body.contains("csrf=t"),
          sent.headers.get("Cookie").exists(_.contains("v1.kz-2.abc.def")),
          // edge's own session is not auth's to see
          !sent.headers.get("Cookie").exists(_.contains("EDGE_SESSION")),
          response.status == Status.Ok,
          answer == "page",
          response.headers.get("Set-Cookie").exists(_.contains("v1.kz-2.x.y")),
        )
      },
      test(
        "only the pages of a sign-in are served: the issuer's endpoints for clients and auth's internal routes are not found, and nothing is called",
      ) {
        for
          (seen, call) <- front(topology)(_ => Response.ok)
          statuses <- ZIO.foreach(
            List(
              "token",
              "par",
              "userinfo",
              "introspect",
              "revoke",
              ".well-known/openid-configuration",
              "users",
              "antifraud/lists",
              "service/configuration/sync",
              "logout/extra",
              "",
            ),
          )(path => call(Request.get(url(s"https://idp.example/$path"))).map(_.status))
          called <- seen.get
        yield assertTrue(statuses.forall(_ == Status.NotFound), called.isEmpty)
      },
      test("a partner's edge serves none of it") {
        for
          (seen, call) <- front(topology, EdgeMode.Partner)(_ => Response.ok)
          response <- call(Request.get(url("https://idp.example/authorize")))
          called <- seen.get
        yield assertTrue(response.status == Status.NotFound, called.isEmpty)
      },
      test("registered cells that none takes answer a new request 503, and a body over the limit is refused unread by a cell") {
        val shut = CellTopology(Vector(cell("kz-1", EdgeCellState.Draining)), None)
        for
          (seen, call) <- front(shut)(_ => Response.ok)
          placed <- call(Request.get(url("https://idp.example/authorize")))
          large <- call(Request.post(url("https://idp.example/challenge/otp"), Body.fromString("a" * (IssuerFront.BodyLimit + 1))))
          called <- seen.get
        yield assertTrue(placed.status == Status.ServiceUnavailable, large.status == Status.RequestEntityTooLarge, called.isEmpty)
      },
    ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging,
    suite("a cell that does not answer")(
      test("a placed GET that the cell did not serve is placed once at another cell, and the first is left out until the window is over") {
        val dead = new AtomicBoolean(true)
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" && dead.get then unavailable else ok(name))
          first <- call(Request.get(url("https://idp.example/authorize")))
          firstBody <- first.body.asString
          afterFirst <- hosts(seen)
          asideAfterFirst <- cells.aside
          second <- call(Request.get(url("https://idp.example/authorize")))
          afterSecond <- hosts(seen)
          // the cell is back, but is not placed at before the window has gone by
          _ = dead.set(false)
          _ <- TestClock.adjust(CellHealth.SetAsideFor.minus(1.second))
          _ <- call(Request.get(url("https://idp.example/authorize")))
          beforeEnd <- hosts(seen)
          _ <- TestClock.adjust(2.seconds)
          asideAfterWindow <- cells.aside
          again <- call(Request.get(url("https://idp.example/authorize")))
          againBody <- again.body.asString
          afterWindow <- hosts(seen)
        yield assertTrue(
          first.status == Status.Ok,
          firstBody == "kz-2",
          afterFirst == List("kz-1", "kz-2"),
          asideAfterFirst == Set("kz-1"),
          second.status == Status.Ok,
          afterSecond == List("kz-1", "kz-2", "kz-2"),
          beforeEnd == List("kz-1", "kz-2", "kz-2", "kz-2"),
          asideAfterWindow.isEmpty,
          againBody == "kz-1",
          afterWindow == List("kz-1", "kz-2", "kz-2", "kz-2", "kz-1"),
        )
      },
      test("a connection that fails is the same: the request is served by another cell and the failed one is left out") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set("kz-1"))(ok)
          first <- call(Request.get(url("https://idp.example/challenge")))
          second <- call(Request.get(url("https://idp.example/challenge")))
          reached <- hosts(seen)
          aside <- cells.aside
        yield assertTrue(first.status == Status.Ok, second.status == Status.Ok, reached == List("kz-2", "kz-2"), aside == Set("kz-1"))
      },
      test("a placement moved away from a cell is counted by that cell, and the cell set aside is a gauge of 1 until the window is over") {
        val moved = Metric.counter("edge_cell_placements_moved_total").tagged(Set(MetricLabel("cell", "kz-1")))
        val setAside = Metric.gauge("edge_cell_set_aside").tagged(Set(MetricLabel("cell", "kz-1")))
        for
          _ <- rolls
          before <- moved.value
          (_, call, cells) <- frontOf(table(both), unreachable = Set("kz-1"))(ok)
          _ <- call(Request.get(url("https://idp.example/challenge")))
          after <- moved.value
          during <- setAside.value
          _ <- TestClock.adjust(CellHealth.SetAsideFor + 1.second)
          _ <- cells.aside
          over <- setAside.value
        yield assertTrue(after.count - before.count == 1.0, during.value == 1.0, over.value == 0.0)
      },
      test(
        "a request routed by value to a cell that does not answer is answered as it is today, not sent elsewhere, and the cell is left out of placement",
      ) {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then unavailable else ok(name))
          byValue <-
            call(Request.get(url("https://idp.example/challenge")).addHeader(Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-1.abc.def")))
          reached <- hosts(seen)
          aside <- cells.aside
          placed <- call(Request.get(url("https://idp.example/authorize")))
          afterPlaced <- hosts(seen)
        yield assertTrue(
          byValue.status == Status.ServiceUnavailable,
          reached == List("kz-1"),
          aside == Set("kz-1"),
          // and the next new request is not placed at it
          placed.status == Status.Ok,
          afterPlaced == List("kz-1", "kz-2"),
        )
      },
      test("a connection failure of a request routed by value is the failure it is today, and records the cell") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set("kz-1"))(ok)
          byValue <-
            call(Request.get(url("https://idp.example/challenge")).addHeader(Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-1.abc.def")))
          reached <- hosts(seen)
          aside <- cells.aside
        // the route is sandboxed here, so the failure reaches the caller as a server error answer
        yield assertTrue(byValue.status.isServerError, reached.isEmpty, aside == Set("kz-1"))
      },
      test("a 503 with Retry-After is a cell serving a user who is leaving: it is relayed, not placed again, and the cell is not set aside") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then leaving else ok(name))
          answer <- call(Request.get(url("https://idp.example/authorize")))
          reached <- hosts(seen)
          aside <- cells.aside
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          answer.headers.get("Retry-After").isDefined,
          reached == List("kz-1"),
          aside.isEmpty,
        )
      },
      test("a 502 and a 504 are the cell's proxy layer too, and any other answer is the cell's own") {
        for
          _ <- rolls
          results <- ZIO.foreach(List(Status.BadGateway, Status.GatewayTimeout, Status.InternalServerError, Status.NotFound, Status.Ok)): status =>
            for
              (seen, call, cells) <-
                frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then Response.status(status) else ok(name))
              answer <- call(Request.get(url("https://idp.example/authorize")))
              reached <- hosts(seen)
              aside <- cells.aside
            yield (status, answer.status, reached, aside)
        yield assertTrue(
          results == List(
            (Status.BadGateway, Status.Ok, List("kz-1", "kz-2"), Set("kz-1")),
            (Status.GatewayTimeout, Status.Ok, List("kz-1", "kz-2"), Set("kz-1")),
            (Status.InternalServerError, Status.InternalServerError, List("kz-1"), Set.empty[String]),
            (Status.NotFound, Status.NotFound, List("kz-1"), Set.empty[String]),
            (Status.Ok, Status.Ok, List("kz-1"), Set.empty[String]),
          ),
        )
      },
      test("with every cell that takes users set aside they are all tried again, one retry at most, and the last answer is the caller's") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty)(_ => unavailable)
          first <- call(Request.get(url("https://idp.example/authorize")))
          afterFirst <- hosts(seen)
          aside <- cells.aside
          second <- call(Request.get(url("https://idp.example/authorize")))
          afterSecond <- hosts(seen)
        yield assertTrue(
          first.status == Status.ServiceUnavailable,
          afterFirst == List("kz-1", "kz-2"),
          aside == Set("kz-1", "kz-2"),
          second.status == Status.ServiceUnavailable,
          // placed among all of them again, and one retry at the other
          afterSecond == List("kz-1", "kz-2", "kz-1", "kz-2"),
        )
      },
      test("with no other cell that takes users there is no second attempt") {
        val onlyOne = CellTopology(Vector(cell("kz-1"), cell("kz-2", EdgeCellState.Closed, 0)), region = None)
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(onlyOne), unreachable = Set.empty)(_ => unavailable)
          answer <- call(Request.get(url("https://idp.example/authorize")))
          reached <- hosts(seen)
        yield assertTrue(answer.status == Status.ServiceUnavailable, reached == List("kz-1"))
      },
      test("the form post that starts a sign-in is placed again with its body whole, and the steps under /challenge are not") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then unavailable else ok(name))
          started <- call(post("authorize", "client_id" -> "web", "state" -> "s"))
          reached <- hosts(seen)
          bodies <- seen.get.flatMap(ZIO.foreach(_)(_.body.asString))
          // a new table: the cell the first post failed at is set aside in this one
          (stepSeen, stepCall, _) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then unavailable else ok(name))
          step <- stepCall(post("challenge/otp", "code" -> "1"))
          afterStep <- hosts(stepSeen)
        yield assertTrue(
          started.status == Status.Ok,
          reached == List("kz-1", "kz-2"),
          bodies.forall(body => body.contains("client_id=web") && body.contains("state=s")),
          // the step with no conversation is a placement too, but only the start of a sign-in is sent again
          step.status == Status.ServiceUnavailable,
          afterStep == List("kz-1"),
        )
      },
      test("a body over the limit is refused before any cell is asked, as it is, and nothing is set aside") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty)(_ => unavailable)
          large <- call(Request.post(url("https://idp.example/authorize"), Body.fromString("a" * (IssuerFront.BodyLimit + 1))))
          reached <- hosts(seen)
          aside <- cells.aside
        yield assertTrue(large.status == Status.RequestEntityTooLarge, reached.isEmpty, aside.isEmpty)
      },
      test("with no cell registered nothing is set aside and nothing is placed again") {
        for
          (seen, call, cells) <- frontOf(table(CellTopology.empty), unreachable = Set.empty)(_ => unavailable)
          answer <- call(Request.get(url("https://idp.example/authorize")))
          reached <- hosts(seen)
          aside <- cells.aside
        yield assertTrue(answer.status == Status.ServiceUnavailable, reached == List("configured"), aside.isEmpty)
      },
      test("which requests may be sent again: GET anywhere, POST only /authorize") {
        assertTrue(
          IssuerFront.replayable(Method.GET, List("challenge", "otp")),
          IssuerFront.replayable(Method.POST, List("authorize")),
          !IssuerFront.replayable(Method.POST, List("challenge", "otp")),
          !IssuerFront.replayable(Method.POST, List("logout")),
        )
      },
    ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging @@ TestAspect.sequential,
  )
