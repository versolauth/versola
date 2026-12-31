package versola.edge

import io.opentelemetry.api
import versola.edge.model.EdgeId
import versola.util.Secret
import versola.util.http.{MovedReplay, Observability}
import zio.*
import zio.http.*
import zio.logging.logContext
import zio.metrics.{Metric, MetricLabel}
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.net.{ConnectException, InetAddress}
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger}

/** The pages of a sign-in served by edge (versolauth/versola#1044): which cell a browser's request is sent to by what
  * it carries, what is served and what is not, and what is passed on. */
object IssuerFrontSpec extends ZIOSpecDefault:

  private def url(value: String) = URL.decode(value).toOption.get

  private def cell(id: String, state: EdgeCellState = EdgeCellState.Open, weight: Int = 100) =
    EdgeCell(id, "almaty", "kz", url(s"http://auth.internal:9003/$id"), url(s"http://auth.internal:9007/$id"), None, None, state, weight)

  // One open cell, so that placement has one answer; the second is reached only by what names it.
  private val topology =
    CellTopology(Vector(cell("kz-1"), cell("kz-2", EdgeCellState.Closed, 0)), region = None, retired = Map.empty, unusable = Set.empty)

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

  private def config(mode: EdgeMode = EdgeMode.FirstParty, pins: Set[String] = Set.empty) = EdgeConfig(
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
    versolaInternalTrustedCertificates = pins,
    edgeUrl = url("https://edge.example"),
    configurationCacheRefreshInterval = 5.minutes,
    mode = mode,
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](Tracing.live(logAnnotated = false), OpenTelemetry.contextZIO, ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")))

  private def table(value: CellTopology): CellTable = new CellTable:
    override def current = ZIO.succeed(value)
    override def refreshNow = ZIO.unit
    private val health = TestCellHealth.book()
    override def aside = health.aside
    override def didNotServe(cell: String) = health.didNotServe(cell)
    override def placementMoved(from: String) = health.placementMoved(from)

  /** The requests that reached a cell, newest first, and the front as a function of a request. `answer` is what the
    * cell named by the first path segment answers. */
  private def front(cells: CellTopology, mode: EdgeMode = EdgeMode.FirstParty)(answer: String => Response) =
    frontOf(table(cells), mode, unreachable = Set.empty)(answer).map((seen, call, _) => (seen, call))

  /** The same, with the table given so that a test reads what it learned, and the cells named in `unreachable` not answering at all
    * (the connection fails: nothing reaches them, so nothing is in `seen` for them). */
  private def frontOf(
      cells: CellTable,
      mode: EdgeMode = EdgeMode.FirstParty,
      unreachable: Set[String],
      pins: Set[String] = Set.empty,
      trust: Set[String] => ClientSSLConfig = _ => ClientSSLConfig.Default,
      hanging: Set[String] = Set.empty,
  )(answer: String => Response) =
    for
      seen <- Ref.make(List.empty[Request])
      _ <- TestClient.addRoutes(
        Handler.fromFunctionZIO[Request](request => seen.update(request :: _).as(answer(request.url.path.segments.headOption.getOrElse("")))).toRoutes,
      )
      client <- ZIO.service[Client]
      tracing <- tracingLayer.build
      edgeConfig = config(mode, pins)
      upstream <-
        (ZLayer.succeed[Client](refusing(client, unreachable, hanging)) ++ ZLayer.succeed(edgeConfig) >>> IssuerFront.upstreamWith(trust)).build
      environment = ZEnvironment[CellTable](cells) ++ upstream ++ ZEnvironment[EdgeConfig](edgeConfig) ++ tracing
      call = (request: Request) => IssuerFront.routes.sandbox.runZIO(request).provideEnvironment(environment ++ ZEnvironment(Scope.global))
    yield (seen, call, cells)

  /** A client whose connections to the cells in `unreachable` (the first segment of the path) fail, as a refused connection does, and whose
    * requests to the cells in `hanging` are taken and never answered. */
  private def refusing(client: Client, unreachable: Set[String], hanging: Set[String]): Client =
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
          else if url.path.segments.headOption.exists(hanging.contains) then ZIO.never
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

  private val both = CellTopology(Vector(cell("kz-1"), cell("kz-2")), region = None, retired = Map.empty, unusable = Set.empty)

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
        val shut = CellTopology(Vector(cell("kz-1", EdgeCellState.Draining)), None, Map.empty, Set.empty)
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
      test("what the client wrote in the forwarding fields never reaches auth: with the caller known, auth sees edge's value alone") {
        val forged = List(
          "X-Forwarded-For" -> "198.51.100.9",
          "X-Real-IP" -> "198.51.100.9",
          "Forwarded" -> "for=198.51.100.9;proto=http;host=evil.example",
          "X-Forwarded-Proto" -> "http",
          "X-Forwarded-Host" -> "evil.example",
          "x-forwarded-port" -> "80",
        )
        val withForged = forged.foldLeft(Request.get(url("https://idp.example/authorize")))((request, header) =>
          request.addHeader(Header.Custom(header._1, header._2)),
        )
        for
          (seen, call) <- front(topology)(_ => Response.ok)
          _ <- call(withForged.copy(remoteAddress = Some(InetAddress.getByName("203.0.113.7"))))
          sent <- seen.get.map(_.head)
        yield assertTrue(
          sent.headers.toList.filter(_.headerName.equalsIgnoreCase("X-Forwarded-For")).map(_.renderedValue) == List("203.0.113.7"),
          sent.headers.toList.filter(_.headerName.equalsIgnoreCase("X-Real-IP")).map(_.renderedValue) == List("203.0.113.7"),
          !sent.headers.toList.exists(header =>
            List("forwarded", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port").contains(header.headerName.toLowerCase),
          ),
        )
      },
      test("with the caller not known none of those fields is sent at all, not the client's") {
        val forged = List(
          "X-Forwarded-For" -> "198.51.100.9",
          "X-Real-IP" -> "198.51.100.9",
          "Forwarded" -> "for=198.51.100.9",
          "X-Forwarded-Proto" -> "http",
          "X-Forwarded-Host" -> "evil.example",
        )
        val withForged = forged.foldLeft(Request.get(url("https://idp.example/authorize")))((request, header) =>
          request.addHeader(Header.Custom(header._1, header._2)),
        )
        for
          (seen, call) <- front(topology)(_ => Response.ok)
          _ <- call(withForged)
          sent <- seen.get.map(_.head)
        yield assertTrue(
          !sent.headers.toList.exists(header =>
            List("x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-proto", "x-forwarded-host").contains(header.headerName.toLowerCase),
          ),
        )
      },
      test("the connection-specific fields of the client are not passed on either, and the answer's forwarding fields are not relayed") {
        for
          (seen, call) <-
            front(topology)(_ => Response.ok.addHeader(Header.Custom("X-Forwarded-For", "10.0.0.1")).addHeader(Header.Custom("X-Trace", "1")))
          response <- call(
            Request.get(url("https://idp.example/authorize")).addHeader(Header.Custom("Proxy-Authorization", "Basic x")).addHeader(Header.Custom(
              "X-Trace",
              "1",
            )),
          )
          sent <- seen.get.map(_.head)
        yield assertTrue(
          sent.headers.get("Proxy-Authorization").isEmpty,
          sent.headers.get("X-Trace").contains("1"),
          response.headers.get("X-Forwarded-For").isEmpty,
          response.headers.get("X-Trace").contains("1"),
        )
      },
      test("the trust of the configuration's pins is built once for the client of the configured auth, however many requests it makes") {
        val built = AtomicInteger(0)
        val trust = (pins: Set[String]) =>
          built.incrementAndGet()
          ClientSSLConfig.Default
        for
          (seen, call, _) <-
            frontOf(table(CellTopology.empty), unreachable = Set.empty, pins = Set("/pins/a.pem", "/pins/b.pem"), trust = trust)(_ => Response.ok)
          afterBuild = built.get
          _ <- ZIO.foreachDiscard(1 to 3)(_ => call(Request.get(url("https://idp.example/authorize"))))
          sent <- seen.get
        yield assertTrue(afterBuild == 1, built.get == 1, sent.length == 3)
      },
      test("with no pin in the configuration nothing is built") {
        val built = AtomicInteger(0)
        val trust = (pins: Set[String]) =>
          built.incrementAndGet()
          ClientSSLConfig.Default
        for
          (_, call, _) <- frontOf(table(CellTopology.empty), unreachable = Set.empty, trust = trust)(_ => Response.ok)
          _ <- call(Request.get(url("https://idp.example/authorize")))
        yield assertTrue(built.get == 0)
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
      test("registered cells that none takes answer a new request 503 with Retry-After and a page, in the code of the refusal, and nothing is sent") {
        val shut = CellTopology(Vector(cell("kz-1", EdgeCellState.Draining)), None, Map.empty, Set.empty)
        def browser(request: Request) =
          request.addHeader(Header.Accept(MediaType.text.html)).addHeader(Header.Custom("Accept-Language", "ru"))
        for
          (seen, call) <- front(shut)(_ => Response.ok)
          placed <- call(browser(Request.get(url("https://idp.example/authorize"))))
          recorded <- logContext.get.map(_.get(Observability.error))
          json <- call(Request.get(url("https://idp.example/authorize")).addHeader(Header.Accept(MediaType.application.json)))
          placedBody <- placed.body.asString
          jsonBody <- json.body.asString
          called <- seen.get
        yield assertTrue(
          placed.status == Status.ServiceUnavailable,
          placed.header(Header.RetryAfter).isDefined,
          placed.header(Header.ContentType).exists(_.mediaType.subType == "html"),
          placedBody.contains("Сервис временно недоступен"),
          recorded.map(_.code).contains("cell_none_open"),
          json.status == Status.ServiceUnavailable,
          json.header(Header.RetryAfter).isDefined,
          jsonBody == """{"error":"temporarily_unavailable"}""",
          called.isEmpty,
        )
      },
      test("registered cells that this edge does not use answer a new request 503 as well, never the configured auth") {
        val none = CellTopology(cells = Vector.empty, region = None, retired = Map.empty, unusable = Set("kz-1"))
        for
          (seen, call) <- front(none)(_ => Response.ok)
          placed <- call(Request.get(url("https://idp.example/authorize")))
          recorded <- logContext.get.map(_.get(Observability.error))
          called <- seen.get
        yield assertTrue(
          placed.status == Status.ServiceUnavailable,
          placed.header(Header.RetryAfter).isDefined,
          recorded.map(_.code).contains("cell_unusable"),
          called.isEmpty,
        )
      },
      test("a body over the limit is answered 413 with the page of its own, or JSON, and no cell is asked") {
        for
          (seen, call) <- front(topology)(_ => Response.ok)
          large = Request.post(url("https://idp.example/challenge/otp"), Body.fromString("a" * (IssuerFront.BodyLimit + 1)))
          page <- call(large.addHeader(Header.Accept(MediaType.text.html)))
          recorded <- logContext.get.map(_.get(Observability.error))
          json <- call(large.addHeader(Header.Accept(MediaType.application.json)))
          pageBody <- page.body.asString
          jsonBody <- json.body.asString
          called <- seen.get
        yield assertTrue(
          page.status == Status.RequestEntityTooLarge,
          pageBody.contains("The request is too large"),
          page.header(Header.RetryAfter).isEmpty,
          recorded.map(_.code).contains("issuer_body_too_large"),
          json.status == Status.RequestEntityTooLarge,
          jsonBody == """{"error":"request_too_large"}""",
          called.isEmpty,
        )
      },
      test("the limit is zio-http's own, which is what the server of edge is left at") {
        assertTrue(IssuerFront.BodyLimit == 100 * 1024)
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
      test("a cell that takes a request and never answers is given the deadline and no longer: 503, and the cell is set aside") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty, hanging = Set("kz-1"))(ok)
          cookie = Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-1.abc.def")
          pending <- call(Request.post(url("https://idp.example/challenge"), Body.empty).addHeader(cookie)).fork
          _ <- TestClock.adjust(IssuerFront.Deadline.minusMillis(1))
          early <- pending.poll
          _ <- TestClock.adjust(1.millis)
          answer <- pending.join
          aside <- cells.aside
        yield assertTrue(early.isEmpty, answer.status == Status.ServiceUnavailable, aside == Set("kz-1"))
      },
      test("a placed request that the cell never answers is placed at another cell once the deadline has passed") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty, hanging = Set("kz-1"))(ok)
          pending <- call(Request.get(url("https://idp.example/challenge"))).fork
          _ <- TestClock.adjust(IssuerFront.Deadline)
          answer <- pending.join
          reached <- hosts(seen)
          aside <- cells.aside
        yield assertTrue(answer.status == Status.Ok, reached == List("kz-2"), aside == Set("kz-1"))
      },
      test("a connection failure of a request routed by value is the failure it is today, and records the cell") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set("kz-1"))(ok)
          byValue <-
            call(Request.get(url("https://idp.example/challenge")).addHeader(Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-1.abc.def")))
          reached <- hosts(seen)
          aside <- cells.aside
        yield assertTrue(byValue.status == Status.ServiceUnavailable, reached.isEmpty, aside == Set("kz-1"))
      },
      test("the page is in Russian for a browser that prefers it, and a script that asks for JSON is answered the shape of the form's errors") {
        val cookie = Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-1.abc.def")
        for
          _ <- rolls
          (_, call, _) <- frontOf(table(both), unreachable = Set("kz-1"))(ok)
          russian <- call(Request.get(url("https://idp.example/challenge")).addHeader(cookie).addHeader(Header.Custom(
            "Accept-Language",
            "ru-RU,ru;q=0.9,en;q=0.8",
          )))
          russianBody <- russian.body.asString
          json <- call(post("challenge/password", "a" -> "b").addHeader(cookie).addHeader(Header.Accept(MediaType.application.json)))
          jsonBody <- json.body.asString
          inline <- call(post("challenge/password", "proof_inline" -> "1").addHeader(cookie))
          inlineBody <- inline.body.asString
        yield assertTrue(
          russianBody.contains("Сервис временно недоступен"),
          russianBody.contains("lang=\"ru\""),
          json.status == Status.ServiceUnavailable,
          json.header(Header.RetryAfter).isDefined,
          json.header(Header.ContentType).exists(_.mediaType.subType == "json"),
          jsonBody == """{"error":"temporarily_unavailable"}""",
          // a form that submits from script sends no Accept of its own: it writes the page, which is what it does with any answer not in JSON
          inline.status == Status.ServiceUnavailable,
          inlineBody.contains("<html"),
        )
      },
      test("a reachable cell is unaffected while another is down, and the languages and the accepted types are read as written") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(both), unreachable = Set("kz-1"))(ok)
          served <-
            call(Request.get(url("https://idp.example/challenge")).addHeader(Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-2.abc.def")))
          body <- served.body.asString
          reached <- hosts(seen)
        yield assertTrue(
          served.status == Status.Ok,
          body == "kz-2",
          reached == List("kz-2"),
          CellUnavailable.languageOf(None) == "en",
          CellUnavailable.languageOf(Some("de, fr;q=0.8")) == "en",
          CellUnavailable.languageOf(Some("en;q=0.5, ru;q=0.9")) == "ru",
          CellUnavailable.languageOf(Some("ru;q=0, en")) == "en",
          CellUnavailable.wantsJson(Some("application/json")),
          !CellUnavailable.wantsJson(Some("application/json, text/html")),
          !CellUnavailable.wantsJson(Some("*/*")),
          !CellUnavailable.wantsJson(None),
        )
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
        val onlyOne =
          CellTopology(Vector(cell("kz-1"), cell("kz-2", EdgeCellState.Closed, 0)), region = None, retired = Map.empty, unusable = Set.empty)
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
    suite("a session that moved to another cell with its user")(
      suite("which requests ask for it")(
        test("only a request that may be sent again and reads the session cookie carries the header: GET and POST /authorize, GET /logout") {
          assertTrue(
            IssuerFront.followsMoved(Method.GET, List("authorize")),
            IssuerFront.followsMoved(Method.POST, List("authorize")),
            IssuerFront.followsMoved(Method.GET, List("logout")),
            // the confirmation of a logout is posted to the cell that showed it, and the steps carry the conversation
            !IssuerFront.followsMoved(Method.POST, List("logout")),
            !IssuerFront.followsMoved(Method.GET, List("challenge", "otp")),
            !IssuerFront.followsMoved(Method.POST, List("challenge", "otp")),
          )
        },
      ),
      test(
        "the request is sent again to the cell the 421 names, with its cookies, query and body, and the answer of that cell is the browser's",
      ) {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then movedTo("kz-2") else cookieIssued(name))
          get <- call(Request.get(url("https://idp.example/authorize?client_id=web&prompt=none")).addHeader(Header.Custom("Cookie", movedCookie)))
          afterGet <- seen.get.map(_.reverse)
          aside <- cells.aside
          (postSeen, postCall, _) <- frontOf(table(both), unreachable = Set.empty)(name =>
            if name == "kz-1" then movedTo("kz-2") else cookieIssued(name),
          )
          post <- postCall(post("authorize", "client_id" -> "web", "state" -> "s").addHeader(Header.Custom("Cookie", movedCookie)))
          afterPost <- postSeen.get.map(_.reverse)
          postBodies <- ZIO.foreach(afterPost)(_.body.asString)
        yield assertTrue(
          get.status == Status.Ok,
          get.headers.get("Set-Cookie").exists(_.contains("v1.kz-2.")),
          afterGet.map(_.url.path.segments.headOption.getOrElse("")) == List("kz-1", "kz-2"),
          // the cell that follows is asked to answer `moved` as well: the user may have gone on from it (the cells asked are remembered, so no loop)
          afterGet.map(_.headers.get(MovedReplay.Header)) == List(Some(MovedReplay.Value), Some(MovedReplay.Value)),
          afterGet.forall(_.url.queryParams.getAll("prompt").toList == List("none")),
          afterGet.forall(_.headers.get("Cookie").exists(_.contains("v1.kz-1.abc.def"))),
          // a cell that answered `moved` served the request: it is not left out of placement
          aside.isEmpty,
          post.status == Status.Ok,
          afterPost.map(_.url.path.segments.headOption.getOrElse("")) == List("kz-1", "kz-2"),
          postBodies.forall(body => body.contains("client_id=web") && body.contains("state=s")),
        )
      },
      test("a logout is sent again the same way, and the cell that took the session answers it") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then movedTo("kz-2") else ok(name))
          answer <- call(Request.get(url("https://idp.example/logout?state=s")).addHeader(Header.Custom("Cookie", movedCookie)))
          reached <- hosts(seen)
        yield assertTrue(answer.status == Status.Ok, reached == List("kz-1", "kz-2"))
      },
      test("a user who moved twice since the cookie was set is found: each cell says where the user went, and the last one answers") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(chain(3)), unreachable = Set.empty):
            case "kz-1" => movedTo("kz-2")
            case "kz-2" => movedTo("kz-3")
            case name => cookieIssued(name)
          answer <- call(Request.get(url("https://idp.example/authorize?prompt=none")).addHeader(Header.Custom("Cookie", movedCookie)))
          reached <- hosts(seen)
        yield assertTrue(
          answer.status == Status.Ok,
          reached == List("kz-1", "kz-2", "kz-3"),
          answer.headers.get("Set-Cookie").exists(_.contains("v1.kz-3.")),
        )
      },
      test("cells that name each other are not asked twice: the browser is told to come back, and is shown neither the 421 nor a cell") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(both), unreachable = Set.empty)(name => movedTo(if name == "kz-1" then "kz-2" else "kz-1"))
          answer <- call(Request.get(url("https://idp.example/authorize")).addHeader(Header.Custom("Cookie", movedCookie)))
          body <- answer.body.asString
          reached <- hosts(seen)
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          answer.header(Header.RetryAfter).isDefined,
          !body.contains("kz-"),
          !body.contains("moved"),
          reached == List("kz-1", "kz-2"),
        )
      },
      test("the chain is followed to three cells after the first and no further: the last is not asked to answer moved, and its 421 is a 503") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(chain(6)), unreachable = Set.empty)(name => movedTo(s"kz-${name.drop(3).toInt + 1}"))
          answer <- call(Request.get(url("https://idp.example/authorize")).addHeader(Header.Custom("Cookie", movedCookie)))
          body <- answer.body.asString
          reached <- hosts(seen)
          sent <- seen.get.map(_.reverse)
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          !body.contains("kz-"),
          reached == List("kz-1", "kz-2", "kz-3", "kz-4"),
          sent.map(_.headers.get(MovedReplay.Header).isDefined) == List(true, true, true, false),
        )
      },
      test(
        "a POST /logout and the steps under /challenge are not sent again, and are not asked to answer `moved`: a 421 is a 503 page with a way back",
      ) {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then movedTo("kz-2") else ok(name))
          logout <- call(post("logout", "csrf_token" -> "t").addHeader(Header.Custom("Cookie", movedCookie)))
          step <- call(post("challenge/otp", "code" -> "1").addHeader(Header.Custom("Cookie", "__Host-SSO_CONVERSATION=v1.kz-1.abc.def")))
          reached <- hosts(seen)
          sent <- seen.get.map(_.reverse)
          logoutPage <- logout.body.asString
          stepPage <- step.body.asString
        yield assertTrue(
          logout.status == Status.ServiceUnavailable,
          step.status == Status.ServiceUnavailable,
          // a fixed address for each, never what was submitted
          logoutPage.contains("""<a href="/logout">"""),
          stepPage.contains("""<a href="/challenge">"""),
          !stepPage.contains("otp"),
          reached == List("kz-1", "kz-1"),
          sent.forall(_.headers.get(MovedReplay.Header).isEmpty),
        )
      },
      test(
        "a 421 that names a cell this edge does not know, the same cell, or is not a `moved` answer is not followed and never the browser's: 503",
      ) {
        for
          _ <- rolls
          results <- ZIO.foreach(
            List(
              movedTo("kz-9"),
              movedTo("kz-1"),
              Response.json("""{"error":"other","cell":"kz-2"}""").status(Status.MisdirectedRequest),
              Response.text("not json").status(Status.MisdirectedRequest),
              Response.json("""{"error":"moved","cell":"kz-2"}""").status(Status.Ok),
            ),
          ): first =>
            for
              (seen, call, _) <- frontOf(table(both), unreachable = Set.empty)(name => if name == "kz-1" then first else ok(name))
              answer <- call(Request.get(url("https://idp.example/authorize")).addHeader(Header.Custom("Cookie", movedCookie)))
              body <- answer.body.asString
              reached <- hosts(seen)
            yield (answer.status, reached, body.contains("kz-") || body.contains("moved"))
        yield assertTrue(
          results == List(
            (Status.ServiceUnavailable, List("kz-1"), false),
            (Status.ServiceUnavailable, List("kz-1"), false),
            (Status.ServiceUnavailable, List("kz-1"), false),
            (Status.ServiceUnavailable, List("kz-1"), false),
            // not a 421: the cell's own answer, as it is
            (Status.Ok, List("kz-1"), true),
          ),
        )
      },
      test("the header a client sent is not passed on, on the requests that ask for it or on any other") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(both), unreachable = Set.empty)(ok)
          _ <- call(Request.get(url("https://idp.example/authorize")).addHeader(Header.Custom(MovedReplay.Header, "1")))
          _ <- call(post("challenge/otp", "code" -> "1").addHeader(Header.Custom(MovedReplay.Header, "1")))
          _ <- call(post("logout", "csrf_token" -> "t").addHeader(Header.Custom(MovedReplay.Header, "1")))
          sent <- seen.get.map(_.reverse)
        yield assertTrue(
          // the first is the edge's own, one value; the others carry none
          sent.map(_.headers.toList.count(_.headerName.equalsIgnoreCase(MovedReplay.Header))) == List(1, 0, 0),
        )
      },
      test("the cell a moved answer is followed to: one this edge knows and has not asked, the heir of a deleted one, and none past the bound") {
        val cells = chain(6)
        val retiredTo = cells.copy(retired = Map("kz-0" -> "kz-2"))
        assertTrue(
          IssuerFront.movedTarget(cells, asked = Set("kz-1"), named = "kz-2").map(_.id).contains("kz-2"),
          IssuerFront.movedTarget(retiredTo, asked = Set("kz-1"), named = "kz-0").map(_.id).contains("kz-2"),
          // the heir was asked already: a deleted cell does not lead back to it
          IssuerFront.movedTarget(retiredTo, asked = Set("kz-1", "kz-2"), named = "kz-0").isEmpty,
          IssuerFront.movedTarget(cells, asked = Set("kz-1"), named = "kz-1").isEmpty,
          IssuerFront.movedTarget(cells, asked = Set("kz-1"), named = "kz-9").isEmpty,
          // three cells after the first, and no fourth
          IssuerFront.movedTarget(cells, asked = Set("kz-1", "kz-2", "kz-3"), named = "kz-4").map(_.id).contains("kz-4"),
          IssuerFront.movedTarget(cells, asked = Set("kz-1", "kz-2", "kz-3", "kz-4"), named = "kz-5").isEmpty,
        )
      },
      test(
        "the 503 page offers a way back by a fixed address, never by what was asked: the same page for a GET, the step or the sign-out for a POST",
      ) {
        def page(request: Request) = CellUnavailable.response(request).body.asString
        for
          get <- page(Request.get(url("https://idp.example/authorize?client_id=web&state=%22%3E%3Cscript%3E")))
          step <- page(post("challenge/email", "email" -> "ada@example.com"))
          logout <- page(post("logout", "csrf_token" -> "t"))
          other <- page(post("authorize", "client_id" -> "web"))
          russian <- page(Request.get(url("https://idp.example/challenge")).addHeader(Header.Custom("Accept-Language", "ru")))
          json <- page(Request.get(url("https://idp.example/challenge")).addHeader(Header.Custom("Accept", "application/json")))
          large <- CellUnavailable.tooLarge(Request.get(url("https://idp.example/authorize"))).body.asString
        yield assertTrue(
          get.contains("""<a href="">Try again</a>"""),
          !get.contains("script") && !get.contains("client_id"),
          step.contains("""<a href="/challenge">Try again</a>"""),
          !step.contains("ada") && !step.contains("email"),
          logout.contains("""<a href="/logout">Try again</a>"""),
          !other.contains("<a "),
          russian.contains("""<a href="">Повторить</a>"""),
          json == """{"error":"temporarily_unavailable"}""",
          // sending the same again does not help: no link
          !large.contains("<a "),
        )
      },
      test("a 421 is not a cell that did not serve") {
        assertTrue(
          !CellHealth.refused(Status.MisdirectedRequest, Headers.empty),
          CellHealth.refused(Status.ServiceUnavailable, Headers.empty),
        )
      },
    ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging @@ TestAspect.sequential,
    suite("a cell that was deleted is answered for by its heir")(
      test("what names it, a cookie, a request_uri or the sid of a hint, goes to the heir, and any other id is unknown, as before") {
        assertTrue(
          where(routing("challenge/otp", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-0.abc.def")), afterRetirement) == Right(Some("kz-1")),
          where(routing("authorize", cookies = Map("__Host-SSO_SESSION" -> "v1.kz-0.abc.def")), afterRetirement) == Right(Some("kz-1")),
          where(
            routing("authorize", query = Map("request_uri" -> "urn:ietf:params:oauth:request_uri:v1.kz-0.abc")),
            afterRetirement,
          ) == Right(Some("kz-1")),
          where(routing("logout", query = Map("id_token_hint" -> idTokenOf("v1.kz-0.AAAA"))), afterRetirement) == Right(Some("kz-1")),
          // an id nobody had is placed like a request with none, and one whose heir this edge does not know is unknown too
          where(routing("challenge", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-9.abc.def")), afterRetirement) == Right(Some("kz-1")),
          where(routing("challenge", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-8.abc.def")), afterRetirement) == Right(Some("kz-1")),
          // a cell that is there is itself, whatever the table says of others
          where(routing("challenge/otp", cookies = Map("__Host-SSO_CONVERSATION" -> "v1.kz-2.abc.def")), afterRetirement) == Right(Some("kz-2")),
        )
      },
      test("the request is sent to the heir, and the heir is the cell that is set aside when it does not serve") {
        for
          _ <- rolls
          (seen, call, cells) <- frontOf(table(afterRetirement), unreachable = Set("kz-1"))(ok)
          _ <- call(Request.get(url("https://idp.example/logout")).addHeader(Header.Custom("Cookie", "__Host-SSO_SESSION=v1.kz-0.abc.def")))
          aside <- cells.aside
        yield assertTrue(aside == Set("kz-1"))
      },
      test("a 421 moved that names a deleted cell is followed once, to its heir") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(afterRetirement), unreachable = Set.empty)(name => if name == "kz-2" then movedTo("kz-0") else ok(name))
          answer <- call(
            Request.get(url("https://idp.example/authorize?prompt=none")).addHeader(Header.Custom("Cookie", "__Host-SSO_SESSION=v1.kz-2.abc.def")),
          )
          reached <- hosts(seen)
        yield assertTrue(answer.status == Status.Ok, reached == List("kz-2", "kz-1"))
      },
      test("a value of the deleted cell whose user lives in a third cell is followed: to the heir, which says moved, and then to the third") {
        // `kz-0` is deleted and `kz-1` answers for it; the user went to `kz-2`, which the heir knows from the tombstone it was given
        for
          _ <- rolls
          (seen, call, _) <-
            frontOf(table(afterRetirement), unreachable = Set.empty)(name => if name == "kz-1" then movedTo("kz-2") else cookieIssued(name))
          answer <- call(
            Request.get(url("https://idp.example/authorize?prompt=none")).addHeader(Header.Custom("Cookie", "__Host-SSO_SESSION=v1.kz-0.abc.def")),
          )
          reached <- hosts(seen)
          sent <- seen.get.map(_.reverse)
        yield assertTrue(
          answer.status == Status.Ok,
          // routing it to the heir is not a follow: the request is sent twice, once to the heir and once to the cell it names
          reached == List("kz-1", "kz-2"),
          // the cell it names is asked to say `moved` too, for a user who went on from it
          sent.map(_.headers.get(MovedReplay.Header)) == List(Some(MovedReplay.Value), Some(MovedReplay.Value)),
          answer.headers.get("Set-Cookie").exists(_.contains("v1.kz-2.")),
        )
      },
      test("an heir that names the deleted cell again is not followed back to itself: the browser is told to come back") {
        for
          _ <- rolls
          (seen, call, _) <- frontOf(table(afterRetirement), unreachable = Set.empty)(name => movedTo("kz-0"))
          answer <- call(
            Request.get(url("https://idp.example/authorize?prompt=none")).addHeader(Header.Custom("Cookie", "__Host-SSO_SESSION=v1.kz-0.abc.def")),
          )
          reached <- hosts(seen)
        yield assertTrue(answer.status == Status.ServiceUnavailable, reached == List("kz-1"))
      },
      test("a 421 moved that names an id nobody had, or a deleted cell whose heir is not known, is not followed: 503, never the 421") {
        for
          _ <- rolls
          results <- ZIO.foreach(List("kz-9", "kz-8")): named =>
            for
              (seen, call, _) <- frontOf(table(afterRetirement), unreachable = Set.empty)(name => if name == "kz-2" then movedTo(named) else ok(name))
              answer <- call(
                Request.get(url("https://idp.example/authorize")).addHeader(Header.Custom("Cookie", "__Host-SSO_SESSION=v1.kz-2.abc.def")),
              )
              reached <- hosts(seen)
            yield (answer.status, reached)
        yield assertTrue(results == List((Status.ServiceUnavailable, List("kz-2")), (Status.ServiceUnavailable, List("kz-2"))))
      },
    ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging @@ TestAspect.sequential,
  )

  /** `kz-0` was deleted and `kz-1` answers for it; `kz-8` was deleted and its heir is no cell this edge knows. */
  /** `kz-1` .. `kz-<count>`, all open. */
  private def chain(count: Int) =
    CellTopology((1 to count).map(n => cell(s"kz-$n")).toVector, region = None, retired = Map.empty, unusable = Set.empty)

  private val afterRetirement = CellTopology(
    Vector(cell("kz-1"), cell("kz-2", EdgeCellState.Closed, 0)),
    region = None,
    retired = Map("kz-0" -> "kz-1", "kz-8" -> "kz-7"),
    unusable = Set.empty,
  )

  private val movedCookie = "__Host-SSO_SESSION=v1.kz-1.abc.def"

  /** What a cell answers a session cookie that names a session that moved to `cell`. */
  private def movedTo(cell: String) =
    Response.json(s"""{"error":"moved","cell":"$cell"}""").status(Status.MisdirectedRequest)

  /** The cell that took the session: the page, and the session under its own routing key. */
  private def cookieIssued(cell: String) =
    Response.text(cell).addHeader(Header.Custom("Set-Cookie", s"__Host-SSO_SESSION=v1.$cell.abc.def; Path=/; Secure; HttpOnly; SameSite=Lax"))
