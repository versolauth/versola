package versola.edge

import zio.*
import zio.http.*
import zio.test.*

import java.net.ConnectException
import java.util.Base64

/** The account page of a person (the resource that is `auth` itself) is sent to the cell the person is in: the one the session's access
  * token names, the one that cell says the person moved to, and never a `421` or another cell's answer. */
object AuthResourceRouterSpec extends ZIOSpecDefault:

  private def url(value: String) = URL.decode(value).toOption.get

  private def cell(id: String) =
    EdgeCell(
      id = id,
      regionId = "almaty",
      partitionId = "kz",
      // where clients are served: the account page of a cell is not asked for here, and a call that was would carry this path
      internalUrl = url(s"http://auth.internal:9003/published/$id"),
      serviceUrl = url(s"http://auth.internal:9007/$id"),
      mtlsUrl = None,
      trust = None,
      state = EdgeCellState.Open,
      weight = 100,
    )

  private def cells(count: Int, retired: Map[String, String] = Map.empty) =
    CellTopology((1 to count).map(n => cell(s"kz-$n")).toVector, region = None, retired = retired, unusable = Set.empty)

  private def b64(json: String) = Base64.getUrlEncoder.withoutPadding.encodeToString(json.getBytes("UTF-8"))

  /** A JWT-shaped access token; edge reads its header and nothing else. */
  private def token(cell: Option[String]) =
    val header = cell.fold("""{"alg":"RS256"}""")(id => s"""{"alg":"RS256","cell":"$id"}""")
    s"${b64(header)}.${b64("{}")}.c2ln"

  private def table(value: CellTopology, unserved: Ref[List[String]]): CellTable = new CellTable:
    override def current = ZIO.succeed(value)
    override def refreshNow = ZIO.unit
    override def aside = ZIO.succeed(Set.empty)
    override def didNotServe(cell: String) = unserved.update(cell :: _)
    override def placementMoved(from: String) = ZIO.unit

  /** A client whose connections to the cells in `unreachable` fail. */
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

  private case class Fixture(router: AuthResourceRouter, seen: Ref[List[Request]], unserved: Ref[List[String]])

  /** `answer` is what the cell named by the first path segment answers; a cell in `unreachable` refuses the connection. */
  private def fixture(topology: CellTopology, unreachable: Set[String] = Set.empty)(answer: String => Response) =
    for
      seen <- Ref.make(List.empty[Request])
      unserved <- Ref.make(List.empty[String])
      _ <- TestClient.addRoutes(
        Handler.fromFunctionZIO[Request](request => seen.update(request :: _).as(answer(request.url.path.segments.headOption.getOrElse("")))).toRoutes,
      )
      client <- ZIO.service[Client]
    yield Fixture(
      router = AuthResourceRouter.Impl(table(topology, unserved), IssuerFront.Upstream(client = refusing(client, unreachable), configured = client)),
      seen = seen,
      unserved = unserved,
    )

  private val page = (cell: String) => Response.text(s"the page of $cell")
  private val moved = (to: String) => Response.json(s"""{"error":"moved","cell":"$to"}""").status(Status.MisdirectedRequest)

  private val settings = Path.decode("/settings")

  /** The request as edge built it for the resource's own address, with the resource's credentials and the user edge names. */
  private val upstream =
    Request
      .post(url("http://auth-additional.internal:8082/settings?tab=keys"), Body.fromString("""{"userId":"u1"}"""))
      .addHeader(Header.Authorization.Basic("auth", "secret"))

  private val browser = Request.get(url("https://edge.example/resources/auth/settings")).addHeader(Header.Accept(MediaType.text.html))

  private def paths(f: Fixture) = f.seen.get.map(_.reverse.map(_.url.path.encode))

  def spec = suite("AuthResourceRouter")(
    test("with no cell registered nothing is routed: the resource's own address is used") {
      for
        f <- fixture(CellTopology.empty)(page)
        answer <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = browser)
        seen <- f.seen.get
      yield assertTrue(answer.isEmpty, seen.isEmpty)
    },
    test(
      "the call goes to the service address of the cell the token names, not to the one that serves clients, with the path, query, body and credentials as they were built",
    ) {
      for
        f <- fixture(cells(2))(page)
        answer <- f.router.send(accessToken = token(Some("kz-2")), restPath = settings, upstream = upstream, caller = browser)
        text <- ZIO.foreach(answer)(_.body.asString)
        seen <- f.seen.get
        body <- ZIO.foreach(seen)(_.body.asString)
      yield assertTrue(
        text.contains("the page of kz-2"),
        seen.map(_.url.path.encode) == List("/kz-2/settings"),
        seen.map(_.url.queryParams.queryParam("tab")) == List(Some("keys")),
        seen.map(_.method) == List(Method.POST),
        seen.flatMap(_.header(Header.Authorization).map(_.renderedValue)) == upstream.header(Header.Authorization).map(_.renderedValue).toList,
        body == List("""{"userId":"u1"}"""),
      )
    },
    test("a person who moved is found: the cell the token names says where, and the call is sent there with the same body") {
      for
        f <- fixture(cells(2))(named => if named == "kz-1" then moved("kz-2") else page(named))
        answer <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = browser)
        text <- ZIO.foreach(answer)(_.body.asString)
        seen <- paths(f)
        bodies <- f.seen.get.flatMap(ZIO.foreach(_)(_.body.asString))
      yield assertTrue(
        answer.map(_.status).contains(Status.Ok),
        text.contains("the page of kz-2"),
        seen == List("/kz-1/settings", "/kz-2/settings"),
        bodies.distinct == List("""{"userId":"u1"}"""),
      )
    },
    test("a token of a deleted cell goes to its heir") {
      for
        f <- fixture(cells(1, retired = Map("kz-9" -> "kz-1")))(page)
        answer <- f.router.send(accessToken = token(Some("kz-9")), restPath = settings, upstream = upstream, caller = browser)
        seen <- paths(f)
      yield assertTrue(answer.map(_.status).contains(Status.Ok), seen == List("/kz-1/settings"))
    },
    test("a token that names no cell, or one this edge does not know, is 503 with Retry-After and no cell is asked") {
      ZIO.foreach(List(token(None), token(Some("eu-7")), "not-a-jwt")): value =>
        for
          f <- fixture(cells(2))(page)
          answer <- f.router.send(accessToken = value, restPath = settings, upstream = upstream, caller = browser)
          seen <- f.seen.get
        yield assertTrue(
          answer.map(_.status).contains(Status.ServiceUnavailable),
          answer.exists(_.rawHeader("Retry-After").isDefined),
          seen.isEmpty,
        )
      .map(_.reduce(_ && _))
    },
    test("a 421 is never passed on: one that names no known cell, the cell itself or a cell already asked is 503") {
      val answers = List[String => Response](
        _ => moved("eu-7"),
        named => moved(named),
        named => moved(if named == "kz-1" then "kz-2" else "kz-1"),
        _ => Response.status(Status.MisdirectedRequest),
      )
      ZIO.foreach(answers): answer =>
        for
          f <- fixture(cells(2))(answer)
          got <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = browser)
          text <- ZIO.foreach(got)(_.body.asString)
        yield assertTrue(got.map(_.status).contains(Status.ServiceUnavailable), !text.exists(_.contains("moved")), !text.exists(_.contains("kz-")))
      .map(_.reduce(_ && _))
    },
    test("a chain of moves is followed no further than the bound, and then answered 503") {
      for
        f <- fixture(cells(6))(named => moved(s"kz-${named.drop(3).toInt + 1}"))
        answer <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = browser)
        seen <- paths(f)
      yield assertTrue(answer.map(_.status).contains(Status.ServiceUnavailable), seen.size == IssuerFront.MaxMovedFollows + 1)
    },
    test("a cell that cannot be reached is 503 and is set aside; a caller that asks for JSON gets temporarily_unavailable and not a page") {
      val script = Request.get(url("https://edge.example/resources/auth/settings")).addHeader(Header.Accept(MediaType.application.json))
      for
        f <- fixture(cells(2), unreachable = Set("kz-1"))(page)
        html <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = browser)
        json <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = script)
        htmlText <- ZIO.foreach(html)(_.body.asString)
        jsonText <- ZIO.foreach(json)(_.body.asString)
        unserved <- f.unserved.get
      yield assertTrue(
        html.map(_.status).contains(Status.ServiceUnavailable),
        htmlText.exists(_.contains("<html")),
        jsonText.contains("""{"error":"temporarily_unavailable"}"""),
        unserved.distinct == List("kz-1"),
      )
    },
    test("a person who is leaving their cell (the cell answers 503) is shown the same 503, and no other cell is asked") {
      for
        f <- fixture(cells(2))(_ => Response.json("""{"error":"temporarily_unavailable"}""").status(Status.ServiceUnavailable))
        answer <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = browser)
        seen <- paths(f)
      yield assertTrue(
        answer.map(_.status).contains(Status.ServiceUnavailable),
        answer.exists(_.rawHeader("Retry-After").isDefined),
        seen == List("/kz-1/settings"),
      )
    },
    test("any other answer of the cell is the caller's as it is: a refusal of the cell is not turned into 503") {
      for
        f <- fixture(cells(2))(_ => Response.json("""{"error":"user_not_found"}""").status(Status.NotFound))
        answer <- f.router.send(accessToken = token(Some("kz-1")), restPath = settings, upstream = upstream, caller = browser)
        text <- ZIO.foreach(answer)(_.body.asString)
      yield assertTrue(answer.map(_.status).contains(Status.NotFound), text.contains("""{"error":"user_not_found"}"""))
    },
  ).provide(TestClient.layer, Scope.default) @@ TestAspect.withLiveClock
