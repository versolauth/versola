package versola.edge

import io.opentelemetry.api
import versola.edge.IssuerEndpoints.Endpoint
import versola.edge.model.EdgeId
import versola.util.Secret
import versola.util.http.{HandoffForward, MovedReplay, Observability, Tier}
import zio.*
import zio.http.*
import zio.logging.logContext
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.net.ConnectException
import java.security.KeyPairGenerator
import java.util.Base64

/** The endpoints a client calls, on the issuer's address (versolauth/versola#547): which cell each is sent to by what it carries, what is
  * passed on and what is not, what happens to `421 moved`, and what is answered when no cell can be asked. */
object IssuerEndpointsSpec extends ZIOSpecDefault:

  private def url(value: String) = URL.decode(value).toOption.get

  private def cell(id: String, state: EdgeCellState = EdgeCellState.Open, weight: Int = 100) =
    EdgeCell(id, "almaty", "kz", url(s"http://auth.internal:9003/$id"), url(s"http://auth.internal:9007/$id"), None, None, state, weight)

  // One open cell, so that placement has one answer; the second is reached only by what names it.
  private val topology =
    CellTopology(Vector(cell("kz-1"), cell("kz-2", EdgeCellState.Closed, 0)), region = None, retired = Map.empty, unusable = Set.empty)
  private val both = CellTopology(Vector(cell("kz-1"), cell("kz-2")), region = None, retired = Map.empty, unusable = Set.empty)

  /** `kz-1` .. `kz-<count>`, all open. */
  private def chain(count: Int) =
    CellTopology((1 to count).map(n => cell(s"kz-$n")).toVector, region = None, retired = Map.empty, unusable = Set.empty)
  private val closed = CellTopology(Vector(cell("kz-1", EdgeCellState.Closed, 0)), region = None, retired = Map.empty, unusable = Set.empty)

  private def b64(json: String) = Base64.getUrlEncoder.withoutPadding.encodeToString(json.getBytes("UTF-8"))

  /** A JWT-shaped access token; edge reads its header and nothing else. */
  private def jwt(cell: Option[String]) =
    val header = cell.fold("""{"alg":"RS256"}""")(id => s"""{"alg":"RS256","cell":"$id"}""")
    s"${b64(header)}.${b64("{}")}.c2ln"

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
    private val health = TestCellHealth.book()
    override def aside = health.aside
    override def didNotServe(cell: String) = health.didNotServe(cell)
    override def placementMoved(from: String) = health.placementMoved(from)

  /** A client whose connections to the cells in `unreachable` fail, and whose requests to the cells in `hanging` are taken and never answered. */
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

  /** The requests that reached a cell (oldest first with `.reverse`) and the front as a function of a request. `answer` is what the cell named by
    * the first path segment answers; `configured` is the segment of the configured `auth`. */
  private def front(
      cells: CellTopology,
      mode: EdgeMode = EdgeMode.FirstParty,
      unreachable: Set[String] = Set.empty,
      hanging: Set[String] = Set.empty,
  )(answer: String => Response) =
    for
      seen <- Ref.make(List.empty[Request])
      _ <- TestClient.addRoutes(
        Handler.fromFunctionZIO[Request](request => seen.update(request :: _).as(answer(request.url.path.segments.headOption.getOrElse("")))).toRoutes,
      )
      client <- ZIO.service[Client]
      tracing <- tracingLayer.build
      edgeConfig = config(mode)
      upstream <- (ZLayer.succeed[Client](refusing(client, unreachable, hanging)) ++ ZLayer.succeed(edgeConfig) >>> IssuerFront.upstreamWith(_ =>
        ClientSSLConfig.Default,
      )).build
      environment = ZEnvironment[CellTable](table(cells)) ++ upstream ++ ZEnvironment[EdgeConfig](edgeConfig) ++ tracing
      call = (request: Request) => IssuerEndpoints.routes.sandbox.runZIO(request).provideEnvironment(environment ++ ZEnvironment(Scope.global))
    yield (seen, call)

  private val ok = (cell: String) => Response.text(cell)

  private val moved = (cell: String) =>
    Response.json(s"""{"error":"moved","cell":"$cell"}""").status(Status.MisdirectedRequest)

  private def rolls = TestRandom.feedDoubles(List.fill(20)(0.0)*)

  private def hosts(seen: Ref[List[Request]]) = seen.get.map(_.reverse.map(_.url.path.segments.headOption.getOrElse("")))

  private val FormHeader = Header.ContentType(MediaType.application.`x-www-form-urlencoded`)

  private def form(raw: String): Request =
    Request.post(url("https://idp.example/token"), Body.fromString(raw)).addHeader(FormHeader)

  private def post(path: String, raw: String): Request =
    Request.post(url(s"https://idp.example/$path"), Body.fromString(raw)).addHeader(FormHeader)

  private def userinfo(token: String, scheme: String = "Bearer") =
    Request.get(url("https://idp.example/userinfo")).addHeader(Header.Custom("Authorization", s"$scheme $token"))

  private def routing(endpoint: Endpoint, body: String, contentType: Option[String] = Some("application/x-www-form-urlencoded")) =
    IssuerEndpoints.routingOf(
      endpoint,
      Headers(contentType.toList.map(Header.Custom("Content-Type", _))),
      Chunk.fromArray(body.getBytes("UTF-8")),
    )

  private def errorCode = logContext.get.map(_.get(Observability.error).map(_.code))

  def spec = suite("IssuerEndpoints")(
    suite("what a request is routed by")(
      test("an authorization code and a refresh token by the routing key in front of them") {
        for
          code <- routing(Endpoint.Token, "grant_type=authorization_code&code=v1.kz-2.abc&redirect_uri=x")
          refresh <- routing(Endpoint.Token, "refresh_token=v1.kz-2.abc&grant_type=refresh_token")
          legacy <- routing(Endpoint.Token, "grant_type=refresh_token&refresh_token=abc")
        yield assertTrue(
          code == CellRouting.ByValue("v1.kz-2.abc"),
          refresh == CellRouting.ByValue("v1.kz-2.abc"),
          // issued before cells: no key, which the table reads as the configured auth
          legacy == CellRouting.ByValue("abc"),
        )
      },
      test("a grant with no user, an unknown grant, a missing value and a body that is not a form are placed") {
        for
          credentials <- routing(Endpoint.Token, "grant_type=client_credentials&scope=a")
          unknown <- routing(Endpoint.Token, "grant_type=urn:x&code=v1.kz-2.a")
          noCode <- routing(Endpoint.Token, "grant_type=authorization_code")
          emptyCode <- routing(Endpoint.Token, "grant_type=authorization_code&code=")
          noGrant <- routing(Endpoint.Token, "code=v1.kz-2.a")
          json <- routing(Endpoint.Token, """{"grant_type":"authorization_code","code":"v1.kz-2.a"}""", Some("application/json"))
          none <- routing(Endpoint.Token, "grant_type=authorization_code&code=v1.kz-2.a", None)
          broken <- routing(Endpoint.Token, "grant_type=authorization_code&code=%zz")
        yield assertTrue(
          Set(credentials, unknown, noCode, emptyCode, noGrant, json, none, broken) == Set(CellRouting.Placement),
        )
      },
      test("a parameter sent twice is not picked from: the request is placed, whatever the two say") {
        for
          twice <- routing(Endpoint.Token, "grant_type=authorization_code&code=v1.kz-2.a&code=v1.kz-1.b")
          grantTwice <- routing(Endpoint.Token, "grant_type=authorization_code&grant_type=refresh_token&code=v1.kz-2.a")
          introspect <- routing(Endpoint.Introspect, "token=v1.kz-2.a&token=v1.kz-1.b")
          revoke <- routing(Endpoint.Revoke, s"token=${jwt(Some("kz-2"))}&token=x")
        yield assertTrue(Set(twice, grantTwice, introspect, revoke) == Set(CellRouting.Placement))
      },
      test("a token of introspection or revocation: a refresh token by its key, an access token by the cell of its header") {
        for
          refresh <- routing(Endpoint.Introspect, "token=v1.kz-2.abc&token_type_hint=access_token")
          access <- routing(Endpoint.Revoke, s"token=${jwt(Some("kz-2"))}")
          unnamed <- routing(Endpoint.Introspect, s"token=${jwt(None)}")
          unreadable <- routing(Endpoint.Introspect, s"token=${b64("{broken")}.${b64("{}")}.c2ln")
          none <- routing(Endpoint.Introspect, "client_id=x")
        yield assertTrue(
          refresh == CellRouting.ByValue("v1.kz-2.abc"),
          access == CellRouting.ByHeader(Some("kz-2")),
          // a token of a deployment that has no cells: the configured auth
          unnamed == CellRouting.ByHeader(None),
          unreadable == CellRouting.Placement,
          none == CellRouting.Placement,
        )
      },
      test("userinfo by the cell in the header of the bearer or DPoP access token, and nothing else") {
        def of(value: Option[String]) =
          IssuerEndpoints.routingOf(Endpoint.UserInfo, Headers(value.toList.map(Header.Custom("Authorization", _))), Chunk.empty)
        for
          bearer <- of(Some(s"Bearer ${jwt(Some("kz-2"))}"))
          dpop <- of(Some(s"dpop ${jwt(Some("kz-2"))}"))
          basic <- of(Some(s"Basic ${jwt(Some("kz-2"))}"))
          opaque <- of(Some("Bearer v1.kz-2.abc"))
          bare <- of(Some("Bearer"))
          none <- of(None)
        yield assertTrue(
          bearer == CellRouting.ByHeader(Some("kz-2")),
          dpop == CellRouting.ByHeader(Some("kz-2")),
          Set(basic, opaque, bare, none) == Set(CellRouting.Placement),
        )
      },
      test("a pushed request and the metadata are placed") {
        for
          par <- routing(Endpoint.Par, "client_id=x&request=v1.kz-2.a")
          metadata <- routing(Endpoint.Metadata, "")
          jwks <- routing(Endpoint.Jwks, "")
        yield assertTrue(Set(par, metadata, jwks) == Set(CellRouting.Placement))
      },
    ),
    suite("the request that reaches a cell")(
      test("a code exchange goes to the cell its code names, with the body byte for byte and the same Content-Type") {
        val raw = "grant_type=authorization_code&code=v1.kz-2.a%2Bb%3D&redirect_uri=https%3A%2F%2Frp.example%2Fcb&note=%20+y&empty=&=odd"
        for
          (seen, call) <- front(topology)(ok)
          answer <- call(form(raw).addHeader(Header.Authorization.Basic("rp", "pw")))
          sent <- seen.get
          body <- ZIO.foreach(sent)(_.body.asString)
          reached <- hosts(seen)
        yield assertTrue(
          answer.status == Status.Ok,
          reached == List("kz-2"),
          body == List(raw),
          sent.map(_.headers.get("Content-Type")) == List(Some("application/x-www-form-urlencoded")),
          sent.map(_.url.path.toString) == List("/kz-2/token"),
          sent.map(_.method) == List(Method.POST),
        )
      },
      test("a refresh goes to the cell of its token, an introspection or a revocation of an access token to the cell of its header") {
        for
          (seen, call) <- front(both)(ok)
          _ <- call(form("grant_type=refresh_token&refresh_token=v1.kz-2.r"))
          _ <- call(post("introspect", s"token=${jwt(Some("kz-2"))}"))
          _ <- call(post("revoke", "token=v1.kz-2.r"))
          _ <- call(post("revoke", s"token=${jwt(Some("kz-1"))}"))
          _ <- call(userinfo(jwt(Some("kz-2"))))
          _ <- call(userinfo(jwt(Some("kz-1")), scheme = "DPoP"))
          reached <- hosts(seen)
        yield assertTrue(reached == List("kz-2", "kz-2", "kz-2", "kz-1", "kz-2", "kz-1"))
      },
      test("a value from before cells, and an access token with no cell, go to the configured auth") {
        for
          (seen, call) <- front(both)(ok)
          _ <- call(form("grant_type=refresh_token&refresh_token=plain"))
          _ <- call(userinfo(jwt(None)))
          reached <- hosts(seen)
        yield assertTrue(reached == List("configured", "configured"))
      },
      test("a pushed request, a client_credentials grant and a value whose key names no cell are placed among the open cells") {
        for
          _ <- rolls
          (seen, call) <- front(topology)(ok)
          _ <- call(post("par", "client_id=x&request=v1.kz-2.a"))
          _ <- call(form("grant_type=client_credentials"))
          unknown <- call(form("grant_type=authorization_code&code=v1.kz-9.a"))
          malformed <- call(form("grant_type=authorization_code&code=v1.kz-2"))
          unreadable <- call(post("introspect", s"token=${b64("{broken")}.${b64("{}")}.c2ln"))
          reached <- hosts(seen)
        yield assertTrue(unknown.status == Status.Ok, malformed.status == Status.Ok, reached == List("kz-1", "kz-1", "kz-1", "kz-1", "kz-1"))
      },
      test("with no cell registered everything goes to the configured auth") {
        for
          (seen, call) <- front(CellTopology.empty)(ok)
          _ <- call(form("grant_type=authorization_code&code=v1.kz-2.a"))
          _ <- call(post("par", "client_id=x"))
          _ <- call(Request.get(url("https://idp.example/.well-known/openid-configuration")))
          reached <- hosts(seen)
        yield assertTrue(reached == List("configured", "configured", "configured"))
      },
      test("the query string is passed on as it came") {
        for
          (seen, call) <- front(both)(ok)
          _ <- call(Request.get(url("https://idp.example/userinfo?a=b%20c&d=")).addHeader(Header.Custom(
            "Authorization",
            s"Bearer ${jwt(Some("kz-2"))}",
          )))
          sent <- seen.get
        yield assertTrue(sent.map(_.url.queryParams.getAll("a")) == List(List("b c")), sent.map(_.url.path.toString) == List("/kz-2/userinfo"))
      },
    ),
    suite("what crosses")(
      test(
        "only the allow-listed fields go to the cell: no cookie, no forwarding field, no header a terminator would put a certificate in, and a client's follow header is ignored",
      ) {
        val request = form("grant_type=authorization_code&code=v1.kz-1.a")
          .addHeader(Header.Custom("Authorization", "Basic cnA6cHc="))
          .addHeader(Header.Custom("Idempotency-Key", "k-1"))
          .addHeader(Header.Custom("DPoP", "proof-1"))
          .addHeader(Header.Custom("DPoP", "proof-2"))
          .addHeader(Header.Custom("Accept", "application/json"))
          .addHeader(Header.Custom("Accept-Language", "ru"))
          .addHeader(Header.Custom("User-Agent", "rp/1"))
          .addHeader(Header.Custom("Cookie", "__Host-SSO_SESSION=v1.kz-1.s; __Host-SSO_CONVERSATION=v1.kz-1.c; a=b"))
          .addHeader(Header.Custom("X-Client-Cert", "-----BEGIN CERTIFICATE-----"))
          .addHeader(Header.Custom("X-SSL-Client-Cert", "%2D%2D%2D"))
          .addHeader(Header.Custom("Ssl-Client-Cert", "abc"))
          .addHeader(Header.Custom("X-Forwarded-For", "6.6.6.6"))
          .addHeader(Header.Custom("X-Real-IP", "6.6.6.6"))
          .addHeader(Header.Custom("Forwarded", "for=6.6.6.6"))
          .addHeader(Header.Custom("Origin", "https://evil.example"))
          .addHeader(Header.Custom("Accept-Encoding", "gzip"))
          .addHeader(Header.Custom("Connection", "keep-alive"))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value))
          .addHeader(Header.Custom(HandoffForward.Header, HandoffForward.Value))
        for
          (seen, call) <- front(both)(ok)
          _ <- call(request)
          sent <- seen.get.map(_.flatMap(_.headers.toList))
          names = sent.map(_.headerName.toLowerCase).toSet
        // what remains of the caller's own forwarding fields is edge's single address
        yield assertTrue(
          sent.filter(_.headerName.equalsIgnoreCase("dpop")).map(_.renderedValue).sorted == List("proof-1", "proof-2"),
          sent.exists(h => h.headerName.equalsIgnoreCase("authorization") && h.renderedValue == "Basic cnA6cHc="),
          sent.exists(h => h.headerName.equalsIgnoreCase("idempotency-key") && h.renderedValue == "k-1"),
          names.intersect(Set(
            "cookie",
            "x-client-cert",
            "x-ssl-client-cert",
            "ssl-client-cert",
            "origin",
            "accept-encoding",
            "forwarded",
            "connection",
          )).isEmpty,
          !names.contains(MovedReplay.Header.toLowerCase),
          // a client's word that an edge will carry a sign-in over is not the cell's to hear, on a path that never hands one over
          !names.contains(HandoffForward.Header.toLowerCase),
          !sent.exists(_.renderedValue.contains("6.6.6.6")),
        )
      },
      test("the allow-list is what is named, and every name in it is a lower-case field of the protocol") {
        assertTrue(
          IssuerEndpoints.Forwarded == Set("authorization", "content-type", "accept", "accept-language", "user-agent", "dpop", "idempotency-key"),
        )
      },
      test("the answer is relayed as it is: status, body, the fields a client acts on; hop-by-hop fields and cookies are not") {
        val answer = (_: String) =>
          Response.json("""{"error":"use_dpop_nonce"}""").status(Status.BadRequest)
            .addHeader(Header.Custom("DPoP-Nonce", "n-1"))
            .addHeader(Header.Custom("WWW-Authenticate", """DPoP error="use_dpop_nonce""""))
            .addHeader(Header.Custom("Retry-After", "3"))
            .addHeader(Header.Custom("Set-Cookie", "__Host-SSO_SESSION=v1.kz-1.x; Path=/"))
            .addHeader(Header.Custom("Connection", "close"))
            .addHeader(Header.Custom("X-Forwarded-For", "10.0.0.1"))
        for
          (_, call) <- front(both)(answer)
          response <- call(form("grant_type=authorization_code&code=v1.kz-1.a"))
          body <- response.body.asString
        yield assertTrue(
          response.status == Status.BadRequest,
          body == """{"error":"use_dpop_nonce"}""",
          response.headers.get("DPoP-Nonce").contains("n-1"),
          response.headers.get("WWW-Authenticate").exists(_.contains("use_dpop_nonce")),
          response.headers.get("Retry-After").contains("3"),
          response.headers.get("Set-Cookie").isEmpty,
          response.headers.get("Connection").isEmpty,
          response.headers.get("X-Forwarded-For").isEmpty,
        )
      },
      test("an answer that carries tokens or claims is held to no-store whatever the cell said; discovery and the keys are left as served") {
        def answerWith(value: Option[String]) = (_: String) =>
          value.fold(Response.ok)(v => Response.ok.addHeader(Header.Custom("Cache-Control", v)))
        def cacheOf(response: Response) = response.headers.get("Cache-Control")
        val keys = "public, max-age=86400"
        // one front at a time: the fronts of a spec share one test client, and the last routes added answer
        def via(value: Option[String])(request: Request) = front(both)(answerWith(value)).flatMap((_, call) => call(request))
        for
          introspected <- via(None)(post("introspect", "token=v1.kz-1.a"))
          revoked <- via(None)(post("revoke", "token=v1.kz-1.a"))
          pushed <- via(Some("public, max-age=60"))(post("par", "client_id=x"))
          claimed <- via(Some("public, max-age=60"))(userinfo(jwt(Some("kz-1"))))
          already <- via(Some("no-store"))(form("grant_type=authorization_code&code=v1.kz-1.a"))
          jwks <- via(Some(keys))(Request.get(url("https://idp.example/.well-known/jwks.json")))
          discovery <- via(None)(Request.get(url("https://idp.example/.well-known/openid-configuration")))
        yield assertTrue(
          cacheOf(introspected).contains("no-store"),
          cacheOf(revoked).contains("no-store"),
          cacheOf(pushed).contains("no-store"),
          cacheOf(claimed).contains("no-store"),
          cacheOf(already).contains("no-store"),
          cacheOf(jwks).contains(keys),
          cacheOf(discovery).isEmpty,
        )
      },
      test("the request goes to the cell with the caller's address as edge knows it, never the one the caller wrote") {
        val outgoing = IssuerEndpoints.outgoing(
          config(),
          Some(cell("kz-1")),
          form("a=b").addHeader(Header.Custom("X-Forwarded-For", "6.6.6.6")),
          Chunk.fromArray("a=b".getBytes("UTF-8")),
        )
        assertTrue(!outgoing.headers.toList.exists(_.renderedValue.contains("6.6.6.6")), outgoing.url.path.toString == "/kz-1/token")
      },
    ),
    suite("a cell answers that the user moved")(
      test("each endpoint is sent once more, unchanged and without the follow header, to the cell it names, and that answer is the last") {
        val raw = "grant_type=authorization_code&code=v1.kz-1.a&redirect_uri=x"
        val calls: List[(String, Request)] = List(
          "token" -> form(raw),
          "refresh" -> form("grant_type=refresh_token&refresh_token=v1.kz-1.r"),
          "introspect" -> post("introspect", "token=v1.kz-1.r"),
          "revoke" -> post("revoke", s"token=${jwt(Some("kz-1"))}"),
          "userinfo" -> userinfo(jwt(Some("kz-1"))).addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        )
        ZIO.foreach(calls): (name, request) =>
          for
            (seen, call) <- front(both)(cell => if cell == "kz-1" then moved("kz-2") else ok(cell))
            answer <- call(request)
            body <- answer.body.asString
            sent <- seen.get.map(_.reverse)
            sentBodies <- ZIO.foreach(sent)(_.body.asString)
          yield (
            name,
            answer.status == Status.Ok && body == "kz-2",
            sent.map(_.url.path.segments.head) == List("kz-1", "kz-2"),
            sentBodies.distinct.size == 1,
            sent.forall(_.headers.get(MovedReplay.Header).isEmpty),
            sent.map(_.method).distinct.size == 1,
          )
        .map: results =>
          assertTrue(results.forall(r => r._2 && r._3 && r._4 && r._5 && r._6))
      },
      test("a pushed request placed at a cell that answers moved is sent to the cell named") {
        for
          _ <- rolls
          (seen, call) <- front(both)(cell => if cell == "kz-1" then moved("kz-2") else ok(cell))
          answer <- call(post("par", "client_id=x"))
          reached <- hosts(seen)
        yield assertTrue(answer.status == Status.Ok, reached == List("kz-1", "kz-2"))
      },
      test("a cell that was deleted is answered for by its heir") {
        val retired = both.copy(cells = Vector(cell("kz-1"), cell("kz-3")), retired = Map("kz-2" -> "kz-3"))
        for
          (seen, call) <- front(retired)(cell => if cell == "kz-1" then moved("kz-2") else ok(cell))
          answer <- call(form("grant_type=authorization_code&code=v1.kz-1.a"))
          reached <- hosts(seen)
        yield assertTrue(answer.status == Status.Ok, reached == List("kz-1", "kz-3"))
      },
      test("the cell it names is not known, or is the one just asked: 503 with Retry-After in JSON, never the 421, and nothing is sent again") {
        def refused(named: String, code: String) =
          for
            (seen, call) <- front(both)(cell => if cell == "kz-1" then moved(named) else ok(cell))
            answer <- call(form("grant_type=authorization_code&code=v1.kz-1.a").addHeader(Header.Accept(MediaType.text.html)))
            body <- answer.body.asString
            recorded <- errorCode
            reached <- hosts(seen)
          yield answer.status == Status.ServiceUnavailable && answer.header(
            Header.RetryAfter,
          ).isDefined && body == """{"error":"temporarily_unavailable"}""" &&
            answer.header(Header.ContentType).exists(_.mediaType == MediaType.application.json) && recorded.contains(code) && reached == List("kz-1")
        for
          unknown <- refused("kz-9", "moved_cell_unknown")
          same <- refused("kz-1", "moved_cell_unknown")
        yield assertTrue(unknown, same)
      },
      test("a user who moved twice since the value was issued is found: each cell says where the user went, and the last one answers") {
        for
          (seen, call) <- front(chain(3)):
            case "kz-1" => moved("kz-2")
            case "kz-2" => moved("kz-3")
            case cell => ok(cell)
          answer <- call(form("grant_type=refresh_token&refresh_token=v1.kz-1.r"))
          body <- answer.body.asString
          reached <- hosts(seen)
        yield assertTrue(answer.status == Status.Ok, body == "kz-3", reached == List("kz-1", "kz-2", "kz-3"))
      },
      test("cells that name each other are not asked twice: 503, never the 421") {
        for
          (seen, call) <- front(both)(cell => moved(if cell == "kz-1" then "kz-2" else "kz-1"))
          answer <- call(form("grant_type=refresh_token&refresh_token=v1.kz-1.r"))
          recorded <- errorCode
          reached <- hosts(seen)
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          answer.header(Header.RetryAfter).isDefined,
          recorded.contains("moved_cell_unknown"),
          reached == List("kz-1", "kz-2"),
        )
      },
      test("the chain is followed to three cells after the first and no further: 503") {
        for
          (seen, call) <- front(chain(6))(cell => moved(s"kz-${cell.drop(3).toInt + 1}"))
          answer <- call(form("grant_type=refresh_token&refresh_token=v1.kz-1.r"))
          body <- answer.body.asString
          recorded <- errorCode
          reached <- hosts(seen)
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          answer.header(Header.RetryAfter).isDefined,
          body == """{"error":"temporarily_unavailable"}""",
          recorded.contains("moved_again"),
          reached == List("kz-1", "kz-2", "kz-3", "kz-4"),
        )
      },
      test("a 421 that is not auth's (a proxy's, or one with another body) is 503 as well, and the discovery documents are never given one") {
        val proxy = (_: String) => Response.status(Status.MisdirectedRequest)
        val other = (_: String) => Response.json("""{"error":"other","cell":"kz-2"}""").status(Status.MisdirectedRequest)
        for
          (seenProxy, viaProxy) <- front(both)(proxy)
          proxied <- viaProxy(form("grant_type=authorization_code&code=v1.kz-1.a"))
          misdirected <- errorCode
          (_, viaOther) <- front(both)(other)
          answered <- viaOther(post("introspect", "token=v1.kz-1.a"))
          (_, viaDiscovery) <- front(both)(proxy)
          discovery <- viaDiscovery(Request.get(url("https://idp.example/.well-known/jwks.json")))
          reached <- hosts(seenProxy)
        yield assertTrue(
          proxied.status == Status.ServiceUnavailable,
          misdirected.contains("cell_misdirected"),
          answered.status == Status.ServiceUnavailable,
          discovery.status == Status.ServiceUnavailable,
          reached == List("kz-1"),
        )
      },
    ),
    suite("no cell can be asked")(
      test(
        "a cell that does not answer is 503 with Retry-After and JSON, whatever the caller accepts, on every endpoint, and no other cell is asked",
      ) {
        val calls = List(
          form("grant_type=authorization_code&code=v1.kz-1.a"),
          post("introspect", "token=v1.kz-1.a"),
          post("revoke", "token=v1.kz-1.a"),
          userinfo(jwt(Some("kz-1"))),
        ).map(_.addHeader(Header.Accept(MediaType.text.html)).addHeader(Header.Custom("Accept-Language", "ru")))
        for
          (seen, call) <- front(both, unreachable = Set("kz-1"))(ok)
          answers <- ZIO.foreach(calls)(call)
          bodies <- ZIO.foreach(answers)(_.body.asString)
          recorded <- errorCode
          reached <- hosts(seen)
        yield assertTrue(
          answers.forall(_.status == Status.ServiceUnavailable),
          answers.forall(_.header(Header.RetryAfter).isDefined),
          answers.forall(_.header(Header.ContentType).exists(_.mediaType == MediaType.application.json)),
          answers.forall(_.headers.get("Cache-Control").contains("no-store")),
          bodies.forall(_ == """{"error":"temporarily_unavailable"}"""),
          recorded.contains(CellUnavailable.Code),
          reached.isEmpty,
        )
      },
      test("a cell that takes a request and never answers is given the deadline and no longer: 503 in JSON for what belongs to it") {
        val calls = List(
          form("grant_type=refresh_token&refresh_token=v1.kz-1.a"),
          post("introspect", "token=v1.kz-1.a"),
          userinfo(jwt(Some("kz-1"))),
        )
        ZIO
          .foreach(calls): request =>
            for
              (seen, call) <- front(both, hanging = Set("kz-1"))(ok)
              pending <- call(request).fork
              _ <- TestClock.adjust(IssuerFront.Deadline.minusMillis(1))
              early <- pending.poll
              _ <- TestClock.adjust(1.millis)
              answer <- pending.join
              body <- answer.body.asString
              recorded <- errorCode
            yield assertTrue(
              early.isEmpty,
              answer.status == Status.ServiceUnavailable,
              answer.header(Header.RetryAfter).isDefined,
              body == """{"error":"temporarily_unavailable"}""",
              recorded.contains(CellUnavailable.Code),
            )
          .map(_.reduce(_ && _))
      },
      test("the metadata placed at a cell that never answers is placed at another once the deadline has passed, and the silent cell is set aside") {
        for
          _ <- rolls
          (seen, call) <- front(both, hanging = Set("kz-1"))(ok)
          pending <- call(Request.get(url("https://idp.example/.well-known/openid-configuration"))).fork
          _ <- TestClock.adjust(IssuerFront.Deadline)
          metadata <- pending.join
          // set aside: the next placed request is not sent to it, so it answers without the clock moving
          jwks <- call(Request.get(url("https://idp.example/.well-known/jwks.json")))
          reached <- hosts(seen)
        yield assertTrue(metadata.status == Status.Ok, jwks.status == Status.Ok, reached == List("kz-2", "kz-2"))
      },
      test("a code exchange or a revocation placed at a cell that did not serve is not placed again: only what has no state anywhere is") {
        for
          _ <- rolls
          (seen, call) <- front(both)(cell => if cell == "kz-1" then Response.status(Status.BadGateway) else ok(cell))
          credentials <- call(form("grant_type=client_credentials"))
          reached <- hosts(seen)
          _ <- rolls
          (seenRevoke, callRevoke) <- front(both)(cell => if cell == "kz-1" then Response.status(Status.BadGateway) else ok(cell))
          revoke <- callRevoke(post("revoke", "client_id=x"))
          reachedRevoke <- hosts(seenRevoke)
        yield assertTrue(
          credentials.status == Status.BadGateway,
          reached == List("kz-1"),
          revoke.status == Status.BadGateway,
          reachedRevoke == List("kz-1"),
        )
      },
      test("a pushed request and the metadata placed at a cell that did not serve are placed once at another, which is then the one asked") {
        for
          _ <- rolls
          (seen, call) <- front(both)(cell => if cell == "kz-1" then Response.status(Status.BadGateway) else ok(cell))
          par <- call(post("par", "client_id=x"))
          jwks <- call(Request.get(url("https://idp.example/.well-known/jwks.json")))
          reached <- hosts(seen)
        yield assertTrue(par.status == Status.Ok, jwks.status == Status.Ok, reached.head == "kz-1", reached.contains("kz-2"))
      },
      test("no cell takes a new request: 503 with Retry-After in JSON, and no cell is asked") {
        for
          (seen, call) <- front(closed)(ok)
          answer <- call(post("par", "client_id=x").addHeader(Header.Accept(MediaType.text.html)))
          body <- answer.body.asString
          recorded <- errorCode
          called <- seen.get
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          answer.header(Header.RetryAfter).isDefined,
          body == """{"error":"temporarily_unavailable"}""",
          recorded.contains("cell_none_open"),
          called.isEmpty,
        )
      },
      test("a body over the limit is 413 in JSON, whatever the caller accepts, and no cell is asked") {
        for
          (seen, call) <- front(both)(ok)
          answer <- call(post("token", "a" * (IssuerFront.BodyLimit + 1)).addHeader(Header.Accept(MediaType.text.html)))
          body <- answer.body.asString
          recorded <- errorCode
          called <- seen.get
        yield assertTrue(
          answer.status == Status.RequestEntityTooLarge,
          body == """{"error":"request_too_large"}""",
          answer.header(Header.ContentType).exists(_.mediaType == MediaType.application.json),
          answer.header(Header.RetryAfter).isEmpty,
          recorded.contains("issuer_body_too_large"),
          called.isEmpty,
        )
      },
      test("a body exactly at the limit is sent on") {
        for
          (seen, call) <- front(both)(ok)
          answer <- call(post("token", "a" * IssuerFront.BodyLimit))
          called <- seen.get
        yield assertTrue(answer.status == Status.Ok, called.size == 1)
      },
      test("a partner's edge does not serve the issuer's endpoints") {
        for
          (seen, call) <- front(both, mode = EdgeMode.Partner)(ok)
          answer <- call(form("grant_type=authorization_code&code=v1.kz-1.a"))
          recorded <- errorCode
          called <- seen.get
        yield assertTrue(answer.status == Status.NotFound, recorded.contains("issuer_path_not_served"), called.isEmpty)
      },
    ),
    suite("what edge does with these routes")(
      test("the routes are the endpoints discovery advertises, and only those") {
        val patterns = IssuerEndpoints.routes.routes.toList.map(r => (r.routePattern.method, r.routePattern.pathCodec.render))
        assertTrue(
          patterns.toSet == Set(
            (Method.POST, "/token"),
            (Method.POST, "/par"),
            (Method.POST, "/introspect"),
            (Method.POST, "/revoke"),
            (Method.GET, "/userinfo"),
            (Method.POST, "/userinfo"),
            (Method.GET, "/.well-known/openid-configuration"),
            (Method.GET, "/.well-known/oauth-authorization-server"),
            (Method.GET, "/.well-known/jwks.json"),
          ),
          patterns.forall((_, pattern) => IssuerEndpoints.served(pattern)),
          patterns.forall((_, pattern) => EdgeAdmission.isNamed(pattern)),
        )
      },
      test("under load a new login is refused first, a code or refresh exchange and a revocation after it, and what a resource server asks last") {
        def tier(method: Method, pattern: String) = EdgeAdmission.tierOf(method, pattern)
        assertTrue(
          tier(Method.POST, "/par") == Tier.Start,
          tier(Method.POST, "/token") == Tier.Continuation,
          tier(Method.POST, "/revoke") == Tier.Continuation,
          tier(Method.POST, "/introspect") == Tier.Critical,
          tier(Method.GET, "/userinfo") == Tier.Critical,
          tier(Method.GET, "/.well-known/jwks.json") == Tier.Critical,
        )
      },
      test("what edge's own routes are not mistaken for these: a native token call and a proxied resource stay where they were") {
        assertTrue(
          !IssuerEndpoints.served("/native/token/{clientId}"),
          !IssuerEndpoints.served("/resources/{resourceId}/..."),
          !IssuerEndpoints.served("/authorize"),
        )
      },
    ),
  ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging
