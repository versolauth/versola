package versola.e2e.flows.edge

import versola.e2e.support.*
import zio.*
import zio.http.{Client, Method, Status}
import zio.json.ast.Json
import zio.test.*

/** The edge's resource proxy, end to end: a real signed-in browser, a real access token, and a
  * real upstream behind the edge.
  *
  * Edge's unit specs already cover the decision table in isolation. What only this level can
  * show is what the upstream is actually handed once a decision comes out positive — the
  * forwarded path, the surviving headers, and above all whether the browser's session cookie
  * stays on edge's side of the hop.
  */
// The sign-in that edge carries from one cell to another (`X-Versola-Forward-Handoff` on what edge forwards and stripped from what a client sends, the `421`
// directive followed once to the target cell's `/cell/handoff` and never shown to a browser, `/cell/handoff` not served at the issuer's address, in any
// spelling of the path) is shown with two cells running, in `versola.e2e.flows.cells.CellStandSpec`.
object EdgeProxySpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & EdgeFixture & UpstreamStub & EdgeSession]:

  private val config = EdgeFixture.Config(
    resourceId = "e2e-edge-proxy",
    resourceUri = UpstreamStub.uri,
    endpoints = List(
      EdgeFixture.Endpoint(
        name = "list",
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
      EdgeFixture.Endpoint(
        name = "create",
        method = "POST",
        path = "/items",
        permitted = true,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      EdgeFixture.Endpoint(
        name = "one",
        method = "GET",
        path = "/items/{id}",
        permitted = true,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      EdgeFixture.Endpoint(
        name = "replace",
        method = "PUT",
        path = "/items/{id}",
        permitted = true,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      EdgeFixture.Endpoint(
        name = "amend",
        method = "PATCH",
        path = "/items/{id}",
        permitted = true,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      EdgeFixture.Endpoint(
        name = "remove",
        method = "DELETE",
        path = "/items/{id}",
        permitted = true,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      EdgeFixture.Endpoint(
        name = "parts",
        method = "GET",
        path = "/items/{id}/parts",
        permitted = true,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      EdgeFixture.Endpoint(
        name = "scoped",
        method = "GET",
        path = "/scoped",
        permitted = true,
        fetchUserInfo = false,
        allow = Some("request.query['tenant'] == 'acme'"),
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
      EdgeFixture.Endpoint(
        name = "secret",
        method = "GET",
        path = "/secret",
        permitted = false,
        fetchUserInfo = false,
        allow = None,
        inject = Nil,
        stepUpCondition = None,
        stepUpAcr = None,
        maxAge = None,
      ),
    ),
    scopes = Set("openid", "email", "offline_access"),
    presetScope = Set("openid"),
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

  override val bootstrap
      : ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & EdgeFixture & UpstreamStub & EdgeSession] =
    val clients = (E2EConfig.live ++ Client.default) >>> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)
    val fixtured = (clients ++ UpstreamStub.live) >+> EdgeFixture.layer(config)
    fixtured >+> ZLayer.fromZIO(sessionEffect)

  override val aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] =
    Chunk(TestAspect.withLiveClock)

  private val edge = ZIO.service[EdgeApi]
  private val fixture = ZIO.service[EdgeFixture]
  private val upstream = ZIO.service[UpstreamStub]

  /** Signs in once, before any test runs: `ZLayer.fromZIO` in `bootstrap` runs this exactly
    * once per spec, however many tests read the resulting `EdgeSession` from the environment.
    */
  private val sessionEffect: ZIO[EdgeApi & OAuthClient & EdgeFixture, Throwable, EdgeSession] =
    for
      edgeApi <- edge
      authApi <- ZIO.service[OAuthClient]
      f <- fixture
      established <- edgeApi.browserLogin(authApi, f.presetId, f.login, f.password)
    yield established

  /** One signed-in browser session, reused by every test that does not need a fresh one:
    * a full authorization code flow per test would dominate the runtime of the suite.
    */
  private val session: URIO[EdgeSession, EdgeSession] = ZIO.service[EdgeSession]

  private def clean[R, A](effect: ZIO[R, Throwable, A]): ZIO[R & UpstreamStub, Throwable, A] =
    upstream.flatMap(_.reset) *> effect

  def spec = suite("Edge: resource proxy")(
    test("a call with no credential at all is refused") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", EdgeAuth.None)
        seen <- stub.requests
      yield assertTrue(response.status == Status.Unauthorized) &&
        assertTrue(seen.isEmpty)
          .label("the upstream must never see a request the edge did not authorize")
    },
    test("a call carrying a bearer token that is not a JWT is refused") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", EdgeAuth.Bearer("not-a-token"))
        seen <- stub.requests
      yield assertTrue(response.status == Status.Unauthorized) && assertTrue(seen.isEmpty)
    },
    test("a call carrying a session cookie that is not a JWT is refused") {
      for
        edgeApi <- edge
        f <- fixture
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", EdgeAuth.Session(s"${f.presetId}:garbage"))
      yield assertTrue(response.status == Status.Unauthorized)
    },
    test("a call whose token was signed by nobody the edge trusts is refused") {
      for
        edgeApi <- edge
        f <- fixture
        established <- session
        tampered = established.accessToken.dropRight(4) + "AAAA"
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", EdgeAuth.Bearer(tampered))
      yield assertTrue(response.status == Status.Unauthorized)
        .label("a token whose signature does not verify is worth no more than no token at all")
    },
    test("the browser's session cookie authorizes a call") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth)
        seen <- stub.lastRequest
      yield assertTrue(response.status == Status.Ok) && assertTrue(seen.nonEmpty)
    },
    test("the same token works as a bearer credential") {
      for
        edgeApi <- edge
        f <- fixture
        established <- session
        response <- clean(edgeApi.proxy(Method.GET, f.resourceId, "/items", EdgeAuth.Bearer(established.accessToken)))
      yield assertTrue(response.status == Status.Ok)
        .label("a first-party SPA holds the cookie, a native app holds the token; both reach the same resource")
    },
    test("a resource the edge does not know is not found") {
      for
        edgeApi <- edge
        established <- session
        response <- edgeApi.proxy(Method.GET, "e2e-no-such-resource", "/items", established.auth)
      yield assertTrue(response.status == Status.NotFound)
    },
    test("a path the resource does not register is not found") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/unregistered", established.auth)
        seen <- stub.requests
      yield assertTrue(response.status == Status.NotFound) &&
        assertTrue(seen.isEmpty)
          .label("the proxy exposes the endpoints it was told about, not the upstream's whole surface")
    },
    test("a method the endpoint does not register is not found") {
      for
        edgeApi <- edge
        f <- fixture
        established <- session
        response <- clean(edgeApi.proxy(Method.DELETE, f.resourceId, "/items", established.auth))
      yield assertTrue(response.status == Status.NotFound)
        .label("method and path together identify an endpoint, so DELETE /items is a different one from GET /items")
    },
    test("an endpoint the user's role does not reach is forbidden") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/secret", established.auth)
        seen <- stub.requests
      yield assertTrue(response.status == Status.Forbidden) &&
        assertTrue(seen.isEmpty)
          .label("deny by default: the endpoint is registered and routable, and only the permission is missing")
    },
    test("the upstream is called on the path the browser asked for") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth)
        seen <- stub.lastRequest
      yield assertTrue(seen.map(_.path).contains("/items"))
    },
    test("the upstream is called with the method the browser used") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(Method.POST, f.resourceId, "/items", established.auth, body = Some(Json.Obj()))
        seen <- stub.lastRequest
      yield assertTrue(seen.map(_.method).contains("POST"))
    },
    test("a templated path forwards the concrete segment") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items/42", established.auth)
        seen <- stub.lastRequest
      yield assertTrue(response.status == Status.Ok) &&
        assertTrue(seen.map(_.path).contains("/items/42"))
          .label("the endpoint is registered as /items/{id}; upstream needs the id, not the template")
    },
    test("a segment that holds an encoded separator is not found, so the endpoint matched is the one the upstream routes to") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        responses <- ZIO.foreach(List("/items/a%2Fparts", "/items/a%2fparts", "/items/a%5Cparts", "/items/..;x/parts", "/items/%252e%252e/parts")):
          path =>
            edgeApi.proxy(Method.GET, f.resourceId, path, established.auth)
        seen <- stub.requests
      yield assertTrue(responses.forall(_.status == Status.NotFound)) &&
        assertTrue(seen.isEmpty)
          .label("one segment `a/parts` would be matched as two, an endpoint the upstream does not see")
    },
    test("a templated path of several segments still forwards each concrete segment") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items/a.b/parts", established.auth)
        seen <- stub.lastRequest
      yield assertTrue(response.status == Status.Ok) && assertTrue(seen.map(_.path).contains("/items/a.b/parts"))
    },
    test("a rule that reads a query parameter is unsatisfied when the parameter occurs twice") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        once <- edgeApi.proxy(Method.GET, f.resourceId, "/scoped", established.auth, query = List("tenant" -> "acme"))
        _ <- stub.reset
        twice <- edgeApi.proxy(
          Method.GET,
          f.resourceId,
          "/scoped",
          established.auth,
          query = List("tenant" -> "acme", "tenant" -> "other"),
        )
        seen <- stub.requests
      yield assertTrue(once.status == Status.Ok, twice.status == Status.Forbidden, seen.isEmpty)
        .label("the rule sees one value and the upstream may read another, so a repeated parameter satisfies no rule")
    },
    test("a JSON body in which a name occurs twice is refused and does not reach the upstream") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        duplicated <- edgeApi.proxy(
          Method.POST,
          f.resourceId,
          "/items",
          established.auth,
          rawJson = Some("""{"name":"a","name":"b"}"""),
        )
        notJson <- edgeApi.proxy(Method.POST, f.resourceId, "/items", established.auth, rawJson = Some("""{"name":"""))
        seen <- stub.requests
      yield assertTrue(duplicated.status == Status.BadRequest, notJson.status == Status.BadRequest, seen.isEmpty)
    },
    test("query parameters reach the upstream") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(
          Method.GET,
          f.resourceId,
          "/items",
          established.auth,
          query = List("page" -> "2", "size" -> "50"),
        )
        seen <- stub.lastRequest
      yield assertTrue(seen.flatMap(_.queryParam("page")).contains("2")) &&
        assertTrue(seen.flatMap(_.queryParam("size")).contains("50"))
    },
    test("a JSON request body reaches the upstream unchanged") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(
          Method.POST,
          f.resourceId,
          "/items",
          established.auth,
          body = Some(Json.Obj("name" -> Json.Str("Widget"), "count" -> Json.Num(3))),
        )
        seen <- stub.lastRequest
      yield assertTrue(seen.map(_.body).exists(_.contains("Widget"))) &&
        assertTrue(seen.map(_.body).exists(_.contains("3")))
    },
    test("the session cookie does not leak to the upstream") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth)
        seen <- stub.lastRequest
      yield assertTrue(!seen.flatMap(_.header("cookie")).exists(_.contains(EdgeApi.sessionCookieName)))
        .label("EDGE_SESSION is edge's own credential; an upstream that receives it could impersonate the browser")
    },
    test("the issuer's cookies do not leak to the upstream, where the issuer's address is the edge's") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        // What a browser sends when the issuer and the edge are one host: the issuer's cookies beside edge's own.
        beside =
          "__Host-SSO_SESSION=issuer-owned; __Host-SSO_CONVERSATION=issuer-owned; __Host-SSO_USER_AGENT_ID=issuer-owned; __Secure-SSO_HANDOFF=issuer-owned; other=keep-me"
        auth = established.auth match
          case EdgeAuth.Session(content) => EdgeAuth.Session(s"$content; $beside")
          case other => other
        _ <- edgeApi.proxy(Method.GET, f.resourceId, "/items", auth)
        seen <- stub.lastRequest
        cookie = seen.flatMap(_.header("cookie")).getOrElse("")
      yield assertTrue(cookie.contains("other=keep-me")).label(s"a cookie that is nobody's in particular still reaches the upstream: '$cookie'") &&
        assertTrue(!cookie.contains("SSO_"))
          .label("the session at the issuer and a sign-in in progress are the issuer's; an upstream that receives them could use them there")
    },
    test("a public resource is called with the caller's own access token") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth)
        seen <- stub.lastRequest
      yield assertTrue(seen.flatMap(_.header("authorization")).exists(_.startsWith("Bearer "))) &&
        assertTrue(seen.flatMap(_.header("authorization")).exists(_.endsWith(established.accessToken.takeRight(16))))
          .label("this resource registers no secret, so the upstream is meant to see the user's token")
    },
    test("a header the browser sent is forwarded") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(
          Method.GET,
          f.resourceId,
          "/items",
          established.auth,
          headers = List("X-Request-Trace" -> "e2e-proxy"),
        )
        seen <- stub.lastRequest
      yield assertTrue(seen.flatMap(_.header("x-request-trace")).contains("e2e-proxy"))
    },
    test("the upstream is sent edge's own view of the caller, not the forwarding fields the caller wrote") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        _ <- edgeApi.proxy(
          Method.GET,
          f.resourceId,
          "/items",
          established.auth,
          headers = List(
            "X-Forwarded-For" -> "198.51.100.77",
            "X-Forwarded-Host" -> "forged.example",
            "X-Forwarded-Proto" -> "http",
            "X-Real-IP" -> "198.51.100.77",
            "Forwarded" -> "for=198.51.100.77",
            "Proxy-Authorization" -> "Basic Zm9vOmJhcg==",
            "X-Request-Trace" -> "e2e-forged",
            // RFC 9440 §2.4: a certificate a caller merely names is not passed on as one a terminator saw
            "Client-Cert" -> ":AAAA:",
            "Client-Cert-Chain" -> ":AAAA:",
          ),
        )
        seen <- stub.lastRequest
        sent = seen.map(_.headers.values.mkString(" ")).getOrElse("")
      yield assertTrue(
        seen.flatMap(_.header("x-request-trace")).contains("e2e-forged"),
        seen.flatMap(_.header("client-cert")).isEmpty,
        seen.flatMap(_.header("client-cert-chain")).isEmpty,
        seen.flatMap(_.header("forwarded")).isEmpty,
        seen.flatMap(_.header("x-forwarded-host")).isEmpty,
        seen.flatMap(_.header("x-forwarded-proto")).isEmpty,
        seen.flatMap(_.header("proxy-authorization")).isEmpty,
        !sent.contains("198.51.100.77"),
      ).label("a caller chooses these fields, so the identity the upstream reads from them must be edge's, not the caller's") &&
        assertTrue(seen.flatMap(_.header("x-forwarded-for")).isDefined, seen.flatMap(_.header("x-real-ip")).isDefined)
          .label("edge states the address of the connection it accepted")
    },
    test("a forwarding or connection-specific field of the upstream's answer does not reach the caller") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        _ <- stub.replyWith(
          headers = List(
            "X-Forwarded-For" -> "10.9.9.9",
            "Forwarded" -> "for=10.9.9.9",
            "X-Real-IP" -> "10.9.9.9",
            "Proxy-Authenticate" -> "Basic",
            "X-Answer" -> "kept",
          ),
        )
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth)
        _ <- stub.reset
        answered = response.response.headers.iterator.map(_.headerName.toLowerCase).toSet
      yield assertTrue(
        response.response.headers.get("x-answer").contains("kept"),
        Set("x-forwarded-for", "forwarded", "x-real-ip", "proxy-authenticate").intersect(answered).isEmpty,
      )
    },
    test("the upstream's status is handed back to the caller") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        _ <- stub.replyWith(status = Status.Conflict, body = """{"error":"taken"}""")
        established <- session
        response <- edgeApi.proxy(Method.POST, f.resourceId, "/items", established.auth, body = Some(Json.Obj()))
        _ <- stub.reset
      yield assertTrue(response.status == Status.Conflict) &&
        assertTrue(response.body.contains("taken"))
          .label("the proxy is transparent about the upstream's answer, not just about its own decisions")
    },
    test("an upstream failure is reported as the upstream reported it") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        _ <- stub.replyWith(status = Status.InternalServerError, body = "upstream broke")
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth)
        _ <- stub.reset
      yield assertTrue(response.status == Status.InternalServerError)
        .label("an upstream 500 must not be dressed up as a 200 with an empty body")
    },
    test("a Set-Cookie the upstream tries to set is stripped") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        _ <- stub.replyWith(headers = List("Set-Cookie" -> "upstream_session=abc; Path=/"))
        established <- session
        response <- edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth)
        _ <- stub.reset
      yield assertTrue(!response.response.headers.exists(_.headerName.equalsIgnoreCase("set-cookie")))
        .label("an upstream must not be able to plant a cookie on edge's origin, where the session cookie lives")
    },
    test("a state-changing call with the session cookie from another origin is refused and does not reach the upstream") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        foreignOrigin <- edgeApi.proxy(
          Method.POST,
          f.resourceId,
          "/items",
          established.auth,
          body = Some(Json.Obj()),
          headers = List("Origin" -> "https://forum.example.test"),
        )
        foreignSite <- edgeApi.proxy(
          Method.DELETE,
          f.resourceId,
          "/items/1",
          established.auth,
          headers = List("Sec-Fetch-Site" -> "same-site"),
        )
        seen <- stub.requests
      yield assertTrue(foreignOrigin.status == Status.Forbidden, foreignSite.status == Status.Forbidden, seen.isEmpty)
        .label("SameSite=Strict lets a sibling subdomain through; the origin check is what stops it")
    },
    test("a state-changing call with the session cookie from edge's own origin, or from no browser, is forwarded") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        own <- edgeApi.proxy(
          Method.POST,
          f.resourceId,
          "/items",
          established.auth,
          body = Some(Json.Obj()),
          headers = List("Origin" -> edgeApi.baseUrl, "Sec-Fetch-Site" -> "same-origin"),
        )
        script <- edgeApi.proxy(Method.POST, f.resourceId, "/items", established.auth, body = Some(Json.Obj()))
        seen <- stub.requests
      yield assertTrue(own.status == Status.Ok, script.status == Status.Ok, seen.size == 2)
    },
    test("a read with the cookie, and a call with a bearer token, are not checked for where they come from") {
      for
        edgeApi <- edge
        f <- fixture
        established <- session
        read <- clean(
          edgeApi.proxy(Method.GET, f.resourceId, "/items", established.auth, headers = List("Origin" -> "https://forum.example.test")),
        )
        bearer <- clean(
          edgeApi.proxy(
            Method.POST,
            f.resourceId,
            "/items",
            EdgeAuth.Bearer(established.accessToken),
            body = Some(Json.Obj()),
            headers = List("Origin" -> "https://forum.example.test", "Sec-Fetch-Site" -> "cross-site"),
          ),
        )
      yield assertTrue(read.status == Status.Ok, bearer.status == Status.Ok)
    },
    test("every registered method reaches the upstream") {
      for
        edgeApi <- edge
        f <- fixture
        stub <- upstream
        _ <- stub.reset
        established <- session
        put <- edgeApi.proxy(Method.PUT, f.resourceId, "/items/7", established.auth, body = Some(Json.Obj()))
        patch <- edgeApi.proxy(Method.PATCH, f.resourceId, "/items/7", established.auth, body = Some(Json.Obj()))
        delete <- edgeApi.proxy(Method.DELETE, f.resourceId, "/items/7", established.auth)
        seen <- stub.requests
      yield assertTrue(put.status == Status.Ok && patch.status == Status.Ok && delete.status == Status.Ok) &&
        assertTrue(seen.map(_.method).toSet == Set("PUT", "PATCH", "DELETE"))
    },
    test("the permissions endpoint reports what the user may do on a resource") {
      for
        edgeApi <- edge
        f <- fixture
        established <- session
        permissions <- edgeApi.permissions(established.auth, resources = List(f.resourceId))
        mine <- permissions.obj.map(_.obj("resources").flatMap(_.obj(f.resourceId)))
      yield assertTrue(permissions.status == Status.Ok) &&
        assertTrue(mine.map(_.strings("permissions")).contains(Set(f.permission)))
    },
    test("the permissions endpoint reports an empty set for a resource the user cannot touch") {
      for
        edgeApi <- edge
        established <- session
        permissions <- edgeApi.permissions(established.auth, resources = List("auth"))
        other <- permissions.obj.map(_.obj("resources").flatMap(_.obj("auth")))
      yield assertTrue(other.map(_.strings("permissions")).contains(Set.empty[String]))
        .label("the console hides what it cannot do; a permission listed here but denied at the proxy is a broken UI")
    },
    test("the permissions endpoint answers about the resources it was asked about and no others") {
      for
        edgeApi <- edge
        f <- fixture
        established <- session
        permissions <- edgeApi.permissions(established.auth, resources = List(f.resourceId))
        named <- permissions.obj.map(_.obj("resources").map(_.fields.map(_._1).toSet))
      yield assertTrue(named.contains(Set(f.resourceId)))
    },
    test("the permissions endpoint answers about nothing when asked about nothing") {
      for
        edgeApi <- edge
        established <- session
        permissions <- edgeApi.permissions(established.auth)
        named <- permissions.obj.map(_.obj("resources").map(_.fields.size))
      yield assertTrue(permissions.status == Status.Ok) && assertTrue(named.contains(0))
        .label("the caller names the resources it renders; an unasked-for answer would be a permission listing")
    },
    test("the permissions endpoint tells the console whether it is talking to production") {
      for
        edgeApi <- edge
        established <- session
        permissions <- edgeApi.permissions(established.auth)
        isProd <- permissions.obj.map(_.bool("isProd"))
      yield assertTrue(isProd.contains(false))
        .label("non-prod affordances such as revealing a generated password hang off this flag")
    },
    test("the permissions endpoint refuses an anonymous caller") {
      for
        edgeApi <- edge
        permissions <- edgeApi.permissions(EdgeAuth.None)
      yield assertTrue(permissions.status == Status.Unauthorized)
    },
    test("the permissions endpoint refuses a token it cannot verify") {
      for
        edgeApi <- edge
        permissions <- edgeApi.permissions(EdgeAuth.Bearer("not-a-token"))
      yield assertTrue(permissions.status == Status.Unauthorized)
    },
  ) @@ TestAspect.sequential @@ TestAspect.timeout(180.seconds)
