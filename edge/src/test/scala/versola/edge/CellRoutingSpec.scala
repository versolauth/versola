package versola.edge

import versola.edge.model.*
import versola.edge.nativeapp.NativeAuthClient
import versola.util.{PrivateClientCertificate, RedirectUri, Secret, TestCertificates}
import zio.*
import zio.http.*
import zio.test.*

import java.security.KeyPairGenerator

/** Which cell a call goes to (versolauth/versola#559): the routing key of the value it presents, the `cell` header of a
  * token, or a placement by weight in the edge's own region; and what the edge does when a cell says the user moved. */
object CellRoutingSpec extends ZIOSpecDefault:

  private def url(value: String) = URL.decode(value).toOption.get

  private def cell(id: String, region: String, state: EdgeCellState = EdgeCellState.Open, weight: Int = 100, mtls: Option[String] = None) =
    EdgeCell(id, region, "kz", url(s"http://auth.internal:9003/$id"), url(s"http://auth.internal:9007/$id"), mtls.map(url), None, state, weight)

  private val one = cell("kz-1", "almaty")
  private val two = cell("kz-2", "almaty")
  private val three = cell("kz-3", "astana")
  private val topology = CellTopology(Vector(one, two, three), region = Some("almaty"), retired = Map.empty, unusable = Set.empty)

  private def route(routing: CellRouting, roll: Double = 0.0, topology: CellTopology = topology, aside: Set[String] = Set.empty) =
    CellRouting.route(topology, routing, roll, aside)

  private val keyPair =
    val gen = KeyPairGenerator.getInstance("RSA").nn
    gen.initialize(2048)
    gen.generateKeyPair().nn

  private val config = EdgeConfig(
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
  )

  private val noIdentity: EdgeIdentity = new EdgeIdentity:
    override def certificate = ZIO.succeed(None)

  private val files: ClientCertificateFiles = _ => ZIO.die(RuntimeException("no certificate expected"))

  private def table(value: CellTopology): CellTable = new CellTable:
    override def current = ZIO.succeed(value)
    override def refreshNow = ZIO.unit
    private val health = TestCellHealth.book()
    override def aside = health.aside
    override def didNotServe(cell: String) = health.didNotServe(cell)
    override def placementMoved(from: String) = health.placementMoved(from)

  private val tokenJson =
    """{"access_token":"at-1","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-1","refresh_token_expires_in":7200,"scope":"openid","id_token":"id-1"}"""

  private val secret = ClientCredential.ClientSecret(Secret("s3cret".getBytes("UTF-8").nn))

  /** The first path segment (the cell's own) of every call that reached a route, in order; `answer` says what each host answers. */
  private def serve(answer: String => Response): ZIO[TestClient, Nothing, Ref[List[String]]] =
    for
      hosts <- Ref.make(List.empty[String])
      _ <- TestClient.addRoutes(
        Handler.fromFunctionZIO[Request](request =>
          val host = request.url.path.segments.headOption.getOrElse("")
          hosts.update(host :: _).as(answer(host)),
        ).toRoutes,
      )
    yield hosts

  private def exchange(sso: SSOClient, code: String) =
    sso.exchangeAuthorizationCode(Code(code), CodeVerifier("v"), RedirectUri("https://app.example/cb"), ClientId("web-app"), secret)

  private val okFiles: ClientCertificateFiles = _ => ZIO.succeed(ClientSSLCertConfig.FromClientCertFile("client.crt", "client.key"))

  private val certificateMaterial =
    PrivateClientCertificate(TestCertificates.generate(dnsName = Some("web-app.versola.test")).bundle).material.toOption.get

  private val mutualTls = ClientCredential.MutualTls(certificateMaterial)

  private val cellPins = CellsSyncClient.Pins().pinned(List(TestCertificates.generate(ca = true).certificatePem))

  /** A cell with a mutual-TLS listener of its own, told apart from `auth` by the path prefix like the others. */
  private def secured(id: String) = cell(id, "almaty", mtls = Some(s"https://auth.mtls:9443/$id-mtls")).copy(trust = cellPins)

  private val pushClient = OAuthClient(
    id = ClientId("web-app"),
    credential = secret,
    permissions = Set.empty,
    accessTokenTtl = 15.minutes,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = true,
    applicationType = ApplicationType.web,
    redirectUris = Set.empty,
  )

  private val preset = AuthorizationPreset(
    id = PresetId("test"),
    clientId = ClientId("web-app"),
    description = "test",
    redirectUri = RedirectUri("https://app.example/callback"),
    postLoginRedirectUri = RedirectUri("https://app.example/home"),
    postLogoutRedirectUri = None,
    scope = Set("openid"),
    responseType = "code",
    uiLocales = None,
    customParameters = Map.empty,
    cookieDomain = None,
    cookiePath = None,
  )

  private val pushedJson = """{"request_uri":"urn:ietf:params:oauth:request_uri:abc","expires_in":60}"""

  /** An access token naming `cell` in its JOSE header; the payload and signature are never read by a router. */
  private def tokenOf(cell: String) =
    AccessToken(java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(s"""{"alg":"RS256","cell":"$cell"}""".getBytes("UTF-8")) + ".e30.c2ln")

  private val nativeConfig = config.copy(native =
    Some(
      EdgeConfig.Native(
        authMutualTlsUrl = url("https://auth.mtls:9443/configured"),
        trustedCertificates = Set("/etc/versola/auth-mtls.pem"),
        blobKey = Secret.Bytes32(Array.fill(32)(9.toByte)),
      ),
    ),
  )

  private def native(client: Client, cells: CellTopology) = NativeAuthClient.Impl(client, nativeConfig, okFiles, table(cells))

  private def form(fields: (String, String)*) = Form(fields.map(FormField.simpleField(_, _))*)

  /** What `auth` answers for a user who is leaving its cell (versolauth/versola#1051): a cell serving. */
  private val leaving =
    Response.json("""{"error":"temporarily_unavailable"}""").status(Status.ServiceUnavailable).addHeader(Header.RetryAfter.ByDuration(5.seconds))

  private val moved = Response.json("""{"error":"moved","cell":"kz-3"}""").status(Status.fromInt(421))

  def spec = suite("cell routing")(
    suite("which cell")(
      test("a value goes to the cell its routing key names, whatever the region of the edge") {
        assertTrue(
          route(CellRouting.ByValue("v1.kz-3.abc")) == Right(Some(three)),
          route(CellRouting.ByValue("v1.kz-1.abc")) == Right(Some(one)),
        )
      },
      test("a value issued before cells existed belongs to the deployment the edge is configured for") {
        assertTrue(route(CellRouting.ByValue("c2VjcmV0")) == Right(None))
      },
      test("a value that names a cell this deployment does not have, or does not spell its key, is refused") {
        assertTrue(
          route(CellRouting.ByValue("v1.kz-9.abc")) == Left(CellRoutingError.Unknown("kz-9")),
          route(CellRouting.ByValue("v1.kz-1")).left.exists(_.isInstanceOf[CellRoutingError.Malformed]),
        )
      },
      test("a value or a token that names a cell that was deleted goes to its heir, a chain is not followed, and an unknown heir is unknown") {
        val deleted = topology.copy(retired = Map("kz-0" -> "kz-1", "kz-7" -> "kz-0", "kz-8" -> "kz-9"))
        assertTrue(
          route(CellRouting.ByValue("v1.kz-0.abc"), topology = deleted) == Right(Some(one)),
          route(CellRouting.ByHeader(Some("kz-0")), topology = deleted) == Right(Some(one)),
          // central keeps no chains: kz-7 names a deleted cell, which is not a cell, and edge takes one step
          route(CellRouting.ByValue("v1.kz-7.abc"), topology = deleted) == Left(CellRoutingError.Unknown("kz-7")),
          route(CellRouting.ByValue("v1.kz-8.abc"), topology = deleted) == Left(CellRoutingError.Unknown("kz-8")),
          route(CellRouting.ByValue("v1.kz-9.abc"), topology = deleted) == Left(CellRoutingError.Unknown("kz-9")),
          // a cell that is registered is itself, even if an old row names it
          route(CellRouting.ByValue("v1.kz-1.abc"), topology = deleted) == Right(Some(one)),
        )
      },
      test("a token goes to the cell of its header, and a token without one is the legacy deployment") {
        assertTrue(
          route(CellRouting.ByHeader(Some("kz-2"))) == Right(Some(two)),
          route(CellRouting.ByHeader(None)) == Right(None),
          route(CellRouting.ByHeader(Some("kz-9"))) == Left(CellRoutingError.Unknown("kz-9")),
        )
      },
      test("a closed or draining cell still receives the calls that name it") {
        val closed = topology.copy(cells = Vector(one.copy(state = EdgeCellState.Closed), two.copy(state = EdgeCellState.Draining)))
        assertTrue(
          route(CellRouting.ByValue("v1.kz-1.a"), topology = closed).exists(_.exists(_.id == "kz-1")),
          route(CellRouting.ByValue("v1.kz-2.a"), topology = closed).exists(_.exists(_.id == "kz-2")),
        )
      },
      test("with no cell registered nothing is routed, and a value that names one is not refused") {
        assertTrue(route(CellRouting.ByValue("v1.kz-1.abc"), topology = CellTopology.empty) == Right(None))
      },
    ),
    suite("placement")(
      test("a new request goes to an open cell of the edge's region, by weight, and never to another region while one has room") {
        val weighted = topology.copy(cells = Vector(one.copy(weight = 30), two.copy(weight = 70), three))
        val picks = List(0.0, 0.29, 0.31, 0.99).map(roll => route(CellRouting.Placement, roll, weighted).toOption.flatten.map(_.id))
        assertTrue(picks == List(Some("kz-1"), Some("kz-1"), Some("kz-2"), Some("kz-2")))
      },
      test("closed, draining and zero-weight cells take no new user, and the nearest region with room is used when its own has none") {
        val local = topology.copy(cells = Vector(one.copy(state = EdgeCellState.Closed), two.copy(weight = 0), three))
        assertTrue(
          route(CellRouting.Placement, 0.5, local).toOption.flatten.map(_.id) == Some("kz-3"),
        )
      },
      test("registered cells that none takes leave a new request nowhere to go, and it is not sent to the configured auth") {
        assertTrue(
          route(
            CellRouting.Placement,
            0.5,
            topology.copy(cells = Vector(one.copy(state = EdgeCellState.Draining))),
          ) == Left(CellRoutingError.NoOpenCell),
          route(CellRouting.Placement, 0.5, topology.copy(cells = Vector(one.copy(weight = 0)))) == Left(CellRoutingError.NoOpenCell),
          route(CellRouting.Placement, 0.5, CellTopology.empty) == Right(None),
        )
      },
      test(
        "cells registered but none usable refuse every call, never the configured auth; a value that names a left-out cell is refused, not placed or unknown",
      ) {
        val noneUsable = CellTopology(cells = Vector.empty, region = Some("almaty"), retired = Map("kz-0" -> "kz-1"), unusable = Set("kz-1"))
        val someUsable = topology.copy(unusable = Set("kz-9"))
        val unusable = Left(CellRoutingError.Unusable(Set("kz-1")))
        assertTrue(
          route(CellRouting.Placement, 0.5, noneUsable) == unusable,
          route(CellRouting.PlacementWithMutualTls, 0.5, noneUsable) == unusable,
          route(CellRouting.ByValue("v1.kz-1.abc"), 0.5, noneUsable) == unusable,
          route(CellRouting.ByHeader(Some("kz-1")), 0.5, noneUsable) == unusable,
          // a value with no routing key is the legacy deployment's: with cells registered and unusable it is still not sent to the configured auth
          route(CellRouting.ByHeader(None), 0.5, noneUsable) == unusable,
          CellRoutingError.code(CellRoutingError.Unusable(Set("kz-1"))) == "cell_unusable",
          // a cell that is registered and unusable is not an unknown one, and its deleted predecessor resolves to it
          route(CellRouting.ByValue("v1.kz-9.abc"), 0.5, someUsable) == Left(CellRoutingError.Unusable(Set("kz-9"))),
          route(
            CellRouting.ByValue("v1.kz-0.abc"),
            0.5,
            someUsable.copy(retired = Map("kz-0" -> "kz-9")),
          ) == Left(CellRoutingError.Unusable(Set("kz-9"))),
          route(CellRouting.ByValue("v1.kz-8.abc"), 0.5, someUsable) == Left(CellRoutingError.Unknown("kz-8")),
          // the cells that are usable keep serving
          route(CellRouting.ByValue("v1.kz-2.abc"), 0.5, someUsable).toOption.flatten.map(_.id) == Some("kz-2"),
          route(CellRouting.Placement, 0.5, someUsable).toOption.flatten.isDefined,
          // nothing registered at all is the installation with no cells
          route(CellRouting.Placement, 0.5, CellTopology.empty) == Right(None),
        )
      },
      test("a cell set aside takes no new request while another that answers has room, and weights hold among the rest") {
        val weighted = topology.copy(cells = Vector(one.copy(weight = 30), two.copy(weight = 70), three.copy(weight = 100)))
        def picks(aside: Set[String], rolls: List[Double]) =
          rolls.map(roll => route(CellRouting.Placement, roll, weighted, aside).toOption.flatten.map(_.id))
        assertTrue(
          picks(Set("kz-1"), List(0.0, 0.5, 0.99)) == List(Some("kz-2"), Some("kz-2"), Some("kz-2")),
          picks(Set("kz-2"), List(0.0, 0.99)) == List(Some("kz-1"), Some("kz-1")),
          // the same weights as without an aside set when it names a cell that is not in the pool
          picks(Set("kz-3"), List(0.0, 0.29, 0.31, 0.99)) == List(Some("kz-1"), Some("kz-1"), Some("kz-2"), Some("kz-2")),
          // a cell set aside is still reached by what names it
          route(CellRouting.ByValue("v1.kz-1.abc"), aside = Set("kz-1")) == Right(Some(one)),
          route(CellRouting.ByHeader(Some("kz-1")), aside = Set("kz-1")) == Right(Some(one)),
        )
      },
      test("the region is preferred among the cells that answer, and a cell of another region that answers beats a local one that does not") {
        assertTrue(
          route(CellRouting.Placement, 0.0, aside = Set("kz-1")).toOption.flatten.map(_.id) == Some("kz-2"),
          route(CellRouting.Placement, 0.0, aside = Set("kz-1", "kz-2")).toOption.flatten.map(_.id) == Some("kz-3"),
          route(CellRouting.Placement, 0.0, aside = Set("kz-3")).toOption.flatten.map(_.id) == Some("kz-1"),
        )
      },
      test("when every cell that takes users is set aside, all of them are used again, with the region preference and the weights") {
        val all = Set("kz-1", "kz-2", "kz-3")
        val weighted = topology.copy(cells = Vector(one.copy(weight = 30), two.copy(weight = 70), three))
        assertTrue(
          List(0.0, 0.29, 0.31, 0.99).map(roll => route(CellRouting.Placement, roll, weighted, all).toOption.flatten.map(_.id)) ==
            List(Some("kz-1"), Some("kz-1"), Some("kz-2"), Some("kz-2")),
          // a cell that does not take users is not brought back by being the only one left
          route(
            CellRouting.Placement,
            0.0,
            topology.copy(cells = Vector(one.copy(state = EdgeCellState.Closed), two.copy(state = EdgeCellState.Draining))),
            Set("kz-1", "kz-2"),
          ) == Left(CellRoutingError.NoOpenCell),
        )
      },
      test("a request not served at a cell is placed again at another cell that takes users, never the same one") {
        val two = CellTopology(Vector(one, this.two), Some("almaty"), Map.empty, Set.empty)
        assertTrue(
          CellRouting.placeElsewhere(topology, "kz-1", 0.0, Set.empty).map(_.id) == Some("kz-2"),
          CellRouting.placeElsewhere(topology, "kz-2", 0.0, Set.empty).map(_.id) == Some("kz-1"),
          // the others set aside: still tried, but not the one that failed
          CellRouting.placeElsewhere(two, "kz-1", 0.0, Set("kz-2")).map(_.id) == Some("kz-2"),
          // no other cell takes users
          CellRouting.placeElsewhere(CellTopology(Vector(one), None, Map.empty, Set.empty), "kz-1", 0.0, Set.empty) == None,
          CellRouting.placeElsewhere(two.copy(cells = Vector(one, this.two.copy(state = EdgeCellState.Closed))), "kz-1", 0.0, Set.empty) == None,
        )
      },
      test("a placement that needs a certificate is among the cells that can take one, and one that is already bound to a cell is not re-placed") {
        val plain = cell("kz-1", "almaty")
        val bound = secured("kz-2")
        val noPins = bound.copy(id = "kz-3", trust = None)
        val noListener = plain.copy(id = "kz-4", trust = cellPins)
        val cells = topology.copy(cells = Vector(plain, bound, noPins, noListener))
        val rolls = (0 until 100).map(_ / 100.0)
        def placed(routing: CellRouting, on: CellTopology = cells) = rolls.map(route(routing, _, on).toOption.flatten.map(_.id)).toSet
        assertTrue(
          placed(CellRouting.PlacementWithMutualTls) == Set(Some("kz-2")),
          // without the requirement every cell takes users, as before
          placed(CellRouting.Placement) == Set(Some("kz-1"), Some("kz-2"), Some("kz-3"), Some("kz-4")),
          // none qualifies: the same refusal as any placement that finds no cell
          route(CellRouting.PlacementWithMutualTls, 0.0, cells.copy(cells = Vector(plain, noPins, noListener))) == Left(CellRoutingError.NoOpenCell),
          route(
            CellRouting.PlacementWithMutualTls,
            0.0,
            cells.copy(cells = Vector(bound.copy(state = EdgeCellState.Closed))),
          ) == Left(CellRoutingError.NoOpenCell),
          // a request bound to a cell by what it carries goes there, listener or not
          route(CellRouting.ByValue("v1.kz-1.abc"), 0.0, cells).toOption.flatten.map(_.id) == Some("kz-1"),
          // placed again after a cell did not serve, among the same cells
          CellRouting.placeElsewhere(cells.takingMutualTls, "kz-2", 0.0, Set.empty) == None,
          CellRouting.placeElsewhere(
            cells.copy(cells = Vector(plain, bound, bound.copy(id = "kz-5"))).takingMutualTls,
            "kz-2",
            0.0,
            Set.empty,
          ).map(_.id) ==
            Some("kz-5"),
        )
      },
      test("an edge in no region places among every open cell") {
        val anywhere = topology.copy(region = None, cells = Vector(three))
        assertTrue(route(CellRouting.Placement, 0.0, anywhere).toOption.flatten.map(_.id) == Some("kz-3"))
      },
    ),
    suite("native flow")(
      test("a native code, refresh token and token to revoke go to the mutual-TLS listener of the cell they name") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-2")))
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          auth = native(client, cells)
          _ <- auth.post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("grant_type" -> "authorization_code", "code" -> "v1.kz-2.abc"),
            Headers.empty,
          )
          _ <- auth.post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("grant_type" -> "refresh_token", "refresh_token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          _ <- auth.post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-2.abc"),
            Headers.empty,
          )
          _ <- auth.post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> tokenOf("kz-1").toString),
            Headers.empty,
          )
          _ <- auth.post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("grant_type" -> "refresh_token", "refresh_token" -> "legacy"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-2-mtls", "kz-1-mtls", "kz-2-mtls", "kz-1-mtls", "configured"))
      },
      test("a native pushed request is placed in an open cell and replayed once on moved; a refresh and a revocation are too") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-3").copy(state = EdgeCellState.Closed)))
        for
          hosts <- serve(host => if host == "kz-1-mtls" then moved else Response.json(pushedJson).status(Status.Created))
          client <- ZIO.service[Client]
          auth = native(client, cells)
          pushed <- auth.post(
            NativeAuthClient.Endpoint.PushedAuthorization,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("scope" -> "openid"),
            Headers.empty,
          )
          refreshed <- auth.post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("refresh_token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          revoked <- auth.post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(
          seen.reverse == List("kz-1-mtls", "kz-3-mtls", "kz-1-mtls", "kz-3-mtls", "kz-1-mtls", "kz-3-mtls"),
          pushed.status == Status.Created,
          refreshed.status == Status.Created,
          revoked.status == Status.Created,
        )
      },
      test(
        "a native pushed request placed at a cell that did not serve is placed once at another; one for a value is not, and a 503 with Retry-After is the cell's own",
      ) {
        val two = CellTopology(Vector(secured("kz-1"), secured("kz-2")), Some("almaty"), Map.empty, Set.empty)
        val cells = table(two)
        for
          _ <- TestRandom.feedDoubles(List.fill(10)(0.0)*)
          hosts <-
            serve(host => if host == "kz-1-mtls" then Response.status(Status.GatewayTimeout) else Response.json(pushedJson).status(Status.Created))
          client <- ZIO.service[Client]
          auth = NativeAuthClient.Impl(client, nativeConfig, okFiles, cells)
          pushed <- auth.post(
            NativeAuthClient.Endpoint.PushedAuthorization,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("scope" -> "openid"),
            Headers.empty,
          )
          afterFirst <- hosts.get
          _ <- auth.post(
            NativeAuthClient.Endpoint.PushedAuthorization,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("scope" -> "openid"),
            Headers.empty,
          )
          afterSecond <- hosts.get
          byValue <- auth.post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("refresh_token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          afterValue <- hosts.get
          aside <- cells.aside
        yield assertTrue(
          pushed.status == Status.Created,
          afterFirst.reverse == List("kz-1-mtls", "kz-2-mtls"),
          afterSecond.reverse == List("kz-1-mtls", "kz-2-mtls", "kz-2-mtls"),
          byValue.status == Status.GatewayTimeout,
          afterValue.length == 4,
          aside == Set("kz-1"),
        )
      },
      test("a native pushed request is placed only at a cell that has a pinned mutual-TLS listener") {
        val cells = topology.copy(cells = Vector(cell("kz-1", "almaty"), secured("kz-2")))
        for
          _ <- TestRandom.feedDoubles(List.fill(10)(0.0)*)
          hosts <- serve(_ => Response.json(pushedJson).status(Status.Created))
          client <- ZIO.service[Client]
          pushed <- native(client, cells).post(
            NativeAuthClient.Endpoint.PushedAuthorization,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("scope" -> "openid"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(pushed.status == Status.Created, seen == List("kz-2-mtls"))
      },
      test("a native cell answering 503 with Retry-After is serving: not set aside, not placed again") {
        val cells = table(CellTopology(Vector(secured("kz-1"), secured("kz-2")), Some("almaty"), Map.empty, Set.empty))
        for
          _ <- TestRandom.feedDoubles(List.fill(10)(0.0)*)
          hosts <- serve(_ => leaving)
          client <- ZIO.service[Client]
          auth = NativeAuthClient.Impl(client, nativeConfig, okFiles, cells)
          answer <- auth.post(
            NativeAuthClient.Endpoint.PushedAuthorization,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("scope" -> "openid"),
            Headers.empty,
          )
          seen <- hosts.get
          aside <- cells.aside
        yield assertTrue(answer.status == Status.ServiceUnavailable, seen == List("kz-1-mtls"), aside.isEmpty)
      },
      test("a native revocation answered moved is asked once at the cell named, with the same form, and that answer is returned") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-3")))
        for
          hosts <- serve(host => if host == "kz-1-mtls" then moved else Response.json("{}"))
          client <- ZIO.service[Client]
          revoked <- native(client, cells).post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-1-mtls", "kz-3-mtls"), revoked.status == Status.Ok)
      },
      test("a native revocation answered moved to a cell the edge does not know is not followed") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-3")))
        for
          hosts <- serve(_ => Response.json("""{"error":"moved","cell":"kz-9"}""").status(Status.fromInt(421)))
          client <- ZIO.service[Client]
          revoked <- native(client, cells).post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(revoked.status.code == 421, seen == List("kz-1-mtls"))
      },
      test("a native revocation answered moved to the cell just asked is not asked again") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-3")))
        for
          hosts <- serve(_ => Response.json("""{"error":"moved","cell":"kz-1"}""").status(Status.fromInt(421)))
          client <- ZIO.service[Client]
          revoked <- native(client, cells).post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(revoked.status.code == 421, seen == List("kz-1-mtls"))
      },
      test("a native value of a deleted cell goes to its heir, and a moved answer that names a deleted cell goes to its heir, once") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-3")), retired = Map("kz-0" -> "kz-1", "kz-4" -> "kz-3"))
        for
          hosts <- serve(host =>
            if host == "kz-1-mtls" then Response.json("""{"error":"moved","cell":"kz-4"}""").status(Status.fromInt(421)) else Response.json("{}"),
          )
          client <- ZIO.service[Client]
          revoked <- native(client, cells).post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-0.abc"),
            Headers.empty,
          )
          seen <- hosts.get
          unknownHosts <- serve(_ => Response.json("{}"))
          unknown <- native(client, cells).post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-9.abc"),
            Headers.empty,
          ).either
          unknownSeen <- unknownHosts.get
        yield assertTrue(seen.reverse == List("kz-1-mtls", "kz-3-mtls"), revoked.status == Status.Ok, unknownSeen.isEmpty)
      },
      test("a native revocation answered moved twice is the caller's: one replay, no chasing") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-3")))
        for
          hosts <- serve(_ => moved)
          client <- ZIO.service[Client]
          revoked <- native(client, cells).post(
            NativeAuthClient.Endpoint.Revocation,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("token" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(revoked.status.code == 421, seen.reverse == List("kz-1-mtls", "kz-3-mtls"))
      },
      test("a native value naming an unknown cell is an invalid grant with no call made, and a cell without a pinned listener is not reached") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          unknown <- native(client, topology).post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("refresh_token" -> "v1.kz-9.abc"),
            Headers.empty,
          )
          unreachable <- native(client, topology).post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("refresh_token" -> "v1.kz-1.abc"),
            Headers.empty,
          ).flip
          shut <- native(client, topology.copy(cells = Vector(secured("kz-1").copy(state = EdgeCellState.Draining))))
            .post(
              NativeAuthClient.Endpoint.PushedAuthorization,
              NativeAuthClient.Caller("app", certificateMaterial),
              form("scope" -> "openid"),
              Headers.empty,
            ).flip
          seen <- hosts.get
        yield assertTrue(
          unknown.status == Status.BadRequest,
          unknown.bodyAsString.contains("invalid_grant"),
          unreachable == NativeAuthClient.CellUnreachable("kz-1"),
          shut == CellRoutingError.NoOpenCell,
          seen.isEmpty,
        )
      },
      test("with no cell registered every native call goes to the configured listener") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          auth = native(client, CellTopology.empty)
          _ <- auth.post(
            NativeAuthClient.Endpoint.PushedAuthorization,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("scope" -> "openid"),
            Headers.empty,
          )
          _ <- auth.post(
            NativeAuthClient.Endpoint.Token,
            NativeAuthClient.Caller("app", certificateMaterial),
            form("code" -> "v1.kz-1.abc"),
            Headers.empty,
          )
          seen <- hosts.get
        yield assertTrue(seen == List("configured", "configured"))
      },
    ).provideLayer(TestClient.layer) @@ TestAspect.silentLogging,
    suite("SSOClient")(
      test("a code with a routing key is exchanged at its cell, and one without at the configured auth") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          _ <- exchange(sso, "v1.kz-3.abc")
          _ <- exchange(sso, "legacy")
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-3", "configured"))
      },
      test("a refresh token is routed the same way") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          _ <- sso.exchangeRefreshToken(RefreshToken("v1.kz-2.abc"), ClientId("web-app"), secret)
          seen <- hosts.get
        yield assertTrue(seen == List("kz-2"))
      },
      test("a value that names an unknown cell is refused before any call is made") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          error <- exchange(sso, "v1.kz-9.abc").flip
          seen <- hosts.get
        yield assertTrue(error == CellRoutingError.Unknown("kz-9"), seen.isEmpty)
      },
      test("a cell that answers moved is asked once more, at the cell it names") {
        for
          hosts <- serve(host => if host == "kz-1" then moved else Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          _ <- exchange(sso, "v1.kz-1.abc")
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-1", "kz-3"))
      },
      test("a second moved answer is the caller's: one replay, no chasing") {
        for
          hosts <- serve(_ => moved)
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          error <- exchange(sso, "v1.kz-1.abc").flip
          seen <- hosts.get
        yield assertTrue(error == SSOClient.CellMoved("kz-3"), seen.size == 2)
      },
      test("moved to a cell the edge does not know, or to the cell just asked, is not followed") {
        for
          hosts <- serve(_ => Response.json("""{"error":"moved","cell":"kz-9"}""").status(Status.fromInt(421)))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          unknown <- exchange(sso, "v1.kz-1.abc").flip
          seen <- hosts.get
        yield assertTrue(unknown == SSOClient.CellMoved("kz-9"), seen.size == 1)
      },
      test("a refresh token that names a deleted cell is exchanged at its heir, and a made-up token with an unknown prefix is an invalid grant") {
        val deleted = topology.copy(retired = Map("kz-0" -> "kz-1"))
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(deleted))
          _ <- exchange(sso, "v1.kz-0.abc")
          unknown <- sso.exchangeRefreshToken(RefreshToken("v1.kz-9.abc"), ClientId("web-app"), secret).flip
          seen <- hosts.get
        yield assertTrue(seen == List("kz-1"), unknown == SSOClient.InvalidGrant)
      },
      test(
        "a refresh token of a cell this edge leaves out for its pins is not an invalid grant: it fails as the outage it is, and nothing is called",
      ) {
        val left = CellTopology(cells = Vector.empty, region = None, retired = Map.empty, unusable = Set("kz-1"))
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(left))
          refreshed <- sso.exchangeRefreshToken(RefreshToken("v1.kz-1.abc"), ClientId("web-app"), secret).flip
          seen <- hosts.get
        yield assertTrue(refreshed == CellRoutingError.Unusable(Set("kz-1")), seen.isEmpty)
      },
      test("a token of a deleted cell whose heir answers moved is asked once more, at the cell named: routing to the heir is not a replay") {
        val deleted = topology.copy(retired = Map("kz-0" -> "kz-1"))
        for
          hosts <- serve(host => if host == "kz-1" then moved else Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(deleted))
          _ <- exchange(sso, "v1.kz-0.abc")
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-1", "kz-3"))
      },
      test("an answer that names a deleted cell is followed to its heir, once, unless that is the cell just asked") {
        val deleted = topology.copy(retired = Map("kz-0" -> "kz-3", "kz-4" -> "kz-1"))
        for
          first <- serve(host =>
            if host == "kz-1" then Response.json("""{"error":"moved","cell":"kz-0"}""").status(Status.fromInt(421)) else Response.json(tokenJson),
          )
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(deleted))
          _ <- exchange(sso, "v1.kz-1.abc")
          followed <- first.get
          second <- serve(_ => Response.json("""{"error":"moved","cell":"kz-4"}""").status(Status.fromInt(421)))
          itself <- exchange(sso, "v1.kz-1.abc").flip
          notFollowed <- second.get
        yield assertTrue(followed.reverse == List("kz-1", "kz-3"), itself == SSOClient.CellMoved("kz-4"), notFollowed == List("kz-1"))
      },
      test("a refresh token that names an unknown cell is an invalid grant, before any call") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          unknown <- sso.exchangeRefreshToken(RefreshToken("v1.kz-9.abc"), ClientId("web-app"), secret).flip
          malformed <- sso.exchangeRefreshToken(RefreshToken("v1.kz-1"), ClientId("web-app"), secret).flip
          seen <- hosts.get
        yield assertTrue(unknown == SSOClient.InvalidGrant, malformed == SSOClient.InvalidGrant, seen.isEmpty)
      },
      test("userinfo goes to the cell the token's header names, and to the configured auth when it names none") {
        for
          hosts <- serve(_ => Response.json("""{"sub":"u"}"""))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          _ <- sso.userInfo(tokenOf("kz-2"), SSOClient.TokenBinding.Unbound)
          _ <- sso.userInfo(AccessToken("opaque"), SSOClient.TokenBinding.Unbound)
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-2", "configured"))
      },
      test("a token whose header names a cell the edge does not have is unauthorized, and nothing is called") {
        for
          hosts <- serve(_ => Response.json("""{"sub":"u"}"""))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          error <- sso.userInfo(tokenOf("kz-9"), SSOClient.TokenBinding.Unbound).flip
          seen <- hosts.get
        yield assertTrue(error == SSOClient.UserInfoUnauthorized, seen.isEmpty)
      },
      test("a certificate client's call goes to the mutual-TLS listener of the cell that holds the user") {
        val cells = topology.copy(cells = Vector(secured("kz-1"), secured("kz-2")))
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, okFiles, noIdentity, table(cells))
          _ <- sso.exchangeAuthorizationCode(
            Code("v1.kz-2.abc"),
            CodeVerifier("v"),
            RedirectUri("https://app.example/cb"),
            ClientId("web-app"),
            mutualTls,
          )
          _ <- sso.userInfo(tokenOf("kz-1"), SSOClient.TokenBinding.Certificate(ClientId("web-app"), mutualTls))
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-2-mtls", "kz-1-mtls"))
      },
      test("a cell with no mutual-TLS listener refuses a certificate client rather than receive the certificate elsewhere") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, okFiles, noIdentity, table(topology))
          exchange <- sso.exchangeAuthorizationCode(
            Code("v1.kz-1.abc"),
            CodeVerifier("v"),
            RedirectUri("https://app.example/cb"),
            ClientId("web-app"),
            mutualTls,
          ).flip
          userinfo <- sso.userInfo(tokenOf("kz-1"), SSOClient.TokenBinding.Certificate(ClientId("web-app"), mutualTls)).flip
          seen <- hosts.get
        yield assertTrue(
          exchange == SSOClient.CellWithoutMutualTls(ClientId("web-app"), "kz-1"),
          userinfo == SSOClient.CellWithoutMutualTls(ClientId("web-app"), "kz-1"),
          seen.isEmpty,
        )
      },
      test("a userinfo answered moved is asked once at the cell named, with the same token, and that answer is returned") {
        for
          hosts <- serve(host => if host == "kz-1" then moved else Response.json("""{"sub":"u"}"""))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          info <- sso.userInfo(tokenOf("kz-1"), SSOClient.TokenBinding.Unbound)
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-1", "kz-3"), info.toString.contains("\"u\""))
      },
      test("the replayed userinfo carries the access token the first call carried") {
        val token = tokenOf("kz-1")
        for
          presented <- Ref.make(List.empty[(String, Option[String])])
          _ <- TestClient.addRoutes(
            Handler.fromFunctionZIO[Request](request =>
              val host = request.url.path.segments.headOption.getOrElse("")
              presented.update((host, request.rawHeader(Header.Authorization)) :: _)
                .as(if host == "kz-1" then moved else Response.json("""{"sub":"u"}""")),
            ).toRoutes,
          )
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          _ <- sso.userInfo(token, SSOClient.TokenBinding.Unbound)
          seen <- presented.get
        yield assertTrue(seen.reverse == List("kz-1" -> Some(s"Bearer $token"), "kz-3" -> Some(s"Bearer $token")))
      },
      test("a second moved answer to userinfo is the caller's: one replay, no chasing") {
        for
          hosts <- serve(_ => moved)
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          error <- sso.userInfo(tokenOf("kz-1"), SSOClient.TokenBinding.Unbound).flip
          seen <- hosts.get
        yield assertTrue(error == SSOClient.CellMoved("kz-3"), seen.reverse == List("kz-1", "kz-3"))
      },
      test("userinfo moved to a cell the edge does not know is not followed") {
        for
          hosts <- serve(_ => Response.json("""{"error":"moved","cell":"kz-9"}""").status(Status.fromInt(421)))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          error <- sso.userInfo(tokenOf("kz-1"), SSOClient.TokenBinding.Unbound).flip
          seen <- hosts.get
        yield assertTrue(error == SSOClient.CellMoved("kz-9"), seen == List("kz-1"))
      },
      test("userinfo moved to the cell just asked is not asked again") {
        for
          hosts <- serve(_ => Response.json("""{"error":"moved","cell":"kz-1"}""").status(Status.fromInt(421)))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          error <- sso.userInfo(tokenOf("kz-1"), SSOClient.TokenBinding.Unbound).flip
          seen <- hosts.get
        yield assertTrue(error == SSOClient.CellMoved("kz-1"), seen == List("kz-1"))
      },
      test("a pushed request is placed in an open cell, and replayed once when that cell says the user moved") {
        val placed = topology.copy(cells = Vector(one, two.copy(state = EdgeCellState.Closed), three.copy(state = EdgeCellState.Closed)))
        for
          hosts <- serve(host => if host == "kz-1" then moved else Response.json(pushedJson).status(Status.Created))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(placed))
          url <- sso.authorizeUri(preset, pushClient, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty)
          seen <- hosts.get
        yield assertTrue(seen.reverse == List("kz-1", "kz-3"), url.queryParams.map.get("request_uri").exists(_.nonEmpty))
      },
      test("a pushed request of a client that authenticates with a certificate is placed only at a cell that can take it") {
        val cells = topology.copy(cells = Vector(cell("kz-1", "almaty"), secured("kz-2")))
        val byCertificate = pushClient.copy(credential = mutualTls)
        for
          _ <- TestRandom.feedDoubles(List.fill(10)(0.0)*)
          hosts <- serve(_ => Response.json(pushedJson).status(Status.Created))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, okFiles, noIdentity, table(cells))
          _ <- sso.authorizeUri(preset, byCertificate, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty)
          withCertificate <- hosts.get
          _ <- sso.authorizeUri(preset, pushClient, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty)
          withSecret <- hosts.get
        yield assertTrue(withCertificate == List("kz-2-mtls"), withSecret.reverse == List("kz-2-mtls", "kz-1"))
      },
      test("a pushed request placed at a cell that did not serve is placed once at another, and that cell is left out for the window") {
        val placed = topology.copy(cells = Vector(one, two, three.copy(state = EdgeCellState.Closed)))
        val cells = table(placed)
        for
          _ <- TestRandom.feedDoubles(List.fill(10)(0.0)*)
          hosts <-
            serve(host => if host == "kz-1" then Response.status(Status.ServiceUnavailable) else Response.json(pushedJson).status(Status.Created))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, cells)
          first <- sso.authorizeUri(preset, pushClient, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty)
          afterFirst <- hosts.get
          _ <- sso.authorizeUri(preset, pushClient, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty)
          afterSecond <- hosts.get
          aside <- cells.aside
          _ <- TestClock.adjust(CellHealth.SetAsideFor + 1.second)
          lapsed <- cells.aside
          _ <- sso.authorizeUri(preset, pushClient, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty)
          afterWindow <- hosts.get
        yield assertTrue(
          first.queryParams.map.get("request_uri").exists(_.nonEmpty),
          afterFirst.reverse == List("kz-1", "kz-2"),
          // the second request is placed at the cell that answers, without trying the other
          afterSecond.reverse == List("kz-1", "kz-2", "kz-2"),
          aside == Set("kz-1"),
          lapsed.isEmpty,
          // after the window the cell is placed at again (and, answering 503 still, left out again)
          afterWindow.reverse == List("kz-1", "kz-2", "kz-2", "kz-1", "kz-2"),
        )
      },
      test("a pushed request is not placed again for an answer that is the cell's own: a 503 with Retry-After is a leaving user") {
        val placed = topology.copy(cells = Vector(one, two, three.copy(state = EdgeCellState.Closed)))
        val cells = table(placed)
        for
          _ <- TestRandom.feedDoubles(List.fill(10)(0.0)*)
          hosts <- serve(_ => leaving)
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, cells)
          error <- sso.authorizeUri(preset, pushClient, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty).flip
          seen <- hosts.get
          aside <- cells.aside
        yield assertTrue(error.getMessage.contains("503"), seen == List("kz-1"), aside.isEmpty)
      },
      test("a value routed to a cell that does not answer is not sent elsewhere, and the cell is left out of placement") {
        val cells = table(topology)
        for
          _ <- TestRandom.feedDoubles(List.fill(10)(0.0)*)
          hosts <- serve(host =>
            if host == "kz-1" then Response.json("""{"error":"server_error"}""").status(Status.BadGateway) else Response.json(tokenJson),
          )
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, cells)
          error <- exchange(sso, "v1.kz-1.abc").flip
          seen <- hosts.get
          aside <- cells.aside
        yield assertTrue(error.getMessage.contains("502"), seen == List("kz-1"), aside == Set("kz-1"))
      },
      test("a pushed request with no cell open is refused and not sent to the configured auth") {
        val shut = topology.copy(cells = Vector(one.copy(state = EdgeCellState.Draining), two.copy(state = EdgeCellState.Closed)))
        for
          hosts <- serve(_ => Response.json(pushedJson).status(Status.Created))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(shut))
          error <- sso.authorizeUri(preset, pushClient, "challenge", State.fromBytes(Array.fill(16)(1.toByte)), Map.empty).flip
          seen <- hosts.get
        yield assertTrue(error == CellRoutingError.NoOpenCell, seen.isEmpty)
      },
      test("a 421 that names no cell is a failure, not an answer handed on") {
        for
          hosts <- serve(_ => Response.text("misdirected").status(Status.fromInt(421)))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, table(topology))
          error <- exchange(sso, "v1.kz-1.abc").flip
          seen <- hosts.get
        yield assertTrue(error.getMessage.contains("421"), seen == List("kz-1"))
      },
      test("an installation with no cell registered reaches the configured auth for every value") {
        for
          hosts <- serve(_ => Response.json(tokenJson))
          client <- ZIO.service[Client]
          sso = SSOClient.Impl(client, config, files, noIdentity, CellTable.empty)
          _ <- exchange(sso, "v1.kz-1.abc")
          seen <- hosts.get
        yield assertTrue(seen == List("configured"))
      },
    ).provideLayer(TestClient.layer) @@ TestAspect.silentLogging,
  )
