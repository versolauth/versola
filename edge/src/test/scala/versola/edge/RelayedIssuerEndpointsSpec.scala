package versola.edge

import io.opentelemetry.api
import versola.edge.model.EdgeId
import versola.util.{ClientAnchorTrust, ClientCertField, PrivateClientCertificate, Secret, TestCertificates}
import zio.*
import zio.http.*
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.net.InetAddress
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate

/** The issuer's endpoints on edge's mutual-TLS listener (served where `mutual-tls.issuer-trusted-certificates` is set): whose certificate is relayed, where to and with
  * what, and what a client is answered when it is not. */
object RelayedIssuerEndpointsSpec extends ZIOSpecDefault:

  private def url(value: String) = URL.decode(value).toOption.get

  /** A cell with a mutual-TLS listener and pins, unless `mtls` says otherwise. The first path segment of each address names it. */
  private def cell(id: String, mtls: Boolean = true, state: EdgeCellState = EdgeCellState.Open, weight: Int = 100) =
    EdgeCell(
      id = id,
      regionId = "almaty",
      partitionId = "kz",
      internalUrl = url(s"http://auth.internal:9003/plain-$id"),
      serviceUrl = url(s"http://auth.internal:9007/service-$id"),
      mtlsUrl = Option.when(mtls)(url(s"https://auth.internal:9058/$id")),
      trust = Option.when(mtls)(ClientSSLConfig.Default),
      state = state,
      weight = weight,
    )

  private def cells(values: EdgeCell*) = CellTopology(values.toVector, region = None, retired = Map.empty, unusable = Set.empty)

  private val clientCa = TestCertificates.generate(subject = "CN=client-ca", ca = true)
  private val client = TestCertificates.generate(subject = "CN=a-client", issuer = Some(clientCa)).certificate
  // accepted by the listener's handshake for `/resources`, but no client of the issuer
  private val resourceCaller = TestCertificates.generate(subject = "CN=a-resource-caller").certificate
  private val oversized = TestCertificates.generate(
    subject = "CN=a-large-client",
    issuer = Some(clientCa),
    uris = (1 to 200).toList.map(n => s"urn:example:${"x" * 40}:$n"),
  ).certificate
  private val edgeOwn = TestCertificates.generate(subject = "CN=edge-1")

  private val keyPair =
    val generator = KeyPairGenerator.getInstance("RSA").nn
    generator.initialize(2048)
    generator.generateKeyPair().nn

  private def config(mode: EdgeMode = EdgeMode.FirstParty, endpoints: Boolean = true) = EdgeConfig(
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
    mutualTls = Some(
      EdgeConfig.MutualTls(
        certificate = "/listener.crt",
        privateKey = "/listener.key",
        trustedCertificates = "/anchors.pem",
        externalUrl = url("https://mtls.idp.example"),
        issuerTrustedCertificates = Option.when(endpoints)("/client-cas.pem"),
      ),
    ),
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](Tracing.live(logAnnotated = false), OpenTelemetry.contextZIO, ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")))

  private def table(value: CellTopology, health: CellHealthBook): CellTable = new CellTable:
    override def current = ZIO.succeed(value)
    override def refreshNow = ZIO.unit
    override def aside = health.aside
    override def didNotServe(cell: String) = health.didNotServe(cell)
    override def placementMoved(from: String) = health.placementMoved(from)

  private val anchors: Task[ClientAnchorTrust] =
    ZIO.attempt {
      val file = Files.createTempFile("issuer-anchors", ".pem")
      Files.writeString(file, clientCa.certificatePem)
      file.toString
    }.flatMap(path => ClientAnchorTrust.make(anchorsPath = path, edgeIssuersPath = None, intermediatesPath = None, requireClientAnchor = true))

  private val files: ClientCertificateFiles = _ => ZIO.succeed(ClientSSLCertConfig.FromClientCertFile("/edge.crt", "/edge.key"))

  private def identity(held: Boolean): EdgeIdentity = new EdgeIdentity:
    override def certificate =
      ZIO.succeed(Option.when(held)(PrivateClientCertificate.Material(edgeOwn.certificatePem, edgeOwn.privateKeyPem, edgeOwn.certificate)))

  private case class Front(seen: Ref[List[Request]], call: Request => UIO[Response], aside: UIO[Set[String]]):
    /** The cells asked, oldest first, by the first path segment of the address the request went to. */
    def asked: UIO[List[String]] = seen.get.map(_.reverse.map(_.url.path.segments.headOption.getOrElse("")))
    def sent: UIO[List[Request]] = seen.get.map(_.reverse)

  private def front(
      topology: CellTopology,
      mode: EdgeMode = EdgeMode.FirstParty,
      endpoints: Boolean = true,
      edgeHoldsCertificate: Boolean = true,
  )(answer: String => Response) =
    for
      seen <- Ref.make(List.empty[Request])
      _ <- TestClient.addRoutes(
        Handler.fromFunctionZIO[Request](request => seen.update(request :: _).as(answer(request.url.path.segments.headOption.getOrElse("")))).toRoutes,
      )
      httpClient <- ZIO.service[Client]
      tracing <- tracingLayer.build
      edgeConfig = config(mode, endpoints)
      upstream <- (ZLayer.succeed[Client](httpClient) ++ ZLayer.succeed(edgeConfig) >>> IssuerFront.upstreamWith(_ => ClientSSLConfig.Default)).build
      trusted <- anchors
      relay = ClientCertificateRelay.Impl(trusted, configured = None, identity(edgeHoldsCertificate), files)
      health = TestCellHealth.book()
      environment = ZEnvironment[CellTable](table(topology, health)) ++ upstream ++ ZEnvironment[EdgeConfig](edgeConfig) ++ tracing ++
        ZEnvironment[ClientCertificateRelay](relay)
      call = (request: Request) =>
        IssuerEndpoints.relayedRoutes.sandbox.runZIO(request).provideEnvironment(environment ++ ZEnvironment(Scope.global))
    yield Front(seen, call, health.aside)

  private val ok = (cell: String) => Response.text(cell)
  private def moved(to: String) = Response.json(s"""{"error":"moved","cell":"$to"}""").status(Status.MisdirectedRequest)
  private val relayRefused = Response.json("""{"error":"relay_refused"}""").status(Status.ServiceUnavailable)

  private def rolls = TestRandom.feedDoubles(List.fill(20)(0.0)*)

  private val FormHeader = Header.ContentType(MediaType.application.`x-www-form-urlencoded`)

  private def post(path: String, body: String, session: Option[X509Certificate]): Request =
    Request.post(url(s"https://mtls.idp.example$path"), Body.fromString(body)).addHeader(FormHeader)
      .copy(remoteCertificate = session, remoteAddress = Some(InetAddress.getByName("203.0.113.7")))

  private def token(session: Option[X509Certificate] = Some(client), body: String = "grant_type=client_credentials") =
    post("/token", body, session)

  private def userinfo(session: Option[X509Certificate]) =
    Request.get(url("https://mtls.idp.example/userinfo")).addHeader(Header.Custom("Authorization", "Bearer opaque"))
      .copy(remoteCertificate = session, remoteAddress = Some(InetAddress.getByName("203.0.113.7")))

  private def unavailable(response: Response, body: String) =
    assertTrue(
      response.status == Status.ServiceUnavailable,
      body == """{"error":"temporarily_unavailable"}""",
      response.rawHeader("Retry-After").isDefined,
      response.rawHeader("Cache-Control").contains("no-store"),
    )

  def spec = suite("IssuerEndpoints.relayedRoutes")(
    suite("what is relayed and where")(
      test("the request goes to the cell's mutual-TLS listener under /relayed, with the certificate of the session and nothing a client wrote") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1")))(ok)
          request = token()
            .addHeader(Header.Custom(ClientCertField.Name, ClientCertField.render(resourceCaller)))
            .addHeader(Header.Custom(ClientCertField.ChainName, ClientCertField.render(clientCa.certificate)))
            .addHeader(Header.Custom("ssl-client-cert", "anything"))
            .addHeader(Header.Custom("X-Forwarded-For", "198.51.100.1"))
            .addHeader(Header.Custom("X-Real-IP", "198.51.100.1"))
            .addHeader(Header.Custom("DPoP", "proof"))
          response <- edge.call(request)
          sent <- edge.sent
          only = sent.head
        yield assertTrue(
          response.status == Status.Ok,
          sent.size == 1,
          only.url.path.encode == "/kz-1/relayed/token",
          only.headers.toList.filter(_.headerName.equalsIgnoreCase(ClientCertField.Name)).map(_.renderedValue) ==
            List(ClientCertField.render(client)),
          only.rawHeader(ClientCertField.ChainName).isEmpty,
          only.rawHeader("ssl-client-cert").isEmpty,
          only.rawHeader("X-Real-IP").contains("203.0.113.7"),
          only.rawHeader("X-Forwarded-For").contains("203.0.113.7"),
          only.headers.toList.filter(_.headerName.equalsIgnoreCase("dpop")).map(_.renderedValue) == List("proof"),
          response.rawHeader("Cache-Control").exists(_.contains("no-store")),
        )
      },
      test("a request that names no cell is placed only among the cells that have a mutual-TLS listener") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1", mtls = false), cell("kz-2")))(ok)
          response <- edge.call(token())
          asked <- edge.asked
        yield assertTrue(response.status == Status.Ok, asked == List("kz-2"))
      },
      test("when no cell has one the client is asked to come back, and the certificate goes nowhere") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1", mtls = false)))(ok)
          response <- edge.call(token())
          body <- response.body.asString
          asked <- edge.asked
        yield unavailable(response, body) && assertTrue(asked.isEmpty)
      },
      test("a token that names a cell without a mutual-TLS listener is not sent to its plain address") {
        val named = s"${java.util.Base64.getUrlEncoder.withoutPadding.encodeToString("""{"alg":"RS256","cell":"kz-1"}""".getBytes)}.e30.c2ln"
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1", mtls = false), cell("kz-2")))(ok)
          response <- edge.call(post("/introspect", s"token=$named", Some(client)))
          body <- response.body.asString
          asked <- edge.asked
          aside <- edge.aside
        yield unavailable(response, body) && assertTrue(asked.isEmpty, aside.isEmpty)
      },
      test("an edge that holds no certificate of its own relays nothing, and no cell is blamed for it") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1")), edgeHoldsCertificate = false)(ok)
          response <- edge.call(token())
          body <- response.body.asString
          asked <- edge.asked
          aside <- edge.aside
        yield unavailable(response, body) && assertTrue(asked.isEmpty, aside.isEmpty)
      },
      test("a `421 moved` is followed with the same certificate, and never handed to the client") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1"), cell("kz-2", weight = 0)))(id => if id == "kz-1" then moved("kz-2") else ok(id))
          response <- edge.call(token())
          sent <- edge.sent
        yield assertTrue(
          response.status == Status.Ok,
          sent.map(_.url.path.encode) == List("/kz-1/relayed/token", "/kz-2/relayed/token"),
          sent.forall(_.rawHeader(ClientCertField.Name).contains(ClientCertField.render(client))),
        )
      },
    ),
    suite("whose certificate is relayed")(
      test("a certificate the issuer's anchors do not lead to fails client authentication here, and no cell is asked") {
        for
          edge <- front(cells(cell("kz-1")))(ok)
          response <- edge.call(token(session = Some(resourceCaller)))
          body <- response.body.asString
          asked <- edge.asked
        yield assertTrue(
          response.status == Status.Unauthorized,
          body == """{"error":"invalid_client","error_description":"Client authentication failed"}""",
          response.rawHeader("Cache-Control").contains("no-store"),
          asked.isEmpty,
        )
      },
      test("on /userinfo the same refusal is an invalid token") {
        for
          edge <- front(cells(cell("kz-1")))(ok)
          response <- edge.call(userinfo(Some(resourceCaller)))
          asked <- edge.asked
        yield assertTrue(
          response.status == Status.Unauthorized,
          response.rawHeader("WWW-Authenticate").exists(_.contains("""error="invalid_token"""")),
          asked.isEmpty,
        )
      },
      test("a request with no certificate on the connection is refused the same way, whatever field it carries") {
        for
          edge <- front(cells(cell("kz-1")))(ok)
          response <- edge.call(token(session = None).addHeader(Header.Custom(ClientCertField.Name, ClientCertField.render(client))))
          asked <- edge.asked
        yield assertTrue(response.status == Status.Unauthorized, asked.isEmpty)
      },
      test("a certificate too large for the field is refused as a bad request and not relayed") {
        for
          edge <- front(cells(cell("kz-1")))(ok)
          response <- edge.call(token(session = Some(oversized)))
          body <- response.body.asString
          asked <- edge.asked
        yield assertTrue(
          oversized.getEncoded.length > ClientCertField.MaxDerBytes,
          response.status == Status.BadRequest,
          body.contains(""""error":"invalid_request""""),
          asked.isEmpty,
        )
      },
    ),
    suite("a cell that does not take this edge's relaying")(
      test("`relay_refused` is not the client's fault: the client is asked to come back and never sees the code") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1")))(_ => relayRefused)
          response <- edge.call(token())
          body <- response.body.asString
          aside <- edge.aside
        yield unavailable(response, body) && assertTrue(aside.isEmpty)
      },
      test("so is a cell with no such path (an older build, or relaying off)") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1")))(_ => Response.notFound)
          response <- edge.call(userinfo(Some(client)))
          body <- response.body.asString
          aside <- edge.aside
        yield unavailable(response, body) && assertTrue(aside.isEmpty)
      },
      test("a pushed request the cell refused to take from this edge is placed at another cell, once") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1"), cell("kz-2"), cell("kz-3", mtls = false)))(id => if id == "kz-1" then relayRefused else ok(id))
          response <- edge.call(post("/par", "client_id=a", Some(client)))
          asked <- edge.asked
        yield assertTrue(response.status == Status.Created || response.status == Status.Ok, asked == List("kz-1", "kz-2"))
      },
      test("a token request is not sent to another cell after such a refusal") {
        for
          _ <- rolls
          edge <- front(cells(cell("kz-1"), cell("kz-2")))(id => if id == "kz-1" then relayRefused else ok(id))
          response <- edge.call(token())
          asked <- edge.asked
        yield assertTrue(response.status == Status.ServiceUnavailable, asked == List("kz-1"))
      },
      test("any other answer of the cell is the client's to see: its own 401 and its own 503") {
        val busy =
          Response.json("""{"error":"temporarily_unavailable"}""").status(Status.ServiceUnavailable).addHeader(Header.Custom("Retry-After", "30"))
        for
          _ <- rolls
          refusing <- front(cells(cell("kz-1")))(_ => Response.json("""{"error":"invalid_client"}""").status(Status.Unauthorized))
          unauthorized <- refusing.call(token())
          unauthorizedBody <- unauthorized.body.asString
          loaded <- front(cells(cell("kz-1")))(_ => busy)
          unavailable <- loaded.call(token())
        yield assertTrue(
          unauthorized.status == Status.Unauthorized,
          unauthorizedBody == """{"error":"invalid_client"}""",
          unavailable.status == Status.ServiceUnavailable,
          unavailable.rawHeader("Retry-After").contains("30"),
        )
      },
    ),
    suite("where the endpoints are not served")(
      test("an edge without `mutual-tls.issuer-trusted-certificates` has no such path, and neither has a partner's edge") {
        for
          off <- front(cells(cell("kz-1")), endpoints = false)(ok)
          partner <- front(cells(cell("kz-1")), mode = EdgeMode.Partner)(ok)
          first <- off.call(token())
          second <- partner.call(token())
          askedOff <- off.asked
          askedPartner <- partner.asked
        yield assertTrue(first.status == Status.NotFound, second.status == Status.NotFound, askedOff.isEmpty, askedPartner.isEmpty)
      },
    ),
  ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging
