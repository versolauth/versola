package versola.edge.nativeapp

import versola.edge.model.EdgeId
import versola.edge.{CellTable, ClientCertificateFiles, EdgeConfig}
import versola.util.{PrivateClientCertificate, PrivateKeyUtil, Secret, TestCertificates}
import zio.*
import zio.http.*
import zio.http.netty.NettyConfig
import zio.test.*

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.security.KeyPairGenerator
import java.security.cert.Certificate

/** [[NativeAuthClient.Impl]] against a real TLS listener shaped like auth's mutual-TLS one: it
  * demands a client certificate, trusts the CA that issued the client's, and notes what each
  * request showed it. The listener's own certificate is pinned, not its CA. */
object NativeAuthClientHandshakeSpec extends ZIOSpecDefault:

  private val MobileApp = "mobile-app"
  private val Proof = "device-proof"
  private val OversizeBytes = 1024 * 1024 + 1
  private val OversizePrefix = "/oversize"
  private val CookiePrefix = "/cookie"

  private val clientCa = TestCertificates.generate(subject = "CN=device-ca", ca = true)
  private val clientCertificate = TestCertificates.generate(subject = "CN=mobile-app", issuer = Some(clientCa))
  private val strangerCertificate = TestCertificates.generate(subject = "CN=stranger")
  private val serverCertificate = TestCertificates.generate(subject = "CN=localhost", dnsName = Some("localhost"))

  /** What the listener saw of one request. */
  private final case class Seen(
      method: Method,
      path: String,
      certificate: Option[Certificate],
      contentType: Option[String],
      body: String,
      proof: Option[String],
  )

  private final case class Listening(port: Int, seen: Ref[List[Seen]], directory: Path, serverPin: Path)

  private def write(directory: Path, name: String, content: String): Task[Path] =
    ZIO.attemptBlocking(Files.write(directory.resolve(name), content.getBytes(StandardCharsets.UTF_8)).nn)

  private val tempDirectory: ZIO[Scope, Throwable, Path] =
    ZIO.acquireRelease(ZIO.attemptBlocking(Files.createTempDirectory("native-handshake").nn))(directory =>
      ZIO.attemptBlocking:
        Files.list(directory).nn.forEach(Files.deleteIfExists(_))
        Files.deleteIfExists(directory)
      .ignoreLogged,
    )

  private def answer(request: Request): Response =
    val path = request.path.encode
    if path.startsWith(OversizePrefix) then Response.text("x" * OversizeBytes)
    else if path.startsWith(CookiePrefix) then
      Response.ok.addHeader(Header.Custom("Set-Cookie", "session=1")).addHeader(Header.Custom("Location", "https://elsewhere.example/"))
    else
      Response.json("""{"error":"use_dpop_nonce"}""")
        .status(Status.BadRequest)
        .addHeader(Header.Custom("DPoP-Nonce", "nonce-1"))
        .addHeader(Header.CacheControl.NoStore)

  private val listener: ZIO[Scope, Throwable, Listening] =
    for
      directory <- tempDirectory
      certificate <- write(directory, "server.crt", serverCertificate.certificatePem)
      key <- write(directory, "server.key", serverCertificate.privateKeyPem)
      anchors <- write(directory, "client-ca.pem", clientCa.certificatePem)
      seen <- Ref.make(List.empty[Seen])
      config = Server.Config.default.onAnyOpenPort.ssl(
        SSLConfig.fromFile(
          behaviour = SSLConfig.HttpBehaviour.Fail,
          certPath = certificate.toString,
          keyPath = key.toString,
          clientAuth = Some(ClientAuth.Required),
          trustCertCollectionPath = Some(anchors.toString),
          includeClientCert = true,
        ),
      )
      environment <- (ZLayer.succeed(config) ++ ZLayer.succeed(NettyConfig.default) >>> Server.customized).build
      routes = Handler.fromFunctionZIO[Request]: request =>
        request.body.asString.flatMap: body =>
          seen
            .update(_ :+ Seen(
              request.method,
              request.path.encode,
              request.remoteCertificate,
              request.rawHeader("Content-Type"),
              body,
              request.rawHeader("DPoP"),
            ))
            .as(answer(request))
      .toRoutes.handleError(_ => Response.status(Status.InternalServerError))
      port <- Server.install(routes).provideEnvironment(environment)
    yield Listening(port, seen, directory, certificate)

  private val rsaKey =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair().getPrivate.nn

  private def url(address: String): URL =
    URL.decode(address).fold(error => throw IllegalArgumentException(s"bad test url $address", error), identity)

  private def edgeConfig(listening: Listening, pins: Set[String], pathPrefix: String = "", host: String = "localhost"): EdgeConfig =
    val bytes32 = Secret.Bytes32(Array.fill(32)(1.toByte))
    EdgeConfig(
      id = EdgeId("edge-1"),
      keyId = "edge-key",
      privateKey = rsaKey,
      security = EdgeConfig.Security(
        tokenEncryption = EdgeConfig.Security.TokenEncryption(bytes32),
        edgeSessions = EdgeConfig.Security.EdgeSessions(bytes32, 1.hour),
      ),
      central = EdgeConfig.CentralConfig(url = url("https://central.example")),
      versolaUrl = url("https://idp.example"),
      edgeUrl = url("https://edge.example"),
      configurationCacheRefreshInterval = 5.minutes,
      native = Some(
        EdgeConfig.Native(
          authMutualTlsUrl = url(s"https://$host:${listening.port}$pathPrefix"),
          authMutualTlsExternalUrl = None,
          trustedCertificates = pins,
          blobKey = bytes32,
          blobTtl = 10.minutes,
          authIssuer = None,
        ),
      ),
    )

  private def callerWith(generated: TestCertificates.Generated): NativeAuthClient.Caller =
    NativeAuthClient.Caller(
      clientId = MobileApp,
      certificate = PrivateClientCertificate(generated.bundle).material.fold(reason => throw IllegalStateException(reason), identity),
    )

  private def form(fields: (String, String)*) = Form(fields.map((name, value) => FormField.simpleField(name, value))*)

  /** A client over the listener, built in the caller's scope. */
  private def authClient(
      listening: Listening,
      pins: Set[String],
      pathPrefix: String = "",
      host: String = "localhost",
  ): ZIO[Scope, Throwable, NativeAuthClient] =
    for
      files <- ClientCertificateFiles.live.build.map(_.get[ClientCertificateFiles])
      http <- Client.default.build.map(_.get[Client])
    yield NativeAuthClient.Impl(http, edgeConfig(listening, pins, pathPrefix, host), files, CellTable.empty)

  private def secured[A](use: Listening => ZIO[Scope, Throwable, A]) = ZIO.scoped(listener.flatMap(use))

  def spec = suite("NativeAuthClient over mutual TLS")(
    test("a token call presents the synced certificate, names the client and relays what auth answered without its framing") {
      secured: listening =>
        for
          client <- authClient(listening, Set(listening.serverPin.toString))
          relayed <- client.post(
            NativeAuthClient.Endpoint.Token,
            callerWith(clientCertificate),
            form("grant_type" -> "refresh_token", "refresh_token" -> "rt"),
            Headers(Header.Custom("DPoP", Proof)),
          )
          seen <- listening.seen.get
          response = relayed.toResponse
        yield assertTrue(
          seen.size == 1,
          seen.head.method == Method.POST,
          seen.head.path == "/token",
          seen.head.contentType.contains("application/x-www-form-urlencoded"),
          seen.head.certificate.exists(_.getEncoded.sameElements(clientCertificate.certificate.getEncoded)),
          seen.head.body == "grant_type=refresh_token&refresh_token=rt&client_id=mobile-app",
          seen.head.proof.contains(Proof),
          relayed.status == Status.BadRequest,
          relayed.bodyAsString == """{"error":"use_dpop_nonce"}""",
          response.rawHeader("DPoP-Nonce").contains("nonce-1"),
          response.rawHeader("Content-Length").isEmpty,
        )
    },
    test("a pushed request sends no device header, and a revocation goes to /revoke") {
      secured: listening =>
        for
          client <- authClient(listening, Set(listening.serverPin.toString))
          _ <- client.post(NativeAuthClient.Endpoint.PushedAuthorization, callerWith(clientCertificate), form("scope" -> "openid"), Headers.empty)
          _ <- client.post(
            NativeAuthClient.Endpoint.Revocation,
            callerWith(clientCertificate),
            form("token" -> "rt"),
            Headers(Header.Custom("DPoP", Proof)),
          )
          seen <- listening.seen.get
        yield assertTrue(seen.map(_.path) == List("/par", "/revoke"), seen.head.proof.isEmpty, seen(1).proof.contains(Proof))
    },
    test("a client_id the form already carries is not added a second time") {
      secured: listening =>
        for
          client <- authClient(listening, Set(listening.serverPin.toString))
          _ <- client.post(
            NativeAuthClient.Endpoint.PushedAuthorization,
            callerWith(clientCertificate),
            form("client_id" -> MobileApp, "scope" -> "openid"),
            Headers.empty,
          )
          seen <- listening.seen.get
        yield assertTrue(seen.head.body == "client_id=mobile-app&scope=openid")
    },
    test("a listener whose certificate is not the pin is not spoken to") {
      secured: listening =>
        for
          other <- write(listening.directory, "other.crt", TestCertificates.generate(subject = "CN=impostor").certificatePem)
          client <- authClient(listening, Set(other.toString))
          outcome <-
            client.post(NativeAuthClient.Endpoint.PushedAuthorization, callerWith(clientCertificate), form("scope" -> "openid"), Headers.empty).exit
          seen <- listening.seen.get
        yield assertTrue(outcome.isFailure, seen.isEmpty)
    },
    // The rotation window: the outgoing pin and the incoming one are both published, and a peer
    // matching any entry is accepted.
    test("accepts the listener when its certificate is any one of several pins") {
      secured: listening =>
        for
          other <- write(listening.directory, "outgoing.crt", TestCertificates.generate(subject = "CN=outgoing").certificatePem)
          client <- authClient(listening, Set(other.toString, listening.serverPin.toString))
          relayed <-
            client.post(NativeAuthClient.Endpoint.PushedAuthorization, callerWith(clientCertificate), form("scope" -> "openid"), Headers.empty)
        yield assertTrue(relayed.status == Status.BadRequest)
    },
    test("a pinned listener whose certificate does not name the host dialled is not spoken to") {
      secured: listening =>
        for
          pins = Set(listening.serverPin.toString)
          named <- authClient(listening, pins, host = "localhost")
          unnamed <- authClient(listening, pins, host = "127.0.0.1")
          reached <-
            named.post(NativeAuthClient.Endpoint.PushedAuthorization, callerWith(clientCertificate), form("scope" -> "openid"), Headers.empty)
          refused <-
            unnamed.post(NativeAuthClient.Endpoint.PushedAuthorization, callerWith(clientCertificate), form("scope" -> "openid"), Headers.empty).exit
          seen <- listening.seen.get
        yield assertTrue(reached.status == Status.BadRequest, refused.isFailure, seen.size == 1)
    },
    test("a client certificate the listener's CA never issued does not complete a call") {
      secured: listening =>
        for
          client <- authClient(listening, Set(listening.serverPin.toString))
          outcome <-
            client.post(NativeAuthClient.Endpoint.PushedAuthorization, callerWith(strangerCertificate), form("scope" -> "openid"), Headers.empty).exit
          seen <- listening.seen.get
        yield assertTrue(outcome.isFailure, seen.isEmpty)
    },
    test("a cookie or redirect auth sends never reaches the device") {
      secured: listening =>
        for
          client <- authClient(listening, Set(listening.serverPin.toString), CookiePrefix)
          relayed <- client.post(NativeAuthClient.Endpoint.Revocation, callerWith(clientCertificate), form("token" -> "rt"), Headers.empty)
          response = relayed.toResponse
        yield assertTrue(
          relayed.headers.get("Set-Cookie").isDefined,
          response.rawHeader("Set-Cookie").isEmpty,
          response.rawHeader("Location").isEmpty,
        )
    },
    test("an answer over one mebibyte is buffered whole and relayed") {
      secured: listening =>
        for
          client <- authClient(listening, Set(listening.serverPin.toString), OversizePrefix)
          relayed <- client.post(NativeAuthClient.Endpoint.Token, callerWith(clientCertificate), form("grant_type" -> "refresh_token"), Headers.empty)
        yield assertTrue(relayed.body.size == OversizeBytes)
    },
    test("a caller printed by accident does not show its private key") {
      val printed = callerWith(clientCertificate).toString
      assertTrue(printed.contains(MobileApp), !printed.contains("PRIVATE KEY"))
    },
    test("without a native block there is nothing to call") {
      secured: listening =>
        for
          http <- Client.default.build.map(_.get[Client])
          files <- ClientCertificateFiles.live.build.map(_.get[ClientCertificateFiles])
          bare = edgeConfig(listening, Set.empty).copy(native = None)
          client = NativeAuthClient.Impl(http, bare, files, CellTable.empty)
          outcome <-
            client.post(NativeAuthClient.Endpoint.PushedAuthorization, callerWith(clientCertificate), form("scope" -> "openid"), Headers.empty).exit
        yield assertTrue(outcome.causeOption.flatMap(_.failureOption).contains(NativeAuthClient.NotConfigured))
    },
  ) @@ TestAspect.sequential @@ TestAspect.withLiveClock @@ TestAspect.silentLogging
