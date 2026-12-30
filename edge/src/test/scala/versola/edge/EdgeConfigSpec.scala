package versola.edge

import versola.edge.model.EdgeId
import versola.util.{PrivateKeyUtil, Secret, SecretConfig, TestCertificates}
import zio.*
import zio.config.magnolia.{DeriveConfig, deriveConfig}
import zio.config.typesafe.TypesafeConfigProvider
import zio.http.URL
import zio.test.*

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.security.KeyPairGenerator
import java.util.Base64

/** Pure config-parsing tests for EdgeConfig, mirroring PostgresConfigSpec's
  * pattern: a kebab-case [[zio.ConfigProvider]] over a raw HOCON string,
  * loaded via `deriveConfig[EdgeConfig]` — the same mechanism
  * `VersolaApp.parseConfig` uses in production.
  *
  * The `DeriveConfig` givens below duplicate what `PostgresEdgeApp` defines
  * for the running app. They can't be reused directly: `PostgresEdgeApp`
  * lives in a downstream subproject (`edge/implementations/postgres`) that
  * depends on this one, not the other way around.
  */
object EdgeConfigSpec extends ZIOSpecDefault:

  private given DeriveConfig[EdgeId] = DeriveConfig[String].map(EdgeId(_))

  private given DeriveConfig[Secret] = DeriveConfig[String]
    .mapOrFail(SecretConfig.secret)

  private given DeriveConfig[Secret.Bytes32] = DeriveConfig[String]
    .mapOrFail(SecretConfig.fixedLength(Secret.Bytes32))

  private given DeriveConfig[URL] = DeriveConfig[String]
    .mapOrFail(URL.decode(_).left.map(ex => zio.Config.Error.InvalidData(message = ex.getMessage)))

  private given DeriveConfig[java.security.PrivateKey] = DeriveConfig[String]
    .mapOrFail(SecretConfig.rsaPrivateKey)

  private val edgeConfigDescriptor = deriveConfig[EdgeConfig]

  // A throwaway RSA-2048 key, generated fresh per test run — its value
  // doesn't matter, EdgeConfig just needs something PrivateKeyUtil.parse
  // accepts.
  private val privateKeyB64: String =
    val kpg = KeyPairGenerator.getInstance("RSA")
    kpg.initialize(2048)
    Base64.getEncoder.encodeToString(kpg.generateKeyPair().getPrivate.getEncoded)

  // Also throwaway — Secret.Bytes32 just needs 32 raw bytes, base64url-encoded.
  private val secret32 = Base64.getUrlEncoder.withoutPadding.encodeToString(Array.fill(32)(7.toByte))

  private def hocon(includeInternalUrl: Boolean, dpopBlock: String = "", modeLine: String = ""): String =
    val internalLine = if includeInternalUrl then """versola-internal-url = "http://auth:8080"""" else ""
    s"""id = "edge-default"
       |key-id = "test-key"
       |private-key = \"\"\"$privateKeyB64\"\"\"
       |security {
       |  token-encryption {
       |    key = "$secret32"
       |  }
       |  edge-sessions {
       |    secret = "$secret32"
       |    ttl = 30 days
       |  }
       |}
       |central {
       |  url = "http://central:8090"
       |}
       |versola-url = "http://localhost:8080"
       |edge-url = "http://edge:8095"
       |configuration-cache-refresh-interval = 5 minutes
       |$internalLine
       |$dpopBlock
       |$modeLine
       |""".stripMargin

  /** Central's own leaf certificate, written once: what `central.mutual-tls` pins, which every
    * validated config needs since central is reachable over nothing else. */
  private val centralLeafPath: Path =
    val path = Files.createTempFile("edge-config-spec-central", ".pem").nn
    path.toFile.nn.deleteOnExit()
    Files.write(path, TestCertificates.generate(subject = "CN=central.internal,O=Versola,C=KZ").certificatePem.getBytes(StandardCharsets.UTF_8))
    path

  private def centralMutualTls(trusted: Path*) = EdgeConfig.CentralMutualTls(
    certificate = Some("/edge/central-client.crt"),
    privateKey = Some("/edge/central-client.key"),
    trustedCertificates = trusted.map(_.toString).toSet,
  )

  private def baseConfig(trustPath: Option[Path]): EdgeConfig = EdgeConfig(
    id = EdgeId("edge-default"),
    keyId = "test-key",
    privateKey = PrivateKeyUtil.parse(privateKeyB64, "RSA").toOption.get,
    security = EdgeConfig.Security(
      tokenEncryption = EdgeConfig.Security.TokenEncryption(Secret.Bytes32.fromBase64Url(secret32).toOption.get),
      edgeSessions = EdgeConfig.Security.EdgeSessions(Secret.Bytes32.fromBase64Url(secret32).toOption.get, 30.days),
    ),
    central = EdgeConfig.CentralConfig(
      url = URL.decode("https://central:8093").toOption.get,
      mutualTls = Some(centralMutualTls(centralLeafPath)),
    ),
    versolaUrl = URL.decode("http://localhost:8080").toOption.get,
    versolaInternalTrustedCertificates = trustPath.map(_.toString).toSet,
    edgeUrl = URL.decode("http://edge:8095").toOption.get,
    configurationCacheRefreshInterval = 5.minutes,
    dpop = Some(EdgeConfig.Dpop.default(Secret.Bytes32.fromBase64Url(secret32).toOption.get)),
  )

  /** A partner edge as it validates: the certificate comes from central (no static one in `mutual-tls`) and there is no internal secret. */
  private def partnerConfig: EdgeConfig =
    val base = baseConfig(None)
    base.copy(
      mode = EdgeMode.Partner,
      central = base.central.copy(
        mutualTls = base.central.mutualTls.map(_.copy(certificate = None, privateKey = None)),
        identity = Some(EdgeConfig.CentralIdentity(directory = "/var/lib/edge/identity", group = "acme", enrollment = None)),
      ),
    )

  private val blobKey = Secret.Bytes32.fromBase64Url(secret32).toOption.get

  private def nativeConfig(pins: String*) = EdgeConfig.Native(
    authMutualTlsUrl = URL.decode("https://auth:8083").toOption.get,
    authMutualTlsExternalUrl = None,
    trustedCertificates = pins.toSet,
    blobKey = blobKey,
    blobTtl = 10.minutes,
    authIssuer = None,
  )

  private def validate(config: EdgeConfig) = ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(config) >>> EdgeConfig.validated)

  private def parse(hoconText: String) = TypesafeConfigProvider.fromHoconString(hoconText).kebabCase.load(edgeConfigDescriptor)

  private def caCertificate(name: String) = TestCertificates.generate(subject = s"CN=$name,O=Versola,C=KZ", ca = true)

  private def leafCertificate(name: String) = TestCertificates.generate(subject = s"CN=$name,O=Versola,C=KZ")

  private def writeCertificate(directory: Path, name: String, pem: String): Task[Path] =
    ZIO.attemptBlocking(Files.write(directory.resolve(name), pem.getBytes(StandardCharsets.UTF_8)).nn)

  private def tempDirectory: ZIO[Scope, Throwable, Path] =
    ZIO.acquireRelease(ZIO.attemptBlocking(Files.createTempDirectory("edge-config-spec").nn)): dir =>
      ZIO.attemptBlocking(Files.deleteIfExists(dir)).ignoreLogged

  def spec = suite("EdgeConfig")(
    suite("parsing")(
      // Regression for the docker-local login bug: SSOClient's tokenUrl/
      // userInfoUrl need to point at a different address than the
      // browser-facing authorizeUrl once edge, auth, and the browser
      // aren't all on the same network. See gen-env.scala's docker-local
      // defaults and SSOClient.scala for the two call sites this field
      // split covers.
      test("parses versola-internal-url distinct from versola-url when both are set") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = true))
            .kebabCase
            .load(edgeConfigDescriptor)
        yield assertTrue(
          config.versolaUrl == URL.decode("http://localhost:8080").toOption.get,
          config.versolaInternalUrl == Some(URL.decode("http://auth:8080").toOption.get),
          config.internalUrl == URL.decode("http://auth:8080").toOption.get,
          config.internalUrl != config.versolaUrl,
        )
      },
      test("a native block names auth's listener and one pin; the address edge dials doubles as the external one and blobs live ten minutes") {
        val block =
          """native {
            |  auth-mutual-tls-url = "https://localhost:9008"
            |  trusted-certificates = "/etc/edge/auth-mtls.crt"
            |  blob-key = "%s"
            |}""".stripMargin.format(secret32)
        for config <- parse(hocon(includeInternalUrl = false, dpopBlock = block))
        yield assertTrue(
          config.native.map(_.authMutualTlsUrl) == Some(URL.decode("https://localhost:9008").toOption.get),
          config.native.map(_.externalUrl) == Some(URL.decode("https://localhost:9008").toOption.get),
          config.native.map(_.trustedCertificates) == Some(Set("/etc/edge/auth-mtls.crt")),
          config.native.map(_.blobTtl) == Some(10.minutes),
          config.native.flatMap(_.authIssuer).isEmpty,
        )
      },
      test("a file without a native block serves no native endpoints") {
        for config <- parse(hocon(includeInternalUrl = false))
        yield assertTrue(config.native.isEmpty)
      },
      test("authIssuer overrides versolaUrl as the issuer of auth's responses, and absent it falls back") {
        val native = nativeConfig("/pin.pem")
        val issuer = URL.decode("https://issuer.example").toOption.get
        val versola = URL.decode("http://localhost:8080").toOption.get
        assertTrue(
          native.issuer(versola) == versola,
          native.copy(authIssuer = Some(issuer)).issuer(versola) == issuer,
          native.copy(authMutualTlsExternalUrl = Some(issuer)).externalUrl == issuer,
        )
      },
      // The feed is off for every configuration written before it existed, and the cache keys read as they always did.
      test("a file without a revocation block parses with the feed off and the cache defaults") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false))
            .kebabCase
            .load(edgeConfigDescriptor)
        yield assertTrue(
          !config.revocation.feed.enabled,
          config.revocation.cache == versola.util.revocation.RevocationConfig(),
          config.revocation.feed == EdgeConfig.RevocationFeed(),
          config.revocation.feed.pollInterval == 1.second,
          config.revocation.feed.lease == 5.seconds,
          config.revocation.feed.pageSize == 5000,
        )
      },
      test("parses revocation.feed next to the cache keys") {
        val block =
          """revocation {
            |  reload-interval = 300 seconds
            |  feed {
            |    enabled = true
            |    poll-interval = 2 seconds
            |    lease = 8 seconds
            |    page-size = 1000
            |    timeout = 4 seconds
            |  }
            |}""".stripMargin
        for config <- parse(hocon(includeInternalUrl = false, dpopBlock = block))
        yield assertTrue(
          config.revocation.cache.reloadInterval == 300.seconds,
          config.revocation.feed == EdgeConfig.RevocationFeed(
            enabled = true,
            pollInterval = 2.seconds,
            lease = 8.seconds,
            pageSize = 1000,
            timeout = 4.seconds,
          ),
        )
      },
      // Every configuration written before the listener existed has no such block, and none serves
      // `/resources` on a second port.
      test("a file without a mutual-tls block parses with no listener") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false))
            .kebabCase
            .load(edgeConfigDescriptor)
        yield assertTrue(config.mutualTls.isEmpty)
      },
      test("parses a mutual-tls block shaped like auth's") {
        val block =
          """mutual-tls {
            |  certificate = "/app/mtls/edge-server.crt"
            |  private-key = "/app/mtls/edge-server.key"
            |  trusted-certificates = "/app/mtls/callers-ca.crt"
            |  external-url = "https://api-mtls.example.com"
            |}""".stripMargin
        for config <- parse(hocon(includeInternalUrl = false, dpopBlock = block))
        yield assertTrue(
          config.mutualTls == Some(
            EdgeConfig.MutualTls(
              certificate = "/app/mtls/edge-server.crt",
              privateKey = "/app/mtls/edge-server.key",
              trustedCertificates = "/app/mtls/callers-ca.crt",
              externalUrl = URL.decode("https://api-mtls.example.com").toOption.get,
            ),
          ),
        )
      },
      test("internalUrl falls back to versolaUrl when versola-internal-url is absent") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false))
            .kebabCase
            .load(edgeConfigDescriptor)
        yield assertTrue(
          config.versolaInternalUrl == None,
          config.internalUrl == config.versolaUrl,
          config.versolaUrl == URL.decode("http://localhost:8080").toOption.get,
        )
      },
      // Every configuration written before `mode` existed -- which is every one there is -- has
      // no such key, and each of them is the first-party edge it always was (#555).
      test("a file without a mode key parses as the first-party edge") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false))
            .kebabCase
            .load(edgeConfigDescriptor)
        yield assertTrue(config.mode == EdgeMode.FirstParty)
      },
      test("parses mode = partner") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false, modeLine = """mode = "partner""""))
            .kebabCase
            .load(edgeConfigDescriptor)
        yield assertTrue(config.mode == EdgeMode.Partner)
      },
      test("reads the partner block, and a file without one has no administrators and no console files") {
        def load(extra: String) =
          TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false, modeLine = """mode = "partner"""") + "\n" + extra)
            .kebabCase
            .load(edgeConfigDescriptor)
        for
          plain <- load("")
          set <- load("""partner {
                        |  admins = ["+77010000000", "ops@partner.example"]
                        |  console-directory = "/srv/console"
                        |  invite-ttl = "3 days"
                        |}""".stripMargin)
        yield assertTrue(
          plain.partner == EdgeConfig.Partner(),
          set.partner.admins == List("+77010000000", "ops@partner.example"),
          set.partner.consoleDirectory.contains("/srv/console"),
          set.partner.inviteTtl == 3.days,
        )
      },
      test("rate limit keys: client-ip, its header and replicas-from are read; a file without them is socket, X-Real-IP and no source") {
        def load(extra: String) =
          TypesafeConfigProvider.fromHoconString(hocon(includeInternalUrl = false) + "\n" + extra).kebabCase.load(edgeConfigDescriptor)
        for
          plain <- load("")
          set <- load("""client-ip = "forwarded"
                        |client-ip-header = "X-Client-IP"
                        |replicas-from = "dns:versola-edge-headless"""".stripMargin)
        yield assertTrue(
          plain.clientIp == versola.util.http.ClientIpSource.Socket,
          plain.clientIpHeader == "X-Real-IP",
          plain.replicasFrom.isEmpty,
          set.clientIp == versola.util.http.ClientIpSource.Forwarded,
          set.clientIpHeader == "X-Client-IP",
          set.replicasFrom.contains("dns:versola-edge-headless"),
        )
      },
      test("replicas-from may be written as the chart supplies it: a string joined to a substitution") {
        for
          config <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false) + "\nheadless = \"v-edge-headless\"\nreplicas-from = \"dns:\"${headless}")
            .kebabCase
            .load(edgeConfigDescriptor)
        yield assertTrue(config.replicasFrom.contains("dns:v-edge-headless"))
      },
      test("client-ip other than socket or forwarded is refused, naming the choices") {
        for error <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false) + "\nclient-ip = \"Forwarded\"")
            .kebabCase
            .load(edgeConfigDescriptor)
            .flip
        yield assertTrue(error.getMessage.contains("socket, forwarded"))
      },
      test("refuses a mode it does not know, naming the ones it does") {
        for error <- TypesafeConfigProvider
            .fromHoconString(hocon(includeInternalUrl = false, modeLine = """mode = "Partner""""))
            .kebabCase
            .load(edgeConfigDescriptor)
            .flip
        yield assertTrue(error.getMessage.contains("first-party, partner"), error.getMessage.contains("'Partner'"))
      },
    ),
    // Trusting a CA -- rather than the one leaf certificate the endpoint actually presents --
    // would accept any certificate that CA has ever issued as that endpoint (see EdgeConfig's own
    // comment). `EdgeConfig.validated` is where that is refused instead.
    suite("validated")(
      test("refuses a revocation feed whose numbers cannot work, and accepts the defaults") {
        def validate(feed: EdgeConfig.RevocationFeed) =
          ZIO.service[EdgeConfig].provideLayer(
            ZLayer.succeed(baseConfig(None).copy(revocation = EdgeConfig.Revocation(feed = feed))) >>> EdgeConfig.validated,
          ).exit
        val enabled = EdgeConfig.RevocationFeed(enabled = true)
        for
          defaults <- validate(enabled)
          leaseNotLongerThanTimeout <- validate(enabled.copy(lease = 3.seconds, timeout = 3.seconds))
          noPage <- validate(enabled.copy(pageSize = 0))
          pageTooLarge <- validate(enabled.copy(pageSize = EdgeConfig.MaxFeedPageSize + 1))
          noPoll <- validate(enabled.copy(pollInterval = Duration.Zero))
          noTimeout <- validate(enabled.copy(timeout = Duration.Zero))
        yield assertTrue(
          defaults.isSuccess,
          leaseNotLongerThanTimeout.isFailure,
          noPage.isFailure,
          pageTooLarge.isFailure,
          noPoll.isFailure,
          noTimeout.isFailure,
        )
      },
      test("refuses a replicas-from that is not dns:<name>, and accepts one that is") {
        def validate(from: Option[String]) =
          ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(baseConfig(None).copy(replicasFrom = from)) >>> EdgeConfig.validated).exit
        for
          bad <- validate(Some("kubernetes:edge"))
          good <- validate(Some("dns:versola-edge-headless"))
          absent <- validate(None)
        yield assertTrue(bad.isFailure, good.isSuccess, absent.isSuccess)
      },
      test("the issuer's endpoints over mutual TLS need anchors of their own, an edge of the operator, and a cell that is not this listener") {
        def listener(endpoints: Boolean, anchors: Option[String], external: String = "https://mtls.idp.example:8443") =
          EdgeConfig.MutualTls(
            certificate = "/listener.crt",
            privateKey = "/listener.key",
            trustedCertificates = "/anchors.pem",
            externalUrl = URL.decode(external).toOption.get,
            issuerEndpoints = endpoints,
            issuerTrustedCertificates = anchors,
          )
        ZIO.scoped:
          for
            directory <- tempDirectory
            leaf = TestCertificates.generate(subject = "CN=auth.internal,O=Versola,C=KZ")
            pin <- writeCertificate(directory, "leaf.pem", leaf.certificatePem)
            native = nativeConfig(pin.toString)
            on = baseConfig(None).copy(mutualTls = Some(listener(endpoints = true, anchors = Some("/client-cas.pem"))))
            accepted <- validate(on.copy(native = Some(native))).exit
            withoutAnchors <- validate(baseConfig(None).copy(mutualTls = Some(listener(endpoints = true, anchors = None)))).exit
            partner <- validate(partnerConfig.copy(mutualTls = on.mutualTls)).exit
            // `native.auth-mutual-tls-url` is https://auth:8083: the same host and port as this listener is a relay to itself
            self = Some(listener(endpoints = true, anchors = Some("/client-cas.pem"), external = "https://AUTH:8083"))
            toItself <- validate(on.copy(native = Some(native), mutualTls = self)).exit
            otherPort = Some(listener(endpoints = true, anchors = Some("/client-cas.pem"), external = "https://auth:8443"))
            samehostOtherPort <- validate(on.copy(native = Some(native), mutualTls = otherPort)).exit
            // off: none of it is looked at, as before this key existed
            offSameName = Some(listener(endpoints = false, anchors = None, external = "https://auth:8083"))
            off <- validate(baseConfig(None).copy(native = Some(native), mutualTls = offSameName)).exit
          yield assertTrue(
            accepted.isSuccess,
            withoutAnchors.isFailure,
            partner.isFailure,
            toItself.isFailure,
            samehostOtherPort.isSuccess,
            off.isSuccess,
          )
      },
      test("refuses a certificate authority named as the trust anchor") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            ca = TestCertificates.generate(subject = "CN=internal-ca,O=Versola,C=KZ", ca = true)
            path <- writeCertificate(directory, "ca.pem", ca.certificatePem)
            exit <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(baseConfig(Some(path))) >>> EdgeConfig.validated).exit
          yield assertTrue(exit.isFailure)
      },
      test("accepts the leaf certificate the endpoint actually presents") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            leaf = TestCertificates.generate(subject = "CN=auth.internal,O=Versola,C=KZ")
            path <- writeCertificate(directory, "leaf.pem", leaf.certificatePem)
            config <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(baseConfig(Some(path))) >>> EdgeConfig.validated)
          yield assertTrue(config.versolaInternalTrustedCertificates == Set(path.toString))
      },
      test("refuses a certificate authority pinned as the native listener's certificate") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            path <- writeCertificate(directory, "auth-ca.pem", caCertificate("auth-ca").certificatePem)
            exit <- validate(baseConfig(None).copy(native = Some(nativeConfig(path.toString)))).exit
          yield assertTrue(exit.isFailure)
      },
      // Every native client is registered `dpopBoundAccessTokens`, `/native/start` verifies
      // and replay-guards the device's proof on the `dpop` windows, and this same edge is
      // what the app then calls its API through -- where a key-bound token with no `dpop`
      // block is refused outright. The combination is a deployment that cannot work.
      test("refuses a native block with no dpop block to verify device proofs against") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            leaf = TestCertificates.generate(subject = "CN=auth-mtls,O=Versola,C=KZ")
            path <- writeCertificate(directory, "mtls-leaf.pem", leaf.certificatePem)
            config = baseConfig(None).copy(native = Some(nativeConfig(path.toString)), dpop = None)
            exit <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(config) >>> EdgeConfig.validated).exit
          yield assertTrue(exit.isFailure)
      },
      test("accepts a native block pinned to a leaf, alongside a dpop block") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            leaf = TestCertificates.generate(subject = "CN=auth-mtls,O=Versola,C=KZ")
            path <- writeCertificate(directory, "mtls-leaf.pem", leaf.certificatePem)
            config <- ZIO.service[EdgeConfig].provideLayer(
              ZLayer.succeed(baseConfig(None).copy(native = Some(nativeConfig(path.toString)))) >>>
                EdgeConfig.validated,
            )
          yield assertTrue(config.native.map(_.trustedCertificates) == Some(Set(path.toString)))
      },
      test("accepts several leaf pins at once, for the overlap window of a rotation") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            old = TestCertificates.generate(subject = "CN=auth-mtls-old,O=Versola,C=KZ")
            incoming = TestCertificates.generate(subject = "CN=auth-mtls-new,O=Versola,C=KZ")
            oldPath <- writeCertificate(directory, "old.pem", old.certificatePem)
            newPath <- writeCertificate(directory, "new.pem", incoming.certificatePem)
            config <- ZIO.service[EdgeConfig].provideLayer(
              ZLayer.succeed(baseConfig(None).copy(native = Some(nativeConfig(oldPath.toString, newPath.toString)))) >>>
                EdgeConfig.validated,
            )
          yield assertTrue(config.native.map(_.trustedCertificates) == Some(Set(oldPath.toString, newPath.toString)))
      },
      test("refuses the whole set when any one pin is a certificate authority") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            leaf = TestCertificates.generate(subject = "CN=auth-mtls,O=Versola,C=KZ")
            leafPath <- writeCertificate(directory, "leaf.pem", leaf.certificatePem)
            caPath <- writeCertificate(directory, "ca.pem", caCertificate("internal-ca").certificatePem)
            exit <- validate(
              baseConfig(Some(leafPath)).copy(versolaInternalTrustedCertificates = Set(leafPath.toString, caPath.toString)),
            ).exit
          yield assertTrue(exit.isFailure)
      },
      test("refuses a CA that follows a leaf in the same PEM file") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            leaf = leafCertificate("auth-mtls")
            path <- writeCertificate(directory, "bundle.pem", leaf.certificatePem + "\n" + caCertificate("bundled-ca").certificatePem)
            exit <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(baseConfig(Some(path))) >>> EdgeConfig.validated).exit
          yield assertTrue(exit.isFailure)
      },
      test("refuses a native block that pins nothing") {
        for exit <- validate(baseConfig(None).copy(native = Some(nativeConfig()))).exit
        yield assertTrue(exit.isFailure)
      },
      test("refuses a native pin that holds no certificate, and one that names a file that is not there") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            empty <- writeCertificate(directory, "empty.pem", "")
            blank <- validate(baseConfig(None).copy(native = Some(nativeConfig(empty.toString)))).exit
            missing <- validate(baseConfig(None).copy(native = Some(nativeConfig(directory.resolve("absent.pem").toString)))).exit
          yield assertTrue(blank.isFailure, missing.isFailure)
      },
      test("refuses a partner edge that also names a first-party internal secret and a feed, reporting the first rule broken") {
        val partner = partnerConfig
        for
          secret <- validate(partner.copy(security = partner.security.copy(internalSecret = Some(Secret.fromBase64Url(secret32).toOption.get)))).flip
          feed <- validate(partner.copy(revocation = partner.revocation.copy(feed = EdgeConfig.RevocationFeed(enabled = true)))).flip
        yield assertTrue(secret.getMessage.contains("internal-secret"), feed.getMessage.contains("revocation.feed"))
      },
      test("a partner edge is held to the native pin rules as well") {
        for exit <- validate(partnerConfig.copy(native = Some(nativeConfig()))).exit
        yield assertTrue(exit.isFailure)
      },
      // Central serves the edge surface only on its mutual-TLS listener: an edge configured for
      // anything else cannot reach it, and is refused at startup instead of at the first sync.
      test("refuses a central block with no mutual-tls") {
        for exit <- validate(baseConfig(None).copy(central = baseConfig(None).central.copy(mutualTls = None))).exit
        yield assertTrue(exit.isFailure)
      },
      test("accepts a certificate that central issues, in place of one deployed with the edge") {
        val identity = EdgeConfig.CentralIdentity(
          directory = "/var/lib/edge/identity",
          enrollment = Some(EdgeConfig.CentralEnrollment(Some(URL.decode("https://central.example").toOption.get), Some("/run/token"))),
        )
        val base = baseConfig(None)
        val config = base.copy(central =
          base.central.copy(
            mutualTls = Some(base.central.mutualTls.get.copy(certificate = None, privateKey = None)),
            identity = Some(identity),
          ),
        )
        for result <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(config) >>> EdgeConfig.validated)
        yield assertTrue(result.central.identity.contains(identity))
      },
      test("refuses a certificate named both as a file and as one central issues") {
        val base = baseConfig(None)
        val config = base.copy(central =
          base.central.copy(identity = Some(EdgeConfig.CentralIdentity(directory = "/var/lib/edge/identity"))),
        )
        for exit <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(config) >>> EdgeConfig.validated).exit
        yield assertTrue(exit.isFailure, exit.toString.contains("both name this edge's certificate"))
      },
      test("refuses a central block that does not say which certificate this edge presents") {
        val base = baseConfig(None)
        val config = base.copy(central =
          base.central.copy(mutualTls = Some(base.central.mutualTls.get.copy(certificate = None, privateKey = None))),
        )
        for exit <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(config) >>> EdgeConfig.validated).exit
        yield assertTrue(exit.isFailure, exit.toString.contains("is not named"))
      },
      test("refuses a certificate without its key") {
        val base = baseConfig(None)
        val config = base.copy(central =
          base.central.copy(mutualTls = Some(base.central.mutualTls.get.copy(privateKey = None))),
        )
        for exit <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(config) >>> EdgeConfig.validated).exit
        yield assertTrue(exit.isFailure, exit.toString.contains("given together"))
      },
      test("refuses an enrollment url that is not https, where the one-time token would travel in clear") {
        val base = baseConfig(None)
        val config = base.copy(central =
          base.central.copy(
            mutualTls = Some(base.central.mutualTls.get.copy(certificate = None, privateKey = None)),
            identity = Some(
              EdgeConfig.CentralIdentity(
                directory = "/var/lib/edge/identity",
                enrollment = Some(EdgeConfig.CentralEnrollment(Some(URL.decode("http://central.example").toOption.get), Some("/run/token"))),
              ),
            ),
          ),
        )
        for exit <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(config) >>> EdgeConfig.validated).exit
        yield assertTrue(exit.isFailure, exit.toString.contains("must be https"))
      },
      test("refuses a central url that is not https") {
        for exit <- validate(
            baseConfig(None).copy(central = baseConfig(None).central.copy(url = URL.decode("http://central:8093").toOption.get)),
          ).exit
        yield assertTrue(exit.isFailure, exit.toString.contains("must be https"))
      },
      test("refuses central's pin when it names no certificate") {
        for exit <- validate(baseConfig(None).copy(central = baseConfig(None).central.copy(mutualTls = Some(centralMutualTls())))).exit
        yield assertTrue(exit.isFailure)
      },
      test("refuses a certificate authority pinned for central's mutual-TLS listener") {
        ZIO.scoped:
          for
            directory <- tempDirectory
            path <- writeCertificate(directory, "central-ca.pem", caCertificate("central-ca").certificatePem)
            config = baseConfig(None)
            exit <- validate(config.copy(central = config.central.copy(mutualTls = Some(centralMutualTls(path))))).exit
          yield assertTrue(exit.isFailure)
      },
      test("passes an absent trust anchor through unexamined") {
        for
          config <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(baseConfig(None)) >>> EdgeConfig.validated)
        yield assertTrue(config.versolaInternalTrustedCertificates.isEmpty)
      },
      // #564: what a partner edge needs and must not have
      test("accepts partner mode with a certificate central issues and no internal secret") {
        for
          config <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(partnerConfig) >>> EdgeConfig.validated)
        yield assertTrue(config.mode == EdgeMode.Partner)
      },
      test("refuses partner mode without central.identity: a partner edge holds a certificate central issued, never one it was deployed with") {
        for
          error <- ZIO.service[EdgeConfig]
            .provideLayer(ZLayer.succeed(partnerConfig.copy(central = partnerConfig.central.copy(identity = None))) >>> EdgeConfig.validated)
            .flip
        yield assertTrue(error.getMessage.contains("central.identity"))
      },
      test("refuses partner mode with security.internal-secret, which authorizes a surface a partner edge does not serve") {
        for
          error <- ZIO.service[EdgeConfig]
            .provideLayer(
              ZLayer.succeed(
                partnerConfig.copy(security = partnerConfig.security.copy(internalSecret = Some(Secret.fromBase64Url(secret32).toOption.get))),
              ) >>> EdgeConfig.validated,
            )
            .flip
        yield assertTrue(error.getMessage.contains("internal-secret"))
      },
      test("refuses the pull feed of revocations in partner mode: a partner edge has none") {
        for
          error <- ZIO.service[EdgeConfig]
            .provideLayer(
              ZLayer.succeed(
                partnerConfig.copy(revocation = partnerConfig.revocation.copy(feed = EdgeConfig.RevocationFeed(enabled = true))),
              ) >>> EdgeConfig.validated,
            )
            .flip
        yield assertTrue(error.getMessage.contains("revocation.feed"))
      },
      test("refuses a blank entry of partner.admins") {
        for
          error <- ZIO.service[EdgeConfig]
            .provideLayer(ZLayer.succeed(partnerConfig.copy(partner = EdgeConfig.Partner(admins = List(" ")))) >>> EdgeConfig.validated)
            .flip
        yield assertTrue(error.getMessage.contains("partner.admins"))
      },
      test("refuses the partner block on a first-party edge, where it would be silently ignored") {
        for
          error <- ZIO.service[EdgeConfig]
            .provideLayer(
              ZLayer.succeed(baseConfig(None).copy(partner = EdgeConfig.Partner(admins = List("+77010000000")))) >>> EdgeConfig.validated,
            )
            .flip
        yield assertTrue(error.getMessage.contains("partner"))
      },
      test("refuses an enrollment address in the file of a partner edge: the token carries it") {
        for
          error <- ZIO.service[EdgeConfig]
            .provideLayer(
              ZLayer.succeed(
                partnerConfig.copy(central =
                  partnerConfig.central.copy(identity =
                    partnerConfig.central.identity.map(_.copy(enrollment =
                      Some(EdgeConfig.CentralEnrollment(url = Some(URL.decode("https://enroll.example").toOption.get), token = Some("t"))),
                    )),
                  ),
                ),
              ) >>> EdgeConfig.validated,
            )
            .flip
        yield assertTrue(error.getMessage.contains("enrollment.url"), error.getMessage.contains("token"))
      },
      test("accepts a partner edge whose enrollment is the token alone, from the file or the environment") {
        def withEnrollment(enrollment: Option[EdgeConfig.CentralEnrollment]) =
          ZIO.service[EdgeConfig].provideLayer(
            ZLayer.succeed(
              partnerConfig.copy(central = partnerConfig.central.copy(identity = partnerConfig.central.identity.map(_.copy(enrollment = enrollment)))),
            ) >>> EdgeConfig.validated,
          )
        for
          file <- withEnrollment(Some(EdgeConfig.CentralEnrollment(tokenFile = Some("/run/secrets/token"))))
          environment <- withEnrollment(Some(EdgeConfig.CentralEnrollment(token = Some("vtk1.x.y"))))
          none <- withEnrollment(None)
        yield assertTrue(file.mode == EdgeMode.Partner, environment.mode == EdgeMode.Partner, none.mode == EdgeMode.Partner)
      },
      test("an edge in the first-party mode whose identity directory holds a partner edge's enrollment is refused, with the reason") {
        def firstParty(directory: String) =
          ZIO.service[EdgeConfig].provideLayer(
            ZLayer.succeed(
              partnerConfig.copy(
                mode = EdgeMode.FirstParty,
                central = partnerConfig.central.copy(identity = Some(EdgeConfig.CentralIdentity(directory = directory))),
              ),
            ) >>> EdgeConfig.validated,
          )
        for
          partnerDirectory <- ZIO.attemptBlocking(Files.createTempDirectory("partner-identity"))
          _ <- ZIO.attemptBlocking(Files.writeString(partnerDirectory.resolve("enrolled.json"), "{}"))
          ownDirectory <- ZIO.attemptBlocking(Files.createTempDirectory("own-identity"))
          refused <- firstParty(partnerDirectory.toString).flip
          accepted <- firstParty(ownDirectory.toString)
        yield assertTrue(
          refused.getMessage.contains("enrolled.json"),
          refused.getMessage.contains("mode = \"partner\""),
          accepted.mode == EdgeMode.FirstParty,
        )
      },
      test("the sync of a partner edge is read from /edge/partner/sync, a first-party edge's from /edge/sync") {
        assertTrue(
          partnerConfig.syncUrl("clients").encode == "https://central:8093/edge/partner/sync/clients",
          baseConfig(None).syncUrl("clients").encode == "https://central:8093/edge/sync/clients",
        )
      },
      test("passes the first-party mode through, as the mode every existing edge runs in") {
        for
          config <- ZIO.service[EdgeConfig].provideLayer(ZLayer.succeed(baseConfig(None)) >>> EdgeConfig.validated)
        yield assertTrue(config.mode == EdgeMode.FirstParty)
      },
    ),
  )
