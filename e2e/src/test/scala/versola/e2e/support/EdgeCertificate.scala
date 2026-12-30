package versola.e2e.support

import com.nimbusds.jose.jwk.RSAKey
import zio.*
import zio.http.{ClientSSLCertConfig, ClientSSLConfig}
import zio.json.*
import zio.json.ast.Json

import java.nio.file.{Files, Path}
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import java.util.{Base64, UUID}
import scala.jdk.CollectionConverters.*
import scala.sys.process.Process
import scala.util.chaining.*

/** The client half of RFC 8705 §2.2 self-signed mutual TLS: one key pair, the `jwks` a client
  * registers its public half as, and the certificate -- private key included -- central hands
  * to the edge fronting it (`edgeClientCertificate` on `OAuthClient.registerClient`), exactly
  * as it would a real edge's self-issued one.
  *
  * Held for a whole test, like [[AssertionSigner]] and [[DpopProver]], for the same reason: a
  * fresh pair per call would authenticate nothing.
  *
  * The certificate wrapping the key is built by shelling out to `openssl` rather than with a
  * JVM library: unlike the assertion signers above, minting an X.509 certificate needs one,
  * and none of e2e's existing dependencies do it. `openssl` is not a new dependency -- every
  * environment this suite runs in already needs it to generate the nginx certificate edge's
  * own internal TLS trust is pinned to (see `scripts/gen-env.scala`).
  *
  * Signed by that same run's CA (`edge/dev/internal-tls/ca.{crt,key}`) rather than
  * self-signed, though RFC 8705 §2.2 itself has no use for a CA at all -- auth matches this
  * certificate's public key against `jwks`, never its issuer. The CA exists on the nginx side
  * only (see that file's own comment: it is the one issuer nginx advertises in the
  * handshake's `CertificateRequest`), but a JDK-provider TLS client -- edge, absent
  * netty-tcnative -- offers a certificate only if its issuer is one the server advertised.
  * Self-signing here would make edge hold a certificate nginx's handshake would silently
  * decline to ask for, and the test would pass for a client that never proved anything.
  */
final class EdgeCertificate private (
    privateKeyPem: String,
    val certificatePem: String,
    publicJwk: RSAKey,
):

  /** The `jwks` document to register the client with (RFC 8705 §2.2: the key is the whole
    * credential, so this is what its certificate is matched against). */
  val jwks: Json.Obj =
    Json.Obj("keys" -> Json.Arr(publicJwk.toJSONString.fromJson[Json.Obj].toOption.get))

  /** The certificate and its private key as the single PEM `edgeClientCertificate` expects
    * (`PrivateClientCertificate` on the server side): the credential an edge fronting this
    * client presents at the TLS handshake. */
  def privateKeyPemValue: String = privateKeyPem

  val edgeClientCertificate: String = s"$certificatePem\n$privateKeyPem\n"

  /** The certificate as the `Client-Cert` field of RFC 9440 §2.2 carries it: a byte sequence (`:` base64 `:`) of its DER encoding. */
  def clientCertField: String =
    s":${certificatePem.linesIterator.filterNot(_.startsWith("-----")).map(_.trim).mkString}:"

  /** RFC 8705 §3.1 `x5t#S256`: the base64url SHA-256 of the certificate's DER encoding, which is what auth binds a
    * token issued over this certificate to. */
  val thumbprint: String =
    val der = Base64.getMimeDecoder.decode(certificatePem.linesIterator.filterNot(_.startsWith("-----")).mkString)
    Base64.getUrlEncoder.withoutPadding.encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(der))

  /** The certificate alone, as the header nginx forwards it (`ngx_escape_uri`: everything
    * outside the unreserved set percent-encoded) -- what a spec presents straight to auth to
    * be issued a token bound to this certificate, the way edge's own handshake gets one. */
  val urlEncodedPem: String =
    certificatePem.flatMap: char =>
      if char.isLetterOrDigit || "-._~".contains(char) then char.toString
      else f"%%${char.toInt}%02X"

object EdgeCertificate:

  /** The CA of the nginx terminator in front of auth, which signs what a web client's edge presents there. */
  private val TerminatorCaDirectory = "edge/dev/internal-tls"
  val AuthListenerCaDirectory = "auth/dev/mtls"
  private val CentralListenerCaDirectory = "central/dev/mtls"
  private val RsaKeyBits = 2048
  private val ValidityDays = "2"

  extension (certificate: EdgeCertificate)
    /** What a connection presents this certificate with, to a server pinned by `serverCertificate`
      * (a leaf, as edge pins it). zio-http reads a client certificate from paths only, so the
      * material is written out, owner-readable, and removed on exit. */
    def clientSsl(serverCertificate: String): Task[ClientSSLConfig] =
      ZIO.attemptBlocking:
        def write(suffix: String, content: String): String =
          val file = Files.createTempFile("e2e-edge-client", suffix).nn
          file.toFile.nn.deleteOnExit()
          Files.writeString(file, content)
          file.toString
        ClientSSLConfig.FromClientAndServerCert(
          ClientSSLConfig.FromCertFile(serverCertificate),
          ClientSSLCertConfig.FromClientCertFile(write(".crt", certificate.certificatePem), write(".key", certificate.privateKeyPemValue)),
        )

  /** A fresh RSA key and a certificate for it signed by the CA in `caDirectory` (relative to the repository root),
    * valid for two days, with `uris` as URI subject alternative names.
    *
    * Signed by a CA, not self-signed, though RFC 8705 §2.2 has no use for one: a JDK TLS client offers a
    * certificate only if its issuer is one the server advertised in its `CertificateRequest`. */
  def make(
      commonName: String = s"e2e-edge-mtls-${UUID.randomUUID().toString.take(8)}",
      caDirectory: String = TerminatorCaDirectory,
      uris: List[String] = Nil,
  ): Task[EdgeCertificate] =
    issued(commonName, caDirectory): signing =>
      // `x509 -req` copies no extension from the request, so a URI name rides in a file of its own.
      val extensions = Option.when(uris.nonEmpty):
        val file = signing.directory.resolve("extensions.cnf").nn
        Files.writeString(file, s"subjectAltName=${uris.map(name => s"URI:$name").mkString(",")}\n")
        Seq("-extfile", file.toString)
      openssl(
        Seq(
          "x509",
          "-req",
          "-in",
          signing.request.toString,
          "-CA",
          signing.caCertificate.toString,
          "-CAkey",
          signing.caKey.toString,
          "-CAcreateserial",
          "-out",
          signing.certificate.toString,
          "-days",
          ValidityDays,
        ) ++ extensions.getOrElse(Nil)*,
      )

  /** A certificate like [[make]]'s that was valid for one day in 2020, for the cases that show an expired one is refused. `openssl x509` signs
    * from now on only (it takes no date and no negative number of days), so this one is signed by `openssl ca`, which is told both dates. */
  def expired(commonName: String, caDirectory: String): Task[EdgeCertificate] =
    issued(commonName, caDirectory): signing =>
      val database = signing.directory.resolve("index.txt").nn
      val serial = signing.directory.resolve("serial").nn
      val config = signing.directory.resolve("ca.cnf").nn
      Files.writeString(database, "")
      Files.writeString(serial, "01\n")
      Files.writeString(
        config,
        s"""[ca]
           |default_ca = signer
           |[signer]
           |new_certs_dir = ${signing.directory}
           |database = $database
           |serial = $serial
           |default_md = sha256
           |policy = names
           |[names]
           |commonName = supplied
           |""".stripMargin,
      )
      openssl(
        "ca",
        "-batch",
        "-notext",
        "-config",
        config.toString,
        "-in",
        signing.request.toString,
        "-cert",
        signing.caCertificate.toString,
        "-keyfile",
        signing.caKey.toString,
        "-startdate",
        "20200101000000Z",
        "-enddate",
        "20200102000000Z",
        "-out",
        signing.certificate.toString,
      )

  /** What a certificate is signed from, and where it is to be written. */
  private final case class Signing(caCertificate: Path, caKey: Path, directory: Path, request: Path, certificate: Path)

  /** A fresh RSA key, a request for `commonName` and the certificate `sign` makes of it with the CA in `caDirectory`. */
  private def issued(commonName: String, caDirectory: String)(sign: Signing => Unit): Task[EdgeCertificate] =
    ZIO.attemptBlocking:
      val authority = resolveCaDirectory(caDirectory)
      val caCertificate = authority.resolve("ca.crt").nn
      val caKey = authority.resolve("ca.key").nn
      if !Files.exists(caCertificate) || !Files.exists(caKey) then
        throw RuntimeException(
          s"No CA at $authority -- run `echo local | scala-cli run scripts/gen-env.scala` first " +
            "(it generates the certificate authorities the staged stack trusts).",
        )
      val pair = KeyPairGenerator.getInstance("RSA").nn.tap(_.initialize(RsaKeyBits)).generateKeyPair().nn
      val privateKeyPem = pem("PRIVATE KEY", pair.getPrivate.getEncoded.nn)
      withTemporaryDirectory("e2e-edge-mtls-cert"): directory =>
        val keyFile = directory.resolve("key.pem").nn
        val requestFile = directory.resolve("csr.pem").nn
        val certificateFile = directory.resolve("cert.pem").nn
        Files.writeString(keyFile, privateKeyPem)
        openssl("req", "-new", "-key", keyFile.toString, "-out", requestFile.toString, "-subj", s"/CN=$commonName")
        sign(Signing(
          caCertificate = caCertificate,
          caKey = caKey,
          directory = directory,
          request = requestFile,
          certificate = certificateFile,
        ))
        EdgeCertificate(
          privateKeyPem,
          Files.readString(certificateFile).nn,
          RSAKey.Builder(pair.getPublic.asInstanceOf[RSAPublicKey]).keyID(UUID.randomUUID().toString).build(),
        )

  /** A certificate authority nothing in the stack trusts, as a directory [[make]] can sign from (`caDirectory`): for the
    * cases that show a certificate is refused for its issuer, whatever names it carries. */
  def strangerAuthority: Task[String] =
    ZIO.attemptBlocking:
      val directory = Files.createTempDirectory("e2e-stranger-ca").nn
      directory.toFile.nn.deleteOnExit()
      val key = directory.resolve("ca.key").nn
      val certificate = directory.resolve("ca.crt").nn
      openssl(
        "req",
        "-x509",
        "-newkey",
        s"rsa:$RsaKeyBits",
        "-nodes",
        "-days",
        ValidityDays,
        "-keyout",
        key.toString,
        "-out",
        certificate.toString,
        "-subj",
        "/CN=e2e-stranger-ca",
        // A certificate authority, as the trusted ones are: what makes it a stranger is that nothing lists it.
        "-addext",
        "basicConstraints=critical,CA:TRUE",
      )
      key.toFile.nn.deleteOnExit()
      certificate.toFile.nn.deleteOnExit()
      directory.toString

  /** The certificate an edge or a native app's edge presents on auth's own mutual-TLS listener, issued by the CA that listener trusts. */
  def forAuthListener(commonName: String): Task[EdgeCertificate] =
    make(commonName = commonName, caDirectory = AuthListenerCaDirectory)

  /** The certificate an edge presents on central's mutual-TLS listener (#554), issued by the CA that
    * listener trusts. `edgeId` is the edge it names (`urn:versola:edge:<id>`); `None` is one the
    * CA vouches for that names no edge, which `authorizeEdge` refuses. */
  def forCentralListener(edgeId: Option[String], groupId: Option[String] = None): Task[EdgeCertificate] =
    make(
      commonName = edgeId.getOrElse(s"e2e-unnamed-${UUID.randomUUID().toString.take(8)}"),
      caDirectory = CentralListenerCaDirectory,
      uris = edgeId.map(id => s"urn:versola:edge:$id").toList ++ groupId.map(id => s"urn:versola:edge-group:$id"),
    )

  /** What an edge sends to renew its certificate (`POST /edge/certificate/renew`): a PKCS#10 request with a key of its own,
    * naming exactly the edge and its group. */
  def renewalRequest(edgeId: String, groupId: String): Task[String] =
    ZIO.attemptBlocking:
      withTemporaryDirectory("e2e-edge-csr"): directory =>
        val keyFile = directory.resolve("key.pem").nn
        val requestFile = directory.resolve("csr.pem").nn
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", s"rsa_keygen_bits:$RsaKeyBits", "-out", keyFile.toString)
        openssl(
          "req",
          "-new",
          "-key",
          keyFile.toString,
          "-out",
          requestFile.toString,
          "-subj",
          s"/CN=$edgeId",
          "-addext",
          s"subjectAltName=URI:urn:versola:edge:$edgeId,URI:urn:versola:edge-group:$groupId",
        )
        Files.readString(requestFile).nn

  private def openssl(args: String*): Unit =
    val exit = Process(Seq("openssl") ++ args).!
    if exit != 0 then throw RuntimeException(s"openssl failed (exit $exit): ${args.mkString(" ")}")

  private def withTemporaryDirectory[A](prefix: String)(use: Path => A): A =
    val directory = Files.createTempDirectory(prefix).nn
    try use(directory)
    finally deleteRecursively(directory)

  private def pem(label: String, der: Array[Byte]): String =
    val body = Base64.getMimeEncoder(64, "\n".getBytes).encodeToString(der)
    s"-----BEGIN $label-----\n$body\n-----END $label-----\n"

  private def deleteRecursively(directory: Path): Unit =
    Files.walk(directory).nn.iterator.nn.asScala.toList.reverse.foreach(Files.deleteIfExists)

  /** A directory given absolute (the stranger's, which lives in a temporary directory) stays as it is; a relative
    * one is the repository's. The forked e2e JVM runs in `e2e/`, so the root is found by walking up to `build.sbt`. */
  private def resolveCaDirectory(directory: String): Path =
    val path = Path.of(directory).nn
    if path.isAbsolute then path else repoRoot.resolve(path).nn

  private def repoRoot: Path =
    Iterator.iterate(Path.of("").nn.toAbsolutePath.nn)(_.getParent.nn)
      .find(dir => Files.exists(dir.resolve("build.sbt")))
      .getOrElse(throw RuntimeException("Walked up to the filesystem root without finding build.sbt"))
