//> using scala 3.8.1
//> using jvm 25

// Run with `scala-cli run scripts/gen-env.scala` for local dev (see
// develop.md), or as part of the `tools` sbt project (see build.sbt) for
// the versola-tools image (see docker/Dockerfile.tools) -- both compile
// this exact file, not a copy. No shebang here: nothing in this repo
// executes it directly (`./gen-env.scala`), every caller goes through
// `scala-cli run <path>` or the sbt-packaged launcher, and a shebang line
// isn't valid Scala syntax for plain scalac/sbt to compile.

import java.io.{File, PrintWriter}
import java.net.URI
import java.security.interfaces.{RSAPrivateCrtKey, RSAPublicKey}
import java.security.{KeyPairGenerator, SecureRandom}
import java.util.Base64
import scala.sys.process.Process

def rand(rng: SecureRandom, n: Int): String =
  val b = Array.ofDim[Byte](n)
  rng.nextBytes(b)
  Base64.getUrlEncoder.withoutPadding.encodeToString(b)

def genUUIDv7(rng: SecureRandom): String =
  val now = System.currentTimeMillis()
  val b = Array.ofDim[Byte](16)
  rng.nextBytes(b)
  b(0) = ((now >>> 40) & 0xff).toByte
  b(1) = ((now >>> 32) & 0xff).toByte
  b(2) = ((now >>> 24) & 0xff).toByte
  b(3) = ((now >>> 16) & 0xff).toByte
  b(4) = ((now >>> 8) & 0xff).toByte
  b(5) = (now & 0xff).toByte
  b(6) = ((b(6) & 0x0f) | 0x70).toByte // version 7
  b(8) = ((b(8) & 0x3f) | 0x80).toByte // variant 10xx
  val msb = (0 until 8).foldLeft(0L)((acc, i) => (acc << 8) | (b(i) & 0xff))
  val lsb = (8 until 16).foldLeft(0L)((acc, i) => (acc << 8) | (b(i) & 0xff))
  java.util.UUID(msb, lsb).toString

def b64std(bytes: Array[Byte]): String = Base64.getEncoder.encodeToString(bytes)

def b64url(bi: java.math.BigInteger): String =
  val raw = bi.toByteArray
  val trimmed = if raw.length > 0 && raw(0) == 0 then raw.drop(1) else raw
  Base64.getUrlEncoder.withoutPadding.encodeToString(trimmed)

// When false (local env), prompts are skipped and defaults are used as-is.
var interactive = true

// Populated once, at the top of genEnv(), from this run's own `args`. Each
// `prompt`/`promptYN` call below takes an optional `flag` name; when this run
// was invoked with a matching `--flag=value` argument, that value is used
// directly and the prompt (interactive or not) is never reached for it. This
// is what lets `k8s` -- the only target that stays interactive (see
// `isKubernetes` below) -- be scripted: supply every flag its prompts need
// and the whole run completes without reading stdin at all, the same as
// vps/docker-local already do via environment variables. A run can also mix
// flags and typed answers freely -- anything without a matching flag just
// falls back to its usual prompt (or non-interactive default).
var cliArgs: Map[String, String] = Map.empty

def parseCliArgs(args: Seq[String]): Map[String, String] =
  args.flatMap { arg =>
    if !arg.startsWith("--") then None
    else
      val body = arg.stripPrefix("--")
      val eq = body.indexOf('=')
      // A bare `--flag` (no `=value`) is treated as `true`, so
      // `promptYN`-backed flags (--otp, --smtp) can be given without a
      // value, matching how a shell boolean flag usually reads.
      if eq < 0 then Some(body -> "true") else Some(body.substring(0, eq) -> body.substring(eq + 1))
  }.toMap

def prompt(msg: String, default: String = "", flag: String = null): String =
  if flag != null && cliArgs.contains(flag) then return cliArgs(flag)
  if !interactive then return default
  print(msg)
  val line = scala.io.StdIn.readLine()
  if line == null || line.trim.isEmpty then default else line.trim

// For values that have no sensible default at all -- unlike vps's other
// non-interactive defaults (network addresses, ports), a public domain
// is specific to whichever deployment this is (see goshacodes' review on
// versolauth/versola#176: "this is our domain, users of cli will have
// other domains"). Reading it from the environment rather than hardcoding
// anything here means this script stays the same across every
// deployment; only versola-cli's own invocation (see its --auth-url
// flag) differs. Fails loudly and immediately instead of silently
// writing an empty or wrong URL into the generated config.
def requiredEnv(name: String): String =
  sys.env.getOrElse(name, throw RuntimeException(s"$name environment variable is required when TARGET=vps"))

def promptYN(msg: String, defaultYes: Boolean = false, flag: String = null): Boolean =
  if flag != null && cliArgs.contains(flag) then
    return Set("y", "yes", "true", "1").contains(cliArgs(flag).trim.toLowerCase)
  if !interactive then return defaultYes
  val hint = if defaultYes then "[Y/n]" else "[y/N]"
  print(s"$msg $hint: ")
  val line = scala.io.StdIn.readLine()
  if line == null || line.trim.isEmpty then defaultYes
  else line.trim.toLowerCase.startsWith("y")

def section(title: String): Unit =
  if interactive then println(title)

def writeFile(dir: File, name: String, content: String): Unit =
  dir.mkdirs()
  val f = File(dir, name)
  val pw = PrintWriter(f)
  try pw.print(content)
  finally pw.close()
  println(s"  Written: ${f.getPath}")

// ── nginx: the TLS terminator standing in front of auth for edge's RFC 8705 mutual-TLS
// calls (SSOClient.scala) ───────────────────────────────────────────────────────────────
// `versolaInternalTrustedCertificates` names a certificate edge is meant to validate the
// server against -- for that to be exercisable at all in local dev / CI e2e, something has
// to actually terminate TLS at `versola-internal-url` and be handed a matching certificate.
// auth itself never does (see ClientAuthentication.scala's own comment: it reads the
// certificate from a header, same as any tenant behind a proxy in production), so this
// generates the same shape locally: an nginx that terminates TLS, forwards whatever
// certificate it saw to auth's plain HTTP port, and otherwise gets out of the way.

/** A fresh certificate for nginx to present, written to `dir/server.crt` and `dir/server.key`,
  * signed by a CA written alongside it at `dir/ca.crt` / `dir/ca.key` -- self-signed would be
  * simpler, but nginx's `ssl_client_certificate` (required below even for `optional_no_ca`)
  * advertises that certificate's issuer as the one acceptable CA in its handshake's
  * `CertificateRequest`, and the JDK's default `X509KeyManager` -- what a JDK-provider TLS
  * client (edge, absent netty-tcnative) chooses a client certificate through -- filters its
  * available aliases against exactly that list. A self-signed client certificate edge
  * presents (RFC 8705 §2.2 has no CA at all) would never match a self-signed server
  * certificate's own issuer, so the handshake would silently complete with no certificate
  * sent rather than erroring -- confirmed by hand: that is exactly what happened before this
  * generated a CA at all. Both server and client certificates in this dev/e2e stack (see
  * `EdgeCertificate.scala`, which reads `ca.crt`/`ca.key` from this same directory) are
  * signed by the one CA instead, so their issuer is always the DN nginx advertises.
  *
  * Generated on every run rather than committed: it is dev-only key material with nothing
  * pinned to its value, unlike the fixed secrets above that e2e reads back out
  * (`bootstrapResourceSecretLine` and friends) -- there is nothing here for a test to assert
  * on beyond "edge trusts precisely this file".
  */
def genInternalTlsCertificate(dir: File): Unit =
  dir.mkdirs()
  def run(args: String*): Unit =
    val exit = Process(Seq("openssl") ++ args).!
    if exit != 0 then
      throw RuntimeException(s"openssl failed (exit $exit): ${args.mkString(" ")}")

  val caKey = File(dir, "ca.key").getPath
  val caCert = File(dir, "ca.crt").getPath
  val serverKey = File(dir, "server.key").getPath
  val serverCsr = File(dir, "server.csr").getPath
  val serverCert = File(dir, "server.crt").getPath

  run(
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    caKey,
    "-out",
    caCert,
    "-days",
    "3650",
    "-subj",
    "/CN=versola-internal-tls-ca",
  )
  run(
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    serverKey,
    "-out",
    serverCsr,
    "-subj",
    "/CN=localhost",
    "-addext",
    "subjectAltName=DNS:localhost",
  )
  run(
    "x509",
    "-req",
    "-in",
    serverCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    serverCert,
    "-days",
    "3650",
    "-copy_extensions",
    "copy",
  )

/** The listener `PostgresOAuthApp.mutualTlsServerConfig` terminates itself (RFC 8705 §5),
  * plus a client certificate e2e presents to it -- the counterpart, on this side, of
  * `SSOClientMutualTlsHandshakeSpec`'s `TestCertificates.generate`, except these three have to
  * exist as files: a real TLS handshake reads them off disk, not from an in-process fixture.
  *
  * All three signed by the same CA, the same relationship [[genInternalTlsCertificate]]'s
  * server certificate has to itself: this CA is the one anchor `trusted-certificates` names,
  * so the client certificate has to chain to it or the handshake `MutualTlsListenerSpec`
  * depends on never completes.
  *
  * The client's `dNSName` (`e2e-native-mtls-client.versola.test`) is registered against it by
  * that same spec -- a literal duplicated there rather than read from a file this script
  * writes, since nothing on the auth/central/e2e side is running yet for either to hand the
  * other a value.
  */
def genAuthMutualTlsCertificate(dir: File): Unit =
  dir.mkdirs()
  def run(args: String*): Unit =
    val exit = Process(Seq("openssl") ++ args).!
    if exit != 0 then
      throw RuntimeException(s"openssl failed (exit $exit): ${args.mkString(" ")}")

  val caKey = File(dir, "ca.key").getPath
  val caCert = File(dir, "ca.crt").getPath
  val serverKey = File(dir, "server.key").getPath
  val serverCsr = File(dir, "server.csr").getPath
  val serverCert = File(dir, "server.crt").getPath
  val clientKey = File(dir, "client.key").getPath
  val clientCsr = File(dir, "client.csr").getPath
  val clientCert = File(dir, "client.crt").getPath

  run(
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    caKey,
    "-out",
    caCert,
    "-days",
    "3650",
    "-subj",
    "/CN=versola-auth-mtls-ca",
  )
  run(
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    serverKey,
    "-out",
    serverCsr,
    "-subj",
    "/CN=localhost",
    "-addext",
    "subjectAltName=DNS:localhost",
  )
  run(
    "x509",
    "-req",
    "-in",
    serverCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    serverCert,
    "-days",
    "3650",
    "-copy_extensions",
    "copy",
  )
  run(
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    clientKey,
    "-out",
    clientCsr,
    "-subj",
    "/CN=e2e-native-mtls-client",
    "-addext",
    "subjectAltName=DNS:e2e-native-mtls-client.versola.test",
  )
  run(
    "x509",
    "-req",
    "-in",
    clientCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    clientCert,
    "-days",
    "3650",
    "-copy_extensions",
    "copy",
  )

/** The listener edge serves its `/resources` routes on for callers that bring their own certificate: a CA and the server
  * certificate it presents. What the callers are validated against is not generated here -- e2e's callers are
  * [[genAuthMutualTlsCertificate]]'s clients, so `edge.conf` names that CA.
  */
def genEdgeMutualTlsCertificate(dir: File): Unit =
  dir.mkdirs()
  def run(args: String*): Unit =
    val exit = Process(Seq("openssl") ++ args).!
    if exit != 0 then
      throw RuntimeException(s"openssl failed (exit $exit): ${args.mkString(" ")}")

  val caKey = File(dir, "ca.key").getPath
  val caCert = File(dir, "ca.crt").getPath
  val serverKey = File(dir, "server.key").getPath
  val serverCsr = File(dir, "server.csr").getPath
  val serverCert = File(dir, "server.crt").getPath
  run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-days", "3650", "-subj", "/CN=versola-edge-mtls-ca")
  run(
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    serverKey,
    "-out",
    serverCsr,
    "-subj",
    "/CN=localhost",
    "-addext",
    "subjectAltName=DNS:localhost",
  )
  run(
    "x509",
    "-req",
    "-in",
    serverCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    serverCert,
    "-days",
    "3650",
    "-copy_extensions",
    "copy",
  )

/** The listener central serves the edge surface on (#554), plus the certificate edge presents to
  * it: a CA that issues edge certificates and nothing else, central's own leaf (edge pins it), and
  * `edge-default`'s client certificate, which names it with the URI `urn:versola:edge:edge-default`
  * -- what `authorizeEdge` requires the handshake's certificate to carry for the edge the token
  * names. Their own CA, not [[genAuthMutualTlsCertificate]]'s: the listener's trust anchors must
  * vouch for edges alone, so that nothing else's certificate, however legitimately issued, can
  * be presented to it.
  */
def genCentralMutualTlsCertificate(dir: File, edgeId: String): Unit =
  dir.mkdirs()
  def run(args: String*): Unit =
    val exit = Process(Seq("openssl") ++ args).!
    if exit != 0 then
      throw RuntimeException(s"openssl failed (exit $exit): ${args.mkString(" ")}")

  val caKey = File(dir, "ca.key").getPath
  val caCert = File(dir, "ca.crt").getPath
  def leaf(name: String, subject: String, san: String): Unit =
    val key = File(dir, s"$name.key").getPath
    val csr = File(dir, s"$name.csr").getPath
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", subject, "-addext", s"subjectAltName=$san")
    run(
      "x509",
      "-req",
      "-in",
      csr,
      "-CA",
      caCert,
      "-CAkey",
      caKey,
      "-CAcreateserial",
      "-out",
      File(dir, s"$name.crt").getPath,
      "-days",
      "3650",
      "-copy_extensions",
      "copy",
    )

  run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-days", "3650", "-subj", "/CN=versola-central-mtls-ca")
  leaf("server", "/CN=localhost", "DNS:localhost")
  leaf("edge-client", s"/CN=$edgeId/OU=edge/O=Versola", s"URI:urn:versola:edge:$edgeId")

/** The certificate `central-admin` presents to auth through the nginx terminator (#353): a leaf signed by the terminator's CA, which
  * [[genInternalTlsCertificate]] has already written to `dir`. Returns it as central's `bootstrap.central-admin-mtls.certificate`
  * wants it: the certificate followed by its unencrypted PKCS#8 private key in one PEM text. The files stay in `dir` as
  * `central-admin.{crt,key}`.
  */
def genCentralAdminCertificate(dir: File): String =
  def run(args: String*): Unit =
    val exit = Process(Seq("openssl") ++ args).!
    if exit != 0 then
      throw RuntimeException(s"openssl failed (exit $exit): ${args.mkString(" ")}")

  val rawKey = File(dir, "central-admin.raw.key").getPath
  val key = File(dir, "central-admin.key").getPath
  val csr = File(dir, "central-admin.csr").getPath
  val cert = File(dir, "central-admin.crt").getPath
  try
    // Key and request in two steps: `req -newkey` prints a "-----" separator on stdout, which the summary of this script never had.
    run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rawKey)
    run("req", "-new", "-key", rawKey, "-out", csr, "-subj", "/O=Versola/CN=central-admin")
    // The key has to be PKCS#8 (`BEGIN PRIVATE KEY`): zio-http's Netty reads no other form, and nginx and
    // central's own validation reject the rest. OpenSSL 3 and macOS's LibreSSL already write PKCS#8 from `req`, but
    // OpenSSL 1.x writes a PKCS#1 `RSA PRIVATE KEY`, so convert unconditionally: for a PKCS#8 input it only rewrites the same key.
    run("pkcs8", "-topk8", "-nocrypt", "-in", rawKey, "-out", key)
  finally File(rawKey).delete()
  run(
    "x509",
    "-req",
    "-in",
    csr,
    "-CA",
    File(dir, "ca.crt").getPath,
    "-CAkey",
    File(dir, "ca.key").getPath,
    "-CAcreateserial",
    "-out",
    cert,
    "-days",
    "3650",
  )
  String(java.nio.file.Files.readAllBytes(File(cert).toPath)) + String(java.nio.file.Files.readAllBytes(File(key).toPath))

/** Renders the nginx.conf of the terminator: `dir` and its certificate must already exist (see [[genInternalTlsCertificate]]) -- this
  * only renders the conf that points at them. Absolute paths throughout: nginx resolves a
  * relative one against its own prefix, not this process's working directory, which would
  * silently pick a different directory than the one just written to.
  */
def internalTlsNginxConf(dir: File, port: Int, upstream: String): String =
  val absolute = dir.getAbsoluteFile
  val upstreamUri = URI.create(upstream)
  val upstreamPort = if upstreamUri.getPort > 0 then upstreamUri.getPort else 80
  s"""daemon off;
     |pid ${File(absolute, "nginx.pid").getPath};
     |error_log ${File(absolute, "error.log").getPath};
     |worker_processes 1;
     |events {
     |  worker_connections 64;
     |}
     |http {
     |  access_log ${File(absolute, "access.log").getPath};
     |  server {
     |    listen $port ssl;
     |    server_name localhost;
     |    ssl_certificate ${File(absolute, "server.crt").getPath};
     |    ssl_certificate_key ${File(absolute, "server.key").getPath};
     |    # optional_no_ca: request a client certificate but do not validate it against a CA.
     |    # RFC 8705's self-signed and registered-subject methods are both validated at the
     |    # application layer (auth's OAuthClientService), not by the terminator -- nginx's
     |    # only job is completing the handshake and forwarding what it saw. Naming the CA
     |    # here (rather than skipping this file, which nginx does not allow even in this
     |    # mode) is not for that validation, which optional_no_ca skips -- it is what nginx
     |    # advertises as its one acceptable issuer in the handshake's CertificateRequest, and
     |    # a JDK-provider TLS client's default key manager will offer no certificate at all
     |    # if none of its own match an issuer on that list (see genInternalTlsCertificate's
     |    # own comment). Every certificate this dev/e2e stack signs is signed by this CA for
     |    # exactly that reason.
     |    ssl_client_certificate ${File(absolute, "ca.crt").getPath};
     |    ssl_verify_client optional_no_ca;
     |    location / {
     |      proxy_pass http://127.0.0.1:$upstreamPort;
     |      proxy_set_header Host $$host;
     |      # RFC 8705 §6.5: the header/encoding the default tenant is configured to read
     |      # (OAuthClient.mtlsCertificateHeader in e2e's Flows.scala; MutualTlsSpec's
     |      # `urlEncodedPem`). `$$ssl_client_escaped_cert` is empty when the connection
     |      # presented no certificate, and proxy_set_header omits a header entirely rather
     |      # than forwarding an empty value -- so a client_secret/private_key_jwt call
     |      # through this same port arrives at auth exactly as if this terminator were not
     |      # here at all.
     |      proxy_set_header ssl-client-cert $$ssl_client_escaped_cert;
     |    }
     |  }
     |}
     |""".stripMargin

// A secret is written into a config as a `${VAR}` placeholder, never as the optional `${?VAR}`. The
// optional form drops the key from the resolved config when the variable is missing, so a broken secret
// pipeline (OpenBao, External Secrets, Vault, a k8s Secret that lacks a key) would surface only when
// some code path first reads that key, possibly long after boot and with a message that does not name
// the gap. With `${VAR}` the config fails to load and names the unresolved substitution. In docker-local
// and vps versola-cli resolves the placeholders; in k8s they resolve from the environment of the pod,
// which the chart fills from the Secret the operator built out of the generated files.
//
// `usePlaceholder` is a parameter rather than a mutable value closed over from the top level like
// `interactive`: it is decided from local vals inside genEnv (isDockerLocal, isVps, isKubernetes), so
// there is no top-level state for a top-level def to read.
def secretField(usePlaceholder: Boolean, value: String, envVar: String): String =
  if usePlaceholder then s"$${$envVar}" else "\"" + value + "\""

// The same as secretField, for values that the non-placeholder paths wrap in HOCON triple quotes (the
// RSA private keys and JWK sets) instead of a plain quoted string; those paths stay exactly as they were.
def secretKeyField(usePlaceholder: Boolean, value: String, envVar: String): String =
  if usePlaceholder then s"$${$envVar}" else "\"\"\"" + value + "\"\"\""

// Writes the values that secretField / secretKeyField turned into placeholders as plain `KEY=value`
// lines (dotenv shape, not JSON: this script has no JSON dependency). That is what both consumers read:
// docker compose's env files and `kubectl create secret --from-env-file`.
//
// Before writing, the key set is checked against SecretSchema (below): a key written here that the schema
// does not list, or a schema key that is not written, stops the run and names the keys, never their values.
def writeGeneratedSecrets(dir: File, target: SecretTarget, service: String, secrets: Seq[(String, String)]): Unit =
  writeGeneratedSecrets(dir, target, service, secrets, omitted = Set.empty)

// `omitted`: schema keys this service's config of THIS run does not ask for, so none is written (the administrator's bootstrap password,
// for a further cell: see bootstrapBlock).
def writeGeneratedSecrets(dir: File, target: SecretTarget, service: String, secrets: Seq[(String, String)], omitted: Set[String]): Unit =
  SecretSchema.verifyKeys(target, service, secrets.map((k, _) => k), omitted)
  val content = secrets.map((k, v) => s"$k=$v").mkString("\n") + "\n"
  writeFile(dir, s"$service.generated-secrets.env", content)

// ── Secret schema ────────────────────────────────────────────────────────
// The one declarative list of every secret a deployment needs: what it is
// called, which services receive it, how it is shaped, and what to do when a
// deployment doesn't have it yet. versola-cli reads the JSON this script
// writes next to the configs (secrets.schema.json, see SecretSchema.toJson)
// to decide, before deploying a new version, which secrets are missing from
// the secret store and may be taken from this run's freshly generated
// candidates. Values are still generated by this script, not by the CLI.
//
// `enum` is Scala 3's closed set of alternatives (like a Java enum, and what
// `sealed trait` + `case object`s used to be); `final case class` is an
// immutable record with equals/copy/toString generated for it.

/** How a value is shaped. `json` is the name written to secrets.schema.json. */
enum SecretType(val json: String):
  /** `size` bytes in URL-safe base64. gen-env writes it without padding, but the services decode it
    * with Java's URL decoder, which also accepts `=` padding: a consumer validates the DECODED
    * length (padding optional), not the number of characters. Only for values whose decoder
    * enforces that length (`Secret.Bytes16/Bytes32`); anything looser is `Opaque`. */
  case Base64Url extends SecretType("base64url")

  /** RSA private key, PKCS#8 DER in standard base64. No `size`: gen-env generates 2048 bits, but
    * `PrivateKeyUtil.parse` accepts any modulus and an imported key (develop.md, "Onboarding") may
    * be 3072 or 4096, so the modulus is not a promise about every value the store may hold. */
  case RsaPrivateKey extends SecretType("rsa-private-key")

  /** A signing private key, PKCS#8 DER in standard base64, RSA or EC: gen-env generates an EC P-256
    * key, an existing deployment may still hold an RSA one, and `SecretConfig.signingPrivateKey`
    * accepts both. No `size` for the same reason as [[RsaPrivateKey]]. */
  case SigningPrivateKey extends SecretType("signing-private-key")

  /** `{"keys":[...]}`: public JWKs, wrapped the way central's bootstrap.jwks expects. */
  case JwkSet extends SecretType("jwk-set")

  /** One public JWK, single-line JSON. */
  case PublicJwk extends SecretType("public-jwk")

  /** One private JWK (carries `d`), single-line JSON. */
  case PrivateJwk extends SecretType("private-jwk")

  /** An identifier derived together with a key, not random (`edge-<date>`). */
  case KeyId extends SecretType("key-id")

  /** No shape, no size: a value the operator can set (a prompt, a flag, an imported existing
    * password), so nothing may be validated about it. A secret is only `Base64Url` etc. when
    * every value the store may hold has that shape, not merely the one gen-env generates. */
  case Opaque extends SecretType("opaque")

/** What a deployment does when a secret is absent from its secret store. */
enum OnMissing(val json: String):
  /** Take this run's generated candidate. */
  case Generate extends OnMissing("generate")

  /** Take the candidate on a first install only; on an upgrade a missing value is an
    * error, because something already depends on the real one: either something outside the
    * store holds it (POSTGRES_PASSWORD: the role in Postgres has a password of its own), or
    * data it protects is stored (PASSWORDS_SECRET, REFRESH_TOKENS_SECRET, CLIENT_SECRETS_SECRET, DIRECTORY_SECRET,
    * EDGE_TOKEN_ENC_KEY, CENTRAL_RESOURCE_SECRET, the signing, edge and utils key pairs). */
  case GenerateOnFirstInstallOnly extends OnMissing("generate-on-first-install-only")

  /** Never generated here; the operator supplies it. */
  case External extends OnMissing("external")

/** The deployment targets that write *.generated-secrets.env (`local` writes none). */
enum SecretTarget(val json: String):
  case DockerLocal extends SecretTarget("docker-local")
  case Vps extends SecretTarget("vps")
  case K8s extends SecretTarget("k8s")

/**
  * @param services who receives it: the *.generated-secrets.env of each service listed. A
  *                 value shared by several services is listed once, with all of them. The
  *                 same name in several entries (one service each) is separate values -- a
  *                 consumer keys a secret by (name, service), never by name alone.
  *                 `utils` is not a service but the holder of the `utils` client's private
  *                 key; it never reaches a *.generated-secrets.env (see `file`).
  * @param size     Base64Url: bytes before encoding; otherwise None.
  * @param group    secrets that only work as a set (a key pair split across services,
  *                 tied together by a kid): all of a group's members are taken, or none.
  * @param since    the schema `Revision` in which this secret first appeared. It lets a
  *                 consumer tell, on an upgrade, a secret that is NEW in this version (not in
  *                 the store yet because nothing could have put it there: generate it) from one
  *                 that was LOST (the store held it, or should have: stop). Everything the
  *                 schema started with is 1. A secret added later gets the `Revision` it is
  *                 added in -- see `Revision`.
  * @param file     the file this script writes the value to instead of a
  *                 *.generated-secrets.env, when it isn't in one.
  */
final case class SecretSpec(
    name: String,
    services: List[String],
    tpe: SecretType,
    size: Option[Int],
    group: Option[String],
    onMissing: OnMissing,
    targets: Set[SecretTarget],
    since: Int,
    file: Option[String] = None,
)

object SecretSchema:
  /** The version of the FORMAT of secrets.schema.json (which fields an entry has and what they
    * mean). Bumped only when that changes incompatibly. Not the same thing as `Revision`: this
    * says how to read the file, `Revision` says which secrets it lists. A reader treats a file
    * with no `revision` at the top and no `since` in an entry as revision 1 / since 1: the
    * fields were added compatibly, so SchemaVersion stays 1. */
  val SchemaVersion = 1

  /** The revision of the CONTENT of the schema: which secrets it lists, counting from 1.
    *
    * Rule for whoever adds a secret to `specs`: raise `Revision` by one and give the new secret
    * `since = Revision`. versola-cli compares a secret's `since` with the revision of the
    * deployment it is upgrading from: a secret introduced after that deployment is new and may
    * be generated; one that already existed then and is gone from the store is lost, and for a
    * `generate-on-first-install-only` secret that is an error. Forget to raise it, and a new
    * `generate-on-first-install-only` secret looks like one that always existed, so an upgrade
    * stops on it as "lost" -- a safe refusal, never a silent regeneration, but a refusal on every
    * upgrade until it is fixed. (For `generate` and `external` secrets a forgotten bump changes
    * nothing the consumer acts on.)
    *
    * The revision is one number for the whole file, across targets: a secret that exists on k8s
    * only raises it for vps and docker-local too. A consumer must RECORD the revision it last
    * applied for a deployment (a deployment with no record is revision 1) and compare `since`
    * with that; this file only says what the current content is. Removing or renaming a secret
    * is not described by `since`. */
  val Revision = 3

  /** `since` of everything the schema started with: the secrets that existed before it had a
    * revision at all. Deliberately a constant of its own and not `Revision`, which moves. */
  private val Baseline = 1

  /** The services whose *.generated-secrets.env this script writes. */
  val Services: List[String] = List("auth", "central", "edge")

  /** `utils` plus the services above: every valid entry in SecretSpec.services. */
  private val Holders: Set[String] = Services.toSet + "utils"

  private val everywhere: Set[SecretTarget] = SecretTarget.values.toSet
  // The Postgres password and the admin bootstrap password are placeholdered out only on vps
  // and k8s -- see the comment on `authExtras` in genEnv, and pgPassDefault / bootstrapPasswordDefault.
  // They differ between the two, so each has an entry per target below.

  /** A value k8s takes from the operator's prompt or flag: nothing here generates it, and
    * nothing about its shape is promised. */
  private def k8sOperatorSecret(name: String, service: String, since: Int = Baseline): SecretSpec =
    SecretSpec(name, List(service), SecretType.Opaque, None, None, OnMissing.External, Set(SecretTarget.K8s), since)

  private def base64Url(
      name: String,
      services: List[String],
      bytes: Int,
      onMissing: OnMissing = OnMissing.Generate,
      since: Int = Baseline,
  ): SecretSpec =
    SecretSpec(name, services, SecretType.Base64Url, Some(bytes), None, onMissing, everywhere, since)

  /** A value that persisted data depends on: a hash key, an at-rest encryption key, a signing
    * key. Losing it after the first install doesn't rotate it, it destroys what it protects --
    * so a store that lacks it on an upgrade is an error, not an invitation to generate. */
  private def bound(name: String, services: List[String], bytes: Int, since: Int = Baseline): SecretSpec =
    base64Url(name, services, bytes, OnMissing.GenerateOnFirstInstallOnly, since)

  /** A value the services decode as a plain `Secret` (base64url of ANY length) or as text: the
    * generated one has a size, but nothing rejects another, so no size is promised. */
  private def opaque(
      name: String,
      services: List[String],
      onMissing: OnMissing = OnMissing.Generate,
      since: Int = Baseline,
  ): SecretSpec =
    SecretSpec(name, services, SecretType.Opaque, None, None, onMissing, everywhere, since)

  private def grouped(
      name: String,
      services: List[String],
      tpe: SecretType,
      size: Option[Int],
      group: String,
      file: Option[String] = None,
      onMissing: OnMissing = OnMissing.Generate,
      since: Int = Baseline,
  ): SecretSpec =
    SecretSpec(name, services, tpe, size, Some(group), onMissing, everywhere, since, file)

  /** Every secret, in the order they are written. The sizes mirror the `rand(rng, N)` calls in
    * genEnv; check-secret-schema.sh decodes the generated values and compares their length. */
  val specs: List[SecretSpec] = List(
    // auth
    base64Url("ACCESS_TOKENS_SECRET", List("auth"), 32),
    // The AES key central encrypts client secrets, JWKS signing keys, edge keys and resource secrets with at rest.
    bound("CLIENT_SECRETS_SECRET", List("auth", "central"), 16),
    // The MAC key of every stored refresh token: a fresh one turns each of them, the long-lived
    // on-device offline_access ones included, into invalid_grant for good.
    bound("REFRESH_TOKENS_SECRET", List("auth"), 32),
    // Losing the next three (and the cookie and DPoP secrets below) only signs users out or
    // fails in-flight codes and requests, which expire within minutes; they stay `generate`.
    base64Url("AUTH_CODES_SECRET", List("auth"), 32),
    base64Url("SESSIONS_SECRET", List("auth"), 32),
    // The key every stored password hash is computed with: a new one fails every login.
    bound("PASSWORDS_SECRET", List("auth"), 16),
    base64Url("CONVERSATION_COOKIE_SECRET", List("auth"), 32),
    base64Url("SESSION_COOKIE_SECRET", List("auth"), 32),
    base64Url("USER_AGENT_COOKIE_SECRET", List("auth"), 32),
    base64Url("PAR_REQUESTS_SECRET", List("auth"), 32),
    base64Url("DPOP_NONCES_SECRET", List("auth"), 32),
    // Keys the hash of a phone number or address in the antifraud event log. A new one does no harm beyond
    // events before and after it no longer matching, so it stays `generate`.
    base64Url("ANTIFRAUD_SUBJECT_SECRET", List("auth"), 32, since = 2),
    // The signing key auth holds and the public JWKS central serves for it: auth matches the
    // key to its JWKS entry (RSA modulus, or proof of possession for EC), and the entry needs a
    // usable `alg`. EC P-256 (ES256) from gen-env; an older deployment may still hold an RSA key.
    // (a fresh pair next to the real one leaves two kids in play -- develop.md, "Onboarding")
    grouped("JWT_PRIVATE_KEY", List("auth"), SecretType.SigningPrivateKey, None, "jwt", onMissing = OnMissing.GenerateOnFirstInstallOnly),
    // The auth's service key (versolauth/versola#1050): the private half and its kid at auth (`central.private-key`,
    // `central.key-id`), the public half at central (`auth.public-keys`). It signs auth's calls to central and opens
    // what central encrypts to it; central already trusts the public half: a fresh pair makes every call 401.
    grouped(
      "AUTH_SERVICE_PRIVATE_KEY",
      List("auth"),
      SecretType.RsaPrivateKey,
      None,
      "auth-service-key",
      onMissing = OnMissing.GenerateOnFirstInstallOnly,
      since = 2,
    ),
    grouped(
      "AUTH_SERVICE_KEY_ID",
      List("auth"),
      SecretType.KeyId,
      None,
      "auth-service-key",
      onMissing = OnMissing.GenerateOnFirstInstallOnly,
      since = 2,
    ),
    // The public half of central's service key, which signs central's calls to auth (`central.public-key-jwk`).
    grouped(
      "CENTRAL_SERVICE_PUBLIC_JWK",
      List("auth"),
      SecretType.PublicJwk,
      None,
      "central-service-key",
      onMissing = OnMissing.GenerateOnFirstInstallOnly,
      since = 2,
    ),
    // central
    // central's service key (`service-key.private-key`, `service-key.key-id`); auth holds the public half above.
    grouped(
      "CENTRAL_SERVICE_PRIVATE_KEY",
      List("central"),
      SecretType.RsaPrivateKey,
      None,
      "central-service-key",
      onMissing = OnMissing.GenerateOnFirstInstallOnly,
      since = 2,
    ),
    grouped(
      "CENTRAL_SERVICE_KEY_ID",
      List("central"),
      SecretType.KeyId,
      None,
      "central-service-key",
      onMissing = OnMissing.GenerateOnFirstInstallOnly,
      since = 2,
    ),
    // The public half of auth's service key (`auth.public-keys`).
    grouped(
      "AUTH_SERVICE_PUBLIC_JWK",
      List("central"),
      SecretType.PublicJwk,
      None,
      "auth-service-key",
      onMissing = OnMissing.GenerateOnFirstInstallOnly,
      since = 2,
    ),
    // central decodes it as a plain `Secret` (any length), and keeps the stored one once the
    // resource exists (seedAuthResource); auth reads it back by sync, so `generate` is harmless.
    opaque("ACCOUNT_RESOURCE_SECRET", List("central")),
    // Seeded into central's database once, AES-encrypted (seedCentralResource creates the resource
    // only if it is absent) and checked there by authorizeBasic. Edge gets it by sync, but cert-sync
    // and operator tools present the value from the store, so a fresh one after the first install
    // is a 401 for them. (A rotation through the admin API changes central's copy, not the store's.)
    opaque("CENTRAL_RESOURCE_SECRET", List("central"), OnMissing.GenerateOnFirstInstallOnly),
    // What the key of the identifier MACs in central's directory of users is derived from (IdentifierDirectory). Only
    // central holds it. With a fresh one no stored phone, email or login is found, and each registers a second account.
    bound("DIRECTORY_SECRET", List("central"), 32, since = 3),
    grouped("JWKS_JSON", List("central"), SecretType.JwkSet, None, "jwt", onMissing = OnMissing.GenerateOnFirstInstallOnly),
    // The edge's key pair: the private half and its kid at the edge, the public half at central.
    // (central already trusts the real public key: a fresh edge pair makes every sync call 401)
    grouped("EDGE_PUBLIC_JWK", List("central"), SecretType.PublicJwk, None, "edge-key", onMissing = OnMissing.GenerateOnFirstInstallOnly),
    // The `utils` client's key pair: the public half at central, the private half in the file
    // below (and, once versola-cli stores it, under the pseudo-service `utils`). central re-applies
    // the public half on every boot (seedUtilityClient), and loadgen/versola-cli hold the private
    // half outside the store, so a fresh pair on an upgrade silently locks them out.
    grouped("UTILITY_CLIENT_PUBLIC_JWK", List("central"), SecretType.PublicJwk, None, "utils", onMissing = OnMissing.GenerateOnFirstInstallOnly),
    // edge
    grouped("EDGE_PRIVATE_KEY", List("edge"), SecretType.RsaPrivateKey, None, "edge-key", onMissing = OnMissing.GenerateOnFirstInstallOnly),
    grouped("EDGE_KEY_ID", List("edge"), SecretType.KeyId, None, "edge-key", onMissing = OnMissing.GenerateOnFirstInstallOnly),
    // Encrypts the refresh tokens edge keeps in its session table (EdgeService.storeSession). With a
    // fresh key every existing session fails AES-GCM decryption in refreshSession, which surfaces as
    // a server error rather than a re-login. EDGE_SESSIONS_SECRET and EDGE_NATIVE_BLOB_KEY below
    // are not like this: the first is not read by edge today, the second seals short-lived blobs
    // that fail cleanly as `Unreadable`.
    bound("EDGE_TOKEN_ENC_KEY", List("edge"), 32),
    base64Url("EDGE_SESSIONS_SECRET", List("edge"), 32),
    // edge decodes it as a plain `Secret` (any length) and only compares it, so no size is promised.
    opaque("EDGE_INTERNAL_SECRET", List("edge")),
    base64Url("EDGE_DPOP_NONCE_SALT", List("edge"), 32),
    // The AES-256-GCM key edge seals the native-app blob with (`native.blob-key`).
    base64Url("EDGE_NATIVE_BLOB_KEY", List("edge"), 32),
    // vps: one password for all three services (verifySharedPostgresPassword), generated once.
    // Opaque although vps generates 24 random bytes (`rand(rng, 24)`): --*-postgres-password
    // overrides it, and an existing deployment's real password (develop.md, "Onboarding") is
    // whatever it is. The type is a promise about every value the store may hold, so a
    // consumer validating "24-byte base64url" would reject those.
    SecretSpec(
      "POSTGRES_PASSWORD",
      List("auth", "central", "edge"),
      SecretType.Opaque,
      None,
      None,
      OnMissing.GenerateOnFirstInstallOnly,
      Set(SecretTarget.Vps),
      Baseline,
    ),
    // k8s: three Postgres instances, three passwords the operator types (--*-postgres-password);
    // the chart keeps them under separate keys. The same name in several entries, one service
    // each, means separate values -- see SecretSpec.services.
    k8sOperatorSecret("POSTGRES_PASSWORD", "auth"),
    k8sOperatorSecret("POSTGRES_PASSWORD", "central"),
    k8sOperatorSecret("POSTGRES_PASSWORD", "edge"),
    // vps generates 16 random bytes, but --admin-password overrides them: opaque for the same reason.
    SecretSpec(
      "ADMIN_BOOTSTRAP_PASSWORD",
      List("auth"),
      SecretType.Opaque,
      None,
      None,
      OnMissing.Generate,
      Set(SecretTarget.Vps),
      Baseline,
    ),
    // k8s: whatever the operator types (--admin-password); the default is not generated.
    k8sOperatorSecret("ADMIN_BOOTSTRAP_PASSWORD", "auth"),
    // Written to a file of its own, in every target that writes a *.generated-secrets.env.
    grouped(
      "UTILS_PRIVATE_KEY_JWK",
      List("utils"),
      SecretType.PrivateJwk,
      None,
      "utils",
      file = Some("utils.private-key.jwk"),
      onMissing = OnMissing.GenerateOnFirstInstallOnly,
    ),
  )

  def parseTarget(name: String): Option[SecretTarget] = SecretTarget.values.find(_.json == name)

  def forTarget(target: SecretTarget): List[SecretSpec] = specs.filter(_.targets.contains(target))

  /** The keys `service`'s *.generated-secrets.env must hold on `target`. */
  def keysFor(target: SecretTarget, service: String): Set[String] =
    forTarget(target).filter(_.services.contains(service)).map(_.name).toSet

  /** vps's schema entry for POSTGRES_PASSWORD is one value for auth, central and edge. The three
    * `--*-postgres-password` flags are accepted there too, so this stops a run that gives them
    * different values. Names the flags, never the values. */
  def verifySharedPostgresPassword(auth: String, central: String, edge: String): Unit =
    if auth != central || auth != edge then
      throw RuntimeException(
        "on vps auth, central and edge share one Postgres password, so --auth-postgres-password, " +
          "--central-postgres-password and --edge-postgres-password must be the same value " +
          "(or all left out); k8s is the target with a password per service",
      )

  /** Stops the run when `written` (the keys about to be written, names only) isn't exactly the
    * schema's set for `service` on `target`. The message names keys and nothing else. */
  def verifyKeys(target: SecretTarget, service: String, written: Seq[String]): Unit =
    verifyKeys(target, service, written, omitted = Set.empty)

  /** The same, for a run whose config leaves out `omitted` of the schema's keys for `service`: they are expected not to be written. */
  def verifyKeys(target: SecretTarget, service: String, written: Seq[String], omitted: Set[String]): Unit =
    val expected = keysFor(target, service) -- omitted
    val actual = written.toSet
    val missing = (expected -- actual).toList.sorted
    val unexpected = (actual -- expected).toList.sorted
    val repeated = written.diff(written.distinct).distinct.sorted
    if missing.nonEmpty || unexpected.nonEmpty || repeated.nonEmpty then
      throw RuntimeException(
        s"secret schema mismatch for $service.generated-secrets.env on ${target.json}: " +
          s"in the schema but not written: [${missing.mkString(", ")}]; " +
          s"written but not in the schema: [${unexpected.mkString(", ")}]; " +
          s"written twice: [${repeated.mkString(", ")}]",
      )

  /** Everything wrong with `candidates` as a schema, as messages; empty when it is sound. */
  def problems(candidates: List[SecretSpec], revision: Int = Revision): List[String] =
    val revisionProblem = if revision < 1 then List(s"revision must be at least 1, not $revision") else Nil
    // A name may repeat (k8s has a POSTGRES_PASSWORD per service), but not for the same service
    // on the same target: that would be two answers to one question.
    val slots = candidates.flatMap(spec => for target <- spec.targets.toList; service <- spec.services yield (spec.name, service, target.json))
    val duplicateNames = slots.diff(slots.distinct).map((name, _, _) => name).distinct.sorted
    val perSpec = candidates.flatMap: spec =>
      val noServices = if spec.services.isEmpty then List(s"${spec.name}: no services") else Nil
      val unknownServices =
        spec.services.filterNot(Holders.contains).map(service => s"${spec.name}: unknown service $service")
      val noTargets = if spec.targets.isEmpty then List(s"${spec.name}: no targets") else Nil
      val sizeProblem = (spec.tpe, spec.size) match
        case (SecretType.Base64Url, None) => List(s"${spec.name}: ${spec.tpe.json} needs a size")
        case (SecretType.Base64Url, Some(size)) if size <= 0 => List(s"${spec.name}: size must be positive")
        case (SecretType.Base64Url, Some(_)) => Nil
        case (_, Some(_)) => List(s"${spec.name}: ${spec.tpe.json} takes no size")
        case (_, None) => Nil
      // A secret that isn't in a *.generated-secrets.env must say which file holds it, and
      // the other way round; `utils` is the only holder with no such file.
      val holdsFile = spec.services.contains("utils")
      val fileProblem =
        if holdsFile && spec.file.isEmpty then List(s"${spec.name}: held by utils but names no file")
        else if !holdsFile && spec.file.nonEmpty then List(s"${spec.name}: names a file but is in a *.generated-secrets.env")
        else Nil
      // 1 is the oldest revision there is, and nothing can have appeared in a revision that
      // doesn't exist yet.
      val sinceProblem =
        if spec.since < 1 || spec.since > revision then
          List(s"${spec.name}: since ${spec.since} is outside 1..$revision")
        else Nil
      noServices ++ unknownServices ++ noTargets ++ sizeProblem ++ fileProblem ++ sinceProblem
    val groupProblems = candidates
      .flatMap(spec => spec.group.map(_ -> spec))
      .groupBy((group, _) => group)
      .toList
      .sortBy((group, _) => group)
      .flatMap: (group, members) =>
        val specsOfGroup = members.map((_, spec) => spec)
        val tooSmall = if specsOfGroup.size < 2 then List(s"group $group: fewer than two members") else Nil
        val targetSets = specsOfGroup.map(_.targets).distinct
        val split = if targetSets.size > 1 then List(s"group $group: members are not on the same targets") else Nil
        // A set is taken whole or not at all, so it can't be generated on upgrade for one member only.
        val policies = specsOfGroup.map(_.onMissing).distinct
        val mixed = if policies.size > 1 then List(s"group $group: members have different onMissing") else Nil
        // The members are one unit, so they appeared together.
        val sinces = specsOfGroup.map(_.since).distinct
        val unevenSince = if sinces.size > 1 then List(s"group $group: members have different since") else Nil
        tooSmall ++ split ++ mixed ++ unevenSince
    revisionProblem ++ duplicateNames.map(name => s"duplicate name $name") ++ perSpec ++ groupProblems

  /** `s` as a JSON string literal. This script has no JSON dependency (see the comment on
    * writeGeneratedSecrets), and the schema only holds names and fixed words, but escaping
    * costs nothing and keeps the output valid whatever a name turns into. */
  private def jsonString(s: String): String =
    val out = StringBuilder("\"")
    s.foreach: ch =>
      ch match
        case '"' => out ++= "\\\""
        case '\\' => out ++= "\\\\"
        case '\n' => out ++= "\\n"
        case '\r' => out ++= "\\r"
        case '\t' => out ++= "\\t"
        case other if other < ' ' => out ++= "\\u%04x".format(other.toInt)
        case other => out += other
    out += '"'
    out.toString

  /** secrets.schema.json for `target`: only the entries that exist on it, so versola-cli has no
    * target logic to get wrong. No values -- names, shapes and policies only. */
  def toJson(target: SecretTarget): String =
    val entries = forTarget(target).map: spec =>
      val services = spec.services.map(jsonString).mkString("[", ",", "]")
      val size = spec.size.fold("null")(_.toString)
      val group = spec.group.fold("null")(jsonString)
      val file = spec.file.fold("null")(jsonString)
      "    {" +
        s""""name":${jsonString(spec.name)},""" +
        s""""services":$services,""" +
        s""""type":${jsonString(spec.tpe.json)},""" +
        s""""size":$size,""" +
        s""""group":$group,""" +
        s""""onMissing":${jsonString(spec.onMissing.json)},""" +
        s""""since":${spec.since},""" +
        s""""file":$file""" +
        "}"
    List(
      "{",
      s"""  "schemaVersion": $SchemaVersion,""",
      s"""  "revision": $Revision,""",
      s"""  "target": ${jsonString(target.json)},""",
      """  "secrets": [""",
      entries.mkString(",\n"),
      "  ]",
      "}",
      "",
    ).mkString("\n")

// The authorization-server metadata central is seeded with. Top level so a spec can read it.
// subject_types_supported is ["public"] only: `sub` is always the user id, and nothing
// implements pairwise identifiers (OIDC Core §8.1), so advertising it would be wrong.
def defaultServerMetadata(authUrl: String): String =
  s"""{
     |  "issuer": "$authUrl",
     |  "authorization_endpoint": "$authUrl/authorize",
     |  "token_endpoint": "$authUrl/token",
     |  "userinfo_endpoint": "$authUrl/userinfo",
     |  "jwks_uri": "$authUrl/.well-known/jwks.json",
     |  "introspection_endpoint": "$authUrl/introspect",
     |  "revocation_endpoint": "$authUrl/revoke",
     |  "pushed_authorization_request_endpoint": "$authUrl/par",
     |  "end_session_endpoint": "$authUrl/logout",
     |  "scopes_supported": ["openid", "profile", "email", "address", "phone", "offline_access"],
     |  "response_types_supported": ["code", "code id_token"],
     |  "response_modes_supported": ["query", "fragment", "jwt", "query.jwt", "fragment.jwt"],
     |  "code_challenge_methods_supported": ["S256"],
     |  "grant_types_supported": ["authorization_code", "client_credentials", "refresh_token"],
     |  "subject_types_supported": ["public"],
     |  "id_token_signing_alg_values_supported": ["ES256"],
     |  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt"],
     |  "token_endpoint_auth_signing_alg_values_supported": ["ES256", "PS256"],
     |  "dpop_signing_alg_values_supported": ["ES256", "PS256"],
     |  "request_object_signing_alg_values_supported": ["ES256", "PS256"],
     |  "claims_supported": ["sub", "iss", "aud", "exp", "iat", "jti", "nonce", "auth_time", "acr", "amr", "sid"],
     |  "frontchannel_logout_supported": true,
     |  "frontchannel_logout_session_supported": true,
     |  "backchannel_logout_supported": true,
     |  "backchannel_logout_session_supported": true,
     |  "authorization_response_iss_parameter_supported": true
     |}""".stripMargin

case class RsaKey(privateB64: String, jwk: String, kid: String)

/** `alg` only changes the JWK's own claim about itself -- an RSA key pair signs the same
  * way under RS256 or PS256, so this is what decides which one a deployment publishes.
  */
def genRsaKey(rng: SecureRandom, kid: String, alg: String = "RS256"): RsaKey =
  val kpg = KeyPairGenerator.getInstance("RSA")
  kpg.initialize(2048, rng)
  val kp = kpg.generateKeyPair()
  val privKey = kp.getPrivate.asInstanceOf[RSAPrivateCrtKey]
  val pubKey = kp.getPublic.asInstanceOf[RSAPublicKey]
  val n = b64url(pubKey.getModulus)
  val e = b64url(pubKey.getPublicExponent)
  val jwk = s"""{"kty":"RSA","e":"$e","use":"sig","kid":"$kid","alg":"$alg","n":"$n"}"""
  RsaKey(b64std(privKey.getEncoded), jwk, kid)

/** `privateJwk` is the same pair as one JWK carrying `d`, for the one consumer that signs
  * from a JWK rather than PKCS#8 -- loadgen's `provision.provisioner-private-key`. */
case class EcKey(privateB64: String, jwk: String, kid: String, privateJwk: String)

/** P-256 is the only curve ES256 signs on. Unlike an RSA modulus, a coordinate is fixed
  * width (32 bytes here) and never carries a leading sign byte to strip -- `b64url` would
  * strip a genuine leading zero byte instead, so coordinates get their own encoding.
  */
def genEcKey(rng: SecureRandom, kid: String): EcKey =
  val kpg = KeyPairGenerator.getInstance("EC")
  kpg.initialize(java.security.spec.ECGenParameterSpec("secp256r1"), rng)
  val kp = kpg.generateKeyPair()
  val privKey = kp.getPrivate.asInstanceOf[java.security.interfaces.ECPrivateKey]
  val pubKey = kp.getPublic.asInstanceOf[java.security.interfaces.ECPublicKey]
  def coordinate(value: java.math.BigInteger): String =
    val raw = value.toByteArray
    val fixed =
      if raw.length == 32 then raw
      else if raw.length > 32 then raw.takeRight(32)
      else Array.fill[Byte](32 - raw.length)(0) ++ raw
    Base64.getUrlEncoder.withoutPadding.encodeToString(fixed)
  val x = coordinate(pubKey.getW.getAffineX)
  val y = coordinate(pubKey.getW.getAffineY)
  val jwk = s"""{"kty":"EC","crv":"P-256","x":"$x","y":"$y","use":"sig","kid":"$kid","alg":"ES256"}"""
  val privateJwk = s"""{"kty":"EC","crv":"P-256","x":"$x","y":"$y","d":"${coordinate(privKey.getS)}","use":"sig","kid":"$kid","alg":"ES256"}"""
  EcKey(b64std(privKey.getEncoded), jwk, kid, privateJwk)

/** The deployment's JWT signing key: an EC P-256 key under ES256, with a `jwt-es256-<date>` kid. */
def genJwtSigningKey(rng: SecureRandom, today: String): EcKey = genEcKey(rng, s"jwt-es256-$today")

/** The JWKS central is bootstrapped with: only the public half of the key auth holds. */
def jwtJwks(jwtKey: EcKey): String = s"""{"keys":[${jwtKey.jwk}]}"""

/** What a further cell of a deployment takes from the first cell's secrets, and what it makes for itself (versolauth/versola#547).
  *
  * Central compares what each cell says it holds (`CellFingerprints.Names` in `auth`) and refuses to move a user between cells that differ
  * (`cell_settings_differ`): a user moved to a cell that hashes passwords, MACs refresh tokens or signs session cookies under another secret
  * cannot sign in there. gen-env makes every secret fresh at random in every run, whatever the target, so a further cell has to be given the
  * first cell's values: `--shared-secrets-from=<the first cell's auth.generated-secrets.env>`. The file is the one `writeGeneratedSecrets`
  * wrote for `auth` (`KEY=value` lines), so only the targets that write it (docker-local, vps, k8s) can use the flag.
  *
  * The service key pair, the cell id, the database password and every secret of a cell that only that cell uses are the cell's own, always
  * generated here. The issuer (`--auth-url`) and `mutual-tls.external-url` (`--mtls-domain`) are fingerprinted too but are not secrets: they
  * are flags, and are the same value in every run.
  */
object CellSecrets:
  /** The secrets in `CellFingerprints.Names`, by the environment name they travel under. `password-hashing`, `issuer` and
    * `mutual-tls-external-url` of that list are not secrets (see above). */
  val Fingerprinted: List[String] = List(
    "PASSWORDS_SECRET",
    "REFRESH_TOKENS_SECRET",
    "SESSIONS_SECRET",
    "SESSION_COOKIE_SECRET",
    "USER_AGENT_COOKIE_SECRET",
    "ANTIFRAUD_SUBJECT_SECRET",
  )

  /** Equal across cells for a reason of their own, which central does not compare: `JWT_PRIVATE_KEY` is the key every cell signs its tokens with,
    * and a cell finds it among the keys central publishes (`JwksService.resolveSigningKey`), so a key of its own is no key that central
    * lists; `CLIENT_SECRETS_SECRET` is listed by the schema for `auth` and `central` together. */
  val AlsoShared: List[String] = List("JWT_PRIVATE_KEY", "CLIENT_SECRETS_SECRET")

  val Names: List[String] = Fingerprinted ++ AlsoShared

  /** The `KEY=value` lines of an env file; a line without `=` or starting with `#` is skipped. The value is everything after the first `=`
    * (a base64 key ends with `=`). */
  def parse(content: String): Map[String, String] =
    content.linesIterator.map(_.trim).filter(line => line.nonEmpty && !line.startsWith("#") && line.contains('=')).map { line =>
      val at = line.indexOf('=')
      line.substring(0, at) -> line.substring(at + 1)
    }.toMap

  /** The shared values in `content`. Fails naming the keys that are missing or empty, never a value. */
  def sharedFrom(content: String, source: String): Map[String, String] =
    val found = parse(content)
    val missing = Names.filter(name => found.get(name).forall(_.isEmpty))
    if missing.nonEmpty then
      throw RuntimeException(
        s"--shared-secrets-from $source does not hold ${missing.mkString(", ")}: it must be the auth.generated-secrets.env of the first cell",
      )
    Names.map(name => name -> found(name)).toMap

  def read(file: String): Map[String, String] =
    val content = scala.util.Try(java.nio.file.Files.readString(java.nio.file.Path.of(file))).fold(
      e => throw RuntimeException(s"cannot read --shared-secrets-from $file: ${e.getMessage}"),
      identity,
    )
    sharedFrom(content, file)

  /** Whether the run must have the flag: a further cell for a target whose secrets are not one store's (vps and k8s). docker-local takes its
    * values from the one OpenBao of the stand (an existing value wins over a generated one), so there a fresh value is replaced by the first
    * cell's, and the flag is allowed but not required. A target that writes no secrets file cannot take it at all. */
  def required(extraCell: Boolean, target: String): Boolean = extraCell && (target == "vps" || target == "k8s")

  /** The refusal of a further cell for a target that needs the flag, or of the flag where it makes no sense. */
  def problem(extraCell: Boolean, hasShared: Boolean, target: String): Option[String] =
    if required(extraCell, target) && !hasShared then
      Some(
        s"a further cell (--central-public-jwk-file) of target $target needs --shared-secrets-from=<the first cell's auth.generated-secrets.env>: " +
          s"every secret is generated fresh in each run, and central refuses to move a user between cells that differ (cell_settings_differ) in " +
          s"${Fingerprinted.mkString(", ")}",
      )
    else if hasShared && !extraCell then Some("--shared-secrets-from is for a further cell: it goes with --central-public-jwk-file and --cell-id")
    else None

@main def genEnv(args: String*): Unit =
  cliArgs = parseCliArgs(args)
  val rng = SecureRandom()
  // A further cell takes what central compares across cells from the first cell's secrets (CellSecrets); empty for any other run.
  val sharedSecrets: Map[String, String] = cliArgs.get("shared-secrets-from").filter(_.nonEmpty).fold(Map.empty[String, String])(CellSecrets.read)
  def sharedOr(name: String, generated: => String): String = sharedSecrets.getOrElse(name, generated)

  // ── Key pairs ─────────────────────────────────────────────────────────────────
  println("Generating EC (P-256) and RSA-2048 key pairs...")

  val today = java.time.LocalDate.now.toString
  // JWT signing key: auth signs access tokens and ID tokens with the private half; central serves
  // the public half in the JWKS so auth/edge/admin-console can verify those tokens. ES256, the
  // product's default (`JwksRecord.algorithmPreference`): FAPI 1.0 Advanced §8.6 and FAPI 2.0
  // permit ES256 or PS256, and with the native crypto provider ES256 costs ~14% fewer cores per
  // request. It is an EC P-256 key: auth matches its `jwt.private-key` to this JWKS entry by
  // proof of possession (`JwksService.resolveSigningKey`), and central stores the entry
  // verify-only (`BootstrapService.seedJwks`).
  // Only this key is published: an extra verify-only key whose private half nobody holds would
  // be confusing (develop.md, "Onboarding"). An operator who wants PS256 generates a key in
  // central and selects it for the tenant, which publishes it then.
  // A further cell signs with the first cell's key (CellSecrets.AlsoShared): only its private half is used by this run's auth.conf.
  val jwtKey = sharedSecrets.get("JWT_PRIVATE_KEY").fold(genJwtSigningKey(rng, today))(shared => EcKey(shared, "", "", ""))
  // Edge key: central encrypts each edge's client secrets with the public half and
  // verifies the edge's sync tokens against it; the edge signs/decrypts with the private half.
  val generatedEdgeKey = genRsaKey(rng, s"edge-$today", alg = "PS256")
  // Service keys (versolauth/versola#1050): auth signs its calls to central with `authServiceKey` and central
  // verifies them with its public half; central signs its calls to auth with `centralServiceKey`. Every further
  // cell of a deployment has a pair of its own: a run with --cell-id and --central-public-jwk-file (below).
  val centralServiceKey = genRsaKey(rng, s"central-$today", alg = "PS256")
  val jwks = jwtJwks(jwtKey)

  // ── Admin user ID ─────────────────────────────────────────────────────────────
  val adminUserId = genUUIDv7(rng) // stable across restarts; seeded in both auth and central

  // ── Random secrets ────────────────────────────────────────────────────────────
  val clientSecretsSecret = sharedOr(
    "CLIENT_SECRETS_SECRET",
    rand(rng, 16),
  )                                   // shared: auth + central (central: AES key of client secrets, signing keys, resource secrets at rest)
  val directorySecret = rand(rng, 32) // central only: the key of the identifier MACs in its directory of users is derived from it
  val accessTokensSecret = rand(rng, 32)
  val refreshTokensSecret = sharedOr("REFRESH_TOKENS_SECRET", rand(rng, 32))
  val authCodesSecret = rand(rng, 32)
  val sessionsSecret = sharedOr("SESSIONS_SECRET", rand(rng, 32))
  val passwordsSecret = sharedOr("PASSWORDS_SECRET", rand(rng, 16))
  val conversationCookieSecret = rand(rng, 32) // auth only: signs the __Host-SSO_CONVERSATION cookie
  val sessionCookieSecret = sharedOr("SESSION_COOKIE_SECRET", rand(rng, 32))
  val userAgentCookieSecret = sharedOr("USER_AGENT_COOKIE_SECRET", rand(rng, 32)) // auth only: signs the __Host-SSO_USER_AGENT_ID cookie
  val edgeTokenEncKey = rand(rng, 32)
  val edgeSessionsSecret = rand(rng, 32)
  val edgeInternalSecret = rand(rng, 32) // authorizes edge's non-prod /service/configuration/sync
  val parRequestsSecret = rand(rng, 32)  // auth only: keys the stored request_uri references
  val dpopNoncesSecret = rand(rng, 32)   // auth only: authenticates DPoP-Nonce values
  val antifraudSubjectSecret =
    sharedOr("ANTIFRAUD_SUBJECT_SECRET", rand(rng, 32)) // auth only: keys the hash of a destination in the antifraud event log
  // Edge's own nonce space, kept apart from auth's: RFC 9449 §9 has the resource server
  // issue nonces under its own key, so a nonce minted by auth is not valid at edge.
  val edgeDpopNonceSalt = rand(rng, 32)
  // edge only: seals the state of a native app's login that is in flight between /native/start and /native/complete
  val edgeNativeBlobKey = rand(rng, 32)
  val accountResourceSecretGenerated = rand(rng, 32) // central: seeds the "auth" resource record; auth fetches it decrypted via registry sync
  val centralResourceSecretGenerated =
    rand(rng, 32) // central: seeds its own "central" resource record; edge fetches it to proxy admin calls (auth.scala's authorizeBasic)
  // central: seeds bootstrap.utility-client with the public half; the private half is loadgen's
  // provision.provisioner-private-key. See `utilityKey`'s use below for where each half goes.
  val utilityKey = genEcKey(rng, "utils")

  // ── Environment ───────────────────────────────────────────────────────────────
  println("\n── Environment ───────────────────────────────────────────────────────")
  // target picks which of this script's own branches to run (network
  // defaults, interactive vs non-interactive) -- see `env` below for why
  // this is deliberately a different question from "what environment name
  // gets written into the config".
  val target = prompt("  Target [local]: ", "local", flag = "target")
  val isLocal = target == "local"
  // docker-local is for "versola bootstrap local": auth/central/edge each run
  // in their own container on one Docker Compose bridge network, instead of
  // sharing the host's network the way "local" (above) and prod both assume.
  // Same idea as isLocal — skip prompts, use defaults — but the defaults
  // themselves have to be different: "localhost" from inside one container
  // doesn't reach a service running in another container, so anything that's
  // a real network call (not just a JWT issuer string) needs to point at the
  // other container's Compose service name instead. See versola-cli's
  // manual-test/README.md for how these values were worked out by hand
  // before being made the default here.
  val isDockerLocal = target == "docker-local"
  // vps is for "versola configure vps": auth/central/edge run as Docker
  // containers with `network_mode: host` on the one real VPS (see
  // deploy.md) -- no bridge network, no Compose service-name addressing,
  // so internal calls go through 127.0.0.1 instead. Non-interactive like
  // docker-local, for the same reason: this is driven by the CLI calling
  // versola-tools non-interactively, not a person typing at a prompt.
  // Unlike docker-local's throwaway Postgres container, the VPS's Postgres
  // role already exists outside this script's control -- see the comment
  // on pgPassDefault below.
  val isVps = target == "vps"
  // k8s is for installing the charts under k8s/ into a cluster the operator brings. Unlike vps, no
  // versola-cli target drives it: it is an occasional bootstrap run by a person, and it stays
  // interactive because the topology it serves needs a human's answers -- up to three independent
  // Postgres instances, and an auth address inside the cluster that differs from the public one
  // behind an Ingress. Every secret is placeholdered out, and the operator builds the Secrets the
  // chart consumes from the generated files (see versola.secretEnv in k8s/versola/templates/_helpers.tpl).
  val isKubernetes = target == "k8s"
  // The literal string written into the generated config's own `env`
  // field below -- deliberately a different variable from `target` above,
  // which only picks which of THIS script's own branches to run (network
  // defaults, interactive vs not). "vps" is a target, not an environment:
  // the same VPS could run "prod" today and "qa" tomorrow, so target
  // alone can't answer what belongs in this field (goshacodes' review on
  // versolauth/versola#176: "vps is not an env ... if you need
  // customization, you need a separate param").
  //
  // EnvName.parse (see util/EnvName.scala) treats "prod" and every name
  // ending in it as EnvName.Prod; every other value becomes
  // EnvName.Test(value), which gates test-only behavior (e.g.
  // deterministic OTP codes instead of real delivery, per
  // BootstrapService.adminAuthFactors/adminPhone) that must never run
  // against a deployment serving real users.
  //
  // docker-local's throwaway stack has no such ambiguity -- it's always a
  // test env, fixed here rather than asked about. vps reads it from
  // ENV_NAME instead of hardcoding "prod": entrypoint.sh's caller
  // (versola-cli, non-interactively) sets that explicitly, so it's a
  // param this script is handed, not one it guesses from target -- see
  // versola-cli's pullAndRunTools for where that's set. k8s is a target
  // too, not an environment (the chart deploys a production as readily as
  // a campaign stand), so it asks, defaulting to production: writing the
  // target's name here used to turn every k8s deployment into a test
  // environment with fixed one-time codes. Everything else (isLocal, and
  // real interactive deployments where a human just types the name at the
  // prompt above) keeps using target verbatim, same as always -- typing
  // "prod" here still works exactly like it did before vps existed as a
  // non-interactive target.
  val env =
    if isDockerLocal then "docker-local"
    else if isVps then sys.env.getOrElse("ENV_NAME", "prod")
    else if isKubernetes then
      prompt(
        "  Environment name (a name ending in \"prod\" is production, anything else a test environment with fixed one-time codes) [prod]: ",
        "prod",
        flag = "env",
      )
    else target
  // Every secret field this script generates becomes a `${VAR}` HOCON placeholder (never the optional
  // `${?VAR}` form, so a missing value fails fast at config load, naming the substitution) in
  // docker-local, vps and k8s -- see secretField's own comment. The name is historical: for the two
  // Docker targets versola-cli resolves the placeholders against OpenBao, and for k8s nothing in this
  // repository does: the operator builds a Secret from the generated .env files and points the
  // chart's `secrets.existingSecret` at it.
  val useOpenBao = isDockerLocal || isVps || isKubernetes
  val configurationCacheRefreshInterval = if isLocal || isDockerLocal then "1 minute" else "5 minutes"
  // Defaults for the Postgres user and password prompts, computed once so the Auth, Central and Edge
  // sections below do not each repeat the target switch.
  //
  // vps's password looks random-per-run below (rand(rng, 24) does run
  // every time), but what actually reaches the config is whatever
  // secretField placeholders it into -- versola-cli resolves that against
  // OpenBao the same as any other secret, and an existing value there wins
  // over this freshly generated one. So this value only becomes the real
  // password on the first `configure` against an empty OpenBao: versola-cli
  // then stores it and prints the CREATE ROLE / ALTER ROLE statement that
  // gives the `versola_app` role this password (see deploy.md, "Database, role and schemas"), and
  // every later run reuses the stored one. A server whose role already has
  // a password of its own gets that one written into OpenBao instead (see
  // develop.md, "Onboarding a deployment that already has secrets").
  val pgUserDefault = if isDockerLocal then "versola" else if isVps then "versola_app" else "dev"
  val pgPassDefault = if isDockerLocal then "versola" else if isVps then rand(rng, 24) else "1234"
  // isLocal, docker-local and vps are all non-interactive; only the values differ.
  interactive = !(isLocal || isDockerLocal || isVps)
  if isLocal then println("  local env — using defaults, skipping prompts")
  if isDockerLocal then println("  docker-local env — using bridge-network defaults, skipping prompts")
  if isVps then println("  vps env — using host-network defaults, skipping prompts")
  if isKubernetes then println("  k8s env — interactive, every secret placeholdered out")
  // An edge outside the cluster has no certificate of its own to name in its `central` block: it enrolls with a one-time token and
  // `central` issues it (`central.identity`), and an edge names its certificate one way or the other, never both. The `versola-edge`
  // chart's `central.conf`, which `edge.conf` includes last (the include is written below), supplies the identity, the pins and the
  // addresses. Its signing key is the one `central` showed when the edge was registered, not one generated here: the operator gives the
  // key id and the key file, and a run without them stops.
  val remoteEdge = isKubernetes && promptYN(
    "  Does this edge run outside the cluster, enrolling with a token (the versola-edge chart)?",
    flag = "remote-edge",
  )
  // The id the edge was registered under in `central` (its own, not `edge-default`, which the installation seeds for its in-cluster edge).
  val edgeConfigId =
    if remoteEdge then prompt("  Edge ID, as registered in central [edge-default]: ", "edge-default", flag = "edge-id") else "edge-default"
  val edgeKey: RsaKey =
    if !remoteEdge then generatedEdgeKey
    else
      val keyId = prompt("  Edge key id, as central showed it when the edge was registered: ", flag = "edge-key-id").trim
      val keyFile = prompt("  File with the edge's private key, as central showed it: ", flag = "edge-private-key-file").trim
      if keyId.isEmpty || keyFile.isEmpty then
        throw RuntimeException(
          "--remote-edge needs --edge-key-id and --edge-private-key-file: the key of a remote edge is the one central showed when the edge was registered (a key generated here would not match what central holds)",
        )
      val raw = scala.util.Try(java.nio.file.Files.readString(java.nio.file.Path.of(keyFile))).fold(
        e => throw RuntimeException(s"cannot read --edge-private-key-file $keyFile: ${e.getMessage}"),
        identity,
      )
      // central shows base64url; the stored form is the standard alphabet, which every edge release reads
      val standard = raw.filterNot(_.isWhitespace).replace('-', '+').replace('_', '/')
      val padded = standard + "=" * ((4 - standard.length % 4) % 4)
      scala.util.Try(
        java.security.KeyFactory.getInstance("RSA").generatePrivate(
          java.security.spec.PKCS8EncodedKeySpec(java.util.Base64.getDecoder.decode(padded)),
        ),
      ).fold(
        _ => throw RuntimeException(s"$keyFile does not hold a base64 PKCS#8 RSA private key"),
        _ => (),
      )
      // the public half is central's to hold: nothing of this run's central configuration uses it
      RsaKey(padded, "", keyId)

  // A further cell of an installation that already runs (versolauth/versola#1050): its `auth` has a pair of its own (generated
  // above like any other run's) and trusts the central that exists, whose service key this run did not generate -- its public half
  // is the one `central.service-public-key.jwk` of the run that made that central. Given that file, this run writes the auth side
  // (and the edge's) only, the way a remote edge's run does: a central.conf made here would carry a service key nobody trusts.
  val extraCell = cliArgs.get("central-public-jwk-file").exists(_.nonEmpty)
  CellSecrets.problem(extraCell, sharedSecrets.nonEmpty, target).foreach(message => throw RuntimeException(message))
  if extraCell && sharedSecrets.isEmpty then
    println(
      s"  WARNING: a further cell with target $target and no --shared-secrets-from: its secrets are fresh, so central will refuse to move users between " +
        s"it and the first cell (cell_settings_differ) unless ${CellSecrets.Fingerprinted.mkString(", ")} are made equal by hand",
    )
  // The cell this auth is (see cellIdLine below). Named in its key's kid: central refuses two cells with the same kid, and two
  // runs on one day would otherwise both say `auth-<date>`.
  val cellId: Option[String] = cliArgs.get("cell-id").filter(_.nonEmpty).orElse(if isLocal then Some("local-1") else None)
  // The partition central serves (`partition-id`, required): central writes it at its first start and the id does not change afterwards, so it is
  // asked for. `--partition-id` for any target, PARTITION_ID for vps (set by its caller, like ENV_NAME); the local targets have one of their own.
  val partitionId: String =
    cliArgs.get("partition-id").filter(_.nonEmpty).getOrElse:
      if isLocal || isDockerLocal then "local"
      else if isVps then sys.env.get("PARTITION_ID").map(_.trim).filter(_.nonEmpty).getOrElse("default")
      else if extraCell then "default" // a further cell has no central of its own
      else prompt("  Partition ID (one jurisdiction; it cannot be changed after central's first start) [default]: ", "default")
  val authServiceKey = genRsaKey(rng, cellId.fold(s"auth-$today")(id => s"auth-$id-$today"), alg = "PS256")
  val centralServicePublicJwk: String =
    if !extraCell then centralServiceKey.jwk
    else
      val file = cliArgs("central-public-jwk-file")
      val raw = scala.util.Try(java.nio.file.Files.readString(java.nio.file.Path.of(file))).fold(
        e => throw RuntimeException(s"cannot read --central-public-jwk-file $file: ${e.getMessage}"),
        identity,
      ).trim
      if !raw.startsWith("{") || !raw.contains("\"kid\"") || raw.contains("\"d\":") then
        throw RuntimeException(s"$file does not hold a public JWK with a kid (the central.service-public-key.jwk of the run that made central)")
      raw

  // central's own resource secret (`bootstrap.resource-secret`): the Basic credential edge sends when it
  // proxies admin calls to central, and what `loadgen provision` ends up using through edge. Emitted for
  // every target, so that no deployment leaves it to be generated inside central: BootstrapService fills
  // the secret in ONCE, the first time the `central` resource does not exist, which makes a value
  // missing at first boot unrecoverable by configuration alone (versolauth/versola#380). Pinned in local
  // dev so that e2e can hardcode it; everywhere else a placeholder. The line ends with a newline on
  // purpose: the template appends the closing brace right after it, and the newline is what leaves
  // that brace on a line of its own.
  val centralResourceSecret =
    if isLocal then "ZGV2LWNlbnRyYWwtYWRtaW4tc2VjcmV0LTMyYnl0ZXM" else centralResourceSecretGenerated
  val bootstrapResourceSecretLine =
    s"  resource-secret = ${secretField(useOpenBao, centralResourceSecret, "CENTRAL_RESOURCE_SECRET")}\n"

  // The client `loadgen provision` authenticates as to central's admin API: its id is fixed to `utils`, and
  // loadgen's own config (provision.provisioner-client-id) has to name the same string.
  //
  // It authenticates with RFC 7523 `private_key_jwt` and DPoP-bound tokens, which is what the
  // default tenant's FAPI 2.0 profile admits (versolauth/versola#424, #445). Central gets the
  // public half; loadgen gets the private half as `provision.provisioner-private-key`:
  //   - local: a pinned pair, so e2e and a developer's loadgen can hardcode the private half
  //     the same way they do every other pinned local secret. Dev only -- it is committed.
  //   - docker-local, vps, k8s: this run's own pair. The public half is placeholdered and
  //     travels in central.generated-secrets.env exactly like JWKS_JSON and EDGE_PUBLIC_JWK, so
  //     OpenBao's existing-value-wins rule keeps central's key stable across runs. The private
  //     half goes to its own file, `utils.private-key.jwk`, and is deliberately
  //     NOT in any *.generated-secrets.env: versola-cli loads those into the container they
  //     are named for, and central must never hold the key that authenticates as `utils`.
  //     That file is authoritative only for the run that first populated central's OpenBao:
  //     a later run generates a fresh pair, and where the stored public half is not the one
  //     placeholdered (no OpenBao: k8s) central would take the new one on its next boot, so
  //     only the file from the first run matches what central trusts. Keep that file, not a
  //     regenerated one -- which is why the schema marks the pair first-install-only.
  //   A deployment that seeded `utils` with a client_secret under an older generator cannot take
  //   this config as is: central refuses a boot that calls for another method than the client
  //   holds (see k8s/README.md, "Upgrading a deployment that already seeded utils").
  // UTILS_PRIVATE_KEY_JWK (the JWK itself, i.e. the contents of utils.private-key.jwk from an
  // earlier run) reuses that pair instead of generating one, so a deployment that already holds
  // its key -- every k8s one, which has nothing like versola-cli's OpenBao to keep it -- gets a
  // central.conf that still matches it. versola-cli does the equivalent itself from OpenBao.
  val reusedUtilityKey: Option[(String, String)] =
    sys.env.get("UTILS_PRIVATE_KEY_JWK").map(_.trim).filter(_.nonEmpty).map: jwk =>
      def field(name: String): String =
        s""""$name"\\s*:\\s*"([^"]*)"""".r.findFirstMatchIn(jwk).map(_.group(1)).getOrElse(
          throw RuntimeException(s"UTILS_PRIVATE_KEY_JWK has no \"$name\" member"),
        )
      val kid = s""""kid"\\s*:\\s*"([^"]*)"""".r.findFirstMatchIn(jwk).map(_.group(1)).getOrElse("utils")
      field("d") // must be a private key
      val publicJwk =
        s"""{"kty":"${field("kty")}","crv":"${field("crv")}","x":"${field("x")}","y":"${field("y")}","use":"sig","kid":"$kid","alg":"ES256"}"""
      (publicJwk, jwk)
  val utilityPublicJwk =
    if isLocal then
      """{"kty":"EC","crv":"P-256","x":"Rst-brXjn7AQChQkaCwR6Vf5-nlVw4SDw-swh8g3GdU","y":"gD6MZlaRGOf1MColB6GhG5N3TdvJGsiF1J7_jYNAgfo","use":"sig","kid":"utils-local","alg":"ES256"}"""
    else reusedUtilityKey.fold(utilityKey.jwk)(_._1)
  val utilityPrivateJwk =
    if isLocal then
      """{"kty":"EC","crv":"P-256","x":"Rst-brXjn7AQChQkaCwR6Vf5-nlVw4SDw-swh8g3GdU","y":"gD6MZlaRGOf1MColB6GhG5N3TdvJGsiF1J7_jYNAgfo","d":"jWGh5lV46NJ3RwT8kJ5lfBeBTGBtXnM5V3gwgAEYpXM","use":"sig","kid":"utils-local","alg":"ES256"}"""
    else reusedUtilityKey.fold(utilityKey.privateJwk)(_._2)
  // Several lines rather than one, so unlike the resource-secret line above it supplies its
  // own newlines (every line ends in one, the last included), and nothing follows it on a line.
  val bootstrapUtilityClientLines =
    "  utility-client {\n" +
      "    client-id = \"utils\"\n" +
      s"    public-key-jwk = ${secretKeyField(useOpenBao, utilityPublicJwk, "UTILITY_CLIENT_PUBLIC_JWK")}\n" +
      "  }\n"

  // Same reasoning for the "auth" resource secret: e2e tests call auth's additional
  // listener (Account Settings) directly, with the Basic credentials edge would use.
  val accountResourceSecret =
    if isLocal then "ZGV2LWF1dGgtYWNjb3VudC1zZWNyZXQtMzJieXRlcyE" else accountResourceSecretGenerated

  // Same reasoning again: e2e calls edge's own /service/configuration/sync directly, so
  // it needs a value it can hardcode rather than one generated fresh on every run.
  val edgeInternalSecretValue =
    if isLocal then "ZGV2LWVkZ2UtaW50ZXJuYWwtc2VjcmV0LTMyYnl0ZSE" else edgeInternalSecret

  // ── Service URLs ──────────────────────────────────────────────────────────────
  // authUrl      – public-facing URL (JWT issuer, server metadata, browser redirects via edge).
  // authInternalUrl – where an edge reaches auth's main port (the OAuth/OIDC surface) from inside the deployment.
  //                   Defaults to authUrl; override in k8s / service-mesh deployments.
  //                   Not where central calls auth: that is authAdditionalUrl (auth's APORT), further down.
  section("\n── Service URLs ──────────────────────────────────────────────────────")
  // authUrl is a public-facing string (JWT issuer, browser redirects) — it
  // never needs to be a Docker service name, even in docker-local, since
  // browsers/JWT verifiers reach it via the host's published port either way.
  val authUrlDefault = if isDockerLocal then "http://localhost:2821" else if isVps then requiredEnv("AUTH_URL") else "http://localhost:9003"
  val authUrl = prompt(s"  Auth public URL [$authUrlDefault]: ", authUrlDefault, flag = "auth-url")
  val passkeyRpId = URI.create(authUrl).getHost
  // authInternalUrl, unlike authUrl, IS a real network call — an edge uses it
  // to reach auth server-to-server. Defaulting this to authUrl
  // (as the non-docker-local branch below does) is correct when both share
  // the host's network, but would silently break in docker-local: a
  // container can't reach auth via "localhost", it needs auth's Compose
  // service name.
  val authInternalDefault = if isDockerLocal then "http://auth:8080" else authUrl
  val authInternalUrl = prompt(s"  Auth internal URL [$authInternalDefault]: ", authInternalDefault, flag = "auth-internal-url")
  // edgeInternalUrl / edgeInternalTrustPath -- versola-internal-url and
  // versola-internal-trusted-certificates in edge's own config (EdgeConfig.scala), which
  // SSOClient.scala uses only for the calls it makes as an RFC 8705 mutual-TLS client. Not
  // authInternalUrl above: that is the plain address of auth's main port, which this must not start rerouting.
  //
  // isLocal alone gets a real TLS terminator (nginx, generated below) rather than reusing
  // authInternalUrl's plain address: SSOClient.scala fails closed without a trust anchor for
  // this credential (there is no secure default to fall back to -- see its own comment), so
  // e2e's mTLS-fronted client can only be exercised against something that actually
  // terminates TLS. docker-local/vps/interactive are left exactly as before -- absent here,
  // same as every environment before this credential existed -- until whoever operates one
  // decides what terminates TLS in front of their own auth.
  val edgeInternalTlsDir = File("edge/dev/internal-tls")
  val edgeInternalTlsPort = 9443
  // An edge outside the cluster cannot reach auth by the cluster's Service name: it uses auth's public address.
  val edgeInternalUrl = if isLocal then s"https://localhost:$edgeInternalTlsPort" else if remoteEdge then authUrl else authInternalUrl
  val edgeInternalTrustPath: Option[String] =
    if isLocal then Some(File(edgeInternalTlsDir, "server.crt").getAbsolutePath) else None
  // #353: `central-admin` is authenticated by edge with `tls_client_auth`, which is the only
  // credential the default tenant's FAPI 2.0 profile admits for it.
  //
  // isLocal: through that same terminator, with a certificate generated here. The CA has to
  // exist before central's config is rendered, because the certificate it signs goes into that
  // config; it is generated here, once, and not again when the files are written below -- a
  // second CA would leave this certificate signed by an issuer nginx no longer advertises.
  //
  // docker-local/vps: no terminator, and no certificate in the config at all -- central issues
  // it, through the step-ca it already issues edge-fronted clients' certificates from
  // (`client-certificates`), and renews it. Edge presents it to auth's own mutual-TLS listener
  // (edge.conf's `native`), which trusts that same CA. The header names are only what the
  // default tenant records so that central will register an `mtlsAuth` at all (see
  // `validateMtlsTermination`): the listener's handshake is what auth reads, and the proxy in
  // front of auth clears that header (`proxy_params.conf.template`), so nothing outside can
  // assert a certificate through it. k8s stays on its client_secret until the chart is wired
  // for the same (bootstrap seeds it outside the profile, with a warning -- see
  // BootstrapService).
  val centralAdminMtlsLines =
    if isLocal then
      genInternalTlsCertificate(edgeInternalTlsDir)
      val pem = genCentralAdminCertificate(edgeInternalTlsDir)
      "  central-admin-mtls {\n" +
        "    certificate = \"\"\"" + pem + "\"\"\"\n" +
        "    certificate-header = \"ssl-client-cert\"\n" +
        "    certificate-encoding = \"urlEncodedPem\"\n" +
        "  }\n"
    else if isDockerLocal || isVps then
      "  central-admin-mtls {\n" +
        "    certificate-header = \"ssl-client-cert\"\n" +
        "    certificate-encoding = \"urlEncodedPem\"\n" +
        "  }\n"
    else ""
  val edgeInternalTrustLine =
    edgeInternalTrustPath.fold("")(path => s"""versola-internal-trusted-certificates = ["$path"]\n""")
  // #440: the CA central issues edge client certificates from, for a registration that asks for
  // one. The terminator's own, for the reason central-admin's certificate is signed by it: it is
  // the one issuer nginx advertises, so the only one edge will present a certificate from. Auth's
  // mutual-TLS listener trusts it as well (`authMutualTlsTrustedClients` below), so the same
  // certificate serves an edge-fronted native client there. isLocal alone, like the CA itself.
  val centralClientCertificateAuthorityBlock =
    if isLocal then
      s"""
         |client-certificate-authority {
         |  certificate = "${File(edgeInternalTlsDir, "ca.crt").getAbsolutePath}"
         |  private-key = "${File(edgeInternalTlsDir, "ca.key").getAbsolutePath}"
         |}
         |""".stripMargin
    else ""
  // RFC 7030 EST under /.well-known/est/: a client registered with `estEnrollment` gets and renews its mTLS
  // client certificate from auth, which central issues. Needs the `mutual-tls` block above (renewal is
  // served on that listener only), so it is written wherever that is. `local` has it on, for e2e; elsewhere
  // it is opt-in with EST_ENABLED=true, because it opens a route on the public listener.
  val estEnabled =
    sys.env.get("EST_ENABLED").map(_.trim).filter(_.nonEmpty) match
      case None => isLocal
      case Some("true") => true
      case Some("false") => false
      case Some(other) => throw RuntimeException(s"EST_ENABLED must be true or false, not '$other'")
  // The CA `cacerts` hands out: the one central issues clients' certificates from, alone. Never the trust anchors of
  // the listener, which may hold the CA of edges as well. `local` issues from the terminator's CA
  // (`centralClientCertificateAuthorityBlock`); elsewhere the operator names the file.
  val estCaCertificates =
    if !estEnabled then ""
    else if isLocal then File(edgeInternalTlsDir, "ca.crt").getAbsolutePath
    // The chart mounts the client CA alone (`<release>-client-only-ca`); with `pki.issuerRef` set for every role the edge and
    // client CA are the same CA, and so is this file.
    else if isKubernetes then "/app/mtls/client-trust/ca.crt"
    else
      sys.env.get("EST_CA_CERTIFICATES").map(_.trim).filter(_.nonEmpty).getOrElse(
        throw RuntimeException(
          "EST_CA_CERTIFICATES is required when EST_ENABLED=true: the path, in auth's container, of a PEM file with the client CA alone",
        ),
      )
  val authEstBlock =
    if estEnabled then
      s"""
         |# RFC 7030 EST (/.well-known/est/): `simpleenroll` on the main listener, `simplereenroll` on the
         |# mutual-TLS listener. `cacerts` hands out `ca-certificates`, the client CA alone.
         |est {
         |  enabled         = true
         |  ca-certificates = "$estCaCertificates"
         |}
         |""".stripMargin
    else ""
  // The chain of a client certificate obtained through EST is short here, so that e2e can watch it end and
  // be extended, and a certificate may be renewed at any time of its life; every other target keeps central's defaults (a year,
  // re-approved by an operator; the last third of a certificate's life).
  val centralClientIdentityBlock =
    if isLocal then
      """
        |client-identity {
        |  max-age     = "20 seconds"
        |  renew-window = 1.0
        |}
        |""".stripMargin
    else ""
  val authAdditionalDefault =
    if isDockerLocal then "http://auth:8082"
    else if isVps then "http://127.0.0.1:8082"
    else if isLocal then "http://localhost:9007"
    else "http://localhost:8082"
  val authAdditionalUrl = prompt(s"  Auth additional URL [$authAdditionalDefault]: ", authAdditionalDefault, flag = "auth-additional-url")

  // RFC 8705 §5: `auth`'s own mutual-TLS listener, terminating TLS itself rather than
  // reading a header a proxy forwarded (contrast `edgeInternalTlsDir` above, which is that
  // header path's terminator). `isLocal`-only for the same reason `edgeInternalTlsDir` is:
  // docker-local/vps/interactive are left exactly as before -- absent, no listener -- until
  // whoever operates one decides what certificate it should present. e2e's own client
  // certificate is signed by the same CA and generated alongside it below.
  // Everywhere but `local`: where the listener's files are mounted, and the address edge reaches
  // it on -- auth's own host (authInternalUrl's) on the mutual-TLS port. docker-local/vps get the
  // files from the bundle's `mtls-init` service (a shared volume at /app/mtls); k8s from the
  // chart's `pki` block, which mounts a cert-manager Secret per purpose.
  val mtlsServerCertificate = if isKubernetes then "/app/mtls/server/tls.crt" else "/app/mtls/server.crt"
  val mtlsServerKey = if isKubernetes then "/app/mtls/server/tls.key" else "/app/mtls/server.key"
  // vps: auth's handshake accepts client certificates (client intermediate) and edge identities
  // (edge intermediate) -- one file holding both, never the root, which would accept every
  // intermediate. An edge's certificate is accepted by `/userinfo` as the proof that the edge verified a
  // token's holder (`edge-trusted-certificates`, the edge intermediate alone).
  val mtlsTrustedCertificates =
    if isKubernetes then "/app/mtls/trust/ca.crt" else if isVps then "/app/mtls/auth-trust.crt" else "/app/mtls/ca.crt"
  // The issuer of edge identities, on its own: a call to `/userinfo` over a certificate it signed (naming
  // `urn:versola:edge:<id>`) is taken as an edge's, which verified the token's holder itself. It must be a CA
  // that issues edge certificates and nothing else: vps and k8s have a dedicated one. docker-local has one CA
  // for everything, and central never issues a client a name in the edge namespace, so it is the CA named there.
  val mtlsEdgeTrustedCertificates =
    if isKubernetes then "/app/mtls/edge-trust/ca.crt" else if isVps then "/app/mtls/edge-ca.crt" else "/app/mtls/ca.crt"
  if isDockerLocal then
    println(
      "  WARNING: docker-local has one CA for edges and clients, and auth's `mutual-tls.edge-trusted-certificates` names it. " +
        "Only central refusing to issue a client a `urn:versola:edge:` name keeps a client from passing for an edge; " +
        "use vps or k8s (a dedicated edge CA) for anything but development.",
    )
  // Pins are lists: `.next.crt` is the certificate that replaces the leaf at the next rotation (a
  // copy of the current one while none is staged), so edge accepts both across the switch.
  // `--client-ip-header=<name>`: the edge stands behind a proxy (an ingress controller) that writes the client's address in that header,
  // and is reachable through it alone. Without the flag the edge takes the peer of the connection, which behind a proxy is the proxy:
  // every client is then one address to the rate limits, to auth's antifraud address rules and to the audit log. Never a default:
  // an edge that callers reach directly would believe a header they write themselves.
  val edgeClientIpHeader = cliArgs.get("client-ip-header").filter(_.nonEmpty)
  edgeClientIpHeader.filterNot(_.matches("[A-Za-z0-9-]+")).foreach: name =>
    System.err.println(s"--client-ip-header: '$name' is not a header name")
    sys.exit(2)
  val edgeClientIpLines = edgeClientIpHeader match
    case Some(name) => s"""client-ip = "forwarded"\nclient-ip-header = "$name""""
    case None => "client-ip = \"socket\"\n# client-ip-header = \"X-Real-IP\""
  val mtlsAuthPins =
    if isKubernetes then Seq("/app/mtls/auth-pin/tls.crt")
    else if isVps then Seq("/app/mtls/server.crt", "/app/mtls/server.next.crt")
    else Seq("/app/mtls/server.crt")
  // vps: authInternalUrl is the public domain there, which nothing proxies to this port -- edge
  // is on the same host and reaches the listener (bound to BIND_HOST) on loopback.
  // `--mtls-external-url` names it outright: every cell of a deployment must carry the same value (it is in the discovery document they all
  // answer), and a further cell has no `--auth-internal-url` of its own to derive the first cell's from.
  val mtlsExternalUrl =
    if isVps then "https://127.0.0.1:8083"
    else cliArgs.get("mtls-external-url").filter(_.nonEmpty).getOrElse(s"https://${URI.create(authInternalUrl).getHost}:8083")
  // vps, opt-in: the public name remote edges and external mTLS clients reach the listener on
  // (versola-cli publishes it through its proxy; `mtls-init` adds it to the leaf's SAN). Only
  // what auth advertises (`mtls_endpoint_aliases`) changes: the local edge keeps `mtlsExternalUrl`.
  // versola-tools' entrypoint has already validated the name as a bare DNS name.
  val mtlsPublicDomain = sys.env.get("MTLS_DOMAIN").filter(_.nonEmpty).filter(_ => isVps)
  val mtlsAdvertisedUrl = mtlsPublicDomain.fold(mtlsExternalUrl)(domain => s"https://$domain")
  val authMutualTlsDir = File("auth/dev/mtls")
  val centralMutualTlsDir = File("central/dev/mtls")
  val authMutualTlsPort = 9008
  val authMutualTlsUrl = s"https://localhost:$authMutualTlsPort"
  // The listener's own CA, which e2e's client certificate chains to, and the terminator's, which
  // central issues edge client certificates from (`centralClientCertificateAuthorityBlock`). One
  // PEM bundle: the trust manager loads every certificate in it.
  val authMutualTlsTrustedClients = File(authMutualTlsDir, "trusted-clients.crt")
  val authMutualTlsBlock =
    if isLocal then
      s"""
         |mutual-tls {
         |  certificate            = "${File(authMutualTlsDir, "server.crt").getAbsolutePath}"
         |  private-key            = "${File(authMutualTlsDir, "server.key").getAbsolutePath}"
         |  trusted-certificates   = "${authMutualTlsTrustedClients.getAbsolutePath}"
         |  # The CA that issued edge's own certificate (central/dev/mtls): /userinfo over a certificate it
         |  # signed is an edge's call, which verified the token's holder itself.
         |  edge-trusted-certificates = "${File(centralMutualTlsDir, "ca.crt").getAbsolutePath}"
         |  external-url           = "$authMutualTlsUrl"
         |  # An edge may end a client's mutual TLS and relay the certificate here (RFC 9440 `Client-Cert`, under /relayed), once
         |  # central permits the edge and the client's tenant accepts it. On for the local stack so that e2e can exercise it;
         |  # every other target leaves it off.
         |  accept-relayed-client-certificates = true
         |}
         |""".stripMargin
    else
      s"""
         |# RFC 8705 §5's listener (MPORT, #440). The files are put there by whatever issues them:
         |# the `mtls-init` service in the compose bundle (step-ca), or the chart's `pki` block
         |# (cert-manager) -- see develop.md "Certificate storage and rotation".
         |mutual-tls {
         |  certificate            = "$mtlsServerCertificate"
         |  private-key            = "$mtlsServerKey"
         |  trusted-certificates   = "$mtlsTrustedCertificates"
         |  # The issuer of edges' certificates, alone (see develop.md "Certificate storage and rotation"): what
         |  # lets an edge's call to /userinfo stand for the checks it made on the token's holder.
         |  edge-trusted-certificates = "$mtlsEdgeTrustedCertificates"
         |  external-url           = "$mtlsAdvertisedUrl"
         |}
         |""".stripMargin

  // Edge's back channel for native apps (#420): the `native` block turns on `/native/{start,complete,token,revoke}/{clientId}`, and
  // without it every one of them answers 404. Edge authenticates to auth there as an edge-fronted native client (`applicationType = native`,
  // `tls_client_auth`), directly on auth's mutual-TLS listener, and pins that listener's certificate -- not the terminator's, which is
  // only for the header-forwarding path. The certificate edge presents is the `edgeClientCertificate` central syncs. `local` pins
  // the one generated under `auth/dev/mtls`; every other target pins what its operator or chart provides (`mtlsAuthPins`).
  val edgeNativeBlock =
    if isLocal then
      s"""
         |native {
         |  auth-mutual-tls-url   = "$authMutualTlsUrl"
         |  trusted-certificates  = ["${File(authMutualTlsDir, "server.crt").getAbsolutePath}"]
         |  blob-key              = ${secretField(useOpenBao, edgeNativeBlobKey, "EDGE_NATIVE_BLOB_KEY")}
         |}
         |""".stripMargin
    else
      s"""
         |# #420/#440: edge's native-app back channel, straight to auth's mutual-TLS listener. The
         |# pin is a list so auth's listener certificate can be rotated with an overlap window.
         |native {
         |  auth-mutual-tls-url   = "$mtlsExternalUrl"
         |  trusted-certificates  = [${mtlsAuthPins.map(pin => s"\"$pin\"").mkString(", ")}]
         |  blob-key              = ${secretField(useOpenBao, edgeNativeBlobKey, "EDGE_NATIVE_BLOB_KEY")}
         |}
         |""".stripMargin

  // Edge's own mutual-TLS listener: the `/resources` routes for callers whose token is bound to their own certificate
  // (RFC 8705 §3) -- the plain listener cannot see it. Opt-in; written for `local` only, where e2e's callers are
  // `auth/dev/mtls`'s client certificates, so that CA is what the handshake validates them against. Served on
  // MPORT (default 8083). docker-local, vps and k8s write none: the operator names the certificates (develop.md).
  val edgeMutualTlsDir = File("edge/dev/mtls")
  val edgeMutualTlsBlock =
    if isLocal then
      s"""
         |# The `/resources` routes for callers that bring a certificate-bound token (RFC 8705 §3), on MPORT.
         |mutual-tls {
         |  certificate          = "${File(edgeMutualTlsDir, "server.crt").getAbsolutePath}"
         |  private-key          = "${File(edgeMutualTlsDir, "server.key").getAbsolutePath}"
         |  trusted-certificates = "${File(authMutualTlsDir, "ca.crt").getAbsolutePath}"
         |  external-url         = "https://localhost:8083"
         |  # The issuer's /token, /par, /introspect, /revoke and /userinfo for clients that present a certificate, relayed to
         |  # the user's cell with the certificate. The anchors are the ones auth's own listener trusts for clients.
         |  issuer-endpoints            = true
         |  issuer-trusted-certificates = "${File(authMutualTlsDir, "ca.crt").getAbsolutePath}"
         |}
         |""".stripMargin
    else ""

  // #554: central serves the edge surface (`/edge/*`) on its own mutual-TLS listener (MPORT), the
  // only place it does, and a public one: an edge connects from wherever it runs. The handshake
  // demands a certificate from the CA that issues edge certificates (`trusted-certificates`),
  // and `authorizeEdge` requires it to carry `urn:versola:edge:<edge id>` for the edge the token
  // names. Edge pins central's own leaf. docker-local/vps: issued by the bundle's `mtls-init`
  // into the shared volume at /app/mtls; k8s: by the chart's `pki` block (cert-manager); local:
  // generated here.
  val centralMutualTlsPort = 9011
  val edgeId = "edge-default"
  val centralMutualTlsCertificate =
    if isKubernetes then "/app/central-mtls/server/tls.crt" else "/app/mtls/central-server.crt"
  val centralMutualTlsKey =
    if isKubernetes then "/app/central-mtls/server/tls.key" else "/app/mtls/central-server.key"
  // vps: central trusts edge identities only (the edge intermediate), so a client certificate does
  // not even complete the handshake.
  val centralMutualTlsTrust =
    if isKubernetes then "/app/central-mtls/trust/ca.crt" else if isVps then "/app/mtls/edge-ca.crt" else "/app/mtls/ca.crt"
  val edgeCentralCertificate =
    if isKubernetes then "/app/central-mtls/client/tls.crt" else "/app/mtls/edge-client.crt"
  val edgeCentralKey =
    if isKubernetes then "/app/central-mtls/client/tls.key" else "/app/mtls/edge-client.key"
  val edgeCentralPins =
    if isKubernetes then Seq("/app/central-mtls/server-pin/tls.crt")
    else if isVps then Seq("/app/mtls/central-server.crt", "/app/mtls/central-server.next.crt")
    else Seq("/app/mtls/central-server.crt")
  val centralMutualTlsUrlDefault =
    if isDockerLocal then "https://central:8093"
    else if isVps then "https://127.0.0.1:8093"
    // k8s: central's Service in the release, on the port of this listener. The generator is not told the name of the release, and the
    // chart names the Service after it, so the host is the one of `--central-url` when that is given (the same Service) and the name of a
    // release called `versola` otherwise; an edge outside the cluster uses the public name (https://central.<domain>) instead.
    else if isKubernetes then
      val host = cliArgs.get("central-url").filter(_.nonEmpty).flatMap(url => Option(URI.create(url).getHost)).getOrElse("versola-central")
      s"https://$host:8093"
    else s"https://localhost:$centralMutualTlsPort"
  val centralMutualTlsUrl = prompt(
    s"  Central mutual-TLS URL, how edge reaches the edge surface [$centralMutualTlsUrlDefault]: ",
    centralMutualTlsUrlDefault,
    flag = "central-mutual-tls-url",
  )
  val centralMutualTlsBlock =
    if isLocal then
      s"""
         |# #554: the listener the edge surface is served on, and nowhere else.
         |mutual-tls {
         |  certificate          = "${File(centralMutualTlsDir, "server.crt").getAbsolutePath}"
         |  private-key          = "${File(centralMutualTlsDir, "server.key").getAbsolutePath}"
         |  trusted-certificates = "${File(centralMutualTlsDir, "trusted-edges.crt").getAbsolutePath}"
         |}
         |""".stripMargin
    else
      s"""
         |# #554: the listener the edge surface is served on (MPORT), and nowhere else. The files are put
         |# there by whatever issues them: the `mtls-init` service in the compose bundle (step-ca), or
         |# the chart's `pki` block (cert-manager). `trusted-certificates` must vouch for edge
         |# certificates only -- see develop.md "Certificate storage and rotation".
         |mutual-tls {
         |  certificate          = "$centralMutualTlsCertificate"
         |  private-key          = "$centralMutualTlsKey"
         |  trusted-certificates = "$centralMutualTlsTrust"
         |}
         |""".stripMargin
  val edgeCentralBlock =
    val (certificate, key, pins) =
      if isLocal then
        (
          File(centralMutualTlsDir, "edge-client.crt").getAbsolutePath,
          File(centralMutualTlsDir, "edge-client.key").getAbsolutePath,
          Seq(File(centralMutualTlsDir, "server.crt").getAbsolutePath),
        )
      else (edgeCentralCertificate, edgeCentralKey, edgeCentralPins)
    if remoteEdge then
      s"""central {
         |  url = "$centralMutualTlsUrl"
         |}""".stripMargin
    else
      s"""central {
         |  url = "$centralMutualTlsUrl"
         |  # The certificate this edge presents -- it must carry urn:versola:edge:$edgeId -- and the
         |  # pin for central's own leaf (a list, so it can be rotated with an overlap window).
         |  mutual-tls {
         |    certificate          = "$certificate"
         |    private-key          = "$key"
         |    trusted-certificates = [${pins.map(pin => s"\"$pin\"").mkString(", ")}]
         |  }
         |}""".stripMargin

  // centralUrl IS a real network call from both auth and edge, so it needs
  // the same treatment.
  // Reverted to 9001 (not 8090, which every other branch here uses) --
  // ci-cd.yml's e2e job hardcodes `PORT=9001` when it starts central
  // directly (not through Docker) for this exact "local" branch, so this
  // default has to keep matching that or auth can't reach it at all
  // (confirmed by hand: unifying this to 8090 broke that job outright --
  // auth retried against the wrong port until it OOM'd). goshacodes'
  // port-consistency comment on #176 was about the interactive-vs-docker
  // discrepancy in general; this one specific value turned out to be
  // load-bearing for CI, not just a cosmetic mismatch.
  val centralUrlDefault = if isDockerLocal then "http://central:8090" else if isVps then "http://127.0.0.1:8090" else "http://localhost:9001"
  val centralUrl = prompt(s"  Central URL [$centralUrlDefault]: ", centralUrlDefault, flag = "central-url")
  // edgeUrl is public-facing only, same reasoning as authUrl above — BUT
  // in docker-local, nginx (not edge's own port) is the actual public
  // entry point a browser can reach. edge's own port (8095) isn't
  // published to the host at all; the nginx config used by "versola
  // bootstrap local" (currently in the separate versola-cli repo, not
  // this one) already proxies /complete, /login, /resources,
  // /permissions through to edge internally. Confirmed by hand: pointing
  // this at 8095 sent the post-login redirect straight to a closed port
  // and the browser got ERR_CONNECTION_REFUSED right after a real login
  // succeeded.
  val edgeUrlDefault = if isDockerLocal then "http://localhost:2821" else if isVps then authUrl else "http://localhost:9005"
  val edgeUrl = prompt(s"  Edge URL [$edgeUrlDefault]: ", edgeUrlDefault, flag = "edge-url")
  section("\n── Auth service ──────────────────────────────────────────────────────")
  // Postgres is its own container in docker-local (compose service name
  // "postgres"), and all three services share one database via
  // ?currentSchema=, same as prod (see deploy.md) rather than each getting
  // its own database.
  //
  // pgHostDefault (host:port) is vps-only and, like AUTH_URL, has no
  // sensible default here: whether Postgres runs on the same box
  // (127.0.0.1, this deployment's current setup) or somewhere else
  // entirely (managed Postgres, a separate DB server) is specific to
  // whoever's deploying, not something this script should assume for
  // every future target (goshacodes' review on versolauth/versola#176:
  // "user should provide this URL, we should not set defaults"). One
  // value, not three -- all three services share the same host, just a
  // different ?currentSchema=.
  val pgHostDefault = if isVps then requiredEnv("POSTGRES_HOST") else ""
  // The services connect with `sslmode=verify-full` unless the URL says otherwise (see
  // PostgresTls), and refuse to start in prod when it is weaker. The bundled/local Postgres
  // speaks no TLS, so those targets say `sslmode=disable` explicitly; a remote vps database
  // gets the verified default, with its CA bundle set through `postgres.ssl-root-cert` if the
  // JVM does not already trust it (see deploy.md).
  // The database's name: `auth` unless the deployment says otherwise (vps only -- docker-local's
  // bundled Postgres creates `auth`). One value for all three services, like the host.
  val pgDatabase = sys.env.get("POSTGRES_DB").filter(_.nonEmpty).filter(_ => isVps).getOrElse("auth")
  if !pgDatabase.matches("[A-Za-z0-9_-]{1,63}") then
    throw RuntimeException(s"POSTGRES_DB '$pgDatabase' is not a plain database name (letters, digits, '_' and '-', up to 63)")
  // Path, inside the service containers, of the CA bundle `versola-tools`' entrypoint put in the
  // bundle (POSTGRES_CA_FILE): written as `postgres.ssl-root-cert` so `verify-full` can validate a
  // database whose CA the JVM does not trust. Absent unless a CA was given.
  val pgSslRootCert = sys.env.get("POSTGRES_SSL_ROOT_CERT").filter(_.nonEmpty).filter(_ => isVps)
  val pgSslRootCertLine = pgSslRootCert.fold("")(path => s"\n       |  ssl-root-cert = \"$path\"")
  val pgPlaintext = !isVps || Set("127.0.0.1", "localhost", "[::1]").contains(pgHostDefault.replaceAll(":\\d+$", ""))
  val pgTlsParam = if pgPlaintext then "sslmode=disable" else ""
  def pgUrl(host: String, schema: Option[String]): String =
    val query = (schema.map("currentSchema=" + _).toList ++ Option.when(pgTlsParam.nonEmpty)(pgTlsParam).toList).mkString("&")
    s"jdbc:postgresql://$host/$pgDatabase" + (if query.isEmpty then "" else "?" + query)
  // vps and k8s keep these two passwords out of the config file: it carries a `${VAR}` placeholder, and the value
  // travels in the service's generated-secrets file. The other targets write the literal, a throwaway development
  // value. The Postgres *user* is a literal everywhere: it is not a secret.
  def passwordField(value: String, envVar: String): String = secretField(isVps || isKubernetes, value, envVar)
  val authPgUrlDefault = if isDockerLocal then pgUrl("postgres:5432", Some("auth"))
  else if isVps then pgUrl(pgHostDefault, Some("auth")) else pgUrl("localhost:5432", None)
  val authPgUrl = prompt(s"  Postgres URL [$authPgUrlDefault]: ", authPgUrlDefault, flag = "auth-postgres-url")
  val authPgUser = prompt(s"  Postgres user [$pgUserDefault]: ", pgUserDefault, flag = "auth-postgres-user")
  val authPgPass = prompt(s"  Postgres password [$pgPassDefault]: ", pgPassDefault, flag = "auth-postgres-password")

  // A further cell does not bootstrap the administrator (see bootstrapBlock): nothing to ask for it.
  if !extraCell then section("\n── Auth bootstrap admin user ──────────────────────────────────────────────")
  val bootstrapLogin = if extraCell then "admin" else prompt("  Admin login [admin]: ", "admin", flag = "admin-login")
  // vps's default here is a freshly random value, not the fixed
  // "Admin1234!" the other envs use -- unlike Postgres's password (see
  // pgPassDefault above), nothing outside this script already owns this
  // value, so there's no real password to match: OpenBao generating and
  // keeping the first one it sees is exactly right here, no manual
  // seeding needed.
  val bootstrapPasswordDefault = if isVps then rand(rng, 16) else "Admin1234!"
  val bootstrapPassword =
    if extraCell then bootstrapPasswordDefault
    else prompt("  Admin bootstrap password [Admin1234!]: ", bootstrapPasswordDefault, flag = "admin-password")

  section("\n── Central service ───────────────────────────────────────────────────")
  // edgeCompleteUrl (edgeUrl + "/complete") is always appended to this list
  // further down regardless of what's entered here, so this default mainly
  // matters for postLoginRedirectUri (the *first* entry). It used to default
  // to edgeCompleteUrl itself -- confirmed by hand that this is broken: it
  // sends the browser back to /complete a second time with no code/state,
  // which 500s (MissingQueryParams) since that endpoint always requires
  // them. Pointing it at nginx's /central/admin/ path instead means a
  // finished login lands somewhere that either works (once "versola
  // bootstrap" wires up central-ui, see versola-cli) or 404s cleanly, not a
  // crash loop. Still not localhost:3000 -- nothing runs there in
  // docker-local.
  val redirectUriDefault = if isDockerLocal then s"$edgeUrl/central/admin/" else if isVps then s"$authUrl/central/admin/" else "http://localhost:3000"
  val centralRedirectUris =
    prompt(s"  Admin panel bootstrap redirect URIs (comma-separated) [$redirectUriDefault]: ", redirectUriDefault, flag = "central-redirect-uris")
  val centralPgUrlDefault = if isDockerLocal then pgUrl("postgres:5432", Some("central"))
  else if isVps then pgUrl(pgHostDefault, Some("central")) else pgUrl("localhost:5432", None)
  val centralPgUrl = prompt(s"  Postgres URL [$centralPgUrlDefault]: ", centralPgUrlDefault, flag = "central-postgres-url")
  val centralPgUser = prompt(s"  Postgres user [$pgUserDefault]: ", pgUserDefault, flag = "central-postgres-user")
  val centralPgPass = prompt(s"  Postgres password [$pgPassDefault]: ", pgPassDefault, flag = "central-postgres-password")

  // "dpop_signing_alg_values_supported" below (RFC 9449 §5.1) is not a mirror of anything:
  // auth reads the set a proof is checked against straight off this document, so editing it
  // here is how a deployment narrows or widens what it accepts. An entry auth has no verifier
  // for is dropped rather than advertised; drop the field entirely to fall back to its default.
  // "token_endpoint_auth_signing_alg_values_supported" (RFC 8414 §2) works the same way for the
  // `alg` of an RFC 7523 client assertion, and "request_object_signing_alg_values_supported"
  // (RFC 9101 §4) for the `alg` of a JAR request object.
  //
  // "authorization_signing_alg_values_supported" (JARM §4) has no line below, unlike its
  // siblings above: it is derived from the synced JWKS itself (see `ServedMetadata.derive`),
  // not read off this stored document, so a value written into it here would be computed once
  // and then silently replaced -- never served, never even wrong on its own terms. What a
  // JARM response is signed with is a fact about the tenant's own signing key, not something
  // this document could state independently of the JWKS without risking the two disagreeing.
  val metadata = defaultServerMetadata(authUrl)

  section("\n── Edge service ──────────────────────────────────────────────────────")
  val edgePgUrlDefault = if isDockerLocal then pgUrl("postgres:5432", Some("edge"))
  else if isVps then pgUrl(pgHostDefault, Some("edge")) else pgUrl("localhost:5432", None)
  val edgePgUrl = prompt(s"  Postgres URL [$edgePgUrlDefault]: ", edgePgUrlDefault, flag = "edge-postgres-url")
  // The default names a database on the machine the script runs on, which is no database of an edge outside the cluster.
  if remoteEdge && !cliArgs.contains("edge-postgres-url") && edgePgUrl == edgePgUrlDefault then
    throw RuntimeException(
      "--remote-edge needs --edge-postgres-url: the JDBC URL of the database the remote edge reaches (the default is a local one)",
    )
  val edgePgUser = prompt(s"  Postgres user [$pgUserDefault]: ", pgUserDefault, flag = "edge-postgres-user")
  val edgePgPass = prompt(s"  Postgres password [$pgPassDefault]: ", pgPassDefault, flag = "edge-postgres-password")
  // The schema says vps has one POSTGRES_PASSWORD for all three services, and versola-cli stores
  // it as one value; the three flags would let a run say otherwise. Only the password is
  // checked: the users and URLs have their own flags and are not secrets.
  if isVps then SecretSchema.verifySharedPostgresPassword(authPgPass, centralPgPass, edgePgPass)

  // Edge complete URL is always added as a registered redirect URI so the preset can use it.
  val edgeCompleteUrl = s"$edgeUrl/complete"
  // OP-initiated front-channel logout is loaded by the browser, so it needs a publicly
  // reachable URL. Locally, edge is exposed directly on its own port (edgeUrl); in
  // production it's path-routed behind auth's public domain instead (see deploy.md).
  val frontChannelLogoutUri = if isLocal then s"$edgeUrl/logout/frontchannel" else s"$authUrl/logout/frontchannel"
  val centralRedirectUriList =
    (centralRedirectUris.split(",").map(_.trim) :+ edgeCompleteUrl)
      .distinct
      .map(u => s""""$u"""")
      .mkString(", ")
  val postLoginRedirectUri = centralRedirectUris.split(",").map(_.trim).head
  val passkeyOrigins = List(authUrl, edgeUrl).distinct.map(u => "\"" + u + "\"").mkString(", ")

  // ── OTP provider ──────────────────────────────────────────────────────────────
  section("\n── OTP Provider ──────────────────────────────────────────────────────")
  val wantsOtp = promptYN("Configure OTP provider?", flag = "otp")
  val otpBlock =
    if wantsOtp then
      val url = prompt("  OTP provider URL: ", "http://localhost:9100/sms", flag = "otp-url")
      val method = prompt("  HTTP method [POST]: ", "POST", flag = "otp-method")
      val uname = prompt("  Username (empty = none): ", flag = "otp-username")
      val pass = prompt("  Password (empty = none): ", flag = "otp-password")
      val uLine = if uname.nonEmpty then s"""  username = "$uname"\n""" else ""
      val pLine = if pass.nonEmpty then s"""  password = "$pass"\n""" else ""
      s"""
         |otp-provider {
         |  method = "$method"
         |  url = "$url"
         |  ${uLine}
         |  ${pLine}
         |  body {
         |    # phones = "{{phone}}"
         |    # mes = "{{message}}"
         |  }
         |}
         |""".stripMargin
    else
      """
        |# otp-provider {
        |#   method = "POST"
        |#   url = ""
        |#   username = ""
        |#   password = ""
        |#   body {
        |#     phones = "{{phone}}"
        |#     mes = "{{message}}"
        |#   }
        |# }
        |""".stripMargin

  // ── SMTP ──────────────────────────────────────────────────────────────────────
  section("\n── SMTP ──────────────────────────────────────────────────────────────")
  val wantsSmtp = promptYN("Configure SMTP?", flag = "smtp")
  val smtpBlock =
    if wantsSmtp then
      val host = prompt("  Host: ", "localhost", flag = "smtp-host")
      val portStr = prompt("  Port [587]: ", "587", flag = "smtp-port")
      val port = portStr.toIntOption.getOrElse(587)
      val uname = prompt("  Username: ", "dev", flag = "smtp-username")
      val pass = prompt("  Password: ", "dev", flag = "smtp-password")
      val from = prompt("  From email [noreply@example.com]: ", "noreply@example.com", flag = "smtp-from")
      val subj = prompt("  Subject [Your verification code]: ", "Your verification code", flag = "smtp-subject")
      val tls = promptYN("  Use STARTTLS?", defaultYes = true, flag = "smtp-starttls")
      s"""
         |smtp {
         |  host = "$host"
         |  port = $port
         |  username = "$uname"
         |  password = "$pass"
         |  from = "$from"
         |  subject = "$subj"
         |  start-tls = $tls
         |}
         |""".stripMargin
    else
      """
        |# smtp {
        |#   host = ""
        |#   port = 587
        |#   username = ""
        |#   password = ""
        |#   from = ""
        |#   subject = ""
        |#   start-tls = true
        |# }
        |""".stripMargin

  // ── Build config files ────────────────────────────────────────────────────────

  // #745: limits on auth's channel that is not mutual TLS. Absent, auth applies its defaults: failed client authentication
  // (`/token`, `/par`, `/introspect`, `/revoke`) 20 a minute per address, enforced; `/authorize` counted in shadow. A local setup (and
  // the e2e suite, whose negative tests fail client authentication from one address on purpose) starts in shadow.
  val authLimitsBlock =
    if isLocal then
      """# Limits on the channel that is not mutual TLS (#745). Local and e2e: shadow, counted and never refused, because the e2e suite
        |# fails client authentication on purpose, from one address. Remove this block for auth's defaults (failed client authentication
        |# enforced, 20 a minute per address). `client-ip = "forwarded"` reads the address from `ip-header`, for an auth reachable
        |# only through the proxy that sets it.
        |limits {
        |  failed-mode = "shadow"
        |  entry-mode = "shadow"
        |  # failed-per-minute = 20
        |  # failed-burst = 10
        |  # entry-per-minute = 600
        |  # entry-burst = 100
        |  # client-ip = "socket"
        |  # ip-header = "X-Real-IP"
        |}
        |""".stripMargin
    else
      """# Limits on the channel that is not mutual TLS (#745). The defaults need no block: failed client authentication (`/token`, `/par`,
        |# `/introspect`, `/revoke`) is limited to 20 a minute per address and enforced, `/authorize` is counted in shadow. Uncomment to
        |# change. Set `client-ip = "forwarded"` only when auth is reachable solely through the proxy that sets `ip-header`.
        |# limits {
        |#   failed-mode = "enforce"       # off | shadow | enforce
        |#   failed-per-minute = 20
        |#   failed-burst = 10
        |#   entry-mode = "shadow"
        |#   entry-per-minute = 600
        |#   entry-burst = 100
        |#   client-ip = "socket"          # socket | forwarded
        |#   ip-header = "X-Real-IP"
        |# }
        |""".stripMargin
  // The cell this auth is, when a deployment is made of several (versolauth/versola#547):
  // named at the front of the opaque values it issues and in the `cell` JOSE header of
  // its tokens, so a router can find their home cell without a lookup. Set for the local
  // stack so e2e exercises the prefixed values; every other target starts without one,
  // which leaves it exactly as it was (no prefix, no claim) until an operator names it.
  // `--cell-id` names it for any target; every cell of a deployment has its own and the same `jwt.issuer`.
  val cellIdLine = cellId.fold("# cell-id = \"kz-1\"")(id => s"cell-id = \"$id\"")

  // The administrator lives in one cell, the one central's directory names: the cell of the configured `auth` (`auth.cell-id` of
  // central.conf). A further cell of the deployment (--central-public-jwk-file) gets no bootstrap block: with one it would create a user
  // with the administrator's login of its own, and a sign-in placed in that cell would be checked against it and refused instead of
  // being handed to the cell that holds the administrator.
  val bootstrapBlock =
    if extraCell then ""
    else
      s"""bootstrap {
         |  login = "$bootstrapLogin"
         |  password = ${passwordField(bootstrapPassword, "ADMIN_BOOTSTRAP_PASSWORD")}
         |  admin-user-id = "$adminUserId"
         |}
         |
         |""".stripMargin

  val authConf =
    s"""env = $env
       |
       |configuration-cache-refresh-interval = "$configurationCacheRefreshInterval"
       |
       |# The cell this deployment is, when it is one of several. Globally unique, lowercase
       |# letters, digits and hyphens (`kz-1`). Leave unset on a single-cell deployment.
       |$cellIdLine
       |
       |# How often a cell reads the cells and its own handoff key from central: a replaced key reaches every
       |# instance of every cell within this. Between 5 seconds and 5 minutes.
       |# cells-refresh-interval = "15 seconds"
       |
       |# How long a cell waits for central to answer a directory call (which cell holds an address, a claim of a registration, ...) before the step is refused as unavailable. Between 500 milliseconds and 30 seconds.
       |# directory-timeout = "3 seconds"
       |
       |# otel-exporter = "http://localhost:4317"
       |
       |${bootstrapBlock}security {
       |  access-tokens-secret         = ${secretField(useOpenBao, accessTokensSecret, "ACCESS_TOKENS_SECRET")}
       |  client-secrets-secret        = ${secretField(useOpenBao, clientSecretsSecret, "CLIENT_SECRETS_SECRET")}
       |  refresh-tokens-secret        = ${secretField(useOpenBao, refreshTokensSecret, "REFRESH_TOKENS_SECRET")}
       |  auth-codes-secret            = ${secretField(useOpenBao, authCodesSecret, "AUTH_CODES_SECRET")}
       |  sessions-secret              = ${secretField(useOpenBao, sessionsSecret, "SESSIONS_SECRET")}
       |  passwords-secret             = ${secretField(useOpenBao, passwordsSecret, "PASSWORDS_SECRET")}
       |  conversation-cookie-secret   = ${secretField(useOpenBao, conversationCookieSecret, "CONVERSATION_COOKIE_SECRET")}
       |  session-cookie-secret        = ${secretField(useOpenBao, sessionCookieSecret, "SESSION_COOKIE_SECRET")}
       |  user-agent-cookie-secret     = ${secretField(useOpenBao, userAgentCookieSecret, "USER_AGENT_COOKIE_SECRET")}
       |  par-requests-secret          = ${secretField(useOpenBao, parRequestsSecret, "PAR_REQUESTS_SECRET")}
       |  dpop-nonces-secret           = ${secretField(useOpenBao, dpopNoncesSecret, "DPOP_NONCES_SECRET")}
       |  antifraud-subject-secret     = ${secretField(useOpenBao, antifraudSubjectSecret, "ANTIFRAUD_SUBJECT_SECRET")}
       |}
       |
       |par {
       |  request-uri-ttl  = "60 seconds"
       |  max-request-size = 8192
       |}
       |
       |# Antifraud (deploy.md, "Antifraud configuration"): the switches, the retention that bounds how long personal data is
       |# kept, and the intervals. All keys are required, except the `asn` and `geo` blocks, which a config written before they existed
       |# may leave out. Everything is off: thresholds, weights and limits are not here,
       |# they are tuned through central's admin API (`/antifraud/settings`) without a restart.
       |antifraud {
       |  retention          = "14 days"   # the event log
       |  stats-interval     = "1 minute"
       |  stats-retention    = "30 days"
       |  sms-budget {
       |    prefix-length = 4          # digits of a number (country code included) that make a range; changing it starts the counts over
       |  }
       |  decision {
       |    enabled        = false
       |    timeout        = "20 milliseconds"
       |    failure-action = "allow"       # allow, challenge, fake or block: what a request gets when the evaluation fails or is too slow
       |    fake-send-delay = "400 milliseconds"  # how long a fake send waits until a real send has been timed; then it waits as long as a recent real one took
       |  }
       |  velocity {
       |    enabled        = false
       |    flush-interval = "10 seconds"
       |    load-interval  = "20 seconds"
       |  }
       |  tuning {
       |    refresh-interval = "5 seconds"
       |  }
       |  lists {
       |    enabled         = false
       |    refresh-interval = "5 seconds"
       |    audit-retention = "365 days"
       |    max-broad-ttl    = "30 days"   # the longest a network, mail-domain or prefix entry may live
       |  }
       |  detectors {
       |    enabled   = false
       |    interval  = "1 minute"
       |    retention = "90 days"
       |  }
       |  challenge {
       |    enabled      = true
       |    ttl          = "2 minutes"
       |    max-attempts = 5
       |    pause        = "20 seconds"   # what a request that cannot answer a challenge waits before its ask for the code is honoured
       |  }
       |  # The ASN of a client address, from a local iptoasn.com database (deploy.md, "ASN signal"). Empty `file` is off.
       |  asn {
       |    file             = ""          # path of ip2asn-combined.tsv (or .tsv.gz); empty switches the signal off
       |    url              = ""          # where to download a fresher one to `file` (empty: none; the file is reread when it changes)
       |    refresh-interval = "24 hours"
       |    # hosting-keywords = ["hosting", "cloud", "datacenter"]   # optional: the words of an AS name that make it `hosting`; default list in deploy.md
       |  }
       |  # The country of a client address, from a local DB-IP "IP to Country Lite" CSV (deploy.md, "Country signal"). Empty `file` is off.
       |  geo {
       |    file             = ""          # path of dbip-country-lite-YYYY-MM.csv (or .csv.gz); empty switches the signal off
       |    url              = ""          # where to download a fresher one to `file`, `{yyyy}` and `{mm}` being the year and month (empty: none; the file is reread when it changes)
       |    refresh-interval = "7 days"
       |  }
       |}
       |$authMutualTlsBlock$authEstBlock
       |# Admission control for Argon2id password hashing, which runs on ZIO's unbounded
       |# blocking pool (see Argon2Config). max-concurrent bounds concurrent password hashes:
       |# each holds ~19 MiB of heap for its duration, so worst-case hashing heap is roughly
       |# max-concurrent * 19 MiB -- the default of 12 (~228 MiB) is sized for the 512m heap
       |# (-Xmx512m) of the image's JAVA_OPTS; no compose or chart memory limit is derived
       |# from it here. Raise it only together with the heap, or logins will OOM the JVM. Overridable via ARGON2_MAX_CONCURRENCY without editing this file.
       |argon2 {
       |  max-concurrent = 12
       |  max-concurrent = $${?ARGON2_MAX_CONCURRENCY}
       |}
       |# The bound on opening the envelopes the cells seal for each other when a user moves (the user's data, the tombstones), whose first step is an
       |# RSA private-key decryption. Over the bound the answer is `503` at once, nothing queues. The default needs no block. (The sign-in a cell hands to
       |# another through the edge is not an envelope: its seal is a signed token, opened with no RSA operation, and this bound does not apply to it.)
       |# cell-envelope {
       |#   max-concurrent-openings = 8
       |# }
       |
       |jwt {
       |  issuer = "$authUrl"
       |  private-key = ${secretKeyField(useOpenBao, jwtKey.privateB64, "JWT_PRIVATE_KEY")}
       |}
       |
       |central {
       |  url = "$centralUrl"
       |  # This auth's own key pair (versolauth/versola#1050): it signs the calls to central and opens what central
       |  # encrypts to it. Placeholdered together, like edge's key-id and private-key: a kid derived from today's date
       |  # must not drift from the private key an earlier run stored.
       |  key-id = ${secretField(useOpenBao, authServiceKey.kid, "AUTH_SERVICE_KEY_ID")}
       |  private-key = ${secretKeyField(useOpenBao, authServiceKey.privateB64, "AUTH_SERVICE_PRIVATE_KEY")}
       |  # The public half of central's service key: central signs its calls to this auth with it.
       |  public-key-jwk = ${secretKeyField(useOpenBao, centralServicePublicJwk, "CENTRAL_SERVICE_PUBLIC_JWK")}
       |}
       |$otpBlock$smtpBlock
       |postgres {
       |  url = "$authPgUrl"
       |  user = "$authPgUser"${pgSslRootCertLine}
       |  password = ${passwordField(authPgPass, "POSTGRES_PASSWORD")}
       |  maximum-pool-size = 10
       |  minimum-idle = 10
       |  connection-timeout = "5 seconds"
       |  max-lifetime = "30 minutes"
       |  leak-detection-threshold = "60 seconds"
       |  # Absent unless POSTGRES_POOL_METRICS_INTERVAL is set, which leaves HikariCP
       |  # without a MetricsTrackerFactory and this pool publishing nothing -- the state
       |  # this service has always run in. Set it (e.g. "10 seconds") to put the pool's
       |  # occupancy, acquisition wait and timeouts on the db_client_connection_* series
       |  # the database rows of dashboards/grafana/versola.json read.
       |  pool-metrics-interval = $${?POSTGRES_POOL_METRICS_INTERVAL}
       |}
       |
       |cleanup {
       |  max-threads = 2
       |  tables = [
       |    {
       |      table-name = "auth_conversations"
       |      batch-size = 1000
       |      interval   = "5 minutes"
       |    }
       |    {
       |      table-name = "auth_revocations"
       |      batch-size = 1000
       |      interval   = "1 hour"
       |      key-column = "revoked_key"
       |    }
       |    {
       |      table-name = "authorization_codes"
       |      batch-size = 1000
       |      interval   = "5 minutes"
       |      key-column = "code"
       |    }
       |    {
       |      table-name = "pushed_authorization_requests"
       |      batch-size = 1000
       |      interval   = "5 minutes"
       |      key-column = "request_uri"
       |    }
       |    {
       |      table-name = "refresh_tokens"
       |      batch-size = 1000
       |      interval   = "10 minutes"
       |    }
       |    {
       |      table-name = "sso_sessions"
       |      batch-size = 1000
       |      interval   = "10 minutes"
       |    }
       |    {
       |      table-name = "challenge_throttle"
       |      batch-size = 1000
       |      interval   = "5 minutes"
       |      key-column = "ctid"
       |    }
       |    {
       |      table-name = "user_passwords"
       |      batch-size = 1000
       |      interval   = "12 hours"
       |    }
       |    {
       |      table-name = "user_agents"
       |      batch-size = 1000
       |      interval   = "10 minutes"
       |    }
       |    {
       |      table-name = "user_consents"
       |      batch-size = 1000
       |      interval   = "1 hour"
       |      key-column = "ctid"
       |    }
       |  ]
       |}
       |$authLimitsBlock""".stripMargin

  // #440: central issues and renews edge-fronted clients' certificates through a CA it holds no
  // key of. docker-local/vps: step-ca, through the provisioner key and root `mtls-init` copies
  // into central's volume (compose.fragment*.yml.template). k8s: cert-manager, through the
  // chart's issuer (the chart sets CLIENT_CERT_ISSUER_NAME). `local` has no CA and issues nothing.
  val clientCertificatesBlock =
    if isLocal then ""
    else if isKubernetes then
      """
        |# Certificates for edge-fronted clients (#440), issued through cert-manager with the pod's
        |# own service account. The chart sets CLIENT_CERT_ISSUER_NAME to its client CA issuer.
        |client-certificates {
        |  validity     = "14 days"
        |  renew-before = "4 days"
        |  cert-manager {
        |    issuer-name  = ${CLIENT_CERT_ISSUER_NAME}
        |    issuer-kind  = ${?CLIENT_CERT_ISSUER_KIND}
        |    issuer-group = ${?CLIENT_CERT_ISSUER_GROUP}
        |  }
        |}
        |""".stripMargin
    else
      val stepCaUrl = if isVps then "https://127.0.0.1:9000" else "https://step-ca:9000"
      s"""
         |# Certificates for edge-fronted clients (#440): central generates the key and the request,
         |# step-ca signs it through the `central` JWK provisioner, and central renews the
         |# certificate before it expires. Only the provisioner key is central's -- the CA's own
         |# keys stay in step-ca.
         |client-certificates {
         |  validity     = "14 days"
         |  renew-before = "4 days"
         |  step-ca {
         |    url             = "$stepCaUrl"
         |    root-certificate = "/app/ca/root_ca.crt"
         |    provisioner     = "central"
         |    provisioner-key = "/app/ca/provisioner.json"
         |  }
         |}
         |""".stripMargin

  // vps: central signs edge identities (/edge/enroll, /edge/certificate/renew) with the edge
  // intermediate, which its listener trusts, and not through step-ca's client intermediate. `mtls-init`
  // puts the certificate and its key into the volume only central mounts (/app/ca).
  // k8s: the chart's EDGE_CERT_ISSUER_NAME/_KIND/_GROUP (the `edge` cert-manager issuer, kept apart
  // from the clients' one) name the issuer, and the block is written only where the name is given
  // here; without it central falls back to the client issuer.
  val edgeCertificateAuthorityBlock =
    if isKubernetes && sys.env.get("EDGE_CERT_ISSUER_NAME").exists(_.nonEmpty) then
      """
        |# Edge identities (`/edge/enroll`, `/edge/certificate/renew`) are issued by cert-manager with the
        |# `edge` issuer; the edge renews them itself at a third of their life left.
        |edge-certificates {
        |  validity     = "30 days"
        |  renew-before = "10 days"
        |  cert-manager {
        |    issuer-name  = ${EDGE_CERT_ISSUER_NAME}
        |    issuer-kind  = ${?EDGE_CERT_ISSUER_KIND}
        |    issuer-group = ${?EDGE_CERT_ISSUER_GROUP}
        |  }
        |}
        |""".stripMargin
    else if isVps then
      """
        |# The CA edge identities are signed with: the edge intermediate (develop.md, "Certificate
        |# storage and rotation"). Clients' certificates stay with the client CA above.
        |edge-certificate-authority {
        |  certificate = "/app/ca/edge-ca.crt"
        |  private-key = "/app/ca/edge-ca.key"
        |}
        |""".stripMargin
    else ""

  // The names a partner's edge reaches central by (#549, #962): the address in an enrollment token is the first, the second is
  // told to the edge when it enrols. Where the deployment has no public name for them (every profile but `local`) the operator sets
  // `public-urls { enroll, mtls }` by hand (deploy.md, "Partner edge"), and no partner can be created until it does.
  val centralPublicUrlsBlock =
    if isLocal then
      s"""
         |# Where a partner's edge reaches central from outside: the enrollment listener (APORT) and the mutual-TLS one (MPORT).
         |public-urls {
         |  enroll = "https://localhost:9094"
         |  mtls   = "https://localhost:$centralMutualTlsPort"
         |}
         |""".stripMargin
    else ""

  // The cell id that auth is configured with, when it has one: central addresses its calls to it by that audience.
  val centralAuthCellIdLine = cellId.fold("")(id => s"  cell-id = \"$id\"\n")
  val centralConf =
    s"""env = $env
       |
       |configuration-cache-refresh-interval = "$configurationCacheRefreshInterval"
       |
       |# The partition this central serves. Written at the first start; central does not start with another id afterwards.
       |partition-id = "$partitionId"
       |
       |# otel-exporter = "http://localhost:4317"
       |$clientCertificatesBlock$edgeCertificateAuthorityBlock$centralPublicUrlsBlock
       |bootstrap {
       |  login = "$bootstrapLogin"
       |  admin-user-id = "$adminUserId"
       |  redirect-uris = [$centralRedirectUriList]
       |  edges = [
       |    {
       |      id = "edge-default"
       |      public-key-jwk = ${secretKeyField(useOpenBao, edgeKey.jwk, "EDGE_PUBLIC_JWK")}
       |    }
       |  ]
       |  # Matches the JWT signing key in auth (jwt.private-key). Placeholdered
       |  # together with EDGE_PUBLIC_JWK above, not just JWT_PRIVATE_KEY in
       |  # auth.conf: this is the *public* half of that same key pair, and it
       |  # has to come from the same resolved-or-generated source as the
       |  # private half, or a second `configure` would reuse auth's old
       |  # private key from OpenBao while writing a freshly generated public
       |  # key here -- a pair that no longer matches, which is exactly what
       |  # broke edge's sync calls to central (401s) before this existed.
       |  jwks = ${secretKeyField(useOpenBao, jwks, "JWKS_JSON")}
       |  metadata = \"\"\"$metadata\"\"\"
       |  presets = [
       |    {
       |      id = "central-admin"
       |      description = "Central Admin Login"
       |      redirect-uri = "$edgeCompleteUrl"
       |      post-login-redirect-uri = "$postLoginRedirectUri"
       |      post-logout-redirect-uri = "$postLoginRedirectUri"
       |    }
       |  ]
       |  central-url = "$centralUrl"
       |  front-channel-logout-uri = "$frontChannelLogoutUri"
       |  passkey {
       |    rp-id = "$passkeyRpId"
       |    origins = [$passkeyOrigins]
       |  }
       |  auth-additional-url = "$authAdditionalUrl"
       |  auth-resource-secret = ${secretField(useOpenBao, accountResourceSecret, "ACCOUNT_RESOURCE_SECRET")}
       |$centralAdminMtlsLines$bootstrapUtilityClientLines$bootstrapResourceSecretLine}
       |
       |# central's own key pair, its service key (versolauth/versola#1050): it signs the calls to auth.
       |service-key {
       |  key-id = ${secretField(useOpenBao, centralServiceKey.kid, "CENTRAL_SERVICE_KEY_ID")}
       |  private-key = ${secretKeyField(useOpenBao, centralServiceKey.privateB64, "CENTRAL_SERVICE_PRIVATE_KEY")}
       |}
       |client-secrets-secret = ${secretField(useOpenBao, clientSecretsSecret, "CLIENT_SECRETS_SECRET")}
       |directory-secret = ${secretField(useOpenBao, directorySecret, "DIRECTORY_SECRET")}
       |
       |auth {
       |  # auth's additional listener (APORT), never published: every route central calls is there, none on auth's main port.
       |  url = "$authAdditionalUrl"
       |  # The public half of the service key of the auth at `url` (the one it calls before any cell is registered).
       |  public-keys = [${secretKeyField(useOpenBao, authServiceKey.jwk, "AUTH_SERVICE_PUBLIC_JWK")}]
       |${centralAuthCellIdLine}}
       |$centralClientCertificateAuthorityBlock$centralClientIdentityBlock$centralMutualTlsBlock
       |user-outbox {
       |  poll-interval = 1 second
       |  batch-size = 32
       |  lease = 1 minute
       |  max-backoff = 5 minutes
       |  max-attempts = 5
       |}
       |
       |postgres {
       |  url = "$centralPgUrl"
       |  user = "$centralPgUser"${pgSslRootCertLine}
       |  password = ${passwordField(centralPgPass, "POSTGRES_PASSWORD")}
       |  maximum-pool-size = 15
       |  minimum-idle = 15
       |  connection-timeout = "30 seconds"
       |  max-lifetime = "30 minutes"
       |  leak-detection-threshold = "60 seconds"
       |  # Absent unless POSTGRES_POOL_METRICS_INTERVAL is set, which leaves HikariCP
       |  # without a MetricsTrackerFactory and this pool publishing nothing -- the state
       |  # this service has always run in. Set it (e.g. "10 seconds") to put the pool's
       |  # occupancy, acquisition wait and timeouts on the db_client_connection_* series
       |  # the database rows of dashboards/grafana/versola.json read.
       |  pool-metrics-interval = $${?POSTGRES_POOL_METRICS_INTERVAL}
       |}
       |""".stripMargin

  // `/service/*` is the in-cluster internal surface; an edge outside the cluster has none to protect, so it gets no internal secret.
  val edgeInternalSecretBlock =
    if remoteEdge then ""
    else
      s"""  # Authorizes POST /service/configuration/sync (non-prod only) -- see
         |  # EdgeConfig.Security.internalSecret.
         |  internal-secret = ${secretField(useOpenBao, edgeInternalSecretValue, "EDGE_INTERNAL_SECRET")}""".stripMargin
  val edgeConf =
    s"""env = $env
       |
       |configuration-cache-refresh-interval = "$configurationCacheRefreshInterval"
       |
       |# otel-exporter = "http://localhost:4317"
       |
       |id = "$edgeConfigId"
       |
       |# What this edge is to the installation (EdgeConfig.mode, #555): "first-party" -- the
       |# operator's own edge, configuration synced from central, EdgeAssertion to auth, the
       |# internal /service surface mounted -- or "partner" (a partner's own edge, #564: `central.identity`,
       |# no `security.internal-secret`, a `partner` block). Absent
       |# means first-party.
       |mode = "first-party"
       |
       |# Placeholdered together with EDGE_PRIVATE_KEY below, not left as a
       |# plain literal: edgeKey.kid is derived from *today's* date (see
       |# genRsaKey's caller above), so a literal here would silently drift to
       |# a new kid on every later run even when EDGE_PRIVATE_KEY itself
       |# resolves back to an older, already-stored key from OpenBao -- signing
       |# with an old key but claiming a fresh kid is exactly the mismatch that
       |# makes central reject edge's sync calls. Resolving both through
       |# OpenBao together keeps them the same pair on every run, not just the
       |# first.
       |key-id = ${secretField(useOpenBao, edgeKey.kid, "EDGE_KEY_ID")}
       |private-key = ${secretKeyField(useOpenBao, edgeKey.privateB64, "EDGE_PRIVATE_KEY")}
       |
       |security {
       |  token-encryption {
       |    key = ${secretField(useOpenBao, edgeTokenEncKey, "EDGE_TOKEN_ENC_KEY")}
       |  }
       |
       |  edge-sessions {
       |    secret = ${secretField(useOpenBao, edgeSessionsSecret, "EDGE_SESSIONS_SECRET")}
       |    ttl = 30 days
       |  }
       |
       |$edgeInternalSecretBlock
       |}
       |
       |postgres {
       |  url = "$edgePgUrl"
       |  user = "$edgePgUser"${pgSslRootCertLine}
       |  password = ${passwordField(edgePgPass, "POSTGRES_PASSWORD")}
       |  maximum-pool-size = 10
       |  minimum-idle = 10
       |  connection-timeout = "30 seconds"
       |  max-lifetime = "30 minutes"
       |  leak-detection-threshold = "60 seconds"
       |  # Absent unless POSTGRES_POOL_METRICS_INTERVAL is set, which leaves HikariCP
       |  # without a MetricsTrackerFactory and this pool publishing nothing -- the state
       |  # this service has always run in. Set it (e.g. "10 seconds") to put the pool's
       |  # occupancy, acquisition wait and timeouts on the db_client_connection_* series
       |  # the database rows of dashboards/grafana/versola.json read.
       |  pool-metrics-interval = $${?POSTGRES_POOL_METRICS_INTERVAL}
       |}
       |
       |cleanup {
       |  max-threads = 2
       |  tables = [
       |    {
       |      table-name = "pending_logins"
       |      batch-size = 1000
       |      interval   = "5 minutes"
       |      key-column = "state"
       |    }
       |    {
       |      table-name = "edge_sessions"
       |      batch-size = 500
       |      interval   = "1 hour"
       |      key-column = "ctid"
       |    }
       |    {
       |      table-name = "revocations"
       |      batch-size = 1000
       |      interval   = "1 hour"
       |      key-column = "revoked_key"
       |    }
       |  ]
       |}
       |
       |# RFC 9449 proof validation on proxied calls, against edge-url below. Only
       |# what is a fact about this deployment lives here: the salt keying this
       |# edge's own nonce space, and the two windows. What a proof may be signed
       |# with (§5.1) is read off the metadata document central holds, so this edge
       |# and auth cannot disagree about it; whether a nonce is required (§9) is
       |# per edge in central -- change it in the console, not by redeploying.
       |# Remove this block entirely to turn DPoP off; a key-bound token is still
       |# refused over Bearer the same way.
       |dpop {
       |  nonce-salt = ${secretField(useOpenBao, edgeDpopNonceSalt, "EDGE_DPOP_NONCE_SALT")}
       |  iat-leeway = "60 seconds"
       |  nonce-ttl = "600 seconds"
       |}
       |
       |$edgeCentralBlock
       |
       |versola-url = "$authUrl"
       |versola-internal-url = "$edgeInternalUrl"
       |${edgeInternalTrustLine}# The origin clients reach this edge on -- what a DPoP proof's htu is
       |# rebuilt against (DpopVerifier), not trusting a forwarded Host header.
       |edge-url = "$edgeUrl"
       |
       |# Where the rate limits (R1) read a caller's address from. `socket` is the peer of the
       |# connection: right when callers reach the edge directly (this local setup). Behind a
       |# reverse proxy or load balancer set `forwarded` -- the address is then read from the
       |# header below, which nginx / ingress-nginx set from the client chain -- but ONLY if the
       |# edge is reachable solely through that proxy, or any caller could choose its own bucket
       |# (deploy.md, Rate limits).
       |$edgeClientIpLines
       |# The number of edge pods a limit is divided by. With a headless Service the pods are
       |# counted from DNS (the chart's headless Service, whose name it puts in the environment
       |# variable VERSOLA_EDGE_HEADLESS_SERVICE); without it the `replicas` of the policy set in
       |# central is used (deploy.md, Rate limits).
       |# replicas-from = "dns:"$${VERSOLA_EDGE_HEADLESS_SERVICE}
       |$edgeNativeBlock$edgeMutualTlsBlock""".stripMargin

  // ── Write files ───────────────────────────────────────────────────────────────
  println("\nGenerating config files...")
  if isLocal then
    writeFile(File("auth/dev"), "env.conf", authConf)
    writeFile(File("central/dev"), "env.conf", centralConf)
    writeFile(File("edge/dev"), "env.conf", edgeConf)
    writeFile(edgeInternalTlsDir, "nginx.conf", internalTlsNginxConf(edgeInternalTlsDir, edgeInternalTlsPort, authInternalUrl))
    genAuthMutualTlsCertificate(authMutualTlsDir)
    genCentralMutualTlsCertificate(centralMutualTlsDir, edgeId)
    // Central issues the certificate of an edge that enrols (a partner's: #564) from its `client-certificate-authority`, which
    // here is the terminator's CA, and a JDK TLS client offers a certificate to auth's terminator only if that CA issued it. So
    // the listener of the edge surface trusts that CA besides the one of `edge-client.*`, and one certificate reaches both.
    writeFile(
      centralMutualTlsDir,
      "trusted-edges.crt",
      Seq(File(centralMutualTlsDir, "ca.crt"), File(edgeInternalTlsDir, "ca.crt"))
        .map(file => scala.io.Source.fromFile(file).mkString.trim)
        .mkString("\n") + "\n",
    )
    genEdgeMutualTlsCertificate(edgeMutualTlsDir)
    writeFile(
      authMutualTlsDir,
      authMutualTlsTrustedClients.getName,
      // The edge CA too: edge's identity (`central/dev/mtls/edge-client.*`) is presented to this listener for
      // `/userinfo`, and `edge-trusted-certificates` only narrows which of the accepted certificates is an edge's.
      Seq(File(authMutualTlsDir, "ca.crt"), File(edgeInternalTlsDir, "ca.crt"), File(centralMutualTlsDir, "ca.crt"))
        .map(file => scala.io.Source.fromFile(file).mkString.trim)
        .mkString("", "\n", "\n"),
    )
    println(
      s"""
         |Done! Files written to service dev directories:
         |  - auth/dev/env.conf
         |  - central/dev/env.conf
         |  - edge/dev/env.conf
         |  - edge/dev/internal-tls/{ca.*,server.*,central-admin.*,nginx.conf} (the TLS terminator
         |    edge's RFC 8705 mutual-TLS calls go through -- start with
         |    `nginx -c $$(pwd)/edge/dev/internal-tls/nginx.conf` before edge)
         |  - auth/dev/mtls/{ca.*,server.*,client.*,trusted-clients.crt} (auth's own RFC 8705 §5 listener --
         |    no terminator to start, auth serves it itself on MPORT=$authMutualTlsPort;
         |    client.crt/client.key are the certificate e2e's MutualTlsListenerSpec presents)
         |  - edge/dev/mtls/{ca.*,server.*} (edge's own listener for `/resources` with a caller's certificate,
         |    served by edge on MPORT -- unset, 8083; callers are validated against auth/dev/mtls/ca.crt, so
         |    e2e's EdgeResourcesMutualTlsSpec signs the callers' certificates with auth/dev/mtls/ca.*)
         |  - central/dev/mtls/{ca.*,server.*,edge-client.*} (central's own listener for the edge surface,
         |    #554 -- served by central itself on MPORT=$centralMutualTlsPort; edge-client.* is the certificate
         |    edge presents there and e2e's EdgeSyncSurfaceSpec uses)
         |""".stripMargin,
    )
  else
    // Keyed by target, not env: entrypoint.sh looks these files up at
    // .local/env/"$TARGET"/... (docker-local or vps), and has no way to
    // know what env value this run happened to resolve to (ENV_NAME,
    // for vps, isn't necessarily "prod" -- see env's own comment above).
    val dir = File(s".local/env/$target")
    // A `--remote-edge` run is for one file, the edge's: it holds no key generated for auth or central and no public half of the edge's
    // key, so the auth and central outputs of such a run would be wrong if applied (an empty `public-key-jwk` for the edge among them).
    // They are not written.
    if !remoteEdge then
      writeFile(dir, "auth.conf", authConf)
      if !extraCell then writeFile(dir, "central.conf", centralConf)
    // A remote edge's `central` block (url, pins, identity, group) comes from the chart's `central.conf`; including it last lets it
    // win, and means the operator adds nothing by hand.
    val remoteInclude = if remoteEdge then
      "\n# Rendered by the versola-edge chart: central's address, its pin, the enrollment and the group.\ninclude file(\"/app/remote-edge/central.conf\")\n"
    else ""
    writeFile(dir, "edge.conf", edgeConf + remoteInclude)

    // versola-cli resolves each of these against OpenBao (existing value
    // wins; a first-time value gets stored there) before starting any
    // container -- see the comment on secretField above. auth.conf and
    // central.conf both reference CLIENT_SECRETS_SECRET,
    // so both files carry it; versola-cli only needs to resolve each
    // shared value once; writing it into both is harmless.
    if useOpenBao then
      // Only vps and k8s put the Postgres password and the admin bootstrap password behind a placeholder
      // (see pgPassDefault / bootstrapPasswordDefault above for why docker-local keeps them as literals).
      // Postgres's *user* is a literal in every target: it is not a secret.
      val vpsOrK8s = isVps || isKubernetes
      val authExtras =
        // A further cell has no bootstrap block (bootstrapBlock), so no placeholder for its password either.
        if vpsOrK8s then Seq("POSTGRES_PASSWORD" -> authPgPass) ++ Option.when(!extraCell)("ADMIN_BOOTSTRAP_PASSWORD" -> bootstrapPassword)
        else Seq.empty
      val centralExtras = if vpsOrK8s then Seq("POSTGRES_PASSWORD" -> centralPgPass) else Seq.empty
      val edgeExtras = if vpsOrK8s then Seq("POSTGRES_PASSWORD" -> edgePgPass) else Seq.empty
      val secretTarget = SecretSchema.parseTarget(target).getOrElse(
        throw RuntimeException(s"no secret schema for target '$target' (placeholders are only written for docker-local, vps and k8s)"),
      )
      // A schema that contradicts itself must stop the run before any secrets file is written.
      SecretSchema.problems(SecretSchema.specs) match
        case Nil => ()
        case found => throw RuntimeException("secret schema is inconsistent: " + found.mkString("; "))
      if !remoteEdge then
        writeGeneratedSecrets(
          dir,
          secretTarget,
          "auth",
          Seq(
            "ACCESS_TOKENS_SECRET" -> accessTokensSecret,
            "CLIENT_SECRETS_SECRET" -> clientSecretsSecret,
            "REFRESH_TOKENS_SECRET" -> refreshTokensSecret,
            "AUTH_CODES_SECRET" -> authCodesSecret,
            "SESSIONS_SECRET" -> sessionsSecret,
            "PASSWORDS_SECRET" -> passwordsSecret,
            "CONVERSATION_COOKIE_SECRET" -> conversationCookieSecret,
            "SESSION_COOKIE_SECRET" -> sessionCookieSecret,
            "USER_AGENT_COOKIE_SECRET" -> userAgentCookieSecret,
            "PAR_REQUESTS_SECRET" -> parRequestsSecret,
            "DPOP_NONCES_SECRET" -> dpopNoncesSecret,
            "ANTIFRAUD_SUBJECT_SECRET" -> antifraudSubjectSecret,
            "JWT_PRIVATE_KEY" -> jwtKey.privateB64,
            "AUTH_SERVICE_PRIVATE_KEY" -> authServiceKey.privateB64,
            // Travels with AUTH_SERVICE_PRIVATE_KEY, like EDGE_KEY_ID with EDGE_PRIVATE_KEY: see the comment on auth.conf's key-id.
            "AUTH_SERVICE_KEY_ID" -> authServiceKey.kid,
            "CENTRAL_SERVICE_PUBLIC_JWK" -> centralServicePublicJwk,
          ) ++ authExtras,
          omitted = if extraCell then Set("ADMIN_BOOTSTRAP_PASSWORD") else Set.empty,
        )

      if !remoteEdge && !extraCell then
        writeGeneratedSecrets(
          dir,
          secretTarget,
          "central",
          Seq(
            "CENTRAL_SERVICE_PRIVATE_KEY" -> centralServiceKey.privateB64,
            "CENTRAL_SERVICE_KEY_ID" -> centralServiceKey.kid,
            // The public half of auth's service key: central trusts it for the auth at auth.url.
            "AUTH_SERVICE_PUBLIC_JWK" -> authServiceKey.jwk,
            "CLIENT_SECRETS_SECRET" -> clientSecretsSecret,
            "DIRECTORY_SECRET" -> directorySecret,
            "ACCOUNT_RESOURCE_SECRET" -> accountResourceSecret,
            // `local` pins both of the next two as literals and never reaches this branch (see
            // bootstrapResourceSecretLine / bootstrapUtilityClientLines above), so each placeholder
            // resolves to exactly the value generated in this run.
            "CENTRAL_RESOURCE_SECRET" -> centralResourceSecret,
            // The public half only -- see bootstrapUtilityClientLines for where the private
            // half goes instead.
            "UTILITY_CLIENT_PUBLIC_JWK" -> utilityPublicJwk,
            // Not secret in the confidentiality sense (these are public keys),
            // but resolved through OpenBao the same as everything else here
            // regardless -- see the comment on jwks/public-key-jwk above for
            // why they have to travel with JWT_PRIVATE_KEY/EDGE_PRIVATE_KEY's
            // resolution rather than being written fresh every run.
            "JWKS_JSON" -> jwks,
            "EDGE_PUBLIC_JWK" -> edgeKey.jwk,
          ) ++ centralExtras,
        )

      writeGeneratedSecrets(
        dir,
        secretTarget,
        "edge",
        Seq(
          "EDGE_PRIVATE_KEY" -> edgeKey.privateB64,
          // Travels with EDGE_PRIVATE_KEY, not written separately -- see the
          // comment on edgeConf's key-id line for why a bare literal here
          // would drift out of sync with whichever private key actually ends
          // up resolved.
          "EDGE_KEY_ID" -> edgeKey.kid,
          "EDGE_TOKEN_ENC_KEY" -> edgeTokenEncKey,
          "EDGE_SESSIONS_SECRET" -> edgeSessionsSecret,
          "EDGE_INTERNAL_SECRET" -> edgeInternalSecret,
          "EDGE_DPOP_NONCE_SALT" -> edgeDpopNonceSalt,
          // native.blob-key: a secret like the rest, so it is placeholdered and resolved through
          // the secret store instead of being regenerated into edge.conf on every run (a blob
          // sealed under one run's key could not be opened after the next).
          "EDGE_NATIVE_BLOB_KEY" -> edgeNativeBlobKey,
        ) ++ edgeExtras,
      )

      // What the keys above are, for versola-cli: see SecretSchema. Values are never in it.
      if !remoteEdge then writeFile(dir, "secrets.schema.json", SecretSchema.toJson(secretTarget))

    if !remoteEdge then
      // The public halves of the service keys (versolauth/versola#1050), for whoever must hand one to the other side. Public keys, so
      // plain files outside the secret schema. auth.service-public-key.jwk is what a cell is registered with (`publicKeys` of
      // POST /configuration/cells, the Cells screen of the console); central.service-public-key.jwk is what a further cell's run takes
      // as --central-public-jwk-file. They are the keys of THIS run: a deployment whose store already held a key (versola-cli resolves
      // it over the generated one) registers the public half of the stored key instead.
      writeFile(dir, "auth.service-public-key.jwk", authServiceKey.jwk + "\n")
      if !extraCell then writeFile(dir, "central.service-public-key.jwk", centralServiceKey.jwk + "\n")
      println(
        s"  Register this auth as a cell with its public key, the content of auth.service-public-key.jwk (`publicKeys` of POST /configuration/cells)." +
          (if extraCell then ""
           else " A further cell: run gen-env again with --cell-id=<its id> --central-public-jwk-file=<central.service-public-key.jwk of this run>."),
      )
      // The private half of the `utils` pair, for whoever authenticates as that client (loadgen provision today) -- see bootstrapUtilityClientLines. A bare JWK file,
      // owner-readable only, written outside every *.generated-secrets.env on purpose. Written
      // whether or not secrets are placeholdered: an interactive prod run registers the public half
      // in central.conf as a literal, and nothing else keeps the private half.
      writeFile(dir, "utils.private-key.jwk", utilityPrivateJwk + "\n")
      // Windows has no POSIX file attributes: the call throws there, and the file is left to the
      // user's profile ACLs.
      val utilsKeyPath = File(dir, "utils.private-key.jwk").toPath
      if java.nio.file.FileSystems.getDefault.supportedFileAttributeViews.contains("posix") then
        java.nio.file.Files.setPosixFilePermissions(
          utilsKeyPath,
          java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"),
        )
      println(
        "  Keep utils.private-key.jwk: it is the private key of the `utils` client (loadgen's provision.provisioner-private-key), and is in no generated-secrets file.",
      )

    println(
      s"""
         |Done! Files written to .local/env/$target/
         |${
          if remoteEdge then
            "  - edge.conf, edge.generated-secrets.env (this remote edge only: no auth or central file is written, since a key\n    generated here is not the edge's and central's public half of it is unknown)"
          else if extraCell then
            "  - auth.conf     (auth service of this cell)\n  - edge.conf     (edge service; not needed for a further cell)\n  (no central.conf: central already exists and keeps its own service key)"
          else "  - auth.conf     (auth service)\n  - central.conf  (central service)\n  - edge.conf     (edge service)"
        }
         |""".stripMargin,
    )
