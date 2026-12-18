package versola.edge.nativeapp

import versola.edge.{ClientCertificateFiles, EdgeConfig}
import versola.util.PrivateClientCertificate
import zio.http.*
import zio.{Chunk, Task, URLayer, ZIO, ZLayer}

import java.nio.charset.StandardCharsets

/** The back channel to auth for the native endpoints: edge calls auth's mutual-TLS listener as
  * the client, authenticating with the certificate central synced for it (RFC 8705 §2.1).
  *
  * Nothing auth answers is interpreted here. A non-2xx answer is a successful [[NativeAuthClient.Relayed]];
  * only a failure to talk to auth at all (connection, TLS, an unpinned certificate) fails the effect.
  */
trait NativeAuthClient:
  /** RFC 9126: pushes the authorization request. No device headers are sent. */
  def par(clientId: String, certificate: PrivateClientCertificate.Material, form: Form): Task[NativeAuthClient.Relayed]

  def token(
      clientId: String,
      certificate: PrivateClientCertificate.Material,
      form: Form,
      forwardedHeaders: Headers,
  ): Task[NativeAuthClient.Relayed]

  /** RFC 7009. */
  def revoke(
      clientId: String,
      certificate: PrivateClientCertificate.Material,
      form: Form,
      forwardedHeaders: Headers,
  ): Task[NativeAuthClient.Relayed]

object NativeAuthClient:

  /** Auth's answer, read in full. */
  final case class Relayed(status: Status, headers: Headers, body: Chunk[Byte]):
    def bodyAsString: String = String(body.toArray, StandardCharsets.UTF_8)

    /** What the device is given: the status and body as they came, and of the headers only
      * [[RelayedHeaders]]. Framing headers belong to the hop between edge and auth, and a
      * cookie or redirect from there must never reach the device. */
    def toResponse: Response =
      Response(
        status = status,
        headers = Headers(headers.filter(header => RelayedHeaders.contains(header.headerName.toLowerCase)).toList),
        body = Body.fromChunk(body),
      )

  /** RFC 9449 §8/§9 (nonce challenge), RFC 6749 §5.1 (caching) and the body's type. */
  val RelayedHeaders: Set[String] = Set("content-type", "cache-control", "pragma", "dpop-nonce", "www-authenticate")

  /** The request headers of the device that auth is shown as sent: the proof and the idempotency key. */
  val ForwardedHeaders: Set[String] = Set("dpop", "idempotency-key")

  /** An answer larger than this is not one a token endpoint gives; it is refused rather than buffered. */
  private val MaxBodyBytes = 1024 * 1024

  case object NotConfigured extends RuntimeException("edge has no `native` configuration block")

  val live: URLayer[Client & EdgeConfig & ClientCertificateFiles, NativeAuthClient] =
    ZLayer.fromFunction(Impl(_, _, _))

  class Impl(
      httpClient: Client,
      config: EdgeConfig,
      certificateFiles: ClientCertificateFiles,
  ) extends NativeAuthClient:

    /** Worked out once: zio-http pools connections by address and SSL configuration, so every
      * call has to carry an equal configuration, and a pin set of several files must not
      * write a new bundle per call. */
    private lazy val serverTrust: Option[ClientSSLConfig] =
      config.native.map(native => EdgeConfig.pinnedTrust(native.trustedCertificates))

    override def par(clientId: String, certificate: PrivateClientCertificate.Material, form: Form) =
      exchange("par", clientId, certificate, form, Headers.empty)

    override def token(clientId: String, certificate: PrivateClientCertificate.Material, form: Form, forwardedHeaders: Headers) =
      exchange("token", clientId, certificate, form, forwardedHeaders)

    override def revoke(clientId: String, certificate: PrivateClientCertificate.Material, form: Form, forwardedHeaders: Headers) =
      exchange("revoke", clientId, certificate, form, forwardedHeaders)

    private def exchange(
        endpoint: String,
        clientId: String,
        certificate: PrivateClientCertificate.Material,
        form: Form,
        forwardedHeaders: Headers,
    ): Task[Relayed] =
      for
        native <- ZIO.fromOption(config.native).orElseFail(NotConfigured)
        trust <- ZIO.attempt(serverTrust).someOrFail(NotConfigured)
        identity <- certificateFiles.present(certificate)
        connection = ClientSSLConfig.FromClientAndServerCert(trust, identity)
        request = Request
          .post(native.authMutualTlsUrl / endpoint, Body.fromURLEncodedForm(namingClient(form, clientId)))
          .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
          .addHeaders(forwardedHeaders)
        relayed <- ZIO.scoped:
          httpClient.ssl(connection).request(request).flatMap(read)
      yield relayed

    /** RFC 8705 §2.1: the certificate is the credential, yet `client_id` still names the client. */
    private def namingClient(form: Form, clientId: String): Form =
      if form.get("client_id").isDefined then form
      else form.append(FormField.simpleField("client_id", clientId))

    /** The oversize failure is an ordinary `Throwable`: it must surface only through the
      * generic 5xx handler, never to the device. */
    private def read(response: Response): Task[Relayed] =
      response.body.asStream.take(MaxBodyBytes + 1L).runCollect.flatMap: body =>
        if body.size > MaxBodyBytes then
          ZIO.fail(RuntimeException(s"auth answered with more than $MaxBodyBytes bytes"))
        else ZIO.succeed(Relayed(response.status, response.headers, body))
