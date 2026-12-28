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
  /** Posts `form` to `endpoint` as `caller`. `deviceHeaders` go along as given; see [[NativeAuthClient.deviceHeaders]]. */
  def post(
      endpoint: NativeAuthClient.Endpoint,
      caller: NativeAuthClient.Caller,
      form: Form,
      deviceHeaders: Headers,
  ): Task[NativeAuthClient.Relayed]

object NativeAuthClient:

  /** What edge calls on auth's mutual-TLS listener for an app; `path` is the last segment of the address. */
  enum Endpoint(val path: String):
    /** RFC 9126. Edge composes this request itself, so nothing of the device's goes with it. */
    case PushedAuthorization extends Endpoint("par")
    case Token extends Endpoint("token")

    /** RFC 7009. */
    case Revocation extends Endpoint("revoke")

  /** The client edge speaks for, and the certificate it proves that with. */
  final case class Caller(clientId: String, certificate: PrivateClientCertificate.Material):
    /** Without the certificate: its material includes the private key. */
    override def toString: String = s"Caller($clientId)"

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
  private val ForwardedHeaders: Set[String] = Set("dpop", "idempotency-key")

  def deviceHeaders(request: Request): Headers =
    Headers(request.headers.toList.filter(header => ForwardedHeaders.contains(header.headerName.toLowerCase)))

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

    override def post(endpoint: Endpoint, caller: Caller, form: Form, deviceHeaders: Headers): Task[Relayed] =
      for
        native <- ZIO.fromOption(config.native).orElseFail(NotConfigured)
        trust <- ZIO.attempt(serverTrust).someOrFail(NotConfigured)
        identity <- certificateFiles.present(caller.certificate)
        request = Request
          .post(native.authMutualTlsUrl / endpoint.path, Body.fromURLEncodedForm(namingClient(form, caller.clientId)))
          .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
          .addHeaders(deviceHeaders)
        relayed <- ZIO.scoped:
          httpClient.ssl(ClientSSLConfig.FromClientAndServerCert(trust, identity)).request(request).flatMap(read)
      yield relayed

    /** RFC 8705 §2.1: the certificate is the credential, yet `client_id` still names the client. */
    private def namingClient(form: Form, clientId: String): Form =
      if form.get("client_id").isDefined then form
      else form.append(FormField.simpleField("client_id", clientId))

    private def read(response: Response): Task[Relayed] =
      response.body.asChunk.map(Relayed(response.status, response.headers, _))
