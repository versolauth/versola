package versola.edge.nativeapp

import versola.edge.{CellHealth, CellRouting, CellRoutingError, CellTable, CellTopology, ClientCertificateFiles, EdgeCell, EdgeConfig, IssuerFront}
import versola.util.http.Observability
import versola.util.{JWT, PrivateClientCertificate, RoutingKey}
import zio.http.*
import zio.json.*
import zio.{Chunk, Random, Task, URLayer, ZIO, ZLayer}

import java.nio.charset.StandardCharsets

/** The back channel to auth for the native endpoints: edge calls auth's mutual-TLS listener as
  * the client, authenticating with the certificate central synced for it (RFC 8705 §2.1).
  *
  * Nothing auth answers is interpreted here. A non-2xx answer is a successful [[NativeAuthClient.Relayed]];
  * only a failure to talk to auth at all (connection, TLS, an unpinned certificate) fails the effect.
  *
  * Where cells are registered (versolauth/versola#559) a call goes to the mutual-TLS listener of the cell that holds
  * the user, by the same rules as `SSOClient`: a pushed request is placed in an open cell, a code or a refresh token
  * goes to the cell its routing key names, a token to revoke to the cell of its key or of its `cell` header. A cell
  * that answers `421 moved` to `/par`, `/token` or `/revoke` is asked once more at the cell it names, with the same form and
  * proof: a moved user's tokens are revoked at the new cell. With no cell registered,
  * and for a value without a key, the call goes to the listener the `native` block names, as before.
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

  val live: URLayer[Client & EdgeConfig & ClientCertificateFiles & CellTable, NativeAuthClient] =
    ZLayer.fromFunction(Impl(_, _, _, _))

  /** The cell a native call belongs to has no mutual-TLS listener, or pins nothing to authenticate it by: the
    * certificate is not presented anywhere else. */
  final case class CellUnreachable(cell: String)
    extends RuntimeException(s"cell '$cell' has no pinned mutual-TLS listener, so a native client cannot be served from it")

  private case class Moved(error: String, cell: Option[String]) derives JsonDecoder

  private case class CellHeader(cell: Option[String]) derives JsonDecoder

  /** What a device is told for a value whose routing key names no cell of this deployment: it was never issued here. */
  private val InvalidGrant: Relayed = Relayed(
    status = Status.BadRequest,
    headers = Headers(Header.ContentType(MediaType.application.json), Header.CacheControl.NoStore),
    body = Chunk.fromArray("""{"error":"invalid_grant"}""".getBytes(StandardCharsets.UTF_8)),
  )

  class Impl(
      httpClient: Client,
      config: EdgeConfig,
      certificateFiles: ClientCertificateFiles,
      cells: CellTable,
  ) extends NativeAuthClient:

    /** Worked out once: zio-http pools connections by address and SSL configuration, so every
      * call has to carry an equal configuration, and a pin set of several files must not
      * write a new bundle per call. */
    private lazy val serverTrust: Option[ClientSSLConfig] =
      config.native.map(native => EdgeConfig.pinnedTrust(native.trustedCertificates))

    /** Where the call belongs is what the endpoint is given: a pushed request is placed, a code or a refresh token goes to the
      * cell its routing key names, and RFC 7009 takes either kind of token: a refresh token carries its cell in the routing
      * key, an access token in its header. */
    override def post(endpoint: Endpoint, caller: Caller, form: Form, deviceHeaders: Headers): Task[Relayed] =
      val call = exchange(_, endpoint, caller, form, deviceHeaders)
      endpoint match
        case Endpoint.PushedAuthorization => routed(CellRouting.PlacementWithMutualTls)(call)
        case Endpoint.Token => routed(presented(form, "code").orElse(presented(form, "refresh_token")))(call)
        case Endpoint.Revocation =>
          val routing = field(form, "token").map: token =>
            if token.startsWith(s"${RoutingKey.Version}.") then ZIO.succeed(CellRouting.ByValue(token))
            else JWT.parseHeader[CellHeader](token).map(_.cell).orElseSucceed(None).map(CellRouting.ByHeader(_))
          ZIO.foreach(routing)(identity).flatMap(routed(_)(call))

    private def field(form: Form, name: String): Option[String] = form.get(name).flatMap(_.stringValue)

    private def presented(form: Form, name: String): Option[CellRouting] = field(form, name).map(CellRouting.ByValue(_))

    /** Sends the call to the cell `routing` names (`None`: nothing in the call names one, so the configured listener),
      * and once more to the cell a `421 moved` answer names (only one this edge knows, never the one just asked). A value naming a cell this
      * deployment does not have is answered here, as the grant it is not. */
    private def routed(routing: CellRouting)(call: Option[EdgeCell] => Task[Relayed]): Task[Relayed] =
      routed(Some(routing))(call)

    private def routed(routing: Option[CellRouting])(call: Option[EdgeCell] => Task[Relayed]): Task[Relayed] =
      (for
        topology <- cells.current
        roll <- Random.nextDouble
        aside <- cells.aside
        initial <- ZIO.foreach(routing)(routing => ZIO.fromEither(CellRouting.route(topology, routing, roll, aside))).map(_.flatten)
        first <- noted(initial)(call).either
        // A new request (`/par`) that the cell it was placed at did not serve is placed once more, at another cell: it has no state in the
        // cell yet, and the form is held whole.
        placed = routing.exists(_.isPlacement)
        answer <- initial match
          case Some(failed) if placed && unserved(first) =>
            Random.nextDouble.flatMap: secondRoll =>
              CellRouting.placeElsewhere(topology.takingMutualTls, failed.id, secondRoll, aside) match
                case Some(other) =>
                  cells.placementMoved(failed.id) *> noted(Some(other))(call).flatMap(afterMoved(topology, Set(other.id), call))
                case None => ZIO.fromEither(first).flatMap(afterMoved(topology, initial.map(_.id).toSet, call))
          case _ => ZIO.fromEither(first).flatMap(afterMoved(topology, initial.map(_.id).toSet, call))
      yield answer).mapError(unwrapped).catchSome:
        case error @ (_: CellRoutingError.Unknown | _: CellRoutingError.Malformed) =>
          Observability.setError(CellRoutingError.code(error), Some(error.getMessage)).as(InvalidGrant)
        case error: CellRoutingError =>
          Observability.setError(CellRoutingError.code(error), Some(error.getMessage)) *> ZIO.fail(error)

    /** The replay on `421 moved`: at the cell the answer names, and on from there while the answer is `moved` again (a user who moved more
      * than once since the value was issued), never at a cell already asked and at no more than [[IssuerFront.MaxMovedFollows]] cells after
      * the first. */
    private def afterMoved(topology: CellTopology, asked: Set[String], call: Option[EdgeCell] => Task[Relayed])(answer: Relayed): Task[Relayed] =
      val moved = Option.when(answer.status.code == 421)(answer.bodyAsString.fromJson[Moved].toOption).flatten
        .collect { case Moved("moved", Some(cell)) => cell }
        .flatMap(IssuerFront.movedTarget(topology, asked, _))
      moved.fold(ZIO.succeed(answer))(target => call(Some(target)).flatMap(afterMoved(topology, asked + target.id, call)))

    /** `call` at `cell`, with a cell that did not serve set aside for placement ([[CellHealth]]): a request of [[exchange]] that got no
      * answer (told apart from a failure before it was sent, which says nothing of the cell) or an answer of its proxy layer. */
    private def noted(cell: Option[EdgeCell])(call: Option[EdgeCell] => Task[Relayed]): Task[Relayed] =
      call(cell).tapBoth(
        {
          case NoAnswer(_) => ZIO.foreachDiscard(cell)(target => cells.didNotServe(target.id))
          case _ => ZIO.unit
        },
        relayed => ZIO.foreachDiscard(cell)(target => cells.didNotServe(target.id)).when(CellHealth.refused(relayed.status, relayed.headers)),
      )

    private def unserved(result: Either[Throwable, Relayed]): Boolean =
      result.fold(_.isInstanceOf[NoAnswer], relayed => CellHealth.refused(relayed.status, relayed.headers))

    /** The request of [[exchange]] failed without an answer; the failure itself is what the caller sees ([[unwrapped]]). */
    private final case class NoAnswer(cause: Throwable) extends RuntimeException(cause)

    private def unwrapped(failure: Throwable): Throwable = failure match
      case NoAnswer(cause) => cause
      case other => other

    private def exchange(
        cell: Option[EdgeCell],
        endpoint: Endpoint,
        caller: Caller,
        form: Form,
        deviceHeaders: Headers,
    ): Task[Relayed] =
      for
        native <- ZIO.fromOption(config.native).orElseFail(NotConfigured)
        identity <- certificateFiles.present(caller.certificate)
        // A cell is reached at its own listener and authenticated by its own pins, never by the configured ones.
        target <- cell match
          case None => ZIO.attempt(serverTrust).someOrFail(NotConfigured).map((native.authMutualTlsUrl, _))
          case Some(cell) => ZIO.fromOption(cell.mtlsUrl.zip(cell.trust)).orElseFail(CellUnreachable(cell.id))
        (base, trust) = target
        connection = ClientSSLConfig.FromClientAndServerCert(trust, identity)
        request = Request
          .post(base / endpoint.path, Body.fromURLEncodedForm(namingClient(form, caller.clientId)))
          .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
          .addHeaders(deviceHeaders)
        relayed <- ZIO.scoped:
          httpClient.ssl(connection).request(request).mapError(NoAnswer(_)).flatMap(read)
      yield relayed

    /** RFC 8705 §2.1: the certificate is the credential, yet `client_id` still names the client. */
    private def namingClient(form: Form, clientId: String): Form =
      if form.get("client_id").isDefined then form
      else form.append(FormField.simpleField("client_id", clientId))

    private def read(response: Response): Task[Relayed] =
      response.body.asChunk.map(Relayed(response.status, response.headers, _))
