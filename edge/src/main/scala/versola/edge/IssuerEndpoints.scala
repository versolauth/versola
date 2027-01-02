package versola.edge

import versola.util.http.{BadRequest, ClientIpSource, Controller, Forbidden, Observability, Unauthorized}
import versola.util.{ClientCertField, JWT}
import zio.http.*
import zio.http.codec.HttpCodecError
import zio.json.*
import zio.metrics.{Metric, MetricLabel}
import zio.{Cause, Chunk, Random, UIO, ZIO}

import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.cert.X509Certificate
import scala.util.Try

/** The endpoints a client calls itself, on the issuer's address (versolauth/versola#547, #1044): `/token`, `/par`, `/introspect`, `/revoke`,
  * `/userinfo`, and the metadata and keys a client reads to find them. With several cells a standard relying party or resource server needs
  * nothing but the issuer's address, which is what discovery advertises.
  *
  * Like [[IssuerFront]] it has no protocol logic: it reads which cell a request belongs to from what `auth` itself wrote into what the request
  * carries (the routing key in front of a code or a refresh token, the `cell` JOSE header of an access token), sends it there as it came and
  * relays the answer. What differs from the pages is what crosses:
  *
  *   - Only an allow-list of request headers goes to the cell ([[Forwarded]]), and no cookie. Whatever else a caller sends is dropped, and that
  *     is deliberate: a tenant may name any header as the one its terminator puts the client certificate in (`MtlsCertificateSource`), and `auth`
  *     believes it when the request has no TLS certificate of its own. Edge is not that terminator, so a header a client wrote must never reach
  *     `auth` on this path. A client that authenticates by certificate, or holds a certificate-bound token, reaches `auth` without the certificate
  *     here and is refused by `auth` itself (`invalid_client`, `invalid_token`): it uses the mutual-TLS address.
  *   - The answer is never stored: `Cache-Control: no-store` is set on what carries tokens or claims, and a cookie is never handed on.
  *   - Where nothing can be answered the body is JSON, never a page.
  *
  * A `421 {"error":"moved","cell":"<id>"}` is `auth`'s answer that the user is in another cell, and it is given before anything is consumed
  * or changed (a code is not marked used, a refresh token not rotated, a token not revoked): the request is sent once more, unchanged, to the
  * cell named, and never more than once. The `421` itself is never passed on.
  *
  * The five endpoints a client authenticates at are served a second time on edge's mutual-TLS listener ([[relayedRoutes]],
  * `mutual-tls.issuer-trusted-certificates`), for the clients the note above sends away: there edge ends the client's TLS and hands the
  * certificate of that session to the cell in `Client-Cert` (RFC 9440), over a connection on which the cell knows the sender is
  * an edge allowed to. Routing, the following of `moved` and the answer are the same; what differs is in [[Relaying]].
  */
object IssuerEndpoints extends Controller:
  type Env = IssuerFront.Env

  /** What of the issuer's endpoints this serves, with the route pattern the address limit and the admission tiers name ([[AddressLimit]],
    * [[EdgeAdmission]]), the label the metric carries and whether a response is held to `no-store`. */
  enum Endpoint(val pattern: String, val label: String, val tokens: Boolean):
    case Token extends Endpoint("/token", "token", true)
    case Par extends Endpoint("/par", "par", true)
    case Introspect extends Endpoint("/introspect", "introspect", true)
    case Revoke extends Endpoint("/revoke", "revoke", true)
    case UserInfo extends Endpoint("/userinfo", "userinfo", true)
    case Metadata extends Endpoint("/.well-known/", "metadata", false)
    case Jwks extends Endpoint("/.well-known/jwks.json", "jwks", false)

    /** A request that starts something new and has no state in any cell (a PAR, a read of what every cell serves alike): placed anew at another
      * cell when the one it was placed at did not serve it. Nothing else is: what carries a code, a token or a user belongs to a cell. */
    def placedAgain: Boolean = this == Par || this == Metadata || this == Jwks

  val TokenPath = Endpoint.Token.pattern
  val ParPath = Endpoint.Par.pattern
  val IntrospectPath = Endpoint.Introspect.pattern
  val RevokePath = Endpoint.Revoke.pattern
  val UserInfoPath = Endpoint.UserInfo.pattern
  val WellKnown = Endpoint.Metadata.pattern

  /** Whether a route pattern is one of these endpoints. */
  def served(pattern: String): Boolean =
    Set(TokenPath, ParPath, IntrospectPath, RevokePath, UserInfoPath).contains(pattern) || pattern.startsWith(WellKnown)

  /** The request fields that are passed on. Everything else is dropped: forwarding fields (rewritten by [[ProxyHeaders]]), cookies, and above
    * all any header that could carry a client certificate. `DPoP` may appear twice and is passed as many times as it came: `auth` refuses a
    * request with two proofs and edge does not pick one. */
  private[edge] val Forwarded: Set[String] =
    Set("authorization", "content-type", "accept", "accept-language", "user-agent", "dpop", "idempotency-key")

  private val FormType = "application/x-www-form-urlencoded"

  type RelayedEnv = Env & ClientCertificateRelay

  /** A request whose client certificate goes with it. Such a request goes only to a cell's mutual-TLS listener, under
    * [[RelayedPrefix]], with this edge's own certificate, and is placed only among the cells that have one.
    *
    * @param certificate the certificate of the TLS session the request arrived over, which the handshake and
    *   [[ClientCertificateRelay.trusts]] accepted: never anything the request itself carries
    */
  private[edge] final case class Relaying(certificate: X509Certificate, relay: ClientCertificateRelay)

  /** Where a cell serves the endpoints for a request an edge relays. */
  private[edge] val RelayedPrefix = "relayed"

  /** What a cell answers when the fault is the sender's and not the client's (`RelayedCertificates` in auth): this edge is not
    * allowed to relay, or the cell's knowledge of that is too old. Never passed on: the client did nothing wrong. */
  private[edge] val RelayRefused = "relay_refused"

  /** The cell did not take the relayed request for a reason that is not the client's: [[RelayRefused]], or it has no such path
    * (a cell of an older build, or one where relaying is off). The client is asked to come back. */
  private[edge] final class RelayRefusedByCell(cell: String)
    extends RuntimeException(s"cell $cell does not take a client certificate relayed by this edge", null, false, false)

  private val total = Metric.counter("edge_issuer_endpoint_total")

  /** One request of an endpoint, counted once. `source` is what decided the cell (`value`, `header`, `placed`, or `none` when nothing was
    * decided) and `outcome` one of a closed set: `relayed` (a cell answered), `followed` (a cell answered `moved` and the one it named
    * answered), `placed_again` (the cell it was placed at did not serve and another answered), `moved_refused` (the `421` was not followed or
    * was not `auth`'s), `no_cell`, `unreachable`, `too_large`, `not_served` (a partner's edge). */
  private def count(endpoint: Endpoint, source: String, outcome: String): UIO[Unit] =
    total.tagged(Set(MetricLabel("endpoint", endpoint.label), MetricLabel("source", source), MetricLabel("outcome", outcome))).increment

  private final case class CellHeader(cell: Option[String]) derives JsonDecoder

  /** The fields of an `application/x-www-form-urlencoded` body, every occurrence of a name kept. `None` for any other content type or a body
    * that is not that form, which is then routed by placement: the routing reads the body, and never changes what is sent. */
  private[edge] def formOf(contentType: Option[String], body: Chunk[Byte]): Option[Map[String, List[String]]] =
    Option.when(contentType.exists(_.takeWhile(_ != ';').trim.equalsIgnoreCase(FormType))):
      Try:
        String(body.toArray, StandardCharsets.UTF_8).split('&').toList.filter(_.nonEmpty).map: pair =>
          val at = pair.indexOf('=')
          val (name, value) = if at < 0 then (pair, "") else (pair.take(at), pair.drop(at + 1))
          URLDecoder.decode(name, StandardCharsets.UTF_8) -> URLDecoder.decode(value, StandardCharsets.UTF_8)
        .groupMap(_._1)(_._2)
      .toOption
    .flatten

  /** The value of a field that is present once and is not empty; a field sent twice is not picked from. */
  private def single(form: Map[String, List[String]], name: String): Option[String] =
    form.get(name).collect { case List(value) if value.nonEmpty => value }

  /** What a token says about where it belongs: a JWT (an access token) names its cell in the JOSE header, which edge reads and does not
    * verify; any other value is an opaque one (a refresh token), whose routing key is in front of it. A JWT whose header cannot be read is
    * placed, as a key that names no cell is. */
  private def tokenRouting(token: String): UIO[CellRouting] =
    if token.isJWT then
      JWT.parseHeader[CellHeader](token).fold(_ => CellRouting.Placement, header => CellRouting.ByHeader(header.cell))
    else ZIO.succeed(CellRouting.ByValue(token))

  /** Where a request belongs, from what it carries and nothing a client names for the purpose. */
  private[edge] def routingOf(endpoint: Endpoint, headers: Headers, body: Chunk[Byte]): UIO[CellRouting] =
    def form = formOf(headers.get("Content-Type"), body).getOrElse(Map.empty)
    endpoint match
      case Endpoint.Token =>
        single(form, "grant_type") match
          case Some("authorization_code") => ZIO.succeed(single(form, "code").fold(CellRouting.Placement)(CellRouting.ByValue(_)))
          case Some("refresh_token") => ZIO.succeed(single(form, "refresh_token").fold(CellRouting.Placement)(CellRouting.ByValue(_)))
          // client_credentials and the rest have no user and no value to route by: their access token names the cell it was issued in
          case _ => ZIO.succeed(CellRouting.Placement)
      case Endpoint.Introspect | Endpoint.Revoke =>
        single(form, "token").fold(ZIO.succeed(CellRouting.Placement))(tokenRouting)
      case Endpoint.UserInfo =>
        headers.get("Authorization").map(_.split(' ').toList) match
          case Some(List(scheme, token)) if scheme.equalsIgnoreCase("Bearer") || scheme.equalsIgnoreCase("DPoP") =>
            if token.isJWT then tokenRouting(token) else ZIO.succeed(CellRouting.Placement)
          case _ => ZIO.succeed(CellRouting.Placement)
      case Endpoint.Par | Endpoint.Metadata | Endpoint.Jwks => ZIO.succeed(CellRouting.Placement)

  private[edge] def sourceOf(routing: CellRouting, placed: Boolean): String =
    if placed then "placed"
    else
      routing match
        case _: CellRouting.ByValue => "value"
        case _: CellRouting.ByHeader => "header"
        case _ => "placed"

  def routes: Routes[Env, Throwable] =
    Routes(
      Method.POST / "token" -> handler((request: Request) => serve(Endpoint.Token, request)),
      Method.POST / "par" -> handler((request: Request) => serve(Endpoint.Par, request)),
      Method.POST / "introspect" -> handler((request: Request) => serve(Endpoint.Introspect, request)),
      Method.POST / "revoke" -> handler((request: Request) => serve(Endpoint.Revoke, request)),
      Method.GET / "userinfo" -> handler((request: Request) => serve(Endpoint.UserInfo, request)),
      Method.POST / "userinfo" -> handler((request: Request) => serve(Endpoint.UserInfo, request)),
      Method.GET / ".well-known" / "openid-configuration" -> handler((request: Request) => serve(Endpoint.Metadata, request)),
      Method.GET / ".well-known" / "oauth-authorization-server" -> handler((request: Request) => serve(Endpoint.Metadata, request)),
      Method.GET / ".well-known" / "jwks.json" -> handler((request: Request) => serve(Endpoint.Jwks, request)),
    )

  /** The endpoints a client certificate matters to, for edge's mutual-TLS listener. Not the metadata and the keys, which
    * authenticate nobody and are read at the issuer's address. */
  def relayedRoutes: Routes[RelayedEnv, Throwable] =
    Routes(
      Method.POST / "token" -> handler((request: Request) => serveRelayed(Endpoint.Token, request)),
      Method.POST / "par" -> handler((request: Request) => serveRelayed(Endpoint.Par, request)),
      Method.POST / "introspect" -> handler((request: Request) => serveRelayed(Endpoint.Introspect, request)),
      Method.POST / "revoke" -> handler((request: Request) => serveRelayed(Endpoint.Revoke, request)),
      Method.GET / "userinfo" -> handler((request: Request) => serveRelayed(Endpoint.UserInfo, request)),
      Method.POST / "userinfo" -> handler((request: Request) => serveRelayed(Endpoint.UserInfo, request)),
    )

  /** Edge's own checks of the client's certificate, before any cell is asked. They are not what the cell relies on (it checks
    * the certificate again, against its own anchors): they keep a certificate the listener accepted for `/resources` only from
    * travelling at all, and give a client with the wrong certificate its answer here. */
  private def serveRelayed(endpoint: Endpoint, request: Request): ZIO[RelayedEnv, Throwable, Response] =
    ZIO.serviceWithZIO[EdgeConfig]: config =>
      if config.mode != EdgeMode.FirstParty || !config.mutualTls.exists(_.issuerTrustedCertificates.isDefined) then
        Observability.setError("issuer_path_not_served") *> count(endpoint, "none", "not_served").as(Response.notFound)
      else
        request.remoteCertificate match
          case Some(certificate: X509Certificate) if certificate.getEncoded.length > ClientCertField.MaxDerBytes =>
            Observability.setError("invalid_request", Some("client_certificate_too_large")) *>
              IssuerFront.refused("client_certificate_too_large") *> count(endpoint, "none", "certificate_refused").as(certificateTooLarge)
          case Some(certificate: X509Certificate) =>
            ZIO.serviceWithZIO[ClientCertificateRelay]: relay =>
              relay.trusts(certificate).flatMap:
                case Right(()) => forward(endpoint, config, request, Some(Relaying(certificate, relay)))
                case Left(_) => certificateRefused(endpoint)
          // the listener demands a certificate in the handshake, so this is a request that reached the routes some other way
          case _ => certificateRefused(endpoint)

  /** The client's certificate is not one the issuer's endpoints take: what the endpoint itself says of a client it could not
    * authenticate (RFC 6749 §5.2), and for `/userinfo` of a token it does not accept (RFC 6750 §3). */
  private def certificateRefused(endpoint: Endpoint): UIO[Response] =
    val (code, answer) =
      if endpoint == Endpoint.UserInfo then
        "invalid_token" -> Response.status(Status.Unauthorized).addHeader(
          Header.WWWAuthenticate.Bearer(
            realm = "UserInfo",
            error = Some("invalid_token"),
            errorDescription = Some("The access token is invalid or expired"),
          ),
        )
      else
        "invalid_client" -> Response(
          status = Status.Unauthorized,
          headers = Headers(Header.ContentType(MediaType.application.json), Header.CacheControl.NoStore),
          body = Body.fromString("""{"error":"invalid_client","error_description":"Client authentication failed"}"""),
        )
    Observability.setError(code, Some("client_certificate_untrusted")) *> IssuerFront.refused("client_certificate_untrusted") *>
      count(endpoint, "none", "certificate_refused").as(answer)

  private val certificateTooLarge: Response =
    Response(
      status = Status.BadRequest,
      headers = Headers(Header.ContentType(MediaType.application.json), Header.CacheControl.NoStore),
      body = Body.fromString("""{"error":"invalid_request","error_description":"The client certificate is too large"}"""),
    )

  private def serve(endpoint: Endpoint, request: Request): ZIO[Env, Throwable, Response] =
    ZIO.serviceWithZIO[EdgeConfig]: config =>
      // A partner's edge is not in front of the operator's issuer.
      if config.mode != EdgeMode.FirstParty then
        Observability.setError("issuer_path_not_served") *> count(endpoint, "none", "not_served").as(Response.notFound)
      else forward(endpoint, config, request, None)

  private def forward(endpoint: Endpoint, config: EdgeConfig, request: Request, relaying: Option[Relaying]): ZIO[Env, Throwable, Response] =
    request.body.asChunk.flatMap: body =>
      if body.length > IssuerFront.BodyLimit then
        Observability.setError("issuer_body_too_large") *> IssuerFront.refused("issuer_body_too_large") *>
          count(endpoint, "none", "too_large").as(CellUnavailable.endpointTooLarge)
      else
        for
          routing <- routingOf(endpoint, request.headers, body)
          cells <- ZIO.service[CellTable]
          topology <- cells.current
          roll <- Random.nextDouble
          aside <- cells.aside
          answer <- IssuerFront.decide(topology = topology, routing = routing, roll = roll, aside = aside, withCertificate = relaying.isDefined) match
            case Left(error) =>
              Observability.setError(CellRoutingError.code(error), Some(error.getMessage)) *>
                IssuerFront.refused(CellRoutingError.code(error)) *> count(endpoint, "none", "no_cell").as(CellUnavailable.endpointResponse)
            case Right(IssuerFront.Decision(cell, placed)) =>
              val source = sourceOf(routing, placed)
              exchange(endpoint, config, cells, topology, aside, cell, placed, source, request, body, relaying)
                .catchAll(error => unreachable(endpoint, source, error))
        yield answer

  /** The cell could not be reached: `503` with `Retry-After` and a JSON body, as [[IssuerFront]] answers a page. A failure with an answer of
    * its own (a refused or malformed request) keeps it. */
  private def unreachable(endpoint: Endpoint, source: String, error: Throwable): UIO[Response] =
    error match
      case Unauthorized | Forbidden | _: BadRequest | _: HttpCodecError => Observability.errorResponse(error)
      case _: RelayRefusedByCell =>
        Observability.setError(RelayRefused) *> IssuerFront.refused(RelayRefused) *>
          count(endpoint, source, "relay_refused").as(CellUnavailable.endpointResponse)
      case unavailable: ClientCertificateRelay.Unavailable =>
        Observability.setError(unavailable.code, Some(unavailable.getMessage)) *> IssuerFront.refused(unavailable.code) *>
          count(endpoint, source, "unreachable").as(CellUnavailable.endpointResponse)
      case _ =>
        Observability.cause.set(Some(Cause.fail(error))) *>
          Observability.setError(CellUnavailable.Code, Some(error.getClass.getSimpleName)) *>
          IssuerFront.refused(CellUnavailable.Code) *> count(endpoint, source, "unreachable").as(CellUnavailable.endpointResponse)

  private def exchange(
      endpoint: Endpoint,
      config: EdgeConfig,
      cells: CellTable,
      topology: CellTopology,
      aside: Set[String],
      cell: Option[EdgeCell],
      placed: Boolean,
      source: String,
      request: Request,
      body: Chunk[Byte],
      relaying: Option[Relaying],
  ): ZIO[IssuerFront.Upstream, Throwable, Response] =
    // a request with a certificate is placed again only among the cells that can take one
    val candidates = if relaying.isDefined then topology.takingMutualTls else topology
    attempt(config, cells, cell, request, body, relaying).flatMap: first =>
      cell match
        // Placed at a cell that did not serve, and nothing of the request is in any cell: placed anew, once.
        case Some(failed) if placed && endpoint.placedAgain && IssuerFront.unserved(first) =>
          Random.nextDouble.flatMap: roll =>
            CellRouting.placeElsewhere(candidates, failed.id, roll, aside) match
              case Some(other) =>
                cells.placementMoved(failed.id) *>
                  attempt(config, cells, Some(other), request, body, relaying).flatMap(ZIO.fromEither(_)).flatMap:
                    settled(endpoint, source, "placed_again", _)
              case None => ZIO.fromEither(first).flatMap(settled(endpoint, source, "relayed", _))
        case _ =>
          ZIO.fromEither(first).flatMap: answer =>
            if answer.status != Status.MisdirectedRequest then settled(endpoint, source, "relayed", answer)
            else followed(endpoint, config, cells, topology, cell.map(_.id).toSet, source, request, body, answer, relaying)

  /** `auth` answered that the user is in another cell. The request is sent again, as it came, to the cell it names, when this edge knows that
    * cell and has not asked it for this request. A user who moved more than once since the value was issued is found by going on: the cell
    * the value names says where the user went, and that cell where they went from it, up to [[IssuerFront.MaxMovedFollows]] cells after the
    * first. A cell is never asked twice, so a chain that turns back on itself ends. A `421` that is not `auth`'s (a proxy's Misdirected
    * Request), one that names no known cell, one that names a cell already asked, and one past the bound are `503`: the caller is told to
    * come back, and is never given a `421` or a cell. */
  private def followed(
      endpoint: Endpoint,
      config: EdgeConfig,
      cells: CellTable,
      topology: CellTopology,
      asked: Set[String],
      source: String,
      request: Request,
      body: Chunk[Byte],
      answer: Response,
      relaying: Option[Relaying],
  ): ZIO[IssuerFront.Upstream, Throwable, Response] =
    answer.body.asChunk.flatMap: answered =>
      IssuerFront.movedTo(answer, answered) match
        case None => misdirected(endpoint, source, "cell_misdirected")
        case Some(named) =>
          // a cell that was deleted is answered for by its heir: a routing decision and not another follow
          topology.resolve(named).filterNot(known => asked.contains(known.id)) match
            case None => misdirected(endpoint, source, "moved_cell_unknown")
            case Some(target) =>
              attempt(config, cells, Some(target), request, body, relaying).flatMap(ZIO.fromEither(_)).flatMap: next =>
                if next.status != Status.MisdirectedRequest then settled(endpoint, source, "followed", next)
                else if IssuerFront.followsOn(asked) then
                  followed(endpoint, config, cells, topology, asked + target.id, source, request, body, next, relaying)
                else misdirected(endpoint, source, "moved_again")

  private def misdirected(endpoint: Endpoint, source: String, code: String): UIO[Response] =
    Observability.setError(code) *> count(endpoint, source, "moved_refused").as(CellUnavailable.endpointResponse)

  /** What the caller is handed: the answer of the cell as it is, without a cookie (nothing here sets one), and for what carries tokens or claims
    * held to `no-store` whatever the cell said, since not every answer of `auth` says it (the introspection of an unknown token, a revocation). */
  private[edge] def held(endpoint: Endpoint, response: Response): Response =
    val plain = response.removeHeader(Header.SetCookie)
    if !endpoint.tokens || plain.rawHeader(Header.CacheControl).exists(_.toLowerCase.contains("no-store")) then plain
    else plain.removeHeader(Header.CacheControl).addHeader(Header.CacheControl.NoStore)

  private def settled(endpoint: Endpoint, source: String, outcome: String, response: Response): UIO[Response] =
    count(endpoint, source, outcome).as(held(endpoint, response))

  /** One send to `cell`, its failure kept as a value; a cell that did not serve is set aside ([[CellHealth]]), as for the pages. */
  private def attempt(
      config: EdgeConfig,
      cells: CellTable,
      cell: Option[EdgeCell],
      request: Request,
      body: Chunk[Byte],
      relaying: Option[Relaying],
  ): ZIO[IssuerFront.Upstream, Nothing, Either[Throwable, Response]] =
    send(config, cell, request, body, relaying).either
      // Before the cell's health is judged, and not part of it: a cell that does not take this edge's relaying serves every other
      // request, and is not set aside for it. For this request it did not serve, so a PAR is placed again.
      .flatMap:
        case Right(answer) if relaying.isDefined =>
          relayRefused(answer).map(refused => if refused then Left(RelayRefusedByCell(cell.fold("auth")(_.id))) else Right(answer))
        case other => ZIO.succeed(other)
      .tap: result =>
        // nor does what this edge could not do itself (no certificate of its own, no mutual-TLS address for the cell) say anything of the cell
        val notTheCells = result.left.exists:
          case _: RelayRefusedByCell | _: ClientCertificateRelay.Unavailable => true
          case _ => false
        ZIO.foreachDiscard(cell)(target => cells.didNotServe(target.id)).when(IssuerFront.unserved(result) && !notTheCells)

  /** `503` with [[RelayRefused]], or no such path at all: the answers of a cell that are about this edge and not the client. */
  private[edge] def relayRefused(answer: Response): UIO[Boolean] =
    if answer.status == Status.NotFound then ZIO.succeed(true)
    else if answer.status != Status.ServiceUnavailable then ZIO.succeed(false)
    // the body is the one `relayed` holds whole, so this reads memory
    else answer.body.asString.map(_.fromJson[ErrorBody].toOption.exists(_.error == RelayRefused)).orElseSucceed(false)

  private final case class ErrorBody(error: String) derives JsonDecoder

  /** The request as it goes to a cell: the same method, path, query and body, the allow-listed fields, and the caller's address as edge knows it. */
  private[edge] def outgoing(config: EdgeConfig, cell: Option[EdgeCell], request: Request, body: Chunk[Byte]): Request =
    val base = cell.fold(config.internalUrl)(_.internalUrl)
    val url = base.copy(path = base.path ++ request.url.path, queryParams = request.url.queryParams)
    val caller = ClientAddress.trustedLiteral(request, config.clientIp, config.clientIpHeader)
    val kept = Headers(request.headers.iterator.filter(header => Forwarded.contains(header.headerName.toLowerCase)).toList)
    Request(method = request.method, url = url, headers = ProxyHeaders.toUpstream(kept, caller), body = Body.fromChunk(body))

  /** The request as it goes to a cell with the client's certificate: to `base` (the cell's mutual-TLS listener) under
    * [[RelayedPrefix]], the same allow-listed fields, and exactly one `Client-Cert`, added last so that nothing before it can
    * have put one there. The caller's address is the connection's and nothing a header names: the cell believes it because an
    * edge says so. */
  private[edge] def outgoingRelayed(base: URL, certificate: X509Certificate, request: Request, body: Chunk[Byte]): Request =
    val url = base.copy(path = (base.path / RelayedPrefix) ++ request.url.path, queryParams = request.url.queryParams)
    val caller = ClientAddress.trustedLiteral(request, ClientIpSource.Socket, "")
    val kept = Headers(request.headers.iterator.filter(header => Forwarded.contains(header.headerName.toLowerCase)).toList)
    val headers = ProxyHeaders.toUpstream(kept, caller).addHeader(Header.Custom(ClientCertField.Name, ClientCertField.render(certificate)))
    Request(method = request.method, url = url, headers = headers, body = Body.fromChunk(body))

  private def send(
      config: EdgeConfig,
      cell: Option[EdgeCell],
      request: Request,
      body: Chunk[Byte],
      relaying: Option[Relaying],
  ): ZIO[IssuerFront.Upstream, Throwable, Response] =
    ZIO.serviceWithZIO[IssuerFront.Upstream]: upstream =>
      val prepared = relaying match
        // A cell is authenticated by its own pins; the configured auth by those of the configuration, as edge's own calls are.
        case None =>
          ZIO.succeed(cell.fold(upstream.configured)(_.trust.fold(upstream.client)(upstream.client.ssl)) -> outgoing(config, cell, request, body))
        // With the certificate: only over the connection `ClientCertificateRelay` gives, or not at all.
        case Some(Relaying(certificate, relay)) =>
          relay.connection(cell).map((base, ssl) => upstream.client.ssl(ssl) -> outgoingRelayed(base, certificate, request, body))
      // The same bound as the pages have: a cell that takes a request and stays silent is not waited for, and is then set aside ([[attempt]]).
      prepared.flatMap: (client, sent) =>
        ZIO.scoped(client.request(sent).flatMap(response => response.body.asChunk.map(relayed(response, _))))
          .timeoutFail(IssuerFront.CellTimedOut(cell.fold("auth")(_.id)))(IssuerFront.Deadline)

  private def relayed(response: Response, body: Chunk[Byte]): Response =
    // The body is held whole and sent again, so its length and trailers are not the cell's.
    val kept = ProxyHeaders.toCaller(response.headers).removeHeader(Header.Host).removeHeader(Header.ContentLength).removeHeader("trailer")
    Response(status = response.status, headers = kept, body = Body.fromChunk(body))
