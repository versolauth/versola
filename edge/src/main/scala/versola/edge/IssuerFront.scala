package versola.edge

import versola.util.http.{BadRequest, Controller, Forbidden, HandoffForward, MovedReplay, Observability, Unauthorized}
import zio.http.*
import zio.http.codec.HttpCodecError
import zio.http.codec.PathCodec.trailing
import zio.json.*
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}
import zio.{Cause, Chunk, Duration, Random, UIO, URLayer, ZIO, ZLayer, durationInt}

import java.nio.charset.StandardCharsets
import java.util.Base64
import scala.util.Try

/** The pages of a sign-in as a browser reaches them once there are several cells (versolauth/versola#547, #1044).
  *
  * A client of a deployment with cells works through edge: its codes, tokens and userinfo calls are edge's own and are
  * routed by cell already ([[SSOClient]], `NativeAuthClient`). What is left is the browser, which edge sends to the
  * issuer to sign in and which then talks to `auth` itself: `/authorize`, the steps under `/challenge` and `/logout`.
  * Those are served here, on edge's own port, so that the issuer's address can be an edge's and each request is sent to
  * the cell that holds the sign-in.
  *
  * It has no protocol logic. It reads where a request belongs from what `auth` itself wrote into what the browser
  * carries (the routing key of the conversation or session cookie, of a `request_uri`, of the `sid` of
  * an ID token hint), forwards the request as it came and relays the answer as it is. A key that names no cell of the deployment is
  * not refused here: the request goes where a new one would, and `auth` answers with its own page.
  *
  * With no cell registered the requests go to the `auth` edge is configured with, so the issuer's address may be an
  * edge's whether or not there are cells. The endpoints a client calls itself (`/token`, `/par`, `/introspect`, `/revoke`,
  * `/userinfo`, discovery and the JWKS) are served by [[IssuerEndpoints]] on the same address, by the same routing but with a
  * header allow-list instead of the browser's cookies.
  */
object IssuerFront extends Controller:
  type Env = Tracing & CellTable & IssuerFront.Upstream & EdgeConfig

  /** The clients the issuer's requests are made with, held as a service of the routes.
    *
    * @param client the application's own: a cell that pins nothing is reached with it, a cell that pins its certificates with it and those pins
    * @param configured the one for the `auth` edge is configured with, which the operator's pins of the configuration authenticate; built once
    */
  final case class Upstream(client: Client, configured: Client)

  val upstream: URLayer[Client & EdgeConfig, Upstream] = upstreamWith(EdgeConfig.pinnedTrust)

  /** [[upstream]] with the way the configuration's pins become a trust given, which is done once here and not for each request: with
    * several pins it writes a bundle file, and a client with a new trust would not share connections. */
  private[edge] def upstreamWith(trust: Set[String] => ClientSSLConfig): URLayer[Client & EdgeConfig, Upstream] =
    ZLayer.fromFunction: (client: Client, config: EdgeConfig) =>
      val pins = config.versolaInternalTrustedCertificates
      Upstream(client = client, configured = if pins.isEmpty then client else client.ssl(trust(pins)))

  /** The route patterns served, which the address limit and the admission tiers name ([[AddressLimit]], [[EdgeAdmission]]). */
  val Authorize = "/authorize"
  val Challenge = "/challenge"
  val Logout = "/logout"

  /** The most of a request body that edge sends on: the forms of the sign-in steps are far under it. It is zio-http's own bound for a body it
    * aggregates, which the server of edge is left at (`Server.Config.default`, request streaming off): a larger body is answered `413`, bare, by
    * the server before any route runs, so on the wire this is not reached and the bound is the library's. The check in [[forward]] keeps the
    * bound where it is read, should the server ever be configured to hand over larger bodies, and answers with the page. */
  val BodyLimit: Int = 100 * 1024

  /** How long a cell is given to answer a request sent on to it, from the first byte sent to the last read: what [[HandoffForward.Deadline]] is
    * for a sign-in handed over. A sign-in step answers in well under a second; a cell that holds a request this long is not serving, and without a
    * bound the browser waits for as long as the cell keeps the connection open. */
  val Deadline: Duration = 10.seconds

  /** A cell did not answer within [[Deadline]]. Counted as a cell that did not serve ([[CellHealth]]), and answered as one that could not be
    * reached. */
  final class CellTimedOut(cell: String) extends RuntimeException(s"cell $cell did not answer within ${Deadline.toSeconds} s", null, false, false)

  private val refusedTotal = Metric.counter("edge_issuer_refused_total")

  /** How many cells a request is sent on to after the first, each named by the `421 moved` of the one before: a user who moved more than once
    * since a value was issued is found through the cells they passed. Three moves within the life of a refresh token or a session is more than
    * a drain followed by a rebalance makes. */
  private[edge] val MaxMovedFollows = 3

  /** Whether a `421 moved` is followed once more, given the cells asked so far for the request (the first one included, when there was one). */
  private[edge] def followsOn(asked: Set[String]): Boolean = asked.size < MaxMovedFollows

  /** The cell a `421 moved` that names `named` is followed to, by a caller that has asked `asked` for this request: a cell this edge knows
    * (a deleted one is its heir) and has not asked, and none once [[MaxMovedFollows]] cells after the first were asked. One rule for every
    * relay of edge that follows `moved`. */
  private[edge] def movedTarget(topology: CellTopology, asked: Set[String], named: String): Option[EdgeCell] =
    topology.resolve(named).filterNot(known => asked.contains(known.id)).filter(_ => asked.size <= MaxMovedFollows)

  /** A request of the issuer's pages that edge answered itself instead of sending it on. `code` is the `Observability` code of the answer, one of a
    * closed set: `cell_none_open`, `cell_unusable` (no cell takes it), `cell_unreachable` (the cell it belongs to did not answer),
    * `moved_cell_unknown` (a cell said the user moved to one this edge does not know, or has asked already), `cell_misdirected` (a `421`
    * that says nothing a cell says), `issuer_body_too_large`. */
  private[edge] def refused(code: String): UIO[Unit] = refusedTotal.tagged(MetricLabel("code", code)).increment

  private val ConversationCookie = "__Host-SSO_CONVERSATION"
  private val SessionCookie = "__Host-SSO_SESSION"
  private val UserAgentCookie = "__Host-SSO_USER_AGENT_ID"

  /** The cookie the seal of a handed sign-in was once carried in. No cell sets it any more (the seal goes from one cell to the other through this
    * edge, not through the browser), and nothing routes by it; it stays among the issuer's cookies only so that a browser which was given one in
    * the last minute before the cells were updated does not send it on to a resource. */
  private val RetiredHandoffCookie = "__Secure-SSO_HANDOFF"

  /** The issuer's own cookies. Where the issuer's address is this edge's, a browser sends them with every request to
    * the host (their path is `/`), the ones edge proxies to a resource among them: they are the session of the person
    * at the issuer and the state of a sign-in, and an upstream that received them could use them there. Only the
    * issuer's pages are given them ([[routes]]); the proxy drops them. */
  val IssuerCookies: Set[String] = Set(ConversationCookie, SessionCookie, UserAgentCookie, RetiredHandoffCookie)
  private val RequestUriNamespace = "urn:ietf:params:oauth:request_uri:"

  /** What of a request says where it belongs.
    *
    * @param path the segments of the path
    * @param cookie the content of a cookie of the request
    * @param query a query parameter
    */
  private[edge] def routingOf(path: List[String], cookie: String => Option[String], query: String => Option[String]): CellRouting =
    path.headOption match
      case Some("challenge") => cookie(ConversationCookie).fold(CellRouting.Placement)(CellRouting.ByValue(_))
      // The pushed request is in one cell and nowhere else, so it decides before the browser's session does.
      case Some("authorize") =>
        query("request_uri").map(_.stripPrefix(RequestUriNamespace)).orElse(cookie(SessionCookie)).fold(CellRouting.Placement)(CellRouting.ByValue(_))
      case Some("logout") =>
        cookie(SessionCookie).orElse(query("id_token_hint").flatMap(sessionOf)).fold(CellRouting.Placement)(CellRouting.ByValue(_))
      case _ => CellRouting.Placement

  /** The cell a request goes to; `None` is the configured `auth`. A key that names no cell, or does not spell one, is
    * placed like a request with none. Fails only when cells are registered and none takes a new request. */
  private[edge] def cellOf(
      topology: CellTopology,
      routing: CellRouting,
      roll: Double,
      aside: Set[String],
  ): Either[CellRoutingError, Option[EdgeCell]] =
    decide(topology, routing, roll, aside).map(_.cell)

  /** Where a request goes and whether it was placed: nothing of it says where it belongs (no key, or one that names no cell
    * of the deployment), so any cell that takes users may serve it and no cell holds state for it.
    *
    * @param cell the cell, `None` for the configured `auth`
    * @param placed whether `cell` was chosen by [[CellRouting.Placement]] and not named by what the request carries
    */
  private[edge] final case class Decision(cell: Option[EdgeCell], placed: Boolean)

  private[edge] def decide(
      topology: CellTopology,
      routing: CellRouting,
      roll: Double,
      aside: Set[String],
  ): Either[CellRoutingError, Decision] =
    decide(topology = topology, routing = routing, roll = roll, aside = aside, withCertificate = false)

  /** @param withCertificate the request presents a certificate where it goes, so wherever it is placed (it names no cell,
    *   or names one this deployment does not have) it is placed among the cells that take such a call
    *   ([[CellRouting.PlacementWithMutualTls]]) and never at one that would get it without the certificate */
  private[edge] def decide(
      topology: CellTopology,
      routing: CellRouting,
      roll: Double,
      aside: Set[String],
      withCertificate: Boolean,
  ): Either[CellRoutingError, Decision] =
    val placement = if withCertificate then CellRouting.PlacementWithMutualTls else CellRouting.Placement
    val asked = if routing == CellRouting.Placement then placement else routing
    CellRouting.route(topology, asked, roll, aside) match
      case Left(_: CellRoutingError.Unknown | _: CellRoutingError.Malformed) =>
        CellRouting.route(topology, placement, roll, aside).map(Decision(_, placed = true))
      case other => other.map(Decision(_, placed = routing == CellRouting.Placement && topology.cells.nonEmpty))

  /** Whether a request that did not reach a serving cell may be sent to another one. Only what has no state in the cell
    * yet is ever asked (see [[Decision.placed]]); of those, a `GET`, which changes nothing, and the `POST` that starts a
    * sign-in (`/authorize`, the form-post of an authorization request), whose body is buffered whole and within
    * [[BodyLimit]] (checked before any cell is asked) and which writes only a conversation that expires. The steps under
    * `/challenge` and `/logout` are posted to the cell that holds them and nowhere else. Fixed paths, as the one replay of
    * [[SSOClient]] on `421 moved` is for `/token`, `/par`, `/userinfo` and `/revoke` only. */
  private[edge] def replayable(method: Method, path: List[String]): Boolean =
    method == Method.GET || (method == Method.POST && path == List("authorize"))

  /** Whether the first attempt of a request carries [[MovedReplay.Header]]: the cell may answer a session cookie that names a session which moved
    * to another cell `421 moved`, because this edge will send the request again there, once. Only where that is allowed ([[replayable]]) and the
    * session cookie is read (`/authorize`, `/logout`): the steps under `/challenge` carry the conversation, and a `POST /logout` is the
    * confirmation of a page the cell showed, which is posted to the cell that showed it. A request this edge may not send again is answered by
    * the cell as one with no session cookie, which is a new sign-in and never an error page. */
  private[edge] def followsMoved(method: Method, path: List[String]): Boolean =
    replayable(method, path) && (path == List("authorize") || path == List("logout"))

  /** Whether the request carries [[HandoffForward.Header]]: the cell may answer a sign-in that belongs to another cell with a `421 handoff`
    * directive, because this edge will carry the seal there itself ([[HandoffRelay]]). On the pages that start or continue a sign-in
    * (`/authorize` and everything under `/challenge`), whatever the method, and on no other: a `/logout` has nothing to hand over. A request
    * that this edge sends again to another cell (a placement that was not served, a session that moved) carries it as the first did. */
  private[edge] def handoffMarked(path: List[String]): Boolean =
    path.headOption.exists(first => first == "authorize" || first == "challenge")

  /** The cell a `421 {"error":"moved","cell":"<id>"}` names; none for any other answer. */
  private[edge] def movedTo(response: Response, body: Chunk[Byte]): Option[String] =
    Option.when(response.status == Status.MisdirectedRequest):
      String(body.toArray, StandardCharsets.UTF_8).fromJson[Json.Obj].toOption
    .flatten.filter(_.get("error").flatMap(_.asString).contains("moved")).flatMap(_.get("cell")).flatMap(_.asString)

  /** The `sid` claim of an ID token given as a hint, which carries the routing key of the session's cell (#606).
    * Unverified: it only chooses an address, the hint is verified by `auth`. */
  private def sessionOf(idToken: String): Option[String] =
    idToken.split('.').lift(1)
      .flatMap(segment => Try(String(Base64.getUrlDecoder.decode(segment), StandardCharsets.UTF_8)).toOption)
      .flatMap(_.fromJson[Json.Obj].toOption)
      .flatMap(_.get("sid")).flatMap(_.asString)

  /** `/authorize` and `/logout` as they are, and everything under `/challenge`. Edge's own `/logout/<preset>` and
    * `/logout/frontchannel` are other paths. */
  def routes: Routes[Env, Throwable] =
    Routes.fromIterable(
      List(Method.GET, Method.POST).flatMap: method =>
        List[Route[Env, Throwable]](
          method / "authorize" -> handler((request: Request) => serve(request)),
          method / "logout" -> handler((request: Request) => serve(request)),
          method / "challenge" -> handler((request: Request) => serve(request)),
          method / "challenge" / trailing -> handler((_: Path, request: Request) => serve(request)),
        ),
    )

  /** Whether every segment of the path is a name: none is empty, `.` or `..`, and none holds a separator or a control character once decoded. */
  private[edge] def plain(segments: List[String]): Boolean =
    segments.forall(segment => segment.nonEmpty && segment != "." && segment != ".." && !segment.exists(c => c == '/' || c == '\\' || c.isControl))

  private def serve(request: Request): ZIO[Env, Throwable, Response] =
    ZIO.serviceWithZIO[EdgeConfig]: config =>
      // A partner's edge is not in front of the operator's issuer.
      if config.mode != EdgeMode.FirstParty then Observability.setError("issuer_path_not_served").as(Response.notFound)
      // A path under `/challenge` that climbs out of it (`..`, in any encoding the segments are read from) is not one of the steps: forwarded, a cell that reads
      // it as `/cell/handoff` would take the intake of a handoff from the outside, which only an edge's second hop may reach.
      else if !plain(request.url.path.segments.toList) then Observability.setError("issuer_path_not_served").as(Response.notFound)
      else forward(config, request)

  private def forward(config: EdgeConfig, request: Request): ZIO[Env, Throwable, Response] =
    request.body.asChunk.flatMap: body =>
      if body.length > BodyLimit then
        Observability.setError("issuer_body_too_large") *> refused("issuer_body_too_large").as(CellUnavailable.tooLarge(request))
      else
        val routing = routingOf(
          path = request.url.path.segments.toList,
          cookie = name => request.cookie(name).map(_.content),
          query = name => request.url.queryParams.getAll(name).headOption,
        )
        for
          cells <- ZIO.service[CellTable]
          topology <- cells.current
          roll <- Random.nextDouble
          aside <- cells.aside
          answer <- decide(topology, routing, roll, aside) match
            case Left(error) =>
              // No cell takes the request: the same answer as for a cell that cannot be reached, a page or JSON with `Retry-After`, and the code
              // of the refusal is the one in the log line.
              Observability.setError(CellRoutingError.code(error), Some(error.getMessage)) *>
                refused(CellRoutingError.code(error)).as(CellUnavailable.response(request))
            case Right(Decision(cell, placed)) =>
              val path = request.url.path.segments.toList
              val follow = followsMoved(request.method, path)
              attempt(config, cells, cell, request, body, follow).flatMap: first =>
                cell match
                  case Some(failed) if placed && unserved(first) && replayable(request.method, path) =>
                    Random.nextDouble.flatMap: secondRoll =>
                      CellRouting.placeElsewhere(topology, failed.id, secondRoll, aside) match
                        case Some(other) =>
                          cells.placementMoved(failed.id) *>
                            attempt(config, cells, Some(other), request, body, follow = false)
                              .flatMap(settled(config, cells, topology, Some(other), request, body, _))
                        case None => ZIO.fromEither(first)
                  case _ => sentOn(config, cells, topology, cell, request, body, first, follow, cell.map(_.id).toSet)
              .catchAll(error => unreachable(request, error))
        yield answer

  /** The cell could not be reached (a connection refused, timed out or reset before an answer, or turned away by the guard of the calls to it):
    * an honest `503` with `Retry-After` and, for a browser, a page, instead of the `500` with an empty body an unhandled failure becomes. It
    * is not sent again, to the cell or to another: a request routed by what it carries belongs to that cell, and a `POST` is not repeated
    * (what is placed anew is, before this, by [[replayable]]). Nothing here touches the cookies: the handoff's seal is not spent by a cell
    * that never read it, so the person can try again when the cell is back, and the browser's cookies are not part of the answer. */
  private def unreachable(request: Request, error: Throwable): ZIO[Any, Nothing, Response] =
    error match
      // A failure with an answer of its own (a refused or malformed request) keeps it: only a cell that did not answer is "unreachable".
      case Unauthorized | Forbidden | _: BadRequest | _: HttpCodecError => Observability.errorResponse(error)
      case _ =>
        // The cause goes to the request's log line with its stack, as [[Observability.handleErrors]] records an unhandled failure.
        Observability.cause.set(Some(Cause.fail(error))) *>
          Observability.setError(CellUnavailable.Code, Some(error.getClass.getSimpleName)) *>
          refused(CellUnavailable.Code).as(CellUnavailable.response(request))

  /** What a cell answered, with a `421` read for what it is. A directive to hand the sign-in to another cell is carried out here and is never given
    * to the browser, whatever the request was ([[HandoffRelay]]); any other answer is the cell's own. */
  private def settled(
      config: EdgeConfig,
      cells: CellTable,
      topology: CellTopology,
      answering: Option[EdgeCell],
      request: Request,
      body: Chunk[Byte],
      result: Either[Throwable, Response],
  ): ZIO[Upstream, Throwable, Response] =
    result match
      case Right(answer) if answer.status == Status.MisdirectedRequest =>
        answer.body.asChunk.flatMap: answered =>
          HandoffRelay.directiveOf(answer, answered) match
            case Some(directive) =>
              HandoffRelay.relay(config, cells, topology, answering, request, body, handoffMarked(request.url.path.segments.toList), directive)
            // A `421` that is no directive of a cell is never a browser's to read: it is answered as a cell that cannot serve.
            case None => Observability.setError("cell_misdirected") *> refused("cell_misdirected").as(CellUnavailable.response(request))
      case other => ZIO.fromEither(other)

  /** The cookie of the session the request carries names a session that moved to another cell with its user: the cell it left answered `421
    * moved` (only to a request that presented the session cookie itself), and the request is sent again to the cell it names, with the body
    * that was buffered. A user who moved more than once since the cookie was set is found by going on, up to [[MaxMovedFollows]] cells after
    * the first and never to a cell already asked (`asked`); the last of them is sent the request without [[MovedReplay.Header]], so that its
    * answer is the last. Its `Set-Cookie`, the session under its own routing key, reaches the browser as any other header does. A cell this
    * edge does not know (one registered since its last sync), or one already asked, is not guessed at: the browser is told to come back, as
    * for a cell that cannot be reached, and is never shown the `421` or the name of a cell. The cell that answered `moved` served the
    * request, so it is not set aside ([[CellHealth.refused]] is false for a `421`). */
  private def sentOn(
      config: EdgeConfig,
      cells: CellTable,
      topology: CellTopology,
      cell: Option[EdgeCell],
      request: Request,
      body: Chunk[Byte],
      first: Either[Throwable, Response],
      follow: Boolean,
      asked: Set[String],
  ): ZIO[Upstream, Throwable, Response] =
    first match
      case Right(answer) if answer.status == Status.MisdirectedRequest =>
        answer.body.asChunk.flatMap: answered =>
          HandoffRelay.directiveOf(answer, answered) match
            case Some(directive) =>
              HandoffRelay.relay(config, cells, topology, cell, request, body, handoffMarked(request.url.path.segments.toList), directive)
            case None =>
              // A request that was not asked to answer `moved`, and a `421` that is not a cell's `moved` (a proxy's Misdirected Request), have
              // nothing to follow, and a `421` is never a browser's to read: it is answered as a cell that cannot serve.
              movedTo(answer, answered).filter(_ => follow) match
                case None => Observability.setError("cell_misdirected") *> refused("cell_misdirected").as(CellUnavailable.response(request))
                case Some(named) =>
                  // a cell that was deleted is answered for by its heir: the cell named is resolved to the cell that is there, which is a routing decision
                  // and not another follow, and an answer that names the cell just asked is not sent there again
                  topology.resolve(named).filterNot(known => asked.contains(known.id)) match
                    case Some(target) =>
                      val further = followsOn(asked)
                      attempt(config, cells, Some(target), request, body, follow = further).flatMap: next =>
                        if further then sentOn(config, cells, topology, Some(target), request, body, next, follow = true, asked + target.id)
                        else settled(config, cells, topology, Some(target), request, body, next)
                    case None =>
                      Observability.setError("moved_cell_unknown") *> refused("moved_cell_unknown").as(CellUnavailable.response(request))
      case other => ZIO.fromEither(other)

  /** One send to `cell`, its failure kept as a value so that it can be sent elsewhere; a cell that did not serve is set aside
    * ([[CellHealth]]), whether the request was placed at it or routed to it by what it carries. */
  private def attempt(
      config: EdgeConfig,
      cells: CellTable,
      cell: Option[EdgeCell],
      request: Request,
      body: Chunk[Byte],
      follow: Boolean,
  ): ZIO[Upstream, Nothing, Either[Throwable, Response]] =
    send(config, cell, request, body, follow).either.tap: result =>
      ZIO.foreachDiscard(cell)(target => cells.didNotServe(target.id)).when(unserved(result))

  private[edge] def unserved(result: Either[Throwable, Response]): Boolean =
    result.fold(_ => true, response => CellHealth.refused(response.status, response.headers))

  private def send(
      config: EdgeConfig,
      cell: Option[EdgeCell],
      request: Request,
      body: Chunk[Byte],
      follow: Boolean,
  ): ZIO[Upstream, Throwable, Response] =
    ZIO.serviceWithZIO[Upstream]: upstream =>
      val base = cell.fold(config.internalUrl)(_.internalUrl)
      // A cell is authenticated by its own pins; the configured auth by those of the configuration, as edge's own calls are.
      val client = cell.fold(upstream.configured)(_.trust.fold(upstream.client)(upstream.client.ssl))
      val url = base.copy(path = base.path ++ request.url.path, queryParams = request.url.queryParams)
      // The address of the caller as this edge knows it, which is all `auth` is told: what the client wrote in the forwarding fields is dropped
      // ([[ProxyHeaders]]), and `X-Forwarded-For` and `X-Real-IP` carry that one address, so that whichever `auth` reads is edge's.
      val caller = ClientAddress.trustedLiteral(request, config.clientIp, config.clientIpHeader)
      val cookies = cookieHeader(request)
      val headers = ProxyHeaders.toUpstream(request.headers, caller)
        .removeHeader(Header.Host)
        .removeHeader(Header.ContentLength)
        .removeHeader("trailer")
        .removeHeader(Header.Cookie)
        // What a client sent as [[MovedReplay.Header]] is not passed on: only this edge says it will send the request again.
        .removeHeader(MovedReplay.Header)
        // Nor is [[HandoffForward.Header]]: only this edge says it will carry a sign-in over to another cell.
        .removeHeader(HandoffForward.Header)
        .addHeaders(Headers(Option.when(cookies.nonEmpty)(Header.Custom("Cookie", cookies)).toList))
        .addHeaders(Headers(Option.when(follow)(Header.Custom(MovedReplay.Header, MovedReplay.Value)).toList))
        .addHeaders(Headers(Option.when(handoffMarked(request.url.path.segments.toList))(Header.Custom(
          HandoffForward.Header,
          HandoffForward.Value,
        )).toList))
      val outgoing = Request(method = request.method, url = url, headers = headers, body = Body.fromChunk(body))
      ZIO.scoped(client.request(outgoing).flatMap(response => response.body.asChunk.map(relayed(response, _))))
        .timeoutFail(CellTimedOut(cell.fold("auth")(_.id)))(Deadline)

  /** The `Cookie` header a cell is sent: what the browser sent, less edge's own session, which is not auth's to see where the issuer's address and
    * edge's are one. */
  private[edge] def cookieHeader(request: Request): String =
    request.cookies.filterNot(_.name == EdgeSessionCookie.name).map(cookie => s"${cookie.name}=${cookie.content}").mkString("; ")

  private def relayed(response: Response, body: Chunk[Byte]): Response =
    // The body is held whole and sent again, so its length and trailers are not the cell's.
    val kept = ProxyHeaders.toCaller(response.headers).removeHeader(Header.Host).removeHeader(Header.ContentLength).removeHeader("trailer")
    Response(status = response.status, headers = kept, body = Body.fromChunk(body))
