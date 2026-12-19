package versola.edge

import versola.util.http.{HandoffForward, Observability, OutboundOverloaded}
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.metrics.Metric
import zio.metrics.MetricKeyType.Histogram.Boundaries
import zio.metrics.MetricLabel
import zio.{Cause, Chunk, Clock, UIO, ZIO, durationInt}

import java.net.{ConnectException, NoRouteToHostException, UnknownHostException}
import java.nio.channels.UnresolvedAddressException
import java.nio.charset.StandardCharsets
import java.util.Base64
import scala.annotation.tailrec

/** The second hop of a sign-in that belongs to another cell (versolauth/versola#547): the cell that took the request answered `421
  * {"error":"handoff",...}` ([[HandoffForward.Directive]]), and edge, not the browser, carries the seal to the cell it names.
  *
  * What edge does, and refuses to do:
  *   - the target is read from the pinned topology only, by the exact id the directive names: not a heir, not anything the directive carries
  *     as an address. It must be another cell than the one that answered, and one this edge uses;
  *   - what is sent is the seal, the body of the original request when the directive says to replay it, and an allow-list of its headers: the
  *     cookies the browser sent (the other cell checks its conversation cookie against the seal), `User-Agent`, `Accept`, `Accept-Language`, and
  *     edge's own `X-Forwarded-For` and `X-Real-IP`. [[HandoffForward.Header]] is not among them, so the target cannot hand the sign-in on: it
  *     answers a request that would need a third cell with `handoff_unforwarded`;
  *   - at most one hop, and the answer of the target is the last word: a `421` from it, a directive or any other, is a failure and is
  *     never relayed. The directive itself is never given to a browser;
  *   - a failure to connect is sent once more after 200 ms. Nothing is ever sent again once a connection was made, since the target may
  *     have taken the seal and acted on it: the person tries again, and cell A, which kept its conversation, makes a new seal;
  *   - a failure is the redirect to the client with `error=temporarily_unavailable` when the directive has one (a request that started at
  *     `/authorize`, which has no page to return to), and otherwise the `503` of [[CellUnavailable]].
  */
object HandoffRelay:

  /** How the hop ended, one of these for every directive: the label `outcome` of `edge_issuer_handoff_total`, a closed set.
    *
    *   - `relayed`: the target answered and its answer was passed on;
    *   - `refused`: the target answered that it did not take the seal ([[HandoffForward.RefusedHeader]]); its answer, the page of a sign-in that
    *     cannot go on, was passed on;
    *   - `not_forwarded`: a directive for a request this edge did not mark, which it has no business to follow;
    *   - `directive_invalid`: the directive names no cell or is not one this edge can read;
    *   - `target_unknown`, `target_same`, `target_unusable`: the cell is not in the topology this edge holds, is the one that answered, or is
    *     one this edge leaves out for its pins;
    *   - `too_large`: the seal or the envelope is over its bound;
    *   - `second_directive`: the target answered `421`, which edge does not follow and does not pass on;
    *   - `unreachable`: the connection to the target could not be made, also on the second try;
    *   - `failed`: the target did not answer in time or the connection broke after it was made, or an ingress said it has nothing to serve with.
    *
    * `retried` is counted once more for each hop whose first connection failed and was made again, so it is not an outcome of the hop but of the try. */
  enum Outcome(val label: String):
    case Relayed extends Outcome("relayed")
    case Refused extends Outcome("refused")
    case NotForwarded extends Outcome("not_forwarded")
    case DirectiveInvalid extends Outcome("directive_invalid")
    case TargetUnknown extends Outcome("target_unknown")
    case TargetSame extends Outcome("target_same")
    case TargetUnusable extends Outcome("target_unusable")
    case TooLarge extends Outcome("too_large")
    case SecondDirective extends Outcome("second_directive")
    case Unreachable extends Outcome("unreachable")
    case Failed extends Outcome("failed")
    case Retried extends Outcome("retried")

  private val total = Metric.counter("edge_issuer_handoff_total")

  /** From 5 ms (a cell on the same network answering a redirect) to the deadline of 10 s. */
  private[edge] val boundaries: Boundaries =
    Boundaries.fromChunk(Chunk(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0))

  private val seconds = Metric.histogram("edge_issuer_handoff_seconds", boundaries)

  private[edge] def count(outcome: Outcome): UIO[Unit] = total.tagged(MetricLabel("outcome", outcome.label)).increment

  /** The wait before the one repeat of a connection that could not be made. */
  private[edge] val RetryAfterMillis = 200

  /** What a `421` says, when it is a directive. `Left` for one that announces itself (`error` is `handoff`) and cannot be read: it is still never
    * handed to a browser. */
  private[edge] def directiveOf(response: Response, body: Chunk[Byte]): Option[Either[String, HandoffForward.Directive]] =
    Option.when(response.status == Status.MisdirectedRequest):
      String(body.toArray, StandardCharsets.UTF_8).fromJson[Json.Obj].toOption
    .flatten.filter(_.get("error").flatMap(_.asString).contains(HandoffForward.DirectiveError)).map: obj =>
      obj.toJson.fromJson[HandoffForward.Directive]
        .filterOrElse(_.error == HandoffForward.DirectiveError, "error")
        .filterOrElse(directive => directive.cell.nonEmpty && directive.seal.nonEmpty, "empty")

  /** Whether a failure is one of not having reached the target at all: nothing was written, so the same request can be made again. A call that the
    * guard of the calls to the cell turned away was never made either. */
  private[edge] def notConnected(failure: Throwable): Boolean =
    @tailrec
    def look(t: Throwable, depth: Int): Boolean = t match
      case null => false
      case _: ConnectException | _: UnknownHostException | _: NoRouteToHostException | _: UnresolvedAddressException | _: OutboundOverloaded => true
      case other => depth < 8 && look(other.getCause, depth + 1)
    look(failure, 0)

  /** The longest `fallback` taken: a redirect URI the client registered, `error`, `state` (held to 128 characters) and `iss`. */
  private[edge] val MaxFallbackChars = 4096

  /** The hosts to which `http` is allowed, which is how a client in development is registered; every other redirect is `https`. */
  private val LoopbackHosts = Set("localhost", "127.0.0.1", "[::1]", "::1")

  /** The redirect target a directive carries: what a cell wrote, and not trusted for more than that. It is taken only when it is an absolute `https`
    * URL (or `http` to a loopback host), with no user information (`https://client@attacker/` is a redirect to the attacker), no control character,
    * space or backslash (a browser reads `\` as `/`), and no longer than [[MaxFallbackChars]]. Anything else is no fallback, and the browser is given the `503`. */
  private[edge] def fallbackOf(directive: HandoffForward.Directive): Option[URL] =
    def withoutUserInfo(value: String): Boolean =
      val afterScheme = value.indexOf("://") match
        case -1 => value
        case at => value.drop(at + 3)
      !afterScheme.takeWhile(c => c != '/' && c != '?' && c != '#').contains('@')
    directive.fallback
      .filter(value => value.length <= MaxFallbackChars && value.forall(c => c > ' ' && c != '\u007f' && c != '\\') && withoutUserInfo(value))
      .flatMap(URL.decode(_).toOption)
      .filter: url =>
        url.isAbsolute && url.host.exists(_.nonEmpty) &&
          (url.scheme.contains(Scheme.HTTPS) || (url.scheme.contains(Scheme.HTTP) && url.host.exists(host =>
            LoopbackHosts.contains(host.toLowerCase),
          )))

  /** The envelope edge posts: the seal, and the body when the directive says the body is to be sent with it. */
  private[edge] def envelopeOf(directive: HandoffForward.Directive, body: Chunk[Byte]): HandoffForward.Envelope =
    HandoffForward.Envelope(
      seal = directive.seal,
      body = Option.when(directive.replay)(Base64.getUrlEncoder.withoutPadding.encodeToString(body.toArray)),
    )

  /** The request to the target: the intake of the cell, with the allow-list of what the browser sent. Cookies as they were, less edge's own session. */
  private[edge] def outgoing(
      config: EdgeConfig,
      target: EdgeCell,
      request: Request,
      envelope: HandoffForward.Envelope,
  ): Request =
    val base = target.internalUrl
    val url = base.copy(path = base.path ++ Path.decode(HandoffForward.Intake), queryParams = QueryParams.empty)
    val caller = ClientAddress.trustedLiteral(request, config.clientIp, config.clientIpHeader)
    val allowed = Set("user-agent", "accept", "accept-language")
    val kept = Headers(request.headers.iterator.filter(header => allowed.contains(header.headerName.toLowerCase)).toList)
    val cookies = IssuerFront.cookieHeader(request)
    val headers = ProxyHeaders.toUpstream(kept, caller)
      .addHeader(Header.ContentType(MediaType.application.json))
      .addHeaders(Headers(Option.when(cookies.nonEmpty)(Header.Custom("Cookie", cookies)).toList))
    Request(method = Method.POST, url = url, headers = headers, body = Body.fromString(envelope.toJson))

  /** Sends `directive` on, and answers for the whole request. Never fails: every failure is one of [[Outcome]] and an answer. Records the outcome,
    * the time and the error context of the request.
    *
    * @param answering the cell that answered the directive
    * @param marked whether this edge asked the cell to hand the request over ([[HandoffForward.Header]])
    */
  def relay(
      config: EdgeConfig,
      cells: CellTable,
      topology: CellTopology,
      answering: Option[EdgeCell],
      request: Request,
      body: Chunk[Byte],
      marked: Boolean,
      directive: Either[String, HandoffForward.Directive],
  ): ZIO[IssuerFront.Upstream, Nothing, Response] =
    def failed(outcome: Outcome, fallback: Option[URL], cause: Option[Throwable]): UIO[Response] =
      // The request is the person's: the cause goes to its log line as for any cell that could not be reached.
      ZIO.foreachDiscard(cause)(failure => Observability.cause.set(Some(Cause.fail(failure)))) *>
        Observability.setError("handoff_failed", Some(outcome.label)) *> count(outcome) *> IssuerFront.refused("handoff_failed") *>
        ZIO.succeed(
          fallback.fold(CellUnavailable.response(request))(url => Response.seeOther(url).addHeader(Header.CacheControl.NoStore)),
        )
    directive match
      case Left(_) => failed(Outcome.DirectiveInvalid, None, None)
      case Right(directive) =>
        val fallback = fallbackOf(directive)
        if !marked then failed(Outcome.NotForwarded, fallback, None)
        else if directive.seal.length > HandoffForward.MaxSealChars then failed(Outcome.TooLarge, fallback, None)
        else if topology.unusable.contains(directive.cell) then failed(Outcome.TargetUnusable, fallback, None)
        else
          topology.cells.find(_.id == directive.cell) match
            case None => failed(Outcome.TargetUnknown, fallback, None)
            case Some(target) if answering.exists(_.id == target.id) => failed(Outcome.TargetSame, fallback, None)
            case Some(target) =>
              val envelope = envelopeOf(directive, body)
              val outgoingRequest = outgoing(config, target, request, envelope)
              if outgoingRequest.body.knownContentLength.exists(_ > HandoffForward.MaxEnvelopeBytes) then failed(Outcome.TooLarge, fallback, None)
              else
                Clock.nanoTime.flatMap: started =>
                  hop(cells, target, outgoingRequest).timeout(HandoffForward.Deadline).flatMap: answer =>
                    Clock.nanoTime.flatMap(ended => seconds.update((ended - started) / 1e9)) *>
                      (answer match
                        case None => failed(Outcome.Failed, fallback, None)
                        case Some(Left(failure)) =>
                          failed(if notConnected(failure) then Outcome.Unreachable else Outcome.Failed, fallback, Some(failure))
                        case Some(Right(response)) => answered(cells, target, response, fallback, failed))

  /** What the target answered. `421` is never passed on, and an answer that says no cell is there to serve (an ingress's) is a failure, as it is
    * for any request. */
  private def answered(
      cells: CellTable,
      target: EdgeCell,
      response: Response,
      fallback: Option[URL],
      failed: (Outcome, Option[URL], Option[Throwable]) => UIO[Response],
  ): UIO[Response] =
    if response.status == Status.MisdirectedRequest then failed(Outcome.SecondDirective, fallback, None)
    else if CellHealth.refused(response.status, response.headers) then
      cells.didNotServe(target.id) *> failed(Outcome.Failed, fallback, None)
    else
      // The cell says why it refused so that this edge can count it; the browser is not told, it has the page.
      val refused = response.headers.get(HandoffForward.RefusedHeader).isDefined
      count(if refused then Outcome.Refused else Outcome.Relayed).as(response.removeHeader(HandoffForward.RefusedHeader))

  /** One try, and one more after [[RetryAfterMillis]] when no connection was made. A cell that could not be connected to is set aside as for any request. */
  private def hop(cells: CellTable, target: EdgeCell, outgoing: Request): ZIO[IssuerFront.Upstream, Nothing, Either[Throwable, Response]] =
    def once = ZIO.serviceWithZIO[IssuerFront.Upstream]: upstream =>
      val client = target.trust.fold(upstream.client)(upstream.client.ssl)
      ZIO.scoped(client.request(outgoing).flatMap(response => response.body.asChunk.map(body => relayed(response, body)))).either
    once.flatMap:
      case Left(failure) if notConnected(failure) =>
        count(Outcome.Retried) *> ZIO.sleep(RetryAfterMillis.millis) *> once.tap:
          case Left(_) => cells.didNotServe(target.id)
          case _ => ZIO.unit
      case other => ZIO.succeed(other)

  /** The answer as it is, without the headers that belong to the connection it came on; `Set-Cookie` and the status are the target's. */
  private def relayed(response: Response, body: Chunk[Byte]): Response =
    val kept = ProxyHeaders.toCaller(response.headers).removeHeader(Header.Host).removeHeader(Header.ContentLength).removeHeader("trailer")
    Response(status = response.status, headers = kept, body = Body.fromChunk(body))
