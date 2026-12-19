package versola.edge

import versola.util.http.{Checkpoint, ClientIpSource, IpAddress, Observability, RateDecision, RateLimitKeys, RateLimiter}
import zio.*
import zio.http.*
import zio.metrics.{Metric, MetricLabel}

import java.net.InetAddress
import java.security.cert.X509Certificate

/** The caller's address as a rate-limit key, and how it was found. */
object ClientAddress:
  /** Where the answer came from: the header (`forwarded`), the connection (`socket`), or the connection because the header the
    * setting names was missing or not an address (`forwarded_missing`, a misconfiguration the metric makes visible).
    */
  enum Origin(val label: String):
    case Forwarded extends Origin("forwarded")
    case Socket extends Origin("socket")
    case ForwardedMissing extends Origin("forwarded_missing")

  /** @param address the rate-limit key ([[normalize]]: an IPv6 address is cut to its /64)
    * @param literal  the same address as text, for what records it rather than counts it ([[IpAddress.literal]])
    */
  final case class Resolved(address: Option[String], literal: Option[String], origin: Origin)

  def resolve(request: Request, source: ClientIpSource, header: String): Resolved =
    val socket = request.remoteAddress.flatMap(normalize)
    val socketLiteral = request.remoteAddress.flatMap(address => IpAddress.literal(address.getHostAddress.takeWhile(_ != '%')))
    source match
      case ClientIpSource.Socket => Resolved(socket, socketLiteral, Origin.Socket)
      case ClientIpSource.Forwarded =>
        val forwarded = request.headers.get(header).map(_.trim)
        forwarded.flatMap(normalize) match
          case Some(address) => Resolved(Some(address), forwarded.flatMap(IpAddress.literal), Origin.Forwarded)
          case None => Resolved(socket, socketLiteral, Origin.ForwardedMissing)

  /** The address of the caller as text, for the audit log of the services behind edge, when the deployment says it is the caller's:
    * the connection's peer under `client-ip = socket`, the configured header under `forwarded`. Not the peer that stands in for a
    * header that was missing (`forwarded_missing`): that is the proxy's own address, and recording it as the caller's would put a
    * wrong address in a log. */
  def trustedLiteral(request: Request, source: ClientIpSource, header: String): Option[String] =
    val resolved = resolve(request, source, header)
    Option.unless(resolved.origin == Origin.ForwardedMissing)(resolved.literal).flatten

  def normalize(literal: String): Option[String] = IpAddress.normalize(literal)

  def normalize(address: InetAddress): Option[String] = IpAddress.normalize(address)

/** R1: the rate limit checkpoint that runs before the token is read, keyed on what the connection shows.
  *
  * On the **plain listener** the key is the caller's address, and what is counted is **failed and unauthenticated attempts
  * only**: `/login`, `/complete` and the rest of the entry points count every call (nobody is signed in), a proxied call counts
  * only when it was refused as unauthenticated (a missing, invalid or expired token; not a step-up, a nonce retry or a
  * re-login redirect). A request from an address whose bucket is empty is refused with `429` before anything else. Successful
  * requests are never limited by address, so a mobile carrier's shared address does not refuse its honest users.
  *
  * On the **mutual-TLS listener** the key is the verified client certificate's thumbprint, and every call counts: a certificate is
  * an identity, and no address is needed or reliably known behind an L4 proxy.
  *
  * With no policy at [[Checkpoint.Address]] this is one volatile read and nothing else.
  */
object AddressLimit:
  enum Listener:
    case Plain, MutualTls

  private enum Kind:
    case Skip, Entry, Authenticated

  private val clientAddresses = Metric.counter("edge_client_address_total")

  private def kindOf(pattern: String): Kind =
    if pattern.startsWith("/service/") || pattern == "/logout/backchannel" then Kind.Skip
    // The pages of a sign-in are auth's (IssuerFront): what is counted and refused on them is auth's to decide, with the
    // caller's address passed on.
    else if pattern == IssuerFront.Authorize || pattern == IssuerFront.Logout || pattern.startsWith(IssuerFront.Challenge) then Kind.Skip
    // The endpoints a client calls on the issuer's address are auth's too (IssuerEndpoints): its own limits on client authentication and
    // on the endpoints count what edge would, with the caller's address passed on, and a 401 of a token call is not a failed sign-in of edge's.
    else if IssuerEndpoints.served(pattern) then Kind.Skip
    else if pattern.startsWith("/login/") || pattern == "/complete" || pattern.startsWith("/native/start/") ||
      pattern.startsWith("/native/complete/") || pattern.startsWith("/logout/")
    then Kind.Entry
    else Kind.Authenticated

  /** A refusal of the caller's credential, as opposed to a normal answer on the way to a success: a `401` that is not a nonce
    * challenge, a step-up challenge or a redirect to sign in again.
    */
  private[edge] def isFailedAttempt(response: Response): Boolean =
    response.status == Status.Unauthorized &&
      response.header(Header.Location).isEmpty &&
      response.rawHeader("DPoP-Nonce").isEmpty &&
      !response.rawHeader("WWW-Authenticate").exists(_.contains("insufficient_user_authentication"))

  def apply[Env <: RateLimiter & EdgeConfig, Err](routes: Routes[Env, Err], listener: Listener): Routes[Env, Err] =
    Routes.fromIterable(
      routes.routes.map: route =>
        val kind = if listener == Listener.MutualTls then Kind.Authenticated else kindOf(route.routePattern.pathCodec.render)
        if kind == Kind.Skip then route
        else route.transform[Env](protect(kind, listener)),
    )

  private def protect[Env <: RateLimiter & EdgeConfig](kind: Kind, listener: Listener)(
      handler: Handler[Env, Response, Request, Response],
  ): Handler[Env, Response, Request, Response] =
    Handler.scoped[Env]:
      Handler.fromFunctionZIO[Request]: request =>
        for
          limiter <- ZIO.service[RateLimiter]
          response <-
            if !limiter.active(Checkpoint.Address) then handler(request)
            else
              for
                config <- ZIO.service[EdgeConfig]
                keys <- keysOf(request, listener, config, limiter)
                now <- Clock.nanoTime
                response <- keys match
                  case None => handler(request)
                  case Some(keys) => run(kind, listener, limiter, keys, now, handler, request)
              yield response
        yield response

  private def keysOf(request: Request, listener: Listener, config: EdgeConfig, limiter: RateLimiter): UIO[Option[RateLimitKeys]] =
    listener match
      case Listener.MutualTls =>
        ZIO.succeed(request.remoteCertificate.collect { case certificate: X509Certificate =>
          RateLimitKeys(certificate = TokenBinding.thumbprint(certificate))
        })
      case Listener.Plain =>
        val resolved = ClientAddress.resolve(request, config.clientIp, config.clientIpHeader)
        clientAddresses.tagged(MetricLabel("source", resolved.origin.label)).increment
          .as(resolved.address.map(address => RateLimitKeys(ip = address)))

  private def run[Env](
      kind: Kind,
      listener: Listener,
      limiter: RateLimiter,
      keys: RateLimitKeys,
      now: Long,
      handler: Handler[Env, Response, Request, Response],
      request: Request,
  ): ZIO[Env & Scope, Response, Response] =
    // an entry point, or any call of a certificate: every call counts, so check and charge in one step
    if kind == Kind.Entry || listener == Listener.MutualTls then
      refuseIfLimited(limiter, limiter.check(Checkpoint.Address, keys, now)) *> handler(request)
    else
      // a proxied call on the plain listener: refused if the address has used up its failed attempts, charged only if this one fails
      refuseIfLimited(limiter, limiter.gate(Checkpoint.Address, keys, now)) *>
        handler(request).tap: response =>
          ZIO.when(isFailedAttempt(response))(Clock.nanoTime.map(at => limiter.charge(Checkpoint.Address, keys, at)))

  private def refuseIfLimited(limiter: RateLimiter, decision: RateDecision): IO[Response, Unit] =
    decision match
      case RateDecision.Allowed => ZIO.unit
      case limited @ RateDecision.Limited(policy, retryAfterSeconds) =>
        Observability.setError("rate_limited", Some(policy)) *>
          ZIO.fail(
            // no body: see `EdgeService`; the headers say what a caller can act on
            Response.status(Status.TooManyRequests)
              .addHeader(Header.Custom("Retry-After", retryAfterSeconds.toString))
              .addHeaders(Headers(limiter.responseHeaders(limited).map((name, value) => Header.Custom(name, value)))),
          )
