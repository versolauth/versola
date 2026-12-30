package versola.oauth.clientauth

import versola.audit.AuditSupport
import versola.oauth.mtls.{ClientCertificate, RelayedCaller}
import versola.util.CoreConfig
import versola.util.http.{
  Checkpoint,
  ClientIpSource,
  GuardMode,
  IpAddress,
  Observability,
  RateDecision,
  RateLimitDimension,
  RateLimitKeys,
  RateLimitPolicy,
  RateLimitScope,
  RateLimitWindow,
  RateLimiter,
}
import zio.*
import zio.http.*
import zio.logging.logContext

/** Limits on auth's own channel, the one that is not mutual TLS (#745): the endpoints a client authenticates to with a secret it
  * can be guessed at, and the entry to the authorization flow.
  *
  * **Failed client authentication** (`/token`, `/par`, `/introspect`, `/revoke`): an address that has failed `failedPerMinute` times is
  * refused with `429` before its next request is read, however good the credential in it. Only failures are counted, so a
  * client that authenticates is never limited and a shared address is not refused for its honest users. Guessing a client's
  * secret at the token endpoint is the classic unthrottled path; the secret's own entropy is what protects it, and this makes
  * the guesses slow as well. On by default (`enforce`).
  *
  * **Entry** (`/authorize`): every call counts, by address. Off the critical path of a signed-in user and the most expensive
  * thing a stranger can ask for. `shadow` by default: it counts what it would refuse (`auth_rate_limit_decisions_total`) until
  * an operator has read the numbers and chosen a limit, because a deployment's honest callers can share an address (a load
  * balancer, a campaign's drivers).
  *
  * The address is the peer of the connection (`socket`), or the header the deployment's proxy sets (`forwarded`, see
  * [[ClientIpSource]]; trusted only if auth is reachable solely through that proxy). Memory is bounded (a flood of addresses
  * shares an overflow bucket) and state is per pod, so N pods allow N times a limit.
  *
  * Configuration: the `limits` block of auth's config file ([[Settings]]; every key optional). Absent, the defaults above apply.
  */
final class ClientAuthThrottle private (
    val settings: ClientAuthThrottle.Settings,
    val failed: RateLimiter,
    val entry: RateLimiter,
)

object ClientAuthThrottle:
  final case class Settings(
      failedMode: GuardMode = GuardMode.Enforce,
      failedPerMinute: Int = 20,
      failedBurst: Int = 10,
      entryMode: GuardMode = GuardMode.Shadow,
      entryPerMinute: Int = 600,
      entryBurst: Int = 100,
      clientIp: ClientIpSource = ClientIpSource.Socket,
      ipHeader: String = "X-Real-IP",
  ):
    /** The first thing wrong, if anything: a limit that cannot be applied stops the service from starting rather than turning a
      * protection off. */
    def validate: Either[String, Settings] =
      def range(name: String, value: Int) = Either.cond(value >= 1 && value <= 1_000_000, (), s"limits.$name must be between 1 and 1000000")
      for
        _ <- range("failed-per-minute", failedPerMinute)
        _ <- range("failed-burst", failedBurst)
        _ <- range("entry-per-minute", entryPerMinute)
        _ <- range("entry-burst", entryBurst)
        _ <- Either.cond(failedBurst <= failedPerMinute, (), "limits.failed-burst must not exceed failed-per-minute")
        _ <- Either.cond(entryBurst <= entryPerMinute, (), "limits.entry-burst must not exceed entry-per-minute")
        _ <- Either.cond(ipHeader.nonEmpty, (), "limits.ip-header must not be empty")
      yield this

  object Settings:
    val default: Settings = Settings()

  def make(settings: Settings): UIO[ClientAuthThrottle] =
    def policy(name: String, mode: GuardMode, perMinute: Int, burst: Int) =
      RateLimitPolicy(
        name = name,
        by = List(RateLimitDimension.Ip),
        limits = List(RateLimitWindow(limit = perMinute, windowSeconds = 60)),
        burst = burst,
        mode = mode,
        scope = RateLimitScope.EdgeWide,
        cost = 1,
      )
    for
      failed <- RateLimiter.make(metricPrefix = "auth")
      entry <- RateLimiter.make(metricPrefix = "auth")
      _ <- failed.update(List(policy("failed-client-auth-per-address", settings.failedMode, settings.failedPerMinute, settings.failedBurst)))
      _ <- entry.update(List(policy("authorize-per-address", settings.entryMode, settings.entryPerMinute, settings.entryBurst)))
    yield new ClientAuthThrottle(settings, failed, entry)

  /** From the `limits` block of the config file (the defaults when absent), with its sweep and metrics running for the life of the
    * service. A block that does not validate fails the start. */
  val live: ZLayer[Scope & CoreConfig, Throwable, ClientAuthThrottle] =
    ZLayer.fromZIO:
      for
        scope <- ZIO.service[Scope]
        config <- ZIO.service[CoreConfig]
        settings <- ZIO.fromEither(config.limits.getOrElse(Settings.default).validate).mapError(IllegalArgumentException(_))
        throttle <- make(settings)
        _ <- ZIO.logInfo(s"auth limits: $settings")
        _ <- throttle.failed.run.forkIn(scope)
        _ <- throttle.entry.run.forkIn(scope)
      yield throttle

  /** The endpoints a client proves a secret to. */
  private val FailedAuthenticationPatterns = Set("/token", "/par", "/introspect", "/revoke")

  /** What a failed client authentication is called by the endpoints that set it (`ErrorCode.InvalidClient`). */
  private val InvalidClient = "invalid_client"

  private enum Kind:
    case None, FailedAuth, Entry

  private def kindOf(method: Method, pattern: String): Kind =
    if method == Method.POST && FailedAuthenticationPatterns.contains(pattern) then Kind.FailedAuth
    else if pattern == "/authorize" then Kind.Entry
    else Kind.None

  /** Wraps the routes of the main listener. Not applied to the mutual-TLS listener: a certificate is not a guessable secret.
    *
    * Every route, limited or not, gets the request's address into the log context (`auth.ip`, see [[withAddress]]): this is
    * the one place that knows the deployment's source of it. */
  def apply[Env <: ClientAuthThrottle, Err](routes: Routes[Env, Err]): Routes[Env, Err] =
    Routes.fromIterable(
      routes.routes.map: route =>
        kindOf(route.routePattern.method, route.routePattern.pathCodec.render) match
          case Kind.None => route.transform[Env](recordAddress(Source.Deployment))
          case kind => route.transform[Env](handler => recordAddress(Source.Deployment)(protect(kind, Source.Deployment)(handler))),
    )

  /** Sets `auth.ip` of the log context from the address the limits read ([[Settings.clientIp]]) before the handler runs, so
    * that the audit log (and the access log) of a token, authorize or revocation request names the caller's address. Nothing
    * is limited here: it is what the mutual-TLS listener gets, where [[apply]] does not go. A handler that knows a better
    * source (the conversation endpoints read the client's own `ipHeader`) sets it again, and the later value wins. */
  def withAddress[Env <: ClientAuthThrottle, Err](routes: Routes[Env, Err]): Routes[Env, Err] =
    Routes.fromIterable(routes.routes.map(route => route.transform[Env](recordAddress(Source.Deployment))))

  /** The path the relayed endpoints are served under on the mutual-TLS listener (`/relayed/token`, ...). */
  val RelayedPrefix = "/relayed"

  /** [[apply]] for the endpoints an edge relays a client's request to (`/relayed/token`, ...).
    *
    * The socket's address is the edge's there, the same for every client behind it: limited by it, one caller guessing
    * secrets would lock out every client of that edge. So a failure is counted against the certificate the client
    * presented to the edge ([[counted]]). The address the edge names in `X-Real-IP` is recorded for the log only.
    *
    * Goes inside the gate that establishes the caller is an edge and sets the certificate it relayed, never outside it: a
    * request that did not pass the gate has no certificate to be counted against and is not limited here.
    */
  def relayed[Env <: ClientAuthThrottle, Err](routes: Routes[Env, Err]): Routes[Env, Err] =
    Routes.fromIterable(
      routes.routes.map: route =>
        kindOf(route.routePattern.method, route.routePattern.pathCodec.render.stripPrefix(RelayedPrefix)) match
          case Kind.FailedAuth => route.transform[Env](handler => recordAddress(Source.Edge)(protect(Kind.FailedAuth, Source.Edge)(handler)))
          case _ => route.transform[Env](recordAddress(Source.Edge)),
    )

  /** Where a request's address is read from. */
  private enum Source:
    /** As the deployment configured for the main listener ([[Settings.clientIp]]). */
    case Deployment

    /** What the edge that relayed the request says ([[relayed]]). */
    case Edge

  /** The header an edge names the caller's address in (`ProxyHeaders` in edge). */
  private val EdgeAddressHeader = "X-Real-IP"

  private def recordAddress[Env <: ClientAuthThrottle](source: Source)(
      handler: Handler[Env, Response, Request, Response],
  ): Handler[Env, Response, Request, Response] =
    Handler.scoped[Env]:
      Handler.fromFunctionZIO[Request]: request =>
        ZIO.serviceWithZIO[ClientAuthThrottle]: throttle =>
          ZIO.foreachDiscard(literalAddress(request, throttle.settings, source))(Observability.setIp) *>
            AuditSupport.noteUserAgent(request) *> handler(request)

  /** The address the request came from, as text an address column holds (`203.0.113.7`, `0:0:0:0:0:0:0:1`), from the same source as
    * [[address]] but not normalized to a rate-limit key: the audit log keeps the address, not the bucket it is counted in. */
  private def literalAddress(request: Request, settings: Settings, source: Source): Option[String] =
    val socket = request.remoteAddress.map(_.getHostAddress.takeWhile(_ != '%'))
    def named(header: String) =
      request.headers.get(header).map(_.trim.split(',').last.trim).filter(value => IpAddress.normalize(value).isDefined)
    source match
      case Source.Edge => named(EdgeAddressHeader)
      case Source.Deployment =>
        settings.clientIp match
          case ClientIpSource.Socket => socket
          case ClientIpSource.Forwarded => named(settings.ipHeader).orElse(socket)

  private def address(request: Request, settings: Settings, source: Source): Option[String] =
    val socket = request.remoteAddress.flatMap(IpAddress.normalize)
    def named(header: String) =
      request.headers.get(header).map(_.trim).flatMap(value => IpAddress.normalize(value.split(',').last.trim))
    source match
      case Source.Edge => named(EdgeAddressHeader)
      case Source.Deployment =>
        settings.clientIp match
          case ClientIpSource.Socket => socket
          case ClientIpSource.Forwarded => named(settings.ipHeader).orElse(socket)

  /** What a failure is counted against. A request an edge relayed is counted against the certificate the client
    * presented to the edge, not against an address: an edge behind a TCP balancer sees the balancer's address for every
    * client, and one client failing would then shut every other out. The certificate is the one the gate verified, so it
    * cannot be chosen by whoever fails. It takes the place of the address in the key of the same policy. */
  private def counted(request: Request, settings: Settings, source: Source): UIO[Option[String]] =
    source match
      case Source.Deployment => ZIO.succeed(address(request, settings, source))
      case Source.Edge => RelayedCaller.get.map(_.map(caller => s"certificate:${ClientCertificate.of(caller.certificate).thumbprint}"))

  private def protect[Env <: ClientAuthThrottle](kind: Kind, source: Source)(
      handler: Handler[Env, Response, Request, Response],
  ): Handler[Env, Response, Request, Response] =
    Handler.scoped[Env]:
      Handler.fromFunctionZIO[Request]: request =>
        ZIO.serviceWithZIO[ClientAuthThrottle]: throttle =>
          val limiter = if kind == Kind.Entry then throttle.entry else throttle.failed
          if !limiter.active(Checkpoint.Address) then handler(request)
          else
            counted(request, throttle.settings, source).flatMap:
              case None => handler(request)
              case Some(key) =>
                val keys = RateLimitKeys(ip = key)
                Clock.nanoTime.flatMap: now =>
                  if kind == Kind.Entry then refuseIfLimited(limiter, limiter.check(Checkpoint.Address, keys, now)) *> handler(request)
                  else
                    refuseIfLimited(limiter, limiter.gate(Checkpoint.Address, keys, now)) *>
                      handler(request).tap: response =>
                        // A failed client authentication is what is charged: `401` (RFC 6749 §5.2, which every one of these endpoints
                        // answers it with) or the `invalid_client` the handler recorded (a `400` for a client that did not use Basic).
                        logContext.get
                          .map(context => response.status == Status.Unauthorized || context.get(Observability.error).exists(_.code == InvalidClient))
                          .flatMap(failed => ZIO.when(failed)(Clock.nanoTime.map(at => limiter.charge(Checkpoint.Address, keys, at))))

  private def refuseIfLimited(limiter: RateLimiter, decision: RateDecision): IO[Response, Unit] =
    decision match
      case RateDecision.Allowed => ZIO.unit
      case limited @ RateDecision.Limited(policy, retryAfterSeconds) =>
        Observability.setError("rate_limited", Some(policy)) *>
          ZIO.fail(
            // no body: a body here would be a contract; `Retry-After` and `RateLimit` say what a caller can act on
            Response.status(Status.TooManyRequests)
              .addHeader(Header.CacheControl.NoStore)
              .addHeader(Header.Custom("Retry-After", retryAfterSeconds.toString))
              .addHeaders(Headers(limiter.responseHeaders(limited).map((name, value) => Header.Custom(name, value)))),
          )
