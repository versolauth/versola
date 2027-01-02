package versola.util.http

import io.opentelemetry.api.trace.{SpanKind, StatusCode}
import versola.util.RoutingKey
import versola.util.audit.AuditContext
import versola.util.audit.AuditContext.withAuditContext
import versola.util.audit.AuditUnavailableException
import zio.*
import zio.http.*
import zio.http.codec.HttpCodecError
import zio.http.netty.NettyConfig
import zio.json.*
import zio.logging.{LogAnnotation, logContext}
import zio.metrics.MetricKeyType.Histogram.Boundaries
import zio.metrics.{Metric, MetricLabel}
import zio.telemetry.opentelemetry.context.{IncomingContextCarrier, OutgoingContextCarrier}
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.telemetry.opentelemetry.tracing.propagation.TraceContextPropagator

import java.time.Instant
import scala.collection.mutable
import scala.concurrent.duration.Duration as ScalaDuration
import scala.util.Try

object Observability:
  val receiveHttp = LogAnnotation[ReceiveHttpLog]("http", (_, r) => r, _.toJson)
  val sendHttp = LogAnnotation[SendHttpLog]("http", (_, r) => r, _.toJson)

  /** Authentication context of the request being handled, rendered under the `auth` key of
    * every log line emitted after it is filled in. Defined generically here since `util` is
    * shared by services that don't know about the `auth` module's own model types.
    */
  val auth = LogAnnotation[AuthDetails]("auth", (_, r) => r, _.toJson)

  /** Outcome of a request that ended in a user-facing or server error, rendered under the
    * `error` key of the log line that surfaces it (e.g. the `receive-http` line of the
    * request/redirect that carried the failure). */
  val error = LogAnnotation[ErrorDetails]("error", (_, r) => r, _.toJson)

  /** What the antifraud check made of the request being handled: the decision, its score and the rules that fired,
    * and how the step ended. Rendered under the `antifraud` key of the log lines after it is filled in, so the
    * `receive-http` line of the request carries it; there is no line of its own. */
  val antifraud = LogAnnotation[AntifraudDetails]("antifraud", (_, r) => r, _.toJson)

  val cause = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(Option.empty[Cause[Any]])
  }

  /** Fills in the auth context of the request currently being handled. Details are discovered
    * mid-flow (e.g. only once a conversation is created or an existing one is looked up), hence
    * an imperative update of the annotation from deep in the call stack rather than a scoped
    * `@@` annotation. [[middleware]] restores the context once the request completes, so the
    * details never leak into a subsequent request.
    */
  def updateAuth(f: AuthDetails => AuthDetails): UIO[Unit] =
    logContext.update(context => context.annotate(auth, f(context.get(auth).getOrElse(AuthDetails.empty))))

  def setAuthId(id: String): UIO[Unit] = updateAuth(_.copy(id = Some(id)))

  /** Sets `auth.id` and `auth.client_id` together, since every place that discovers one
    * (a fresh authId or a signed conversation cookie) already has the other at hand. */
  def setAuth(authId: String, clientId: String): UIO[Unit] =
    updateAuth(_.copy(id = Some(authId), clientId = Some(clientId)))

  def setPriorSessionId(id: String): UIO[Unit] = updateAuth(_.copy(priorSessionId = Some(id)))

  def setSessionId(id: String): UIO[Unit] = updateAuth(_.copy(sessionId = Some(id)))

  def setClientId(id: String): UIO[Unit] = updateAuth(_.copy(clientId = Some(id)))

  /** Conversation step (`credential`, `otp`, `password`, ...) the request is currently on. */
  def setStep(step: String): UIO[Unit] = updateAuth(_.copy(step = Some(step)))

  def setUserId(id: String): UIO[Unit] = updateAuth(_.copy(userId = Some(id)))

  def setUserAgentId(id: String): UIO[Unit] = updateAuth(_.copy(userAgentId = Some(id)))

  def setIp(ip: String): UIO[Unit] = updateAuth(_.copy(ip = Some(ip)))

  /** The edge that relayed the client certificate the request is answered by. */
  def setRelayedBy(edgeId: String): UIO[Unit] = updateAuth(_.copy(relayedBy = Some(edgeId)))

  /** `jti` of the access token issued by the request. */
  def setToken(jti: String): UIO[Unit] = updateAuth(_.copy(token = Some(jti)))

  /** Refresh tokens are bearer credentials, so only a prefix long enough to correlate log
    * lines is kept. */
  def setRefreshToken(refreshToken: String): UIO[Unit] =
    updateAuth(_.copy(refreshToken = Some(refreshTokenPrefix(refreshToken))))

  private val RefreshTokenPrefixLength = 9

  /** The part of a presented refresh token that may be written down (a log line, an audit event): the first
    * characters of the value behind its routing key. Taken from the whole string, every token a cell issues
    * would yield the same `v1.<cell>` and correlate nothing. */
  def refreshTokenPrefix(presented: String): String =
    RoutingKey.strip(presented).take(RefreshTokenPrefixLength)

  /** Refresh token consumed by a `refresh_token` grant, i.e. the raw value exchanged for a
    * new one. A bearer credential like [[setRefreshToken]], so only a prefix is kept. */
  def setPreviousRefreshToken(refreshToken: String): UIO[Unit] =
    updateAuth(_.copy(previousRefreshToken = Some(refreshTokenPrefix(refreshToken))))

  /** Records the outcome of a request that ended in an error, under the `error` key. `code`
    * should come from a stable, closed vocabulary (e.g. `stepErrorKey`, `ErrorCode`) so it can
    * be used for alerting/metrics without risking unbounded cardinality. */
  def setError(code: String, description: Option[String] = None): UIO[Unit] =
    logContext.update(_.annotate(error, ErrorDetails(code, description)))

  /** [[setError]] for a place that only draws an outcome another place decided: the code set where the decision was made says more than the one
    * the person is shown (`handoff_unforwarded`, `user_leaving` behind the page's `service_unavailable`), so it is kept; `code` is recorded only
    * when nothing was. */
  def setErrorUnlessSet(code: String): UIO[Unit] =
    logContext.update(context => if context.get(error).isDefined then context else context.annotate(error, ErrorDetails(code, None)))

  /** Fills in the antifraud context of the request currently being handled; like [[updateAuth]], called mid-flow as
    * the check and the outcome become known. */
  def updateAntifraud(initial: AntifraudDetails)(f: AntifraudDetails => AntifraudDetails): UIO[Unit] =
    logContext.update(context => context.annotate(antifraud, f(context.get(antifraud).getOrElse(initial))))

  /** The IP of the request being handled, as [[setIp]] recorded it. */
  val currentIp: UIO[Option[String]] =
    logContext.get.map(_.get(auth).flatMap(_.ip))

  val clientLogging: FiberRef[HttpObservabilityConfig.Client] = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(HttpObservabilityConfig.Client.default)
  }

  /** Set on the first attempt of a call that [[OutboundGuard.repeatingOnClosedConnection]] will send again if it fails on a closed connection: the
    * failure of that attempt is logged as a warning, since the caller never sees it when the repeat succeeds. */
  private[http] val repeatable: FiberRef[Boolean] = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(false)
  }

  val clientRoute: FiberRef[Option[String]] = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(Option.empty[String])
  }

  def withClientRoute[R, E, A](route: String)(zio: ZIO[R, E, A]): ZIO[R, E, A] =
    clientRoute.locally(Some(route))(zio)

  /** Query-string-shaped suffix appended to the `route` label of the current request's
    * `http_server_requests_total`/`http_server_request_duration_seconds` metrics, e.g.
    * `grant_type=client_credentials` turns the `POST /token` route into
    * `POST /token?grant_type=client_credentials` so grant types are distinguishable in metrics
    * despite sharing a single route. Discovered mid-flight (e.g. once the request body is
    * parsed), hence an imperative update rather than a scoped `@@` annotation. [[middleware]]
    * resets it per request so it never leaks into a subsequent request.
    */
  val routeLabel: FiberRef[Option[String]] = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(Option.empty[String])
  }

  def setRouteLabel(key: String, value: String): UIO[Unit] =
    routeLabel.set(Some(s"$key=$value"))

  /** Replaces the route path of the current request's
    * `http_server_requests_total`/`http_server_request_duration_seconds` metrics, which
    * defaults to the matched route's pattern. Used where a single pattern fans out into
    * several routes known only at request time, e.g. edge's `/resources/{resourceId}/...`
    * proxy resolving to a registered endpoint template. The value must come from
    * configuration rather than the request itself, otherwise metric cardinality becomes
    * unbounded. [[middleware]] resets it per request so it never leaks into a subsequent
    * one.
    */
  val routePath: FiberRef[Option[String]] = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(Option.empty[String])
  }

  def setRoutePath(path: String): UIO[Unit] =
    routePath.set(Some(path))

  /** What `receive-http` lines are written. `full` (every request) until a service that thins them out, the edge, sets its
    * defaults ([[setAccessLogBase]]); auth and central never do. Replaced as a whole while the process runs, which is how
    * a policy from central is applied ([[AccessLogPolicy.applyTo]] over [[accessLogBase]]).
    */
  val accessLog: java.util.concurrent.atomic.AtomicReference[AccessLogSettings] =
    new java.util.concurrent.atomic.AtomicReference(AccessLogSettings.default)

  /** What the process uses when no policy is set, the base an [[AccessLogPolicy]] is a patch over. */
  @volatile var accessLogBase: AccessLogSettings = AccessLogSettings.default

  /** Sets the service's built-in defaults and uses them now. Called once at start-up, before the server takes requests. */
  def setAccessLogBase(settings: AccessLogSettings): UIO[Unit] =
    ZIO.succeed:
      accessLogBase = settings
      accessLog.set(settings)

  def updateAccessLog(next: AccessLogSettings): UIO[Unit] = ZIO.succeed(accessLog.set(next))

  /** The peers (`host:port`) of this deployment's own services (central, auth, ...). A successful call to one of them is
    * written at DEBUG: high volume, and the metrics have it. A call to any other peer (an OTP, SMS or e-mail provider,
    * any third-party integration) is external and a success is written at INFO whatever the access-log mode: that line
    * is the record that a message was handed over, for support and billing questions and for fraud investigations.
    * Empty until the service sets it at start-up (see `VersolaApp.internalPeers`), so a peer nobody classified is
    * external: an extra line is the safe mistake.
    */
  val internalPeers: java.util.concurrent.atomic.AtomicReference[Set[String]] =
    new java.util.concurrent.atomic.AtomicReference(Set.empty)

  def setInternalPeers(peers: Set[String]): UIO[Unit] = ZIO.succeed(internalPeers.set(peers))

  private val internalCall: FiberRef[Boolean] = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(false)
  }

  /** Marks the calls made inside `zio` as internal whatever their peer: for a hot path whose peers are not known at
    * start-up (edge's proxied upstreams), where an INFO line per success would be the cost this setting exists to avoid.
    */
  def asInternalCall[R, E, A](zio: ZIO[R, E, A]): ZIO[R, E, A] = internalCall.locally(true)(zio)

  /** Lowest level the JSON logger writes, from `LOG_LEVEL` (`trace`, `debug`, `info`, `warn`, `error`; default `info`).
    * Known here so a line below it is not built at all, see [[logsDebug]]. */
  val minLogLevel: LogLevel =
    Option(java.lang.System.getenv("LOG_LEVEL")).map(_.trim.toLowerCase) match
      case Some("trace") => LogLevel.Trace
      case Some("debug") => LogLevel.Debug
      case Some("warn" | "warning") => LogLevel.Warning
      case Some("error") => LogLevel.Error
      case _ => LogLevel.Info

  /** Whether a `DEBUG` line is written. Successful `send-http` lines are `DEBUG`, and building one (request and response
    * records, header masking, JSON) is most of its cost, so it is skipped when it would be dropped. Settable for tests. */
  @volatile var logsDebug: Boolean = minLogLevel <= LogLevel.Debug

  val serverLogging: FiberRef[HttpObservabilityConfig.Server] = zio.Unsafe.unsafe { case given zio.Unsafe =>
    FiberRef.unsafe.make(HttpObservabilityConfig.Server.default)
  }

  def withServerLogging[R, E, A](
      f: HttpObservabilityConfig.Server => HttpObservabilityConfig.Server,
  )(zio: ZIO[R, E, A]): ZIO[R, E, A] =
    serverLogging.set(f(HttpObservabilityConfig.Server.default)) *> zio

  val durationBoundaries: Boundaries =
    Boundaries.fromChunk(Chunk(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 7.5, 10.0, 15.0, 20.0, 25.0, 30.0))

  private val requestsCount =
    Metric.counter("http_server_requests_total")

  private val requestDuration =
    Metric.histogram("http_server_request_duration_seconds", durationBoundaries)

  private val activeRequests =
    Metric.gauge("http_server_active_requests")

  val clientDurationBoundaries: Boundaries =
    Boundaries.fromChunk(Chunk(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30))

  private val clientRequestsCount =
    Metric.counter("http_client_requests_total")

  private val clientRequestDuration =
    Metric.histogram("http_client_request_duration_seconds", clientDurationBoundaries)

  /** Outbound requests in flight per target, queued for a pooled connection included. Where the
    * pool is too small this is what climbs (a request waiting for a connection is in flight from its
    * caller's side), long before any CPU or latency average moves. Calls held back by the
    * [[OutboundGuard]] (in front of the pool) are not in it: they are `http_client_guard_waiting`.
    */
  private val clientActiveRequests =
    Metric.gauge("http_client_active_requests")

  /** Masks an `Authorization` header value while preserving its scheme, e.g. `Bearer secret`
    * becomes `Bearer ***` and `Basic secret` becomes `Basic ***`, so logs stay useful for
    * distinguishing auth schemes without leaking credentials. Falls back to `***` when no
    * scheme token is present. */
  private[http] def maskAuthorization(value: String): String =
    value.indexOf(' ') match
      case -1 => "***"
      case i => s"${value.substring(0, i)} ***"

  def handleErrors[Env](routes: Routes[Env, Throwable]): Routes[Env, Nothing] =
    routes.handleErrorZIO(errorResponse)

  /** The answer of an internal endpoint (one only this deployment's own services reach, behind the service token) to a failure that says
    * the database cannot be reached: the `503` without `Retry-After` of [[errorResponse]], and `{"error":"database_unavailable"}`, so that
    * the service that called can tell this process from a proxy in front of it that answered `503` for its own reasons. Not for an endpoint
    * a client reaches: a client is not told why a request could not be served. Recorded as [[errorResponse]] records it. */
  def internalDatabaseUnavailable(failure: Throwable): UIO[Response] =
    Observability.cause.set(Some(Cause.fail(failure))) *>
      setError(DatabaseUnavailable.Code)
        .as(Response.json(s"""{"error":"${DatabaseUnavailable.Code}"}""").status(Status.ServiceUnavailable))

  /** What a failure of a route is answered with, and recorded as: the mapping [[handleErrors]] applies. For a handler that has to
    * answer a failure itself because the response carries something of its own (edge's proxy and a rotated session cookie). */
  def errorResponse(error: Throwable): UIO[Response] =
    error match
      case Unauthorized => ZIO.succeed(Response.unauthorized)
      case Forbidden => ZIO.succeed(Response.forbidden)
      case ex: BadRequest => ZIO.succeed(Response.text(ex.message).status(Status.BadRequest))
      case ex: HttpCodecError => ZIO.succeed(Response.text(ex.message).status(Status.BadRequest))
      // Shed, not broken: the caller may retry shortly. Not logged as an error, a rejected call is meant to be cheap.
      case ex: OutboundOverloaded =>
        ZIO.succeed(Response.status(Status.ServiceUnavailable).addHeader(Header.Custom("Retry-After", "1")))
      case ex: OutboundTimedOut => ZIO.succeed(Response.status(Status.GatewayTimeout))
      // The audit log is the gate: an event it could not take in time is a request that does not happen (a writer that blocks on a full queue, see `AuditEvents.Overflow`).
      case AuditUnavailableException =>
        setError("audit_unavailable") *>
          ZIO.succeed(Response.status(Status.ServiceUnavailable).addHeader(Header.Custom("Retry-After", "1")))
      // The database cannot be reached: nothing is wrong with the request, and nothing can be served. No `Retry-After`, so that whatever
      // is in front reads it as a process to send no more to ([[DatabaseUnavailable]]). The cause is recorded as for any unhandled failure.
      case ex: Throwable if DatabaseUnavailable.is(ex) =>
        Observability.cause.set(Some(Cause.fail(ex))) *>
          setError(DatabaseUnavailable.Code).as(Response.status(Status.ServiceUnavailable))
      case ex: Throwable => Observability.cause.set(Some(Cause.fail(ex))).as(Response.internalServerError)

  private def toLog(request: Request, masking: HttpObservabilityConfig.Server): UIO[HttpRequestLog] = {
    val query = request.url.queryParams.map
      .collect { case (k, vs) if masking.logQuery.contains(k) => s"$k=${vs.mkString(",")}" }
      .toSeq

    val headers = request.headers
      .collect {
        case h if h.headerName == Header.Authorization.name => s"${h.headerName}=${maskAuthorization(h.renderedValue)}"
        case h if masking.logRequestHeaders.contains(h.headerName) => s"${h.headerName}=${h.renderedValue}"
      }.toSeq

    val cookies = request.cookies.map(_.name).toSeq
    for
      body <-
        if masking.logRequestBody then
          request.body.asString.asSome.orElseSucceed(None)
        else
          ZIO.none

      log = HttpRequestLog(
        method = request.method.name,
        baseUri = request.url.kind match {
          case location: URL.Location.Absolute => s"${location.scheme.encode}://${location.host}:${location.port}"
          case URL.Location.Relative => "http://"
        },
        path = request.url.path.encode,
        queryParams = query,
        body = body,
        headers = headers,
        cookies = cookies,
      )
    yield log
  }

  private def toLog(request: Request, response: Response, masking: HttpObservabilityConfig.Server): UIO[HttpResponseLog] = {
    for
      body <-
        if !masking.logResponseBody then
          ZIO.none
        else if response.header(Header.ContentType).exists(_.mediaType == MediaType.text.html) then
          ZIO.some("<html>")
        else
          response.body.asString.asSome.orElseSucceed(None)
    yield HttpResponseLog(
      code = response.status.code,
      body = body,
      headers = response.headers.collect {
        case h if masking.logResponseHeaders.contains(h.headerName) =>
          s"${h.headerName}=${h.renderedValue}"
      }.toSeq,
    )
  }

  /** Instruments every route with its own pattern (e.g. `/resources/{resourceId}/...`)
    * rather than the concrete request path, so path parameters cannot blow up metric
    * cardinality or span names. Handlers may narrow the route path to another bounded
    * value with [[setRoutePath]].
    */
  val middleware: Middleware[Tracing] = new Middleware[Tracing]:
    def apply[Env1 <: Tracing, Err](routes: Routes[Env1, Err]): Routes[Env1, Err] =
      Routes.fromIterable(routes.routes.map(route => route.transform(instrument(route.routePattern.pathCodec.render))))

    private def instrument[Env1 <: Tracing](
        pattern: String,
    )(handler: Handler[Env1, Response, Request, Response]): Handler[Env1, Response, Request, Response] =
      Handler.scoped[Env1]:
        Handler.fromFunctionZIO[Request]: request =>
          ZIO.serviceWithZIO[Tracing]: tracing =>
            // the log context is restored once the request completes, so auth details set
            // mid-flow annotate every log line of this request and no other
            (logContext.locallyWith(identity)(
              routeLabel.locally(None)(
                routePath.locally(None)(
                  for
                    startTime <- Clock.instant
                    now <- Clock.nanoTime
                    baseTags = Set(
                      MetricLabel("method", request.method.name),
                      MetricLabel("route", pattern),
                    )
                    response <- activeRequests.tagged(baseTags).increment
                      .zipRight(handler(request))
                      .ensuring(activeRequests.tagged(baseTags).decrement)
                    after <- Clock.nanoTime
                    status = response.status.code
                    statusClass = s"${status / 100}xx"
                    label <- routeLabel.get
                    path <- routePath.get.map(_.getOrElse(pattern))
                    route = label.fold(path)(l => s"$path?$l")
                    tags = Set(
                      MetricLabel("method", request.method.name),
                      MetricLabel("route", route),
                    )
                    _ <- requestsCount
                      .tagged(tags + MetricLabel("status", status.toString) + MetricLabel("status_class", statusClass))
                      .increment
                    _ <- requestDuration
                      .tagged(tags + MetricLabel("status_class", statusClass))
                      .update((after - now) / 1e9)
                    cause <- cause.get
                    elapsedMillis = (after - now) / 1000000
                    // decided before anything of the line is built: a request that is not logged costs no
                    // header/cookie collection, no record and no JSON
                    traceId <- tracing.getCurrentSpanContextUnsafe.map(_.getTraceId)
                    _ <- ZIO.when(accessLog.get.logReceive(status, cause.isDefined, elapsedMillis, traceId)):
                      for
                        masking <- serverLogging.get
                        (requestLog, responseLog) <- toLog(request, masking) <&> toLog(request, response, masking)
                        log = receiveHttp(
                          ReceiveHttpLog(
                            request = requestLog,
                            response = responseLog,
                            startTime = startTime,
                            elapsedMillis = elapsedMillis,
                          ),
                        )
                        loggerName = logging.loggerName("versola.http.HttpServer")
                        _ <- cause match
                          case Some(cause) =>
                            ZIO.logErrorCause("receive-http", cause) @@ log @@ loggerName
                          case None =>
                            ZIO.logInfo("receive-http") @@ log @@ loggerName
                      yield ()
                    _ <- Observability.cause.set(None)
                  yield response,
                ),
              ),
            ) @@ tracing.aspects.extractSpan(
              TraceContextPropagator.default,
              IncomingContextCarrier.default(
                mutable.Map.from(request.headers.map(h => h.headerName -> h.renderedValue)),
              ),
              s"${request.method.name} $pattern",
              SpanKind.SERVER,
            )).withAuditContext(AuditContext.State(
              tenantId = None,
              actor = None,
              userId = None,
              target = None,
              changed = Set.empty,
              userAgent = request.rawHeader(Header.UserAgent.name),
            ))

  /** Outbound connection pool of the shared client, chosen by environment (all optional, an invalid
    * value falls back to its default):
    *
    *   - `HTTP_CLIENT_POOL_KIND`: `dynamic` (default, also for an unset or unknown value) or `fixed`.
    *   - `HTTP_CLIENT_POOL_SIZE`: connections per target, default [[defaultClientPoolSize]]. For `dynamic` this is the maximum.
    *   - `HTTP_CLIENT_POOL_MIN`: `dynamic` only, connections kept open when idle, default 0.
    *   - `HTTP_CLIENT_POOL_TTL`: `dynamic` only, how long the pool must be unused before it shrinks back to the minimum,
    *     e.g. `30s`, default [[defaultClientPoolTtl]].
    *
    * What zio-http 3.11.6 does with them (read from `NettyConnectionPool` and zio 2.1.26's `ZKeyedPool`/`ZPool`):
    *
    *   - Both `Fixed` and `Dynamic` are per target, not global. Pools are keyed by `PoolKey` (scheme, host and port, plus proxy,
    *     SSL config, header limits and timeouts), and each key gets its own `ZPool` with the configured size. `FixedPerHost` and
    *     `DynamicPerHost` differ only in that they can override the size per URL; they are not exposed here.
    *   - `Fixed(n)` is a pool of exactly `n..n` and `Dynamic(min, max, ttl)` of `min..max`. A pool opens its `min` connections
    *     when its target is first used (the first request waits for them), so `Fixed(128)` opens 128 connections to every
    *     backend on first use, whereas `Dynamic` with `min = 0` opens one per concurrent request, up to `max`.
    *   - A `Dynamic` pool shrinks to `min` only when nothing has been taken from or returned to it for `ttl`. It is a pool-wide
    *     idle time, not a per-connection one: under steady traffic the extra connections stay open.
    *   - Neither kind fails when the pool is exhausted: the caller waits on the pool's queue, without a timeout, until a
    *     connection is released. So a too small `max` shows as latency and as `http_client_active_requests`, never as errors.
    *   - A pooled channel that has closed is discarded on checkout and another is tried, up to `max` times.
    *
    * The default is `Dynamic(0, 128, 30s)`: `Fixed(128)` opens all 128 connections to a target on its first use (128 mTLS
    * handshakes to auth; the first admin login after a start took 2.7-3.5 s against 1.6 s), `Dynamic` opens them as
    * concurrency needs them. Measured on Yandex Cloud (one auth+edge pair on one 8-vCPU node, 1M users, 2 runs per variant,
    * round-robin), cores being edge+auth CPU per 1000 steps/s:
    *
    *   - steady load: `Fixed(128)` 2.10 cores (runs 2.04 and 2.16), edge p99 50 ms, edge memory 822 MiB; `Dynamic(0, 128)` 2.05
    *     (2.00, 2.10), 50 ms, 785 MiB; `Dynamic(32, 128)` 2.09 (2.02, 2.16), 50 ms, 802 MiB. The differences are inside the
    *     run-to-run spread: no CPU or latency cost, and the edge holds ~40 MiB less.
    *   - overload at ~1.25x the knee with the shipped overload defaults: errors per run 3.4% and 0.20% for `Fixed`, 3.8% and 9.1%
    *     for `Dynamic(0, 128)`, 0.15% and 9.3% for `Dynamic(32, 128)`; edge p99 ~6 s everywhere. Repeats of one variant differ
    *     more than variants do, so the pool kind does not decide behaviour under overload; the overload protection does.
    *   - limits: one pair, one backend, two runs per variant.
    *
    * `HTTP_CLIENT_POOL_KIND=fixed` keeps the previous behaviour. The size matters for either kind: zio-http's own default is
    * `Fixed(10)`, and an HTTP/1.1 connection serves one request
    * at a time, so ten of them cap a pod at `10 / latency` requests per second towards each target: ~780/s at
    * 13 ms, 200/s at 50 ms, however idle its CPU is. Seen on the Yandex Cloud step-load test: one edge
    * pod, at 780 rps to a backend answering in 13 ms, tipped over that line, queued 486 requests and
    * answered the resource proxy with a p99 of ~1 s while the other pod and every CPU were fine; both held
    * exactly ten established connections to each backend (`/proc/net/tcp`).
    */
  final val defaultClientPoolSize: Int = 128

  final val defaultClientPoolMin: Int = 0

  final val defaultClientPoolTtl: Duration = 30.seconds

  /** Resolves the pool settings from their raw values (`None` when unset). Pure, so it can be tested without the environment. */
  def poolConfig(
      kind: Option[String],
      size: Option[String],
      min: Option[String],
      ttl: Option[String],
  ): ConnectionPoolConfig =
    val maximum = size.flatMap(_.trim.toIntOption).filter(_ > 0).getOrElse(defaultClientPoolSize)
    kind.map(_.trim.toLowerCase) match
      case Some("fixed") => ConnectionPoolConfig.Fixed(maximum)
      case _ =>
        val minimum = min.flatMap(_.trim.toIntOption).filter(m => m >= 0 && m <= maximum).getOrElse(defaultClientPoolMin.min(maximum))
        val keepAlive = ttl.flatMap(parseDuration).getOrElse(defaultClientPoolTtl)
        ConnectionPoolConfig.Dynamic(minimum, maximum, keepAlive)

  private def parseDuration(value: String): Option[Duration] =
    Try(ScalaDuration(value.trim)).toOption
      .filter(d => d.isFinite && d > ScalaDuration.Zero)
      .map(Duration.fromScala)

  private def env(name: String): Option[String] = Option(java.lang.System.getenv(name))

  val clientPoolConfig: ConnectionPoolConfig =
    poolConfig(env("HTTP_CLIENT_POOL_KIND"), env("HTTP_CLIENT_POOL_SIZE"), env("HTTP_CLIENT_POOL_MIN"), env("HTTP_CLIENT_POOL_TTL"))

  /** Size of a `fixed` pool, the maximum of a `dynamic` one. */
  val clientPoolSize: Int = clientPoolConfig match
    case ConnectionPoolConfig.Dynamic(_, maximum, _) => maximum
    case ConnectionPoolConfig.Fixed(size) => size
    case _ => defaultClientPoolSize

  /** The trust every HTTPS call of the shared client starts from. zio-http's own default (`ClientSSLConfig.Default`) is
    * Netty's `InsecureTrustManagerFactory`, which accepts any server certificate: whoever answered on the route could pose
    * as the message provider, a relying party's back-channel logout URI or the range database's host. The JVM's trust store
    * (the CAs the image ships, plus whatever `javax.net.ssl.trustStore` adds) is what every other HTTPS client on the
    * machine trusts, and Netty checks the certificate's name against the host the connection was opened to. A caller that
    * pins a certificate instead (edge towards auth and central) overrides this per request with `client.ssl(...)`.
    */
  val clientTrust: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore

  /** Bounds on a call that the connection pool and the guard's `requestTimeout` do not give (all optional, an invalid value
    * falls back to its default; `off` removes the bound):
    *
    *   - `HTTP_CLIENT_CONNECT_TIMEOUT`: how long opening a connection may take, default [[defaultClientConnectTimeout]].
    *     zio-http's own default is none: a peer that drops SYNs holds the call until the operating system gives up.
    *   - `HTTP_CLIENT_BODY_READ_TIMEOUT`: how long reading a response body may take, default [[defaultClientBodyReadTimeout]].
    *
    * What zio-http 3.11.6 does with them, measured with a server that sends one byte every 300 ms for six seconds (`ClientTimeoutSpec`):
    * `bodyReadTimeout` is **not** an idle timeout, in spite of the "server stopped sending data" it fails with. A body still dripping
    * is cut at the timeout; with it unset the same body is read to the end, and so is a body that drips for an hour, since the only other
    * bound is the client's 50 s `idleTimeout`, which every byte restarts. It counts from the response headers; the wait for the headers
    * is the guard's `requestTimeout` (`enforce` only). So a response that legitimately takes longer than the timeout to arrive after its
    * headers fails with an `IOException`; `edge` collects a proxied resource's whole body in memory through this client, and an
    * operator whose resources answer slower raises it (or sets `off`) with `HTTP_CLIENT_BODY_READ_TIMEOUT`.
    */
  final val defaultClientConnectTimeout: Duration = 5.seconds

  final val defaultClientBodyReadTimeout: Duration = 30.seconds

  /** How long a connection of the shared client may carry no byte in either direction before the client closes it: zio-http's own
    * default, named here because a call that waits longer than this for an answer never sees its own timeout. It fails at this
    * point with the connection closed, which a caller that tells "did not answer" from "refused" has to read as the former
    * (`AuthClient`'s calls of a user move do).
    */
  final val clientIdleTimeout: Duration = 50.seconds

  /** Resolves one of those bounds from its raw value (`None` when unset). Pure, so it can be tested without the environment. */
  def clientTimeout(raw: Option[String], default: Duration): Option[Duration] =
    raw.map(_.trim.toLowerCase) match
      case Some("off") => None
      case Some(value) => Some(parseDuration(value).getOrElse(default))
      case None => Some(default)

  val clientConnectTimeout: Option[Duration] = clientTimeout(env("HTTP_CLIENT_CONNECT_TIMEOUT"), defaultClientConnectTimeout)

  val clientBodyReadTimeout: Option[Duration] = clientTimeout(env("HTTP_CLIENT_BODY_READ_TIMEOUT"), defaultClientBodyReadTimeout)

  def clientConfig(pool: ConnectionPoolConfig): ZClient.Config =
    ZClient.Config.default.copy(
      connectionPool = pool,
      ssl = Some(clientTrust),
      connectionTimeout = clientConnectTimeout,
      bodyReadTimeout = clientBodyReadTimeout,
      idleTimeout = Some(clientIdleTimeout),
    )

  def clientConfig(poolSize: Int): ZClient.Config = clientConfig(ConnectionPoolConfig.Fixed(poolSize))

  /** `Client.default` with the given pool per target instead of zio-http's `Fixed(10)`. */
  def pooledClient(pool: ConnectionPoolConfig): ZLayer[Any, Throwable, Client] =
    (ZLayer.succeed(clientConfig(pool)) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) ++ DnsResolver.default) >>> ZClient.live

  def pooledClient(poolSize: Int): ZLayer[Any, Throwable, Client] = pooledClient(ConnectionPoolConfig.Fixed(poolSize))

  /** The shared client, with the [[OutboundGuard]] that bounds its calls; the guard is also an output so settings can be
    * changed while the process runs.
    */
  val client: ZLayer[Tracing, Throwable, Client & OutboundGuard] =
    (ZLayer.fromZIO(ZIO.logInfo(s"outbound HTTP client pool: $clientPoolConfig (per target)")) ++
      pooledClient(clientPoolConfig) ++ ZLayer.service[Tracing] ++
      ZLayer.fromZIO(
        OutboundGuard.make(OutboundGuard.initialSettings(clientPoolSize)).tap(g =>
          g.current.flatMap(s => ZIO.logInfo(s"outbound HTTP guard: $s")),
        ),
      )).map: env =>
      ZEnvironment(
        (env.get[Client] @@ clientMiddleware(env.get[Tracing]) @@ env.get[OutboundGuard].aspect): Client,
        env.get[OutboundGuard],
      )

  def clientMiddleware(tracing: Tracing): ZClientAspect[Nothing, Any, Nothing, Body, Nothing, Any, Nothing, Response] =
    new ZClientAspect[Nothing, Any, Nothing, Body, Nothing, Any, Nothing, Response]:
      def apply[ReqEnv, Env <: Any, In <: Body, Err, Out <: Response](
          client: ZClient[Env, ReqEnv, In, Err, Out],
      ): ZClient[Env, ReqEnv, In, Err, Out] =
        client.transform(
          client.bodyEncoder,
          client.bodyDecoder,
          new ZClient.Driver[Env, ReqEnv, Err]:
            def request(
                version: Version,
                method: Method,
                url: URL,
                headers: Headers,
                body: Body,
                sslConfig: Option[ClientSSLConfig],
                proxy: Option[Proxy],
            )(using trace: Trace): ZIO[Env & ReqEnv, Err, Response] =
              tracing.span(s"${method.name} ${url.path.encode}", SpanKind.CLIENT):
                for
                  carrier <- ZIO.succeed(OutgoingContextCarrier.default())
                  _ <- tracing.injectSpan(TraceContextPropagator.default, carrier)
                  tracedHeaders = headers ++ Headers.fromIterable(carrier.kernel.map((k, v) => Header.Custom(k, v)))
                  startTime <- Clock.instant
                  peerTag = url.kind match
                    case loc: URL.Location.Absolute => Set(MetricLabel("peer", s"${loc.host}:${loc.port}"))
                    case URL.Location.Relative => Set(MetricLabel("peer", "unknown"))
                  result <- clientActiveRequests.tagged(peerTag).increment *>
                    client.driver.request(version, method, url, tracedHeaders, body, sslConfig, proxy)
                      .sandbox.exit.timed
                      .ensuring(clientActiveRequests.tagged(peerTag).decrement)
                  (duration, exit) = result
                  masking <- clientLogging.get
                  route <- clientRoute.get.map(_.getOrElse(url.path.encode.stripPrefix("/")))
                  internal <- internalCall.get
                  repeated <- repeatable.get
                  _ <- clientLog(method, url, route, tracedHeaders, body, startTime, duration, masking, exit, internal, repeated)
                  response <- exit.unsandbox
                yield response

            def socket[Env1 <: Env](version: Version, url: URL, headers: Headers, app: WebSocketApp[Env1])(
                using
                trace: Trace,
                ev: ReqEnv =:= Scope,
            ): ZIO[Env1 & ReqEnv, Err, Response] =
              client.driver.socket(version, url, headers, app),
        )

  private def clientLog(
      method: Method,
      url: URL,
      route: String,
      headers: Headers,
      body: Body,
      startTime: Instant,
      duration: Duration,
      masking: HttpObservabilityConfig.Client,
      exit: Exit[Cause[Any], Response],
      internalCall: Boolean,
      repeatable: Boolean,
  ): UIO[Unit] =
    val baseUri = url.kind match
      case loc: URL.Location.Absolute => s"${loc.scheme.encode}://${loc.host}:${loc.port}"
      case URL.Location.Relative => ""
    val peer = url.kind match
      case loc: URL.Location.Absolute => s"${loc.host}:${loc.port}"
      case URL.Location.Relative => "unknown"

    val loggerName = logging.loggerName("versola.http.HttpClient")
    val seconds = duration.toNanos / 1e9

    // Only called for a line that will be written: collecting masked query/headers and the request body is most of
    // what a line costs.
    def requestLog: UIO[HttpClientRequestLog] =
      val query = url.queryParams.map
        .collect { case (k, vs) if masking.logQuery.contains(k) => s"$k=${vs.mkString(",")}" }
        .toSeq
      val maskedHeaders = headers.collect:
        case h if h.headerName == Header.Authorization.name => s"${h.headerName}=${maskAuthorization(h.renderedValue)}"
        case h if masking.logRequestHeaders.contains(h.headerName) => s"${h.headerName}=${h.renderedValue}"
      .toSeq
      val bodyEffect =
        if masking.logRequestBody && body.isComplete then body.asString.asSome.orElseSucceed(None)
        else ZIO.none
      bodyEffect.map: requestBody =>
        HttpClientRequestLog(
          method = method.name,
          baseUri = baseUri,
          path = url.path.encode,
          queryParams = query,
          body = requestBody,
          headers = maskedHeaders,
        )

    exit match
      case Exit.Failure(cause) =>
        val failTags = Set(
          MetricLabel("method", method.name),
          MetricLabel("peer", peer),
          MetricLabel("route", route),
          MetricLabel("status_class", "error"),
        )
        clientRequestsCount.tagged(failTags).increment *>
          clientRequestDuration.tagged(failTags).update(seconds) *>
          requestLog.flatMap: requestLog =>
            val responseLog = HttpClientResponseLog(code = 500, body = None, headers = Seq.empty)
            val log = SendHttpLog(requestLog, responseLog, startTime, elapsedMillis = duration.toMillis)
            // A closed connection on the first attempt of a call that is sent again: the caller sees nothing of it if the repeat succeeds.
            // (`cause` holds the failure of the call as a cause of its own: the call was sandboxed)
            val failures = cause.failures.flatMap:
              case inner: Cause[?] => inner.failures
              case failure => List(failure)
            val closed = repeatable && failures.exists(OutboundGuard.isClosedConnection)
            (if closed then ZIO.logWarningCause("send-http", cause) else ZIO.logErrorCause("send-http", cause)) @@ sendHttp(log) @@ loggerName
      case Exit.Success(response) =>
        val status = response.status.code
        val statusClass = s"${status / 100}xx"
        val tags = Set(
          MetricLabel("method", method.name),
          MetricLabel("peer", peer),
          MetricLabel("route", route),
          MetricLabel("status", status.toString),
          MetricLabel("status_class", statusClass),
        )
        val durationTags = Set(
          MetricLabel("method", method.name),
          MetricLabel("peer", peer),
          MetricLabel("route", route),
          MetricLabel("status_class", statusClass),
        )
        // A successful call to one of our own services is DEBUG unless it was slow; a call to an external peer, and any
        // failure, keeps INFO or above.
        val level =
          if response.status.isServerError then LogLevel.Error
          else if status >= 400 || accessLog.get.isSlow(duration.toMillis) || !(internalCall || internalPeers.get.contains(peer)) then LogLevel.Info
          else LogLevel.Debug
        val write = level != LogLevel.Debug || logsDebug
        val bodyEffect =
          if !write || !masking.logResponseBody then ZIO.none
          else if response.header(Header.ContentType).exists(_.mediaType == MediaType.text.html) then ZIO.some("<html>")
          else if response.body.isComplete then response.body.asString.asSome.orElseSucceed(None)
          else ZIO.none
        clientRequestsCount.tagged(tags).increment *>
          clientRequestDuration.tagged(durationTags).update(seconds) *>
          ZIO.when(write):
            (requestLog <&> bodyEffect).flatMap: (requestLog, body) =>
              val responseLog = HttpClientResponseLog(
                code = status,
                body = body,
                headers = response.headers.collect {
                  case h if masking.logResponseHeaders.contains(h.headerName) =>
                    s"${h.headerName}=${h.renderedValue}"
                }.toSeq,
              )
              val log = SendHttpLog(requestLog, responseLog, startTime, elapsedMillis = duration.toMillis)
              val line = level match
                case LogLevel.Error => ZIO.logError("send-http")
                case LogLevel.Info => ZIO.logInfo("send-http")
                case _ => ZIO.logDebug("send-http")
              line @@ sendHttp(log) @@ loggerName
          .unit

  @jsonMemberNames(SnakeCase)
  case class HttpClientRequestLog(
      method: String,
      baseUri: String,
      path: String,
      queryParams: Seq[String],
      body: Option[String],
      headers: Seq[String],
  ) derives JsonEncoder

  @jsonMemberNames(SnakeCase)
  case class HttpClientResponseLog(
      code: Int,
      body: Option[String],
      headers: Seq[String],
  ) derives JsonEncoder

  @jsonMemberNames(SnakeCase)
  case class HttpRequestLog(
      method: String,
      baseUri: String,
      path: String,
      queryParams: Seq[String],
      body: Option[String],
      headers: Seq[String],
      cookies: Seq[String],
  ) derives JsonEncoder

  @jsonMemberNames(SnakeCase)
  case class HttpResponseLog(
      code: Int,
      body: Option[String],
      headers: Seq[String],
  ) derives JsonEncoder

  @jsonMemberNames(SnakeCase)
  case class ReceiveHttpLog(
      request: HttpRequestLog,
      response: HttpResponseLog,
      startTime: Instant,
      elapsedMillis: Long,
  ) derives JsonEncoder

  @jsonMemberNames(SnakeCase)
  case class SendHttpLog(
      request: HttpClientRequestLog,
      response: HttpClientResponseLog,
      startTime: Instant,
      elapsedMillis: Long,
  ) derives JsonEncoder

  @jsonMemberNames(SnakeCase)
  case class AuthDetails(
      id: Option[String],
      /** `sid` of the session the request arrived with. */
      priorSessionId: Option[String],
      /** `sid` of the session issued by the request, when it establishes a new one. */
      sessionId: Option[String],
      clientId: Option[String],
      /** Conversation step (`credential`, `otp`, `password`, ...) the request is currently on. */
      step: Option[String],
      userId: Option[String],
      /** Id of the device/browser (`__Host-SSO_USER_AGENT_ID` cookie), stable across sessions. */
      userAgentId: Option[String],
      ip: Option[String],
      /** `jti` of the access token issued by the request. */
      token: Option[String],
      /** Prefix of the refresh token issued by the request. */
      refreshToken: Option[String],
      /** Prefix of the refresh token consumed by a `refresh_token` grant. */
      previousRefreshToken: Option[String],
      /** Id of the edge that ended the client's TLS and relayed its certificate, on a relayed endpoint. */
      relayedBy: Option[String],
  ) derives JsonEncoder

  object AuthDetails:
    val empty: AuthDetails = AuthDetails(
      id = None,
      priorSessionId = None,
      sessionId = None,
      clientId = None,
      step = None,
      userId = None,
      userAgentId = None,
      ip = None,
      token = None,
      refreshToken = None,
      previousRefreshToken = None,
      relayedBy = None,
    )

  /** The antifraud check of a request. `decision` is the action taken (`Allow`, `Block`, `Fake`, ...), `rules` the
    * names of the rules that fired; `outcome` is how the step ended and is set once it did. */
  @jsonMemberNames(SnakeCase)
  case class AntifraudDetails(
      action: String,
      decision: String,
      score: Int,
      rules: List[String],
      destPrefix: Option[String],
      outcome: Option[String],
      /** The kind of challenge the client was put to (`pow`), when the request was challenged or answered one. */
      challenge: Option[String],
      /** How hard it was, as the kind measures it (zero bits for `pow`). */
      challengeLevel: Option[Int],
      /** What the engine decided, which is not what `decision` says in `shadow` mode. */
      wouldAction: Option[String],
      /** The autonomous system the request's address belongs to, and the class of its network (`hosting`, `other`), when
        * the ASN database is on and has the address. The AS number is no personal data; the address is not repeated. */
      asn: Option[Int],
      asnClass: Option[String],
      /** The ISO 3166-1 alpha-2 country of the request's address, when the country database is on and has one. Not personal data; the address is not repeated. */
      country: Option[String],
  ) derives JsonEncoder

  /** Outcome of a request that ended in an error. `code` is a stable machine-readable key
    * (e.g. `otp_wrong`, `rate_limit_exceeded`, `service_unavailable`); `description` is
    * optional free text for context that isn't captured by the code alone. */
  @jsonMemberNames(SnakeCase)
  case class ErrorDetails(
      code: String,
      description: Option[String],
  ) derives JsonEncoder

  val logCause = zio.logging.LogAnnotation[Throwable](
    "stack_trace",
    (_, r) => r,
    ex => {
      val str = StringBuilder()
      str.append(ex.getClass.getName)
      str.append(": ")
      str.append(ex.getLocalizedMessage)
      str.append("\n")
      ex.getStackTrace.foreach { el =>
        val elStr = el.toString
        if !elStr.startsWith("zio.internal.FiberRuntime") then
          str.append("\tat ")
          str.append(elStr)
          str.append("\n")
      }
      str.toString()
    },
  )
