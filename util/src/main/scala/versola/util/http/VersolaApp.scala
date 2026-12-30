package versola.util.http

import com.augustnagro.magnum.magzio.TransactorZIO
import com.typesafe.config.ConfigFactory
import io.opentelemetry.api
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator
import io.opentelemetry.context.propagation.ContextPropagators
import io.opentelemetry.exporter.otlp.trace.OtlpGrpcSpanExporter
import io.opentelemetry.sdk.OpenTelemetrySdk
import io.opentelemetry.sdk.resources.Resource
import io.opentelemetry.sdk.trace.SdkTracerProvider
import io.opentelemetry.sdk.trace.`export`.BatchSpanProcessor
import io.opentelemetry.semconv.ServiceAttributes
import versola.cleanup.{CleanupConfig, CleanupManager}
import versola.util.{EnvName, PostInitializationService, TlsCipherPolicy}
import zio.*
import zio.config.magnolia.{DeriveConfig, deriveConfig}
import zio.config.typesafe.FromConfigSourceTypesafe
import zio.http.netty.{ChannelType, NettyConfig}
import zio.http.{Client, Method, Request, RequestStore, Response, Routes, Server, Status, handler}
import zio.logging.LogFormat.{cause, fiberId, label, level, line, logAnnotation, quoted, space, text, timestamp}
import zio.logging.slf4j.bridge.Slf4jBridge
import zio.logging.{ConsoleLoggerConfig, LogFilter, LogFormat, LoggerNameExtractor}
import zio.metrics.connectors.MetricsConfig
import zio.metrics.connectors.prometheus.{PrometheusPublisher, prometheusLayer, publisherLayer}
import zio.metrics.jvm.{BufferPools, DefaultJvmMetrics, JvmMetricsSchedule}
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.context.ContextStorage
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.telemetry.opentelemetry.zio.logging.{LogFormats, ZioLogging}

trait VersolaApp(serviceName: String) extends ZIOApp:
  import VersolaApp.*

  type Dependencies

  given Tag[Dependencies] = scala.compiletime.deferred

  // Before anything can ask the JCA for an algorithm; accp-required refuses the start here.
  private val cryptoProvider = versola.util.CryptoProvider.installFromEnv()

  // The first step of `bootstrap`, before a running service builds a TLS context (the JDK reads the property once).
  // Lazy, so a test that only touches an app object does not change a process-wide setting.
  private lazy val tlsCipherPolicy = TlsCipherPolicy.installFromEnv()

  override type Environment =
    ContextStorage & ConfigProvider & LogFormats & api.OpenTelemetry & Tracing & EnvName & Client & OutboundGuard

  override val bootstrap: ZLayer[Any, Any, Environment] =
    ZLayer.fromZIO(ZIO.attempt(tlsCipherPolicy)) >>> (
      OpenTelemetry.contextZIO >+> configProvider >+> envName >+>
        ZioLogging.logFormats >+>
        jsonLoggerLayer(serviceName) >+>
        openTelemetryLayer(serviceName) >+> Observability.client
    )

  def dependencies: ZLayer[Scope & EnvName & ConfigProvider & Tracing & Client, Throwable, Dependencies]

  def routes: Routes[Dependencies & Tracing & EnvName, Throwable]

  /** The main surface as it is served: [[routes]], resolved against the built dependencies.
    *
    * An effect over `Dependencies` for the same reason [[mutualTlsServerConfig]] is: what a
    * service mounts can be configuration rather than code -- edge serves its internal surface
    * only in first-party mode (`InternalSurface`, #555) -- and configuration is known only
    * once `dependencies` has built and parsed it. Defaults to [[routes]] unchanged.
    */
  def mountedRoutes: ZIO[Dependencies, Throwable, Routes[Dependencies & Tracing & EnvName, Throwable]] =
    ZIO.succeed(routes)

  /** Optional second application surface, typically reachable only by internal proxies. */
  def additionalRoutes: Option[Routes[Dependencies & Tracing & EnvName, Throwable]] = None

  /** The tier of each route of the application server for [[InboundAdmission]], by method and route pattern; `None` (the
    * default) puts no admission control in front of the service. Settings come from `HTTP_ADMISSION_*`, see
    * [[InboundAdmissionSettings]].
    */
  protected def admissionTiers: Option[(Method, String) => Tier] = None

  /** The overload policy this service currently holds for itself (from central, for the edge), read about once a second and
    * applied to the inbound admission and the outbound guard when it changes. `None` (the default): the settings of the
    * process (`HTTP_ADMISSION_*`, `HTTP_CLIENT_GUARD_*`) stay as they are. A source that yields `None` or a policy that does
    * not validate leaves the last applied settings in place.
    */
  protected def overloadPolicy: Option[URIO[Dependencies, Option[OverloadPolicy]]] = None

  /** The access-log settings this service uses when no policy is set (see [[accessLogPolicy]]). Every request by default:
    * auth and central have nothing else; their lines are few and are where an investigation of a login or an admin change
    * ends up. The edge, whose successful request lines are most of its log volume and say little a metric does not, starts
    * at `off` (failures and slow requests only). Not read from the environment.
    */
  protected def accessLogDefaults: AccessLogSettings = AccessLogSettings.default

  /** Where the access-log policy an operator set for this service comes from (only the edge has one: central serves it),
    * applied over [[accessLogDefaults]] as it changes, a policy removed returning to them. A source that yields `None` or
    * a policy that does not validate leaves the defaults (or the last valid policy). */
  protected def accessLogPolicy: Option[URIO[Dependencies, Option[AccessLogPolicy]]] = None

  /** The peers (`host:port`) of this deployment's own services, whose successful `send-http` lines are DEBUG (see
    * [[Observability.internalPeers]]). Every other peer, a message provider above all, is external and logged at INFO.
    */
  protected def internalPeers: URIO[Dependencies, Set[String]] = ZIO.succeed(Set.empty)

  /** The peers (`host:port`) the outbound guard never limits, refuses or breaks: the services this process cannot work
    * without and whose configuration it waits for at start-up (central). */
  protected def guardExemptPeers: URIO[Dependencies, Set[String]] = ZIO.succeed(Set.empty)

  /** Optional third application surface, terminating TLS itself and demanding a client
    * certificate on the handshake -- RFC 8705 §5's `mtls_endpoint_aliases`.
    *
    * Separate from [[additionalRoutes]] rather than a flag on it because the two answer
    * different questions: that one is about who may reach a surface, this one about what the
    * connection itself proves. It is served only when [[mutualTlsServerConfig]] also yields
    * one, since routes with no listener would be silently unreachable.
    */
  def mutualTlsRoutes: Option[Routes[Dependencies & Tracing & EnvName, Throwable]] = None

  /** The mutual-TLS surface as it is served: [[mutualTlsRoutes]], resolved against the built dependencies.
    *
    * An effect for the reason [[mountedRoutes]] is: which routes a service serves over mutual TLS can be
    * configuration, known only once `dependencies` has parsed it. Defaults to [[mutualTlsRoutes]] unchanged.
    */
  def mountedMutualTlsRoutes: ZIO[Dependencies, Throwable, Option[Routes[Dependencies & Tracing & EnvName, Throwable]]] =
    ZIO.succeed(mutualTlsRoutes)

  /** The listener [[mutualTlsRoutes]] is served on, or `None` to not serve them at all.
    *
    * An effect over `Dependencies`, unlike the three plain `Server.Config`s above, because
    * the certificate and trust paths are service configuration rather than environment: they
    * are known only once `dependencies` has built and parsed it.
    */
  def mutualTlsServerConfig: ZIO[Dependencies, Throwable, Option[Server.Config]] = ZIO.none

  def port: Int =
    Option(java.lang.System.getenv("PORT")).flatMap(_.toIntOption).getOrElse(8080)

  def diagnosticsPort: Int =
    Option(java.lang.System.getenv("DPORT")).flatMap(_.toIntOption).getOrElse(8081)

  def additionalPort: Int =
    Option(java.lang.System.getenv("APORT")).flatMap(_.toIntOption).getOrElse(8082)

  def mutualTlsPort: Int =
    Option(java.lang.System.getenv("MPORT")).flatMap(_.toIntOption).getOrElse(8083)

  // Defaults to every interface, same as zio-http's own Server.Config.default
  // -- needed for docker-local, where this process's own 0.0.0.0 inside the
  // container is what makes Compose's port-publish reach it at all (same
  // reasoning as OpenBao's listener -- see openbao.hcl.template's comment).
  // vps overrides this to "127.0.0.1": with `network_mode: host` there's no
  // publish step to restrict exposure on the other side, so 0.0.0.0 there
  // would put this service directly on the VPS's public interface, reachable
  // from the whole internet and bypassing nginx's TLS/access control -- not
  // just central and edge, which nothing outside this host should ever reach
  // directly, but auth too: its actual public path is through the VPS's
  // native nginx, which already reaches it via 127.0.0.1 (see deploy.md),
  // not by connecting to auth's port directly from outside.
  def bindHost: String =
    Option(java.lang.System.getenv("BIND_HOST")).getOrElse("0.0.0.0")

  /** Where the mutual-TLS listener binds, `MBIND_HOST`; [[bindHost]] unless set. Separate because the
    * listener is the one surface a deployment may need reachable from outside the host or
    * cluster (central's edge surface, #554) while everything else on this process stays internal:
    * its handshake demands a client certificate, which the other listeners do not.
    */
  def mutualTlsBindHost: String =
    Option(java.lang.System.getenv("MBIND_HOST")).getOrElse(bindHost)

  /** Reads a strictly-boolean environment variable, failing on anything that isn't exactly
    * "true"/"false" rather than silently treating a typo ("True", "1", "yes") as the default. Both
    * flags below gate whether this process touches the database at all, so guessing at a
    * misspelled value is exactly the wrong thing to do.
    *
    * Deliberately NOT `value.toBooleanOption` -- that delegates to a case-insensitive comparison
    * (`equalsIgnoreCase`, confirmed by inspecting scala-library's compiled `StringOps`), so it
    * would accept "True"/"TRUE"/"False" despite this method's doc comment promising it won't
    * (flagged in review). An exact match against the two literal values is what "strictly
    * true/false" actually requires.
    */
  private def boolEnv(name: String, default: Boolean): Boolean =
    Option(java.lang.System.getenv(name)) match
      case None => default
      case Some("true") => true
      case Some("false") => false
      case Some(value) =>
        throw new IllegalArgumentException(
          s"$name must be 'true' or 'false', got: '$value'",
        )

  /** Whether this process applies database migrations itself on startup.
    *
    * False does not mean "skip Flyway" -- it means the schema is validated instead of migrated
    * (see `PostgresHikariDataSource.layer`), so a deployment whose separate `versola migrate` step
    * was skipped fails at startup instead of at its first query.
    *
    * Defaults to false: applying a schema change should always be the deliberate, explicit
    * `versola migrate` step (or whatever local setups wire up on their own), never an implicit
    * side effect of starting a service. Local/dev setups that want the old "just migrate on
    * boot" convenience should set RUN_MIGRATIONS=true explicitly rather than relying on a
    * default that production can't safely share.
    */
  def runMigrations: Boolean = boolEnv("RUN_MIGRATIONS", default = false)

  /** Whether the service can serve what it is sent, beyond having started: read at every `/readiness` once the service is ready, so it is
    * a value something keeps and not a call. A service that can do nothing without its database answers with what a probe of the pool
    * last found, and is taken out of rotation while the database cannot be reached; the default is a service that is ready once started. */
  def serving: URIO[Dependencies, Boolean] = ZIO.succeed(true)

  /** Optional readiness-gated warmup, run once between the application server binding and
    * [[ReadinessService.setReady]] -- see [[Warmup.run]] for why that window is safe and why
    * this must be fail-open. Defaults to a no-op, so overriding it is opt-in per service.
    *
    * Intended for read-only, non-mutating work that exercises a service's hot paths ahead of
    * real traffic: opening pooled connections, precompiling caches that would otherwise compile
    * lazily on first matching request, signing/verifying once to warm JCA provider lookups and
    * codecs. Must never create, update, or delete anything a real request would -- a warmup step
    * that mutates state is not warming up, it's traffic with no caller.
    */
  def warmup: ZIO[Dependencies, Nothing, Unit] = ZIO.unit

  /** Whether [[warmup]] runs at all. WARMUP_ENABLED env var, default true. */
  def warmupEnabled: Boolean = boolEnv("WARMUP_ENABLED", default = true)

  /** Upper bound on how long [[warmup]] may run before it's abandoned and readiness proceeds
    * anyway (see [[Warmup.run]]). WARMUP_BUDGET_SECONDS env var, default 20.
    */
  def warmupBudget: Duration =
    Option(java.lang.System.getenv("WARMUP_BUDGET_SECONDS")).flatMap(_.toIntOption) match
      case Some(seconds) => seconds.seconds
      case None => 20.seconds

  // Each server waits for its in-flight requests on a shutdown for `gracefulShutdownTimeout` (zio-http's default is 10 s), and that
  // wait is time of the shutdown hook, so it is stated here, not left to the library: see [[VersolaApp.ServerDrainTimeout]].
  def serverConfig: Server.Config =
    Server.Config.default.binding(bindHost, port).gracefulShutdownTimeout(VersolaApp.ServerDrainTimeout)

  def diagnosticsConfig: Server.Config =
    Server.Config.default.binding(bindHost, diagnosticsPort).gracefulShutdownTimeout(VersolaApp.SecondaryServerDrainTimeout)

  def additionalConfig: Server.Config =
    Server.Config.default.binding(bindHost, additionalPort).gracefulShutdownTimeout(VersolaApp.SecondaryServerDrainTimeout)

  // Migrations are no longer ever run by way of starting one of these processes in a special
  // mode -- see versola-tools' migrate-tool, which applies every service's migrations from one
  // dedicated image instead (backs `versola migrate`). This always starts the real server.
  override def run: ZIO[Environment & ZIOAppArgs & zio.Scope, Any, Any] = {
    for
      _ <- Observability.setAccessLogBase(accessLogDefaults)
      opentelemetry <- ZIO.service[api.OpenTelemetry]
      envConfig <- ZIO.service[ConfigProvider]
      tracing <- ZIO.service[Tracing]
      envName <- ZIO.service[EnvName]
      scope <- ZIO.scope
      readinessService <- ReadinessService.make
      _ <- zio.metrics.Metric.gauge("crypto_provider_native").set(if cryptoProvider.native then 1.0 else 0.0)
      _ <- zio.metrics.Metric.gauge("tls_cbc_refused").set(if tlsCipherPolicy.refused then 1.0 else 0.0)
      client <- ZIO.service[Client]

      // Before `dependencies.build`, deliberately. Building them is what waits on everything
      // this service syncs from another one, and until the diagnostics server is listening
      // neither /liveness nor /readiness answers at all - so a service waiting for central
      // looks, to a liveness probe, exactly like a dead one, and the kubelet kills it a few
      // failures in (#378). Started first, the process says what is true of it: alive, and not
      // ready until `setReady` below. Nothing here needs `Dependencies`; the diagnostics
      // surface is metrics and the two probes.
      fibers <-
        for
          ready <- Promise.make[Throwable, Int]
          fibers <- {
            for
              port <- Server.install[MetricsService](serviceRoutes(readinessService))
              _ <- ready.succeed(port)
              _ <- ZIO.never
            yield ()
          }.provide(
            Server.live,
            prometheusMetricsService,
            ZLayer.succeed(MetricsConfig(1.second)),
            ZLayer.succeed(diagnosticsConfig),
          ).onExit {
            case Exit.Failure(cause) => ready.failCause(cause)
            case _ => ZIO.unit
          }.fork
          port <- ready.await
          _ <- ZIO.logInfo(s"Diagnostics server started on port $port")
        yield fibers

      // `interrupt` returns once the fiber has terminated, so nothing is left to join -- and joining a
      // fiber that was interrupted interrupts the *joiner*, which surfaced as an `InterruptedException`
      // from the scope's own finalizer and made a service that had shut down cleanly exit with code 1
      // (a loadgen driver finishing its campaign, restarted into CrashLoopBackOff).
      _ <- scope.addFinalizer(fibers.interrupt.unit)

      appDependencies <- dependencies.build
      _ <- readinessService.dependsOn(serving.provideEnvironment(appDependencies))
      mainRoutes <- mountedRoutes.provideEnvironment(appDependencies)

      guard <- ZIO.service[OutboundGuard]
      _ <- guardExemptPeers.provideEnvironment(appDependencies).flatMap(guard.arm)
      _ <- internalPeers.provideEnvironment(appDependencies).flatMap(Observability.setInternalPeers)
      baseOutbound <- guard.current

      _ <- ZIO.foreachDiscard(accessLogPolicy)(source =>
        AccessLogPolicyApplier.run(source.provideEnvironment(appDependencies), Observability.accessLogBase).forkIn(scope),
      )

      additionalFiber <- ZIO.foreach(additionalRoutes): routes =>
        for
          ready <- Promise.make[Throwable, Int]
          fiber <- {
            for
              port <- Server.install {
                Observability.handleErrors(routes) @@
                  Observability.middleware @@
                  SecurityHeaders.middleware
              }
              _ <- ready.succeed(port)
              _ <- ZIO.never
            yield ()
          }.provide(
            ZLayer.succeedEnvironment(appDependencies),
            Server.live,
            ZLayer.succeed(additionalConfig),
            ZLayer.succeed(tracing),
            ZLayer.succeed(envName),
          ).onExit {
            case Exit.Failure(cause) => ready.failCause(cause)
            case _ => ZIO.unit
          }.fork
          port <- ready.await
          _ <- ZIO.logInfo(s"Additional application server started on port $port")
        yield fiber

      _ <- ZIO.foreachDiscard(additionalFiber)(fiber => scope.addFinalizer(fiber.interrupt.unit))

      mutualTlsMounted <- mountedMutualTlsRoutes.provideEnvironment(appDependencies)
      mutualTlsSurface <- mutualTlsServerConfig.provideEnvironment(appDependencies)
        .map(config => mutualTlsMounted.zip(config))

      mutualTlsFiber <- ZIO.foreach(mutualTlsSurface): (routes, config) =>
        for
          ready <- Promise.make[Throwable, Int]
          fiber <- {
            for
              port <- Server.install {
                Observability.handleErrors(routes) @@
                  Observability.middleware @@
                  SecurityHeaders.tlsMiddleware
              }
              _ <- ready.succeed(port)
              _ <- ZIO.never
            yield ()
          }.provide(
            ZLayer.succeedEnvironment(appDependencies),
            Server.live,
            ZLayer.succeed(config),
            ZLayer.succeed(tracing),
            ZLayer.succeed(envName),
          ).onExit {
            case Exit.Failure(cause) => ready.failCause(cause)
            case _ => ZIO.unit
          }.fork
          port <- ready.await
          _ <- ZIO.logInfo(s"Mutual TLS application server started on port $port")
        yield fiber

      _ <- ZIO.foreachDiscard(mutualTlsFiber)(fiber => scope.addFinalizer(fiber.interrupt.unit))

      _ <- {
        for
          _ <- ZIO.logInfo("Starting application server")

          admission <- ZIO.foreach(admissionTiers): tiers =>
            for
              admission <- InboundAdmission.make(InboundAdmissionSettings.fromEnv)
              _ <- ZIO.logInfo(s"inbound admission: ${admission.current}")
              _ <- admission.sample.forkIn(scope)
              _ <- ZIO.foreachDiscard(overloadPolicy)(source =>
                OverloadPolicyApplier
                  .run(source.provideEnvironment(appDependencies), admission, guard, admission.current, baseOutbound)
                  .forkIn(scope),
              )
            yield (admission, tiers)
          port <- Server.install {
            val served = Observability.handleErrors(mainRoutes) @@
              Observability.middleware @@
              SecurityHeaders.middleware
            // outermost: a refused request costs no span and no log line
            admission.fold(served)((adm, tiers) => served @@ adm.middleware(tiers))
          }
          _ <- ZIO.logInfo(s"Application server is started and ready to use on $port")
          // Warmup.run's fiber can still be running past its own budget -- that is the point,
          // not a bug (see Warmup.run's scaladoc) -- so it has to be handed to this scope's
          // finalizers exactly like `fibers`/`additionalFiber`/`mutualTlsFiber` above, or it
          // outlives `dependencies` and leaks work into a closed pool across a restart.
          _ <- ZIO.when(warmupEnabled) {
            Warmup.run(warmup, warmupBudget).flatMap { warmupFiber =>
              scope.addFinalizer(warmupFiber.interrupt.unit)
            }
          }
          // Here, inside the `provide` of the server and not in `scope`: on SIGTERM this block is interrupted first, and only then is
          // the server's layer released, which is what stops it accepting and waits for the requests in flight. A finalizer of
          // `scope` would run after all of that, so /readiness would answer 503 once the port is already closed and the shared
          // budget would start late by whatever the server waited.
          _ <- VersolaApp.serveUntilShutdown(readinessService)
        yield ()
      }.provide(
        ZLayer.succeedEnvironment(appDependencies),
        Server.live,
        ZLayer.succeed(serverConfig),
        ZLayer.succeed(tracing),
        ZLayer.succeed(envName),
      )
    yield ()
  }
    .catchAll { (ex: Throwable) =>
      ZIO.logErrorCause("Could not start application", Cause.fail(ex)) *>
        armShutdownWatchdog *> ZIO.fail(ex)
    }
    .catchAllDefect { ex =>
      ZIO.logErrorCause("Could not start application", Cause.die(ex)) *>
        armShutdownWatchdog *> ZIO.die(ex)
    }

  /** How long `ZIOApp`'s shutdown hook waits for the runtime to drain on SIGTERM before giving up.
    *
    * ZIO's default is `Duration.Infinity`, which turns any wedged finalizer (a pool draining a dead
    * socket, an OTel exporter flushing to an unreachable collector) into a container that never
    * stops. A finite value bounds that: the hook logs a warning and returns, and the JVM finishes
    * exiting.
    */
  override def gracefulShutdownTimeout: Duration = VersolaApp.GracefulShutdownTimeout

  /** Deadline for the failed-startup path, which `gracefulShutdownTimeout` does not cover. */
  protected def startupFailureShutdownTimeout: Duration = 20.seconds

  /** Arms a hard deadline on the shutdown that follows a failed startup.
    *
    * Startup failures re-fail rather than terminating the JVM directly, so that `ZIOApp` unwinds
    * the scope and finalizers actually run - the Hikari pool gets closed, spans get flushed - and
    * so that the exit code is `ZIOApp`'s own. Terminating in place (`System.exit`, `halt`, or
    * `ZIOApp.exit`) skips all of that.
    *
    * The risk of unwinding is that a finalizer hangs. Nothing bounds it on this path:
    * `gracefulShutdownTimeout` guards only the shutdown *hook*, and the JVM would not exit anyway
    * because the diagnostics server forked above holds non-daemon Netty threads. The container
    * would then never exit, `restart: unless-stopped` would never fire, and /readiness would stay
    * false forever (see deploy.md 6.5).
    *
    * So: a plain daemon JVM thread that halts once the deadline passes. Not a forked fiber - the
    * shutdown being guarded is precisely what interrupts fibers, so a fiber watchdog would be
    * killed by the thing it is watching. Daemon, so a shutdown that completes in time simply takes
    * it down with the JVM and the halt never happens.
    */
  private def armShutdownWatchdog: UIO[Unit] =
    ZIO.succeed:
      val timeout = startupFailureShutdownTimeout
      val watchdog = new Thread(
        () =>
          try Thread.sleep(timeout.toMillis)
          catch case _: InterruptedException => ()

          java.lang.System.err.println(
            s"Shutdown after failed startup did not complete within ${timeout.render}; halting.",
          )
          java.lang.Runtime.getRuntime.halt(1)
        ,
        s"$serviceName-shutdown-watchdog",
      )
      watchdog.setDaemon(true)
      watchdog.start()

  def parseConfig[A: {DeriveConfig, Tag}]: ZLayer[ConfigProvider, Config.Error, A] =
    ZLayer:
      ZIO.serviceWithZIO[ConfigProvider](_.load(deriveConfig[A]))

  private def serviceRoutes(
      readinessService: ReadinessService,
  ): Routes[MetricsService, Nothing] =
    Routes(
      Method.GET / "metrics" -> handler { (_: Request) =>
        ZIO.serviceWithZIO[MetricsService](_.get.map(Response.text(_)))
      },
      Method.GET / "liveness" -> handler { (_: Request) => Response.status(Status.Ok) },
      Method.GET / "readiness" -> handler { (_: Request) =>
        readinessService.isReady.map:
          case true => Response.status(Status.Ok)
          case false => Response.status(Status.ServiceUnavailable)
      },
    )

object VersolaApp:
  /** What [[VersolaApp.gracefulShutdownTimeout]] is, for what has to fit inside it. */
  val GracefulShutdownTimeout: Duration = 15.seconds

  /** How long the application server waits for its in-flight requests once a shutdown has begun (zio-http's own default is 10 s,
    * which left the drains of [[ShutdownBudget]] with 3 s of the hook). It comes out of the shared budget: the clock is started
    * before the server stops, so the drains get what is left of [[ShutdownBudget.Total]]. With the database down, requests held by
    * the pool are what this waits for, and it is the whole of it.
    */
  val ServerDrainTimeout: Duration = 5.seconds

  /** The same for the diagnostics, internal and mutual-TLS servers: probes, metrics and short requests. They are stopped after the
    * drains, so their wait is not in the budget; with the writer's stop wait it is what [[ShutdownBudget.Margin]] is left for.
    */
  val SecondaryServerDrainTimeout: Duration = 250.millis

  /** Marks the service ready and holds the calling fiber until the shutdown interrupts it; then, before anything this fiber's
    * scope releases (the server is one such thing), takes the service out of rotation and starts [[ShutdownBudget]]. `setReady` is
    * the acquire, so a start that failed before reaching it never runs the release.
    */
  private[http] def serveUntilShutdown(readiness: ReadinessService): UIO[Nothing] =
    ZIO.scoped:
      ZIO.acquireRelease(readiness.setReady)(_ => readiness.setNotReady *> ShutdownBudget.begin) *> ZIO.never

  private def envName: ZLayer[ConfigProvider, Config.Error, EnvName] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](_.load(Config.string("env"))).map(EnvName.parse)

  private def configProvider: TaskLayer[ConfigProvider] =
    ZLayer.fromZIO:
      for
        configString <- System.env("ENV_CONFIG").flatMap:
          case Some(envConfig) => ZIO.succeed(envConfig)
          case None =>
            for
              path <- System.property("env.path")
                .someOrFail(RuntimeException("Neither 'ENV_CONFIG' env var nor 'env.path' property is set"))
              absolutePath <- ZIO.attempt(java.nio.file.Paths.get(path).toAbsolutePath.toString.replace('\\', '/'))
            yield s"""include required(file("$absolutePath"))"""

        cp <- ConfigProvider.fromTypesafeConfigZIO(ConfigFactory.parseString(configString).resolve()).map(_.kebabCase)
      yield cp

  private def jsonLoggerLayer(serviceName: String): ZLayer[LogFormats & ConfigProvider, Config.Error, Unit] =
    zio.Runtime.removeDefaultLoggers >>> ZLayer {
      import LogFormat.*
      for
        formats <- ZIO.service[LogFormats]
        env <- ZIO.serviceWithZIO[ConfigProvider](_.load(Config.string("env")))
        config = ConsoleLoggerConfig.default.copy(
          filter = LogFilter.LogLevelByNameConfig(Observability.minLogLevel),
          format =
            List(
              label("timestamp", timestamp.fixed(32)),
              label("system", text(serviceName)),
              label("env", text(env)),
              label("level", level),
              label("thread", fiberId),
              label("message", quoted(line)) +
                (space + label("stack_trace", cause)).filter(LogFilter.causeNonEmpty),
              label("span_id", formats.spanId),
              label("trace_id", formats.traceId),
              logAnnotation(Observability.receiveHttp),
              logAnnotation(Observability.sendHttp),
              logAnnotation(Observability.auth),
              logAnnotation(Observability.error),
              logAnnotation(Observability.antifraud),
              label("logger", LoggerNameExtractor.loggerNameAnnotationOrTrace.toLogFormat()),
            ).reduce(_ |-| _),
        )
      yield zio.logging.consoleJsonLogger(config) >+> Slf4jBridge.initialize
    }.flatten

  /** The JVM's own runtime metrics -- process CPU, heap and non-heap pools, GC, threads, class
    * loading, buffer pools -- published on `/metrics` alongside the application's.
    *
    * Without this the endpoint carries application counters only, so the cost of serving a
    * request is observable in a way the process serving it never is: no CPU, no heap, no GC.
    * Everything that wants those falls back to the container runtime's view (cAdvisor), which
    * knows the cgroup but not the process inside it, and cannot answer heap at all -- so "is the
    * heap the reason RSS sits where it does" has no answer at the moment it is asked, which is
    * what #430's heap ceilings were being chosen against.
    *
    * `liveV2` rather than `live`: the v2 naming is the one matching Prometheus' conventions
    * (`jvm_memory_used_bytes`, not `jvm_memory_bytes_used`), which is what off-the-shelf JVM
    * dashboards and the sizing campaign's queries select by. [[JvmRuntimeMetricsSpec]] pins the
    * names, since swapping the two compiles and serves a populated `/metrics` either way.
    *
    * Sampled on `JvmMetricsSchedule.default` rather than per scrape, so scraping cannot make the
    * process walk its own memory pools.
    */
  private[http] val jvmRuntimeMetrics: ZLayer[Any, Throwable, Reloadable[BufferPools]] =
    JvmMetricsSchedule.default >>> DefaultJvmMetrics.liveV2

  private val prometheusMetricsService: ZLayer[MetricsConfig, Throwable, MetricsService] =
    // Composed into the chain, not added to the `provide` below: this layer's value is the
    // daemon fibers it starts, so nothing depends on it by type and a flat list lets ZIO prune
    // it -- silently, leaving an endpoint that still looks populated.
    (publisherLayer >+> prometheusLayer >+> jvmRuntimeMetrics) >+> ZLayer.fromZIO:
      ZIO.serviceWith[PrometheusPublisher]: publisher =>
        new MetricsService {
          override def get: UIO[String] = publisher.get
        }

  private def openTelemetryLayer(serviceName: String): RLayer[ContextStorage & EnvName & ConfigProvider, api.OpenTelemetry & Tracing] =
    ZLayer.fromZIO {
      for
        envName <- ZIO.service[EnvName]
        exporter <- ZIO.serviceWithZIO[ConfigProvider](_.load(Config.Optional(Config.string("otel-exporter"))))
        resource = exporter.fold(Resource.empty())(_ =>
          Resource.create(
            Attributes.of(
              ServiceAttributes.SERVICE_NAME,
              s"$serviceName-$envName",
            ),
          ),
        )

        otel = OpenTelemetry.custom(
          for {
            spanExporter <- exporter match
              case None =>
                ZIO.succeed(NoopSpanExporter)
              case Some(edp) =>
                ZIO.fromAutoCloseable:
                  ZIO.succeed:
                    OtlpGrpcSpanExporter.builder()
                      .setEndpoint(edp)
                      .build()

            spanProcessor <- ZIO.fromAutoCloseable:
              ZIO.succeed:
                BatchSpanProcessor.builder(spanExporter).build()

            tracerProvider = SdkTracerProvider
              .builder()
              .setResource(resource)
              .addSpanProcessor(spanProcessor)
              .build()

            openTelemetry <- ZIO.fromAutoCloseable(
              ZIO.succeed(
                OpenTelemetrySdk
                  .builder()
                  .setTracerProvider(tracerProvider)
                  .setPropagators(ContextPropagators.create(W3CTraceContextPropagator.getInstance()))
                  .build,
              ),
            )
          } yield openTelemetry,
        )
      yield otel
    }.flatten >+> OpenTelemetry.tracing(
      instrumentationScopeName = "versola.http",
      instrumentationVersion = None,
    ) ++ ZLayer.service[api.OpenTelemetry]

  private object NoopSpanExporter extends io.opentelemetry.sdk.trace.`export`.SpanExporter:
    override def `export`(spans: java.util.Collection[io.opentelemetry.sdk.trace.data.SpanData]) =
      io.opentelemetry.sdk.common.CompletableResultCode.ofSuccess()

    override def flush() =
      io.opentelemetry.sdk.common.CompletableResultCode.ofSuccess()

    override def shutdown() =
      io.opentelemetry.sdk.common.CompletableResultCode.ofSuccess()
