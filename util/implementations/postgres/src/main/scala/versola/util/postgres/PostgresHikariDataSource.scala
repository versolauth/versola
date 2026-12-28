package versola.util.postgres

import com.augustnagro.magnum.magzio.TransactorZIO
import com.zaxxer.hikari.{HikariConfig, HikariDataSource}
import org.flywaydb.core.Flyway
import versola.util.EnvName
import zio.*
import zio.config.magnolia.deriveConfig

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import java.util.Properties
import java.util.concurrent.locks.ReentrantLock

object PostgresHikariDataSource:
  /** @param configPath
    *   where this pool's `PostgresConfig` lives in the config file, as nested block names.
    *   Defaults to the top-level `postgres { }` block every service uses. A process that talks
    *   to more than one database needs one pool per database and therefore one block per pool:
    *   `loadgen` has its own bookkeeping store (`store { postgres { } }`) *and*, in its seeder
    *   role, the system under test's database -- two different hosts, users and pool sizes that
    *   a single `postgres { }` block cannot express.
    */
  def transactor(
      serviceName: Option[String],
      migrate: Boolean,
      validateOnMigrate: Boolean = true,
      migrationLocations: Option[Seq[String]] = None,
      configPath: Seq[String] = Seq("postgres"),
  ): ZLayer[Scope & ConfigProvider & EnvName, Throwable, TransactorZIO & HikariDataSource & PostgresConfig] =
    ZLayer.scopedEnvironment[Scope & ConfigProvider & EnvName]:
      for
        provider <- ZIO.service[ConfigProvider]
        config <- provider.load(nestedConfig(configPath))
        // A prod deployment refuses an unverified database connection instead of only warning.
        prod <- ZIO.serviceWith[EnvName](_.isProd)
        dataSource <- layer(serviceName, migrate, validateOnMigrate, migrationLocations, requireVerifiedTls = prod)
          .build.provideSomeEnvironment[Scope](_ ++ ZEnvironment(config))
      yield dataSource ++ ZEnvironment(config)
    >+> TransactorZIO.layer

  /** `Config.Nested` applied right-to-left, so `Seq("store", "postgres")` reads
    * `store.postgres`. An empty path reads a `PostgresConfig` at the root of the file, which no
    * caller wants today but is the only sensible reading of "no enclosing blocks".
    */
  private[postgres] def nestedConfig(configPath: Seq[String]): Config[PostgresConfig] =
    configPath.foldRight(deriveConfig[PostgresConfig])((name, inner) => Config.Nested(name, inner))

  /** Create a HikariDataSource layer with optional Flyway migration.
    *
    * @param migrate
    *   Whether to apply Flyway migrations on startup. When false, the schema is *validated* against
    *   this build's migrations instead of being left unchecked -- see the comment on that branch
    *   below for why "false" doesn't mean "skip Flyway entirely".
    * @param validateOnMigrate
    *   Whether to validate migrations on migrate. Should be true in production, false in tests/development
    * @param migrationLocations
    *   Where to find this schema's migrations. Defaults to auto-detecting a single
    *   `<service>/implementations/postgres/migrations` directory under the working directory (see
    *   `detectMigrationDirectories`) -- correct for auth/central/edge's own images, which each bundle
    *   only their own migrations. Callers that bundle more than one service's migrations in the same
    *   classpath/filesystem (versola-tools' migrate-tool, which ships all three so it can migrate
    *   every schema from one image) MUST pass this explicitly -- auto-detection would otherwise find
    *   all of them and hand Flyway a mix of unrelated schemas' migrations, exactly the bug diagnosed
    *   in the CI e2e OOM investigation (`sbt test` from the repo root picking up all three services'
    *   migrations directories together against one shared schema).
    * @param requireVerifiedTls
    *   Refuse to start when `url` or `notifications-url` does not verify the database's certificate
    *   (see [[PostgresTls]]) instead of only logging a warning. `transactor` sets it in prod.
    * @return
    *   A ZLayer that provides HikariDataSource
    */
  def layer(
      serviceName: Option[String],
      migrate: Boolean,
      validateOnMigrate: Boolean = true,
      migrationLocations: Option[Seq[String]] = None,
      requireVerifiedTls: Boolean = false,
  ): ZLayer[Scope & PostgresConfig, Throwable, HikariDataSource] =
    ZLayer:
      ZIO.acquireRelease(
        for
          postgres <- ZIO.service[PostgresConfig]
          _ <- ZIO.fromEither(validate(postgres)).mapError(msg => new IllegalArgumentException(msg))
          tlsWeaknesses = (postgres.url :: postgres.notificationsUrl.toList).distinct
            .flatMap(url => PostgresTls.weakness(url).map(reason => s"${redact(url)}: $reason"))
          _ <-
            if tlsWeaknesses.isEmpty then ZIO.unit
            else if requireVerifiedTls then
              ZIO.fail(IllegalStateException(s"Refusing to start in prod with unverified Postgres TLS (${tlsWeaknesses.mkString("; ")})"))
            else ZIO.foreachDiscard(tlsWeaknesses)(weakness => ZIO.logWarning(s"Postgres TLS is not verified, $weakness"))
          _ <- ZIO.logInfo("Acquiring HikariDataSource...")
          // Built here, and not beside the publishing fiber below, because HikariCP's tracker and
          // that fiber are the two ends of one accumulator: the tracker has to be installed on the
          // HikariConfig, which is gone by the time there is a HikariDataSource to poll.
          poolMetrics = postgres.poolMetricsInterval.map(_ -> ConnectionWaitBuckets(DbMetrics.connectionWaitBoundaries.values))
          dataSource = HikariDataSource(poolConfig(postgres, serviceName, poolMetrics.map(_._2)))
          _ <- ZIO.attemptBlocking:
            val locations = migrationLocations.getOrElse(detectMigrationDirectories())

            val flyway = Flyway.configure()
              .locations(locations*)
              .dataSource(dataSource)
              .ignoreMigrationPatterns("*:missing", "*:future")
              .outOfOrder(true)
              .cleanDisabled(true)
              .validateMigrationNaming(false)
              .validateOnMigrate(validateOnMigrate)
              .load()

            // migrate = false does NOT mean "don't touch Flyway" -- it means "someone else is
            // responsible for applying migrations" (`versola migrate`, which runs migrate-tool
            // against each schema independently -- see versola-tools' entrypoint.sh and the
            // RUN_MIGRATIONS: "false" that versola-cli's compose fragments set on every service).
            // Leaving it entirely unchecked in that case meant a skipped migrate step was
            // invisible: the service started fine, passed its readiness check, and only failed
            // later, at the first query against a table that was never created -- in production,
            // on real traffic, long after the deploy looked successful.
            //
            // validate() closes that: a schema this build has migrations for but the database
            // hasn't had applied fails here, at startup, with Flyway naming the exact migration.
            // It deliberately does NOT fail the reverse case (database ahead of this build, e.g.
            // deploying an older version back out) -- both flavors of "database ahead" are
            // explicitly ignored above:
            //
            //   - `*:missing`: a migration this build doesn't have a script for at all (its
            //     history-table row can't be resolved against `locations` above).
            //   - `*:future`: a migration this build DOES have a script for, but whose version is
            //     higher than the highest one Flyway resolved locally (the ordinary case for a
            //     rollback -- the newer build's migrations are still on disk in the older build's
            //     source tree too, just numbered past what this checkout knows about).
            //
            // Flyway ignores `*:future` by default, but passing `ignoreMigrationPatterns` at all
            // REPLACES that default outright rather than adding to it -- an earlier version of
            // this only listed `*:missing`, which silently dropped the `*:future` ignore and made
            // every rollback deploy fail validate() the moment a newer build's migration had been
            // applied (flagged in review).
            if migrate then flyway.migrate() else flyway.validate()
        yield (dataSource, poolMetrics),
      )((dataSource, _) => ZIO.attemptBlocking(dataSource.close()).orDie)
        .flatMap: (dataSource, poolMetrics) =>
          ZIO
            .foreachDiscard(poolMetrics.toList): (interval, buckets) =>
              PoolMetrics.publishing(dataSource, buckets, interval)
            .as(dataSource)

  /** The pool as HikariCP is asked for it: `tracked` are the buckets its acquisition times go to, when the pool publishes metrics. */
  private[postgres] def poolConfig(postgres: PostgresConfig, serviceName: Option[String], tracked: Option[ConnectionWaitBuckets]): HikariConfig =
    val config = HikariConfig()
    config.setDriverClassName("org.postgresql.Driver")
    config.setJdbcUrl(postgres.url)
    config.setUsername(postgres.user)
    // Secret is an opaque Array[Byte] newtype (kept out of toString/logging); HikariConfig
    // needs a plain String, so it's decoded back here at the point of use only.
    config.setPassword(new String(postgres.password, StandardCharsets.UTF_8))
    // Hands pgjdbc `sslmode=verify-full` (and `sslrootcert`), and the bounds on a silent connection, unless the URL sets its own.
    config.setDataSourceProperties(driverProperties(postgres))
    // The other end of the same failure: a session whose client went silent inside a transaction keeps its row locks until
    // the database ends it. Set for the session, by the pool, so that it holds whatever the database's own default is.
    config.setConnectionInitSql(s"SET idle_in_transaction_session_timeout = ${IdleInTransactionTimeout.toMillis}")
    config.setMaximumPoolSize(postgres.maximumPoolSize)
    config.setMinimumIdle(postgres.minimumIdle)
    config.setConnectionTimeout(postgres.connectionTimeout.toMillis)
    config.setMaxLifetime(postgres.maxLifetime.toMillis)
    config.setLeakDetectionThreshold(postgres.leakDetectionThreshold.toMillis)
    tracked.foreach(buckets => config.setMetricsTrackerFactory(PoolMetrics.trackerFactory(buckets)))
    // poolName aids diagnostics; taken from the caller-provided service name. It is also the
    // `pool_name` label of the pool metrics, which is what distinguishes the two pools a
    // multi-database process holds -- HikariCP's own "HikariPool-N" fallback numbers them in
    // construction order, so leaving it unset makes those two series swap identities across
    // a restart.
    serviceName.foreach(config.setPoolName)
    config

  /** What a connection of the pool waits for an answer of the database when `socket-timeout` is not set. Above every statement the
    * services run in a request or a background pass; a process with longer statements (a seeder, a migration run through the pool)
    * sets its own. */
  val DefaultSocketTimeout: Duration = 2.minutes

  /** How long a session of the pool may sit inside a transaction without a statement before the database ends it and frees what it
    * locked. A transaction here is statements one after another with no wait on anything else in between, so a session that is idle
    * this long has lost its client. */
  val IdleInTransactionTimeout: Duration = 60.seconds

  /** The driver properties of a pooled connection: the TLS policy ([[PostgresTls]]), and what bounds a connection that went silent.
    * `tcpKeepAlive` lets the operating system notice a peer that is gone while the connection is idle; `socketTimeout` bounds the wait
    * for an answer, which keep-alive does not (unanswered data is retransmitted for many minutes first). A value in the URL wins. */
  private[postgres] def driverProperties(postgres: PostgresConfig): Properties =
    val properties = PostgresTls.properties(postgres.url, postgres.sslRootCert)
    val inUrl = PostgresTls.parameters(postgres.url)
    if !inUrl.contains("tcpKeepAlive") then properties.setProperty("tcpKeepAlive", "true")
    if !inUrl.contains("socketTimeout") then
      properties.setProperty("socketTimeout", postgres.socketTimeout.getOrElse(DefaultSocketTimeout).toSeconds.toString)
    properties

  /** Validates pool-tuning values before they reach HikariCP.
    *
    * HikariCP silently corrects (or, for `maximumPoolSize`, throws with a terse message on) several
    * out-of-range values instead of failing clearly, which makes a config typo hard to diagnose. We
    * validate upfront so a bad `postgres { }` block fails fast with an actionable error.
    *
    * Thresholds mirror HikariCP's own documented minimums.
    */
  private[postgres] def validate(postgres: PostgresConfig): Either[String, Unit] =
    val errors = List(
      Option.when(postgres.maximumPoolSize <= 0):
        s"maximum-pool-size must be > 0, got ${postgres.maximumPoolSize}"
      ,
      Option.when(postgres.minimumIdle < 0):
        s"minimum-idle must be >= 0, got ${postgres.minimumIdle}"
      ,
      Option.when(postgres.minimumIdle > postgres.maximumPoolSize):
        s"minimum-idle (${postgres.minimumIdle}) must be <= maximum-pool-size (${postgres.maximumPoolSize})"
      ,
      Option.when(postgres.connectionTimeout.toMillis < 250):
        s"connection-timeout must be >= 250ms, got ${postgres.connectionTimeout}"
      ,
      Option.when(postgres.maxLifetime.toMillis != 0 && postgres.maxLifetime.toMillis < 30000):
        s"max-lifetime must be 0 (disabled) or >= 30 seconds, got ${postgres.maxLifetime}"
      ,
      Option.when(postgres.sslRootCert.exists(_.isBlank)):
        "ssl-root-cert must be a file path when set, or absent to use the JVM trust store"
      ,
      Option.when(postgres.notificationsUrl.exists(_.isBlank)):
        "notifications-url must be a JDBC URL when set, or absent to reuse url"
      ,
      Option.when(postgres.leakDetectionThreshold.toMillis < 0):
        s"leak-detection-threshold must be >= 0, got ${postgres.leakDetectionThreshold}"
      ,
      Option.when(postgres.leakDetectionThreshold.toMillis > 0 && postgres.leakDetectionThreshold.toMillis < 2000):
        s"leak-detection-threshold must be 0 (disabled) or >= 2 seconds, got ${postgres.leakDetectionThreshold} " +
          "(HikariCP silently disables values in between instead of failing)"
      ,
      Option.when(
        postgres.leakDetectionThreshold.toMillis > 0 &&
          postgres.maxLifetime.toMillis > 0 &&
          postgres.leakDetectionThreshold.toMillis > postgres.maxLifetime.toMillis,
      ):
        s"leak-detection-threshold (${postgres.leakDetectionThreshold}) must not exceed max-lifetime " +
          s"(${postgres.maxLifetime}) when max-lifetime > 0 (HikariCP silently disables it otherwise)"
      ,
      // pgjdbc counts whole seconds, and 0 is "no bound": a value in between would silently become one of the two.
      Option.when(postgres.socketTimeout.exists(timeout => timeout.toMillis != 0 && timeout.toMillis < 1000)):
        s"socket-timeout must be 0 (no bound) or >= 1 second when set, got ${postgres.socketTimeout.get}"
      ,
      // Not a HikariCP minimum -- this one is ours. A sub-second interval buys nothing (the gauges
      // are levels, read at a resolution no Prometheus scrape can see) and costs a wakeup per pool
      // per interval in every service on this pool, which is the overhead the metrics were made
      // opt-in to avoid in the first place.
      Option.when(postgres.poolMetricsInterval.exists(_.toMillis < 1000)):
        s"pool-metrics-interval must be >= 1 second when set, got ${postgres.poolMetricsInterval.get}",
    ).flatten

    if errors.isEmpty then Right(())
    else Left(s"Invalid postgres pool config: ${errors.mkString("; ")}")

  /** Host only: a JDBC URL may carry credentials in its query string. */
  private def redact(url: String): String = url.takeWhile(_ != '?')

  private def detectMigrationDirectories(): List[String] =
    import java.nio.file.{Files, Path, Paths}
    import scala.jdk.CollectionConverters.*

    def name(path: Path): Option[String] = Option(path.getFileName).map(_.toString)

    val root = new java.io.File(".").getCanonicalFile.toPath
    Files.walk(root, 4)
      .iterator()
      .asScala
      // By path components, not a string suffix: on Windows the separator is `\`, and a suffix
      // check found nothing there -- Flyway then ran with no locations and every repository
      // spec failed on a missing table. The walk yields `root` itself first, whose file name is
      // null when the working directory is a filesystem root, hence the `Option`s.
      .filter(path => name(path).contains("migrations") && Option(path.getParent).flatMap(name).contains("postgres"))
      .map { path =>
        s"filesystem:./${root.relativize(path).toString.replace('\\', '/')}"
      }
      .toList
