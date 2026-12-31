package versola.util.postgres

import versola.util.Secret
import zio.*
import zio.config.magnolia.deriveConfig
import zio.config.typesafe.TypesafeConfigProvider
import zio.prelude.EqualOps
import zio.test.*

/** Pure config-parsing and pool-validation tests (no database required).
  *
  * Parsing mirrors production wiring: a kebab-case [[zio.ConfigProvider]] over a HOCON
  * `postgres { }` block, loaded via `deriveConfig[PostgresConfig]`.
  */
object PostgresConfigSpec extends ZIOSpecDefault:

  private val postgresConfig =
    Config.Nested("postgres", deriveConfig[PostgresConfig])

  private val fullHocon =
    """postgres {
      |  url = "jdbc:postgresql://localhost:5432/auth"
      |  user = "dev"
      |  password = "1234"
      |  maximum-pool-size = 15
      |  minimum-idle = 15
      |  connection-timeout = "30 seconds"
      |  max-lifetime = "30 minutes"
      |  leak-detection-threshold = "0 seconds"
      |}""".stripMargin

  private val nestedHocon =
    s"""store {
       |${fullHocon.linesIterator.map("  " + _).mkString("\n")}
       |}""".stripMargin

  private val validConfig = PostgresConfig(
    url = "jdbc:postgresql://localhost:5432/auth",
    notificationsUrl = None,
    sslRootCert = None,
    user = "dev",
    password = Secret.fromString("1234"),
    maximumPoolSize = 10,
    minimumIdle = 10,
    connectionTimeout = 30.seconds,
    maxLifetime = 30.minutes,
    leakDetectionThreshold = Duration.Zero,
    socketTimeout = None,
    poolMetricsInterval = None,
  )

  def spec = suite("PostgresConfig")(
    suite("parsing")(
      test("parses all pool-tuning fields from a kebab-case HOCON block") {
        for config <- TypesafeConfigProvider.fromHoconString(fullHocon).kebabCase.load(postgresConfig)
        yield assertTrue(
          config.url == "jdbc:postgresql://localhost:5432/auth",
          config.user == "dev",
          config.password === Secret.fromString("1234"),
          config.maximumPoolSize == 15,
          config.minimumIdle == 15,
          config.connectionTimeout == 30.seconds,
          config.maxLifetime == 30.minutes,
          config.leakDetectionThreshold == Duration.Zero,
        )
      },
      test("fails when a required tuning field is missing (no defaults)") {
        val incompleteHocon =
          """postgres {
            |  url = "jdbc:postgresql://localhost:5432/auth"
            |  user = "dev"
            |  password = "1234"
            |}""".stripMargin
        for result <- TypesafeConfigProvider.fromHoconString(incompleteHocon).kebabCase.load(postgresConfig).exit
        yield assertTrue(result.isFailure)
      },
      test("reads the same block from a nested path, for a process with more than one pool") {
        for config <- TypesafeConfigProvider
            .fromHoconString(nestedHocon)
            .kebabCase
            .load(PostgresHikariDataSource.nestedConfig(Seq("store", "postgres")))
        yield assertTrue(
          config.url == "jdbc:postgresql://localhost:5432/auth",
          config.maximumPoolSize == 15,
        )
      },
      test("does not find a nested block at the default top-level path") {
        for result <- TypesafeConfigProvider.fromHoconString(nestedHocon).kebabCase.load(postgresConfig).exit
        yield assertTrue(result.isFailure)
      },
      test("leaves pool metrics off when pool-metrics-interval is absent") {
        for config <- TypesafeConfigProvider.fromHoconString(fullHocon).kebabCase.load(postgresConfig)
        yield assertTrue(config.poolMetricsInterval.isEmpty)
      },
      test("reads pool-metrics-interval when the block opts in") {
        val withPoolMetrics =
          fullHocon.stripSuffix("}") ++
            """|  pool-metrics-interval = "10 seconds"
               |}""".stripMargin
        for config <- TypesafeConfigProvider.fromHoconString(withPoolMetrics).kebabCase.load(postgresConfig)
        yield assertTrue(config.poolMetricsInterval.contains(10.seconds))
      },
      test("leaves socket-timeout to the default when it is absent, and reads it when set") {
        val withSocketTimeout =
          fullHocon.stripSuffix("}") ++
            """|  socket-timeout = "45 seconds"
               |}""".stripMargin
        for
          absent <- TypesafeConfigProvider.fromHoconString(fullHocon).kebabCase.load(postgresConfig)
          set <- TypesafeConfigProvider.fromHoconString(withSocketTimeout).kebabCase.load(postgresConfig)
        yield assertTrue(absent.socketTimeout.isEmpty, set.socketTimeout.contains(45.seconds))
      },
      test("does not leak the raw password through toString (regression for #64)") {
        for config <- TypesafeConfigProvider.fromHoconString(fullHocon).kebabCase.load(postgresConfig)
        yield assertTrue(!config.toString.contains("1234"))
      },
    ),
    suite("PostgresHikariDataSource.driverProperties")(
      test("a pooled connection keeps the TLS policy and is bounded: keep-alive on, the default socket timeout in seconds") {
        val properties = PostgresHikariDataSource.driverProperties(validConfig)
        assertTrue(
          properties.getProperty("sslmode") == PostgresTls.DefaultSslMode,
          properties.getProperty("tcpKeepAlive") == "true",
          properties.getProperty("socketTimeout") == PostgresHikariDataSource.DefaultSocketTimeout.toSeconds.toString,
        )
      },
      test("the configured socket timeout is used, and 0 turns the bound off") {
        def of(timeout: Duration) = PostgresHikariDataSource.driverProperties(validConfig.copy(socketTimeout = Some(timeout)))
        assertTrue(of(45.seconds).getProperty("socketTimeout") == "45", of(Duration.Zero).getProperty("socketTimeout") == "0")
      },
      test("what the URL sets is left to the URL") {
        val url = validConfig.url + "?socketTimeout=7&tcpKeepAlive=false"
        val properties = PostgresHikariDataSource.driverProperties(validConfig.copy(url = url, socketTimeout = Some(45.seconds)))
        assertTrue(!properties.containsKey("socketTimeout"), !properties.containsKey("tcpKeepAlive"))
      },
    ),
    suite("PostgresHikariDataSource.validate")(
      test("accepts a well-formed config") {
        assertTrue(PostgresHikariDataSource.validate(validConfig) == Right(()))
      },
      test("rejects maximumPoolSize <= 0") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(maximumPoolSize = 0)).isLeft)
      },
      test("rejects minimumIdle > maximumPoolSize") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(minimumIdle = 11)).isLeft)
      },
      test("rejects minimumIdle < 0") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(minimumIdle = -1)).isLeft)
      },
      test("rejects connectionTimeout below 250ms") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(connectionTimeout = 100.millis)).isLeft)
      },
      test("rejects maxLifetime between 0 (exclusive) and 30 seconds") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(maxLifetime = 5.seconds)).isLeft)
      },
      test("accepts maxLifetime == 0 (disabled)") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(maxLifetime = Duration.Zero)) == Right(()))
      },
      test("rejects negative leakDetectionThreshold") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(leakDetectionThreshold = (-1).seconds)).isLeft)
      },
      test("rejects leakDetectionThreshold between 0 (exclusive) and 2 seconds") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(leakDetectionThreshold = 1.second)).isLeft)
      },
      test("rejects leakDetectionThreshold greater than maxLifetime when maxLifetime > 0") {
        assertTrue(
          PostgresHikariDataSource
            .validate(validConfig.copy(maxLifetime = 30.seconds, leakDetectionThreshold = 60.seconds))
            .isLeft,
        )
      },
      test("accepts leakDetectionThreshold greater than maxLifetime when maxLifetime is disabled (0)") {
        assertTrue(
          PostgresHikariDataSource
            .validate(validConfig.copy(maxLifetime = Duration.Zero, leakDetectionThreshold = 60.seconds)) == Right(()),
        )
      },
      test("rejects a socketTimeout between 0 (exclusive) and 1 second, and accepts 0 and a second or more") {
        assertTrue(
          PostgresHikariDataSource.validate(validConfig.copy(socketTimeout = Some(500.millis))).isLeft,
          PostgresHikariDataSource.validate(validConfig.copy(socketTimeout = Some(Duration.Zero))) == Right(()),
          PostgresHikariDataSource.validate(validConfig.copy(socketTimeout = Some(1.second))) == Right(()),
        )
      },
      test("rejects a poolMetricsInterval below 1 second") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(poolMetricsInterval = Some(500.millis))).isLeft)
      },
      test("accepts a poolMetricsInterval of 1 second or more") {
        assertTrue(PostgresHikariDataSource.validate(validConfig.copy(poolMetricsInterval = Some(1.second))) == Right(()))
      },
    ),
  )
