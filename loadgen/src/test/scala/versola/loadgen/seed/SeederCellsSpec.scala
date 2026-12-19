package versola.loadgen.seed

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.loadgen.config.*
import versola.loadgen.model.Platform
import versola.loadgen.provision.CampaignBlueprint
import versola.loadgen.seed.SutSchema.SchemaOwner
import versola.loadgen.store.LoadgenPostgresSpec
import versola.util.{Argon2Config, IdentifierDirectory, RoutingKey, Secret, SecureRandom, SecurityService}
import zio.*
import zio.test.*

import java.sql.Connection
import java.util.UUID

/** Seeding a deployment with two cells (versolauth/versola#1080): two `auth` databases with auth's real migrations
  * and central's, as [[SeederSmokeSpec]] has one.
  *
  * What it holds the seeder to is what a cell and its edge will ask of a seeded user: that the user is in the
  * database of exactly one cell, that central's directory names that cell, and that a warm refresh token is the value
  * the cell itself would have issued -- found by the MAC of the routed string, in the cell the string names.
  *
  * What is not run here is the stack: that an edge sends the refresh to that cell and the cell accepts it is the
  * seeded run against a stand with two cells.
  */
object SeederCellsSpec extends ZIOSpecDefault:

  override def aspects = super.aspects ++ Chunk(TestAspect.sequential, TestAspect.withLiveClock)

  private def cellId(id: String): RoutingKey.CellId = RoutingKey.CellId.parse(id).fold(reason => throw AssertionError(reason), identity)

  private val east = cellId("eu-1")
  private val west = cellId("eu-2")

  private val population = PopulationConfig(
    target = 600L,
    classes = List(
      PopulationClassConfig("heavy", 0.15, 0.90, 4),
      PopulationClassConfig("regular", 0.45, 0.40, 2),
      PopulationClassConfig("light", 0.30, 0.10, 1),
      PopulationClassConfig("dormant", 0.10, 0.01, 1),
    ),
    platform = PlatformMixConfig(mobile = 0.88, web = 0.12),
    credentials = CredentialMixConfig(otp = 0.35, otpPassword = 0.40, passkey = 0.25),
    roles = RoleMixConfig(retailUser = 0.90, retailBasic = 0.10),
    cells = List(PopulationCellConfig(east, 0.6), PopulationCellConfig(west, 0.4)),
  )

  private val pepper: Secret.Bytes16 = Secret.Bytes16(Array.tabulate(16)(index => (index * 7 + 3).toByte))
  private val directorySecret: Secret.Bytes32 = Secret.Bytes32(Array.tabulate(32)(index => (index * 5 + 1).toByte))
  private val refreshTokensSecret: Secret.Bytes32 = Secret.Bytes32(Array.tabulate(32)(index => (index * 11 + 5).toByte))
  private val sessionsSecret: Secret.Bytes32 = Secret.Bytes32(Array.tabulate(32)(index => (index * 13 + 7).toByte))

  private val shardCount = 4

  private val unused = SutDatabaseConfig("unused-in-this-spec", "unused", Config.Secret("unused"))

  private val seedConfig = SeedConfig(
    auth = None,
    cells = List(SeedCellConfig(east, unused), SeedCellConfig(west, unused)),
    central = unused,
    tenantId = "default",
    passwordsSecret = pepper,
    directorySecret = directorySecret,
    shardCount = shardCount,
    hashParallelism = 4,
    batchSize = 200,
    warmSessions = None,
  )

  private val warmSessions = WarmSessionConfig(
    audience = List("http://mockapi-core.test:8110"),
    scope = List("openid", "offline_access"),
    refreshTokenTtl = 30.days,
    names = CampaignBlueprint.Names(None),
  )

  private case class Harness(
      services: SeedServices,
      store: TransactorZIO,
      cells: Map[RoutingKey.CellId, Connection],
      central: Connection,
      security: SecurityService,
  )

  private val harness: ZIO[Scope, Throwable, Harness] =
    for
      eastConfig <- SutDatabases.prepare("loadgen_sut_auth_cell1_test", SchemaOwner.Auth.migrationsDirectory)
      westConfig <- SutDatabases.prepare("loadgen_sut_auth_cell2_test", SchemaOwner.Auth.migrationsDirectory)
      centralConfig <- SutDatabases.prepare(SutDatabases.centralDatabase, SchemaOwner.Central.migrationsDirectory)
      eastConnection <- SutDatabases.connect(eastConfig)
      westConnection <- SutDatabases.connect(westConfig)
      central <- SutDatabases.connect(centralConfig)
      store <- LoadgenPostgresSpec.transactor.build.map(_.get[TransactorZIO])
      security <- (SecureRandom.live >>> SecurityService.live(Argon2Config(maxConcurrent = 4))).build.map(_.get[SecurityService])
      random <- SecureRandom.live.build.map(_.get[SecureRandom])
      cells = Map(east -> eastConnection, west -> westConnection)
      services = SeedServices(
        sut = SutWriter(
          auth = List(east, west).map(cell => SutWriter.CellSink(Some(cell), CopySink.OfConnection(cells(cell)))),
          central = CopySink.OfConnection(central),
          phonePrefix = PopulationConfig.DefaultPhonePrefix,
          directoryKey = IdentifierDirectory.deriveKey(directorySecret),
        ),
        store = CopySink.OfTransactor(store),
        hasher = BulkHasher(security, random, pepper, seedConfig.hashParallelism),
        minter = Some(
          BulkTokenMinter(
            security = security,
            secureRandom = random,
            refreshTokensSecret = refreshTokensSecret,
            sessionsSecret = sessionsSecret,
            parallelism = 4,
            dpop = None,
          ),
        ),
        storeQueries = StoreQueries(store),
      )
    yield Harness(services = services, store = store, cells = cells, central = central, security = security)

  private def truncate(harness: Harness): Task[Unit] =
    for
      _ <- harness.store.connect(sql"TRUNCATE TABLE vu_users".update.run()).unit
      _ <- harness.store.connect(sql"TRUNCATE TABLE vu_sessions".update.run()).unit
      _ <- ZIO.foreachDiscard(harness.cells.values): connection =>
        ZIO.foreachDiscard(List("user_passwords", "passkeys", "user_roles", "refresh_tokens", "users")): table =>
          SutDatabases.statement(connection, s"TRUNCATE TABLE $table CASCADE")
      _ <- SutDatabases.statement(harness.central, "TRUNCATE TABLE user_directory CASCADE")
    yield ()

  private def seedOnce(harness: Harness, plan: PopulationConfig = population): Task[Unit] =
    truncate(harness) *> Seeder.run(harness.services, plan, seedConfig, Some(warmSessions))

  private def rows[A](connection: Connection, query: String)(read: java.sql.ResultSet => A): Task[List[A]] =
    ZIO.attemptBlocking:
      val statement = connection.prepareStatement(query)
      try
        val result = statement.executeQuery()
        try
          val builder = List.newBuilder[A]
          while result.next() do builder += read(result)
          builder.result()
        finally result.close()
      finally statement.close()

  private def userIds(connection: Connection): Task[Set[UUID]] =
    rows(connection, "SELECT id FROM users")(_.getObject(1, classOf[UUID])).map(_.toSet)

  private def planned(plan: PopulationConfig, cell: RoutingKey.CellId): Set[UUID] =
    (1L to plan.target).filter(PopulationPlan.cellOf(plan, _).contains(cell)).map(PopulationPlan.sutUserIdOf).toSet

  def spec = suite("SeederCellsSpec")(
    test("each user is in the database of its cell and of no other, with its credentials") {
      ZIO.scoped:
        harness.flatMap: harness =>
          for
            _ <- seedOnce(harness)
            inEast <- userIds(harness.cells(east))
            inWest <- userIds(harness.cells(west))
            // every dependent row is in the database that has its user
            orphans <- ZIO.foreach(harness.cells.values.toList): connection =>
              rows(
                connection,
                """SELECT (SELECT count(*) FROM user_roles WHERE user_id NOT IN (SELECT id FROM users))
                     + (SELECT count(*) FROM user_passwords WHERE user_id NOT IN (SELECT id FROM users))
                     + (SELECT count(*) FROM passkeys WHERE user_id NOT IN (SELECT id FROM users))
                     + (SELECT count(*) FROM refresh_tokens WHERE user_id NOT IN (SELECT id FROM users))""",
              )(_.getLong(1)).map(_.head)
            roles <- ZIO.foreach(harness.cells.values.toList)(rows(_, "SELECT count(*) FROM user_roles")(_.getLong(1)).map(_.head))
          yield assertTrue(
            inEast == planned(population, east),
            inWest == planned(population, west),
            inEast.nonEmpty,
            inWest.nonEmpty,
            (inEast & inWest).isEmpty,
            inEast.size + inWest.size == population.target.toInt,
            orphans == List(0L, 0L),
            roles.sum == population.target,
          )
    },
    test("central's directory names the cell of every user") {
      ZIO.scoped:
        harness.flatMap: harness =>
          for
            _ <- seedOnce(harness)
            directory <- rows(harness.central, "SELECT user_id, cell_id FROM user_directory"): row =>
              row.getObject(1, classOf[UUID]) -> Option(row.getString(2))
            identifiers <- rows(harness.central, "SELECT count(*) FROM identifier_directory")(_.getLong(1)).map(_.head)
          yield assertTrue(
            directory.toMap == (planned(population, east).map(_ -> Option(east: String)) ++ planned(population, west).map(_ -> Option(west: String))).toMap,
            identifiers == population.target,
          )
    },
    // What auth does with a presented refresh token is `MAC(RefreshToken.parse(presented), refresh-tokens-secret)` and a
    // read by that id; what edge does is read the cell in front of it. Both are done here with the string a driver holds.
    test("a warm token is the one its cell would look up, and it names that cell") {
      ZIO.scoped:
        harness.flatMap: harness =>
          val mobile = (1L to population.target).filter(id => PopulationPlan.userOf(population, shardCount, id).platform == Platform.Mobile)
          for
            _ <- seedOnce(harness)
            sessions <- harness.store.connect(sql"SELECT user_id, refresh_token FROM vu_sessions".query[(Long, String)].run())
            checked <- ZIO.foreach(sessions): (id, presented) =>
              val home = PopulationPlan.cellOf(population, id)
              for
                keyed <- ZIO.fromEither(RoutingKey.Bytes.parse(presented)).mapError(AssertionError(_))
                mac <- harness.security.mac(Secret(keyed), refreshTokensSecret)
                found <- ZIO.foreach(List(east, west)): cell =>
                  ZIO.attemptBlocking:
                    val statement = harness.cells(cell).prepareStatement("SELECT user_id, public_session_id FROM refresh_tokens WHERE id = ?")
                    try
                      statement.setBytes(1, mac)
                      val result = statement.executeQuery()
                      try Option.when(result.next())((cell, result.getObject(1, classOf[UUID]), result.getString(2)))
                      finally result.close()
                    finally statement.close()
              yield (
                RoutingKey.decode(presented).toOption.flatMap(_.cell) == home,
                found.flatten.map((cell, user, _) => (Option(cell), user)) == List((home, PopulationPlan.sutUserIdOf(id))),
                found.flatten.forall((cell, _, sid) => RoutingKey.decode(sid).toOption.flatMap(_.cell).contains(cell)),
              )
          yield assertTrue(
            sessions.map(_._1).toSet == mobile.toSet,
            checked.forall(_._1),
            checked.forall(_._2),
            checked.forall(_._3),
          )
    },
    // The emulator's table is UNLOGGED: a crash empties it and the whole population is written again over a populated
    // SUT. Under shares that changed in between, an id may have been another cell's.
    test("a re-seed under other shares leaves every user in one cell, the one the new plan names") {
      ZIO.scoped:
        harness.flatMap: harness =>
          val moved = population.copy(cells = List(PopulationCellConfig(east, 0.2), PopulationCellConfig(west, 0.8)))
          for
            _ <- seedOnce(harness)
            _ <- harness.store.connect(sql"TRUNCATE TABLE vu_users".update.run()).unit
            _ <- Seeder.run(harness.services, moved, seedConfig, Some(warmSessions))
            inEast <- userIds(harness.cells(east))
            inWest <- userIds(harness.cells(west))
            directory <- rows(harness.central, "SELECT cell_id, count(*) FROM user_directory GROUP BY cell_id"): row =>
              row.getString(1) -> row.getLong(2)
            tokens <- ZIO.foreach(List(east, west)): cell =>
              rows(harness.cells(cell), "SELECT count(*) FROM refresh_tokens WHERE user_id NOT IN (SELECT id FROM users)")(_.getLong(1)).map(_.head)
          yield assertTrue(
            planned(moved, east) != planned(population, east),
            inEast == planned(moved, east),
            inWest == planned(moved, west),
            directory.toMap == Map((east: String) -> inEast.size.toLong, (west: String) -> inWest.size.toLong),
            tokens == List(0L, 0L),
          )
    },
    test("the pre-flight reads every cell's schema, and says which cell's has moved") {
      ZIO.scoped:
        harness.flatMap: harness =>
          val targets = List(east, west).map(cell => SutSchemaGuard.Target(SchemaOwner.Auth, Some(cell), harness.cells(cell))) :+
            SutSchemaGuard.Target(SchemaOwner.Central, None, harness.central)
          for
            asItIs <- Seeder.preflight(targets).exit
            drifted <- SutDatabases.withSchemaChange(
              harness.cells(west),
              apply = List("ALTER TABLE users ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'x'", "ALTER TABLE users ALTER COLUMN tenant_id DROP DEFAULT"),
              revert = List("ALTER TABLE users DROP COLUMN tenant_id"),
            )(Seeder.preflight(targets).exit)
          yield assertTrue(
            asItIs.isSuccess,
            drifted.causeOption.exists(_.failures.exists:
              case SutSchemaDrifted(report) => report.contains("cell eu-2") && report.contains("users.tenant_id")
              case _ => false),
          )
    },
  ) @@ TestAspect.withLiveClock @@ TestAspect.timeout(10.minutes)
