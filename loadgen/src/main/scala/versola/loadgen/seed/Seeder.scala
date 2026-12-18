package versola.loadgen.seed

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.loadgen.config.{LoadgenConfig, PopulationConfig, SeedConfig, SutDatabaseConfig, WarmSessionSeedConfig}
import versola.loadgen.model.VirtualUser
import versola.loadgen.protocol.DpopKeyPool
import versola.loadgen.provision.CampaignBlueprint
import versola.loadgen.seed.SutSchema.SchemaOwner
import versola.loadgen.store.LoadgenMigrations
import versola.util.EnvName
import versola.util.postgres.PostgresHikariDataSource
import versola.util.{Argon2Config, Dpop, SecureRandom, SecurityService}
import zio.*

import java.sql.{Connection, DriverManager}
import java.time.Instant

/** `loadgen seed`: bulk-populates the system under test with the campaign's user population, then
  * exits (versola-loadgen-dev-spec.md §10, deliverable D5).
  *
  * It exists because the alternative does not finish. Registering 20M users through auth's
  * conversation flow is ~60 days (design doc §8.6); writing them with `COPY` and a bounded pool of
  * Argon2 threads is a couple of hours, of which essentially all is the hashing.
  *
  * Three databases, and the difference between them is the whole design:
  *
  *   - **auth's and central's**, whose schemas the seeder does not own. It writes them with bare
  *     `COPY`, never migrates or validates them, and is guarded against their changing underneath
  *     it by [[MigrationFingerprint]] and [[SutSchemaGuard]] -- both checked *before* any hashing,
  *     so a schema change costs a failed pre-flight rather than two hours and an unusable
  *     population.
  *   - **the emulator's own**, whose schema it does own, reached through the same
  *     `TransactorZIO`/Flyway wiring every other repository uses. The seeder is the first process
  *     to touch it in a campaign, so it is also the one that applies its migrations.
  *
  * Resumable, not idempotent, and the distinction is deliberate. A run that dies at user 640,000
  * has paid for 640,000 Argon2 hashes and must not pay again, so [[resumeFrom]] continues at
  * `max(vu_users.id) + 1`. `vu_users` is written **last** in each batch, which is what makes that
  * safe: an id present there is an id whose SUT rows are all committed. The batch that was in
  * flight left rows in the SUT with no `vu_users` counterpart, so each batch deletes its own id
  * range before writing it -- see [[deleteRange]].
  */
object Seeder:

  /** Role dispatch's entry point. */
  def seed(config: LoadgenConfig): ZIO[Scope & ConfigProvider & EnvName, Throwable, Unit] =
    for
      seedConfig <- ZIO.fromOption(config.seed).orElseFail(MissingSeedConfig)
      _ <- ZIO
        .fromEither(PopulationPlan.validate(config.population, seedConfig.shardCount, config.population.target))
        .mapError(InvalidPopulation(_))
      auth <- connect(seedConfig.auth, SchemaOwner.Auth)
      central <- connect(seedConfig.central, SchemaOwner.Central)
      _ <- preflight(auth, central)
      store <- storeTransactor
      security <- securityService(seedConfig)
      random <- secureRandom
      // The pool the drivers derive from the same block, so a user's seeded `cnf.jkt` is the key
      // its driver will sign the first refresh with.
      dpop <- ZIO.foreach(config.dpop): settings =>
        DpopKeyPool
          .derive(settings.keySeed, settings.keyPoolSize, settings.algorithm.getOrElse(Dpop.Algorithm.ES256))
          .mapError(error => InvalidPopulation(error.toString))
      warmSessions = seedConfig.warmSessions.map(warmSessionConfig(_, seedConfig, config))
      services = SeedServices(
        sut = SutWriter(CopySink.OfConnection(auth), CopySink.OfConnection(central), config.population.phonePrefix),
        store = CopySink.OfTransactor(store),
        hasher = BulkHasher(security, random, seedConfig.passwordsSecret, seedConfig.hashParallelism),
        minter = seedConfig.warmSessions.map(tokenMinter(_, security, random, seedConfig.hashParallelism, dpop)),
        storeQueries = StoreQueries(store),
      )
      _ <- ZIO.logInfo("Seeding mobile warm sessions (dev spec §10 step 6)").when(warmSessions.isDefined)
      _ <- run(services, config.population, seedConfig, warmSessions)
    yield ()

  private def tokenMinter(
      warm: WarmSessionSeedConfig,
      security: SecurityService,
      random: SecureRandom,
      parallelism: Int,
      dpop: Option[DpopKeyPool],
  ): BulkTokenMinter =
    BulkTokenMinter(security, random, warm.refreshTokensSecret, warm.sessionsSecret, parallelism, dpop)

  private def warmSessionConfig(
      warm: WarmSessionSeedConfig,
      seedConfig: SeedConfig,
      config: LoadgenConfig,
  ): WarmSessionConfig =
    WarmSessionConfig(
      audience = warm.audience,
      scope = CampaignBlueprint.scopes.toList,
      refreshTokenTtl = config.session.refreshTokenTtl,
      names = CampaignBlueprint.Names(seedConfig.namespace),
    )

  /** The pre-flight the §3.4 guard exists for. Both layers, both fatal, and both before the
    * expensive part: the entire value of catching a schema change is catching it at minute zero.
    *
    * Layer 1 is fatal where it applies, which is wherever the SUT's source migrations are on
    * disk -- a checkout and CI, not the staged image (see [[MigrationFingerprint.check]]).
    * Where they are absent it says so, loudly, rather than failing a pre-flight it has nothing
    * to read; layer 2 reads the live database and is unconditional.
    */
  def preflight(auth: Connection, central: Connection): Task[Unit] =
    for
      fingerprints <- MigrationFingerprint.check
      _ <- ZIO
        .fail(SutSchemaDrifted(MigrationFingerprint.report(fingerprints.mismatches)))
        .when(fingerprints.mismatches.nonEmpty)
      _ <- ZIO
        .logWarning(MigrationFingerprint.absentReport(fingerprints.absent))
        .when(fingerprints.absent.nonEmpty)
      _ <- ZIO.foreachDiscard(List(SchemaOwner.Auth -> auth, SchemaOwner.Central -> central)): (owner, connection) =>
        SutSchemaGuard.check(connection, owner).flatMap: findings =>
          ZIO.fail(SutSchemaDrifted(SutSchemaGuard.report(owner, findings))).when(findings.nonEmpty)
      _ <- ZIO.logInfo(
        if fingerprints.checked then "SUT schema pre-flight passed (dev spec §3.4, both layers)"
        else "SUT schema pre-flight passed (dev spec §3.4, live schema only)",
      )
    yield ()

  /** The seeding loop itself, taking its collaborators rather than building them, so
    * `SeederSmokeSpec` can drive the real thing against real databases without a `ConfigProvider`
    * and without the seeder opening its own connections.
    */
  private[seed] def run(
      services: SeedServices,
      population: PopulationConfig,
      seedConfig: SeedConfig,
      warmSessions: Option[WarmSessionConfig],
  ): Task[Unit] =
    val target = population.target
    for
      seeded <- services.storeQueries.maxVirtualUserId
      resume <- ZIO.fromEither(resumeFrom(seeded, target))
      _ <- ZIO.logInfo(
        s"Seeding ${target - resume + 1} users (ids $resume..$target) across ${seedConfig.shardCount} shards, " +
          s"batch ${seedConfig.batchSize}, Argon2 parallelism ${seedConfig.hashParallelism}",
      )
      _ <- ZIO.foreachDiscard(batches(resume, target, seedConfig.batchSize)): (from, until) =>
        seedBatch(services, population, seedConfig, warmSessions, from, until)
      // Ids below the resume point existed before this run, so the batch loop never reaches them.
      _ <- ZIO.foreachDiscard(warmSessions): warm =>
        backfillWarmSessions(services, population, seedConfig, warm, upTo = resume - 1)
      _ <- analyze(services)
      _ <- ZIO.logInfo("Seed complete")
    yield ()

  /** Where a run picks up: `max(vu_users.id) + 1`, or 1 on an empty store.
    *
    * A store that already holds *more* users than the target is refused rather than resumed.
    * Resuming it computes an empty batch list, and the run then logs "Seed complete" over a
    * population that is the wrong size -- the campaign afterwards reports a user count nobody
    * asked for, and nothing in the report says so. The seeder cannot fix it either: it is
    * resumable, not idempotent, and deleting the excess would mean deleting SUT rows outside
    * any batch it owns. So it says what is wrong and leaves the choice to the operator.
    */
  private[seed] def resumeFrom(seeded: Option[Long], target: Long): Either[PopulationLargerThanTarget, Long] =
    seeded match
      case Some(highest) if highest > target => Left(PopulationLargerThanTarget(highest, target))
      case Some(highest) => Right(highest + 1L)
      case None => Right(1L)

  /** `[from, until)` id ranges. The list is `target / batchSize` long -- 2,000 entries at 20M
    * users and a batch of 10,000 -- so it is the one thing here allowed to be materialised;
    * nothing else in the seeder holds more than one batch at a time.
    */
  private[seed] def batches(from: Long, target: Long, batchSize: Int): List[(Long, Long)] =
    require(batchSize > 0, s"seed.batch-size must be positive, got $batchSize")
    Iterator
      .iterate(from)(_ + batchSize)
      .takeWhile(_ <= target)
      .map(start => (start, math.min(start + batchSize, target + 1)))
      .toList

  private def seedBatch(
      services: SeedServices,
      population: PopulationConfig,
      seedConfig: SeedConfig,
      warmSessions: Option[WarmSessionConfig],
      from: Long,
      until: Long,
  ): Task[Unit] =
    for
      now <- Clock.instant
      planned = plan(population, seedConfig, from, until)
      hashed <- services.hasher.hashAll(
        planned.filter(SeedRows.needsPassword).map(user => user.id -> PopulationPlan.passwordOf(user.id)),
      )
      passkeys <- enrol(planned)
      tokens <- mintFor(services, warmSessions, planned)
      seeded = assemble(planned, hashed, passkeys, tokens)
      _ <- services.sut.write(seeded, seedConfig.tenantId, now, from, until, warmSessions)
      // Cleared on every attempt, so a retry after a crash in the middle of this batch cannot
      // collide with the rows the interrupted attempt got as far as writing.
      _ <- clearVuSessions(services, from, until)
      _ <- copyVuSessions(services, seeded, warmSessions, now)
      // Last, which is what makes `max(vu_users.id)` a safe resume point.
      _ <- services.store.copyIn(SeedRows.vuUsersCopyStatement, seeded.map(SeedRows.vuUsers)).flatMap: written =>
        ZIO
          .fail(ShortCopy("vu_users", seeded.size.toLong, written))
          .when(written != seeded.size.toLong)
      _ <- ZIO.logInfo(s"Seeded ids $from..${until - 1}")
    yield ()

  private def plan(population: PopulationConfig, seedConfig: SeedConfig, from: Long, until: Long): Chunk[VirtualUser] =
    Chunk.fromIterable((from until until).map(PopulationPlan.userOf(population, seedConfig.shardCount, _)))

  /** Refresh-token material for the mobile cohort of `planned`; nothing when warm sessions are
    * off or there is no minter to draw it with. */
  private def mintFor(
      services: SeedServices,
      warmSessions: Option[WarmSessionConfig],
      planned: Chunk[VirtualUser],
  ): Task[Map[Long, RefreshTokenMaterial]] =
    (warmSessions, services.minter) match
      case (Some(_), Some(minter)) =>
        minter.mintAll(planned.filter(SeedRows.needsWarmSession).map(_.id)).map(_.toMap)
      case _ => ZIO.succeed(Map.empty)

  private def clearVuSessions(services: SeedServices, from: Long, until: Long): Task[Unit] =
    services.store.execute(s"DELETE FROM vu_sessions WHERE user_id >= $from AND user_id < $until")

  /** One `vu_sessions` row per seeded user that has refresh-token material, and none when warm
    * sessions are off. */
  private def copyVuSessions(
      services: SeedServices,
      seeded: Chunk[SeededUser],
      warmSessions: Option[WarmSessionConfig],
      now: Instant,
  ): Task[Unit] =
    val rows = warmSessions.fold(Chunk.empty[String]): config =>
      val refreshExpiresAt = now.plusSeconds(config.refreshTokenTtl.toSeconds)
      seeded.flatMap: seededUser =>
        seededUser.refreshToken.map: material =>
          SeedRows.vuSessions(
            seededUser,
            material,
            clientId = SeedRows.mobileClientId(config.names, seededUser.user.credential),
            now = now,
            refreshExpiresAt = refreshExpiresAt,
          )
    if rows.isEmpty then ZIO.unit
    else
      services.store.copyIn(SeedRows.vuSessionsCopyStatement, rows).flatMap: written =>
        ZIO.fail(ShortCopy("vu_sessions", rows.size.toLong, written)).when(written != rows.size.toLong).unit

  /** Retrofits warm sessions onto ids that existed before this run (dev spec §10 step 6), in
    * batches of `seed.batch-size`. Passwords and passkeys are left exactly as they are: a
    * passkey's key pair is not a function of the id, so regenerating it would lock the user out.
    *
    * Only users without a `vu_sessions` row are warmed. A user that has one keeps it, because a
    * campaign may have rotated that refresh token since it was seeded and replacing it would
    * strand a live session. Without a minter there is nothing to draw tokens with, so the
    * backfill is skipped rather than reported as done.
    */
  private def backfillWarmSessions(
      services: SeedServices,
      population: PopulationConfig,
      seedConfig: SeedConfig,
      warmSessions: WarmSessionConfig,
      upTo: Long,
  ): Task[Unit] =
    if upTo < 1L then ZIO.unit
    else if services.minter.isEmpty then
      ZIO.logWarning(s"seed.warm-sessions is set but no token minter is wired; skipping the backfill of 1..$upTo")
    else
      for
        _ <- ZIO.logInfo(s"Backfilling warm mobile sessions onto the existing population 1..$upTo (dev spec §10 step 6)")
        counts <- ZIO.foreach(batches(1L, upTo, seedConfig.batchSize)): (from, until) =>
          backfillBatch(services, population, seedConfig, warmSessions, from, until)
        _ <- ZIO.logInfo(
          s"Backfill complete: ${counts.map(_._1).sum} sessions added, ${counts.map(_._2).sum} users already warm",
        )
      yield ()

  /** @return how many sessions were added and how many users already had one */
  private def backfillBatch(
      services: SeedServices,
      population: PopulationConfig,
      seedConfig: SeedConfig,
      warmSessions: WarmSessionConfig,
      from: Long,
      until: Long,
  ): Task[(Int, Int)] =
    for
      now <- Clock.instant
      alreadyWarm <- services.storeQueries.usersWithSession(from, until)
      cold = plan(population, seedConfig, from, until).filterNot(user => alreadyWarm.contains(user.id))
      tokens <- mintFor(services, Some(warmSessions), cold)
      seeded = assemble(cold, Chunk.empty, Map.empty, tokens)
      _ <- services.sut.writeWarmSessionsOnly(seeded.filter(_.refreshToken.isDefined), now, from, until, warmSessions)
      _ <- copyVuSessions(services, seeded, Some(warmSessions), now)
      added = tokens.size
      _ <- ZIO.logInfo(
        s"Backfilled warm sessions for ids $from..${until - 1}: $added added, ${alreadyWarm.size} already warm",
      )
    yield (added, alreadyWarm.size)

  /** P-256 key pairs for the passkey cohort (§10 step 3). Sequential on purpose: generating one
    * is ~0.1 ms against Argon2's ~30 ms, so it is not the cost centre, and `SecureRandom`
    * synchronises internally -- parallelising it would contend on the shared instance for no
    * measurable gain.
    */
  private def enrol(planned: Chunk[VirtualUser]): Task[Map[Long, PasskeyMaterial]] =
    ZIO.attemptBlocking:
      val random = java.security.SecureRandom()
      planned.filter(SeedRows.needsPasskey).map(user => user.id -> PasskeyMaterial.generate(random)).toMap

  private def assemble(
      planned: Chunk[VirtualUser],
      hashed: Chunk[HashedPassword],
      passkeys: Map[Long, PasskeyMaterial],
      tokens: Map[Long, RefreshTokenMaterial],
  ): Chunk[SeededUser] =
    val byId = hashed.map(password => password.id -> password).toMap
    planned.map: user =>
      val passkey = passkeys.get(user.id)
      SeededUser(
        user = user.copy(
          passkeyKey = passkey.map(_.privateKey),
          passkeyCredId = passkey.map(SeedRows.credentialIdOf),
        ),
        password = byId.get(user.id),
        passkey = passkey,
        refreshToken = tokens.get(user.id),
      )

  /** §10 step 7. Every table the seeder touched, including the emulator's own `vu_users`: the
    * coordinator's population counts are a `GROUP BY state` over it every 60 s, and a planner
    * that thinks the table is empty will sequential-scan 10M rows on a fixed timer.
    */
  private def analyze(services: SeedServices): Task[Unit] =
    for
      _ <- ZIO.logInfo("Running ANALYZE on every seeded table (dev spec §10 step 7)")
      _ <- services.sut.analyze
      _ <- services.store.execute("ANALYZE vu_users")
    yield ()

  /** One bare connection per SUT database. Registered with `Scope` so it closes on every exit
    * path, including the pre-flight's.
    */
  private def connect(config: SutDatabaseConfig, owner: SchemaOwner): ZIO[Scope, Throwable, Connection] =
    ZIO
      .acquireRelease(
        ZIO.attemptBlocking(
          DriverManager.getConnection(
            config.url,
            config.user,
            String(config.password.value.toArray),
          ),
        ),
      )(connection => ZIO.attemptBlocking(connection.close()).orDie)
      .tap(_ => ZIO.logInfo(s"Connected to the SUT's ${owner.service} database"))

  /** The emulator's own store, migrated. The seeder runs before any driver, so it is the process
    * that applies this schema; `migrate = false` would make `PostgresHikariDataSource` *validate*
    * a database that does not exist yet.
    */
  private def storeTransactor: ZIO[Scope & ConfigProvider & EnvName, Throwable, TransactorZIO] =
    PostgresHikariDataSource
      .transactor(
        serviceName = Some("loadgen-seed"),
        migrate = true,
        validateOnMigrate = true,
        migrationLocations = Some(LoadgenMigrations.locations),
        configPath = Seq("store", "postgres"),
      )
      .build
      .map(_.get[TransactorZIO])

  /** The repository's own Argon2, at the repository's own parameters (§10 step 2: "use the same
    * `SecurityService` parameters; import `util`, do not re-implement").
    *
    * `Argon2Config.maxConcurrent` is set to the *same* number [[BulkHasher]] uses as its fiber
    * budget, from one config field, so the semaphore inside the service and the parallelism
    * outside it cannot disagree -- a lower semaphore would make the configured parallelism a
    * lie, and a higher one would let the fiber budget decide the heap footprint.
    */
  private def securityService(config: SeedConfig): ZIO[Scope, Throwable, SecurityService] =
    (SecureRandom.live >>> SecurityService.live(Argon2Config(maxConcurrent = config.hashParallelism))).build
      .map(_.get[SecurityService])

  private def secureRandom: ZIO[Scope, Throwable, SecureRandom] =
    SecureRandom.live.build.map(_.get[SecureRandom])

/** The seeder's collaborators, gathered so [[Seeder.run]] can be driven by a test against real
  * databases.
  *
  * @param minter
  *   present iff `seed.warm-sessions` is configured
  */
case class SeedServices(
    sut: SutWriter,
    store: CopySink,
    hasher: BulkHasher,
    minter: Option[BulkTokenMinter],
    storeQueries: StoreQueries,
)

case object MissingSeedConfig
  extends RuntimeException("role = seed requires a 'seed' configuration block")

case class InvalidPopulation(reason: String) extends RuntimeException(reason)

case class SutSchemaDrifted(report: String) extends RuntimeException(report)

case class ShortCopy(table: String, sent: Long, accepted: Long)
  extends RuntimeException(s"COPY into $table accepted $accepted of $sent rows")

case class PopulationLargerThanTarget(seeded: Long, target: Long)
  extends RuntimeException(
    s"vu_users already holds ids up to $seeded, beyond the configured population.target of $target. " +
      "The seeder resumes, it does not shrink: raise the target back, or clear the emulator store and " +
      "the SUT's seeded rows before seeding a smaller population.",
  )
