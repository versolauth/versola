package versola.e2e.support

import zio.*
import zio.http.{Client, URL}
import zio.json.*
import zio.json.ast.Json

import java.lang.System as JavaSystem
import java.nio.file.{Files, Path}
import java.sql.{Connection, DriverManager, Timestamp}
import java.time.Instant
import java.util.UUID
import java.util.concurrent.TimeUnit
import scala.util.Random as ScalaRandom

/** One of the auth instances an antifraud spec starts: the way to talk to it (`auth`, which reaches it by its own
  * `authUrl`) and what it has written to its log.
  *
  * The `antifraud` object of the `receive-http` line is what the specs read the decision from: the request's check
  * goes on that line and nowhere else, so there is nothing else to look at.
  */
final case class AntifraudInstance(name: String, auth: OAuthClient, diagnosticsUrl: String, log: Path):

  /** The `receive-http` lines written so far that carry an antifraud check, oldest first. */
  def decisions: Task[List[AntifraudInstance.Decision]] =
    ZIO.attemptBlocking(Files.readAllLines(log).nn.toArray.toList.map(_.toString)).map(_.flatMap(AntifraudInstance.decision))

object AntifraudInstance:

  /** The antifraud check of one request, as its `receive-http` line says it. */
  final case class Decision(
      path: String,
      ip: Option[String],
      action: String,
      decision: String,
      score: Int,
      rules: List[String],
      outcome: Option[String],
      asn: Option[Int],
      asnClass: Option[String],
      country: Option[String],
  )

  private def decision(line: String): Option[Decision] =
    for
      json <- line.fromJson[Json.Obj].toOption
      if json.get("message").exists(_ == Json.Str("receive-http"))
      antifraud <- json.get("antifraud").collect { case o: Json.Obj => o }
      text = (obj: Json.Obj, key: String) => obj.get(key).collect { case Json.Str(s) => s }
      decision <- text(antifraud, "decision")
    yield Decision(
      path = json.get("http").collect { case o: Json.Obj => o }.flatMap(_.get("request")).collect { case o: Json.Obj => o }
        .flatMap(text(_, "path")).getOrElse(""),
      ip = json.get("auth").collect { case o: Json.Obj => o }.flatMap(text(_, "ip")),
      action = text(antifraud, "action").getOrElse(""),
      decision = decision,
      score = antifraud.get("score").collect { case Json.Num(n) => n.intValue }.getOrElse(0),
      outcome = text(antifraud, "outcome"),
      asn = antifraud.get("asn").collect { case Json.Num(n) => n.intValue },
      asnClass = text(antifraud, "asn_class"),
      country = text(antifraud, "country"),
      rules = antifraud.get("rules").collect { case Json.Arr(items) => items.toList.collect { case Json.Str(s) => s } }.getOrElse(Nil),
    )

/** Two auth instances of the staged build, on one database, with the antifraud decision, the velocity counters and the
  * lists on. Whether a code was sent is the `outcome` of the request's check (`sent`, `faked`, `blocked`): outside
  * production no provider is called, so there is no SMS to see.
  *
  * They are started the way [[versola.e2e.flows.central.ConfigSnapshotColdStartSpec]] starts its second auth: from the
  * staged launcher on the running one's `env.conf` with a block appended, on ports of their own. The running stack is
  * left as it is (antifraud off); central is the one it uses, so a client registered there before the instances start
  * is known to them.
  *
  * @param setups phone sign-in clients and the users that belong to them, registered before the instances start
  *               (they read the configuration once, then every `configuration-cache-refresh-interval`), one for
  *               each case that needs a number of its own: velocity counts a number, so cases do not share one
  */
final case class AntifraudFixture(
    a: AntifraudInstance,
    b: AntifraudInstance,
    private val unused: Ref[List[Flows.Setup]],
    private val withPasskey: Ref[List[AntifraudFixture.PasskeyUser]],
    private val withoutPasskey: Ref[List[Flows.Setup]],
    private val withPasskeyButNoFlow: Ref[List[AntifraudFixture.PasskeyUser]],
    private val withPasskeyAndPassword: Ref[List[AntifraudFixture.PasskeyUser]],
    /** A client of the passkey flow whose tenant lets a new number register, and a number nobody has: a registration has no user. */
    registration: Flows.Setup,
):

  /** A client and user nobody has used yet. */
  def nextSetup: Task[Flows.Setup] =
    unused.modify:
      case head :: tail => (ZIO.succeed(head), tail)
      case Nil => (ZIO.fail(RuntimeException("AntifraudFixture ran out of setups; raise AntifraudFixture.Setups")), Nil)
    .flatten

  private def takeOne[A](refs: Ref[List[A]], what: String): Task[A] =
    refs.modify:
      case head :: tail => (ZIO.succeed(head), tail)
      case Nil => (ZIO.fail(RuntimeException(s"AntifraudFixture ran out of $what; raise the count in AntifraudFixture")), Nil)
    .flatten

  /** A phone user whose client's flow can ask for a passkey and who has enrolled one. */
  def nextPasskeyUser: Task[AntifraudFixture.PasskeyUser] = takeOne(withPasskey, "users with a passkey")

  /** A phone user whose client's flow can ask for a passkey and who has none. */
  def nextUserWithoutPasskey: Task[Flows.Setup] = takeOne(withoutPasskey, "users without a passkey")

  /** A phone user who has enrolled a passkey, whose client's flow asks for a password after the code (and can ask for a passkey). */
  def nextPasskeyUserWithPassword: Task[AntifraudFixture.PasskeyUser] =
    takeOne(withPasskeyAndPassword, "users with a passkey and a password after the code")

  /** A phone user who has enrolled a passkey, whose client's flow cannot ask for one. */
  def nextPasskeyUserOfFlowWithoutPasskey: Task[AntifraudFixture.PasskeyUser] =
    takeOne(withPasskeyButNoFlow, "users with a passkey and a flow without one")

object AntifraudFixture:

  /** How many setups are registered up front. */
  val Setups = 40

  /** A user, and the passkey they enrolled (the authenticator that signs their assertions). */
  final case class PasskeyUser(setup: Flows.Setup, credential: TestAuthenticator.Credential)

  /** How many of each kind of user of the code-alternatives specs are registered up front (see [[AntifraudFixture.nextPasskeyUser]]). */
  val PasskeyUsers = 8
  val UsersWithoutPasskey = 4
  val PasskeyUsersOfFlowWithoutPasskey = 2
  val PasskeyUsersWithPassword = 2

  /** Limit on codes to one number in an hour (a request over it is refused), and on requests from one address. Low
    * enough for a spec to reach, high enough that the cases of a spec that each use a number of their own do not. */
  val PhoneLimitPerHour = 10
  val IpLimitPerHour = 4

  /** The rules on the country of the address, which the fixture lists as shadow rules. */
  val CountryRules: List[String] = List("country_mismatch", "country_outside_regions")

  /** The flush and load intervals of the velocity counters: what the cross-instance case waits for. */
  val SyncInterval = 500.millis

  private val StartTimeout = 4.minutes

  private case class Ports(port: Int, diagnostics: Int, additional: Int, mutualTls: Int)
  private val APorts = Ports(9021, 9022, 9027, 9028)
  private val BPorts = Ports(9023, 9024, 9029, 9030)

  /** Appended to the running auth's `env.conf`, which has the whole `antifraud` block (every key is required; see gen-env), so these only change what the specs need. `timeout` is lengthened from the 20 ms a production evaluation is held
    * to, so that a busy CI machine does not turn a decision into `antifraud_error` (a fail-open `Challenge`). */
  private def antifraudConfig(sync: Duration, asnFile: Path, geoFile: Path): String =
    // A path as a HOCON string: backslashes and quotes escaped.
    def quote(path: Path): String = path.toString.replace("\\", "\\\\").replace("\"", "\\\"")
    val quoted = quote(asnFile)
    val quotedGeo = quote(geoFile)
    s"""
       |antifraud {
       |  decision { enabled = true, timeout = "5 seconds" }
       |  tuning { refresh-interval = "1 second" }
       |  # What a request that cannot answer a challenge waits before its ask for the code is honoured (the specs wait it out).
       |  challenge { pause = "2 seconds" }
       |  velocity {
       |    enabled = true
       |    flush-interval = "${sync.toMillis} millis"
       |    load-interval = "${sync.toMillis} millis"
       |  }
       |  # The thresholds are not configuration: `tuned` stores them in central, which the instances copy.
       |  lists {
       |    enabled = true
       |    refresh-interval = "1 second"
       |  }
       |  # The ASN database the specs' addresses are looked up in: the two networks of [[AntifraudFixture.AsnDatabase]].
       |  asn {
       |    file = "$quoted"
       |  }
       |  # The country database the same addresses are looked up in: the two ranges of [[AntifraudFixture.GeoDatabase]].
       |  geo {
       |    file = "$quotedGeo"
       |  }
       |}
       |""".stripMargin

  private case class Started(process: Process, log: Path, instance: AntifraudInstance)

  /** The ASN database of the instances, in the iptoasn format: a hosting network (AS 64512, `Example Hosting GmbH`) and a
    * carrier's (AS 64513, `Example Mobile`), in the documentation ranges `198.51.100.0/25` and `203.0.113.0/24`, which no
    * real address of the suite's other cases is in, and the network of an AS that a case denies (`198.51.100.128/26`).
    *
    * Central refuses a deny entry that would have matched more than a twentieth of the last day's events, so the AS a case
    * denies is one nothing else of the suite sends from, and another one in every run: the requests of an earlier run on the
    * same stack are then no share of it. */
  object AsnDatabase:
    val HostingAsn = 64512
    val CarrierAsn = 64513
    val DeniedAsn: Int = 64600 + ScalaRandom.nextInt(900)
    val HostingNetwork = "198.51.100"
    val CarrierNetwork = "203.0.113"

    /** The last number of an address of the hosting AS is below this, the denied AS has the 64 from it on, and the denied
      * country ([[GeoDatabase.DeniedCountry]]) the 64 after those. */
    val HostingEnd = 128
    val DeniedAsnEnd = 192
    val contents: String =
      s"$HostingNetwork.0\t$HostingNetwork.${HostingEnd - 1}\t$HostingAsn\tDE\tExample Hosting GmbH\n" +
        s"$HostingNetwork.$HostingEnd\t$HostingNetwork.${DeniedAsnEnd - 1}\t$DeniedAsn\tDE\tExample Transit\n" +
        s"$CarrierNetwork.0\t$CarrierNetwork.255\t$CarrierAsn\tKZ\tExample Mobile\n"

  /** The country database of the instances, in DB-IP's CSV format: the ranges of the ASN database, the hosting one in `NL` and the
    * carrier's in `UZ`, which are not the countries the ASN database registers the two networks in (`DE`, `KZ`), so that a
    * country that shows is the one this file gave, and a range in no AS (`192.0.2.0/24`, a documentation range) in `DE`, the
    * country of the suite's phone numbers and of its tenant's `phoneRegions`: an address at home. The country a case denies has
    * a range in no AS (`198.51.100.192/26`) and is another one in every run, for the reason [[AsnDatabase]] gives. Nothing else
    * is in it, so any other address has none. */
  object GeoDatabase:
    val HostingCountry = "NL"
    val CarrierCountry = "UZ"
    val HomeCountry = "DE"
    val HomeNetwork = "192.0.2"
    private val deniable =
      Vector("AT", "BE", "CH", "CZ", "DK", "EE", "FI", "HR", "HU", "IE", "IS", "LT", "LU", "LV", "MT", "NO", "PT", "SE", "SI", "SK")
    val DeniedCountry: String = deniable(ScalaRandom.nextInt(deniable.size))
    val contents: String =
      s"$HomeNetwork.0,$HomeNetwork.255,$HomeCountry\n" +
        s"${AsnDatabase.HostingNetwork}.0,${AsnDatabase.HostingNetwork}.${AsnDatabase.HostingEnd - 1},$HostingCountry\n" +
        s"${AsnDatabase.HostingNetwork}.${AsnDatabase.DeniedAsnEnd},${AsnDatabase.HostingNetwork}.255,$DeniedCountry\n" +
        s"${AsnDatabase.CarrierNetwork}.0,${AsnDatabase.CarrierNetwork}.255,$CarrierCountry\n"

  private val geoFile: ZIO[Scope, Throwable, Path] =
    ZIO.acquireRelease(
      ZIO.attemptBlocking(Files.writeString(Files.createTempFile("e2e-af-geo-", ".csv").nn, GeoDatabase.contents).nn),
    )(file => ZIO.attemptBlocking(Files.deleteIfExists(file)).ignore)

  private val asnFile: ZIO[Scope, Throwable, Path] =
    ZIO.acquireRelease(
      ZIO.attemptBlocking(Files.writeString(Files.createTempFile("e2e-af-asn-", ".tsv").nn, AsnDatabase.contents).nn),
    )(file => ZIO.attemptBlocking(Files.deleteIfExists(file)).ignore)

  private def launch(name: String, config: E2EConfig, client: Client, ports: Ports, asn: Path, geo: Path): ZIO[Scope, Throwable, AntifraudInstance] =
    ZIO.acquireRelease(
      ZIO.attemptBlocking:
        val conf = Files.createTempFile(s"e2e-af-$name-", ".conf").nn
        val log = Files.createTempFile(s"e2e-af-$name-", ".log").nn
        Files.writeString(conf, Files.readString(Path.of(config.authEnvConf)) + antifraudConfig(SyncInterval, asn, geo))
        val builder = ProcessBuilder(config.authLauncher, s"-Denv.path=$conf")
          .redirectErrorStream(true)
          .redirectOutput(log.toFile)
        Map(
          "PORT" -> ports.port,
          "DPORT" -> ports.diagnostics,
          "APORT" -> ports.additional,
          "MPORT" -> ports.mutualTls,
        ).foreach((key, value) => builder.environment().nn.put(key, value.toString))
        // The running stack has migrated the schema already, and two instances starting migrations at once is not what is under test.
        builder.environment().nn.put("RUN_MIGRATIONS", "false")
        builder.environment().nn.putIfAbsent("HTTP_CLIENT_POOL_SIZE", "10")
        // The specs read decisions from `receive-http` lines, which a sampled or off access log drops for a success.
        builder.environment().nn.put("HTTP_ACCESS_LOG", "full")
        Started(
          builder.start().nn,
          log,
          AntifraudInstance(
            name,
            OAuthClient(client, config.copy(authUrl = s"http://localhost:${ports.port}")),
            s"http://localhost:${ports.diagnostics}",
            log,
          ),
        ) -> conf,
    )((started, conf) =>
      ExtraService.timed(s"$name stopped")(ZIO.attemptBlocking {
        started.process.destroy()
        if !started.process.waitFor(30, TimeUnit.SECONDS) then started.process.destroyForcibly()
        Files.deleteIfExists(conf)
        Files.deleteIfExists(started.log)
      }).ignore,
    ).flatMap: (started, _) =>
      ExtraService.timed(s"$name ready")(awaitReady(started)).as(started.instance)

  /** Waits until the instance answers `/readiness`, or fails with what it wrote if it stops or never gets there. */
  private def awaitReady(started: Started): Task[Unit] =
    val ready = ExtraService.isReady(s"${started.instance.diagnosticsUrl}/readiness")
    val stopped = ZIO.attemptBlocking(!started.process.isAlive)
    (ready <*> stopped)
      .repeat(Schedule.spaced(ExtraService.ReadinessPoll) *> Schedule.recurUntil[(Boolean, Boolean)]((r, s) => r || s))
      .timeout(StartTimeout)
      .flatMap:
        case Some((true, _)) => ZIO.unit
        case _ =>
          ZIO.attemptBlocking(Files.readString(started.log)).flatMap(out =>
            ZIO.fail(RuntimeException(s"${started.instance.name} did not become ready:\n${out.takeRight(4000)}")),
          )

  /** The users of the fixture, registered and given passwords; nobody signs in here. */
  private def registerUsers(oauth: OAuthClient) =
    for
      setups <- ZIO.foreach(List.range(0, Setups))(_ => Flows.setupPhoneOtp().provideEnvironment(ZEnvironment(oauth)))
      // Users for the cases about a passkey in place of the code: they sign in once with the code on the running stack (which
      // has no antifraud in the way) and enroll a passkey, which the instances then find in the one database.
      passkeyRegistered <- ZIO.foreach(List.range(0, PasskeyUsers))(_ => Flows.setupPhoneOtpPasskey().provideEnvironment(ZEnvironment(oauth)))
      withoutPasskey <- ZIO.foreach(List.range(0, UsersWithoutPasskey))(_ => Flows.setupPhoneOtpPasskey().provideEnvironment(ZEnvironment(oauth)))
      noFlowRegistered <-
        ZIO.foreach(List.range(0, PasskeyUsersOfFlowWithoutPasskey))(_ => Flows.setupPhoneOtp().provideEnvironment(ZEnvironment(oauth)))
      passwordRegistered <- ZIO.foreach(List.range(0, PasskeyUsersWithPassword))(_ =>
        Flows.setupPhoneOtpPasskey(authFlow = Flows.phoneOtpPasswordPasskeyAuthFlow).provideEnvironment(ZEnvironment(oauth)),
      )
      registration <- Flows.setupPhoneRegistration(authFlow = Flows.phoneOtpPasskeyAuthFlow).provideEnvironment(ZEnvironment(oauth))
    yield (setups, passkeyRegistered, withoutPasskey, noFlowRegistered, passwordRegistered, registration)

  /** Registers the setups, then starts the two instances, which stop with the scope. */
  val layer: ZLayer[E2EConfig & Client & OAuthClient, Throwable, AntifraudFixture] =
    ZLayer.scoped:
      for
        config <- ZIO.service[E2EConfig]
        client <- ZIO.service[Client]
        oauth <- ZIO.service[OAuthClient]
        // Without limits on OTP requests (the default of the suite's tenant, as every spec that changes it restores),
        // so that the only thing that can refuse a second request for a number is the antifraud decision. The
        // instances read the configuration when they start, which is after this.
        //
        // With a limit nothing can reach (1000 in an hour), so that the steps of it a request takes are recorded and can be counted.
        _ <- oauth.upsertChallengeSettings(otpRequestLimits = """[{"maxAttempts":1000,"windowSeconds":3600}]""")
        // Fifty-six users are given a password here and none signs in before the last has one: the second of a password
        // change is waited out once, after the block, not after each (see `OAuthClient.waitingOnceForPasswordChanges`).
        registered <- OAuthClient.waitingOnceForPasswordChanges(registerUsers(oauth))
        (setups, passkeyRegistered, withoutPasskey, noFlowRegistered, passwordRegistered, registration) = registered
        _ <- oauth.flushUserOutbox()
        // The running auth learns the clients on a sync, and central's own cache catches up with a registration on a
        // notification of its own: a sign-in that finds the client unknown is made again after another sync.
        enroll = (s: Flows.Setup) =>
          (oauth.syncConfiguration() *> Flows.enrollPasskeyAfterCode(s, oauth))
            .retry(Schedule.spaced(1.second) && Schedule.recurs(15))
            .map(PasskeyUser(s, _))
        passkeyUsers <- ZIO.foreach(passkeyRegistered)(enroll)
        passkeyButNoFlow <- ZIO.foreach(noFlowRegistered)(enroll)
        passkeyAndPassword <- ZIO.foreach(passwordRegistered): s =>
          (oauth.syncConfiguration() *> Flows.enrollPasskeyAfterCode(s, oauth, thenPassword = true))
            .retry(Schedule.spaced(1.second) && Schedule.recurs(15))
            .map(PasskeyUser(s, _))
        _ <- tuned(CentralApi(client, config, Some("central" -> config.resourceSecret)))
        // Both at once: each waits for central and loads the configuration. The tuning is stored before they start, which
        // is when they first copy it.
        asn <- asnFile
        geo <- geoFile
        // And both stopped at once: each takes its shutdown's seconds, and neither waits for the other.
        instances <- ZIO.parallelFinalizers(
          launch("antifraud-a", config, client, APorts, asn, geo) <&> launch("antifraud-b", config, client, BPorts, asn, geo),
        )
        unused <- Ref.make(setups)
        passkeyRef <- Ref.make(passkeyUsers)
        withoutRef <- Ref.make(withoutPasskey)
        noFlowRef <- Ref.make(passkeyButNoFlow)
        passwordRef <- Ref.make(passkeyAndPassword)
      yield AntifraudFixture(instances._1, instances._2, unused, passkeyRef, withoutRef, noFlowRef, passwordRef, registration)

  private def database[A](use: Connection => A): Task[A] =
    for
      url <- CentralDatabase.requiredEnv("E2E_DB_URL")
      user <- ZIO.attempt(Option(JavaSystem.getenv("E2E_DB_USER"))).map(_.getOrElse("dev"))
      password <- ZIO.attempt(Option(JavaSystem.getenv("E2E_DB_PASSWORD"))).map(_.getOrElse("1234"))
      result <- ZIO.attemptBlocking:
        val connection: Connection = DriverManager.getConnection(url, user, password).nn
        try use(connection)
        finally connection.close()
    yield result

  /** The settings as central answers them, as a body that can be sent back: without their version. */
  private def readSettings(central: CentralApi): Task[Json.Obj] =
    central.get("/antifraud/settings").flatMap: read =>
      ZIO.fromEither(read.body.fromJson[Json.Obj]).mapBoth(
        message => RuntimeException(s"central did not answer the antifraud settings: ${read.status} ${read.body} ($message)"),
        settings => Json.Obj(settings.fields.filterNot((name, _) => name == "version")),
      )

  private def writeSettings(central: CentralApi, settings: Json.Obj): Task[Unit] =
    central.asAdmin(OperatorId).put("/antifraud/settings", Json.Obj("settings" -> settings)).flatMap: written =>
      ZIO.fail(RuntimeException(s"central refused the antifraud settings: ${written.status} ${written.body}")).unless(written.status.isSuccess).unit

  /** The fixture's thresholds, set the way an operator sets them: through central's admin API (`PUT /antifraud/settings`),
    * which stores them for the deployment; the instances copy them when they start and on every poll of central after. The
    * settings are put back as they were when the fixture goes, so that the running stack, and the next run, find what was there. */
  private def tuned(central: CentralApi): ZIO[Scope, Throwable, Unit] =
    val limit = (perHour: Int) =>
      Json.Obj(
        "perMinute" -> Json.Num(0),
        "perTenMinutes" -> Json.Num(0),
        "perHour" -> Json.Num(perHour),
        "perDay" -> Json.Num(0),
        "weight" -> Json.Num(50),
      )
    ZIO.acquireRelease(readSettings(central))(before => writeSettings(central, before).ignore).flatMap: row =>
      val thresholds = row.get("thresholds").collect { case o: Json.Obj => o }.getOrElse(Json.Obj())
      val tuned = row
        // The specs assert what is done, not what would be: the stack's default is shadow.
        .add("mode", Json.Str("enforce"))
        .add("challengeAt", Json.Num(15))
        .add("blockAt", Json.Num(50))
        // The two rules on the country start as shadow rules, as an operator starts them: the carrier's range is in another
        // country than the suite's numbers, and the cases that are not about the country must not meet a rule of it.
        .add("shadowRules", Json.Arr(CountryRules.map(Json.Str(_))*))
        .add("thresholds", thresholds.add("phone", limit(PhoneLimitPerHour)).add("ip", limit(IpLimitPerHour)))
      writeSettings(central, tuned)

  /** What the specs seed the lists with, through central's admin API ([[seed]]): central stores the entry, and the instances
    * copy the lists on their next poll of central. */
  final case class ListEntry(
      listType: String,
      valueType: String,
      value: String,
      expiresAt: Option[Instant],
      shadow: Boolean,
      /** For a `phone_hash` entry: the number, which auth hashes (see [[seed]]); `value` is then not used. */
      phone: Option[String],
  )

  /** How many steps of the limit on codes asked for `credential` have been taken, as the throttle table has them. */
  def otpRequestSteps(credential: String): Task[Int] =
    for
      url <- CentralDatabase.requiredEnv("E2E_DB_URL")
      user <- ZIO.attempt(Option(JavaSystem.getenv("E2E_DB_USER"))).map(_.getOrElse("dev"))
      password <- ZIO.attempt(Option(JavaSystem.getenv("E2E_DB_PASSWORD"))).map(_.getOrElse("1234"))
      steps <- ZIO.attemptBlocking:
        val connection: Connection = DriverManager.getConnection(url, user, password).nn
        try
          val query = connection.prepareStatement(
            "SELECT COALESCE(SUM(jsonb_array_length(attempts)), 0) FROM challenge_throttle WHERE subject = ? AND lower(challenge_type) = 'otprequest'",
          ).nn
          query.setString(1, credential)
          val rows = query.executeQuery().nn
          rows.next()
          rows.getInt(1)
        finally connection.close()
    yield steps

  /** The codes the SMS budget of the cell's database counts for the range of numbers `prefix` (`af_sms_budget`), whatever the tenant and the
    * minute: what the instances of one cell have charged between them. */
  def smsBudgetSent(prefix: String): Task[Long] =
    database: connection =>
      val query = connection.prepareStatement("SELECT COALESCE(SUM(sent), 0) FROM af_sms_budget WHERE prefix = ?").nn
      try
        query.setString(1, prefix)
        val rows = query.executeQuery().nn
        rows.next()
        rows.getLong(1)
      finally query.close()

  /** What the event log holds for `clientId`: the outcome of each step and the AS, class and country it was recorded with. */
  def eventsOf(clientId: String): Task[List[(String, Option[Int], Option[String], Option[String])]] =
    database: connection =>
      val query = connection.prepareStatement("SELECT outcome, asn, asn_class, country FROM af_event WHERE client_id = ?").nn
      query.setString(1, clientId)
      val rows = query.executeQuery().nn
      val found = List.newBuilder[(String, Option[Int], Option[String], Option[String])]
      while rows.next() do
        val asn = rows.getInt(2)
        // `wasNull` speaks of the column read last.
        val present = !rows.wasNull()
        found += ((rows.getString(1).nn, Option.when(present)(asn), Option(rows.getString(3)), Option(rows.getString(4))))
      found.result()

  /** Removes the entries of `valueType` (`asn`, `country`) the specs seeded, so that a rerun, and the cases of the suite that
    * follow, meet none: listed and removed through central's admin API, as an operator does. */
  def unseed(central: CentralApi, valueType: String): Task[Unit] =
    val operator = central.asAdmin(OperatorId)
    for
      listed <- operator.get("/antifraud/global/lists", "valueType" -> valueType, "limit" -> "500")
      ids <- ZIO.fromEither(listed.body.fromJson[Json.Obj]).mapBoth(
        message => RuntimeException(s"central did not list the $valueType entries: ${listed.status} ${listed.body} ($message)"),
        _.get("entries").collect { case Json.Arr(entries) => entries.toList }.getOrElse(Nil).flatMap:
          case entry: Json.Obj if entry.get("reason").contains(Json.Str(SeedReason)) => entry.get("id").collect { case Json.Str(id) => id }
          case _ => None,
      )
      _ <- ZIO.foreachDiscard(ids): id =>
        operator.deleteWithBody("/antifraud/global/lists", Json.Obj("id" -> Json.Str(id))).flatMap: removed =>
          ZIO.fail(RuntimeException(s"central did not remove the list entry $id: ${removed.status} ${removed.body}"))
            .unless(removed.status == zio.http.Status.NoContent)
    yield ()

  /** The entries made through central's admin API, as an operator does (`POST /antifraud/global/lists`): the way an entry
    * reaches the lists in a deployment. Auth validates them for central (a broad entry needs an expiry, an `allow` is for an
    * exact subject), so a case that seeds something it refuses fails here. The entries are global; the instances' next poll of
    * central and reload (a second each in the specs) is awaited by the caller. */
  def seed(central: CentralApi, entries: List[ListEntry]): Task[Unit] =
    val operator = central.asAdmin(OperatorId)
    ZIO.foreachDiscard(entries): entry =>
      val body = Json.Obj(
        Chunk(
          "listType" -> Json.Str(entry.listType),
          "valueType" -> Json.Str(entry.valueType),
          entry.phone.fold("value" -> Json.Str(entry.value))(phone => "phone" -> Json.Str(phone)),
          "shadow" -> Json.Bool(entry.shadow),
          "reason" -> Json.Str(SeedReason),
        ) ++ entry.expiresAt.map(at => "expiresAt" -> Json.Str(at.toString)),
      )
      operator.post("/antifraud/global/lists", body).flatMap: created =>
        ZIO.fail(
          RuntimeException(s"central refused the list entry $entry: ${created.status} ${created.body}"),
        ).unless(created.status == zio.http.Status.Created)

  /** What the entries the specs make say of why they were made, and what [[unseed]] knows them by. */
  private val SeedReason = "e2e"

  /** The user id edge would add for the operator who makes the entries. */
  private val OperatorId = "00000000-0000-0000-0000-0000000e2e03"
