package versola.e2e.support

import zio.*
import zio.http.{Client, Request, Status, URL}
import zio.json.ast.Json

import java.nio.file.{Files, Path}
import java.sql.DriverManager
import java.util.concurrent.TimeUnit

/** A second cell beside the staged `auth` (versolauth/versola#604): another `auth` of the same build, with its own
  * database and its own `cell-id`, and both cells registered in central so that the staged edge routes by them.
  *
  * What a cell is, is a database of its own and a key of its own: the second `auth` is started on the running one's
  * `env.conf` with the database, the cell id and its key pair (`central.key-id`, `central.private-key`; generated here,
  * versolauth/versola#1050) replaced, and it migrates the database it is given. Both cells are registered with their
  * public keys, which is how central tells which of them calls it. Central, the signing keys and the clients are the
  * ones of the stack, so a token of either cell verifies everywhere.
  *
  * The registration changes how the staged edge reaches `auth` for every spec, so it lasts for the scope only: the
  * cells are removed and the edge is told again when it closes. Cell 2 is registered closed: nothing is placed in it
  * by the edge, and a spec reaches it by its own address or by a value that names it. The suite runs its specs one
  * after another (`build.sbt`), which is what makes this safe.
  *
  * @param first the staged `auth`, as cell [[E2EConfig.authCellId]]
  * @param second the cell this stand started
  * @param setups email-registration clients registered before the second cell started, so that it knows them from its
  *   first read of the configuration; each has an address nobody registered
  * @param passwordClient a client of the same tenant whose sign-in is an email and then a password, registered before
  *   the second cell started too: for a user who registered through one of `setups` and was given a password
  * @param loginClient a client of the same tenant whose sign-in is a login and password, or a passkey with no address
  *   typed, registered before the second cell started as well: the two ways to sign in that name the user only when
  *   they are submitted (versolauth/versola#1048)
  */
final case class CellStand(
    first: CellStand.Cell,
    second: CellStand.Cell,
    passwordClient: CellStand.RegisteredClient,
    loginClient: CellStand.RegisteredClient,
    /** A phone-code client of a tenant that lets a new number register, and a number nobody has: any number it asks a code for is
      * sent a real one, which is what the SMS budget counts (versolauth/versola#1052). Registered before the second cell started too. */
    phoneRegistration: Flows.Setup,
    private val setups: Ref[List[Flows.Setup]],
    private val states: (String, String) => Task[Unit],
    private val secondClosedAtFullWeight: Task[Unit],
    /** Stops the process of cell 2: the cell stays registered and does not answer. A spec that calls it starts the cell again
      * ([[startSecond]]) before it ends, whatever happens: the stand is shared by the specs of a run. */
    stopSecond: Task[Unit],
    /** Starts the process of cell 2 again, on the same configuration, database and ports, and waits until it is ready. */
    startSecond: Task[Unit],
    /** A third cell that lives for the scope of the effect that asks for it ([[CellStand.Doomed]]): a spec deletes it, so it cannot be one of
      * the two cells the other specs share. */
    doomed: ZIO[Scope, Throwable, CellStand.Doomed],
):
  private def takingUsers(first: Boolean, second: Boolean): Task[Unit] =
    states(if first then "open" else "closed", if second then "open" else "closed")

  /** Runs `effect` with cell 2 `draining` and cell 1 open, and puts the stand back whatever happens: while it runs, central
    * moves the users of cell 2 to cell 1 (versolauth/versola#1051). */
  def whileSecondDrains[R, A](effect: ZIO[R, Throwable, A]): ZIO[R, Throwable, A] =
    (states("open", "draining") *> effect).ensuring(takingUsers(true, false).orDie)

  /** Runs `effect` with cell 2 open and as heavy as cell 1, and closes it again whatever happens: while it runs, a new
    * sign-in through the edge is placed in either cell, and an address nobody holds may belong to either
    * (versolauth/versola#1052). The specs run one after another, so nothing else sees it. */
  def whileSecondTakesUsers[R, A](effect: ZIO[R, Throwable, A]): ZIO[R, Throwable, A] =
    (takingUsers(true, true) *> effect).ensuring(takingUsers(true, false).orDie)

  /** Runs `effect` with cell 2 the only cell that takes users, and puts the stand back whatever happens. This is how a
    * spec makes a user of cell 2: an address nobody holds is registered in the cell central names for it, whichever
    * cell it was typed in, and with one taking cell that cell is named for every address. */
  def whileOnlySecondTakesUsers[R, A](effect: ZIO[R, Throwable, A]): ZIO[R, Throwable, A] =
    (takingUsers(false, true) *> effect).ensuring(takingUsers(true, false).orDie)

  /** Runs `effect` with cell 2 `closed` but still carrying the weight of an open cell, and cell 1 open, and puts the stand back
    * whatever happens: a cell closed without its weight being taken away. No cell places anything in cell 2, but an address
    * nobody holds is sent there as often as to cell 1 (versolauth/versola#1052: the answer does not depend on the cells' states),
    * which is what makes a spec able to find one within a few tries. */
  def whileSecondClosedAtFullWeight[R, A](effect: ZIO[R, Throwable, A]): ZIO[R, Throwable, A] =
    (secondClosedAtFullWeight *> effect).ensuring(takingUsers(true, false).orDie)

  /** What makes `cell` the cell central names for an address nobody holds (versolauth/versola#1052): for cell 2, it is the one cell that takes users
    * while the address is typed; cell 1 is the one that takes them as the stand is. */
  def takesUsers(cell: CellStand.Cell): [R, A] => ZIO[R, Throwable, A] => ZIO[R, Throwable, A] =
    if cell.id == second.id then [R, A] => (effect: ZIO[R, Throwable, A]) => whileOnlySecondTakesUsers(effect)
    else [R, A] => (effect: ZIO[R, Throwable, A]) => effect

  /** The next registration setup whose address central names `cell` for, which is what a user of `cell` is registered by typing it there.
    *
    * Central picks the cell for an address nobody holds by a keyed hash over EVERY registered cell, weighing a cell that takes no users as 1
    * (versolauth/versola#1052), so with `cell` the only one that takes users about one address in a hundred is still another cell's, and a cell
    * reached directly does not hand a sign-in on (only an edge's forwarded request is handed over): it answers the first step as unavailable. The
    * answer is a property of the address, not of the time, so an address that is refused is not tried again: the same setup is tried with a new
    * address (a setup is a client and an address nobody has used, and the stand has only so many clients). The address is typed on a sign-in
    * that is not finished, so nothing is registered by it and the registration the caller makes starts a new one.
    *
    * @param taking what makes `cell` the cell that takes users for as long as the address is typed */
  def nextRegistrationAt(cell: CellStand.Cell, taking: [R, A] => ZIO[R, Throwable, A] => ZIO[R, Throwable, A]): Task[Flows.Setup] =
    def typedAtCell(setup: Flows.Setup): Task[Boolean] =
      for
        authorize <- cell.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
        cookie = authorize.conversationCookie.get
        card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
        typed <- cell.auth.submitEmail(cookie, setup.email.get, card.csrf)
      yield typed.response.status == Status.SeeOther
    def next(setup: Flows.Setup, tried: Int): Task[Flows.Setup] =
      for
        taken <- taking(typedAtCell(setup))
        chosen <-
          if taken then ZIO.succeed(setup)
          else if tried >= 20 then ZIO.fail(RuntimeException(s"${tried + 1} addresses in a row were not ${cell.id}'s"))
          else CentralApi.email("registration").flatMap(email => next(setup.copy(email = Some(email)), tried + 1))
      yield chosen
    nextRegistration.flatMap(next(_, 0))

  def nextRegistrationAt(cell: CellStand.Cell): Task[Flows.Setup] = nextRegistrationAt(cell, takesUsers(cell))

  /** A registration client and an address nobody has used. */
  def nextRegistration: Task[Flows.Setup] =
    setups.modify:
      case head :: tail => (ZIO.succeed(head), tail)
      case Nil => (ZIO.fail(RuntimeException("CellStand ran out of registration setups; raise CellStand.Setups")), Nil)
    .flatten

object CellStand:
  val SecondCellId = "local-2"

  /** How many registration setups are made up front. */
  val Setups = 60

  /** A client as a spec uses it at `/authorize` and `/token`. */
  final case class RegisteredClient(clientId: String, clientSecret: String, redirectUri: String)

  /** An email address and then a password, no code: the first factor a handed-over sign-in lands on is not always a code. */
  private val emailPasswordAuthFlow: Json = Json.Obj(
    "primary" -> Json.Obj(
      "credentials" -> Json.Arr(Json.Str("email")),
      "inlinePassword" -> Json.Bool(false),
      "factors" -> Json.Arr(Json.Obj("type" -> Json.Str("password"), "required" -> Json.Bool(true))),
    ),
    "passkey" -> Json.Null,
    "equivalents" -> Json.Obj(),
    "otpType" -> Json.Str("email"),
  )

  private val RedirectUri = "http://localhost:3000"

  /** @param auth the cell reached by its own address, as nothing in front of it would route */
  /** @param serviceUrl the cell's additional listener, where central and the edge make their own calls to it */
  final case class Cell(id: String, auth: OAuthClient, url: String, mutualTlsUrl: String, serviceUrl: String)

  /** The four listeners of a cell's process. */
  private final case class Ports(http: Int, diagnostics: Int, additional: Int, mutualTls: Int)

  private val SecondPorts = Ports(http = 9051, diagnostics = 9052, additional = 9057, mutualTls = 9058)

  /** The cell a spec deletes ([[Doomed]]): ports of its own, so that it runs beside the other two. */
  private val DoomedPorts = Ports(http = 9061, diagnostics = 9062, additional = 9067, mutualTls = 9068)

  private val Port = SecondPorts.http
  private val AdditionalPort = SecondPorts.additional
  private val MutualTlsPort = SecondPorts.mutualTls

  private val StartTimeout = 4.minutes

  /** The partition of the staged central: the one it wrote at its first start. A central serves one partition and nobody creates one, so every spec that
    * registers a region or a cell does it in this one. */
  def partition(central: CentralApi): Task[String] =
    central
      .get("/configuration/topology")
      .flatMap(_.obj)
      .map(_.objs("partitions").headOption.flatMap(_.str("id")))
      .someOrFail(RuntimeException("the staged central has no partition: it writes one at start"))

  private val Region = "e2e-stand-region"

  /** `postgres { url, user, password }` of the running auth's `env.conf`: the server the second cell's database is made on. */
  private case class Database(url: String, user: String, password: String):
    /** The same server and options, another database. */
    def named(database: String): String =
      val (base, query) = url.span(_ != '?')
      base.take(base.lastIndexOf('/') + 1) + database + query

    def name: String = url.takeWhile(_ != '?').drop(url.takeWhile(_ != '?').lastIndexOf('/') + 1)

  private def databaseOf(envConf: String): Task[Database] =
    ZIO.attemptBlocking(Files.readString(Path.of(envConf))).flatMap: text =>
      val block = text.drop(text.indexOf("\npostgres {"))
      def value(key: String) = s"""(?m)^\\s*$key\\s*=\\s*"([^"]*)"""".r.findFirstMatchIn(block).map(_.group(1))
      ZIO.fromOption(for url <- value("url"); user <- value("user"); password <- value("password") yield Database(url, user, password))
        .orElseFail(RuntimeException(s"no postgres block with url, user and password in $envConf"))

  /** A database of the second cell's own, empty: the cell migrates it when it starts. Dropped first, so that a run
    * starts from nothing whatever an earlier one left. */
  private def freshDatabase(server: Database, name: String): Task[Unit] =
    ZIO.attemptBlocking:
      val connection = DriverManager.getConnection(server.url, server.user, server.password).nn
      try
        val statement = connection.createStatement().nn
        try
          statement.execute(s"DROP DATABASE IF EXISTS $name WITH (FORCE)")
          statement.execute(s"CREATE DATABASE $name")
        finally statement.close()
      finally connection.close()
    .unit

  /** The second cell's process, which a spec may stop and start again ([[CellStand.stopSecond]], [[CellStand.startSecond]]): the
    * configuration file is written once, and whichever process is running when the stand is released is the one that is stopped. */
  private final class Launched(val log: Path, start: Task[Process], running: Ref[Option[Process]]):
    def current: Task[Process] = running.get.someOrFail(RuntimeException("the second cell is stopped"))
    def stop: Task[Unit] =
      running.getAndSet(None).flatMap(ZIO.foreachDiscard(_)(process =>
        ZIO.attemptBlocking {
          process.destroy()
          if !process.waitFor(30, TimeUnit.SECONDS) then process.destroyForcibly()
          ()
        },
      ))
    def startAgain: Task[Process] = stop *> start.tap(process => running.set(Some(process)))

  private def launch(
      config: E2EConfig,
      database: String,
      key: CellIdentity.ServiceKey,
      cellId: String,
      ports: Ports,
  ): ZIO[Scope, Throwable, Launched] =
    for
      files <- ZIO.acquireRelease(
        ZIO.attemptBlocking:
          val conf = Files.createTempFile("e2e-cell-", ".conf").nn
          // `E2E_KEEP_CELL_LOGS=<directory>`: the log of the cell is written there, as `<cell id>.log`, and is not deleted when the stand is released.
          val kept = sys.env.get("E2E_KEEP_CELL_LOGS").map(directory => Path.of(directory).resolve(s"$cellId.log"))
          val log = kept.getOrElse(Files.createTempFile("e2e-cell-", ".log").nn)
          // Appended, so each replaces what the running auth's file says: a later definition of a key wins.
          // `mutual-tls.external-url` is NOT replaced: it is the issuer's name for the listener, the same in every cell,
          // like `jwt.issuer`. A device signs the `htu` of its proof before anyone knows which cell will answer (a
          // sign-in may be handed on), so a cell that named its own listener differently would refuse that proof.
          val overrides =
            s"""
               |cell-id = "$cellId"
               |central.key-id = "${key.keyId}"
               |central.private-key = "${key.encoded}"
               |postgres.url = "$database"
               |""".stripMargin
          // A further cell has no `bootstrap` block (gen-env writes none when it is given central's public key): the administrator
          // lives in the cell central's directory names, and a cell that made one of its own would refuse its sign-in instead of handing
          // it over. The running auth's file has the block, so it is taken out, not overridden.
          val withoutBootstrap = Files.readString(Path.of(config.authEnvConf)).replaceAll("(?ms)^bootstrap\\s*\\{.*?^\\}\\s*$", "")
          Files.writeString(conf, withoutBootstrap + overrides)
          (conf, log, kept.isDefined),
      )((conf, log, kept) => ZIO.attemptBlocking { Files.deleteIfExists(conf); if !kept then Files.deleteIfExists(log) }.ignore)
      (conf, log, _) = files
      start = ZIO.attemptBlocking:
        // From the repository root, as the staged auth is started: a service finds its migrations under the directory
        // it runs in, and this one has a database to migrate.
        val root = Path.of(config.authEnvConf).toAbsolutePath.nn.normalize.nn.getParent.nn.getParent.nn.getParent.nn
        val launcher = Path.of(config.authLauncher).toAbsolutePath.nn.normalize.nn.toString
        val builder = ProcessBuilder(
          launcher,
          s"-Denv.path=$conf",
        ).directory(root.toFile).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile))
        Map("PORT" -> ports.http, "DPORT" -> ports.diagnostics, "APORT" -> ports.additional, "MPORT" -> ports.mutualTls)
          .foreach((key, value) => builder.environment().nn.put(key, value.toString))
        // Its database is empty at the first start: this is the one instance of the suite that migrates.
        builder.environment().nn.put("RUN_MIGRATIONS", "true")
        builder.environment().nn.putIfAbsent("HTTP_CLIENT_POOL_SIZE", "10")
        builder.start().nn
      running <- Ref.make(Option.empty[Process])
      launched = Launched(log, start, running)
      _ <- ZIO.acquireRelease(launched.startAgain)(_ => launched.stop.ignore)
    yield launched

  private def awaitReady(process: Process, log: Path, client: Client, ports: Ports): Task[Unit] =
    val ready = ZIO.scoped(client.request(Request.get(URL.decode(s"http://localhost:${ports.diagnostics}/readiness").toOption.get)))
      .map(_.status.isSuccess).catchAll(_ => ZIO.succeed(false))
    (ready <*> ZIO.attemptBlocking(!process.isAlive))
      .repeat(Schedule.spaced(1.second) *> Schedule.recurUntil[(Boolean, Boolean)]((r, stopped) => r || stopped))
      .timeout(StartTimeout)
      .flatMap:
        case Some((true, _)) => ZIO.unit
        case _ =>
          ZIO.attemptBlocking(Files.readString(log)).flatMap(out =>
            ZIO.fail(RuntimeException(s"the second cell did not become ready:\n${out.takeRight(4000)}")),
          )

  /** A third cell for the one spec that deletes a cell: another `auth` of the same build with its own database and key, registered in the stand's
    * region as `closed` with no weight, under an id made up for this run (an id of a deleted cell is never registered again). It runs beside the
    * other two, on ports of its own, and is stopped and removed when the scope closes, whether or not the spec deleted it.
    *
    * @param cell the cell reached by its own address
    * @param stop stops its process: the cell stays registered and does not answer
    * @param takesUsers runs the effect with this the only cell that takes users, and puts the stand back whatever happens: an address nobody holds
    *   is registered in the cell central names for it, and with one taking cell that cell is named for every address
    * @param closed puts it back to `closed` with no weight, which is the state it has to be in to be deleted */
  final case class Doomed(cell: Cell, stop: Task[Unit], takesUsers: [R, A] => ZIO[R, Throwable, A] => ZIO[R, Throwable, A], closed: Task[Unit])

  private def doomedCell(
      config: E2EConfig,
      client: Client,
      oauth: OAuthClient,
      central: CentralApi,
      edge: EdgeApi,
      server: Database,
      pin: String,
      region: String,
  ): ZIO[Scope, Throwable, Doomed] =
    for
      suffix <- Random.nextIntBounded(0xffffff).map(n => f"$n%06x")
      id = s"e2e-doomed-$suffix"
      database = s"${server.name}_cell3"
      key <- CellIdentity.generate(s"auth-$id-e2e")
      publicKey <- key.publicJwk
      firstKey <- CellIdentity.stagedAuth(config).flatMap(_.publicJwk)
      url = s"http://localhost:${DoomedPorts.http}"
      serviceUrl = s"http://localhost:${DoomedPorts.additional}"
      mutualTlsUrl = s"https://localhost:${DoomedPorts.mutualTls}"
      _ <- ZIO.acquireRelease(freshDatabase(server, database))(_ => dropDatabase(server, database).ignore)
      put = (state: String, weight: Int) =>
        central.put(
          "/configuration/cells",
          cell(id, url, serviceUrl, mutualTlsUrl, pin, state = state, weight = weight, publicKey = publicKey),
        ).flatMap(accepted(s"the state of cell $id", _))
      putFirst = (state: String, weight: Int) =>
        central
          .put(
            "/configuration/cells",
            cell(
              config.authCellId,
              config.authUrl,
              config.authAdditionalUrl,
              config.authMutualTlsUrl,
              pin,
              state = state,
              weight = weight,
              publicKey = firstKey,
            ),
          )
          .flatMap(accepted(s"the state of cell ${config.authCellId}", _))
      // Registered before it starts, closed: central knows an auth by its key, and a cell it does not know cannot read the configuration.
      _ <- ZIO.acquireRelease(
        central.post(
          "/configuration/cells",
          cell(id, url, serviceUrl, mutualTlsUrl, pin, state = "closed", weight = 0, publicKey = publicKey),
        ).flatMap(accepted(s"cell $id", _)) *>
          edge.syncConfiguration,
      )(_ =>
        // Deleted by the spec, or not: whatever is left is taken away, and nothing to remove is not an error.
        (central.put("/configuration/cells", cell(id, url, serviceUrl, mutualTlsUrl, pin, state = "closed", weight = 0, publicKey = publicKey)) *>
          central.delete("/configuration/cells", "cellId" -> id, "lost" -> "true")).ignore *>
          CentralDatabase.forgetRetiredCells(List(id)).ignore *> edge.syncConfiguration.ignore,
      )
      launched <- launch(config, server.named(database), key, id, DoomedPorts)
      _ <- launched.current.flatMap(awaitReady(_, launched.log, client, DoomedPorts))
    yield Doomed(
      cell = Cell(
        id,
        OAuthClient(client, config.copy(authUrl = url, authAdditionalUrl = serviceUrl, authCellId = id)),
        url,
        mutualTlsUrl,
        serviceUrl,
      ),
      stop = launched.stop,
      takesUsers = [R, A] =>
        (effect: ZIO[R, Throwable, A]) =>
          (putFirst("closed", 0) *> put("open", 100) *> edge.syncConfiguration *> effect)
            .ensuring((put("closed", 0) *> putFirst("open", 100) *> edge.syncConfiguration).orDie),
      closed = put("closed", 0) *> edge.syncConfiguration.unit,
    )

  /** Removes from central's directory the users of `cell` and their moves. The identifiers go with their user (the foreign key cascades). */
  private def forgetUsersOf(central: Database, cell: String): Task[Unit] =
    ZIO.attemptBlocking:
      val connection = DriverManager.getConnection(central.url, central.user, central.password).nn
      try
        val moves =
          connection.prepareStatement("DELETE FROM user_moves WHERE user_id IN (SELECT user_id FROM user_directory WHERE cell_id = ?)").nn
        try
          moves.setString(1, cell)
          moves.executeUpdate()
        finally moves.close()
        val users = connection.prepareStatement("DELETE FROM user_directory WHERE cell_id = ?").nn
        try
          users.setString(1, cell)
          users.executeUpdate()
        finally users.close()
      finally connection.close()
    .unit

  private def dropDatabase(server: Database, name: String): Task[Unit] =
    ZIO.attemptBlocking:
      val connection = DriverManager.getConnection(server.url, server.user, server.password).nn
      try
        val statement = connection.createStatement().nn
        try statement.execute(s"DROP DATABASE IF EXISTS $name WITH (FORCE)")
        finally statement.close()
      finally connection.close()
    .unit

  private def cell(
      id: String,
      internalUrl: String,
      serviceUrl: String,
      mutualTlsUrl: String,
      pin: String,
      state: String,
      weight: Int,
      publicKey: Json.Obj,
  ): Json.Obj =
    Json.Obj(
      "id" -> Json.Str(id),
      "regionId" -> Json.Str(Region),
      "internalUrl" -> Json.Str(internalUrl),
      // the additional listener: where central and the edge make their own calls to the cell
      "serviceUrl" -> Json.Str(serviceUrl),
      "mtlsUrl" -> Json.Str(mutualTlsUrl),
      "trustedCertificates" -> Json.Arr(Json.Str(pin)),
      "state" -> Json.Str(state),
      "weight" -> Json.Num(weight),
      "publicKeys" -> Json.Arr(publicKey),
    )

  private def accepted(what: String, result: ApiResult, also: Status*): Task[Unit] =
    ZIO.fail(RuntimeException(s"$what refused: ${result.status} ${result.body}"))
      .unless(result.status.isSuccess || also.contains(result.status)).unit

  /** Registers both cells and tells the staged edge; removes them and tells it again when the scope closes. */
  private def registered(central: CentralApi, edge: EdgeApi, first: Json.Obj, second: Json.Obj): ZIO[Scope, Throwable, Unit] =
    def closed(cell: Json.Obj) = Json.Obj(cell.fields.map((key, value) => if key == "state" then key -> Json.Str("closed") else key -> value))
    def id(cell: Json.Obj) = cell.get("id").flatMap(_.asString).getOrElse("")
    // What an earlier run that was stopped left: the same removal as at the end, and nothing to remove is not an error.
    val remove =
      ZIO.foreachDiscard(List(first, second))(cell =>
        (central.put("/configuration/cells", closed(cell)) *> central.delete("/configuration/cells", "cellId" -> id(cell), "lost" -> "true")).ignore,
      ) *> central.delete("/configuration/regions", "regionId" -> Region).ignore *>
        // The removal above is a deletion of cells that are gone, which records the cell that answers for each; these are the stand's own
        // cells, registered again by the next spec ([[CentralDatabase.forgetRetiredCells]]).
        CentralDatabase.forgetRetiredCells(List(first, second).map(id)).ignore *> edge.syncConfiguration.ignore
    ZIO.acquireRelease(
      for
        _ <- remove
        partition <- partition(central)
        region <- central.post("/configuration/regions", Json.Obj("id" -> Json.Str(Region), "partitionId" -> Json.Str(partition)))
        _ <- accepted("the stand's region", region)
        one <- central.post("/configuration/cells", closed(first))
        _ <- accepted("the first cell", one)
        _ <- opened(central, first)
        two <- central.post("/configuration/cells", second)
        _ <- accepted("the second cell", two)
        _ <- edge.syncConfiguration
      yield (),
    )(_ => remove)

  /** The leaf of auth's own listener, which is what an edge pins a cell by; both cells present the same one. */
  private def pinOf(config: E2EConfig): Task[String] =
    ZIO.attemptBlocking(Files.readString(Path.of(config.authMutualTlsTrustedCertificates).resolveSibling("server.crt")).trim)

  /** Registers the stand's partition and region and the staged `auth` as the cell [[E2EConfig.authCellId]], `open` with a weight of 100, and tells
    * the staged edge: what an operator does to turn an installation that ran with one `auth` and no cells into one with cells. Nothing is removed
    * afterwards; the caller owns the stand. */
  def registerFirstCell(config: E2EConfig, central: CentralApi, edge: EdgeApi): Task[Unit] =
    for
      firstKey <- CellIdentity.stagedAuth(config)
      firstPublicKey <- firstKey.publicJwk
      pin <- pinOf(config)
      partition <- partition(central)
      region <- central.post("/configuration/regions", Json.Obj("id" -> Json.Str(Region), "partitionId" -> Json.Str(partition)))
      _ <- accepted("the stand's region", region, Status.Conflict)
      one <- central.post(
        "/configuration/cells",
        cell(
          config.authCellId,
          config.authUrl,
          config.authAdditionalUrl,
          config.authMutualTlsUrl,
          pin,
          state = "closed",
          weight = 100,
          publicKey = firstPublicKey,
        ),
      )
      _ <- accepted("the first cell", one)
      _ <- opened(
        central,
        cell(
          config.authCellId,
          config.authUrl,
          config.authAdditionalUrl,
          config.authMutualTlsUrl,
          pin,
          state = "open",
          weight = 100,
          publicKey = firstPublicKey,
        ),
      )
      _ <- edge.syncConfiguration
    yield ()

  /** A cell is registered closed and then opened: a cell put into the state that takes users is asked what it is configured with (what central does
    * for any cell it opens), which it can be asked only once it is registered, so a cell created `open` is refused. Central takes a registered cell
    * into its memory on a notification, so the opening is tried again for a short while. */
  private def opened(central: CentralApi, openCell: Json.Obj): Task[Unit] =
    central.put("/configuration/cells", openCell).flatMap(accepted("opening the first cell", _))
      .retry(Schedule.spaced(500.millis) && Schedule.recurs(40))

  /** Registers the second cell only, for a stand whose first cell is already registered ([[registerFirstCell]]). It stays registered when the scope
    * closes (the process is stopped): the caller, a run on a stand that is thrown away afterwards, owns the registrations. A release that calls central
    * runs while the test runtime shuts down and is interrupted there, which ends the run in an error. */
  private def registeredSecond(central: CentralApi, edge: EdgeApi, second: Json.Obj): ZIO[Scope, Throwable, Unit] =
    central.post("/configuration/cells", second).flatMap(accepted("the second cell", _)) *> edge.syncConfiguration

  val layer: ZLayer[E2EConfig & Client & OAuthClient & CentralApi & EdgeApi, Throwable, CellStand] =
    ZLayer.scoped(build(firstRegistered = false))

  /** The same stand, made by an effect, for a stand whose first cell was registered by [[registerFirstCell]] and is not removed: the second cell is
    * added to it, started and registered closed. Its process lives as long as the scope; its registration is left (see [[registeredSecond]]). */
  val joined: ZIO[Scope & E2EConfig & Client & OAuthClient & CentralApi & EdgeApi, Throwable, CellStand] =
    build(firstRegistered = true)

  private def build(firstRegistered: Boolean): ZIO[Scope & E2EConfig & Client & OAuthClient & CentralApi & EdgeApi, Throwable, CellStand] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
      oauth <- ZIO.service[OAuthClient]
      central <- ZIO.service[CentralApi]
      edge <- ZIO.service[EdgeApi]
      // Before the second cell starts: it reads the configuration once at start-up and then on its refresh interval.
      setups <- ZIO.foreach(List.range(0, Setups))(_ => Flows.setupEmailRegistration().provideEnvironment(ZEnvironment(oauth)))
      passwordClientId <- CentralApi.id("cell-stand-password")
      passwordClient <- oauth.registerClient(
        passwordClientId,
        "Cell stand: email and password",
        Set(RedirectUri),
        allowedScopes = Set("openid", "email"),
        authFlow = Some(emailPasswordAuthFlow),
      ).success
      // The tenant's settings as `Flows.layer` leaves them (the exact call: it overwrites every field), which this spec
      // does not run: a passkey is enrolled and used here, and its origin is one of those settings.
      _ <- oauth.upsertChallengeSettings(
        acrVocabulary = Map(Acr.OtpLevel -> List("otp"), Acr.PasswordLevel -> List("password"), Acr.PasskeyLevel -> List("passkey")),
        mtlsCertificateHeader = Some(OAuthClient.mtlsCertificateHeader),
        mtlsCertificateEncoding = Some("urlEncodedPem"),
      )
      loginClientId <- CentralApi.id("cell-stand-login")
      loginClient <- oauth.registerClient(
        loginClientId,
        "Cell stand: login and password, or a passkey",
        Set(RedirectUri),
        allowedScopes = Set("openid", "offline_access"),
        authFlow = Some(Flows.loginPasswordPasskeyAuthFlow),
      ).success
      phoneRegistration <- Flows.setupPhoneRegistration().provideEnvironment(ZEnvironment(oauth))
      // Each cell is known to central by its own key: the staged auth's, which central's configuration lists as `auth.public-keys`
      // (the cell it is configured with is this one), and one generated for the second cell, whose kid no other key has.
      firstKey <- CellIdentity.stagedAuth(config)
      secondKey <- CellIdentity.generate(s"auth-$SecondCellId-e2e")
      firstPublicKey <- firstKey.publicJwk
      secondPublicKey <- secondKey.publicJwk
      server <- databaseOf(config.authEnvConf)
      database = s"${server.name}_cell2"
      _ <- freshDatabase(server, database)
      // What central's directory still holds of the users of an earlier run's second cell, whose database has just been dropped: left there,
      // a drain or a rebalance of the cell finds users the cell does not have.
      centralDatabase <- databaseOf(config.centralEnvConf)
      _ <- forgetUsersOf(centralDatabase, SecondCellId)
      // The leaf of auth's own listener, which is what an edge pins a cell by; both cells present the same one.
      pin <- pinOf(config)
      secondUrl = s"http://localhost:$Port"
      secondServiceUrl = s"http://localhost:$AdditionalPort"
      secondMutualTlsUrl = s"https://localhost:$MutualTlsPort"
      // Registered before the second cell starts: central knows an auth by its key, and a cell that central does not
      // know cannot read the configuration it starts with (versolauth/versola#1050).
      firstCell = cell(
        config.authCellId,
        config.authUrl,
        config.authAdditionalUrl,
        config.authMutualTlsUrl,
        pin,
        state = "open",
        weight = 100,
        publicKey = firstPublicKey,
      )
      secondCell = cell(SecondCellId, secondUrl, secondServiceUrl, secondMutualTlsUrl, pin, state = "closed", weight = 0, publicKey = secondPublicKey)
      _ <-
        if firstRegistered then registeredSecond(central, edge, secondCell)
        else registered(central, edge, first = firstCell, second = secondCell)
      launched <- launch(config, server.named(database), secondKey, SecondCellId, SecondPorts)
      _ <- launched.current.flatMap(awaitReady(_, launched.log, client, SecondPorts))
      unused <- Ref.make(setups)
      // An open cell takes users with a weight of 100; a closed and a draining one take none, unless the spec says otherwise.
      placed = (id: String, url: String, serviceUrl: String, mutualTlsUrl: String, key: Json.Obj, state: String, weight: Int) =>
        central
          .put("/configuration/cells", cell(id, url, serviceUrl, mutualTlsUrl, pin, state = state, weight = weight, publicKey = key))
          .flatMap(accepted(s"the state of cell $id", _))
    yield CellStand(
      first = Cell(config.authCellId, oauth, config.authUrl, config.authMutualTlsUrl, config.authAdditionalUrl),
      second = Cell(
        SecondCellId,
        OAuthClient(
          client,
          config.copy(authUrl = secondUrl, authAdditionalUrl = secondServiceUrl, authCellId = SecondCellId),
        ),
        secondUrl,
        secondMutualTlsUrl,
        secondServiceUrl,
      ),
      passwordClient = RegisteredClient(passwordClientId, passwordClient.secret, RedirectUri),
      loginClient = RegisteredClient(loginClientId, loginClient.secret, RedirectUri),
      phoneRegistration = phoneRegistration,
      states = (firstState, secondState) =>
        placed(
          config.authCellId,
          config.authUrl,
          config.authAdditionalUrl,
          config.authMutualTlsUrl,
          firstPublicKey,
          firstState,
          if firstState == "open" then 100 else 0,
        ) *>
          placed(
            SecondCellId,
            secondUrl,
            secondServiceUrl,
            secondMutualTlsUrl,
            secondPublicKey,
            secondState,
            if secondState == "open" then 100 else 0,
          ) *>
          edge.syncConfiguration.unit,
      secondClosedAtFullWeight =
        placed(config.authCellId, config.authUrl, config.authAdditionalUrl, config.authMutualTlsUrl, firstPublicKey, "open", 100) *>
          placed(SecondCellId, secondUrl, secondServiceUrl, secondMutualTlsUrl, secondPublicKey, "closed", 100) *>
          edge.syncConfiguration.unit,
      setups = unused,
      stopSecond = launched.stop,
      startSecond = launched.startAgain.flatMap(awaitReady(_, launched.log, client, SecondPorts)),
      doomed = doomedCell(config, client, oauth, central, edge, server, pin, region = Region),
    )
