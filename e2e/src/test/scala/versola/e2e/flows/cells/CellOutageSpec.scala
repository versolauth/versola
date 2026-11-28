package versola.e2e.flows.cells

import versola.e2e.support.{*, given}
import zio.*
import zio.http.{Client, Request, URL}
import zio.test.*

import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** A cell that is down does not take the sign-ins of the others with it (versolauth/versola#557): the staged edge places a new
  * sign-in, which carries no routing value yet, at an open cell, and once a cell has not answered it places new sign-ins at the
  * cells that do, for a short time, and retries the sign-in it was in the middle of at another cell.
  *
  * The second cell is stopped by finding its process (the one `CellStand` started, which is the only one with `-Denv.path` naming
  * a file `e2e-cell-*`) and started again with the same launcher, configuration and ports. `CellStand` has no handle to stop and
  * start the cell, and it is not edited for this: what this spec does to the cell is its own. The cell is left stopped when the spec ends (the process this spec started is
  * stopped with the test, and `CellStand` stops its own, which is already gone), and the cells' states are put back by `whileSecondTakesUsers`.
  *
  * Both cells are open at full weight while the spec runs, so without the fix about half of the starts would be placed at the
  * stopped cell and fail.
  */
object CellOutageSpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & CellStand]:

  // The ports `CellStand` starts the second cell on: `PORT`, `DPORT`, `APORT`, `MPORT`.
  private val SecondCellEnvironment = Map("PORT" -> "9051", "DPORT" -> "9052", "APORT" -> "9057", "MPORT" -> "9058")
  private val DiagnosticsUrl = "http://localhost:9052/readiness"

  /** The sign-ins started while the cell is down. */
  private val Starts = 12

  /** How long the stopped cell is given to be placed at again once it is back: edge sets a cell aside for 30 s, and the cell
    * itself takes a while to start. */
  private val BackWithin = 5.minutes

  override val bootstrap: ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & CellStand] =
    val base = E2EConfig.live ++ Client.default
    val clients = base >>> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)
    base ++ ((base ++ clients) >+> CellStand.layer)

  override val aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] =
    Chunk(TestAspect.withLiveClock, TestAspect.sequential, TestAspect.timeout(10.minutes))

  /** The issuer's address as a browser has it once it is an edge's. */
  private val front: ZIO[E2EConfig & Client, Nothing, CellStand.Cell] =
    for
      config <- ZIO.service[E2EConfig]
      client <- ZIO.service[Client]
    yield CellStand.Cell("front", OAuthClient(client, config.copy(authUrl = config.edgeUrl)), config.edgeUrl, config.edgeUrl)

  /** A sign-in started through edge with no cookie: the conversation cookie it was given, once the credential card is shown. */
  private def started(front: CellStand.Cell, client: CellStand.RegisteredClient): Task[String] =
    for
      authorize <- front.auth.authorize(clientId = Some(client.clientId), redirectUri = Some(client.redirectUri)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      _ <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
    yield cookie

  /** The processes of the second cell and what they were started with: the file the cell's configuration is in. */
  private def secondCell: Task[(List[ProcessHandle], Option[String])] =
    ZIO.attemptBlocking:
      val handles = ProcessHandle.allProcesses().nn.iterator().nn.asScala.toList.filter(handle => envPath(handle).isDefined)
      (handles, handles.flatMap(envPath).headOption)

  private def envPath(handle: ProcessHandle): Option[String] =
    Option(handle.info().nn.arguments().nn.orElse(null))
      .flatMap(_.find(argument => argument.startsWith("-Denv.path=") && argument.contains("e2e-cell-")))
      .map(_.stripPrefix("-Denv.path="))

  /** Stops the second cell, children first, and waits until nothing of it is alive. */
  private def stopSecondCell: Task[Option[String]] =
    secondCell.flatMap: (handles, conf) =>
      ZIO.attemptBlocking:
        val all = handles.flatMap(handle => handle.descendants().nn.iterator().nn.asScala.toList :+ handle).distinct
        all.foreach(_.destroy())
        all.foreach: handle =>
          Try(handle.onExit().nn.get(30, TimeUnit.SECONDS)).failed.foreach(_ => handle.destroyForcibly())
        conf

  /** Starts the second cell again as `CellStand` did: the same launcher and configuration file, the same ports, from the repository
    * root. Its database was migrated by the first run. The process is stopped when `scope` closes. */
  private def startSecondCell(config: E2EConfig, conf: String): ZIO[Scope, Throwable, Unit] =
    ZIO.acquireRelease(
      ZIO.attemptBlocking:
        val root = Path.of(config.authEnvConf).toAbsolutePath.nn.normalize.nn.getParent.nn.getParent.nn.getParent.nn
        val launcher = Path.of(config.authLauncher).toAbsolutePath.nn.normalize.nn.toString
        val log = Files.createTempFile("e2e-cell-outage-", ".log").nn
        val builder = ProcessBuilder(launcher, s"-Denv.path=$conf").directory(root.toFile).redirectErrorStream(true).redirectOutput(log.toFile)
        SecondCellEnvironment.foreach((key, value) => builder.environment().nn.put(key, value))
        builder.environment().nn.put("RUN_MIGRATIONS", "true")
        builder.environment().nn.putIfAbsent("HTTP_CLIENT_POOL_SIZE", "10")
        (builder.start().nn, log),
    )((process, log) =>
      ZIO.attemptBlocking {
        process.destroy()
        if !process.waitFor(30, TimeUnit.SECONDS) then process.destroyForcibly()
        Files.deleteIfExists(log)
      }.ignore,
    ).unit

  private def ready(client: Client): UIO[Boolean] =
    client.batched(Request.get(URL.decode(DiagnosticsUrl).toOption.get)).map(_.status.isSuccess).catchAll(_ => ZIO.succeed(false))

  override def spec = suite("a cell that does not answer")(
    test("new sign-ins through edge are all placed at the cell that answers, and the cell is placed at again once it is back") {
      ZIO.scoped:
        for
          s <- ZIO.service[CellStand]
          config <- ZIO.service[E2EConfig]
          client <- ZIO.service[Client]
          front <- front
          outcome <- s.whileSecondTakesUsers:
            for
              // With both cells answering, placements reach both (the stand makes them equally heavy); nothing to assert about the split
              // beyond that a start is served.
              _ <- started(front, s.loginClient)
              conf <- stopSecondCell.flatMap(ZIO.fromOption(_).orElseFail(RuntimeException("the second cell's process was not found")))
              stopped <- ready(client).map(!_)
              // Cookieless starts, each placed by edge: whichever of the two cells it was first placed at, it is served by the cell that is up.
              cookies <- ZIO.foreach(List.range(0, Starts))(_ => started(front, s.loginClient))
              // The cell is back. The window after which edge places at it again is its own and a start is only a try.
              _ <- startSecondCell(config, conf)
              _ <- ready(client).repeat(Schedule.spaced(1.second) *> Schedule.recurUntil[Boolean](identity)).timeoutFail(
                RuntimeException("the second cell did not become ready again"),
              )(BackWithin)
              placedAgain <- started(front, s.loginClient)
                .repeat(Schedule.spaced(1.second) *> Schedule.recurUntil[String](_.startsWith(s"v1.${s.second.id}.")))
                .timeoutFail(RuntimeException(s"no start was placed at ${s.second.id} again within $BackWithin"))(BackWithin)
            yield (stopped, cookies, placedAgain)
          (stopped, cookies, placedAgain) = outcome
        yield assertTrue(stopped).label("the second cell does not answer") &&
          assertTrue(cookies.size == Starts && cookies.forall(_.startsWith(s"v1.${s.first.id}.")))
            .label(s"every start was served by the cell that is up: $cookies") &&
          assertTrue(placedAgain.startsWith(s"v1.${s.second.id}."))
            .label(s"the cell that came back takes placements again: $placedAgain")
    },
  )
