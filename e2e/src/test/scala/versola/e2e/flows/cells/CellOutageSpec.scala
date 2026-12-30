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
  * The second cell is stopped and started again through the stand (`CellStand.stopSecond`, `startSecond`): the stand is shared by the
  * specs of a run, so the cell is started again before this spec ends, whatever happens, and the cells' states are put back by
  * `whileSecondTakesUsers`.
  *
  * Both cells are open at full weight while the spec runs, so without the fix about half of the starts would be placed at the
  * stopped cell and fail.
  */
object CellOutageSpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & CellStand]:

  // The diagnostics port `CellStand` starts the second cell on.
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
    yield CellStand.Cell("front", OAuthClient(client, config.copy(authUrl = config.edgeUrl)), config.edgeUrl, config.edgeUrl, config.edgeUrl)

  /** A sign-in started through edge with no cookie: the conversation cookie it was given, once the credential card is shown. */
  private def started(front: CellStand.Cell, client: CellStand.RegisteredClient): Task[String] =
    for
      authorize <- front.auth.authorize(clientId = Some(client.clientId), redirectUri = Some(client.redirectUri)).assertChallengeRedirect
      cookie = authorize.conversationCookie.get
      _ <- front.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
    yield cookie

  /** The processes of the second cell and what they were started with: the file the cell's configuration is in. */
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
              _ <- s.stopSecond
              stopped <- ready(client).map(!_)
              // Cookieless starts, each placed by edge: whichever of the two cells it was first placed at, it is served by the cell that is up.
              cookies <- ZIO.foreach(List.range(0, Starts))(_ => started(front, s.loginClient))
              // The issuer's own endpoints that carry no value to route by are placed the same way: a pushed authorization request and the discovery
              // document are answered by the cell that is up, whichever cell they were placed at first (`IssuerEndpoints`, placed anew once).
              pushed <- ZIO.foreach(List.range(0, Starts))(_ =>
                front.auth.pushAuthorization(
                  s.loginClient.clientId,
                  s.loginClient.clientSecret,
                  s.loginClient.redirectUri,
                ).map(_.isInstanceOf[PushedAuthorizationResult.Success]),
              )
              discovered <- ZIO.foreach(List.range(0, Starts))(_ =>
                client.batched(Request.get(URL.decode(s"${config.edgeUrl}/.well-known/openid-configuration").toOption.get)).map(_.status.code),
              )
              // The cell is back. The window after which edge places at it again is its own and a start is only a try.
              _ <- s.startSecond
              placedAgain <- started(front, s.loginClient)
                .repeat(Schedule.spaced(1.second) *> Schedule.recurUntil[String](_.startsWith(s"v1.${s.second.id}.")))
                .timeoutFail(RuntimeException(s"no start was placed at ${s.second.id} again within $BackWithin"))(BackWithin)
            yield (stopped, cookies, pushed, discovered, placedAgain)
            // The stand is shared by the specs of a run: the cell is started again whatever happened above.
          .tapError(_ => s.startSecond.ignore)
          (stopped, cookies, pushed, discovered, placedAgain) = outcome
        yield assertTrue(stopped).label("the second cell does not answer") &&
          assertTrue(cookies.size == Starts && cookies.forall(_.startsWith(s"v1.${s.first.id}.")))
            .label(s"every start was served by the cell that is up: $cookies") &&
          assertTrue(pushed.forall(identity)).label(s"every pushed authorization request at the issuer was answered while a cell is down: $pushed") &&
          assertTrue(
            discovered.forall(_ == 200),
          ).label(s"the discovery document at the issuer was answered every time while a cell is down: $discovered") &&
          assertTrue(placedAgain.startsWith(s"v1.${s.second.id}."))
            .label(s"the cell that came back takes placements again: $placedAgain")
    },
  )
