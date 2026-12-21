package versola.e2e.flows.cells

import versola.e2e.support.{*, given}
import zio.*
import zio.http.{Client, Status}
import zio.json.EncoderOps
import zio.json.ast.Json
import zio.test.*

/** Moving part of a cell to another (`POST /configuration/cells/rebalance`, versolauth/versola#1051) on the two cells of [[CellStand]]: users of cell 2 are
  * moved to cell 1 by central's drain loop, the rebalance ends when it has started what it was asked for, and it asks for no more than the cell has.
  *
  * Users are made through central's admin API while cell 2 is the one cell that takes users, so the directory places them in it; the outbox is flushed
  * so that the cell holds them before they are moved. The cells' states are put back by the stand whatever happens.
  */
object CellRebalanceSpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & CellStand]:

  override val bootstrap: ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & E2EConfig & Client & CellStand] =
    val base = E2EConfig.live ++ Client.default
    val clients = base >>> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)
    base ++ ((base ++ clients) >+> CellStand.layer)

  override val aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] =
    Chunk(TestAspect.withLiveClock, TestAspect.sequential, TestAspect.timeout(10.minutes))

  private val stand = ZIO.service[CellStand]

  private def number(of: Json.Obj, name: String): Option[Long] =
    of.get(name).flatMap(_.asNumber).map(_.value.longValue)

  private def cellOfTopology(central: CentralApi, id: String): Task[Json.Obj] =
    central.get("/configuration/topology").flatMap(_.items("cells")).flatMap: cells =>
      ZIO.fromOption(cells.find(_.str("id").contains(id))).orElseFail(RuntimeException(s"the topology has no cell $id"))

  /** The users central counts in a cell, read from the topology. The count is part of the cell's status, which central works out once in
    * `user-moves.cell-status-ttl` (15 s) and answers from memory in between, so a read right after a change can be the count from before it. The count is read
    * again, with a bound, until it is not `stale`, the one read before the change (awaited: the status is worked out again). */
  private def usersAfterChange(central: CentralApi, cell: String, stale: Option[Long]): Task[Long] =
    cellOfTopology(central, cell).map(number(_, "users"))
      .repeat(Schedule.recurWhile[Option[Long]](_ == stale) && Schedule.spaced(1.second) && Schedule.recurs(40))
      .map(_._1)
      .flatMap(counted => ZIO.fromOption(counted).orElseFail(RuntimeException(s"the topology gives no user count for cell $cell")))

  private def usersNow(central: CentralApi, cell: String): Task[Option[Long]] =
    cellOfTopology(central, cell).map(number(_, "users"))

  /** The cell the directory places a user in. */
  private def cellOfUser(central: CentralApi, userId: String): Task[Option[String]] =
    central.get("/users", "id" -> userId).flatMap(_.items("users")).map(_.headOption.flatMap(_.str("cell")))

  /** A user of cell 2: made while cell 2 takes users, and held by the cell once the outbox is delivered. The address of a user is placed by a keyed hash, so
    * a few in a hundred are another cell's; one that is, is not counted. */
  private def userOfSecond(s: CellStand, central: CentralApi, auth: OAuthClient): Task[String] =
    def attempt(tries: Int): Task[String] =
      for
        login <- CentralApi.login("rebalance")
        created <- s.whileOnlySecondTakesUsers(central.post("/users", Fixtures.user(login = Some(login))))
        _ <- ZIO.fail(RuntimeException(s"central did not create the user: ${created.status} ${created.body}")).unless(created.status.isSuccess)
        id <- created.stringAt("id")
        cell <- cellOfUser(central, id)
        chosen <-
          if cell.contains(s.second.id) then ZIO.succeed(id)
          else if tries >= 20 then ZIO.fail(RuntimeException("twenty users in a row were not placed in cell 2"))
          else attempt(tries + 1)
      yield chosen
    attempt(0).tap(_ => auth.flushUserOutbox())

  /** The rebalances central lists, newest first. */
  private def rebalances(central: CentralApi): Task[Chunk[Json.Obj]] =
    central.get("/configuration/cells/rebalances", "limit" -> "50").flatMap(_.items("rebalances"))

  def spec = suite("Rebalance of a cell")(
    test("a count above the users the directory places in the cell is refused with invalid_count, and no rebalance is recorded") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        auth <- ZIO.service[OAuthClient]
        staleHeld <- usersNow(central, s.second.id)
        _ <- userOfSecond(s, central, auth)
        before <- rebalances(central)
        held <- usersAfterChange(central, s.second.id, staleHeld)
        refused <- central.post(
          "/configuration/cells/rebalance",
          Json.Obj("from" -> Json.Str(s.second.id), "to" -> Json.Str(s.first.id), "count" -> Json.Num(java.math.BigDecimal(held + 1))),
        )
        body <- refused.obj
        after <- rebalances(central)
      yield assertTrue(refused.status == Status.BadRequest).label(s"one more than the $held users of cell 2: ${refused.status} ${refused.body}") &&
        assertTrue(body.str("error").contains("invalid_count")) &&
        assertTrue(after.size == before.size).label("nothing was recorded")
    },
    test("a rebalance ends once it has started what it was asked for, and a user registered in the cell afterwards stays in it") {
      for
        s <- stand
        central <- ZIO.service[CentralApi]
        auth <- ZIO.service[OAuthClient]
        staleHeld <- usersNow(central, s.second.id)
        users <- ZIO.foreach(List.range(0, 3))(_ => userOfSecond(s, central, auth))
        held <- usersAfterChange(central, s.second.id, staleHeld)
        started <- central.post(
          "/configuration/cells/rebalance",
          Json.Obj("from" -> Json.Str(s.second.id), "to" -> Json.Str(s.first.id), "count" -> Json.Num(2)),
        )
        id <- started.stringAt("id")
        // awaited: the drain loop of central moves the users in the background, and the rebalance is done once the two moves are
        done <- rebalances(central)
          .map(_.find(_.str("id").contains(id)))
          .repeat(Schedule.recurUntil[Option[Json.Obj]](_.exists(_.str("state").contains("done"))) && Schedule.spaced(1.second) && Schedule.recurs(
            240,
          ))
          .map(_._1)
        leftCount <- usersAfterChange(central, s.second.id, Some(held))
        left <- cellOfTopology(central, s.second.id)
        placed <- ZIO.foreach(users)(cellOfUser(central, _))
        later <- userOfSecond(s, central, auth)
        // a rebalance that were still running would take this user too: given the loop's pace of a poll a second, a few seconds are enough to see it
        _ <- ZIO.sleep(5.seconds)
        laterCell <- cellOfUser(central, later)
        listed <- rebalances(central).map(_.find(_.str("id").contains(id)))
      yield assertTrue(started.status == Status.Accepted).label(s"the rebalance of 2 of the $held users: ${started.status} ${started.body}") &&
        assertTrue(done.exists(_.str("state").contains("done"))).label(s"the rebalance ended: ${done.map(_.toJson)}") &&
        assertTrue(done.flatMap(number(_, "moved")).contains(2L), done.flatMap(number(_, "remaining")).contains(0L))
          .label(s"it moved two users and has none left: ${done.map(_.toJson)}") &&
        assertTrue(leftCount == held - 2, number(left, "moving").contains(0L))
          .label(s"cell 2 holds two users fewer than the $held it held: $leftCount, ${left.toJson}") &&
        // a cell of a few users is counted, not estimated: the estimate is for a cell past the cap of the count
        assertTrue(left.get("usersMore").contains(Json.Bool(false)), number(left, "usersEstimate").isEmpty)
          .label(s"the count of cell 2 is exact, and it carries no estimate: ${left.toJson}") &&
        // The users are taken from the whole cell, which holds users of other cases too, so which of the three moved is not said: at most two did.
        assertTrue(placed.count(_.contains(s.first.id)) <= 2, placed.forall(cell => cell.contains(s.first.id) || cell.contains(s.second.id)))
          .label(s"of the three users at most two are in cell 1, the others in cell 2: $placed") &&
        assertTrue(laterCell.contains(s.second.id)).label(s"a user made after the rebalance ended stays in cell 2: $laterCell") &&
        assertTrue(listed.exists(_.str("state").contains("done")))
    },
  )
