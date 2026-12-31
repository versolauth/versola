package versola.user

import versola.auth.TestEnvConfig
import versola.oauth.client.CentralSyncTokenService
import versola.oauth.session.model.{PublicSessionId, SupersededSession}
import versola.user.model.{Login, UserId}
import versola.util.{Email, Phone}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}
import zio.test.*

import java.time.Instant
import java.util.UUID

/** The claim of a credential in central's directory (versolauth/versola#1041), as `auth` sends and reads it. */
object UserDirectorySpec extends ZIOSpecDefault:
  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val phone = Phone("+15551234567")

  private def tokenService(client: Client): CentralSyncTokenService = new CentralSyncTokenService:
    override def getToken: UIO[String] = ZIO.dieMessage("Unused in test")
    override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] = syncRequest(request)
    override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] = client.request(request)

  /** A central that answers every claim with `answer`, and the body of the last claim it was sent. */
  private def central(answer: Response) =
    for
      seen <- Ref.make(Option.empty[Request])
      _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](request => seen.set(Some(request)).as(answer)).toRoutes)
      client <- ZIO.service[Client]
    yield (client, seen)

  private def sent(seen: Ref[Option[Request]]) =
    for
      request <- seen.get.someOrFail(RuntimeException("no request captured"))
      body <- request.body.asString
      json <- ZIO.fromEither(body.fromJson[Json.Obj]).mapError(RuntimeException(_))
    yield (request, json)

  /** A central that never answers. */
  private val silent: CentralSyncTokenService = new CentralSyncTokenService:
    override def getToken: UIO[String] = ZIO.dieMessage("Unused in test")
    override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] = ZIO.never
    override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] = ZIO.never

  /** What a call to a central that never answers does: still running a millisecond before `wait`, and the exit a millisecond after it. */
  private def failsAfter[A](config: versola.util.CoreConfig, wait: Duration)(call: UserDirectory => Task[A]) =
    for
      fiber <- call(UserDirectory.Impl(config, silent)).exit.fork
      _ <- TestClock.adjust(wait.minus(1.milli))
      early <- fiber.poll
      _ <- TestClock.adjust(2.millis)
      exit <- fiber.join
    yield (early, exit)

  private def unavailableCounts =
    ZIO.foreach(UserDirectory.Unavailable.values.toList)(why =>
      Metric.counter("auth_directory_unavailable_total").tagged(MetricLabel("reason", why.reason)).value.map(why.reason -> _.count),
    ).map(_.toMap)

  def spec = suite("UserDirectory")(
    test("a cell claims the credential under its own cell id and reads the user and the cell that holds it") {
      for
        (client, seen) <- central(Response.json(UserDirectory.ClaimResponse(userId = userId, cell = Some("kz-1"), created = true).toJson))
        claim <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone))
        (request, body) <- sent(seen)
      yield assertTrue(
        claim == UserDirectory.Claim(userId = userId, cell = Some(TestEnvConfig.cellId), created = true),
        request.method == Method.POST,
        request.url.path.encode.contains("users/registrations"),
        body.get("phone").contains(Json.Str(phone)),
        body.get("cell").contains(Json.Str(TestEnvConfig.cellId)),
        body.get("email").forall(_ == Json.Null),
      )
    },
    test("an auth that is no cell names none, and a user of no cell is read as such") {
      for
        (client, seen) <- central(Response.json(UserDirectory.ClaimResponse(userId = userId, cell = None, created = true).toJson))
        claim <- UserDirectory.Impl(TestEnvConfig.coreConfig, tokenService(client)).claim(Left(Email("user@example.com")))
        (_, body) <- sent(seen)
      yield assertTrue(
        claim == UserDirectory.Claim(userId = userId, cell = None, created = true),
        body.get("cell").forall(_ == Json.Null),
        body.get("email").contains(Json.Str("user@example.com")),
      )
    },
    test("the owner's cell is read even when it is another than the caller's") {
      for
        (client, _) <- central(Response.json(UserDirectory.ClaimResponse(userId = userId, cell = Some("kz-2"), created = true).toJson))
        claim <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone))
      yield assertTrue(claim.cell.map(identity[String]).contains("kz-2"))
    },
    test("a claim central says it did not create is read as such: the credential was held already") {
      for
        (client, _) <- central(Response.json(UserDirectory.ClaimResponse(userId = userId, cell = Some("kz-1"), created = false).toJson))
        claim <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone))
      yield assertTrue(!claim.created, claim.userId == userId)
    },
    suite("the deadline of a call")(
      test("a call that central never answers fails with the timeout after the default 3 seconds, for each kind of call") {
        val config = TestEnvConfig.cellCoreConfig
        val superseded = SupersededSession(userId = userId, sessionId = PublicSessionId("kz-1.session-1"))
        for
          claim <- failsAfter(config, 3.seconds)(_.claim(Right(phone)))
          home <- failsAfter(config, 3.seconds)(_.homeOfAddress(Right(phone)))
          ended <- failsAfter(config, 3.seconds)(_.sessionSuperseded(superseded))
        yield assertTrue(
          List(claim, home, ended).forall((early, _) => early.isEmpty),
          List(claim, home, ended).forall((_, exit) => exit.causeOption.flatMap(_.failureOption).contains(UserDirectory.Timeout)),
        )
      },
      test("the key sets the deadline: a call fails after the time it says and not before") {
        val config = TestEnvConfig.cellCoreConfig.copy(directoryTimeout = Some(1.second))
        for
          (early, exit) <- failsAfter(config, 1.second)(_.claim(Left(Email("user@example.com"))))
        yield assertTrue(early.isEmpty, exit.causeOption.flatMap(_.failureOption).contains(UserDirectory.Timeout))
      },
      test("a call that answers in time is not cut, and a deadline outside the allowed range is refused when the directory is built") {
        val tooShort = TestEnvConfig.cellCoreConfig.copy(directoryTimeout = Some(100.millis))
        val tooLong = TestEnvConfig.cellCoreConfig.copy(directoryTimeout = Some(2.minutes))
        for
          (client, _) <- central(Response.json(UserDirectory.ClaimResponse(userId = userId, cell = None, created = true).toJson))
          answered <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone))
          short <- ZIO.scoped(UserDirectory.live.build).provide(ZLayer.succeed(tooShort), ZLayer.succeed(tokenService(client))).exit
          long <- ZIO.scoped(UserDirectory.live.build).provide(ZLayer.succeed(tooLong), ZLayer.succeed(tokenService(client))).exit
        yield assertTrue(answered.userId == userId, short.isFailure, long.isFailure)
      },
    ),
    // versolauth/versola#1052
    test("the home of an address is asked by the address alone, for a phone and for an email, and the cell is read") {
      for
        (client, seen) <- central(Response.json(UserDirectory.HomeResponse("kz-2").toJson))
        directory = UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client))
        byPhone <- directory.homeOfAddress(Right(phone))
        (phoneRequest, phoneBody) <- sent(seen)
        byEmail <- directory.homeOfAddress(Left(Email("user@example.com")))
        (emailRequest, emailBody) <- sent(seen)
      yield assertTrue(
        byPhone.map(identity[String]) == Some("kz-2"),
        byEmail.map(identity[String]) == Some("kz-2"),
        phoneRequest.url.path.encode.contains("users/home"),
        emailRequest.url.path.encode.contains("users/home"),
        phoneBody.get("phone").contains(Json.Str(phone)),
        phoneBody.get("email").forall(_ == Json.Null),
        emailBody.get("email").contains(Json.Str("user@example.com")),
        emailBody.get("phone").forall(_ == Json.Null),
        phoneBody.get("login").forall(_ == Json.Null) && phoneBody.get("userId").forall(_ == Json.Null),
      )
    },
    test("an address central names no cell for is nobody's") {
      for
        (client, _) <- central(Response.status(Status.NotFound))
        nobody <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).homeOfAddress(Right(phone))
      yield assertTrue(nobody.isEmpty)
    },
    test("an address central refuses is a failure, not nobody") {
      for
        (client, _) <- central(Response.status(Status.InternalServerError))
        refused <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).homeOfAddress(Right(phone)).exit
      yield assertTrue(refused.isFailure)
    },
    test("a cell id of central's answer this build cannot read is a failure, not nobody") {
      for
        (client, _) <- central(Response.json(UserDirectory.HomeResponse("not a cell").toJson))
        unreadable <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).homeOfAddress(Right(phone)).exit
      yield assertTrue(unreadable.isFailure)
    },
    test("fails when central rejects the claim, or names a cell that is not a cell id") {
      for
        (client, _) <- central(Response.status(Status.Conflict))
        rejected <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone)).exit
      yield assertTrue(rejected.isFailure)
    },
    // versolauth/versola#1052
    test("a claim central refuses because this cell does not take users fails naming the cell that does") {
      for
        (client, _) <- central(Response.json("""{"error":"cell_not_taking","cell":"kz-2"}""").status(Status.Conflict))
        refused <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone)).either
      yield assertTrue(refused.left.exists {
        case UserDirectory.CellNotTaking(cell) => (cell: String) == "kz-2"
        case _ => false
      })
    },
    test("a claim central refuses because no cell takes users fails as that") {
      for
        (client, _) <- central(Response.json("""{"error":"no_cell_takes_users"}""").status(Status.Conflict))
        refused <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone)).either
      yield assertTrue(refused == Left(UserDirectory.NoCellTakesUsers))
    },
    test("a refusal that names a cell that is not a cell id, or says something else, is a failure and not a placement") {
      for
        (malformedClient, _) <- central(Response.json("""{"error":"cell_not_taking","cell":"KZ.1"}""").status(Status.Conflict))
        malformed <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(malformedClient)).claim(Right(phone)).either
        (otherClient, _) <- central(Response.json("""{"error":"something_else"}""").status(Status.Conflict))
        other <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(otherClient)).claim(Right(phone)).either
        (missingClient, _) <- central(Response.json("""{"error":"cell_not_taking"}""").status(Status.Conflict))
        missing <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(missingClient)).claim(Right(phone)).either
      yield assertTrue(
        malformed.isLeft && !malformed.left.exists(_.isInstanceOf[UserDirectory.CellNotTaking]),
        other.isLeft && !other.left.exists(_.isInstanceOf[UserDirectory.CellNotTaking]),
        missing.isLeft && !missing.left.exists(_.isInstanceOf[UserDirectory.CellNotTaking]),
      )
    },
    test("fails when central names a cell that is not a cell id, rather than creating the user here") {
      for
        (client, _) <- central(Response.json(UserDirectory.ClaimResponse(userId = userId, cell = Some("KZ.1"), created = true).toJson))
        malformed <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).claim(Right(phone)).exit
      yield assertTrue(malformed.isFailure)
    },
    // versolauth/versola#1048
    suite("the home cell of a login or a user")(
      test("a login is sent as the login alone, and the cell central names is read") {
        for
          (client, seen) <- central(Response.json("""{"cell":"kz-2"}"""))
          home <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).homeOfLogin(Login("alice"))
          (request, body) <- sent(seen)
        yield assertTrue(
          home.map(identity[String]) == Some("kz-2"),
          request.method == Method.POST,
          request.url.path.encode.contains("users/home"),
          body.get("login").contains(Json.Str("alice")),
          body.get("userId").forall(_ == Json.Null),
        )
      },
      test("a user is sent as the user id alone, and the cell central names is read") {
        for
          (client, seen) <- central(Response.json("""{"cell":"kz-2"}"""))
          home <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).homeOfUser(userId)
          (request, body) <- sent(seen)
        yield assertTrue(
          home.map(identity[String]) == Some("kz-2"),
          request.url.path.encode.contains("users/home"),
          body.get("userId").contains(Json.Str(userId.toString)),
          body.get("login").forall(_ == Json.Null),
        )
      },
      test("a 404 is no cell, for a login and for a user") {
        for
          (client, _) <- central(Response.status(Status.NotFound))
          directory = UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client))
          ofLogin <- directory.homeOfLogin(Login("alice"))
          ofUser <- directory.homeOfUser(userId)
        yield assertTrue(ofLogin.isEmpty, ofUser.isEmpty)
      },
      test("a refusal of central is a failure, not no cell") {
        for
          (client, _) <- central(Response.status(Status.InternalServerError))
          directory = UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client))
          ofLogin <- directory.homeOfLogin(Login("alice")).exit
          ofUser <- directory.homeOfUser(userId).exit
        yield assertTrue(ofLogin.isFailure, ofUser.isFailure)
      },
      test("a cell id that is not one is a failure, not a cell") {
        for
          (client, _) <- central(Response.json("""{"cell":"KZ.1"}"""))
          directory = UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client))
          ofLogin <- directory.homeOfLogin(Login("alice")).exit
          ofUser <- directory.homeOfUser(userId).exit
        yield assertTrue(ofLogin.isFailure, ofUser.isFailure)
      },
    ),
    // versolauth/versola#1048: the session a handed sign-in replaced, ended in the cell that holds it.
    suite("sessionSuperseded")(
      test("posts the user and the session to central's superseded endpoint") {
        val session = SupersededSession(userId = userId, sessionId = PublicSessionId("kz-1.session-1"))
        for
          (client, seen) <- central(Response.status(Status.NoContent))
          _ <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).sessionSuperseded(session)
          (request, body) <- sent(seen)
        yield assertTrue(
          request.method == Method.POST,
          request.url.path.encode.endsWith("users/sessions/superseded"),
          body == Json.Obj("userId" -> Json.Str(userId.toString), "sessionId" -> Json.Str("kz-1.session-1")),
        )
      },
      test("is done when central answers 204, or 404 for a session that is gone already") {
        val session = SupersededSession(userId = userId, sessionId = PublicSessionId("kz-1.session-1"))
        for
          (noContent, _) <- central(Response.status(Status.NoContent))
          ended <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(noContent)).sessionSuperseded(session).exit
          (gone, _) <- central(Response.status(Status.NotFound))
          alreadyGone <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(gone)).sessionSuperseded(session).exit
        yield assertTrue(ended.isSuccess, alreadyGone.isSuccess)
      },
      test("fails when central answers 500, so the caller can say the session was left to expire") {
        val session = SupersededSession(userId = userId, sessionId = PublicSessionId("kz-1.session-1"))
        for
          (client, _) <- central(Response.status(Status.InternalServerError))
          refused <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).sessionSuperseded(session).exit
        yield assertTrue(refused.isFailure)
      },
      test("fails when central refuses the request, as it does one it does not authorize") {
        val session = SupersededSession(userId = userId, sessionId = PublicSessionId("kz-1.session-1"))
        for
          (client, _) <- central(Response.status(Status.Unauthorized))
          refused <- UserDirectory.Impl(TestEnvConfig.cellCoreConfig, tokenService(client)).sessionSuperseded(session).exit
        yield assertTrue(refused.isFailure)
      },
    ),
    suite("auth_directory_unavailable_total")(
      test("counts each way the directory is unavailable by its reason, once per call: timeout, refused, invalid_answer, unreachable") {
        val config = TestEnvConfig.cellCoreConfig
        val unreachable: CentralSyncTokenService = new CentralSyncTokenService:
          override def getToken: UIO[String] = ZIO.dieMessage("Unused in test")
          override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] = ZIO.fail(java.io.IOException("connection refused"))
          override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] = ZIO.fail(java.io.IOException("connection refused"))
        for
          before <- unavailableCounts
          _ <- failsAfter(config, 3.seconds)(_.homeOfAddress(Right(phone)))
          (refusing, _) <- central(Response.status(Status.InternalServerError))
          _ <- UserDirectory.Impl(config, tokenService(refusing)).homeOfAddress(Right(phone)).exit
          (unreadable, _) <- central(Response.json(UserDirectory.HomeResponse("not a cell").toJson))
          _ <- UserDirectory.Impl(config, tokenService(unreadable)).homeOfAddress(Right(phone)).exit
          _ <- UserDirectory.Impl(config, unreachable).homeOfAddress(Right(phone)).exit
          after <- unavailableCounts
        yield assertTrue(
          after("timeout") - before("timeout") == 1.0,
          after("refused") - before("refused") == 1.0,
          after("invalid_answer") - before("invalid_answer") == 1.0,
          after("unreachable") - before("unreachable") == 1.0,
        )
      },
      test(
        "counts a timeout for every kind of call, and the claim central refuses as no cell takes users or does not take this one is no failure of the directory",
      ) {
        val config = TestEnvConfig.cellCoreConfig
        for
          before <- unavailableCounts
          _ <- failsAfter(config, 3.seconds)(_.claim(Right(phone)))
          _ <- failsAfter(config, 3.seconds)(_.sessionSuperseded(SupersededSession(userId = userId, sessionId = PublicSessionId("kz-1.session-1"))))
          (notTaking, _) <- central(Response.json("""{"error":"cell_not_taking","cell":"kz-2"}""").status(Status.Conflict))
          _ <- UserDirectory.Impl(config, tokenService(notTaking)).claim(Right(phone)).exit
          (noCell, _) <- central(Response.json("""{"error":"no_cell_takes_users"}""").status(Status.Conflict))
          _ <- UserDirectory.Impl(config, tokenService(noCell)).claim(Right(phone)).exit
          after <- unavailableCounts
        yield assertTrue(
          after("timeout") - before("timeout") == 2.0,
          UserDirectory.Unavailable.values.map(_.reason).filterNot(_ == "timeout").forall(reason => after(reason) == before(reason)),
        )
      },
      test("the reasons are a closed set") {
        assertTrue(UserDirectory.Unavailable.values.map(_.reason).toList == List("timeout", "unreachable", "refused", "invalid_answer"))
      },
    ),
  ).provide(TestClient.layer) @@ TestAspect.silentLogging
  // The counter is the process's and the cases above move it too (each is a failing call), so what is read around a case is its own only when
  // no other case of this spec runs at the same time; no other spec builds a directory.
    @@ TestAspect.sequential
