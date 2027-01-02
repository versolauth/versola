package versola.central.users

import io.netty.channel.ConnectTimeoutException
import io.netty.handler.codec.PrematureChannelClosureException
import versola.central.antifraud.*
import versola.central.audit.{AuthAuditError, CentralAudit, UserAuditEventsQuery}
import versola.central.configuration.clients.ClientId
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.central.{CentralConfig, TestCentralConfig}
import versola.util.JWT
import versola.util.audit.AuditContext
import versola.util.http.Observability
import versola.util.{PageLimit, PageOffset, Patch, Phone}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.logging.logContext
import zio.test.*
import zio.test.Assertion.*

import java.io.IOException
import java.net.ConnectException
import java.sql.SQLTransientConnectionException
import java.time.Instant
import java.util.UUID

object AuthClientSpec extends ZIOSpecDefault:

  private case class TokenClaims(iss: String, sub: String, aud: List[String]) derives JsonDecoder

  /** The public half of central's service key: what an `auth` verifies a token of central's with. */
  private val servicePublicKeys = JWT.PublicKeys.fromJson(Json.Obj("keys" -> Json.Arr(TestCentralConfig.serviceKeyPair.toPublicJwk)))
  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val version = UUID.fromString("00000000-0000-0000-0000-000000000002")
  private val tenantId = TenantId("t1")
  private val roleId = RoleId("r1")
  private val jsonClaims = Json.Obj("role" -> Json.Str("admin"))
  private val credId = "cred-1"

  private val passkeyInfo = PasskeyInfo(
    id = "aQ",
    name = Some("Phone"),
    deviceType = "MultiDevice",
    transports = List("Internal"),
    backedUp = true,
    backupEligible = true,
    lastUsedAt = None,
    createdAt = "2024-01-01T00:00:00Z",
  )

  private val userAgentDto = AuthClient.UserAgentDto(
    id = "00000000-0000-0000-0000-0000000000a1",
    userAgent = Some("Mozilla/5.0 (Macintosh) Chrome/125.0"),
    platform = Some("desktop"),
    os = Some("macOS"),
    browser = Some("Chrome"),
    version = Some("125"),
    createdAt = Instant.parse("2023-12-01T00:00:00Z"),
    expiresAt = Instant.parse("2024-06-01T00:00:00Z"),
  )

  private val sessionDto = AuthClient.SessionDto(
    publicId = "public-session-1",
    clients = List(AuthClient.ClientEntryDto(ClientId("client-1"), Instant.parse("2024-01-01T00:00:00Z"))),
    platform = Some("desktop"),
    os = Some("macOS"),
    browser = Some("Chrome"),
    version = Some("125"),
    createdAt = "2024-01-01T00:00:00Z",
    expiresAt = Instant.parse("2024-01-08T00:00:00Z"),
    idleExpiresAt = Some(Instant.parse("2024-01-01T01:00:00Z")),
    userAgent = Some(userAgentDto),
  )

  private val resetRequest = ResetPasswordRequest(
    userId = userId,
    expiresInSeconds = 3600L,
    channel = Some(DeliveryChannel.email),
  )

  /** Captures the Authorization header from the first captured request. */
  private def captureBearer(seen: Ref[Option[Request]]): Task[String] =
    seen.get.someOrFail(new RuntimeException("No request captured")).flatMap: req =>
      ZIO.fromOption(req.header(Header.Authorization).collect:
        case Header.Authorization.Bearer(t) => t.stringValue).orElseFail(new RuntimeException("No Bearer header"))

  /** Assert the bearer is signed with central's service key (PS256, its `kid`) and has the expected claims. */
  private def assertBearerClaims(token: String): Task[TestResult] =
    JWT.deserialize[TokenClaims](token, servicePublicKeys, JWT.Type.JWT)
      .mapError(e => new RuntimeException(e.toString))
      .map(claims =>
        assertTrue(
          claims.iss == "central",
          claims.sub == "central",
          claims.aud == List("auth"),
        ),
      )

  /** Fixed token returned by the stub AuthTokenService. */
  private val fixedToken: Task[String] =
    JWT.serialize(
      claims = JWT.Claims("central", "central", List("auth"), Json.Obj()),
      ttl = 10.minutes,
      signature = JWT.Signature.Asymmetric(JWT.Algorithm.PS256, TestCentralConfig.serviceKeyPair.keyId, TestCentralConfig.serviceKeyPair.privateKey),
    )

  private def tokenServiceLayer: ULayer[AuthTokenService] =
    ZLayer.fromZIO(fixedToken.map(t =>
      new AuthTokenService:
        override def getToken(audience: String): Task[String] = ZIO.succeed(t)
        override def refreshToken(audience: String): Task[String] = ZIO.succeed(t),
    ).orDie)

  private def authClientLayer: ZLayer[Client & CentralConfig & AuthTokenService, Nothing, AuthClient] =
    ZLayer.fromFunction((client: Client, config: CentralConfig, tokens: AuthTokenService) =>
      AuthClient.Impl(client, config.auth.url, tokens, "auth", AuthClient.Timeouts.of(UserMoveSettings())),
    )

  /** Verifies Bearer token for a void method (route returns 204 No Content). */
  private def mkTest(name: String, call: AuthClient => Task[Unit]) =
    test(name) {
      for
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](r => seen.set(Some(r)).as(Response.status(Status.NoContent))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        _ <- call(client)
        token <- captureBearer(seen)
        result <- assertBearerClaims(token)
      yield result
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer)

  /** Verifies Bearer token for a method that needs a JSON body in the response. */
  private def mkJsonTest(name: String, responseJson: String, call: AuthClient => Task[Unit]) =
    test(name) {
      for
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](r => seen.set(Some(r)).as(Response.json(responseJson))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        _ <- call(client)
        token <- captureBearer(seen)
        result <- assertBearerClaims(token)
      yield result
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer)

  /**
   * Creates a ZClient.Driver that fails with a typed exception for the first `failCount`
   * requests, then responds with 204 No Content for subsequent requests.
   * Returns both the driver and a Ref tracking total call count.
   */
  private def failingDriver(
      failCount: Int,
      makeException: () => Throwable,
  ): UIO[(ZClient.Driver[Any, Scope, Throwable], Ref[Int])] =
    Ref.make(0).map { counter =>
      val driver = new ZClient.Driver[Any, Scope, Throwable]:
        override def request(
            version: Version,
            method: Method,
            url: URL,
            headers: Headers,
            body: Body,
            sslConfig: Option[ClientSSLConfig],
            proxy: Option[Proxy],
        )(using trace: Trace): ZIO[Scope, Throwable, Response] =
          counter.updateAndGet(_ + 1).flatMap { n =>
            if n <= failCount then ZIO.fail(makeException())
            else ZIO.succeed(Response.status(Status.NoContent))
          }

        override def socket[Env1 <: Any](
            version: Version,
            url: URL,
            headers: Headers,
            app: WebSocketApp[Env1],
        )(using trace: Trace, ev: Scope =:= Scope): ZIO[Env1 & Scope, Throwable, Response] =
          ZIO.dieMessage("WebSocket not used in AuthClient tests")

      (driver, counter)
    }

  /** Constructs an AuthClient.Impl using a custom driver (bypassing TestClient). */
  private def makeAuthClientWithDriver(
      driver: ZClient.Driver[Any, Scope, Throwable],
      token: String,
  ): AuthClient =
    AuthClient.Impl(
      ZClient.fromDriver(driver),
      TestCentralConfig.config.auth.url,
      new AuthTokenService:
        override def getToken(audience: String): Task[String] = ZIO.succeed(token)
        override def refreshToken(audience: String): Task[String] = ZIO.succeed(token)
      ,
      "auth",
      AuthClient.Timeouts.of(UserMoveSettings()),
    )

  def spec = suite("AuthClient")(
    bearerSuite,
    decodingSuite,
    retrySuite,
    tokenRefreshSuite,
    callTimeoutSuite,
  ) @@ TestAspect.silentLogging

  // ── A call of a move is given a time ───────────────────────────────────────
  /** A cell that takes the request and never answers. */
  private val hangingDriver: ZClient.Driver[Any, Scope, Throwable] = answering(ZIO.never)

  /** A cell that takes the request and says nothing until the client closes the connection for carrying nothing, `after` the request. */
  private def closedAfter(after: Duration): ZClient.Driver[Any, Scope, Throwable] =
    answering(ZIO.sleep(after) *> ZIO.fail(PrematureChannelClosureException("channel gone inactive with 1 missing response(s)")))

  private def answering(answer: ZIO[Scope, Throwable, Response]): ZClient.Driver[Any, Scope, Throwable] = new ZClient.Driver[Any, Scope, Throwable]:
    override def request(
        version: Version,
        method: Method,
        url: URL,
        headers: Headers,
        body: Body,
        sslConfig: Option[ClientSSLConfig],
        proxy: Option[Proxy],
    )(using trace: Trace): ZIO[Scope, Throwable, Response] = answer

    override def socket[Env1 <: Any](
        version: Version,
        url: URL,
        headers: Headers,
        app: WebSocketApp[Env1],
    )(using trace: Trace, ev: Scope =:= Scope): ZIO[Env1 & Scope, Throwable, Response] =
      ZIO.dieMessage("WebSocket not used in AuthClient tests")

  private val moveId = java.util.UUID.fromString("00000000-0000-7000-8000-0000000000a1")
  private val timeouts = AuthClient.Timeouts(call = 2.seconds, transfer = 7.seconds)

  private def hangingClient: UIO[AuthClient] = clientOf(hangingDriver, timeouts)

  private def clientOf(driver: ZClient.Driver[Any, Scope, Throwable], limits: AuthClient.Timeouts): UIO[AuthClient] =
    ZIO.succeed(
      AuthClient.Impl(
        ZClient.fromDriver(driver),
        TestCentralConfig.config.auth.url,
        new AuthTokenService:
          override def getToken(audience: String): Task[String] = ZIO.succeed("token")
          override def refreshToken(audience: String): Task[String] = ZIO.succeed("token")
        ,
        "auth",
        limits,
      ),
    )

  private val callTimeoutSuite = suite("a call of a move to a cell is given a time, from the configuration")(
    test("the keys are the settings of the moves, with a short time for a call and a long one for the rows") {
      val settings = UserMoveSettings()
      assertTrue(
        AuthClient.Timeouts.of(settings) == AuthClient.Timeouts(call = settings.callTimeout, transfer = settings.transferTimeout),
        settings.callTimeout == 10.seconds,
        settings.transferTimeout == 45.seconds,
      )
    },
    test("a call that is not answered fails with CellTimedOut after the time of a call, and not before") {
      for
        client <- hangingClient
        fiber <- client.depart(CellId("kz-1"), userId, CellId("kz-2"), moveId).exit.fork
        _ <- TestClock.adjust(1.second)
        early <- fiber.poll
        _ <- TestClock.adjust(2.seconds)
        exit <- fiber.join
      yield assertTrue(early.isEmpty, exit == Exit.fail(AuthClient.CellTimedOut(2.seconds)))
    },
    test("every call that carries a few bytes is given the time of a call") {
      for
        client <- hangingClient
        calls = List(
          client.keepArrival(CellId("kz-2"), userId, moveId),
          client.completeDeparture(CellId("kz-1"), userId, moveId, "digest", java.time.Instant.EPOCH),
          client.cancelDeparture(CellId("kz-1"), userId, moveId),
          client.discardArrival(CellId("kz-2"), userId, CellId("kz-1"), moveId),
          client.departuresSummary(CellId("kz-1")),
        )
        fibers <- ZIO.foreach(calls)(_.exit.fork)
        _ <- TestClock.adjust(2.seconds)
        exits <- ZIO.foreach(fibers)(_.join)
      yield assertTrue(exits.forall(_ == Exit.fail(AuthClient.CellTimedOut(2.seconds))))
    },
    test("a call that is not a step of a move is given the time of a call too: a write, a read and the nudge to read the configuration") {
      for
        client <- hangingClient
        calls = List(
          client.upsertUser(userId, moveId, None, None, None),
          client.deleteUser(userId),
          client.getUser(userId).unit,
          client.setPassword(userId, "password"),
          client.syncConfiguration(),
        )
        fibers <- ZIO.foreach(calls)(_.exit.fork)
        _ <- TestClock.adjust(1.second)
        early <- ZIO.foreach(fibers)(_.poll)
        _ <- TestClock.adjust(1.second)
        exits <- ZIO.foreach(fibers)(_.join)
      yield assertTrue(early.forall(_.isEmpty), exits.forall(_ == Exit.fail(AuthClient.CellTimedOut(2.seconds))))
    },
    test("a call that carries the rows is given the long time: it is still waited for after the time of a call, and times out after its own") {
      for
        client <- hangingClient
        exporting <- client.exportDeparture(CellId("kz-1"), userId, None).exit.fork
        arrive <- client.arrive(CellId("kz-2"), userId, CellId("kz-1"), moveId, "envelope").exit.fork
        _ <- TestClock.adjust(3.seconds)
        stillWaiting <- ZIO.foreach(List(exporting, arrive))(_.poll)
        _ <- TestClock.adjust(5.seconds)
        exits <- ZIO.foreach(List(exporting, arrive))(_.join)
      yield assertTrue(stillWaiting.forall(_.isEmpty), exits.forall(_ == Exit.fail(AuthClient.CellTimedOut(7.seconds))))
    },
    test("an arrival given longer than the client keeps a silent connection is a cell that did not answer when the client closes it") {
      for
        client <- clientOf(closedAfter(Observability.clientIdleTimeout), AuthClient.Timeouts(call = 2.seconds, transfer = 2.minutes))
        arrive <- client.arrive(CellId("kz-2"), userId, CellId("kz-1"), moveId, "envelope").exit.fork
        _ <- TestClock.adjust(49.seconds)
        early <- arrive.poll
        _ <- TestClock.adjust(1.second)
        exit <- arrive.join
      yield assertTrue(early.isEmpty, exit == Exit.fail(AuthClient.CellTimedOut(50.seconds)))
    },
    test("a connection closed sooner than that is the failure it is, not a cell that did not answer: a cell that restarted") {
      for
        client <- clientOf(closedAfter(5.seconds), AuthClient.Timeouts(call = 2.seconds, transfer = 2.minutes))
        arrive <- client.arrive(CellId("kz-2"), userId, CellId("kz-1"), moveId, "envelope").exit.fork
        _ <- TestClock.adjust(5.seconds)
        exit <- arrive.join
      yield assertTrue(exit.causeOption.flatMap(_.failureOption).exists(_.isInstanceOf[PrematureChannelClosureException]))
    },
    test("a cell whose database cannot be reached refuses an arrival with its code, as its internal answer is sent; a bare 503 has none") {
      val lost = SQLTransientConnectionException("pool - Connection is not available, request timed out after 30000ms")
      def refusal(answer: Response) =
        clientOf(answering(ZIO.succeed(answer)), timeouts).flatMap(_.arrive(CellId("kz-2"), userId, CellId("kz-1"), moveId, "envelope").exit)
      for
        answer <- Observability.internalDatabaseUnavailable(lost)
        cell <- refusal(answer)
        proxy <- refusal(Response.status(Status.ServiceUnavailable))
      yield assertTrue(
        answer.status == Status.ServiceUnavailable,
        cell == Exit.fail(AuthClient.CellRefused(503, Some("database_unavailable"))),
        proxy == Exit.fail(AuthClient.CellRefused(503, None)),
      )
    },
    test(
      "an arrival that cannot connect to the cell is tried four times a fifth of a second apart, a timeout like a refusal, and fails as the connection",
    ) {
      def arriving(failure: () => Throwable) =
        for
          (driver, tries) <- failingDriver(Int.MaxValue, failure)
          client <- clientOf(driver, timeouts)
          arrive <- client.arrive(CellId("kz-2"), userId, CellId("kz-1"), moveId, "envelope").exit.fork
          _ <- TestClock.adjust(1.second)
          exit <- arrive.join
          count <- tries.get
        yield (exit.causeOption.flatMap(_.failureOption).exists(_.isInstanceOf[ConnectException]), count)
      for
        refused <- arriving(() => ConnectException("Connection refused"))
        timedOut <- arriving(() => ConnectTimeoutException("connection timed out after 5000 ms"))
      yield assertTrue(refused == (true, 4), timedOut == (true, 4))
    },
    test("the default time of a transfer is shorter than the client keeps a silent connection, so a silent cell is told by the timeout") {
      assertTrue(UserMoveSettings().transferTimeout.compareTo(Observability.clientIdleTimeout) < 0)
    },
  )

  // ── Bearer token is attached to every outbound request ─────────────────────
  private val bearerSuite = suite("Bearer token added to every method")(
    mkTest(
      "deleteUser",
      _.deleteUser(userId),
    ),
    mkTest(
      "setPassword",
      _.setPassword(userId, "Temp1234!"),
    ),
    mkTest(
      "syncConfiguration",
      _.syncConfiguration(),
    ),
    mkTest(
      "upsertUser",
      _.upsertUser(userId, version, None, None, None),
    ),
    mkTest(
      "updateUserRoles",
      _.updateUserRoles(userId, tenantId, Set(roleId), Set.empty),
    ),
    mkTest(
      "patchUserClaims",
      _.patchUserClaims(userId, Json.Obj()),
    ),
    mkTest(
      "invalidateSession",
      _.invalidateSession(userId),
    ),
    mkTest(
      "endSession",
      _.endSession(userId, "c2lk").unit,
    ),
    mkTest(
      "forgetUserAgent",
      _.forgetUserAgent(userId, "00000000-0000-0000-0000-0000000000a1").unit,
    ),
    mkTest(
      "revokeRefreshTokens",
      _.revokeRefreshTokens(userId, ClientId("app")),
    ),
    mkTest(
      "resetUserLimits",
      _.resetUserLimits(userId, tenantId, None, None),
    ),
    mkTest(
      "renamePasskey",
      _.renamePasskey(userId, credId, Some("New Name")),
    ),
    mkTest(
      "deletePasskey",
      _.deletePasskey(userId, credId),
    ),
    mkTest(
      "resetPassword",
      _.resetPassword(resetRequest.userId, 3600L, resetRequest.channel).unit,
    ),
    mkTest(
      "patchUser",
      _.patchUser(userId, version, Some(Patch.Deleted), None, None),
    ),
    mkJsonTest(
      "getUser",
      """{"claims":{},"email":null,"phone":"+15551234567","login":null}""",
      _.getUser(userId).unit,
    ),
    mkJsonTest(
      "getUserClaims",
      """{"claims":{}}""",
      _.getUserClaims(userId).unit,
    ),
    mkJsonTest(
      "getUserRoles",
      """{"roles":[]}""",
      _.getUserRoles(userId, tenantId).unit,
    ),
    mkJsonTest(
      "getUserSessions",
      """{"sessions":[]}""",
      _.getUserSessions(userId).unit,
    ),
    mkJsonTest(
      "getUserDevices",
      """{"devices":[]}""",
      _.getUserDevices(userId).unit,
    ),
    mkJsonTest(
      "listPasskeys",
      """{"passkeys":[]}""",
      _.listPasskeys(userId).unit,
    ),
  )

  // ── Response decoding ───────────────────────────────────────────────────────
  private val decodingSuite = suite("response decoding")(
    test("the entry checks go to auth's /antifraud/lists/check, with the entry as central made it and preview set by the call") {
      val check = ListEntryCheck(
        listType = AntifraudListType.deny,
        valueType = AntifraudValueType.phone_hash,
        value = None,
        phone = Some("+77011234567"),
        tenantId = Some(tenantId),
        expiresAt = None,
        reason = Some("attack"),
        source = ListEntrySource.Manual,
        shadow = true,
        // whatever the caller sets, the call decides
        preview = true,
      )
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](r =>
            seen.update(_ :+ r).as(Response.json("""{"value":"hashed","preview":{"matched":3,"total":10}}""")),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        checked <- client.checkAntifraudListEntry(check)
        previewed <- client.previewAntifraudListEntry(check.copy(preview = false))
        requests <- seen.get
        bodies <- ZIO.foreach(requests)(_.body.asString.map(_.fromJson[Json.Obj].toOption))
      yield assertTrue(
        checked == CheckedListEntry("hashed", Some(PreviewResponse(matched = Some(3), total = 10))),
        previewed == checked,
        requests.map(_.method) == List(Method.POST, Method.POST),
        requests.forall(_.url.path.segments == Chunk("antifraud", "lists", "check")),
        bodies(0).flatMap(_.get("preview")).contains(Json.Bool(false)),
        bodies(1).flatMap(_.get("preview")).contains(Json.Bool(true)),
        bodies.forall(_.flatMap(_.get("phone")).contains(Json.Str("+77011234567"))),
        bodies.forall(_.flatMap(_.get("tenantId")).contains(Json.Str(tenantId.toString))),
        bodies.forall(_.flatMap(_.get("source")).contains(Json.Str("manual"))),
        bodies.forall(_.flatMap(_.get("shadow")).contains(Json.Bool(true))),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the hits of entries are asked of auth by their ids, and none is asked for no ids") {
      val entryId = UUID.fromString("00000000-0000-0000-0000-0000000000e1")
      val lastAt = Instant.parse("2026-11-01T00:00:00Z")
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](r =>
            seen.update(_ :+ r).as(Response.json(List(ListHits(id = entryId, count = 4, lastAt = lastAt)).toJson)),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        none <- client.antifraudListHits(Nil)
        hits <- client.antifraudListHits(List(entryId))
        requests <- seen.get
        sent <- ZIO.foreach(requests)(_.body.asString.map(_.fromJson[Json.Obj].toOption))
      yield assertTrue(
        none == Nil,
        hits == List(ListHits(id = entryId, count = 4, lastAt = lastAt)),
        requests.size == 1,
        requests.head.method == Method.POST,
        requests.head.url.path.segments == Chunk("antifraud", "lists", "hits"),
        sent.head.flatMap(_.get("ids")).contains(Json.Arr(Json.Str(entryId.toString))),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the settings check goes to auth's /antifraud/settings/check with the settings and the patch, and answers the settings") {
      val limit = VelocityLimitDto(perMinute = 0, perTenMinutes = 0, perHour = 3, perDay = 0, weight = 50)
      val settings = AntifraudSettings(
        mode = AntifraudMode.enforce,
        challengeAt = 0,
        blockAt = 80,
        pow = PowDifficultyDto(14, 18, 15),
        thresholds = VelocityThresholdsDto(limit, limit, limit, limit, limit, 40),
        smsLimits = SmsLimitsDto(SmsLimitDto(10, 0, 0.1), Map.empty),
        ruleWeights = Map.empty,
        shadowRules = Set.empty,
      )
      // a removal is `null` on the wire: Deleted is written out, not left out
      val patch = AntifraudSettingsPatch.empty.copy(
        blockAt = Some(Patch.Modified(90)),
        pow = Some(Patch.Deleted),
        ruleWeights = Some(Patch.Modified(Map("watch_list:cidr" -> Patch.Deleted, "velocity_ip_1m" -> Patch.Modified(7)))),
      )
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](r => seen.update(_ :+ r).as(Response.json(settings.toJson))).toRoutes)
        client <- ZIO.service[AuthClient]
        replaced <- client.checkAntifraudSettings(SettingsCheck(settings = Some(settings), patch = None))
        patched <- client.checkAntifraudSettings(SettingsCheck(settings = Some(settings), patch = Some(patch)))
        off <- client.checkAntifraudSettings(SettingsCheck(settings = None, patch = None))
        requests <- seen.get
        bodies <- ZIO.foreach(requests)(_.body.asString.map(_.fromJson[Json.Obj].toOption))
      yield assertTrue(
        replaced == settings,
        patched == settings,
        off == settings,
        requests.forall(r => r.method == Method.POST && r.url.path.segments == Chunk("antifraud", "settings", "check")),
        bodies(0).flatMap(_.get("settings")).contains(settings.toJsonAST.toOption.get),
        bodies(1).flatMap(_.get("patch")).contains(
          Json.Obj(
            "blockAt" -> Json.Num(90),
            "pow" -> Json.Null,
            "ruleWeights" -> Json.Obj("watch_list:cidr" -> Json.Null, "velocity_ip_1m" -> Json.Num(7)),
          ),
        ),
        bodies(2).forall(!_.fields.exists((name, value) => name == "patch" && value != Json.Null)),
        bodies(2).forall(!_.fields.exists((name, value) => name == "settings" && value != Json.Null)),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the counters reset, the rule catalogue and the status go to auth's endpoints; a reset answers its generation") {
      val reset = ResetCountersRequest(CounterScope.velocity, Some(CounterValueType.phone), Some("+77011234567"), userId)
      val status = AntifraudInstanceStatus(
        AntifraudDecisionStatus(true),
        AntifraudListsStatus(true, Some(4), 10, 1, None),
        AntifraudTuningStatus(true, Some(2), Some(1), Some("down")),
      )
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](r => seen.update(_ :+ r).as(Response.json("""{"generation":7}""").status(Status.Accepted))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        generation <- client.resetAntifraudCounters(reset)
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](r =>
          seen.update(_ :+ r).as(Response.json("""{"rules":["velocity_phone_1m","deny_list:ip"]}""")),
        ).toRoutes)
        rules <- client.antifraudRules
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](r => seen.update(_ :+ r).as(Response.json(status.toJson))).toRoutes)
        got <- client.antifraudStatus
        cells <- client.antifraudStatusOfCells
        requests <- seen.get
        sent <- requests(0).body.asString
        sentJson = sent.fromJson[Json.Obj].toOption
      yield assertTrue(
        generation == ResetCountersResponse(7),
        rules == AntifraudRulesResponse(List("velocity_phone_1m", "deny_list:ip")),
        got == status,
        // the one auth central is configured with is no cell: it lists none, and asks nothing for it
        cells == Nil,
        requests.size == 3,
        requests(0).method == Method.POST,
        requests(0).url.path.segments == Chunk("antifraud", "counters", "reset"),
        sentJson.flatMap(_.get("scope")).contains(Json.Str("velocity")),
        sentJson.flatMap(_.get("valueType")).contains(Json.Str("phone")),
        sentJson.flatMap(_.get("value")).contains(Json.Str("+77011234567")),
        sentJson.flatMap(_.get("userId")).contains(Json.Str(userId.toString)),
        requests(1).method == Method.GET && requests(1).url.path.segments == Chunk("antifraud", "rules"),
        requests(2).method == Method.GET && requests(2).url.path.segments == Chunk("antifraud", "status"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("auth's 400 is a typed refusal for an antifraud call, and any other failure is a failure") {
      def answer(status: Status, body: String) = Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.text(body).status(status))).toRoutes
      val check = ListEntryCheck(
        listType = AntifraudListType.deny,
        valueType = AntifraudValueType.ip,
        value = Some("not an ip"),
        phone = None,
        tenantId = None,
        expiresAt = None,
        reason = None,
        source = ListEntrySource.Manual,
        shadow = false,
        preview = false,
      )
      val settingsCheck = SettingsCheck(settings = None, patch = None)
      for
        client <- ZIO.service[AuthClient]
        _ <- TestClient.addRoutes(answer(Status.BadRequest, "not an IP address"))
        invalid <- client.checkAntifraudListEntry(check).either
        invalidPreview <- client.previewAntifraudListEntry(check).either
        invalidSettings <- client.checkAntifraudSettings(settingsCheck).either
        _ <- TestClient.addRoutes(answer(Status.InternalServerError, "boom"))
        broken <- client.checkAntifraudListEntry(check).either
        brokenSettings <- client.checkAntifraudSettings(settingsCheck).either
        brokenHits <- client.antifraudListHits(List(UUID.randomUUID())).either
        _ <- TestClient.addRoutes(answer(Status.Forbidden, "no"))
        forbidden <- client.checkAntifraudListEntry(check).either
      yield assertTrue(
        invalid == Left(AntifraudListError.Invalid("not an IP address")),
        invalidPreview == Left(AntifraudListError.Invalid("not an IP address")),
        invalidSettings == Left(AntifraudListError.Invalid("not an IP address")),
        broken.left.exists(_.isInstanceOf[RuntimeException]),
        brokenSettings.left.exists(_.isInstanceOf[RuntimeException]),
        brokenHits.left.exists(_.isInstanceOf[RuntimeException]),
        forbidden.left.exists(_.isInstanceOf[RuntimeException]),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("a cell's 409 user_leaving or user_moved is UserLeavingCell; any other refusal, also another 409, is a failure of the call") {
      def answered(status: Status, body: String) =
        (for
          _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(body).status(status))).toRoutes)
          client <- ZIO.service[AuthClient]
          result <- client.setPassword(userId, "Temp1234!").either
        yield result).provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer)
      for
        leaving <- answered(Status.Conflict, """{"error":"user_leaving"}""")
        moved <- answered(Status.Conflict, """{"error":"user_moved"}""")
        other <- answered(Status.Conflict, """{"error":"user_exists"}""")
        elsewhere <- answered(Status.BadRequest, """{"error":"user_leaving"}""")
        reused <- answered(Status.Conflict, """{"error":"password_reused"}""")
      yield assertTrue(
        // the cell's own refusal of a password it has in the user's history is carried as what it is, not as a failed call
        reused == Left(AuthClient.PasswordReused),
        leaving == Left(AuthClient.UserLeavingCell),
        moved == Left(AuthClient.UserLeavingCell),
        other.left.exists(_ != AuthClient.UserLeavingCell),
        elsewhere.left.exists(_ != AuthClient.UserLeavingCell),
      )
    },
    test("a call made for an administrator names them to auth in its query or its body, a call made by central itself names nobody") {
      val admin = "00000000-0000-0000-0000-0000000000f1"
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](r => seen.update(r :: _).as(Response.status(Status.NoContent))).toRoutes)
        client <- ZIO.service[AuthClient]
        _ <- AuditContext.setActor(CentralAudit.Actors.Admin, Some(admin)) *> client.invalidateSession(userId) *> client.setPassword(
          userId,
          "a password",
        )
        // a provisioning client is not a user of auth: its calls are central's own
        _ <- AuditContext.reset(AuditContext.State(
          tenantId = None,
          actor = Some((CentralAudit.Actors.Client, Some("utils"))),
          userId = None,
          target = None,
          changed = Set.empty,
          userAgent = None,
        ))(client.invalidateSession(userId))
        _ <- AuditContext.reset(AuditContext.State.empty)(client.invalidateSession(userId) *> client.setPassword(userId, "a password"))
        requests <- seen.get.map(_.reverse)
        bodies <- ZIO.foreach(requests)(_.body.asString)
      yield assertTrue(
        requests.map(_.url.queryParams.map.get("actorId").flatMap(_.headOption)) == List(Some(admin), None, None, None, None),
        bodies(1).contains(s""""actorId":"$admin""""),
        !bodies(4).contains("actorId"),
        AuthClient.ActorParam == "actorId",
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the address of the administrator's call is passed to auth as actorIp on every call made for it, whatever its method, and on none else") {
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](r => seen.update(r :: _).as(Response.status(Status.NoContent))).toRoutes)
        client <- ZIO.service[AuthClient]
        // the request of an administrator, whose address the audit hook noted in its log context
        _ <- logContext.locallyWith(identity):
          Observability.setIp("203.0.113.7") *> client.invalidateSession(userId) *> client.setPassword(userId, "a password") *>
            // the answer is no list of hits: what is asserted is the request
            client.antifraudListHits(List(UUID.randomUUID())).ignore
        // a request of central's own, which no administrator made, has no address to pass on
        _ <- client.invalidateSession(userId)
        requests <- seen.get.map(_.reverse)
        bodies <- ZIO.foreach(requests)(_.body.asString)
      yield assertTrue(
        requests.map(_.url.queryParams.map.get(AuthClient.ActorIpParam).flatMap(_.headOption)) ==
          List(Some("203.0.113.7"), Some("203.0.113.7"), Some("203.0.113.7"), None),
        bodies.forall(!_.contains("actorIp")),
        AuthClient.ActorIpParam == "actorIp",
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("a call made for an administrator to the antifraud endpoints carries no actor") {
      val admin = "00000000-0000-0000-0000-0000000000f1"
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](r => seen.update(r :: _).as(Response.status(Status.NoContent))).toRoutes)
        client <- ZIO.service[AuthClient]
        _ <- AuditContext.setActor(CentralAudit.Actors.Admin, Some(admin)) *>
          // the answer is no list of hits: what is asserted is the request
          client.antifraudListHits(List(UUID.randomUUID())).ignore
        requests <- seen.get
        bodies <- ZIO.foreach(requests)(_.body.asString)
      yield assertTrue(
        requests.size == 1,
        requests.forall(_.url.queryParams.map.get("actorId").isEmpty),
        bodies.forall(!_.contains("actorId")),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the per-user audit endpoints are asked for the window, the cursor and the page size, and answer what auth answered") {
      val eventJson =
        """{"id":"00000000-0000-7000-8000-000000000001","at":"2026-11-03T10:00:00Z","tenantId":"default","source":"auth","nodeId":"n1","kind":"token.issued","outcome":"success","reason":null,"severity":"info","actorType":"user","actorId":"u","userId":"00000000-0000-0000-0000-000000000001","clientId":"c","sessionId":null,"ip":"10.0.0.1","userAgent":null,"traceId":null,"targetType":null,"targetId":null,"details":{"grant":"authorization_code"}}"""
      for
        seen <- Ref.make(List.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request]: r =>
            seen.update(r :: _).as:
              if r.url.path.encode.endsWith("audit-events") then
                Response.json(s"""{"events":[$eventJson],"nextCursor":"abc","retentionFrom":"2026-10-27T00:00:00Z"}""")
              else Response.json("""{"byKind":[],"sessions":{"created":1,"ended":0}}""")
          .toRoutes,
        )
        client <- ZIO.service[AuthClient]
        from = Instant.parse("2026-11-01T00:00:00Z")
        events <- client.getUserAuditEvents(userId, UserAuditEventsQuery(Some(from), None, Some("cur"), 50))
        summary <- client.getUserAuditSummary(userId, Some(from), None)
        requests <- seen.get.map(_.reverse)
      yield assertTrue(
        requests.map(_.url.path.encode) == List("users/audit-events", "users/audit-summary"),
        requests.forall(_.url.queryParams.map.get("id").flatMap(_.headOption).contains(userId.toString)),
        requests.head.url.queryParams.map.get("from").flatMap(_.headOption).contains("2026-11-01T00:00:00Z"),
        requests.head.url.queryParams.map.get("cursor").flatMap(_.headOption).contains("cur"),
        requests.head.url.queryParams.map.get("limit").flatMap(_.headOption).contains("50"),
        requests.head.url.queryParams.map.get("to").isEmpty,
        events.nextCursor.contains("abc"),
        events.retentionFrom == Instant.parse("2026-10-27T00:00:00Z"),
        events.events.map(_.event.kind.value) == List("token.issued"),
        events.events.head.event.ip.contains("10.0.0.1"),
        // an auth of the older form sends no country, and the event decodes all the same
        events.events.head.country.isEmpty,
        summary.fields.exists(_._1 == "sessions"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the country auth gives an event, flat beside its address, is read, and an event without one decodes") {
      val withCountry =
        """{"id":"00000000-0000-7000-8000-000000000002","at":"2026-11-03T10:00:00Z","source":"auth","nodeId":"n1","kind":"login.completed","outcome":"success","severity":"info","actorType":"user","ip":"203.0.113.7","country":"KZ","details":{}}"""
      val without =
        """{"id":"00000000-0000-7000-8000-000000000003","at":"2026-11-03T09:00:00Z","source":"auth","nodeId":"n1","kind":"token.issued","outcome":"success","severity":"info","actorType":"client","details":{}}"""
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ =>
            ZIO.succeed(Response.json(s"""{"events":[$withCountry,$without],"nextCursor":null,"retentionFrom":"2026-10-27T00:00:00Z"}""")),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        page <- client.getUserAuditEvents(userId, UserAuditEventsQuery(None, None, None, 10))
      yield assertTrue(
        page.events.map(_.country) == List(Some("KZ"), None),
        page.events.map(_.event.kind.value) == List("login.completed", "token.issued"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("auth's 400 on the audit endpoints is a refusal of the window, and 5xx, 404 and an unreachable auth are auth not answering") {
      def answer(status: Status, body: String) = Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.text(body).status(status))).toRoutes
      val query = UserAuditEventsQuery(None, None, None, 10)
      for
        client <- ZIO.service[AuthClient]
        _ <- TestClient.addRoutes(answer(Status.BadRequest, "from is before the retention"))
        invalid <- client.getUserAuditEvents(userId, query).either
        _ <- TestClient.addRoutes(answer(Status.InternalServerError, ""))
        unavailable <- client.getUserAuditEvents(userId, query).either
        _ <- TestClient.addRoutes(answer(Status.NotFound, ""))
        missing <- client.getUserAuditSummary(userId, None, None).either
        _ <- TestClient.addRoutes(answer(Status.Forbidden, "no"))
        forbidden <- client.getUserAuditEvents(userId, query).either
      yield assertTrue(
        invalid == Left(AuthAuditError.Invalid("from is before the retention")),
        unavailable == Left(AuthAuditError.Unavailable("auth answered 500")),
        missing == Left(AuthAuditError.EndpointMissing),
        // any other answer is not a thing auth should say: a failure, not a part left out
        forbidden.left.exists(_.isInstanceOf[RuntimeException]),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("auth's 503 on an audit read is asked once more after its Retry-After, and a second 503 is auth not answering") {
      val query = UserAuditEventsQuery(None, None, None, 10)
      val page = "{\"events\":[],\"nextCursor\":null,\"retentionFrom\":\"2026-10-27T00:00:00Z\"}"
      for
        client <- ZIO.service[AuthClient]
        calls <- Ref.make(0)
        // busy the first time, then a page
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request]: _ =>
            calls.updateAndGet(_ + 1).map: n =>
              if n == 1 then Response.text("").status(Status.ServiceUnavailable).addHeader(Header.Custom("Retry-After", "1"))
              else Response.json(page)
          .toRoutes,
        )
        first <- client.getUserAuditEvents(userId, query).either.fork
        _ <- TestClock.adjust(3.seconds)
        served <- first.join
        retried <- calls.get
        // busy both times
        _ <- calls.set(0)
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request]: _ =>
            calls.update(_ + 1).as(Response.text("").status(Status.ServiceUnavailable).addHeader(Header.Custom("Retry-After", "1")))
          .toRoutes,
        )
        second <- client.getUserAuditEvents(userId, query).either.fork
        _ <- TestClock.adjust(3.seconds)
        refused <- second.join
        asked <- calls.get
      yield assertTrue(
        served.isRight,
        retried == 2,
        refused == Left(AuthAuditError.Unavailable("auth answered 503")),
        asked == 2,
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("resetPassword returns None when server responds 204") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.status(Status.NoContent))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.resetPassword(resetRequest.userId, 3600L, resetRequest.channel)
      yield assertTrue(result.isEmpty)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("resetPassword returns the plaintext when server responds 200") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json("""{"password":"Temp1234!"}"""))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.resetPassword(resetRequest.userId, 3600L, resetRequest.channel)
      yield assertTrue(result.contains("Temp1234!"))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("getUserClaims returns Some when server responds 200 with claims") {
      val json = """{"claims":{"role":"admin"}}"""
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(json))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.getUserClaims(userId)
      yield assertTrue(result.isDefined)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    // versolauth/versola#1041: central keeps only the MACs, so the identifiers a search shows are read from auth.
    test("getUser reads the identifiers and the claims auth holds, and None for a user auth does not have") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](request =>
            ZIO.succeed(
              if request.url.queryParams.map.get("id").exists(_.contains(userId.toString))
              then Response.json("""{"claims":{"role":"admin"},"phone":"+15551234567"}""")
              else Response.status(Status.NoContent),
            ),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        found <- client.getUser(userId)
        missing <- client.getUser(UserId(UUID.fromString("00000000-0000-0000-0000-0000000000ff")))
      yield assertTrue(
        found.flatMap(_.phone).contains(Phone("+15551234567")),
        found.exists(_.email.isEmpty),
        found.exists(_.claims.fields.nonEmpty),
        missing.isEmpty,
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("patchUser sends PATCH /users with only the identifiers named") {
      for
        seen <- Ref.make(Option.empty[(Method, String, String)])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](request =>
            request.body.asString.orDie.flatMap(body => seen.set(Some((request.method, request.url.path.encode, body)))).as(Response.status(
              Status.NoContent,
            )),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        _ <- client.patchUser(userId, version, Some(Patch.Deleted), Some(Patch.Modified(Phone("+15551234567"))), None)
        sent <- seen.get.someOrFail(RuntimeException("no request captured"))
      yield assertTrue(
        sent._1 == Method.PATCH,
        sent._2.endsWith("users"),
        sent._3.contains(""""email":null"""),
        sent._3.contains(""""phone":"+15551234567""""),
        !sent._3.contains("login"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the calls of a move send what the contract names: method, path, query and body of each, to the cell they are addressed to") {
      val to = CellId("kz-2")
      val source = CellId("kz-1")
      val moveId = UUID.fromString("00000000-0000-7000-8000-0000000000a1")
      for
        seen <- Ref.make(Vector.empty[(Method, String, String, String)])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](request =>
            request.body.asString.orDie.flatMap: body =>
              seen.update(_ :+ ((request.method, request.url.path.encode, request.url.queryParams.encode, body))).as(
                if request.url.path.encode.endsWith("digest") then Response.json("""{"digest":"ZGlnZXN0"}""")
                else if request.url.path.encode.endsWith("export") then
                  Response.json("""{"envelope":"ZW52ZWxvcGU","digest":"ZGlnZXN0","liveAt":"2026-11-28T10:00:00Z"}""")
                else if request.url.path.encode.endsWith("fingerprints") then
                  Response.json("""{"fingerprints":{"issuer":"aa","passwords-secret":"bb"}}""")
                else if request.url.path.encode.endsWith("summary") then
                  Response.json("""{"leaving":1,"moved":2,"tokens":3,"sessions":4,"recentUsers":5,"tokensUntil":"2027-01-01T00:00:00Z"}""")
                else Response.status(Status.NoContent),
              ),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        _ <- client.depart(source, userId, to, moveId)
        exported <- client.exportDeparture(source, userId, None)
        _ <- client.arrive(to, userId, source, moveId, "ZW52ZWxvcGU")
        _ <- client.keepArrival(to, userId, moveId)
        _ <- client.completeDeparture(source, userId, moveId, "ZGlnZXN0", Instant.parse("2026-11-28T10:00:00Z"))
        _ <- client.cancelDeparture(source, userId, moveId)
        _ <- client.discardArrival(cell = to, userId = userId, from = source, moveId = moveId)
        summary <- client.departuresSummary(source)
        fingerprints <- client.fingerprints(source)
        digest <- client.departureDigest(source, userId, Instant.parse("2026-11-28T10:00:00Z"))
        sent <- seen.get
        // what the actor of the call adds to a query is left out of the comparison: these are central's own calls
        withoutActor =
          sent.map((method, path, query, body) => (method, path.stripPrefix("/"), query.stripPrefix("?").replaceAll("&?actorIp=[^&]*", ""), body))
        user = "userId" -> Json.Str(userId.toString)
        move = "moveId" -> Json.Str(moveId.toString)
      yield assertTrue(
        exported == AuthClient.DepartureExport("ZW52ZWxvcGU", "ZGlnZXN0", Instant.parse("2026-11-28T10:00:00Z")),
        summary == AuthClient.DeparturesSummary(
          leaving = 1,
          moved = 2,
          tokens = 3,
          sessions = 4,
          recentUsers = 5,
          tokensUntil = Some(Instant.parse("2027-01-01T00:00:00Z")),
        ),
        withoutActor.map(r => (r._1, r._2)) == Vector(
          (Method.POST, "users/departures"),
          (Method.GET, "users/departures/export"),
          (Method.POST, "users/arrivals"),
          (Method.POST, "users/arrivals/keep"),
          (Method.POST, "users/departures/complete"),
          (Method.DELETE, "users/departures"),
          (Method.DELETE, "users/arrivals"),
          (Method.GET, "users/departures/summary"),
          (Method.GET, "cell/fingerprints"),
          (Method.GET, "users/departures/digest"),
        ),
        fingerprints == Map("issuer" -> "aa", "passwords-secret" -> "bb"),
        // the digest alone, of the export at the instant named
        digest == "ZGlnZXN0",
        withoutActor(9)._3 == s"userId=$userId&liveAt=2026-11-28T10%3A00%3A00Z",
        withoutActor(0)._4.fromJson[Json.Obj] == Right(Json.Obj(user, "to" -> Json.Str("kz-2"), move)),
        withoutActor(1)._3 == s"userId=$userId",
        withoutActor(2)._4.fromJson[Json.Obj] == Right(Json.Obj("envelope" -> Json.Str("ZW52ZWxvcGU"), user, "from" -> Json.Str("kz-1"), move)),
        withoutActor(3)._4.fromJson[Json.Obj] == Right(Json.Obj(user, move)),
        withoutActor(4)._4.fromJson[Json.Obj] == Right(Json.Obj(
          user,
          move,
          "digest" -> Json.Str("ZGlnZXN0"),
          "liveAt" -> Json.Str("2026-11-28T10:00:00Z"),
        )),
        // the cancel names the move too: the cell removes the departure of that move and no other
        withoutActor(5)._3.split("&").toSet == Set(s"userId=$userId", s"moveId=$moveId"),
        // the discard names the move and the cell it came from: the cell removes the arrival of that move and no other, and refuses a discard that does not name its source
        withoutActor(6)._3.split("&").toSet == Set(s"userId=$userId", s"moveId=$moveId", "from=kz-1"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the calls of a retirement send what the contract names: the batch is asked of the cell and delivered to the heir, the envelope untouched") {
      val retirementId = UUID.fromString("00000000-0000-7000-8000-0000000000c1")
      for
        seen <- Ref.make(Vector.empty[(Method, String, String)])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](request =>
            request.body.asString.orDie.flatMap: body =>
              seen.update(_ :+ ((request.method, request.url.path.encode, body))).as(
                if request.url.path.encode.endsWith("export") then Response.json("""{"envelope":"ZW52ZWxvcGU","next":"s:AQID","rows":7}""")
                else Response.status(Status.NoContent),
              ),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        first <- client.exportTombstones(CellId("kz-1"), retirementId, CellId("kz-2"), None, 500)
        last <- client.exportTombstones(CellId("kz-1"), retirementId, CellId("kz-2"), Some("s:AQID"), 500)
        _ <- client.importTombstones(CellId("kz-2"), retirementId, CellId("kz-1"), Some("s:AQID"), "ZW52ZWxvcGU")
        sent <- seen.get
        bodies = sent.map(call => call._3.fromJson[Json.Obj].toOption.get)
      yield assertTrue(
        first == AuthClient.TombstoneExport("ZW52ZWxvcGU", Some("s:AQID"), 7),
        last == first,
        sent.map(call => (call._1, call._2.stripPrefix("/"))) == Vector(
          (Method.POST, "cell/tombstones/export"),
          (Method.POST, "cell/tombstones/export"),
          (Method.POST, "cell/tombstones/import"),
        ),
        bodies(0) == Json.Obj(
          "retirementId" -> Json.Str(retirementId.toString),
          "to" -> Json.Str("kz-2"),
          "limit" -> Json.Num(500),
        ),
        bodies(1).fields.toMap.get("after").contains(Json.Str("s:AQID")),
        bodies(2) == Json.Obj(
          "envelope" -> Json.Str("ZW52ZWxvcGU"),
          "retirementId" -> Json.Str(retirementId.toString),
          "from" -> Json.Str("kz-1"),
          "after" -> Json.Str("s:AQID"),
        ),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test(
      "a call of a move that the cell does not accept fails with the status and the code, and nothing else of the body; a 404 on a clean-up is done",
    ) {
      val moveId = UUID.fromString("00000000-0000-7000-8000-0000000000a1")
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](request =>
            ZIO.succeed(
              request.method match
                case Method.DELETE => Response.text("nothing to cancel").status(Status.NotFound)
                case _ => Response.json("""{"error":"user_exists","detail":"secret-detail"}""").status(Status.Conflict),
            ),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        departed <- client.depart(CellId("kz-1"), userId, CellId("kz-2"), moveId).either
        arrived <- client.arrive(CellId("kz-2"), userId, CellId("kz-1"), moveId, "ZW52").either
        cancelled <- client.cancelDeparture(CellId("kz-1"), userId, moveId).either
        discarded <- client.discardArrival(cell = CellId("kz-2"), userId = userId, from = CellId("kz-1"), moveId = moveId).either
      yield assertTrue(
        departed == Left(AuthClient.CellRefused(409, Some("user_exists"))),
        arrived == Left(AuthClient.CellRefused(409, Some("user_exists"))),
        !departed.left.exists(_.getMessage.contains("secret-detail")),
        cancelled.isRight,
        discarded.isRight,
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("the export of a move that has fixed its instant asks the source to judge the rows at it, and the first one sends none") {
      val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
      val fixed = Instant.parse("2026-11-28T10:00:00Z")
      for
        seen <- Ref.make(Vector.empty[String])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](request =>
            seen.update(_ :+ request.url.queryParams.encode).as(
              Response.json("""{"envelope":"ZW52ZWxvcGU","digest":"ZGlnZXN0","liveAt":"2026-11-28T10:00:00Z"}"""),
            ),
          ).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        _ <- client.exportDeparture(CellId("kz-1"), userId, None)
        _ <- client.exportDeparture(CellId("kz-1"), userId, Some(fixed))
        queries <- seen.get
      yield assertTrue(
        !queries(0).contains("liveAt"),
        queries(1).replaceAll("&?actorIp=[^&]*", "").stripPrefix("?").split("&").toSet == Set(s"userId=$userId", "liveAt=2026-11-28T10%3A00%3A00Z"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("an answer of a move that is not a refusal with a code (a proxy's page) is refused with the status and no code") {
      for
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](_ =>
          ZIO.succeed(Response.text("<html>bad gateway</html>").status(Status.BadGateway)),
        ).toRoutes)
        client <- ZIO.service[AuthClient]
        exported <- client.exportDeparture(CellId("kz-1"), userId, None).either
        kept <- client.keepArrival(CellId("kz-2"), userId, UUID.fromString("00000000-0000-7000-8000-0000000000a1")).either
      yield assertTrue(exported == Left(AuthClient.CellRefused(502, None)), kept == Left(AuthClient.CellRefused(502, None)))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("getUserClaims returns None when server responds 204") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.status(Status.NoContent))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.getUserClaims(userId)
      yield assertTrue(result.isEmpty)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("getUserRoles decodes the returned role list") {
      val json = """{"roles":["r1","r2"]}"""
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(json))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.getUserRoles(userId, tenantId)
      yield assertTrue(result == List(RoleId("r1"), RoleId("r2")))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("endSession answers false when auth does not know the session as the user's") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.status(Status.NotFound))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        ended <- client.endSession(userId, "c2lk")
      yield assertTrue(!ended)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("endSession answers true when auth ended the session") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.status(Status.NoContent))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        ended <- client.endSession(userId, "c2lk")
      yield assertTrue(ended)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("endSession sends DELETE with the user and the session and no cause") {
      for
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](req => seen.set(Some(req)).as(Response.status(Status.NoContent))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        _ <- client.endSession(userId, "c2lk")
        request <- seen.get
      yield assertTrue(
        request.exists(_.method == Method.DELETE),
        request.exists(_.url.path.segments.toList == List("users", "sessions")),
        request.flatMap(_.url.queryParams.getAll("userId").headOption).contains(userId.toString),
        request.flatMap(_.url.queryParams.getAll("sessionId").headOption).contains("c2lk"),
        request.exists(_.url.queryParams.getAll("cause").isEmpty),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("supersedeSession sends DELETE with the user, the session and cause=superseded, and answers true on 204") {
      for
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](req => seen.set(Some(req)).as(Response.status(Status.NoContent))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        ended <- client.supersedeSession(userId, "c2lk")
        request <- seen.get
      yield assertTrue(
        ended,
        request.exists(_.method == Method.DELETE),
        request.exists(_.url.path.segments.toList == List("users", "sessions")),
        request.flatMap(_.url.queryParams.getAll("userId").headOption).contains(userId.toString),
        request.flatMap(_.url.queryParams.getAll("sessionId").headOption).contains("c2lk"),
        request.flatMap(_.url.queryParams.getAll("cause").headOption).contains("superseded"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("supersedeSession answers false when auth does not know the session as the user's") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.status(Status.NotFound))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        ended <- client.supersedeSession(userId, "c2lk")
      yield assertTrue(!ended)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("supersedeSession fails when auth answers 500") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.status(Status.InternalServerError))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.supersedeSession(userId, "c2lk").either
      yield assertTrue(result.isLeft)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("getUserSessions decodes the session list") {
      val json = AuthClient.SessionListResponse(List(sessionDto)).toJson
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(json))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.getUserSessions(userId)
      yield assertTrue(result == List(sessionDto))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("getUserDevices decodes a signed-in device, a signed-out one with session null, and the ended session ids") {
      val json =
        """{"devices":[
          |{"userAgent":{"id":"00000000-0000-0000-0000-0000000000a1","userAgent":"raw","platform":"desktop","os":"macOS","browser":"Chrome","version":"125",
          |"createdAt":"2023-12-01T00:00:00Z","expiresAt":"2024-06-01T00:00:00Z"},
          |"session":{"publicId":"public-session-1","clients":[],"createdAt":"2024-01-01T00:00:00Z","expiresAt":"2024-01-08T00:00:00Z"},
          |"endedSessionIds":[]},
          |{"userAgent":{"id":"00000000-0000-0000-0000-0000000000a2","createdAt":"2023-12-01T00:00:00Z","expiresAt":"2024-06-01T00:00:00Z"},
          |"session":null,"endedSessionIds":["old-1"]}
          |]}""".stripMargin
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(json))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.getUserDevices(userId)
      yield assertTrue(
        result.size == 2,
        result.head.session.map(_.publicId).contains("public-session-1"),
        result.head.session.flatMap(_.idleExpiresAt).isEmpty,
        result.head.userAgent.flatMap(_.userAgent).contains("raw"),
        result(1).session.isEmpty,
        result(1).userAgent.map(_.id).contains("00000000-0000-0000-0000-0000000000a2"),
        result(1).userAgent.flatMap(_.browser).isEmpty,
        result(1).endedSessionIds == List("old-1"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("forgetUserAgent answers false when auth does not know the user agent as the user's") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.status(Status.NotFound))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        forgotten <- client.forgetUserAgent(userId, "00000000-0000-0000-0000-0000000000a1")
      yield assertTrue(!forgotten)
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("forgetUserAgent answers true when auth forgot it, naming the user and the user agent") {
      for
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](req => seen.set(Some(req)).as(Response.status(Status.NoContent))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        forgotten <- client.forgetUserAgent(userId, "00000000-0000-0000-0000-0000000000a1")
        request <- seen.get
      yield assertTrue(
        forgotten,
        request.exists(_.method == Method.DELETE),
        request.exists(_.url.path.segments.toList == List("users", "user-agents")),
        request.flatMap(_.url.queryParams.getAll("userId").headOption).contains(userId.toString),
        request.flatMap(_.url.queryParams.getAll("userAgentId").headOption).contains("00000000-0000-0000-0000-0000000000a1"),
      )
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("listPasskeys decodes the passkey list") {
      val response = ListPasskeysResponse(List(passkeyInfo))
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(response.toJson))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        result <- client.listPasskeys(userId)
      yield assertTrue(result == List(passkeyInfo))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("send fails with the status and body when the server returns a non-success status") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.text("boom").status(Status.InternalServerError))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        exit <- client.deleteUser(userId).exit
      yield assert(exit)(fails(isSubtype[RuntimeException](hasMessage(containsString("500")) && hasMessage(containsString("boom")))))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("sendReceive fails with the status and body when the server returns a non-success status") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.text("nope").status(Status.BadRequest))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        exit <- client.getUserRoles(userId, tenantId).exit
      yield assert(exit)(fails(isSubtype[RuntimeException](hasMessage(containsString("400")) && hasMessage(containsString("nope")))))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("sendReceive fails when the response body isn't valid JSON") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.text("not-json"))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        exit <- client.getUserRoles(userId, tenantId).exit
      yield assert(exit)(fails(isSubtype[RuntimeException](hasMessage(containsString("decode")))))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("sendReceiveOptional fails with the status and body when the server returns a non-success, non-204 status") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.text("denied").status(Status.Forbidden))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        exit <- client.getUserClaims(userId).exit
      yield assert(exit)(fails(isSubtype[RuntimeException](hasMessage(containsString("403")) && hasMessage(containsString("denied")))))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
    test("sendReceiveOptional fails when a 200 response body isn't valid JSON") {
      for
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.text("not-json"))).toRoutes,
        )
        client <- ZIO.service[AuthClient]
        exit <- client.getUserClaims(userId).exit
      yield assert(exit)(fails(isSubtype[RuntimeException](hasMessage(containsString("decode")))))
    }.provide(TestClient.layer, ZLayer.succeed(TestCentralConfig.config), tokenServiceLayer, authClientLayer),
  )

  // ── withConnectionRetry ─────────────────────────────────────────────────────
  private val retrySuite = suite("withConnectionRetry")(
    test("retries on ConnectException and eventually succeeds") {
      for
        token <- fixedToken
        (driver, counter) <- failingDriver(2, () => new ConnectException("refused"))
        client = makeAuthClientWithDriver(driver, token)
        fiber <- client.upsertUser(userId, version, None, None, None).fork
        _ <- TestClock.adjust(1.second)
        _ <- fiber.join
        count <- counter.get
      // failCount=2: n=1 fail, n=2 fail, n=3 succeed → 3 calls total
      yield assertTrue(count == 3)
    },
    test("retries on IOException and eventually succeeds") {
      for
        token <- fixedToken
        (driver, counter) <- failingDriver(1, () => new IOException("broken pipe"))
        client = makeAuthClientWithDriver(driver, token)
        fiber <- client.upsertUser(userId, version, None, None, None).fork
        _ <- TestClock.adjust(1.second)
        _ <- fiber.join
        count <- counter.get
      // failCount=1: n=1 fail, n=2 succeed → 2 calls total
      yield assertTrue(count == 2)
    },
    test("does not retry on non-connection exceptions") {
      for
        token <- fixedToken
        (driver, counter) <- failingDriver(99, () => new RuntimeException("server error"))
        client = makeAuthClientWithDriver(driver, token)
        exit <- client.upsertUser(userId, version, None, None, None).exit
        count <- counter.get
      // recurWhile returns false for RuntimeException → no retry → 1 attempt
      yield assertTrue(count == 1) &&
        assert(exit)(fails(isSubtype[RuntimeException](anything)))
    },
    test("gives up after exactly 3 retries (4 total attempts)") {
      for
        token <- fixedToken
        (driver, counter) <- failingDriver(99, () => new ConnectException("refused"))
        client = makeAuthClientWithDriver(driver, token)
        fiber <- client.upsertUser(userId, version, None, None, None).fork
        _ <- TestClock.adjust(2.seconds)
        exit <- fiber.await
        count <- counter.get
      // recurs(3): 1 initial + 3 retries = 4 total, all fail → final error
      yield assertTrue(count == 4) &&
        assert(exit)(fails(isSubtype[ConnectException](anything)))
    },
  )

  // ── Token refresh ──────────────────────────────────────────────────────────
  private val tokenRefreshSuite = suite("token refresh")(
    test("refreshes token and retries on 401 Unauthorized") {
      for
        token1 <- ZIO.succeed("token-1")
        token2 <- ZIO.succeed("token-2")
        tokens <- Ref.make(List(token1, token2))
        refreshed <- Ref.make(false)

        tokenService = new AuthTokenService:
          override def getToken(audience: String): Task[String] = tokens.get.map(_.head)
          override def refreshToken(audience: String): Task[String] =
            refreshed.set(true) *> tokens.update(_.tail).flatMap(_ => getToken(audience))

        // Mock driver that returns 401 for token-1 and 204 for token-2
        driver = new ZClient.Driver[Any, Scope, Throwable]:
          override def request(
              version: Version,
              method: Method,
              url: URL,
              headers: Headers,
              body: Body,
              sslConfig: Option[ClientSSLConfig],
              proxy: Option[Proxy],
          )(using trace: Trace): ZIO[Scope, Throwable, Response] =
            val bearer = headers.get(Header.Authorization).flatMap {
              case Header.Authorization.Bearer(t) => Some(t.stringValue)
              case _ => None
            }
            if bearer.contains("token-1") then ZIO.succeed(Response.status(Status.Unauthorized))
            else ZIO.succeed(Response.status(Status.NoContent))

          override def socket[Env1 <: Any](
              version: Version,
              url: URL,
              headers: Headers,
              app: WebSocketApp[Env1],
          )(using trace: Trace, ev: Scope =:= Scope): ZIO[Env1 & Scope, Throwable, Response] =
            ZIO.dieMessage("WebSocket not used in AuthClient tests")

        client = AuthClient.Impl(
          ZClient.fromDriver(driver),
          TestCentralConfig.config.auth.url,
          tokenService,
          "auth",
          AuthClient.Timeouts.of(UserMoveSettings()),
        )
        _ <- client.upsertUser(userId, version, None, None, None)
        isRefreshed <- refreshed.get
      yield assertTrue(isRefreshed)
    },
    test("asks for the token of the audience it was made for, never another, and refreshes that one") {
      for
        asked <- Ref.make(List.empty[String])
        tokenService = new AuthTokenService:
          override def getToken(audience: String): Task[String] = asked.update(_ :+ s"get:$audience").as(s"token-for-$audience")
          override def refreshToken(audience: String): Task[String] = asked.update(_ :+ s"refresh:$audience").as(s"fresh-for-$audience")

        // the first token is refused, as an auth refuses a token that has run out
        driver = new ZClient.Driver[Any, Scope, Throwable]:
          override def request(
              version: Version,
              method: Method,
              url: URL,
              headers: Headers,
              body: Body,
              sslConfig: Option[ClientSSLConfig],
              proxy: Option[Proxy],
          )(using trace: Trace): ZIO[Scope, Throwable, Response] =
            val bearer = headers.get(Header.Authorization).collect { case Header.Authorization.Bearer(t) => t.stringValue }
            if bearer.contains("token-for-kz-1") then ZIO.succeed(Response.status(Status.Unauthorized))
            else ZIO.succeed(Response.status(Status.NoContent))

          override def socket[Env1 <: Any](
              version: Version,
              url: URL,
              headers: Headers,
              app: WebSocketApp[Env1],
          )(using trace: Trace, ev: Scope =:= Scope): ZIO[Env1 & Scope, Throwable, Response] =
            ZIO.dieMessage("WebSocket not used in AuthClient tests")

        client = AuthClient.Impl(
          ZClient.fromDriver(driver),
          TestCentralConfig.config.auth.url,
          tokenService,
          "kz-1",
          AuthClient.Timeouts.of(UserMoveSettings()),
        )
        _ <- client.upsertUser(userId, version, None, None, None)
        calls <- asked.get
      yield assertTrue(calls == List("get:kz-1", "refresh:kz-1"))
    },
  )
