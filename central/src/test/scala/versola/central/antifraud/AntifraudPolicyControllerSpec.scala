package versola.central.antifraud

import io.opentelemetry.api
import org.scalamock.stubs.ZIOStubs
import versola.central.TestCentralConfig
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.{CellId, CellRegistry}
import versola.util.JWT
import versola.util.http.Observability
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.time.Instant
import java.util.UUID

object AntifraudPolicyControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private val limit = VelocityLimitDto(perMinute = 0, perTenMinutes = 0, perHour = 3, perDay = 0, weight = 50)
  private val settings = AntifraudSettings(
    mode = AntifraudMode.enforce,
    challengeAt = 0,
    blockAt = 80,
    pow = PowDifficultyDto(14, 18, 15),
    thresholds = VelocityThresholdsDto(limit, limit, limit, limit, limit, 40),
    smsLimits = SmsLimitsDto(SmsLimitDto(10, 0, 0.1), Map.empty),
    ruleWeights = Map("velocity_phone_1h" -> 40),
    shadowRules = Set("velocity_ip_1m"),
  )
  private val state = PolicyState(settingsVersion = 4, settings = Some(settings), listsVersion = 11, listsDigest = "digest-11")
  private val lists = PolicyListsResponse(
    version = 11,
    full = true,
    removed = Nil,
    digest = "digest-11",
    entries = List(
      ListEntryRecord(
        id = UUID.fromString("00000000-0000-0000-0000-0000000000e1"),
        listType = AntifraudListType.deny,
        valueType = AntifraudValueType.prefix,
        value = "4915",
        tenantId = Some(TenantId("tenant-a")),
        expiresAt = Some(Instant.parse("2026-12-01T00:00:00Z")),
        reason = Some("attack"),
        source = "manual",
        shadow = true,
        createdBy = "alice",
        createdAt = Instant.parse("2026-11-20T10:00:00Z"),
      ),
    ),
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private def token(secret: JWT.Signature, claims: JWT.Claims = JWT.Claims("auth", "auth", List("central"), Json.Obj())) =
    JWT.serialize(claims = claims, ttl = 10.minutes, signature = secret)

  /** What auth presents: signed with the key central is configured with for its auth, as its sync token is. */
  private val authToken = token(TestCentralConfig.authSignature)

  private val sync = URL.root / "antifraud" / "policy" / "sync"
  private val listsSync = URL.root / "antifraud" / "policy" / "lists" / "sync"

  private def run(
      request: Request,
      settingsService: AntifraudSettingsService,
      listService: AntifraudListService,
      edges: EdgeService = stub[EdgeService],
      registry: CellRegistry = TestCentralConfig.noCells,
  ) =
    for
      client <- ZIO.service[Client]
      tracing <- tracingLayer.build
      _ <- TestClient.addRoutes(
        Observability.handleErrors(
          AntifraudPolicyController.routes.provideEnvironment(
            ZEnvironment[AntifraudSettingsService](settingsService) ++
              ZEnvironment[AntifraudListService](listService) ++
              ZEnvironment[EdgeService](edges) ++
              ZEnvironment[CellRegistry](registry) ++
              ZEnvironment(TestCentralConfig.config) ++
              tracing,
          ),
        ),
      )
      response <- client.batched(request)
    yield response

  def spec = suite("AntifraudPolicyController")(
    test("the state endpoint answers the settings, their version and the version of the lists to auth's token") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      for
        _ <- settingsService.state.succeedsWith(state)
        raw <- authToken
        response <- run(Request.get(sync).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService)
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        body.fromJson[PolicyState] == Right(state),
        listService.lists.calls.isEmpty,
      )
    },
    test("the state is asked for the cell the key of the token belongs to, and for none where the token is the configured auth's") {
      val kz1 = TestCentralConfig.newKeyPair("kz-1-key")
      val kz2 = TestCentralConfig.newKeyPair("kz-2-key")
      val registry = TestCentralConfig.registryOf(TestCentralConfig.cellRecord("kz-1", kz1), TestCentralConfig.cellRecord("kz-2", kz2))
      val settingsService = stub[AntifraudSettingsService]
      def ask(raw: String) =
        run(Request.get(sync).addHeader(Header.Authorization.Bearer(raw)), settingsService, stub[AntifraudListService], registry = registry)
      for
        _ <- settingsService.state.succeedsWith(state)
        first <- TestCentralConfig.authTokenBy(kz1, Some("kz-1")).flatMap(ask)
        second <- TestCentralConfig.authTokenBy(kz2, Some("kz-2")).flatMap(ask)
        configured <- authToken.flatMap(ask)
      yield assertTrue(
        List(first, second, configured).forall(_.status == Status.Ok),
        settingsService.state.calls == List(Some(CellId("kz-1")), Some(CellId("kz-2")), None),
      )
    },
    test("a cell is not told whose it is by what the token says of itself: a cell_id that disagrees with its key is refused") {
      val kz1 = TestCentralConfig.newKeyPair("kz-1-key")
      val registry = TestCentralConfig.registryOf(
        TestCentralConfig.cellRecord("kz-1", kz1),
        TestCentralConfig.cellRecord("kz-2", TestCentralConfig.newKeyPair("kz-2-key")),
      )
      val settingsService = stub[AntifraudSettingsService]
      for
        raw <- TestCentralConfig.authTokenBy(kz1, Some("kz-2"))
        response <-
          run(Request.get(sync).addHeader(Header.Authorization.Bearer(raw)), settingsService, stub[AntifraudListService], registry = registry)
      yield assertTrue(response.status == Status.Unauthorized, settingsService.state.calls.isEmpty)
    },
    test("the lists endpoint answers the entries that have not expired and the version they were read at") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      for
        _ <- listService.lists.succeedsWith(lists)
        raw <- authToken
        response <- run(Request.get(listsSync).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService)
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        body.fromJson[PolicyListsResponse] == Right(lists),
        settingsService.state.calls.isEmpty,
      )
    },
    test("the lists endpoint asks for the whole list without `since`, and for the changes after the version in it") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      val removedId = UUID.fromString("00000000-0000-0000-0000-0000000000e2")
      val delta = PolicyListsResponse(version = 13, full = false, entries = Nil, removed = List(removedId), digest = "digest-13")
      for
        _ <- listService.lists.succeedsWith(lists)
        raw <- authToken
        whole <- run(Request.get(listsSync).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService)
        _ <- listService.lists.succeedsWith(delta)
        changes <- run(Request.get(listsSync.addQueryParam("since", "11")).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService)
        body <- changes.body.asString
      yield assertTrue(
        whole.status == Status.Ok,
        changes.status == Status.Ok,
        listService.lists.calls == List((None, None), (Some(11L), None)),
        body.fromJson[PolicyListsResponse] == Right(delta),
        body.contains(""""digest":"digest-13""""),
        body.contains(""""full":false"""),
        body.contains(""""entries":[]"""),
        body.contains(s""""removed":["$removedId"]"""),
      )
    },
    test("the lists endpoint passes the digest of the copy to the service, and a whole copy answer is the service's") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      for
        _ <- listService.lists.succeedsWith(lists)
        raw <- authToken
        response <- run(
          Request.get(listsSync.addQueryParam(
            "since",
            "11",
          ).addQueryParam("digest", "digest-of-the-copy")).addHeader(Header.Authorization.Bearer(raw)),
          settingsService,
          listService,
        )
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.Ok,
        listService.lists.calls == List((Some(11L), Some("digest-of-the-copy"))),
        body.fromJson[PolicyListsResponse] == Right(lists),
      )
    },
    test("the lists endpoint with a digest is refused without auth's token, and an edge's, and nothing is read") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      val edges = stub[EdgeService]
      val url = listsSync.addQueryParam("since", "3").addQueryParam("digest", "d")
      for
        _ <- edges.find.succeedsWith(Some(TestCentralConfig.edgeRecord))
        raw <- TestCentralConfig.edgeToken
        anonymous <- run(Request.get(url), settingsService, listService)
        edge <- run(Request.get(url).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService, edges)
      yield assertTrue(anonymous.status == Status.Unauthorized, edge.status == Status.Unauthorized, listService.lists.calls.isEmpty)
    } @@ TestAspect.silentLogging,
    test("a `since` that is not a whole number is 400 and nothing is read") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      for
        raw <- authToken
        words <- run(Request.get(listsSync.addQueryParam("since", "abc")).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService)
        fraction <-
          run(Request.get(listsSync.addQueryParam("since", "1.5")).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService)
      yield assertTrue(
        words.status == Status.BadRequest,
        fraction.status == Status.BadRequest,
        listService.lists.calls.isEmpty,
      )
    },
    test("the lists endpoint with a `since` is refused without auth's token, and nothing is read") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      for
        anonymous <- run(Request.get(listsSync.addQueryParam("since", "3")), settingsService, listService)
        basic <- run(
          Request.get(listsSync.addQueryParam("since", "3")).addHeader(Header.Authorization.Basic("admin", "admin")),
          settingsService,
          listService,
        )
      yield assertTrue(anonymous.status == Status.Unauthorized, basic.status == Status.Unauthorized, listService.lists.calls.isEmpty)
    } @@ TestAspect.silentLogging,
    test("a request without a token is refused and nothing is read") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      for
        state <- run(Request.get(sync), settingsService, listService)
        lists <- run(Request.get(listsSync), settingsService, listService)
      yield assertTrue(
        state.status == Status.Unauthorized,
        lists.status == Status.Unauthorized,
        settingsService.state.calls.isEmpty,
        listService.lists.calls.isEmpty,
      )
    } @@ TestAspect.silentLogging,
    test("a registered edge's token, which is genuine, is refused on both routes and nothing is read: only an auth copies the policy") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      val edges = stub[EdgeService]
      for
        _ <- edges.find.succeedsWith(Some(TestCentralConfig.edgeRecord))
        raw <- TestCentralConfig.edgeToken
        state <- run(Request.get(sync).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService, edges)
        lists <- run(Request.get(listsSync).addHeader(Header.Authorization.Bearer(raw)), settingsService, listService, edges)
      yield assertTrue(
        state.status == Status.Unauthorized,
        lists.status == Status.Unauthorized,
        settingsService.state.calls.isEmpty,
        listService.lists.calls.isEmpty,
      )
    } @@ TestAspect.silentLogging,
    test("a token signed with a key nobody registered, a malformed one and a Basic credential are refused") {
      val settingsService = stub[AntifraudSettingsService]
      val listService = stub[AntifraudListService]
      for
        foreign <- token(TestCentralConfig.foreignSignature)
        wrongKey <- run(Request.get(listsSync).addHeader(Header.Authorization.Bearer(foreign)), settingsService, listService)
        garbage <- run(Request.get(sync).addHeader(Header.Authorization.Bearer("not-a-jwt")), settingsService, listService)
        basic <- run(Request.get(sync).addHeader(Header.Authorization.Basic("admin", "admin")), settingsService, listService)
      yield assertTrue(
        wrongKey.status == Status.Unauthorized,
        garbage.status == Status.Unauthorized,
        basic.status == Status.Unauthorized,
        settingsService.state.calls.isEmpty,
        listService.lists.calls.isEmpty,
      )
    } @@ TestAspect.silentLogging,
  ).provideSomeLayer(TestClient.layer)
