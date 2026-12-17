package versola.central.users

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestAdminAuth
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.topology.CellId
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

/** The admin API of moving part of a cell: every answer of the contract. */
object CellRebalanceControllerSpec extends ZIOSpecDefault, ZIOStubs:

  private val id = UUID.fromString("00000000-0000-7000-8000-0000000000e1")

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private case class Stubs(service: Stub[CellRebalanceService], resources: Stub[ResourceService])

  private def post(body: String) =
    Request(method = Method.POST, url = URL.root / "configuration" / "cells" / "rebalance", body = Body.fromString(body))
      .addHeader(Header.ContentType(MediaType.application.json))

  private def testCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      authorized: Boolean = true,
      setup: Stubs => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stubs) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      val stubs = Stubs(stub[CellRebalanceService], stub[ResourceService])
      for
        client <- ZIO.service[Client]
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            CellRebalanceController.routes.provideEnvironment(
              ZEnvironment[CellRebalanceService](stubs.service) ++ ZEnvironment[ResourceService](stubs.resources) ++ tracing,
            ),
          ),
        )
        _ <- stubs.resources.verifySecret.succeedsWith(true)
        _ <- setup(stubs)
        authed = if authorized then request.addHeader(TestAdminAuth.basicAuthHeader) else request
        response <- client.batched(authed)
        result <- verify(response, stubs)
      yield assertTrue(response.status == expectedStatus) && result
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  private val startBody = """{"from":"kz-1","to":"kz-2","count":25}"""

  private val listed = CellRebalanceStatus(
    rebalance = CellRebalance(
      id = id,
      fromCell = CellId("kz-1"),
      toCell = None,
      requested = 10,
      started = 6,
      state = RebalanceState.Running,
      createdAt = Instant.parse("2027-01-01T00:00:00Z"),
      updatedAt = Instant.parse("2027-01-01T00:00:05Z"),
    ),
    moved = 3,
    failed = 1,
  )

  private def refusal(description: String, refusal: RebalanceRefusal, status: Status) =
    testCase(
      description = description,
      request = post(startBody),
      expectedStatus = status,
      setup = _.service.start.failsWith(refusal),
      verify = (response, _) =>
        response.body.asString.map(body => assertTrue(body.fromJson[Json.Obj] == Right(Json.Obj("error" -> Json.Str(refusal.code))))),
    )

  def spec = suite("rebalance endpoints")(
    testCase(
      description = "a rebalance is recorded and answered 202 with its id",
      request = post(startBody),
      expectedStatus = Status.Accepted,
      setup = _.service.start.succeedsWith(id),
      verify = (response, stubs) =>
        response.body.asString.map(body =>
          assertTrue(
            body.fromJson[Json.Obj] == Right(Json.Obj("id" -> Json.Str(id.toString))),
            stubs.service.start.calls == List((CellId("kz-1"), Some(CellId("kz-2")), 25)),
          ),
        ),
    ),
    testCase(
      description = "a body with no target is a rebalance to the open cells of the partition",
      request = post("""{"from":"kz-1","count":3}"""),
      expectedStatus = Status.Accepted,
      setup = _.service.start.succeedsWith(id),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.start.calls == List((CellId("kz-1"), None, 3)))),
    ),
    refusal("an unknown cell is 404", RebalanceRefusal.UnknownCell, Status.NotFound),
    refusal("the same cell is 400", RebalanceRefusal.SameCell, Status.BadRequest),
    refusal("a cell of another partition is 400", RebalanceRefusal.OtherPartition, Status.BadRequest),
    refusal("a count below 1 is 400", RebalanceRefusal.InvalidCount, Status.BadRequest),
    refusal("a count above the users of the cell is 400 invalid_count", RebalanceRefusal.CountAboveUsers(7L), Status.BadRequest),
    refusal("a target that is not open is 409", RebalanceRefusal.TargetNotOpen, Status.Conflict),
    refusal("a rebalance running is 409", RebalanceRefusal.Running, Status.Conflict),
    refusal("a drain running is 409", RebalanceRefusal.Draining, Status.Conflict),
    testCase(
      description = "cells that differ in settings are 409 cell_settings_differ with the names",
      request = post(startBody),
      expectedStatus = Status.Conflict,
      setup = _.service.start.failsWith(RebalanceRefusal.SettingsDiffer(List("issuer"))),
      verify = (response, _) =>
        response.body.asString.map(body =>
          assertTrue(body.fromJson[Json.Obj] == Right(Json.Obj(
            "error" -> Json.Str("cell_settings_differ"),
            "settings" -> Json.Arr(Json.Str("issuer")),
          ))),
        ),
    ),
    refusal("a cell that did not answer is 503", RebalanceRefusal.CellUnavailable(CellId("kz-2")), Status.ServiceUnavailable),
    testCase(
      description = "a body that is not a cell and a count is refused before the service is asked",
      request = post("""{"from":"KZ 1","count":"many"}"""),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.start.calls.isEmpty)),
    ),
    testCase(
      description = "starting a rebalance without the console's credential is 401, and nothing is asked",
      request = post(startBody),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.start.calls.isEmpty)),
    ),
    testCase(
      description = "the rebalances are listed with what became of their moves, and the default page size",
      request = Request.get(URL.root / "configuration" / "cells" / "rebalances"),
      expectedStatus = Status.Ok,
      setup = _.service.list.succeedsWith(Vector(listed)),
      verify = (response, stubs) =>
        for body <- response.body.asString
        yield assertTrue(
          body.fromJson[CellRebalancesResponse] == Right(CellRebalancesResponse(Vector(CellRebalanceResponse.of(listed)))),
          stubs.service.list.calls == List(100),
          body.contains(""""state":"running""""),
          body.contains(""""count":10"""),
          body.contains(""""moved":3"""),
          body.contains(""""failed":1"""),
          // what has not been moved: asked for, less moved and failed
          body.contains(""""remaining":6"""),
        ),
    ),
    testCase(
      description = "a page size outside 1 to 500 is 400",
      request = Request.get(URL.root / "configuration" / "cells" / "rebalances").updateURL(_.addQueryParams("limit=0")),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.list.calls.isEmpty)),
    ),
    testCase(
      description = "listing the rebalances without the console's credential is 401",
      request = Request.get(URL.root / "configuration" / "cells" / "rebalances"),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.list.calls.isEmpty)),
    ),
    testCase(
      description = "a rebalance is stopped by its id: 204",
      request = Request.delete(URL.root / "configuration" / "cells" / "rebalances").updateURL(_.addQueryParams(s"id=$id")),
      expectedStatus = Status.NoContent,
      setup = _.service.stop.succeedsWith(CellId("kz-1")),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.stop.calls == List(id))),
    ),
    testCase(
      description = "a rebalance that is not running is 404 rebalance_not_running",
      request = Request.delete(URL.root / "configuration" / "cells" / "rebalances").updateURL(_.addQueryParams(s"id=$id")),
      expectedStatus = Status.NotFound,
      setup = _.service.stop.failsWith(RebalanceRefusal.NotRunning),
      verify = (response, _) =>
        response.body.asString.map(body => assertTrue(body.fromJson[Json.Obj] == Right(Json.Obj("error" -> Json.Str("rebalance_not_running"))))),
    ),
    testCase(
      description = "an id that is not a UUID is 400, and stopping without the credential is 401",
      request = Request.delete(URL.root / "configuration" / "cells" / "rebalances").updateURL(_.addQueryParams("id=nope")),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.stop.calls.isEmpty)),
    ),
    testCase(
      description = "stopping a rebalance without the console's credential is 401",
      request = Request.delete(URL.root / "configuration" / "cells" / "rebalances").updateURL(_.addQueryParams(s"id=$id")),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.service.stop.calls.isEmpty)),
    ),
  )
