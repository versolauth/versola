package versola.central.configuration.topology

import com.nimbusds.jose.jwk.ECKey
import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.audit.AuditHook
import versola.central.configuration.edges.{EdgeGroup, EdgeGroupKind, EdgeId, EdgeRecord, EdgeService}
import versola.central.configuration.resources.ResourceService
import versola.central.users.{AuthClient, CellRetirement, HeldUsers, RetiredCell, RetirementState}
import versola.central.{TestAdminAuth, TestCentralConfig}
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome, AuditTenants, AuditUnavailable}
import versola.util.http.Observability
import versola.util.{Base64, JWT, Secret, SecureRandom, SecurityService}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.security.spec.PKCS8EncodedKeySpec
import java.security.{KeyFactory, Signature}
import java.time.Instant
import java.util.UUID

/** The admin API of partitions, regions and cells: what each refusal of the service is answered with, and who may call. */
object TopologyControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private val kz = PartitionRecord(PartitionId("kz"))
  private val almaty = RegionRecord(RegionId("almaty"), kz.id)
  private val cellKey = TestCentralConfig.newKeyPair("kz-1-key")
  private val edgeKey = TestCentralConfig.newKeyPair("edge-1-key")

  private val edgeRecord = EdgeRecord(
    EdgeId("edge-1"),
    Some(edgeKey.toPublicJwk),
    None,
    requireDpopNonce = true,
    overloadPolicy = None,
    accessLogPolicy = None,
    rateLimitPolicies = None,
    policyMeta = None,
    groupId = EdgeGroup.DefaultId,
    groupKind = EdgeGroupKind.FirstParty,
    publicUrl = None,
  )

  private def run(effect: Task[String]): String = Unsafe.unsafe { unsafe ?=> Runtime.default.unsafe.run(effect).getOrThrowFiberFailure() }

  private val configuredAuthToken = run(TestCentralConfig.authToken)
  private val cellToken = run(TestCentralConfig.authTokenBy(cellKey, cellId = Some("kz-1")))
  private val edgeToken = run(
    JWT.serialize(
      JWT.Claims("edge", "edge", List("central"), Json.Obj()),
      1.minute,
      JWT.Signature.Asymmetric(JWT.Algorithm.PS256, edgeKey.keyId, edgeKey.privateKey),
      headers = Map("edge_id" -> "edge-1"),
    ),
  )

  private val security: SecurityService =
    runAny(ZIO.service[SecurityService].provide(SecureRandom.live, SecurityService.live))

  private def runAny[A](effect: Task[A]): A = Unsafe.unsafe { unsafe ?=> Runtime.default.unsafe.run(effect).getOrThrowFiberFailure() }

  /** A key as central stores it, made by an effect of another object: this one is being initialised while it runs, and an effect of its
    * own would wait on the other thread for that to end. */
  private def storedHandoffKey(cell: CellId, keyId: String): CellHandoffKey =
    runAny(TestCentralConfig.storedHandoffKey(security, cell, keyId))

  private val kz2Cell = CellRecord(
    id = CellId("kz-2"),
    regionId = almaty.id,
    internalUrl = "http://auth-kz-2.internal:9003",
    serviceUrl = "http://auth-kz-2.internal:9007",
    mtlsUrl = None,
    trustedCertificates = Nil,
    state = CellState.Open,
    weight = 100,
    publicKeys = List(TestCentralConfig.newKeyPair("kz-2-key").toPublicJwk),
  )

  private val kz1HandoffKey = storedHandoffKey(CellId("kz-1"), "handoff-kz-1")
  private val kz2HandoffKey = storedHandoffKey(CellId("kz-2"), "handoff-kz-2")

  /** The key that replaces `kz1HandoffKey`: published already, signs from fifteen minutes after the epoch, which is where a test's clock starts. */
  private val kz1NextKey =
    runAny(TestCentralConfig.storedHandoffKey(security, CellId("kz-1"), "handoff-kz-1-next", Instant.EPOCH.plusSeconds(15 * 60)))
  private val pendingKeys = Map(kz1HandoffKey.cellId -> Vector(kz1HandoffKey, kz1NextKey), kz2HandoffKey.cellId -> Vector(kz2HandoffKey))
  private val handoffKeys = Map(kz1HandoffKey.cellId -> Vector(kz1HandoffKey), kz2HandoffKey.cellId -> Vector(kz2HandoffKey))

  /** Whether the private key a sync answer carried (`handoffKey.privateKey`, encrypted to `rsa`) is the private half of `published`: it is
    * decrypted with the cell's RSA key, and a signature made with it verifies under the public JWK. */
  private def isPrivateHalfOf(transported: String, published: Json.Obj, rsa: versola.util.RsaKeyPair): Boolean =
    runAny(
      for
        pkcs8 <- security.decryptRsaHybrid(Base64.urlDecode(transported), rsa.privateKey)
        signed <- ZIO.attempt:
          val signer = Signature.getInstance("SHA256withECDSA")
          signer.initSign(KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8)))
          signer.update("seal".getBytes)
          val signature = signer.sign()
          val verifier = Signature.getInstance("SHA256withECDSA")
          verifier.initVerify(ECKey.parse(published.toJson).toECPublicKey)
          verifier.update("seal".getBytes)
          verifier.verify(signature)
      yield signed,
    )

  /** The `If-None-Match` of a caller that is the cell kz-1 and has the answer to `at`: the epoch, where a test's clock starts, unless a case is about time. */
  private def currentVersionEtag(keys: Map[CellId, Vector[CellHandoffKey]], at: Instant = Instant.EPOCH): String =
    CellsSyncVersion.etag(CellRegistry.Snapshot(
      topology =
        Topology(partitions = Vector.empty, regions = Vector.empty, cells = Vector(cell, kz2Cell), edgeRegions = Map.empty, retired = Vector.empty),
      handoffKeys = keys,
    ).versionFor(Some(cell.id), at))

  private val cell = CellRecord(
    id = CellId("kz-1"),
    regionId = almaty.id,
    internalUrl = "http://auth-kz-1.internal:9003",
    serviceUrl = "http://auth-kz-1.internal:9007",
    mtlsUrl = None,
    trustedCertificates = Nil,
    state = CellState.Open,
    weight = 100,
    publicKeys = List(cellKey.toPublicJwk),
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private case class Stubs(topology: Stub[TopologyService], edges: Stub[EdgeService], resources: Stub[ResourceService])

  private def testCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      authorized: Boolean = true,
      registry: CellRegistry = TestCentralConfig.noCells,
      setup: Stubs => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stubs) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      val stubs = Stubs(stub[TopologyService], stub[EdgeService], stub[ResourceService])
      for
        client <- ZIO.service[Client]
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            TopologyController.routes.provideEnvironment(
              ZEnvironment[TopologyService](stubs.topology) ++
                ZEnvironment[EdgeService](stubs.edges) ++ ZEnvironment[CellRegistry](registry) ++
                ZEnvironment[ResourceService](stubs.resources) ++
                ZEnvironment[SecurityService](security) ++
                ZEnvironment(TestCentralConfig.config) ++
                tracing,
            ),
          ),
        )
        _ <- stubs.resources.verifySecret.succeedsWith(true)
        _ <- stubs.edges.find.succeedsWith(Some(edgeRecord))
        _ <- stubs.topology.retiredHeld.succeedsWith(Map.empty)
        _ <- setup(stubs)
        authed = if authorized then request.addHeader(TestAdminAuth.basicAuthHeader) else request
        response <- client.batched(authed)
        result <- verify(response, stubs)
      yield assertTrue(response.status == expectedStatus) && result
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  /** Whether any object in the JSON, at any depth, has a member with one of these names. */
  private def hasMemberNamed(body: String, names: Set[String]): Boolean =
    def walk(json: Json): Boolean = json match
      case Json.Obj(fields) => fields.exists((name, value) => names.contains(name) || walk(value))
      case Json.Arr(elements) => elements.exists(walk)
      case _ => false
    walk(body.fromJson[Json].toOption.get)

  private def json(method: Method, url: URL, body: String) =
    Request(method = method, url = url, body = Body.fromString(body)).addHeader(Header.ContentType(MediaType.application.json))

  private val retirementId = UUID.fromString("00000000-0000-7000-8000-0000000000c1")
  private val cells = URL.root / "configuration" / "cells"
  private val syncUrl = cells / "sync"
  private val rotateUrl = cells / "handoff-key" / "rotate"
  private val releaseUrl = cells / "retired" / "release"

  def spec = suite("topology endpoints")(
    testCase(
      description = "the topology is read in one piece: partitions, regions and cells",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      setup = stubs =>
        stubs.topology.get.succeedsWith(Topology(Vector(kz), Vector(almaty), Vector(cell), Map(EdgeId("edge-1") -> almaty.id), Vector.empty)) *>
          stubs.topology.cellStatuses.succeedsWith(Map(cell.id -> CellStatus(
            users = 0,
            usersMore = false,
            usersEstimate = None,
            moving = 0,
            arriving = 0,
            departures = None,
            drainBlocked = None,
            drainBlockedSettings = Nil,
            settingsDiffer = Nil,
            retirement = None,
            auditHistory = None,
            movedPerMinute = None,
          ))),
      verify = (response, _) =>
        for body <- response.body.asString
        yield assertTrue(
          body.fromJson[TopologyResponse] == Right(TopologyResponse(
            Vector(kz),
            Vector(almaty),
            Vector(CellResponse.of(cell = cell, status = None, handoffKey = None)),
            Vector.empty,
          )),
          // a cell with no key says nothing of one
          !body.contains("handoffKey"),
        ),
    ),
    testCase(
      description = "a cell says which key it signs with and since when, and when a published replacement starts to sign, and nothing of the key",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), pendingKeys),
      setup = stubs =>
        stubs.topology.get.succeedsWith(Topology(Vector(kz), Vector(almaty), Vector(cell, kz2Cell), Map.empty, Vector.empty)) *>
          stubs.topology.cellStatuses.succeedsWith(Map.empty),
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val cells = body.fromJson[Json.Obj].toOption.get.fields.collectFirst { case ("cells", Json.Arr(cells)) =>
            cells.collect { case obj: Json.Obj => obj }
          }.get
          def handoffKey(index: Int) = cells(index).get("handoffKey").collect { case obj: Json.Obj => obj }.get
          assertTrue(
            handoffKey(0) == Json.Obj(
              "keyId" -> Json.Str("handoff-kz-1"),
              "since" -> Json.Str("1970-01-01T00:00:00Z"),
              "next" -> Json.Str("1970-01-01T00:15:00Z"),
            ),
            handoffKey(1) == Json.Obj("keyId" -> Json.Str("handoff-kz-2"), "since" -> Json.Str("1970-01-01T00:00:00Z")),
            // nothing of any handoff key but its id and times: not the JWK members, not the private half, not the id of a key that is not in force
            !hasMemberNamed(body, Set("x", "y", "d", "privateKey", "publicKey", "publicJwk", "jwk")),
            !body.contains(kz1HandoffKey.publicKey.get("x").flatMap(_.asString).get),
            !body.contains(kz1HandoffKey.publicKey.get("y").flatMap(_.asString).get),
            !body.contains(Base64.urlEncode(kz1HandoffKey.privateKey)),
          ),
    ),
    testCase(
      description = "a published key whose time has not come is not the key a cell signs with: a cell with only that has none in force",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      registry = TestCentralConfig.registryWith(Vector(cell), Map(cell.id -> Vector(kz1NextKey))),
      setup = stubs =>
        stubs.topology.get.succeedsWith(Topology(Vector(kz), Vector(almaty), Vector(cell), Map.empty, Vector.empty)) *>
          stubs.topology.cellStatuses.succeedsWith(Map.empty),
      verify = (response, _) => response.body.asString.map(body => assertTrue(!body.contains("handoffKey"), !body.contains("handoff-kz-1-next"))),
    ),
    testCase(
      description = "each cell carries its users, its unfinished moves, and what it reports of its refresh tokens",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      setup = stubs =>
        stubs.topology.get.succeedsWith(Topology(Vector(kz), Vector(almaty), Vector(cell), Map.empty, Vector.empty)) *>
          stubs.topology.cellStatuses.succeedsWith(
            Map(
              cell.id -> CellStatus(
                users = 10000,
                usersMore = true,
                usersEstimate = Some(83000L),
                moving = 3,
                arriving = 4,
                departures =
                  Some(AuthClient.DeparturesSummary(
                    leaving = 1,
                    moved = 9,
                    tokens = 4,
                    sessions = 6,
                    recentUsers = 2,
                    tokensUntil = Some(Instant.parse("2027-01-01T00:00:00Z")),
                  )),
                drainBlocked = Some("no_open_cell"),
                drainBlockedSettings = Nil,
                settingsDiffer = Nil,
                retirement = None,
                auditHistory = None,
                movedPerMinute = None,
              ),
            ),
          ),
      verify = (response, _) =>
        for body <- response.body.asString.map(_.fromJson[Json.Obj].toOption.get)
        yield
          val kz1 = body.fields.collectFirst { case ("cells", Json.Arr(cells)) => cells.head.asInstanceOf[Json.Obj] }.get
          def field(name: String) = kz1.fields.collectFirst { case (`name`, value) => value }
          assertTrue(
            field("users").contains(Json.Num(10000)),
            field("usersMore").contains(Json.Bool(true)),
            field("usersEstimate").contains(Json.Num(83000)),
            field("moving").contains(Json.Num(3)),
            field("arriving").contains(Json.Num(4)),
            field("tokens").contains(Json.Num(4)),
            field("sessions").contains(Json.Num(6)),
            field("tokensUntil").contains(Json.Str("2027-01-01T00:00:00Z")),
            field("drainBlocked").contains(Json.Str("no_open_cell")),
            field("drainBlockedSettings").contains(Json.Arr()),
            field("settingsDiffer").contains(Json.Arr()),
            // the record's own fields are where they were
            field("id").contains(Json.Str("kz-1")),
            field("state").contains(Json.Str("open")),
          ),
    ),
    testCase(
      description = "a cell that did not answer has no tokens and no tokensUntil in the answer, and the request is not an error",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      setup = stubs =>
        stubs.topology.get.succeedsWith(Topology(Vector(kz), Vector(almaty), Vector(cell), Map.empty, Vector.empty)) *>
          stubs.topology.cellStatuses.succeedsWith(Map(cell.id -> CellStatus(
            users = 5,
            usersMore = false,
            usersEstimate = None,
            moving = 0,
            arriving = 0,
            departures = None,
            drainBlocked = None,
            drainBlockedSettings = Nil,
            settingsDiffer = Nil,
            retirement = None,
            auditHistory = None,
            movedPerMinute = None,
          ))),
      verify = (response, _) =>
        for body <- response.body.asString.map(_.fromJson[Json.Obj].toOption.get)
        yield
          val kz1 = body.fields.collectFirst { case ("cells", Json.Arr(cells)) => cells.head.asInstanceOf[Json.Obj] }.get
          val names = kz1.fields.map(_._1).toSet
          assertTrue(
            names.contains("users"),
            !names.contains("tokens"),
            !names.contains("sessions"),
            !names.contains("tokensUntil"),
            !names.contains("retirement"),
            !names.contains("drainBlocked"),
          ),
    ),
    testCase(
      description = "a cell is created and answered 201",
      request = json(Method.POST, cells, cell.toJson),
      expectedStatus = Status.Created,
      setup = _.topology.createCell.succeedsWith(()),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.createCell.calls == List(cell))),
    ),
    testCase(
      description = "what the service finds malformed is 400 with the reason",
      request = json(Method.POST, cells, cell.toJson),
      expectedStatus = Status.BadRequest,
      setup = _.topology.createCell.failsWith(TopologyError.Invalid("weight must not be negative")),
      verify = (response, _) => response.body.asString.map(body => assertTrue(body == "weight must not be negative")),
    ),
    testCase(
      description = "what is stored already is 409",
      request = json(Method.POST, cells, cell.toJson),
      expectedStatus = Status.Conflict,
      setup = _.topology.createCell.failsWith(TopologyError.Conflict("cell 'kz-1' already exists")),
    ),
    testCase(
      description = "a cell put into the open state that differs from the others is 409 cell_settings_differ, with the names and no value",
      request = json(Method.PUT, cells, cell.toJson),
      expectedStatus = Status.Conflict,
      setup = _.topology.updateCell.failsWith(TopologyError.SettingsDiffer(List("issuer", "password-hashing"), List(CellId("kz-4")))),
      verify = (response, _) =>
        response.body.asString.map(body =>
          assertTrue(
            body.fromJson[Json.Obj] == Right(
              Json.Obj(
                "error" -> Json.Str("cell_settings_differ"),
                "settings" -> Json.Arr(Json.Str("issuer"), Json.Str("password-hashing")),
                "cells" -> Json.Arr(Json.Str("kz-4")),
              ),
            ),
          ),
        ),
    ),
    testCase(
      description = "a cell that did not answer what it is configured with is not opened: 503 cell_unavailable",
      request = json(Method.PUT, cells, cell.toJson),
      expectedStatus = Status.ServiceUnavailable,
      setup = _.topology.updateCell.failsWith(TopologyError.CellUnavailable(CellId("kz-1"))),
      verify = (response, _) =>
        response.body.asString.map(body => assertTrue(body.fromJson[Json.Obj] == Right(Json.Obj("error" -> Json.Str("cell_unavailable"))))),
    ),
    testCase(
      description = "a cell that differs from the others says in which settings, in the answer the console reads",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      setup = stubs =>
        stubs.topology.get.succeedsWith(Topology(Vector(kz), Vector(almaty), Vector(cell), Map.empty, Vector.empty)) *>
          stubs.topology.cellStatuses.succeedsWith(
            Map(
              cell.id -> CellStatus(
                users = 1,
                usersMore = false,
                usersEstimate = None,
                moving = 0,
                arriving = 0,
                departures = None,
                drainBlocked = Some("settings_differ"),
                drainBlockedSettings = List("issuer"),
                settingsDiffer = List("issuer", "password-hashing"),
                retirement = None,
                auditHistory = None,
                movedPerMinute = None,
              ),
            ),
          ),
      verify = (response, _) =>
        for body <- response.body.asString.map(_.fromJson[Json.Obj].toOption.get)
        yield
          val kz1 = body.fields.collectFirst { case ("cells", Json.Arr(cells)) => cells.head.asInstanceOf[Json.Obj] }.get
          def field(name: String) = kz1.fields.collectFirst { case (`name`, value) => value }
          assertTrue(
            field("settingsDiffer").contains(Json.Arr(Json.Str("issuer"), Json.Str("password-hashing"))),
            field("drainBlocked").contains(Json.Str("settings_differ")),
            field("drainBlockedSettings").contains(Json.Arr(Json.Str("issuer"))),
          ),
    ),
    testCase(
      description = "an update of a cell that does not exist is 404",
      request = json(Method.PUT, cells, cell.toJson),
      expectedStatus = Status.NotFound,
      setup = _.topology.updateCell.failsWith(TopologyError.Missing("cell 'kz-1' does not exist")),
    ),
    testCase(
      description = "an id or a state the model does not allow is refused before the service is asked",
      request = json(Method.POST, cells, cell.toJson.replace("\"open\"", "\"paused\"")),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.createCell.calls.isEmpty)),
    ),
    testCase(
      description = "a cell is deleted by its id",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1")),
      expectedStatus = Status.NoContent,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Deleted(None)),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls == List((cell.id, false, false, None, false)))),
    ),
    testCase(
      description = "a cell said to be lost is deleted as lost, and any other value of the parameter is not that",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("lost", "true")),
      expectedStatus = Status.NoContent,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Deleted(None)),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls == List((cell.id, true, false, None, false)))),
    ),
    testCase(
      description = "lost=yes is not lost=true: the cell is deleted only if it holds no user",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("lost", "yes")),
      expectedStatus = Status.NoContent,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Deleted(None)),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls == List((cell.id, false, false, None, false)))),
    ),
    testCase(
      description = "force=true is passed on, and any other value of the parameter is not that",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("force", "true")),
      expectedStatus = Status.NoContent,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Deleted(None)),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls == List((cell.id, false, true, None, false)))),
    ),
    testCase(
      description = "force=1 is not force=true",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("force", "1")),
      expectedStatus = Status.NoContent,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Deleted(None)),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls == List((cell.id, false, false, None, false)))),
    ),
    testCase(
      description = "discardAudit=true is passed on, and any other value of the parameter is not that",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("discardAudit", "true")),
      expectedStatus = Status.NoContent,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Deleted(Some(CellAuditHistory(
        cell.id,
        2,
        more = false,
        keptUntil = Instant.parse("2027-01-08T10:00:00Z"),
      )))),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls == List((cell.id, false, false, None, true)))),
    ),
    testCase(
      description = "discardAudit=1 is not discardAudit=true",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("discardAudit", "1")),
      expectedStatus = Status.NoContent,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Deleted(None)),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls == List((cell.id, false, false, None, false)))),
    ),
    testCase(
      description =
        "a cell that holds the audit history of users that moved out is refused with 409 cell_holds_audit, the number of users and until when",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1")),
      expectedStatus = Status.Conflict,
      setup = _.topology.deleteCell.failsWith(
        TopologyError.AuditHistoryKept(CellAuditHistory(cell.id, 3, more = false, keptUntil = Instant.parse("2027-01-08T10:00:00Z"))),
      ),
      verify = (response, _) =>
        response.body.asString.map(body =>
          assertTrue(
            body.fromJson[Json.Obj] == Right(
              Json.Obj(
                "error" -> Json.Str("cell_holds_audit"),
                "users" -> Json.Num(3),
                "more" -> Json.Bool(false),
                "keptUntil" -> Json.Str("2027-01-08T10:00:00Z"),
              ),
            ),
          ),
        ),
    ),
    testCase(
      description = "the topology tells the console what each cell still holds of the audit history of users that moved out",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      setup = stubs =>
        stubs.topology.get.succeedsWith(Topology(Vector(kz), Vector(almaty), Vector(cell), Map.empty, Vector.empty)) *>
          stubs.topology.cellStatuses.succeedsWith(
            Map(
              cell.id -> CellStatus(
                users = 0,
                usersMore = false,
                usersEstimate = None,
                moving = 0,
                arriving = 0,
                departures = None,
                drainBlocked = None,
                drainBlockedSettings = Nil,
                settingsDiffer = Nil,
                retirement = None,
                auditHistory = Some(CellAuditHistory(cell.id, 3, more = false, keptUntil = Instant.parse("2027-01-08T10:00:00Z"))),
                movedPerMinute = None,
              ),
            ),
          ),
      verify = (response, _) =>
        response.body.asString.map: body =>
          val cells = body.fromJson[TopologyResponse].toOption.map(_.cells).getOrElse(Vector.empty)
          assertTrue(cells.map(_.auditHistory) == Vector(Some(CellAuditHistoryResponse(3, false, Instant.parse("2027-01-08T10:00:00Z"))))),
    ),
    testCase(
      description = "a delete refused because of an unfinished move or the tokens a cell still answers for is 409",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1")),
      expectedStatus = Status.Conflict,
      setup = _.topology.deleteCell.failsWith(TopologyError.Conflict("cell 'kz-1' still answers for 4 refresh token(s)")),
    ),
    testCase(
      description =
        "a cell that has an heir is not deleted at once: 202 with the id of the retirement and the heir, and the heir asked for is passed on",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("heir", "kz-2")),
      expectedStatus = Status.Accepted,
      setup = _.topology.deleteCell.succeedsWith(CellDeletion.Retiring(retirementId, CellId("kz-2"), None)),
      verify = (response, stubs) =>
        response.body.asString.map(body =>
          assertTrue(
            body.fromJson[Json.Obj] == Right(Json.Obj("retirementId" -> Json.Str(retirementId.toString), "heir" -> Json.Str("kz-2"))),
            stubs.topology.deleteCell.calls == List((cell.id, false, false, Some(CellId("kz-2")), false)),
          ),
        ),
    ),
    testCase(
      description = "an heir that is not an id of a cell is refused before the service is asked",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1").addQueryParam("heir", "Not A Cell")),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.deleteCell.calls.isEmpty)),
    ),
    testCase(
      description =
        "an heir whose settings differ from the cell's is 409 cell_settings_differ with the names, and one that did not answer is 503 cell_unavailable",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1")),
      expectedStatus = Status.Conflict,
      setup = _.topology.deleteCell.failsWith(TopologyError.SettingsDiffer(List("issuer"), List(CellId("kz-2")))),
      verify = (response, _) =>
        response.body.asString.map(body =>
          assertTrue(body.fromJson[Json.Obj] == Right(Json.Obj(
            "error" -> Json.Str("cell_settings_differ"),
            "settings" -> Json.Arr(Json.Str("issuer")),
            "cells" -> Json.Arr(Json.Str("kz-2")),
          ))),
        ),
    ),
    testCase(
      description = "an heir that did not answer is 503 cell_unavailable",
      request = Request.delete(cells.addQueryParam("cellId", "kz-1")),
      expectedStatus = Status.ServiceUnavailable,
      setup = _.topology.deleteCell.failsWith(TopologyError.CellUnavailable(CellId("kz-2"))),
      verify = (response, _) =>
        response.body.asString.map(body => assertTrue(body.fromJson[Json.Obj] == Right(Json.Obj("error" -> Json.Str("cell_unavailable"))))),
    ),
    testCase(
      description = "a retirement is cancelled by its id: 204, and one that is not there is 404",
      request = Request.delete((cells / "retirements").addQueryParam("id", retirementId.toString)),
      expectedStatus = Status.NoContent,
      setup = _.topology.cancelRetirement.succeedsWith(()),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.cancelRetirement.calls == List(retirementId))),
    ),
    testCase(
      description = "a retirement that is not there is 404",
      request = Request.delete((cells / "retirements").addQueryParam("id", retirementId.toString)),
      expectedStatus = Status.NotFound,
      setup = _.topology.cancelRetirement.failsWith(TopologyError.Missing("retirement does not exist")),
    ),
    testCase(
      description = "a retirement id that is not a UUID is 400",
      request = Request.delete((cells / "retirements").addQueryParam("id", "x")),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.cancelRetirement.calls.isEmpty)),
    ),
    testCase(
      description = "cancelling a retirement needs the admin credential",
      request = Request.delete((cells / "retirements").addQueryParam("id", retirementId.toString)),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.cancelRetirement.calls.isEmpty)),
    ),
    testCase(
      description =
        "a cell with a retirement under way shows it with the heir, the progress and the closed failure code, and the deleted cells are listed",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      setup = stubs =>
        stubs.topology.get.succeedsWith(
          Topology(
            Vector(kz),
            Vector(almaty),
            Vector(cell),
            Map.empty,
            Vector(RetiredCell(
              cellId = CellId("kz-0"),
              heir = Some(CellId("kz-1")),
              retiredAt = Instant.parse("2026-11-29T10:00:00Z"),
              releaseOrderedAt = None,
            )),
          ),
        ) *>
          stubs.topology.cellStatuses.succeedsWith(
            Map(
              cell.id -> CellStatus(
                users = 0,
                usersMore = false,
                usersEstimate = None,
                moving = 0,
                arriving = 0,
                departures = None,
                drainBlocked = None,
                drainBlockedSettings = Nil,
                settingsDiffer = Nil,
                retirement = Some(
                  CellRetirement(
                    id = retirementId,
                    cellId = cell.id,
                    heir = CellId("kz-2"),
                    state = RetirementState.Failed,
                    cursor = Some("t:AQID"),
                    copied = 40L,
                    total = Some(100L),
                    attempts = 5,
                    failure = Some("import_failed"),
                    notBefore = Instant.EPOCH,
                    startedAt = Instant.parse("2026-11-29T10:00:00Z"),
                    updatedAt = Instant.parse("2026-11-29T10:05:00Z"),
                  ),
                ),
                auditHistory = None,
                movedPerMinute = None,
              ),
            ),
          ),
      verify = (response, _) =>
        for body <- response.body.asString.map(_.fromJson[Json.Obj].toOption.get)
        yield
          val kz1 = body.fields.collectFirst { case ("cells", Json.Arr(cells)) => cells.head.asInstanceOf[Json.Obj] }.get
          val retirement = kz1.fields.collectFirst { case ("retirement", Json.Obj(fields)) => fields.toMap }.get
          assertTrue(
            retirement("heir") == Json.Str("kz-2"),
            retirement("state") == Json.Str("failed"),
            retirement("copied") == Json.Num(40),
            retirement("total") == Json.Num(100),
            retirement("failure") == Json.Str("import_failed"),
            retirement("id") == Json.Str(retirementId.toString),
            // the cursor is the cell's, not the console's
            !retirement.contains("cursor"),
            body.fields.collectFirst { case ("retiredCells", Json.Arr(rows)) => rows.size }.contains(1),
          ),
    ),
    testCase(
      description =
        "a deleted cell says how many users the directory still places in it and when their release was ordered; one that holds none says 0",
      request = Request.get(URL.root / "configuration" / "topology"),
      expectedStatus = Status.Ok,
      setup = stubs =>
        stubs.topology.get.succeedsWith(
          Topology(
            partitions = Vector(kz),
            regions = Vector(almaty),
            cells = Vector(cell),
            edgeRegions = Map.empty,
            retired = Vector(
              RetiredCell(cellId = CellId("kz-0"), heir = None, retiredAt = Instant.parse("2026-11-29T10:00:00Z"), releaseOrderedAt = None),
              RetiredCell(
                cellId = CellId("kz-8"),
                heir = None,
                retiredAt = Instant.parse("2026-11-29T10:00:00Z"),
                releaseOrderedAt = Some(Instant.parse("2026-11-30T10:00:00Z")),
              ),
            ),
          ),
        ) *> stubs.topology.cellStatuses.succeedsWith(Map.empty) *>
          stubs.topology.retiredHeld.succeedsWith(Map(CellId("kz-8") -> HeldUsers(users = 10000L, more = true))),
      verify = (response, _) =>
        for body <- response.body.asString.map(_.fromJson[Json.Obj].toOption.get)
        yield assertTrue(
          body.fields.collectFirst { case ("retiredCells", rows) => rows }.contains(
            Json.Arr(
              Json.Obj(
                "cellId" -> Json.Str("kz-0"),
                "retiredAt" -> Json.Str("2026-11-29T10:00:00Z"),
                "users" -> Json.Num(0),
                "usersMore" -> Json.Bool(false),
              ),
              Json.Obj(
                "cellId" -> Json.Str("kz-8"),
                "retiredAt" -> Json.Str("2026-11-29T10:00:00Z"),
                "users" -> Json.Num(10000),
                "usersMore" -> Json.Bool(true),
                "releaseOrderedAt" -> Json.Str("2026-11-30T10:00:00Z"),
              ),
            ),
          ),
        ),
    ),
    // `POST /configuration/cells/retired/release`: the users of a cell deleted as lost
    testCase(
      description = "ordering the release of a deleted cell's users answers 202 with how many are to be released",
      request = json(Method.POST, releaseUrl, """{"cellId":"kz-0"}"""),
      expectedStatus = Status.Accepted,
      setup = _.topology.releaseUsers.succeedsWith(HeldUsers(users = 3L, more = false)),
      verify = (response, stubs) =>
        for body <- response.body.asString
        yield assertTrue(
          body.fromJson[Json] == Right(Json.Obj("users" -> Json.Num(3), "more" -> Json.Bool(false))),
          stubs.topology.releaseUsers.calls == List(CellId("kz-0")),
        ),
    ),
    testCase(
      description = "ordering the release for an id that is not a deleted cell is a 404",
      request = json(Method.POST, releaseUrl, """{"cellId":"kz-1"}"""),
      expectedStatus = Status.NotFound,
      setup = _.topology.releaseUsers.failsWith(TopologyError.Missing("'kz-1' is not a cell that was deleted")),
    ),
    testCase(
      description = "the release is ordered by an administrator only: the call of a cell's auth changes nothing",
      request = json(Method.POST, releaseUrl, """{"cellId":"kz-0"}""").addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryOf(cell),
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.releaseUsers.calls.isEmpty)),
    ),
    testCase(
      description = "ordering the release with no credential at all changes nothing",
      request = json(Method.POST, releaseUrl, """{"cellId":"kz-0"}"""),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.releaseUsers.calls.isEmpty)),
    ),
    testCase(
      description = "a release with no cell id is a bad request and changes nothing",
      request = json(Method.POST, releaseUrl, """{}"""),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.releaseUsers.calls.isEmpty)),
    ),
    testCase(
      description = "an edge is put in a region, and a body that names none takes it out",
      request = json(Method.PUT, (URL.root / "configuration" / "edges" / "region").addQueryParam("edgeId", "edge-1"), "{}"),
      expectedStatus = Status.NoContent,
      setup = _.topology.setEdgeRegion.succeedsWith(()),
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.setEdgeRegion.calls == List((EdgeId("edge-1"), None)))),
    ),
    testCase(
      description = "changing the topology needs the admin credential",
      request = json(Method.POST, cells, cell.toJson),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.createCell.calls.isEmpty)),
    ),
    testCase(
      description = "a cell with no publicKeys member is not a cell: the keys are required, not defaulted",
      request = json(Method.POST, cells, cell.toJson.replaceAll(""","publicKeys":\[.*\]""", "")),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.createCell.calls.isEmpty)),
    ),
    testCase(
      description = "the keys of a cell are handed to the service as they were sent, and written back as they are stored",
      request = json(Method.POST, cells, cell.toJson),
      expectedStatus = Status.Created,
      setup = _.topology.createCell.succeedsWith(()),
      verify = (_, stubs) =>
        ZIO.succeed(assertTrue(stubs.topology.createCell.calls.map(_.publicKeys) == List(List(cellKey.toPublicJwk)))),
    ),
    // `POST /configuration/cells/handoff-key/rotate`: the key of a cell replaced at once
    testCase(
      description = "rotating the key of a cell answers the id of the new key, and nothing of the key itself",
      request = json(Method.POST, rotateUrl, """{"cellId":"kz-1"}"""),
      expectedStatus = Status.Ok,
      setup = _.topology.rotateHandoffKey.succeedsWith(kz1NextKey),
      verify = (response, stubs) =>
        for body <- response.body.asString
        yield assertTrue(
          body.fromJson[Json] == Right(Json.Obj("keyId" -> Json.Str("handoff-kz-1-next"))),
          stubs.topology.rotateHandoffKey.calls == List(CellId("kz-1")),
          !body.contains("privateKey"),
          !body.contains(Base64.urlEncode(kz1NextKey.privateKey)),
        ),
    ),
    testCase(
      description = "rotating the key of a cell that does not exist is a 404, and says so in the error context",
      request = json(Method.POST, rotateUrl, """{"cellId":"kz-9"}"""),
      expectedStatus = Status.NotFound,
      setup = _.topology.rotateHandoffKey.failsWith(TopologyError.Missing("cell 'kz-9' does not exist")),
    ),
    testCase(
      description = "the key of a cell is rotated by an administrator only: the call of a cell's auth, and a call with no credential, change nothing",
      request = json(Method.POST, rotateUrl, """{"cellId":"kz-1"}""").addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryOf(cell),
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.rotateHandoffKey.calls.isEmpty)),
    ),
    testCase(
      description = "rotating with no credential at all changes nothing",
      request = json(Method.POST, rotateUrl, """{"cellId":"kz-1"}"""),
      authorized = false,
      expectedStatus = Status.Unauthorized,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.rotateHandoffKey.calls.isEmpty)),
    ),
    testCase(
      description = "a rotation with no cell id is a bad request and changes nothing",
      request = json(Method.POST, rotateUrl, """{}"""),
      expectedStatus = Status.BadRequest,
      verify = (_, stubs) => ZIO.succeed(assertTrue(stubs.topology.rotateHandoffKey.calls.isEmpty)),
    ),
    // `GET /configuration/cells/sync`: the cells as an auth knows them (#1050)
    testCase(
      description = "the cells an auth is told of: id, state, weight, region and public keys, and nothing of addresses or pins",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(configuredAuthToken)),
      authorized = false,
      registry = TestCentralConfig.registryOf(cell.copy(mtlsUrl = Some("https://auth-kz-1.internal:9443"))),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield assertTrue(
          body.fromJson[Json.Obj].map(_.fields.toMap - "version") == Right(
            Map(
              "cells" -> Json.Arr(
                Json.Obj(
                  "id" -> Json.Str("kz-1"),
                  "state" -> Json.Str("open"),
                  "weight" -> Json.Num(100),
                  "regionId" -> Json.Str("almaty"),
                  "publicKeys" -> Json.Arr(cellKey.toPublicJwk),
                  "handoffKeys" -> Json.Arr(),
                ),
              ),
              // how long a cell may go without a read and still sign: publish-for and keep-for
              "signableFor" -> Json.Str("PT30M"),
            ),
          ),
        ),
    ),
    testCase(
      description = "the configured auth, which is no registered cell, gets the public handoff keys of every cell and no private key",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(configuredAuthToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), handoffKeys),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val parsed = body.fromJson[Json.Obj].toOption.get
          val published = parsed.get("cells").collect { case Json.Arr(rows) => rows.collect { case row: Json.Obj => row } }.get
          assertTrue(
            !parsed.fields.exists(_._1 == "handoffKey"),
            published.map(_.get("handoffKeys")) == Chunk(
              Some(Json.Arr(kz1HandoffKey.publicKey)),
              Some(Json.Arr(kz2HandoffKey.publicKey)),
            ),
            // the private half is nowhere in the answer, in any form
            !body.contains("privateKey"),
          ),
    ),
    testCase(
      description = "a cell's auth gets its own private handoff key, encrypted to its RSA key, and it is the pair of the public key published for it",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), handoffKeys),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val parsed = body.fromJson[Json.Obj].toOption.get
          val own = parsed.get("handoffKey").collect { case obj: Json.Obj => obj }.get
          val transported = own.get("privateKey").collect { case Json.Str(value) => value }.get
          assertTrue(
            own.get("keyId") == Some(Json.Str("handoff-kz-1")),
            isPrivateHalfOf(transported, kz1HandoffKey.publicKey, cellKey),
            // not the other cell's: what it carries signs under no key but its own
            !isPrivateHalfOf(transported, kz2HandoffKey.publicKey, cellKey),
            // the stored (at-rest) form is never what travels
            !body.contains(Base64.urlEncode(kz1HandoffKey.privateKey)),
          ),
    ),
    testCase(
      description = "while a key is being replaced both keys are published, and the cell is handed the one it signs with before the new one's time",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), pendingKeys),
      expectedStatus = Status.Ok,
      setup = _ => TestClock.setTime(Instant.EPOCH.plusSeconds(14 * 60)),
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val parsed = body.fromJson[Json.Obj].toOption.get
          val own = parsed.get("handoffKey").collect { case obj: Json.Obj => obj }.get
          val transported = own.get("privateKey").collect { case Json.Str(value) => value }.get
          val published = parsed.get("cells").collect { case Json.Arr(rows) => rows.collect { case row: Json.Obj => row } }.get
          assertTrue(
            published.map(_.get("handoffKeys")) == Chunk(
              Some(Json.Arr(kz1HandoffKey.publicKey, kz1NextKey.publicKey)),
              Some(Json.Arr(kz2HandoffKey.publicKey)),
            ),
            own.get("keyId") == Some(Json.Str("handoff-kz-1")),
            isPrivateHalfOf(transported, kz1HandoffKey.publicKey, cellKey),
            !isPrivateHalfOf(transported, kz1NextKey.publicKey, cellKey),
          ),
    ),
    testCase(
      description = "from the new key's time the cell is handed the new key, and the old one is still published; never another cell's",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), pendingKeys),
      expectedStatus = Status.Ok,
      setup = _ => TestClock.setTime(Instant.EPOCH.plusSeconds(15 * 60)),
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val parsed = body.fromJson[Json.Obj].toOption.get
          val own = parsed.get("handoffKey").collect { case obj: Json.Obj => obj }.get
          val transported = own.get("privateKey").collect { case Json.Str(value) => value }.get
          val published = parsed.get("cells").collect { case Json.Arr(rows) => rows.collect { case row: Json.Obj => row } }.get
          assertTrue(
            published.map(_.get("handoffKeys")).head == Some(Json.Arr(kz1HandoffKey.publicKey, kz1NextKey.publicKey)),
            own.get("keyId") == Some(Json.Str("handoff-kz-1-next")),
            isPrivateHalfOf(transported, kz1NextKey.publicKey, cellKey),
            !isPrivateHalfOf(transported, kz1HandoffKey.publicKey, cellKey),
            !isPrivateHalfOf(transported, kz2HandoffKey.publicKey, cellKey),
          ),
    ),
    testCase(
      description = "a cell whose only key is not yet in force is handed no private key, and its public key is published",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell), Map(cell.id -> Vector(kz1NextKey))),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield assertTrue(!body.contains("\"handoffKey\""), body.contains("handoff-kz-1-next")),
    ),
    testCase(
      description = "a cell with no handoff key is told of the keys that exist and gets no private key of its own",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), Map(kz2HandoffKey.cellId -> Vector(kz2HandoffKey))),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val parsed = body.fromJson[Json.Obj].toOption.get
          assertTrue(!parsed.fields.exists(_._1 == "handoffKey"), body.contains("handoff-kz-2"), !body.contains("handoff-kz-1")),
    ),
    testCase(
      description = "the answer carries a version, also as its ETag, and the key's notAfter is absent while no key follows it",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), handoffKeys),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val parsed = body.fromJson[Json.Obj].toOption.get
          val version = parsed.get("version").collect { case Json.Str(value) => value }.get
          assertTrue(
            response.rawHeader("ETag") == Some("\"" + version + "\""),
            !parsed.get("handoffKey").collect { case obj: Json.Obj => obj }.get.fields.exists(_._1 == "notAfter"),
          ),
    ),
    testCase(
      description = "a key that another follows is handed with notAfter: the follower's sign_from and keep-for, the instant the key is removed",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), pendingKeys),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val own = body.fromJson[Json.Obj].toOption.get.get("handoffKey").collect { case obj: Json.Obj => obj }.get
          assertTrue(own.get("notAfter") == Some(Json.Str(kz1NextKey.signFrom.plus(TestCentralConfig.config.handoffKeys.keepFor).toString))),
    ),
    testCase(
      description = "a caller that sends the current version back is answered 304 with no body and no key",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)).addHeader("If-None-Match", currentVersionEtag(handoffKeys)),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), handoffKeys),
      expectedStatus = Status.NotModified,
      verify = (response, _) =>
        for body <- response.body.asString
        yield assertTrue(body.isEmpty, response.rawHeader("ETag") == Some(currentVersionEtag(handoffKeys))),
    ),
    testCase(
      description = "a version that is not the current one is answered in full",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)).addHeader("If-None-Match", "\"stale\""),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), handoffKeys),
      expectedStatus = Status.Ok,
      verify = (response, _) => response.body.asString.map(body => assertTrue(body.contains("privateKey"))),
    ),
    testCase(
      description = "the version of the cell changes by time alone when its next key reaches sign_from, and 304 is no longer the answer",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)).addHeader(
        "If-None-Match",
        currentVersionEtag(pendingKeys, at = Instant.EPOCH.plusSeconds(14 * 60)),
      ),
      authorized = false,
      registry = TestCentralConfig.registryWith(Vector(cell, kz2Cell), pendingKeys),
      expectedStatus = Status.Ok,
      setup = _ => TestClock.setTime(Instant.EPOCH.plusSeconds(15 * 60)),
      verify = (response, _) =>
        response.body.asString.map(body => assertTrue(body.contains("handoff-kz-1-next"), body.contains("privateKey"))),
    ),
    testCase(
      description = "a key that cannot be prepared does not fail the answer: the cells and public keys are served, without handoffKey or a version",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryWith(
        Vector(cell, kz2Cell),
        handoffKeys.updated(cell.id, Vector(kz1HandoffKey.copy(privateKey = Secret(Array.fill(40)(1.toByte))))),
      ),
      expectedStatus = Status.Ok,
      verify = (response, _) =>
        for body <- response.body.asString
        yield
          val parsed = body.fromJson[Json.Obj].toOption.get
          assertTrue(
            !parsed.fields.exists(_._1 == "handoffKey"),
            !parsed.fields.exists(_._1 == "version"),
            body.contains("handoff-kz-2"),
            response.rawHeader("ETag").isEmpty,
          ),
    ),
    testCase(
      description = "an auth of a registered cell may read the cells",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      registry = TestCentralConfig.registryOf(cell),
      expectedStatus = Status.Ok,
    ),
    testCase(
      description = "an edge is refused the cells an auth reads, whatever its token proves",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(edgeToken)),
      authorized = false,
      registry = TestCentralConfig.registryOf(cell),
      expectedStatus = Status.Unauthorized,
    ),
    testCase(
      description = "a token of a cell that is not registered, so a key that is nowhere, is refused the cells",
      request = Request.get(syncUrl).addHeader(Header.Authorization.Bearer(cellToken)),
      authorized = false,
      expectedStatus = Status.Unauthorized,
    ),
    testCase(
      description = "the admin Basic credential does not read the cells an auth reads",
      request = Request.get(syncUrl),
      expectedStatus = Status.Unauthorized,
    ),
    test("the audit row of a rotation is a change of the cell that says the key was replaced and names the new key's id, with no key material") {
      val stubs = Stubs(stub[TopologyService], stub[EdgeService], stub[ResourceService])
      val capture = (seen: Ref[List[AuditDraft]]) =>
        new AuditEvents:
          override def record(draft: AuditDraft): IO[AuditUnavailable.type, Unit] = recordBestEffort(draft)
          override def recordBestEffort(draft: AuditDraft): UIO[Unit] = seen.update(_ :+ draft)
      for
        seen <- Ref.make(List.empty[AuditDraft])
        client <- ZIO.service[Client]
        tracing <- tracingLayer.build
        _ <- stubs.topology.rotateHandoffKey.succeedsWith(kz1NextKey)
        _ <- stubs.resources.verifySecret.succeedsWith(true)
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            Routes(AuditHook.wrap(TopologyController.rotateHandoffKeyEndpoint)).provideEnvironment(
              ZEnvironment[TopologyService](stubs.topology) ++ ZEnvironment[EdgeService](stubs.edges) ++
                ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++ ZEnvironment[ResourceService](stubs.resources) ++
                ZEnvironment[SecurityService](security) ++ ZEnvironment(TestCentralConfig.config) ++
                ZEnvironment[AuditEvents](capture(seen)) ++ ZEnvironment[AuditTenants](AuditTenants.none) ++ tracing,
            ),
          ),
        )
        request = json(Method.POST, rotateUrl.addQueryParam(AuditHook.ActorIdParam, "00000000-0000-0000-0000-0000000000f1"), """{"cellId":"kz-1"}""")
          .addHeader(TestAdminAuth.basicAuthHeader)
        response <- client.batched(request)
        drafts <- seen.get
        rendered = drafts.map(_.details.toJson.toJson).mkString
      yield assertTrue(
        response.status == Status.Ok,
        drafts.map(_.kind.value) == List("admin.cell.action:rotate-handoff-key"),
        drafts.head.outcome == AuditOutcome.success,
        drafts.head.target.contains(("cell", "kz-1")),
        drafts.head.details.toJson.get("note") == Some(Json.Str("handoff key replaced, new key id handoff-kz-1-next")),
        !rendered.contains("privateKey"),
        !rendered.contains(Base64.urlEncode(kz1NextKey.privateKey)),
      )
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging,
  )
