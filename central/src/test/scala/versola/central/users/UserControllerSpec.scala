package versola.central.users

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestClients
import versola.central.audit.AuditReportService
import versola.central.audit.{AuditHook, RecordedAudit, TestAuditHook}
import versola.central.configuration.clients.ClientId
import versola.central.configuration.clients.OAuthClientService
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.permissions.PermissionService
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.roles.RoleId
import versola.central.configuration.roles.RoleService
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.{CellId, CellRecord, CellRegistry}
import versola.central.{Caller, CentralConfig, TestAdminAuth, TestCentralConfig}
import versola.util.audit.AuditEvents
import versola.util.http.Observability
import versola.util.{Email, EnvName, JWT, Patch, Phone}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.time.Instant
import java.util.UUID

object UserControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val email = Email("user@example.com")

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

  private val createRequest = CreateUserRequest(
    email = Some(email),
    phone = None,
    login = None,
  )

  private val createRequestBody =
    """{"email":"user@example.com"}"""

  private val registeredRequest = RegisteredUserRequest(
    email = Some(email),
    phone = None,
    login = None,
    cell = None,
  )

  private val registeredRequestBody = s"""{"email":"$email"}"""

  private val internalAuthorization: Task[Header] =
    JWT.serialize(
      JWT.Claims("auth", "auth", List("central"), Json.Obj()),
      1.minute,
      TestCentralConfig.authSignature,
    ).map(token => Header.Authorization.Bearer(token))

  private val kz1Key = TestCentralConfig.newKeyPair("kz-1-key")
  private val kz1 = TestCentralConfig.cellRecord("kz-1", kz1Key)
  private val kz2 = TestCentralConfig.cellRecord("kz-2", TestCentralConfig.newKeyPair("kz-2-key"))

  /** What the `auth` of cell `kz-1` presents: signed with the key registered for the cell. */
  private val cellAuthorization: Task[Header] =
    TestCentralConfig.authTokenBy(kz1Key, cellId = Some("kz-1")).map(token => Header.Authorization.Bearer(token))

  private def registration(body: String) =
    Request(
      method = Method.POST,
      url = URL.empty / "users" / "registrations",
      body = Body.fromString(body),
    ).addHeader(Header.ContentType(MediaType.application.json))

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      env: EnvName = EnvName.Test("test"),
      setup: Stub[UserService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[UserService]) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
      authorization: Task[Header] = ZIO.succeed(TestAdminAuth.basicAuthHeader),
      cells: List[CellRecord] = Nil,
      edgeRegistered: Boolean = false,
      // the error code the request set, as the audit of an administrator's change records it as the reason of a change that did not happen; only
      // for a route that is audited
      expectedReason: Option[String] = None,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        audit <- RecordedAudit.make
        service = stub[UserService]
        resourceService = stub[ResourceService]
        clients = stub[OAuthClientService]
        edgeService = stub[EdgeService]
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            (UserController.routes @@ TestAuditHook.middleware).provideEnvironment(
              ZEnvironment[UserService](service) ++
                ZEnvironment[CentralConfig](TestCentralConfig.config) ++
                tracing ++ ZEnvironment[ResourceService](resourceService) ++
                ZEnvironment[CellRegistry](TestCentralConfig.registryOf(cells*)) ++ ZEnvironment[EdgeService](edgeService) ++
                ZEnvironment[RoleService](stub[RoleService]) ++
                ZEnvironment[EnvName](env) ++
                ZEnvironment[AuditReportService](stub[AuditReportService]) ++ ZEnvironment[OAuthClientService](clients) ++
                ZEnvironment[PermissionService](stub[PermissionService]) ++ TestAuditHook.silent ++ ZEnvironment[AuditEvents](audit),
            ),
          ),
        )
        _ <- resourceService.verifySecret.succeedsWith(true)
        _ <- ZIO.when(edgeRegistered)(edgeService.find.succeedsWith(Some(TestCentralConfig.edgeRecord)))
        _ <- clients.findClientFresh.succeedsWith(Some(TestClients.escalating("svc")))
        _ <- setup(service)
        authorizationHeader <- authorization
        response <- client.batched(
          request
            .updateURL(_.addQueryParams(List(AuditHook.ActorIdParam -> "svc", AuditHook.ActorClientParam -> "svc")))
            .addHeader(Header.Accept(MediaType.application.json))
            .addHeader(authorizationHeader),
        )
        verifyResult <- verify(response, service)
        reasons <- audit.drafts.map(_.map(_.reason))
      yield assertTrue(response.status == expectedStatus) && verifyResult &&
        expectedReason.fold(assertTrue(true))(code => assertTrue(reasons == Vector(Some(code))))
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  /** A route that reaches the user's cell answers `409` with the writes' own text when the service says the user is moving, and
    * nothing is answered of what the cell holds. */
  private def movingCase(
      route: String,
      request: Request,
      setup: Stub[UserService] => UIO[Unit],
      called: Stub[UserService] => Int,
  ) =
    controllerTestCase(
      description = s"$route answers 409 user_moving while the user is leaving its cell",
      request = request,
      expectedStatus = Status.Conflict,
      setup = setup,
      verify = (response, service) =>
        response.body.asString.map(body => assertTrue(body.contains("being moved to another cell"), called(service) == 1)),
    )

  def spec = suite("UserController")(
    controllerTestCase(
      description = "create user returns generated id",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users",
        body = Body.fromString(createRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service => service.create.succeedsWith(userId),
      verify = (response, service) =>
        for body <- response.body.asJson[CreateUserResponse]
        yield assertTrue(
          service.create.calls == List(createRequest),
          body == CreateUserResponse(userId),
        ),
    ),
    controllerTestCase(
      description = "create user stores the address in lower case and the number in E.164, however the admin wrote them",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users",
        body = Body.fromString("""{"email":"Jane.Doe@Example.COM","phone":"+787011234567"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service => service.create.succeedsWith(userId),
      verify = (_, service) =>
        ZIO.succeed(
          assertTrue(
            service.create.calls == List(
              CreateUserRequest(email = Some(Email("jane.doe@example.com")), phone = Some(Phone("+77011234567")), login = None),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "create user refuses a number or an address that is none with 400, repeats neither, and asks the service nothing",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users",
        body = Body.fromString("""{"phone":"8 701 123"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (response, service) =>
        response.body.asString.map(body => assertTrue(service.create.calls.isEmpty, !body.contains("701"))),
    ),
    controllerTestCase(
      description = "patch user sets the address in lower case and the number in E.164, and leaves a removal as it is",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users",
        body = Body.fromString(s"""{"id":"$userId","email":"Jane@Example.com","phone":null}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Accepted,
      setup = service => service.patch.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(
          assertTrue(
            service.patch.calls == List(
              PatchUserRequest(id = userId, email = Some(Patch.Modified(Email("jane@example.com"))), phone = Some(Patch.Deleted), login = None),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "patch user refuses an address that is none with 400 and changes nothing",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users",
        body = Body.fromString(s"""{"id":"$userId","email":"not an address"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) => ZIO.succeed(assertTrue(service.patch.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "registered user returns 200 OK with the claimed userId",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "registrations",
        body = Body.fromString(registeredRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Ok,
      setup = service => service.indexRegistered.succeedsWith(RegistrationClaimResponse(userId = userId, cell = None, created = true)),
      authorization = internalAuthorization,
      verify = (response, service) =>
        for body <- response.body.asJson[RegistrationClaimResponse]
        yield assertTrue(
          service.indexRegistered.calls == List(registeredRequest),
          body == RegistrationClaimResponse(userId = userId, cell = None, created = true),
        ),
    ),
    // versolauth/versola#1050: the cell of a new claim is the caller's, from the key of its token
    controllerTestCase(
      description = "a registration by the auth of a cell is claimed in that cell, whatever the body says of it: none",
      request = registration(registeredRequestBody),
      expectedStatus = Status.Ok,
      setup =
        service => service.indexRegistered.succeedsWith(RegistrationClaimResponse(userId = userId, cell = Some(CellId("kz-1")), created = true)),
      authorization = cellAuthorization,
      cells = List(kz1, kz2),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.indexRegistered.calls == List(registeredRequest.copy(cell = Some(CellId("kz-1")))))),
    ),
    controllerTestCase(
      description = "a registration by the auth of a cell that names the same cell is claimed in it",
      request = registration(s"""{"email":"$email","cell":"kz-1"}"""),
      expectedStatus = Status.Ok,
      setup =
        service => service.indexRegistered.succeedsWith(RegistrationClaimResponse(userId = userId, cell = Some(CellId("kz-1")), created = true)),
      authorization = cellAuthorization,
      cells = List(kz1, kz2),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.indexRegistered.calls == List(registeredRequest.copy(cell = Some(CellId("kz-1")))))),
    ),
    controllerTestCase(
      description = "a registration by the auth of a cell that names another cell is 403, and nothing is claimed",
      request = registration(s"""{"email":"$email","cell":"kz-2"}"""),
      expectedStatus = Status.Forbidden,
      authorization = cellAuthorization,
      cells = List(kz1, kz2),
      verify = (_, service) => ZIO.succeed(assertTrue(service.indexRegistered.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a registration by the configured auth that names a cell that is not registered is claimed in that cell",
      request = registration(s"""{"email":"$email","cell":"kz-9"}"""),
      expectedStatus = Status.Ok,
      setup =
        service => service.indexRegistered.succeedsWith(RegistrationClaimResponse(userId = userId, cell = Some(CellId("kz-9")), created = true)),
      authorization = internalAuthorization,
      cells = List(kz1, kz2),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.indexRegistered.calls == List(registeredRequest.copy(cell = Some(CellId("kz-9")))))),
    ),
    controllerTestCase(
      description = "a registration by the configured auth that names a registered cell is 403: it is not that cell, whose key it does not hold",
      request = registration(s"""{"email":"$email","cell":"kz-1"}"""),
      expectedStatus = Status.Forbidden,
      authorization = internalAuthorization,
      cells = List(kz1, kz2),
      verify = (_, service) => ZIO.succeed(assertTrue(service.indexRegistered.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "a registration by the configured auth that names no cell is claimed in none, with cells registered or not",
      request = registration(registeredRequestBody),
      expectedStatus = Status.Ok,
      setup = service => service.indexRegistered.succeedsWith(RegistrationClaimResponse(userId = userId, cell = None, created = true)),
      authorization = internalAuthorization,
      cells = List(kz1, kz2),
      verify = (_, service) => ZIO.succeed(assertTrue(service.indexRegistered.calls == List(registeredRequest))),
    ),
    controllerTestCase(
      description = "a registration with a token that is nobody's is 401, whatever cell the body names",
      request = registration(s"""{"email":"$email","cell":"kz-1"}"""),
      expectedStatus = Status.Unauthorized,
      authorization = TestCentralConfig.authTokenBy(TestCentralConfig.foreignKeyPair).map(token => Header.Authorization.Bearer(token)),
      cells = List(kz1),
      verify = (_, service) => ZIO.succeed(assertTrue(service.indexRegistered.calls.isEmpty)),
    ),
    test("the cell of a claim: the caller's, with the refusals named by their codes") {
      val registered = Vector(CellId("kz-1"), CellId("kz-2"))
      val retired = Set(CellId("kz-7"))
      val key = kz1Key.publicKey
      assertTrue(
        UserController.claimCell(Caller.Cell(CellId("kz-1"), key), None, registered, Set.empty) == Right(Some(CellId("kz-1"))),
        UserController.claimCell(Caller.Cell(CellId("kz-1"), key), Some(CellId("kz-1")), registered, Set.empty) == Right(Some(CellId("kz-1"))),
        UserController.claimCell(Caller.Cell(CellId("kz-1"), key), Some(CellId("kz-2")), registered, Set.empty) == Left("cell_mismatch"),
        UserController.claimCell(Caller.ConfiguredAuth(key), Some(CellId("kz-9")), registered, Set.empty) == Right(Some(CellId("kz-9"))),
        UserController.claimCell(Caller.ConfiguredAuth(key), Some(CellId("kz-2")), registered, Set.empty) == Left("cell_registered"),
        UserController.claimCell(Caller.ConfiguredAuth(key), None, registered, Set.empty) == Right(None),
        UserController.claimCell(Caller.ConfiguredAuth(key), None, Vector.empty, Set.empty) == Right(None),
        // a deleted cell takes no claim, named by the configured auth (which runs before its cell is registered) or by a cell that still holds a key
        UserController.claimCell(Caller.ConfiguredAuth(key), Some(CellId("kz-7")), registered, retired) == Left("cell_retired"),
        UserController.claimCell(Caller.Cell(CellId("kz-7"), key), None, registered, retired) == Left("cell_retired"),
        UserController.claimCell(Caller.Cell(CellId("kz-7"), key), Some(CellId("kz-7")), registered, retired) == Left("cell_retired"),
        UserController.claimCell(Caller.ConfiguredAuth(key), Some(CellId("kz-9")), registered, retired) == Right(Some(CellId("kz-9"))),
      )
    },
    // versolauth/versola#1046
    controllerTestCase(
      description = "lookup answers the holder of a credential to auth's token",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "lookup",
        body = Body.fromString(registeredRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Ok,
      setup = service => service.lookup.succeedsWith(Some(RegisteredUserResponse(userId = userId, cell = None))),
      authorization = internalAuthorization,
      verify = (response, service) =>
        for body <- response.body.asJson[RegisteredUserResponse]
        yield assertTrue(
          service.lookup.calls == List(LookupUserRequest(email = Some(email), phone = None, login = None)),
          body == RegisteredUserResponse(userId = userId, cell = None),
        ),
    ),
    controllerTestCase(
      description = "lookup of a credential nobody holds is 404",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "lookup",
        body = Body.fromString(registeredRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      setup = service => service.lookup.succeedsWith(None),
      authorization = internalAuthorization,
    ),
    controllerTestCase(
      description = "lookup is not served to the admin credential: it is auth's",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "lookup",
        body = Body.fromString(registeredRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      verify = (_, service) => ZIO.succeed(assertTrue(service.lookup.calls.isEmpty)),
    ),
    // an edge's token is genuine and registered, and these routes are an auth's: refused in the handler, whatever the group in front does
    controllerTestCase(
      description = "lookup is refused to a registered edge's token, and nothing is asked",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "lookup",
        body = Body.fromString(registeredRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      authorization = TestCentralConfig.edgeToken.map(Header.Authorization.Bearer(_)),
      edgeRegistered = true,
      verify = (_, service) => ZIO.succeed(assertTrue(service.lookup.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "home is refused to a registered edge's token, and nothing is asked",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString(s"""{"login":"alice"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      authorization = TestCentralConfig.edgeToken.map(Header.Authorization.Bearer(_)),
      edgeRegistered = true,
      verify = (_, service) => ZIO.succeed(assertTrue(service.homeCell.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "superseded session is refused to a registered edge's token, and no session is ended",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "sessions" / "superseded",
        body = Body.fromString(s"""{"userId":"$userId","sessionId":"c2lk"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      authorization = TestCentralConfig.edgeToken.map(Header.Authorization.Bearer(_)),
      edgeRegistered = true,
      verify = (_, service) => ZIO.succeed(assertTrue(service.supersedeSession.calls.isEmpty)),
    ),
    // versolauth/versola#1048
    controllerTestCase(
      description = "home answers the cell of a login to auth's token",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"login":"jdoe"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Ok,
      setup = service => service.homeCell.succeedsWith(Some(CellId("kz-1"))),
      authorization = internalAuthorization,
      verify = (response, service) =>
        for body <- response.body.asJson[HomeCellResponse]
        yield assertTrue(
          service.homeCell.calls == List(HomeCellRequest(login = Some(Login("jdoe")), userId = None, email = None, phone = None)),
          body == HomeCellResponse(CellId("kz-1")),
        ),
    ),
    controllerTestCase(
      description = "home with nowhere to send the sign-in is 404",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"login":"jdoe"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      setup = service => service.homeCell.succeedsWith(None),
      authorization = internalAuthorization,
    ),
    controllerTestCase(
      description = "home is not served to the admin credential: it is auth's",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"login":"jdoe"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      verify = (_, service) => ZIO.succeed(assertTrue(service.homeCell.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "home answers the cell of an email to auth's token",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"email":"user@example.com"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Ok,
      setup = service => service.homeCell.succeedsWith(Some(CellId("kz-2"))),
      authorization = internalAuthorization,
      verify = (response, service) =>
        for body <- response.body.asJson[HomeCellResponse]
        yield assertTrue(
          service.homeCell.calls == List(HomeCellRequest(login = None, userId = None, email = Some(Email("user@example.com")), phone = None)),
          body == HomeCellResponse(CellId("kz-2")),
        ),
    ),
    controllerTestCase(
      description = "home answers the cell of a phone to auth's token",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"phone":"+15551234567"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Ok,
      setup = service => service.homeCell.succeedsWith(Some(CellId("kz-3"))),
      authorization = internalAuthorization,
      verify = (response, service) =>
        for body <- response.body.asJson[HomeCellResponse]
        yield assertTrue(
          service.homeCell.calls == List(HomeCellRequest(login = None, userId = None, email = None, phone = Some(Phone("+15551234567")))),
          body == HomeCellResponse(CellId("kz-3")),
        ),
    ),
    controllerTestCase(
      description = "home for an email with nowhere to send it is 404",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"email":"user@example.com"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      setup = service => service.homeCell.succeedsWith(None),
      authorization = internalAuthorization,
    ),
    controllerTestCase(
      description = "home for a phone with nowhere to send it is 404",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"phone":"+15551234567"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      setup = service => service.homeCell.succeedsWith(None),
      authorization = internalAuthorization,
    ),
    controllerTestCase(
      description = "home for an email is not served to the admin credential: it is auth's",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"email":"user@example.com"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      verify = (_, service) => ZIO.succeed(assertTrue(service.homeCell.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "home for a phone is not served to the admin credential: it is auth's",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "home",
        body = Body.fromString("""{"phone":"+15551234567"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      verify = (_, service) => ZIO.succeed(assertTrue(service.homeCell.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "superseded session is 204 when the cell ended it, and the service gets the parsed request",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "sessions" / "superseded",
        body = Body.fromString(s"""{"userId":"$userId","sessionId":"c2lk"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service => service.supersedeSession.succeedsWith(true),
      authorization = internalAuthorization,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(
          service.supersedeSession.calls == List(SupersededSessionRequest(userId = userId, sessionId = "c2lk")),
        )),
    ),
    controllerTestCase(
      description = "superseded session is 404 when the cell does not know the session as the user's",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "sessions" / "superseded",
        body = Body.fromString(s"""{"userId":"$userId","sessionId":"c2lk"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      setup = service => service.supersedeSession.succeedsWith(false),
      authorization = internalAuthorization,
    ),
    controllerTestCase(
      description = "superseded session is not served to the admin credential: it is auth's",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "sessions" / "superseded",
        body = Body.fromString(s"""{"userId":"$userId","sessionId":"c2lk"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Unauthorized,
      verify = (_, service) => ZIO.succeed(assertTrue(service.supersedeSession.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "registered user maps UserIndexConflict to 409 Conflict",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "registrations",
        body = Body.fromString(registeredRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Conflict,
      setup = service => service.indexRegistered.failsWith(UserIndexConflict),
      authorization = internalAuthorization,
    ),
    controllerTestCase(
      description = "registered user maps CellNotTaking to 409 with the error code and the cell that takes the address",
      request = registration(registeredRequestBody),
      expectedStatus = Status.Conflict,
      setup = service => service.indexRegistered.failsWith(CellNotTaking(CellId("kz-2"))),
      authorization = cellAuthorization,
      cells = List(kz1, kz2),
      verify = (response, service) =>
        for body <- response.body.asString
        yield assertTrue(
          body == """{"error":"cell_not_taking","cell":"kz-2"}""",
          service.indexRegistered.calls == List(registeredRequest.copy(cell = Some(CellId("kz-1")))),
        ),
    ),
    controllerTestCase(
      description = "registered user maps NoCellTakesUsers to 409 with the error code and no cell",
      request = registration(registeredRequestBody),
      expectedStatus = Status.Conflict,
      setup = service => service.indexRegistered.failsWith(NoCellTakesUsers),
      authorization = cellAuthorization,
      cells = List(kz1, kz2),
      verify = (response, _) => response.body.asString.map(body => assertTrue(body == """{"error":"no_cell_takes_users"}""")),
    ),
    controllerTestCase(
      description = "registered user answers the configured auth's claim as before, and a refusal it gets is the service's",
      request = registration(registeredRequestBody),
      expectedStatus = Status.Conflict,
      setup = service => service.indexRegistered.failsWith(CellNotTaking(CellId("kz-2"))),
      authorization = internalAuthorization,
      cells = List(kz1, kz2),
      verify = (_, service) => ZIO.succeed(assertTrue(service.indexRegistered.calls == List(registeredRequest))),
    ),
    controllerTestCase(
      description = "registered user forwards the login field when present",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "registrations",
        body = Body.fromString(s"""{"email":"$email","login":"jdoe"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Ok,
      setup = service => service.indexRegistered.succeedsWith(RegistrationClaimResponse(userId = userId, cell = None, created = true)),
      authorization = internalAuthorization,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(
          service.indexRegistered.calls == List(registeredRequest.copy(login = Some(Login("jdoe")))),
        )),
    ),
    controllerTestCase(
      description = "create user returns 409 Conflict when service signals UserConflict",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users",
        body = Body.fromString(createRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Conflict,
      setup = service => service.create.failsWith(UserConflict),
      expectedReason = Some("user_conflict"),
      verify = (response, _) =>
        for body <- response.body.asString
        yield assertTrue(body.isEmpty),
    ),
    controllerTestCase(
      description = "create user returns 409 with the error code when no cell takes users",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users",
        body = Body.fromString(createRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Conflict,
      setup = service => service.create.failsWith(NoCellTakesUsers),
      expectedReason = Some("no_cell_takes_users"),
      verify = (response, _) => response.body.asString.map(body => assertTrue(body == """{"error":"no_cell_takes_users"}""")),
    ),
    controllerTestCase(
      description = "patch claims returns 202 Accepted",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users" / "claims",
        body = Body.fromString(s"""{"id":"$userId","claims":{"test":true}}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Accepted,
      setup = service => service.patchClaims.succeedsWith(()),
      verify = (response, service) =>
        ZIO.succeed(assertTrue(service.patchClaims.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "patch roles returns 202 Accepted",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users" / "roles",
        body = Body.fromString(s"""{"userId":"$userId","tenantId":"t1","add":["r1"],"remove":[]}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Accepted,
      setup = service => service.updateRoles.succeedsWith(()),
      verify = (response, service) =>
        ZIO.succeed(assertTrue(service.updateRoles.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "list passkeys returns the user's passkeys",
      request = Request(
        method = Method.GET,
        url = (URL.empty / "users" / "passkeys").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service => service.listPasskeys.succeedsWith(List(passkeyInfo)),
      verify = (response, service) =>
        for body <- response.body.asJson[ListPasskeysResponse]
        yield assertTrue(
          service.listPasskeys.calls == List(userId),
          body == ListPasskeysResponse(List(passkeyInfo)),
        ),
    ),
    controllerTestCase(
      description = "rename passkey returns 202 Accepted",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users" / "passkeys",
        body = Body.fromString(s"""{"userId":"$userId","credentialId":"cred-1","name":"New Name"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Accepted,
      setup = service => service.renamePasskey.succeedsWith(()),
      verify = (response, service) =>
        ZIO.succeed(assertTrue(
          service.renamePasskey.calls == List(RenamePasskeyRequest(userId, "cred-1", Some("New Name"))),
        )),
    ),
    controllerTestCase(
      description = "delete passkey returns 202 Accepted",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "passkeys")
          .addQueryParam("id", userId.toString)
          .addQueryParam("credentialId", "cred-1"),
      ),
      expectedStatus = Status.Accepted,
      setup = service => service.deletePasskey.succeedsWith(()),
      verify = (response, service) =>
        ZIO.succeed(assertTrue(
          service.deletePasskey.calls == List((userId, "cred-1")),
        )),
    ),
    controllerTestCase(
      description = "find users by id returns search result",
      request = Request(
        method = Method.GET,
        url = (URL.empty / "users").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.findById.succeedsWith(Some(UserSearchRecord(
          id = userId,
          email = Some(email),
          phone = None,
          login = None,
          claims = Json.Obj(),
          cell = None,
          move = None,
        ))),
      verify = (response, _) =>
        for body <- response.body.asJson[UserSearchResponse]
        yield assertTrue(body.users.head.id == userId),
    ),
    controllerTestCase(
      description = "find users by email returns search result",
      request = Request(
        method = Method.GET,
        url = (URL.empty / "users").addQueryParam("email", email.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.findByEmail.succeedsWith(Some(UserSearchRecord(
          id = userId,
          email = Some(email),
          phone = None,
          login = None,
          claims = Json.Obj(),
          cell = None,
          move = None,
        ))),
      verify = (response, service) =>
        for body <- response.body.asJson[UserSearchResponse]
        yield assertTrue(service.findByEmail.calls == List(email), body.users.head.id == userId),
    ),
    controllerTestCase(
      description = "find users by phone returns search result",
      request = Request(
        method = Method.GET,
        url = URL.decode("/users?phone=%2B16502530000").toOption.get,
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.findByPhone.succeedsWith(Some(UserSearchRecord(
          id = userId,
          email = None,
          phone = Some(Phone("+16502530000")),
          login = None,
          claims = Json.Obj(),
          cell = None,
          move = None,
        ))),
      verify = (response, service) =>
        for body <- response.body.asJson[UserSearchResponse]
        yield assertTrue(service.findByPhone.calls == List(Phone("+16502530000")), body.users.head.id == userId),
    ),
    controllerTestCase(
      description = "find users by login returns search result",
      request = Request(
        method = Method.GET,
        url = (URL.empty / "users").addQueryParam("login", "jdoe"),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.findByLogin.succeedsWith(Some(UserSearchRecord(
          id = userId,
          email = None,
          phone = None,
          login = Some(Login("jdoe")),
          claims = Json.Obj(),
          cell = None,
          move = None,
        ))),
      verify = (response, service) =>
        for body <- response.body.asJson[UserSearchResponse]
        yield assertTrue(service.findByLogin.calls == List(Login("jdoe")), body.users.head.id == userId),
    ),
    controllerTestCase(
      description = "find users with no query parameter returns 400 Bad Request",
      request = Request(method = Method.GET, url = URL.empty / "users"),
      expectedStatus = Status.BadRequest,
    ),
    // a read, or a call to the cell, of a user the cell says is leaving it (versolauth/versola#1051): 409 `user_moving`, as the writes answer
    movingCase(
      "get user roles",
      Request(method = Method.GET, url = (URL.empty / "users" / "roles").addQueryParam("id", userId.toString).addQueryParam("tenantId", "default")),
      service => service.getRoles.failsWith(UserMoving),
      service => service.getRoles.calls.size,
    ),
    movingCase(
      "get user sessions",
      Request(method = Method.GET, url = (URL.empty / "users" / "sessions").addQueryParam("id", userId.toString)),
      service => service.getSessions.failsWith(UserMoving),
      service => service.getSessions.calls.size,
    ),
    movingCase(
      "get user devices",
      Request(method = Method.GET, url = (URL.empty / "users" / "user-agents").addQueryParam("id", userId.toString)),
      service => service.getDevices.failsWith(UserMoving),
      service => service.getDevices.calls.size,
    ),
    movingCase(
      "get user refresh tokens",
      Request(method = Method.GET, url = (URL.empty / "users" / "refresh-tokens").addQueryParam("id", userId.toString)),
      service => service.getRefreshTokens.failsWith(UserMoving),
      service => service.getRefreshTokens.calls.size,
    ),
    movingCase(
      "list passkeys",
      Request(method = Method.GET, url = (URL.empty / "users" / "passkeys").addQueryParam("id", userId.toString)),
      service => service.listPasskeys.failsWith(UserMoving),
      service => service.listPasskeys.calls.size,
    ),
    movingCase(
      "forget a device",
      Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "user-agents").addQueryParam("id", userId.toString).addQueryParam("userAgentId", "ua-1"),
      ),
      service => service.forgetUserAgent.failsWith(UserMoving),
      service => service.forgetUserAgent.calls.size,
    ),
    movingCase(
      "invalidate every session",
      Request(method = Method.DELETE, url = (URL.empty / "users" / "sessions").addQueryParam("userId", userId.toString)),
      service => service.invalidateSession.failsWith(UserMoving),
      service => service.invalidateSession.calls.size,
    ),
    movingCase(
      "invalidate one session",
      Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "sessions").addQueryParam("id", userId.toString).addQueryParam("sessionId", "c2lk"),
      ),
      service => service.endSession.failsWith(UserMoving),
      service => service.endSession.calls.size,
    ),
    movingCase(
      "reset limits",
      Request(
        method = Method.POST,
        url = URL.empty / "users" / "limits" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","tenantId":"default"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      service => service.resetLimits.failsWith(UserMoving),
      service => service.resetLimits.calls.size,
    ),
    controllerTestCase(
      description = "get user refresh tokens returns the user's tokens",
      request = Request(method = Method.GET, url = (URL.empty / "users" / "refresh-tokens").addQueryParam("id", userId.toString)),
      expectedStatus = Status.Ok,
      setup = service => service.getRefreshTokens.succeedsWith(Nil),
      verify = (_, service) => ZIO.succeed(assertTrue(service.getRefreshTokens.calls == List(userId))),
    ),
    // not a failure of the cell: any other failure is still a 500, not a 409
    controllerTestCase(
      description = "a read that fails for another reason is still a failure, not user_moving",
      request =
        Request(method = Method.GET, url = (URL.empty / "users" / "roles").addQueryParam("id", userId.toString).addQueryParam("tenantId", "default")),
      expectedStatus = Status.InternalServerError,
      setup = service => service.getRoles.failsWith(RuntimeException("down")),
    ),
    controllerTestCase(
      description = "get user roles returns the user's roles",
      request = Request(
        method = Method.GET,
        url = (URL.empty / "users" / "roles")
          .addQueryParam("id", userId.toString)
          .addQueryParam("tenantId", "default"),
      ),
      expectedStatus = Status.Ok,
      setup = service => service.getRoles.succeedsWith(List(RoleId("admin"))),
      verify = (response, service) =>
        for body <- response.body.asJson[UserRolesResponse]
        yield assertTrue(
          service.getRoles.calls == List((userId, TenantId("default"))),
          body == UserRolesResponse(List(RoleId("admin"))),
        ),
    ),
    controllerTestCase(
      description = "get user sessions returns the user's sessions",
      request = Request(
        method = Method.GET,
        url = (URL.empty / "users" / "sessions").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service => service.getSessions.succeedsWith(Nil),
      verify = (response, service) =>
        ZIO.succeed(assertTrue(service.getSessions.calls == List(userId))),
    ),
    controllerTestCase(
      description = "get user devices returns signed-in and signed-out devices, session null for the latter",
      request = Request(
        method = Method.GET,
        url = (URL.empty / "users" / "user-agents").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getDevices.succeedsWith(
          List(
            DeviceResponse(
              userAgent = Some(UserAgentResponse(
                id = "ua-1",
                userAgent = Some("raw"),
                platform = Some("desktop"),
                os = None,
                browser = None,
                version = None,
                createdAt = Instant.parse("2024-01-01T00:00:00Z"),
                expiresAt = Instant.parse("2024-06-01T00:00:00Z"),
              )),
              session = None,
              endedSessionIds = List("old-1"),
            ),
          ),
        ),
      verify = (response, service) =>
        for body <- response.body.asString
        yield assertTrue(
          service.getDevices.calls == List(userId),
          body.contains(""""session":null"""),
          body.contains(""""endedSessionIds":["old-1"]"""),
          body.contains(""""expiresAt":"2024-06-01T00:00:00Z""""),
        ),
    ),
    controllerTestCase(
      description = "get user devices without the user id is refused",
      request = Request(method = Method.GET, url = URL.empty / "users" / "user-agents"),
      expectedStatus = Status.BadRequest,
      verify = (_, service) => ZIO.succeed(assertTrue(service.getDevices.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "forget a device returns 204 No Content when auth forgot it",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "user-agents").addQueryParam("id", userId.toString).addQueryParam("userAgentId", "ua-1"),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.forgetUserAgent.succeedsWith(true),
      verify = (_, service) => ZIO.succeed(assertTrue(service.forgetUserAgent.calls == List((userId, "ua-1")))),
    ),
    controllerTestCase(
      description = "forget a device returns 404 Not Found when the user agent is not the user's",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "user-agents").addQueryParam("id", userId.toString).addQueryParam("userAgentId", "ua-1"),
      ),
      expectedStatus = Status.NotFound,
      setup = service => service.forgetUserAgent.succeedsWith(false),
    ),
    controllerTestCase(
      description = "forget a device without a userAgentId is refused",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "user-agents").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.BadRequest,
      verify = (_, service) => ZIO.succeed(assertTrue(service.forgetUserAgent.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "invalidate session returns 204 No Content",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "sessions").addQueryParam("userId", userId.toString),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.invalidateSession.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.invalidateSession.calls == List(userId))),
    ),
    controllerTestCase(
      description = "invalidate one session returns 204 No Content when auth ended it",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "sessions").addQueryParam("id", userId.toString).addQueryParam("sessionId", "c2lk"),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.endSession.succeedsWith(true),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(
          service.endSession.calls == List((userId, "c2lk")),
          service.invalidateSession.calls.isEmpty,
        )),
    ),
    controllerTestCase(
      description = "invalidate one session returns 404 Not Found when the session is not the user's",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "sessions").addQueryParam("id", userId.toString).addQueryParam("sessionId", "c2lk"),
      ),
      expectedStatus = Status.NotFound,
      setup = service => service.endSession.succeedsWith(false),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.invalidateSession.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "invalidate one session without the user id is refused",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "sessions").addQueryParam("sessionId", "c2lk"),
      ),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.endSession.calls.isEmpty, service.invalidateSession.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "revoke a client's refresh tokens returns 204 No Content",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "refresh-tokens").addQueryParam("id", userId.toString).addQueryParam("clientId", "app"),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.revokeRefreshTokens.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.revokeRefreshTokens.calls == List((userId, ClientId("app"))))),
    ),
    controllerTestCase(
      description = "revoke refresh tokens without a clientId is refused",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users" / "refresh-tokens").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.revokeRefreshTokens.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "delete user returns 204 No Content",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.NoContent,
      setup = service => service.delete.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.delete.calls == List(userId))),
    ),
    controllerTestCase(
      description = "delete user returns 404 Not Found for an id that is not indexed",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.NotFound,
      setup = service => service.delete.failsWith(UserNotFound),
    ),
    controllerTestCase(
      description = "delete user without an id is refused",
      request = Request(method = Method.DELETE, url = URL.empty / "users"),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.delete.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "delete user with auth's internal token instead of the resource secret is refused",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "users").addQueryParam("id", userId.toString),
      ),
      expectedStatus = Status.Unauthorized,
      authorization = internalAuthorization,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.delete.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "patch user returns 202 Accepted",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users",
        body = Body.fromString(s"""{"id":"$userId","email":"new@example.com"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Accepted,
      setup = service => service.patch.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.patch.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "patch user returns 404 Not Found when the user is unknown",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users",
        body = Body.fromString(s"""{"id":"$userId","phone":"+77000000098"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      setup = service => service.patch.failsWith(UserNotFound),
      expectedReason = Some("user_not_found"),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.patch.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "patch user returns 409 Conflict when an identifier is taken",
      request = Request(
        method = Method.PATCH,
        url = URL.empty / "users",
        body = Body.fromString(s"""{"id":"$userId","phone":"+77000000098"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Conflict,
      setup = service => service.patch.failsWith(UserConflict),
      expectedReason = Some("user_conflict"),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.patch.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "reset user limits returns 202 Accepted",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "limits" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","tenantId":"default"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Accepted,
      setup = service => service.resetLimits.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(
          service.resetLimits.calls == List(ResetUserLimitsRequest(userId, TenantId("default"), None, None)),
        )),
    ),
    controllerTestCase(
      description = "create user surfaces an unexpected failure as 500 Internal Server Error",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users",
        body = Body.fromString(createRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.InternalServerError,
      setup = service => service.create.failsWith(RuntimeException("boom")),
    ),
    controllerTestCase(
      description = "registered user surfaces an unexpected failure as 500 Internal Server Error",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "registrations",
        body = Body.fromString(registeredRequestBody),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.InternalServerError,
      setup = service => service.indexRegistered.failsWith(RuntimeException("boom")),
      authorization = internalAuthorization,
    ),
    controllerTestCase(
      description = "set password answers 409 password_reused when the cell refuses a password of the user's history",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "set",
        body = Body.fromString(s"""{"userId":"$userId","password":"Temp1234!"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Conflict,
      setup = service => service.setPassword.failsWith(AuthClient.PasswordReused),
      verify = (response, _) => response.body.asString.map(body => assertTrue(body == """{"error":"password_reused"}""")),
    ),
    controllerTestCase(
      description = "reset password returns 204 No Content",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":43200,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service => service.resetPassword.succeedsWith(None),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "reset password accepts the shortest lifetime, one hour",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":3600,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service => service.resetPassword.succeedsWith(None),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "reset password accepts the longest lifetime, seven days",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":604800,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service => service.resetPassword.succeedsWith(None),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.nonEmpty)),
    ),
    controllerTestCase(
      description = "reset password refuses a lifetime under one hour and does not reach auth",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":3599,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "reset password refuses a lifetime over seven days and does not reach auth",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":604801,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "reset password refuses a zero lifetime and does not reach auth",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":0,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "reset password refuses a negative lifetime and does not reach auth",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":-43200,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "reset password refuses a lifetime that would overflow the expiry and does not reach auth",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":9223372036854775807,"channel":"email"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.BadRequest,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "reset password with the show channel returns the plaintext in non-prod",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":43200,"channel":"show"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Ok,
      setup = service => service.resetPassword.succeedsWith(Some("Temp1234!")),
      verify = (response, service) =>
        for body <- response.body.asJson[ResetPasswordResponse]
        yield assertTrue(body.password == "Temp1234!", service.resetPassword.calls.nonEmpty),
    ),
    controllerTestCase(
      description = "reset password with the show channel returns 404 Not Found in prod",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "reset",
        body = Body.fromString(s"""{"userId":"$userId","expiresInSeconds":43200,"channel":"show"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      env = EnvName.Prod,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.resetPassword.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "set password returns 204 No Content in non-prod",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "set",
        body = Body.fromString(s"""{"userId":"$userId","password":"Secret123!"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service => service.setPassword.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.setPassword.calls == List((userId, "Secret123!")))),
    ),
    controllerTestCase(
      description = "set password returns 404 Not Found in prod",
      request = Request(
        method = Method.POST,
        url = URL.empty / "users" / "password" / "set",
        body = Body.fromString(s"""{"userId":"$userId","password":"Secret123!"}"""),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NotFound,
      env = EnvName.Prod,
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.setPassword.calls.isEmpty)),
    ),
  )
