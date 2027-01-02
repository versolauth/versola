package versola.user

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.audit.{AuditReportService, AuthActors, AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.TestEnvConfig
import versola.auth.model.{AuthenticatorTransport, CredentialDeviceType, CredentialId, PasskeyName, PasskeyRecord, Password}
import versola.oauth.challenge.passkey.PasskeyRepository
import versola.oauth.challenge.password.model.{PasswordChangeEffect, PasswordReuseError}
import versola.oauth.challenge.password.{PasswordReset, PasswordService}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ApplicationType, AuthMethod, ClientId, OAuthClientRecord, ScopeToken, TenantId}
import versola.oauth.clientauth.{ClientAssertionRepository, InMemoryClientAssertionRepository}
import versola.oauth.conversation.limit.ChallengeThrottleRepository
import versola.oauth.handoff.CellHandoff
import versola.oauth.logout.LogoutService
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.revoke.AccessTokenRevocationService
import versola.oauth.session.SessionService
import versola.oauth.session.model.SessionId
import versola.oauth.session.model.{
  ClientEntry,
  PublicSessionId,
  RefreshTokenFamilyId,
  SessionRecord,
  SessionUnderUserAgent,
  UserAgentId,
  UserAgentRecord,
  UserDevice,
}
import versola.role.model.RoleId
import versola.user.model.*
import versola.user.move.{DepartureRefusal, UserDepartures}
import versola.util.MAC
import versola.util.RsaKeyPair
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.{NoopTracing, Observability}
import versola.util.{Base64, Email, JWT, Patch, Phone}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.time.Instant
import java.util.UUID

object UserControllerSpec extends ZIOSpecDefault, ZIOStubs:

  private val config = TestEnvConfig.coreConfig
  private val secretKey = TestEnvConfig.centralKeyPair
  private val wrongKey = TestEnvConfig.impostorKeyPair

  private val userRepo = stub[UserRepository]
  private val logoutService = stub[LogoutService]
  private val sessionService = stub[SessionService]
  private val noopThrottle = stub[ChallengeThrottleRepository]
  private val noopPasskeyRepo = stub[PasskeyRepository]
  private val noopPasswordSvc = stub[PasswordService]
  private val noopConfiguration = stub[OAuthConfigurationService]
  private val noopRevocation = stub[AccessTokenRevocationService]

  /** The access token TTLs of the clients, which is all a revocation the controller asks for is bounded by. */
  private val ttls = Map(ClientId("app") -> 5.minutes, ClientId("slow") -> 40.minutes)
  private val widest = 40.minutes

  private val appClient = OAuthClientRecord(
    id = ClientId("app"),
    tenantId = TenantId("default"),
    clientName = Map("en" -> "App"),
    redirectUris = Set("https://example.com/callback"),
    scope = Set(ScopeToken("read")),
    secret = None,
    previousSecret = None,
    accessTokenTtl = 5.minutes,
    refreshTokenTtl = 7776000.seconds,
    theme = "default",
    authFlow = None,
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = false,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    authMethod = AuthMethod.client_secret,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    themeOverrides = None,
    applicationType = ApplicationType.web,
  )

  /** A configuration that knows the TTLs, and the client `find` is asked for, if any. */
  private def configured(client: Option[OAuthClientRecord] = None): UIO[OAuthConfigurationService] =
    for
      configuration <- ZIO.succeed(stub[OAuthConfigurationService])
      _ <- configuration.accessTokenTtls.succeedsWith(ttls)
      _ <- configuration.find.succeedsWith(client)
    yield configuration

  private def validToken(key: RsaKeyPair): Task[String] =
    JWT.serialize(
      claims = JWT.Claims("central", "central", List("auth"), Json.Obj()),
      ttl = 10.minutes,
      signature = TestEnvConfig.signedBy(key),
    )

  private val passkeyUserId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val credentialId = CredentialId(Array.fill(32)(7.toByte))

  private val passkeyRecord = PasskeyRecord(
    id = credentialId,
    userId = passkeyUserId,
    publicKey = Array.fill(16)(1.toByte),
    signatureCounter = 0L,
    deviceType = CredentialDeviceType.MultiDevice,
    backedUp = true,
    backupEligible = true,
    transports = List(AuthenticatorTransport.Internal),
    attestationObject = None,
    clientDataJson = None,
    aaguid = None,
    name = Some(PasskeyName("My Phone")),
    lastUsedAt = None,
    createdAt = Instant.parse("2024-01-01T00:00:00Z"),
    updatedAt = Instant.parse("2024-01-01T00:00:00Z"),
  )

  private val audit: AuditEvents = AuditEvents.noop

  /** The service the handlers call, the real one over the same collaborators: what a case stubs is what the action reaches. */
  private def administration(
      users: UserRepository = userRepo,
      logout: LogoutService = logoutService,
      throttle: ChallengeThrottleRepository = noopThrottle,
      sessionsService: SessionService = sessionService,
      password: PasswordService = noopPasswordSvc,
      audit: AuditEvents = audit,
      configuration: OAuthConfigurationService = noopConfiguration,
      revocation: AccessTokenRevocationService = noopRevocation,
      handed: ClientAssertionRepository = handedSessions,
  ) =
    ZEnvironment[UserAdministration](
      UserAdministration.Impl(
        users = users,
        logout = logout,
        sessions = sessionsService,
        throttle = throttle,
        passwords = password,
        audit = audit,
        configuration = configuration,
        revocations = revocation,
        assertions = handed,
      ),
    )

  private def routes(
      tracing: ZEnvironment[zio.telemetry.opentelemetry.tracing.Tracing],
      users: UserRepository = userRepo,
      logout: LogoutService = logoutService,
      throttle: ChallengeThrottleRepository = noopThrottle,
      passkey: PasskeyRepository = noopPasskeyRepo,
      sessionsService: SessionService = sessionService,
      password: PasswordService = noopPasswordSvc,
      audit: AuditEvents = audit,
      configuration: OAuthConfigurationService = noopConfiguration,
      revocation: AccessTokenRevocationService = noopRevocation,
      departures: UserDepartures = UserDepartures.none,
      handed: ClientAssertionRepository = handedSessions,
  ) =
    Observability.handleErrors(
      UserController.routes
        .provideEnvironment(
          ZEnvironment(users) ++ ZEnvironment(config) ++ ZEnvironment[UserService](UserService.Impl(users, stub[UserDirectory], config, audit)) ++
            administration(
              users = users,
              logout = logout,
              throttle = throttle,
              sessionsService = sessionsService,
              password = password,
              audit = audit,
              configuration = configuration,
              revocation = revocation,
              handed = handed,
            ) ++
            ZEnvironment(logout) ++ ZEnvironment(sessionsService) ++ ZEnvironment(throttle) ++ ZEnvironment(passkey) ++
            ZEnvironment(password) ++ ZEnvironment[AuditEvents](audit) ++ ZEnvironment[AuditReportService](stub[AuditReportService]) ++
            ZEnvironment(configuration) ++ ZEnvironment(revocation) ++ ZEnvironment[ClientAssertionRepository](
              handed,
            ) ++ ZEnvironment[UserDepartures](departures) ++ tracing,
        ),
    )

  /** The sessions this cell has handed a sign-in over from, as the controller finds them. */
  private val handedSessions = InMemoryClientAssertionRepository.make

  private def supersededRequest(userId: UserId, sessionId: String) =
    Request(
      method = Method.DELETE,
      url = (URL.empty / "users" / "sessions")
        .addQueryParam("userId", userId.toString)
        .addQueryParam("sessionId", sessionId)
        .addQueryParam("cause", "superseded"),
    )

  /** One call of an administrator, with an audit log of its own, so that cases running side by side do not read each other's events. */
  private def audited(
      build: String => Request,
      users: UserRepository = userRepo,
      sessions: SessionService = sessionService,
      throttle: ChallengeThrottleRepository = noopThrottle,
      passkey: PasskeyRepository = noopPasskeyRepo,
      password: PasswordService = noopPasswordSvc,
      refusing: Boolean = false,
      events: Option[CapturingAuditEvents] = None,
      configuration: OAuthConfigurationService = noopConfiguration,
      revocation: AccessTokenRevocationService = noopRevocation,
  ): ZIO[Client & TestClient & Scope, Throwable, (Response, List[AuditDraft])] =
    for
      client <- ZIO.service[Client]
      tracing <- NoopTracing.layer.build
      token <- validToken(secretKey)
      capture = events.getOrElse(CapturingAuditEvents.shared(unavailable = refusing))
      _ <- TestClient.addRoutes(routes(tracing, users, logoutService, throttle, passkey, sessions, password, capture, configuration, revocation))
      response <- client.batched(build(token))
      drafts <- capture.recorded
    yield (response, drafts)

  private def json(method: Method, path: List[String], body: String, token: String): Request =
    Request(method = method, url = path.foldLeft(URL.empty)(_ / _), body = Body.fromString(body))
      .addHeader(Header.Authorization.Bearer(token))
      .addHeader(Header.ContentType(MediaType.application.json))

  private val agentId = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000a1"))

  private val agentRecord = UserAgentRecord(
    id = agentId,
    userAgent = Some("Mozilla/5.0 (Macintosh) Chrome/130.0"),
    platform = Some("desktop"),
    os = Some("macOS 14.6"),
    browser = Some("Chrome"),
    version = Some("130"),
    createdAt = Instant.parse("2026-01-01T10:00:00Z"),
    expiresAt = Instant.parse("2026-07-01T10:00:00Z"),
  )

  private val liveSession = SessionUnderUserAgent(
    publicId = PublicSessionId("c2lk"),
    clients = List(ClientEntry(ClientId("app"), Instant.parse("2026-01-02T10:00:00Z"))),
    createdAt = Instant.parse("2026-01-02T10:00:00Z"),
    platform = agentRecord.platform,
    os = agentRecord.os,
    browser = agentRecord.browser,
    version = agentRecord.version,
    expiresAt = Instant.parse("2026-01-09T10:00:00Z"),
    idleExpiresAt = Some(Instant.parse("2026-01-02T11:00:00Z")),
    userAgent = Some(agentRecord),
  )

  private def sessionJson(body: String): Json.Obj =
    body.fromJson[Json.Obj].toOption.get

  def spec = suite("UserController")(
    // versolauth/versola#1051: a user who is leaving is not read or changed by central's own calls either: `409 user_leaving`.
    suite("a user who is leaving or has moved")(
      {
        val uid = passkeyUserId.toString
        val credential = Base64.urlEncode(credentialId)
        def query(method: Method, path: String, params: (String, String)*) =
          Request(method = method, url = URL.decode(path).toOption.get.addQueryParams(params.map((k, v) => k -> v).toList))
        val calls: List[(String, String => Request)] = List(
          ("PUT /users", t => json(Method.PUT, List("users"), s"""{"id":"$uid","version":"${UUID.randomUUID()}","email":"a@example.com"}""", t)),
          ("PATCH /users", t => json(Method.PATCH, List("users"), s"""{"id":"$uid","version":"${UUID.randomUUID()}"}""", t)),
          ("DELETE /users", t => query(Method.DELETE, "/users", "id" -> uid).addHeader(Header.Authorization.Bearer(t))),
          ("PATCH /users/claims", t => json(Method.PATCH, List("users", "claims"), s"""{"id":"$uid","claims":{"name":"x"}}""", t)),
          (
            "PATCH /users/roles",
            t => json(Method.PATCH, List("users", "roles"), s"""{"userId":"$uid","tenantId":"default","add":["admin"],"remove":[]}""", t),
          ),
          ("GET /users/claims", t => query(Method.GET, "/users/claims", "id" -> uid).addHeader(Header.Authorization.Bearer(t))),
          (
            "GET /users/roles",
            t => query(Method.GET, "/users/roles", "id" -> uid, "tenantId" -> "default").addHeader(Header.Authorization.Bearer(t)),
          ),
          ("GET /users/sessions", t => query(Method.GET, "/users/sessions", "id" -> uid).addHeader(Header.Authorization.Bearer(t))),
          ("DELETE /users/sessions", t => query(Method.DELETE, "/users/sessions", "userId" -> uid).addHeader(Header.Authorization.Bearer(t))),
          ("GET /users/user-agents", t => query(Method.GET, "/users/user-agents", "id" -> uid).addHeader(Header.Authorization.Bearer(t))),
          (
            "DELETE /users/user-agents",
            t =>
              query(Method.DELETE, "/users/user-agents", "userId" -> uid, "userAgentId" -> agentId.toString).addHeader(Header.Authorization.Bearer(t)),
          ),
          ("GET /users/refresh-tokens", t => query(Method.GET, "/users/refresh-tokens", "id" -> uid).addHeader(Header.Authorization.Bearer(t))),
          (
            "DELETE /users/refresh-tokens",
            t => query(Method.DELETE, "/users/refresh-tokens", "userId" -> uid, "clientId" -> "app").addHeader(Header.Authorization.Bearer(t)),
          ),
          ("POST /users/limits/reset", t => json(Method.POST, List("users", "limits", "reset"), s"""{"userId":"$uid","tenantId":"default"}""", t)),
          ("GET /users/passkeys", t => query(Method.GET, "/users/passkeys", "id" -> uid).addHeader(Header.Authorization.Bearer(t))),
          (
            "PATCH /users/passkeys",
            t => json(Method.PATCH, List("users", "passkeys"), s"""{"userId":"$uid","credentialId":"$credential","name":"x"}""", t),
          ),
          (
            "DELETE /users/passkeys",
            t => query(Method.DELETE, "/users/passkeys", "id" -> uid, "credentialId" -> credential).addHeader(Header.Authorization.Bearer(t)),
          ),
          ("POST /users/password/reset", t => json(Method.POST, List("users", "password", "reset"), s"""{"userId":"$uid"}""", t)),
          ("POST /users/password/set", t => json(Method.POST, List("users", "password", "set"), s"""{"userId":"$uid","password":"Secret123!"}""", t)),
        )
        def refusing(refusal: DepartureRefusal): UserDepartures =
          new UserDepartures:
            override def refuse(userId: UserId) = ZIO.fail(refusal)
            override def refuseToken(token: versola.util.MAC.Of[versola.oauth.model.RefreshToken], clientId: versola.oauth.client.model.ClientId) =
              ZIO.fail(refusal)
            override def refuseSession(id: MAC.Of[SessionId]) = ZIO.fail(refusal)
            override def refuseSessionOf(publicId: PublicSessionId) = ZIO.fail(refusal)
        def answer(build: String => Request, refusal: DepartureRefusal) =
          for
            client <- ZIO.service[Client]
            tracing <- NoopTracing.layer.build
            token <- validToken(secretKey)
            // every collaborator is a stub that was told nothing: a call of one would not be a 409
            _ <- TestClient.addRoutes(
              routes(
                tracing,
                users = stub[UserRepository],
                logout = stub[LogoutService],
                throttle = stub[ChallengeThrottleRepository],
                passkey = stub[PasskeyRepository],
                sessionsService = stub[SessionService],
                password = stub[PasswordService],
                departures = refusing(refusal),
              ),
            )
            response <- client.batched(build(token))
            text <- response.body.asString
          yield (response.status, text)
        suite("every per-user call")(
          calls.flatMap((name, build) =>
            List(
              test(s"$name is 409 user_leaving, and nothing of the user is read or changed") {
                answer(build, DepartureRefusal.Leaving).map((status, text) =>
                  assertTrue(status == Status.Conflict, text == """{"error":"user_leaving"}"""),
                )
              },
              test(s"$name is 409 user_moved for a user who has moved") {
                answer(build, DepartureRefusal.Moved("kz-2")).map((status, text) =>
                  assertTrue(status == Status.Conflict, text == """{"error":"user_moved"}"""),
                )
              },
            ),
          )*,
        )
      }, {
        // versolauth/versola#1051: the departure is also checked inside the transaction that writes, because a move can begin after the first check. The
        // repository's refusal is answered as the first check's is: `409` with the same code.
        val uid = passkeyUserId.toString
        val credential = Base64.urlEncode(credentialId)
        def query(method: Method, path: String, params: (String, String)*) =
          Request(method = method, url = URL.decode(path).toOption.get.addQueryParams(params.map((k, v) => k -> v).toList))
        final case class Stubs(
            users: Stub[UserRepository],
            logout: Stub[LogoutService],
            sessions: Stub[SessionService],
            passkey: Stub[PasskeyRepository],
            password: Stub[PasswordService],
            configuration: Stub[OAuthConfigurationService],
        )

        /** What a call needs besides the write that is refused: the reads it makes first. */
        def reads(stubs: Stubs): UIO[Unit] =
          stubs.users.find.succeedsWith(Some(UserRecord.empty(passkeyUserId))) *>
            stubs.configuration.accessTokenTtls.succeedsWith(ttls) *>
            stubs.logout.announceEnded.succeedsWith(())
        val writes: List[(String, String => Request, (Stubs, DepartureRefusal) => UIO[Unit])] = List(
          (
            "PUT /users",
            t => json(Method.PUT, List("users"), s"""{"id":"$uid","version":"${UUID.randomUUID()}","email":"a@example.com"}""", t),
            (s, r) => s.users.upsert.failsWith(r),
          ),
          (
            "PATCH /users",
            t => json(Method.PATCH, List("users"), s"""{"id":"$uid","version":"${UUID.randomUUID()}"}""", t),
            (s, r) => s.users.patch.failsWith(r),
          ),
          (
            "DELETE /users (the sessions)",
            t => query(Method.DELETE, "/users", "id" -> uid).addHeader(Header.Authorization.Bearer(t)),
            (s, r) => s.logout.invalidateAllSessions.failsWith(r),
          ),
          (
            "DELETE /users (the rows)",
            t => query(Method.DELETE, "/users", "id" -> uid).addHeader(Header.Authorization.Bearer(t)),
            (s, r) => s.logout.invalidateAllSessions.succeedsWith(()) *> s.users.delete.failsWith(r),
          ),
          (
            "PATCH /users/claims",
            t => json(Method.PATCH, List("users", "claims"), s"""{"id":"$uid","claims":{"name":"x"}}""", t),
            (s, r) => s.users.patchClaims.failsWith(r),
          ),
          (
            "PATCH /users/roles",
            t => json(Method.PATCH, List("users", "roles"), s"""{"userId":"$uid","tenantId":"default","add":["admin"],"remove":[]}""", t),
            (s, r) => s.users.updateRoles.failsWith(r),
          ),
          (
            "DELETE /users/sessions (every session)",
            t => query(Method.DELETE, "/users/sessions", "userId" -> uid).addHeader(Header.Authorization.Bearer(t)),
            (s, r) => s.logout.invalidateAllSessions.failsWith(r),
          ),
          (
            "DELETE /users/sessions (one session)",
            t => query(Method.DELETE, "/users/sessions", "userId" -> uid, "sessionId" -> "s-1").addHeader(Header.Authorization.Bearer(t)),
            (s, r) => s.logout.invalidateSession.failsWith(r),
          ),
          (
            "DELETE /users/user-agents",
            t =>
              query(
                Method.DELETE,
                "/users/user-agents",
                "userId" -> uid,
                "userAgentId" -> agentId.toString,
              ).addHeader(Header.Authorization.Bearer(t)),
            (s, r) => s.logout.forgetUserAgent.failsWith(r),
          ),
          (
            "DELETE /users/refresh-tokens",
            t => query(Method.DELETE, "/users/refresh-tokens", "userId" -> uid, "clientId" -> "app").addHeader(Header.Authorization.Bearer(t)),
            (s, r) => s.sessions.revokeRefreshTokensByUserAndClient.failsWith(r),
          ),
          (
            "PATCH /users/passkeys",
            t => json(Method.PATCH, List("users", "passkeys"), s"""{"userId":"$uid","credentialId":"$credential","name":"x"}""", t),
            (s, r) => s.passkey.rename.failsWith(r),
          ),
          (
            "DELETE /users/passkeys",
            t => query(Method.DELETE, "/users/passkeys", "id" -> uid, "credentialId" -> credential).addHeader(Header.Authorization.Bearer(t)),
            (s, r) => s.passkey.deleteByUser.failsWith(r),
          ),
          (
            "POST /users/password/reset",
            t => json(Method.POST, List("users", "password", "reset"), s"""{"userId":"$uid"}""", t),
            (s, r) => s.password.resetPassword.failsWith(r),
          ),
          (
            "POST /users/password/set",
            t => json(Method.POST, List("users", "password", "set"), s"""{"userId":"$uid","password":"Secret123!"}""", t),
            (s, r) => s.password.setPassword.failsWith(r),
          ),
        )
        def answer(build: String => Request, refuse: (Stubs, DepartureRefusal) => UIO[Unit], refusal: DepartureRefusal) =
          for
            client <- ZIO.service[Client]
            tracing <- NoopTracing.layer.build
            token <- validToken(secretKey)
            stubs = Stubs(
              stub[UserRepository],
              stub[LogoutService],
              stub[SessionService],
              stub[PasskeyRepository],
              stub[PasswordService],
              stub[OAuthConfigurationService],
            )
            _ <- reads(stubs)
            _ <- refuse(stubs, refusal)
            // the first check lets the user through: it is the write that is refused
            _ <- TestClient.addRoutes(
              routes(
                tracing,
                users = stubs.users,
                logout = stubs.logout,
                passkey = stubs.passkey,
                sessionsService = stubs.sessions,
                password = stubs.password,
                configuration = stubs.configuration,
              ),
            )
            response <- client.batched(build(token))
            text <- response.body.asString
          yield (response.status, text)
        suite("a write that the repository refuses after the first check")(
          writes.flatMap((name, build, refuse) =>
            List(
              test(s"$name is 409 user_leaving") {
                answer(build, refuse, DepartureRefusal.Leaving).map((status, text) =>
                  assertTrue(status == Status.Conflict, text == """{"error":"user_leaving"}"""),
                )
              },
              test(s"$name is 409 user_moved for a user who has moved") {
                answer(build, refuse, DepartureRefusal.Moved("kz-2")).map((status, text) =>
                  assertTrue(status == Status.Conflict, text == """{"error":"user_moved"}"""),
                )
              },
            ),
          )*,
        )
      },
      test("the reports of the audit log are not refused: the log stays in the cell the user left") {
        for
          client <- ZIO.service[Client]
          tracing <- NoopTracing.layer.build
          token <- validToken(secretKey)
          reports = stub[AuditReportService]
          _ <- reports.events.succeedsWith(
            AuditReportService.EventsPage(events = Nil, nextCursor = None, retentionFrom = Instant.parse("2026-01-01T00:00:00Z")),
          )
          _ <- TestClient.addRoutes(
            Observability.handleErrors(
              UserController.routes.provideEnvironment(
                ZEnvironment(userRepo) ++ ZEnvironment(config) ++ ZEnvironment[UserService](stub[UserService]) ++ administration() ++
                  ZEnvironment(logoutService) ++ ZEnvironment(sessionService) ++
                  ZEnvironment(noopThrottle) ++ ZEnvironment(noopPasskeyRepo) ++ ZEnvironment(noopPasswordSvc) ++
                  ZEnvironment[AuditEvents](audit) ++ ZEnvironment[AuditReportService](reports) ++ ZEnvironment(noopConfiguration) ++
                  ZEnvironment(noopRevocation) ++
                  ZEnvironment[ClientAssertionRepository](handedSessions) ++ ZEnvironment[UserDepartures](new UserDepartures:
                    override def refuse(userId: UserId) = ZIO.fail(DepartureRefusal.Leaving)
                    override def refuseToken(
                        token: versola.util.MAC.Of[versola.oauth.model.RefreshToken],
                        clientId: versola.oauth.client.model.ClientId,
                    ) = ZIO.fail(DepartureRefusal.Leaving)
                    override def refuseSession(id: MAC.Of[SessionId]) =
                      ZIO.fail(DepartureRefusal.Leaving)
                    override def refuseSessionOf(publicId: PublicSessionId) =
                      ZIO.fail(DepartureRefusal.Leaving)) ++ tracing,
              ),
            ),
          )
          response <- client.batched(
            Request.get(URL.decode(s"/users/audit-events?id=${passkeyUserId}").toOption.get).addHeader(Header.Authorization.Bearer(token)),
          )
        yield assertTrue(response.status != Status.Conflict, reports.events.calls.size == 1)
      },
      test("a user who is not leaving is served as before: the guard asks about the user the call names and says nothing") {
        for
          client <- ZIO.service[Client]
          tracing <- NoopTracing.layer.build
          token <- validToken(secretKey)
          users = stub[UserRepository]
          _ <- users.find.succeedsWith(None)
          _ <- TestClient.addRoutes(routes(tracing, users = users))
          response <- client.batched(
            Request.get(URL.decode(s"/users/claims?id=${passkeyUserId}").toOption.get).addHeader(Header.Authorization.Bearer(token)),
          )
        yield assertTrue(response.status == Status.NoContent, users.find.calls == List(passkeyUserId))
      },
    ),
    test("PUT /users without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request.put(URL.empty / "users", Body.fromString("{}")))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("PUT /users with token signed by wrong key returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(wrongKey)
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(
          Request.put(URL.empty / "users", Body.fromString("{}"))
            .addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("PUT /users with valid Bearer token returns 204") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- userRepo.upsert.succeedsWith(IdentifiersChanged.none)
        _ <- TestClient.addRoutes(routes(tracing))
        body =
          """{"id":"00000000-0000-0000-0000-000000000001","version":"00000000-0000-0000-0000-000000000001","email":null,"phone":null,"login":null}"""
        resp <- client.batched(
          Request.put(URL.empty / "users", Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
      yield assertTrue(resp.status == Status.NoContent)
    },
    test("DELETE /users without Authorization returns 401 and purges nothing") {
      val repo = stub[UserRepository]
      val logout = stub[LogoutService]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing, users = repo, logout = logout))
        resp <- client.batched(
          Request(method = Method.DELETE, url = (URL.empty / "users").addQueryParam("id", passkeyUserId.toString)),
        )
      yield assertTrue(
        resp.status == Status.Unauthorized,
        repo.delete.calls.isEmpty,
        logout.invalidateAllSessions.calls.isEmpty,
      )
    },
    test("DELETE /users with a token signed by the wrong key returns 401 and purges nothing") {
      val repo = stub[UserRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(wrongKey)
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        resp <- client.batched(
          Request(method = Method.DELETE, url = (URL.empty / "users").addQueryParam("id", passkeyUserId.toString))
            .addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.Unauthorized, repo.delete.calls.isEmpty)
    },
    test("DELETE /users with valid Bearer token logs the user out everywhere, then purges the account") {
      val repo = stub[UserRepository]
      val logout = stub[LogoutService]
      for
        order <- Ref.make(List.empty[String])
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.invalidateAllSessions.returnsZIO((_, _) => order.update(_ :+ "logout"))
        _ <- repo.delete.returnsZIO(_ => order.update(_ :+ "purge"))
        _ <- TestClient.addRoutes(routes(tracing, users = repo, logout = logout))
        resp <- client.batched(
          Request(method = Method.DELETE, url = (URL.empty / "users").addQueryParam("id", passkeyUserId.toString))
            .addHeader(Header.Authorization.Bearer(token)),
        )
        seen <- order.get
      yield assertTrue(
        resp.status == Status.NoContent,
        seen == List("logout", "purge"),
        logout.invalidateAllSessions.calls == List((passkeyUserId, RevocationCause.UserDeleted)),
        repo.delete.calls == List(passkeyUserId),
      ).label("the relying parties are told while the sessions are still there to be read")
    },
    test("DELETE /users without an id is refused before anything is purged") {
      val repo = stub[UserRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        resp <- client.batched(
          Request(method = Method.DELETE, url = URL.empty / "users").addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.BadRequest, repo.delete.calls.isEmpty)
    },
    test("PATCH /users/roles without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request(method = Method.PATCH, url = URL.empty / "users" / "roles", body = Body.fromString("{}")))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("PATCH /users/roles with valid Bearer token returns 204") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        repo = stub[UserRepository]
        configuration <- configured()
        _ <- repo.updateRoles.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing, users = repo, configuration = configuration))
        body = """{"userId":"00000000-0000-0000-0000-000000000001","tenantId":"t1","add":["r1"],"remove":[]}"""
        resp <- client.batched(
          Request(method = Method.PATCH, url = URL.empty / "users" / "roles", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
      yield assertTrue(resp.status == Status.NoContent)
    },
    test("PATCH /users/roles asks the repository to record a removal as roles_changed, bounded by the widest client TTL") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        repo = stub[UserRepository]
        configuration <- configured()
        _ <- repo.updateRoles.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing, users = repo, configuration = configuration))
        body = """{"userId":"00000000-0000-0000-0000-000000000001","tenantId":"t1","add":["r2"],"remove":["r1"]}"""
        resp <- client.batched(
          Request(method = Method.PATCH, url = URL.empty / "users" / "roles", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
      yield assertTrue(
        resp.status == Status.NoContent,
        repo.updateRoles.calls == List(
          (
            UserId(UUID.fromString("00000000-0000-0000-0000-000000000001")),
            TenantId("t1"),
            Set(RoleId("r2")),
            Set(RoleId("r1")),
            RevocationTerms(cause = RevocationCause.RolesChanged, ttl = widest, tenantId = None, ttlByClient = ttls),
          ),
        ),
      )
    },
    test("PATCH /users/roles with a wrong token changes no role and records nothing") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(wrongKey)
        repo = stub[UserRepository]
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        body = """{"userId":"00000000-0000-0000-0000-000000000001","tenantId":"t1","add":[],"remove":["r1"]}"""
        resp <- client.batched(
          Request(method = Method.PATCH, url = URL.empty / "users" / "roles", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
      yield assertTrue(resp.status == Status.Unauthorized, repo.updateRoles.calls.isEmpty)
    },
    test("PATCH /users/claims without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request(method = Method.PATCH, url = URL.empty / "users" / "claims", body = Body.fromString("{}")))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("PATCH /users/claims with valid Bearer token patches claims and returns 204") {
      val repo = stub[UserRepository]
      val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.patchClaims.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        body = """{"id":"00000000-0000-0000-0000-000000000001","claims":{"name":"John"}}"""
        resp <- client.batched(
          Request(method = Method.PATCH, url = URL.empty / "users" / "claims", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
        calls = repo.patchClaims.calls
      yield assertTrue(
        resp.status == Status.NoContent,
        calls.size == 1,
        calls.head._1 == userId,
        calls.head._2 == Json.Obj("name" -> Json.Str("John")),
      )
    },
    test("GET /users/claims without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request.get(URL.empty / "users" / "claims"))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("GET /users/claims with valid token returns the user's claims") {
      val repo = stub[UserRepository]
      val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
      val record = UserRecord.empty(userId).copy(claims = Json.Obj("name" -> Json.Str("John")), phone = Some(Phone("+15551234567")))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.find.succeedsWith(Some(record))
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        resp <- client.batched(
          Request.get((URL.empty / "users" / "claims").addQueryParam("id", userId.toString))
            .addHeader(Header.Authorization.Bearer(token)),
        )
        body <- resp.body.asString
        decoded <- ZIO.fromEither(body.fromJson[UserClaimsResponse]).mapError(new RuntimeException(_))
      yield assertTrue(
        resp.status == Status.Ok,
        decoded.claims == Json.Obj("name" -> Json.Str("John")),
        // versolauth/versola#1041: central keeps only the MACs, so the identifiers are read here.
        decoded.phone.contains(Phone("+15551234567")),
        decoded.email.isEmpty,
        decoded.login.isEmpty,
      )
    },
    test("PATCH /users without Authorization returns 401 and changes nothing") {
      val repo = stub[UserRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        resp <- client.batched(Request(method = Method.PATCH, url = URL.empty / "users", body = Body.fromString("{}")))
      yield assertTrue(resp.status == Status.Unauthorized, repo.patch.calls.isEmpty)
    },
    test("PATCH /users changes the identifiers named: an absent one is kept, null removes, a value replaces") {
      val repo = stub[UserRepository]
      val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
      val version = UUID.fromString("00000000-0000-0000-0000-000000000002")
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.patch.succeedsWith(Some(IdentifiersChanged.none))
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        body = s"""{"id":"$userId","version":"$version","email":null,"phone":"+15551234567"}"""
        resp <- client.batched(
          Request(method = Method.PATCH, url = URL.empty / "users", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
      yield assertTrue(
        resp.status == Status.NoContent,
        repo.patch.calls == List((userId, version, Some(Patch.Deleted), Some(Patch.Modified(Phone("+15551234567"))), None)),
      )
    },
    test("PATCH /users for a user this auth does not have is 404 and creates nothing") {
      val repo = stub[UserRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.patch.succeedsWith(None)
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        body = """{"id":"00000000-0000-0000-0000-000000000009","version":"00000000-0000-0000-0000-000000000002","phone":"+15551234567"}"""
        resp <- client.batched(
          Request(method = Method.PATCH, url = URL.empty / "users", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
      yield assertTrue(resp.status == Status.NotFound, repo.upsert.calls.isEmpty)
    },
    test("GET /users/claims returns 204 when the user is not found") {
      val repo = stub[UserRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.find.succeedsWith(None)
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        resp <- client.batched(
          Request.get((URL.empty / "users" / "claims").addQueryParam("id", "00000000-0000-0000-0000-000000000009"))
            .addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.NoContent)
    },
    test("GET /users/roles without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request.get(URL.empty / "users" / "roles"))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("GET /users/roles with valid token returns the user's roles for the tenant") {
      val repo = stub[UserRepository]
      val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.findRolesByUserAndTenant.succeedsWith(List(RoleId("admin"), RoleId("viewer")))
        _ <- TestClient.addRoutes(routes(tracing, users = repo))
        resp <- client.batched(
          Request.get(
            (URL.empty / "users" / "roles")
              .addQueryParam("id", userId.toString)
              .addQueryParam("tenantId", "t1"),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
        body <- resp.body.asString
        decoded <- ZIO.fromEither(body.fromJson[UserRolesResponse]).mapError(new RuntimeException(_))
        calls = repo.findRolesByUserAndTenant.calls
      yield assertTrue(
        resp.status == Status.Ok,
        decoded.roles == List(RoleId("admin"), RoleId("viewer")),
        calls.size == 1,
        calls.head._1 == userId,
        calls.head._2 == TenantId("t1"),
      )
    },
    test("GET /users/sessions without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request.get(URL.empty / "users" / "sessions"))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("GET /users/sessions with valid token returns session list") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- sessionService.listByUser.succeedsWith(Nil)
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(
          Request.get((URL.empty / "users" / "sessions").addQueryParam("id", "f077fb08-9935-4a6d-8643-bf97c073bf0f"))
            .addHeader(Header.Authorization.Bearer(token)),
        )
        body <- resp.body.asString
      yield assertTrue(
        resp.status == Status.Ok,
        body == """{"sessions":[]}""",
      )
    },
    test("GET /users/sessions carries the session's expiry, idle expiry and user agent record") {
      val sessions = stub[SessionService]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- sessions.listByUser.succeedsWith(List(
          liveSession,
          liveSession.copy(publicId = PublicSessionId("b3Ro"), idleExpiresAt = None, userAgent = None),
        ))
        _ <- TestClient.addRoutes(routes(tracing, sessionsService = sessions))
        resp <- client.batched(
          Request.get((URL.empty / "users" / "sessions").addQueryParam("id", "f077fb08-9935-4a6d-8643-bf97c073bf0f"))
            .addHeader(Header.Authorization.Bearer(token)),
        )
        body <- resp.body.asString
        listed = sessionJson(body).get("sessions").flatMap(_.asArray).toList.flatMap(_.toList).flatMap(_.asObject)
      yield assertTrue(
        resp.status == Status.Ok,
        listed.size == 2,
        listed.head.get("publicId").contains(Json.Str("c2lk")),
        listed.head.get("expiresAt").contains(Json.Str("2026-01-09T10:00:00Z")),
        listed.head.get("idleExpiresAt").contains(Json.Str("2026-01-02T11:00:00Z")),
        listed.head.get("userAgent").flatMap(_.asObject).flatMap(_.get("id")).contains(Json.Str(agentId.toString)),
        listed.head.get("userAgent").flatMap(_.asObject).flatMap(_.get("userAgent")).contains(Json.Str("Mozilla/5.0 (Macintosh) Chrome/130.0")),
        listed.head.get("userAgent").flatMap(_.asObject).flatMap(_.get("expiresAt")).contains(Json.Str("2026-07-01T10:00:00Z")),
        listed.head.get("platform").contains(Json.Str("desktop")),
        // A session with no idle window has no idleExpiresAt at all, and the old fields are untouched.
        listed(1).get("idleExpiresAt").isEmpty,
        listed(1).get("userAgent").isEmpty,
      )
    },
    test("GET /users/user-agents without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request.get(URL.empty / "users" / "user-agents"))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("GET /users/user-agents lists a signed-in device with its session and a signed-out one with session null") {
      val sessions = stub[SessionService]
      val signedOutId = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000a2"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- sessions.listDevicesByUser.succeedsWith(
          List(
            UserDevice(Some(agentRecord), Some(liveSession), Nil),
            UserDevice(Some(agentRecord.copy(id = signedOutId, userAgent = None)), None, List(PublicSessionId("old-1"))),
          ),
        )
        _ <- TestClient.addRoutes(routes(tracing, sessionsService = sessions))
        userId = "f077fb08-9935-4a6d-8643-bf97c073bf0f"
        resp <- client.batched(
          Request.get((URL.empty / "users" / "user-agents").addQueryParam("id", userId)).addHeader(Header.Authorization.Bearer(token)),
        )
        body <- resp.body.asString
        devices = sessionJson(body).get("devices").flatMap(_.asArray).toList.flatMap(_.toList).flatMap(_.asObject)
      yield assertTrue(
        resp.status == Status.Ok,
        sessions.listDevicesByUser.calls == List(UserId(UUID.fromString(userId))),
        devices.size == 2,
        devices.head.get("session").flatMap(_.asObject).flatMap(_.get("publicId")).contains(Json.Str("c2lk")),
        devices.head.get("userAgent").flatMap(_.asObject).flatMap(_.get("browser")).contains(Json.Str("Chrome")),
        devices.head.get("endedSessionIds").contains(Json.Arr()),
        // `session` is present and null, not omitted: a signed-out device is a fact the caller reads.
        devices(1).get("session").contains(Json.Null),
        devices(1).get("endedSessionIds").contains(Json.Arr(Json.Str("old-1"))),
        devices(1).get("userAgent").flatMap(_.asObject).flatMap(_.get("userAgent")).isEmpty,
      )
    },
    test("DELETE /users/user-agents without Authorization returns 401") {
      val logout = stub[LogoutService]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(Request(method = Method.DELETE, url = URL.empty / "users" / "user-agents"))
      yield assertTrue(resp.status == Status.Unauthorized, logout.forgetUserAgent.calls.isEmpty)
    },
    test("DELETE /users/user-agents forgets the user agent of the user and answers 204") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.forgetUserAgent.succeedsWith(true)
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "user-agents").addQueryParam("userId", testUserId.toString).addQueryParam("userAgentId", agentId.toString),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.NoContent, logout.forgetUserAgent.calls == List((testUserId, agentId)))
    },
    test("DELETE /users/user-agents with a user agent that is not the user's answers 404") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.forgetUserAgent.succeedsWith(false)
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "user-agents").addQueryParam("userId", testUserId.toString).addQueryParam("userAgentId", agentId.toString),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.NotFound)
    },
    test("DELETE /users/user-agents without a userAgentId is a bad request and forgets nothing") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "user-agents").addQueryParam("userId", testUserId.toString),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.BadRequest, logout.forgetUserAgent.calls.isEmpty)
    },
    test("DELETE /users/sessions without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request(method = Method.DELETE, url = URL.empty / "users" / "sessions"))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("DELETE /users/sessions with a sessionId ends that session of the user and answers 204") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.invalidateSession.succeedsWith(true)
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "sessions").addQueryParam("userId", testUserId.toString).addQueryParam("sessionId", "c2lk"),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(
        resp.status == Status.NoContent,
        logout.invalidateSession.calls == List((PublicSessionId("c2lk"), testUserId, RevocationCause.AdminRevoked)),
        logout.invalidateAllSessions.calls.isEmpty,
      )
    },
    // versolauth/versola#1048: central ends the session a sign-in handed to another cell replaced.
    test("DELETE /users/sessions with cause=superseded ends, as superseded, a session this cell handed a sign-in over from") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.invalidateSession.succeedsWith(true)
        _ <- handedSessions.recordIfAbsent(
          clientId = CellHandoff.HandedSessions,
          jti = CellHandoff.handedSessionKey(testUserId, PublicSessionId("c2lk")),
          expiresAt = Instant.EPOCH,
        )
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(supersededRequest(testUserId, "c2lk").addHeader(Header.Authorization.Bearer(token)))
      yield assertTrue(
        resp.status == Status.NoContent,
        logout.invalidateSession.calls == List((PublicSessionId("c2lk"), testUserId, RevocationCause.Superseded)),
      )
    },
    // Without the record, a cell could have any session of any user ended by naming it to central.
    test("DELETE /users/sessions with cause=superseded is 404 and ends nothing for a session this cell did not hand over") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf10"))
      val another = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf11"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.invalidateSession.succeedsWith(true)
        // handed over: this session of another user, and another session of this user
        _ <-
          handedSessions.recordIfAbsent(CellHandoff.HandedSessions, CellHandoff.handedSessionKey(another, PublicSessionId("bm9uZQ")), Instant.EPOCH)
        _ <- handedSessions.recordIfAbsent(
          CellHandoff.HandedSessions,
          CellHandoff.handedSessionKey(testUserId, PublicSessionId("b3RoZXI")),
          Instant.EPOCH,
        )
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(supersededRequest(testUserId, "bm9uZQ").addHeader(Header.Authorization.Bearer(token)))
      yield assertTrue(resp.status == Status.NotFound, logout.invalidateSession.calls.isEmpty)
    },
    // The record is what lets a cell be told to end a session: when it cannot be read, nothing is known, and nothing is ended (not a 404, which says the
    // session is not this cell's to end, and not a 204, which says it was).
    test("DELETE /users/sessions with cause=superseded fails, and ends nothing, when the record of the handed-over sessions cannot be read") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf12"))
      val unreadable = new ClientAssertionRepository:
        override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant) = ZIO.fail(RuntimeException("no connection"))
        override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant) = ZIO.fail(RuntimeException("no connection"))
        override def isRecorded(clientId: String, jti: String) = ZIO.fail(RuntimeException("no connection"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.invalidateSession.succeedsWith(true)
        _ <- TestClient.addRoutes(routes(tracing, logout = logout, handed = unreadable))
        resp <- client.batched(supersededRequest(testUserId, "c2lk").addHeader(Header.Authorization.Bearer(token)))
      yield assertTrue(
        resp.status == Status.InternalServerError,
        logout.invalidateSession.calls.isEmpty,
        logout.invalidateAllSessions.calls.isEmpty,
      )
    },
    test("DELETE /users/sessions with a cause other than superseded ends the session as an administrator's action") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.invalidateSession.succeedsWith(true)
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "sessions")
              .addQueryParam("userId", testUserId.toString)
              .addQueryParam("sessionId", "c2lk")
              .addQueryParam("cause", "anything-else"),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(
        resp.status == Status.NoContent,
        logout.invalidateSession.calls == List((PublicSessionId("c2lk"), testUserId, RevocationCause.AdminRevoked)),
      )
    },
    test("DELETE /users/sessions with a sessionId that is not the user's answers 404") {
      val logout = stub[LogoutService]
      val testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- logout.invalidateSession.succeedsWith(false)
        _ <- TestClient.addRoutes(routes(tracing, logout = logout))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "sessions").addQueryParam("userId", testUserId.toString).addQueryParam("sessionId", "c2lk"),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.NotFound, logout.invalidateAllSessions.calls.isEmpty)
    },
    test("DELETE /users/refresh-tokens without Authorization returns 401") {
      val sessions = stub[SessionService]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing, sessionsService = sessions))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "refresh-tokens").addQueryParam("userId", passkeyUserId.toString).addQueryParam("clientId", "app"),
          ),
        )
      yield assertTrue(resp.status == Status.Unauthorized, sessions.revokeRefreshTokensByUserAndClient.calls.isEmpty)
    },
    test("DELETE /users/refresh-tokens with valid token revokes the client's refresh tokens for the user") {
      val sessions = stub[SessionService]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- sessions.revokeRefreshTokensByUserAndClient.succeedsWith(List(RefreshTokenFamilyId("fam-1"), RefreshTokenFamilyId("fam-2")))
        configuration <- configured(Some(appClient))
        revocation = stub[AccessTokenRevocationService]
        _ <- revocation.announceFamily.succeedsWith(())
        now <- Clock.instant
        _ <- TestClient.addRoutes(routes(tracing, sessionsService = sessions, configuration = configuration, revocation = revocation))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "refresh-tokens").addQueryParam("userId", passkeyUserId.toString).addQueryParam("clientId", "app"),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(
        resp.status == Status.NoContent,
        sessions.revokeRefreshTokensByUserAndClient.calls == List((passkeyUserId, ClientId("app"))),
        // Every family that was ended is announced to the client's back channel, bounded by that client's own TTL.
        revocation.announceFamily.calls.map(call => (call._1.id, call._2, call._3, call._4)) == List(
          (ClientId("app"), RefreshTokenFamilyId("fam-1"), passkeyUserId.toString, now.plus(appClient.accessTokenTtl)),
          (ClientId("app"), RefreshTokenFamilyId("fam-2"), passkeyUserId.toString, now.plus(appClient.accessTokenTtl)),
        ),
      )
    },
    test("DELETE /users/refresh-tokens announces nothing when the client held no live token for the user") {
      val sessions = stub[SessionService]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- sessions.revokeRefreshTokensByUserAndClient.succeedsWith(Nil)
        configuration <- configured(Some(appClient))
        revocation = stub[AccessTokenRevocationService]
        _ <- TestClient.addRoutes(routes(tracing, sessionsService = sessions, configuration = configuration, revocation = revocation))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "refresh-tokens").addQueryParam("userId", passkeyUserId.toString).addQueryParam("clientId", "app"),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(resp.status == Status.NoContent, revocation.announceFamily.calls.isEmpty)
    },
    test("DELETE /users/refresh-tokens ends the grants of a client the deployment no longer knows, and has no back channel to tell") {
      val sessions = stub[SessionService]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- sessions.revokeRefreshTokensByUserAndClient.succeedsWith(List(RefreshTokenFamilyId("fam-1")))
        configuration <- configured(None)
        revocation = stub[AccessTokenRevocationService]
        _ <- TestClient.addRoutes(routes(tracing, sessionsService = sessions, configuration = configuration, revocation = revocation))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "refresh-tokens").addQueryParam("userId", passkeyUserId.toString).addQueryParam("clientId", "gone"),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
      yield assertTrue(
        resp.status == Status.NoContent,
        sessions.revokeRefreshTokensByUserAndClient.calls.size == 1,
        revocation.announceFamily.calls.isEmpty,
      )
    },
    test("DELETE /users/sessions with valid token returns 204 and invalidates all of the user's sessions") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        testUserId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
        _ <- logoutService.invalidateAllSessions.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(
          Request(
            method = Method.DELETE,
            url = (URL.empty / "users" / "sessions").addQueryParam("userId", testUserId.toString),
          ).addHeader(Header.Authorization.Bearer(token)),
        )
        invalidatedSessions = logoutService.invalidateAllSessions.calls.map(_._1).toSet
      yield assertTrue(
        resp.status == Status.NoContent,
        invalidatedSessions == Set(testUserId),
      )
    },
    test("POST /users/limits/reset without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request(method = Method.POST, url = URL.empty / "users" / "limits" / "reset", body = Body.fromString("{}")))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("POST /users/limits/reset clears throttle for userId, email and phone") {
      val throttle = stub[ChallengeThrottleRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- throttle.deleteAllForSubject.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing, throttle = throttle))
        body = """{"userId":"00000000-0000-0000-0000-000000000001","tenantId":"t1","email":"john@doe.com","phone":"+1234567890"}"""
        resp <- client.batched(
          Request(method = Method.POST, url = URL.empty / "users" / "limits" / "reset", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
        subjects = throttle.deleteAllForSubject.calls.map(_._2).toSet
      yield assertTrue(
        resp.status == Status.NoContent,
        subjects == Set("00000000-0000-0000-0000-000000000001", "john@doe.com", "+1234567890"),
      )
    },
    test("GET /users/passkeys without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request.get(URL.empty / "users" / "passkeys"))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("GET /users/passkeys with valid Bearer token returns the user's passkeys") {
      val repo = stub[PasskeyRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.listByUser.succeedsWith(Vector(passkeyRecord))
        _ <- TestClient.addRoutes(routes(tracing, passkey = repo))
        resp <- client.batched(
          Request.get((URL.empty / "users" / "passkeys").addQueryParam("id", passkeyUserId.toString))
            .addHeader(Header.Authorization.Bearer(token)),
        )
        body <- resp.body.asString
        decoded <- ZIO.fromEither(body.fromJson[ListPasskeysResponse]).mapError(new RuntimeException(_))
      yield assertTrue(
        resp.status == Status.Ok,
        decoded.passkeys.size == 1,
        decoded.passkeys.head.name.contains("My Phone"),
        Base64.urlEncode(decoded.passkeys.head.id) == Base64.urlEncode(credentialId),
      )
    },
    test("PATCH /users/passkeys without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request(method = Method.PATCH, url = URL.empty / "users" / "passkeys", body = Body.fromString("{}")))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("PATCH /users/passkeys with valid Bearer token renames the passkey") {
      val repo = stub[PasskeyRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.rename.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing, passkey = repo))
        payload = RenamePasskeyPayload(passkeyUserId, credentialId, Some(PasskeyName("New Name"))).toJson
        resp <- client.batched(
          Request(method = Method.PATCH, url = URL.empty / "users" / "passkeys", body = Body.fromString(payload))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
        calls = repo.rename.calls
      yield assertTrue(
        resp.status == Status.NoContent,
        calls.size == 1,
        calls.head._2 == passkeyUserId,
        calls.head._3.contains("New Name"),
        Base64.urlEncode(calls.head._1) == Base64.urlEncode(credentialId),
      )
    },
    test("DELETE /users/passkeys without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(Request(method = Method.DELETE, url = URL.empty / "users" / "passkeys"))
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("DELETE /users/passkeys with valid Bearer token deletes the passkey") {
      val repo = stub[PasskeyRepository]
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- repo.deleteByUser.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing, passkey = repo))
        url = (URL.empty / "users" / "passkeys")
          .addQueryParam("id", passkeyUserId.toString)
          .addQueryParam("credentialId", Base64.urlEncode(credentialId))
        resp <- client.batched(
          Request(method = Method.DELETE, url = url).addHeader(Header.Authorization.Bearer(token)),
        )
        calls = repo.deleteByUser.calls
      yield assertTrue(
        resp.status == Status.NoContent,
        calls.size == 1,
        calls.head._2 == passkeyUserId,
        Base64.urlEncode(calls.head._1) == Base64.urlEncode(credentialId),
      )
    },
    test("POST /users/password/reset without Authorization returns 401") {
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        _ <- TestClient.addRoutes(routes(tracing))
        resp <- client.batched(
          Request(method = Method.POST, url = URL.empty / "users" / "password" / "reset", body = Body.fromString("{}")),
        )
      yield assertTrue(resp.status == Status.Unauthorized)
    },
    test("POST /users/password/reset with valid token calls resetPassword and returns 204") {
      val passwordSvc = stub[PasswordService]
      val targetUserId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000002"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- passwordSvc.resetPassword.succeedsWith(PasswordReset(password = None, endedSessions = Nil))
        _ <- logoutService.announceEnded.succeedsWith(())
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            UserController.routes
              .provideEnvironment(
                ZEnvironment(userRepo) ++ ZEnvironment(config) ++ ZEnvironment[UserService](stub[UserService]) ++ administration(password =
                  passwordSvc,
                ) ++
                  ZEnvironment(logoutService) ++
                  ZEnvironment(noopThrottle) ++ ZEnvironment(noopPasskeyRepo) ++
                  ZEnvironment(sessionService) ++
                  ZEnvironment(passwordSvc) ++ ZEnvironment[AuditEvents](audit) ++ ZEnvironment[AuditReportService](
                    stub[AuditReportService],
                  ) ++ ZEnvironment(noopConfiguration) ++ ZEnvironment(noopRevocation) ++ ZEnvironment[ClientAssertionRepository](
                    handedSessions,
                  ) ++ ZEnvironment[UserDepartures](UserDepartures.none) ++ tracing,
              ),
          ),
        )
        body = s"""{"userId":"${targetUserId}","expiresInSeconds":null,"channel":"email"}"""
        resp <- client.batched(
          Request(method = Method.POST, url = URL.empty / "users" / "password" / "reset", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
        calls = passwordSvc.resetPassword.calls
      yield assertTrue(
        resp.status == Status.NoContent,
        calls.size == 1,
        calls.head._1 == targetUserId,
        calls.head._2 == None,
        calls.head._3.contains(versola.oauth.challenge.password.model.DeliveryChannel.email),
      )
    },
    test("POST /users/password/reset without channel sends None") {
      val passwordSvc = stub[PasswordService]
      val targetUserId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000003"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- passwordSvc.resetPassword.succeedsWith(PasswordReset(password = None, endedSessions = Nil))
        _ <- logoutService.announceEnded.succeedsWith(())
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            UserController.routes
              .provideEnvironment(
                ZEnvironment(userRepo) ++ ZEnvironment(config) ++ ZEnvironment[UserService](stub[UserService]) ++ administration(password =
                  passwordSvc,
                ) ++
                  ZEnvironment(logoutService) ++
                  ZEnvironment(noopThrottle) ++ ZEnvironment(noopPasskeyRepo) ++
                  ZEnvironment(sessionService) ++
                  ZEnvironment(passwordSvc) ++ ZEnvironment[AuditEvents](audit) ++ ZEnvironment[AuditReportService](
                    stub[AuditReportService],
                  ) ++ ZEnvironment(noopConfiguration) ++ ZEnvironment(noopRevocation) ++ ZEnvironment[ClientAssertionRepository](
                    handedSessions,
                  ) ++ ZEnvironment[UserDepartures](UserDepartures.none) ++ tracing,
              ),
          ),
        )
        body = s"""{"userId":"${targetUserId}","expiresInSeconds":3600,"channel":null}"""
        resp <- client.batched(
          Request(method = Method.POST, url = URL.empty / "users" / "password" / "reset", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
        calls = passwordSvc.resetPassword.calls
      yield assertTrue(
        resp.status == Status.NoContent,
        calls.size == 1,
        calls.head._2 == Some(3600L),
        calls.head._3 == None,
      )
    },
    test("POST /users/password/reset refuses a lifetime outside one hour to seven days and does not reset") {
      val passwordSvc = stub[PasswordService]
      val targetUserId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000005"))
      val outOfRange = List("0", "-43200", "3599", "604801", "9223372036854775807")
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- passwordSvc.resetPassword.succeedsWith(PasswordReset(password = None, endedSessions = Nil))
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            UserController.routes
              .provideEnvironment(
                ZEnvironment(userRepo) ++ ZEnvironment(config) ++ ZEnvironment[UserService](stub[UserService]) ++ administration(password =
                  passwordSvc,
                ) ++
                  ZEnvironment(logoutService) ++
                  ZEnvironment(noopThrottle) ++ ZEnvironment(noopPasskeyRepo) ++
                  ZEnvironment(sessionService) ++
                  ZEnvironment(passwordSvc) ++ ZEnvironment[AuditEvents](audit) ++ ZEnvironment[AuditReportService](
                    stub[AuditReportService],
                  ) ++ ZEnvironment(noopConfiguration) ++ ZEnvironment(noopRevocation) ++ ZEnvironment[ClientAssertionRepository](
                    handedSessions,
                  ) ++ ZEnvironment[UserDepartures](UserDepartures.none) ++ tracing,
              ),
          ),
        )
        statuses <- ZIO.foreach(outOfRange): ttl =>
          val body = s"""{"userId":"${targetUserId}","expiresInSeconds":$ttl,"channel":"email"}"""
          client
            .batched(
              Request(method = Method.POST, url = URL.empty / "users" / "password" / "reset", body = Body.fromString(body))
                .addHeader(Header.Authorization.Bearer(token))
                .addHeader(Header.ContentType(MediaType.application.json)),
            )
            .map(_.status)
      yield assertTrue(
        statuses.forall(_ == Status.BadRequest),
        passwordSvc.resetPassword.calls.isEmpty,
      )
    },
    test("POST /users/password/reset returns 200 with the plaintext when the service reveals it") {
      val passwordSvc = stub[PasswordService]
      val targetUserId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000004"))
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        _ <- passwordSvc.resetPassword.succeedsWith(PasswordReset(password = Some(Password("Temp1234!")), endedSessions = Nil))
        _ <- logoutService.announceEnded.succeedsWith(())
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            UserController.routes
              .provideEnvironment(
                ZEnvironment(userRepo) ++ ZEnvironment(config) ++ ZEnvironment[UserService](stub[UserService]) ++ administration(password =
                  passwordSvc,
                ) ++
                  ZEnvironment(logoutService) ++
                  ZEnvironment(noopThrottle) ++ ZEnvironment(noopPasskeyRepo) ++
                  ZEnvironment(sessionService) ++
                  ZEnvironment(passwordSvc) ++ ZEnvironment[AuditEvents](audit) ++ ZEnvironment[AuditReportService](
                    stub[AuditReportService],
                  ) ++ ZEnvironment(noopConfiguration) ++ ZEnvironment(noopRevocation) ++ ZEnvironment[ClientAssertionRepository](
                    handedSessions,
                  ) ++ ZEnvironment[UserDepartures](UserDepartures.none) ++ tracing,
              ),
          ),
        )
        body = s"""{"userId":"${targetUserId}","expiresInSeconds":null,"channel":"show"}"""
        resp <- client.batched(
          Request(method = Method.POST, url = URL.empty / "users" / "password" / "reset", body = Body.fromString(body))
            .addHeader(Header.Authorization.Bearer(token))
            .addHeader(Header.ContentType(MediaType.application.json)),
        )
        respBody <- resp.body.asString
      yield assertTrue(
        resp.status == Status.Ok,
        respBody.contains("Temp1234!"),
        passwordSvc.resetPassword.calls.head._3
          .contains(versola.oauth.challenge.password.model.DeliveryChannel.show),
      )
    },
    test("POST /users/password/reset tells the relying parties of the sessions the reset ended, and nothing else ends them") {
      val passwordSvc = stub[PasswordService]
      val logout = stub[LogoutService]
      val targetUserId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000005"))
      val ended = SessionRecord(
        userId = targetUserId,
        clients = List(ClientEntry(ClientId("app"), Instant.parse("2026-01-02T10:00:00Z"))),
        userAgentId = agentId,
        createdAt = Instant.parse("2026-01-02T10:00:00Z"),
        amr = Map.empty,
        publicId = PublicSessionId("c2lk"),
        expiresAt = Instant.parse("2026-01-02T10:00:00Z"),
      )
      for
        client <- ZIO.service[Client]
        tracing <- NoopTracing.layer.build
        token <- validToken(secretKey)
        // The sessions end in the repository, with the temporary password; the controller only announces them.
        _ <- passwordSvc.resetPassword.succeedsWith(PasswordReset(password = None, endedSessions = List(ended)))
        _ <- logout.announceEnded.succeedsWith(())
        _ <- TestClient.addRoutes(routes(tracing, logout = logout, password = passwordSvc))
        resp <- client.batched(
          json(Method.POST, List("users", "password", "reset"), s"""{"userId":"$targetUserId","expiresInSeconds":null,"channel":"email"}""", token),
        )
      yield assertTrue(
        resp.status == Status.NoContent,
        logout.announceEnded.calls == List((List(ended), RevocationCause.PasswordChanged)),
        logout.invalidateAllSessions.calls.isEmpty,
      )
    },
    suite("audit log")(
      test("PATCH /users/claims records account.claims_updated with the names of the claims and never their values") {
        val repo = stub[UserRepository]
        for
          _ <- repo.patchClaims.succeedsWith(())
          (resp, drafts) <- audited(
            json(
              Method.PATCH,
              List("users", "claims"),
              """{"id":"00000000-0000-0000-0000-000000000001","claims":{"name":"John","email":"john@doe.com"}}""",
              _,
            ),
            users = repo,
          )
        yield assertTrue(
          resp.status == Status.NoContent,
          drafts.map(_.kind) == List(AuthAuditKinds.AccountClaimsUpdated),
          drafts.head.outcome == AuditOutcome.success,
          drafts.head.userId == Some(passkeyUserId.asInstanceOf[UUID]),
          drafts.head.target == Some(("user", passkeyUserId.toString)),
          // actor: None here: it is the administrator `authorizeInternal` noted in the request's context
          drafts.head.actor.isEmpty,
          drafts.head.details == AuthAuditDetails.ClaimsUpdated(List("email", "name")),
          !drafts.head.details.toJson.toString.contains("John"),
          !drafts.head.details.toJson.toString.contains("john@doe.com"),
        )
      },
      test("a claims patch that failed records nothing") {
        val repo = stub[UserRepository]
        for
          _ <- repo.patchClaims.failsWith(RuntimeException("db down"))
          (resp, drafts) <- audited(
            json(Method.PATCH, List("users", "claims"), """{"id":"00000000-0000-0000-0000-000000000001","claims":{"name":"John"}}""", _),
            users = repo,
          )
        yield assertTrue(resp.status == Status.InternalServerError, drafts.isEmpty)
      },
      test("DELETE /users records account.deleted as the effect of central's decision: the actor is the service") {
        val repo = stub[UserRepository]
        for
          _ <- repo.delete.succeedsWith(())
          _ <- logoutService.invalidateAllSessions.succeedsWith(())
          (resp, drafts) <- audited(
            token =>
              Request(method = Method.DELETE, url = (URL.empty / "users").addQueryParam("id", passkeyUserId.toString))
                .addHeader(Header.Authorization.Bearer(token)),
            users = repo,
          )
        yield assertTrue(
          resp.status == Status.NoContent,
          drafts.map(_.kind) == List(AuthAuditKinds.AccountDeleted),
          drafts.head.actor == Some((AuthActors.service, Some("central"))),
          drafts.head.userId == Some(passkeyUserId.asInstanceOf[UUID]),
        )
      },
      test("PATCH /users/roles records account.roles_updated with the roles asked for, as the service's effect") {
        val repo = stub[UserRepository]
        for
          _ <- repo.updateRoles.succeedsWith(())
          configuration <- configured()
          (resp, drafts) <- audited(
            json(
              Method.PATCH,
              List("users", "roles"),
              s"""{"userId":"$passkeyUserId","tenantId":"t1","add":["editor","viewer"],"remove":["guest"]}""",
              _,
            ),
            users = repo,
            configuration = configuration,
          )
        yield assertTrue(
          resp.status == Status.NoContent,
          drafts.map(_.kind) == List(AuthAuditKinds.AccountRolesUpdated),
          drafts.head.actor == Some((AuthActors.service, Some("central"))),
          drafts.head.details == AuthAuditDetails.RolesUpdated("t1", List("editor", "viewer"), List("guest")),
        )
      },
      test(
        "an administrator is named by actorId, in the body of a POST or PATCH and in the query of a DELETE; without it the actor is the central service",
      ) {
        val repo = stub[UserRepository]
        val sessions = stub[SessionService]
        val admin = "0192b3c0-0000-7000-8000-0000000000aa"
        val withBody = CapturingAuditEvents.shared()
        val withQuery = CapturingAuditEvents.shared()
        val without = CapturingAuditEvents.shared()
        for
          _ <- repo.patchClaims.succeedsWith(())
          _ <- sessions.revokeRefreshTokensByUserAndClient.succeedsWith(List(RefreshTokenFamilyId("fam-1")))
          configuration <- configured()
          claims = (actor: String) =>
            json(
              Method.PATCH,
              List("users", "claims"),
              s"""{"id":"$passkeyUserId","claims":{"name":"John"}$actor}""",
              _,
            )
          _ <- audited(claims(s""","actorId":"$admin""""), users = repo, events = Some(withBody))
          _ <- audited(claims(""), users = repo, events = Some(without))
          _ <- audited(
            token =>
              Request(
                method = Method.DELETE,
                url = (URL.empty / "users" / "refresh-tokens")
                  .addQueryParam("userId", passkeyUserId.toString)
                  .addQueryParam("clientId", "app")
                  .addQueryParam("actorId", admin),
              ).addHeader(Header.Authorization.Bearer(token)),
            sessions = sessions,
            events = Some(withQuery),
            configuration = configuration,
          )
          body <- withBody.actorsOfContext
          query <- withQuery.actorsOfContext
          none <- without.actorsOfContext
        yield assertTrue(
          body == List(Some((AuthActors.admin, Some(admin)))),
          query == List(Some((AuthActors.admin, Some(admin)))),
          none == List(Some((AuthActors.service, Some("central")))),
        )
      },
      test("a call without the service token is refused and records nothing") {
        for
          client <- ZIO.service[Client]
          tracing <- NoopTracing.layer.build
          capture = CapturingAuditEvents.shared()
          _ <- TestClient.addRoutes(routes(tracing, audit = capture))
          resp <- client.batched(Request(method = Method.PATCH, url = URL.empty / "users" / "claims", body = Body.fromString("{}")))
          drafts <- capture.recorded
        yield assertTrue(resp.status == Status.Unauthorized, drafts.isEmpty)
      },
      test("DELETE /users/refresh-tokens records token.revoked by an administrator with how many were live") {
        val sessions = stub[SessionService]
        for
          _ <- sessions.revokeRefreshTokensByUserAndClient.succeedsWith(List(RefreshTokenFamilyId("fam-1"), RefreshTokenFamilyId("fam-2")))
          configuration <- configured()
          (resp, drafts) <- audited(
            token =>
              Request(
                method = Method.DELETE,
                url = (URL.empty / "users" / "refresh-tokens").addQueryParam("userId", passkeyUserId.toString).addQueryParam("clientId", "app"),
              ).addHeader(Header.Authorization.Bearer(token)),
            sessions = sessions,
            configuration = configuration,
          )
        yield assertTrue(
          resp.status == Status.NoContent,
          drafts.map(_.kind) == List(AuthAuditKinds.TokenRevoked),
          drafts.head.details == AuthAuditDetails.TokenRevoked("refresh_token", None, None, "admin_revoked", Some(2)),
          drafts.head.userId == Some(passkeyUserId.asInstanceOf[UUID]),
        )
      },
      test("POST /users/limits/reset records account.limits_reset, and not the address or number whose limits were cleared") {
        val throttle = stub[ChallengeThrottleRepository]
        for
          _ <- throttle.deleteAllForSubject.succeedsWith(())
          (resp, drafts) <- audited(
            json(
              Method.POST,
              List("users", "limits", "reset"),
              """{"userId":"00000000-0000-0000-0000-000000000001","tenantId":"t1","email":"john@doe.com","phone":"+1234567890"}""",
              _,
            ),
            throttle = throttle,
          )
        yield assertTrue(
          resp.status == Status.NoContent,
          drafts.map(_.kind) == List(AuthAuditKinds.AccountLimitsReset),
          drafts.head.details == AuthAuditDetails.Account(via = "admin", detail = None),
          !drafts.head.details.toJson.toString.contains("john@doe.com"),
          !drafts.head.details.toJson.toString.contains("+1234567890"),
        )
      },
      test("DELETE /users/passkeys records account.passkey_removed with a prefix of the credential id") {
        val repo = stub[PasskeyRepository]
        for
          _ <- repo.deleteByUser.succeedsWith(())
          (resp, drafts) <- audited(
            token =>
              Request(
                method = Method.DELETE,
                url = (URL.empty / "users" / "passkeys")
                  .addQueryParam("id", passkeyUserId.toString)
                  .addQueryParam("credentialId", Base64.urlEncode(credentialId)),
              ).addHeader(Header.Authorization.Bearer(token)),
            passkey = repo,
          )
        yield assertTrue(
          resp.status == Status.NoContent,
          drafts.map(_.kind) == List(AuthAuditKinds.AccountPasskeyRemoved),
          drafts.head.details.toJson.toString.contains("credentialPrefix"),
          !drafts.head.details.toJson.toString.contains(Base64.urlEncode(credentialId)),
        )
      },
      test("POST /users/password/reset records account.password_reset with the channel and never the password") {
        val passwordSvc = stub[PasswordService]
        for
          _ <- passwordSvc.resetPassword.succeedsWith(PasswordReset(password = Some(Password("Temp1234!")), endedSessions = Nil))
          _ <- logoutService.announceEnded.succeedsWith(())
          (resp, drafts) <- audited(
            json(Method.POST, List("users", "password", "reset"), s"""{"userId":"$passkeyUserId","expiresInSeconds":null,"channel":"show"}""", _),
            password = passwordSvc,
          )
        yield assertTrue(
          drafts.map(_.kind) == List(AuthAuditKinds.AccountPasswordReset),
          drafts.head.details == AuthAuditDetails.Account(via = "admin", detail = Some("show")),
          !drafts.head.details.toJson.toString.contains("Temp1234!"),
        )
      },
      test("POST /users/password/set records account.password_set and never the password") {
        val passwordSvc = stub[PasswordService]
        for
          _ <- passwordSvc.setPassword.succeedsWith(Nil)
          configuration <- configured()
          (resp, drafts) <- audited(
            json(Method.POST, List("users", "password", "set"), s"""{"userId":"$passkeyUserId","password":"S3cret-Pass!"}""", _),
            password = passwordSvc,
            configuration = configuration,
          )
        yield assertTrue(
          resp.status == Status.NoContent,
          // The tokens issued before the change are refused, bounded by the widest client TTL; sessions are not ended.
          passwordSvc.setPassword.calls == List(
            (
              passkeyUserId,
              Password("S3cret-Pass!"),
              PasswordChangeEffect.RefuseEarlierTokens(RevocationTerms(
                cause = RevocationCause.PasswordChanged,
                ttl = widest,
                tenantId = None,
                ttlByClient = ttls,
              )),
            ),
          ),
          drafts.map(_.kind) == List(AuthAuditKinds.AccountPasswordSet),
          drafts.head.details == AuthAuditDetails.Account(via = "admin", detail = None),
          !drafts.head.details.toJson.toString.contains("S3cret-Pass!"),
        )
      },
      test("POST /users/password/set answers 409 password_reused for a password of the user's history, and records no change") {
        val passwordSvc = stub[PasswordService]
        for
          _ <- passwordSvc.setPassword.failsWith(PasswordReuseError(3))
          configuration <- configured()
          (resp, drafts) <- audited(
            json(Method.POST, List("users", "password", "set"), s"""{"userId":"$passkeyUserId","password":"S3cret-Pass!"}""", _),
            password = passwordSvc,
            configuration = configuration,
          )
          body <- resp.body.asString
        yield assertTrue(resp.status == Status.Conflict, body == """{"error":"password_reused"}""", drafts.isEmpty)
      },
      test("a full audit queue does not undo an administrator's action: the claims are patched and the answer is the normal one") {
        val repo = stub[UserRepository]
        for
          _ <- repo.patchClaims.succeedsWith(())
          (resp, drafts) <- audited(
            json(Method.PATCH, List("users", "claims"), """{"id":"00000000-0000-0000-0000-000000000001","claims":{"name":"John"}}""", _),
            users = repo,
            refusing = true,
          )
        yield assertTrue(resp.status == Status.NoContent, repo.patchClaims.calls.size == 1, drafts.isEmpty)
      },
      test("a full audit queue does not take the temporary password from the administrator who reset it") {
        val passwordSvc = stub[PasswordService]
        for
          _ <- passwordSvc.resetPassword.succeedsWith(PasswordReset(password = Some(Password("Temp1234!")), endedSessions = Nil))
          _ <- logoutService.announceEnded.succeedsWith(())
          (resp, drafts) <- audited(
            json(Method.POST, List("users", "password", "reset"), s"""{"userId":"$passkeyUserId","expiresInSeconds":null,"channel":"show"}""", _),
            password = passwordSvc,
            refusing = true,
          )
          text <- resp.body.asString
        yield assertTrue(resp.status == Status.Ok, text.contains("Temp1234!"), drafts.isEmpty)
      },
      test("PUT /users records account.updated with the names of the identifiers that changed, never their values, and only when something changed") {
        val changing = stub[UserRepository]
        val same = stub[UserRepository]
        def put(token: String) =
          json(
            Method.PUT,
            List("users"),
            s"""{"id":"$passkeyUserId","version":"00000000-0000-0000-0000-000000000009","email":"new@example.com","phone":"+12025550001","login":null}""",
            token,
          )
        for
          _ <- changing.upsert.succeedsWith(IdentifiersChanged(email = true, phone = false, login = true))
          _ <- same.upsert.succeedsWith(IdentifiersChanged.none)
          (resp, changed) <- audited(put, users = changing)
          (_, unchanged) <- audited(put, users = same)
        yield assertTrue(
          resp.status == Status.NoContent,
          changed.map(_.kind) == List(AuthAuditKinds.AccountUpdated),
          changed.head.details == AuthAuditDetails.AccountUpdated(List("email", "login")),
          changed.head.actor == Some((AuthActors.service, Some("central"))),
          !changed.head.details.toJson.toString.contains("example.com"),
          unchanged.isEmpty,
          // what changed is what the write itself answered: the account is not read before or after it
          changing.find.calls.isEmpty,
        )
      },
      test("PATCH /users records account.updated with what the change itself answered, and nothing for one that changed nothing or was ignored") {
        val changing = stub[UserRepository]
        val same = stub[UserRepository]
        def patch(token: String) =
          json(
            Method.PATCH,
            List("users"),
            s"""{"id":"$passkeyUserId","version":"00000000-0000-0000-0000-000000000009","phone":"+12025550002"}""",
            token,
          )
        for
          _ <- changing.patch.succeedsWith(Some(IdentifiersChanged(email = false, phone = true, login = false)))
          _ <- same.patch.succeedsWith(Some(IdentifiersChanged.none))
          (resp, changed) <- audited(patch, users = changing)
          (still, unchanged) <- audited(patch, users = same)
        yield assertTrue(
          resp.status == Status.NoContent,
          still.status == Status.NoContent,
          changed.map(_.kind) == List(AuthAuditKinds.AccountUpdated),
          changed.head.details == AuthAuditDetails.AccountUpdated(List("phone")),
          changed.head.actor == Some((AuthActors.service, Some("central"))),
          !changed.head.details.toJson.toString.contains("2025550002"),
          unchanged.isEmpty,
          changing.find.calls.isEmpty,
        )
      },
    ),
  ).provideSome[Scope](TestClient.layer) @@ TestAspect.silentLogging
