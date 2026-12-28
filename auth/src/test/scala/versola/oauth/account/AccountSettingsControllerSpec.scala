package versola.oauth.account

import org.scalamock.stubs.Stub
import versola.audit.{AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.TestEnvConfig
import versola.auth.model.{CredentialId, PasskeyName, PasskeyRecord}
import versola.oauth.challenge.passkey.{PasskeyCeremony, PasskeyRepository, WebAuthnError, WebAuthnService}
import versola.oauth.challenge.password.PasswordService
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, PasskeySettings}
import versola.oauth.conversation.ConversationRenderService
import versola.oauth.conversation.ConversationRenderService.StepView
import versola.oauth.model.RefreshToken
import versola.oauth.revocation.RevocationCause
import versola.oauth.session.SessionService
import versola.oauth.session.model.SessionId
import versola.oauth.session.model.{PublicSessionId, SessionUnderUserAgent}
import versola.user.UserRepository
import versola.user.model.{Login, UserId, UserRecord}
import versola.user.move.{DepartureRefusal, UserDepartures}
import versola.util.audit.{AuditDraft, AuditEvents}
import versola.util.http.{NoopTracing, Observability}
import versola.util.{Base64, Email, MAC, Phone, Secret, UnitSpecBase}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.time.Instant
import java.util.UUID

object AccountSettingsControllerSpec extends UnitSpecBase:

  private val userId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  private val otherUserId = UserId(UUID.fromString("a1b2c3d4-0000-4000-8000-000000000001"))
  private val clientId = ClientId("test-client-1")

  private val passwordRegex = "^.{8,}$"
  private val changePassword = Request.patch(
    URL.empty / "settings" / "password",
    Body.fromString("""{"currentPassword":"OldPass1!","newPassword":"NewPass1!"}"""),
  ).addHeader(Header.ContentType(MediaType.application.json))
  private def changePasswordWith(extra: String) = Request.patch(
    URL.empty / "settings" / "password",
    Body.fromString(s"""{"currentPassword":"OldPass1!","newPassword":"NewPass1!"$extra}"""),
  ).addHeader(Header.ContentType(MediaType.application.json))
  private val ownSessionId = PublicSessionId("session-of-the-caller")
  private val foreignSessionId = PublicSessionId("session-of-someone-else")

  private val ownSession = SessionUnderUserAgent(
    publicId = ownSessionId,
    clients = Nil,
    createdAt = Instant.EPOCH,
    platform = Some("desktop"),
    os = Some("Linux"),
    browser = Some("Firefox"),
    version = Some("140"),
    expiresAt = Instant.EPOCH,
    idleExpiresAt = None,
    userAgent = None,
  )

  private val namedUser = UserRecord.empty(userId).copy(
    email = Some(Email("alex@example.com")),
    phone = Some(Phone("+12025550123")),
    claims = Json.Obj("name" -> Json.Str(" Alex Morgan ")),
  )

  private val otherDeviceSession = ownSession.copy(publicId = PublicSessionId("session-on-another-device"))

  private val passkeyId = CredentialId(Array.fill(16)(3.toByte))

  private val passkey = PasskeyRecord(
    id = passkeyId,
    userId = userId,
    publicKey = Array.fill(16)(7.toByte),
    signatureCounter = 0,
    deviceType = versola.auth.model.CredentialDeviceType.MultiDevice,
    backedUp = true,
    backupEligible = true,
    transports = Nil,
    attestationObject = None,
    clientDataJson = None,
    aaguid = None,
    name = Some(PasskeyName("My Key")),
    lastUsedAt = None,
    createdAt = Instant.EPOCH,
    updatedAt = Instant.EPOCH,
  )

  /** The plaintext secret [[OAuthConfigurationService]] is stubbed to return for auth's own
    * resource, as if it had been decrypted from central's registry sync. */
  private val accountResourceSecret = Secret(Array.fill(32)(5.toByte))

  /** The secret being rotated out, which central keeps reporting alongside the current one
    * until an administrator removes it. */
  private val previousAccountResourceSecret = Secret(Array.fill(32)(6.toByte))

  private val passkeySettings = PasskeySettings(
    rpId = "localhost",
    rpName = "Versola",
    origins = List("http://localhost:8080"),
    userVerification = "preferred",
  )

  private def basic(
      resourceId: String = "auth",
      secret: Secret = accountResourceSecret,
  ): Header.Authorization = Header.Authorization.Basic(resourceId, Base64.urlEncode(secret))

  /** Mirrors how edge injects the caller identity: query parameters for GET, merged into
    * the JSON body for mutations - matching what the controller now reads per endpoint. */
  private def withCaller(
      request: Request,
      callerUserId: UserId,
      callerSessionId: PublicSessionId,
      callerSecret: Secret,
  ): Task[Request] =
    val authenticated = request.removeHeader(Header.Authorization).addHeader(basic(secret = callerSecret))
    if authenticated.method == Method.GET then
      ZIO.succeed(authenticated.copy(url =
        authenticated.url
          .removeQueryParam("userId")
          .removeQueryParam("clientId")
          .removeQueryParam("sessionId")
          .addQueryParam("userId", callerUserId.toString)
          .addQueryParam("clientId", clientId.toString)
          .addQueryParam("sessionId", callerSessionId.toString),
      ))
    else
      for
        bodyString <- authenticated.body.asString
        base = bodyString.fromJson[Json.Obj].getOrElse(Json.Obj(Chunk.empty))
        callerFields = Chunk(
          "userId" -> Json.Str(callerUserId.toString),
          "clientId" -> Json.Str(clientId.toString),
          "sessionId" -> Json.Str(callerSessionId.toString),
        )
      yield authenticated.copy(body = Body.fromString(Json.Obj(base.fields ++ callerFields).toJson))

  /** Expiry is relative to the test clock, which starts at the epoch. */
  private def ticketFor(user: UserId, expiresAt: Instant = Instant.EPOCH.plusSeconds(300)): String =
    PasskeyEnrollmentTicket.serialize(
      PasskeyEnrollmentTicket(user, expiresAt, """{"challenge":"x"}"""),
      TestEnvConfig.coreConfig.security.conversationCookieSecret,
    )

  private type Stubs = (
      Stub[OAuthConfigurationService],
      Stub[SessionService],
      Stub[PasskeyRepository],
      Stub[WebAuthnService],
      Stub[UserRepository],
      Stub[ConversationRenderService],
      Stub[PasswordService],
      Stub[AccountSettingsService],
  )

  private def refusing(refusal: DepartureRefusal): UserDepartures =
    new UserDepartures:
      override def refuse(userId: UserId) = ZIO.fail(refusal)
      override def refuseToken(token: MAC.Of[RefreshToken], clientId: versola.oauth.client.model.ClientId) = ZIO.fail(refusal)
      override def refuseSession(id: MAC.Of[SessionId]) = ZIO.fail(refusal)
      override def refuseSessionOf(publicId: PublicSessionId) = ZIO.fail(refusal)

  private def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Stubs => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stubs) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
      authenticate: Boolean = true,
      departures: UserDepartures = UserDepartures.none,
      callerSessionId: PublicSessionId = ownSessionId,
      resourceSecrets: List[Secret] = List(accountResourceSecret),
      callerSecret: Secret = accountResourceSecret,
      verifyAudit: List[AuditDraft] => TestResult = _ => assertCompletes,
      auditEvents: CapturingAuditEvents = CapturingAuditEvents.shared(),
  ) =
    test(description) {
      for
        httpClient <- ZIO.service[Client]
        configuration = stub[OAuthConfigurationService]
        sessionService = stub[SessionService]
        passkeyRepository = stub[PasskeyRepository]
        webAuthnService = stub[WebAuthnService]
        userRepository = stub[UserRepository]
        renderService = stub[ConversationRenderService]
        passwordService = stub[PasswordService]
        accountSettingsService = stub[AccountSettingsService]
        stubs = (
          configuration,
          sessionService,
          passkeyRepository,
          webAuthnService,
          userRepository,
          renderService,
          passwordService,
          accountSettingsService,
        )
        tracing <- NoopTracing.layer.build

        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            AccountSettingsController.routes
              .provideEnvironment(
                ZEnvironment(configuration) ++
                  ZEnvironment(sessionService) ++
                  ZEnvironment(passkeyRepository) ++
                  ZEnvironment(webAuthnService) ++
                  ZEnvironment(userRepository) ++
                  ZEnvironment(renderService) ++
                  ZEnvironment(passwordService) ++
                  ZEnvironment(accountSettingsService) ++
                  ZEnvironment(TestEnvConfig.coreConfig) ++
                  ZEnvironment[AuditEvents](auditEvents) ++
                  ZEnvironment[UserDepartures](departures) ++
                  tracing,
              ),
          ),
        )
        _ <- configuration.accountResourceSecrets.succeedsWith(resourceSecrets)
        // The caller is a user of this cell unless the case says otherwise.
        _ <- userRepository.find.succeedsWith(Some(UserRecord.empty(userId)))
        _ <- setup(stubs)

        routedRequest <- if authenticate then withCaller(request, userId, callerSessionId, callerSecret) else ZIO.succeed(request)
        response <- httpClient.batched(routedRequest)
        verifyResult <- verify(response, stubs)
        drafts <- auditEvents.recorded
      yield assertTrue(response.status == expectedStatus) && verifyResult && verifyAudit(drafts)
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  val spec = suite("AccountSettingsController")(
    suite("internal resource authentication")(
      controllerTestCase(
        description = "rejects a request without resource credentials",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Unauthorized,
        authenticate = false,
      ),
      controllerTestCase(
        description = "rejects credentials for another resource",
        request = Request.get(URL.empty / "settings").addHeader(basic(resourceId = "other")),
        expectedStatus = Status.Unauthorized,
        authenticate = false,
      ),
      // Edge switches to the new secret when the previous one is removed, and refreshes its
      // cache independently of auth, so both halves of a rotation have to be accepted.
      controllerTestCase(
        description = "accepts either secret while the resource secret is being rotated",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        resourceSecrets = List(accountResourceSecret, previousAccountResourceSecret),
        callerSecret = previousAccountResourceSecret,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(UserRecord.empty(userId))) *>
            sessionService.listByUser.succeedsWith(List(ownSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector(passkey)) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(None) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
      ),
      controllerTestCase(
        description = "rejects a secret central no longer reports",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Unauthorized,
        callerSecret = previousAccountResourceSecret,
      ),
      controllerTestCase(
        description = "rejects every request when no resource secret has synced yet",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Unauthorized,
        resourceSecrets = Nil,
      ),
      controllerTestCase(
        description = "rejects an invalid resource secret",
        request = Request.get(URL.empty / "settings").addHeader(basic(secret = Secret(Array.fill(32)(9.toByte)))),
        expectedStatus = Status.Unauthorized,
        authenticate = false,
      ),
      controllerTestCase(
        description = "rejects a request without edge-injected caller context",
        request = Request.get(URL.empty / "settings").addHeader(basic()),
        expectedStatus = Status.BadRequest,
        authenticate = false,
      ),
    ),
    // versolauth/versola#1051: a user who is leaving is not served by any route, and nothing of theirs is read or changed.
    suite("a user who is leaving or has moved")(
      {
        val routes: List[(String, Request, Stubs => Boolean)] = List(
          ("GET /settings", Request.get(URL.empty / "settings"), stubs => stubs._2.listByUser.calls.isEmpty && stubs._3.listByUser.calls.isEmpty),
          (
            "DELETE /settings/sessions",
            Request(
              method = Method.DELETE,
              url = URL.empty / "settings" / "sessions",
              body = Body.fromString(s"""{"targetSessionId":"${otherDeviceSession.publicId}"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            stubs => stubs._2.invalidateForUser.calls.isEmpty,
          ),
          ("PATCH /settings/password", changePassword, stubs => stubs._8.changePassword.calls.isEmpty),
          (
            "PATCH /settings/passkeys",
            Request.patch(
              URL.empty / "settings" / "passkeys",
              Body.fromString(s"""{"credentialId":"${Base64.urlEncode(passkeyId)}","name":"Renamed"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            stubs => stubs._3.rename.calls.isEmpty,
          ),
          (
            "DELETE /settings/passkeys",
            Request(
              method = Method.DELETE,
              url = URL.empty / "settings" / "passkeys",
              body = Body.fromString(s"""{"credentialId":"${Base64.urlEncode(passkeyId)}"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            stubs => stubs._3.deleteByUser.calls.isEmpty,
          ),
          (
            "POST /settings/passkeys/register/start",
            Request.post(URL.empty / "settings" / "passkeys" / "register" / "start", Body.fromString("{}"))
              .addHeader(Header.ContentType(MediaType.application.json)),
            stubs => stubs._4.startRegistration.calls.isEmpty && stubs._1.getPasskeySettings.calls.isEmpty,
          ),
          (
            "POST /settings/passkeys/register/finish",
            Request.post(
              URL.empty / "settings" / "passkeys" / "register" / "finish",
              Body.fromString(s"""{"ticket":"${ticketFor(userId)}","response":{},"name":"My device"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            stubs => stubs._4.finishRegistration.calls.isEmpty,
          ),
        )
        suite("every route")(
          routes.flatMap((name, request, untouched) =>
            List(
              controllerTestCase(
                description = s"$name answers a leaving user with 503, Retry-After: 2 and temporarily_unavailable, and touches nothing",
                request = request,
                expectedStatus = Status.ServiceUnavailable,
                departures = refusing(DepartureRefusal.Leaving),
                verify = (response, stubs) =>
                  for body <- response.body.asString
                  yield assertTrue(
                    response.header(Header.RetryAfter).exists(_.renderedValue == "2"),
                    body.contains(""""error":"temporarily_unavailable""""),
                    untouched(stubs),
                  ),
                verifyAudit = drafts => assertTrue(drafts.isEmpty),
              ),
              controllerTestCase(
                description = s"$name answers a user who moved with 421 and exactly the cell",
                request = request,
                expectedStatus = Status.MisdirectedRequest,
                departures = refusing(DepartureRefusal.Moved("kz-2")),
                verify = (response, stubs) =>
                  for body <- response.body.asString
                  yield assertTrue(body == """{"error":"moved","cell":"kz-2"}""", untouched(stubs)),
                verifyAudit = drafts => assertTrue(drafts.isEmpty),
              ),
              // A user of another cell has no rows here: nothing is shown as theirs and nothing is written for them.
              controllerTestCase(
                description = s"$name answers a user this cell does not hold with 404 user_not_found, and touches nothing",
                request = request,
                expectedStatus = Status.NotFound,
                setup = stubs => stubs._5.find.succeedsWith(None),
                verify = (response, stubs) =>
                  for body <- response.body.asString
                  yield assertTrue(body == """{"error":"user_not_found"}""", untouched(stubs)),
                verifyAudit = drafts => assertTrue(drafts.isEmpty),
              ),
            ),
          )*,
        )
      },
      controllerTestCase(
        description = "does not tell a caller without the resource credentials that a user is leaving",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Unauthorized,
        callerSecret = previousAccountResourceSecret,
        departures = refusing(DepartureRefusal.Leaving),
      ),
    ),
    // The departure is also checked inside the transaction that writes, because a move can begin after the first check: the repository's
    // refusal is answered as the first check's is (503 with Retry-After for a leaving user, 421 with the cell for one who moved).
    suite("a write that the repository refuses after the first check")(
      {
        val routes: List[(String, Request, (Stubs, DepartureRefusal) => UIO[Unit])] = List(
          (
            "DELETE /settings/sessions",
            Request(
              method = Method.DELETE,
              url = URL.empty / "settings" / "sessions",
              body = Body.fromString(s"""{"targetSessionId":"${otherDeviceSession.publicId}"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            (stubs, refusal) => stubs._2.invalidateForUser.failsWith(refusal),
          ),
          ("PATCH /settings/password", changePassword, (stubs, refusal) => stubs._8.changePassword.failsWith(refusal)),
          (
            "PATCH /settings/passkeys",
            Request.patch(
              URL.empty / "settings" / "passkeys",
              Body.fromString(s"""{"credentialId":"${Base64.urlEncode(passkeyId)}","name":"Renamed"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            (stubs, refusal) => stubs._3.rename.failsWith(refusal),
          ),
          (
            "DELETE /settings/passkeys",
            Request(
              method = Method.DELETE,
              url = URL.empty / "settings" / "passkeys",
              body = Body.fromString(s"""{"credentialId":"${Base64.urlEncode(passkeyId)}"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            (stubs, refusal) => stubs._3.deleteByUser.failsWith(refusal),
          ),
          (
            "POST /settings/passkeys/register/finish",
            Request.post(
              URL.empty / "settings" / "passkeys" / "register" / "finish",
              Body.fromString(s"""{"ticket":"${ticketFor(userId)}","response":{},"name":"My device"}"""),
            ).addHeader(Header.ContentType(MediaType.application.json)),
            (stubs, refusal) => stubs._4.finishRegistration.failsWith(WebAuthnError.UserAway(refusal)),
          ),
        )
        suite("every route that writes")(
          routes.flatMap((name, request, refuse) =>
            List(
              controllerTestCase(
                description = s"$name answers a leaving user with 503, Retry-After: 2 and temporarily_unavailable",
                request = request,
                expectedStatus = Status.ServiceUnavailable,
                setup = stubs => refuse(stubs, DepartureRefusal.Leaving),
                verify = (response, _) =>
                  for body <- response.body.asString
                  yield assertTrue(
                    response.header(Header.RetryAfter).exists(_.renderedValue == "2"),
                    body.contains(""""error":"temporarily_unavailable""""),
                  ),
                verifyAudit = drafts => assertTrue(drafts.isEmpty),
              ),
              controllerTestCase(
                description = s"$name answers a user who moved with 421 and exactly the cell",
                request = request,
                expectedStatus = Status.MisdirectedRequest,
                setup = stubs => refuse(stubs, DepartureRefusal.Moved("kz-2")),
                verify = (response, _) =>
                  for body <- response.body.asString
                  yield assertTrue(body == """{"error":"moved","cell":"kz-2"}"""),
                verifyAudit = drafts => assertTrue(drafts.isEmpty),
              ),
            ),
          )*,
        )
      },
    ),
    suite("GET /settings")(
      controllerTestCase(
        description = "renders the page with the caller's own sessions and passkeys",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(UserRecord.empty(userId))) *>
            sessionService.listByUser.succeedsWith(List(ownSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector(passkey)) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(None) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
        verify = (_, stubs) =>
          val (_, sessionService, passkeyRepository, _, _, renderService, _, _) = stubs
          ZIO.succeed(assertTrue(
            sessionService.listByUser.calls == List(userId),
            passkeyRepository.listByUser.calls == List(userId),
            renderService.renderAccount.calls.map(_._2.sessions.map(_.id)) == List(List(ownSessionId)),
          )),
      ),
      controllerTestCase(
        description = "marks the session the page is viewed from using edge's injected sid",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(UserRecord.empty(userId))) *>
            sessionService.listByUser.succeedsWith(List(ownSession, otherDeviceSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector.empty) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(None) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._6.renderAccount.calls.map(_._2.sessions.map(session => (session.id, session.current))) ==
              List(List((ownSessionId, true), (otherDeviceSession.publicId, false))),
          )),
      ),
      controllerTestCase(
        description = "names the caller by their name claim and masks their email",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(namedUser)) *>
            sessionService.listByUser.succeedsWith(List(ownSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector.empty) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(None) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._5.find.calls == List(userId),
            stubs._6.renderAccount.calls.map(_._2.user) == List(Some(StepView.AccountUser(
              name = Some("Alex Morgan"),
              identifier = Some("a•••x@example.com"),
            ))),
          )),
      ),
      controllerTestCase(
        description = "masks the phone number of a caller without an email",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(UserRecord.empty(userId).copy(phone = Some(Phone("+12025550123"))))) *>
            sessionService.listByUser.succeedsWith(List(ownSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector.empty) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(None) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._5.find.calls == List(userId),
            stubs._6.renderAccount.calls.map(_._2.user) == List(Some(StepView.AccountUser(
              name = None,
              identifier = Some(Phone.mask(Phone("+12025550123"))),
            ))),
          )),
      ),
      controllerTestCase(
        description = "does not name a caller who has no name, email or phone",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(UserRecord.empty(userId).copy(login = Some(Login("alex"))))) *>
            sessionService.listByUser.succeedsWith(List(ownSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector.empty) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(None) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._5.find.calls == List(userId),
            stubs._6.renderAccount.calls.map(_._2.user) == List(None),
          )),
      ),
      controllerTestCase(
        description = "tells the page a passkey can be added when the client's tenant has passkey settings",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(UserRecord.empty(userId))) *>
            sessionService.listByUser.succeedsWith(List(ownSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector.empty) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(Some(passkeySettings)) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._1.getPasskeySettings.calls == List(clientId),
            stubs._6.renderAccount.calls.map(_._2.passkeysEnabled) == List(true),
          )),
      ),
      controllerTestCase(
        description = "tells the page no passkey can be added when the tenant has no passkey settings, and still lists the ones the user has",
        request = Request.get(URL.empty / "settings"),
        expectedStatus = Status.Ok,
        setup = (configuration, sessionService, passkeyRepository, _, userRepository, renderService, passwordService, _) =>
          userRepository.find.succeedsWith(Some(UserRecord.empty(userId))) *>
            sessionService.listByUser.succeedsWith(List(ownSession)) *>
            passkeyRepository.listByUser.succeedsWith(Vector(passkey)) *>
            passwordService.hasPassword.succeedsWith(false) *>
            configuration.getPasswordRegex.succeedsWith(passwordRegex) *>
            configuration.getPasskeySettings.succeedsWith(None) *>
            renderService.renderAccount.succeedsWith(Response.text("<html>account</html>")),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._6.renderAccount.calls.map(_._2.passkeysEnabled) == List(false),
            stubs._6.renderAccount.calls.map(_._2.passkeys.size) == List(1),
          )),
      ),
    ),
    suite("DELETE /settings/sessions")(
      controllerTestCase(
        description = "revokes another session the caller owns",
        request = Request(
          method = Method.DELETE,
          url = URL.empty / "settings" / "sessions",
          body = Body.fromString(s"""{"targetSessionId":"${otherDeviceSession.publicId}"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.NoContent,
        setup = (_, sessionService, _, _, _, _, _, _) =>
          sessionService.invalidateForUser.succeedsWith(true),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._2.invalidateForUser.calls == List((otherDeviceSession.publicId, userId, RevocationCause.UserRevoked)),
            stubs._2.listByUser.calls.isEmpty,
          )),
        // session.ended by the user themself: the subject is the caller, and the cause says it was their own doing
        verifyAudit = drafts =>
          assertTrue(
            drafts.map(_.kind) == List(AuthAuditKinds.SessionEnded),
            drafts.head.userId == Some(userId.asInstanceOf[java.util.UUID]),
            drafts.head.details == AuthAuditDetails.SessionEnded(cause = "user_revoked", clients = 0),
          ),
      ),
      // `sid` leaks into RP logs and front-channel logout URLs, so knowing one must not be
      // enough to end that session.
      controllerTestCase(
        description = "does not revoke a session that belongs to someone else",
        request = Request(
          method = Method.DELETE,
          url = URL.empty / "settings" / "sessions",
          body = Body.fromString(s"""{"targetSessionId":"$foreignSessionId"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.NoContent,
        setup = (_, sessionService, _, _, _, _, _, _) =>
          sessionService.invalidateForUser.succeedsWith(false),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._2.invalidateForUser.calls == List((foreignSessionId, userId, RevocationCause.UserRevoked)),
            stubs._2.listByUser.calls.isEmpty,
          )),
        // nothing was ended, so nothing is said to have been
        verifyAudit = drafts => assertTrue(drafts.isEmpty),
      ),
    ),
    suite("POST /settings/passkeys/register/start")(
      controllerTestCase(
        description = "hands back the ceremony and a signed ticket",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "start",
          Body.fromString("{}"),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.Ok,
        setup = (configuration, _, _, webAuthnService, userRepository, _, _, _) =>
          configuration.getPasskeySettings.succeedsWith(Some(passkeySettings)) *>
            userRepository.find.succeedsWith(Some(UserRecord.empty(userId))) *>
            webAuthnService.startRegistration.succeedsWith(PasskeyCeremony("req-state", """{"publicKey":{}}""")),
        verify = (response, stubs) =>
          for
            body <- response.body.asString
            obj = body.fromJson[Json.Obj].toOption.get
          yield assertTrue(
            stubs._4.startRegistration.calls.map((settings, user, accountName, _) => (settings, user, accountName)) ==
              List((passkeySettings, userId, passkeySettings.rpName)),
            obj.fields.exists((key, value) => key == "publicKeyOptions" && value == Json.Str("""{"publicKey":{}}""")),
            obj.fields.exists((key, _) => key == "ticket"),
          ),
      ),
      controllerTestCase(
        description = "rejects enrollment when passkeys are not enabled for the client",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "start",
          Body.fromString("{}"),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.BadRequest,
        setup = (configuration, _, _, _, _, _, _, _) => configuration.getPasskeySettings.succeedsWith(None),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(stubs._4.startRegistration.calls.isEmpty)),
      ),
    ),
    suite("passkeys")(
      controllerTestCase(
        description = "scopes a rename to the caller",
        request = Request.patch(
          URL.empty / "settings" / "passkeys",
          Body.fromString(s"""{"credentialId":"${Base64.urlEncode(passkeyId)}","name":"Renamed"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.NoContent,
        setup = (_, _, passkeyRepository, _, _, _, _, _) => passkeyRepository.rename.succeedsWith(()),
        // CredentialId is a byte array, so the calls are compared by encoded value.
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._3.rename.calls.map((id, user, name) => (Base64.urlEncode(id), user, name)) ==
              List((Base64.urlEncode(passkeyId), userId, Some(PasskeyName("Renamed")))),
          )),
      ),
      controllerTestCase(
        description = "scopes a deletion to the caller",
        request = Request(
          method = Method.DELETE,
          url = URL.empty / "settings" / "passkeys",
          body = Body.fromString(s"""{"credentialId":"${Base64.urlEncode(passkeyId)}"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.NoContent,
        setup = (_, _, passkeyRepository, _, _, _, _, _) => passkeyRepository.deleteByUser.succeedsWith(()),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(
            stubs._3.deleteByUser.calls.map((id, user) => (Base64.urlEncode(id), user)) ==
              List((Base64.urlEncode(passkeyId), userId)),
          )),
        verifyAudit = drafts =>
          assertTrue(
            drafts.map(_.kind) == List(AuthAuditKinds.AccountPasskeyRemoved),
            drafts.head.userId == Some(userId.asInstanceOf[java.util.UUID]),
            // a prefix of the credential id, enough to tell passkeys apart and not the id
            !drafts.head.details.toJson.toString.contains(Base64.urlEncode(passkeyId)),
          ),
      ),
      controllerTestCase(
        description = "completes enrollment and returns the created passkey",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "finish",
          Body.fromString(s"""{"ticket":"${ticketFor(userId)}","response":{},"name":"My device"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.Ok,
        setup = (_, _, _, webAuthnService, _, _, _, _) => webAuthnService.finishRegistration.succeedsWith(passkey),
        verify = (response, stubs) =>
          for
            body <- response.body.asString
            obj = body.fromJson[Json.Obj].toOption.get
          yield assertTrue(
            stubs._4.finishRegistration.calls.map((cid, uid, _, _, name) => (cid, uid, name)) ==
              List((clientId, userId, Some(PasskeyName("My device")))),
            obj.fields.exists((key, value) => key == "id" && value == Json.Str(Base64.urlEncode(passkeyId))),
          ),
        verifyAudit = drafts =>
          assertTrue(
            drafts.map(_.kind) == List(AuthAuditKinds.AccountPasskeyEnrolled),
            drafts.head.userId == Some(userId.asInstanceOf[java.util.UUID]),
            drafts.head.details == AuthAuditDetails.Passkey(
              credentialPrefix = Some(passkey.id.toString.take(9)),
              deviceType = Some(passkey.deviceType.toString),
            ),
          ),
      ),
      controllerTestCase(
        description = "maps a failed enrollment ceremony to BadRequest",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "finish",
          Body.fromString(s"""{"ticket":"${ticketFor(userId)}","response":{},"name":"My device"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.BadRequest,
        setup = (_, _, _, webAuthnService, _, _, _, _) =>
          webAuthnService.finishRegistration.failsWith(WebAuthnError.CeremonyFailed("verification failed")),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(stubs._4.finishRegistration.calls.nonEmpty)),
        verifyAudit = drafts => assertTrue(drafts.isEmpty),
      ),
      controllerTestCase(
        description = "requires a non-empty passkey name for enrollment",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "finish",
          Body.fromString(s"""{"ticket":"${ticketFor(userId)}","response":{},"name":"   "}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.BadRequest,
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(stubs._4.finishRegistration.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "rejects an enrollment ticket that was issued to another user",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "finish",
          Body.fromString(s"""{"ticket":"${ticketFor(otherUserId)}","response":{},"name":"Other device"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.Unauthorized,
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(stubs._4.finishRegistration.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "rejects a tampered enrollment ticket",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "finish",
          Body.fromString(s"""{"ticket":"${ticketFor(userId).dropRight(4)}AAAA","response":{},"name":"Tampered device"}"""),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.BadRequest,
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(stubs._4.finishRegistration.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "rejects an expired enrollment ticket",
        request = Request.post(
          URL.empty / "settings" / "passkeys" / "register" / "finish",
          Body.fromString(
            s"""{"ticket":"${ticketFor(userId, Instant.EPOCH.minusSeconds(1))}","response":{},"name":"Expired device"}""",
          ),
        ).addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.BadRequest,
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(stubs._4.finishRegistration.calls.isEmpty)),
      ),
    ),
    suite("PasskeyEnrollmentTicket")(
      test("round-trips a ceremony") {
        val ticket = PasskeyEnrollmentTicket(userId, Instant.EPOCH.plusSeconds(600), """{"challenge":"abc"}""")
        val secret = TestEnvConfig.coreConfig.security.conversationCookieSecret
        val parsed = PasskeyEnrollmentTicket.parse(
          PasskeyEnrollmentTicket.serialize(ticket, secret),
          secret,
          Instant.EPOCH,
        )
        assertTrue(parsed == Right(ticket))
      },
      test("rejects a ticket signed with a different key") {
        val ticket = PasskeyEnrollmentTicket(userId, Instant.EPOCH.plusSeconds(600), "{}")
        val serialized = PasskeyEnrollmentTicket.serialize(
          ticket,
          versola.util.Secret.Bytes32(Array.fill(32)(1.toByte)),
        )
        val parsed = PasskeyEnrollmentTicket.parse(
          serialized,
          TestEnvConfig.coreConfig.security.conversationCookieSecret,
          Instant.EPOCH,
        )
        assertTrue(parsed == Left("invalid signature"))
      },
      test("rejects a ticket whose payload was edited") {
        val secret = TestEnvConfig.coreConfig.security.conversationCookieSecret
        val serialized = PasskeyEnrollmentTicket.serialize(
          PasskeyEnrollmentTicket(userId, Instant.EPOCH.plusSeconds(600), "{}"),
          secret,
        )
        val forged = PasskeyEnrollmentTicket.serialize(
          PasskeyEnrollmentTicket(otherUserId, Instant.EPOCH.plusSeconds(600), "{}"),
          secret,
        )
        // Payload of one ticket, signature of the other.
        val spliced = s"${forged.takeWhile(_ != '.')}.${serialized.dropWhile(_ != '.').drop(1)}"
        assertTrue(PasskeyEnrollmentTicket.parse(spliced, secret, Instant.EPOCH) == Left("invalid signature"))
      },
    ),
    suite("PATCH /settings/password")(
      controllerTestCase(
        description = "changes the password for the caller and answers 204",
        request = changePassword,
        expectedStatus = Status.NoContent,
        setup = (_, _, _, _, _, _, _, accountSettingsService) => accountSettingsService.changePassword.succeedsWith(()),
        verify = (_, stubs) =>
          ZIO.succeed(assertTrue(stubs._8.changePassword.calls == List((userId, clientId, "OldPass1!", "NewPass1!", OtherSessions.Keep)))),
      ),
      suite("signing out of the other sessions")(
        controllerTestCase(
          description = "asks to end every session but the one the request came from when revokeOtherSessions is true",
          request = changePasswordWith(""","revokeOtherSessions":true"""),
          expectedStatus = Status.NoContent,
          setup = (_, _, _, _, _, _, _, accountSettingsService) => accountSettingsService.changePassword.succeedsWith(()),
          verify = (_, stubs) =>
            ZIO.succeed(
              assertTrue(
                stubs._8.changePassword.calls == List((userId, clientId, "OldPass1!", "NewPass1!", OtherSessions.End(Some(ownSessionId)))),
              ),
            ),
        ),
        controllerTestCase(
          description = "leaves the other sessions alone when revokeOtherSessions is false",
          request = changePasswordWith(""","revokeOtherSessions":false"""),
          expectedStatus = Status.NoContent,
          setup = (_, _, _, _, _, _, _, accountSettingsService) => accountSettingsService.changePassword.succeedsWith(()),
          verify = (_, stubs) =>
            ZIO.succeed(assertTrue(stubs._8.changePassword.calls.map(_._5) == List(OtherSessions.Keep))),
        ),
        // A token without `sid` makes edge inject an empty one: the request cannot say which session is the caller's.
        controllerTestCase(
          description = "passes an unknown current session on, so the service refuses instead of ending the caller's own",
          request = changePasswordWith(""","revokeOtherSessions":true"""),
          callerSessionId = PublicSessionId(""),
          expectedStatus = Status.NoContent,
          setup = (_, _, _, _, _, _, _, accountSettingsService) => accountSettingsService.changePassword.succeedsWith(()),
          verify = (_, stubs) =>
            ZIO.succeed(assertTrue(stubs._8.changePassword.calls.map(_._5) == List(OtherSessions.End(None)))),
        ),
        controllerTestCase(
          description = "refuses a revokeOtherSessions that is not a boolean, changing nothing",
          request = changePasswordWith(""","revokeOtherSessions":"yes""""),
          expectedStatus = Status.BadRequest,
          verify = (_, stubs) => ZIO.succeed(assertTrue(stubs._8.changePassword.calls.isEmpty)),
        ),
      ),
      controllerTestCase(
        description = "does not change a password without resource credentials",
        request = changePassword,
        expectedStatus = Status.Unauthorized,
        authenticate = false,
        verify = (_, stubs) => ZIO.succeed(assertTrue(stubs._8.changePassword.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "refuses a body that is not a password change",
        request = Request.patch(URL.empty / "settings" / "password", Body.fromString("""{"currentPassword":"OldPass1!"}"""))
          .addHeader(Header.ContentType(MediaType.application.json)),
        expectedStatus = Status.BadRequest,
        verify = (_, stubs) => ZIO.succeed(assertTrue(stubs._8.changePassword.calls.isEmpty)),
      ),
      suite("refusals carry a code the page can translate")(
        List(
          (ChangePasswordError.IncorrectCurrentPassword, Status.BadRequest, "current_password_incorrect"),
          (ChangePasswordError.NewPasswordNotAllowed, Status.BadRequest, "password_not_allowed"),
          (ChangePasswordError.PasswordReused, Status.BadRequest, "password_reused"),
          (ChangePasswordError.CurrentSessionUnknown, Status.BadRequest, "current_session_unknown"),
        ).map((error, status, code) =>
          controllerTestCase(
            description = s"$code answers $status",
            request = changePassword,
            expectedStatus = status,
            setup = (_, _, _, _, _, _, _, accountSettingsService) => accountSettingsService.changePassword.failsWith(error),
            verify = (response, _) =>
              response.body.asString.map(body => assertTrue(body == s"""{"error":"$code"}""")),
          ),
        )*,
      ),
      controllerTestCase(
        description = "a rate limit answers 429 with the wait in the body and in Retry-After",
        request = changePassword,
        expectedStatus = Status.TooManyRequests,
        setup = (_, _, _, _, _, _, _, accountSettingsService) =>
          accountSettingsService.changePassword.failsWith(ChangePasswordError.TooManyAttempts(Some(30L))),
        verify = (response, _) =>
          response.body.asString.map: body =>
            assertTrue(
              body == """{"error":"too_many_attempts","retryAfterSeconds":30}""",
              response.header(Header.RetryAfter).map(_.renderedValue) == Some("30"),
            ),
      ),
      controllerTestCase(
        description = "a ban answers 429 without a wait",
        request = changePassword,
        expectedStatus = Status.TooManyRequests,
        setup = (_, _, _, _, _, _, _, accountSettingsService) =>
          accountSettingsService.changePassword.failsWith(ChangePasswordError.TooManyAttempts(None)),
        verify = (response, _) =>
          response.body.asString.map: body =>
            assertTrue(body == """{"error":"too_many_attempts"}""", response.header(Header.RetryAfter).isEmpty),
      ),
      controllerTestCase(
        description = "an infrastructure failure is not reported as a refusal",
        request = changePassword,
        expectedStatus = Status.InternalServerError,
        setup = (_, _, _, _, _, _, _, accountSettingsService) =>
          accountSettingsService.changePassword.failsWith(RuntimeException("db down")),
      ),
    ),
  )
