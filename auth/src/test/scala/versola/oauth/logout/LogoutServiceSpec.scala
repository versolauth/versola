package versola.oauth.logout

import versola.audit.{AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.TestEnvConfig
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ApplicationType
import versola.oauth.client.model.{AuthMethod, ClientId, OAuthClientRecord, ScopeToken, TenantId}
import versola.oauth.revocation.RevocationCause
import versola.oauth.session.SessionService
import versola.oauth.session.model.{
  ClientEntry,
  PublicSessionId,
  SessionId,
  SessionInfo,
  SessionRecord,
  SessionUnderUserAgent,
  UserAgentId,
  UserAgentRecord,
  UserDevice,
}
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, RecordingDepartures, UserDepartures}
import versola.util.audit.AuditOutcome
import versola.util.{MAC, UnitSpecBase}
import zio.*
import zio.http.*
import zio.json.ast.{Json, JsonCursor}
import zio.test.*

import java.time.Instant
import java.util.UUID

object LogoutServiceSpec extends UnitSpecBase:

  private val userId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  private val tenantId = TenantId("tenant-1")
  private val clientId1 = ClientId("client-1")
  private val publicSessionId1 = PublicSessionId("public-session-1")
  private val rawSessionId = SessionId(Array.fill(32)(9.toByte))
  private val mac = MAC(Array.fill(32)(1.toByte))
  private val redirectUri = URL.decode("https://example.com/callback").toOption.get
  private val testUserAgentId = UserAgentId(UUID.randomUUID())

  private val record1 = SessionRecord(
    userId = userId,
    clients = List(ClientEntry(clientId1, Instant.EPOCH)),
    userAgentId = testUserAgentId,
    createdAt = Instant.EPOCH,
    amr = Map.empty,
    publicId = publicSessionId1,
    expiresAt = Instant.EPOCH,
  )
  private val sessionInfo1 = SessionInfo(mac, record1)

  private val baseClient = OAuthClientRecord(
    id = clientId1,
    tenantId = tenantId,
    clientName = Map("en" -> "Client 1"),
    redirectUris = Set("https://example.com/callback"),
    scope = Set(ScopeToken("read")),
    secret = None,
    previousSecret = None,
    accessTokenTtl = 10.minutes,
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

  private val clientNoLogoutUri = baseClient
  private val clientA = baseClient.copy(
    id = ClientId("client-a"),
    frontChannelLogoutUri = Some(URL.decode("https://rp-a.example/logout").toOption.get),
    frontChannelLogoutSessionRequired = false,
  )
  private val clientB = baseClient.copy(
    id = ClientId("client-b"),
    frontChannelLogoutUri = Some(URL.decode("https://rp-b.example/logout").toOption.get),
    frontChannelLogoutSessionRequired = true,
  )

  private val logoutUriA = URL.decode("https://rp-a.example/logout").toOption.get
    .addQueryParams(List("iss" -> TestEnvConfig.coreConfig.jwt.issuer, "sid" -> publicSessionId1))
  private val logoutUriB = URL.decode("https://rp-b.example/logout").toOption.get
    .addQueryParams(List("iss" -> TestEnvConfig.coreConfig.jwt.issuer, "sid" -> publicSessionId1))

  class Env(departures: UserDepartures = UserDepartures.none):
    val sessionService = stub[SessionService]
    // The session the logout names is the user's: asked for before it is ended (versolauth/versola#1051).
    sessionService.find.returnsWith(ZIO.succeed(Some(sessionInfo1)))
    sessionService.findOwner.returnsWith(ZIO.succeed(Some(userId)))
    val configuration = stub[OAuthConfigurationService]
    val outbox = stub[BackChannelOutbox]
    val audit = CapturingAuditEvents.shared()
    val service: LogoutService = LogoutService.Impl(
      sessionService,
      configuration,
      TestEnvConfig.coreConfig,
      outbox,
      audit,
      departures,
    )

  private val agent = UserAgentRecord(
    id = testUserAgentId,
    userAgent = Some("raw"),
    platform = None,
    os = None,
    browser = None,
    version = None,
    createdAt = Instant.EPOCH,
    expiresAt = Instant.EPOCH,
  )
  private val liveSession = SessionUnderUserAgent(
    publicId = publicSessionId1,
    clients = record1.clients,
    createdAt = Instant.EPOCH,
    platform = None,
    os = None,
    browser = None,
    version = None,
    expiresAt = Instant.EPOCH,
    idleExpiresAt = None,
    userAgent = Some(agent),
  )

  def spec = suite("LogoutService")(
    suite("logout")(
      test(
        "a user who is leaving keeps the session: refused as leaving, by the cookie's session and by the public id, and nothing is ended or sent",
      ) {
        for
          departures <- RecordingDepartures.make(Map(userId -> DepartureRefusal.Leaving), tokensTo = None)
          env = Env(departures)
          byCookie <- env.service.logout(Right(rawSessionId), Some(redirectUri), None).either
          byHint <- env.service.logout(Left(publicSessionId1), Some(redirectUri), None).either
          asked <- departures.asked
        yield assertTrue(
          byCookie == Left(DepartureRefusal.Leaving),
          byHint == Left(DepartureRefusal.Leaving),
          asked == List(s"user:$userId", s"user:$userId"),
          env.sessionService.invalidateOwned.calls.isEmpty,
          env.outbox.submit.calls.isEmpty,
        )
      },
      test(
        "a session the repository refuses to end because the user's move began after the check is refused as that check refuses it, and nothing is sent",
      ) {
        for
          departures <- RecordingDepartures.make(Map.empty, tokensTo = None)
          env = Env(departures)
          _ <- env.sessionService.invalidateOwned.failsWith(DepartureRefusal.Leaving)
          leaving <- env.service.logout(Left(publicSessionId1), Some(redirectUri), None).either
          _ <- env.sessionService.invalidateOwned.failsWith(DepartureRefusal.Moved("kz-2"))
          moved <- env.service.logout(Left(publicSessionId1), Some(redirectUri), None).either
        yield assertTrue(
          leaving == Left(DepartureRefusal.Leaving),
          moved == Left(DepartureRefusal.Moved("kz-2")),
          env.outbox.submit.calls.isEmpty,
        )
      },
      test("a user who is served has the session ended as before, and is asked for once") {
        for
          departures <- RecordingDepartures.make(Map.empty, tokensTo = None)
          env = Env(departures)
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(None)
          result <- env.service.logout(Left(publicSessionId1), None, None).either
          asked <- departures.asked
        yield assertTrue(result.isRight, asked == List(s"user:$userId"), env.sessionService.invalidateOwned.calls.size == 1)
      },
      test("a session this cell does not have is not asked about, and logs out as it did: nothing to end") {
        for
          departures <- RecordingDepartures.make(Map(userId -> DepartureRefusal.Leaving), tokensTo = None)
          env = Env(departures)
          _ = env.sessionService.findOwner.returnsWith(ZIO.succeed(None))
          _ <- env.sessionService.invalidate.succeedsWith(None)
          result <- env.service.logout(Left(publicSessionId1), None, None).either
          asked <- departures.asked
        yield assertTrue(result.isRight, asked.isEmpty)
      },
      test("returns empty logoutUris and drops the redirect when no session is found") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(None)
          result <- env.service.logout(Right(rawSessionId), Some(redirectUri), Some("st-1"))
        yield assertTrue(
          result == LogoutService.LogoutResult(Nil, None, Some("st-1"), clientId = None),
          env.configuration.find.calls.isEmpty,
        )
      },
      test(
        "the user read to ask whether they are leaving is handed to the ending of the session, by the cookie as by the public id: it is read once",
      ) {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(None)
          _ <- env.service.logout(Right(rawSessionId), None, None)
          _ <- env.service.logout(Left(publicSessionId1), None, None)
        yield assertTrue(
          env.sessionService.invalidateOwned.calls ==
            List((Right(rawSessionId), userId, RevocationCause.Logout), (Left(publicSessionId1), userId, RevocationCause.Logout)),
          env.sessionService.invalidate.calls.isEmpty,
        )
      },
      test("a cookie whose session is gone has no user to hand on, and the session's tokens are still ended by the lookup that finds them") {
        val env = Env()
        for
          _ = env.sessionService.find.returnsWith(ZIO.succeed(None))
          _ <- env.sessionService.invalidate.succeedsWith(None)
          _ <- env.service.logout(Right(rawSessionId), None, None)
        yield assertTrue(
          env.sessionService.invalidate.calls == List((Right(rawSessionId), RevocationCause.Logout)),
          env.sessionService.invalidateOwned.calls.isEmpty,
        )
      },
      test("ends the session with the logout cause, which is what its access tokens are revoked for") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(None)
          _ <- env.service.logout(Left(publicSessionId1), None, None)
        yield assertTrue(env.sessionService.invalidateOwned.calls == List((Left(publicSessionId1), userId, RevocationCause.Logout)))
      },
      test("returns empty logoutUris when the session's client is not found") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(None)
          result <- env.service.logout(Right(rawSessionId), None, None)
        yield assertTrue(result.logoutUris.isEmpty)
      },
      test("returns empty logoutUris when the session's client has no frontChannelLogoutUri") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientNoLogoutUri))
          result <- env.service.logout(Right(rawSessionId), None, None)
        yield assertTrue(result.logoutUris.isEmpty)
      },
      test("adds iss and sid query params even when frontChannelLogoutSessionRequired is false") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientA))
          result <- env.service.logout(Right(rawSessionId), None, None)
        yield assertTrue(result.logoutUris == List(logoutUriA))
      },
      test("adds iss and sid query params when frontChannelLogoutSessionRequired is true") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientB))
          result <- env.service.logout(Right(rawSessionId), None, None)
        yield assertTrue(result.logoutUris == List(logoutUriB))
      },
      test("aggregates and deduplicates logout URIs across all session participants") {
        val env = Env()
        val clientADuplicate = clientA.copy(id = ClientId("client-a-2"))
        val participants = Map(clientA.id -> clientA, clientADuplicate.id -> clientADuplicate, clientB.id -> clientB)
        val record = record1.copy(clients = List(clientA.id, clientADuplicate.id, clientB.id).map(ClientEntry(_, Instant.EPOCH)))
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(SessionInfo(mac, record)))
          _ <- env.configuration.find.returnsZIO(id => ZIO.succeed(participants.get(id)))
          result <- env.service.logout(Right(rawSessionId), None, None)
        yield assertTrue(result.logoutUris == List(logoutUriA, logoutUriB))
      },
      test("preserves the postLogoutRedirectUri and state when it exactly matches a registered URI") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientNoLogoutUri))
          _ <- env.configuration.getPostLogoutRedirectUris.succeedsWith(List(redirectUri))
          result <- env.service.logout(Left(publicSessionId1), Some(redirectUri), Some("st-2"))
        yield assertTrue(
          result.postLogoutRedirectUri == Some(redirectUri),
          result.state == Some("st-2"),
        )
      },
      test("drops the postLogoutRedirectUri when no session is found, without checking the registry") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(None)
          result <- env.service.logout(Right(rawSessionId), Some(redirectUri), Some("st-3"))
        yield assertTrue(result.postLogoutRedirectUri == None, env.configuration.getPostLogoutRedirectUris.calls.isEmpty)
      },
      test("drops the postLogoutRedirectUri when it is not registered for the tenant") {
        val env = Env()
        val disallowedRedirect = URL.decode("https://evil.example/steal").toOption.get
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientNoLogoutUri))
          _ <- env.configuration.getPostLogoutRedirectUris.succeedsWith(List(redirectUri))
          result <- env.service.logout(Right(rawSessionId), Some(disallowedRedirect), Some("st-4"))
        yield assertTrue(result.postLogoutRedirectUri == None)
      },
      test("drops the postLogoutRedirectUri when only the scheme differs from the registered redirect URI") {
        val env = Env()
        val downgradedRedirect = URL.decode("http://example.com/callback").toOption.get
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientNoLogoutUri))
          _ <- env.configuration.getPostLogoutRedirectUris.succeedsWith(List(redirectUri))
          result <- env.service.logout(Right(rawSessionId), Some(downgradedRedirect), Some("st-5"))
        yield assertTrue(result.postLogoutRedirectUri == None)
      },
      test("drops the postLogoutRedirectUri when nothing is registered for the tenant") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientNoLogoutUri))
          _ <- env.configuration.getPostLogoutRedirectUris.succeedsWith(Nil)
          result <- env.service.logout(Right(rawSessionId), Some(redirectUri), Some("st-6"))
        yield assertTrue(result.postLogoutRedirectUri == None)
      },
    ),
    suite("back-channel logout")(
      test("pushes a logout event naming the session to every participant that registered a URI") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.configuration.getPostLogoutRedirectUris.succeedsWith(Nil)
          _ <- env.outbox.submit.succeedsWith(())
          _ <- env.service.logout(Right(rawSessionId), None, None)
          calls = env.outbox.submit.calls
        yield assertTrue(
          calls.map(delivery => (delivery.audience.toList, delivery.uri.encode, delivery.subject)) ==
            List((List(withBackChannel.id), "https://rp-a.example/backchannel", userId.toString)),
          calls.head.customClaims == Json.Obj(
            "sid" -> Json.Str(publicSessionId1),
            "events" -> Json.Obj("http://schemas.openid.net/event/backchannel-logout" -> Json.Obj()),
          ),
        )
      },
      test("pushes nothing to a participant that registered no back-channel URI") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(clientNoLogoutUri))
          _ <- env.configuration.getPostLogoutRedirectUris.succeedsWith(Nil)
          _ <- env.service.logout(Right(rawSessionId), None, None)
        yield assertTrue(env.outbox.submit.calls.isEmpty)
      },
    ),
    suite("announceEnded")(
      test("tells the relying parties of every session another change ended, one event naming each session, and ends nothing itself") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        val other = record1.copy(clients = List(ClientEntry(withBackChannel.id, Instant.EPOCH)), publicId = PublicSessionId("public-session-2"))
        val another = other.copy(publicId = PublicSessionId("public-session-3"))
        for
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.outbox.submit.succeedsWith(())
          _ <- env.service.announceEnded(List(other, another), RevocationCause.PasswordChanged)
          drafts <- env.audit.recorded
        yield assertTrue(
          env.outbox.submit.calls.map(_.customClaims.fields.collectFirst { case ("sid", sid) => sid }) ==
            List(Some(Json.Str("public-session-2")), Some(Json.Str("public-session-3"))),
          env.sessionService.invalidate.calls.isEmpty,
          env.sessionService.invalidateAllByUser.calls.isEmpty,
          // `session.ended` for each, with the cause the revocation was recorded for.
          drafts.map(_.details) == List(
            AuthAuditDetails.SessionEnded(cause = "password_changed", clients = 1),
            AuthAuditDetails.SessionEnded(cause = "password_changed", clients = 1),
          ),
        )
      },
      test("says nothing and records nothing when no session was ended") {
        val env = Env()
        for
          _ <- env.service.announceEnded(Nil, RevocationCause.PasswordChanged)
          drafts <- env.audit.recorded
        yield assertTrue(env.outbox.submit.calls.isEmpty, env.configuration.find.calls.isEmpty, drafts.isEmpty)
      },
    ),
    suite("invalidateSession")(
      test("refuses a session that is not the user's, ending nothing") {
        val env = Env()
        for
          _ <- env.sessionService.listByUser.succeedsWith(Nil)
          ended <- env.service.invalidateSession(publicSessionId1, userId, RevocationCause.AdminRevoked)
        yield assertTrue(!ended, env.sessionService.invalidate.calls.isEmpty)
          .label("a session id travels in front-channel logout URLs, so knowing one proves nothing")
      },
      test("ends the user's own session the way a logout does, relying parties told") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        val listed = SessionUnderUserAgent(
          publicId = publicSessionId1,
          clients = record1.clients,
          createdAt = Instant.EPOCH,
          platform = None,
          os = None,
          browser = None,
          version = None,
          expiresAt = Instant.EPOCH,
          idleExpiresAt = None,
          userAgent = None,
        )
        for
          _ <- env.sessionService.listByUser.succeedsWith(List(listed))
          _ <- env.sessionService.invalidate.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.outbox.submit.succeedsWith(())
          ended <- env.service.invalidateSession(publicSessionId1, userId, RevocationCause.AdminRevoked)
        yield assertTrue(
          ended,
          env.sessionService.invalidate.calls == List((Left(publicSessionId1), RevocationCause.AdminRevoked)),
          env.outbox.submit.calls.map(_.audience.toList) == List(List(withBackChannel.id)),
        )
      },
    ),
    suite("invalidateSession as superseded")(
      test("ends the user's session with the revocation cause superseded, relying parties told") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        for
          _ <- env.sessionService.listByUser.succeedsWith(List(liveSession))
          _ <- env.sessionService.invalidate.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.outbox.submit.succeedsWith(())
          ended <- env.service.invalidateSession(publicSessionId1, userId, RevocationCause.Superseded)
        yield assertTrue(
          ended,
          env.sessionService.invalidate.calls == List((Left(publicSessionId1), RevocationCause.Superseded)),
          env.outbox.submit.calls.map(_.audience.toList) == List(List(withBackChannel.id)),
        )
      },
      test("records session.ended with the cause superseded") {
        val env = Env()
        for
          _ <- env.sessionService.listByUser.succeedsWith(List(liveSession))
          _ <- env.sessionService.invalidate.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(None)
          ended <- env.service.invalidateSession(publicSessionId1, userId, RevocationCause.Superseded)
          drafts <- env.audit.recorded
        yield assertTrue(ended, drafts.map(_.details) == List(AuthAuditDetails.SessionEnded(cause = "superseded", clients = 1)))
      },
      test("refuses a session that is not the user's, ending nothing and recording nothing") {
        val env = Env()
        for
          _ <- env.sessionService.listByUser.succeedsWith(Nil)
          ended <- env.service.invalidateSession(publicSessionId1, userId, RevocationCause.Superseded)
          drafts <- env.audit.recorded
        yield assertTrue(!ended, env.sessionService.invalidate.calls.isEmpty, drafts.isEmpty)
      },
    ),
    suite("forgetUserAgent")(
      test("ends the live session like a logout, relying parties told, then forgets the user agent") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        for
          _ <- env.sessionService.listDevicesByUser.succeedsWith(List(UserDevice(Some(agent), Some(liveSession), Nil)))
          _ <- env.sessionService.invalidate.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.outbox.submit.succeedsWith(())
          _ <- env.sessionService.forgetUserAgent.succeedsWith(true)
          forgotten <- env.service.forgetUserAgent(userId, testUserAgentId)
        yield assertTrue(
          forgotten,
          env.sessionService.invalidate.calls == List((Left(publicSessionId1), RevocationCause.UserAgentForgotten)),
          env.outbox.submit.calls.map(_.audience.toList) == List(List(withBackChannel.id)),
          env.sessionService.forgetUserAgent.calls == List((userId, testUserAgentId)),
        )
      },
      test("forgets a signed-out user agent without ending any session") {
        val env = Env()
        for
          _ <- env.sessionService.listDevicesByUser.succeedsWith(List(UserDevice(Some(agent), None, List(PublicSessionId("old")))))
          _ <- env.sessionService.forgetUserAgent.succeedsWith(true)
          forgotten <- env.service.forgetUserAgent(userId, testUserAgentId)
        yield assertTrue(
          forgotten,
          env.sessionService.invalidate.calls.isEmpty,
          env.sessionService.forgetUserAgent.calls == List((userId, testUserAgentId)),
        )
      },
      test("refuses a user agent that is not the user's, ending and forgetting nothing") {
        val env = Env()
        val someoneElses = UserDevice(Some(agent.copy(id = UserAgentId(UUID.randomUUID()))), Some(liveSession), Nil)
        for
          _ <- env.sessionService.listDevicesByUser.succeedsWith(List(someoneElses))
          forgotten <- env.service.forgetUserAgent(userId, testUserAgentId)
        yield assertTrue(
          !forgotten,
          env.sessionService.invalidate.calls.isEmpty,
          env.sessionService.forgetUserAgent.calls.isEmpty,
        ).label("a user agent id is not proof of ownership: only the user's own devices are listed to be forgotten")
      },
    ),
    suite("invalidateAllSessions")(
      test("does nothing when the user has no active sessions") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(Nil)
          _ <- env.service.invalidateAllSessions(userId, RevocationCause.AdminRevoked)
        yield assertTrue(env.configuration.find.calls.isEmpty)
      },
      test("resolves participants for every session the user had, not just one") {
        val env = Env()
        val recordA = record1.copy(clients = List(ClientEntry(clientA.id, Instant.EPOCH)))
        val recordB = record1.copy(clients = List(ClientEntry(clientB.id, Instant.EPOCH)), publicId = PublicSessionId("public-session-2"))
        val participants = Map(clientA.id -> clientA, clientB.id -> clientB)
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(List(recordA, recordB))
          _ <- env.configuration.find.returnsZIO(id => ZIO.succeed(participants.get(id)))
          _ <- env.service.invalidateAllSessions(userId, RevocationCause.AdminRevoked)
        yield assertTrue(env.configuration.find.calls.toSet == Set(clientA.id, clientB.id))
      },
      test("pushes one event per client naming the user, not one per session") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        val clients = List(ClientEntry(withBackChannel.id, Instant.EPOCH))
        val sessions = List(
          record1.copy(clients = clients),
          record1.copy(clients = clients, publicId = PublicSessionId("public-session-2")),
          record1.copy(clients = clients, publicId = PublicSessionId("public-session-3")),
        )
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(sessions)
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.outbox.submit.succeedsWith(())
          _ <- env.service.invalidateAllSessions(userId, RevocationCause.AdminRevoked)
          calls = env.outbox.submit.calls
        yield assertTrue(
          // Three sessions, one client, one delivery: a logout token carrying a subject and
          // no session asks the RP to end every session that user has with it.
          calls.map(delivery => (delivery.audience.toList, delivery.subject)) ==
            List((List(withBackChannel.id), userId.toString)),
          calls.head.customClaims == Json.Obj(
            "toe" -> Json.Num(0),
            "events" -> Json.Obj("http://schemas.openid.net/event/backchannel-logout" -> Json.Obj()),
          ),
        )
      },
      test("gives every endpoint the same event time, stamped when the sessions were ended") {
        val env = Env()
        val rpA = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        val rpB = clientB.copy(backChannelLogoutUri = Some(URL.decode("https://rp-b.example/backchannel").toOption.get))
        val participants = Map(rpA.id -> rpA, rpB.id -> rpB)
        val sessions = List(record1.copy(clients = List(ClientEntry(rpA.id, Instant.EPOCH), ClientEntry(rpB.id, Instant.EPOCH))))
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(sessions)
          _ <- env.configuration.find.returnsZIO(id => ZIO.succeed(participants.get(id)))
          _ <- env.outbox.submit.succeedsWith(())
          occurredAt <- Clock.instant
          _ <- env.service.invalidateAllSessions(userId, RevocationCause.AdminRevoked)
          eventTimes = env.outbox.submit.calls.map(_.customClaims.get(JsonCursor.field("toe")))
        yield assertTrue(
          // One administrative action is one boundary. Signed per delivery instead, two
          // endpoints would bound the same revocation at two different instants, and a
          // delivery that took a moment to run would bound it past a login made in between.
          eventTimes == List.fill(2)(Right(Json.Num(occurredAt.getEpochSecond))),
        )
      },
    ),
    suite("audit log (session.ended)")(
      test("an RP logout records session.ended with the user and how many relying parties took part; the actor is the request's") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(None)
          _ <- env.service.logout(Right(rawSessionId), None, None)
          drafts <- env.audit.recorded
        yield assertTrue(
          drafts.map(_.kind) == List(AuthAuditKinds.SessionEnded),
          drafts.head.outcome == AuditOutcome.success,
          drafts.head.userId == Some(userId.asInstanceOf[java.util.UUID]),
          drafts.head.details == AuthAuditDetails.SessionEnded(cause = "rp_logout", clients = 1),
          // no actor of its own: the user of the request, or the administrator `authorizeInternal` noted
          drafts.head.actor.isEmpty,
        )
      },
      test("a logout that found no session ended nothing and records nothing") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(None)
          _ <- env.service.logout(Right(rawSessionId), None, None)
          drafts <- env.audit.recorded
        yield assertTrue(drafts.isEmpty)
      },
      test("an administrator ending a user's session records the cause admin_revoked") {
        val env = Env()
        val listed = liveSession
        for
          _ <- env.sessionService.listByUser.succeedsWith(List(listed))
          _ <- env.sessionService.invalidate.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(None)
          ended <- env.service.invalidateSession(publicSessionId1, userId, RevocationCause.AdminRevoked)
          drafts <- env.audit.recorded
        yield assertTrue(ended, drafts.map(_.details) == List(AuthAuditDetails.SessionEnded(cause = "admin_revoked", clients = 1)))
      },
      test("a session that is not the user's is refused and records nothing") {
        val env = Env()
        for
          _ <- env.sessionService.listByUser.succeedsWith(Nil)
          ended <- env.service.invalidateSession(publicSessionId1, userId, RevocationCause.AdminRevoked)
          drafts <- env.audit.recorded
        yield assertTrue(!ended, drafts.isEmpty)
      },
      test("forgetting a user agent records the end of its live session as user_agent_forgotten, and a signed-out one records none") {
        val env = Env()
        for
          _ <- env.sessionService.listDevicesByUser.succeedsWith(List(UserDevice(Some(agent), Some(liveSession), Nil)))
          _ <- env.sessionService.invalidate.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(None)
          _ <- env.sessionService.forgetUserAgent.succeedsWith(true)
          _ <- env.service.forgetUserAgent(userId, testUserAgentId)
          live <- env.audit.recorded
          _ <- env.audit.clear
          _ <- env.sessionService.listDevicesByUser.succeedsWith(List(UserDevice(Some(agent), None, List(PublicSessionId("old")))))
          _ <- env.service.forgetUserAgent(userId, testUserAgentId)
          signedOut <- env.audit.recorded
        yield assertTrue(
          live.map(_.details) == List(AuthAuditDetails.SessionEnded(cause = "user_agent_forgotten", clients = 1)),
          signedOut.isEmpty,
        )
      },
      test("ending every session of a user records one event per session") {
        val env = Env()
        val recordA = record1.copy(clients = List(ClientEntry(clientA.id, Instant.EPOCH)))
        val recordB = record1.copy(clients = Nil, publicId = PublicSessionId("public-session-2"))
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(List(recordA, recordB))
          _ <- env.configuration.find.succeedsWith(None)
          _ <- env.service.invalidateAllSessions(userId, RevocationCause.AdminRevoked)
          drafts <- env.audit.recorded
        yield assertTrue(
          drafts.map(_.details) == List(
            AuthAuditDetails.SessionEnded(cause = "admin_revoked", clients = 1),
            AuthAuditDetails.SessionEnded(cause = "admin_revoked", clients = 0),
          ),
        )
      },
      test("a full audit queue does not undo a logout: the session is ended, the relying parties are told and the answer is the normal one") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        val full = LogoutService.Impl(
          env.sessionService,
          env.configuration,
          TestEnvConfig.coreConfig,
          env.outbox,
          CapturingAuditEvents.shared(unavailable = true),
          UserDepartures.none,
        )
        for
          _ <- env.sessionService.invalidateOwned.succeedsWith(Some(sessionInfo1))
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.outbox.submit.succeedsWith(())
          result <- full.logout(Right(rawSessionId), None, None)
        yield assertTrue(
          result.clientId.isDefined,
          env.outbox.submit.calls.map(_.audience.toList) == List(List(withBackChannel.id)),
        )
      },
      test("a full audit queue does not undo ending every session of a user: the relying parties are told") {
        val env = Env()
        val withBackChannel = clientA.copy(backChannelLogoutUri = Some(URL.decode("https://rp-a.example/backchannel").toOption.get))
        val full = LogoutService.Impl(
          env.sessionService,
          env.configuration,
          TestEnvConfig.coreConfig,
          env.outbox,
          CapturingAuditEvents.shared(unavailable = true),
          UserDepartures.none,
        )
        val recordA = record1.copy(clients = List(ClientEntry(clientA.id, Instant.EPOCH)))
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(List(recordA))
          _ <- env.configuration.find.succeedsWith(Some(withBackChannel))
          _ <- env.outbox.submit.succeedsWith(())
          _ <- full.invalidateAllSessions(userId, RevocationCause.UserDeleted)
        yield assertTrue(env.outbox.submit.calls.map(_.audience.toList) == List(List(withBackChannel.id)))
      },
      test("a full audit queue does not undo forgetting a user agent: it is forgotten and the answer is true") {
        val env = Env()
        val full = LogoutService.Impl(
          env.sessionService,
          env.configuration,
          TestEnvConfig.coreConfig,
          env.outbox,
          CapturingAuditEvents.shared(unavailable = true),
          UserDepartures.none,
        )
        for
          _ <- env.sessionService.listDevicesByUser.succeedsWith(List(UserDevice(Some(agent), None, Nil)))
          _ <- env.sessionService.forgetUserAgent.succeedsWith(true)
          forgotten <- full.forgetUserAgent(userId, testUserAgentId)
        yield assertTrue(forgotten, env.sessionService.forgetUserAgent.calls.map((u, a) => (u, a)) == List((userId, testUserAgentId)))
      },
      test("the sessions of a deleted account are ended with the cause user_deleted") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(List(record1))
          _ <- env.configuration.find.succeedsWith(None)
          _ <- env.service.invalidateAllSessions(userId, RevocationCause.UserDeleted)
          drafts <- env.audit.recorded
        yield assertTrue(
          drafts.map(_.details) == List(AuthAuditDetails.SessionEnded(cause = "user_deleted", clients = 1)),
          // The same cause reaches the repository, where the user's revocation is written in the
          // transaction that ends their sessions.
          env.sessionService.invalidateAllByUser.calls == List((userId, RevocationCause.UserDeleted)),
        )
      },
      test("an administrator's sign-out everywhere is revoked for the cause admin_revoked") {
        val env = Env()
        for
          _ <- env.sessionService.invalidateAllByUser.succeedsWith(Nil)
          _ <- env.service.invalidateAllSessions(userId, RevocationCause.AdminRevoked)
        yield assertTrue(env.sessionService.invalidateAllByUser.calls == List((userId, RevocationCause.AdminRevoked)))
      },
    ),
  )
