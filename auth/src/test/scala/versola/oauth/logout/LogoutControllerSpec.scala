package versola.oauth.logout

import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import org.scalamock.stubs.Stub
import versola.auth.TestEnvConfig
import versola.oauth.client.model.ClientId
import versola.oauth.conversation.ConversationRenderService
import versola.oauth.model.{SessionCookie, State}
import versola.oauth.session.SessionService
import versola.oauth.session.model.{ClientEntry, PublicSessionId, SessionId, SessionInfo, SessionRecord, UserAgentId}
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.UnitSpecBase
import versola.util.http.{MovedReplay, NoopTracing, Observability}
import versola.util.{Base64, MAC}
import zio.*
import zio.http.*
import zio.prelude.{Equal, EqualOps}
import zio.test.*

import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.time.Instant
import java.util.UUID

object LogoutControllerSpec extends UnitSpecBase:

  private given Equal[URL] = Equal.default

  private val userId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  private val clientId1 = ClientId("client-1")
  private val rawSessionId = SessionId(Array.fill(32)(9.toByte))
  private val publicSessionId = PublicSessionId("public-session-1")
  private val sessionMac = MAC(Array.fill(32)(1.toByte))
  private val redirectUri = URL.decode("https://example.com/callback").toOption.get
  private val logoutUri = URL.decode("https://rp.example/logout").toOption.get
  private val testUserAgentId = UserAgentId(UUID.randomUUID())

  private val sessionRecord = SessionRecord(
    userId = userId,
    clients = List(ClientEntry(clientId1, Instant.EPOCH)),
    userAgentId = testUserAgentId,
    createdAt = Instant.EPOCH,
    amr = Map.empty,
    publicId = publicSessionId,
    expiresAt = Instant.EPOCH,
  )
  private val sessionInfo = SessionInfo(sessionMac, sessionRecord)

  private val logoutResult = LogoutService.LogoutResult(
    logoutUris = List(logoutUri),
    postLogoutRedirectUri = Some(redirectUri),
    state = Some("st-1"),
    clientId = None,
  )

  private def sessionCookieHeader(id: SessionId = rawSessionId): Header.Cookie =
    Header.Cookie(
      NonEmptyChunk(
        Cookie.Request(
          SessionCookie.name,
          SessionCookie(id, 1.hour, TestEnvConfig.coreConfig.security.sessionCookieSecret, cell = None).content,
        ),
      ),
    )

  private val malformedSessionCookieHeader: Header.Cookie =
    Header.Cookie(NonEmptyChunk(Cookie.Request(SessionCookie.name, "not-a-valid-cookie-payload")))

  private lazy val foreignKey: RSAPrivateKey =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair().getPrivate.asInstanceOf[RSAPrivateKey]

  private def idTokenHint(
      sid: String = publicSessionId,
      sub: String = "user-1",
      expiresInSeconds: Long = 3600,
      issuer: String = TestEnvConfig.coreConfig.jwt.issuer,
      audience: String = "test-client",
      signingKey: RSAPrivateKey = TestEnvConfig.privateKey,
  ): String =
    val header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test-key-id").`type`(JOSEObjectType.JWT).build()
    val claims = new JWTClaimsSet.Builder()
      .subject(sub)
      .claim("sid", sid)
      .issuer(issuer)
      .audience(audience)
      .jwtID(UUID.randomUUID().toString)
      .expirationTime(java.util.Date.from(Instant.now().plusSeconds(expiresInSeconds)))
      .build()
    val jwt = new SignedJWT(header, claims)
    jwt.sign(new RSASSASigner(signingKey))
    jwt.serialize()

  /** Mirrors `LogoutController.csrfToken`, so tests can produce a token that the
   *  controller under test will accept without exposing its internals. */
  private def csrfToken(
      id: SessionId,
      redirectUri: Option[String] = None,
      state: Option[String] = None,
  ): String =
    val canonical = List("logout-confirm", Base64.urlEncode(id), redirectUri.getOrElse(""), state.getOrElse(""))
      .map(part => s"${part.length}:$part")
      .mkString
    val mac = Array.ofDim[Byte](32)
    org.apache.commons.codec.digest.Blake3
      .initKeyedHash(TestEnvConfig.coreConfig.security.sessionCookieSecret)
      .update(canonical.getBytes(StandardCharsets.UTF_8))
      .doFinalize(mac)
    Base64.urlEncode(mac)

  private def postWithCsrf(csrfTokenValue: String): Request =
    Request.post(URL.root / "logout", Body.fromURLEncodedForm(Form.fromStrings("csrf_token" -> csrfTokenValue)))
      .addHeader(sessionCookieHeader())

  def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: (Stub[LogoutService], Stub[ConversationRenderService], Stub[SessionService]) => UIO[Unit] = (_, _, _) => ZIO.unit,
      verify: (Response, Stub[LogoutService], Stub[ConversationRenderService], Stub[SessionService]) => Task[TestResult] =
        (_, _, _, _) => ZIO.succeed(assertTrue(true)),
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        logoutService = stub[LogoutService]
        renderService = stub[ConversationRenderService]
        sessionService = stub[SessionService]
        // What a test that is not about moved sessions does not set: no tombstone, and no cookie to hand over
        _ <- sessionService.refuseMoved.succeedsWith(())
        _ <- sessionService.refuseMovedSid.succeedsWith(())
        _ <- sessionService.homeCookie.succeedsWith(None)
        tracing <- NoopTracing.layer.build

        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            LogoutController.routes
              .provideEnvironment(
                ZEnvironment(logoutService) ++
                  ZEnvironment(renderService) ++
                  ZEnvironment(sessionService) ++
                  ZEnvironment(TestEnvConfig.coreConfig) ++
                  ZEnvironment(TestEnvConfig.jwksService) ++
                  tracing,
              ),
          ),
        )
        _ <- setup(logoutService, renderService, sessionService)

        response <- client.batched(request)
        verifyResult <- verify(response, logoutService, renderService, sessionService)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  val spec = suite("LogoutController")(
    // versolauth/versola#1051: the session cookie names a session that moved to another cell with its user.
    suite("a session that moved with its user")(
      controllerTestCase(
        description = "GET /logout is answered 421 moved with the cell when an edge in front will send it again, and nothing is rendered or ended",
        request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()).addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.MisdirectedRequest,
        setup = (_, _, sessionService) =>
          sessionService.find.succeedsWith(None) *> sessionService.refuseMoved.failsWith(DepartureRefusal.Moved("kz-2")),
        verify = (response, logoutService, renderService, sessionService) =>
          response.body.asString.map(body =>
            assertTrue(
              body == """{"error":"moved","cell":"kz-2"}""",
              response.headers.get(Header.CacheControl).isDefined,
              response.headers.get(Header.SetCookie).isEmpty,
              sessionService.refuseMoved.calls === List(rawSessionId),
              renderService.renderLogout.calls.isEmpty,
              logoutService.logout.calls.isEmpty,
            ),
          ),
      ),
      controllerTestCase(
        description = "GET /logout with an id_token_hint and the cookie of a moved session is answered 421 moved the same way",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint()))
          .addHeader(sessionCookieHeader()).addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.MisdirectedRequest,
        setup = (_, _, sessionService) =>
          sessionService.find.succeedsWith(None) *> sessionService.refuseMoved.failsWith(DepartureRefusal.Moved("kz-2")),
        verify = (_, logoutService, renderService, _) =>
          ZIO.succeed(assertTrue(renderService.renderLogout.calls.isEmpty, logoutService.logout.calls.isEmpty)),
      ),
      controllerTestCase(
        description =
          "GET /logout with no edge in front is the generic logout page, as for an unknown cookie: no tombstone is asked, and no 421 is answered",
        request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()),
        expectedStatus = Status.Ok,
        setup = (_, renderService, sessionService) =>
          sessionService.find.succeedsWith(None) *> sessionService.refuseMoved.failsWith(DepartureRefusal.Moved("kz-2")) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, logoutService, renderService, sessionService) =>
          ZIO.succeed(assertTrue(
            sessionService.refuseMoved.calls.isEmpty,
            renderService.renderLogout.calls === List((Nil, None, None, None, None)),
            logoutService.logout.calls.isEmpty,
          )),
      ),
      controllerTestCase(
        description = "GET /logout with the header and a cookie that names no moved session is the generic logout page, exactly as before",
        request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()).addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.Ok,
        setup = (_, renderService, sessionService) =>
          sessionService.find.succeedsWith(None) *> sessionService.refuseMoved.succeedsWith(()) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, _, renderService, sessionService) =>
          ZIO.succeed(assertTrue(sessionService.refuseMoved.calls === List(rawSessionId), renderService.renderLogout.calls.nonEmpty)),
      ),
      controllerTestCase(
        description =
          "no 421 is answered on the cookie to a request that presents no session cookie: a hint alone whose session is not a moved one ends a session here or nothing",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint()))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.Ok,
        setup = (logoutService, renderService, _) =>
          logoutService.logout.succeedsWith(logoutResult) *> renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, _, _, sessionService) => ZIO.succeed(assertTrue(sessionService.refuseMoved.calls.isEmpty)),
      ),
      // The `id_token_hint` of the session that moved, and no cookie (versolauth/versola#557): the edge routes the request by the `sid` of the hint.
      controllerTestCase(
        description =
          "GET /logout with only the id_token_hint of a session that moved is answered 421 moved with the cell when an edge in front will send it again",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint()))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.MisdirectedRequest,
        setup = (_, _, sessionService) => sessionService.refuseMovedSid.failsWith(DepartureRefusal.Moved("kz-2")),
        verify = (response, logoutService, renderService, sessionService) =>
          response.body.asString.map(body =>
            assertTrue(
              body == """{"error":"moved","cell":"kz-2"}""",
              response.headers.get(Header.CacheControl).isDefined,
              sessionService.refuseMovedSid.calls === List(PublicSessionId(publicSessionId)),
              sessionService.refuseMoved.calls.isEmpty,
              renderService.renderLogout.calls.isEmpty,
              logoutService.logout.calls.isEmpty,
            ),
          ),
      ),
      controllerTestCase(
        description = "an id_token_hint alone with no edge in front is answered as before: the session is ended here, and no tombstone is asked",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint())),
        expectedStatus = Status.Ok,
        setup = (logoutService, renderService, sessionService) =>
          sessionService.refuseMovedSid.failsWith(DepartureRefusal.Moved("kz-2")) *> logoutService.logout.succeedsWith(logoutResult) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, logoutService, _, sessionService) =>
          ZIO.succeed(assertTrue(sessionService.refuseMovedSid.calls.isEmpty, logoutService.logout.calls.size == 1)),
      ),
      controllerTestCase(
        description = "an id_token_hint alone whose sid is no moved session is answered as before, with an edge in front too",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint()))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.Ok,
        setup = (logoutService, renderService, sessionService) =>
          sessionService.refuseMovedSid.succeedsWith(()) *> logoutService.logout.succeedsWith(logoutResult) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, logoutService, _, sessionService) =>
          ZIO.succeed(assertTrue(sessionService.refuseMovedSid.calls.size == 1, logoutService.logout.calls.size == 1)),
      ),
      controllerTestCase(
        description = "a lookup of the tombstones by sid that fails is a failure, not a session that is not there",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint()))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.InternalServerError,
        setup = (_, _, sessionService) => sessionService.refuseMovedSid.failsWith(RuntimeException("db down")),
      ),
      controllerTestCase(
        description = "an id_token_hint signed by a foreign key is dropped before any tombstone is asked: the generic logout page, no 421",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(signingKey = foreignKey)))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.Ok,
        setup = (_, renderService, sessionService) =>
          sessionService.refuseMovedSid.failsWith(DepartureRefusal.Moved("kz-2")) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, logoutService, _, sessionService) =>
          ZIO.succeed(assertTrue(sessionService.refuseMovedSid.calls.isEmpty, logoutService.logout.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "an id_token_hint of another issuer is dropped before any tombstone is asked, and gets exactly the answer it got before",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(issuer = "https://other.example")))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.Ok,
        setup = (_, renderService, sessionService) =>
          sessionService.refuseMovedSid.failsWith(DepartureRefusal.Moved("kz-2")) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, logoutService, _, sessionService) =>
          ZIO.succeed(assertTrue(sessionService.refuseMovedSid.calls.isEmpty, logoutService.logout.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "an id_token_hint that is not a token is dropped before any tombstone is asked",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", "not-a-token"))
          .addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.Ok,
        setup = (_, renderService, sessionService) =>
          sessionService.refuseMovedSid.failsWith(DepartureRefusal.Moved("kz-2")) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
        verify = (_, _, _, sessionService) => ZIO.succeed(assertTrue(sessionService.refuseMovedSid.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "a session found here is not asked of the tombstones",
        request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()).addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.Ok,
        setup = (_, renderService, sessionService) =>
          sessionService.find.succeedsWith(Some(sessionInfo)) *> renderService.renderLogoutConfirm.succeedsWith(
            Response.text("<html>confirm</html>"),
          ),
        verify = (_, _, _, sessionService) => ZIO.succeed(assertTrue(sessionService.refuseMoved.calls.isEmpty)),
      ),
      controllerTestCase(
        description = "a lookup of the tombstones that fails is a failure, not a session that is not there",
        request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()).addHeader(Header.Custom(MovedReplay.Header, MovedReplay.Value)),
        expectedStatus = Status.InternalServerError,
        setup = (_, _, sessionService) =>
          sessionService.find.succeedsWith(None) *> sessionService.refuseMoved.failsWith(RuntimeException("db down")),
      ),
      controllerTestCase(
        description =
          "the confirmation page of a session that moved here is given with the session under this cell's routing key, so that it posts here",
        request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()),
        expectedStatus = Status.Ok,
        setup = (_, renderService, sessionService) =>
          sessionService.find.succeedsWith(Some(sessionInfo)) *>
            renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")) *>
            sessionService.homeCookie.succeedsWith(
              Some(SessionCookie(
                rawSessionId,
                1.hour,
                TestEnvConfig.coreConfig.security.sessionCookieSecret,
                cell = TestEnvConfig.cellCoreConfig.cellId,
              )),
            ),
        verify = (response, _, _, sessionService) =>
          ZIO.succeed(assertTrue(
            response.headers(Header.SetCookie).map(_.value.name) == List(SessionCookie.name),
            response.headers(Header.SetCookie).head.value.content.startsWith("v1.kz-1."),
            sessionService.homeCookie.calls.size == 1,
          )),
      ),
      controllerTestCase(
        description = "a logout that ends the session expires the cookie and gives no other: one session cookie in the answer",
        request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint())).addHeader(sessionCookieHeader()),
        expectedStatus = Status.Ok,
        setup = (logoutService, renderService, sessionService) =>
          sessionService.find.succeedsWith(Some(sessionInfo)) *> logoutService.logout.succeedsWith(logoutResult) *>
            renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")) *>
            sessionService.homeCookie.succeedsWith(
              Some(SessionCookie(
                rawSessionId,
                1.hour,
                TestEnvConfig.coreConfig.security.sessionCookieSecret,
                cell = TestEnvConfig.cellCoreConfig.cellId,
              )),
            ),
        verify = (response, _, _, _) =>
          ZIO.succeed(assertTrue(
            response.headers(Header.SetCookie).map(_.value.name) == List(SessionCookie.name),
            response.headers(Header.SetCookie).head.value.maxAge.contains(Duration.Zero),
          )),
      ),
    ),
    controllerTestCase(
      description = "GET /logout with only a session cookie renders the confirmation page instead of logging out",
      request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")),
      verify = (response, logoutService, renderService, sessionService) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          sessionService.find.calls === List(rawSessionId),
          renderService.renderLogoutConfirm.calls == List((sessionInfo, csrfToken(rawSessionId), None, None, None)),
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description = "GET /logout forwards ui_locales to the confirmation page",
      request = Request.get((URL.root / "logout").addQueryParam("ui_locales", "ru en"))
        .addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")),
      verify = (_, _, renderService, _) =>
        ZIO.succeed(assertTrue(
          renderService.renderLogoutConfirm.calls == List((
            sessionInfo,
            csrfToken(rawSessionId),
            None,
            None,
            Some(List("ru", "en")),
          )),
        )),
    ),
    controllerTestCase(
      description = "GET /logout renders the signed-out page in the requested ui_locales, then Accept-Language",
      request = Request.get((URL.root / "logout").addQueryParam("ui_locales", "ru kk"))
        .addHeader(Header.AcceptLanguage.parse("de, fr;q=0.8").toOption.get),
      expectedStatus = Status.Ok,
      setup = (_, renderService, _) => renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, _, renderService, _) =>
        ZIO.succeed(assertTrue(renderService.renderLogout.calls === List((Nil, None, None, Some(List("ru", "kk", "de", "fr")), None)))),
    ),
    controllerTestCase(
      description = "GET /logout with a session cookie for an unknown session renders the generic logout page",
      request = Request.get(URL.root / "logout").addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(None) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls === List((Nil, None, None, None, None)),
        )),
    ),
    controllerTestCase(
      description = "POST /logout with a valid csrf_token logs out the session and clears the cookie",
      request = postWithCsrf(csrfToken(rawSessionId)),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (response, logoutService, _, sessionService) =>
        ZIO.succeed(assertTrue(
          sessionService.find.calls === List(rawSessionId),
          logoutService.logout.calls === List((Right(rawSessionId), None, None)),
          response.headers.get(Header.SetCookie).exists { h =>
            h.renderedValue.contains(SessionCookie.name) && h.renderedValue.contains("Max-Age=0")
          },
        )),
    ),
    controllerTestCase(
      description =
        "POST /logout for a user who is leaving is the page that offers to try again, 503 as the page gives it: the session and its cookie are left",
      request = postWithCsrf(csrfToken(rawSessionId)),
      expectedStatus = Status.ServiceUnavailable,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *> logoutService.logout.failsWith(DepartureRefusal.Leaving) *>
          renderService.renderLogoutUnavailable.succeedsWith(Response.text("<html>try again</html>").status(Status.ServiceUnavailable)),
      verify = (response, _, renderService, _) =>
        response.body.asString.map(body =>
          assertTrue(
            body == "<html>try again</html>",
            renderService.renderLogoutUnavailable.calls == List((None, DepartureRefusal.RetryAfterSeconds)),
            renderService.renderLogout.calls.isEmpty,
            response.headers.get(Header.SetCookie).isEmpty,
          ),
        ),
    ),
    controllerTestCase(
      description = "POST /logout rejects a token bound to a different post_logout_redirect_uri",
      request = Request.post(
        URL.root / "logout",
        Body.fromURLEncodedForm(Form.fromStrings(
          "csrf_token" -> csrfToken(rawSessionId, Some(redirectUri.encode), Some("st-9")),
          "post_logout_redirect_uri" -> "https://attacker.example/callback",
          "state" -> "st-9",
        )),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Forbidden,
      verify = (response, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls.isEmpty,
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description = "POST /logout without a csrf_token returns 403 without logging out or rendering the signed-out page",
      request = Request.post(URL.root / "logout", Body.empty).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Forbidden,
      verify = (response, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls.isEmpty,
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description = "POST /logout with an invalid csrf_token returns 403 without logging out or rendering the signed-out page",
      request = postWithCsrf("not-the-right-token"),
      expectedStatus = Status.Forbidden,
      verify = (response, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls.isEmpty,
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description = "resolves identifier from id_token_hint when no session cookie is present",
      request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint())),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, _) =>
        logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) =>
        ZIO.succeed(assertTrue(logoutService.logout.calls === List((Left(publicSessionId), None, None)))),
    ),
    controllerTestCase(
      description = "GET /logout with a session cookie and a matching id_token_hint logs out immediately",
      request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(sid = publicSessionId)))
        .addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, sessionService) =>
        ZIO.succeed(assertTrue(
          sessionService.find.calls === List(rawSessionId),
          logoutService.logout.calls === List((Right(rawSessionId), None, None)),
        )),
    ),
    controllerTestCase(
      description =
        "GET /logout with a session cookie and an id_token_hint of another session asks for confirmation: the session stays and no signed-out page is shown",
      request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(sid = "other-sid")))
        .addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")),
      verify = (response, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls.isEmpty,
          renderService.renderLogoutConfirm.calls == List((sessionInfo, csrfToken(rawSessionId), None, None, None)),
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description = "GET /logout with a stale id_token_hint keeps the post_logout_redirect_uri and state on the confirmation, signed to the session",
      request = Request.get(
        (URL.root / "logout")
          .addQueryParam("id_token_hint", idTokenHint(sid = "other-sid"))
          .addQueryParam("post_logout_redirect_uri", redirectUri.encode)
          .addQueryParam("state", "st-9"),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")),
      verify = (_, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogoutConfirm.calls == List((
            sessionInfo,
            csrfToken(rawSessionId, Some(redirectUri.encode), Some("st-9")),
            Some(redirectUri.encode),
            Some("st-9"),
            None,
          )),
        )),
    ),
    controllerTestCase(
      description =
        "GET /logout with a stale id_token_hint of another user and another client still asks for confirmation and ends nothing",
      request = Request.get(
        (URL.root / "logout").addQueryParam(
          "id_token_hint",
          idTokenHint(sid = "other-sid", sub = "00000000-0000-0000-0000-00000000dead", audience = "another-client"),
        ),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")),
      verify = (response, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls.isEmpty,
          renderService.renderLogoutConfirm.calls == List((sessionInfo, csrfToken(rawSessionId), None, None, None)),
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description =
        "POST /logout confirming after a hint mismatch passes the post_logout_redirect_uri and state to LogoutService, and clears the cookie",
      request = Request.post(
        URL.root / "logout",
        Body.fromURLEncodedForm(Form.fromStrings(
          "csrf_token" -> csrfToken(rawSessionId, Some(redirectUri.encode), Some("st-9")),
          "post_logout_redirect_uri" -> redirectUri.encode,
          "state" -> "st-9",
        )),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (response, logoutService, _, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls === List((Right(rawSessionId), Some(redirectUri), Some(State("st-9")))),
          response.headers.get(Header.SetCookie).exists(_.renderedValue.contains("Max-Age=0")),
        )),
    ),
    controllerTestCase(
      description = "GET /logout with an id_token_hint of another session, when the cookie's own session is gone, renders the signed-out page",
      request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(sid = "other-sid")))
        .addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(None) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogoutConfirm.calls.isEmpty,
          renderService.renderLogout.calls === List((Nil, None, None, None, None)),
        )),
    ),
    controllerTestCase(
      description = "returns 200 OK without calling LogoutService or clearing the cookie when no identifier is present",
      request = Request.get(URL.root / "logout"),
      expectedStatus = Status.Ok,
      setup = (_, renderService, _) => renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (response, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls == List((Nil, None, None, None, None)),
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description = "returns 200 OK without calling LogoutService and drops the redirect when no identifier is present",
      request = Request.get((URL.root / "logout").addQueryParam("post_logout_redirect_uri", redirectUri.encode)),
      expectedStatus = Status.Ok,
      setup = (_, renderService, _) => renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls == List((Nil, None, None, None, None)),
        )),
    ),
    controllerTestCase(
      description = "falls back to id_token_hint when the session cookie is present but malformed",
      request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint()))
        .addHeader(malformedSessionCookieHeader),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, _) =>
        logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, sessionService) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls === List((Left(publicSessionId), None, None)),
          sessionService.find.calls.isEmpty,
        )),
    ),
    controllerTestCase(
      description = "accepts an expired id_token_hint (RP-Initiated Logout 1.0 §2) and ends the session it names",
      request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(expiresInSeconds = -7200))),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, _) =>
        logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) =>
        ZIO.succeed(assertTrue(logoutService.logout.calls === List((Left(publicSessionId), None, None)))),
    ),
    controllerTestCase(
      description = "does not accept an expired id_token_hint with a foreign issuer",
      request = Request.get(
        (URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(expiresInSeconds = -7200, issuer = "https://evil.example")),
      ),
      expectedStatus = Status.Ok,
      setup = (_, renderService, _) => renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) => ZIO.succeed(assertTrue(logoutService.logout.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "does not accept an expired id_token_hint signed by an unknown key",
      request = Request.get(
        (URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(expiresInSeconds = -7200, signingKey = foreignKey)),
      ),
      expectedStatus = Status.Ok,
      setup = (_, renderService, _) => renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) => ZIO.succeed(assertTrue(logoutService.logout.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "treats a malformed id_token_hint as no identifier",
      request = Request.get((URL.root / "logout").addQueryParam("id_token_hint", "not-a-jwt")),
      expectedStatus = Status.Ok,
      setup = (_, renderService, _) => renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) =>
        ZIO.succeed(assertTrue(logoutService.logout.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "GET /logout binds post_logout_redirect_uri and state into the confirmation token",
      request = Request.get(
        (URL.root / "logout")
          .addQueryParam("post_logout_redirect_uri", redirectUri.encode)
          .addQueryParam("state", "st-9"),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")),
      verify = (_, _, renderService, _) =>
        ZIO.succeed(assertTrue(
          renderService.renderLogoutConfirm.calls == List((
            sessionInfo,
            csrfToken(rawSessionId, Some(redirectUri.encode), Some("st-9")),
            Some(redirectUri.encode),
            Some("st-9"),
            None,
          )),
        )),
    ),
    controllerTestCase(
      description = "forwards post_logout_redirect_uri and state form fields to LogoutService after confirmation",
      request = Request.post(
        URL.root / "logout",
        Body.fromURLEncodedForm(Form.fromStrings(
          "csrf_token" -> csrfToken(rawSessionId, Some(redirectUri.encode), Some("st-9")),
          "post_logout_redirect_uri" -> redirectUri.encode,
          "state" -> "st-9",
        )),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls === List((Right(rawSessionId), Some(redirectUri), Some("st-9"))),
        )),
    ),
    controllerTestCase(
      description = "POST /logout ignores post_logout_redirect_uri passed only as a query param",
      request = Request.post(
        (URL.root / "logout").addQueryParam("post_logout_redirect_uri", redirectUri.encode),
        Body.fromURLEncodedForm(Form.fromStrings("csrf_token" -> csrfToken(rawSessionId))),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls === List((Right(rawSessionId), None, None)),
        )),
    ),
    controllerTestCase(
      description = "POST /logout with a valid csrf_token but an unknown session still logs out and clears the cookie",
      // Also carries post_logout_redirect_uri so this exercises the same-branch URL.decode(...)
      // call, not just the case None => performLogout(...) match arm.
      request = Request.post(
        URL.root / "logout",
        Body.fromURLEncodedForm(Form.fromStrings(
          "csrf_token" -> csrfToken(rawSessionId, Some(redirectUri.encode)),
          "post_logout_redirect_uri" -> redirectUri.encode,
        )),
      ).addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(None) *>
          logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (response, logoutService, _, sessionService) =>
        ZIO.succeed(assertTrue(
          sessionService.find.calls === List(rawSessionId),
          logoutService.logout.calls === List((Right(rawSessionId), Some(redirectUri), None)),
          response.headers.get(Header.SetCookie).exists { h =>
            h.renderedValue.contains(SessionCookie.name) && h.renderedValue.contains("Max-Age=0")
          },
        )),
    ),
    controllerTestCase(
      description = "POST /logout with a session cookie and a matching id_token_hint logs out immediately without csrf",
      request = Request.post((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(sid = publicSessionId)), Body.empty)
        .addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, sessionService) =>
        ZIO.succeed(assertTrue(
          sessionService.find.calls === List(rawSessionId),
          logoutService.logout.calls === List((Right(rawSessionId), None, None)),
        )),
    ),
    controllerTestCase(
      description =
        "POST /logout with a session cookie and an id_token_hint of another session asks for confirmation: the session stays and no signed-out page is shown",
      request = Request.post((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint(sid = "other-sid")), Body.empty)
        .addHeader(sessionCookieHeader()),
      expectedStatus = Status.Ok,
      setup = (_, renderService, sessionService) =>
        sessionService.find.succeedsWith(Some(sessionInfo)) *>
          renderService.renderLogoutConfirm.succeedsWith(Response.text("<html>confirm</html>")),
      verify = (response, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls.isEmpty,
          renderService.renderLogoutConfirm.calls == List((sessionInfo, csrfToken(rawSessionId), None, None, None)),
          response.headers.get(Header.SetCookie).isEmpty,
        )),
    ),
    controllerTestCase(
      description = "POST /logout resolves identifier from id_token_hint when no session cookie is present",
      request = Request.post((URL.root / "logout").addQueryParam("id_token_hint", idTokenHint()), Body.empty),
      expectedStatus = Status.Ok,
      setup = (logoutService, renderService, _) =>
        logoutService.logout.succeedsWith(logoutResult) *>
          renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, _, _) =>
        ZIO.succeed(assertTrue(logoutService.logout.calls === List((Left(publicSessionId), None, None)))),
    ),
    controllerTestCase(
      description = "POST /logout returns 200 OK without calling LogoutService when no identifier is present",
      request = Request.post(URL.root / "logout", Body.empty),
      expectedStatus = Status.Ok,
      setup = (_, renderService, _) => renderService.renderLogout.succeedsWith(Response.text("<html>logout</html>")),
      verify = (_, logoutService, renderService, _) =>
        ZIO.succeed(assertTrue(
          logoutService.logout.calls.isEmpty,
          renderService.renderLogout.calls == List((Nil, None, None, None, None)),
        )),
    ),
  )
