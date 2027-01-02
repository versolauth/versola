package versola.oauth.userinfo

import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import org.scalamock.stubs.Stub
import versola.auth.TestEnvConfig
import versola.oauth.client.EdgeRegistrySyncClient.{RegisteredEdge, Registry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ApplicationType
import versola.oauth.client.model.{AuthMethod, ClientId, OAuthClientRecord, ScopeToken, TenantId}
import versola.oauth.clientauth.ClientAuthentication
import versola.oauth.dpop.DpopService
import versola.oauth.jwks.JwksService
import versola.oauth.logout.BackChannelOutbox
import versola.oauth.model.RefreshToken
import versola.oauth.mtls.{ClientCertificate, EdgeCertificateTrust, RelayedCaller}
import versola.oauth.revocation.AuthRevocationRepository
import versola.oauth.revoke.AccessTokenRevocationService
import versola.oauth.session.model.SessionId
import versola.oauth.session.model.{PublicSessionId, RefreshTokenFamilyId}
import versola.oauth.userinfo.model.{UserInfoError, UserInfoResponse}
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, UserDepartures}
import versola.util.http.{ControllerSpec, NoopTracing, Observability}
import versola.util.revocation.{
  Revocation,
  RevocationCache,
  RevocationConfig,
  RevocationKey,
  RevocationNotifications,
  RevocationPage,
  RevocationRepository,
}
import versola.util.{CoreConfig, Dpop, EdgeIdentityNames, MAC, TestCertificates, UnitSpecBase}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.stream.ZStream
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.{RSAPrivateKey, RSAPublicKey}
import java.time.Instant
import java.util.{Date, UUID}

object UserInfoControllerSpec extends UnitSpecBase:

  val userId1 = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  val clientId1 = ClientId("test-client-1")
  val tenantId1 = TenantId("tenant-1")
  val boundJkt1 = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"

  /** What the deployment advertises in `dpop_signing_alg_values_supported`. This endpoint is
    * presented with a binding rather than making one, so this is the whole of what a proof is
    * held to here -- no client registration narrows it. */
  val deploymentDpopAlgorithms = Set(Dpop.Algorithm.ES256, Dpop.Algorithm.PS256)

  /** The certificate a token bound by RFC 8705 §3 was issued over, and the thumbprint its
    * `cnf.x5t#S256` therefore carries. */
  val clientCertificate: ClientCertificate = TestEnvConfig.clientCertificate
  val boundThumbprint1 = clientCertificate.thumbprint

  /** The token's client, as the lookups made for it (nonce policy, signing key of a JWT response)
    * find it. */
  val client1 = OAuthClientRecord(
    id = clientId1,
    tenantId = tenantId1,
    clientName = Map("en" -> "Test Client"),
    redirectUris = Set("https://example.com/callback"),
    scope = Set(ScopeToken.OpenId),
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

  val userInfoResponse = UserInfoResponse(
    claims = Map(
      "sub" -> Json.Str(userId1.toString),
      "name" -> Json.Str("John Doe"),
      "email" -> Json.Str("john@example.com"),
    ),
  )

  def createAccessToken(
      userId: UserId,
      clientId: ClientId,
      scope: Set[ScopeToken],
      config: CoreConfig,
      cnfJkt: Option[String] = None,
      cnfX5tS256: Option[String] = None,
      family: Option[String] = None,
      session: Option[String] = None,
      issuedAt: Instant = Instant.now(),
  ): String =
    val now = issuedAt
    val builder = new JWTClaimsSet.Builder()
      .subject(userId.toString)
      .claim("client_id", clientId.toString)
      .claim("scope", scope.map(_.toString).mkString(" "))
      .claim("jti", "test-access-token-id")
      .audience("https://api.example.com")
      .issuer(config.jwt.issuer)
      .issueTime(Date.from(now))
      .expirationTime(Date.from(now.plusSeconds(3600)))
    family.foreach(fam => builder.claim("fam", fam))
    session.foreach(sid => builder.claim("sid", sid))
    val confirmation = new java.util.LinkedHashMap[String, String]()
    cnfJkt.foreach(jkt => confirmation.put("jkt", jkt))
    cnfX5tS256.foreach(thumbprint => confirmation.put("x5t#S256", thumbprint))
    if !confirmation.isEmpty then builder.claim("cnf", confirmation)
    val claims = builder.build()

    val header = new com.nimbusds.jose.JWSHeader.Builder(JWSAlgorithm.RS256)
      .keyID("test-key-id")
      .`type`(new JOSEObjectType("at+jwt"))
      .build()

    val jwt = new SignedJWT(header, claims)
    val signer = new RSASSASigner(config.jwt.privateKey)
    jwt.sign(signer)
    jwt.serialize()

  /** A cell where every user is refused as `refusal` says. */
  private def departuresOf(refusal: DepartureRefusal): UserDepartures =
    new UserDepartures:
      override def refuse(userId: UserId) = ZIO.fail(refusal)
      override def refuseToken(token: MAC.Of[RefreshToken], clientId: versola.oauth.client.model.ClientId) = ZIO.fail(refusal)
      override def refuseSession(id: MAC.Of[SessionId]) = ZIO.fail(refusal)
      override def refuseSessionOf(publicId: PublicSessionId) = ZIO.fail(refusal)

  def userInfoTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Stub[UserInfoService] => UIO[Unit] = _ => ZIO.unit,
      dpopSetup: Stub[DpopService] => UIO[Unit] = _ => ZIO.unit,
      // Which certificates on the mutual-TLS listener are an edge's. None by default: a deployment
      // without `edge-trusted-certificates`.
      edgeTrust: EdgeCertificateTrust = EdgeCertificateTrust.none,
      // The lookups made against the token's client: (RFC 9449 §8) whether that client's tenant demands a nonce, and the tenant
      // whose key signs a JWT-formatted response -- plus (§5.1) the deployment's advertised
      // algorithms, which are not per-client. Defaults to the fixture client every test above
      // assumes, with no nonce required.
      oAuthConfigurationSetup: Stub[OAuthConfigurationService] => UIO[Unit] = service =>
        service.find.succeedsWith(Some(client1)) *> service.get.succeedsWith(client1) *>
          service.requireDpopNonce.succeedsWith(false) *>
          service.getDpopSigningAlgorithms.succeedsWith(deploymentDpopAlgorithms) *>
          service.getMtlsCertificateSource.succeedsWith(None),
      // RFC 8705 §3: what the tenant's proxy forwarded for the token's client. `None` is a
      // tenant that forwards nothing, which is what every test of an unbound token is.
      clientAuthenticationSetup: Stub[ClientAuthentication] => UIO[Unit] =
        _.certificateForClient.succeedsWith(None),
      verify: Response => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
      verifyDpop: Stub[DpopService] => Task[TestResult] = _ => ZIO.succeed(assertTrue(true)),
      config: CoreConfig = TestEnvConfig.coreConfig,
      // Dispatches `request` straight at the routes instead of through `TestClient`, for the
      // cases whose point is a field of the request object itself: a certificate is a property
      // of the connection, and TestClient's simulated round trip does not carry one, so a
      // request sent through it always reaches the handler with `remoteCertificate` empty. The
      // routes are identically wired either way.
      dispatchDirectly: Boolean = false,
      // What the replica's list of revoked access tokens holds when the request arrives. The list and
      // the service over it are the real ones; only the database behind the list is a stub.
      revocations: List[Revocation] = Nil,
      departures: UserDepartures = UserDepartures.none,
      // The edge that relayed the request with the client's certificate, as the gate of the relayed endpoints sets it.
      // Only with `dispatchDirectly`: the caller is a property of the request's fiber.
      relayedBy: Option[RelayedCaller] = None,
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        userInfoService = stub[UserInfoService]
        dpopService = stub[DpopService]
        oAuthConfigurationService = stub[OAuthConfigurationService]
        clientAuthentication = stub[ClientAuthentication]
        jwksService = TestEnvConfig.jwksService
        tracing <- NoopTracing.layer.build
        revocationRepository = stub[AuthRevocationRepository]
        _ <- revocationRepository.activeSince.succeedsWith(RevocationPage(revocations, None, hasMore = false))
        revocationCache <- RevocationCache.live.build.provideSomeEnvironment[Scope](
          _ ++ ZEnvironment[RevocationRepository, RevocationNotifications, RevocationConfig](
            revocationRepository,
            new RevocationNotifications:
              override def notifications =
                ZStream.empty
            ,
            config.revocationOrDefault,
          ),
        )
        accessTokenRevocation = AccessTokenRevocationService.Impl(stub[BackChannelOutbox], revocationRepository, revocationCache.get)

        routes = Observability.handleErrors(
          UserInfoController.routes
            .provideEnvironment(
              ZEnvironment(userInfoService) ++ ZEnvironment(config) ++ ZEnvironment(jwksService) ++
                ZEnvironment(dpopService) ++ ZEnvironment(edgeTrust) ++
                ZEnvironment(oAuthConfigurationService) ++ ZEnvironment(clientAuthentication) ++
                ZEnvironment[AccessTokenRevocationService](accessTokenRevocation) ++
                ZEnvironment[UserDepartures](departures) ++
                tracing,
            ),
        )
        _ <- TestClient.addRoutes(routes)
        _ <- setup(userInfoService)
        _ <- dpopSetup(dpopService)
        _ <- oAuthConfigurationSetup(oAuthConfigurationService)
        _ <- clientAuthenticationSetup(clientAuthentication)

        response <-
          if !dispatchDirectly then client.batched(request)
          else relayedBy.fold(routes.runZIO(request))(caller => RelayedCaller.duringForTest(caller)(routes.runZIO(request)))
        verifyResult <- verify(response)
        verifyDpopResult <- verifyDpop(dpopService)
      yield assertTrue(response.status == expectedStatus) && verifyResult && verifyDpopResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  val spec = suite("UserInfoController")(
    // versolauth/versola#1051: a user who is leaving is not served, and a token of one who moved is told where they went.
    suite("a user who is leaving or has moved")(
      userInfoTestCase(
        description = "answers a token of a user who moved with 421 and exactly the cell, and reads nothing of the user",
        request = Request.get(url = URL.empty / "userinfo").addHeader(
          Header.Authorization.Bearer(createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig)),
        ),
        expectedStatus = Status.MisdirectedRequest,
        departures = departuresOf(DepartureRefusal.Moved("kz-2")),
        verify = response =>
          for body <- response.body.asString
          yield assertTrue(body == """{"error":"moved","cell":"kz-2"}"""),
      ),
      userInfoTestCase(
        description = "answers a token of a leaving user with 503, Retry-After: 2 and temporarily_unavailable",
        request = Request.get(url = URL.empty / "userinfo").addHeader(
          Header.Authorization.Bearer(createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig)),
        ),
        expectedStatus = Status.ServiceUnavailable,
        departures = departuresOf(DepartureRefusal.Leaving),
        verify = response =>
          for body <- response.body.asString
          yield assertTrue(
            response.header(Header.RetryAfter).exists(_.renderedValue == "2"),
            body.contains(""""error":"temporarily_unavailable""""),
          ),
      ),
      userInfoTestCase(
        description = "does not tell a request with no token, or a token that does not verify, where a user is",
        request = Request.get(url = URL.empty / "userinfo").addHeader(Header.Authorization.Bearer("not-a-token")),
        expectedStatus = Status.Unauthorized,
        departures = departuresOf(DepartureRefusal.Moved("kz-2")),
        verify = response => ZIO.succeed(assertTrue(response.header(Header.WWWAuthenticate).exists(_.renderedValue.contains("invalid_token")))),
      ),
      userInfoTestCase(
        description = "does not tell a bound token presented without its proof where its user is",
        request = Request.get(url = URL.empty / "userinfo").addHeader(
          Header.Authorization.Bearer(
            createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig, cnfJkt = Some(boundJkt1)),
          ),
        ),
        expectedStatus = Status.Unauthorized,
        departures = departuresOf(DepartureRefusal.Moved("kz-2")),
      ),
      userInfoTestCase(
        description = "serves a user who is not leaving as before, and a token the old cell issued while the user is here",
        request = Request.get(url = URL.empty / "userinfo").addHeader(
          Header.Authorization.Bearer(createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig)),
        ),
        expectedStatus = Status.Ok,
        setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
      ),
    ),
    suite("GET /userinfo")(
      userInfoTestCase(
        description = "successfully return user info as JSON",
        request = Request.get(
          url = URL.empty / "userinfo",
        ).addHeader(
          Header.Authorization.Bearer(
            createAccessToken(
              userId1,
              clientId1,
              Set(ScopeToken.OpenId, ScopeToken("profile")),
              TestEnvConfig.coreConfig,
            ),
          ),
        ),
        expectedStatus = Status.Ok,
        setup = userInfoService =>
          userInfoService.getUserInfo.succeedsWith(userInfoResponse),
        verify = response =>
          for
            body <- response.body.asString
            userInfo <- ZIO.fromEither(body.fromJson[UserInfoResponse]).mapError(new RuntimeException(_))
          yield assertTrue(
            userInfo.claims.contains("sub"),
            userInfo.claims.get("sub").contains(Json.Str(userId1.toString)),
            userInfo.claims.contains("name"),
            userInfo.claims.contains("email"),
          ),
      ),
      userInfoTestCase(
        description = "successfully return user info as JWT when Accept: application/jwt",
        request = Request.get(
          url = URL.empty / "userinfo",
        ).addHeader(
          Header.Authorization.Bearer(
            createAccessToken(
              userId1,
              clientId1,
              Set(ScopeToken.OpenId, ScopeToken("profile")),
              TestEnvConfig.coreConfig,
            ),
          ),
        ).addHeader(Header.Accept(MediaType.application.jwt)),
        expectedStatus = Status.Ok,
        setup = userInfoService =>
          userInfoService.getUserInfo.succeedsWith(userInfoResponse),
        verify = response =>
          for
            contentType <- ZIO.fromOption(response.header(Header.ContentType))
              .orElseFail(new RuntimeException("Missing Content-Type header"))
            body <- response.body.asString
          yield assertTrue(
            contentType.mediaType == MediaType.application.jwt,
            body.nonEmpty,
            body.split("\\.").length == 3, // JWT has 3 parts
          ),
      ),
      userInfoTestCase(
        description = "fail with Unauthorized when Bearer token is missing",
        request = Request.get(
          url = URL.empty / "userinfo",
        ),
        expectedStatus = Status.Unauthorized,
        verify = response =>
          for
            wwwAuth <- ZIO.fromOption(response.header(Header.WWWAuthenticate))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(
            wwwAuth.renderedValue.contains("Bearer"),
            wwwAuth.renderedValue.contains("invalid_request"),
          ),
      ),
      userInfoTestCase(
        description = "fail with Unauthorized when access token is invalid",
        request = Request.get(
          url = URL.empty / "userinfo",
        ).addHeader(Header.Authorization.Bearer("invalid.jwt.token")),
        expectedStatus = Status.Unauthorized,
        verify = response =>
          for
            wwwAuth <- ZIO.fromOption(response.header(Header.WWWAuthenticate))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(
            wwwAuth.renderedValue.contains("invalid_token"),
          ),
      ),
      userInfoTestCase(
        description = "fail with Unauthorized when token has insufficient scope (missing openid)",
        request = Request.get(
          url = URL.empty / "userinfo",
        ).addHeader(
          Header.Authorization.Bearer(
            createAccessToken(
              userId1,
              clientId1,
              Set(ScopeToken("profile")), // Missing openid scope
              TestEnvConfig.coreConfig,
            ),
          ),
        ),
        expectedStatus = Status.Unauthorized,
        // No setup needed - controller checks scope before calling service
        verify = response =>
          for
            wwwAuth <- ZIO.fromOption(response.header(Header.WWWAuthenticate))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(
            wwwAuth.renderedValue.contains("insufficient_scope"),
          ),
      ),
      locally {
        val boundAccessToken = createAccessToken(
          userId1,
          clientId1,
          Set(ScopeToken.OpenId),
          TestEnvConfig.coreConfig,
          cnfJkt = Some(boundJkt1),
        )
        userInfoTestCase(
          description = "successfully return user info for a DPoP-bound token presented with a valid proof",
          request = Request.get(url = URL.empty / "userinfo")
            .addHeader(Header.Custom("Authorization", s"DPoP $boundAccessToken"))
            .addHeader(Header.Custom("DPoP", "proof-jwt-placeholder")),
          expectedStatus = Status.Ok,
          setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
          dpopSetup = dpopService =>
            dpopService.verify.succeedsWith(
              Dpop.Proof(
                jkt = boundJkt1,
                jti = "proof-jti-1",
                iat = Instant.now(),
                nonce = None,
                ath = Some(Dpop.ath(boundAccessToken)),
              ),
            ),
          verify = response =>
            for
              body <- response.body.asString
              userInfo <- ZIO.fromEither(body.fromJson[UserInfoResponse]).mapError(new RuntimeException(_))
            yield assertTrue(userInfo.claims.contains("sub")),
        )
      },
      // RFC 9449 §4.3 with RFC 8705 §5: this endpoint answers at two addresses, and a client
      // that followed the `mtls_endpoint_aliases` one called a different authority -- which
      // §4.3 then obliges it to stamp into `htu`. Held to the issuer's address on both
      // listeners, a correct proof would be rejected, and a DPoP-bound token could not be
      // presented over mutual TLS at all.
      locally {
        val boundAccessToken = createAccessToken(
          userId1,
          clientId1,
          Set(ScopeToken.OpenId),
          TestEnvConfig.coreConfig,
          cnfJkt = Some(boundJkt1),
        )
        val boundRequest = Request.get(url = URL.empty / "userinfo")
          .addHeader(Header.Custom("Authorization", s"DPoP $boundAccessToken"))
          .addHeader(Header.Custom("DPoP", "proof-jwt-placeholder"))
        val boundProof = Dpop.Proof(
          jkt = boundJkt1,
          jti = "proof-jti-mtls",
          iat = Instant.now(),
          nonce = None,
          ath = Some(Dpop.ath(boundAccessToken)),
        )
        suite("htu across the two listeners")(
          userInfoTestCase(
            description = "hold a proof arriving over the mutual-TLS listener to that listener's own address",
            // `ClientAuth.Required` puts a certificate on every request that reaches a handler
            // there; which certificate is irrelevant, only that there is one.
            request = boundRequest.copy(remoteCertificate = Some(TestCertificates.generate().certificate)),
            expectedStatus = Status.Ok,
            setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
            dpopSetup = _.verify.succeedsWith(boundProof),
            verifyDpop = dpopService =>
              ZIO.succeed(assertTrue(
                dpopService.verify.calls.map(_._3) ==
                  List(s"${TestEnvConfig.mutualTlsExternalUrl}/userinfo"),
              )),
            config = TestEnvConfig.coreConfigWithMutualTls,
            dispatchDirectly = true,
          ),
          userInfoTestCase(
            description = "hold a proof arriving on the main listener to the issuer's address, listener or no listener",
            request = boundRequest,
            expectedStatus = Status.Ok,
            setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
            dpopSetup = _.verify.succeedsWith(boundProof),
            verifyDpop = dpopService =>
              ZIO.succeed(assertTrue(
                dpopService.verify.calls.map(_._3) ==
                  List(s"${TestEnvConfig.coreConfig.jwt.issuer.stripSuffix("/")}/userinfo"),
              )),
            config = TestEnvConfig.coreConfigWithMutualTls,
            dispatchDirectly = true,
          ),
        )
      },
      locally {
        val boundAccessToken = createAccessToken(
          userId1,
          clientId1,
          Set(ScopeToken.OpenId),
          TestEnvConfig.coreConfig,
          cnfJkt = Some(boundJkt1),
        )
        val boundRequest = Request.get(url = URL.empty / "userinfo")
          .addHeader(Header.Custom("Authorization", s"DPoP $boundAccessToken"))
          .addHeader(Header.Custom("DPoP", "proof-jwt-placeholder"))
        def boundProof(nonce: Option[String]) = Dpop.Proof(
          jkt = boundJkt1,
          jti = "proof-jti-1",
          iat = Instant.now(),
          nonce = nonce,
          ath = Some(Dpop.ath(boundAccessToken)),
        )
        suite("DPoP nonce")(
          // RFC 9449 §8 is the tenant setting of the client the token was issued to rather than
          // a property of this endpoint, so what has to be asserted is that the setting is what
          // reaches the check.
          userInfoTestCase(
            description = "do not demand a nonce unless the token's client tenant asks for one",
            request = boundRequest,
            expectedStatus = Status.Ok,
            setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
            dpopSetup = _.verify.succeedsWith(boundProof(nonce = None)),
            verifyDpop = dpopService =>
              ZIO.succeed(assertTrue(dpopService.verify.calls.map(_._4) == List(false))),
          ),
          userInfoTestCase(
            description = "require a nonce on every proof once the token's client tenant asks for one",
            request = boundRequest,
            expectedStatus = Status.Ok,
            setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
            dpopSetup = _.verify.succeedsWith(boundProof(nonce = Some("srv-nonce"))),
            verifyDpop = dpopService =>
              ZIO.succeed(assertTrue(dpopService.verify.calls.map(_._4) == List(true))),
            oAuthConfigurationSetup = service =>
              service.find.succeedsWith(Some(client1)) *> service.requireDpopNonce.succeedsWith(true) *>
                service.getDpopSigningAlgorithms.succeedsWith(deploymentDpopAlgorithms),
          ),
          // §9: the nonce travels in its own header rather than in the challenge, and the client
          // is expected to retry once over it -- so the refusal has to carry both.
          userInfoTestCase(
            description = "answer a nonce challenge with use_dpop_nonce and serve the nonce in DPoP-Nonce",
            request = boundRequest,
            expectedStatus = Status.Unauthorized,
            dpopSetup = _.verify.failsWith(DpopService.Error.NonceRequired("fresh-nonce")),
            verify = response =>
              ZIO.succeed(assertTrue(
                response.headers.get("WWW-Authenticate").exists(_.contains("use_dpop_nonce")),
                response.headers.get("DPoP-Nonce").contains("fresh-nonce"),
              )),
            oAuthConfigurationSetup = service =>
              service.find.succeedsWith(Some(client1)) *> service.requireDpopNonce.succeedsWith(true) *>
                service.getDpopSigningAlgorithms.succeedsWith(deploymentDpopAlgorithms),
          ),
        )
      },
      locally {
        val boundAccessToken = createAccessToken(
          userId1,
          clientId1,
          Set(ScopeToken.OpenId),
          TestEnvConfig.coreConfig,
          cnfJkt = Some(boundJkt1),
        )
        // §5.1: the token was bound at `/token` against the client's registration as it stood
        // then, and a key too weak for that registration never received a `cnf.jkt`. Holding
        // the proof to the registration as it stands *now* would make narrowing it revoke
        // bindings it never covered -- so what applies here is the deployment's own policy,
        // the same choice edge makes at the other endpoint presented with a binding.
        userInfoTestCase(
          description = "hold a proof to the deployment's key policy, not the client's registration",
          request = Request.get(url = URL.empty / "userinfo")
            .addHeader(Header.Custom("Authorization", s"DPoP $boundAccessToken"))
            .addHeader(Header.Custom("DPoP", "proof-jwt-placeholder")),
          expectedStatus = Status.Ok,
          setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
          dpopSetup = _.verify.succeedsWith(
            Dpop.Proof(
              jkt = boundJkt1,
              jti = "proof-jti-1",
              iat = Instant.now(),
              nonce = None,
              ath = Some(Dpop.ath(boundAccessToken)),
            ),
          ),
          verifyDpop = dpopService =>
            ZIO.succeed(assertTrue(
              dpopService.verify.calls.map(_._5) ==
                List(Dpop.KeyPolicy(deploymentDpopAlgorithms, Dpop.KeyPolicy.MinRsaKeySize)),
            )),
        )
      },
      // ── An edge that verified the holder itself ──────────────────────────
      locally {
        val edgeIssuer = TestCertificates.generate(subject = "CN=edge-ca", ca = true)
        val edgeCertificate = TestCertificates.generate(
          subject = "CN=edge-1",
          issuer = Some(edgeIssuer),
          uris = List(EdgeIdentityNames.edgeUri("edge-1"), EdgeIdentityNames.groupUri("default")),
        ).certificate
        // Central assigned edge-1 to this client's tenant.
        val trustingEdges =
          EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.of(Map("edge-1" -> RegisteredEdge.serving(Set(tenantId1))))))
        // The same edge, assigned to some other tenant only; or deleted in central altogether.
        val edgeOfAnotherTenant =
          EdgeCertificateTrust.Impl(
            List(edgeIssuer.certificate),
            ZIO.succeed(Registry.of(Map("edge-1" -> RegisteredEdge.serving(Set(TenantId("tenant-b")))))),
          )
        val deletedEdge = EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.empty))

        // A client's issuer, trusted by the listener for clients: whatever name it signs into a
        // certificate, it is not the edge issuer.
        val clientIssuer = TestCertificates.generate(subject = "CN=client-ca", ca = true)
        val forgedEdgeName = TestCertificates.generate(
          subject = "CN=edge-1",
          issuer = Some(clientIssuer),
          uris = List(EdgeIdentityNames.edgeUri("edge-1")),
        ).certificate
        val twoEdges = TestCertificates.generate(
          subject = "CN=edge-1",
          issuer = Some(edgeIssuer),
          uris = List(EdgeIdentityNames.edgeUri("edge-1"), EdgeIdentityNames.edgeUri("edge-2")),
        ).certificate
        val asIssuer = TestCertificates.generate(
          subject = "CN=edge-1",
          issuer = Some(edgeIssuer),
          ca = true,
          uris = List(EdgeIdentityNames.edgeUri("edge-1")),
        ).certificate

        def relayedFor(tenants: Set[TenantId]) =
          RelayedCaller(edgeId = "edge-1", certificate = forgedEdgeName, relayTenantIds = tenants)

        def token(jkt: Option[String] = None, x5t: Option[String] = None, scope: Set[ScopeToken] = Set(ScopeToken.OpenId)) =
          createAccessToken(userId1, clientId1, scope, TestEnvConfig.coreConfig, cnfJkt = jkt, cnfX5tS256 = x5t)

        def bearer(accessToken: String, certificate: Option[java.security.cert.X509Certificate]) =
          Request.get(url = URL.empty / "userinfo")
            .addHeader(Header.Authorization.Bearer(accessToken))
            .copy(remoteCertificate = certificate)

        def refusedWith(error: String)(response: Response) =
          for
            wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(wwwAuth.contains(error))

        val servedSub = (response: Response) =>
          for
            body <- response.body.asString
            userInfo <- ZIO.fromEither(body.fromJson[UserInfoResponse]).mapError(new RuntimeException(_))
          yield assertTrue(userInfo.claims.contains("sub"))

        suite("a call over a trusted edge's certificate")(
          // The call edge makes for `fetchUserInfo`: the user's bound token, no proof (edge cannot
          // mint one for the client's key) and a handshake that says an edge already enforced §7.
          userInfoTestCase(
            description = "honour a key-bound token under Bearer without a proof",
            request = bearer(token(jkt = Some(boundJkt1)), Some(edgeCertificate)),
            expectedStatus = Status.Ok,
            setup = _.getUserInfo.succeedsWith(userInfoResponse),
            edgeTrust = trustingEdges,
            dispatchDirectly = true,
            verify = servedSub,
            verifyDpop = dpop => ZIO.succeed(assertTrue(dpop.verify.calls.isEmpty)),
          ),
          // A bank's token: bound to the bank's certificate, which edge cannot present.
          userInfoTestCase(
            description = "honour a token bound to a caller's certificate that is not the edge's",
            request = bearer(token(x5t = Some(boundThumbprint1)), Some(edgeCertificate)),
            expectedStatus = Status.Ok,
            setup = _.getUserInfo.succeedsWith(userInfoResponse),
            edgeTrust = trustingEdges,
            dispatchDirectly = true,
            verify = servedSub,
          ),
          userInfoTestCase(
            description = "honour an unbound token as it would be anyway",
            request = bearer(token(), Some(edgeCertificate)),
            expectedStatus = Status.Ok,
            setup = _.getUserInfo.succeedsWith(userInfoResponse),
            edgeTrust = trustingEdges,
            dispatchDirectly = true,
            verify = servedSub,
          ),
          userInfoTestCase(
            description = "refuse a token bound to both a key and a certificate",
            request = bearer(token(jkt = Some(boundJkt1), x5t = Some(boundThumbprint1)), Some(edgeCertificate)),
            expectedStatus = Status.Unauthorized,
            edgeTrust = trustingEdges,
            dispatchDirectly = true,
            verify = refusedWith("invalid_token"),
          ),
          userInfoTestCase(
            description = "still require the openid scope",
            request = bearer(token(jkt = Some(boundJkt1), scope = Set(ScopeToken("profile"))), Some(edgeCertificate)),
            expectedStatus = Status.Unauthorized,
            edgeTrust = trustingEdges,
            dispatchDirectly = true,
            verify = refusedWith("insufficient_scope"),
          ),
          userInfoTestCase(
            description = "still refuse a token that is not signed by this server",
            request = Request.get(url = URL.empty / "userinfo")
              .addHeader(Header.Authorization.Bearer(token(jkt = Some(boundJkt1)).dropRight(4) + "AAAA"))
              .copy(remoteCertificate = Some(edgeCertificate)),
            expectedStatus = Status.Unauthorized,
            edgeTrust = trustingEdges,
            dispatchDirectly = true,
            verify = refusedWith("invalid_token"),
          ),
        ) @@ TestAspect.withLiveClock +
          suite("a call that is not a trusted edge's")(
            userInfoTestCase(
              description = "refuse a key-bound token under Bearer over a certificate the edge issuer did not sign",
              request = bearer(token(jkt = Some(boundJkt1)), Some(forgedEdgeName)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              dispatchDirectly = true,
              verify = refusedWith("invalid_dpop_proof"),
            ),
            userInfoTestCase(
              description =
                "refuse a certificate-bound token over a certificate the edge issuer did not sign (an EST-issued client certificate with an edge-looking name is one)",
              request = bearer(token(x5t = Some(boundThumbprint1)), Some(forgedEdgeName)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(ClientCertificate.of(forgedEdgeName))),
              dispatchDirectly = true,
              verify = refusedWith("invalid_token"),
            ),
            userInfoTestCase(
              description = "refuse a key-bound token under Bearer when the certificate names several edges",
              request = bearer(token(jkt = Some(boundJkt1)), Some(twoEdges)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              dispatchDirectly = true,
              verify = refusedWith("invalid_dpop_proof"),
            ),
            userInfoTestCase(
              description = "refuse a key-bound token under Bearer when the certificate is an authority's",
              request = bearer(token(jkt = Some(boundJkt1)), Some(asIssuer)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              dispatchDirectly = true,
              verify = refusedWith("invalid_dpop_proof"),
            ),
            userInfoTestCase(
              description = "refuse a key-bound token under Bearer when no edge issuer is configured",
              request = bearer(token(jkt = Some(boundJkt1)), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              dispatchDirectly = true,
              verify = refusedWith("invalid_dpop_proof"),
            ),
            // A genuine edge, with a certificate the issuer signed, vouching for a token of a tenant
            // it was not assigned to: judged as a client's call, so the missing proof refuses it.
            userInfoTestCase(
              description = "refuse a key-bound token under Bearer from an edge assigned to another tenant",
              request = bearer(token(jkt = Some(boundJkt1)), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = edgeOfAnotherTenant,
              dispatchDirectly = true,
              verify = refusedWith("invalid_dpop_proof"),
            ),
            // The certificate outlives the edge; central no longer lists it.
            userInfoTestCase(
              description = "refuse a key-bound token under Bearer from an edge central has deleted",
              request = bearer(token(jkt = Some(boundJkt1)), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = deletedEdge,
              dispatchDirectly = true,
              verify = refusedWith("invalid_dpop_proof"),
            ),
            userInfoTestCase(
              description = "judge a certificate-bound token from a deleted edge by the binding rules of a client",
              request = bearer(token(x5t = Some(boundThumbprint1)), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = deletedEdge,
              clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(ClientCertificate.of(edgeCertificate))),
              dispatchDirectly = true,
              verify = refusedWith("invalid_token"),
            ),
            userInfoTestCase(
              description = "refuse a key-bound token under Bearer with no certificate",
              request = bearer(token(jkt = Some(boundJkt1)), None),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              verify = refusedWith("invalid_dpop_proof"),
            ),
          ) @@ TestAspect.withLiveClock +
          // The same edge, but this time it ended the client's TLS and hands over the client's certificate: it speaks for
          // the connection, not for the token, so nothing is taken on its word.
          suite("a request an edge relayed with the client's certificate")(
            userInfoTestCase(
              description = "serve a token bound to the certificate the edge handed over",
              request = bearer(token(x5t = Some(boundThumbprint1)), Some(edgeCertificate)),
              expectedStatus = Status.Ok,
              setup = _.getUserInfo.succeedsWith(userInfoResponse),
              edgeTrust = trustingEdges,
              clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(clientCertificate)),
              dispatchDirectly = true,
              verify = servedSub,
              relayedBy = Some(relayedFor(Set(tenantId1))),
            ),
            userInfoTestCase(
              description = "refuse a token bound to another certificate than the one handed over",
              request = bearer(token(x5t = Some(boundThumbprint1)), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(ClientCertificate.of(forgedEdgeName))),
              dispatchDirectly = true,
              verify = refusedWith("invalid_token"),
              relayedBy = Some(relayedFor(Set(tenantId1))),
            ),
            // Over the same certificate a direct call of this edge is vouched for (the suite above); relayed, it is not.
            userInfoTestCase(
              description = "not take the edge's word for a key-bound token: without a proof it is refused",
              request = bearer(token(jkt = Some(boundJkt1)), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              dispatchDirectly = true,
              verify = refusedWith("invalid_dpop_proof"),
              relayedBy = Some(relayedFor(Set(tenantId1))),
            ),
            userInfoTestCase(
              description = "refuse a certificate-bound token of a tenant the edge does not relay for",
              request = bearer(token(x5t = Some(boundThumbprint1)), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(clientCertificate)),
              dispatchDirectly = true,
              verify = refusedWith("invalid_token"),
              relayedBy = Some(relayedFor(Set(TenantId("tenant-b")))),
            ),
            userInfoTestCase(
              description = "refuse an unbound token of such a tenant too, and read nothing of the user",
              request = bearer(token(), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              dispatchDirectly = true,
              verify = refusedWith("invalid_token"),
              relayedBy = Some(relayedFor(Set.empty)),
            ),
            // The cell's own settings of the tenant decide, whatever central's list of relayed tenants says.
            userInfoTestCase(
              description = "refuse a token of a tenant that names a certificate header of its own proxy, though the edge relays for it",
              request = bearer(token(), Some(edgeCertificate)),
              expectedStatus = Status.Unauthorized,
              edgeTrust = trustingEdges,
              oAuthConfigurationSetup = service =>
                service.find.succeedsWith(Some(client1)) *> service.get.succeedsWith(client1) *>
                  service.requireDpopNonce.succeedsWith(false) *>
                  service.getDpopSigningAlgorithms.succeedsWith(deploymentDpopAlgorithms) *>
                  service.getMtlsCertificateSource.succeedsWith(Some(TestEnvConfig.nginxCertificateSource)),
              dispatchDirectly = true,
              verify = refusedWith("invalid_token"),
              relayedBy = Some(relayedFor(Set(tenantId1))),
            ),
            userInfoTestCase(
              description = "serve an unbound token of a tenant the edge relays for",
              request = bearer(token(), Some(edgeCertificate)),
              expectedStatus = Status.Ok,
              setup = _.getUserInfo.succeedsWith(userInfoResponse),
              edgeTrust = trustingEdges,
              dispatchDirectly = true,
              verify = servedSub,
              relayedBy = Some(relayedFor(Set(tenantId1))),
            ),
          ) @@ TestAspect.withLiveClock
      },
      userInfoTestCase(
        description = "fail with invalid_dpop_proof when a DPoP-bound token is presented under the Bearer scheme",
        request = Request.get(url = URL.empty / "userinfo")
          .addHeader(
            Header.Authorization.Bearer(
              createAccessToken(
                userId1,
                clientId1,
                Set(ScopeToken.OpenId),
                TestEnvConfig.coreConfig,
                cnfJkt = Some(boundJkt1),
              ),
            ),
          ),
        expectedStatus = Status.Unauthorized,
        verify = response =>
          for
            wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(
            wwwAuth.contains("DPoP"),
            wwwAuth.contains("invalid_dpop_proof"),
          ),
      ),
      userInfoTestCase(
        description = "fail with invalid_dpop_proof when a DPoP-scheme request for a bound token carries no proof header",
        request =
          val accessToken = createAccessToken(
            userId1,
            clientId1,
            Set(ScopeToken.OpenId),
            TestEnvConfig.coreConfig,
            cnfJkt = Some(boundJkt1),
          )
          Request.get(url = URL.empty / "userinfo")
            .addHeader(Header.Custom("Authorization", s"DPoP $accessToken"))
        ,
        expectedStatus = Status.Unauthorized,
        verify = response =>
          for
            wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(
            wwwAuth.contains("invalid_dpop_proof"),
          ),
      ),
      userInfoTestCase(
        description = "fail with invalid_dpop_proof when the proof's ath names a different access token",
        request =
          val accessToken = createAccessToken(
            userId1,
            clientId1,
            Set(ScopeToken.OpenId),
            TestEnvConfig.coreConfig,
            cnfJkt = Some(boundJkt1),
          )
          Request.get(url = URL.empty / "userinfo")
            .addHeader(Header.Custom("Authorization", s"DPoP $accessToken"))
            .addHeader(Header.Custom("DPoP", "proof-jwt-placeholder"))
        ,
        expectedStatus = Status.Unauthorized,
        dpopSetup = dpopService =>
          dpopService.verify.succeedsWith(
            Dpop.Proof(
              jkt = boundJkt1,
              jti = "proof-jti-1",
              iat = Instant.now(),
              nonce = None,
              // A genuine proof, but made over a different access token -- exactly what a
              // stolen bound token paired with an unrelated valid proof looks like.
              ath = Some(Dpop.ath("some-other-access-token")),
            ),
          ),
        verify = response =>
          for
            wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(
            wwwAuth.contains("invalid_dpop_proof"),
          ),
      ),
      // ── RFC 8705 §3: the certificate binding ─────────────────────────────
      locally {
        def certificateBoundToken(jkt: Option[String] = None) = createAccessToken(
          userId1,
          clientId1,
          Set(ScopeToken.OpenId),
          TestEnvConfig.coreConfig,
          cnfJkt = jkt,
          cnfX5tS256 = Some(boundThumbprint1),
        )
        def boundRequest(token: String) = Request.get(url = URL.empty / "userinfo")
          .addHeader(Header.Authorization.Bearer(token))

        suite("certificate-bound tokens")(
          userInfoTestCase(
            description = "serve a certificate-bound token presented over the certificate it is bound to",
            request = boundRequest(certificateBoundToken()),
            expectedStatus = Status.Ok,
            setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
            clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(clientCertificate)),
            verify = response =>
              for
                body <- response.body.asString
                userInfo <- ZIO.fromEither(body.fromJson[UserInfoResponse]).mapError(new RuntimeException(_))
              yield assertTrue(userInfo.claims.contains("sub")),
          ),
          userInfoTestCase(
            description = "refuse a certificate-bound token presented with no certificate at all",
            request = boundRequest(certificateBoundToken()),
            expectedStatus = Status.Unauthorized,
            clientAuthenticationSetup = _.certificateForClient.succeedsWith(None),
            verify = response =>
              for
                wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
                  .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
              yield assertTrue(wwwAuth.contains("invalid_token"))
                .label("a bound token accepted without its certificate is the downgrade §3 refuses"),
          ),
          userInfoTestCase(
            description = "refuse a certificate-bound token presented over a different certificate",
            request = boundRequest(certificateBoundToken()),
            expectedStatus = Status.Unauthorized,
            clientAuthenticationSetup =
              _.certificateForClient.succeedsWith(Some(TestEnvConfig.otherClientCertificate)),
            verify = response =>
              for
                wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
                  .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
              yield assertTrue(wwwAuth.contains("invalid_token")),
          ),
          userInfoTestCase(
            description = "refuse a certificate-bound token when the forwarded header could not be read",
            request = boundRequest(certificateBoundToken()),
            expectedStatus = Status.Unauthorized,
            clientAuthenticationSetup = _.certificateForClient.failsWith("not valid base64"),
            verify = response =>
              for
                wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
                  .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
              yield assertTrue(wwwAuth.contains("invalid_token"))
                .label("reading a mangled header as 'no certificate' would accept the presentation §3 refuses"),
          ),
          userInfoTestCase(
            description = "leave an unbound token alone, certificate forwarded or not",
            request = Request.get(url = URL.empty / "userinfo").addHeader(
              Header.Authorization.Bearer(
                createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig),
              ),
            ),
            expectedStatus = Status.Ok,
            setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
            clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(clientCertificate)),
            verify = response =>
              for
                body <- response.body.asString
                userInfo <- ZIO.fromEither(body.fromJson[UserInfoResponse]).mapError(new RuntimeException(_))
              yield assertTrue(userInfo.claims.contains("sub"))
                .label("a tenant whose proxy forwards a certificate must not constrain tokens nobody bound"),
          ),
          // Both bindings are independent (see `Cnf.from`), so a token carrying both has to
          // satisfy both -- neither check may stand in for the other.
          locally {
            val doublyBound = certificateBoundToken(jkt = Some(boundJkt1))
            suite("bound by both jkt and x5t#S256")(
              userInfoTestCase(
                description = "serve it when the proof and the certificate both check out",
                request = Request.get(url = URL.empty / "userinfo")
                  .addHeader(Header.Custom("Authorization", s"DPoP $doublyBound"))
                  .addHeader(Header.Custom("DPoP", "proof-jwt-placeholder")),
                expectedStatus = Status.Ok,
                setup = userInfoService => userInfoService.getUserInfo.succeedsWith(userInfoResponse),
                dpopSetup = _.verify.succeedsWith(
                  Dpop.Proof(
                    jkt = boundJkt1,
                    jti = "proof-jti-1",
                    iat = Instant.now(),
                    nonce = None,
                    ath = Some(Dpop.ath(doublyBound)),
                  ),
                ),
                clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(clientCertificate)),
                verify = response =>
                  for
                    body <- response.body.asString
                    userInfo <- ZIO.fromEither(body.fromJson[UserInfoResponse]).mapError(new RuntimeException(_))
                  yield assertTrue(userInfo.claims.contains("sub")),
              ),
              userInfoTestCase(
                description = "refuse it when the proof checks out but the certificate is absent",
                request = Request.get(url = URL.empty / "userinfo")
                  .addHeader(Header.Custom("Authorization", s"DPoP $doublyBound"))
                  .addHeader(Header.Custom("DPoP", "proof-jwt-placeholder")),
                expectedStatus = Status.Unauthorized,
                dpopSetup = _.verify.succeedsWith(
                  Dpop.Proof(
                    jkt = boundJkt1,
                    jti = "proof-jti-1",
                    iat = Instant.now(),
                    nonce = None,
                    ath = Some(Dpop.ath(doublyBound)),
                  ),
                ),
                clientAuthenticationSetup = _.certificateForClient.succeedsWith(None),
                verify = response =>
                  for
                    wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
                      .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
                  yield assertTrue(wwwAuth.contains("invalid_token")),
              ),
              userInfoTestCase(
                description = "refuse it under Bearer even over the right certificate, the proof still being owed",
                request = boundRequest(doublyBound),
                expectedStatus = Status.Unauthorized,
                clientAuthenticationSetup = _.certificateForClient.succeedsWith(Some(clientCertificate)),
                verify = response =>
                  for
                    wwwAuth <- ZIO.fromOption(response.rawHeader("WWW-Authenticate"))
                      .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
                  yield assertTrue(wwwAuth.contains("invalid_dpop_proof")),
              ),
            )
          },
        )
      },
    ),
    suite("POST /userinfo")(
      userInfoTestCase(
        description = "successfully return user info via POST",
        request = Request.post(
          url = URL.empty / "userinfo",
          body = Body.empty,
        ).addHeader(
          Header.Authorization.Bearer(
            createAccessToken(
              userId1,
              clientId1,
              Set(ScopeToken.OpenId, ScopeToken("profile")),
              TestEnvConfig.coreConfig,
            ),
          ),
        ),
        expectedStatus = Status.Ok,
        setup = userInfoService =>
          userInfoService.getUserInfo.succeedsWith(userInfoResponse),
        verify = response =>
          for
            body <- response.body.asString
            userInfo <- ZIO.fromEither(body.fromJson[UserInfoResponse]).mapError(new RuntimeException(_))
          yield assertTrue(
            userInfo.claims.contains("sub"),
          ),
      ),
      // The token is read from the Authorization header only. A valid token in a form body
      // (RFC 6750 §2.2) is not accepted: it would end up in proxy and application logs and cannot
      // be sender-constrained. The conformance suite's oidcc-userinfo-post-body records that as a
      // warning, which is the accepted outcome.
      userInfoTestCase(
        description = "refuse a valid access token that is only in the form body",
        request = Request.post(
          url = URL.empty / "userinfo",
          body = Body.fromURLEncodedForm(Form.fromStrings(
            "access_token" -> createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig),
          )),
        ).addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`)),
        expectedStatus = Status.Unauthorized,
        verify = response =>
          for
            wwwAuth <- ZIO.fromOption(response.header(Header.WWWAuthenticate))
              .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
          yield assertTrue(wwwAuth.renderedValue.contains("invalid_request")),
      ),
      userInfoTestCase(
        description = "refuse a valid access token that is only in the query string",
        request = Request.get(URL.empty / "userinfo").addQueryParam(
          "access_token",
          createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig),
        ),
        expectedStatus = Status.Unauthorized,
      ),
    ),
    locally {
      // A token revoked at auth is refused here as an expired one is, whatever the client that
      // presents it registered: the list is auth's own, not something a back channel has to
      // announce.
      def refusedAsInvalidToken(description: String, request: Request, revocations: List[Revocation]) =
        userInfoTestCase(
          description = description,
          request = request,
          expectedStatus = Status.Unauthorized,
          revocations = revocations,
          verify = response =>
            for
              wwwAuth <- ZIO.fromOption(response.header(Header.WWWAuthenticate))
                .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
            yield assertTrue(wwwAuth.renderedValue.contains("invalid_token")),
        )

      def bearer(token: String) = Request.get(URL.empty / "userinfo").addHeader(Header.Authorization.Bearer(token))

      val farFuture = Instant.EPOCH.plusSeconds(10_000_000)
      val issuedAt = Instant.ofEpochSecond(1_000_000)

      def token(family: Option[String] = None, session: Option[String] = None, at: Instant = issuedAt) =
        createAccessToken(
          userId1,
          clientId1,
          Set(ScopeToken.OpenId),
          TestEnvConfig.coreConfig,
          family = family,
          session = session,
          issuedAt = at,
        )

      suite("revoked tokens")(List(
        refusedAsInvalidToken(
          "refuse a token whose jti is revoked",
          bearer(token()),
          List(Revocation(RevocationKey.Jti("test-access-token-id"), farFuture, issuedBefore = None)),
        ),
        refusedAsInvalidToken(
          "refuse a token whose refresh-token family is revoked",
          bearer(token(family = Some("family-1"))),
          List(Revocation(RevocationKey.Fam(RefreshTokenFamilyId("family-1")), farFuture, issuedBefore = None)),
        ),
        refusedAsInvalidToken(
          "refuse a token whose session is revoked",
          bearer(token(session = Some("session-1"))),
          List(Revocation(RevocationKey.Sid(PublicSessionId("session-1")), farFuture, issuedBefore = None)),
        ),
        refusedAsInvalidToken(
          "refuse a token issued to a user revoked after it was issued",
          bearer(token()),
          List(Revocation(RevocationKey.Sub(userId1.toString), farFuture, issuedBefore = Some(issuedAt.plusSeconds(60)))),
        ),
        refusedAsInvalidToken(
          "refuse a token issued in the very second its user was revoked",
          bearer(token()),
          List(Revocation(RevocationKey.Sub(userId1.toString), farFuture, issuedBefore = Some(issuedAt))),
        ),
        // The negatives: what the revocation was not aimed at is left alone.
        userInfoTestCase(
          description = "serve a token its user logged in again to get after being revoked",
          request = bearer(token()),
          expectedStatus = Status.Ok,
          revocations = List(Revocation(RevocationKey.Sub(userId1.toString), farFuture, issuedBefore = Some(issuedAt.minusSeconds(60)))),
          setup = _.getUserInfo.succeedsWith(userInfoResponse),
        ),
        userInfoTestCase(
          description = "serve a token when only another token, family, session and user are revoked",
          request = bearer(token(family = Some("family-1"), session = Some("session-1"))),
          expectedStatus = Status.Ok,
          revocations = List(
            Revocation(RevocationKey.Jti("another-token"), farFuture, issuedBefore = None),
            Revocation(RevocationKey.Fam(RefreshTokenFamilyId("family-2")), farFuture, issuedBefore = None),
            Revocation(RevocationKey.Sid(PublicSessionId("session-2")), farFuture, issuedBefore = None),
            Revocation(RevocationKey.Sub("another-user"), farFuture, issuedBefore = Some(farFuture)),
          ),
          setup = _.getUserInfo.succeedsWith(userInfoResponse),
        ),
        // Checked before the proof of possession: a revoked token is not given the chance to
        // fail for the lesser reason, which would tell its holder the wrong thing to fix.
        userInfoTestCase(
          description = "refuse a revoked DPoP-bound token as invalid_token, not for its missing proof",
          request = Request.get(URL.empty / "userinfo").addHeader(
            Header.Custom(
              "Authorization",
              s"DPoP ${createAccessToken(userId1, clientId1, Set(ScopeToken.OpenId), TestEnvConfig.coreConfig, cnfJkt = Some(boundJkt1), issuedAt = issuedAt)}",
            ),
          ),
          expectedStatus = Status.Unauthorized,
          revocations = List(Revocation(RevocationKey.Jti("test-access-token-id"), farFuture, issuedBefore = None)),
          verify = response =>
            for
              wwwAuth <- ZIO.fromOption(response.header(Header.WWWAuthenticate))
                .orElseFail(new RuntimeException("Missing WWW-Authenticate header"))
            yield assertTrue(wwwAuth.renderedValue.contains("invalid_token")),
          verifyDpop = dpop => ZIO.succeed(assertTrue(dpop.verify.calls.isEmpty)),
        ),
      )*)
    },
  )
