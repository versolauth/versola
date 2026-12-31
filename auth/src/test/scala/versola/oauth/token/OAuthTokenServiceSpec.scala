package versola.oauth.token

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.audit.{AuthActors, AuthAudit, AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents, ClientAuthFailures}
import versola.auth.TestEnvConfig
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.Claim
import versola.oauth.client.model.{
  ApplicationType,
  AuthMethod,
  AuthMethodRef,
  AuthorizationDetail,
  AuthorizationDetailType,
  AuthorizationDetailTypeRecord,
  ClientId,
  ClientIdWithSecret,
  MutualTlsAuth,
  MutualTlsSubjectType,
  OAuthClientRecord,
  ResourceId,
  ResourceRecord,
  ResourceUri,
  ScopeToken,
  SecurityProfile,
  TenantId,
}
import versola.oauth.clientauth.{ClientAssertionService, ClientAuthentication}
import versola.oauth.model.{
  AccessToken,
  AuthorizationCode,
  AuthorizationCodeRecord,
  Cnf,
  CodeChallenge,
  CodeChallengeMethod,
  CodeVerifier,
  RefreshToken,
}
import versola.oauth.mtls.ClientCertificate
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.revoke.AccessTokenRevocationService
import versola.oauth.session.SessionRepository
import versola.oauth.session.model.{PublicSessionId, RefreshAlreadyExchanged, RefreshTokenFamilyId, RefreshTokenRecord, RevokedFamily, SessionId}
import versola.oauth.token.model.{ClientCredentialsRequest, CodeExchangeRequest, IssuedTokens, RefreshTokenRequest, TokenEndpointError}
import versola.oauth.userinfo.model.{ClaimRequest, RequestedClaims}
import versola.role.model.RoleId
import versola.user.UserRepository
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, RecordingDepartures, UserDepartures}
import versola.util.Base64
import versola.util.audit.{AuditEvents, AuditOutcome, AuditUnavailableException}
import versola.util.{
  AuthPropertyGenerator,
  CoreConfig,
  EdgeIdentityNames,
  JsonSchemaValidator,
  MAC,
  RoutingKey,
  Secret,
  SecureRandom,
  SecurityService,
  TestCertificates,
}
import zio.*
import zio.http.URL
import zio.json.*
import zio.json.ast.Json
import zio.metrics.Metric
import zio.prelude.EqualOps
import zio.test.*

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID

object OAuthTokenServiceSpec extends ZIOSpecDefault, ZIOStubs:

  val clientId1 = ClientId("test-client-1")
  val userId1 = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  val sessionId1 = MAC(Array.fill(32)(1.toByte))
  val publicSessionId1 = PublicSessionId("public-session-1")
  val familyId1 = RefreshTokenFamilyId("family-1")
  val redirectUri1 = URL.decode("https://example.com/callback").toOption.get
  val scope1 = Set(ScopeToken("read"), ScopeToken("write"), ScopeToken.OfflineAccess)
  val scope2 = Set(ScopeToken("read"))
  val codeChallenge1 = CodeChallenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
  val codeVerifier1 = CodeVerifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")

  val requestedClaims1 = RequestedClaims(
    userinfo = Map(
      Claim("email") -> ClaimRequest(Some(true), None, None),
    ),
    idToken = Map.empty,
  )
  val uiLocales1 = List("en-US", "fr-CA")

  val authCode1 = AuthorizationCode(Array.fill(16)(1.toByte))
  val codeMac1 = MAC(Array.fill(32)(2.toByte))
  val accessToken1 = AccessToken(Array.fill(32)(3.toByte))
  val accessToken2 = AccessToken(Array.fill(32)(4.toByte))
  val refreshToken1 = RefreshToken(Array.fill(32)(4.toByte))
  val refreshTokenMac1 = MAC(Array.fill(32)(5.toByte))
  val refreshToken2 = RefreshToken(Array.fill(32)(9.toByte))
  val refreshTokenMac2 = MAC(Array.fill(32)(10.toByte))
  val refreshTokenMac3 = MAC(Array.fill(32)(11.toByte))

  val clientSecret1 = Secret(Array.fill(32)(6.toByte))

  val amr1 = Set(AuthMethodRef.pwd)
  val authTime1 = Instant.ofEpochSecond(1700000000)

  val testClient = OAuthClientRecord(
    id = clientId1,
    tenantId = TenantId("default"),
    clientName = Map("en" -> "Test Client"),
    redirectUris = Set("https://example.com/callback"),
    scope = scope1,
    secret = Some(clientSecret1),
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

  val publicClientId = ClientId("public-client-1")
  val publicClient = OAuthClientRecord(
    id = publicClientId,
    tenantId = TenantId("default"),
    clientName = Map("en" -> "Public Client"),
    redirectUris = Set("https://example.com/callback"),
    scope = scope2,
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
    authMethod = AuthMethod.none,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    themeOverrides = None,
    applicationType = ApplicationType.web,
  )

  val adminClient = testClient.copy(id = OAuthTokenService.centralAdminClientId)
  val adminRoles1 = Map(TenantId("default") -> List(RoleId("admin")))

  val schemaValidator: JsonSchemaValidator = JsonSchemaValidator.Impl()

  def detail(json: String): AuthorizationDetail =
    AuthorizationDetail.parse(json.fromJson[Json].toOption.get).toOption.get

  val paymentDetail = detail("""{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"}}""")
  val accountDetail = detail("""{"type":"account_information","actions":["read"]}""")

  val paymentType = AuthorizationDetailTypeRecord(
    tenantId = TenantId("default"),
    `type` = AuthorizationDetailType("payment_initiation"),
    schema = """{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"""
      .fromJson[Json.Obj].toOption.get,
  )

  val authorizationCodeRecord = AuthorizationCodeRecord(
    sessionId = sessionId1,
    publicSessionId = publicSessionId1,
    clientId = clientId1,
    userId = userId1,
    redirectUri = redirectUri1,
    scope = scope2,
    codeChallenge = Some(codeChallenge1),
    codeChallengeMethod = Some(CodeChallengeMethod.S256),
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    accessToken = accessToken1,
    familyId = familyId1,
    amr = amr1,
    authTime = authTime1,
    acr = None,
    resources = Nil,
    authorizationDetails = None,
    dpopJkt = None,
  )

  val jkt1 = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"

  val clientCertificate1 = TestEnvConfig.clientCertificate
  val clientCertificate2 = TestEnvConfig.otherClientCertificate
  val certificateThumbprint1 = clientCertificate1.thumbprint
  val certificateThumbprint2 = clientCertificate2.thumbprint

  /** RFC 8705 §2.1: authenticates by certificate, so it holds no secret. */
  val mtlsClient = testClient.copy(
    secret = None,
    authMethod = AuthMethod.tls_client_auth,
    mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, TestEnvConfig.clientCertificateDnsName)),
  )

  /** A native app's client as edge fronts it: authenticates with edge's certificate, which every
    * installation shares, and is therefore bound to a per-device DPoP key instead. */
  val edgeFrontedNative = mtlsClient.copy(applicationType = ApplicationType.native, dpopBoundAccessTokens = true)

  /** The stubs an authorization-code exchange needs to run to the end, for a case about the
    * tokens it issues rather than about the code. */
  def exchangeCodeStubs(env: Env): UIO[Unit] =
    for
      // One answer for every MAC the exchange computes: the stub cannot tell the code's lookup
      // from the refresh token's, so a case reads the lookup's argument to see it was this one.
      _ <- env.securityService.mac.succeedsWith(codeMac1)
      _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
      _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
      _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
      _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
      _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
      _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
    yield ()

  /** RFC 8705 §3.4: authenticates by secret, and asks for its tokens to be bound anyway. */
  val certificateBoundClient = testClient.copy(certificateBoundAccessTokens = true)
  val jkt2 = "R0NfNEZOWnR5LURXcHFxMzBqWnlKR0hUTjBkMkhnbEI"

  /** The certificate central issues an edge: the edge's own name and the name of its group, nothing else. */
  def edgeCertificate(edgeId: String, groupId: String): ClientCertificate =
    ClientCertificate.of(
      TestCertificates.generate(
        subject = s"CN=$edgeId",
        uris = List(EdgeIdentityNames.edgeUri(edgeId), EdgeIdentityNames.groupUri(groupId)),
      ).certificate,
    )

  /** Two edges of one group, each with a certificate of its own, and an edge of another group. */
  val groupCertificate1 = edgeCertificate("edge-pilot-1", "pilot")
  val groupCertificate2 = edgeCertificate("edge-pilot-2", "pilot")
  val otherGroupCertificate = edgeCertificate("edge-rival-1", "rival")

  /** The subject central registers a first-party client by when it issues the certificate its edge presents, and that
    * certificate after a renewal: the same subject, a new key, so another thumbprint. */
  val firstPartySubjectDn = "CN=test-client-1,OU=default,O=Versola"
  val renewedFirstPartyCertificate = ClientCertificate.of(TestCertificates.generate(subject = firstPartySubjectDn).certificate)

  /** Registered by the name of an edge group, so any edge of the group authenticates it. */
  val groupClient = mtlsClient.copy(
    mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_uri, EdgeIdentityNames.groupUri("pilot"))),
  )

  /** A refresh of `record` by `client` over `certificate`, with the stubs a successful one needs. */
  def refreshOver(
      env: Env,
      client: OAuthClientRecord,
      record: RefreshTokenRecord,
      certificate: Option[ClientCertificate],
      dpopJkt: Option[String] = None,
      scope: Option[Set[ScopeToken]] = None,
  ): ZIO[Any, Nothing, Either[Throwable | TokenEndpointError, IssuedTokens]] =
    for
      _ <- env.clientService.find.succeedsWith(Some(client))
      _ <- env.clientService.verifySecret.succeedsWith(Some(client))
      // only consulted for a public client, which a fapi2 tenant would refuse outright
      _ <- env.clientService.getSecurityProfile.succeedsWith(SecurityProfile.standard)
      _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
      _ <- env.tokenRepo.findToken.succeedsWith(Some(record))
      _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
      _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
      _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
      result <- env.service.refreshAccessToken(
        RefreshTokenRequest(refreshToken1, scope, None, None),
        ClientIdWithSecret(clientId1, client.secret),
        dpopJkt,
        certificate,
        None,
      ).either
    yield result

  /** A refresh token record bound to `cnf`, or unbound when it is `None`. */
  def boundRecord(now: Instant, cnf: Option[Cnf]) = RefreshTokenRecord(
    familyId = familyId1,
    sessionId = sessionId1,
    publicSessionId = publicSessionId1,
    userId = userId1,
    clientId = clientId1,
    audience = List.empty,
    authorizationDetails = None,
    scope = scope1,
    issuedAt = now.minusSeconds(3600),
    expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    amr = amr1,
    authTime = authTime1,
    acr = None,
    cnf = cnf,
  )

  /** Runs a refresh with the given granted/requested authorization details. */
  def refresh(
      env: Env,
      granted: List[AuthorizationDetail],
      requested: Option[List[AuthorizationDetail]],
  ): ZIO[Any, Nothing, Either[Throwable | TokenEndpointError, IssuedTokens]] =
    for
      now <- Clock.instant

      tokenRecord = RefreshTokenRecord(
        familyId = familyId1,
        sessionId = sessionId1,
        publicSessionId = publicSessionId1,
        userId = userId1,
        clientId = clientId1,
        audience = Nil,
        authorizationDetails = Some(granted),
        scope = scope1,
        issuedAt = now.minusSeconds(3600),
        expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
        requestedClaims = None,
        uiLocales = None,
        nonce = None,
        amr = amr1,
        authTime = authTime1,
        acr = None,
        cnf = None,
      )

      _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
      _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
      _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
      _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
      _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(RefreshToken(Array.fill(32)(7.toByte)))
      _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
      _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

      result <- env.service.refreshAccessToken(
        RefreshTokenRequest(refreshToken1, None, None, requested),
        ClientIdWithSecret(clientId1, Some(clientSecret1)),
        None,
        None,
        None,
      ).either
    yield result

  class Env(val audit: CapturingAuditEvents = CapturingAuditEvents.shared(), val departures: UserDepartures = UserDepartures.none):
    val authCodeRepo = stub[AuthorizationCodeRepository]
    val clientService = stub[OAuthConfigurationService]
    clientService.getResourcesForClient.returnsWith(ZIO.succeed(Nil))
    // the tenant has not asked for refreshes to be recorded unless a case says so
    clientService.auditTokenRefresh.returnsWith(ZIO.succeed(false))
    // Only the mutual-TLS path looks a client up before authenticating it; every other test
    // authenticates through `verifySecret` alone, as the service itself does for a client
    // that registered no `mtlsAuth`.
    clientService.find.returnsWith(ZIO.none)
    val clientAuthentication =
      ClientAuthentication.Impl(clientService, stub[ClientAssertionService], TestEnvConfig.coreConfig, ClientAuthFailures.noop)
    val tokenRepo = stub[SessionRepository]
    // no retired token has an owner, and none was retired by carry-over, unless a case says so
    tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.none)
    tokenRepo.findCarriedRetirementTip.returnsWith(ZIO.none)
    val accessTokenRevocationService = stub[AccessTokenRevocationService]
    val securityService = stub[SecurityService]
    val propertyGenerator = stub[AuthPropertyGenerator]
    val userRepo = stub[UserRepository]
    val service = OAuthTokenService.Impl(
      authCodeRepo,
      clientService,
      clientAuthentication,
      tokenRepo,
      accessTokenRevocationService,
      securityService,
      propertyGenerator,
      userRepo,
      schemaValidator,
      TestEnvConfig.coreConfig,
      audit,
      departures,
    )

  /** Real MAC and real generator under `config`: what a routing key changes is which bytes a
    * token is keyed on, so a stubbed MAC would prove nothing about whether an old or a routed
    * token is found. The repository stays a stub and records the MAC it was asked for.
    */
  class RoutedEnv(config: CoreConfig, departures: UserDepartures = UserDepartures.none):
    val clientService = stub[OAuthConfigurationService]
    clientService.getResourcesForClient.returnsWith(ZIO.succeed(Nil))
    clientService.find.returnsWith(ZIO.none)
    clientService.auditTokenRefresh.returnsWith(ZIO.succeed(false))
    val clientAuthentication = ClientAuthentication.Impl(clientService, stub[ClientAssertionService], config, ClientAuthFailures.noop)
    val tokenRepo = stub[SessionRepository]
    tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.none)
    tokenRepo.findCarriedRetirementTip.returnsWith(ZIO.none)
    val userRepo = stub[UserRepository]
    val accessTokenRevocation = stub[AccessTokenRevocationService]

    def build: UIO[(OAuthTokenService, SecurityService)] =
      SecureRandom.live.build.flatMap { env =>
        val secureRandom = env.get[SecureRandom]
        Semaphore.make(1).map { hashingSemaphore =>
          val securityService = SecurityService.Impl(secureRandom, hashingSemaphore)
          val service = OAuthTokenService.Impl(
            stub[AuthorizationCodeRepository],
            clientService,
            clientAuthentication,
            tokenRepo,
            accessTokenRevocation,
            securityService,
            AuthPropertyGenerator.Impl(secureRandom, config),
            userRepo,
            schemaValidator,
            config,
            CapturingAuditEvents.shared(),
            departures,
          )
          (service, securityService)
        }
      }.provideLayer(Scope.default)

    def liveToken(now: Instant): RefreshTokenRecord = RefreshTokenRecord(
      familyId = familyId1,
      sessionId = sessionId1,
      publicSessionId = publicSessionId1,
      userId = userId1,
      clientId = clientId1,
      audience = List.empty,
      authorizationDetails = None,
      scope = scope1,
      issuedAt = now.minusSeconds(3600),
      expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
      requestedClaims = None,
      uiLocales = None,
      nonce = None,
      amr = amr1,
      authTime = authTime1,
      acr = None,
      cnf = None,
    )

    def happyRefresh(now: Instant): UIO[Unit] =
      for
        _ <- clientService.verifySecret.succeedsWith(Some(testClient))
        _ <- tokenRepo.findToken.succeedsWith(Some(liveToken(now)))
        _ <- tokenRepo.createRefreshToken.succeedsWith(())
        _ <- tokenRepo.createRefreshTokenInPlaceOfCarried.succeedsWith(())
        _ <- userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
      yield ()

    def refresh(service: OAuthTokenService, presented: String): IO[Throwable | TokenEndpointError, IssuedTokens] =
      for
        token <- ZIO.fromEither(RefreshToken.fromPresented(presented)).mapError(RuntimeException(_))
        result <- service.refreshAccessToken(
          RefreshTokenRequest(token, None, None, None),
          ClientIdWithSecret(clientId1, Some(clientSecret1)),
          None,
          None,
          None,
        )
      yield result

    /** A refresh of a grant bound to the key `jkt`, with a proof of it. */
    def refreshBound(service: OAuthTokenService, presented: String, jkt: String): IO[Throwable | TokenEndpointError, IssuedTokens] =
      for
        token <- ZIO.fromEither(RefreshToken.fromPresented(presented)).mapError(RuntimeException(_))
        result <- service.refreshAccessToken(
          RefreshTokenRequest(token, None, None, None),
          ClientIdWithSecret(clientId1, Some(clientSecret1)),
          Some(jkt),
          None,
          None,
        )
      yield result

  private val routedPrefix = s"v1.${TestEnvConfig.cellId}."

  /** A cell that is not the one the spec's deployment is. */
  private val otherCell = RoutingKey.CellId.parse("kz-2").toOption.get

  def spec = suite("OAuthTokenService")(
    // versolauth/versola#547 §6.2: a refresh token is keyed on the whole string the client
    // presents, routing key included; one issued before the deployment became a cell is
    // keyed on its bare bytes, as it was stored, and still rotates into a routed successor.
    suite("routing key")(
      test("looks a routed token up by the MAC of the whole presented string and rotates it into a routed one") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val random = Array.fill(32)(4.toByte)
        val presented = RefreshToken.present(RefreshToken.issue(Some(TestEnvConfig.cellId), random))
        for
          now <- Clock.instant
          _ <- env.happyRefresh(now)
          (service, securityService) <- env.build
          result <- env.refresh(service, presented)
          lookedUp = env.tokenRepo.findToken.calls.head
          storedUnder <-
            securityService.mac(Secret(presented.getBytes(StandardCharsets.UTF_8)), TestEnvConfig.coreConfig.security.refreshTokensSecret)
          successor = result.refreshToken.map(RefreshToken.present)
          successorStoredUnder <-
            ZIO.foreach(result.refreshToken)(token => securityService.mac(Secret(token), TestEnvConfig.coreConfig.security.refreshTokensSecret))
          created = env.tokenRepo.createRefreshToken.calls.head
        yield assertTrue(
          presented.startsWith(routedPrefix),
          lookedUp.sameElements(storedUnder),
          successor.exists(_.startsWith(routedPrefix)),
          successorStoredUnder.exists(mac => created._1.sameElements(mac)),
          created._2.exists(_.sameElements(storedUnder)),
        )
      },
      test("still accepts a token issued before the deployment became a cell, keyed on its bare bytes") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val random = Array.fill(32)(4.toByte)
        val presented = Base64.urlEncode(random)
        for
          now <- Clock.instant
          _ <- env.happyRefresh(now)
          (service, securityService) <- env.build
          result <- env.refresh(service, presented)
          lookedUp = env.tokenRepo.findToken.calls.head
          // What an auth without a cell id stored for this token when it issued it.
          storedUnder <- securityService.mac(Secret(random), TestEnvConfig.coreConfig.security.refreshTokensSecret)
        yield assertTrue(
          lookedUp.sameElements(storedUnder),
          result.refreshToken.map(RefreshToken.present).exists(_.startsWith(routedPrefix)),
        )
      },
      test("does not find a routed token presented without its routing key") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val random = Array.fill(32)(4.toByte)
        val presented = RefreshToken.present(RefreshToken.issue(Some(TestEnvConfig.cellId), random))
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.revokeFamily.succeedsWith(None)
          (service, securityService) <- env.build
          result <- env.refresh(service, RoutingKey.strip(presented)).either
          lookedUp = env.tokenRepo.findToken.calls.head
          storedUnder <-
            securityService.mac(Secret(presented.getBytes(StandardCharsets.UTF_8)), TestEnvConfig.coreConfig.security.refreshTokensSecret)
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenNotFound),
          !lookedUp.sameElements(storedUnder),
        )
      },
      test("issues bare tokens and looks them up by their bare bytes when no cell is configured") {
        val env = RoutedEnv(TestEnvConfig.coreConfig)
        val random = Array.fill(32)(4.toByte)
        val presented = Base64.urlEncode(random)
        for
          now <- Clock.instant
          _ <- env.happyRefresh(now)
          (service, securityService) <- env.build
          result <- env.refresh(service, presented)
          lookedUp = env.tokenRepo.findToken.calls.head
          storedUnder <- securityService.mac(Secret(random), TestEnvConfig.coreConfig.security.refreshTokensSecret)
        yield assertTrue(
          lookedUp.sameElements(storedUnder),
          result.refreshToken.map(RefreshToken.present).exists(token => !token.startsWith("v1.") && token.length == 43),
        )
      },
    ),
    // versolauth/versola#1051: a refresh token that arrived with its user from another cell is replaced once, at its first use here, by
    // a token of this cell, whether or not it is bound; one of this cell is left as it is.
    suite("a refresh token that came from another cell")(
      test("a bound token is consumed as a rotation consumes one and replaced by a token of this cell that keeps its binding") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.tokenRepo.createRefreshTokenInPlaceOfCarried.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, securityService) <- env.build
          result <- env.refreshBound(service, carried, jkt1)
          presentedMac <- securityService.mac(Secret(carried.getBytes(StandardCharsets.UTF_8)), TestEnvConfig.coreConfig.security.refreshTokensSecret)
          created = env.tokenRepo.createRefreshTokenInPlaceOfCarried.calls.head
        yield assertTrue(
          result.refreshToken.map(RefreshToken.present).exists(token => token.startsWith(routedPrefix) && token != carried),
          // nothing is renewed in place: the old record is retired by the rotation (marked as retired by carry-over), the new one joins its family
          env.tokenRepo.renewBoundToken.calls.isEmpty,
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          env.tokenRepo.createRefreshTokenInPlaceOfCarried.calls.length == 1,
          created._2.sameElements(presentedMac),
          created._3.cnf.contains(Cnf.dpop(jkt1)),
          result.cnf.flatMap(_.jkt).contains(jkt1),
        )
      },
      test("a bound token that carries no routing key, in a cell, is replaced too") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val bare = Base64.urlEncode(Array.fill(32)(9.toByte))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.tokenRepo.createRefreshTokenInPlaceOfCarried.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, _) <- env.build
          result <- env.refreshBound(service, bare, jkt1)
        yield assertTrue(
          result.refreshToken.map(RefreshToken.present).exists(_.startsWith(routedPrefix)),
          env.tokenRepo.renewBoundToken.calls.isEmpty,
          env.tokenRepo.createRefreshTokenInPlaceOfCarried.calls.length == 1,
        )
      },
      test("a bound token of this cell is not replaced: it is renewed in place, and the client keeps the string it holds") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val own = RefreshToken.present(RefreshToken.issue(Some(TestEnvConfig.cellId), Array.fill(32)(9.toByte)))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, _) <- env.build
          result <- env.refreshBound(service, own, jkt1)
        yield assertTrue(
          result.refreshToken.map(RefreshToken.present).contains(own),
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          env.tokenRepo.renewBoundToken.calls.length == 1,
        )
      },
      test("a bound token is not replaced by a deployment that is no cell") {
        val env = RoutedEnv(TestEnvConfig.coreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, _) <- env.build
          result <- env.refreshBound(service, carried, jkt1)
        yield assertTrue(result.refreshToken.map(RefreshToken.present).contains(carried), env.tokenRepo.createRefreshToken.calls.isEmpty)
      },
      test("a bearer token that came from another cell is replaced, and the old string is then refused as a consumed token is") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        for
          now <- Clock.instant
          _ <- env.happyRefresh(now)
          (service, securityService) <- env.build
          first <- env.refresh(service, carried)
          // the old record is retired: the second presentation finds none, and reads as a replay of a token rotated away
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId = userId1, familyId = familyId1)))
          _ <- env.accessTokenRevocation.announceFamily.succeedsWith(())
          second <- env.refresh(service, carried).either
          presentedMac <- securityService.mac(Secret(carried.getBytes(StandardCharsets.UTF_8)), TestEnvConfig.coreConfig.security.refreshTokensSecret)
        yield assertTrue(
          first.refreshToken.map(RefreshToken.present).exists(_.startsWith(routedPrefix)),
          second == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          env.tokenRepo.revokeFamily.calls.head._2.sameElements(presentedMac),
        )
      },
      test("a retry of a replacement under its idempotency key continues from the tip, and replaces again") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        val tip = MAC(Array.fill(32)(21.toByte))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          // the first answer was lost: the record of the carried token is retired, and a token of this cell is its tip
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.findIdempotentRetry.succeedsWith(Some((tip, boundRecord(now, Some(Cnf.dpop(jkt1))))))
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, _) <- env.build
          token <- ZIO.fromEither(RefreshToken.fromPresented(carried)).mapError(RuntimeException(_))
          result <- service.refreshAccessToken(
            RefreshTokenRequest(token, None, None, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            Some(jkt1),
            None,
            Some("retry-key"),
          )
        yield assertTrue(
          result.refreshToken.map(RefreshToken.present).exists(_.startsWith(routedPrefix)),
          env.tokenRepo.createRefreshToken.calls.head._2.exists(_.sameElements(tip)),
          env.tokenRepo.renewBoundToken.calls.isEmpty,
          env.tokenRepo.revokeFamily.calls.isEmpty,
        )
      },
      // A bound token is never rotated otherwise, so its repeat after a carry-over is no leak: it is answered from the live tip, after the
      // key is proven against the tip's binding. The client keeps the token it presented (the one the tip replaced it with was never seen).
      test("a bound token that carry-over retired, presented again without an idempotency key, is answered from the tip and revokes nothing") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        val tip = MAC(Array.fill(32)(21.toByte))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.tokenRepo.createRefreshTokenInPlaceOfCarried.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, _) <- env.build
          first <- env.refreshBound(service, carried, jkt1)
          // the response was lost: the carried row is retired, and the family's live tip is the token of this cell the first answer carried
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.findCarriedRetirementTip.succeedsWith(Some((tip, boundRecord(now, Some(Cnf.dpop(jkt1))))))
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          second <- env.refreshBound(service, carried, jkt1)
        yield assertTrue(
          first.refreshToken.map(RefreshToken.present).exists(_.startsWith(routedPrefix)),
          second.refreshToken.map(RefreshToken.present).contains(carried),
          second.cnf.flatMap(_.jkt).contains(jkt1),
          env.tokenRepo.renewBoundToken.calls.length == 1,
          env.tokenRepo.renewBoundToken.calls.head._1.sameElements(tip),
          // nothing is rotated a second time, and the family is neither read as a replay nor revoked
          env.tokenRepo.createRefreshTokenInPlaceOfCarried.calls.length == 1,
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          env.tokenRepo.findRetiredTokenOwner.calls.isEmpty,
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.accessTokenRevocation.announceFamily.calls.isEmpty,
        )
      },
      test("a repeat of such a token that carries an idempotency key is answered from the tip too, and does not rotate it") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        val tip = MAC(Array.fill(32)(21.toByte))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.findCarriedRetirementTip.succeedsWith(Some((tip, boundRecord(now, Some(Cnf.dpop(jkt1))))))
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, _) <- env.build
          token <- ZIO.fromEither(RefreshToken.fromPresented(carried)).mapError(RuntimeException(_))
          result <- service.refreshAccessToken(
            RefreshTokenRequest(token, None, None, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            Some(jkt1),
            None,
            Some("retry-key"),
          )
        yield assertTrue(
          result.refreshToken.map(RefreshToken.present).contains(carried),
          env.tokenRepo.findIdempotentRetry.calls.isEmpty,
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          env.tokenRepo.createRefreshTokenInPlaceOfCarried.calls.isEmpty,
          env.tokenRepo.revokeFamily.calls.isEmpty,
        )
      },
      test("two presentations of a bound carried token at once: the loser is answered from the tip the winner left, and the family stays alive") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        val tip = MAC(Array.fill(32)(21.toByte))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          // both read the carried row live; the write of this one finds it retired by the other
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.tokenRepo.createRefreshTokenInPlaceOfCarried.failsWith(RefreshAlreadyExchanged())
          _ <- env.tokenRepo.findCarriedRetirementTip.succeedsWith(Some((tip, boundRecord(now, Some(Cnf.dpop(jkt1))))))
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          (service, _) <- env.build
          result <- env.refreshBound(service, carried, jkt1)
        yield assertTrue(
          result.refreshToken.map(RefreshToken.present).contains(carried),
          env.tokenRepo.renewBoundToken.calls.head._1.sameElements(tip),
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.tokenRepo.findRetiredTokenOwner.calls.isEmpty,
        )
      },
      test("the repeat is refused, and revokes nothing, when it proves another key than the tip's, or none") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        val tip = MAC(Array.fill(32)(21.toByte))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.findCarriedRetirementTip.succeedsWith(Some((tip, boundRecord(now, Some(Cnf.dpop(jkt1))))))
          (service, _) <- env.build
          otherKey <- env.refreshBound(service, carried, jkt2).either
          noProof <- env.refresh(service, carried).either
        yield assertTrue(
          otherKey == Left(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch),
          noProof == Left(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch),
          // as a wrong proof on a live bound token is refused: a copy of the string must not be a way to sign the user out
          env.tokenRepo.renewBoundToken.calls.isEmpty,
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.tokenRepo.findRetiredTokenOwner.calls.isEmpty,
        )
      },
      test("a bearer token that came from another cell, presented again, still revokes its family, whatever the repository says of a tip") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val carried = RefreshToken.present(RefreshToken.issue(Some(otherCell), Array.fill(32)(9.toByte)))
        val tip = MAC(Array.fill(32)(21.toByte))
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          // a tip without a binding is never taken for the tip of a bound grant
          _ <- env.tokenRepo.findCarriedRetirementTip.succeedsWith(Some((tip, boundRecord(now, None))))
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId = userId1, familyId = familyId1)))
          _ <- env.accessTokenRevocation.announceFamily.succeedsWith(())
          (service, _) <- env.build
          result <- env.refresh(service, carried).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          env.tokenRepo.revokeFamily.calls.length == 1,
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("a bound token retired otherwise than by carry-over (no tip is found for it), presented again, is a replay and revokes its family") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val own = RefreshToken.present(RefreshToken.issue(Some(TestEnvConfig.cellId), Array.fill(32)(9.toByte)))
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId = userId1, familyId = familyId1)))
          _ <- env.accessTokenRevocation.announceFamily.succeedsWith(())
          (service, _) <- env.build
          result <- env.refreshBound(service, own, jkt1).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          env.tokenRepo.revokeFamily.calls.length == 1,
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("a replay reads the owner of the retired token once, and hands it to the revocation") {
        val env = RoutedEnv(TestEnvConfig.cellCoreConfig)
        val own = RefreshToken.present(RefreshToken.issue(Some(TestEnvConfig.cellId), Array.fill(32)(9.toByte)))
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId = userId1, familyId = familyId1)))
          _ <- env.accessTokenRevocation.announceFamily.succeedsWith(())
          (service, _) <- env.build
          _ <- env.refresh(service, own).either
        yield assertTrue(
          env.tokenRepo.findRetiredTokenOwner.calls.length == 1,
          env.tokenRepo.revokeFamily.calls.length == 1,
          env.tokenRepo.revokeFamily.calls.head._1 == userId1,
        )
      },
    ),
    // versolauth/versola#1051: a user who is leaving is not served, and the token of one who moved is told where they went.
    suite("a user who is leaving or has moved")(
      test("a refresh token of a leaving user is refused as unavailable, and nothing is rotated or renewed") {
        for
          departures <- RecordingDepartures.make(Map(userId1 -> DepartureRefusal.Leaving), None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          now <- Clock.instant
          _ <- env.happyRefresh(now)
          (service, _) <- env.build
          result <- env.refresh(service, Base64.urlEncode(Array.fill(32)(9.toByte))).either
        yield assertTrue(
          result == Left(TokenEndpointError.Leaving),
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("a bound refresh token of a leaving user is refused as unavailable too") {
        for
          departures <- RecordingDepartures.make(Map(userId1 -> DepartureRefusal.Leaving), None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          (service, _) <- env.build
          result <- env.refreshBound(service, Base64.urlEncode(Array.fill(32)(9.toByte)), jkt1).either
        yield assertTrue(result == Left(TokenEndpointError.Leaving), env.tokenRepo.renewBoundToken.calls.isEmpty)
      },
      test("a token this cell holds costs one read by user id and none by token; a user who is not leaving is served as before") {
        for
          departures <- RecordingDepartures.make(Map.empty, Some("kz-2"))
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          now <- Clock.instant
          _ <- env.happyRefresh(now)
          (service, _) <- env.build
          result <- env.refresh(service, Base64.urlEncode(Array.fill(32)(9.toByte)))
          asked <- departures.asked
        yield assertTrue(result.refreshToken.isDefined, asked == List(s"user:$userId1"))
      },
      test("a token this cell holds no record of, presented for a user who moved, is answered moved and is not read as a replay") {
        for
          departures <- RecordingDepartures.make(Map.empty, Some("kz-2"))
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          (service, _) <- env.build
          result <- env.refresh(service, Base64.urlEncode(Array.fill(32)(9.toByte))).either
          asked <- departures.asked
        yield assertTrue(
          result == Left(TokenEndpointError.Moved("kz-2")),
          asked == List("token"),
          env.tokenRepo.findIdempotentRetry.calls.isEmpty,
          env.tokenRepo.revokeFamily.calls.isEmpty,
        )
      },
      test("the tombstones are asked for with the client that presents the token: another client's is a token that does not exist") {
        for
          departures <- RecordingDepartures.make(Map.empty, None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.revokeFamily.succeedsWith(None)
          (service, _) <- env.build
          result <- env.refresh(service, Base64.urlEncode(Array.fill(32)(9.toByte))).either
          askedFor <- departures.askedFor
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenNotFound), askedFor == List(clientId1))
      },
      test(
        "a rotation the repository refuses because the move began after the check is answered as the check answers it: unavailable, or moved with the cell",
      ) {
        for
          departures <- RecordingDepartures.make(Map.empty, None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          now <- Clock.instant
          _ <- env.happyRefresh(now)
          (service, _) <- env.build
          presented = Base64.urlEncode(Array.fill(32)(9.toByte))
          _ <- env.tokenRepo.createRefreshTokenInPlaceOfCarried.failsWith(DepartureRefusal.Leaving)
          leaving <- env.refresh(service, presented).either
          _ <- env.tokenRepo.createRefreshTokenInPlaceOfCarried.failsWith(DepartureRefusal.Moved("kz-2"))
          moved <- env.refresh(service, presented).either
        yield assertTrue(
          leaving == Left(TokenEndpointError.Leaving),
          moved == Left(TokenEndpointError.Moved("kz-2")),
          // The rotation is one fenced write: a refusal leaves the presented token unused, so the retry is not read as a reuse, and no family is revoked.
          env.tokenRepo.createRefreshTokenInPlaceOfCarried.calls.length == 2,
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.accessTokenRevocation.announceFamily.calls.isEmpty,
        )
      },
      test("a renewal of a bound token the repository refuses because the move began after the check is answered the same way") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(11.toByte)))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))
          _ <- env.tokenRepo.renewBoundToken.failsWith(DepartureRefusal.Leaving)
          leaving <- env.service.refreshAccessToken(request, credentials, Some(jkt1), None, None).either
          _ <- env.tokenRepo.renewBoundToken.failsWith(DepartureRefusal.Moved("kz-2"))
          moved <- env.service.refreshAccessToken(request, credentials, Some(jkt1), None, None).either
        yield assertTrue(leaving == Left(TokenEndpointError.Leaving), moved == Left(TokenEndpointError.Moved("kz-2")))
      },
      test(
        "the revocation of the family of a replayed rotated-away token, refused because the move began after the check, is answered as the check answers it",
      ) {
        for
          departures <- RecordingDepartures.make(Map.empty, None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.failsWith(DepartureRefusal.Leaving)
          (service, _) <- env.build
          result <- env.refresh(service, Base64.urlEncode(Array.fill(32)(9.toByte))).either
        yield assertTrue(result == Left(TokenEndpointError.Leaving), env.accessTokenRevocation.announceFamily.calls.isEmpty)
      },
      test("a replayed rotated-away token of a leaving user revokes nothing: the caller is told to retry") {
        for
          departures <- RecordingDepartures.make(Map(userId1 -> DepartureRefusal.Leaving), None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          (service, _) <- env.build
          result <- env.refresh(service, Base64.urlEncode(Array.fill(32)(9.toByte))).either
        yield assertTrue(
          result == Left(TokenEndpointError.Leaving),
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.accessTokenRevocation.announceFamily.calls.isEmpty,
        )
      },
      test("a token no one knows is invalid_grant as before, and costs the one read of the tombstones") {
        for
          departures <- RecordingDepartures.make(Map.empty, None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.revokeFamily.succeedsWith(None)
          (service, _) <- env.build
          result <- env.refresh(service, Base64.urlEncode(Array.fill(32)(9.toByte))).either
          asked <- departures.asked
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenNotFound), asked == List("token"))
      },
      test("a retry through a retired token of a leaving user is refused as unavailable") {
        for
          departures <- RecordingDepartures.make(Map(userId1 -> DepartureRefusal.Leaving), None)
          env = RoutedEnv(TestEnvConfig.cellCoreConfig, departures)
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.findIdempotentRetry.succeedsWith(Some((MAC(Array.fill(32)(21.toByte)), env.liveToken(now))))
          (service, _) <- env.build
          token <- ZIO.fromEither(RefreshToken.fromPresented(Base64.urlEncode(Array.fill(32)(9.toByte)))).mapError(RuntimeException(_))
          result <- service
            .refreshAccessToken(
              RefreshTokenRequest(token, None, None, None),
              ClientIdWithSecret(clientId1, Some(clientSecret1)),
              None,
              None,
              Some("k"),
            )
            .either
        yield assertTrue(result == Left(TokenEndpointError.Leaving), env.tokenRepo.createRefreshToken.calls.isEmpty)
      },
      test("a code of a leaving user is refused as unavailable before it is used, so the client may retry it") {
        for
          departures <- RecordingDepartures.make(Map(userId1 -> DepartureRefusal.Leaving), None)
          env = new Env(departures = departures)
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope1,
            codeChallenge = None,
            codeChallengeMethod = None,
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
        yield assertTrue(
          result == Left(TokenEndpointError.Leaving),
          env.authCodeRepo.markAsUsed.calls.isEmpty,
          env.tokenRepo.createRefreshToken.calls.isEmpty,
        )
      },
      test("a code of a user who moved is answered moved") {
        for
          departures <- RecordingDepartures.make(Map(userId1 -> DepartureRefusal.Moved("kz-2")), None)
          env = new Env(departures = departures)
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope1,
            codeChallenge = None,
            codeChallengeMethod = None,
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
        yield assertTrue(result == Left(TokenEndpointError.Moved("kz-2")), env.authCodeRepo.markAsUsed.calls.isEmpty)
      },
    ),
    suite("exchangeAuthorizationCode")(
      test("successfully exchange code for tokens with offline_access") {
        val env = new Env
        for
          now <- Clock.instant

          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope1,
            codeChallenge = Some(codeChallenge1),
            codeChallengeMethod = Some(CodeChallengeMethod.S256),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = List(ResourceUri("https://api.example.com"), ResourceUri("resource://edge")),
            authorizationDetails = None,
            dpopJkt = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.authCodeRepo.delete.succeedsWith(())
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(
            authCode1,
            redirectUri1,
            Some(codeVerifier1),
          )
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
          createCalls = env.tokenRepo.createRefreshToken.calls
        yield assertTrue(
          result.accessToken == accessToken1,
          result.refreshToken.contains(refreshToken1),
          result.clientId == clientId1,
          result.userId.contains(userId1),
          result.scope == scope1,
          result.requestedClaims.contains(requestedClaims1),
          result.uiLocales.contains(uiLocales1),
          result.audience == List(ResourceUri("https://api.example.com"), ResourceUri("resource://edge")),
          result.amr == amr1,
          result.authTime.contains(authTime1),
          createCalls.head._3.audience == List(ResourceUri("https://api.example.com"), ResourceUri("resource://edge")),
          env.clientService.getResourcesForClient.calls.isEmpty,
          env.clientService.findResource.calls.isEmpty,
          env.clientService.findResourceById.calls.isEmpty,
        )
      },
      test("successfully exchange code without offline_access (no refresh token)") {
        val env = new Env
        for
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope2,
            codeChallenge = Some(codeChallenge1),
            codeChallengeMethod = Some(CodeChallengeMethod.S256),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.authCodeRepo.delete.succeedsWith(())
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
        yield assertTrue(
          result.accessToken == accessToken1,
          result.refreshToken.isEmpty,
          result.scope == scope2,
        )
      },
      test("fail with InvalidClient when client verification fails") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(None)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
        )
      },
      test("fail with InvalidGrant when code not found") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(None)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.CodeNotFound),
        )
      },
      test("exchange a code that committed to no PKCE challenge without a verifier") {
        val env = new Env
        val codeRecord = authorizationCodeRecord.copy(codeChallenge = None, codeChallengeMethod = None)
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.authCodeRepo.delete.succeedsWith(())
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
        yield assertTrue(result.accessToken == accessToken1)
      },
      test(
        "a refresh token the repository refuses to issue because the move began after the check is answered as unavailable or moved, not as a lost rotation",
      ) {
        val env = new Env
        val codeRecord = authorizationCodeRecord.copy(scope = scope1, codeChallenge = None, codeChallengeMethod = None)
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.authCodeRepo.delete.succeedsWith(())
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          request = CodeExchangeRequest(authCode1, redirectUri1, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))
          _ <- env.tokenRepo.createRefreshToken.failsWith(DepartureRefusal.Leaving)
          leaving <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
          _ <- env.tokenRepo.createRefreshToken.failsWith(DepartureRefusal.Moved("kz-2"))
          moved <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(leaving == Left(TokenEndpointError.Leaving), moved == Left(TokenEndpointError.Moved("kz-2")))
      },
      test(
        "the revocation of the family of a replayed code, refused because the move began after the check, is answered as unavailable and pushes nothing",
      ) {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(codeChallenge = None, codeChallengeMethod = None)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Left(familyId1))
          _ <- env.tokenRepo.deleteByFamily.failsWith(DepartureRefusal.Leaving)
          result <- env.service
            .exchangeAuthorizationCode(
              CodeExchangeRequest(authCode1, redirectUri1, None),
              ClientIdWithSecret(clientId1, Some(clientSecret1)),
              None,
              None,
            )
            .either
        yield assertTrue(result == Left(TokenEndpointError.Leaving), env.accessTokenRevocationService.announceFamily.calls.isEmpty)
      },
      test("fail with PkceMismatch when a verifier is presented for a code that committed to no challenge") {
        val env = new Env
        val codeRecord = authorizationCodeRecord.copy(codeChallenge = None, codeChallengeMethod = None)
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.PkceMismatch),
          env.authCodeRepo.markAsUsed.calls.isEmpty,
        )
      },
      test("fail with PkceMismatch when the verifier is missing for a code that committed to a challenge") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord))

          request = CodeExchangeRequest(authCode1, redirectUri1, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.PkceMismatch),
          env.authCodeRepo.markAsUsed.calls.isEmpty,
        )
      },
      test("fail with InvalidGrant when redirect_uri doesn't match") {
        val env = new Env
        val wrongRedirectUri = URL.decode("https://wrong.com/callback").toOption.get
        for
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope1,
            codeChallenge = Some(codeChallenge1),
            codeChallengeMethod = Some(CodeChallengeMethod.S256),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))

          request = CodeExchangeRequest(authCode1, wrongRedirectUri, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RedirectUriMismatch),
        )
      },
      test("fail with InvalidGrant and revoke the previously issued token when code is reused (double-spend)") {
        val env = new Env
        for
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope1,
            codeChallenge = Some(codeChallenge1),
            codeChallengeMethod = Some(CodeChallengeMethod.S256),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Left(familyId1))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())
          _ <- env.tokenRepo.deleteByFamily.succeedsWith(())

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          now <- Clock.instant
          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.CodeReplayed),
          // What the first exchange issued is not in hand, so the family the code committed to is
          // what is recorded, in the repository call that expires it, and then pushed; both
          // bounded by the client's access token TTL.
          env.accessTokenRevocationService.announceFamily.calls ==
            List((testClient, familyId1, userId1.toString, now.plus(testClient.accessTokenTtl))),
          env.tokenRepo.deleteByFamily.calls == List((
            familyId1,
            userId1,
            RevocationTerms(
              cause = RevocationCause.CodeReplay,
              ttl = testClient.accessTokenTtl,
              tenantId = Some(testClient.tenantId),
              ttlByClient = Map.empty,
            ),
          )),
          env.tokenRepo.createRefreshToken.calls.isEmpty,
        )
      },
      test("issues the access token embedded in the authorization code, not a freshly generated one") {
        val env = new Env
        val freshAccessToken = AccessToken(Array.fill(32)(11.toByte))
        for
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope2,
            codeChallenge = Some(codeChallenge1),
            codeChallengeMethod = Some(CodeChallengeMethod.S256),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(freshAccessToken)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
        yield assertTrue(
          result.accessToken == accessToken1,
          result.accessToken != freshAccessToken,
        )
      },
      test("does not fetch admin roles for non-admin clients") {
        val env = new Env
        for
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = clientId1,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope2,
            codeChallenge = Some(codeChallenge1),
            codeChallengeMethod = Some(CodeChallengeMethod.S256),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.authCodeRepo.delete.succeedsWith(())
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
        yield assertTrue(
          result.tenantId.contains("default"),
          result.roles.isEmpty,
          env.userRepo.findRolesByUser.calls.isEmpty,
        )
      },
      test("fetches and embeds admin roles for the central-admin client") {
        val env = new Env
        for
          codeRecord = AuthorizationCodeRecord(
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            clientId = OAuthTokenService.centralAdminClientId,
            userId = userId1,
            redirectUri = redirectUri1,
            scope = scope2,
            codeChallenge = Some(codeChallenge1),
            codeChallengeMethod = Some(CodeChallengeMethod.S256),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            accessToken = accessToken1,
            familyId = familyId1,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            resources = Nil,
            authorizationDetails = None,
            dpopJkt = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(adminClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.authCodeRepo.delete.succeedsWith(())
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List(RoleId("admin")))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(OAuthTokenService.centralAdminClientId, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
        yield assertTrue(
          env.userRepo.findRolesByUserAndTenant.calls.nonEmpty,
          result.tenantId.contains("default"),
          result.roles == List("admin"),
        )
      },
    ),
    suite("refreshAccessToken")(
      test("successfully refresh access token and rotate refresh token") {
        val env = new Env
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List(ResourceUri("resource://edge"), ResourceUri("https://api.example.com")),
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          newRefreshToken = RefreshToken(Array.fill(32)(7.toByte))
          newRefreshTokenMac = MAC(Array.fill(32)(8.toByte))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(newRefreshTokenMac)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(
            refreshToken1,
            None,
            Some(List(ResourceUri("https://api.example.com"))),
            None,
          )
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None)

          createCalls = env.tokenRepo.createRefreshToken.calls
        yield assertTrue(
          result.accessToken == accessToken1,
          result.refreshToken.contains(newRefreshToken),
          result.requestedClaims.contains(requestedClaims1),
          result.uiLocales.contains(uiLocales1),
          result.audience == List(ResourceUri("https://api.example.com")),
          result.amr == amr1,
          result.authTime.contains(authTime1),
          createCalls.length == 1,
          createCalls.head._2.exists(mac => java.util.Arrays.equals(mac, refreshTokenMac1)),
          createCalls.head._3.audience == List(ResourceUri("resource://edge"), ResourceUri("https://api.example.com")),
        )
      },
      test("refreshing after a role was removed issues a token with the roles held now, and never consults the revocation list") {
        // Removing a role refuses the access tokens issued before it (`sub:` with an `issued_before`), and leaves the refresh
        // token alone: refreshing is how the user obtains a token without the role. So `/token` must not ask the list, or a
        // user whose roles changed could never get another token until the entry expired.
        val env = new Env
        for
          now <- Clock.instant
          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(RefreshToken(Array.fill(32)(7.toByte)))
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          // What the user holds now, read when the token is minted: the removed role is not in it.
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List(RoleId("viewer")))
          result <- env.service.refreshAccessToken(
            RefreshTokenRequest(refreshToken1, None, None, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
            None,
          )
        yield assertTrue(
          result.roles == List("viewer"),
          env.userRepo.findRolesByUserAndTenant.calls.size == 1,
          env.accessTokenRevocationService.isRevoked.calls.isEmpty,
        )
      },
      test("successfully refresh with reduced scope") {
        val env = new Env
        val reducedScope = Set(ScopeToken("read"), ScopeToken.OfflineAccess)
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          newRefreshToken = RefreshToken(Array.fill(32)(9.toByte))
          newRefreshTokenMac = MAC(Array.fill(32)(10.toByte))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(newRefreshTokenMac)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, Some(reducedScope), None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None)

          createCalls = env.tokenRepo.createRefreshToken.calls
        yield assertTrue(
          result.scope == reducedScope,
          createCalls.head._3.scope == reducedScope,
        )
      },
      test("fail with InvalidClient when client verification fails") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(None)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
        )
      },
      test("fail with InvalidGrant when refresh token not found") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.revokeFamily.succeedsWith(None)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenNotFound),
          env.accessTokenRevocationService.announceFamily.calls.isEmpty,
        )
      },
      test("fail with InvalidGrant and revoke the whole family when a rotated-away refresh token is replayed") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId1, familyId1)))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          // Recorded in the repository call that expires the family, with the reuse as its cause.
          env.tokenRepo.revokeFamily.calls ==
            List((
              userId1,
              refreshTokenMac1,
              clientId1,
              RevocationTerms(
                cause = RevocationCause.RefreshReuse,
                ttl = testClient.accessTokenTtl,
                tenantId = Some(testClient.tenantId),
                ttlByClient = Map.empty,
              ),
            )),
          // Every access token the family issued goes, not just the tip's, and they are named
          // collectively: one push carrying the family, bounded by the client's current TTL,
          // since no token of the chain is in hand to read an expiry off.
          env.accessTokenRevocationService.announceFamily.calls == List(
            (testClient, familyId1, userId1.toString, now.plus(testClient.accessTokenTtl)),
          ),
        )
      },
      test("continue the chain from the tip when a rotated-away token is retried under its key") {
        val env = new Env
        for
          now <- Clock.instant

          tipRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(60),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.findIdempotentRetry.succeedsWith(Some((refreshTokenMac2, tipRecord)))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken2)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken2)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, Some("key-1")).either

          createCalls = env.tokenRepo.createRefreshToken.calls
        yield assertTrue(
          result.isRight,
          // A fresh token, not the one the client missed: that was never stored, so the
          // rotation continues from the tip rather than from what was presented.
          createCalls.head._2.exists(mac => java.util.Arrays.equals(mac, refreshTokenMac2)),
          // Nothing here looks like a leak, so the family stands.
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.accessTokenRevocationService.announceFamily.calls.isEmpty,
        )
      },
      test("revoke the family when a rotated-away token is presented without a key") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId1, familyId1)))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either

          retries = env.tokenRepo.findIdempotentRetry.calls
        yield assertTrue(
          // Reuse detection is untouched for everyone who does not present a key.
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          retries.isEmpty,
        )
      },
      test("revoke the family when the key no longer names the family's last exchange") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          // The chain moved on under a different key, so this is reuse of a retired token.
          _ <- env.tokenRepo.findIdempotentRetry.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId1, familyId1)))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, Some("key-1")).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed))
      },
      test("revoke the family when a retry recovered via resolveRetry loses the race to a chain that moved on") {
        val env = new Env
        for
          now <- Clock.instant

          tipRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(60),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          // The tip `resolveRetry` recovers is gone by the time this request tries to rotate
          // it, and the exchange that took it did not carry this key -- so the chain has
          // genuinely moved on rather than this request racing another copy of itself.
          _ <- env.tokenRepo.findIdempotentRetry.returnsZIOOnCall:
            case 1 => ZIO.succeed(Some((refreshTokenMac2, tipRecord)))
            case _ => ZIO.none
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken2)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken2)
          _ <- env.tokenRepo.createRefreshToken.failsWith(RefreshAlreadyExchanged())
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId1, familyId1)))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, Some("key-1")).either

          retries = env.tokenRepo.findIdempotentRetry.calls
        yield assertTrue(
          // Reaching the tip through `resolveRetry` does not exempt the loss from being
          // re-checked against the key, but nothing here answers for it, so this is a loss to
          // someone else's proven competing use of that tip rather than to another copy of
          // this same request -- and the family goes.
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          env.tokenRepo.revokeFamily.calls.nonEmpty,
          env.accessTokenRevocationService.announceFamily.calls.nonEmpty,
          // The re-check asks about the tip that was just lost, not the token the client
          // presented -- that one's retirement row only ever records the first hop.
          retries.size == 2,
          retries.headOption.exists(call => java.util.Arrays.equals(call._1, refreshTokenMac1)),
          retries.lift(1).exists(call => java.util.Arrays.equals(call._1, refreshTokenMac2)),
        )
      },
      test("fail with InvalidScope when requested scope was never granted") {
        val env = new Env
        val invalidScope = Set(ScopeToken("admin"), ScopeToken.OfflineAccess)
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))

          request = RefreshTokenRequest(refreshToken1, Some(invalidScope), None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidScope),
        )
      },
      // RFC 6749 §6: the underlying grant, not the client registration, is the ceiling. A user
      // who deselected a scope at consent must not have it handed back on the first refresh.
      test("fail with InvalidScope when requested scope is registered for the client but was not granted") {
        val env = new Env
        val grantedScope = Set(ScopeToken("read"), ScopeToken.OfflineAccess)
        val widenedScope = Set(ScopeToken("read"), ScopeToken("write"), ScopeToken.OfflineAccess)
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = grantedScope,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))

          request = RefreshTokenRequest(refreshToken1, Some(widenedScope), None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          // `write` is registered for the client, so only the grant can reject it
          widenedScope.subsetOf(testClient.scope),
          result == Left(TokenEndpointError.InvalidScope),
        )
      },
      test("fail with InvalidGrant and revoke the family when the rotation loses a concurrent race") {
        val env = new Env
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          newRefreshToken = RefreshToken(Array.fill(32)(7.toByte))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          _ <- env.tokenRepo.createRefreshToken.failsWith(RefreshAlreadyExchanged())
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId1, familyId1)))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          // Losing the race means the same token was presented twice at once: the winner's
          // successor is live, and the leak is as proven as a sequential replay.
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          // Recorded in the repository call that expires the family, with the reuse as its cause.
          env.tokenRepo.revokeFamily.calls ==
            List((
              userId1,
              refreshTokenMac1,
              clientId1,
              RevocationTerms(
                cause = RevocationCause.RefreshReuse,
                ttl = testClient.accessTokenTtl,
                tenantId = Some(testClient.tenantId),
                ttlByClient = Map.empty,
              ),
            )),
          env.accessTokenRevocationService.announceFamily.calls ==
            List((testClient, familyId1, userId1.toString, now.plus(testClient.accessTokenTtl))),
        )
      },
      test("fail with InvalidGrant when the rotation loses a race and the family is already gone") {
        val env = new Env
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          newRefreshToken = RefreshToken(Array.fill(32)(7.toByte))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          _ <- env.tokenRepo.createRefreshToken.failsWith(RefreshAlreadyExchanged())
          _ <- env.tokenRepo.revokeFamily.succeedsWith(None)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshChainAlreadyExchanged),
          env.accessTokenRevocationService.announceFamily.calls.isEmpty,
        )
      },
      test("recognize a rotation-race loser as its own retry when the idempotency key matches") {
        val env = new Env
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          // The tip left behind by the concurrent request that won the rotation race.
          tipRecord = tokenRecord.copy(issuedAt = now.minusSeconds(1))

          newRefreshToken = RefreshToken(Array.fill(32)(7.toByte))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          // `findToken` above read the presented token while it was still live -- neither
          // request had rotated it yet -- so this attempt only discovers it lost the race to
          // rotate it once it tries to write. The retry that triggers continues the chain from
          // the winner's tip instead, which is the call that succeeds.
          _ <- env.tokenRepo.createRefreshToken.returnsZIOOnCall:
            case 1 => ZIO.fail(RefreshAlreadyExchanged())
            case _ => ZIO.unit
          _ <- env.tokenRepo.findIdempotentRetry.succeedsWith(Some((refreshTokenMac2, tipRecord)))
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, Some("key-1")).either

          createCalls = env.tokenRepo.createRefreshToken.calls
        yield assertTrue(
          // The loser recognizes its own retry instead of reading the race as a leak: nothing
          // is revoked, and the request still gets a token back.
          result.isRight,
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.accessTokenRevocationService.announceFamily.calls.isEmpty,
          // Recovery continues the chain from the tip the winner left behind, not from the
          // token this request presented -- that one is already retired.
          createCalls.size == 2,
          createCalls(1)._2.exists(mac => java.util.Arrays.equals(mac, refreshTokenMac2)),
        )
      },
      test("chase the chain again when a third concurrent copy of the same request won the recovered tip") {
        val env = new Env
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          // Two tips in a row, each left by the next concurrent copy of this same request to
          // win a rotation this one was also trying for.
          firstTip = tokenRecord.copy(issuedAt = now.minusSeconds(2))
          secondTip = tokenRecord.copy(issuedAt = now.minusSeconds(1))

          newRefreshToken = RefreshToken(Array.fill(32)(7.toByte))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          // The presented token and the first tip recovered from it are both rotated away
          // before this request can write; the second tip is still live when it gets there.
          _ <- env.tokenRepo.createRefreshToken.returnsZIOOnCall:
            case 1 | 2 => ZIO.fail(RefreshAlreadyExchanged())
            case _ => ZIO.unit
          _ <- env.tokenRepo.findIdempotentRetry.returnsZIOOnCall:
            case 1 => ZIO.succeed(Some((refreshTokenMac2, firstTip)))
            case _ => ZIO.succeed(Some((refreshTokenMac3, secondTip)))
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, Some("key-1")).either

          createCalls = env.tokenRepo.createRefreshToken.calls
          retries = env.tokenRepo.findIdempotentRetry.calls
        yield assertTrue(
          // Losing twice in a row is what more than two concurrent copies of one idempotent
          // request look like, not proof of a leak: the request still gets its token and the
          // family stands.
          result.isRight,
          env.tokenRepo.revokeFamily.calls.isEmpty,
          env.accessTokenRevocationService.announceFamily.calls.isEmpty,
          createCalls.size == 3,
          createCalls(2)._2.exists(mac => java.util.Arrays.equals(mac, refreshTokenMac3)),
          // Each hop asks about the tip that hop just failed to rotate. Keyed on the presented
          // token instead, the second lookup would re-read the first hop's answer and retry a
          // tip already known to be gone.
          retries.size == 2,
          retries.headOption.exists(call => java.util.Arrays.equals(call._1, refreshTokenMac1)),
          retries.lift(1).exists(call => java.util.Arrays.equals(call._1, refreshTokenMac2)),
        )
      },
      test("revoke the family when the chase outlives its hop budget without ever winning a rotation") {
        val env = new Env
        for
          now <- Clock.instant

          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = Some(requestedClaims1),
            uiLocales = Some(uiLocales1),
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )

          // The tip `findIdempotentRetry` hands back -- but by the time this request tries to
          // rotate it, a third party has already exchanged it too.
          tipRecord = tokenRecord.copy(issuedAt = now.minusSeconds(1))

          newRefreshToken = RefreshToken(Array.fill(32)(7.toByte))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          // Every attempt loses, and every lookup answers with a tip that is gone again by the
          // time it is tried -- the shape an attacker able to force arbitrarily many concurrent
          // duplicates would need to keep one request recursing.
          _ <- env.tokenRepo.createRefreshToken.returnsZIOWith(ZIO.fail(RefreshAlreadyExchanged()))
          _ <- env.tokenRepo.findIdempotentRetry.succeedsWith(Some((refreshTokenMac2, tipRecord)))
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId1, familyId1)))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, Some("key-1")).either
        yield assertTrue(
          // Past the budget the loss is treated exactly as an unrecovered one: whatever it is,
          // it is no longer worth chasing on this request's behalf.
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          env.tokenRepo.revokeFamily.calls.nonEmpty,
          env.accessTokenRevocationService.announceFamily.calls.nonEmpty,
          // The chase is bounded: eight recoveries, the ninth write giving up rather than
          // looking the tip up a ninth time.
          env.tokenRepo.findIdempotentRetry.calls.size == 8,
          env.tokenRepo.createRefreshToken.calls.size == 9,
        )
      },
    ),
    suite("clientCredentials")(
      test("successfully issue access token for confidential client") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)

          request = ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.clientCredentials(request, credentials, None, None)
        yield assertTrue(
          result.accessToken == accessToken1,
          result.clientId == clientId1,
          result.userId.isEmpty,
          result.refreshToken.isEmpty,
          result.scope == scope1,
          result.requestedClaims.isEmpty,
          result.uiLocales.isEmpty,
        )
      },
      test("successfully issue access token with requested scope") {
        val env = new Env
        val requestedScope = Some(scope2)
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)

          request = ClientCredentialsRequest(scope = requestedScope, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.clientCredentials(request, credentials, None, None)
        yield assertTrue(
          result.scope == scope2,
        )
      },
      test("uses every resource available to the client when resources are omitted") {
        val env = new Env
        val publicResource = ResourceUri("https://api.example.com")
        val internalResource = ResourceUri("https://internal.example.com")
        val resources = List(
          ResourceRecord(ResourceId("api"), testClient.tenantId, publicResource, List(testClient.id), internal = false),
          ResourceRecord(ResourceId("internal"), testClient.tenantId, internalResource, List(testClient.id), internal = true),
        )
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.clientService.getResourcesForClient.succeedsWith(resources)
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          )
        yield assertTrue(result.audience == List(publicResource, ResourceUri("resource://edge")))
      },
      test("fails with InvalidRequest when the resource list is explicitly empty") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = Some(Nil), authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidRequest))
      },
      test("validates and includes requested public and edge resources") {
        val env = new Env
        val publicResource = ResourceUri("https://api.example.com")
        val edgeResource = ResourceUri("resource://edge")
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.clientService.findResource.succeedsWith(Some(ResourceRecord(
            ResourceId("api"),
            testClient.tenantId,
            publicResource,
            List(testClient.id),
            internal = false,
          )))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)

          request = ClientCredentialsRequest(scope = None, resources = Some(List(publicResource, edgeResource)), authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))
          result <- env.service.clientCredentials(request, credentials, None, None)
        yield assertTrue(
          result.audience == List(publicResource, edgeResource),
          env.clientService.findResource.calls == List((testClient.tenantId, publicResource)),
          env.clientService.getResourcesForClient.calls.isEmpty,
        )
      },
      test("resolves an exact internal resource indicator by resource ID") {
        val env = new Env
        val internalResource = ResourceUri("resource://internal-api")
        val resource = ResourceRecord(
          ResourceId("internal-api"),
          testClient.tenantId,
          ResourceUri("https://internal.example.com"),
          List(testClient.id),
          internal = true,
        )
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.clientService.findResourceById.succeedsWith(Some(resource))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = Some(List(internalResource)), authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          )
        yield assertTrue(
          result.audience == List(internalResource),
          env.clientService.findResourceById.calls == List((testClient.tenantId, ResourceId("internal-api"))),
          env.clientService.findResource.calls.isEmpty,
          env.clientService.getResourcesForClient.calls.isEmpty,
        )
      },
      test("fails with InvalidTarget when edge is combined with an internal resource") {
        val env = new Env
        val edgeResource = ResourceUri("resource://edge")
        val internalResource = ResourceUri("resource://internal-api")
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = Some(List(edgeResource, internalResource)), authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidTarget(edgeResource)))
      },
      test("fails with InvalidTarget when a requested resource is not registered for the tenant") {
        val env = new Env
        val resource = ResourceUri("https://unknown.example.com")
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.clientService.findResource.succeedsWith(None)
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = Some(List(resource)), authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidTarget(resource)))
      },
      test("fail with InvalidClient when client verification fails") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(None)

          request = ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.clientCredentials(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
        )
      },
      test("fail with InvalidClient when public client attempts to use client_credentials") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(publicClient))
          _ <- env.clientService.getSecurityProfile.succeedsWith(SecurityProfile.standard)

          request = ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(publicClientId, None)

          result <- env.service.clientCredentials(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
        )
      },
      test("fail with InvalidScope when requested scope exceeds client scope") {
        val env = new Env
        val invalidScope = Some(Set(ScopeToken("admin"), ScopeToken("superuser")))
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))

          request = ClientCredentialsRequest(scope = invalidScope, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.clientCredentials(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidScope),
        )
      },
    ),
    suite("authorization_details")(
      test("carries the granted details into the tokens issued from an authorization code") {
        val env = new Env
        for
          codeRecord = authorizationCodeRecord.copy(authorizationDetails = Some(List(paymentDetail)))

          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(codeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.authCodeRepo.delete.succeedsWith(())
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          )
        yield assertTrue(result.authorizationDetails == List(paymentDetail))
      },
      test("keeps the granted details when a refresh request omits authorization_details") {
        val env = new Env
        for
          result <- refresh(env, granted = List(paymentDetail, accountDetail), requested = None)
        yield assertTrue(result.map(_.authorizationDetails) == Right(List(paymentDetail, accountDetail)))
      },
      test("narrows to the requested subset of the granted details") {
        val env = new Env
        for
          _ <- env.clientService.findAuthorizationDetailType.succeedsWith(
            Some(paymentType.copy(`type` = AuthorizationDetailType("account_information"))),
          )
          result <- refresh(env, granted = List(paymentDetail, accountDetail), requested = Some(List(accountDetail)))
        yield assertTrue(result.map(_.authorizationDetails) == Right(List(accountDetail)))
      },
      test("accepts a requested detail whose members differ only in order") {
        val env = new Env
        val reordered = detail("""{"instructedAmount":{"amount":"1.00","currency":"EUR"},"type":"payment_initiation"}""")
        for
          _ <- env.clientService.findAuthorizationDetailType.succeedsWith(Some(paymentType))
          result <- refresh(env, granted = List(paymentDetail), requested = Some(List(reordered)))
        yield assertTrue(result.map(_.authorizationDetails) == Right(List(reordered)))
      },
      test("rejects a requested detail that was not granted") {
        val env = new Env
        for
          result <- refresh(env, granted = List(paymentDetail), requested = Some(List(accountDetail)))
        yield assertTrue(result == Left(TokenEndpointError.InvalidAuthorizationDetails(
          "account_information was not granted by the underlying grant",
        )))
      },
      test("rejects an empty authorization_details on a refresh request") {
        val env = new Env
        for
          result <- refresh(env, granted = List(paymentDetail), requested = Some(Nil))
        yield assertTrue(result == Left(TokenEndpointError.InvalidRequest))
      },
      test("validates client_credentials details against the registry") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.clientService.findAuthorizationDetailType.succeedsWith(None)
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = Some(List(paymentDetail))),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidAuthorizationDetails(
          "payment_initiation - unknown authorization details type",
        )))
      },
    ),
    suite("DPoP binding")(
      test("binds the issued tokens to the proof's thumbprint on the authorization_code grant") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, Some(jkt1), None)
        yield assertTrue(
          result.cnf.flatMap(_.jkt).contains(jkt1),
          env.tokenRepo.createRefreshToken.calls.head._3.cnf.flatMap(_.jkt).contains(jkt1),
        )
      },
      test("leaves the grant unbound when the code exchange carries no proof") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
        yield assertTrue(
          result.cnf.isEmpty,
          env.tokenRepo.createRefreshToken.calls.head._3.cnf.isEmpty,
        )
      },
      test("a code exchange issues a refresh token that expires one client TTL from now") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          _ <- env.service.exchangeAuthorizationCode(request, credentials, None, None)
        yield assertTrue(
          env.tokenRepo.createRefreshToken.calls.head._3.expiresAt == now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
        )
      },
      test("a rotated successor inherits the predecessor's expiry instead of getting a fresh TTL") {
        val env = new Env
        for
          now <- Clock.instant
          // Issued 20 days ago with a 90-day TTL: 70 days remain, which is neither `now` nor `now + ttl`.
          original = now.plusSeconds(70.days.toSeconds)
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(8.toByte)))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, None).copy(expiresAt = original)))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(RefreshToken(Array.fill(32)(7.toByte)))
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          _ <- env.service.refreshAccessToken(request, credentials, None, None, None)
        yield assertTrue(
          original != now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
          env.tokenRepo.createRefreshToken.calls.head._3.expiresAt == original,
        )
      },
      test("a bound refresh does not carry an expiry to the repository, so none can be extended") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(11.toByte)))
          _ <- env.tokenRepo.findToken.succeedsWith(
            Some(boundRecord(now, Some(Cnf.dpop(jkt1))).copy(expiresAt = now.plusSeconds(70.days.toSeconds))),
          )
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          _ <- env.service.refreshAccessToken(request, credentials, Some(jkt1), None, None)
        yield assertTrue(
          // (mac, user, scope, cnf) is the whole signature: there is no expiry argument left to slide.
          env.tokenRepo.renewBoundToken.calls.length == 1,
          env.tokenRepo.renewBoundToken.calls.head._3.isEmpty,
        )
      },
      test("a bound refresh is rejected when the repository finds the token expired or revoked since the read") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(11.toByte)))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(false)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, Some(jkt1), None, None).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenNotFound))
      },
      test("refreshes a bound grant when the proof carries the same thumbprint") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(11.toByte)))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, Some(jkt1), None, None)
        yield assertTrue(
          result.cnf.flatMap(_.jkt).contains(jkt1),
          // A bound grant is renewed in place: nothing is rotated, and the client keeps the
          // token it already holds rather than being handed a successor.
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          env.tokenRepo.renewBoundToken.calls.nonEmpty,
          // The request named no scope, so the grant is unchanged and the renewal carries
          // none: rewriting the stored value would cost a row version per refresh.
          env.tokenRepo.renewBoundToken.calls.head._3.isEmpty,
          result.refreshToken.contains(refreshToken1),
        )
      },
      test("narrowing the scope of a bound grant narrows the row it is renewed from") {
        val env = new Env
        val reducedScope = Set(ScopeToken("read"), ScopeToken.OfflineAccess)
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(11.toByte)))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, Some(reducedScope), None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, Some(jkt1), None, None)
        yield assertTrue(
          result.scope == reducedScope,
          // Renewal is in place, so this row is the grant's only record: the narrowing has to
          // reach it or the next refresh hands back the scope just dropped.
          env.tokenRepo.renewBoundToken.calls.head._3.contains(reducedScope),
          reducedScope != scope1,
        )
      },
      test("rejects a refresh whose proof carries a different thumbprint") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, Some(jkt2), None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch),
          env.tokenRepo.createRefreshToken.calls.isEmpty,
        )
      },
      test("rejects a refresh of a bound grant presented without any proof") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.dpop(jkt1)))))

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch))
      },
      test("will not promote an unbound grant to a bound one just because a proof is presented") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(11.toByte)))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, None)))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, Some(jkt1), None, None)
        yield assertTrue(
          result.cnf.isEmpty,
          env.tokenRepo.createRefreshToken.calls.head._3.cnf.isEmpty,
        )
      },
      test("binds a client_credentials token to the proof's thumbprint") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)

          request = ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.clientCredentials(request, credentials, Some(jkt1), None)
        yield assertTrue(result.cnf.flatMap(_.jkt).contains(jkt1))
      },
    ),
    suite("dpop_jkt authorization code binding")(
      test("redeems a committed code for a proof carrying the same thumbprint") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1, dpopJkt = Some(jkt1))))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, Some(jkt1), None)
        yield assertTrue(result.cnf.flatMap(_.jkt).contains(jkt1))
      },
      test("rejects a committed code redeemed with a different thumbprint, leaving the code unspent") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1, dpopJkt = Some(jkt1))))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, Some(jkt2), None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.CodeKeyMismatch),
          // The holder of the wrong key must not be able to burn a code the committed client
          // can still legitimately redeem.
          env.authCodeRepo.markAsUsed.calls.isEmpty,
        )
      },
      test("rejects a committed code redeemed without any proof") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1, dpopJkt = Some(jkt1))))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.CodeKeyMismatch))
      },
    ),
    suite("dpop_bound_access_tokens client registration")(
      test("refuses a code exchange from a registered client that carries no proof") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient.copy(dpopBoundAccessTokens = true)))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidDpopProof("client is registered for DPoP-bound access tokens")),
          env.authCodeRepo.find.calls.isEmpty,
        )
      },
      test("refuses a refresh from a registered client that carries no proof") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient.copy(dpopBoundAccessTokens = true)))

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidDpopProof("client is registered for DPoP-bound access tokens")),
          env.tokenRepo.findToken.calls.isEmpty,
        )
      },
      test("refuses a client_credentials request from a registered client that carries no proof") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient.copy(dpopBoundAccessTokens = true)))

          request = ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.clientCredentials(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidDpopProof("client is registered for DPoP-bound access tokens")),
        )
      },
      test("still issues a bound token to a registered client that presents a proof") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient.copy(dpopBoundAccessTokens = true)))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)

          request = ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.clientCredentials(request, credentials, Some(jkt1), None)
        yield assertTrue(result.cnf.flatMap(_.jkt).contains(jkt1))
      },
    ),
    suite("mutual TLS")(
      test("authenticates a client by its certificate's subject alternative name") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          // No secret: the certificate is the credential.
          credentials = ClientIdWithSecret(clientId1, None)

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, Some(clientCertificate1))
        yield assertTrue(
          result.clientId == clientId1,
          // Authenticating by certificate binds the tokens whether or not the §3.4 flag was
          // registered -- an unbound token would give up what the certificate just bought.
          result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1),
          env.clientService.verifySecret.calls.isEmpty,
        )
      },
      test("an edge-fronted native client's tokens carry its device key and nothing of edge's certificate") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(edgeFrontedNative))
          _ <- exchangeCodeStubs(env)

          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(clientId1, None),
            Some(jkt1),
            Some(clientCertificate1),
          )
          persisted = env.tokenRepo.createRefreshToken.calls.collect { case (_, _, record, _) => record.cnf }
        yield assertTrue(
          result.cnf.flatMap(_.jkt).contains(jkt1),
          result.cnf.flatMap(_.x5tS256).isEmpty,
          persisted == List(Some(Cnf.dpop(jkt1))),
          env.authCodeRepo.find.calls == List(codeMac1),
        )
      },
      test("a native client that registered certificate-bound tokens is still bound: the flag outranks the exception") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(edgeFrontedNative.copy(certificateBoundAccessTokens = true)))
          _ <- exchangeCodeStubs(env)

          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(clientId1, None),
            Some(jkt1),
            Some(clientCertificate1),
          )
        yield assertTrue(
          result.cnf.flatMap(_.jkt).contains(jkt1),
          result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1),
        )
      },
      test("refreshing an edge-fronted native grant takes the same device key and ignores edge's certificate") {
        val record = (now: Instant) => boundRecord(now, Some(Cnf.dpop(jkt1)))
        for
          now <- Clock.instant
          same <- refreshOver(new Env, edgeFrontedNative, record(now), Some(clientCertificate1), dpopJkt = Some(jkt1))
          other <- refreshOver(new Env, edgeFrontedNative, record(now), Some(clientCertificate1), dpopJkt = Some(jkt2))
          unproven <- refreshOver(new Env, edgeFrontedNative, record(now), Some(clientCertificate1), dpopJkt = None)
        yield assertTrue(
          same.toOption.flatMap(_.cnf) == Some(Cnf.dpop(jkt1)),
          other == Left(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch),
          // a DPoP-bound client that sends no proof never reaches the grant's own key check
          unproven == Left(TokenEndpointError.InvalidDpopProof("client is registered for DPoP-bound access tokens")),
        )
      },
      test("a web client authenticated by the same registration is bound to its certificate") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient))
          _ <- exchangeCodeStubs(env)

          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(clientId1, None),
            None,
            Some(clientCertificate1),
          )
        yield assertTrue(result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1))
      },
      test("a public client of a fapi2 tenant is refused before any code is looked up") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(publicClient))
          _ <- env.clientService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)

          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(publicClientId, None),
            None,
            None,
          ).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
          env.authCodeRepo.find.calls.isEmpty,
        )
      },
      test("authenticates a subject_dn client against the certificate's RFC 4514 subject") {
        val env = new Env
        val client = mtlsClient.copy(
          mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, TestEnvConfig.clientCertificateSubjectDn)),
        )
        for
          _ <- env.clientService.find.succeedsWith(Some(client))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, None)

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, Some(clientCertificate1))
        yield assertTrue(result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1))
      },
      test("fails with InvalidClient when the certificate's subject is not the registered one") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, None)

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, Some(clientCertificate2)).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidClient))
      },
      test("fails with InvalidClient when a certificate-authenticated client presents none") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, None)

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
          // The registered method is the certificate, so no secret can stand in for it.
          env.clientService.verifySecret.calls.isEmpty,
        )
      },
      test("binds the tokens of a secret-authenticated client that registered the flag") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(certificateBoundClient))
          _ <- env.clientService.verifySecret.succeedsWith(Some(certificateBoundClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, Some(clientCertificate1))
        yield assertTrue(
          result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1),
          env.tokenRepo.createRefreshToken.calls.head._3.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1),
        )
      },
      test("leaves the tokens of a client that registered no binding unbound") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          // A tenant whose proxy forwards a certificate on every connection must not end up
          // constraining tokens for clients that never asked to have them constrained.
          result <- env.service.exchangeAuthorizationCode(request, credentials, None, Some(clientCertificate1))
        yield assertTrue(result.cnf.isEmpty)
      },
      test("carries both confirmations when a certificate-bound client also sends a DPoP proof") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, None)

          result <- env.service.exchangeAuthorizationCode(request, credentials, Some(jkt1), Some(clientCertificate1))
        yield assertTrue(
          result.cnf.flatMap(_.jkt).contains(jkt1),
          result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1),
        )
      },
      test("refreshes a certificate-bound grant presented with the same certificate") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(11.toByte)))
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.certificate(certificateThumbprint1)))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, None)

          result <- env.service.refreshAccessToken(request, credentials, None, Some(clientCertificate1), None)
        yield assertTrue(
          result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1),
          // Sender-constrained, so renewed in place rather than rotated, exactly as a
          // DPoP-bound grant is.
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          result.refreshToken.contains(refreshToken1),
        )
      },
      test("fails with InvalidGrant when a bound grant is refreshed with a different certificate") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient.copy(
            mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "other.example.com")),
          )))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.certificate(certificateThumbprint1)))))

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, None)

          // The certificate authenticates this client, but it is not the one the grant is
          // bound to -- the binding a resource server still enforces is the old one.
          result <- env.service.refreshAccessToken(request, credentials, None, Some(clientCertificate2), None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenCertificateMismatch),
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("refuses a code exchange from a client registered for bound tokens that presents no certificate") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(certificateBoundClient))
          _ <- env.clientService.verifySecret.succeedsWith(Some(certificateBoundClient))

          request = CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1))
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.exchangeAuthorizationCode(request, credentials, None, None).either
        yield assertTrue(
          // RFC 8705 §3.4: the registration says every token this client gets is bound, so a
          // request the proxy forwarded no certificate for is refused rather than answered
          // with the bearer token it would otherwise get.
          result == Left(TokenEndpointError.InvalidClientCertificate("client is registered for certificate-bound access tokens")),
          env.authCodeRepo.find.calls.isEmpty,
        )
      },
      test("refuses a refresh from a client registered for bound tokens that presents no certificate") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(certificateBoundClient))
          _ <- env.clientService.verifySecret.succeedsWith(Some(certificateBoundClient))

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClientCertificate("client is registered for certificate-bound access tokens")),
          env.tokenRepo.findToken.calls.isEmpty,
        )
      },
      test("fails with InvalidGrant when a bound grant is refreshed with no certificate at all") {
        val env = new Env
        for
          now <- Clock.instant
          // The §3.4 flag was taken off the client after this grant was issued, so nothing
          // stops the request short of the grant's own binding -- which still holds.
          _ <- env.clientService.find.succeedsWith(Some(testClient))
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.certificate(certificateThumbprint1)))))

          request = RefreshTokenRequest(refreshToken1, None, None, None)
          credentials = ClientIdWithSecret(clientId1, Some(clientSecret1))

          result <- env.service.refreshAccessToken(request, credentials, None, None, None).either
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenCertificateMismatch))
      },
      test("binds a client_credentials token to the presented certificate") {
        val env = new Env
        for
          _ <- env.clientService.find.succeedsWith(Some(mtlsClient.copy(secret = Some(clientSecret1))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)

          request = ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None)
          credentials = ClientIdWithSecret(clientId1, None)

          result <- env.service.clientCredentials(request, credentials, None, Some(clientCertificate1))
        yield assertTrue(result.cnf.flatMap(_.x5tS256).contains(certificateThumbprint1))
      },
    ),
    // RFC 8705 §7.1: a confidential client's refresh token is bound through client authentication. Versola is stricter and pins
    // the grant to one certificate, except for a client registered by an edge-group name, which every edge of the group
    // authenticates with a certificate of its own.
    suite("certificate re-binding of a client registered by an edge-group name")(
      test("a second certificate of the group refreshes the grant, which is bound to it from then on") {
        val env = new Env
        // Process-global and driven by the other tests of this suite in parallel: only this test's own increment can be relied on.
        val reboundTotal = Metric.counter("auth_refresh_token_rebound_total").value.map(_.count)
        for
          now <- Clock.instant
          countedBefore <- reboundTotal
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = Some(groupCertificate2),
          )
          countedAfter <- reboundTotal
          rebound <- env.audit.of(AuthAuditKinds.TokenRebound)
        yield assertTrue(
          countedAfter - countedBefore >= 1.0,
          groupCertificate1.thumbprint != groupCertificate2.thumbprint,
          // the access token is bound to the certificate that was presented (RFC 8705 §6.3)
          result.toOption.flatMap(_.cnf) == Some(Cnf.certificate(groupCertificate2.thumbprint)),
          // and so is the grant, by the statement that renews it in place
          env.tokenRepo.renewBoundToken.calls.map(_._4) == List(Some(Cnf.certificate(groupCertificate2.thumbprint))),
          env.tokenRepo.createRefreshToken.calls.isEmpty,
          result.toOption.flatMap(_.refreshToken).contains(refreshToken1),
          rebound.map(_.outcome) == List(AuditOutcome.success),
          rebound.map(_.actor) == List(Some((AuthActors.client, Some(clientId1: String)))),
          rebound.map(_.userId) == List(Some(userId1)),
          rebound.map(_.details) == List(
            AuthAuditDetails.TokenRebound(
              familyId = familyId1.toString,
              refreshPrefix = Some(Base64.urlEncode(refreshToken1).take(9)),
              previousThumbprint = groupCertificate1.thumbprint,
              thumbprint = groupCertificate2.thumbprint,
            ),
          ),
          // the token itself is nowhere in the event, only its prefix
          !rebound.exists(_.details.toJson.toString.contains(Base64.urlEncode(refreshToken1))),
        )
      },
      test("the re-binding is recorded even where the tenant left auditSettings.tokenRefresh off") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.find.succeedsWith(Some(groupClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint)))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(true)
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          _ <- env.clientService.auditTokenRefresh.succeedsWith(false)
          _ <- env.service.refreshAccessToken(
            RefreshTokenRequest(refreshToken1, None, None, None),
            ClientIdWithSecret(clientId1, None),
            None,
            Some(groupCertificate2),
            None,
          )
          drafts <- env.audit.recorded
        yield assertTrue(drafts.map(_.kind) == List(AuthAuditKinds.TokenRebound))
      },
      test("a re-bound grant refreshed with the first certificate again is bound back to it, and that is recorded too") {
        val env = new Env
        for
          now <- Clock.instant
          // the grant as the previous test left it: bound to the second edge's certificate
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate2.thumbprint))),
            certificate = Some(groupCertificate1),
          )
          rebound <- env.audit.of(AuthAuditKinds.TokenRebound)
        yield assertTrue(
          result.toOption.flatMap(_.cnf) == Some(Cnf.certificate(groupCertificate1.thumbprint)),
          env.tokenRepo.renewBoundToken.calls.map(_._4) == List(Some(Cnf.certificate(groupCertificate1.thumbprint))),
          rebound.map(_.details).collect { case d: AuthAuditDetails.TokenRebound => (d.previousThumbprint, d.thumbprint) } ==
            List((groupCertificate2.thumbprint, groupCertificate1.thumbprint)),
        )
      },
      test("the certificate the grant is bound to refreshes it without re-binding or recording anything of the kind") {
        val env = new Env
        for
          now <- Clock.instant
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = Some(groupCertificate1),
          )
          rebound <- env.audit.of(AuthAuditKinds.TokenRebound)
        yield assertTrue(
          result.toOption.flatMap(_.cnf) == Some(Cnf.certificate(groupCertificate1.thumbprint)),
          // nothing to write: the row already carries this confirmation
          env.tokenRepo.renewBoundToken.calls.map(_._4) == List(None),
          rebound.isEmpty,
        )
      },
      test("a narrowed scope and the new certificate reach the row together") {
        val env = new Env
        val reducedScope = Set(ScopeToken("read"), ScopeToken.OfflineAccess)
        for
          now <- Clock.instant
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = Some(groupCertificate2),
            scope = Some(reducedScope),
          )
        yield assertTrue(
          result.isRight,
          env.tokenRepo.renewBoundToken.calls.map(call => (call._3, call._4)) ==
            List((Some(reducedScope), Some(Cnf.certificate(groupCertificate2.thumbprint)))),
        )
      },
      test("a refresh that narrows offline_access away still re-binds the grant, and returns no refresh token") {
        val env = new Env
        val withoutOffline = Set(ScopeToken("read"))
        for
          now <- Clock.instant
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = Some(groupCertificate2),
            scope = Some(withoutOffline),
          )
          rebound <- env.audit.of(AuthAuditKinds.TokenRebound)
        yield assertTrue(
          result.toOption.exists(_.refreshToken.isEmpty),
          result.toOption.flatMap(_.cnf) == Some(Cnf.certificate(groupCertificate2.thumbprint)),
          // The access token names the new certificate, so the grant has to as well: the binding is written, the
          // scope is left as it was (no refresh token goes back to carry the narrowing), and the event is true.
          env.tokenRepo.renewBoundToken.calls.map(call => (call._3, call._4)) ==
            List((None, Some(Cnf.certificate(groupCertificate2.thumbprint)))),
          rebound.size == 1,
        )
      },
      test("a refresh that narrows offline_access away over the certificate of the grant writes nothing, as before") {
        val env = new Env
        for
          now <- Clock.instant
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = Some(groupCertificate1),
            scope = Some(Set(ScopeToken("read"))),
          )
        yield assertTrue(
          result.toOption.exists(_.refreshToken.isEmpty),
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("a grant revoked between the read and the renewal is not re-bound: no tokens, no event") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.clientService.find.succeedsWith(Some(groupClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint)))))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.tokenRepo.renewBoundToken.succeedsWith(false)
          result <- env.service.refreshAccessToken(
            RefreshTokenRequest(refreshToken1, None, None, None),
            ClientIdWithSecret(clientId1, None),
            None,
            Some(groupCertificate2),
            None,
          ).either
          drafts <- env.audit.recorded
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenNotFound), drafts.isEmpty)
      },
      test("a certificate of another group does not authenticate the client: InvalidClient, the grant is not read") {
        val env = new Env
        for
          now <- Clock.instant
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = Some(otherGroupCertificate),
          )
          drafts <- env.audit.recorded
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
          env.tokenRepo.findToken.calls.isEmpty,
          env.tokenRepo.renewBoundToken.calls.isEmpty,
          drafts.isEmpty,
        )
      },
      test("another client's certificate does not authenticate the client: InvalidClient") {
        val env = new Env
        for
          now <- Clock.instant
          // a certificate a CA the deployment trusts issued to some other client: it names no group
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = Some(clientCertificate1),
          )
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
          env.tokenRepo.findToken.calls.isEmpty,
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("no certificate at all does not authenticate the client: InvalidClient") {
        val env = new Env
        for
          now <- Clock.instant
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
            certificate = None,
          )
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidClient),
          env.tokenRepo.findToken.calls.isEmpty,
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("a grant of another client is not re-bound by a certificate of the group: RefreshTokenClientMismatch") {
        val env = new Env
        for
          now <- Clock.instant
          result <- refreshOver(
            env = env,
            client = groupClient,
            record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))).copy(clientId = ClientId("someone-else")),
            certificate = Some(groupCertificate2),
          )
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenClientMismatch),
          env.tokenRepo.renewBoundToken.calls.isEmpty,
        )
      },
      test("the DPoP key of the grant is still required: another key is refused, the right one keeps its place in the confirmation") {
        val bound = Cnf(jkt = Some(jkt1), x5tS256 = Some(groupCertificate1.thumbprint))
        val wrongKey = new Env
        val rightKey = new Env
        for
          now <- Clock.instant
          refused <- refreshOver(
            env = wrongKey,
            client = groupClient,
            record = boundRecord(now, Some(bound)),
            certificate = Some(groupCertificate2),
            dpopJkt = Some(jkt2),
          )
          noProof <- refreshOver(
            env = new Env,
            client = groupClient,
            record = boundRecord(now, Some(bound)),
            certificate = Some(groupCertificate2),
            dpopJkt = None,
          )
          accepted <- refreshOver(
            env = rightKey,
            client = groupClient,
            record = boundRecord(now, Some(bound)),
            certificate = Some(groupCertificate2),
            dpopJkt = Some(jkt1),
          )
          expected = Cnf(jkt = Some(jkt1), x5tS256 = Some(groupCertificate2.thumbprint))
        yield assertTrue(
          refused == Left(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch),
          noProof == Left(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch),
          wrongKey.tokenRepo.renewBoundToken.calls.isEmpty,
          accepted.toOption.flatMap(_.cnf) == Some(expected),
          rightKey.tokenRepo.renewBoundToken.calls.map(_._4) == List(Some(expected)),
        )
      },
      test("a grant of the group client that was never bound to a certificate is not bound by refreshing it") {
        val env = new Env
        for
          now <- Clock.instant
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken2)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          result <- refreshOver(env = env, client = groupClient, record = boundRecord(now, None), certificate = Some(groupCertificate2))
          rebound <- env.audit.of(AuthAuditKinds.TokenRebound)
        yield assertTrue(
          result.toOption.exists(_.cnf.isEmpty),
          env.tokenRepo.renewBoundToken.calls.isEmpty,
          env.tokenRepo.createRefreshToken.calls.map(_._3.cnf) == List(None),
          rebound.isEmpty,
        )
      },
      suite("every other client keeps the strict rule: a second certificate that authenticates it is still InvalidGrant")(
        List(
          // RFC 8705 §2.1.2 subject types other than a group name, each with a second certificate that carries the registered value
          "a san_dns subject" ->
            (mtlsClient, clientCertificate1.copy(thumbprint = certificateThumbprint2)),
          "a san_uri subject outside the reserved namespace" ->
            (
              mtlsClient.copy(mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_uri, "https://client.example.com/id"))),
              groupCertificate2.copy(subjectAlternativeNames = Map(MutualTlsSubjectType.san_uri -> Set("https://client.example.com/id"))),
            ),
          "the name of one edge, not of a group" ->
            (
              mtlsClient.copy(
                mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_uri, EdgeIdentityNames.edgeUri("edge-pilot-2"))),
              ),
              groupCertificate2,
            ),
          "a group name in another case" ->
            (
              mtlsClient.copy(mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_uri, "URN:versola:edge-group:pilot"))),
              groupCertificate2.copy(subjectAlternativeNames = Map(MutualTlsSubjectType.san_uri -> Set("URN:versola:edge-group:pilot"))),
            ),
          "the group prefix with no group id" ->
            (
              mtlsClient.copy(mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_uri, EdgeIdentityNames.GroupPrefix))),
              groupCertificate2.copy(subjectAlternativeNames = Map(MutualTlsSubjectType.san_uri -> Set(EdgeIdentityNames.GroupPrefix))),
            ),
          "a group name registered under another subject type" ->
            (
              mtlsClient.copy(
                mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, EdgeIdentityNames.groupUri("pilot"))),
              ),
              groupCertificate2.copy(subjectAlternativeNames = Map(MutualTlsSubjectType.san_dns -> Set(EdgeIdentityNames.groupUri("pilot")))),
            ),
          "an edge-fronted native client registered by a group name" ->
            (groupClient.copy(applicationType = ApplicationType.native, dpopBoundAccessTokens = true), groupCertificate2),
          // What central does for a first-party client with `issueEdgeClientCertificate`: registered by its own subject
          // (`CN=<client>,OU=<tenant>,O=Versola`), and its certificate renewed with a new key before it expires. The renewed
          // certificate authenticates the client and the grant is refused all the same, so the user signs in again. #1008
          // leaves this as it is; whether such a client should follow its certificate too is a separate decision.
          "a first-party client registered by its own subject_dn, after central renewed its edge certificate" ->
            (
              mtlsClient.copy(mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, firstPartySubjectDn))),
              renewedFirstPartyCertificate,
            ),
          "a client that authenticates by secret and registered certificate-bound tokens" ->
            (certificateBoundClient, groupCertificate2),
          "a public client with certificate-bound tokens (RFC 8705 §4)" ->
            (publicClient.copy(id = clientId1, scope = scope1, certificateBoundAccessTokens = true), groupCertificate2),
        ).map: (name, fixture) =>
          val (client, secondCertificate) = fixture
          test(name) {
            val env = new Env
            for
              now <- Clock.instant
              result <- refreshOver(
                env = env,
                client = client,
                record = boundRecord(now, Some(Cnf.certificate(groupCertificate1.thumbprint))),
                certificate = Some(secondCertificate),
                // the native client's proof: its registration requires one, and the grant here names no key
                dpopJkt = Option.when(client.dpopBoundAccessTokens)(jkt1),
              )
              rebound <- env.audit.of(AuthAuditKinds.TokenRebound)
            yield assertTrue(
              secondCertificate.thumbprint != groupCertificate1.thumbprint,
              result == Left(TokenEndpointError.InvalidGrant.RefreshTokenCertificateMismatch),
              // the certificate did authenticate the client, or the answer would be InvalidClient: only the grant's binding refused it
              env.tokenRepo.findToken.calls.nonEmpty,
              env.tokenRepo.renewBoundToken.calls.isEmpty,
              env.tokenRepo.createRefreshToken.calls.isEmpty,
              rebound.isEmpty,
            )
          },
      ),
    ),
    suite("audit log")(
      /** The prefix of a refresh token the log keeps (`Observability.setRefreshToken`), enough to tell one from another and no more. */
      test("a code exchange records token.issued: the client acts, the user is the subject, and no token is in the details") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          _ <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          )
          drafts <- env.audit.recorded
          details = drafts.headOption.map(_.details.toJson)
        yield assertTrue(
          drafts.map(_.kind) == List(AuthAuditKinds.TokenIssued),
          drafts.head.outcome == AuditOutcome.success,
          drafts.head.actor == Some((AuthActors.client, Some(clientId1: String))),
          drafts.head.userId == Some(userId1),
          drafts.head.details == AuthAuditDetails.TokenIssued(
            grant = "authorization_code",
            scope = scope1.toList.map(_.toString).sorted,
            resource = authorizationCodeRecord.resources.map(_.toString),
            accessJti = Base64.urlEncode(accessToken1),
            refreshPrefix = Some(Base64.urlEncode(refreshToken1).take(9)),
            previousRefreshPrefix = None,
            binding = "none",
            idToken = false,
            clientAuth = testClient.authMethod.toString,
          ),
          // what is recorded is names, flags and an id: the refresh token itself is nowhere in it, only its prefix
          !details.exists(_.toString.contains(Base64.urlEncode(refreshToken1))),
        )
      },
      test("a DPoP-bound exchange is recorded as bound to a key") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord.copy(scope = scope1)))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Right(()))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(refreshToken1)
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          _ <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            Some(jkt1),
            None,
          )
          drafts <- env.audit.of(AuthAuditKinds.TokenIssued)
        yield assertTrue(drafts.map(_.details).collect { case d: AuthAuditDetails.TokenIssued => d.binding } == List("dpop"))
      },
      test(
        "a refresh records token.issued with the prefix of the token it consumed and of the one it issued, when the client's tenant asked for it",
      ) {
        val env = new Env
        for
          now <- Clock.instant
          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = List(ResourceUri("https://api.example.com")),
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )
          newRefreshToken = RefreshToken(Array.fill(32)(7.toByte))
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(8.toByte)))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(newRefreshToken)
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          _ <- env.clientService.auditTokenRefresh.succeedsWith(true)
          _ <- env.service.refreshAccessToken(
            RefreshTokenRequest(refreshToken1, None, None, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
            None,
          )
          drafts <- env.audit.recorded
          issued = drafts.map(_.details).collect { case d: AuthAuditDetails.TokenIssued => d }
        yield assertTrue(
          drafts.map(_.kind) == List(AuthAuditKinds.TokenIssued),
          issued.map(_.grant) == List("refresh_token"),
          issued.flatMap(_.previousRefreshPrefix) == List(Base64.urlEncode(refreshToken1).take(9)),
          issued.flatMap(_.refreshPrefix) == List(Base64.urlEncode(newRefreshToken).take(9)),
        )
      },
      test("a refresh is not recorded when the client's tenant did not ask for it") {
        val env = new Env
        for
          now <- Clock.instant
          tokenRecord = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = sessionId1,
            publicSessionId = publicSessionId1,
            userId = userId1,
            clientId = clientId1,
            audience = Nil,
            authorizationDetails = None,
            scope = scope1,
            issuedAt = now.minusSeconds(3600),
            expiresAt = now.plusSeconds(testClient.refreshTokenTtl.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = amr1,
            authTime = authTime1,
            acr = None,
            cnf = None,
          )
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(8.toByte)))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(Some(tokenRecord))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.propertyGenerator.nextRefreshToken.succeedsWith(RefreshToken(Array.fill(32)(7.toByte)))
          _ <- env.tokenRepo.createRefreshToken.succeedsWith(())
          _ <- env.userRepo.findRolesByUserAndTenant.succeedsWith(List.empty)
          _ <- env.clientService.auditTokenRefresh.succeedsWith(false)
          _ <- env.service.refreshAccessToken(
            RefreshTokenRequest(refreshToken1, None, None, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
            None,
          )
          drafts <- env.audit.recorded
        yield assertTrue(drafts.isEmpty, env.clientService.auditTokenRefresh.calls == List(testClient.tenantId))
      },
      test("a replayed authorization code records token.reuse_detected: denied, with the family the code committed to") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(codeMac1)
          _ <- env.authCodeRepo.find.succeedsWith(Some(authorizationCodeRecord))
          _ <- env.authCodeRepo.markAsUsed.succeedsWith(Left(familyId1))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())
          _ <- env.tokenRepo.deleteByFamily.succeedsWith(())
          result <- env.service.exchangeAuthorizationCode(
            CodeExchangeRequest(authCode1, redirectUri1, Some(codeVerifier1)),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
          drafts <- env.audit.recorded
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.CodeReplayed),
          drafts.map(_.kind) == List(AuthAuditKinds.TokenReuseDetected),
          drafts.head.outcome == AuditOutcome.denied,
          drafts.head.userId == Some(authorizationCodeRecord.userId),
          drafts.head.details == AuthAuditDetails.TokenReuseDetected("authorization_code", None, familyId1.toString),
        )
      },
      test("a replayed refresh token records token.reuse_detected with the prefix of the token that was replayed") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ = env.tokenRepo.findRetiredTokenOwner.returnsWith(ZIO.succeed(Some(userId1)))
          _ <- env.tokenRepo.revokeFamily.succeedsWith(Some(RevokedFamily(userId1, familyId1)))
          _ <- env.accessTokenRevocationService.announceFamily.succeedsWith(())
          result <- env.service.refreshAccessToken(
            RefreshTokenRequest(refreshToken1, None, None, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
            None,
          ).either
          drafts <- env.audit.recorded
        yield assertTrue(
          result == Left(TokenEndpointError.InvalidGrant.RefreshTokenReplayed),
          drafts.map(_.kind) == List(AuthAuditKinds.TokenReuseDetected),
          drafts.head.userId == Some(userId1),
          drafts.head.details == AuthAuditDetails.TokenReuseDetected(
            "refresh_token",
            Some(Base64.urlEncode(refreshToken1).take(9)),
            familyId1.toString,
          ),
        )
      },
      test("a refresh token that was never issued is not reuse: nothing is recorded") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.securityService.mac.succeedsWith(refreshTokenMac1)
          _ <- env.tokenRepo.findToken.succeedsWith(None)
          _ <- env.tokenRepo.revokeFamily.succeedsWith(None)
          result <- env.service.refreshAccessToken(
            RefreshTokenRequest(refreshToken1, None, None, None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
            None,
          ).either
          drafts <- env.audit.recorded
        yield assertTrue(result == Left(TokenEndpointError.InvalidGrant.RefreshTokenNotFound), drafts.isEmpty)
      },
      test("a client_credentials grant records token.issued with no user") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          _ <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          )
          drafts <- env.audit.recorded
          issued = drafts.map(_.details).collect { case d: AuthAuditDetails.TokenIssued => d }
        yield assertTrue(
          drafts.map(_.kind) == List(AuthAuditKinds.TokenIssued),
          drafts.head.userId.isEmpty,
          drafts.head.actor == Some((AuthActors.client, Some(clientId1: String))),
          issued.map(_.grant) == List("client_credentials"),
          issued.flatMap(_.refreshPrefix).isEmpty,
        )
      },
      test("a request the service refuses records nothing of its own: the refusal is the endpoint's to record") {
        val env = new Env
        for
          _ <- env.clientService.verifySecret.succeedsWith(None)
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
          drafts <- env.audit.recorded
        yield assertTrue(result == Left(TokenEndpointError.InvalidClient), drafts.isEmpty)
      },
      test("a full audit queue does not undo issuing: the tokens are issued and the event is not queued") {
        val env = new Env(CapturingAuditEvents.shared(unavailable = true))
        for
          _ <- env.clientService.verifySecret.succeedsWith(Some(testClient))
          _ <- env.propertyGenerator.nextAccessToken.succeedsWith(accessToken1)
          result <- env.service.clientCredentials(
            ClientCredentialsRequest(scope = None, resources = None, authorizationDetails = None),
            ClientIdWithSecret(clientId1, Some(clientSecret1)),
            None,
            None,
          ).either
        yield assertTrue(result.isRight)
      },
    ),
  )
