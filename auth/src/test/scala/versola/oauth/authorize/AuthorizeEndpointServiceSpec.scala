package versola.oauth.authorize

import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import versola.auth.TestEnvConfig
import versola.oauth.authorize.model.{AuthorizeRequest, AuthorizeResponse, Error, Prompt, ResponseMode, ResponseTypeEntry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ApplicationType
import versola.oauth.client.model.{
  Acr,
  AuthFactor,
  AuthFactorType,
  AuthFlow,
  AuthMethod,
  AuthMethodRef,
  ClientId,
  OAuthClientRecord,
  OtpType,
  PassedAuthFactor,
  PassedFactorRecord,
  PrimaryAuthFlow,
  PrimaryCredential,
  ScopeToken,
  TenantId,
}
import versola.oauth.consent.{ConsentDecision, ConsentService}
import versola.oauth.conversation.ProofInput
import versola.oauth.conversation.model.AuthId
import versola.oauth.conversation.{ConversationRepository, ConversationResult, ConversationRouter, EmailSubmission, PhoneSubmission}
import versola.oauth.handoff.CellHandoff
import versola.oauth.jwks.JwksService
import versola.oauth.model.{AccessToken, AuthorizationCode, CodeChallenge, CodeChallengeMethod, Nonce, State}
import versola.oauth.session.SessionService
import versola.oauth.session.model.{ClientEntry, PublicSessionId, RefreshTokenFamilyId, SessionId, SessionInfo, SessionRecord, UserAgentId}
import versola.oauth.token.AuthorizationCodeRepository
import versola.oauth.userinfo.UserInfoService
import versola.user.UserRepository
import versola.user.model.UserRecord
import versola.user.move.DepartureRefusal
import versola.util.{AuthPropertyGenerator, CoreConfig, Email, JWT, MAC, Phone, RoutingKey, Secret, SecureRandom, SecurityService, UnitSpecBase}
import zio.*
import zio.http.URL
import zio.prelude.{NonEmptyList, NonEmptySet}
import zio.test.*
import zio.{Exit, ZIO}

import java.time.Instant
import java.util.UUID

object AuthorizeEndpointServiceSpec extends UnitSpecBase:

  val clientId = ClientId("test-client")
  val redirectUri = URL.decode("https://example.com/callback").toOption.get
  val codeChallenge = CodeChallenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
  val testUserAgentId = UserAgentId(UUID.randomUUID())

  val otpFlow = AuthFlow(
    primary = PrimaryAuthFlow(
      credentials = List(PrimaryCredential.phone),
      inlinePassword = false,
      factors = List(AuthFactor(`type` = AuthFactorType.otp, required = true)),
    ),
    passkey = None,
    equivalents = Map.empty,
    otpType = OtpType.sms,
  )

  val clientWithOtpFlow = OAuthClientRecord(
    id = clientId,
    tenantId = TenantId("default"),
    clientName = Map("en" -> "Test Client"),
    redirectUris = Set("https://example.com/callback"),
    scope = Set(ScopeToken("openid")),
    secret = None,
    previousSecret = None,
    accessTokenTtl = zio.durationInt(10).minutes,
    refreshTokenTtl = zio.durationInt(7776000).seconds,
    theme = "default",
    authFlow = Some(otpFlow),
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

  val baseRequest = AuthorizeRequest(
    clientId = clientId,
    redirectUri = redirectUri,
    scope = Set(ScopeToken("openid")),
    state = Some(State("state")),
    codeChallenge = Some(codeChallenge),
    codeChallengeMethod = Some(CodeChallengeMethod.S256),
    responseType = NonEmptySet(ResponseTypeEntry.Code),
    responseMode = ResponseMode.Query,
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    userAgent = None,
    userAgentCookie = None,
    prompt = Set.empty,
    maxAge = None,
    acrValues = None,
    sessionId = None,
    loginHint = None,
    idTokenHint = None,
    resources = Nil,
    authorizationDetails = None,
    dpopJkt = None,
    ip = None,
    sessionCell = None,
  )

  val rawSessionId = SessionId(Array.fill(32)(5.toByte))
  val sessionMac = MAC(Array.fill(32)(1.toByte))
  val publicSessionId = PublicSessionId("test-public-session")
  val now = Instant.now()

  def sessionWithAmr(amr: Map[PassedAuthFactor, PassedFactorRecord]) = SessionRecord(
    userId = versola.user.model.UserId(UUID.randomUUID()),
    clients = List(ClientEntry(clientId, now)),
    userAgentId = testUserAgentId,
    createdAt = now,
    amr = amr,
    publicId = publicSessionId,
    expiresAt = now.plusSeconds(86400),
  )

  class Env(val config: CoreConfig = TestEnvConfig.coreConfig):
    val conversationRepository = stub[ConversationRepository]
    val configurationService = stub[OAuthConfigurationService]
    val secureRandom = stub[SecureRandom]
    val securityService = stub[SecurityService]
    val sessionService = stub[SessionService]
    val authPropertyGenerator = stub[AuthPropertyGenerator]
    val authorizationCodeRepository = stub[AuthorizationCodeRepository]
    val userRepository = stub[UserRepository]
    val userInfoService = stub[UserInfoService]
    val jwksService = TestEnvConfig.jwksService
    val conversationRouter = stub[ConversationRouter]
    val acrResolver = stub[AcrResolutionService]
    val consentService = stub[ConsentService]
    // Registration is a tenant decision; a test that is about it says so.
    configurationService.registrationAvailable.returnsWith(ZIO.succeed(false))
    val service = AuthorizeEndpointService.Impl(
      conversationRepository,
      configurationService,
      secureRandom,
      config,
      securityService,
      sessionService,
      authPropertyGenerator,
      authorizationCodeRepository,
      userRepository,
      userInfoService,
      jwksService,
      conversationRouter,
      acrResolver,
      consentService,
    )

  val phoneHint = Phone("+12025551234")
  val emailHint = Email("user@example.com")

  val passwordFlow = AuthFlow(
    primary = PrimaryAuthFlow(
      credentials = List(PrimaryCredential.email),
      inlinePassword = false,
      factors = List(AuthFactor(`type` = AuthFactorType.password, required = true)),
    ),
    passkey = None,
    equivalents = Map.empty,
    otpType = OtpType.email,
  )

  /** The claims of the id_token a silent authorization returned, verified against the JWKS
    * the tenant's key was published in.
    */
  def idTokenClaims(response: AuthorizeResponse): Task[zio.json.ast.Json.Obj] =
    response match
      case AuthorizeResponse.Authorized(_, Some(idToken)) =>
        JWT.deserialize[zio.json.ast.Json.Obj](idToken, TestEnvConfig.publicKeys, JWT.Type.JWT)
          .mapError(error => RuntimeException(s"not a verifiable id_token: $error"))
      case other =>
        ZIO.fail(RuntimeException(s"expected an authorized response carrying an id_token, got $other"))

  /** Everything the silent authorization path reaches for once consent is settled. */
  def silentAuthorizeStubs(env: Env) =
    for
      _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
      _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
      _ <- env.sessionService.touch.succeedsWith(())
      _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(AuthorizationCode(Array.fill(16)(3.toByte)))
      _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(AccessToken(Array.fill(16)(4.toByte)))
      _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
      _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(2.toByte)))
      _ <- env.authorizationCodeRepository.create.succeedsWith(())
      _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
    yield ()

  val clientWithConsent = clientWithOtpFlow.copy(
    consentFlow = Some(versola.oauth.client.model.ConsentFlow(
      allowPartial = false,
      rememberDuration = None,
      requiredScopes = Set.empty,
      offlineAccessOptional = false,
    )),
  )

  val clientWithPasswordFlow = clientWithOtpFlow.copy(authFlow = Some(passwordFlow))
  val emailOtpFlow = otpFlow.copy(
    primary = otpFlow.primary.copy(credentials = List(PrimaryCredential.email)),
    otpType = OtpType.email,
  )
  val clientWithEmailOtpFlow = clientWithOtpFlow.copy(authFlow = Some(emailOtpFlow))

  val dummyConversation = versola.oauth.conversation.model.ConversationRecord(
    clientId = clientId,
    redirectUri = redirectUri,
    scope = Set(ScopeToken("openid")),
    codeChallenge = Some(codeChallenge),
    codeChallengeMethod = Some(CodeChallengeMethod.S256),
    state = Some(State("state")),
    userId = None,
    credential = None,
    step = versola.oauth.conversation.model.ConversationStep.Credential(
      primaryCredentials = List(versola.oauth.client.model.PrimaryCredential.email),
      inlinePassword = false,
      passkey = false,
    ),
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    responseType = NonEmptySet(ResponseTypeEntry.Code),
    responseMode = ResponseMode.Query,
    userEmail = None,
    userPhone = None,
    userLogin = None,
    userClaims = None,
    authFlow = otpFlow,
    registrationFlow = None,
    registrationStep = None,
    userAgent = None,
    userAgentCookie = None,
    version = 0,
    amr = Map.empty,
    needsPasswordChange = false,
    targetAcr = None,
    csrfToken = "test-csrf",
    priorSessionId = None,
    resources = Nil,
    authorizationDetails = None,
    grantedScope = None,
    promptConsent = false,
    dpopJkt = None,
  )

  val spec = suite("AuthorizeEndpointService")(
    test("create new conversation when no session") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest)
      yield assertTrue(result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)))
    },
    test("fail with LoginRequired when no session and prompt=none") {
      val env = Env()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        result <- env.service.authorize(baseRequest.copy(prompt = Set(Prompt.none))).exit
      yield assertTrue(result.isFailure)
    },
    test("create new conversation when session cookie present but session not found in db") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(None)
        _ <- env.sessionService.refuseMoved.succeedsWith(())
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.amr.isEmpty,
      )
    },
    test("fail with LoginRequired when session cookie present but session not found in db and prompt=none") {
      val env = Env()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(None)
        _ <- env.sessionService.refuseMoved.succeedsWith(())
        result <- env.service.authorize(
          baseRequest.copy(sessionId = Some(rawSessionId), prompt = Set(Prompt.none)),
        ).exit
      yield assertTrue(result.isFailure)
    },
    // ── a session that moved to another cell with its user (versolauth/versola#1051) ──────────
    test("a session cookie that names a session that moved is answered SessionMoved with the cell, and nothing is started or written here") {
      val env = Env()
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(None)
        _ <- env.sessionService.refuseMoved.failsWith(DepartureRefusal.Moved("kz-2"))
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        // `prompt=none` is no different: the cell the session went to is the one to ask, not a `login_required`
        none <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), prompt = Set(Prompt.none)))
      yield assertTrue(
        result == AuthorizeResponse.SessionMoved("kz-2"),
        none == AuthorizeResponse.SessionMoved("kz-2"),
        env.conversationRepository.create.calls.isEmpty,
        env.authorizationCodeRepository.create.calls.isEmpty,
        env.sessionService.touch.calls.isEmpty,
      )
    },
    // ── a session that lives in another cell (versolauth/versola#557, purpose `sso`) ──────────
    test("a session cookie that names another cell, which this cell has no session of, is answered SessionElsewhere, and nothing is started here") {
      val env = Env(TestEnvConfig.cellCoreConfig)
      val other = RoutingKey.CellId.parse("kz-2").toOption.get
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(None)
        _ <- env.sessionService.refuseMoved.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), sessionCell = Some(other)))
      yield assertTrue(
        result == AuthorizeResponse.SessionElsewhere(other),
        env.conversationRepository.create.calls.isEmpty,
        env.authorizationCodeRepository.create.calls.isEmpty,
      )
    },
    test("a session of this very cell that is not found, a cookie that names no cell, and a request handed here are not handed on") {
      val own = TestEnvConfig.cellId
      val other = RoutingKey.CellId.parse("kz-2").toOption.get
      def attempt(config: CoreConfig, request: AuthorizeRequest, handed: Boolean) =
        val env = Env(config)
        for
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
          _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
          _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
          _ <- env.configurationService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
          _ <- env.sessionService.find.succeedsWith(None)
          _ <- env.sessionService.refuseMoved.succeedsWith(())
          _ <- env.conversationRepository.create.succeedsWith(())
          result <- if handed then env.service.authorizeHanded(request) else env.service.authorize(request)
        yield result
      val withSession = baseRequest.copy(sessionId = Some(rawSessionId))
      for
        ownCell <- attempt(TestEnvConfig.cellCoreConfig, withSession.copy(sessionCell = Some(own)), handed = false)
        noCell <- attempt(TestEnvConfig.cellCoreConfig, withSession, handed = false)
        // an auth that is no cell has no other cell to hand to, whatever the cookie says
        noCells <- attempt(TestEnvConfig.coreConfig, withSession.copy(sessionCell = Some(other)), handed = false)
        // a request that was handed here is answered here
        handedHere <- attempt(TestEnvConfig.cellCoreConfig, withSession.copy(sessionCell = Some(other)), handed = true)
      yield assertTrue(List(ownCell, noCell, noCells, handedHere).forall(_.isInstanceOf[AuthorizeResponse.Initialize]))
    },
    // ── what a request may weigh in a deployment with cells (versolauth/versola#557) ──────────
    test("a request whose parameters weigh more than 128 KiB is refused as invalid_request in a cell, before a conversation is written") {
      val env = Env(TestEnvConfig.cellCoreConfig)
      val large = baseRequest.copy(state = Some(State("s" * (CellHandoff.MaxParametersBytes + 1))))
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(large).exit
      yield assertTrue(
        result.causeOption.flatMap(_.failureOption).exists(_.isInstanceOf[Error.ParametersTooLarge]),
        env.conversationRepository.create.calls.isEmpty,
      )
    },
    test("parameters at the limit are taken in a cell, and any size in an auth that is no cell, or for a request handed here") {
      val atLimit = baseRequest.copy(state = Some(State("s" * (CellHandoff.MaxParametersBytes - 4096))))
      val over = baseRequest.copy(state = Some(State("s" * (CellHandoff.MaxParametersBytes + 1))))
      def attempt(config: CoreConfig, request: AuthorizeRequest, handed: Boolean) =
        val env = Env(config)
        for
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
          _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
          _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
          _ <- env.configurationService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
          _ <- env.conversationRepository.create.succeedsWith(())
          result <- (if handed then env.service.authorizeHanded(request) else env.service.authorize(request)).exit
        yield result.isSuccess
      for
        limit <- attempt(TestEnvConfig.cellCoreConfig, atLimit, handed = false)
        noCell <- attempt(TestEnvConfig.coreConfig, over, handed = false)
        handed <- attempt(TestEnvConfig.cellCoreConfig, over, handed = true)
      yield assertTrue(limit, noCell, handed)
    },
    test("the parameters of a request that is handed to the cell its session lives in are the request it made") {
      val request = baseRequest.copy(
        prompt = Set(Prompt.consent, Prompt.login),
        maxAge = Some(120L),
        state = Some(State("st")),
        loginHint = Some(Left(emailHint)),
        idTokenHint = Some("hint.jwt.value"),
        resources = Nil,
        dpopJkt = Some("jkt-1"),
      )
      val params = request.parameters
      assertTrue(
        params("client_id") == List(request.clientId: String),
        params("redirect_uri") == List(request.redirectUri.encode),
        params("response_type") == List("code"),
        params("response_mode") == List("query"),
        params("scope") == List("openid"),
        params("state") == List("st"),
        params("code_challenge_method") == List("S256"),
        params("prompt") == List("consent login"),
        params("max_age") == List("120"),
        params("login_hint") == List("user@example.com"),
        params("id_token_hint") == List("hint.jwt.value"),
        params("dpop_jkt") == List("jkt-1"),
        // what is absent is not written, and the session is not: it is the browser's cookie
        !params.contains("nonce") && !params.contains("claims") && !params.contains("resource") && !params.contains("acr_values"),
        !params.keys.exists(_.toLowerCase.contains("session")),
      )
    },
    test("only a cookie that was presented is asked of the tombstones: a request with no session cookie is not") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest)
      yield assertTrue(
        result == AuthorizeResponse.Initialize(AuthId(uuid)),
        env.sessionService.refuseMoved.calls.isEmpty,
      )
    },
    test("a session found here is not asked of the tombstones, and a lookup that fails is a failure, not a session that is not there") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(AuthorizationCode(Array.fill(16)(3.toByte)))
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(AccessToken(Array.fill(16)(4.toByte)))
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(2.toByte)))
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        found <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        failing = Env()
        _ <- failing.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- failing.sessionService.find.succeedsWith(None)
        _ <- failing.sessionService.refuseMoved.failsWith(RuntimeException("db down"))
        _ <- failing.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        lost <- failing.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId))).exit
      yield assertTrue(
        found match
          case AuthorizeResponse.Authorized(_, None) => true
          case _ => false,
        env.sessionService.refuseMoved.calls.isEmpty,
        lost.isFailure,
      )
    },
    test("what the silent path writes on the session is one call, with the session's user, the client and the idle window") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val idleTtl = durationInt(30).minutes
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Some(idleTtl))
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(AuthorizationCode(Array.fill(16)(3.toByte)))
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(AccessToken(Array.fill(16)(4.toByte)))
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(2.toByte)))
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
      yield assertTrue(env.sessionService.touch.calls == List((SessionInfo(sessionMac, session), baseRequest.clientId, Some(idleTtl))))
    },
    test("a user whose move finished while the request was answered is sent where they went, and no code is issued") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[Duration])
        _ <- env.sessionService.touch.failsWith(DepartureRefusal.Moved("kz-2"))
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
      yield assertTrue(result == AuthorizeResponse.SessionMoved("kz-2"), env.authorizationCodeRepository.create.calls.isEmpty)
    },
    test("a user who is leaving is asked to come back in a moment: temporarily_unavailable to the client, and no code is issued") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[Duration])
        _ <- env.sessionService.touch.failsWith(DepartureRefusal.Leaving)
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId))).either
      yield assertTrue(
        result.left.toOption.exists(_.isInstanceOf[Error.TemporarilyUnavailable]),
        result.left.toOption.collect { case e: Error.TemporarilyUnavailable => e.error.toString }.contains("temporarily_unavailable"),
        env.authorizationCodeRepository.create.calls.isEmpty,
      )
    },
    test("silently authorize when session amr satisfies all required factors") {
      val env = Env()
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        createCalls = env.authorizationCodeRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Authorized(code, None),
        createCalls.head._2.amr == AuthMethodRef.amrClaim(session.amr),
        createCalls.head._2.authTime == session.createdAt,
      )
    },
    test("carry dpop_jkt onto a code issued without any interaction") {
      val env = Env()
      val jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), dpopJkt = Some(jkt)))
        createCalls = env.authorizationCodeRepository.create.calls
      yield assertTrue(createCalls.head._2.dpopJkt == Some(jkt))
    },
    test("fail with AccessDenied when hybrid silent auth has session but missing user") {
      val env = Env()
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val hybridRequest = baseRequest.copy(
        sessionId = Some(rawSessionId),
        responseType = NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
        responseMode = ResponseMode.Fragment,
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(None)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(hybridRequest).flip
      yield assertTrue(result == Error.AccessDenied(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Fragment))
    },
    test("silently authorize when passkey satisfies otp via equivalents") {
      val env = Env()
      val flowWithEquivalents = otpFlow.copy(equivalents = Map(PassedAuthFactor.passkey -> Set(PassedAuthFactor.otp)))
      val clientWithEquivalents = clientWithOtpFlow.copy(authFlow = Some(flowWithEquivalents))
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      val session =
        sessionWithAmr(Map(PassedAuthFactor.passkey -> PassedFactorRecord(now, Set(AuthMethodRef.swk, AuthMethodRef.user, AuthMethodRef.mfa))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithEquivalents))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
      yield assertTrue(result == AuthorizeResponse.Authorized(code, None))
    },
    test("force re-authentication when prompt=login even if session amr satisfies all required factors") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), prompt = Set(Prompt.login)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.amr.isEmpty,
      )
    },
    test("not bind conversation to session user when prompt=login forces re-authentication") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), prompt = Set(Prompt.login)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
      )
    },
    test("fail with LoginRequired when session found but not satisfied and prompt=none") {
      val env = Env()
      val session = sessionWithAmr(Map.empty)
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), prompt = Set(Prompt.none))).exit
      yield assertTrue(result.isFailure)
    },
    test("create conversation seeded with session amr when factors not satisfied") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val passkeySeedAmr = Map(PassedAuthFactor.passkey -> PassedFactorRecord(now, Set(AuthMethodRef.swk, AuthMethodRef.user, AuthMethodRef.mfa)))
      val session = sessionWithAmr(passkeySeedAmr)
      // User has both credentials — the otpFlow selects phone, so the credential step
      // can be bypassed and advance() jumps straight to the missing OTP factor.
      val phone = Phone("+12025551234")
      val user = UserRecord.empty(session.userId).copy(email = Some(emailHint), phone = Some(phone))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.userRepository.find.succeedsWith(Some(user))
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        createCalls = env.conversationRepository.create.calls
        advanceTimes = env.conversationRouter.advance.times
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.amr == passkeySeedAmr,
        createCalls.head._2.userId == Some(session.userId),
        createCalls.head._2.credential.isEmpty,
        advanceTimes == 1,
      )
    },
    test("select email for OTP when the email flow bypasses credential entry") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map.empty)
      val phone = Phone("+12025551234")
      val user = UserRecord.empty(session.userId).copy(email = Some(emailHint), phone = Some(phone))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithEmailOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.userRepository.find.succeedsWith(Some(user))
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.advance.succeedsWith(())
        _ <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        createCalls.nonEmpty,
        createCalls.head._2.credential.isEmpty,
      )
    },
    test("advance conversation to password step when login_hint email is provided on email+password flow") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithPasswordFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.submit.succeedsWith((ConversationResult.BadRequest, dummyConversation))
        result <- env.service.authorize(baseRequest.copy(loginHint = Some(Left(emailHint))))
        submitCalls = env.conversationRouter.submit.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        submitCalls.nonEmpty,
        submitCalls.head._2 == EmailSubmission(emailHint, ProofInput.NoScript, "testcsrf1"),
      )
    },
    test("answer with the handoff to the home cell when the login_hint belongs to a user of another cell") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val home = RoutingKey.CellId.parse("kz-2").toOption.get
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithPasswordFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        // What the router answers for an address that another cell holds: the controller seals the request and ends this conversation.
        _ <- env.conversationRouter.submit.succeedsWith(
          (
            ConversationResult.Handoff(home, ConversationResult.Handoff.Address(credential = Left(emailHint), conversation = dummyConversation)),
            dummyConversation,
          ),
        )
        result <- env.service.authorize(baseRequest.copy(loginHint = Some(Left(emailHint))))
      yield assertTrue(
        result == AuthorizeResponse.HandedOff(
          home = home,
          credential = Left(emailHint),
          authId = versola.oauth.conversation.model.AuthId(uuid),
          conversation = dummyConversation,
        ),
      )
    },
    // versolauth/versola#1052: a sign-in another cell handed to this one is answered here, whatever central would say now.
    test("a handed request submits its login hint through the handed path of the router, and never through the one that asks central") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithPasswordFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.submitHanded.succeedsWith((ConversationResult.BadRequest, dummyConversation))
        result <- env.service.authorizeHanded(baseRequest.copy(loginHint = Some(Left(emailHint))))
        handedCalls = env.conversationRouter.submitHanded.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        handedCalls.map(c => (c._2, c._3)) == List((EmailSubmission(emailHint, ProofInput.NoScript, "testcsrf1"), None)),
        env.conversationRouter.submit.calls.isEmpty,
      )
    },
    test("a handed request with a phone hint does the same") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.submitHanded.succeedsWith((ConversationResult.BadRequest, dummyConversation))
        _ <- env.service.authorizeHanded(baseRequest.copy(loginHint = Some(Right(phoneHint))))
        handedCalls = env.conversationRouter.submitHanded.calls
      yield assertTrue(
        handedCalls.map(_._2) == List(PhoneSubmission(phoneHint, ProofInput.NoScript, "testcsrf1")),
        env.conversationRouter.submit.calls.isEmpty,
      )
    },
    test("a plain request with a login hint is submitted through the router that may send it on, and not as handed") {
      val env = Env()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithPasswordFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.submit.succeedsWith((ConversationResult.BadRequest, dummyConversation))
        _ <- env.service.authorize(baseRequest.copy(loginHint = Some(Left(emailHint))))
      yield assertTrue(env.conversationRouter.submit.calls.size == 1, env.conversationRouter.submitHanded.calls.isEmpty)
    },
    test("a handed request with no hint submits nothing") {
      val env = Env()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithPasswordFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.service.authorizeHanded(baseRequest)
      yield assertTrue(env.conversationRouter.submitHanded.calls.isEmpty, env.conversationRouter.submit.calls.isEmpty)
    },
    test("advance conversation to OTP step when login_hint phone is provided on phone+otp flow") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.submit.succeedsWith((ConversationResult.BadRequest, dummyConversation))
        result <- env.service.authorize(baseRequest.copy(loginHint = Some(Right(phoneHint))))
        submitCalls = env.conversationRouter.submit.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        submitCalls.nonEmpty,
        submitCalls.head._2 == PhoneSubmission(phoneHint, ProofInput.NoScript, "testcsrf1"),
      )
    },
    test("force re-authentication when max_age exceeded") {
      val env = Env()
      val uuid = UUID.randomUUID()
      // Test clock is at Instant.EPOCH; session created 1 second before → exceeded maxAge=0
      val sessionUserId = versola.user.model.UserId(UUID.randomUUID())
      val oldSession = SessionRecord(
        userId = sessionUserId,
        clients = List(ClientEntry(clientId, Instant.EPOCH.minusSeconds(1))),
        userAgentId = testUserAgentId,
        createdAt = Instant.EPOCH.minusSeconds(1),
        amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.EPOCH.minusSeconds(1), Set(AuthMethodRef.otp))),
        publicId = publicSessionId,
        expiresAt = Instant.EPOCH.plusSeconds(86400),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, oldSession)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(sessionUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), maxAge = Some(0)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
      )
    },
    // A flow whose password lives in the credential card and asks no further factor leaves nothing
    // to verify once that card is skipped for the session's user, so the conversation would finish as
    // soon as it was created -- a re-authentication in which nobody authenticated, followed by a
    // /challenge with no conversation behind it (ConversationExpired). The card is shown again instead.
    test("show the credential card again on max_age when no verifying factor would be left") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val inlinePasswordFlow = otpFlow.copy(
        primary = otpFlow.primary.copy(
          credentials = List(PrimaryCredential.email),
          inlinePassword = true,
          factors = Nil,
        ),
      )
      val sessionUserId = versola.user.model.UserId(UUID.randomUUID())
      val oldSession = SessionRecord(
        userId = sessionUserId,
        clients = List(ClientEntry(clientId, Instant.EPOCH.minusSeconds(1))),
        userAgentId = testUserAgentId,
        createdAt = Instant.EPOCH.minusSeconds(1),
        amr = Map(PassedAuthFactor.password -> PassedFactorRecord(Instant.EPOCH.minusSeconds(1), Set(AuthMethodRef.pwd))),
        publicId = publicSessionId,
        expiresAt = Instant.EPOCH.plusSeconds(86400),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow.copy(authFlow = Some(inlinePasswordFlow))))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, oldSession)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), maxAge = Some(0)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.head._2.userId.isEmpty,
        createCalls.head._2.step.isInstanceOf[versola.oauth.conversation.model.ConversationStep.Credential],
        env.conversationRouter.advance.calls.isEmpty,
      )
    },
    test("do not submit a login_hint on the user's behalf when the credential card is shown again") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val inlinePasswordFlow = otpFlow.copy(
        primary = otpFlow.primary.copy(
          credentials = List(PrimaryCredential.email),
          inlinePassword = true,
          factors = Nil,
        ),
      )
      val sessionUserId = versola.user.model.UserId(UUID.randomUUID())
      val oldSession = SessionRecord(
        userId = sessionUserId,
        clients = List(ClientEntry(clientId, Instant.EPOCH.minusSeconds(1))),
        userAgentId = testUserAgentId,
        createdAt = Instant.EPOCH.minusSeconds(1),
        amr = Map(PassedAuthFactor.password -> PassedFactorRecord(Instant.EPOCH.minusSeconds(1), Set(AuthMethodRef.pwd))),
        publicId = publicSessionId,
        expiresAt = Instant.EPOCH.plusSeconds(86400),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow.copy(authFlow = Some(inlinePasswordFlow))))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, oldSession)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(
          sessionId = Some(rawSessionId),
          maxAge = Some(0),
          loginHint = Some(Right(versola.util.Phone("+12025551234"))),
        ))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.head._2.userId.isEmpty,
        createCalls.head._2.step.isInstanceOf[versola.oauth.conversation.model.ConversationStep.Credential],
        // Submitting the hint would identify the user and, with no factor after the card, finish the
        // login without anything having verified them.
        env.conversationRouter.submit.calls.isEmpty,
      )
    },
    test("fail with LoginRequired when max_age exceeded and prompt=none") {
      val env = Env()
      val oldSession = SessionRecord(
        userId = versola.user.model.UserId(UUID.randomUUID()),
        clients = List(ClientEntry(clientId, Instant.EPOCH.minusSeconds(1))),
        userAgentId = testUserAgentId,
        createdAt = Instant.EPOCH.minusSeconds(1),
        amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.EPOCH.minusSeconds(1), Set(AuthMethodRef.otp))),
        publicId = publicSessionId,
        expiresAt = Instant.EPOCH.plusSeconds(86400),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, oldSession)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        result <- env.service.authorize(
          baseRequest.copy(sessionId = Some(rawSessionId), maxAge = Some(0), prompt = Set(Prompt.none)),
        ).exit
      yield assertTrue(result.isFailure)
    },
    test("silently authorize when max_age not exceeded") {
      val env = Env()
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      // Test clock is at Instant.EPOCH; session also at EPOCH → not before EPOCH - 3600
      val freshSession = SessionRecord(
        userId = versola.user.model.UserId(UUID.randomUUID()),
        clients = List(ClientEntry(clientId, Instant.EPOCH)),
        userAgentId = testUserAgentId,
        createdAt = Instant.EPOCH,
        amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.EPOCH, Set(AuthMethodRef.otp))),
        publicId = publicSessionId,
        expiresAt = Instant.EPOCH.plusSeconds(86400),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, freshSession)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), maxAge = Some(3600)))
      yield assertTrue(result == AuthorizeResponse.Authorized(code, None))
    },
    test("force re-authentication when acr_values requires mfa but session has single factor") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map(Acr("mfa") -> NonEmptyList(PassedAuthFactor.password, PassedAuthFactor.otp)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(Acr("mfa")))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(session.userId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("mfa")))))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
      )
    },
    test("fail with LoginRequired when acr_values not satisfied and prompt=none") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("mfa"))), prompt = Set(Prompt.none)),
        ).exit
      yield assertTrue(result.isFailure)
    },
    test("silently authorize when acr_values satisfied by session") {
      val env = Env()
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map(Acr("otp") -> NonEmptyList(PassedAuthFactor.otp)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(Some(Acr("otp")))
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("otp")))))
      yield assertTrue(result == AuthorizeResponse.Authorized(code, None))
    },
    test("force re-authentication when tenant vocabulary ACR not satisfied") {
      val env = Env()
      val uuid = UUID.randomUUID()
      // "company_mfa" maps to internal "mfa" (requires 2+ factors); session has only otp
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map(Acr("company_mfa") -> NonEmptyList(
          PassedAuthFactor.password,
          PassedAuthFactor.otp,
        )))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(Acr("company_mfa")))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(session.userId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("company_mfa")))))
      yield assertTrue(result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)))
    },
    test("populate credential and user fields from found user during step-up") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val user = UserRecord.empty(session.userId).copy(email = Some(emailHint))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithEmailOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map(Acr("mfa") -> NonEmptyList(PassedAuthFactor.password, PassedAuthFactor.otp)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(Acr("mfa")))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(user))
        _ <- env.conversationRouter.advance.succeedsWith(())
        _ <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("mfa")))))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        createCalls.nonEmpty,
        createCalls.head._2.credential.isEmpty,
        createCalls.head._2.userEmail == Some(emailHint),
        createCalls.head._2.userId == Some(session.userId),
      )
    },
    test("silently authorize when tenant vocabulary ACR satisfied") {
      val env = Env()
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      // "company_otp" maps to internal "otp"; session has otp
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map(Acr("company_otp") -> NonEmptyList(PassedAuthFactor.otp)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(Some(Acr("company_otp")))
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("company_otp")))))
      yield assertTrue(result == AuthorizeResponse.Authorized(code, None))
    },
    test("force re-authentication when id_token_hint subject differs from session userId") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val differentUserId = versola.user.model.UserId(UUID.randomUUID())
      val differentSub = differentUserId.toString
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val claims = new JWTClaimsSet.Builder()
        .subject(differentSub)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, claims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map(Acr("mfa") -> NonEmptyList(PassedAuthFactor.password, PassedAuthFactor.otp)))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(differentUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), idTokenHint = Some(idTokenHintStr)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.amr.isEmpty,
      )
    },
    test("fail with AccessDenied when no achievable ACR can be resolved") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(None)
        result <-
          env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("completely_unknown_acr"))))).exit
      yield assertTrue(result.isFailure)
    },
    test("accept expired id_token_hint and force re-authentication when subject differs") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val differentUserId = versola.user.model.UserId(UUID.randomUUID())
      val differentSub = differentUserId.toString
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val claims = new JWTClaimsSet.Builder()
        .subject(differentSub)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .expirationTime(new java.util.Date(0L))
        .build()
      val jwtToken = new SignedJWT(header, claims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(differentUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), idTokenHint = Some(idTokenHintStr)))
      yield assertTrue(result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)))
    },
    // ── id_token_hint without an active session ──────────────────────────────
    // An id_token_hint identifies the user and verifies nothing. With no session, the credential card it would skip
    // is the only place a flow with an inline password and no further factor authenticates anyone, so the card is
    // shown, as for a re-authentication of a session's user above, and nothing advances on the hint's strength.
    test("show the credential card for an id_token_hint without session when no verifying factor would be left") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val inlinePasswordFlow = otpFlow.copy(
        primary = otpFlow.primary.copy(
          credentials = List(PrimaryCredential.email),
          inlinePassword = true,
          factors = Nil,
        ),
      )
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow.copy(authFlow = Some(inlinePasswordFlow))))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(idTokenHint = Some(idTokenHintStr)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.head._2.userId.isEmpty,
        createCalls.head._2.step.isInstanceOf[versola.oauth.conversation.model.ConversationStep.Credential],
        env.conversationRouter.advance.calls.isEmpty,
        env.userRepository.find.calls.isEmpty,
      )
    },
    test("skip the credential card for an id_token_hint without session when a required factor is still asked") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(hintUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(idTokenHint = Some(idTokenHintStr)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.head._2.userId == Some(hintUserId),
        env.conversationRouter.advance.calls.nonEmpty,
      )
    },
    test("fail with AccessDenied when id_token_hint is provided without session and ACR not achievable") {
      val env = Env()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(idTokenHint = Some(idTokenHintStr), acrValues = Some(NonEmptyList(Acr("mfa")))),
        ).exit
      yield assertTrue(result.isFailure)
    },
    test("create step-up conversation when id_token_hint provided without session and ACR is achievable") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val targetAcr = Acr("mfa")
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(targetAcr))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(hintUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(
          baseRequest.copy(idTokenHint = Some(idTokenHintStr), acrValues = Some(NonEmptyList(targetAcr))),
        )
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.userId == Some(hintUserId),
        createCalls.head._2.targetAcr == Some(targetAcr),
      )
    },
    test("fixes the factors a built-in class asks of the user when the step-up conversation starts") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val sensitive = AcrResolutionService.Sensitive
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(sensitive))
        _ <- env.acrResolver.builtInFactors.succeedsWith(Some(NonEmptyList(PassedAuthFactor.passkey)))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(hintUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        _ <- env.service.authorize(
          baseRequest.copy(idTokenHint = Some(jwtToken.serialize()), acrValues = Some(NonEmptyList(sensitive))),
        )
        created = env.conversationRepository.create.calls.head._2
      yield assertTrue(
        created.targetAcr == Some(sensitive),
        created.targetFactors == Some(List(PassedAuthFactor.passkey)),
      )
    },
    test("fixes no factors for a class the tenant's vocabulary defines") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val targetAcr = Acr("mfa")
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(targetAcr))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(hintUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        _ <- env.service.authorize(
          baseRequest.copy(idTokenHint = Some(jwtToken.serialize()), acrValues = Some(NonEmptyList(targetAcr))),
        )
      yield assertTrue(
        env.conversationRepository.create.calls.head._2.targetFactors.isEmpty,
        env.acrResolver.builtInFactors.calls.isEmpty,
      )
    },
    test("create conversation with known userId when id_token_hint provided without session and no acr_values") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(hintUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(idTokenHint = Some(idTokenHintStr)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.userId == Some(hintUserId),
      )
    },
    // ── forceReauth + acrValues path ─────────────────────────────────────────
    test("fail with AccessDenied when forceReauth and ACR not achievable for the known user") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val differentUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(differentUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(
            sessionId = Some(rawSessionId),
            idTokenHint = Some(idTokenHintStr),
            acrValues = Some(NonEmptyList(Acr("mfa"))),
          ),
        ).exit
      yield assertTrue(result.isFailure)
    },
    test("create step-up conversation when forceReauth and ACR achievable for the known user") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val differentUserId = versola.user.model.UserId(UUID.randomUUID())
      val targetAcr = Acr("mfa")
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(differentUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(targetAcr))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(differentUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(
          baseRequest.copy(
            sessionId = Some(rawSessionId),
            idTokenHint = Some(idTokenHintStr),
            acrValues = Some(NonEmptyList(targetAcr)),
          ),
        )
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.userId == Some(differentUserId),
        createCalls.head._2.targetAcr == Some(targetAcr),
      )
    },
    // ── missing user: deny (step-up / re-verify) vs fallback (fresh hint / switch) ────────────
    test("fail with AccessDenied when factors not satisfied and session user no longer exists") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map.empty)
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.userRepository.find.succeedsWith(None)
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId))).flip
      yield assertTrue(result == Error.AccessDenied(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fail with AccessDenied when max_age forces re-auth and session user no longer exists") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val sessionUserId = versola.user.model.UserId(UUID.randomUUID())
      val oldSession = SessionRecord(
        userId = sessionUserId,
        clients = List(ClientEntry(clientId, Instant.EPOCH.minusSeconds(1))),
        userAgentId = testUserAgentId,
        createdAt = Instant.EPOCH.minusSeconds(1),
        amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.EPOCH.minusSeconds(1), Set(AuthMethodRef.otp))),
        publicId = publicSessionId,
        expiresAt = Instant.EPOCH.plusSeconds(86400),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, oldSession)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.userRepository.find.succeedsWith(None)
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), maxAge = Some(0))).flip
      yield assertTrue(result == Error.AccessDenied(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fall back to credential entry when id_token_hint user no longer exists") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(None)
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(idTokenHint = Some(idTokenHintStr)))
        createCalls = env.conversationRepository.create.calls
        advanceCalls = env.conversationRouter.advance.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.userId == None,
        advanceCalls.isEmpty,
      )
    },
    test("fall back to credential entry when forceReauth switches to a user that no longer exists") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val differentUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(differentUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(None)
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), idTokenHint = Some(idTokenHintStr)))
        createCalls = env.conversationRepository.create.calls
        advanceCalls = env.conversationRouter.advance.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.userId == None,
        advanceCalls.isEmpty,
      )
    },
    test("skip the consent decision entirely for a client without a consent flow") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- silentAuthorizeStubs(env)
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        decideTimes = env.consentService.decide.times
      yield assertTrue(result.isInstanceOf[AuthorizeResponse.Authorized], decideTimes == 0)
    },
    test("silently authorize with the granted scope when consent is already satisfied") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithConsent))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.consentService.decide.succeedsWith(ConsentDecision.Satisfied(Set(ScopeToken.OpenId)))
        _ <- silentAuthorizeStubs(env)
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        createCalls = env.authorizationCodeRepository.create.calls
      yield assertTrue(
        result.isInstanceOf[AuthorizeResponse.Authorized],
        createCalls.head._2.scope == Set(ScopeToken.OpenId),
      )
    },
    test("issue a code for the narrowed grant rather than the requested scope") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val request = baseRequest.copy(
        sessionId = Some(rawSessionId),
        scope = Set(ScopeToken.OpenId, ScopeToken("profile")),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithConsent))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.consentService.decide.succeedsWith(ConsentDecision.Satisfied(Set(ScopeToken.OpenId)))
        _ <- silentAuthorizeStubs(env)
        _ <- env.service.authorize(request)
        createCalls = env.authorizationCodeRepository.create.calls
      yield assertTrue(createCalls.head._2.scope == Set(ScopeToken.OpenId))
    },
    test("create a conversation that lands on consent when a grant is still required") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithConsent))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.consentService.decide.succeedsWith(ConsentDecision.Required(Set(ScopeToken.OpenId)))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(session.userId)))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        createCalls = env.conversationRepository.create.calls
        advanceCalls = env.conversationRouter.advance.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        // The user is already known, so the conversation advances straight to consent.
        createCalls.head._2.userId == Some(session.userId),
        advanceCalls.nonEmpty,
      )
    },
    test("fail with ConsentRequired when a grant is needed and prompt=none") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithConsent))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.consentService.decide.succeedsWith(ConsentDecision.Required(Set(ScopeToken.OpenId)))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), prompt = Set(Prompt.none))).flip
        createTimes = env.conversationRepository.create.times
      yield assertTrue(
        result == Error.ConsentRequired(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query),
        createTimes == 0,
      )
    },
    test("carry prompt=consent into the conversation and forward the prompt to the decision") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithConsent))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.consentService.decide.succeedsWith(ConsentDecision.Required(Set(ScopeToken.OpenId)))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(session.userId)))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.advance.succeedsWith(())
        _ <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId), prompt = Set(Prompt.consent)))
        createCalls = env.conversationRepository.create.calls
        decideCalls = env.consentService.decide.calls
      yield assertTrue(
        createCalls.head._2.promptConsent,
        decideCalls.map(_._4) == List(Set(Prompt.consent)),
      )
    },
    test("carry dpop_jkt into a conversation, so the code it later issues is still committed") {
      val env = Env()
      val jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(None)
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.advance.succeedsWith(())
        _ <- env.service.authorize(baseRequest.copy(dpopJkt = Some(jkt)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(createCalls.head._2.dpopJkt == Some(jkt))
    },
    test("resolve consent only after the authentication factors are satisfied") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val session = sessionWithAmr(Map.empty)
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithConsent))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(session.userId)))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.conversationRouter.advance.succeedsWith(())
        _ <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        decideTimes = env.consentService.decide.times
      yield assertTrue(decideTimes == 0)
    },
    test("fail with LoginRequired with useFragment=true when no session, prompt=none, and hybrid response_type") {
      val env = Env()
      val hybridRequest = baseRequest.copy(
        prompt = Set(Prompt.none),
        responseType = NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
        responseMode = ResponseMode.Fragment,
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(hybridRequest).flip
      yield assertTrue(result == Error.LoginRequired(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Fragment))
    },
    test("fail with LoginRequired with useFragment=true when session not satisfied, prompt=none, and hybrid response_type") {
      val env = Env()
      val session = sessionWithAmr(Map.empty)
      val hybridRequest = baseRequest.copy(
        sessionId = Some(rawSessionId),
        prompt = Set(Prompt.none),
        responseType = NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
        responseMode = ResponseMode.Fragment,
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(hybridRequest).flip
      yield assertTrue(result == Error.LoginRequired(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Fragment))
    },
    test("fail with ConsentRequired with useFragment=true when consent needed, prompt=none, and hybrid response_type") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val hybridRequest = baseRequest.copy(
        sessionId = Some(rawSessionId),
        prompt = Set(Prompt.none),
        responseType = NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
        responseMode = ResponseMode.Fragment,
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithConsent))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Option.empty[zio.Duration])
        _ <- env.consentService.decide.succeedsWith(ConsentDecision.Required(Set(ScopeToken.OpenId)))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(hybridRequest).flip
        createTimes = env.conversationRepository.create.times
      yield assertTrue(
        result == Error.ConsentRequired(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Fragment),
        createTimes == 0,
      )
    },
    // ── client / hint validation gaps ─────────────────────────────────────────
    test("fail with AuthFlowMissing when client is not found") {
      val env = Env()
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(None)
        result <- env.service.authorize(baseRequest).flip
      yield assertTrue(result == Error.AuthFlowMissing(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fail with ConflictingHints when both login_hint and id_token_hint are provided") {
      val env = Env()
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        result <- env.service.authorize(
          baseRequest.copy(loginHint = Some(Left(emailHint)), idTokenHint = Some("dummy-token")),
        ).flip
      yield assertTrue(result == Error.ConflictingHints(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fail with IdTokenHintInvalid when id_token_hint is not a valid JWT") {
      val env = Env()
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        result <- env.service.authorize(baseRequest.copy(idTokenHint = Some("not-a-valid-jwt"))).flip
      yield assertTrue(result == Error.IdTokenHintInvalid(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fail with IdTokenHintInvalid when id_token_hint has no audience claim") {
      val env = Env()
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(UUID.randomUUID().toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        result <- env.service.authorize(baseRequest.copy(idTokenHint = Some(jwtToken.serialize()))).flip
      yield assertTrue(result == Error.IdTokenHintInvalid(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("resolve id_token_hint subject when audience claim is a JSON array containing this client") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(java.util.List.of(clientId.toString, "other-client"))
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(hintUserId)))
        _ <- env.conversationRouter.advance.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(idTokenHint = Some(idTokenHintStr)))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.userId == Some(hintUserId),
      )
    },
    // ── acr resolution failure branches without forceReauth ───────────────────
    test("fail with UnmetAuthenticationRequirements when no session, id_token_hint resolves a user, and acr not achievable") {
      val env = Env()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(idTokenHint = Some(idTokenHintStr), acrValues = Some(NonEmptyList(Acr("mfa")))),
        ).flip
      yield assertTrue(result == Error.UnmetAuthenticationRequirements(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fail with UnmetAuthenticationRequirements when forceReauth and ACR not achievable for the known user") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val differentUserId = versola.user.model.UserId(UUID.randomUUID())
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(differentUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(
            sessionId = Some(rawSessionId),
            idTokenHint = Some(idTokenHintStr),
            acrValues = Some(NonEmptyList(Acr("mfa"))),
          ),
        ).flip
      yield assertTrue(result == Error.UnmetAuthenticationRequirements(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fail with AccessDenied when acr not satisfied by session and session user no longer exists") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.userRepository.find.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("mfa")))),
        ).flip
      yield assertTrue(result == Error.AccessDenied(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    test("fail with UnmetAuthenticationRequirements when acr not satisfied by session but user still exists") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      for
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.acrResolver.checkAcrSatisfaction.succeedsWith(None)
        _ <- env.userRepository.find.succeedsWith(Some(UserRecord.empty(session.userId)))
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(sessionId = Some(rawSessionId), acrValues = Some(NonEmptyList(Acr("mfa")))),
        ).flip
      yield assertTrue(result == Error.UnmetAuthenticationRequirements(clientId, redirectUri, baseRequest.state, responseMode = ResponseMode.Query))
    },
    // ── createConversation field population branches ──────────────────────────
    test("mark the credential step as offering registration when the tenant lets the client's credentials register and no user is known") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.registrationAvailable.succeedsWith(true)
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest)
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.step.asInstanceOf[versola.oauth.conversation.model.ConversationStep.Credential].registration,
        // The flow is built when an unknown credential is entered, from the tenant's policy.
        createCalls.head._2.registrationFlow.isEmpty,
      )
    },
    test("does not offer registration when the tenant lets none of the client's credentials register") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.registrationAvailable.succeedsWith(false)
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.service.authorize(baseRequest)
        created = env.conversationRepository.create.calls.head._2
      yield assertTrue(
        !created.step.asInstanceOf[versola.oauth.conversation.model.ConversationStep.Credential].registration,
        created.registrationFlow.isEmpty,
      )
    },
    test("sanitize non-printable characters from user agent when starting a new conversation") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(userAgent = Some("Mozilla/5.0\u0007")))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.head._2.userAgent == Some("Mozilla/5.0"),
      )
    },
    test("skip login hint application when a step-up hint fails to resolve to a user") {
      val env = Env()
      val uuid = UUID.randomUUID()
      val hintUserId = versola.user.model.UserId(UUID.randomUUID())
      val targetAcr = Acr("mfa")
      val header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .keyID("test-key-id")
        .`type`(JOSEObjectType.JWT)
        .build()
      val hintClaims = new JWTClaimsSet.Builder()
        .subject(hintUserId.toString)
        .audience(clientId.toString)
        .issuer("https://versolauth.com")
        .build()
      val jwtToken = new SignedJWT(header, hintClaims)
      jwtToken.sign(new RSASSASigner(TestEnvConfig.privateKey))
      val idTokenHintStr = jwtToken.serialize()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.acrResolver.resolveAchievableAcr.succeedsWith(Some(targetAcr))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        _ <- env.userRepository.find.succeedsWith(None)
        result <- env.service.authorize(
          baseRequest.copy(idTokenHint = Some(idTokenHintStr), acrValues = Some(NonEmptyList(targetAcr))),
        )
        createCalls = env.conversationRepository.create.calls
        submitCalls = env.conversationRouter.submit.calls
        advanceCalls = env.conversationRouter.advance.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.userId == None,
        submitCalls.isEmpty,
        advanceCalls.isEmpty,
      )
    },
    // ── silent authorization side effects and hybrid id_token issuance ────────
    test("prolong the session idle ttl when configured for a client without offline access") {
      val env = Env()
      val code = AuthorizationCode(Array.fill(16)(3.toByte))
      val accessToken = AccessToken(Array.fill(16)(4.toByte))
      val codeMac = MAC(Array.fill(32)(2.toByte))
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val idleTtl = zio.durationInt(30).minutes
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- env.configurationService.getAcrVocabulary.succeedsWith(Map.empty)
        _ <- env.configurationService.getSessionIdleTtl.succeedsWith(Some(idleTtl))
        _ <- env.sessionService.touch.succeedsWith(())
        _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
        _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
        _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
        _ <- env.securityService.mac.succeedsWith(codeMac)
        _ <- env.authorizationCodeRepository.create.succeedsWith(())
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
        result <- env.service.authorize(baseRequest.copy(sessionId = Some(rawSessionId)))
        touchCalls = env.sessionService.touch.calls
      yield assertTrue(
        result == AuthorizeResponse.Authorized(code, None),
        touchCalls.map(_._3) == List(Some(idleTtl)),
        touchCalls.map(_._2) == List(baseRequest.clientId),
      )
    },
    test("issue a signed id_token for a hybrid silent authorization") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val user = UserRecord.empty(session.userId)
      val hybridRequest = baseRequest.copy(
        sessionId = Some(rawSessionId),
        responseType = NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
        responseMode = ResponseMode.Fragment,
        // OIDC requires nonce whenever response_type includes id_token; a hybrid request
        // without one is not spec-compliant, so it shouldn't be what this success case models.
        nonce = Some(Nonce("test-nonce")),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- silentAuthorizeStubs(env)
        _ <- env.userRepository.find.succeedsWith(Some(user))
        _ <- env.userInfoService.getUserInfoForIdToken.succeedsWith(versola.oauth.userinfo.model.UserInfoResponse(Map.empty))
        // The tenant whose key signs the id_token, and whose algorithm `c_hash` is computed with.
        _ <- env.configurationService.get.succeedsWith(clientWithOtpFlow)
        result <- env.service.authorize(hybridRequest)
      yield result match
        case AuthorizeResponse.Authorized(_, Some(idToken)) => assertTrue(idToken.nonEmpty)
        case _ => assertTrue(false)
    },
    test("bind the hybrid id_token to the request's state with an s_hash") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val user = UserRecord.empty(session.userId)
      val hybridRequest = baseRequest.copy(
        sessionId = Some(rawSessionId),
        responseType = NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
        responseMode = ResponseMode.Fragment,
        nonce = Some(Nonce("test-nonce")),
        state = Some(State("test-state")),
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- silentAuthorizeStubs(env)
        _ <- env.userRepository.find.succeedsWith(Some(user))
        _ <- env.userInfoService.getUserInfoForIdToken.succeedsWith(versola.oauth.userinfo.model.UserInfoResponse(Map.empty))
        _ <- env.configurationService.get.succeedsWith(clientWithOtpFlow)
        result <- env.service.authorize(hybridRequest)
        claims <- idTokenClaims(result)
      yield assertTrue(
        claims.get("s_hash") == Some(zio.json.ast.Json.Str(
          JWT.leftHalfHash("test-state", TestEnvConfig.signingKey.algorithm),
        )),
      )
    },
    test("omit s_hash from the hybrid id_token when the request carried no state") {
      val env = Env()
      val session = sessionWithAmr(Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))))
      val user = UserRecord.empty(session.userId)
      val hybridRequest = baseRequest.copy(
        sessionId = Some(rawSessionId),
        responseType = NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
        responseMode = ResponseMode.Fragment,
        nonce = Some(Nonce("test-nonce")),
        state = None,
      )
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.sessionService.find.succeedsWith(Some(SessionInfo(sessionMac, session)))
        _ <- silentAuthorizeStubs(env)
        _ <- env.userRepository.find.succeedsWith(Some(user))
        _ <- env.userInfoService.getUserInfoForIdToken.succeedsWith(versola.oauth.userinfo.model.UserInfoResponse(Map.empty))
        _ <- env.configurationService.get.succeedsWith(clientWithOtpFlow)
        result <- env.service.authorize(hybridRequest)
        claims <- idTokenClaims(result)
      yield assertTrue(claims.get("s_hash").isEmpty, claims.get("c_hash").isDefined)
    },
    // ── ui_locales negotiation ─────────────────────────────────────────────────
    test("resolve ui_locales to the intersection with configured locales") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getLocales.succeedsWith(
          versola.oauth.client.model.Locales(
            Vector(
              versola.oauth.client.model.LocaleRecord("en", "English"),
              versola.oauth.client.model.LocaleRecord("fr", "French"),
            ),
            "en",
          ),
        )
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(uiLocales = Some(List("fr", "de"))))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.nonEmpty,
        createCalls.head._2.uiLocales == Some(List("fr")),
      )
    },
    // OIDC Core §3.1.2.1: use the best match, and carry on when there is none -- the
    // oidcc-ui-locales conformance test sends a locale no tenant has and expects a login.
    test("carry on with the default locale when no requested ui_locale is configured") {
      val env = Env()
      val uuid = UUID.randomUUID()
      for
        _ <- env.configurationService.find.succeedsWith(Some(clientWithOtpFlow))
        _ <- env.configurationService.getLocales.succeedsWith(
          versola.oauth.client.model.Locales(Vector(versola.oauth.client.model.LocaleRecord("en", "English")), "en"),
        )
        _ <- env.configurationService.getAuthConversationTtl.succeedsWith(zio.Duration.fromSeconds(900))
        _ <- env.secureRandom.nextUUIDv7.succeedsWith(uuid)
        _ <- env.secureRandom.nextAlphanumeric.succeedsWith("testcsrf1")
        _ <- env.conversationRepository.create.succeedsWith(())
        result <- env.service.authorize(baseRequest.copy(uiLocales = Some(List("se"))))
        createCalls = env.conversationRepository.create.calls
      yield assertTrue(
        result == AuthorizeResponse.Initialize(versola.oauth.conversation.model.AuthId(uuid)),
        createCalls.head._2.uiLocales.isEmpty,
      )
    },
  )
