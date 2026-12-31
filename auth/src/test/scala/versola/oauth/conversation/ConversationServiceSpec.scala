package versola.oauth.conversation

import versola.audit.{AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.TestEnvConfig
import versola.auth.model.{CredentialDeviceType, CredentialId, OtpCode, PasskeyRecord, Password}
import versola.oauth.authorize.AcrResolutionService
import versola.oauth.authorize.model.{Prompt, ResponseMode, ResponseTypeEntry}
import versola.oauth.challenge.passkey.PasskeyRepository
import versola.oauth.challenge.password.PasswordService
import versola.oauth.challenge.password.model.CheckPassword
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.*
import versola.oauth.consent.ConsentDecision
import versola.oauth.conversation.limit.{Acquisition, ChallengeType, LimitStatus, SubmissionLimiter}
import versola.oauth.conversation.model.{AuthId, ConversationRecord, ConversationStep}
import versola.oauth.conversation.otp.OtpService
import versola.oauth.conversation.otp.model.SubmitOtpResult
import versola.oauth.model.*
import versola.oauth.revocation.RevocationCause
import versola.oauth.session.model.*
import versola.oauth.session.model.PriorSession
import versola.oauth.session.{SessionRepository, UserAgentRepository}
import versola.oauth.token.AuthorizationCodeRepository
import versola.oauth.userinfo.UserInfoService
import versola.user.model.*
import versola.user.move.DepartureRefusal
import versola.user.{UserDirectory, UserRepository, UserService}
import versola.util.*
import versola.util.audit.AuditOutcome
import zio.*
import zio.json.ast.Json
import zio.logging.logContext
import zio.prelude.NonEmptyList
import zio.test.*

import java.time.Instant
import java.util.UUID

object ConversationServiceSpec extends UnitSpecBase:

  private val authId = AuthId(UUID.randomUUID())
  private val tenantId = TenantId("tenant-1")
  private val clientId = ClientId("client-1")
  private val userId = UserId(UUID.randomUUID())
  private val email = Email("test@example.com")
  private val phone = Phone("+12025551234")
  private val redirectUri = zio.http.URL.decode("https://example.com/callback").toOption.get

  private val userRecord = UserRecord(
    id = userId,
    email = Some(email),
    phone = None,
    login = Some(Login("testuser")),
    claims = Json.Obj("name" -> Json.Str("Test User")),
    uiLocales = None,
  )

  private val conversationRecord = ConversationRecord(
    clientId = clientId,
    redirectUri = redirectUri,
    scope = Set(ScopeToken("read")),
    codeChallenge = Some(CodeChallenge("a" * 43)),
    codeChallengeMethod = Some(CodeChallengeMethod.S256),
    state = Some(State("test-state")),
    userId = None,
    credential = None,
    step = ConversationStep.Credential(List(PrimaryCredential.email), true, false),
    requestedClaims = None,
    uiLocales = Some(List("en")),
    nonce = None,
    responseType = zio.prelude.NonEmptySet(ResponseTypeEntry.Code),
    responseMode = ResponseMode.Query,
    userEmail = None,
    userPhone = None,
    userLogin = None,
    userClaims = None,
    authFlow = AuthFlow.default,
    registrationFlow = None,
    registrationStep = None,
    userAgent = None,
    userAgentCookie = None,
    version = 1,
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

  /** Consent already decided, so `finish` proceeds straight to issuing the code. */
  private val consentedRecord = conversationRecord.copy(grantedScope = Some(conversationRecord.scope))

  class Env:
    val otpService = stub[OtpService]
    val passwordService = stub[PasswordService]
    val conversationRepository = stub[ConversationRepository]
    val userRepository = stub[UserRepository]
    val authorizationCodeRepository = stub[AuthorizationCodeRepository]
    val sessionRepository = stub[SessionRepository]
    val authPropertyGenerator = stub[AuthPropertyGenerator]
    val securityService = stub[SecurityService]
    val userInfoService = stub[UserInfoService]
    val submissionLimiter = stub[SubmissionLimiter]
    val webAuthnService = stub[versola.oauth.challenge.passkey.WebAuthnService]
    val passkeyRepository = stub[PasskeyRepository]
    val configService = stub[OAuthConfigurationService]
    val acrResolver = stub[AcrResolutionService]
    val userAgentRepository = stub[UserAgentRepository]
    val secureRandom = stub[SecureRandom]
    val userService = stub[UserService]
    val consentService = stub[versola.oauth.consent.ConsentService]

    val audit = CapturingAuditEvents.shared()
    val service = ConversationService.Impl(
      otpService,
      passwordService,
      conversationRepository,
      userRepository,
      authorizationCodeRepository,
      sessionRepository,
      authPropertyGenerator,
      securityService,
      userInfoService,
      TestEnvConfig.coreConfig,
      submissionLimiter,
      webAuthnService,
      passkeyRepository,
      configService,
      acrResolver,
      userAgentRepository,
      secureRandom,
      userService,
      consentService,
      versola.antifraud.AntifraudEvents.noop,
      versola.antifraud.ChallengeVerifier.off,
      stub[CodeAlternativeService],
      audit,
    )

  private val roleId = versola.role.model.RoleId("user")
  private val roleIds = Set(roleId, versola.role.model.RoleId("member"))

  private val registrationFlow =
    RegistrationFlow(
      credential = RegistrationCredential.email,
      steps = List(RegistrationStep.Otp(), RegistrationStep.SetPassword()),
      roleIds = roleIds,
    )

  private val registrationConversation = conversationRecord.copy(registrationFlow = Some(registrationFlow))

  private val registrationClient = OAuthClientRecord(
    id = clientId,
    tenantId = tenantId,
    clientName = Map("en" -> "Registering client"),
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

  private val consentingClient = registrationClient.copy(
    consentFlow = Some(ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
  )

  private val partialConsentingClient = consentingClient.copy(
    consentFlow = Some(ConsentFlow(allowPartial = true, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
  )

  private val requestedScope = conversationRecord.scope

  /** Everything `issueCode` reaches for, so consent tests can assert on what it was handed. */
  /** The prior session is ended outright, with the revocation a sign-in of another user records. */
  private def invalidatesAsSuperseded(prior: Option[PriorSession], id: MAC.Of[SessionId]): Boolean =
    prior.exists:
      case PriorSession.Invalidate(ended, revocation) => ended == id && revocation.cause == RevocationCause.Superseded
      case _: PriorSession.MigrateTokens => false

  private def issueCodeStubs(env: Env, vocabulary: Map[Acr, NonEmptyList[PassedAuthFactor]] = Map.empty) =
    for
      _ <- env.configService.getAcrVocabulary.succeedsWith(vocabulary)
      _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(AuthorizationCode.fromString("code"))
      _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(SessionId.fromString("session"))
      _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(
        versola.oauth.session.model.PublicSessionId("public-session"),
      )
      _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(AccessToken.fromString("token"))
      _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
      _ <- env.securityService.mac.succeedsWith(MAC(Array.fill(32)(1.toByte)))
      _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
      _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
      _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
      _ <- env.configService.getSessionIdleTtl.succeedsWith(Some(30.minutes))
      _ <- env.conversationRepository.delete.succeedsWith(true)
      _ <- env.authorizationCodeRepository.create.succeedsWith(())
      _ <- env.sessionRepository.create.succeedsWith(())
      _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
      _ <- env.userAgentRepository.create.succeedsWith(())
    yield ()

  private val passkeyAcr = Acr("passkey-level")
  private val passkeyVocabulary = Map(passkeyAcr -> NonEmptyList(PassedAuthFactor.passkey))
  private val acrNow = Instant.parse("2026-07-13T10:00:00Z")
  private def passedFactor(factor: PassedAuthFactor) = factor -> PassedFactorRecord(acrNow, Set(AuthMethodRef.otp))
  private val pursuingPasskey = consentedRecord.copy(userId = Some(userId), targetAcr = Some(passkeyAcr))

  def spec = suite("ConversationService")(
    // Covers ConversationService.live (the ZLayer.fromFunction wiring): every other test builds
    // Impl directly, so nothing else exercises the layer construction itself.
    suite("live")(
      test("wires Impl from its dependencies and delegates find") {
        val env = Env()
        for
          service <- ZIO.service[ConversationService].provide(
            ZLayer.succeed(env.otpService),
            ZLayer.succeed(env.passwordService),
            ZLayer.succeed(env.conversationRepository),
            ZLayer.succeed(env.userRepository),
            ZLayer.succeed(env.authorizationCodeRepository),
            ZLayer.succeed(env.sessionRepository),
            ZLayer.succeed(env.authPropertyGenerator),
            ZLayer.succeed(env.securityService),
            ZLayer.succeed(env.userInfoService),
            ZLayer.succeed(TestEnvConfig.coreConfig),
            ZLayer.succeed(env.submissionLimiter),
            ZLayer.succeed(env.webAuthnService),
            ZLayer.succeed(env.passkeyRepository),
            ZLayer.succeed(env.configService),
            ZLayer.succeed[versola.util.audit.AuditEvents](env.audit),
            ZLayer.succeed(env.acrResolver),
            ZLayer.succeed(env.userAgentRepository),
            ZLayer.succeed(env.secureRandom),
            ZLayer.succeed(env.userService),
            ZLayer.succeed(env.consentService),
            ZLayer.succeed[versola.antifraud.AntifraudEvents](versola.antifraud.AntifraudEvents.noop),
            ZLayer.succeed[versola.antifraud.ChallengeVerifier](versola.antifraud.ChallengeVerifier.off),
            ZLayer.succeed(stub[CodeAlternativeService]),
            ConversationService.live,
          )
          _ <- env.conversationRepository.find.succeedsWith(Some(conversationRecord))
          result <- service.find(authId)
        yield assertTrue(result == Some(conversationRecord))
      },
    ),
    suite("find")(
      test("delegates to the conversation repository") {
        val env = Env()
        for
          _ <- env.conversationRepository.find.succeedsWith(Some(conversationRecord))
          result <- env.service.find(authId)
        yield assertTrue(result == Some(conversationRecord), env.conversationRepository.find.calls == List(authId))
      },
    ),
    suite("prepareInitialOtp")(
      test("prepares and sends OTP when allowed") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val otpStep = ConversationStep.Otp(None, 1, 0, 0, false, 0, Some(now))

        for
          _ <- TestClock.setTime(now)
          _ <- env.submissionLimiter.statusFor.succeedsWith(LimitStatus.Allowed)
          _ <- env.otpService.prepareOtp.succeedsWith(otpStep)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.otpService.sendOtp.succeedsWith(())
          _ <- env.submissionLimiter.tryAcquire.succeedsWith(LimitStatus.Allowed)
          result <- env.service.prepareInitialOtp(
            authId,
            conversationRecord.copy(
              userId = Some(userRecord.id),
              userEmail = userRecord.email,
              userPhone = userRecord.phone,
              userLogin = userRecord.login,
              userClaims = Some(userRecord.claims),
            ),
            Left(email),
            0,
            versola.oauth.conversation.ProofInput.NoScript,
          )
        yield assertTrue(result == ConversationResult.RenderStep(otpStep))
      },
      test("denies access when rate limited") {
        val env = Env()
        for
          _ <- env.submissionLimiter.statusFor.succeedsWith(LimitStatus.Banned)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.prepareInitialOtp(authId, conversationRecord, Left(email), 0, versola.oauth.conversation.ProofInput.NoScript)
        yield assertTrue(result == ConversationResult.RenderStep(ConversationStep.AccessDenied))
      },
    ),
    suite("startRegistration")(
      test("enters the flow without creating or reserving an account") {
        val env = Env()
        for
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.startRegistration(authId, registrationConversation, registrationFlow, Left(email))
          registerTimes = env.userService.register.times
        yield assertTrue(
          result == RegistrationEntry.Registering(
            registrationConversation.copy(
              userId = None,
              credential = Some(Left(email)),
              userEmail = None,
              userPhone = None,
              userLogin = None,
              userClaims = None,
              registrationStep = Some(0),
              version = registrationConversation.version + 1,
            ),
          ),
          registerTimes == 0,
        )
      },
      test("stores a pending phone credential and clears existing profile fields") {
        val env = Env()
        val existingPhone = Phone("+12025550000")
        val conversation = registrationConversation.copy(
          userEmail = Some(email),
          userPhone = Some(existingPhone),
          userLogin = Some(Login("old-login")),
          userClaims = Some(Json.Obj("old" -> Json.Str("claim"))),
        )
        for
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.startRegistration(authId, conversation, registrationFlow, Right(phone))
        yield assertTrue(
          result == RegistrationEntry.Registering(
            conversation.copy(
              userId = None,
              credential = Some(Right(phone)),
              userEmail = None,
              userPhone = None,
              userLogin = None,
              userClaims = None,
              registrationStep = Some(0),
              version = conversation.version + 1,
            ),
          ),
        )
      },
      test("returns a write conflict when registration conversation cannot be overwritten") {
        val env = Env()
        for
          _ <- env.conversationRepository.overwrite.succeedsWith(false)
          result <- env.service.startRegistration(authId, registrationConversation, registrationFlow, Left(email))
          registerTimes = env.userService.register.times
        yield assertTrue(
          result == ConversationResult.WriteConflict,
          registerTimes == 0,
        )
      },
    ),
    suite("registerVerifiedUser")(
      test("creates the verified account, grants roles, and updates the conversation") {
        val env = Env()
        val pending = registrationConversation.copy(
          credential = Some(Left(email)),
          registrationStep = Some(1),
        )
        val flagged = Json.Obj("email_verified" -> Json.Bool(true))
        // register returns the account with the claim already set by its own INSERT
        val newUser = UserRecord(userId, Some(email), None, None, flagged, None)
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.register.succeedsWith(newUser)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = false)
        yield assertTrue(
          result == RegistrationEntry.Registering(
            pending.copy(
              userId = Some(userId),
              userEmail = Some(email),
              userClaims = Some(flagged),
              version = pending.version + 1,
            ),
          ),
          env.userService.register.calls.map(_._3) == List(roleIds),
        )
      },
      test(
        "reports the cell that takes the address when the directory refuses a registration made in a cell that takes no users, and writes nothing",
      ) {
        val env = Env()
        val pending = registrationConversation.copy(credential = Some(Left(email)), registrationStep = Some(1))
        val taking = RoutingKey.CellId.parse("kz-2").toOption.get
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.register.failsWith(UserDirectory.CellNotTaking(taking))
          result <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = false)
        yield assertTrue(result == RegistrationEntry.NotTaking(Some(taking)), env.conversationRepository.overwrite.calls.isEmpty)
      },
      test("reports that no cell takes users when the directory says so, and writes nothing") {
        val env = Env()
        val pending = registrationConversation.copy(credential = Some(Left(email)), registrationStep = Some(1))
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.register.failsWith(UserDirectory.NoCellTakesUsers)
          result <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = false)
        yield assertTrue(result == RegistrationEntry.NotTaking(None), env.conversationRepository.overwrite.calls.isEmpty)
      },
      test("an address claimed in another cell before its code was confirmed here is an outcome that names that cell, and writes nothing") {
        val env = Env()
        val pending = registrationConversation.copy(credential = Some(Left(email)), registrationStep = Some(1))
        val elsewhere = RoutingKey.CellId.parse("kz-2").toOption.get
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.register.failsWith(UserService.HomeCellElsewhere(elsewhere))
          _ <- env.userService.registerHanded.failsWith(UserService.HomeCellElsewhere(elsewhere))
          held <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = false)
          handed <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = true)
        yield assertTrue(
          held == RegistrationEntry.HeldElsewhere(elsewhere),
          handed == RegistrationEntry.HeldElsewhere(elsewhere),
          env.conversationRepository.overwrite.calls.isEmpty,
        )
      },
      test("does not take another failure of the registration for a refusal: a directory that is down fails") {
        val env = Env()
        val pending = registrationConversation.copy(credential = Some(Left(email)), registrationStep = Some(1))
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.register.failsWith(RuntimeException("central is down"))
          down <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = false).either
        yield assertTrue(down.isLeft, env.conversationRepository.overwrite.calls.isEmpty)
      },
      test("a directory that does not answer the claim in time refuses the registration as unavailable under directory_timeout, and writes nothing") {
        val env = Env()
        val pending = registrationConversation.copy(credential = Some(Left(email)), registrationStep = Some(1))
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.register.failsWith(UserDirectory.Timeout)
          (result, code) <- logContext.locallyWith(identity)(
            env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = false)
              .zip(logContext.get.map(_.get(versola.util.http.Observability.error).map(_.code))),
          )
        yield assertTrue(
          result == ConversationResult.ServiceUnavailable,
          code.contains("directory_timeout"),
          env.conversationRepository.overwrite.calls.isEmpty,
        )
      },
      test("a handed registration goes through the create-only path, and a refusal of it is reported with nothing written") {
        val env = Env()
        val pending = registrationConversation.copy(credential = Some(Left(email)), registrationStep = Some(1))
        val newUser = UserRecord(userId, Some(email), None, None, Json.Obj(), None)
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.registerHanded.failsWith(UserService.HandedRegistrationRefused("held"))
          refused <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = true)
          _ <- env.userService.registerHanded.succeedsWith(newUser)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          created <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = true)
        yield assertTrue(
          refused == RegistrationEntry.Refused("held"),
          created.isInstanceOf[RegistrationEntry.Registering],
          env.userService.register.calls.isEmpty,
          env.userService.registerHanded.calls.size == 2,
          env.conversationRepository.overwrite.calls.size == 1,
        )
      },
      test("reports a write conflict when the conversation moved on") {
        val env = Env()
        val pending = registrationConversation.copy(registrationStep = Some(1))
        val newUser = UserRecord(userId, Some(email), None, None, Json.Obj(), None)
        for
          _ <- env.configService.get.succeedsWith(registrationClient)
          _ <- env.userService.register.succeedsWith(newUser)
          _ <- env.conversationRepository.overwrite.succeedsWith(false)
          result <- env.service.registerVerifiedUser(authId, pending, registrationFlow, Left(email), handed = false)
        yield assertTrue(result == ConversationResult.WriteConflict)
      },
    ),
    suite("checkOtp")(
      test("returns StepPassed on successful OTP check") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val otpStep = ConversationStep.Otp(None, 1, 0, 0, false, 0, Some(now))
        val record = conversationRecord.copy(credential = Some(Left(email)))

        for
          _ <- TestClock.setTime(now)
          _ <- env.submissionLimiter.acquireAll.succeedsWith(Acquisition.Granted(LimitStatus.Allowed, Nil))
          _ <- env.submissionLimiter.refund.succeedsWith(())
          _ <- env.otpService.checkOtp.succeedsWith(SubmitOtpResult.Success)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.checkOtp(record, otpStep, OtpCode("123456"), authId)
        yield result match
          case ConversationResult.StepPassed(updated) =>
            assertTrue(updated.amr.contains(PassedAuthFactor.otp))
          case _ => assertTrue(false)
      },
      test("records limit and re-renders on OTP failure") {
        val env = Env()
        val otpStep = ConversationStep.Otp(None, 1, 0, 0, false, 0, None)
        val record = conversationRecord.copy(credential = Some(Left(email)))

        for
          _ <- env.submissionLimiter.acquireAll.succeedsWith(Acquisition.Granted(LimitStatus.Allowed, Nil))
          _ <- env.otpService.checkOtp.succeedsWith(SubmitOtpResult.Failure)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.checkOtp(record, otpStep, OtpCode("wrong"), authId)
        yield result match
          case ConversationResult.RenderStep(step: ConversationStep.Otp) =>
            assertTrue(step.timesSubmitted == 1)
          case _ => assertTrue(false)
      },
    ),
    suite("checkPassword")(
      test("returns StepPassed on successful password check") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val passStep = ConversationStep.Password(0, None, 0, false)
        val record = conversationRecord.copy(userId = Some(userId))

        for
          _ <- TestClock.setTime(now)
          _ <- env.submissionLimiter.acquireAll.succeedsWith(Acquisition.Granted(LimitStatus.Allowed, Nil))
          _ <- env.submissionLimiter.refund.succeedsWith(())
          _ <- env.passwordService.verifyPassword.succeedsWith(CheckPassword.Success)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.checkPassword(record, passStep, Password("secret"), authId)
        yield result match
          case ConversationResult.StepPassed(updated) =>
            assertTrue(updated.amr.contains(PassedAuthFactor.password))
          case _ => assertTrue(false)
      },
    ),
    suite("finish")(
      suite("target ACR")(
        test("denies the code when the factors passed do not cover the ACR pursued") {
          val env = Env()
          for
            _ <- TestClock.setTime(acrNow)
            _ <- issueCodeStubs(env, passkeyVocabulary)
            _ <- env.conversationRepository.overwrite.succeedsWith(true)
            result <- env.service.finish(authId, pursuingPasskey.copy(amr = Map(passedFactor(PassedAuthFactor.otp))))
          yield assertTrue(
            result == ConversationResult.RenderStep(ConversationStep.AccessDenied),
            env.authorizationCodeRepository.create.calls.isEmpty,
            env.sessionRepository.create.calls.isEmpty,
          )
        },
        test("denies the code when the ACR is no longer in the vocabulary") {
          val env = Env()
          for
            _ <- TestClock.setTime(acrNow)
            _ <- issueCodeStubs(env, Map.empty)
            _ <- env.conversationRepository.overwrite.succeedsWith(true)
            result <- env.service.finish(authId, pursuingPasskey.copy(amr = Map(passedFactor(PassedAuthFactor.passkey))))
          yield assertTrue(
            result == ConversationResult.RenderStep(ConversationStep.AccessDenied),
            env.authorizationCodeRepository.create.calls.isEmpty,
          )
        },
        test("issues the code, carrying the ACR, once a passkey was passed") {
          val env = Env()
          for
            _ <- TestClock.setTime(acrNow)
            _ <- issueCodeStubs(env, passkeyVocabulary)
            result <- env.service.finish(authId, pursuingPasskey.copy(amr = Map(passedFactor(PassedAuthFactor.passkey))))
          yield assertTrue(
            result.isInstanceOf[ConversationResult.Complete],
            env.authorizationCodeRepository.create.calls.head._2.acr == Some(passkeyAcr),
          )
        },
        test("issues the code for a class the server defines itself, on the factors fixed when the conversation started") {
          val env = Env()
          val sensitive = pursuingPasskey.copy(
            targetAcr = Some(AcrResolutionService.Sensitive),
            targetFactors = Some(List(PassedAuthFactor.password)),
          )
          for
            _ <- TestClock.setTime(acrNow)
            _ <- issueCodeStubs(env, Map.empty)
            result <- env.service.finish(authId, sensitive.copy(amr = Map(passedFactor(PassedAuthFactor.password))))
          yield assertTrue(
            result.isInstanceOf[ConversationResult.Complete],
            env.authorizationCodeRepository.create.calls.head._2.acr == Some(AcrResolutionService.Sensitive),
          )
        },
        test("denies the code for a built-in class when a factor it asks for was not passed") {
          val env = Env()
          val sensitive = pursuingPasskey.copy(
            targetAcr = Some(AcrResolutionService.Sensitive),
            targetFactors = Some(List(PassedAuthFactor.passkey)),
          )
          for
            _ <- TestClock.setTime(acrNow)
            _ <- issueCodeStubs(env, Map.empty)
            _ <- env.conversationRepository.overwrite.succeedsWith(true)
            result <- env.service.finish(authId, sensitive.copy(amr = Map(passedFactor(PassedAuthFactor.otp))))
          yield assertTrue(
            result == ConversationResult.RenderStep(ConversationStep.AccessDenied),
            env.authorizationCodeRepository.create.calls.isEmpty,
          )
        },
        test("denies the code for a built-in class when no factors were fixed, rather than claiming the class") {
          val env = Env()
          val sensitive = pursuingPasskey.copy(targetAcr = Some(AcrResolutionService.Sensitive), targetFactors = None)
          for
            _ <- TestClock.setTime(acrNow)
            _ <- issueCodeStubs(env, Map.empty)
            _ <- env.conversationRepository.overwrite.succeedsWith(true)
            result <- env.service.finish(authId, sensitive.copy(amr = Map(passedFactor(PassedAuthFactor.passkey))))
          yield assertTrue(
            result == ConversationResult.RenderStep(ConversationStep.AccessDenied),
            env.authorizationCodeRepository.create.calls.isEmpty,
          )
        },
        test("counts a factor the flow lists as equivalent") {
          val env = Env()
          val equivalent = AuthFlow.default.copy(equivalents = Map(PassedAuthFactor.password -> Set(PassedAuthFactor.passkey)))
          for
            _ <- TestClock.setTime(acrNow)
            _ <- issueCodeStubs(env, passkeyVocabulary)
            result <- env.service.finish(
              authId,
              pursuingPasskey.copy(authFlow = equivalent, amr = Map(passedFactor(PassedAuthFactor.password))),
            )
          yield assertTrue(result.isInstanceOf[ConversationResult.Complete])
        },
      ),
      test("denies access when the conversation never resolved a user") {
        val env = Env()
        for
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.finish(authId, conversationRecord)
        yield assertTrue(result == ConversationResult.RenderStep(ConversationStep.AccessDenied))
      },
      test("reports a write conflict when the conversation was already claimed") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val record = consentedRecord.copy(userId = Some(userId))
        for
          _ <- TestClock.setTime(now)
          _ <- issueCodeStubs(env)
          _ <- env.conversationRepository.delete.succeedsWith(false)
          result <- env.service.finish(authId, record)
        yield assertTrue(result == ConversationResult.WriteConflict)
      },
      test("migrates the prior session's tokens instead of invalidating it when offline_access is granted") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val priorSessionIdMac = MAC(Array.fill(32)(2.toByte))
        val record = consentedRecord.copy(
          userId = Some(userId),
          priorSessionId = Some(priorSessionIdMac),
          priorSessionUserId = Some(userId),
          scope = consentedRecord.scope + ScopeToken.OfflineAccess,
          grantedScope = Some(consentedRecord.scope + ScopeToken.OfflineAccess),
        )
        for
          _ <- TestClock.setTime(now)
          _ <- issueCodeStubs(env)
          result <- env.service.finish(authId, record)
          sessionCalls = env.sessionRepository.create.calls
        yield assertTrue(
          result.isInstanceOf[ConversationResult.Complete],
          sessionCalls.head._5 == Some(PriorSession.MigrateTokens(priorSessionIdMac, Set.empty, now, None)),
        )
      },
      // Migrating a prior session's tokens renews *their* authentication time and methods, so it is
      // only for the same user signing in again. Another user's login (an account switch) expires the
      // previous user's tokens instead of carrying them onto the new session.
      test("invalidates the prior session rather than migrating its tokens when another user signed in") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val priorSessionIdMac = MAC(Array.fill(32)(2.toByte))
        val otherUser = versola.user.model.UserId(UUID.randomUUID())
        val record = consentedRecord.copy(
          userId = Some(userId),
          priorSessionId = Some(priorSessionIdMac),
          priorSessionUserId = Some(otherUser),
          scope = consentedRecord.scope + ScopeToken.OfflineAccess,
          grantedScope = Some(consentedRecord.scope + ScopeToken.OfflineAccess),
        )
        for
          _ <- TestClock.setTime(now)
          _ <- issueCodeStubs(env)
          result <- env.service.finish(authId, record)
          sessionCalls = env.sessionRepository.create.calls
        yield assertTrue(
          result.isInstanceOf[ConversationResult.Complete],
          invalidatesAsSuperseded(sessionCalls.head._5, priorSessionIdMac),
        )
      },
      test("invalidates the prior session when its user was not recorded") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val priorSessionIdMac = MAC(Array.fill(32)(2.toByte))
        val record = consentedRecord.copy(
          userId = Some(userId),
          priorSessionId = Some(priorSessionIdMac),
          scope = consentedRecord.scope + ScopeToken.OfflineAccess,
          grantedScope = Some(consentedRecord.scope + ScopeToken.OfflineAccess),
        )
        for
          _ <- TestClock.setTime(now)
          _ <- issueCodeStubs(env)
          result <- env.service.finish(authId, record)
          sessionCalls = env.sessionRepository.create.calls
        yield assertTrue(invalidatesAsSuperseded(sessionCalls.head._5, priorSessionIdMac))
      },
      test("completes conversation and creates session/code") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val record = consentedRecord.copy(userId = Some(userId))
        val code = AuthorizationCode.fromString("code")
        val sessionId = SessionId.fromString("session")
        val testPublicSessionId = versola.oauth.session.model.PublicSessionId("public-session")
        val accessToken = AccessToken.fromString("token")
        val mac = MAC(Array.fill(32)(1.toByte))

        for
          _ <- TestClock.setTime(now)
          _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
          _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(sessionId)
          _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(testPublicSessionId)
          _ <- env.securityService.mac.succeedsWith(mac)
          _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
          _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.configService.getSessionIdleTtl.succeedsWith(Some(30.minutes))
          _ <- env.conversationRepository.delete.succeedsWith(true)
          _ <- env.authorizationCodeRepository.create.succeedsWith(())
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
          _ <- env.userAgentRepository.create.succeedsWith(())
          result <- env.service.finish(authId, record)
        yield result match
          case ConversationResult.Complete(uri, _, c, s, _, _, _) =>
            assertTrue(uri == redirectUri) &&
            assertTrue(c == code) &&
            assertTrue(s == sessionId)
          case _ => assertTrue(false)
      },
      test(
        "finish answers service unavailable, for a user leaving or gone, when the session is refused because the move began after the router's check",
      ) {
        val env = Env()
        val record = consentedRecord.copy(userId = Some(userId))
        for
          _ <- issueCodeStubs(env)
          _ <- env.sessionRepository.create.failsWith(DepartureRefusal.Leaving)
          leaving <- env.service.finish(authId, record)
          _ <- env.sessionRepository.create.failsWith(DepartureRefusal.Moved("kz-2"))
          moved <- env.service.finish(authId, record)
        yield assertTrue(leaving == ConversationResult.ServiceUnavailable, moved == ConversationResult.ServiceUnavailable)
      },
      test("the ID token of a hybrid flow reports the claims the conversation carries, verified ones included") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val record = consentedRecord.copy(
          userId = Some(userId),
          scope = Set(ScopeToken.OpenId, ScopeToken("email")),
          grantedScope = Some(Set(ScopeToken.OpenId, ScopeToken("email"))),
          responseType = zio.prelude.NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken),
          userClaims = Some(Json.Obj("email_verified" -> Json.Bool(true))),
        )
        val mac = MAC(Array.fill(32)(1.toByte))

        for
          _ <- TestClock.setTime(now)
          _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(AuthorizationCode.fromString("code"))
          _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(SessionId.fromString("session"))
          _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(versola.oauth.session.model.PublicSessionId("public-session"))
          _ <- env.securityService.mac.succeedsWith(mac)
          _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(AccessToken.fromString("token"))
          _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.configService.getSessionIdleTtl.succeedsWith(Some(30.minutes))
          _ <- env.conversationRepository.delete.succeedsWith(true)
          _ <- env.authorizationCodeRepository.create.succeedsWith(())
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
          _ <- env.userAgentRepository.create.succeedsWith(())
          _ <- env.userInfoService.getUserInfoForIdToken.succeedsWith(versola.oauth.userinfo.model.UserInfoResponse(Map.empty))
          _ <- env.service.finish(authId, record)
        yield assertTrue(
          env.userInfoService.getUserInfoForIdToken.calls.map(_._1.claims.fields.toMap.get("email_verified")) == List(Some(Json.Bool(true))),
        )
      },
      test("creates new session and issues cookie during step-up") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val priorSessionIdMac = MAC(Array.fill(32)(2.toByte))
        val record = consentedRecord.copy(
          userId = Some(userId),
          priorSessionId = Some(priorSessionIdMac),
        )
        val code = AuthorizationCode.fromString("code")
        val sessionId = SessionId.fromString("step-up-session")
        val accessToken = AccessToken.fromString("token")
        val sessionIdMac = MAC(Array.fill(32)(3.toByte))
        val codeMac = MAC(Array.fill(32)(4.toByte))
        val testPublicSessionId = versola.oauth.session.model.PublicSessionId("public-session")

        for
          _ <- TestClock.setTime(now)
          _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
          _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(sessionId)
          _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(testPublicSessionId)
          _ <- env.securityService.mac.returnsZIOOnCall:
            case 1 => ZIO.succeed(sessionIdMac)
            case 2 => ZIO.succeed(codeMac)
          _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
          _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.configService.getSessionIdleTtl.succeedsWith(Some(30.minutes))
          _ <- env.conversationRepository.delete.succeedsWith(true)
          _ <- env.authorizationCodeRepository.create.succeedsWith(())
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
          _ <- env.userAgentRepository.create.succeedsWith(())
          result <- env.service.finish(authId, record)
          createCalls = env.sessionRepository.create.calls
        yield result match
          case ConversationResult.Complete(_, _, _, s, _, _, _) =>
            assertTrue(s == sessionId) &&
            assertTrue(createCalls.nonEmpty) &&
            assertTrue(createCalls.head._1 == sessionIdMac) &&
            assertTrue(invalidatesAsSuperseded(createCalls.head._5, priorSessionIdMac))
          case _ => assertTrue(false)
      },
      test("invalidates prior session and creates new one during re-auth") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val priorSessionIdMac = MAC(Array.fill(32)(2.toByte))
        val record = consentedRecord.copy(
          userId = Some(userId),
          priorSessionId = Some(priorSessionIdMac),
        )
        val code = AuthorizationCode.fromString("code")
        val sessionId = SessionId.fromString("new-session")
        val accessToken = AccessToken.fromString("token")
        val sessionIdMac = MAC(Array.fill(32)(3.toByte))
        val codeMac = MAC(Array.fill(32)(4.toByte))
        val testPublicSessionId = versola.oauth.session.model.PublicSessionId("public-session")

        for
          _ <- TestClock.setTime(now)
          _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
          _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(sessionId)
          _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(testPublicSessionId)
          _ <- env.securityService.mac.returnsZIOOnCall:
            case 1 => ZIO.succeed(sessionIdMac)
            case 2 => ZIO.succeed(codeMac)
          _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
          _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.configService.getSessionIdleTtl.succeedsWith(Some(30.minutes))
          _ <- env.conversationRepository.delete.succeedsWith(true)
          _ <- env.authorizationCodeRepository.create.succeedsWith(())
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
          _ <- env.userAgentRepository.create.succeedsWith(())
          result <- env.service.finish(authId, record)
          createCalls = env.sessionRepository.create.calls
        yield result match
          case ConversationResult.Complete(_, _, _, s, _, _, _) =>
            assertTrue(s == sessionId) &&
            assertTrue(createCalls.nonEmpty) &&
            assertTrue(createCalls.head._1 == sessionIdMac) &&
            assertTrue(invalidatesAsSuperseded(createCalls.head._5, priorSessionIdMac))
          case _ => assertTrue(false)
      },
      test("reuses the cookie's user agent id when the row is still present") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val cookieUserAgentId = UserAgentId(UUID.randomUUID())
        val record = consentedRecord.copy(
          userId = Some(userId),
          userAgent = Some("ua"),
          userAgentCookie = Some(UserAgentCookiePayload(
            cookieUserAgentId,
            UserAgentData(Some("ua"), userId, UserAgentDetails.parse(Some("ua"))),
          )),
        )
        val code = AuthorizationCode.fromString("code")
        val sessionId = SessionId.fromString("session")
        val testPublicSessionId = PublicSessionId("public-session")
        val accessToken = AccessToken.fromString("token")
        val mac = MAC(Array.fill(32)(1.toByte))

        for
          _ <- TestClock.setTime(now)
          _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
          _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(sessionId)
          _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(testPublicSessionId)
          _ <- env.securityService.mac.succeedsWith(mac)
          _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
          _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.configService.getSessionIdleTtl.succeedsWith(Some(30.minutes))
          _ <- env.conversationRepository.delete.succeedsWith(true)
          _ <- env.authorizationCodeRepository.create.succeedsWith(())
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.userAgentRepository.touch.succeedsWith(true)
          result <- env.service.finish(authId, record)
          sessionCalls = env.sessionRepository.create.calls
          createCalls = env.userAgentRepository.create.calls
        yield result match
          case ConversationResult.Complete(_, _, _, _, _, uaId, _) =>
            assertTrue(uaId == cookieUserAgentId) &&
            assertTrue(createCalls.isEmpty) &&
            assertTrue(sessionCalls.head._2.userAgentId == cookieUserAgentId)
          case _ => assertTrue(false)
      },
      test("recreates the user agent row when the cookie points at a swept id") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val cookieUserAgentId = UserAgentId(UUID.randomUUID())
        val freshUserAgentId = UUID.randomUUID()
        val record = consentedRecord.copy(
          userId = Some(userId),
          userAgent = Some("ua"),
          userAgentCookie = Some(UserAgentCookiePayload(
            cookieUserAgentId,
            UserAgentData(Some("ua"), userId, UserAgentDetails.parse(Some("ua"))),
          )),
        )
        val code = AuthorizationCode.fromString("code")
        val sessionId = SessionId.fromString("session")
        val testPublicSessionId = PublicSessionId("public-session")
        val accessToken = AccessToken.fromString("token")
        val mac = MAC(Array.fill(32)(1.toByte))

        for
          _ <- TestClock.setTime(now)
          _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
          _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(sessionId)
          _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(testPublicSessionId)
          _ <- env.securityService.mac.succeedsWith(mac)
          _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
          _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.configService.getSessionIdleTtl.succeedsWith(Some(30.minutes))
          _ <- env.conversationRepository.delete.succeedsWith(true)
          _ <- env.authorizationCodeRepository.create.succeedsWith(())
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.userAgentRepository.touch.succeedsWith(false)
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(freshUserAgentId)
          _ <- env.userAgentRepository.create.succeedsWith(())
          result <- env.service.finish(authId, record)
          sessionCalls = env.sessionRepository.create.calls
          createCalls = env.userAgentRepository.create.calls
        yield result match
          case ConversationResult.Complete(_, _, _, _, _, uaId, _) =>
            assertTrue(uaId == UserAgentId(freshUserAgentId)) &&
            assertTrue(createCalls.map(_._1) == List(UserAgentId(freshUserAgentId))) &&
            assertTrue(sessionCalls.head._2.userAgentId == UserAgentId(freshUserAgentId))
          case _ => assertTrue(false)
      },
    ),
    suite("consent")(
      test("finish renders the consent step when a grant is still needed") {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId))
        for
          _ <- env.configService.get.succeedsWith(consentingClient)
          _ <- env.consentService.decide.succeedsWith(ConsentDecision.Required(requestedScope))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.finish(authId, record)
        yield assertTrue(
          result == ConversationResult.RenderStep(
            ConversationStep.Consent(requestedScope = requestedScope, allowPartial = false),
          ),
        )
      },
      test("finish offers deselectable scopes when the client allows partial grants") {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId))
        for
          _ <- env.configService.get.succeedsWith(partialConsentingClient)
          _ <- env.consentService.decide.succeedsWith(ConsentDecision.Required(requestedScope))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.finish(authId, record)
        yield assertTrue(
          result == ConversationResult.RenderStep(
            ConversationStep.Consent(requestedScope = requestedScope, allowPartial = true),
          ),
        )
      },
      test("finish issues a code without prompting when the decision is satisfied") {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId))
        for
          _ <- env.configService.get.succeedsWith(consentingClient)
          _ <- env.consentService.decide.succeedsWith(ConsentDecision.Satisfied(requestedScope))
          _ <- issueCodeStubs(env)
          result <- env.service.finish(authId, record)
          codeCalls = env.authorizationCodeRepository.create.calls
        yield assertTrue(
          result.isInstanceOf[ConversationResult.Complete],
          codeCalls.head._2.scope == requestedScope,
        )
      },
      test("finish carries the conversation's dpop_jkt onto the issued code") {
        val env = Env()
        val jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
        val record = conversationRecord.copy(userId = Some(userId), dpopJkt = Some(jkt))
        for
          _ <- env.configService.get.succeedsWith(consentingClient)
          _ <- env.consentService.decide.succeedsWith(ConsentDecision.Satisfied(requestedScope))
          _ <- issueCodeStubs(env)
          _ <- env.service.finish(authId, record)
          codeCalls = env.authorizationCodeRepository.create.calls
        yield assertTrue(codeCalls.head._2.dpopJkt == Some(jkt))
      },
      test("finish forwards prompt=consent from the conversation to the decision") {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId), promptConsent = true)
        for
          _ <- env.configService.get.succeedsWith(consentingClient)
          _ <- env.consentService.decide.succeedsWith(ConsentDecision.Required(requestedScope))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.service.finish(authId, record)
          decideCalls = env.consentService.decide.calls
        yield assertTrue(decideCalls.map(_._4) == List(Set(Prompt.consent)))
      },
      test("finish skips the gate once consent has been decided") {
        val env = Env()
        val record = consentedRecord.copy(userId = Some(userId))
        for
          _ <- issueCodeStubs(env)
          result <- env.service.finish(authId, record)
          decideTimes = env.consentService.decide.times
        yield assertTrue(result.isInstanceOf[ConversationResult.Complete], decideTimes == 0)
      },
      test(
        "allowConsent answers service unavailable, and issues no code, when the grant is refused because the user's move began after the router's check",
      ) {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId))
        val step = ConversationStep.Consent(requestedScope = requestedScope, allowPartial = false)
        for
          _ <- env.configService.get.succeedsWith(consentingClient)
          _ = env.consentService.validateSubmission.returnsWith(Right(requestedScope))
          _ <- env.consentService.grant.failsWith(DepartureRefusal.Leaving)
          result <- env.service.allowConsent(authId, record, step, requestedScope)
        yield assertTrue(result == ConversationResult.ServiceUnavailable, env.authorizationCodeRepository.create.calls.isEmpty)
      },
      test("allowConsent stores the grant and issues a code for the granted scope") {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId))
        val step = ConversationStep.Consent(requestedScope = requestedScope, allowPartial = false)
        for
          _ <- env.configService.get.succeedsWith(consentingClient)
          _ = env.consentService.validateSubmission.returnsWith(Right(requestedScope))
          _ <- env.consentService.grant.succeedsWith(())
          _ <- issueCodeStubs(env)
          result <- env.service.allowConsent(authId, record, step, requestedScope)
          grantCalls = env.consentService.grant.calls
          codeCalls = env.authorizationCodeRepository.create.calls
        yield assertTrue(
          result.isInstanceOf[ConversationResult.Complete],
          grantCalls.map(_._3) == List(requestedScope),
          codeCalls.head._2.scope == requestedScope,
        )
      },
      test("allowConsent re-renders the step with invalidGrant on a rejected submission") {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId))
        val step = ConversationStep.Consent(requestedScope = requestedScope, allowPartial = false)
        for
          _ <- env.configService.get.succeedsWith(consentingClient)
          _ = env.consentService.validateSubmission.returnsWith(Left("nope"))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.allowConsent(authId, record, step, Set.empty)
          grantTimes = env.consentService.grant.times
        yield assertTrue(
          result == ConversationResult.RenderStep(step.copy(invalidGrant = true)),
          grantTimes == 0,
        )
      },
      test("allowConsent denies access when the conversation has no user") {
        val env = Env()
        val step = ConversationStep.Consent(requestedScope = requestedScope, allowPartial = false)
        for
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.allowConsent(authId, conversationRecord, step, requestedScope)
          grantTimes = env.consentService.grant.times
        yield assertTrue(
          result == ConversationResult.RenderStep(ConversationStep.AccessDenied),
          grantTimes == 0,
        )
      },
      test("allowConsent carries a narrowed grant into the code") {
        val env = Env()
        val narrowed = Set(ScopeToken.OpenId)
        val widerScope = Set(ScopeToken.OpenId, ScopeToken("profile"))
        val record = conversationRecord.copy(userId = Some(userId), scope = widerScope)
        val step = ConversationStep.Consent(requestedScope = widerScope, allowPartial = true)
        for
          _ <- env.configService.get.succeedsWith(partialConsentingClient)
          _ = env.consentService.validateSubmission.returnsWith(Right(narrowed))
          _ <- env.consentService.grant.succeedsWith(())
          _ <- issueCodeStubs(env)
          _ <- env.service.allowConsent(authId, record, step, narrowed)
          codeCalls = env.authorizationCodeRepository.create.calls
        yield assertTrue(
          // The code must carry the narrowed grant, not the wider requested scope.
          codeCalls.head._2.scope == narrowed,
        )
      },
    ),
    suite("checkLoginPassword")(
      test("authenticates login+password and returns StepPassed") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")

        for
          _ <- TestClock.setTime(now)
          _ <- env.submissionLimiter.acquireAll.succeedsWith(Acquisition.Granted(LimitStatus.Allowed, Nil))
          _ <- env.submissionLimiter.refund.succeedsWith(())
          _ <- env.passwordService.verifyPassword.succeedsWith(CheckPassword.Success)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.checkLoginPassword(authId, conversationRecord, Login("testuser"), Password("secret"), Some(userRecord))
        yield result match
          case ConversationResult.StepPassed(updated) =>
            assertTrue(updated.userId.contains(userId)) &&
            assertTrue(updated.amr.contains(PassedAuthFactor.password))
          case _ => assertTrue(false)
      },
    ),
    suite("offerPasskeyEnroll")(
      test("starts registration if user has no passkeys") {
        val env = Env()
        val record = conversationRecord.copy(userId = Some(userId))
        val passkeySettings = PasskeySettings("rpId", "rpName", List("origin"), "required")
        val ceremony = versola.oauth.challenge.passkey.PasskeyCeremony("request", "options")

        for
          _ <- env.configService.getPasskeySettings.succeedsWith(Some(passkeySettings))
          _ <- env.passkeyRepository.listByUser.succeedsWith(Vector.empty)
          _ <- env.webAuthnService.startRegistration.succeedsWith(ceremony)
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          result <- env.service.offerPasskeyEnroll(authId, record)
        yield result match
          case ConversationResult.RenderStep(ConversationStep.PasskeyEnroll(req, opt, _)) =>
            assertTrue(req == "request") && assertTrue(opt == "options")
          case _ => assertTrue(false)
      },
      test("skips enrollment if user already has passkeys") {
        val env = Env()
        val record = consentedRecord.copy(userId = Some(userId))
        val passkeySettings = PasskeySettings("rpId", "rpName", List("origin"), "required")
        val code = AuthorizationCode.fromString("code")
        val sessionId = SessionId.fromString("session")
        val testPublicSessionId = versola.oauth.session.model.PublicSessionId("public-session")
        val accessToken = AccessToken.fromString("token")
        val mac = MAC(Array.fill(32)(1.toByte))

        for
          _ <- env.configService.getPasskeySettings.succeedsWith(Some(passkeySettings))
          _ <- env.passkeyRepository.listByUser.succeedsWith(Vector(PasskeyRecord(
            id = CredentialId(Array.fill(16)(1.toByte)),
            userId = userId,
            publicKey = Array.empty,
            signatureCounter = 0L,
            deviceType = CredentialDeviceType.SingleDevice,
            backedUp = false,
            backupEligible = false,
            transports = Nil,
            attestationObject = None,
            clientDataJson = None,
            aaguid = None,
            name = None,
            lastUsedAt = None,
            createdAt = Instant.now(),
            updatedAt = Instant.now(),
          )))
          _ <- env.authPropertyGenerator.nextAuthorizationCode.succeedsWith(code)
          _ <- env.authPropertyGenerator.nextSessionId.succeedsWith(sessionId)
          _ <- env.authPropertyGenerator.nextPublicSessionId.succeedsWith(testPublicSessionId)
          _ <- env.securityService.mac.succeedsWith(mac)
          _ <- env.authPropertyGenerator.nextAccessToken.succeedsWith(accessToken)
          _ <- env.authPropertyGenerator.nextRefreshTokenFamilyId.succeedsWith(RefreshTokenFamilyId("family-1"))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.configService.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configService.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configService.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.configService.getSessionIdleTtl.succeedsWith(None)
          _ <- env.conversationRepository.delete.succeedsWith(true)
          _ <- env.authorizationCodeRepository.create.succeedsWith(())
          _ <- env.sessionRepository.create.succeedsWith(())
          _ <- env.secureRandom.nextUUIDv7.succeedsWith(UUID.randomUUID())
          _ <- env.userAgentRepository.create.succeedsWith(())
          result <- env.service.offerPasskeyEnroll(authId, record)
        yield assertTrue(result.isInstanceOf[ConversationResult.Complete])
      },
    ),
    suite("audit log (login.completed)")(
      test("a completed sign-in records login.completed with the kind, the conversation and the methods, and names the session created") {
        val env = Env()
        for
          _ <- issueCodeStubs(env)
          result <- env.service.finish(authId, consentedRecord.copy(userId = Some(userId)))
          drafts <- env.audit.recorded
        yield assertTrue(
          result.isInstanceOf[ConversationResult.Complete],
          drafts.map(d => (d.kind, d.outcome)) == List((AuthAuditKinds.LoginCompleted, AuditOutcome.success)),
          drafts.head.userId == Some(userId.asInstanceOf[UUID]),
          drafts.head.details == AuthAuditDetails.LoginCompleted(
            kind = "login",
            conversationId = authId.toString,
            acr = None,
            amr = Nil,
            priorSession = false,
          ),
        )
      },
      test("a sign-in that replaced a session is recorded as a re-authentication") {
        val env = Env()
        for
          _ <- issueCodeStubs(env)
          _ <- env.service.finish(authId, consentedRecord.copy(userId = Some(userId), priorSessionId = Some(MAC(Array.fill(32)(2.toByte)))))
          drafts <- env.audit.recorded
          details = drafts.map(_.details).collect { case d: AuthAuditDetails.LoginCompleted => d }
        yield assertTrue(details.map(d => (d.kind, d.priorSession)) == List(("reauth", true)))
      },
      test("no login.completed is recorded when the conversation was already claimed or the ACR was not satisfied") {
        val claimed = Env()
        val unsatisfied = Env()
        for
          _ <- issueCodeStubs(claimed)
          _ <- claimed.conversationRepository.delete.succeedsWith(false)
          _ <- claimed.service.finish(authId, consentedRecord.copy(userId = Some(userId)))
          _ <- issueCodeStubs(unsatisfied, passkeyVocabulary)
          _ <- unsatisfied.conversationRepository.overwrite.succeedsWith(true)
          _ <- unsatisfied.service.finish(authId, pursuingPasskey)
          a <- claimed.audit.recorded
          b <- unsatisfied.audit.recorded
        yield assertTrue(a.isEmpty, b.isEmpty)
      },
      test("a full audit queue does not undo the sign-in: the session is created and the code is issued") {
        val env = Env()
        val refusing = new ConversationService.Impl(
          env.otpService,
          env.passwordService,
          env.conversationRepository,
          env.userRepository,
          env.authorizationCodeRepository,
          env.sessionRepository,
          env.authPropertyGenerator,
          env.securityService,
          env.userInfoService,
          TestEnvConfig.coreConfig,
          env.submissionLimiter,
          env.webAuthnService,
          env.passkeyRepository,
          env.configService,
          env.acrResolver,
          env.userAgentRepository,
          env.secureRandom,
          env.userService,
          env.consentService,
          versola.antifraud.AntifraudEvents.noop,
          versola.antifraud.ChallengeVerifier.off,
          stub[CodeAlternativeService],
          CapturingAuditEvents.shared(unavailable = true),
        )
        for
          _ <- issueCodeStubs(env)
          result <- refusing.finish(authId, consentedRecord.copy(userId = Some(userId))).either
        yield assertTrue(result.exists(_.isInstanceOf[ConversationResult.Complete]), env.sessionRepository.create.calls.size == 1)
      },
    ),
  )
