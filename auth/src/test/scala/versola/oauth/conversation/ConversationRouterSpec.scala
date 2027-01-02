package versola.oauth.conversation

import versola.audit.{AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.TestEnvConfig
import versola.auth.model.{OtpCode, PasskeyName, Password}
import versola.oauth.authorize.AcrResolutionService
import versola.oauth.challenge.passkey.WebAuthnService
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{
  Acr,
  ApplicationType,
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
  PasskeyAuthFlow,
  PasskeySettings,
  PhoneRegion,
  PrimaryAuthFlow,
  PrimaryCredential,
  RegistrationCredential,
  RegistrationFlow,
  RegistrationStep,
  ScopeToken,
  TenantId,
}
import versola.oauth.conversation.CodeAlternativeFixtures as Alt
import versola.oauth.conversation.model.{AuthId, ConversationRecord, ConversationStep, Error}
import versola.oauth.handoff.CellHandoff
import versola.oauth.model.{AuthorizationCode, CodeChallenge, CodeChallengeMethod, State, UserAgentData}
import versola.oauth.session.model.{PublicSessionId, SessionId, SupersededSession, UserAgentDetails, UserAgentId}
import versola.role.model.RoleId
import versola.user.model.{Login, UserId, UserRecord}
import versola.user.move.{DepartureRefusal, RecordingDepartures, UserDepartures}
import versola.user.{UserDirectory, UserRepository}
import versola.util.MAC
import versola.util.audit.AuditOutcome
import versola.util.http.Observability
import versola.util.{CoreConfig, Email, Phone, RoutingKey, SecureRandom, UnitSpecBase}
import zio.http.URL
import zio.json.ast.Json
import zio.logging.logContext
import zio.prelude.NonEmptyList
import zio.test.*
import zio.{Exit, ZIO, durationInt}

import java.time.Instant
import java.util.UUID

object ConversationRouterSpec extends UnitSpecBase:

  val authId = AuthId(UUID.randomUUID())
  val testUserAgentId = UserAgentId(UUID.randomUUID())
  val testUserId = UserId(UUID.randomUUID())
  val email = Email("test@example.com")
  val phone = Phone("+1234567890")

  /** A region that takes `phone` and lets it register. */
  val otpCode = OtpCode("123456")

  val clientId = ClientId("test-client")
  val redirectUri = URL.decode("https://example.com/callback").toOption.get
  val scope = Set(ScopeToken("openid"), ScopeToken("profile"))
  val codeChallenge = CodeChallenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
  val codeChallengeMethod = CodeChallengeMethod.S256

  val otp = ConversationStep.Otp(
    real = Some(ConversationStep.Otp.Real(otpCode)),
    timesRequested = 1,
    timesSubmitted = 0,
    factorIndex = 0,
    rateLimitExceeded = false,
    lockedSeconds = 0,
    lastSentAt = None,
  )

  val conversationResult = ConversationResult.RenderStep(otp)

  val otpAuthFlow = AuthFlow(
    primary = PrimaryAuthFlow(
      credentials = List(PrimaryCredential.phone),
      inlinePassword = false,
      factors = List(AuthFactor(`type` = AuthFactorType.otp, required = true)),
    ),
    passkey = None,
    equivalents = Map.empty,
    otpType = OtpType.sms,
  )

  val initialRecord = ConversationRecord(
    clientId = clientId,
    redirectUri = redirectUri,
    scope = scope,
    codeChallenge = Some(codeChallenge),
    codeChallengeMethod = Some(codeChallengeMethod),
    state = Some(State("test-state")),
    userId = None,
    credential = None,
    step = ConversationStep.Credential(
      List(PrimaryCredential.phone),
      inlinePassword = false,
      passkey = false,
      registration = false,
      passkeyRequest = None,
      passkeyFailed = false,
      loginFailed = false,
    ),
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    responseType = zio.prelude.NonEmptySet(versola.oauth.authorize.model.ResponseTypeEntry.Code),
    responseMode = versola.oauth.authorize.model.ResponseMode.Query,
    userEmail = None,
    userPhone = None,
    userLogin = None,
    userClaims = None,
    authFlow = otpAuthFlow,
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

  val otpRecord = ConversationRecord(
    clientId = clientId,
    redirectUri = redirectUri,
    scope = scope,
    codeChallenge = Some(codeChallenge),
    codeChallengeMethod = Some(codeChallengeMethod),
    state = Some(State("test-state")),
    userId = None,
    credential = Some(Left(email)),
    step = otp,
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    responseType = zio.prelude.NonEmptySet(versola.oauth.authorize.model.ResponseTypeEntry.Code),
    responseMode = versola.oauth.authorize.model.ResponseMode.Query,
    userEmail = None,
    userPhone = None,
    userLogin = None,
    userClaims = None,
    authFlow = otpAuthFlow,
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

  val login = Login("testuser")
  val password = Password("password123")

  val loginFlow = AuthFlow(
    primary = PrimaryAuthFlow(
      credentials = List(PrimaryCredential.login),
      inlinePassword = true,
      factors = List.empty,
    ),
    passkey = None,
    equivalents = Map.empty,
    otpType = OtpType.sms,
  )

  val loginRecord = initialRecord.copy(authFlow = loginFlow)

  val roleId = RoleId("user")

  val passkeySettings = PasskeySettings(
    rpId = "localhost",
    rpName = "Versola",
    origins = List("http://localhost:3000"),
    userVerification = "preferred",
  )

  /** A conversation for a client that offers registration alongside sign-in. */
  val registrationRecord = initialRecord.copy(
    registrationFlow = Some(RegistrationFlow(RegistrationCredential.phone, List(RegistrationStep.Otp(), RegistrationStep.SetPassword()), Set(roleId))),
  )

  /** A conversation on the credential card that takes an email address. */
  val emailOtpRecord = initialRecord.copy(
    step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
    authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)), otpType = OtpType.email),
  )

  /** What the tenant's policy gives an unknown phone number: the one-time code, then the default roles. */
  val tenantRegistrationFlow = RegistrationFlow(RegistrationCredential.phone, List(RegistrationStep.Otp()), Set(roleId))

  class Env(config: CoreConfig = TestEnvConfig.coreConfig, departures: UserDepartures = UserDepartures.none):
    val conversationRepository = stub[ConversationRepository]
    val otpConversationService = stub[ConversationService]
    val configService = stub[OAuthConfigurationService]
    // Registration is the tenant's decision; a test about it says what the tenant decided.
    configService.registrationFor.returnsWith(ZIO.succeed(None))
    val secureRandom = stub[SecureRandom]
    val userRepository = stub[UserRepository]
    // A login and password is resolved to its user for the departure check before the credential is checked; a case that has a user says so.
    userRepository.findByLogin.returnsWith(ZIO.none)
    val audit = CapturingAuditEvents.shared()
    val directory = stub[UserDirectory]
    val webAuthnService = stub[WebAuthnService]
    val router = ConversationRouter.Impl(
      conversationRepository,
      otpConversationService,
      configService,
      secureRandom,
      userRepository,
      audit,
      directory,
      config,
      webAuthnService,
      departures,
    )

  private val passkeyOnlyAcr = Acr("passkey-level")
  private val poFlow = otpAuthFlow.copy(passkey = Some(PasskeyAuthFlow(Nil)))
  private val poStep = ConversationStep.Credential(List(PrimaryCredential.phone), false, true, passkeyOnly = true)
  private val poRecord = initialRecord.copy(
    step = poStep,
    authFlow = poFlow,
    targetAcr = Some(passkeyOnlyAcr),
    userId = Some(testUserId),
    userPhone = Some(phone),
  )
  private val poVocabulary = Map(passkeyOnlyAcr -> NonEmptyList(PassedAuthFactor.passkey))
  private val poDenied = ConversationResult.RenderStep(ConversationStep.AccessDenied)

  private val otherCell = RoutingKey.CellId.parse("kz-2").toOption.get
  private val heldUser = UserRecord(testUserId, None, None, Some(login), Json.Obj(), None)
  private val loginSubmission = LoginPasswordSubmission(login, password, "test-csrf")
  private val assertion = PasskeyAssertionSubmission("""{"response":"x"}""", "test-csrf")
  private val pendingRequest = """{"challenge":"c"}"""
  private val passkeyFlow = loginFlow.copy(passkey = Some(PasskeyAuthFlow(Nil)))
  private val passkeyCard = loginRecord.step.asInstanceOf[ConversationStep.Credential].copy(passkey = true)
  private val passkeyRecord = loginRecord.copy(authFlow = passkeyFlow, step = passkeyCard.copy(passkeyRequest = Some(pendingRequest)))
  private val checked = ConversationResult.RenderStep(loginRecord.step)

  /** The call that ends the superseded session runs in a fiber of its own, after the answer: waits until it has been made. */
  private def awaitSuperseded(env: Env) =
    ZIO.yieldNow.repeatUntilZIO(_ => ZIO.succeed(env.directory.sessionSuperseded.calls.nonEmpty))

  /** A sign-in that reaches a cell which may not hold its user (versolauth/versola#1048). */
  val handedSubmissionSuite = suite("a submission that names its user")(
    suite("a login and password")(
      test("held by this cell is checked here without asking central") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(Some(heldUser))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(
          result == checked,
          env.directory.homeOfLogin.calls.isEmpty,
          env.otpConversationService.checkLoginPassword.calls.size == 1,
        )
      },
      test(
        "held by this cell is read by login once: the same record answers where the user is, whether it is leaving, and who the password is checked for",
      ) {
        for
          departures <- RecordingDepartures.make(Map.empty, None)
          env = Env(TestEnvConfig.cellCoreConfig, departures)
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(Some(heldUser))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(
          result == checked,
          env.userRepository.findByLogin.calls == List(login),
          env.otpConversationService.checkLoginPassword.calls.map(_._5) == List(Some(heldUser)),
        )
      },
      test(
        "not held, with central naming another cell, is sent there: the password is not checked, and the conversation is left to be ended once it is sealed",
      ) {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(None)
          _ <- env.directory.homeOfLogin.succeedsWith(Some(otherCell))
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(
          result == ConversationResult.Handoff(otherCell, ConversationResult.Handoff.Submission(None)),
          env.directory.homeOfLogin.calls == List(login),
          // kept by the controller, once the seal is made
          env.conversationRepository.delete.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
          env.otpConversationService.checkLoginPassword.calls.isEmpty,
        )
      },
      test("keep writes the conversation as it is, which moves its version on, and says whether this request was the one that wrote") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          first <- env.router.keep(authId, loginRecord)
          // another request wrote first: the stored version is no longer the one this request read
          _ <- env.conversationRepository.overwrite.succeedsWith(false)
          second <- env.router.keep(authId, loginRecord)
        yield assertTrue(
          first,
          !second,
          env.conversationRepository.overwrite.calls == List((authId, loginRecord), (authId, loginRecord)),
          // the conversation is not deleted: the browser keeps its way back
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      test("end deletes the conversation at the version it was read at, and says whether this request was the one that ended it") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.conversationRepository.delete.succeedsWith(true)
          first <- env.router.end(authId, loginRecord)
          _ <- env.conversationRepository.delete.succeedsWith(false)
          second <- env.router.end(authId, loginRecord)
        yield assertTrue(
          first,
          !second,
          env.conversationRepository.delete.calls == List((authId, loginRecord.version), (authId, loginRecord.version)),
        )
      },
      test("not held, with central naming this cell, is checked here") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(None)
          _ <- env.directory.homeOfLogin.succeedsWith(Some(TestEnvConfig.cellId))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(
          result == checked,
          env.otpConversationService.checkLoginPassword.calls.size == 1,
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      test("not held, with central naming no cell, is checked here") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(None)
          _ <- env.directory.homeOfLogin.succeedsWith(None)
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(result == checked, env.otpConversationService.checkLoginPassword.calls.size == 1)
      },
      test("not held, with central not answering, is refused as service unavailable and the password is not checked") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(None)
          _ <- env.directory.homeOfLogin.failsWith(RuntimeException("central is down"))
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(
          result == ConversationResult.ServiceUnavailable,
          env.otpConversationService.checkLoginPassword.calls.isEmpty,
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      test("is checked here by an auth that is not a cell, which asks nobody") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(
          result == checked,
          // the one read of the user, handed on to the password check: it asks neither central nor the departures
          env.userRepository.findByLogin.calls == List(login),
          env.directory.homeOfLogin.calls.isEmpty,
        )
      },
    ),
    suite("a passkey with no address typed")(
      test("of a user this cell does not hold, with central naming another cell, is sent there with the request it answers") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          _ <- env.userRepository.find.succeedsWith(None)
          _ <- env.directory.homeOfUser.succeedsWith(Some(otherCell))
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.Handoff(otherCell, ConversationResult.Handoff.Submission(Some(pendingRequest))),
          env.directory.homeOfUser.calls == List(testUserId),
          env.conversationRepository.delete.calls.isEmpty,
          env.otpConversationService.finishPasskeyAssertion.calls.isEmpty,
        )
      },
      test("of a user this cell holds is finished here without asking central") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          _ <- env.userRepository.find.succeedsWith(Some(heldUser))
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.BadRequest,
          env.directory.homeOfUser.calls.isEmpty,
          env.otpConversationService.finishPasskeyAssertion.calls.size == 1,
        )
      },
      test("of a user central names this cell for, or no cell for, is finished here") {
        def run(home: Option[RoutingKey.CellId]) =
          val env = Env(TestEnvConfig.cellCoreConfig)
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
            _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
            _ <- env.userRepository.find.succeedsWith(None)
            _ <- env.directory.homeOfUser.succeedsWith(home)
            _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(ConversationResult.BadRequest)
            (result, _) <- env.router.submit(authId, assertion, None, None)
          yield (result, env.otpConversationService.finishPasskeyAssertion.times)
        for
          own <- run(Some(TestEnvConfig.cellId))
          none <- run(None)
        yield assertTrue(own == (ConversationResult.BadRequest, 1), none == (ConversationResult.BadRequest, 1))
      },
      test("of a user not held, with central not answering, is refused as service unavailable") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          _ <- env.userRepository.find.succeedsWith(None)
          _ <- env.directory.homeOfUser.failsWith(RuntimeException("central is down"))
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(result == ConversationResult.ServiceUnavailable, env.otpConversationService.finishPasskeyAssertion.calls.isEmpty)
      },
      test("that names no user is finished here") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(None)
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.BadRequest,
          env.userRepository.find.calls.isEmpty,
          env.directory.homeOfUser.calls.isEmpty,
          env.otpConversationService.finishPasskeyAssertion.calls.size == 1,
        )
      },
      test("with no request pending is finished here and names nobody to central") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val noRequest = passkeyRecord.copy(step = passkeyCard.copy(passkeyRequest = None))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(noRequest))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(None)
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.BadRequest,
          // the user the response names is read once, for the departure check before the assertion is finished (and asked of nobody else)
          env.webAuthnService.userFromResponse.calls.size == 1,
          env.directory.homeOfUser.calls.isEmpty,
          env.otpConversationService.finishPasskeyAssertion.calls.size == 1,
        )
      },
      test("is finished here by an auth that is not a cell, which asks nobody") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.BadRequest,
          env.userRepository.find.calls.isEmpty,
          env.directory.homeOfUser.calls.isEmpty,
        )
      },
    ),
    suite("submitHanded")(
      test("fail with ConversationExpired when the conversation does not exist") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(None)
          exit <- env.router.submitHanded(authId, loginSubmission, None, None, None).exit
        yield assertTrue(exit == Exit.fail(Error.ConversationExpired))
      },
      test("dispatch a login and password without comparing the CSRF token, and never send it on") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submitHanded(authId, LoginPasswordSubmission(login, password, "the-first-cells-csrf"), None, None, None)
        yield assertTrue(
          result == checked,
          env.otpConversationService.checkLoginPassword.calls.size == 1,
          // the one read is the departure check (the user is resolved before the password is checked), not a question of who holds the
          // user: a handed sign-in is answered here whatever central would say, so central is not asked
          env.userRepository.findByLogin.calls == List(login),
          env.directory.homeOfLogin.calls.isEmpty,
        )
      },
      test("write the handed passkey request into the card before the assertion is finished here") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val fresh = loginRecord.copy(authFlow = passkeyFlow, step = passkeyCard, version = 4)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(fresh))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submitHanded(authId, assertion, Some(pendingRequest), None, None)
          finished = env.otpConversationService.finishPasskeyAssertion.calls.map(_._2)
        yield assertTrue(
          result == ConversationResult.BadRequest,
          finished.map(_.step) == List(passkeyCard.copy(passkeyRequest = Some(pendingRequest))),
          finished.map(_.version) == List(5L),
          env.conversationRepository.overwrite.calls.size == 1,
          env.directory.homeOfUser.calls.isEmpty,
          env.userRepository.find.calls.isEmpty,
        )
      },
      test("answer BadRequest to a passkey request handed to a card that takes no passkey") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          (result, _) <- env.router.submitHanded(authId, assertion, Some(pendingRequest), None, None)
        yield assertTrue(
          result == ConversationResult.BadRequest,
          env.conversationRepository.overwrite.calls.isEmpty,
          env.otpConversationService.finishPasskeyAssertion.calls.isEmpty,
        )
      },
    ),
  )

  private val superseded = SupersededSession(userId = testUserId, sessionId = PublicSessionId("kz-1.first-cells-session"))
  private val supersedingRecord =
    loginRecord.copy(supersededSessionId = Some(superseded.sessionId), supersededSessionUserId = Some(superseded.userId))

  private val finished = ConversationResult.Complete(
    redirectUri,
    Some(State("test-state")),
    AuthorizationCode(Array.fill(32)(1.toByte)),
    SessionId(Array.fill(32)(2.toByte)),
    None,
    testUserAgentId,
    UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
  )

  /** versolauth/versola#1048: the session a handed sign-in replaces is ended when the sign-in finishes. */
  val supersededSessionSuite = suite("the session a handed sign-in replaces")(
    suite("supersedes")(
      test("writes both the session and its user on the conversation with one overwrite") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val read = loginRecord.copy(version = 3)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(read))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.router.supersedes(authId, superseded)
        yield assertTrue(
          env.conversationRepository.overwrite.calls == List(
            (authId, read.copy(supersededSessionId = Some(superseded.sessionId), supersededSessionUserId = Some(superseded.userId))),
          ),
        )
      },
      test("does nothing for a conversation that is not there") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(None)
          _ <- env.router.supersedes(authId, superseded)
        yield assertTrue(env.conversationRepository.overwrite.calls.isEmpty)
      },
      test("is done even when the conversation changed under it and the write was not made") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.conversationRepository.overwrite.succeedsWith(false)
          exit <- env.router.supersedes(authId, superseded).exit
        yield assertTrue(exit.isSuccess, env.directory.sessionSuperseded.calls.isEmpty)
      },
    ),
    suite("submit")(
      test("ends the superseded session once, through the directory, when the sign-in completes") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          _ <- env.directory.sessionSuperseded.succeedsWith(())
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
          _ <- awaitSuperseded(env)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls == List(superseded))
      },
      test("does not end it when the step is not complete") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(result == checked, env.directory.sessionSuperseded.calls.isEmpty)
      },
      test("does not end it when the sign-in is refused") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(result == ConversationResult.BadRequest, env.directory.sessionSuperseded.calls.isEmpty)
      },
      test("asks nobody when the conversation has no superseded session") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls.isEmpty)
      },
      test("asks nobody when the conversation has a superseded session id but no user for it") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord.copy(supersededSessionUserId = None)))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls.isEmpty)
      },
      test("does not wait for the directory to end the session: a central that never answers delays nothing") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          _ = env.directory.sessionSuperseded.returnsWith(ZIO.never)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
          _ <- awaitSuperseded(env)
          // the answer is back, and the clock may run on without the call ever coming back
          _ <- TestClock.adjust(1.hour)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls == List(superseded))
      },
      test("leaves the result complete when the directory fails to end the session") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          _ <- env.directory.sessionSuperseded.failsWith(RuntimeException("central is down"))
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
          _ <- awaitSuperseded(env)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls == List(superseded))
      },
    ),
    suite("submitHanded")(
      test("ends the superseded session once, through the directory, when the sign-in completes") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          _ <- env.directory.sessionSuperseded.succeedsWith(())
          (result, _) <- env.router.submitHanded(authId, loginSubmission, None, None, None)
          _ <- awaitSuperseded(env)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls == List(superseded))
      },
      test("does not end it when the step is not complete") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submitHanded(authId, loginSubmission, None, None, None)
        yield assertTrue(result == checked, env.directory.sessionSuperseded.calls.isEmpty)
      },
      test("asks nobody when the conversation has no superseded session") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          (result, _) <- env.router.submitHanded(authId, loginSubmission, None, None, None)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls.isEmpty)
      },
      test("does not wait for the directory to end the session: a central that never answers delays nothing") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          _ = env.directory.sessionSuperseded.returnsWith(ZIO.never)
          (result, _) <- env.router.submitHanded(authId, loginSubmission, None, None, None)
          _ <- awaitSuperseded(env)
          // the answer is back, and the clock may run on without the call ever coming back
          _ <- TestClock.adjust(1.hour)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls == List(superseded))
      },
      test("leaves the result complete when the directory fails to end the session") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(supersedingRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(finished)
          _ <- env.directory.sessionSuperseded.failsWith(RuntimeException("central is down"))
          (result, _) <- env.router.submitHanded(authId, loginSubmission, None, None, None)
          _ <- awaitSuperseded(env)
        yield assertTrue(result == finished, env.directory.sessionSuperseded.calls == List(superseded))
      },
    ),
  )

  /** versolauth/versola#1051: a user who is leaving this cell is not signed in, at whatever step the sign-in names them; and a sign-in
    * of anybody else costs no read. */
  val leavingSuite = suite("a user who is leaving")(
    test("a step of a conversation that knows its user is the step's service unavailable, and no service is asked") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord.copy(userId = Some(testUserId))))
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(
          result == ConversationResult.ServiceUnavailable,
          env.otpConversationService.checkLoginPassword.calls.isEmpty,
          env.otpConversationService.accessDenied.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
        )
    },
    test("the same step of a user who is not leaving is answered as before") {
      RecordingDepartures.make(Map.empty, None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord.copy(userId = Some(testUserId))))
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
          asked <- departures.asked
        yield assertTrue(result == ConversationResult.BadRequest, asked == List(s"user:$testUserId"))
    },
    test("a form of another conversation, the older tab's after a newer one took the cookie, is the expired conversation: nothing is dispatched") {
      val env = Env(TestEnvConfig.cellCoreConfig)
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
        exit <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "the-older-tabs-csrf"), None, None).exit
      yield assertTrue(
        exit == Exit.fail(Error.ConversationExpired),
        env.userRepository.findByCredential.calls.isEmpty,
        env.conversationRepository.overwrite.calls.isEmpty,
      )
    },
    test("an address that is a leaving user's is the step's service unavailable: the sign-in is not handed on and no code is sent") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(TestEnvConfig.cellCoreConfig, departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(Some(heldUser.copy(email = Some(email))))
          (result, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
        yield assertTrue(
          result == ConversationResult.ServiceUnavailable,
          env.directory.homeOfAddress.calls.isEmpty,
          env.otpConversationService.prepareInitialOtp.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
        )
    },
    test("a login and password of a leaving user is refused before the password is looked at, and a wrong password is answered as a right one") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(TestEnvConfig.cellCoreConfig, departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(Some(heldUser.copy(id = testUserId)))
          (right, _) <- env.router.submit(authId, loginSubmission, None, None)
          (wrong, _) <- env.router.submit(authId, LoginPasswordSubmission(login, Password("another-password"), "test-csrf"), None, None)
        yield assertTrue(
          right == ConversationResult.ServiceUnavailable,
          wrong == right,
          env.otpConversationService.checkLoginPassword.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
        )
    },
    test("a login and password of a user who is served is checked as before, after the one departure read by user id") {
      RecordingDepartures.make(Map.empty, None).flatMap: departures =>
        val env = Env(TestEnvConfig.cellCoreConfig, departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(Some(heldUser.copy(id = testUserId)))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(checked)
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
          asked <- departures.asked
        yield assertTrue(result == checked, asked == List(s"user:$testUserId"), env.otpConversationService.checkLoginPassword.calls.size == 1)
    },
    test("a passkey assertion handed here for a leaving user is refused before the credential is looked at, so its counter is not written") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(TestEnvConfig.cellCoreConfig, departures)
        val fresh = loginRecord.copy(authFlow = passkeyFlow, step = passkeyCard, version = 4)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(fresh))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          (result, _) <- env.router.submitHanded(authId, assertion, Some(pendingRequest), None, None)
        yield assertTrue(result == ConversationResult.ServiceUnavailable, env.otpConversationService.finishPasskeyAssertion.calls.isEmpty)
    },
    test("an address no one here holds costs no departure read") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(ConversationResult.RenderStep(emailOtpRecord.step))
          (result, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
          asked <- departures.asked
        yield assertTrue(result != ConversationResult.ServiceUnavailable, asked.isEmpty)
    },
    test("a login and password that identify a leaving user are not carried on, though the password was right") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(Some(heldUser))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(
            ConversationResult.StepPassed(loginRecord.copy(userId = Some(testUserId))),
          )
          (result, _) <- env.router.submit(authId, loginSubmission, None, None)
        yield assertTrue(result == ConversationResult.ServiceUnavailable)
    },
    test("a passkey of a leaving user is not used: the assertion is not finished, so its counter is not written") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.ServiceUnavailable,
          env.otpConversationService.finishPasskeyAssertion.calls.isEmpty,
          env.userRepository.find.calls.isEmpty,
        )
    },
    test(
      "a passkey assertion that signs a leaving user in is not carried to the client: no code goes with the redirect (the response names nobody, so the verified user is checked after)",
    ) {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord.copy(authFlow = passkeyFlow, step = passkeyCard)))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(None)
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(finished)
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(result == ConversationResult.ServiceUnavailable)
    },
    test(
      "a passkey with no address typed and no request pending, of a leaving user the response names, is refused before the assertion is finished: nothing is written",
    ) {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord.copy(authFlow = passkeyFlow, step = passkeyCard)))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(result == ConversationResult.ServiceUnavailable, env.otpConversationService.finishPasskeyAssertion.calls.isEmpty)
    },
    test("the same for a user who has moved: the ordinary refusal, with no assertion finished") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Moved("kz-2")), None).flatMap: departures =>
        val env = Env(departures = departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord.copy(authFlow = passkeyFlow, step = passkeyCard)))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(result == ConversationResult.ServiceUnavailable, env.otpConversationService.finishPasskeyAssertion.calls.isEmpty)
    },
    test(
      "a passkey of a user who has moved, placed in the cell they left, is handed to the cell they are in: no assertion finished, nothing written",
    ) {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Moved("kz-2")), None).flatMap: departures =>
        val env = Env(TestEnvConfig.cellCoreConfig, departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          _ <- env.userRepository.find.succeedsWith(None)
          _ <- env.directory.homeOfUser.succeedsWith(Some(otherCell))
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.Handoff(otherCell, ConversationResult.Handoff.Submission(Some(pendingRequest))),
          env.directory.homeOfUser.calls == List(testUserId),
          env.otpConversationService.finishPasskeyAssertion.calls.isEmpty,
        )
    },
    test("a passkey of a leaving user, placed in a cell, is refused as service unavailable and central is not asked") {
      RecordingDepartures.make(Map(testUserId -> DepartureRefusal.Leaving), None).flatMap: departures =>
        val env = Env(TestEnvConfig.cellCoreConfig, departures)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(passkeyRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(Some(testUserId))
          (result, _) <- env.router.submit(authId, assertion, None, None)
        yield assertTrue(
          result == ConversationResult.ServiceUnavailable,
          env.directory.homeOfUser.calls.isEmpty,
          env.otpConversationService.finishPasskeyAssertion.calls.isEmpty,
        )
    },
    test("a departure read that fails is the step's service unavailable too: nothing is served on a guess") {
      val unreadable = new UserDepartures:
        override def refuse(userId: UserId) = ZIO.fail(RuntimeException("db down"))
        override def refuseToken(token: versola.util.MAC.Of[versola.oauth.model.RefreshToken], clientId: versola.oauth.client.model.ClientId) =
          ZIO.unit
        override def refuseSession(id: MAC.Of[SessionId]) = ZIO.unit
        override def refuseSessionOf(publicId: PublicSessionId) = ZIO.unit
      val env = Env(departures = unreadable)
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord.copy(userId = Some(testUserId))))
        (result, _) <- env.router.submit(authId, loginSubmission, None, None)
      yield assertTrue(result == ConversationResult.ServiceUnavailable, env.otpConversationService.checkLoginPassword.calls.isEmpty)
    },
  )

  private val registrationTenant = TenantId("tenant-1")

  private val registrationClient = OAuthClientRecord(
    id = clientId,
    tenantId = registrationTenant,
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

  private val codeVerifiedAt = Instant.ofEpochSecond(1_700_000_000L)
  private val codeVerified = PassedFactorRecord(codeVerifiedAt, Set(AuthMethodRef.otp, AuthMethodRef.sms))

  /** What a conversation looks like once the code of a registration has passed and the next step is to register the user. */
  private val codeTyped = registrationRecord.copy(
    credential = Some(Right(phone)),
    step = otp,
    registrationStep = Some(0),
    amr = Map(PassedAuthFactor.otp -> codeVerified),
  )

  private val handedRegistration = CellHandoff.Registered(credential = Right(phone), verified = codeVerified, tenantId = registrationTenant)

  private def taken(env: Env) =
    for
      _ <- env.otpConversationService.find.succeedsWith(Some(initialRecord))
      _ <- env.configService.get.succeedsWith(registrationClient)
    yield ()

  /** A verified registration refused by a cell that takes no users, and taken by the one that does (versolauth/versola#1052). */
  val registrationHandoffSuite = suite("a registration that a cell that takes no users refuses")(
    test(
      "is handed to the cell central names, with the credential, the factor and when it passed, and the tenant; this cell's conversation is left to be ended once it is sealed",
    ) {
      val env = Env(TestEnvConfig.cellCoreConfig)
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(codeTyped))
        _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(codeTyped))
        _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.NotTaking(Some(otherCell)))
        _ <- env.configService.get.succeedsWith(registrationClient)
        (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
      yield assertTrue(
        // the conversation as it is stored: the step after the code is advanced in memory only, and is not what is kept
        result == ConversationResult.Handoff(
          otherCell,
          ConversationResult.Handoff.Registration(registered = handedRegistration, conversation = codeTyped),
        ),
        env.otpConversationService.offerSetPassword.calls.isEmpty,
        env.otpConversationService.accessDenied.calls.isEmpty,
        // kept by the controller, once the seal is made
        env.conversationRepository.delete.calls.isEmpty,
        env.conversationRepository.overwrite.calls.isEmpty,
      )
    },
    test(
      "the conversation that was kept re-emits the same registration when the same code is submitted again, and does not drift a step on each retry",
    ) {
      val env = Env(TestEnvConfig.cellCoreConfig)
      def submitted = env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None).map(_._1)
      def keptOf(result: ConversationResult.Render) = result match
        case ConversationResult.Handoff(_, registration: ConversationResult.Handoff.Registration) => registration.conversation
        case other => throw IllegalStateException(s"not handed over: $other")
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(codeTyped))
        _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(codeTyped))
        _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.NotTaking(Some(otherCell)))
        _ <- env.configService.get.succeedsWith(registrationClient)
        first <- submitted
        // the controller keeps the conversation as the result carries it, and the person submits the same code again where the handoff failed:
        // a code stays valid for its time, so the same check passes and the same result is made
        kept = keptOf(first)
        _ <- env.otpConversationService.find.succeedsWith(Some(kept))
        _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(kept))
        second <- submitted
        third <- submitted
      yield assertTrue(kept == codeTyped, first == second, second == third)
    },
    test("ends with the error of a registration that cannot be made when no cell takes users: no handoff") {
      val env = Env(TestEnvConfig.cellCoreConfig)
      val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(codeTyped))
        _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(codeTyped))
        _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.NotTaking(None))
        _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
        (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
      yield assertTrue(result == denied, env.otpConversationService.accessDenied.calls.size == 1)
    },
    test("ends with that error when central names this very cell: a cell is not handed its own refusal") {
      val env = Env(TestEnvConfig.cellCoreConfig)
      val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(codeTyped))
        _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(codeTyped))
        _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.NotTaking(Some(TestEnvConfig.cellId)))
        _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
        (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
      yield assertTrue(result == denied)
    },
    test(
      "starts the sign-in again in the cell that holds the address, when it was claimed there before the code was confirmed: the address is the login hint, and the code gives no credit there",
    ) {
      val env = Env(TestEnvConfig.cellCoreConfig)
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(codeTyped))
        _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(codeTyped))
        _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.HeldElsewhere(otherCell))
        _ <- env.configService.get.succeedsWith(registrationClient)
        (result, _, code) <- logContext.locallyWith(identity)(
          env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None).zip(logContext.get.map(_.get(Observability.error).map(_.code))),
        )
      yield assertTrue(
        // an `address` handoff, which carries the request and the address only: not a `registration`, which would carry the passed factor
        result == ConversationResult.Handoff(
          otherCell,
          ConversationResult.Handoff.Address(credential = Right(phone), conversation = codeTyped),
        ),
        // not a failure of this request
        code.isEmpty,
        env.otpConversationService.accessDenied.calls.isEmpty,
        env.otpConversationService.offerSetPassword.calls.isEmpty,
        env.otpConversationService.finish.calls.isEmpty,
        env.conversationRepository.delete.calls.isEmpty,
        env.conversationRepository.overwrite.calls.isEmpty,
      )
    },
    test("is registered here, and not handed on, when the directory takes it") {
      val env = Env(TestEnvConfig.cellCoreConfig)
      val registered = codeTyped.copy(userId = Some(testUserId), registrationStep = Some(1))
      for
        _ <- env.otpConversationService.find.succeedsWith(Some(codeTyped))
        _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(codeTyped))
        _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.Registering(registered))
        _ <- env.otpConversationService.offerSetPassword.succeedsWith(conversationResult)
        (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
      yield assertTrue(result == conversationResult)
    },
    suite("taken by the cell it was handed to")(
      test("the credential step is passed by the factor that passed it, the user is registered through the ordinary path, and the flow goes on") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val flow = tenantRegistrationFlow.copy(steps = List(RegistrationStep.Otp(), RegistrationStep.SetPassword()))
        val registered = initialRecord.copy(userId = Some(testUserId), registrationFlow = Some(flow), registrationStep = Some(1))
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(Some(flow))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.Registering(registered))
          _ <- env.otpConversationService.offerSetPassword.succeedsWith(conversationResult)
          (result, _) <- env.router.submitRegistered(authId, handedRegistration, None, None)
          written = env.conversationRepository.overwrite.calls.map(_._2)
          asked = env.otpConversationService.registerVerifiedUser.calls
        yield assertTrue(
          result == conversationResult,
          env.configService.registrationFor.calls == List((clientId, Right(phone))),
          written.size == 1,
          written.head.credential == Some(Right(phone)),
          written.head.amr == Map(PassedAuthFactor.otp -> codeVerified),
          written.head.registrationFlow == Some(flow),
          // past the code step, on the step after it
          written.head.registrationStep == Some(1),
          written.head.userId.isEmpty,
          asked.size == 1,
          asked.head._4 == Right(phone),
          // no code is asked for again, and central is not asked where the address goes
          env.otpConversationService.prepareInitialOtp.calls.isEmpty,
          env.otpConversationService.startRegistration.calls.isEmpty,
          env.directory.homeOfAddress.calls.isEmpty,
          env.otpConversationService.offerSetPassword.calls.size == 1,
        )
      },
      test("a flow that is only the code finishes the sign-in") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val registered = initialRecord.copy(userId = Some(testUserId))
        val finished = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.Registering(registered))
          _ <- env.otpConversationService.finish.succeedsWith(finished)
          (result, _) <- env.router.submitRegistered(authId, handedRegistration, None, None)
        yield assertTrue(result == finished, env.otpConversationService.finish.calls.size == 1)
      },
      test("is not handed on a second time when this cell is refused in turn: the registration cannot be made") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.NotTaking(Some(otherCell)))
          _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
          (result, _) <- env.router.submitRegistered(authId, handedRegistration, None, None)
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.NotTaking(None))
          (noneResult, _) <- env.router.submitRegistered(authId, handedRegistration, None, None)
        yield assertTrue(result == denied, noneResult == denied, env.conversationRepository.delete.calls.isEmpty)
      },
      test("is refused, ends on the access-denied step, and gives the code no credit, when the address is held already") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.Refused("the credential is held by a user already"))
          _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
          (result, _, code) <- logContext.locallyWith(identity)(
            env.router.submitRegistered(authId, handedRegistration, None, None).zip(logContext.get.map(_.get(Observability.error).map(_.code))),
          )
          ended = env.otpConversationService.accessDenied.calls.map(_._2)
        yield assertTrue(
          result == denied,
          code.contains("registration_refused"),
          // the registration is made through the create-only path
          env.otpConversationService.registerVerifiedUser.calls.map(_._5) == List(true),
          ended.size == 1,
          ended.head.amr.isEmpty,
          ended.head.credential.isEmpty,
          ended.head.userId.isEmpty,
          ended.head.registrationStep.isEmpty,
          env.otpConversationService.offerSetPassword.calls.isEmpty,
          env.otpConversationService.finish.calls.isEmpty,
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      test("is not handed on, and gives the code no credit, when the address was claimed in a third cell meanwhile") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.conversationRepository.overwrite.succeedsWith(true)
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.HeldElsewhere(otherCell))
          _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
          (result, _, code) <- logContext.locallyWith(identity)(
            env.router.submitRegistered(authId, handedRegistration, None, None).zip(logContext.get.map(_.get(Observability.error).map(_.code))),
          )
          ended = env.otpConversationService.accessDenied.calls.map(_._2)
        yield assertTrue(
          result == denied,
          code.contains("registration_refused"),
          ended.size == 1,
          ended.head.amr.isEmpty,
          ended.head.credential.isEmpty,
          ended.head.registrationStep.isEmpty,
          env.otpConversationService.finish.calls.isEmpty,
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      test("is refused, and nothing is registered, for a request of another tenant than the one that verified it") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- taken(env)
          _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
          (result, _) <- env.router.submitRegistered(authId, handedRegistration.copy(tenantId = TenantId("another")), None, None)
        yield assertTrue(
          result == denied,
          env.otpConversationService.registerVerifiedUser.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
        )
      },
      test("is refused when this cell's tenant does not register the address (its phone regions, its email domains)") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(None)
          _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
          (result, _) <- env.router.submitRegistered(authId, handedRegistration, None, None)
        yield assertTrue(
          result == denied,
          env.otpConversationService.registerVerifiedUser.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
        )
      },
      test("is refused when this cell's registration flow has no code step: an address is registered only once it is verified") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow.copy(steps = List(RegistrationStep.SetPassword()))))
          _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
          (result, _) <- env.router.submitRegistered(authId, handedRegistration, None, None)
        yield assertTrue(result == denied, env.otpConversationService.registerVerifiedUser.calls.isEmpty)
      },
      test("loses the conversation it was handed for: a write conflict, and nobody registered") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- taken(env)
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.conversationRepository.overwrite.succeedsWith(false)
          (result, _) <- env.router.submitRegistered(authId, handedRegistration, None, None)
        yield assertTrue(result == ConversationResult.WriteConflict, env.otpConversationService.registerVerifiedUser.calls.isEmpty)
      },
      test("fails as expired when the conversation started for it is gone") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- env.otpConversationService.find.succeedsWith(None)
          result <- env.router.submitRegistered(authId, handedRegistration, None, None).exit
        yield assertTrue(result.isFailure, env.otpConversationService.registerVerifiedUser.calls.isEmpty)
      },
    ),
  )

  val spec = suite("ConversationRouter")(
    handedSubmissionSuite,
    registrationHandoffSuite,
    leavingSuite,
    supersededSessionSuite,
    suite("getConversation")(
      test("return conversation record when it exists") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          result <- env.router.getConversation(authId)
        yield assertTrue(result.contains(otpRecord))
      },
      test("return None when record doesn't exist") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(None)
          result <- env.router.getConversation(authId)
        yield assertTrue(result.isEmpty)
      },
      test("fail with ServiceUnavailable when conversation lookup fails") {
        val env = Env()
        val boom = new RuntimeException("db down")
        for
          _ <- env.otpConversationService.find.failsWith(boom)
          exit <- env.router.getConversation(authId).exit
        yield assertTrue(exit == Exit.fail(Error.ServiceUnavailable))
      },
    ),
    suite("submit")(
      test("fail with ConversationExpired when conversation does not exist") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(None)
          exit <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None).exit
        yield assertTrue(exit == Exit.fail(Error.ConversationExpired))
      },
      test("handle email submission") {
        val env = Env()
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        val emailRecord = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = otpAuthFlow.copy(
            primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)),
            otpType = OtpType.email,
          ),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, record) <- env.router.submit(authId, submission, None, None)
          prepareTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          result == conversationResult,
          record == emailRecord,
          prepareTimes == 1,
        )
      },
      // versolauth/versola#1046: a cell that does not find the address asks the directory before it treats it as new.
      test(
        "a cell hands the sign-in to the cell that holds the address: nothing is sent or written here, the controller seals it and keeps the conversation",
      ) {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val home = RoutingKey.CellId.parse("kz-2").toOption.get
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        val emailRecord = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)), otpType = OtpType.email),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.directory.homeOfAddress.succeedsWith(Some(home))
          (result, _) <- env.router.submit(authId, submission, None, None)
          prepared = env.otpConversationService.prepareInitialOtp.times
          registrations = env.otpConversationService.startRegistration.times
        yield assertTrue(
          result == ConversationResult.Handoff(
            home,
            ConversationResult.Handoff.Address(credential = Left(submission.email), conversation = emailRecord),
          ),
          env.conversationRepository.delete.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
          prepared == 0,
          registrations == 0,
        )
      },
      test("a cell goes on here for an address central names no cell for, and for one it names this cell for") {
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        val emailRecord = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)), otpType = OtpType.email),
        )
        def run(found: Option[RoutingKey.CellId]) =
          val env = Env(TestEnvConfig.cellCoreConfig)
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(emailRecord))
            _ <- env.userRepository.findByCredential.succeedsWith(None)
            _ <- env.directory.homeOfAddress.succeedsWith(found)
            _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
            _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
            (result, _) <- env.router.submit(authId, submission, None, None)
          yield (result, env.conversationRepository.overwrite.calls.size, env.conversationRepository.delete.calls.size)
        for
          nobody <- run(None)
          own <- run(Some(TestEnvConfig.cellId))
        yield assertTrue(List(nobody, own).forall(_ == (conversationResult, 0, 0)))
      },
      test("a cell that cannot ask the directory refuses the step and sends nothing") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        val emailRecord = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)), otpType = OtpType.email),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.directory.homeOfAddress.failsWith(RuntimeException("central is down"))
          (result, _) <- env.router.submit(authId, submission, None, None)
          prepared = env.otpConversationService.prepareInitialOtp.times
          written = env.conversationRepository.overwrite.calls.size
        yield assertTrue(result == ConversationResult.ServiceUnavailable, prepared == 0, written == 0)
      },
      test(
        "a directory that does not answer in time refuses the step as unavailable, under the code directory_timeout, and any other failure under directory_unavailable",
      ) {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        val emailRecord = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)), otpType = OtpType.email),
        )
        def submitted = logContext.locallyWith(identity)(
          env.router.submit(authId, submission, None, None).zip(logContext.get.map(_.get(Observability.error).map(_.code))),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.directory.homeOfAddress.failsWith(UserDirectory.Timeout)
          (slow, _, slowCode) <- submitted
          _ <- env.directory.homeOfAddress.failsWith(RuntimeException("central is down"))
          (down, _, downCode) <- submitted
        yield assertTrue(
          slow == ConversationResult.ServiceUnavailable,
          slowCode.contains("directory_timeout"),
          down == ConversationResult.ServiceUnavailable,
          downCode.contains("directory_unavailable"),
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      test("a call to the directory that failed is attached to the request as its cause, for an address and for a login, with no line of its own") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val down = RuntimeException("central is down")
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        val emailRecord = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)), otpType = OtpType.email),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.directory.homeOfAddress.failsWith(down)
          _ <- Observability.cause.set(None)
          _ <- env.router.submit(authId, submission, None, None)
          addressCause <- Observability.cause.get
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.userRepository.findByLogin.succeedsWith(None)
          _ <- env.directory.homeOfLogin.failsWith(down)
          _ <- Observability.cause.set(None)
          _ <- env.router.submit(authId, loginSubmission, None, None)
          loginCause <- Observability.cause.get
        yield assertTrue(
          addressCause.exists(_.failureOption.contains(down)),
          loginCause.exists(_.failureOption.contains(down)),
        )
      },
      test("an auth that is no cell asks the directory nothing, and neither does a cell that finds the user itself") {
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        val emailRecord = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)), otpType = OtpType.email),
        )
        val plain = Env()
        val cell = Env(TestEnvConfig.cellCoreConfig)
        for
          _ <- plain.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <- plain.userRepository.findByCredential.succeedsWith(None)
          _ <- plain.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- plain.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- plain.router.submit(authId, submission, None, None)
          _ <- cell.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <-
            cell.userRepository.findByCredential.succeedsWith(Some(UserRecord(UserId(UUID.randomUUID()), Some(email), None, None, Json.Obj(), None)))
          _ <- cell.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- cell.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- cell.router.submit(authId, submission, None, None)
          asked = plain.directory.homeOfAddress.calls.size + cell.directory.homeOfAddress.calls.size
        yield assertTrue(asked == 0)
      },
      // versolauth/versola#1052: an address nobody holds goes where central says, and the redirect does not say whether it is held.
      test("a cell starts the registration here for an address central names this cell for, and asks it only after its own database") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val submission = PhoneSubmission(phone, ProofInput.NoScript, "test-csrf")
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.directory.homeOfAddress.succeedsWith(Some(TestEnvConfig.cellId))
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.otpConversationService.startRegistration.succeedsWith(
            RegistrationEntry.Registering(registrationRecord.copy(registrationStep = Some(0), credential = Some(Right(phone)))),
          )
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, submission, None, None)
          registrations = env.otpConversationService.startRegistration.times
        yield assertTrue(
          result == conversationResult,
          env.directory.homeOfAddress.calls == List(Right(phone)),
          registrations == 1,
          env.conversationRepository.delete.calls.isEmpty,
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      test("a cell holding the address signs the user in without asking central") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(Some(UserRecord(testUserId, Some(email), None, None, Json.Obj(), None)))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, submission, None, None)
        yield assertTrue(
          result == conversationResult,
          env.directory.homeOfAddress.calls.isEmpty,
          env.conversationRepository.delete.calls.isEmpty,
        )
      },
      // What the browser is told must not depend on whether the address is registered elsewhere or nobody holds it.
      test("an address held by another cell and one nobody holds that central's hash places there get the same answer") {
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        def typedInX =
          // Both reach central as the same question and get the same answer: this cell cannot tell them apart, so no
          // difference between them can show in what it answers.
          val env = Env(TestEnvConfig.cellCoreConfig)
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
            _ <- env.userRepository.findByCredential.succeedsWith(None)
            _ <- env.directory.homeOfAddress.succeedsWith(Some(otherCell))
            (result, record) <- env.router.submit(authId, submission, None, None)
          yield (result, record, env.conversationRepository.delete.calls.map(_._1), env.conversationRepository.overwrite.calls.size)
        for
          heldInY <- typedInX
          nobodyHashY <- typedInX
        yield assertTrue(
          heldInY._1 == ConversationResult.Handoff(
            otherCell,
            ConversationResult.Handoff.Address(credential = Left(email), conversation = emailOtpRecord),
          ),
          heldInY == nobodyHashY,
        )
      },
      test("an address held here and one nobody holds that central's hash places here get the same answer") {
        val submission = EmailSubmission(email, ProofInput.NoScript, "test-csrf")
        def run(held: Option[UserRecord]) =
          val env = Env(TestEnvConfig.cellCoreConfig)
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
            _ <- env.userRepository.findByCredential.succeedsWith(held)
            _ <- env.directory.homeOfAddress.succeedsWith(Some(TestEnvConfig.cellId))
            _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
            _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
            (result, _) <- env.router.submit(authId, submission, None, None)
          yield (
            result,
            env.conversationRepository.overwrite.calls.size,
            env.conversationRepository.delete.calls.size,
            env.otpConversationService.prepareInitialOtp.times,
          )
        for
          heldHere <- run(Some(UserRecord(testUserId, Some(email), None, None, Json.Obj(), None)))
          nobodyHashHere <- run(None)
        yield assertTrue(heldHere == (conversationResult, 0, 0, 1), nobodyHashHere == heldHere)
      },
      suite("a sign-in handed here")(
        test("starting with an address held by this cell goes on here without asking central whatever central would say") {
          val env = Env(TestEnvConfig.cellCoreConfig)
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
            _ <- env.userRepository.findByCredential.succeedsWith(Some(UserRecord(testUserId, Some(email), None, None, Json.Obj(), None)))
            _ <- env.directory.homeOfAddress.succeedsWith(Some(otherCell))
            _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
            _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
            (result, _) <- env.router.submitHanded(authId, EmailSubmission(email, ProofInput.NoScript, "csrf"), None, None, None)
          yield assertTrue(result == conversationResult, env.directory.homeOfAddress.calls.isEmpty, env.conversationRepository.delete.calls.isEmpty)
        },
        test("an address this cell does not hold is treated here as unknown, not sent on again, whichever cell central would name") {
          def run(says: Option[RoutingKey.CellId]) =
            val env = Env(TestEnvConfig.cellCoreConfig)
            for
              _ <- env.otpConversationService.find.succeedsWith(Some(emailOtpRecord))
              _ <- env.userRepository.findByCredential.succeedsWith(None)
              _ <- env.directory.homeOfAddress.succeedsWith(says)
              _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
              _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
              (result, _) <- env.router.submitHanded(authId, EmailSubmission(email, ProofInput.NoScript, "csrf"), None, None, None)
            yield (
              result,
              env.directory.homeOfAddress.calls.size,
              env.conversationRepository.overwrite.calls.size,
              env.conversationRepository.delete.calls.size,
              env.otpConversationService.prepareInitialOtp.times,
            )
          for
            another <- run(Some(otherCell))
            own <- run(Some(TestEnvConfig.cellId))
            none <- run(None)
          yield assertTrue(List(another, own, none).forall(_ == (conversationResult, 0, 0, 0, 1)))
        },
        test("a phone not held here starts the registration here when the tenant offers one") {
          val env = Env(TestEnvConfig.cellCoreConfig)
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
            _ <- env.userRepository.findByCredential.succeedsWith(None)
            _ <- env.directory.homeOfAddress.succeedsWith(Some(otherCell))
            _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
            _ <- env.otpConversationService.startRegistration.succeedsWith(
              RegistrationEntry.Registering(registrationRecord.copy(registrationStep = Some(0), credential = Some(Right(phone)))),
            )
            _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
            (result, _) <- env.router.submitHanded(authId, PhoneSubmission(phone, ProofInput.NoScript, "csrf"), None, None, None)
            registrations = env.otpConversationService.startRegistration.times
          yield assertTrue(
            result == conversationResult,
            registrations == 1,
            env.directory.homeOfAddress.calls.isEmpty,
            env.conversationRepository.delete.calls.isEmpty,
          )
        },
        test("an address submitted to a conversation past the credential card is refused as it is for any submission") {
          val env = Env(TestEnvConfig.cellCoreConfig)
          val denied = ConversationResult.RenderStep(ConversationStep.AccessDenied)
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord.copy(userId = Some(testUserId))))
            _ <- env.otpConversationService.accessDenied.succeedsWith(denied)
            (result, _) <- env.router.submitHanded(authId, EmailSubmission(email, ProofInput.NoScript, "csrf"), None, None, None)
          yield assertTrue(result == denied, env.userRepository.findByCredential.calls.isEmpty, env.directory.homeOfAddress.calls.isEmpty)
        },
      ),
      test("email submission with locked identity (userId set) returns access_denied") {
        val env = Env()
        val lockedRecord = initialRecord.copy(userId = Some(UserId(UUID.randomUUID())))
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(lockedRecord))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
          accessDeniedTimes = env.otpConversationService.accessDenied.times
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          result == accessDeniedResult,
          accessDeniedTimes == 1,
          prepareOtpTimes == 0,
        )
      },
      test("phone submission with locked identity (userId set) returns access_denied") {
        val env = Env()
        val lockedRecord = initialRecord.copy(userId = Some(UserId(UUID.randomUUID())))
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(lockedRecord))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          accessDeniedTimes = env.otpConversationService.accessDenied.times
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          result == accessDeniedResult,
          accessDeniedTimes == 1,
          prepareOtpTimes == 0,
        )
      },
      test("login-password submission with a known user (userId set) is refused, without checking the password") {
        val env = Env()
        val knownRecord = loginRecord.copy(userId = Some(UserId(UUID.randomUUID())))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(knownRecord))
          (result, _) <- env.router.submit(authId, LoginPasswordSubmission(login, password, "test-csrf"), None, None)
          checks = env.otpConversationService.checkLoginPassword.calls
        yield assertTrue(result == ConversationResult.BadRequest, checks.isEmpty)
      },
      test("email, phone and login-password submissions are refused off the credential card although no user is known") {
        val env = Env()
        // A code step and a passkey-only card, each with no user: neither is a place where an identity is given.
        val onCodeStep = otpRecord.copy(authFlow =
          loginFlow.copy(primary =
            loginFlow.primary.copy(credentials = List(PrimaryCredential.email, PrimaryCredential.phone, PrimaryCredential.login)),
          ),
        )
        val onPasskeyCard = poRecord.copy(userId = None, authFlow = onCodeStep.authFlow)
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        def refused(record: ConversationRecord) =
          for
            _ <- env.otpConversationService.find.succeedsWith(Some(record))
            _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
            (emailResult, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
            (phoneResult, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
            (loginResult, _) <- env.router.submit(authId, LoginPasswordSubmission(login, password, "test-csrf"), None, None)
          yield (emailResult, phoneResult, loginResult)
        for
          (e1, p1, l1) <- refused(onCodeStep)
          (e2, p2, l2) <- refused(onPasskeyCard)
        yield assertTrue(
          List(e1, p1, e2, p2).forall(_ == accessDeniedResult),
          List(l1, l2).forall(_ == ConversationResult.BadRequest),
          env.userRepository.findByCredential.calls.isEmpty,
          env.otpConversationService.checkLoginPassword.calls.isEmpty,
          env.otpConversationService.prepareInitialOtp.calls.isEmpty,
          env.otpConversationService.startRegistration.calls.isEmpty,
        )
      },
      test("a login and password refused for a known user is recorded as a denied login step, naming that user") {
        val env = Env()
        val known = loginRecord.copy(userId = Some(testUserId))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(known))
          (result, _) <- env.router.submit(authId, LoginPasswordSubmission(login, password, "test-csrf"), None, None)
          drafts <- env.audit.of(AuthAuditKinds.LoginStep)
        yield assertTrue(
          result == ConversationResult.BadRequest,
          drafts.map(d => (d.outcome, d.reason, d.userId)) == List((AuditOutcome.denied, Some("step_mismatch"), Some(testUserId))),
          drafts.map(_.details).collect { case d: AuthAuditDetails.LoginStep => d.step } == List("password"),
        )
      },
      test("an identity given on the credential card starts from a conversation with nothing recorded by another one") {
        val env = Env()
        val leftover = initialRecord.copy(
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.otp))),
          registrationFlow = Some(tenantRegistrationFlow),
          registrationStep = Some(1),
          needsPasswordChange = true,
        )
        val existingUser = UserRecord(testUserId, None, Some(phone), None, Json.Obj(), None)
        def preparedFrom(env: Env) = env.otpConversationService.prepareInitialOtp.calls.map(_._2)
        for
          // a user who exists, then a credential nobody has
          _ <- env.otpConversationService.find.succeedsWith(Some(leftover))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- env.userRepository.findByCredential.succeedsWith(Some(existingUser))
          _ <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          prepared = preparedFrom(env)
        yield assertTrue(
          prepared.size == 2,
          prepared.forall(_.amr.isEmpty),
          prepared.forall(_.registrationFlow.isEmpty),
          prepared.forall(_.registrationStep.isEmpty),
          prepared.forall(!_.needsPasswordChange),
          prepared.head.userId.contains(testUserId),
          prepared.last.userId.isEmpty,
        )
      },
      test("an email given on the credential card is not credited with the factors a registration recorded") {
        val env = Env()
        val flow = otpAuthFlow.copy(
          primary = otpAuthFlow.primary.copy(
            credentials = List(PrimaryCredential.email),
            factors = List(AuthFactor(`type` = AuthFactorType.otp, required = true)),
          ),
          otpType = OtpType.email,
        )
        val leftover = initialRecord.copy(
          step = ConversationStep.Credential(List(PrimaryCredential.email), inlinePassword = false, passkey = false),
          authFlow = flow,
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.otp))),
          registrationFlow = Some(tenantRegistrationFlow),
          registrationStep = Some(0),
        )
        val existingUser = UserRecord(testUserId, Some(email), None, None, Json.Obj(), None)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(leftover))
          _ <- env.userRepository.findByCredential.succeedsWith(Some(existingUser))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
          finished = env.otpConversationService.finish.calls
        yield assertTrue(result == conversationResult, finished.isEmpty)
      },
      test("a step-up conversation that carries the factors of its session takes no identity, and keeps them") {
        val env = Env()
        val fromSession = poRecord.copy(
          amr = Map(PassedAuthFactor.password -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.pwd))),
        )
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(fromSession))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (emailResult, emailKept) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
          (phoneResult, phoneKept) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          (loginResult, loginKept) <- env.router.submit(authId, LoginPasswordSubmission(login, password, "test-csrf"), None, None)
        yield assertTrue(
          emailResult == accessDeniedResult,
          phoneResult == accessDeniedResult,
          loginResult == ConversationResult.BadRequest,
          List(emailKept, phoneKept, loginKept).forall(_.amr == fromSession.amr),
          List(emailKept, phoneKept, loginKept).forall(_.userId == fromSession.userId),
          env.userRepository.findByCredential.calls.isEmpty,
          env.otpConversationService.checkLoginPassword.calls.isEmpty,
        )
      },
      test("handle phone submission") {
        val env = Env()
        val submission = PhoneSubmission(phone, ProofInput.NoScript, "test-csrf")
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(initialRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, record) <- env.router.submit(authId, submission, None, None)
          prepareTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          result == conversationResult,
          record == initialRecord,
          prepareTimes == 1,
        )
      },
      test("return ServiceUnavailable when conversation lookup fails") {
        val env = Env()
        val boom = new RuntimeException("db down")
        for
          _ <- env.otpConversationService.find.failsWith(boom)
          exit <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None).exit
        yield assertTrue(exit == Exit.fail(Error.ServiceUnavailable))
      },
      test("handle OTP submission and complete conversation on success") {
        val env = Env()
        val submission = OtpSubmission(otpCode, "test-csrf")
        val successResult = ConversationResult.StepPassed(otpRecord)
        val testCode = AuthorizationCode(Array.fill(32)(1.toByte))
        val testSessionId: SessionId = SessionId(Array.fill(32)(2.toByte))
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          testCode,
          testSessionId,
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          _ <- env.otpConversationService.checkOtp.succeedsWith(successResult)
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          (result, _) <- env.router.submit(authId, submission, None, None)
          checkOtpTimes = env.otpConversationService.checkOtp.times
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(
          result == completeResult,
          checkOtpTimes == 1,
          finishTimes == 1,
        )
      },
      test("the proof a request carries is handed to the service with the credential, for a resend as for a phone") {
        val env = Env()
        val answered = ProofInput.Answered("tok", "42")
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          _ <- env.otpConversationService.resendOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, OtpResendSubmission(answered, "test-csrf"), None, None)
        yield assertTrue(env.otpConversationService.resendOtp.calls.map(_._5) == List(answered))
      },
      test(
        "a resend from the pending step, plain or from script, reaches the one service method that applies the pause, with the pending conversation",
      ) {
        val env = Env()
        val pendingStep = ConversationStep.Otp(
          real = None,
          timesRequested = 0,
          timesSubmitted = 0,
          factorIndex = 0,
          rateLimitExceeded = false,
          lockedSeconds = 0,
          lastSentAt = None,
          pendingUntil = Some(java.time.Instant.EPOCH.plusSeconds(20)),
        )
        val pending = otpRecord.copy(step = pendingStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.resendOtp.succeedsWith(conversationResult)
          _ <- env.router.submit(authId, OtpResendSubmission(ProofInput.NoScript, "test-csrf"), None, None)
          _ <- env.router.submit(authId, OtpResendSubmission(ProofInput.Asked, "test-csrf"), None, None)
          calls = env.otpConversationService.resendOtp.calls
        yield assertTrue(
          calls.map(_._5) == List(ProofInput.NoScript, ProofInput.Asked),
          calls.forall(_._2 == pending),
        )
      },
      test("return BadRequest when the submission does not match the current step") {
        val env = Env()
        val submission = OtpSubmission(otpCode, "test-csrf")
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(initialRecord))
          (result, _) <- env.router.submit(authId, submission, None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
      test("skip OTP factor and finish when passkey satisfies it via equivalents") {
        val env = Env()
        val now = Instant.now()
        val flowWithEquivalents = AuthFlow(
          primary = PrimaryAuthFlow(
            credentials = List(PrimaryCredential.phone),
            inlinePassword = false,
            factors = List(AuthFactor(`type` = AuthFactorType.otp, required = true)),
          ),
          passkey = None,
          equivalents = Map(PassedAuthFactor.passkey -> Set(PassedAuthFactor.otp)),
          otpType = OtpType.sms,
        )
        val recordBefore = initialRecord.copy(authFlow = flowWithEquivalents)
        // What the step the submission was checked by recorded: the router goes on from that record, not from the stored one.
        val recordWithPasskeyAmr = recordBefore.copy(
          amr = Map(PassedAuthFactor.passkey -> PassedFactorRecord(now, Set(AuthMethodRef.swk, AuthMethodRef.user, AuthMethodRef.mfa))),
        )
        val testCode = AuthorizationCode(Array.fill(32)(1.toByte))
        val testSessionId = SessionId(Array.fill(32)(2.toByte))
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          testCode,
          testSessionId,
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(recordBefore))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(ConversationResult.StepPassed(recordWithPasskeyAmr))
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          (result, _) <- env.router.submit(authId, LoginPasswordSubmission(login, password, "test-csrf"), None, None)
          finishTimes = env.otpConversationService.finish.times
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          result == completeResult,
          finishTimes == 1,
          prepareOtpTimes == 0,
        )
      },
      test("handle login-password submission and finish when no further factors remain") {
        val env = Env()
        val submission = LoginPasswordSubmission(login, password, "test-csrf")
        val successResult = ConversationResult.StepPassed(loginRecord)
        val testCode = AuthorizationCode(Array.fill(32)(1.toByte))
        val testSessionId: SessionId = SessionId(Array.fill(32)(2.toByte))
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          testCode,
          testSessionId,
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(successResult)
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          (result, _) <- env.router.submit(authId, submission, None, None)
          checkTimes = env.otpConversationService.checkLoginPassword.times
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(
          result == completeResult,
          checkTimes == 1,
          finishTimes == 1,
        )
      },
      test("route to the configured email OTP after login-password authentication") {
        val env = Env()
        val loginOtpFlow = loginFlow.copy(
          primary = loginFlow.primary.copy(
            factors = List(AuthFactor(`type` = AuthFactorType.otp, required = true)),
          ),
          otpType = OtpType.email,
        )
        val loginOtpRecord = loginRecord.copy(
          authFlow = loginOtpFlow,
          userEmail = Some(email),
          userPhone = Some(phone),
        )
        val successResult = ConversationResult.StepPassed(loginOtpRecord)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(successResult)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- env.router.submit(authId, LoginPasswordSubmission(login, password, "test-csrf"), None, None)
          call = env.otpConversationService.prepareInitialOtp.calls.last
        yield assertTrue(
          call._3 == Left(email),
          call._2.authFlow.otpType == OtpType.email,
        )
      },
      test("return the render result directly when login-password does not pass") {
        val env = Env()
        val submission = LoginPasswordSubmission(login, password, "test-csrf")
        val renderResult = ConversationResult.RenderStep(loginRecord.step)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(loginRecord))
          _ <- env.otpConversationService.checkLoginPassword.succeedsWith(renderResult)
          (result, _) <- env.router.submit(authId, submission, None, None)
          checkTimes = env.otpConversationService.checkLoginPassword.times
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(
          result == renderResult,
          checkTimes == 1,
          finishTimes == 0,
        )
      },
      test("submit with wrong csrf token fails with ConversationExpired") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          result <- env.router.submit(authId, OtpSubmission(otpCode, "wrong-csrf"), None, None).exit
        yield assertTrue(result == Exit.fail(Error.ConversationExpired))
      },
    ),
    suite("registration")(
      test("a credential type not configured by the auth flow is denied before user lookup") {
        val env = Env()
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
          startTimes = env.otpConversationService.startRegistration.times
          lookupTimes = env.userRepository.findByCredential.times
        yield assertTrue(
          result == accessDeniedResult,
          startTimes == 0,
          lookupTimes == 0,
        )
      },
      test("an allowed non-registration credential uses the indistinguishable authentication path") {
        val env = Env()
        val multiCredentialRecord = registrationRecord.copy(
          authFlow = otpAuthFlow.copy(
            primary = otpAuthFlow.primary.copy(
              credentials = List(PrimaryCredential.phone, PrimaryCredential.email),
            ),
          ),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(multiCredentialRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
          startTimes = env.otpConversationService.startRegistration.times
          prepareTimes = env.otpConversationService.prepareInitialOtp.times
          accessDeniedTimes = env.otpConversationService.accessDenied.times
        yield assertTrue(
          result == conversationResult,
          startTimes == 0,
          prepareTimes == 1,
          accessDeniedTimes == 0,
        )
      },
      test("a new credential starts the registration flow on its first step") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.otpConversationService.startRegistration.succeedsWith(
            RegistrationEntry.Registering(
              registrationRecord.copy(registrationStep = Some(0), credential = Some(Right(phone))),
            ),
          )
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          result == conversationResult,
          prepareOtpTimes == 1,
        )
      },
      test("returns a write conflict when registration loses the overwrite race") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.otpConversationService.startRegistration.succeedsWith(ConversationResult.WriteConflict)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          result == ConversationResult.WriteConflict,
          prepareOtpTimes == 0,
        )
      },
      test("an unknown credential enters registration when the flow is enabled") {
        val env = Env()
        val registering = registrationRecord.copy(
          registrationStep = Some(0),
          credential = Some(Right(phone)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.otpConversationService.startRegistration.succeedsWith(RegistrationEntry.Registering(registering))
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
        yield assertTrue(result == conversationResult)
      },
      test("a credential on the registration path enters registration") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.otpConversationService.startRegistration.succeedsWith(
            RegistrationEntry.Registering(registrationRecord.copy(registrationStep = Some(0), credential = Some(Right(phone)))),
          )
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
        yield assertTrue(
          result == conversationResult,
        )
      },
      test("an unknown credential the tenant does not let register takes the ordinary sign-in path") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.configService.registrationFor.succeedsWith(None)
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          startTimes = env.otpConversationService.startRegistration.times
        yield assertTrue(result == conversationResult, startTimes == 0)
      },
      test("an unknown email registers when the tenant lets it") {
        val env = Env()
        val emailRecord = registrationRecord.copy(
          authFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email))),
          registrationFlow = Some(RegistrationFlow(RegistrationCredential.email, List(RegistrationStep.Otp()), Set(roleId))),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(emailRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.registrationFor.succeedsWith(Some(tenantRegistrationFlow.copy(credential = RegistrationCredential.email)))
          _ <- env.otpConversationService.startRegistration.succeedsWith(
            RegistrationEntry.Registering(emailRecord.copy(registrationStep = Some(0), credential = Some(Left(email)))),
          )
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, EmailSubmission(email, ProofInput.NoScript, "test-csrf"), None, None)
          startTimes = env.otpConversationService.startRegistration.times
        yield assertTrue(result == conversationResult, startTimes == 1)
      },
      test("an existing credential uses authentication instead of registration") {
        val env = Env()
        val existingUser = UserRecord(testUserId, None, Some(phone), None, Json.Obj(), None)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(registrationRecord))
          _ <- env.userRepository.findByCredential.succeedsWith(Some(existingUser))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          startTimes = env.otpConversationService.startRegistration.times
        yield assertTrue(
          result == conversationResult,
          startTimes == 0,
        )
      },
      test("credential submission with an identity already locked in is denied") {
        val env = Env()
        val lockedRecord = registrationRecord.copy(userId = Some(UserId(UUID.randomUUID())))
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(lockedRecord))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          startTimes = env.otpConversationService.startRegistration.times
        yield assertTrue(
          result == accessDeniedResult,
          startTimes == 0,
        )
      },
      test("a failed otp does not create or reserve the registration account") {
        val env = Env()
        val pending = registrationRecord.copy(
          credential = Some(Right(phone)),
          step = otp,
          registrationStep = Some(0),
        )
        val failed = ConversationResult.RenderStep(otp.copy(timesSubmitted = 1))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(failed)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          registerTimes = env.otpConversationService.registerVerifiedUser.times
        yield assertTrue(
          result == failed,
          registerTimes == 0,
        )
      },
      test("a passed otp advances to the next registration step rather than the auth factors") {
        val env = Env()
        val pending = registrationRecord.copy(
          credential = Some(Right(phone)),
          step = otp,
          registrationStep = Some(0),
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.otp))),
        )
        val registered = pending.copy(
          userId = Some(UserId(UUID.randomUUID())),
          registrationStep = Some(1),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(pending))
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.Registering(registered))
          _ <- env.otpConversationService.offerSetPassword.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          registerTimes = env.otpConversationService.registerVerifiedUser.times
          setPasswordTimes = env.otpConversationService.offerSetPassword.times
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(
          result == conversationResult,
          registerTimes == 1,
          setPasswordTimes == 1,
          finishTimes == 0,
        )
      },
      test("the conversation finishes once the last registration step passes") {
        val env = Env()
        val testCode = AuthorizationCode(Array.fill(32)(1.toByte))
        val testSessionId = SessionId(Array.fill(32)(2.toByte))
        val testUserId = UserId(UUID.randomUUID())
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          testCode,
          testSessionId,
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        // Positioned on the final step, so advancing exhausts the flow.
        val otpOnlyFlow = RegistrationFlow(RegistrationCredential.phone, List(RegistrationStep.Otp()), Set(roleId))
        val pending = registrationRecord.copy(
          credential = Some(Right(phone)),
          step = otp,
          registrationStep = Some(0),
          registrationFlow = Some(otpOnlyFlow),
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.otp))),
        )
        val registered = pending.copy(
          userId = Some(testUserId),
          registrationStep = Some(1),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(pending))
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.Registering(registered))
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          registerTimes = env.otpConversationService.registerVerifiedUser.times
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(
          result == completeResult,
          registerTimes == 1,
          finishTimes == 1,
        )
      },
    ),
    suite("passkey-only step cannot be passed another way")(
      test("a one-time code is not accepted: there is no OTP step to answer") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(poRecord))
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          checks = env.otpConversationService.checkOtp.calls
        yield assertTrue(result == ConversationResult.BadRequest, checks.isEmpty)
      },
      test("a phone number cannot be submitted to switch to the OTP route") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(poRecord))
          _ <- env.otpConversationService.accessDenied.succeedsWith(poDenied)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          prepared = env.otpConversationService.prepareInitialOtp.calls
        yield assertTrue(result == poDenied, prepared.isEmpty)
      },
      test("skipping is not offered: there is no enrollment step to skip") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(poRecord))
          (result, _) <- env.router.submit(authId, PasskeySkipSubmission("test-csrf"), None, None)
          finished = env.otpConversationService.finish.calls
        yield assertTrue(result == ConversationResult.BadRequest, finished.isEmpty)
      },
      test("a login and password are refused on a step that already knows the user, and nothing is checked") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(poRecord))
          (result, _) <- env.router.submit(authId, LoginPasswordSubmission(login, password, "test-csrf"), None, None)
          checks = env.otpConversationService.checkLoginPassword.calls
          finished = env.otpConversationService.finish.calls
        yield assertTrue(result == ConversationResult.BadRequest, checks.isEmpty, finished.isEmpty)
      },
      test("'passkey unavailable' denies, and is refused outside a passkey-only step") {
        val env = Env()
        val ordinary = poRecord.copy(step = poStep.copy(passkeyOnly = false))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(poRecord))
          _ <- env.otpConversationService.accessDenied.succeedsWith(poDenied)
          (onlyResult, _) <- env.router.submit(authId, PasskeyUnavailableSubmission("test-csrf"), None, None)
          _ <- env.otpConversationService.find.succeedsWith(Some(ordinary))
          (ordinaryResult, _) <- env.router.submit(authId, PasskeyUnavailableSubmission("test-csrf"), None, None)
        yield assertTrue(onlyResult == poDenied, ordinaryResult == ConversationResult.BadRequest)
      },
    ),
    suite("a passkey from the code page")(
      test(
        "is checked as a passkey of the conversation's user, and the conversation goes on as after the code: the passkey is not what finishes it",
      ) {
        val env = Env()
        val onCode = Alt.onCode.copy(step = Alt.asking(Alt.sentCode), authFlow = Alt.flowWherePasskeyIsTheCode)
        val passed = onCode.copy(amr = Map(Alt.passedPasskey()), version = 1)
        val done = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(onCode))
          _ <- env.otpConversationService.checkPasskeyOnCode.succeedsWith(ConversationResult.StepPassed(passed))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.finish.succeedsWith(done)
          (result, _) <- env.router.submit(Alt.authId, PasskeyAssertionSubmission("{}", "test-csrf"), None, Some("1.2.3.4"))
        yield assertTrue(
          result == done,
          env.otpConversationService.checkPasskeyOnCode.calls == List((Alt.authId, onCode, Alt.asking(Alt.sentCode), "{}", Some("1.2.3.4"))),
          env.otpConversationService.finishPasskeyAssertion.calls.isEmpty,
          env.otpConversationService.finish.calls.map(_._2) == List(passed),
          env.otpConversationService.prepareInitialOtp.calls.isEmpty,
        )
      },
      test("does not skip what follows the code: a flow that asks for a password after the code asks for it after the passkey") {
        val env = Env()
        val flow = Alt.flowWherePasskeyIsTheCode.copy(
          primary = Alt.flowWherePasskeyIsTheCode.primary.copy(
            factors = List(AuthFactor(AuthFactorType.otp, required = true), AuthFactor(AuthFactorType.password, required = true)),
          ),
        )
        val onCode = Alt.onCode.copy(step = Alt.asking(Alt.sentCode), authFlow = flow)
        val passed = onCode.copy(amr = Map(Alt.passedPasskey()), version = 1)
        val asked = ConversationResult.RenderStep(ConversationStep.Password(0, None, 1, false))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(onCode))
          _ <- env.otpConversationService.checkPasskeyOnCode.succeedsWith(ConversationResult.StepPassed(passed))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.preparePasswordStep.succeedsWith(asked)
          (result, _) <- env.router.submit(Alt.authId, PasskeyAssertionSubmission("{}", "test-csrf"), None, None)
        yield assertTrue(
          result == asked,
          env.otpConversationService.preparePasswordStep.calls == List((Alt.authId, passed, 1)),
          env.otpConversationService.finish.calls.isEmpty,
        )
      },
      test("that did not pass is handed back as the service answered: the same code page, or the access page") {
        val env = Env()
        val onCode = Alt.onCode.copy(step = Alt.asking(Alt.sentCode))
        val again = ConversationResult.RenderStep(Alt.sentCode.copy(passkeyFailed = true))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(onCode))
          _ <- env.otpConversationService.checkPasskeyOnCode.succeedsWith(again)
          (result, _) <- env.router.submit(Alt.authId, PasskeyAssertionSubmission("{}", "test-csrf"), None, None)
        yield assertTrue(result == again, env.otpConversationService.finish.calls.isEmpty)
      },
      test("is posted with the wrong CSRF value: refused before anything is looked at") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(Alt.onCode.copy(step = Alt.asking(Alt.sentCode))))
          exit <- env.router.submit(Alt.authId, PasskeyAssertionSubmission("{}", "wrong-csrf"), None, None).exit
        yield assertTrue(exit == Exit.fail(Error.ConversationExpired), env.otpConversationService.checkPasskeyOnCode.calls.isEmpty)
      },
      test("from any other step is still the plain passkey path, and never the one of the code page") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(initialRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(None)
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submit(authId, PasskeyAssertionSubmission("{}", "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest, env.otpConversationService.checkPasskeyOnCode.calls.isEmpty)
      },
      test("that the browser could not produce, or a prompt that was dismissed, leaves the code page as it was, writes nothing and denies nothing") {
        val env = Env()
        val onCode = Alt.onCode.copy(step = Alt.asking(Alt.sentCode))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(onCode))
          (result, _) <- env.router.submit(Alt.authId, PasskeyUnavailableSubmission("test-csrf"), None, None)
        yield assertTrue(
          result == ConversationResult.RenderStep(Alt.asking(Alt.sentCode)),
          env.otpConversationService.accessDenied.calls.isEmpty,
          env.conversationRepository.overwrite.calls.isEmpty,
        )
      },
    ),
    suite("advance")(
      test("asks for the passkey straight away, before any other factor, when the target ACR needs one") {
        val env = Env()
        val acr = Acr("passkey-level")
        val passkeyFlow = otpAuthFlow.copy(passkey = Some(PasskeyAuthFlow(Nil)))
        val record = otpRecord.copy(authFlow = passkeyFlow, targetAcr = Some(acr), userId = Some(testUserId))
        val passkeyResult = ConversationResult.RenderStep(ConversationStep.Credential(Nil, false, true, passkeyOnly = true))
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map(acr -> NonEmptyList(PassedAuthFactor.passkey)))
          _ <- env.otpConversationService.promptPasskey.succeedsWith(passkeyResult)
          _ <- env.router.advance(authId, record)
          promptTimes = env.otpConversationService.promptPasskey.times
          otpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(promptTimes == 1, otpTimes == 0)
      },
      test("does not ask for the passkey again once one was passed") {
        val env = Env()
        val now = Instant.now()
        val acr = Acr("passkey-level")
        val passkeyFlow = otpAuthFlow.copy(passkey = Some(PasskeyAuthFlow(Nil)))
        val record = otpRecord.copy(
          authFlow = passkeyFlow,
          targetAcr = Some(acr),
          amr = Map(PassedAuthFactor.passkey -> PassedFactorRecord(now, Set(AuthMethodRef.swk))),
        )
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map(acr -> NonEmptyList(PassedAuthFactor.passkey)))
          _ <- env.otpConversationService.accessDenied.succeedsWith(ConversationResult.RenderStep(ConversationStep.AccessDenied))
          _ <- env.router.advance(authId, record)
          promptTimes = env.otpConversationService.promptPasskey.times
        yield assertTrue(promptTimes == 0)
      },
      test("asks for the passkey straight away when a built-in class fixed it for this user") {
        val env = Env()
        val passkeyFlow = otpAuthFlow.copy(passkey = Some(PasskeyAuthFlow(Nil)))
        val record = otpRecord.copy(
          authFlow = passkeyFlow,
          targetAcr = Some(AcrResolutionService.Sensitive),
          targetFactors = Some(List(PassedAuthFactor.passkey)),
          userId = Some(testUserId),
        )
        val passkeyResult = ConversationResult.RenderStep(ConversationStep.Credential(Nil, false, true, passkeyOnly = true))
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.promptPasskey.succeedsWith(passkeyResult)
          _ <- env.router.advance(authId, record)
          promptTimes = env.otpConversationService.promptPasskey.times
          otpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(promptTimes == 1, otpTimes == 0)
      },
      test("asks for an OTP, not a passkey, when a built-in class fixed an OTP for this user") {
        val env = Env()
        val record = otpRecord.copy(
          targetAcr = Some(AcrResolutionService.Sensitive),
          targetFactors = Some(List(PassedAuthFactor.otp)),
          userPhone = Some(phone),
        )
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- env.router.advance(authId, record)
          promptTimes = env.otpConversationService.promptPasskey.times
          otpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(promptTimes == 0, otpTimes == 1)
      },
      test("asks for an OTP, not a passkey, when the target ACR needs only an OTP") {
        val env = Env()
        val acr = Acr("otp-level")
        val record = otpRecord.copy(targetAcr = Some(acr), userPhone = Some(phone))
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map(acr -> NonEmptyList(PassedAuthFactor.otp)))
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- env.router.advance(authId, record)
          promptTimes = env.otpConversationService.promptPasskey.times
          otpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(promptTimes == 0, otpTimes == 1)
      },
      test("routes to OTP step from the configured flow when factor is not yet satisfied") {
        val env = Env()
        val recordWithoutCredential = otpRecord.copy(credential = None, userPhone = Some(phone))
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- env.router.advance(authId, recordWithoutCredential)
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(prepareOtpTimes == 1)
      },
      test("routes to OTP using email from the configured email flow") {
        val env = Env()
        val emailFlow = otpAuthFlow.copy(
          primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email)),
          otpType = OtpType.email,
        )
        val recordWithoutCredential = otpRecord.copy(
          authFlow = emailFlow,
          credential = None,
          userEmail = Some(email),
        )
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- env.router.advance(authId, recordWithoutCredential)
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(prepareOtpTimes == 1)
      },
      test("returns AccessDenied when OTP is required but credential is missing") {
        val env = Env()
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        val recordWithoutCredential = otpRecord.copy(credential = None)
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          _ <- env.router.advance(authId, recordWithoutCredential)
          accessDeniedTimes = env.otpConversationService.accessDenied.times
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          accessDeniedTimes == 1,
          prepareOtpTimes == 0,
        )
      },
      test("route to the configured SMS OTP for a known user with multiple credentials") {
        val env = Env()
        val multiCredentialFlow = otpAuthFlow.copy(
          primary = otpAuthFlow.primary.copy(credentials = List(PrimaryCredential.email, PrimaryCredential.phone)),
          otpType = OtpType.sms,
        )
        val recordWithoutCredential = otpRecord.copy(
          authFlow = multiCredentialFlow,
          credential = None,
          userEmail = Some(email),
          userPhone = Some(phone),
        )
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialOtp.succeedsWith(conversationResult)
          _ <- env.router.advance(authId, recordWithoutCredential)
          call = env.otpConversationService.prepareInitialOtp.calls.last
        yield assertTrue(
          call._3 == Right(phone),
          call._2.authFlow.otpType == OtpType.sms,
        )
      },
      test("skips OTP factor already in amr and routes to password") {
        val env = Env()
        val now = Instant.now()
        val twoFactorFlow = AuthFlow(
          primary = PrimaryAuthFlow(
            credentials = List(PrimaryCredential.phone),
            inlinePassword = false,
            factors = List(
              AuthFactor(`type` = AuthFactorType.otp, required = true),
              AuthFactor(`type` = AuthFactorType.password, required = true),
            ),
          ),
          passkey = None,
          equivalents = Map.empty,
          otpType = OtpType.sms,
        )
        val record = otpRecord.copy(
          authFlow = twoFactorFlow,
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))),
        )
        val passwordResult = ConversationResult.RenderStep(ConversationStep.Password(0, None, 1, false, false))
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.preparePasswordStep.succeedsWith(passwordResult)
          _ <- env.router.advance(authId, record)
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
          preparePasswordTimes = env.otpConversationService.preparePasswordStep.times
        yield assertTrue(
          prepareOtpTimes == 0,
          preparePasswordTimes == 1,
        )
      },
      test("asks the known user for the password step when the class needs a password the flow takes inline") {
        val env = Env()
        val inlineFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(inlinePassword = true, factors = Nil))
        val record = otpRecord.copy(
          authFlow = inlineFlow,
          targetAcr = Some(AcrResolutionService.Sensitive),
          targetFactors = Some(List(PassedAuthFactor.password)),
          userId = Some(testUserId),
        )
        val passwordResult = ConversationResult.RenderStep(ConversationStep.Password(0, None, 0, false, false))
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.preparePasswordStep.succeedsWith(passwordResult)
          _ <- env.router.advance(authId, record)
          passwordTimes = env.otpConversationService.preparePasswordStep.times
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(passwordTimes == 1, finishTimes == 0)
      },
      test("finishes, rather than asking again, once the password was passed in an inline-password flow") {
        val env = Env()
        val inlineFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(inlinePassword = true, factors = Nil))
        val record = otpRecord.copy(
          authFlow = inlineFlow,
          targetAcr = Some(AcrResolutionService.Sensitive),
          targetFactors = Some(List(PassedAuthFactor.password)),
          userId = Some(testUserId),
          amr = Map(PassedAuthFactor.password -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.pwd))),
        )
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.finish.succeedsWith(ConversationResult.RenderStep(ConversationStep.AccessDenied))
          _ <- env.router.advance(authId, record)
          passwordTimes = env.otpConversationService.preparePasswordStep.times
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(passwordTimes == 0, finishTimes == 1)
      },
      test("does not ask for a password in an inline-password flow when the class does not need one") {
        val env = Env()
        val inlineFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(inlinePassword = true, factors = Nil))
        val record = otpRecord.copy(authFlow = inlineFlow, targetAcr = None, userId = Some(testUserId))
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.finish.succeedsWith(ConversationResult.RenderStep(ConversationStep.AccessDenied))
          _ <- env.router.advance(authId, record)
          passwordTimes = env.otpConversationService.preparePasswordStep.times
        yield assertTrue(passwordTimes == 0)
      },
      test("routes to set-password before passkey enrollment when a password change is required") {
        val env = Env()
        val flow = loginFlow.copy(
          primary = loginFlow.primary.copy(
            factors = List(AuthFactor(`type` = AuthFactorType.passkeyEnroll, required = true)),
          ),
        )
        val record = loginRecord.copy(authFlow = flow, needsPasswordChange = true)
        val expected = ConversationResult.RenderStep(
          ConversationStep.SetPassword(
            factorIndex = flow.primary.factors.length,
            timesSubmitted = 0,
            rateLimitExceeded = false,
            passwordReused = false,
          ),
        )
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.offerSetPassword.succeedsWith(expected)
          _ <- env.router.advance(authId, record)
          calls = env.otpConversationService.offerSetPassword.calls
        yield assertTrue(calls.length == 1, calls.head._2 == record)
      },
      test("calls finish when all factors are already satisfied") {
        val env = Env()
        val now = Instant.now()
        val testCode = AuthorizationCode(Array.fill(32)(1.toByte))
        val testSessionId = SessionId(Array.fill(32)(2.toByte))
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          testCode,
          testSessionId,
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        val record = otpRecord.copy(
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(now, Set(AuthMethodRef.otp))),
        )
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          _ <- env.router.advance(authId, record)
          finishTimes = env.otpConversationService.finish.times
          prepareOtpTimes = env.otpConversationService.prepareInitialOtp.times
        yield assertTrue(
          finishTimes == 1,
          prepareOtpTimes == 0,
        )
      },
    ),
    suite("consent submissions")(
      test("routes an allow submission to allowConsent with the submitted scope") {
        val env = Env()
        val consentStep = ConversationStep.Consent(requestedScope = Set(ScopeToken.OpenId), allowPartial = true)
        val record = otpRecord.copy(step = consentStep)
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.allowConsent.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, ConsentAllowSubmission(Set(ScopeToken.OpenId), "test-csrf"), None, None)
          calls = env.otpConversationService.allowConsent.calls
        yield assertTrue(
          result == completeResult,
          calls.map(_._3) == List(consentStep),
          calls.map(_._4) == List(Set(ScopeToken.OpenId)),
        )
      },
      test("routes a deny submission to accessDenied") {
        val env = Env()
        val record = otpRecord.copy(
          step = ConversationStep.Consent(requestedScope = Set(ScopeToken.OpenId), allowPartial = false),
        )
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, ConsentDenySubmission("test-csrf"), None, None)
          allowTimes = env.otpConversationService.allowConsent.times
          drafts <- env.audit.recorded
        yield assertTrue(
          result == accessDeniedResult,
          allowTimes == 0,
          // the person said no: consent.denied, with what they were asked for
          drafts.map(_.kind) == List(AuthAuditKinds.ConsentDenied),
          drafts.head.outcome == AuditOutcome.denied,
          drafts.head.details == AuthAuditDetails.Consent(scope = List("openid"), authorizationDetailTypes = Nil, expiresAt = None),
        )
      },
      test("a stale consent submission (the conversation is on another step) records no consent event") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          _ <- env.router.submit(authId, ConsentDenySubmission("test-csrf"), None, None)
          drafts <- env.audit.recorded
        yield assertTrue(drafts.isEmpty)
      },
      test("rejects a consent submission when the conversation is on another step") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          (result, _) <- env.router.submit(authId, ConsentAllowSubmission(Set(ScopeToken.OpenId), "test-csrf"), None, None)
          allowTimes = env.otpConversationService.allowConsent.times
        yield assertTrue(result == ConversationResult.BadRequest, allowTimes == 0)
      },
      test("rejects a consent submission carrying the wrong csrf token") {
        val env = Env()
        val record = otpRecord.copy(
          step = ConversationStep.Consent(requestedScope = Set(ScopeToken.OpenId), allowPartial = false),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          exit <- env.router.submit(authId, ConsentAllowSubmission(Set(ScopeToken.OpenId), "wrong"), None, None).exit
          allowTimes = env.otpConversationService.allowConsent.times
        yield assertTrue(exit == Exit.fail(Error.ConversationExpired), allowTimes == 0)
      },
      test("re-renders consent step with invalid grant flag when the submitted scope is rejected") {
        val env = Env()
        val consentStep = ConversationStep.Consent(requestedScope = Set(ScopeToken.OpenId), allowPartial = true)
        val record = otpRecord.copy(step = consentStep)
        val invalidResult = ConversationResult.RenderStep(consentStep.copy(invalidGrant = true))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.allowConsent.succeedsWith(invalidResult)
          (result, _) <- env.router.submit(authId, ConsentAllowSubmission(Set(ScopeToken.OpenId), "test-csrf"), None, None)
        yield assertTrue(result == invalidResult)
      },
    ),
    suite("startPasskeyOptions")(
      test("fail with ServiceUnavailable when conversation lookup fails") {
        val env = Env()
        val boom = new RuntimeException("db down")
        for
          _ <- env.otpConversationService.find.failsWith(boom)
          exit <- env.router.startPasskeyOptions(authId).exit
        yield assertTrue(exit == Exit.fail(Error.ServiceUnavailable))
      },
      test("fail with ConversationExpired when conversation does not exist") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(None)
          exit <- env.router.startPasskeyOptions(authId).exit
        yield assertTrue(exit == Exit.fail(Error.ConversationExpired))
      },
      test("start a passkey assertion when the credential step has passkey enabled for the flow") {
        val env = Env()
        val credStep = ConversationStep.Credential(List(PrimaryCredential.phone), inlinePassword = false, passkey = true)
        val record = initialRecord.copy(step = credStep, authFlow = otpAuthFlow.copy(passkey = Some(PasskeyAuthFlow(factors = Nil))))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.configService.getPasskeySettings.succeedsWith(Some(passkeySettings))
          _ <- env.otpConversationService.startPasskeyAssertion.succeedsWith("public-key-json")
          result <- env.router.startPasskeyOptions(authId)
        yield assertTrue(result.contains("public-key-json"))
      },
      test("fail when passkeys are not configured for the tenant") {
        val env = Env()
        val credStep = ConversationStep.Credential(List(PrimaryCredential.phone), inlinePassword = false, passkey = true)
        val record = initialRecord.copy(step = credStep, authFlow = otpAuthFlow.copy(passkey = Some(PasskeyAuthFlow(factors = Nil))))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.configService.getPasskeySettings.succeedsWith(None)
          exit <- env.router.startPasskeyOptions(authId).exit
        yield assertTrue(exit.isFailure)
      },
      test("return None when the credential step's auth flow doesn't have passkey enabled") {
        val env = Env()
        val credStep = ConversationStep.Credential(List(PrimaryCredential.phone), inlinePassword = false, passkey = false)
        val record = initialRecord.copy(step = credStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          result <- env.router.startPasskeyOptions(authId)
        yield assertTrue(result.isEmpty)
      },
      test("fail when called outside the credential and code steps") {
        val env = Env()
        val password = otpRecord.copy(step = ConversationStep.Password(0, None, 0, false))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(password))
          exit <- env.router.startPasskeyOptions(authId).exit
        yield assertTrue(exit.isFailure)
      },
      test("start the assertion of a passkey from the code page, for the step the page is on") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(Alt.onCode))
          _ <- env.configService.getPasskeySettings.succeedsWith(Some(passkeySettings))
          _ <- env.otpConversationService.startPasskeyOnCode.succeedsWith(Some("public-key-json"))
          result <- env.router.startPasskeyOptions(Alt.authId)
        yield assertTrue(
          result.contains("public-key-json"),
          env.otpConversationService.startPasskeyOnCode.calls == List((Alt.authId, Alt.onCode, Alt.sentCode, passkeySettings)),
          env.otpConversationService.startPasskeyAssertion.calls.isEmpty,
        )
      },
      test("answer as a passkey that cannot be had when the code page does not offer one, or the tenant has no passkey settings") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(Alt.onCode))
          _ <- env.configService.getPasskeySettings.succeedsWith(Some(passkeySettings))
          _ <- env.otpConversationService.startPasskeyOnCode.succeedsWith(None)
          notOffered <- env.router.startPasskeyOptions(Alt.authId)
          _ <- env.configService.getPasskeySettings.succeedsWith(None)
          noSettings <- env.router.startPasskeyOptions(Alt.authId)
        yield assertTrue(notOffered.isEmpty, noSettings.isEmpty, env.otpConversationService.startPasskeyOnCode.calls.size == 1)
      },
    ),
    suite("submit additional dispatch branches")(
      test("handle OTP resend submission") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          _ <- env.otpConversationService.resendOtp.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, OtpResendSubmission(ProofInput.NoScript, "test-csrf"), None, None)
          prepareTimes = env.otpConversationService.resendOtp.times
        yield assertTrue(result == conversationResult, prepareTimes == 1)
      },
      test("handle password submission and finish when no further factors remain") {
        val env = Env()
        val passwordStep = ConversationStep.Password(timesSubmitted = 0, oldPasswordChangedAt = None, factorIndex = 0, rateLimitExceeded = false)
        val passwordFlow =
          otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(factors = List(AuthFactor(`type` = AuthFactorType.password, required = true))))
        val record = initialRecord.copy(step = passwordStep, authFlow = passwordFlow)
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.checkPassword.succeedsWith(ConversationResult.StepPassed(record))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, PasswordSubmission(password, "test-csrf"), None, None)
        yield assertTrue(result == completeResult)
      },
      test("return the render result directly when the password check does not pass") {
        val env = Env()
        val passwordStep = ConversationStep.Password(timesSubmitted = 0, oldPasswordChangedAt = None, factorIndex = 0, rateLimitExceeded = false)
        val record = initialRecord.copy(step = passwordStep)
        val renderResult = ConversationResult.RenderStep(passwordStep.copy(timesSubmitted = 1))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.checkPassword.succeedsWith(renderResult)
          (result, _) <- env.router.submit(authId, PasswordSubmission(password, "test-csrf"), None, None)
        yield assertTrue(result == renderResult)
      },
      test("handle passkey assertion submission that completes the conversation") {
        val env = Env()
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(initialRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(None)
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, PasskeyAssertionSubmission("resp", "test-csrf"), None, None)
        yield assertTrue(result == completeResult)
      },
      test("re-render on a failed passkey assertion") {
        val env = Env()
        val credStep = ConversationStep.Credential(List(PrimaryCredential.phone), inlinePassword = false, passkey = true, passkeyFailed = true)
        val renderResult = ConversationResult.RenderStep(credStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(initialRecord))
          _ <- env.webAuthnService.userFromResponse.succeedsWith(None)
          _ <- env.otpConversationService.finishPasskeyAssertion.succeedsWith(renderResult)
          (result, _) <- env.router.submit(authId, PasskeyAssertionSubmission("resp", "test-csrf"), None, None)
        yield assertTrue(result == renderResult)
      },
      test("advances to the next registration step when passkey enrollment passes during registration") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val twoStepFlow = RegistrationFlow(RegistrationCredential.email, List(RegistrationStep.Otp(), RegistrationStep.PasskeyEnroll()), Set(roleId))
        val record = initialRecord.copy(
          step = enrollStep,
          registrationStep = Some(1),
          registrationFlow = Some(twoStepFlow),
          userId = Some(testUserId),
        )
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.finishPasskeyEnroll.succeedsWith(ConversationResult.StepPassed(record))
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, PasskeyEnrollSubmission("resp", PasskeyName("my-passkey"), "test-csrf"), None, None)
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(result == completeResult, finishTimes == 1)
      },
      test("finishes the conversation when passkey enrollment passes outside registration") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val record = initialRecord.copy(step = enrollStep, userId = Some(testUserId))
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.finishPasskeyEnroll.succeedsWith(ConversationResult.StepPassed(record))
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, PasskeyEnrollSubmission("resp", PasskeyName("my-passkey"), "test-csrf"), None, None)
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(result == completeResult, finishTimes == 1)
      },
      test("re-renders the enrollment step with enrollFailed when the ceremony fails") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val record = initialRecord.copy(step = enrollStep, userId = Some(testUserId))
        val failedResult = ConversationResult.RenderStep(enrollStep.copy(enrollFailed = true))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.finishPasskeyEnroll.succeedsWith(failedResult)
          (result, _) <- env.router.submit(authId, PasskeyEnrollSubmission("resp", PasskeyName("my-passkey"), "test-csrf"), None, None)
        yield assertTrue(result == failedResult)
      },
      test("treats a non-failed enrollment render as passed for metrics purposes") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val record = initialRecord.copy(step = enrollStep, userId = Some(testUserId))
        val renderResult = ConversationResult.RenderStep(enrollStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.finishPasskeyEnroll.succeedsWith(renderResult)
          (result, _) <- env.router.submit(authId, PasskeyEnrollSubmission("resp", PasskeyName("my-passkey"), "test-csrf"), None, None)
        yield assertTrue(result == renderResult)
      },
      test("skips passkey enrollment and advances the registration step") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val twoStepFlow = RegistrationFlow(RegistrationCredential.email, List(RegistrationStep.Otp(), RegistrationStep.PasskeyEnroll()), Set(roleId))
        val record = initialRecord.copy(
          step = enrollStep,
          registrationStep = Some(1),
          registrationFlow = Some(twoStepFlow),
          userId = Some(testUserId),
        )
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.skipPasskey.succeedsWith(ConversationResult.StepPassed(record))
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, PasskeySkipSubmission("test-csrf"), None, None)
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(result == completeResult, finishTimes == 1)
      },
      test("skips passkey enrollment and finishes outside registration") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val record = initialRecord.copy(step = enrollStep, userId = Some(testUserId))
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.skipPasskey.succeedsWith(ConversationResult.StepPassed(record))
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, PasskeySkipSubmission("test-csrf"), None, None)
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(result == completeResult, finishTimes == 1)
      },
      test("returns a render result directly from a skip submission") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val record = initialRecord.copy(step = enrollStep, userId = Some(testUserId))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.skipPasskey.succeedsWith(ConversationResult.BadRequest)
          (result, _) <- env.router.submit(authId, PasskeySkipSubmission("test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
      test("advances to the next auth factor after a password reset") {
        val env = Env()
        val setPasswordStep = ConversationStep.SetPassword(factorIndex = 0, timesSubmitted = 0, rateLimitExceeded = false, passwordReused = false)
        val flow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(factors = List(AuthFactor(`type` = AuthFactorType.password, required = true))))
        val record = initialRecord.copy(step = setPasswordStep, authFlow = flow)
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.setNewPassword.succeedsWith(ConversationResult.StepPassed(record))
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, SetPasswordSubmission(password, "test-csrf"), None, None)
        yield assertTrue(result == completeResult)
      },
      test("advances the registration step after a password reset during registration") {
        val env = Env()
        val setPasswordStep = ConversationStep.SetPassword(factorIndex = 0, timesSubmitted = 0, rateLimitExceeded = false, passwordReused = false)
        val flow = RegistrationFlow(RegistrationCredential.email, List(RegistrationStep.Otp(), RegistrationStep.SetPassword()), Set(roleId))
        val record = initialRecord.copy(
          step = setPasswordStep,
          registrationStep = Some(1),
          registrationFlow = Some(flow),
          userId = Some(testUserId),
        )
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.setNewPassword.succeedsWith(ConversationResult.StepPassed(record))
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, SetPasswordSubmission(password, "test-csrf"), None, None)
          finishTimes = env.otpConversationService.finish.times
        yield assertTrue(result == completeResult, finishTimes == 1)
      },
      test("re-renders with passwordReused when the new password fails validation") {
        val env = Env()
        val setPasswordStep = ConversationStep.SetPassword(factorIndex = 0, timesSubmitted = 0, rateLimitExceeded = false, passwordReused = false)
        val record = initialRecord.copy(step = setPasswordStep)
        val renderResult = ConversationResult.RenderStep(setPasswordStep.copy(passwordReused = true))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.otpConversationService.setNewPassword.succeedsWith(renderResult)
          (result, _) <- env.router.submit(authId, SetPasswordSubmission(password, "test-csrf"), None, None)
        yield assertTrue(result == renderResult)
      },
      test("returns ServiceUnavailable render when the underlying dispatch fails unexpectedly") {
        val env = Env()
        val boom = new RuntimeException("boom")
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(initialRecord))
          _ <- env.userRepository.findByCredential.failsWith(boom)
          (result, record) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.ServiceUnavailable, record == initialRecord)
      },
    ),
    suite("afterAuthenticationCredential branches")(
      test("routes to password step when the auth flow's factor is password") {
        val env = Env()
        val passwordFactorFlow = otpAuthFlow.copy(
          primary = otpAuthFlow.primary.copy(factors = List(AuthFactor(`type` = AuthFactorType.password, required = true))),
        )
        val record = initialRecord.copy(authFlow = passwordFactorFlow)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.prepareInitialPassword.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
          prepareTimes = env.otpConversationService.prepareInitialPassword.times
        yield assertTrue(result == conversationResult, prepareTimes == 1)
      },
      test("denies access when passkeyEnroll is misconfigured as a primary factor") {
        val env = Env()
        val badFlow = otpAuthFlow.copy(
          primary = otpAuthFlow.primary.copy(factors = List(AuthFactor(`type` = AuthFactorType.passkeyEnroll, required = true))),
        )
        val record = initialRecord.copy(authFlow = badFlow)
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
        yield assertTrue(result == accessDeniedResult)
      },
      test("finishes directly when the auth flow has no further factors after the credential") {
        val env = Env()
        val noFactorsFlow = otpAuthFlow.copy(primary = otpAuthFlow.primary.copy(factors = List.empty))
        val record = initialRecord.copy(authFlow = noFactorsFlow)
        val completeResult = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          AuthorizationCode(Array.fill(32)(1.toByte)),
          SessionId(Array.fill(32)(2.toByte)),
          None,
          testUserAgentId,
          UserAgentData(None, testUserId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          _ <- env.userRepository.findByCredential.succeedsWith(None)
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.finish.succeedsWith(completeResult)
          (result, _) <- env.router.submit(authId, PhoneSubmission(phone, ProofInput.NoScript, "test-csrf"), None, None)
        yield assertTrue(result == completeResult)
      },
    ),
    suite("advance additional branches")(
      test("routes to passkey enrollment when no password change is required") {
        val env = Env()
        val flow =
          loginFlow.copy(primary = loginFlow.primary.copy(factors = List(AuthFactor(`type` = AuthFactorType.passkeyEnroll, required = true))))
        val record = loginRecord.copy(authFlow = flow, needsPasswordChange = false)
        for
          _ <- env.configService.getAcrVocabulary.succeedsWith(Map.empty)
          _ <- env.otpConversationService.offerPasskeyEnroll.succeedsWith(conversationResult)
          _ <- env.router.advance(authId, record)
          offerTimes = env.otpConversationService.offerPasskeyEnroll.times
        yield assertTrue(offerTimes == 1)
      },
    ),
    suite("registration additional branches")(
      test("continues directly to the next step without re-registering when the user is already resolved") {
        val env = Env()
        val pending = registrationRecord.copy(
          credential = Some(Left(email)),
          step = otp,
          registrationStep = Some(0),
          userId = Some(testUserId),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(pending))
          _ <- env.otpConversationService.offerSetPassword.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          registerTimes = env.otpConversationService.registerVerifiedUser.times
        yield assertTrue(result == conversationResult, registerTimes == 0)
      },
      test("denies access when advancing to an account-bound step without a verified credential") {
        val env = Env()
        val pending = registrationRecord.copy(
          credential = Some(Left(email)),
          step = otp,
          registrationStep = Some(0),
          amr = Map.empty,
        )
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(pending))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          registerTimes = env.otpConversationService.registerVerifiedUser.times
        yield assertTrue(result == accessDeniedResult, registerTimes == 0)
      },
      test("returns a write conflict when creating the account for the next registration step loses the race") {
        val env = Env()
        val pending = registrationRecord.copy(
          credential = Some(Left(email)),
          step = otp,
          registrationStep = Some(0),
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.otp))),
        )
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(pending))
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(ConversationResult.WriteConflict)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.WriteConflict)
      },
      test("denies access when the entry credential is missing despite a verified factor") {
        val env = Env()
        val pending = registrationRecord.copy(credential = Some(Left(email)), step = otp, registrationStep = Some(0))
        val updatedWithoutCredential = pending.copy(
          credential = None,
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.otp))),
        )
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(updatedWithoutCredential))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          registerTimes = env.otpConversationService.registerVerifiedUser.times
        yield assertTrue(result == accessDeniedResult, registerTimes == 0)
      },
      test("offers passkey enrollment as the next registration step") {
        val env = Env()
        val flow = RegistrationFlow(RegistrationCredential.email, List(RegistrationStep.Otp(), RegistrationStep.PasskeyEnroll()), Set(roleId))
        val pending = registrationRecord.copy(
          credential = Some(Left(email)),
          step = otp,
          registrationStep = Some(0),
          registrationFlow = Some(flow),
          amr = Map(PassedAuthFactor.otp -> PassedFactorRecord(Instant.now(), Set(AuthMethodRef.otp))),
        )
        val registered = pending.copy(userId = Some(testUserId), registrationStep = Some(1))
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(pending))
          _ <- env.otpConversationService.registerVerifiedUser.succeedsWith(RegistrationEntry.Registering(registered))
          _ <- env.otpConversationService.offerPasskeyEnroll.succeedsWith(conversationResult)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
          offerTimes = env.otpConversationService.offerPasskeyEnroll.times
        yield assertTrue(result == conversationResult, offerTimes == 1)
      },
      test("denies access when a subsequent registration OTP step has no credential to send to") {
        val env = Env()
        val twoOtpFlow = RegistrationFlow(RegistrationCredential.email, List(RegistrationStep.Otp(), RegistrationStep.Otp()), Set(roleId))
        val pending = registrationRecord.copy(
          credential = Some(Left(email)),
          step = otp,
          registrationStep = Some(0),
          registrationFlow = Some(twoOtpFlow),
        )
        val updatedNoCredential = pending.copy(credential = None)
        val accessDeniedResult = ConversationResult.RenderStep(ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(pending))
          _ <- env.otpConversationService.checkOtp.succeedsWith(ConversationResult.StepPassed(updatedNoCredential))
          _ <- env.otpConversationService.accessDenied.succeedsWith(accessDeniedResult)
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
        yield assertTrue(result == accessDeniedResult)
      },
    ),
    suite("step mismatch metrics label every current step")(
      test("labels a mismatch on the Otp step") {
        val env = Env()
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(otpRecord))
          (result, _) <- env.router.submit(authId, PasswordSubmission(password, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
      test("labels a mismatch on the Password step") {
        val env = Env()
        val passwordStep = ConversationStep.Password(timesSubmitted = 0, oldPasswordChangedAt = None, factorIndex = 0, rateLimitExceeded = false)
        val record = initialRecord.copy(step = passwordStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
      test("labels a mismatch on the SetPassword step") {
        val env = Env()
        val setPasswordStep = ConversationStep.SetPassword(factorIndex = 0, timesSubmitted = 0, rateLimitExceeded = false, passwordReused = false)
        val record = initialRecord.copy(step = setPasswordStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
      test("labels a mismatch on the PasskeyEnroll step") {
        val env = Env()
        val enrollStep = ConversationStep.PasskeyEnroll("req", "{}")
        val record = initialRecord.copy(step = enrollStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
      test("labels a mismatch on the Consent step") {
        val env = Env()
        val consentStep = ConversationStep.Consent(requestedScope = Set(ScopeToken.OpenId), allowPartial = false)
        val record = initialRecord.copy(step = consentStep)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
      test("labels a mismatch on the AccessDenied step") {
        val env = Env()
        val record = initialRecord.copy(step = ConversationStep.AccessDenied)
        for
          _ <- env.otpConversationService.find.succeedsWith(Some(record))
          (result, _) <- env.router.submit(authId, OtpSubmission(otpCode, "test-csrf"), None, None)
        yield assertTrue(result == ConversationResult.BadRequest)
      },
    ),
  )
