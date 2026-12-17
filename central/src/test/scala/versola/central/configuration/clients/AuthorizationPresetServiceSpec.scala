package versola.central.configuration.clients

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.configuration.challenges.{
  AuditSettings,
  ChallengeSettingsRecord,
  ChallengeSettingsService,
  EmailRegistration,
  PasskeySettings,
  SecurityProfile,
  SubmissionLimits,
}
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.scopes.ScopeToken
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.{AuthorizationPresetInput, SaveAuthorizationPresetsRequest}
import versola.util.{RedirectUri, ReloadingCache}
import zio.*
import zio.durationInt
import zio.test.*

import java.time.Instant

object AuthorizationPresetServiceSpec extends ZIOSpecDefault, ZIOStubs:

  class Env(initial: Vector[AuthorizationPreset] = Vector.empty):
    val cache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(initial)))
    val presetRepo = stub[AuthorizationPresetRepository]
    val clientService = stub[OAuthClientService]
    val challengeSettingsService = stub[ChallengeSettingsService]
    val service = AuthorizationPresetService.Impl(cache, presetRepo, clientService, challengeSettingsService)

  private val edgeId = EdgeId("edge-1")
  private val tenantId = TenantId("tenant-a")
  private val clientId = ClientId("web-app")

  private val client = OAuthClientRecord(
    id = clientId,
    tenantId = tenantId,
    clientName = Map("en" -> "Web App"),
    redirectUris = Set(RedirectUri("https://example.com/callback")),
    scope = Set(ScopeToken("openid"), ScopeToken("profile")),
    secret = None,
    previousSecret = None,
    accessTokenTtl = 5.minutes,
    refreshTokenTtl = 7776000.seconds,
    permissions = Set.empty,
    theme = "",
    authFlow = Some(AuthFlow.default),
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
    edgeSigningKey = None,
    edgeClientCertificate = None,
    template = None,
    createdAt = Instant.EPOCH,
    themeOverrides = None,
    applicationType = ApplicationType.web,
    partnerId = None,
    approval = ClientApproval.Approved,
  )

  private val validRequest = SaveAuthorizationPresetsRequest(
    clientId = clientId,
    presets = List(
      AuthorizationPresetInput(
        id = PresetId("web-login"),
        description = "Web Login",
        redirectUri = RedirectUri("https://example.com/callback"),
        postLoginRedirectUri = RedirectUri("https://example.com/dashboard"),
        postLogoutRedirectUri = None,
        scope = Set(ScopeToken("openid")),
        responseType = ResponseType.Code,
        uiLocales = None,
        customParameters = Map.empty,
        cookieDomain = None,
        cookiePath = None,
      ),
    ),
  )

  private val preset1 = AuthorizationPreset(
    id = PresetId("web-login"),
    clientId = clientId,
    description = "Web Login",
    redirectUri = RedirectUri("https://example.com/callback"),
    postLoginRedirectUri = RedirectUri("https://example.com/dashboard"),
    postLogoutRedirectUri = None,
    scope = Set(ScopeToken("openid")),
    responseType = ResponseType.Code,
    uiLocales = None,
    customParameters = Map.empty,
    cookieDomain = None,
    cookiePath = None,
  )

  private val challengeSettings = ChallengeSettingsRecord(
    tenantId = tenantId,
    phoneRegions = Nil,
    emailRegistration = EmailRegistration.Closed,
    defaultRoles = Set(ChallengeSettingsRecord.DefaultRoleId),
    submissionLimits = SubmissionLimits.empty,
    otpLength = 6,
    otpResendAfter = 60,
    passkeySettings = PasskeySettings("localhost", "Test", List("http://localhost"), "preferred"),
    authConversationTtlSeconds = 900,
    sessionTtlSeconds = 86400,
    sessionIdleTtlSeconds = None,
    userAgentTtlSeconds = 15552000,
    ipHeader = "X-Real-IP",
    acrVocabulary = None,
    postLogoutRedirectUris = Nil,
    requireDpopNonce = false,
    mtlsCertificateHeader = None,
    mtlsCertificateEncoding = None,
    signingKeyId = None,
    clientAssertionMaxLifetimeSeconds = 300,
    securityProfile = SecurityProfile.fapi2,
    logoLight = None,
    logoDark = None,
    auditSettings = AuditSettings.default,
  )

  override def spec = suite("AuthorizationPresetService")(
    test("reload replaces the cache with what the repository holds") {
      val env = new Env(Vector(preset1))

      for
        _ <- env.presetRepo.getAll.succeedsWith(Vector(preset1.copy(id = PresetId("other"))))
        _ <- env.service.reload
        cached <- env.cache.get
      yield assertTrue(cached == Vector(preset1.copy(id = PresetId("other"))))
    },
    test("save presets successfully when client exists and data is valid") {
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        _ <- env.presetRepo.replace.succeedsWith(())
        _ <- env.presetRepo.getAll.succeedsWith(Vector(preset1))

        result <- env.service.savePresets(validRequest)
      yield assertTrue(result.isRight)
    },
    test("save presets of a client that was stored a moment ago and has not reached the cache yet") {
      val env = Env()
      for
        // the cache has not heard of the client; the repository has it
        _ <- env.clientService.getAllClients.succeedsWith(Vector.empty)
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        _ <- env.presetRepo.replace.succeedsWith(())
        _ <- env.presetRepo.getAll.succeedsWith(Vector(preset1))
        result <- env.service.savePresets(validRequest)
      yield assertTrue(result.isRight, env.clientService.findClientFresh.calls == List(validRequest.clientId), env.presetRepo.replace.calls.size == 1)
    },
    test("registers preset's postLogoutRedirectUri in the tenant's challenge settings whitelist") {
      val uri = "https://example.com/logged-out"
      val request = validRequest.copy(
        presets = validRequest.presets.map(_.copy(postLogoutRedirectUri = Some(RedirectUri(uri)))),
      )
      val savedPreset = preset1.copy(postLogoutRedirectUri = Some(RedirectUri(uri)))
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        _ <- env.presetRepo.replace.succeedsWith(())
        _ <- env.presetRepo.getAll.succeedsWith(Vector(savedPreset))
        _ <- env.challengeSettingsService.getSettings.succeedsWith(Some(challengeSettings))
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())

        result <- env.service.savePresets(request)
      yield assertTrue(
        result.isRight,
        env.challengeSettingsService.upsertSettings.calls == List(
          challengeSettings.copy(postLogoutRedirectUris = List(uri)),
        ),
      )
    },
    test("does not update challenge settings when postLogoutRedirectUri already whitelisted") {
      val uri = "https://example.com/logged-out"
      val request = validRequest.copy(
        presets = validRequest.presets.map(_.copy(postLogoutRedirectUri = Some(RedirectUri(uri)))),
      )
      val savedPreset = preset1.copy(postLogoutRedirectUri = Some(RedirectUri(uri)))
      val settings = challengeSettings.copy(postLogoutRedirectUris = List(uri))
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        _ <- env.presetRepo.replace.succeedsWith(())
        _ <- env.presetRepo.getAll.succeedsWith(Vector(savedPreset))
        _ <- env.challengeSettingsService.getSettings.succeedsWith(Some(settings))

        result <- env.service.savePresets(request)
      yield assertTrue(result.isRight, env.challengeSettingsService.upsertSettings.calls.isEmpty)
    },
    test("does not touch challenge settings when no preset defines a postLogoutRedirectUri") {
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        _ <- env.presetRepo.replace.succeedsWith(())
        _ <- env.presetRepo.getAll.succeedsWith(Vector(preset1))

        result <- env.service.savePresets(validRequest)
      yield assertTrue(
        result.isRight,
        env.challengeSettingsService.getSettings.calls.isEmpty,
        env.challengeSettingsService.upsertSettings.calls.isEmpty,
      )
    },
    test("does nothing when challenge settings are not found for the tenant") {
      val uri = "https://example.com/logged-out"
      val request = validRequest.copy(
        presets = validRequest.presets.map(_.copy(postLogoutRedirectUri = Some(RedirectUri(uri)))),
      )
      val savedPreset = preset1.copy(postLogoutRedirectUri = Some(RedirectUri(uri)))
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        _ <- env.presetRepo.replace.succeedsWith(())
        _ <- env.presetRepo.getAll.succeedsWith(Vector(savedPreset))
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)

        result <- env.service.savePresets(request)
      yield assertTrue(result.isRight, env.challengeSettingsService.upsertSettings.calls.isEmpty)
    },
    test("return error when client not found") {
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector.empty)
        _ <- env.clientService.findClientFresh.succeedsWith(None)

        result <- env.service.savePresets(validRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_ == PresetValidationError.ClientNotFound),
      )
    },
    test("return error when redirect URI not in client's allowed URIs") {
      val invalidRequest = validRequest.copy(
        presets = List(
          AuthorizationPresetInput(
            id = PresetId("invalid"),
            description = "Invalid",
            redirectUri = RedirectUri("https://invalid.com/callback"),
            postLoginRedirectUri = RedirectUri("https://invalid.com/dashboard"),
            postLogoutRedirectUri = None,
            scope = Set(ScopeToken("openid")),
            responseType = ResponseType.Code,
            uiLocales = None,
            customParameters = Map.empty,
            cookieDomain = None,
            cookiePath = None,
          ),
        ),
      )
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        result <- env.service.savePresets(invalidRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_ == PresetValidationError.InvalidRedirectUri),
      )
    },
    test("return error when scope is not subset of client's scope") {
      val invalidRequest = validRequest.copy(
        presets = List(
          AuthorizationPresetInput(
            id = PresetId("invalid"),
            description = "Invalid",
            redirectUri = RedirectUri("https://example.com/callback"),
            postLoginRedirectUri = RedirectUri("https://example.com/dashboard"),
            postLogoutRedirectUri = None,
            scope = Set(ScopeToken("admin")),
            responseType = ResponseType.Code,
            uiLocales = None,
            customParameters = Map.empty,
            cookieDomain = None,
            cookiePath = None,
          ),
        ),
      )
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        result <- env.service.savePresets(invalidRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_ == PresetValidationError.InvalidScope),
      )
    },
    test("return error when preset ID is already used by another client") {
      val existingPreset = preset1.copy(clientId = ClientId("other-client"))
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        _ <- env.presetRepo.getAll.succeedsWith(Vector(existingPreset))
        result <- env.service.savePresets(validRequest)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_ == PresetValidationError.DuplicatePresetId),
        env.presetRepo.replace.calls.isEmpty,
      )
    },
    test("return error when submitted presets contain duplicate IDs") {
      val request = validRequest.copy(presets = validRequest.presets ++ validRequest.presets)
      val env = Env()
      for
        _ <- env.clientService.getAllClients.succeedsWith(Vector(client))
        _ <- env.clientService.findClientFresh.succeedsWith(Some(client))
        result <- env.service.savePresets(request)
      yield assertTrue(
        result.isLeft,
        result.swap.exists(_ == PresetValidationError.DuplicatePresetId),
        env.presetRepo.getAll.calls.isEmpty,
        env.presetRepo.replace.calls.isEmpty,
      )
    },
    test("get client presets from cache") {
      val env = Env(Vector(preset1))
      for
        result <- env.service.getClientPresets(clientId)
      yield assertTrue(result == Vector(preset1))
    },
    test("getPresetsForSync returns all presets when no edge filter") {
      val env = Env(Vector(preset1))
      for
        result <- env.service.getPresetsForSync(None)
      yield assertTrue(result == Vector(preset1))
    },
    test("getPresetsForSync filters by edge id via OAuthClientService") {
      val client2 = client.copy(id = ClientId("client-2"), tenantId = TenantId("tenant-b"))
      val preset2 = preset1.copy(id = PresetId("preset2"), clientId = client2.id)
      val env = Env(Vector(preset1, preset2))
      for
        _ <- env.clientService.getClientsForSync.succeedsWith(Vector(client))
        result <- env.service.getPresetsForSync(Some(edgeId))
      yield assertTrue(result == Vector(preset1))
    },
  )
