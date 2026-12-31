package versola.central.configuration.tenants

import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestCentralConfig
import versola.central.configuration.challenges.{
  AuditSettings,
  ChallengeSettingsRecord,
  ChallengeSettingsService,
  EmailRegistration,
  PasskeySettings,
  SecurityProfile,
  SubmissionLimits,
}
import versola.central.configuration.edges.{EdgeGroupId, EdgeGroupKind, EdgeGroupRecord, EdgeGroupRepository}
import versola.central.configuration.jwks.{JwksRecord, JwksRepository}
import versola.central.configuration.permissions.{Permission, PermissionRecord, PermissionRepository}
import versola.central.configuration.resources.ResourceEndpointId
import versola.central.configuration.roles.{BuiltInAccess, RoleId, RoleRecord, RoleRepository}
import versola.central.configuration.{CreateTenantRequest, UpdateTenantRequest}
import versola.central.users.UserId
import versola.util.http.BadRequest
import versola.util.{ReloadingCache, Secret}
import zio.*
import zio.json.ast.Json
import zio.test.*

object TenantServiceSpec extends ZIOSpecDefault, ZIOStubs:
  private val tenant1 = TenantId("tenant-a")
  private val tenant2 = TenantId("tenant-b")

  private val tenantRecord1 = TenantRecord(tenant1, "Tenant A", None)
  private val tenantRecord2 = TenantRecord(tenant2, "Tenant B", None)

  private val createRequest =
    CreateTenantRequest(tenant1, "Tenant A", None, None, UserId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-0000000000a1")))

  private def signableKey(kid: String, alg: String) = JwksRecord(
    kid = kid,
    jwk = Json.Obj("kid" -> Json.Str(kid), "kty" -> Json.Str("RSA"), "alg" -> Json.Str(alg)),
    privateKey = Some(Secret.fromString("encrypted-pkcs8")),
  )
  private val updateRequest = UpdateTenantRequest(tenant1, "Updated Tenant A", None)

  private def settingsOf(profile: SecurityProfile) = ChallengeSettingsRecord(
    tenantId = tenant1,
    phoneRegions = Nil,
    emailRegistration = EmailRegistration.Closed,
    defaultRoles = Set(ChallengeSettingsRecord.DefaultRoleId),
    submissionLimits = SubmissionLimits.recommended,
    otpLength = 6,
    otpResendAfter = 60,
    passkeySettings = PasskeySettings("", "Versola", Nil, "preferred"),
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
    securityProfile = profile,
    logoLight = None,
    logoDark = None,
    auditSettings = AuditSettings.default,
  )

  class Env(initial: Vector[TenantRecord] = Vector.empty, builtInAccess: BuiltInAccess = BuiltInAccess.empty):
    val cache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(initial)))
    val repository = stub[TenantRepository]
    val challengeSettingsService = stub[ChallengeSettingsService]
    val jwksRepository = stub[JwksRepository]
    val edgeGroupRepository = stub[EdgeGroupRepository]
    val permissionRepository = stub[PermissionRepository]
    val roleRepository = stub[RoleRepository]
    val service =
      TenantService.Impl(
        cache = cache,
        tenantRepository = repository,
        edgeGroupRepository = edgeGroupRepository,
        challengeSettingsService = challengeSettingsService,
        jwksRepository = jwksRepository,
        permissionRepository = permissionRepository,
        roleRepository = roleRepository,
        builtInAccess = builtInAccess,
        config = TestCentralConfig.config,
      )

  def spec = suite("TenantService")(
    test("getAllTenants returns cached tenants sorted by id") {
      val env = new Env(Vector(tenantRecord2, tenantRecord1))

      for
        result <- env.service.getAllTenants
      yield assertTrue(result == Vector(tenantRecord1, tenantRecord2))
    },
    test("createTenant delegates request fields to repository and seeds challenge settings") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest)
      yield assertTrue(
        env.repository.createTenant.calls == List((tenant1, "Tenant A", None)),
        env.challengeSettingsService.upsertSettings.calls ==
          List(ChallengeSettingsRecord(
            tenantId = tenant1,
            phoneRegions = Nil,
            emailRegistration = EmailRegistration.Closed,
            defaultRoles = Set(ChallengeSettingsRecord.DefaultRoleId),
            submissionLimits = SubmissionLimits.recommended,
            otpLength = 6,
            otpResendAfter = 60,
            passkeySettings = PasskeySettings("", "Versola", Nil, "preferred"),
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
            // a new tenant keeps an audit log, without the refreshes
            auditSettings = AuditSettings(log = true, tokenRefresh = false),
          )),
      )
    },
    test("createTenant always seeds the recommended submission limits -- the request has no override for them") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest)
      yield assertTrue(
        env.challengeSettingsService.upsertSettings.calls.map(_.submissionLimits) == List(SubmissionLimits.recommended),
      )
    },
    // Left unset, a new tenant would fall back to auth's legacy configured key, signing
    // under whatever algorithm that key is rather than the one the deployment prefers.
    test("createTenant starts the tenant on the key the deployment prefers") {
      val env = new Env()
      val keys = Vector(
        signableKey("rs-kid", "RS256"),
        signableKey("ps-kid", "PS256"),
        signableKey("es-kid", "ES256"),
      )

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(keys)
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest)
      yield assertTrue(
        env.challengeSettingsService.upsertSettings.calls.map(_.signingKeyId) == List(Some("es-kid")),
      )
    },
    // The state of a deployment seeded from `bootstrap.jwks`: central holds no private half
    // for anything, so there is nothing to select and auth's own key is all there is.
    test("createTenant selects nothing when every stored key is verify-only") {
      val env = new Env()
      val verifyOnly = signableKey("ps-kid", "PS256").copy(privateKey = None)

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(Vector(verifyOnly))
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest)
      yield assertTrue(
        env.challengeSettingsService.upsertSettings.calls.map(_.signingKeyId) == List(None),
      )
    },
    // The profile is chosen here and nowhere after: it is the one thing a tenant's challenge
    // settings can never be edited to.
    test("createTenant seeds the profile the request names") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest.copy(securityProfile = Some(SecurityProfile.standard)))
      yield assertTrue(
        env.challengeSettingsService.upsertSettings.calls.map(_.securityProfile) == List(SecurityProfile.standard),
      )
    },
    test("createTenant gives the tenant the built-in permissions and roles, the registration role among them") {
      val endpoint = ResourceEndpointId(java.util.UUID.fromString("00000000-0000-0000-0000-000000000001"))
      val read = Permission("users:read")
      val account = Permission("auth-settings:manage")
      val catalog = BuiltInAccess(
        permissions = List((read, Map("en" -> "View users"), Set(endpoint)), (account, Map("en" -> "Own account"), Set.empty)),
        roles = List(
          (RoleId("support"), Map("en" -> "Support"), List(read)),
          (ChallengeSettingsRecord.DefaultRoleId, Map("en" -> "User"), List(account)),
        ),
      )
      val env = new Env(builtInAccess = catalog)

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.permissionRepository.findPermission.succeedsWith(None)
        _ <- env.permissionRepository.createPermission.succeedsWith(())
        _ <- env.roleRepository.findRole.succeedsWith(None)
        _ <- env.roleRepository.createRole.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest)
      yield assertTrue(
        env.permissionRepository.createPermission.calls ==
          List(
            (tenant1, read, Map("en" -> "View users"), Set(endpoint)),
            (tenant1, account, Map("en" -> "Own account"), Set.empty[ResourceEndpointId]),
          ),
        env.roleRepository.createRole.calls ==
          List(
            (tenant1, RoleId("support"), Map("en" -> "Support"), List(read), true),
            (tenant1, ChallengeSettingsRecord.DefaultRoleId, Map("en" -> "User"), List(account), true),
          ),
      )
    },
    test("createTenant leaves a built-in permission and role that the tenant already has as it is") {
      val read = Permission("users:read")
      val catalog = BuiltInAccess(
        permissions = List((read, Map("en" -> "View users"), Set.empty)),
        roles = List((RoleId("support"), Map("en" -> "Support"), List(read))),
      )
      val env = new Env(builtInAccess = catalog)
      val permission = PermissionRecord(tenant1, read, Map("en" -> "edited"), Set.empty)
      val role = RoleRecord(RoleId("support"), tenant1, Map("en" -> "edited"), Set.empty, active = false)

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.permissionRepository.findPermission.succeedsWith(Some(permission))
        _ <- env.roleRepository.findRole.succeedsWith(Some(role))
        _ <- env.jwksRepository.getAll.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest)
      yield assertTrue(
        env.permissionRepository.createPermission.calls.isEmpty,
        env.permissionRepository.upsertPermission.calls.isEmpty,
        env.roleRepository.createRole.calls.isEmpty,
        env.roleRepository.upsertRole.calls.isEmpty,
      )
    },
    test("createTenant refuses a different profile for a tenant that already has settings, changing nothing") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(Some(settingsOf(SecurityProfile.fapi2)))
        result <- env.service.createTenant(createRequest.copy(securityProfile = Some(SecurityProfile.standard))).either
        tenantWrites = env.repository.createTenant.times
        settingsWrites = env.challengeSettingsService.upsertSettings.times
      yield assertTrue(
        result.left.toOption.exists(_.getMessage.contains("cannot be changed after the tenant is created")),
        tenantWrites == 0,
        settingsWrites == 0,
      )
    },
    // Two creations of the same tenant under different profiles, each reading no settings yet:
    // the write of the second is the one that refuses, and it is the caller's error to fix.
    test("createTenant refuses with a bad request when a concurrent creation stored another profile first") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.upsertSettings.failsWith(
          ChallengeSettingsService.ValidationError.SecurityProfileFixed(tenant1.toString),
        )
        result <- env.service.createTenant(createRequest.copy(securityProfile = Some(SecurityProfile.standard))).either
      yield assertTrue(
        result.left.toOption.exists(_.isInstanceOf[BadRequest]),
        result.left.toOption.exists(_.getMessage.contains("cannot be changed after the tenant is created")),
      )
    },
    // A retry that finishes a half-made tenant names the profile again, or nothing at all.
    test("createTenant for a tenant that already has settings leaves its settings, roles and permissions as they are") {
      val read = Permission("users:read")
      val catalog = BuiltInAccess(
        permissions = List((read, Map("en" -> "View users"), Set.empty)),
        roles = List((RoleId("support"), Map("en" -> "Support"), List(read))),
      )
      val env = new Env(builtInAccess = catalog)

      for
        _ <- env.challengeSettingsService.getSettings.succeedsWith(Some(settingsOf(SecurityProfile.standard)))
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.service.createTenant(createRequest)
      yield assertTrue(
        env.challengeSettingsService.upsertSettings.calls.isEmpty,
        env.permissionRepository.createPermission.calls.isEmpty,
        env.permissionRepository.upsertPermission.calls.isEmpty,
        env.roleRepository.createRole.calls.isEmpty,
        env.roleRepository.upsertRole.calls.isEmpty,
      )
    },
    test("getTenantSummaries reads each tenant's profile and signing key off the settings cache") {
      val env = new Env(Vector(tenantRecord2, tenantRecord1))
      val settings1 = settingsOf(SecurityProfile.standard).copy(signingKeyId = Some("key-1"))
      val settings2 = settingsOf(SecurityProfile.fapi2).copy(tenantId = tenant2)

      for
        _ <- env.challengeSettingsService.getAllSettings.succeedsWith(Vector(settings2, settings1))
        result <- env.service.getTenantSummaries
      yield assertTrue(
        result == Vector(
          TenantSummary(tenantRecord1, SecurityProfile.standard, Some("key-1")),
          TenantSummary(tenantRecord2, SecurityProfile.fapi2, None),
        ),
        env.challengeSettingsService.getSettings.calls.isEmpty,
      )
    },
    test("getTenantSummaries looks up a tenant the settings cache has not caught up with") {
      val env = new Env(Vector(tenantRecord1, tenantRecord2))
      val settings1 = settingsOf(SecurityProfile.fapi2).copy(signingKeyId = Some("key-1"))
      val settings2 = settingsOf(SecurityProfile.standard).copy(tenantId = tenant2, signingKeyId = Some("key-2"))

      for
        _ <- env.challengeSettingsService.getAllSettings.succeedsWith(Vector(settings1))
        _ <- env.challengeSettingsService.getSettings.succeedsWith(Some(settings2))
        result <- env.service.getTenantSummaries
      yield assertTrue(
        result == Vector(
          TenantSummary(tenantRecord1, SecurityProfile.fapi2, Some("key-1")),
          TenantSummary(tenantRecord2, SecurityProfile.standard, Some("key-2")),
        ),
        env.challengeSettingsService.getSettings.calls == List(tenant2),
      )
    },
    test("getTenantSummaries reports the default profile and no key for a tenant without settings") {
      val env = new Env(Vector(tenantRecord1))

      for
        _ <- env.challengeSettingsService.getAllSettings.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        result <- env.service.getTenantSummaries
      yield assertTrue(result == Vector(TenantSummary(tenantRecord1, ChallengeSettingsRecord.DefaultSecurityProfile, None)))
    },
    test("updateTenant delegates request fields to repository") {
      val env = new Env()

      for
        _ <- env.repository.updateTenant.succeedsWith(())
        _ <- env.service.updateTenant(updateRequest)
      yield assertTrue(env.repository.updateTenant.calls == List((tenant1, "Updated Tenant A", None)))
    },
    // #557: a tenant is served by a group of edges, and only by one of the operator's own.
    test("createTenant and updateTenant store the operator's group the request names") {
      val env = new Env()
      val group = EdgeGroupId("almaty")

      for
        _ <- env.edgeGroupRepository.find.succeedsWith(Some(EdgeGroupRecord(group, EdgeGroupKind.FirstParty)))
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        _ <- env.repository.createTenant.succeedsWith(())
        _ <- env.repository.updateTenant.succeedsWith(())
        _ <- env.jwksRepository.getAll.succeedsWith(Vector.empty)
        _ <- env.challengeSettingsService.upsertSettings.succeedsWith(())
        _ <- env.service.createTenant(createRequest.copy(edgeGroupId = Some(group)))
        _ <- env.service.updateTenant(updateRequest.copy(edgeGroupId = Some(group)))
      yield assertTrue(
        env.edgeGroupRepository.find.calls == List(group, group),
        env.repository.createTenant.calls == List((tenant1, "Tenant A", Some(group))),
        env.repository.updateTenant.calls == List((tenant1, "Updated Tenant A", Some(group))),
      )
    },
    test("createTenant and updateTenant refuse a partner's group with a bad request, writing nothing") {
      val env = new Env()
      val group = EdgeGroupId("partner-acme")

      for
        _ <- env.edgeGroupRepository.find.succeedsWith(Some(EdgeGroupRecord(group, EdgeGroupKind.Partner)))
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        created <- env.service.createTenant(createRequest.copy(edgeGroupId = Some(group))).either
        updated <- env.service.updateTenant(updateRequest.copy(edgeGroupId = Some(group))).either
      yield assertTrue(
        created.left.exists(_.isInstanceOf[BadRequest]),
        updated.left.exists(_.isInstanceOf[BadRequest]),
        env.repository.createTenant.calls.isEmpty,
        env.repository.updateTenant.calls.isEmpty,
        env.challengeSettingsService.upsertSettings.calls.isEmpty,
      )
    },
    test("createTenant and updateTenant refuse a group that does not exist with a bad request, writing nothing") {
      val env = new Env()
      val group = EdgeGroupId("nowhere")

      for
        _ <- env.edgeGroupRepository.find.succeedsWith(None)
        _ <- env.challengeSettingsService.getSettings.succeedsWith(None)
        created <- env.service.createTenant(createRequest.copy(edgeGroupId = Some(group))).either
        updated <- env.service.updateTenant(updateRequest.copy(edgeGroupId = Some(group))).either
      yield assertTrue(
        created.left.exists(_.isInstanceOf[BadRequest]),
        updated.left.exists(_.isInstanceOf[BadRequest]),
        env.repository.createTenant.calls.isEmpty,
        env.repository.updateTenant.calls.isEmpty,
      )
    },
    test("a tenant that names no group is stored without asking which groups exist") {
      val env = new Env()

      for
        _ <- env.repository.updateTenant.succeedsWith(())
        _ <- env.service.updateTenant(updateRequest)
      yield assertTrue(env.edgeGroupRepository.find.calls.isEmpty)
    },
    test("deleteTenant delegates id to repository") {
      val env = new Env()

      for
        _ <- env.repository.deleteTenant.succeedsWith(())
        _ <- env.service.deleteTenant(tenant1)
      yield assertTrue(env.repository.deleteTenant.calls == List(tenant1))
    },
    test("sync reloads cache from repository") {
      val env = new Env()
      val refreshed = Vector(tenantRecord1, tenantRecord2)

      for
        _ <- env.repository.getAll.succeedsWith(refreshed)
        _ <- env.service.sync()
        cached <- env.cache.get
      yield assertTrue(cached == refreshed)
    },
  )
