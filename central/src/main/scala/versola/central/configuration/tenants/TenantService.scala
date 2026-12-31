package versola.central.configuration.tenants

import versola.central.CentralConfig
import versola.central.configuration.challenges.{
  AuditSettings,
  ChallengeSettingsRecord,
  ChallengeSettingsService,
  EmailRegistration,
  PasskeySettings,
  SubmissionLimits,
}
import versola.central.configuration.edges.{EdgeGroupId, EdgeGroupKind, EdgeGroupRepository}
import versola.central.configuration.jwks.{JwksRecord, JwksRepository}
import versola.central.configuration.permissions.PermissionRepository
import versola.central.configuration.roles.{BuiltInAccess, RoleRepository}
import versola.central.configuration.{CreateTenantRequest, UpdateTenantRequest}
import versola.util.ReloadingCache
import versola.util.http.BadRequest
import zio.{Schedule, Scope, Task, ZIO, ZLayer, durationInt}

trait TenantService:
  def getAllTenants: Task[Vector[TenantRecord]]

  /** Every tenant with its security profile and signing key, read off the challenge-settings
    * cache: one in-memory read for the lot, and a repository lookup only for a tenant the
    * cache has not caught up with yet (one created moments ago). */
  def getTenantSummaries: Task[Vector[TenantSummary]]

  /** Always seeds the new tenant's challenge settings with `SubmissionLimits.recommended` --
    * `CreateTenantRequest` takes no override for this, so a tenant is never created with a
    * caller-supplied (and potentially invalid) rate-limit configuration.
    */
  def createTenant(
      request: CreateTenantRequest,
  ): Task[Unit]

  def updateTenant(
      request: UpdateTenantRequest,
  ): Task[Unit]

  def deleteTenant(
      id: TenantId,
  ): Task[Unit]

  def sync(): Task[Unit]

object TenantService:
  def live: ZLayer[
    TenantRepository & EdgeGroupRepository & ChallengeSettingsService & JwksRepository & PermissionRepository & RoleRepository & BuiltInAccess &
      Scope & CentralConfig,
    Throwable,
    TenantService,
  ] =
    (ZLayer.fromZIO:
      ZIO.serviceWithZIO[CentralConfig](config =>
        ReloadingCache.make[Vector[TenantRecord]](config.configurationCacheRefreshInterval),
      )
    )
      >>> ZLayer.fromFunction(Impl(_, _, _, _, _, _, _, _, _))

  class Impl(
      cache: ReloadingCache[Vector[TenantRecord]],
      tenantRepository: TenantRepository,
      edgeGroupRepository: EdgeGroupRepository,
      challengeSettingsService: ChallengeSettingsService,
      jwksRepository: JwksRepository,
      permissionRepository: PermissionRepository,
      roleRepository: RoleRepository,
      builtInAccess: BuiltInAccess,
      config: CentralConfig,
  ) extends TenantService:
    export tenantRepository.deleteTenant

    def getAllTenants: Task[Vector[TenantRecord]] =
      cache.get.map(_.sortBy(_.id))

    override def getTenantSummaries: Task[Vector[TenantSummary]] =
      for
        tenants <- getAllTenants
        cached <- challengeSettingsService.getAllSettings
        settingsByTenant = cached.map(settings => settings.tenantId -> settings).toMap
        summaries <- ZIO.foreach(tenants): tenant =>
          settingsByTenant.get(tenant.id)
            .fold(challengeSettingsService.getSettings(tenant.id))(settings => ZIO.some(settings))
            .map: settings =>
              TenantSummary(
                tenant,
                // No settings row reads as the profile the tenant would be created with, as
                // `ChallengeSettingsService.getSecurityProfile` answers for it.
                settings.fold(ChallengeSettingsRecord.DefaultSecurityProfile)(_.securityProfile),
                settings.flatMap(_.signingKeyId),
              )
      yield summaries

    override def createTenant(
        request: CreateTenantRequest,
    ): Task[Unit] =
      for
        // A retry finishes a creation that failed half way (a tenant without settings). The profile is fixed at creation: a
        // request that names a different one for a tenant that already has settings is refused, and one that names none keeps
        // the one it has. The check is repeated by the write itself, which leaves a stored profile alone: a creation racing
        // this one under another profile is refused there.
        existing <- challengeSettingsService.getSettings(request.id)
        profile = request.securityProfile
          .orElse(existing.map(_.securityProfile))
          .getOrElse(ChallengeSettingsRecord.DefaultSecurityProfile)
        _ <- ZIO.foreachDiscard(existing.filter(_.securityProfile != profile)): current =>
          ZIO.fail(BadRequest(
            s"tenant '${request.id}' already exists with securityProfile ${current.securityProfile}, " +
              "which cannot be changed after the tenant is created",
          ))
        _ <- servedByOperator(request.edgeGroupId)
        _ <- tenantRepository.createTenant(id = request.id, description = request.description, edgeGroupId = request.edgeGroupId)
        // A tenant that has settings exists: calling this again does not touch what an administrator changed there, neither the
        // settings nor the roles and permissions. A creation that failed before its settings were written has none, and a call
        // finishes it.
        _ <- ZIO.when(existing.isEmpty):
          for
            // The permissions and roles every tenant starts with, the one that self-registered accounts get among them (the
            // tenant's `defaultRoles` below name it).
            _ <- builtInAccess.seedMissing(request.id, permissionRepository, roleRepository)
            // A new tenant starts on the same key the rest of the deployment prefers. Left unset it would instead fall back to
            // auth's legacy configured key, quietly signing under an algorithm nobody chose for it.
            keys <- jwksRepository.getAll
            _ <- challengeSettingsService.upsertSettings(
              defaultChallengeSettings(request.id, SubmissionLimits.recommended)
                .copy(signingKeyId = JwksRecord.preferredSigningKey(keys).map(_.kid), securityProfile = profile),
            ).mapError:
              case error: ChallengeSettingsService.ValidationError.SecurityProfileFixed => BadRequest(error.message)
              case other => other
          yield ()
      yield ()

    override def updateTenant(
        request: UpdateTenantRequest,
    ): Task[Unit] =
      servedByOperator(request.edgeGroupId) *>
        tenantRepository.updateTenant(id = request.id, description = request.description, edgeGroupId = request.edgeGroupId)

    /** A tenant is served by one of the operator's own groups of edges (#557). A partner's group is refused: its edges
      * read nothing of a tenant from central, so naming it would leave the tenant served by no edge while saying
      * otherwise. */
    private def servedByOperator(edgeGroupId: Option[EdgeGroupId]): Task[Unit] =
      ZIO.foreachDiscard(edgeGroupId): id =>
        edgeGroupRepository.find(id).flatMap:
          case None => ZIO.fail(BadRequest(s"edge group '$id' does not exist"))
          case Some(group) if group.kind != EdgeGroupKind.FirstParty =>
            ZIO.fail(BadRequest(s"edge group '$id' is a partner's: a tenant is served by one of the operator's own groups"))
          case Some(_) => ZIO.unit

    override def sync(): Task[Unit] =
      for
        tenants <- tenantRepository.getAll
        _ <- cache.set(tenants)
      yield ()

    /** Everything but the caller-supplied rate limits mirrors `BootstrapService`'s defaults
      * for the seed tenant -- this is that same baseline made available to every tenant
      * created afterward, editable later via the challenge-settings console.
      */
    private def defaultChallengeSettings(
        tenantId: TenantId,
        submissionLimits: SubmissionLimits,
    ): ChallengeSettingsRecord =
      ChallengeSettingsRecord(
        tenantId = tenantId,
        phoneRegions = List.empty,
        emailRegistration = EmailRegistration.Closed,
        defaultRoles = Set(ChallengeSettingsRecord.DefaultRoleId),
        submissionLimits = submissionLimits,
        otpLength = 6,
        otpResendAfter = 60,
        // rpId/origins are a per-deployment web origin, not a per-tenant one (every tenant
        // is served from the same identity domain) -- reuse the bootstrap-seeded value when
        // present. When absent, leave it empty rather than guessing: the operator fills it
        // in via the challenge-settings console before offering passkey login to this
        // tenant, exactly as they already must review `postLogoutRedirectUris` below.
        passkeySettings = PasskeySettings(
          rpId = config.bootstrap.map(_.passkey.rpId).getOrElse(""),
          rpName = "Versola",
          origins = config.bootstrap.map(_.passkey.origins).getOrElse(Nil),
          userVerification = "preferred",
        ),
        authConversationTtlSeconds = 900,
        sessionTtlSeconds = 86400,
        sessionIdleTtlSeconds = None,
        userAgentTtlSeconds = 15552000,
        ipHeader = "X-Real-IP",
        acrVocabulary = None,
        postLogoutRedirectUris = Nil,
        // Off, like every tenant that existed before the switch did: it is turned on per
        // tenant once that tenant's clients are known to retry on `use_dpop_nonce`.
        requireDpopNonce = false,
        // Null until an operator names the header their proxy forwards a terminated
        // certificate in; until then this tenant terminates no mutual TLS.
        mtlsCertificateHeader = None,
        mtlsCertificateEncoding = None,
        // Set by `createTenant` from the stored key set; this baseline cannot know which
        // keys exist.
        signingKeyId = None,
        clientAssertionMaxLifetimeSeconds = ChallengeSettingsRecord.DefaultClientAssertionMaxLifetimeSeconds,
        securityProfile = ChallengeSettingsRecord.DefaultSecurityProfile,
        logoLight = None,
        logoDark = None,
        auditSettings = AuditSettings.default,
      )
