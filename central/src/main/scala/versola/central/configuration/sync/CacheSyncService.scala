package versola.central.configuration.sync

import versola.central.configuration.challenges.{ChallengeSettingsService, OtpChallengeService}
import versola.central.configuration.clients.{AuthorizationPresetService, OAuthClientService}
import versola.central.configuration.delivery.DeliverySettingsService
import versola.central.configuration.details.AuthorizationDetailTypeService
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.forms.FormService
import versola.central.configuration.jwks.JwksService
import versola.central.configuration.metadata.ServerMetadataService
import versola.central.configuration.partners.PartnerRegistry
import versola.central.configuration.permissions.PermissionService
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.roles.RoleService
import versola.central.configuration.scopes.OAuthScopeService
import versola.central.configuration.system.SystemSettingsService
import versola.central.configuration.tenants.TenantService
import versola.central.configuration.themes.ThemeService
import versola.central.configuration.topology.CellRegistry
import zio.stream.ZSink
import zio.{Schedule, Scope, Task, UIO, ZIO, ZLayer, durationInt}

trait CacheSyncService:
  def sync(): Task[Unit]

object CacheSyncService:
  def live: ZLayer[
    CacheSyncRepository & TenantService & PermissionService & ResourceService & OAuthClientService & OAuthScopeService & AuthorizationDetailTypeService & RoleService & AuthorizationPresetService & EdgeService & FormService & OtpChallengeService & ChallengeSettingsService & SystemSettingsService & DeliverySettingsService & JwksService & ThemeService & ServerMetadataService & PartnerRegistry & CellRegistry & Scope,
    Nothing,
    CacheSyncService,
  ] =
    ZLayer.fromFunction(Impl(_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _)) >>>
      ZLayer(ZIO.serviceWithZIO[CacheSyncService.Impl](service => service.sync().forkScoped.as(service)))

  class Impl(
      repository: CacheSyncRepository,
      tenantService: TenantService,
      permissionService: PermissionService,
      resourceService: ResourceService,
      clientService: OAuthClientService,
      scopeService: OAuthScopeService,
      authorizationDetailTypeService: AuthorizationDetailTypeService,
      roleService: RoleService,
      presetService: AuthorizationPresetService,
      edgeService: EdgeService,
      formService: FormService,
      otpChallengeService: OtpChallengeService,
      challengeSettingsService: ChallengeSettingsService,
      systemSettingsService: SystemSettingsService,
      deliverySettingsService: DeliverySettingsService,
      jwksService: JwksService,
      themeService: ThemeService,
      serverMetadataService: ServerMetadataService,
      partnerRegistry: PartnerRegistry,
      cellRegistry: CellRegistry,
  ) extends CacheSyncService:

    override def sync(): Task[Unit] =
      repository.getNotifications
        .runForeach {
          case SyncEvent.TenantsUpdated =>
            tenantService.sync().either

          case SyncEvent.EdgesUpdated =>
            edgeService.sync().either

          case SyncEvent.CellsUpdated =>
            cellRegistry.sync().either

          case SyncEvent.JwksUpdated =>
            jwksService.sync().either

          case event: SyncEvent.RolesUpdated =>
            roleService.sync(event).either

          case event: SyncEvent.ClientsUpdated =>
            clientService.sync(event).either

          case event: SyncEvent.PartnersUpdated =>
            partnerRegistry.sync(event).either

          case event: SyncEvent.ScopesUpdated =>
            scopeService.sync(event).either

          case event: SyncEvent.AuthorizationDetailTypesUpdated =>
            authorizationDetailTypeService.sync(event).either

          case event: SyncEvent.PermissionsUpdated =>
            permissionService.sync(event).either

          case event: SyncEvent.ResourcesUpdated =>
            resourceService.sync(event).either

          case event: SyncEvent.PresetsUpdated =>
            presetService.sync(event).either

          case event: SyncEvent.FormsUpdated =>
            formService.sync(event).either

          case event: SyncEvent.OtpTemplatesUpdated =>
            otpChallengeService.sync(event).either

          case event: SyncEvent.ChallengeSettingsUpdated =>
            challengeSettingsService.sync(event).either

          case SyncEvent.ThemesUpdated =>
            themeService.sync().either

          case SyncEvent.SystemSettingsUpdated =>
            systemSettingsService.sync().either

          case SyncEvent.DeliverySettingsUpdated =>
            deliverySettingsService.sync().either

          case SyncEvent.ServerMetadataUpdated =>
            serverMetadataService.sync().either

          case SyncEvent.Unknown =>
            ZIO.unit
        }
        .retry(Schedule.spaced(100.millis))
