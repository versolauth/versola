package versola.central.configuration.permissions

import versola.central.CentralConfig
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.resources.ResourceEndpointId
import versola.central.configuration.sync.{SyncEvent, SyncOps}
import versola.central.configuration.tenants.{TenantId, TenantRepository}
import versola.central.configuration.{CreatePermissionRequest, UpdatePermissionRequest}
import versola.util.ReloadingCache
import zio.stream.ZStream
import zio.{Schedule, Scope, Task, ZIO, ZLayer, durationInt}

trait PermissionService:
  def getTenantPermissions(
      tenantId: TenantId,
      offset: Int,
      limit: Option[Int],
  ): Task[Vector[PermissionRecord]]

  def getPermissionsForSync(edgeId: Option[EdgeId]): Task[Vector[PermissionRecord]]

  /** The endpoints the permissions of `tenantId` named in `permissions` open, as the cache last read them: what a holder of those
    * permissions can call. */
  def getEndpointsForPermissions(tenantId: TenantId, permissions: Set[Permission]): Task[Set[ResourceEndpointId]]

  /** Which of `endpointIds` some permission of any tenant already names, as the cache last read them. */
  def getNamedEndpoints(endpointIds: Set[ResourceEndpointId]): Task[Set[ResourceEndpointId]]

  /** The permissions, of any tenant, that open at least one of `endpointIds`, as the cache last read them: by name, as edge keys them. */
  def getPermissionsOpening(endpointIds: Set[ResourceEndpointId]): Task[Set[Permission]]

  /** The permission as stored now, not as the cache last saw it: a decision about changing a permission is made on the endpoints it
    * opens now. */
  def findPermission(tenantId: TenantId, permission: Permission): Task[Option[PermissionRecord]]

  def createPermission(
      request: CreatePermissionRequest,
  ): Task[Unit]

  def updatePermission(
      request: UpdatePermissionRequest,
  ): Task[Unit]

  def deletePermission(
      tenantId: TenantId,
      permission: Permission,
  ): Task[Unit]

  def sync(
      event: SyncEvent.PermissionsUpdated,
  ): Task[Unit]

  /** Reads the whole cache again from the database, for when notifications may have been missed. */
  def reload: Task[Unit]

object PermissionService:
  def live: ZLayer[PermissionRepository & TenantRepository & Scope & CentralConfig, Throwable, PermissionService] =
    (ZLayer.fromZIO:
      ZIO.serviceWithZIO[CentralConfig](config =>
        ReloadingCache.make[Vector[PermissionRecord]](config.configurationCacheRefreshInterval),
      )
    )
      >>> ZLayer.fromFunction(Impl(_, _, _))

  class Impl(
      cache: ReloadingCache[Vector[PermissionRecord]],
      permissionRepository: PermissionRepository,
      tenantRepository: TenantRepository,
  ) extends PermissionService:
    export permissionRepository.{deletePermission, findPermission}

    override def getTenantPermissions(
        tenantId: TenantId,
        offset: Int,
        limit: Option[Int],
    ): Task[Vector[PermissionRecord]] =
      cache.get.map { records =>
        records
          .filter(_.tenantId == tenantId)
          .slice(offset, limit.fold(records.size)(offset + _))
      }

    override def getEndpointsForPermissions(tenantId: TenantId, permissions: Set[Permission]): Task[Set[ResourceEndpointId]] =
      cache.get.map(_.filter(r => r.tenantId == tenantId && permissions.contains(r.id)).flatMap(_.endpointIds).toSet)

    override def getNamedEndpoints(endpointIds: Set[ResourceEndpointId]): Task[Set[ResourceEndpointId]] =
      cache.get.map(_.flatMap(_.endpointIds).toSet.intersect(endpointIds))

    override def getPermissionsOpening(endpointIds: Set[ResourceEndpointId]): Task[Set[Permission]] =
      cache.get.map(_.filter(_.endpointIds.exists(endpointIds.contains)).map(_.id).toSet)

    override def getPermissionsForSync(edgeId: Option[EdgeId]): Task[Vector[PermissionRecord]] =
      edgeId match
        case None => cache.get
        case Some(id) =>
          for
            permissions <- cache.get
            tenants <- tenantRepository.getAll
            allowedTenantIds = tenants.filter(_.edgeId.contains(id)).map(_.id).toSet
          yield permissions.filter(p => allowedTenantIds.contains(p.tenantId))

    override def createPermission(
        request: CreatePermissionRequest,
    ): Task[Unit] =
      permissionRepository.createPermission(
        tenantId = request.tenantId,
        permission = request.permission,
        description = request.description,
        endpointIds = request.endpointIds,
      )

    override def updatePermission(
        request: UpdatePermissionRequest,
    ): Task[Unit] =
      permissionRepository.updatePermission(
        tenantId = request.tenantId,
        permission = request.permission,
        descriptionPatch = request.description,
        endpointIds = request.endpointIds,
      )

    override def reload: Task[Unit] =
      permissionRepository.getAll.flatMap(cache.set(_))

    override def sync(
        event: SyncEvent.PermissionsUpdated,
    ): Task[Unit] =
      SyncOps.syncCache(event)(
        cache,
        permissionRepository.findPermission(event.tenantId, event.id),
      )
