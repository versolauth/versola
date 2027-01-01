package versola.edge

import versola.edge.model.{PermissionId, ResourceEndpointId, TenantId}
import versola.util.CacheSource
import zio.http.{Client, Header, Request}
import zio.json.JsonCodec
import zio.schema.codec.JsonCodec.zioJsonBinaryCodec
import zio.{Task, URLayer, ZIO, ZLayer}

import java.util.UUID

/** Syncs permission → endpoint ID mappings from central. A permission is a tenant's: two tenants may each hold one of the same id, opening
  * different endpoints, so the key is the pair and never the id alone. */
trait PermissionsSyncClient extends CacheSource[Map[(TenantId, PermissionId), Set[ResourceEndpointId]]]:
  def getAll: Task[Map[(TenantId, PermissionId), Set[ResourceEndpointId]]] // (tenantId, permissionId) → endpointIds

object PermissionsSyncClient:
  val live: URLayer[Client & EdgeConfig & CentralSyncTokenService, PermissionsSyncClient] =
    ZLayer.fromFunction(Impl(_, _, _))

  class Impl(
      httpClient: Client,
      config: EdgeConfig,
      centralSyncTokenService: CentralSyncTokenService,
  ) extends PermissionsSyncClient:
    private val PermissionsURL = config.syncUrl("permissions")

    override def getAll: Task[Map[(TenantId, PermissionId), Set[ResourceEndpointId]]] =
      for
        token <- centralSyncTokenService.getToken
        request = Request.get(PermissionsURL).addHeader(Header.Authorization.Bearer(token))
        body <- ZIO.scoped(centralSyncTokenService.syncRequest(httpClient, request).flatMap(_.bodyAs[GetPermissionsSyncResponse]))
      yield body.permissions
        .map(p => (p.tenantId, PermissionId(p.id)) -> p.endpointIds.map(ResourceEndpointId(_)))
        .toMap

    private case class PermissionSyncRecord(
        tenantId: TenantId,
        id: String,
        endpointIds: Set[UUID],
    ) derives JsonCodec

    private case class GetPermissionsSyncResponse(
        permissions: Vector[PermissionSyncRecord],
    ) derives JsonCodec
