package versola.oauth.client

import versola.oauth.client.model.TenantId
import versola.util.{CacheSource, CoreConfig}
import zio.http.Request
import zio.json.JsonCodec
import zio.schema.codec.JsonCodec.zioJsonBinaryCodec
import zio.{Task, URLayer, ZIO, ZLayer}

import java.time.Instant

/** Fetches from central which edges exist and the tenants each is assigned to serve, so auth can
  * tell whether a certificate that names an edge belongs to one central still knows, and for
  * which tenants it may vouch (see `versola.oauth.mtls.EdgeCertificateTrust`).
  *
  * Central holds the edges registry -- deleting an edge there is how an operator cuts it off --
  * and auth is not on that database. This mirrors [[ResourceSyncClient]]: same endpoint shape,
  * same sync credentials, refreshed on the same configuration interval as every other registry
  * auth keeps a copy of. Ids and tenants only: auth recognises an edge by its certificate, not
  * by a key it holds.
  */
trait EdgeRegistrySyncClient extends CacheSource[EdgeRegistrySyncClient.Registry]:
  def getAll: Task[EdgeRegistrySyncClient.Registry]

object EdgeRegistrySyncClient:
  /** What central says of one edge.
    *
    * @param tenantIds the tenants the edge serves
    * @param relaysClientCertificates whether the edge may hand a client's certificate to this cell
    * @param relayTenantIds those of `tenantIds` that accept a client certificate the edge relays
    */
  case class RegisteredEdge(
      tenantIds: Set[TenantId],
      relaysClientCertificates: Boolean,
      relayTenantIds: Set[TenantId],
  )

  /** Central's answer.
    *
    * @param edges the first-party edges, by id: the ones a cell recognises as edges
    * @param certificateBounds by edge id, the time before which a certificate naming that id is nobody's any more. Kept
    *   apart from `edges`: central holds a bound for a partner's edge and for an id whose edge was deleted too, neither
    *   of which is an edge to a cell
    */
  case class Registry(edges: Map[String, RegisteredEdge], certificateBounds: Map[String, Instant])

  object Registry:
    val empty: Registry = Registry(Map.empty, Map.empty)

    /** These edges and no bound. */
    def of(edges: Map[String, RegisteredEdge]): Registry = Registry(edges, Map.empty)

  object RegisteredEdge:
    /** An edge that serves `tenantIds` and nothing more is said of. */
    def serving(tenantIds: Set[TenantId]): RegisteredEdge =
      RegisteredEdge(tenantIds = tenantIds, relaysClientCertificates = false, relayTenantIds = Set.empty)

  val live: URLayer[CoreConfig & CentralSyncTokenService, EdgeRegistrySyncClient] =
    ZLayer.fromFunction(Impl(_, _))

  class Impl(
      config: CoreConfig,
      centralSyncTokenService: CentralSyncTokenService,
  ) extends EdgeRegistrySyncClient:
    private val RegistryURL = config.central.url / "configuration" / "edges" / "registry"

    override def getAll: Task[Registry] =
      ZIO.scoped:
        centralSyncTokenService.syncRequest(Request.get(RegistryURL)).flatMap(_.bodyAs[RegistryResponse])
      .map: response =>
        Registry(
          edges = response.edges.map(entry =>
            entry.id -> RegisteredEdge(
              tenantIds = entry.tenantIds.map(TenantId(_)).toSet,
              relaysClientCertificates = entry.relaysClientCertificates.contains(true),
              relayTenantIds = entry.relayTenantIds.toList.flatten.map(TenantId(_)).toSet,
            ),
          ).toMap,
          certificateBounds = response.certificateBounds.toList.flatten.map(bound => bound.edgeId -> bound.notBefore).toMap,
        )

    /** The fields about relaying and the bounds are optional because this is also what the configuration snapshot holds,
      * and a snapshot saved by a build before them is replayed when central cannot be reached at start. A body without
      * them says nothing of relaying, which is read as no permission, no consent and no bound: nothing is relayed on the
      * strength of an answer that does not say so. */
    private case class RegistryEntry(
        id: String,
        tenantIds: List[String],
        relaysClientCertificates: Option[Boolean],
        relayTenantIds: Option[List[String]],
    ) derives JsonCodec

    private case class CertificateBound(edgeId: String, notBefore: Instant) derives JsonCodec

    private case class RegistryResponse(
        edges: List[RegistryEntry],
        certificateBounds: Option[List[CertificateBound]],
    ) derives JsonCodec
