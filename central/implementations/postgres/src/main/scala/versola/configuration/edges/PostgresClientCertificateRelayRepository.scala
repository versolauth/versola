package versola.configuration.edges

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.edges.{ClientCertificateRelayRepository, EdgeCertificateRelay, EdgeId}
import versola.central.configuration.tenants.TenantId
import versola.util.postgres.BasicCodecs
import zio.{Task, ZLayer}

import java.time.Instant

class PostgresClientCertificateRelayRepository(xa: TransactorZIO) extends ClientCertificateRelayRepository, BasicCodecs:
  given DbCodec[EdgeId] = DbCodec.StringCodec.biMap(EdgeId(_), identity[String])
  given DbCodec[TenantId] = DbCodec.StringCodec.biMap(TenantId(_), identity[String])
  given DbCodec[Instant] = DbCodec.InstantCodec

  override def edges: Task[Vector[EdgeCertificateRelay]] =
    xa.connectMeasured("get-edge-certificate-relays"):
      sql"""
        SELECT edge_id, relays_client_certificates
        FROM edge_certificate_relays
        ORDER BY edge_id
      """.query[(EdgeId, Boolean)].run().map(EdgeCertificateRelay(_, _))

  override def storeEdge(relay: EdgeCertificateRelay): Task[Unit] =
    xa.connectMeasured("store-edge-certificate-relay"):
      sql"""
        INSERT INTO edge_certificate_relays (edge_id, relays_client_certificates)
        VALUES (${relay.edgeId}, ${relay.relaysClientCertificates})
        ON CONFLICT (edge_id) DO UPDATE SET relays_client_certificates = EXCLUDED.relays_client_certificates
      """.update.run()
    .unit

  override def bounds: Task[Map[EdgeId, Instant]] =
    xa.connectMeasured("get-edge-certificate-bounds"):
      sql"SELECT edge_id, not_before FROM edge_certificate_bounds".query[(EdgeId, Instant)].run().toMap

  override def findBound(edgeId: EdgeId): Task[Option[Instant]] =
    xa.connectMeasured("find-edge-certificate-bound"):
      sql"SELECT not_before FROM edge_certificate_bounds WHERE edge_id = $edgeId".query[Instant].run().headOption

  override def storeBound(edgeId: EdgeId, notBefore: Instant): Task[Unit] =
    xa.connectMeasured("store-edge-certificate-bound"):
      sql"""
        INSERT INTO edge_certificate_bounds (edge_id, not_before)
        VALUES ($edgeId, $notBefore)
        ON CONFLICT (edge_id) DO UPDATE SET not_before = EXCLUDED.not_before
      """.update.run()
    .unit

  override def removeBound(edgeId: EdgeId): Task[Unit] =
    xa.connectMeasured("remove-edge-certificate-bound"):
      sql"DELETE FROM edge_certificate_bounds WHERE edge_id = $edgeId".update.run()
    .unit

  override def tenants: Task[Set[TenantId]] =
    xa.connectMeasured("get-client-certificate-relay-tenants"):
      sql"SELECT tenant_id FROM client_certificate_relay_tenants".query[TenantId].run().toSet

  override def acceptsTenant(tenantId: TenantId): Task[Boolean] =
    xa.connectMeasured("find-client-certificate-relay-tenant"):
      sql"SELECT tenant_id FROM client_certificate_relay_tenants WHERE tenant_id = $tenantId".query[TenantId].run().nonEmpty

  override def acceptTenant(tenantId: TenantId, at: Instant): Task[Unit] =
    xa.connectMeasured("accept-client-certificate-relay-tenant"):
      sql"""
        INSERT INTO client_certificate_relay_tenants (tenant_id, accepted_at)
        VALUES ($tenantId, $at)
        ON CONFLICT (tenant_id) DO NOTHING
      """.update.run()
    .unit

  override def withdrawTenant(tenantId: TenantId): Task[Unit] =
    xa.connectMeasured("withdraw-client-certificate-relay-tenant"):
      sql"DELETE FROM client_certificate_relay_tenants WHERE tenant_id = $tenantId".update.run()
    .unit

object PostgresClientCertificateRelayRepository:
  def live: ZLayer[TransactorZIO, Nothing, ClientCertificateRelayRepository] =
    ZLayer.fromFunction(PostgresClientCertificateRelayRepository(_))
