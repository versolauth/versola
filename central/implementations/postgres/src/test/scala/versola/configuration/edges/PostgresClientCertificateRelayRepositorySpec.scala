package versola.configuration.edges

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.central.configuration.edges.ClientCertificateRelayRepositorySpec
import versola.configuration.tenants.PostgresTenantRepository
import versola.util.postgres.PostgresSpec
import zio.*

object PostgresClientCertificateRelayRepositorySpec extends PostgresSpec, ClientCertificateRelayRepositorySpec:

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.service[TransactorZIO]
      yield ClientCertificateRelayRepositorySpec.Env(
        relays = PostgresClientCertificateRelayRepository(xa),
        edges = PostgresEdgeRepository(xa),
        tenants = PostgresTenantRepository(xa),
      )

  override def beforeEach(env: ClientCertificateRelayRepositorySpec.Env) =
    ZIO.serviceWithZIO[TransactorZIO] { xa =>
      xa.connect(sql"TRUNCATE TABLE edges, tenants, edge_certificate_bounds RESTART IDENTITY CASCADE".update.run())
    }.unit
