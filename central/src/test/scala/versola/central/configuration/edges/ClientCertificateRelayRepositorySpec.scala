package versola.central.configuration.edges

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.tenants.{TenantId, TenantRepository}
import versola.util.DatabaseSpecBase
import zio.*
import zio.json.ast.Json
import zio.test.*

import java.time.Instant

/** Conformance suite for the store of who may relay a client certificate and which tenants take one, for any storage.
  * See `PostgresClientCertificateRelayRepositorySpec` in `central-postgres-impl` for the one binding. */
trait ClientCertificateRelayRepositorySpec extends DatabaseSpecBase[ClientCertificateRelayRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  private val edgeId = EdgeId("relay-edge")
  private val otherEdgeId = EdgeId("other-edge")
  private val tenantId = TenantId("bank")
  private val otherTenantId = TenantId("shop")
  private val sampleJwk = Json.Obj("kty" -> Json.Str("RSA"), "n" -> Json.Str("n"), "e" -> Json.Str("AQAB"))
  private val now = Instant.parse("2026-12-30T10:00:00Z")

  private def edge(env: ClientCertificateRelayRepositorySpec.Env, id: EdgeId) =
    env.edges.createEdge(id = id, publicKeyJwk = Some(sampleJwk), requireDpopNonce = true, groupId = EdgeGroup.DefaultId, publicUrl = None)

  override def testCases(env: ClientCertificateRelayRepositorySpec.Env) =
    List(
      test("an edge nothing is stored for has no decision, and a stored one is read back as stored") {
        for
          _ <- edge(env, edgeId)
          _ <- edge(env, otherEdgeId)
          before <- env.relays.edges
          _ <- env.relays.storeEdge(EdgeCertificateRelay(edgeId, relaysClientCertificates = true))
          all <- env.relays.edges
        yield assertTrue(before.isEmpty, all == Vector(EdgeCertificateRelay(edgeId, relaysClientCertificates = true)))
      },
      test("storing again replaces the permission") {
        for
          _ <- edge(env, edgeId)
          _ <- env.relays.storeEdge(EdgeCertificateRelay(edgeId, relaysClientCertificates = true))
          _ <- env.relays.storeEdge(EdgeCertificateRelay(edgeId, relaysClientCertificates = false))
          all <- env.relays.edges
        yield assertTrue(all == Vector(EdgeCertificateRelay(edgeId, relaysClientCertificates = false)))
      },
      test("an edge deleted and registered again under the same id starts without the permission") {
        for
          _ <- edge(env, edgeId)
          _ <- env.relays.storeEdge(EdgeCertificateRelay(edgeId, relaysClientCertificates = true))
          _ <- env.edges.deleteEdge(edgeId)
          _ <- edge(env, edgeId)
          all <- env.relays.edges
        yield assertTrue(all.isEmpty)
      },
      test("a bound is read back for its edge only, replaced by a later one and gone once removed") {
        for
          _ <- edge(env, edgeId)
          _ <- edge(env, otherEdgeId)
          before <- env.relays.findBound(edgeId)
          _ <- env.relays.storeBound(edgeId, now)
          found <- env.relays.findBound(edgeId)
          other <- env.relays.findBound(otherEdgeId)
          _ <- env.relays.storeBound(edgeId, now.plusSeconds(60))
          all <- env.relays.bounds
          _ <- env.relays.removeBound(edgeId)
          after <- env.relays.findBound(edgeId)
        yield assertTrue(before.isEmpty, found == Some(now), other.isEmpty, all == Map(edgeId -> now.plusSeconds(60)), after.isEmpty)
      },
      test("a bound stays when its edge is deleted, and holds for an edge registered again under the same id") {
        for
          _ <- edge(env, edgeId)
          _ <- env.relays.storeBound(edgeId, now)
          _ <- env.edges.deleteEdge(edgeId)
          gone <- env.relays.findBound(edgeId)
          _ <- edge(env, edgeId)
          again <- env.relays.findBound(edgeId)
        yield assertTrue(gone == Some(now), again == Some(now))
      },
      test("a tenant accepts once it is recorded, only that tenant, and not after it is withdrawn") {
        for
          _ <- env.tenants.createTenant(tenantId, "Bank", None)
          _ <- env.tenants.createTenant(otherTenantId, "Shop", None)
          before <- env.relays.acceptsTenant(tenantId)
          _ <- env.relays.acceptTenant(tenantId, now)
          _ <- env.relays.acceptTenant(tenantId, now.plusSeconds(60))
          accepted <- env.relays.acceptsTenant(tenantId)
          other <- env.relays.acceptsTenant(otherTenantId)
          all <- env.relays.tenants
          _ <- env.relays.withdrawTenant(tenantId)
          after <- env.relays.acceptsTenant(tenantId)
          none <- env.relays.tenants
        yield assertTrue(!before, accepted, !other, all == Set(tenantId), !after, none.isEmpty)
      },
      test("a deleted tenant takes its consent with it") {
        for
          _ <- env.tenants.createTenant(tenantId, "Bank", None)
          _ <- env.relays.acceptTenant(tenantId, now)
          _ <- env.tenants.deleteTenant(tenantId)
          _ <- env.tenants.createTenant(tenantId, "Bank", None)
          after <- env.relays.acceptsTenant(tenantId)
        yield assertTrue(!after)
      },
    )

object ClientCertificateRelayRepositorySpec:
  case class Env(
      relays: ClientCertificateRelayRepository,
      edges: EdgeRepository,
      tenants: TenantRepository,
  )
