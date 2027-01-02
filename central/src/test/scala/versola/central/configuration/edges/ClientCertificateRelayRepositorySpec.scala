package versola.central.configuration.edges

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.util.DatabaseSpecBase
import zio.*
import zio.json.ast.Json
import zio.test.*

import java.time.Instant

/** Conformance suite for the store of who may relay a client certificate and of the bounds on edge certificates, for any storage.
  * See `PostgresClientCertificateRelayRepositorySpec` in `central-postgres-impl` for the one binding. */
trait ClientCertificateRelayRepositorySpec extends DatabaseSpecBase[ClientCertificateRelayRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  private val edgeId = EdgeId("relay-edge")
  private val otherEdgeId = EdgeId("other-edge")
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
      test("a decision stays when its edge is deleted, and holds for an edge registered again under the same id") {
        for
          _ <- edge(env, edgeId)
          _ <- env.relays.storeEdge(EdgeCertificateRelay(edgeId, relaysClientCertificates = false))
          _ <- env.edges.deleteEdge(edgeId)
          gone <- env.relays.edges
          _ <- edge(env, edgeId)
          again <- env.relays.edges
        yield assertTrue(
          gone == Vector(EdgeCertificateRelay(edgeId, relaysClientCertificates = false)),
          again == Vector(EdgeCertificateRelay(edgeId, relaysClientCertificates = false)),
        )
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
    )

object ClientCertificateRelayRepositorySpec:
  case class Env(
      relays: ClientCertificateRelayRepository,
      edges: EdgeRepository,
  )
