package versola.central.configuration.edges

import versola.util.UnitSpecBase
import zio.*
import zio.test.*

import java.time.Instant

object ClientCertificateRelayServiceSpec extends UnitSpecBase:

  private val edgeId = EdgeId("edge-1")
  private val bound = Instant.parse("2026-12-30T10:00:00Z")

  private def edge(kind: EdgeGroupKind) = EdgeRecord(
    id = edgeId,
    publicKey = None,
    oldPublicKey = None,
    requireDpopNonce = true,
    overloadPolicy = None,
    accessLogPolicy = None,
    rateLimitPolicies = None,
    policyMeta = None,
    groupId = EdgeGroup.DefaultId,
    groupKind = kind,
    publicUrl = None,
  )

  private class Env:
    val repository = stub[ClientCertificateRelayRepository]
    val edges = stub[EdgeService]
    val certificates = stub[EdgeCertificateRepository]
    val service = ClientCertificateRelayService.Impl(
      repository = repository,
      edges = edges,
      certificates = certificates,
    )

    /** The certificate central last issued to the edge, starting at `notBefore` (unknown: recorded by an earlier build). */
    def issued(notBefore: Option[Instant], issuedAt: Instant = bound): UIO[Unit] =
      certificates.latest.succeedsWith(Map(
        edgeId -> EdgeCertificateRepository.Issued(
          serial = "ab12",
          notBefore = notBefore,
          notAfter = issuedAt.plusSeconds(86400),
          issuedAt = issuedAt,
        ),
      ))

  val spec = suite("ClientCertificateRelayService")(
    suite("setEdge")(
      test("gives a first-party edge the permission") {
        val env = Env()
        for
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.FirstParty)))
          _ <- env.repository.storeEdge.succeedsWith(())
          result <- env.service.setEdge(edgeId, relaysClientCertificates = true)
        yield assertTrue(
          result == Some(()),
          env.repository.storeEdge.calls == List(EdgeCertificateRelay(edgeId, relaysClientCertificates = true)),
        )
      },
      test("withdraws the permission of a first-party edge, and of a partner's edge alike: a withdrawal is never refused") {
        val first = Env()
        val partner = Env()
        for
          _ <- first.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.FirstParty)))
          _ <- first.repository.storeEdge.succeedsWith(())
          _ <- partner.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.Partner)))
          _ <- partner.repository.storeEdge.succeedsWith(())
          withdrawn <- first.service.setEdge(edgeId, relaysClientCertificates = false)
          ofPartner <- partner.service.setEdge(edgeId, relaysClientCertificates = false)
        yield assertTrue(
          withdrawn == Some(()),
          ofPartner == Some(()),
          first.repository.storeEdge.calls == List(EdgeCertificateRelay(edgeId, relaysClientCertificates = false)),
          partner.repository.storeEdge.calls == List(EdgeCertificateRelay(edgeId, relaysClientCertificates = false)),
        )
      },
      test("refuses the permission to a partner's edge, and stores nothing") {
        val env = Env()
        for
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.Partner)))
          result <- env.service.setEdge(edgeId, relaysClientCertificates = true).either
        yield assertTrue(
          result.left.toOption.exists(_.isInstanceOf[ClientCertificateRelayService.Refused]),
          env.repository.storeEdge.calls.isEmpty,
        )
      },
      test("answers nothing for an edge that is not registered, and stores nothing") {
        val env = Env()
        for
          _ <- env.edges.findFresh.succeedsWith(None)
          result <- env.service.setEdge(edgeId, relaysClientCertificates = true)
        yield assertTrue(result.isEmpty, env.repository.storeEdge.calls.isEmpty)
      },
    ),
    suite("setBound")(
      test("from the latest certificate: the bound is exactly where that certificate starts, for a partner's edge as well") {
        val env = Env()
        val starts = bound.minusSeconds(300)
        for
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.Partner)))
          _ <- env.issued(Some(starts))
          _ <- env.repository.storeBound.succeedsWith(())
          result <- env.service.setBound(edgeId, ClientCertificateRelayService.Bound.LatestCertificate)
        yield assertTrue(result == Some(starts), env.repository.storeBound.calls == List((edgeId, starts)))
      },
      test("from the latest certificate is refused when central did not record where it starts") {
        val env = Env()
        for
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.FirstParty)))
          _ <- env.issued(None)
          result <- env.service.setBound(edgeId, ClientCertificateRelayService.Bound.LatestCertificate).either
        yield assertTrue(
          result.left.toOption.exists(_.isInstanceOf[ClientCertificateRelayService.Refused]),
          env.repository.storeBound.calls.isEmpty,
        )
      },
      test("a given time at or before the start of the latest certificate is stored") {
        val env = Env()
        for
          now <- Clock.instant
          starts = now.minusSeconds(300)
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.FirstParty)))
          _ <- env.issued(Some(starts))
          _ <- env.repository.storeBound.succeedsWith(())
          result <- env.service.setBound(edgeId, ClientCertificateRelayService.Bound.At(starts))
        yield assertTrue(result == Some(starts), env.repository.storeBound.calls == List((edgeId, starts)))
      },
      test("a given time later than the start of the latest certificate is refused: the edge's own certificate would be out") {
        val env = Env()
        for
          now <- Clock.instant
          starts = now.minusSeconds(300)
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.FirstParty)))
          _ <- env.issued(Some(starts))
          result <- env.service.setBound(edgeId, ClientCertificateRelayService.Bound.At(starts.plusSeconds(1))).either
        yield assertTrue(
          result.left.toOption.exists(_.isInstanceOf[ClientCertificateRelayService.Refused]),
          env.repository.storeBound.calls.isEmpty,
        )
      },
      test("a given time in the future is refused, also where no certificate is recorded") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.FirstParty)))
          _ <- env.certificates.latest.succeedsWith(Map.empty)
          _ <- env.repository.storeBound.succeedsWith(())
          future <- env.service.setBound(edgeId, ClientCertificateRelayService.Bound.At(now.plusSeconds(1))).either
          storedBefore = env.repository.storeBound.calls
          past <- env.service.setBound(edgeId, ClientCertificateRelayService.Bound.At(now))
        yield assertTrue(
          future.left.toOption.exists(_.isInstanceOf[ClientCertificateRelayService.Refused]),
          storedBefore.isEmpty,
          past == Some(now),
        )
      },
      test("answers nothing for an edge that is not registered, and stores nothing") {
        val env = Env()
        for
          _ <- env.edges.findFresh.succeedsWith(None)
          set <- env.service.setBound(edgeId, ClientCertificateRelayService.Bound.At(bound))
          removed <- env.service.removeBound(edgeId)
        yield assertTrue(set.isEmpty, removed.isEmpty, env.repository.storeBound.calls.isEmpty, env.repository.removeBound.calls.isEmpty)
      },
      test("removes the bound of a registered edge") {
        val env = Env()
        for
          _ <- env.edges.findFresh.succeedsWith(Some(edge(EdgeGroupKind.FirstParty)))
          _ <- env.repository.removeBound.succeedsWith(())
          removed <- env.service.removeBound(edgeId)
        yield assertTrue(removed == Some(()), env.repository.removeBound.calls == List(edgeId))
      },
    ),
    suite("retire")(
      test("puts the bound one second past the start of the last certificate, so none of the deleted edge counts again") {
        val env = Env()
        val starts = bound.minusSeconds(300)
        for
          _ <- env.issued(Some(starts))
          _ <- env.repository.findBound.succeedsWith(None)
          _ <- env.repository.storeBound.succeedsWith(())
          _ <- env.service.retire(edgeId)
        yield assertTrue(env.repository.storeBound.calls == List((edgeId, starts.plusSeconds(1))))
      },
      test("goes by the time of issue where the start was not recorded") {
        val env = Env()
        for
          _ <- env.issued(None, issuedAt = bound)
          _ <- env.repository.findBound.succeedsWith(None)
          _ <- env.repository.storeBound.succeedsWith(())
          _ <- env.service.retire(edgeId)
        yield assertTrue(env.repository.storeBound.calls == List((edgeId, bound.plusSeconds(1))))
      },
      test("never moves a later bound back, and sets none for an edge that never had a certificate") {
        val later = Env()
        val never = Env()
        for
          _ <- later.issued(Some(bound))
          _ <- later.repository.findBound.succeedsWith(Some(bound.plusSeconds(3600)))
          _ <- later.service.retire(edgeId)
          _ <- never.certificates.latest.succeedsWith(Map.empty)
          _ <- never.repository.findBound.succeedsWith(None)
          _ <- never.service.retire(edgeId)
        yield assertTrue(later.repository.storeBound.calls.isEmpty, never.repository.storeBound.calls.isEmpty)
      },
    ),
    suite("relays")(
      test("an edge of the operator relays until the permission is withdrawn") {
        assertTrue(
          ClientCertificateRelayService.relays(EdgeGroupKind.FirstParty, decided = None),
          ClientCertificateRelayService.relays(EdgeGroupKind.FirstParty, decided = Some(true)),
          !ClientCertificateRelayService.relays(EdgeGroupKind.FirstParty, decided = Some(false)),
        )
      },
      test("a partner's edge never relays, whatever is stored for it") {
        assertTrue(
          !ClientCertificateRelayService.relays(EdgeGroupKind.Partner, decided = None),
          !ClientCertificateRelayService.relays(EdgeGroupKind.Partner, decided = Some(true)),
        )
      },
    ),
  )
