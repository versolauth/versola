package versola.central.configuration.edges

import versola.central.configuration.challenges.*
import versola.central.configuration.tenants.{TenantId, TenantRecord, TenantRepository}
import versola.util.UnitSpecBase
import zio.*
import zio.test.*

import java.time.Instant

object ClientCertificateRelayServiceSpec extends UnitSpecBase:

  private val edgeId = EdgeId("edge-1")
  private val tenantId = TenantId("bank")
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
    val tenants = stub[TenantRepository]
    val challengeSettings = stub[ChallengeSettingsRepository]
    val service = ClientCertificateRelayService.Impl(
      repository = repository,
      edges = edges,
      certificates = certificates,
      tenants = tenants,
      challengeSettings = challengeSettings,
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

    def tenant(edgeGroupId: Option[EdgeGroupId]): UIO[Unit] =
      tenants.getAll.succeedsWith(Vector(TenantRecord(id = tenantId, description = "Bank", edgeGroupId = edgeGroupId)))

  private def settings(header: Option[String]) = ChallengeSettingsRecord(
    tenantId = tenantId,
    phoneRegions = List.empty,
    emailRegistration = EmailRegistration.Closed,
    defaultRoles = Set(ChallengeSettingsRecord.DefaultRoleId),
    submissionLimits = SubmissionLimits.empty,
    otpLength = 6,
    otpResendAfter = 60,
    passkeySettings = PasskeySettings("localhost", "Test", List("http://localhost"), "preferred"),
    authConversationTtlSeconds = 900,
    sessionTtlSeconds = 86400,
    sessionIdleTtlSeconds = None,
    userAgentTtlSeconds = 15552000,
    ipHeader = "X-Real-IP",
    acrVocabulary = None,
    postLogoutRedirectUris = List.empty,
    requireDpopNonce = false,
    mtlsCertificateHeader = header,
    mtlsCertificateEncoding = header.map(_ => MtlsCertificateEncoding.urlEncodedPem),
    signingKeyId = None,
    clientAssertionMaxLifetimeSeconds = 300,
    securityProfile = SecurityProfile.fapi2,
    logoLight = None,
    logoDark = None,
    auditSettings = AuditSettings.default,
  )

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
    suite("setTenant")(
      test("records the consent of a tenant an edge group serves that names no certificate header") {
        val env = Env()
        for
          _ <- env.tenant(Some(EdgeGroup.DefaultId))
          _ <- env.challengeSettings.findByTenant.succeedsWith(None)
          _ <- env.repository.acceptTenant.succeedsWith(())
          now <- Clock.instant
          result <- env.service.setTenant(tenantId, accepts = true)
        yield assertTrue(result == Some(()), env.repository.acceptTenant.calls == List((tenantId, now)))
      },
      test("records the consent of a tenant whose settings name no certificate header") {
        val env = Env()
        for
          _ <- env.tenant(Some(EdgeGroup.DefaultId))
          _ <- env.challengeSettings.findByTenant.succeedsWith(Some(settings(header = None)))
          _ <- env.repository.acceptTenant.succeedsWith(())
          result <- env.service.setTenant(tenantId, accepts = true)
          recorded = env.repository.acceptTenant.calls.map(_._1)
        yield assertTrue(result == Some(()), recorded == List(tenantId))
      },
      test("refuses a tenant that names a certificate header of its own terminator, and records nothing") {
        val env = Env()
        for
          _ <- env.tenant(Some(EdgeGroup.DefaultId))
          _ <- env.challengeSettings.findByTenant.succeedsWith(Some(settings(header = Some("X-Client-Cert"))))
          result <- env.service.setTenant(tenantId, accepts = true).either
        yield assertTrue(
          result.left.toOption.exists:
            case refused: ClientCertificateRelayService.Refused => refused.message.contains("mtlsCertificateHeader")
            case _ => false,
          env.repository.acceptTenant.calls.isEmpty,
        )
      },
      test("refuses a tenant that no edge group serves") {
        val env = Env()
        for
          _ <- env.tenant(None)
          result <- env.service.setTenant(tenantId, accepts = true).either
        yield assertTrue(
          result.left.toOption.exists(_.isInstanceOf[ClientCertificateRelayService.Refused]),
          env.repository.acceptTenant.calls.isEmpty,
        )
      },
      test("withdraws the consent without asking anything else") {
        val env = Env()
        for
          _ <- env.tenant(None)
          _ <- env.repository.withdrawTenant.succeedsWith(())
          result <- env.service.setTenant(tenantId, accepts = false)
        yield assertTrue(
          result == Some(()),
          env.repository.withdrawTenant.calls == List(tenantId),
          env.challengeSettings.findByTenant.calls.isEmpty,
        )
      },
      test("answers nothing for a tenant that does not exist") {
        val env = Env()
        for
          _ <- env.tenants.getAll.succeedsWith(Vector.empty)
          result <- env.service.setTenant(tenantId, accepts = true)
        yield assertTrue(result.isEmpty, env.repository.acceptTenant.calls.isEmpty)
      },
    ),
  )
