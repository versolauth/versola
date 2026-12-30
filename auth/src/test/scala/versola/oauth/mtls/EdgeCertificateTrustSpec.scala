package versola.oauth.mtls

import versola.oauth.client.EdgeRegistrySyncClient.{RegisteredEdge, Registry}
import versola.oauth.client.model.TenantId
import versola.oauth.mtls.EdgeCertificateTrust.RelayRefusal
import versola.util.{EdgeIdentityNames, TestCertificates, UnitSpecBase}
import zio.*
import zio.test.*

import java.nio.file.Files
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

object EdgeCertificateTrustSpec extends UnitSpecBase:

  private val tenantA = TenantId("tenant-a")
  private val edgeIssuer = TestCertificates.generate(subject = "CN=edge-ca", ca = true)
  private val otherIssuer = TestCertificates.generate(subject = "CN=edge-ca", ca = true)
  private val known = Map("edge-1" -> RegisteredEdge.serving(Set(tenantA)))
  private val trust = EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.of(known)))

  /** edge-1 as central describes it once it may relay for `tenantA`. */
  private val relayEdge = RegisteredEdge(
    tenantIds = Set(tenantA, TenantId("tenant-b")),
    relaysClientCertificates = true,
    relayTenantIds = Set(tenantA),
  )

  private def relaying(edge: RegisteredEdge, confirmedAt: UIO[Instant] = Clock.instant, bound: Option[Instant] = None) =
    EdgeCertificateTrust.Impl(
      issuers = List(edgeIssuer.certificate),
      registry = ZIO.succeed(Registry(edges = Map("edge-1" -> edge), certificateBounds = bound.map("edge-1" -> _).toMap)),
      reload = ZIO.unit,
      confirmedAt = confirmedAt,
      relayRegistryMaxAge = Some(1.hour),
    )

  private def issuedBy(
      issuer: TestCertificates.Generated,
      uris: List[String],
      extendedKeyUsage: Option[List[String]] = None,
  ): X509Certificate =
    TestCertificates.generate(subject = "CN=edge-1", issuer = Some(issuer), uris = uris, extendedKeyUsage = extendedKeyUsage).certificate

  private val edgeOne = List(EdgeIdentityNames.edgeUri("edge-1"), EdgeIdentityNames.groupUri("default"))

  private def writePem(content: String) =
    ZIO.attempt:
      val file = Files.createTempFile("edge-trust", ".pem")
      Files.writeString(file, content)
      file.toString

  val spec = suite("EdgeCertificateTrust")(
    test("names the edge a certificate of the edge issuer carries, with the tenants central assigned it") {
      for edge <- trust.edgeOf(issuedBy(edgeIssuer, edgeOne))
      yield assertTrue(edge == Some(EdgeCertificateTrust.Edge("edge-1", Set(tenantA))))
    },
    test("does not take a certificate with no edge name for an edge's") {
      for
        none <- trust.edgeOf(issuedBy(edgeIssuer, Nil))
        group <- trust.edgeOf(issuedBy(edgeIssuer, List(EdgeIdentityNames.groupUri("default"))))
      yield assertTrue(none.isEmpty, group.isEmpty)
    },
    test("does not take a name on a certificate some other issuer signed, even one with the edge issuer's own name") {
      // `otherIssuer` has the same subject DN as `edgeIssuer`: only the signature tells them apart.
      for edge <- trust.edgeOf(issuedBy(otherIssuer, List(EdgeIdentityNames.edgeUri("edge-1"))))
      yield assertTrue(edge.isEmpty)
    },
    test("does not take a certificate naming several edges, or an empty id") {
      for
        several <- trust.edgeOf(issuedBy(edgeIssuer, List(EdgeIdentityNames.edgeUri("edge-1"), EdgeIdentityNames.edgeUri("edge-2"))))
        empty <- trust.edgeOf(issuedBy(edgeIssuer, List(EdgeIdentityNames.edgeUri(""))))
      yield assertTrue(several.isEmpty, empty.isEmpty)
    },
    // Deleting the edge in central is what cuts a certificate off before it expires.
    test("an edge central no longer lists is a client, whatever its certificate says") {
      val deleted =
        EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.of(Map("edge-2" -> RegisteredEdge.serving(Set(tenantA))))))
      for
        edge <- deleted.edgeOf(issuedBy(edgeIssuer, edgeOne))
        empty <- EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.empty)).edgeOf(issuedBy(edgeIssuer, edgeOne))
      yield assertTrue(edge.isEmpty, empty.isEmpty)
    },
    // Central unreachable at startup with no snapshot leaves the cache empty: nothing is vouched for.
    test("with an empty registry (central unreachable) an edge certificate is a client's, not failing open") {
      for edge <- EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.empty)).edgeOf(issuedBy(edgeIssuer, edgeOne))
      yield assertTrue(edge.isEmpty)
    },
    test("follows the registry as it changes") {
      for
        registry <- Ref.make(Registry.empty)
        live = EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), registry.get)
        certificate = issuedBy(edgeIssuer, edgeOne)
        before <- live.edgeOf(certificate)
        _ <- registry.set(Registry.of(known))
        added <- live.edgeOf(certificate)
        _ <- registry.set(Registry.empty)
        removed <- live.edgeOf(certificate)
      yield assertTrue(before.isEmpty, added.isDefined, removed.isEmpty)
    },
    test("refresh reloads the registry without waiting for the next interval") {
      for
        registry <- Ref.make(Registry.empty)
        live = EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), registry.get, registry.set(Registry.of(known)))
        certificate = issuedBy(edgeIssuer, edgeOne)
        before <- live.edgeOf(certificate)
        _ <- live.refresh
        after <- live.edgeOf(certificate)
      yield assertTrue(before.isEmpty, after.isDefined)
    },
    test("does not take a certificate whose issuer is not valid now") {
      val expired = TestCertificates.generate(
        subject = "CN=expired-edge-ca",
        ca = true,
        validity = Some((Date.from(Instant.now.minusSeconds(2 * 86_400L)), Date.from(Instant.now.minusSeconds(86_400L)))),
      )
      val onExpired = EdgeCertificateTrust.Impl(List(expired.certificate), ZIO.succeed(Registry.of(known)))
      for edge <- onExpired.edgeOf(issuedBy(expired, edgeOne))
      yield assertTrue(edge.isEmpty)
    },
    test("does not take an authority's certificate carrying an edge name") {
      val asIssuer = TestCertificates.generate(subject = "CN=edge-1", issuer = Some(edgeIssuer), ca = true, uris = edgeOne).certificate
      for edge <- trust.edgeOf(asIssuer)
      yield assertTrue(edge.isEmpty)
    },
    test("takes a certificate for client authentication, and refuses one whose extended key usage excludes it") {
      for
        clientAuth <- trust.edgeOf(issuedBy(edgeIssuer, edgeOne, Some(List("1.3.6.1.5.5.7.3.2"))))
        serverOnly <- trust.edgeOf(issuedBy(edgeIssuer, edgeOne, Some(List("1.3.6.1.5.5.7.3.1"))))
      yield assertTrue(clientAuth.isDefined, serverOnly.isEmpty)
    },
    test("a certificate of an edge that has run out is not an edge's, although the connection it opened is still up") {
      val ranOut = TestCertificates.generate(
        subject = "CN=edge-1",
        issuer = Some(edgeIssuer),
        uris = edgeOne,
        validity = Some((Date.from(Instant.now.minusSeconds(2 * 86_400L)), Date.from(Instant.now.minusSeconds(60L)))),
      ).certificate
      for edge <- trust.edgeOf(ranOut)
      yield assertTrue(edge.isEmpty)
    },
    test("a certificate issued before the bound central set for the edge is not the edge's, one issued after is") {
      def bounded(notBefore: Instant) = EdgeCertificateTrust.Impl(
        List(edgeIssuer.certificate),
        ZIO.succeed(Registry(edges = Map("edge-1" -> RegisteredEdge.serving(Set(tenantA))), certificateBounds = Map("edge-1" -> notBefore))),
      )
      val certificate = issuedBy(edgeIssuer, edgeOne)
      for
        tooOld <- bounded(certificate.getNotBefore.toInstant.plusSeconds(1)).edgeOf(certificate)
        recent <- bounded(certificate.getNotBefore.toInstant).edgeOf(certificate)
      yield assertTrue(tooOld.isEmpty, recent.isDefined)
    },
    suite("outOfUse")(
      // A partner's edge and a deleted edge's id are in no list of edges, and the bound holds for their certificates too.
      test("a certificate of the edge issuer older than the bound of the id it names is out of use, listed edge or not") {
        val certificate = issuedBy(edgeIssuer, edgeOne)
        def bounded(edges: Map[String, RegisteredEdge], notBefore: Instant) =
          EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry(edges, Map("edge-1" -> notBefore))))
        for
          listed <- bounded(known, certificate.getNotBefore.toInstant.plusSeconds(1)).outOfUse(certificate)
          unlisted <- bounded(Map.empty, certificate.getNotBefore.toInstant.plusSeconds(1)).outOfUse(certificate)
          atBound <- bounded(Map.empty, certificate.getNotBefore.toInstant).outOfUse(certificate)
        yield assertTrue(listed, unlisted, !atBound)
      },
      test("a certificate is in use where no bound is set for its id, or the bound is another id's") {
        val certificate = issuedBy(edgeIssuer, edgeOne)
        val later = certificate.getNotBefore.toInstant.plusSeconds(1)
        for
          none <- EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.of(known))).outOfUse(certificate)
          other <- EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry(known, Map("edge-2" -> later))))
            .outOfUse(certificate)
        yield assertTrue(!none, !other)
      },
      // The name alone proves nothing: an issuer of clients' certificates can write any name, and a bound must not
      // become a way to shut a client out by the name in its certificate.
      test("a certificate that names the id and was signed by another issuer is not held to the bound") {
        val certificate = issuedBy(otherIssuer, edgeOne)
        val trust = EdgeCertificateTrust.Impl(
          List(edgeIssuer.certificate),
          ZIO.succeed(Registry(known, Map("edge-1" -> certificate.getNotBefore.toInstant.plusSeconds(1)))),
        )
        for out <- trust.outOfUse(certificate)
        yield assertTrue(!out)
      },
    ),
    suite("an edge that relays client certificates")(
      test("is named with the tenants that accept it when central permits it and this cell heard so recently") {
        for relayer <- relaying(relayEdge).relayerOf(issuedBy(edgeIssuer, edgeOne))
        yield assertTrue(relayer == Right(EdgeCertificateTrust.Relayer(edgeId = "edge-1", relayTenantIds = Set(tenantA))))
      },
      test("is refused on a cell that does not take relayed certificates, whatever central says") {
        val off = EdgeCertificateTrust.Impl(List(edgeIssuer.certificate), ZIO.succeed(Registry.of(Map("edge-1" -> relayEdge))))
        for
          relayer <- off.relayerOf(issuedBy(edgeIssuer, edgeOne))
          none <- EdgeCertificateTrust.none.relayerOf(issuedBy(edgeIssuer, edgeOne))
        yield assertTrue(relayer == Left(RelayRefusal.Disabled), none == Left(RelayRefusal.Disabled))
      },
      // a partner's edge, or any edge nobody allowed to relay: a genuine edge certificate is not enough
      test("an edge central did not permit to relay is refused") {
        for relayer <- relaying(RegisteredEdge.serving(Set(tenantA))).relayerOf(issuedBy(edgeIssuer, edgeOne))
        yield assertTrue(relayer == Left(RelayRefusal.NotPermitted))
      },
      test("a certificate that is no edge's is refused as such: a client's, another issuer's, an unknown edge's") {
        val trust = relaying(relayEdge)
        for
          client <- trust.relayerOf(TestCertificates.generate(subject = "CN=a-client").certificate)
          forged <- trust.relayerOf(issuedBy(otherIssuer, edgeOne))
          unknown <- trust.relayerOf(issuedBy(edgeIssuer, List(EdgeIdentityNames.edgeUri("edge-9"))))
        yield assertTrue(
          client == Left(RelayRefusal.NotAnEdge),
          forged == Left(RelayRefusal.NotAnEdge),
          unknown == Left(RelayRefusal.NotAnEdge),
        )
      },
      test("a certificate issued before the bound central set is refused as too old") {
        val certificate = issuedBy(edgeIssuer, edgeOne)
        for relayer <- relaying(relayEdge, bound = Some(certificate.getNotBefore.toInstant.plusSeconds(1))).relayerOf(certificate)
        yield assertTrue(relayer == Left(RelayRefusal.CertificateTooOld))
      },
      test("nothing is relayed on what central said longer ago than the cell allows, and it resumes once central confirms") {
        for
          now <- Clock.instant
          confirmed <- Ref.make(now.minusSeconds(3601))
          trust = relaying(relayEdge, confirmedAt = confirmed.get)
          certificate = issuedBy(edgeIssuer, edgeOne)
          stale <- trust.relayerOf(certificate)
          vouching <- trust.edgeOf(certificate)
          _ <- confirmed.set(now.minusSeconds(3500))
          fresh <- trust.relayerOf(certificate)
        yield assertTrue(stale == Left(RelayRefusal.RegistryStale), vouching.isDefined, fresh.isRight)
      },
      test("an edge never permitted is reported as that, not as a stale registry") {
        for
          now <- Clock.instant
          relayer <- relaying(RegisteredEdge.serving(Set(tenantA)), confirmedAt = ZIO.succeed(now.minusSeconds(86_400)))
            .relayerOf(issuedBy(edgeIssuer, edgeOne))
        yield assertTrue(relayer == Left(RelayRefusal.NotPermitted))
      },
      test("a tenant accepts relayed certificates when some edge central lists relays for it") {
        val trust = relaying(relayEdge)
        for
          accepting <- trust.acceptsRelayed(tenantA)
          other <- trust.acceptsRelayed(TenantId("tenant-b"))
          none <- EdgeCertificateTrust.none.acceptsRelayed(tenantA)
        yield assertTrue(accepting, !other, !none)
      },
    ),
    suite("loading the issuers")(
      test("reads authorities from a PEM file") {
        for
          path <- writePem(edgeIssuer.certificatePem)
          loaded <- EdgeCertificateTrust.load(path)
        yield assertTrue(loaded.size == 1)
      },
      test("refuses a file with no certificate") {
        for
          path <- writePem("")
          refused <- EdgeCertificateTrust.load(path).either
        yield assertTrue(refused.isLeft)
      },
      test("refuses a leaf listed by mistake, so a client's certificate cannot act as an edge issuer") {
        for
          path <- writePem(TestCertificates.generate(subject = "CN=a-client").certificatePem)
          refused <- EdgeCertificateTrust.load(path).either
        yield assertTrue(refused.isLeft)
      },
      test("refuses an authority that may not sign certificates, and takes one that may") {
        // KeyUsage.digitalSignature = 128; keyCertSign = 4 (BouncyCastle's bit constants).
        for
          noSigning <- writePem(TestCertificates.generate(subject = "CN=ca", ca = true, keyUsage = Some(128)).certificatePem)
          signing <- writePem(TestCertificates.generate(subject = "CN=ca", ca = true, keyUsage = Some(4)).certificatePem)
          refused <- EdgeCertificateTrust.load(noSigning).either
          accepted <- EdgeCertificateTrust.load(signing).either
        yield assertTrue(refused.isLeft, accepted.isRight)
      },
    ),
  ) @@ TestAspect.withLiveClock // certificates are valid in real time, not at the test clock's epoch
