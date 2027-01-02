package versola.util

import zio.*
import zio.test.*

import java.nio.file.{Files, Paths}
import java.time.Instant
import java.util.Date

object ClientAnchorTrustSpec extends ZIOSpecDefault:

  private val clientCa = TestCertificates.generate(subject = "CN=client-ca", ca = true)
  private val edgeCa = TestCertificates.generate(subject = "CN=edge-ca", ca = true)
  private val otherCa = TestCertificates.generate(subject = "CN=client-ca", ca = true)
  private val intermediate = TestCertificates.generate(subject = "CN=client-sub-ca", ca = true, issuer = Some(clientCa))
  private val selfSigned = TestCertificates.generate(subject = "CN=self-signed-client")

  private def leaf(issuer: TestCertificates.Generated, validity: Option[(Date, Date)] = None) =
    TestCertificates.generate(subject = "CN=a-client", issuer = Some(issuer), validity = validity).certificate

  private def past(fromDaysAgo: Long, toDaysAgo: Long) =
    Some((Date.from(Instant.now.minusSeconds(fromDaysAgo * 86_400L)), Date.from(Instant.now.minusSeconds(toDaysAgo * 86_400L))))

  private def file(certificates: TestCertificates.Generated*): Task[String] =
    ZIO.attempt:
      val path = Files.createTempFile("client-anchors", ".pem")
      Files.writeString(path, certificates.map(_.certificatePem).mkString("\n"))
      path.toString

  /** The listener's bundle as a deployment has it: the clients' CA and, because edges connect too, the edges' CA. */
  private def trust(intermediates: Boolean = false): Task[ClientAnchorTrust] =
    for
      anchors <- file(clientCa, edgeCa, selfSigned)
      edgeIssuers <- file(edgeCa)
      chain <- ZIO.when(intermediates)(file(intermediate))
      made <-
        ClientAnchorTrust.make(anchorsPath = anchors, edgeIssuersPath = Some(edgeIssuers), intermediatesPath = chain, requireClientAnchor = true)
    yield made

  private def rewrite(path: String, content: String): Task[Unit] =
    ZIO.attempt(Files.writeString(Paths.get(path), content)).unit

  /** Looks at the files on every check, so a case does not wait for the interval. */
  private def reloading(anchorsFile: String, keepUnreadableFor: Duration): Task[ClientAnchorTrust] =
    ClientAnchorTrust.make(
      anchorsPath = anchorsFile,
      edgeIssuersPath = None,
      intermediatesPath = None,
      requireClientAnchor = true,
      rereadAfter = Duration.Zero,
      keepUnreadableFor = keepUnreadableFor,
    )

  def spec = suite("ClientAnchorTrust")(
    test("a certificate a client anchor signed is trusted") {
      for
        anchors <- trust()
        result <- anchors.check(leaf(clientCa))
      yield assertTrue(result.isRight)
    },
    test("a certificate of an issuer with the anchor's name but another key is not") {
      for
        anchors <- trust()
        result <- anchors.check(leaf(otherCa))
      yield assertTrue(result.isLeft)
    },
    // The handshake of the listener accepts this one, because edges connect to it; as a client's certificate it is refused.
    test("a certificate the edges' issuer signed is not a client's, although the listener trusts that issuer") {
      for
        anchors <- trust()
        result <- anchors.check(leaf(edgeCa))
      yield assertTrue(result.isLeft)
    },
    test("an expired certificate of a trusted issuer is refused, and so is one not valid yet") {
      val notYet = Some((Date.from(Instant.now.plusSeconds(86_400L)), Date.from(Instant.now.plusSeconds(2 * 86_400L))))
      for
        anchors <- trust()
        expired <- anchors.check(leaf(clientCa, past(fromDaysAgo = 2, toDaysAgo = 1)))
        early <- anchors.check(leaf(clientCa, notYet))
      yield assertTrue(expired.isLeft, early.isLeft)
    },
    test("a self-signed client certificate listed as an anchor is trusted, and another self-signed one is not") {
      for
        anchors <- trust()
        listed <- anchors.check(selfSigned.certificate)
        stranger <- anchors.check(TestCertificates.generate(subject = "CN=self-signed-client").certificate)
      yield assertTrue(listed.isRight, stranger.isLeft)
    },
    test("an expired certificate is refused even when it is itself an anchor") {
      val expiredAnchor = TestCertificates.generate(subject = "CN=old-self-signed", validity = past(fromDaysAgo = 2, toDaysAgo = 1))
      for
        anchorsFile <- file(clientCa, expiredAnchor)
        anchors <- ClientAnchorTrust.make(anchorsPath = anchorsFile, edgeIssuersPath = None, intermediatesPath = None, requireClientAnchor = true)
        result <- anchors.check(expiredAnchor.certificate)
      yield assertTrue(result.isLeft)
    },
    test("a certificate under an intermediate is trusted only where the intermediate is supplied") {
      for
        without <- trust()
        withChain <- trust(intermediates = true)
        refused <- without.check(leaf(intermediate))
        accepted <- withChain.check(leaf(intermediate))
      yield assertTrue(refused.isLeft, accepted.isRight)
    },
    test("an intermediate is path-building material and no anchor: one no anchor signed leads nowhere") {
      val strayIntermediate = TestCertificates.generate(subject = "CN=stray-sub-ca", ca = true, issuer = Some(otherCa))
      for
        anchorsFile <- file(clientCa)
        chain <- file(strayIntermediate)
        anchors <-
          ClientAnchorTrust.make(anchorsPath = anchorsFile, edgeIssuersPath = None, intermediatesPath = Some(chain), requireClientAnchor = true)
        result <- anchors.check(leaf(strayIntermediate))
      yield assertTrue(result.isLeft)
    },
    test("where a client anchor is required, does not start when the bundle holds nothing but the edges' issuers") {
      for
        anchorsFile <- file(edgeCa)
        edgeIssuers <- file(edgeCa)
        made <- ClientAnchorTrust.make(
          anchorsPath = anchorsFile,
          edgeIssuersPath = Some(edgeIssuers),
          intermediatesPath = None,
          requireClientAnchor = true,
        ).either
      yield assertTrue(made.isLeft)
    },
    // a cell whose listener trusts one CA for edges and clients alike
    test("where none is required, starts on such a bundle and trusts no client") {
      for
        anchorsFile <- file(edgeCa)
        edgeIssuers <- file(edgeCa)
        anchors <- ClientAnchorTrust.make(
          anchorsPath = anchorsFile,
          edgeIssuersPath = Some(edgeIssuers),
          intermediatesPath = None,
          requireClientAnchor = false,
        )
        result <- anchors.check(leaf(edgeCa))
        other <- anchors.check(leaf(clientCa))
      yield assertTrue(result.isLeft, other == Left("no client trust anchor is configured besides the edge issuers"))
    },
    suite("when the files change under a running service")(
      test("an anchor added to the bundle is trusted, and one taken out no longer is") {
        for
          anchorsFile <- file(clientCa)
          anchors <- reloading(anchorsFile, keepUnreadableFor = 1.minute)
          before <- anchors.check(leaf(otherCa))
          _ <- rewrite(anchorsFile, otherCa.certificatePem)
          added <- anchors.check(leaf(otherCa))
          removed <- anchors.check(leaf(clientCa))
        yield assertTrue(before.isLeft, added.isRight, removed.isLeft)
      },
      // the files are whole, so this is the operator's decision and not a half-written bundle
      test("a bundle that now holds nothing but the edges' issuers trusts no client, at once") {
        for
          anchorsFile <- file(clientCa, edgeCa)
          edgeIssuers <- file(edgeCa)
          anchors <- ClientAnchorTrust.make(
            anchorsPath = anchorsFile,
            edgeIssuersPath = Some(edgeIssuers),
            intermediatesPath = None,
            requireClientAnchor = true,
            rereadAfter = Duration.Zero,
            keepUnreadableFor = 1.minute,
          )
          before <- anchors.check(leaf(clientCa))
          _ <- rewrite(anchorsFile, edgeCa.certificatePem)
          after <- anchors.check(leaf(clientCa))
          _ <- rewrite(anchorsFile, s"${clientCa.certificatePem}\n${edgeCa.certificatePem}")
          restored <- anchors.check(leaf(clientCa))
        yield assertTrue(before.isRight, after.isLeft, restored.isRight)
      },
      test("a bundle that cannot be parsed leaves the anchors in use for a while and trusts nothing more") {
        for
          anchorsFile <- file(clientCa)
          anchors <- reloading(anchorsFile, keepUnreadableFor = 1.hour)
          _ <- rewrite(anchorsFile, s"-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n${otherCa.certificatePem}")
          known <- anchors.check(leaf(clientCa))
          unknown <- anchors.check(leaf(otherCa))
        yield assertTrue(known.isRight, unknown.isLeft)
      },
      test("a bundle that stays unreadable past the allowance trusts nothing, until it can be read again") {
        for
          anchorsFile <- file(clientCa)
          anchors <- reloading(anchorsFile, keepUnreadableFor = Duration.Zero)
          _ <- ZIO.attempt(Files.delete(Paths.get(anchorsFile)))
          gone <- anchors.check(leaf(clientCa))
          _ <- rewrite(anchorsFile, clientCa.certificatePem)
          back <- anchors.check(leaf(clientCa))
        yield assertTrue(gone.isLeft, back.isRight)
      },
    ),
    test("a certificate an edge issuer's key signed is not a client's, although the bundle lists that key under another certificate") {
      // the same key and name, certified again: other bytes, so the exact comparison with the edge issuers does not remove it
      val reissued = TestCertificates.generate(subject = "CN=edge-ca", ca = true, sameKeyAs = Some(edgeCa))
      for
        anchorsFile <- file(clientCa, reissued)
        edgeIssuers <- file(edgeCa)
        anchors <-
          ClientAnchorTrust.make(anchorsPath = anchorsFile, edgeIssuersPath = Some(edgeIssuers), intermediatesPath = None, requireClientAnchor = true)
        result <- anchors.check(leaf(edgeCa))
      yield assertTrue(result == Left("signed by an issuer of edge certificates"))
    },
    test("a cell that does not take relayed certificates trusts none") {
      ClientAnchorTrust.none.check(leaf(clientCa)).map(result => assertTrue(result.isLeft))
    },
  ) @@ TestAspect.withLiveClock // certificates are valid in real time, not at the test clock's epoch
