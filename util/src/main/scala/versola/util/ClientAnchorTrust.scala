package versola.util

import zio.{Cause, Clock, Duration, Ref, Task, UIO, ZIO, durationInt}

import java.io.ByteArrayInputStream
import java.nio.file.{Files, Paths}
import java.security.KeyStore
import java.security.cert.{CertificateFactory, X509Certificate}
import java.time.Instant
import java.util.Date
import javax.net.ssl.{TrustManagerFactory, X509TrustManager}
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** Whether a client certificate that arrives outside a handshake (an edge relays it to a cell) would have been accepted by
  * the handshake of the listener it is meant for.
  *
  * Used on both sides of a relay. The edge checks the certificate of its own TLS session against the anchors of the
  * issuer's endpoints, which are narrower than those of its listener; the cell does not take the edge's word and puts the
  * same leaf through the JDK's own trust manager here, built from its listener's `mutual-tls.trusted-certificates`. Two
  * differences from the handshake, both on the strict side:
  *
  *  - the issuers of edge certificates are left out of the anchors. The listener has to trust them, because edges
  *    connect to it, but a certificate one of them signed is an edge's and never a client's;
  *  - the certificate's own dates are checked even when it is itself an anchor (a self-signed client certificate),
  *    which the trust manager does not do for an anchor.
  *
  * Only the leaf arrives (the edge sees no more of the client's chain), so an intermediate the client sent in its
  * handshake is supplied from `mutual-tls.intermediate-certificates`: path-building material, trusted for nothing.
  */
trait ClientAnchorTrust:
  /** `Left`: why the certificate is not trusted, for the log. */
  def check(certificate: X509Certificate): UIO[Either[String, Unit]]

object ClientAnchorTrust:
  /** How often the files are looked at again: an anchor an operator adds or removes takes effect without a restart, as
    * it does for the handshake, without a file read on every token request. */
  private val RereadAfter: Duration = 5.seconds

  /** Nothing is trusted: what a service that does not take relayed certificates is given. */
  val none: ClientAnchorTrust = _ => ZIO.left("relayed client certificates are not accepted")

  /** How long the anchors last read stay in use while the files cannot be read or parsed: long enough for a bundle
    * that is being rewritten, short enough that an anchor an operator removed does not stay trusted behind a broken
    * file. */
  private val KeepUnreadableFor: Duration = 1.minute

  /** `manager` is empty when the files are whole and hold no client anchor: nothing is trusted then. */
  private case class Material(manager: Option[X509TrustManager], edgeIssuers: List[X509Certificate], intermediates: List[X509Certificate])

  /** `unreadableSince` is set while the last look at the files failed, to when the material in use was last read. */
  private case class Loaded(material: Material, readAt: Instant, unreadableSince: Option[Instant])

  /** @param requireClientAnchor whether to fail when the files hold nothing to trust a client by. An edge asks for it: the
    *   anchors are named for this purpose alone, and without one it would refuse every client one request at a time. A
    *   cell does not: its bundle is the listener's, and with nothing but edge issuers in it no relayed certificate is
    *   trusted, which is an answer. */
  def make(
      anchorsPath: String,
      edgeIssuersPath: Option[String],
      intermediatesPath: Option[String],
      requireClientAnchor: Boolean,
      rereadAfter: Duration = RereadAfter,
      keepUnreadableFor: Duration = KeepUnreadableFor,
  ): Task[ClientAnchorTrust] =
    for
      material <- read(anchorsPath, edgeIssuersPath, intermediatesPath)
      _ <- ZIO.fail(
        IllegalArgumentException(
          s"mutual-tls.trusted-certificates ($anchorsPath) holds no certificate besides the edge issuers: " +
            "a relayed client certificate needs a client CA that is not an edge CA",
        ),
      ).when(requireClientAnchor && material.manager.isEmpty)
      now <- Clock.instant
      loaded <- Ref.make(Loaded(material = material, readAt = now, unreadableSince = None))
    yield Impl(
      loaded = loaded,
      reread = read(anchorsPath, edgeIssuersPath, intermediatesPath),
      rereadAfter = rereadAfter,
      keepUnreadableFor = keepUnreadableFor,
    )

  private def certificates(bytes: Array[Byte]): List[X509Certificate] =
    CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(bytes)).asScala.toList
      .collect { case x509: X509Certificate => x509 }

  private def read(
      anchorsPath: String,
      edgeIssuersPath: Option[String],
      intermediatesPath: Option[String],
  ): Task[Material] =
    ZIO.attemptBlocking:
      def load(path: String) = certificates(Files.readAllBytes(Paths.get(path)))
      val edgeIssuers = edgeIssuersPath.toList.flatMap(load)
      val anchors = load(anchorsPath).filterNot(anchor => edgeIssuers.exists(_.getEncoded.sameElements(anchor.getEncoded)))
      val manager = Option.when(anchors.nonEmpty):
        val store = KeyStore.getInstance(KeyStore.getDefaultType)
        store.load(null, null)
        anchors.zipWithIndex.foreach((anchor, index) => store.setCertificateEntry(s"anchor-$index", anchor))
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm)
        factory.init(store)
        factory.getTrustManagers.collectFirst { case x509: X509TrustManager => x509 }
          .getOrElse(throw IllegalStateException("the JDK gave no X.509 trust manager"))
      Material(manager = manager, edgeIssuers = edgeIssuers, intermediates = intermediatesPath.toList.flatMap(load))

  private class Impl(loaded: Ref[Loaded], reread: Task[Material], rereadAfter: Duration, keepUnreadableFor: Duration)
    extends ClientAnchorTrust:

    /** The material in use, read again when it is older than `rereadAfter`; `Left` when nothing may be trusted.
      *
      * Files that are whole decide at once, also when they now hold no client anchor: an operator who took the last one
      * out meant it. Files that cannot be read or parsed leave the previous material in place for `keepUnreadableFor`,
      * so a half-written bundle neither turns every client away nor trusts more than before, and after that nothing is
      * trusted until they can be read again. */
    private def current(now: Instant): UIO[Either[String, Material]] =
      loaded.get.flatMap: held =>
        if held.readAt.plus(rereadAfter).isAfter(now) then ZIO.succeed(usable(held, now))
        else
          reread.foldZIO(
            error =>
              val kept = held.copy(readAt = now, unreadableSince = held.unreadableSince.orElse(Some(held.readAt)))
              ZIO.logWarningCause("Couldn't re-read the client trust anchors", Cause.fail(error)) *>
                loaded.set(kept).as(usable(kept, now))
            ,
            fresh =>
              val read = Loaded(material = fresh, readAt = now, unreadableSince = None)
              loaded.set(read).as(usable(read, now)),
          )

    private def usable(held: Loaded, now: Instant): Either[String, Material] =
      if held.unreadableSince.exists(since => !now.isBefore(since.plus(keepUnreadableFor))) then
        Left("the client trust anchors could not be read again, and the ones read before are too old to go by")
      else Right(held.material)

    override def check(certificate: X509Certificate): UIO[Either[String, Unit]] =
      Clock.instant.flatMap: now =>
        current(now).map: held =>
          for
            material <- held
            manager <- material.manager.toRight("no client trust anchor is configured besides the edge issuers")
            _ <- Try(certificate.checkValidity(Date.from(now))).toEither.left.map(error => s"not valid now: ${error.getMessage}")
            // An edge issuer listed under other bytes (re-issued, cross-signed) is the same key: what it signed is an edge's.
            _ <- Either.cond(
              !material.edgeIssuers.exists(issuer => Try(certificate.verify(issuer.getPublicKey)).isSuccess),
              (),
              "signed by an issuer of edge certificates",
            )
            // The key algorithm is all `authType` is here: the trust manager only requires that it is not empty.
            _ <- Try(
              manager.checkClientTrusted((certificate :: material.intermediates).toArray, certificate.getPublicKey.getAlgorithm),
            ).toEither.left.map(error => s"not trusted: ${error.getMessage}")
          yield ()
