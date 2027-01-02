package versola.edge

import versola.util.{ClientAnchorTrust, PrivateClientCertificate}
import zio.http.{ClientSSLConfig, Scheme, URL}
import zio.{IO, UIO, ZIO, ZLayer}

import java.security.cert.X509Certificate

/** What this edge needs to end a client's mutual TLS on the issuer's endpoints and relay the certificate to a cell
  * (`mutual-tls.issuer-trusted-certificates`): the anchors a client is held to here, and the connection a relayed request goes over.
  *
  * The certificate only ever leaves over that connection: HTTPS to the cell's mutual-TLS listener, the cell authenticated
  * by its pins, this edge by the certificate central issued it. A cell that cannot be reached that way is not sent the
  * request some other way.
  */
trait ClientCertificateRelay:
  /** Whether the issuer's endpoints take this client certificate. `Left`: why not, for the log. */
  def trusts(certificate: X509Certificate): UIO[Either[String, Unit]]

  /** Where a relayed request for `cell` goes (the base of its mutual-TLS listener) and how the connection authenticates
    * both sides; `None` is the `auth` the edge is configured with. */
  def connection(cell: Option[EdgeCell]): IO[ClientCertificateRelay.Unavailable, (URL, ClientSSLConfig)]

object ClientCertificateRelay:
  /** The request cannot be relayed from here now. `code` is one of a closed set. */
  final class Unavailable(val code: String, reason: String) extends RuntimeException(reason, null, false, false)

  val CellWithoutMutualTls = "cell_without_mutual_tls"
  val EdgeCertificateUnavailable = "edge_certificate_unavailable"

  /** An edge that does not serve the issuer's endpoints over mutual TLS: nothing is trusted and nothing is relayed. */
  val off: ClientCertificateRelay = new ClientCertificateRelay:
    override def trusts(certificate: X509Certificate): UIO[Either[String, Unit]] = ClientAnchorTrust.none.check(certificate)
    override def connection(cell: Option[EdgeCell]): IO[Unavailable, (URL, ClientSSLConfig)] =
      ZIO.fail(Unavailable(EdgeCertificateUnavailable, "mutual-tls.issuer-trusted-certificates is not set"))

  val live: ZLayer[EdgeConfig & EdgeIdentity & ClientCertificateFiles, Throwable, ClientCertificateRelay] =
    ZLayer.fromZIO:
      for
        config <- ZIO.service[EdgeConfig]
        identity <- ZIO.service[EdgeIdentity]
        files <- ZIO.service[ClientCertificateFiles]
        relay <- config.mutualTls.filter(_ => config.mode == EdgeMode.FirstParty).flatMap(mtls => mtls.issuerTrustedCertificates.map(_ -> mtls)) match
          case None => ZIO.succeed(off)
          case Some((anchorsPath, mtls)) =>
            ClientAnchorTrust.make(
              anchorsPath = anchorsPath,
              edgeIssuersPath = None,
              intermediatesPath = mtls.issuerIntermediateCertificates,
              requireClientAnchor = true,
            )
              .map: anchors =>
                // built once: several pins are written to a bundle file, and a new trust would not share connections
                val configured = config.native.map(native => native.authMutualTlsUrl -> EdgeConfig.pinnedTrust(native.trustedCertificates))
                Impl(anchors, configured, identity, files)
      yield relay

  class Impl(
      anchors: ClientAnchorTrust,
      configured: Option[(URL, ClientSSLConfig)],
      identity: EdgeIdentity,
      files: ClientCertificateFiles,
  ) extends ClientCertificateRelay:
    override def trusts(certificate: X509Certificate): UIO[Either[String, Unit]] = anchors.check(certificate)

    override def connection(cell: Option[EdgeCell]): IO[Unavailable, (URL, ClientSSLConfig)] =
      for
        target <- ZIO.fromOption(cell.fold(configured)(c => c.mtlsUrl.zip(c.trust))).orElseFail(
          Unavailable(
            CellWithoutMutualTls,
            cell.fold("no `native` block names auth's mutual-TLS listener")(c => s"cell ${c.id} has no mutual-TLS listener or no pins"),
          ),
        )
        (base, trust) = target
        _ <- ZIO.fail(Unavailable(CellWithoutMutualTls, s"'${base.encode}' is not reached over TLS")).unless(base.scheme.contains(Scheme.HTTPS))
        material <- identity.certificate.someOrFail(Unavailable(EdgeCertificateUnavailable, "this edge holds no certificate yet"))
        presented <- present(material)
      yield (base, ClientSSLConfig.FromClientAndServerCert(trust, presented))

    private def present(material: PrivateClientCertificate.Material) =
      files.present(material).mapError(error =>
        Unavailable(EdgeCertificateUnavailable, s"the edge's certificate could not be written: ${error.getMessage}"),
      )
