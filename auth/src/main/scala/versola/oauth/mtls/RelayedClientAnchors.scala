package versola.oauth.mtls

import versola.util.{ClientAnchorTrust, CoreConfig}
import zio.{ZIO, ZLayer}

/** The anchors a relayed client certificate is checked against on this cell: those of its own mutual-TLS listener, less
  * the issuers of edge certificates. A cell that does not take relayed certificates trusts none. */
object RelayedClientAnchors:
  val live: ZLayer[CoreConfig, Throwable, ClientAnchorTrust] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[CoreConfig]: config =>
        config.mutualTls.filter(_.edgeTrustedCertificates.isDefined) match
          case None => ZIO.succeed(ClientAnchorTrust.none)
          case Some(mtls) =>
            ClientAnchorTrust.make(
              anchorsPath = mtls.trustedCertificates,
              edgeIssuersPath = mtls.edgeTrustedCertificates,
              intermediatesPath = mtls.intermediateCertificates,
              // a listener whose every anchor is an edge issuer (one CA for edges and clients) still starts: no relayed
              // certificate is a client's there
              requireClientAnchor = false,
            )
