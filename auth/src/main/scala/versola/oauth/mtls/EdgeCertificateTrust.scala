package versola.oauth.mtls

import versola.oauth.client.EdgeRegistrySyncClient.{RegisteredEdge, Registry}
import versola.oauth.client.model.TenantId
import versola.oauth.client.{CentralSyncTokenService, EdgeRegistrySyncClient}
import versola.util.SequentialLayers.*
import versola.util.{CacheSource, ConfigSnapshot, CoreConfig, EdgeIdentityNames, ReloadingCache}
import zio.http.Client
import zio.{Clock, Duration, Scope, UIO, ZIO, ZLayer, durationInt}

import java.io.FileInputStream
import java.security.cert.{CertificateFactory, X509Certificate}
import java.time.Instant
import java.util.Date
import scala.jdk.CollectionConverters.*
import scala.util.{Try, Using}

/** Which certificates on auth's mutual-TLS listener are an edge's, rather than a client's, and
  * for which tenants that edge may vouch.
  *
  * An edge that fronts an API (`/resources`) has verified the holder of a token at its own boundary,
  * and calls `/userinfo` on the holder's behalf: it can neither forward the holder's DPoP proof nor
  * present the holder's certificate. Auth accepts that call without either check only from a
  * certificate this recognises, because the certificate is then the proof that an edge it trusts
  * did the checking.
  *
  * A certificate is an edge's when **all** of these hold:
  *  - it names exactly one edge (`urn:versola:edge:<id>`, the name central puts in every edge
  *    certificate it issues) and is an end-entity certificate allowed for client authentication;
  *  - it was signed by one of the certificates in `mutual-tls.edge-trusted-certificates`, which
  *    are certificate authorities and valid now. The listener's own trust anchors also vouch for
  *    clients' certificates, and an issuer of those can put any name in a certificate it signs, so
  *    the name alone proves nothing: the edge issuer is a separate, dedicated one;
  *  - central still knows the edge (`EdgeRegistrySyncClient`). A certificate outlives the edge it
  *    was issued to, and this is what lets deleting the edge in central cut it off at auth within
  *    one configuration refresh instead of at expiry. An edge central does not list is a client;
  *  - it is valid now, and not older than the time central may have set for certificates that name the edge's id
  *    (a certificate bound), which is how a copied key is put out of use before its certificate expires.
  *
  * The tenants central assigned the edge come with it, and the caller must check the token's
  * client against them.
  *
  * Absent `edge-trusted-certificates` no certificate is an edge's, `/userinfo` behaves as it did
  * and auth fetches nothing from central for this.
  */
trait EdgeCertificateTrust:
  def edgeOf(certificate: X509Certificate): UIO[Option[EdgeCertificateTrust.Edge]]

  /** The edge the certificate is, as one that may hand a client's certificate to this cell, or why not.
    *
    * More is asked than of [[edgeOf]]: this cell names the issuer of edge certificates, central lists the edge as one
    * that relays, and central confirmed its list of edges recently enough (`mutual-tls.relay-registry-max-age`). */
  def relayerOf(certificate: X509Certificate): UIO[Either[EdgeCertificateTrust.RelayRefusal, EdgeCertificateTrust.Relayer]]

  /** Whether the certificate is one this deployment's edge issuer signed for an edge id, and older than the time central
    * set for certificates of that id. Such a certificate is nobody's credential any more: not an edge's, and not a
    * client's either (a client an edge fronts authenticates with the edge's certificate). Asked of an id whether or not
    * its edge is one this cell recognises: central holds a bound for a partner's edge and for a deleted edge's id too. */
  def outOfUse(certificate: X509Certificate): UIO[Boolean]

  /** Reloads the edges central lists now, instead of at the next refresh interval. For the
    * non-prod `/service/configuration/sync`, which exists so that a test need not wait one out. */
  def refresh: UIO[Unit]

object EdgeCertificateTrust:
  /** @param tenantIds the tenants central assigned this edge to; it may vouch for those only. */
  case class Edge(id: String, tenantIds: Set[TenantId])

  /** @param relayTenantIds the tenants the edge serves that accept a client certificate it relays. */
  case class Relayer(edgeId: String, relayTenantIds: Set[TenantId])

  /** Why a certificate is not a relaying edge's. A closed set: it is the `outcome` of a metric. */
  enum RelayRefusal(val code: String):
    case Disabled extends RelayRefusal("disabled")
    case NotAnEdge extends RelayRefusal("not_an_edge")
    case CertificateTooOld extends RelayRefusal("certificate_too_old")
    case NotPermitted extends RelayRefusal("not_permitted")
    case RegistryStale extends RelayRefusal("registry_stale")

  /** The longest the snapshot of central's answers is behind the last confirmation (`ConfigSnapshot` saves at most this
    * often), which is why a `relay-registry-max-age` shorter than a refresh plus this could never be met after a start
    * from the snapshot. */
  private val SnapshotLag: Duration = 10.minutes

  private val UriName = 6
  private val ClientAuthOid = "1.3.6.1.5.5.7.3.2"
  private val KeyCertSignBit = 5

  val live: ZLayer[Scope & CoreConfig & Client & ConfigSnapshot, Throwable, EdgeCertificateTrust] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[CoreConfig]: config =>
        // Where the listener knows which certificates are edges', it takes what those edges relay too.
        val relaying = config.mutualTls.filter(_.edgeTrustedCertificates.isDefined)
        config.mutualTls.flatMap(_.edgeTrustedCertificates) match
          case None => ZIO.succeed(none)
          case Some(path) =>
            for
              issuers <- load(path)
              _ <- warnIfOneCaServesBothRoles(config.mutualTls.map(_.trustedCertificates), issuers)
              _ <- ZIO.foreachDiscard(relaying): mtls =>
                val shortest = config.configurationCacheRefreshInterval.plus(SnapshotLag)
                // Not a refusal to start: the cell is whole without relaying. A relayed request is taken only while
                // central's list of edges is younger than the maximum age, so a value this short makes relaying come
                // and go between refreshes, and refuses everything for a while after a start from the snapshot.
                ZIO.logWarning(
                  s"mutual-tls.relay-registry-max-age (${mtls.relayRegistryMaxAge.toSeconds} s) is shorter than a configuration " +
                    s"refresh plus the snapshot's lag (${shortest.toSeconds} s): client certificates that edges relay will be " +
                    "refused part of the time",
                ).when(mtls.relayRegistryMaxAge.compareTo(shortest) < 0) *>
                  // Said once at start, since no key of its own switches it on.
                  ZIO.logInfo(
                    "mutual-tls.edge-trusted-certificates is set: this cell serves /relayed to the edges central lists as relaying " +
                      "and takes from them the certificates of clients of tenants that name no certificate header",
                  )
              sync <- (CentralSyncTokenService.live >>> EdgeRegistrySyncClient.live).build
              registry <- ReloadingCache
                .makeDated[Registry](config.configurationCacheRefreshInterval, fromSnapshot = true)
                .provideSomeEnvironment[Scope](_.add[CacheSource[Registry]](sync.get[EdgeRegistrySyncClient]))
            yield Impl(
              issuers = issuers,
              registry = registry.cache.get,
              reload = Clock.instant
                .flatMap(askedAt => sync.get[EdgeRegistrySyncClient].getAll.flatMap(registry.confirm(_, askedAt)))
                .ignoreLogged,
              confirmedAt = registry.confirmedAt,
              relayRegistryMaxAge = relaying.map(_.relayRegistryMaxAge),
            )

  /** If the listener trusts nothing but the edge issuers, one CA serves edges and clients alike (docker-local),
    * and only the issuer of client certificates refusing `urn:versola:edge:` names keeps a client from passing for
    * an edge. Not detectable otherwise, so the deployment docs say the edge CA must be dedicated. */
  private def warnIfOneCaServesBothRoles(trusted: Option[String], issuers: List[X509Certificate]): ZIO[Any, Throwable, Unit] =
    ZIO.foreachDiscard(trusted): path =>
      load(path, requireAuthority = false).flatMap: all =>
        ZIO.logWarning(
          "mutual-tls.edge-trusted-certificates names the only certificates the listener trusts: one CA issues both edge " +
            "and client certificates, so only that issuer refusing urn:versola:edge: names in client certificates keeps a " +
            "client from passing for an edge. Use a dedicated edge CA.",
        ).when(all.forall(cert => issuers.exists(_.getEncoded.sameElements(cert.getEncoded))))
    .ignoreLogged

  /** No certificate is an edge's. */
  val none: EdgeCertificateTrust = new EdgeCertificateTrust:
    override def edgeOf(certificate: X509Certificate): UIO[Option[Edge]] = ZIO.none
    override def relayerOf(certificate: X509Certificate): UIO[Either[RelayRefusal, Relayer]] = ZIO.left(RelayRefusal.Disabled)
    override def outOfUse(certificate: X509Certificate): UIO[Boolean] = ZIO.succeed(false)
    override def refresh: UIO[Unit] = ZIO.unit

  /** Every certificate has to be a certificate authority that may sign certificates, so that a leaf
    * (a client's certificate) listed here by mistake cannot act as an edge issuer. */
  private[mtls] def load(path: String, requireAuthority: Boolean = true): ZIO[Any, Throwable, List[X509Certificate]] =
    ZIO.attemptBlocking:
      val factory = CertificateFactory.getInstance("X.509")
      val certificates = Using.resource(FileInputStream(path)): stream =>
        factory.generateCertificates(stream).asScala.toList.collect { case x509: X509Certificate => x509 }
      if certificates.isEmpty then
        throw IllegalArgumentException(s"mutual-tls.edge-trusted-certificates ($path) holds no certificate")
      if requireAuthority then
        certificates.foreach: certificate =>
          val usage = Option(certificate.getKeyUsage)
          if certificate.getBasicConstraints < 0 || usage.exists(bits => !(bits.length > KeyCertSignBit && bits(KeyCertSignBit))) then
            throw IllegalArgumentException(
              s"mutual-tls.edge-trusted-certificates ($path) holds ${certificate.getSubjectX500Principal.getName}, " +
                "which is not a certificate authority allowed to sign certificates: it is a leaf or lacks keyCertSign",
            )
      certificates

  /** @param confirmedAt when central last confirmed `registry`
    * @param relayRegistryMaxAge how long after that the registry is believed for relaying; `None`: relaying is off
    */
  class Impl(
      issuers: List[X509Certificate],
      registry: UIO[Registry],
      reload: UIO[Unit] = ZIO.unit,
      // never confirmed, unless said otherwise: nothing is relayed on the strength of a default
      confirmedAt: UIO[Instant] = ZIO.succeed(Instant.EPOCH),
      relayRegistryMaxAge: Option[Duration] = None,
  ) extends EdgeCertificateTrust:
    override def refresh: UIO[Unit] = reload

    override def outOfUse(certificate: X509Certificate): UIO[Boolean] =
      edgeIdOf(certificate).filter(_ => issuers.exists(signedBy(certificate, _))) match
        case None => ZIO.succeed(false)
        case Some(edgeId) => registry.map(olderThanBound(certificate, edgeId, _))

    override def edgeOf(certificate: X509Certificate): UIO[Option[Edge]] =
      Clock.instant.flatMap(recognise(certificate, _)).map(_.toOption.map((edgeId, edge) => Edge(edgeId, edge.tenantIds)))

    override def relayerOf(certificate: X509Certificate): UIO[Either[RelayRefusal, Relayer]] =
      relayRegistryMaxAge match
        case None => ZIO.left(RelayRefusal.Disabled)
        case Some(maxAge) =>
          Clock.instant.flatMap: now =>
            recognise(certificate, now).flatMap:
              case Left(refusal) => ZIO.left(refusal)
              case Right((_, edge)) if !edge.relaysClientCertificates => ZIO.left(RelayRefusal.NotPermitted)
              case Right((edgeId, edge)) =>
                // Last of all, so that an edge that was never permitted is not reported as a stale registry.
                confirmedAt.map: confirmed =>
                  Either.cond(
                    !confirmed.plus(maxAge).isBefore(now),
                    Relayer(edgeId, edge.relayTenantIds),
                    RelayRefusal.RegistryStale,
                  )

    /** The edge the certificate is and what central says of it. The certificate's own dates are checked on every call
      * and not only in the handshake: a connection outlives the certificate it was opened with. */
    private def recognise(certificate: X509Certificate, now: Instant): UIO[Either[RelayRefusal, (String, RegisteredEdge)]] =
      val at = Date.from(now)
      edgeIdOf(certificate).filter(_ => isEndEntityForClientAuth(certificate) && validAt(certificate, at)) match
        case None => ZIO.left(RelayRefusal.NotAnEdge)
        case Some(_) if !issuers.exists(issuer => validAt(issuer, at) && signedBy(certificate, issuer)) =>
          ZIO.left(RelayRefusal.NotAnEdge)
        case Some(edgeId) =>
          registry.map: known =>
            known.edges.get(edgeId) match
              case None => Left(RelayRefusal.NotAnEdge)
              case Some(_) if olderThanBound(certificate, edgeId, known) => Left(RelayRefusal.CertificateTooOld)
              case Some(edge) => Right(edgeId -> edge)

    private def olderThanBound(certificate: X509Certificate, edgeId: String, known: Registry): Boolean =
      known.certificateBounds.get(edgeId).exists(certificate.getNotBefore.toInstant.isBefore)

  /** The edge id the certificate names, when it names exactly one edge. A certificate naming
    * several would let its holder call as any of them, the rule central applies when it accepts
    * one (`EdgeCertificate.isIssuedTo`). */
  private[mtls] def edgeIdOf(certificate: X509Certificate): Option[String] =
    val names =
      Try(Option(certificate.getSubjectAlternativeNames).map(_.asScala.toList).getOrElse(Nil)).getOrElse(Nil)
        .collect:
          case entry if entry.size == 2 && entry.get(0) == Integer.valueOf(UriName) => String.valueOf(entry.get(1))
        .collect:
          case name if name.startsWith(EdgeIdentityNames.EdgePrefix) => name.stripPrefix(EdgeIdentityNames.EdgePrefix)
        .toSet
    names.headOption.filter(id => names.size == 1 && id.nonEmpty)

  /** Whether the certificate carries a name of the namespace kept for edges and their groups (`urn:versola:`), whoever
    * signed it. */
  private[mtls] def namesEdgeIdentity(certificate: X509Certificate): Boolean =
    Try(Option(certificate.getSubjectAlternativeNames).map(_.asScala.toList).getOrElse(Nil)).getOrElse(Nil).exists: entry =>
      entry.size == 2 && entry.get(0) == Integer.valueOf(UriName) && EdgeIdentityNames.isReserved(String.valueOf(entry.get(1)))

  /** A leaf, not an issuer in its own right (a CA certificate carrying an edge's name would let its
    * holder sign certificates for any edge), and, where it says what it is for, for client authentication. */
  private def isEndEntityForClientAuth(certificate: X509Certificate): Boolean =
    certificate.getBasicConstraints == -1 &&
      Try(Option(certificate.getExtendedKeyUsage)).toOption.exists(_.forall(_.contains(ClientAuthOid)))

  private def validAt(certificate: X509Certificate, at: Date): Boolean =
    Try(certificate.checkValidity(at)).isSuccess

  /** Whether `issuer` signed `certificate`: the signature verifies under its key and the names
    * agree, so a certificate that merely claims an issuer it was not signed by is not accepted. */
  private def signedBy(certificate: X509Certificate, issuer: X509Certificate): Boolean =
    certificate.getIssuerX500Principal == issuer.getSubjectX500Principal &&
      Try(certificate.verify(issuer.getPublicKey)).isSuccess
