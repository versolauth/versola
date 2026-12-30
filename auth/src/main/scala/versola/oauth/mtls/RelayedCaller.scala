package versola.oauth.mtls

import versola.oauth.client.model.TenantId
import zio.{FiberRef, UIO, Unsafe, ZIO}

import java.security.cert.X509Certificate

/** A request that reached this cell through an edge that ended the client's TLS: the certificate the client presented
  * to that edge, and what the edge is allowed to relay for.
  *
  * On such a request the certificate of the TLS session is the edge's own, so everything that asks "which certificate
  * did the client present" has to be told it is this one, and everything that asks "is the caller an edge vouching for
  * a token" has to be told it is not: an edge that relays speaks for the client's connection, not for the token.
  *
  * @param relayTenantIds the tenants the edge serves that accept a certificate it relays; a client of any other
  *   tenant is refused, whatever it authenticates with
  */
case class RelayedCaller(edgeId: String, certificate: X509Certificate, relayTenantIds: Set[TenantId]):
  def mayRelayFor(tenantId: TenantId): Boolean = relayTenantIds.contains(tenantId)

object RelayedCaller:
  /** Set for the length of one request by [[RelayedCertificates.gate]] and by nothing else: a request that did not pass
    * the gate has none, whatever it carries. */
  private val current: FiberRef[Option[RelayedCaller]] =
    Unsafe.unsafe(FiberRef.unsafe.make(Option.empty[RelayedCaller])(using _))

  val get: UIO[Option[RelayedCaller]] = current.get

  private[mtls] def during[R, E, A](caller: RelayedCaller)(effect: ZIO[R, E, A]): ZIO[R, E, A] =
    current.locally(Some(caller))(effect)

  /** For a spec of what reads the caller: the gate is the only production writer. */
  private[oauth] def duringForTest[R, E, A](caller: RelayedCaller)(effect: ZIO[R, E, A]): ZIO[R, E, A] =
    during(caller)(effect)
