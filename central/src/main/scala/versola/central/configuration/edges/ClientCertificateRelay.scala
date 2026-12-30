package versola.central.configuration.edges

import versola.central.configuration.challenges.ChallengeSettingsRepository
import versola.central.configuration.tenants.{TenantId, TenantRepository}
import zio.{Clock, IO, Task, ZIO, ZLayer}

import java.time.Instant

/** Whether an operator has let one edge hand client certificates to cells. */
case class EdgeCertificateRelay(
    edgeId: EdgeId,
    relaysClientCertificates: Boolean,
)

trait ClientCertificateRelayRepository:
  def edges: Task[Vector[EdgeCertificateRelay]]

  /** Stores what is decided about the edge, replacing what was stored for it. */
  def storeEdge(relay: EdgeCertificateRelay): Task[Unit]

  /** By edge id, the time before which a certificate that names the id is nobody's any more. An id is kept here whether
    * or not an edge is registered under it now. */
  def bounds: Task[Map[EdgeId, Instant]]

  def findBound(edgeId: EdgeId): Task[Option[Instant]]

  def storeBound(edgeId: EdgeId, notBefore: Instant): Task[Unit]

  def removeBound(edgeId: EdgeId): Task[Unit]

  /** The tenants that accept a relayed client certificate. */
  def tenants: Task[Set[TenantId]]

  def acceptsTenant(tenantId: TenantId): Task[Boolean]

  /** Records the tenant's consent; one already recorded keeps its time. */
  def acceptTenant(tenantId: TenantId, at: Instant): Task[Unit]

  def withdrawTenant(tenantId: TenantId): Task[Unit]

/** Who may hand a client's certificate to a cell, and which tenants take one (RFC 8705 §6.5 leaves the hand-over to the
  * deployment). Both halves are needed before a cell believes a relayed certificate: the edge's permission, and the
  * consent of the tenant the client belongs to.
  */
trait ClientCertificateRelayService:
  def state: Task[ClientCertificateRelayService.State]

  /** `None`: no such edge. */
  def setEdge(edgeId: EdgeId, relaysClientCertificates: Boolean): IO[ClientCertificateRelayService.Refused | Throwable, Option[Unit]]

  /** Sets the time before which a certificate of the edge is nobody's any more, and answers it. `None`: no such edge. */
  def setBound(
      edgeId: EdgeId,
      bound: ClientCertificateRelayService.Bound,
  ): IO[ClientCertificateRelayService.Refused | Throwable, Option[Instant]]

  /** `None`: no such edge. */
  def removeBound(edgeId: EdgeId): Task[Option[Unit]]

  /** Called before an edge is deleted: no certificate issued to it counts for an edge registered under the same id
    * later. A bound already set is never moved back. */
  def retire(edgeId: EdgeId): Task[Unit]

  /** `None`: no such tenant. */
  def setTenant(tenantId: TenantId, accepts: Boolean): IO[ClientCertificateRelayService.Refused | Throwable, Option[Unit]]

object ClientCertificateRelayService:
  /** @param bounds by edge id, registered now or not
    * @param latestNotBefore by edge, when the certificate central last issued to it starts to be valid: the value a bound
    *   is set to after the edge was given a new key
    */
  case class State(
      edges: Vector[EdgeCertificateRelay],
      bounds: Map[EdgeId, Instant],
      latestNotBefore: Map[EdgeId, Instant],
      tenantIds: Set[TenantId],
  )

  /** Where a bound is put. */
  enum Bound:
    /** At the start of the certificate central last issued to the edge: every earlier one is out, that one stays. */
    case LatestCertificate

    case At(notBefore: Instant)

  case class Refused(message: String) extends RuntimeException(message)

  val live: ZLayer[
    ClientCertificateRelayRepository & EdgeService & EdgeCertificateRepository & TenantRepository & ChallengeSettingsRepository,
    Nothing,
    ClientCertificateRelayService,
  ] = ZLayer.fromFunction(Impl(_, _, _, _, _))

  class Impl(
      repository: ClientCertificateRelayRepository,
      edges: EdgeService,
      certificates: EdgeCertificateRepository,
      tenants: TenantRepository,
      challengeSettings: ChallengeSettingsRepository,
  ) extends ClientCertificateRelayService:

    override def state: Task[State] =
      for
        decided <- repository.edges
        bounds <- repository.bounds
        latest <- certificates.latest
        tenantIds <- repository.tenants
      yield State(
        edges = decided,
        bounds = bounds,
        latestNotBefore = latest.flatMap((edgeId, issued) => issued.notBefore.map(edgeId -> _)),
        tenantIds = tenantIds,
      )

    override def setEdge(edgeId: EdgeId, relaysClientCertificates: Boolean): IO[Refused | Throwable, Option[Unit]] =
      // read as stored, not from the cache: an edge registered a moment ago can be decided about at once
      edges.findFresh(edgeId).flatMap:
        case None => ZIO.none
        // A partner's edge is run by someone else. It is a client of the deployment, never part of what ends a
        // client's TLS for it, so it is not given the permission whatever is asked.
        case Some(edge) if relaysClientCertificates && edge.groupKind != EdgeGroupKind.FirstParty =>
          ZIO.fail(Refused(s"edge '$edgeId' belongs to a partner's group: only a first-party edge may relay client certificates"))
        case Some(_) =>
          repository.storeEdge(EdgeCertificateRelay(edgeId, relaysClientCertificates)).asSome

    override def setBound(edgeId: EdgeId, bound: Bound): IO[Refused | Throwable, Option[Instant]] =
      edges.findFresh(edgeId).flatMap:
        case None => ZIO.none
        case Some(_) =>
          for
            now <- Clock.instant
            latest <- certificates.latest.map(_.get(edgeId).flatMap(_.notBefore))
            notBefore <- bound match
              case Bound.LatestCertificate =>
                ZIO.fromOption(latest).orElseFail(Refused(
                  s"central has not recorded when the latest certificate of edge '$edgeId' starts: give notBefore, read from the certificate",
                ))
              // A bound past the edge's newest certificate would put that one out too, and the edge with it: it could
              // neither be recognised nor renew, until someone enrolled it again by hand.
              case Bound.At(at) if at.isAfter(now) =>
                ZIO.fail(Refused("notBefore is in the future: no certificate of the edge would count until then"))
              case Bound.At(at) if latest.exists(at.isAfter) =>
                ZIO.fail(Refused(
                  s"notBefore is later than the start of the latest certificate of edge '$edgeId' (${latest.mkString}): " +
                    "the edge's own certificate would stop counting",
                ))
              case Bound.At(at) => ZIO.succeed(at)
            _ <- repository.storeBound(edgeId, notBefore)
          yield Some(notBefore)

    override def removeBound(edgeId: EdgeId): Task[Option[Unit]] =
      edges.findFresh(edgeId).flatMap:
        case None => ZIO.none
        case Some(_) => repository.removeBound(edgeId).asSome

    override def retire(edgeId: EdgeId): Task[Unit] =
      for
        latest <- certificates.latest.map(_.get(edgeId))
        held <- repository.findBound(edgeId)
        // One second past the start of the last certificate, or past its issue where the start was not kept (it is never
        // later than the issue). An edge that never had a certificate leaves nothing to rule out.
        past = latest.map(issued => issued.notBefore.getOrElse(issued.issuedAt).plusSeconds(1))
        _ <- ZIO.foreachDiscard(past.filter(at => held.forall(_.isBefore(at))))(repository.storeBound(edgeId, _))
      yield ()

    override def setTenant(tenantId: TenantId, accepts: Boolean): IO[Refused | Throwable, Option[Unit]] =
      tenants.getAll.map(_.find(_.id == tenantId)).flatMap:
        case None => ZIO.none
        case Some(_) if !accepts => repository.withdrawTenant(tenantId).asSome
        case Some(tenant) =>
          for
            _ <- ZIO.fail(Refused(s"tenant '$tenantId' is served by no edge group, so no edge could relay a certificate for it"))
              .when(tenant.edgeGroupId.isEmpty)
            // One way in for a tenant's client certificates, not two: a tenant that takes them from the edges that serve
            // it has no TLS terminator of its own, and the header such a terminator would set is believed on the word of
            // whoever reaches the port.
            header <- challengeSettings.findByTenant(tenantId).map(_.flatMap(_.mtlsCertificateHeader))
            _ <- ZIO.fail(Refused(
              s"tenant '$tenantId' sets mtlsCertificateHeader: clear it first, a tenant takes client certificates either from " +
                "its own terminator or from the edges that serve it",
            )).when(header.isDefined)
            now <- Clock.instant
            _ <- repository.acceptTenant(tenantId, now)
          yield Some(())
