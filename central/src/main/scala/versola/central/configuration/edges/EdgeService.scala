package versola.central.configuration.edges

import versola.central.CentralConfig
import versola.util.{ReloadingCache, RsaKeyPair, SecurityService}
import zio.json.ast.Json
import zio.{Clock, Schedule, Scope, Task, UIO, ZIO, ZLayer}

/** Every write of this service brings the cache up to date at once, so that [[find]] (which `authorizeInternal` uses) knows a new
  * edge, and stops knowing a deleted edge or a key that was replaced or removed, as soon as the call returns. That holds for this
  * instance only: with several central instances each of the others learns of it at its next refresh
  * (`configurationCacheRefreshInterval`), which is the bound.
  */
trait EdgeService:
  def getAllEdges: UIO[Vector[EdgeRecord]]

  def find(id: EdgeId): UIO[Option[EdgeRecord]]

  /** Registers an edge in `groupId`, which it never leaves. The group has to exist ([[EdgeGroupService.find]]). */
  def registerEdge(id: EdgeId, groupId: EdgeGroupId, publicUrl: Option[String]): Task[RsaKeyPair]

  /** Registers an edge of a partner's group with no signing key: the edge generates its own and registers the public half when
    * it enrols ([[setSigningKey]]), so central never holds or shows a private key for it (#962). Until then nothing it signs is
    * accepted. */
  def registerEdgeWithoutKey(id: EdgeId, groupId: EdgeGroupId, publicUrl: Option[String]): Task[Unit]

  /** The first signing key of an edge registered without one; `false` when it has one already. */
  def setSigningKey(id: EdgeId, publicKeyJwk: Json.Obj): Task[Boolean]

  /** Replaces the signing key of the edge with `publicKeyJwk`; the one before stays valid as its old key until the next replacement. */
  def replaceSigningKey(id: EdgeId, publicKeyJwk: Json.Obj): Task[Boolean]

  def rotateEdgeKey(id: EdgeId): Task[RsaKeyPair]

  def deleteOldEdgeKey(id: EdgeId): Task[Unit]

  def setRequireDpopNonce(id: EdgeId, requireDpopNonce: Boolean): Task[Unit]

  /** The edge as stored now, not as the cache last saw it: what a client compares revisions against. */
  def findFresh(id: EdgeId): Task[Option[EdgeRecord]]

  /** Applies `patch` to the policy sections of the edge ([[EdgePoliciesPatch]]). With `dryRun` it checks and answers the record the
    * patch would make, and writes nothing. `None`: no such edge.
    */
  def patchPolicies(id: EdgeId, patch: EdgePoliciesPatch, dryRun: Boolean): Task[Option[Either[PolicyPatchError, EdgeRecord]]]

  def deleteEdge(id: EdgeId): Task[Unit]

  def sync(): Task[Unit]

object EdgeService:
  def live: ZLayer[EdgeRepository & SecurityService & Scope & CentralConfig, Throwable, EdgeService] =
    (ZLayer.fromZIO:
      ZIO.serviceWithZIO[CentralConfig](config =>
        ReloadingCache.make[Vector[EdgeRecord]](config.configurationCacheRefreshInterval),
      )
    )
      >>> ZLayer.fromFunction(Impl(_, _, _))

  case class Impl(
      cache: ReloadingCache[Vector[EdgeRecord]],
      edgeRepository: EdgeRepository,
      securityService: SecurityService,
  ) extends EdgeService:

    override def getAllEdges: UIO[Vector[EdgeRecord]] =
      cache.get.map(_.sortBy(_.id))

    override def find(id: EdgeId): UIO[Option[EdgeRecord]] =
      cache.get.map(_.find(_.id == id))

    override def registerEdge(id: EdgeId, groupId: EdgeGroupId, publicUrl: Option[String]): Task[RsaKeyPair] =
      for
        keyPair <- securityService.generateRsaKeyPair
        _ <- edgeRepository.createEdge(
          id = id,
          publicKeyJwk = Some(keyPair.toPublicJwk),
          requireDpopNonce = EdgeRecord.DefaultRequireDpopNonce,
          groupId = groupId,
          publicUrl = publicUrl,
        )
        _ <- sync()
      yield keyPair

    override def registerEdgeWithoutKey(id: EdgeId, groupId: EdgeGroupId, publicUrl: Option[String]): Task[Unit] =
      edgeRepository.createEdge(
        id = id,
        publicKeyJwk = None,
        requireDpopNonce = EdgeRecord.DefaultRequireDpopNonce,
        groupId = groupId,
        publicUrl = publicUrl,
      ).zipRight(sync())

    override def setSigningKey(id: EdgeId, publicKeyJwk: Json.Obj): Task[Boolean] =
      edgeRepository.setPublicKey(id, publicKeyJwk).tap(set => sync().when(set))

    override def replaceSigningKey(id: EdgeId, publicKeyJwk: Json.Obj): Task[Boolean] =
      edgeRepository.replacePublicKey(id, publicKeyJwk).tap(replaced => sync().when(replaced))

    override def rotateEdgeKey(id: EdgeId): Task[RsaKeyPair] =
      for
        keyPair <- securityService.generateRsaKeyPair
        _ <- edgeRepository.rotateEdgeKey(id, keyPair.toPublicJwk)
        _ <- sync()
      yield keyPair

    override def deleteOldEdgeKey(id: EdgeId): Task[Unit] =
      edgeRepository.deleteOldEdgeKey(id).zipRight(sync())

    override def setRequireDpopNonce(id: EdgeId, requireDpopNonce: Boolean): Task[Unit] =
      edgeRepository.setRequireDpopNonce(id, requireDpopNonce).zipRight(sync())

    override def findFresh(id: EdgeId): Task[Option[EdgeRecord]] =
      edgeRepository.find(id)

    override def patchPolicies(id: EdgeId, patch: EdgePoliciesPatch, dryRun: Boolean): Task[Option[Either[PolicyPatchError, EdgeRecord]]] =
      Clock.instant.flatMap: now =>
        if dryRun then edgeRepository.find(id).map(_.map(EdgePoliciesPatch(_, patch, now)))
        else
          edgeRepository.patchPolicies(id, EdgePoliciesPatch(_, patch, now))
            // the cache is read by the console's listing and by `find`; it is brought up to date now rather than at its next refresh
            .tap(result => sync().when(result.exists(_.isRight)))

    override def deleteEdge(id: EdgeId): Task[Unit] =
      edgeRepository.deleteEdge(id).zipRight(sync())

    override def sync(): Task[Unit] =
      for
        edges <- edgeRepository.getAll
        _ <- cache.set(edges)
      yield ()
