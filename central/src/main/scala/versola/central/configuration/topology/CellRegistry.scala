package versola.central.configuration.topology

import versola.central.CentralConfig
import versola.util.{Base64, CacheSource, ReloadingCache}
import zio.json.EncoderOps
import zio.{Scope, Task, UIO, ZIO, ZLayer}

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant

/** The cells as central keeps them in memory (#1050): every call an `auth` makes is checked against the keys of the
  * registered cells, so the keys are read from here and not from the table on each call. Reads only; [[TopologyService]]
  * writes, through the repository, and the write notifies (`cell_change`, from the trigger of the cells table and of the handoff keys table, in the write's own
  * transaction, so that a key added or deleted without its cell changing is announced as well):
  * every replica of central, the writer included, applies it here ([[sync]]), by [[versola.central.configuration.sync.CacheSyncService]]. The
  * periodic refresh, `configuration-cache-refresh-interval`, only picks up a notification that was missed, as for the edges.
  * Kept apart from the service so that [[versola.central.authorizeInternal]] can read the keys without the service
  * depending on what registers users in turn.
  */
trait CellRegistry:
  def all: UIO[Vector[CellRecord]]

  /** Every handoff key of each cell that has any ([[CellHandoffKey]]), by `sign_from`, as the cells sync answers from them: read with the cells and
    * replaced with them, so a sync reads no database. All of them are published; which one the cell signs with is [[CellHandoffKey.signing]] at the
    * instant of the request. The private half is as stored, encrypted at rest; it is decrypted for the one answer that carries it. */
  def handoffKeys: UIO[Map[CellId, Vector[CellHandoffKey]]]

  /** The whole topology as of the last reload: partitions, regions, cells, the region of each edge and the retired cells. What the edges' cells sync is answered
    * from, so that it reads no database (every notification of a change of any of these reloads it, see `V1050`). */
  def topology: UIO[Topology]

  /** The cells and their keys as one read (what [[all]] and [[handoffKeys]] are two reads of), with the digest the cells sync's version is made from. */
  def snapshot: UIO[CellRegistry.Snapshot] =
    all.zipWith(handoffKeys)((cells, keys) =>
      CellRegistry.Snapshot(
        topology = Topology(partitions = Vector.empty, regions = Vector.empty, cells = cells, edgeRegions = Map.empty, retired = Vector.empty),
        handoffKeys = keys,
      ),
    )

  /** The ids of the cells that were deleted: an id that is never registered again, and never claimed in. */
  def retiredIds: UIO[Set[CellId]] = topology.map(_.retired.map(_.cellId).toSet)

  /** Reloads the cache from the repository: what a `cell_change` notification asks for. */
  def sync(): Task[Unit]

object CellRegistry:
  val live: ZLayer[TopologyRepository & Scope & CentralConfig, Throwable, CellRegistry] =
    ZLayer.fromZIO:
      for
        repository <- ZIO.service[TopologyRepository]
        config <- ZIO.service[CentralConfig]
        source: CacheSource[Snapshot] = new CacheSource[Snapshot]:
          override def getAll: Task[Snapshot] = Snapshot.read(repository)
        cache <- ReloadingCache.make[Snapshot](config.configurationCacheRefreshInterval).provideSome[Scope](ZLayer.succeed(source))
      yield Impl(cache, repository)

  /** What is replaced as one: the cells and their keys, so that a cell is never seen with the key of another read. */
  final case class Snapshot(topology: Topology, handoffKeys: Map[CellId, Vector[CellHandoffKey]]):
    def cells: Vector[CellRecord] = topology.cells

    /** A digest of everything a cells sync answer holds of these (the cells, their public keys, the public handoff keys with their ids and
      * `sign_from`), worked out once for the snapshot and not per request. Never the private halves. */
    lazy val digest: String =
      val sha = MessageDigest.getInstance("SHA-256")
      def put(text: String): Unit = sha.update((text.length.toString + ":" + text).getBytes(StandardCharsets.UTF_8))
      cells.foreach: cell =>
        put(cell.id.toString)
        put(cell.state.code)
        put(cell.weight.toString)
        put(cell.regionId.toString)
        cell.publicKeys.foreach(key => put(key.toJson))
        handoffKeys.getOrElse(cell.id, Vector.empty).foreach: key =>
          put(key.keyId)
          put(key.signFrom.toString)
          put(key.publicKey.toJson)
      Base64.urlEncode(sha.digest())

    /** The version of the answer `caller` (a registered cell, or none) is given at `now`: the snapshot, whose own key signs now, and nothing else.
      * It changes when a cell or a key is added, removed or changed, and by time alone when a published key reaches its `sign_from`. */
    def versionFor(caller: Option[CellId], now: Instant): String =
      val signing = caller.flatMap(cell => handoffKeys.get(cell).flatMap(CellHandoffKey.signing(_, now))).map(_.keyId).getOrElse("-")
      val sha = MessageDigest.getInstance("SHA-256")
      sha.update(s"$digest|${caller.fold("-")(_.toString)}|$signing".getBytes(StandardCharsets.UTF_8))
      Base64.urlEncode(sha.digest()).take(32)

  object Snapshot:
    /** The keys are read first: a cell created between the two reads is seen without a key until the notification of its own creation
      * replaces the snapshot, which is the safe side (it cannot hand over yet), and no key is ever seen without its cell being looked up. The rest is one
      * read of one snapshot of the database ([[TopologyRepository.getTopology]]). */
    def read(repository: TopologyRepository): Task[Snapshot] =
      for
        keys <- repository.getHandoffKeys
        topology <- repository.getTopology
      yield Snapshot(topology = topology, handoffKeys = keys.groupBy(_.cellId))

  class Impl(cache: ReloadingCache[Snapshot], repository: TopologyRepository) extends CellRegistry:
    override def all: UIO[Vector[CellRecord]] = cache.get.map(_.cells)

    override def handoffKeys: UIO[Map[CellId, Vector[CellHandoffKey]]] = cache.get.map(_.handoffKeys)

    override def topology: UIO[Topology] = cache.get.map(_.topology)

    override def snapshot: UIO[Snapshot] = cache.get

    override def sync(): Task[Unit] = Snapshot.read(repository).flatMap(cache.set)
