package versola.central.configuration.topology

import versola.central.CentralConfig
import versola.util.{CacheSource, ReloadingCache}
import zio.{Scope, Task, UIO, ZIO, ZLayer}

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
  final case class Snapshot(cells: Vector[CellRecord], handoffKeys: Map[CellId, Vector[CellHandoffKey]])

  object Snapshot:
    /** The keys are read first: a cell created between the two reads is seen without a key until the notification of its own creation
      * replaces the snapshot, which is the safe side (it cannot hand over yet), and no key is ever seen without its cell being looked up. */
    def read(repository: TopologyRepository): Task[Snapshot] =
      for
        keys <- repository.getHandoffKeys
        cells <- repository.getCells
      yield Snapshot(cells = cells, handoffKeys = keys.groupBy(_.cellId))

  class Impl(cache: ReloadingCache[Snapshot], repository: TopologyRepository) extends CellRegistry:
    override def all: UIO[Vector[CellRecord]] = cache.get.map(_.cells)

    override def handoffKeys: UIO[Map[CellId, Vector[CellHandoffKey]]] = cache.get.map(_.handoffKeys)

    override def sync(): Task[Unit] = Snapshot.read(repository).flatMap(cache.set)
