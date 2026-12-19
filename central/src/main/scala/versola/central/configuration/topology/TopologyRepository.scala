package versola.central.configuration.topology

import versola.central.configuration.edges.EdgeId
import versola.central.users.RetiredCell
import zio.Task

import java.time.Instant
import java.util.UUID

/** Partitions, regions, cells and the region of each edge site (#557). Whether a write is allowed is the service's
  * to decide; a repository stores what it is given.
  */
trait TopologyRepository:
  def getPartitions: Task[Vector[PartitionRecord]]

  /** @return `false` when a partition with this id already exists. */
  def createPartition(record: PartitionRecord): Task[Boolean]

  def getRegions: Task[Vector[RegionRecord]]

  /** @return `false` when a region with this id already exists; its partition is not changed. */
  def createRegion(record: RegionRecord): Task[Boolean]

  /** @return `false` when there was no such region. */
  def deleteRegion(id: RegionId): Task[Boolean]

  def getCells: Task[Vector[CellRecord]]

  /** Every handoff key of every cell, the private half still encrypted at rest, by cell and then by `sign_from`. */
  def getHandoffKeys: Task[Vector[CellHandoffKey]]

  /** Adds `key` to the keys of its cell when `due` says so of the keys the cell has, in one transaction that holds the lock of the cell's row,
    * so that of several instances of central that try at once one adds and the others, which wait for it and then see its key, do not. A wait
    * of more than a few seconds is given up as a failure. @return `false` when the cell is gone, or `due` refused. */
  def addHandoffKey(key: CellHandoffKey, due: Vector[CellHandoffKey] => Boolean): Task[Boolean]

  /** Makes `key` the only key of its cell, in one transaction that holds the same lock: every key the cell had is deleted. @return `false` when
    * the cell is gone, and then nothing was written. */
  def replaceHandoffKeys(key: CellHandoffKey): Task[Boolean]

  /** Deletes these keys (by id), which the caller found retired. A key that is already gone is not an error. */
  def deleteHandoffKeys(keyIds: Vector[String]): Task[Unit]

  /** Writes the cell and its handoff key in one transaction, and reads `retired_cells` in it, after the write, so that a retirement that committed
    * since the caller looked is seen: [[CellCreation.Retired]] when the id is one of a cell that was deleted or answers for one, and then nothing
    * is written. [[CellCreation.Exists]] when a cell with this id already exists; it is left as it was, and so is its key.
    *
    * Lock order of every transaction that locks rows of `cells` (this one, [[updateCell]], [[addHandoffKey]], [[replaceHandoffKeys]], [[retireCell]],
    * [[CellRetirementRepository.create]], and the start of a move, which takes the target's row `FOR SHARE`): a transaction locks at most the rows of
    * the cells it names in the order of their ids, ascending, and takes no other lock of these tables before. Nothing waits for a row it already holds,
    * so there is no cycle. The two that write the keys of a cell ([[createCell]], [[updateCell]]) first take the advisory lock `cell-keys` of the transaction, one
    * at a time, and read the other cells' keys under it ([[CellKeys.clash]]): two registrations of one key cannot both pass. Only they take that lock, and none
    * of the others waits for it while holding a row, so it adds no cycle. */
  def createCell(record: CellRecord, handoffKey: CellHandoffKey): Task[CellCreation]

  /** Replaces everything but the id and the region of the cell, in one transaction that holds the lock of the cell's row (the lock [[retireCell]] and the
    * start of a retirement take), so that a change of the state is not made between their reading the state and their writing. A cell that has a
    * retirement is not given a state but `closed` ([[CellUpdate.Retiring]], read under the lock, nothing written). */
  def updateCell(record: CellRecord): Task[CellUpdate]

  /** The cells that were deleted, each with the cell that answers for it now ([[RetiredCell]]). An id in it is never registered again. */
  def getRetiredCells: Task[Vector[RetiredCell]]

  /** Records that the users the directory still places in the deleted cell `id` are to be released, as of `now`; an order that was already made keeps
    * its instant. @return false when `id` is not a deleted cell */
  def orderRelease(id: CellId, now: Instant): Task[Boolean]

  /** Deletes the cell, its handoff keys (the cell's row is locked first, as for [[addHandoffKey]]) and records the cell that answers for it, in one transaction ([[RetireResult]] says why nothing was done).
    *
    *  - `retirement` is the retirement the deletion completes: its row is removed with the cell, and a deletion whose retirement is gone
    *    (cancelled) is not made;
    *  - the cell is recorded as `retired_cells(id, heir, now)` whether it has an heir or not (an id that was deleted is never registered again, and
    *    [[createCell]] refuses it), and the rows that named `id` are changed to name `heir`, or nobody when there is none, so that no row names a
    *    cell that is gone. An heir has to be a registered cell other than `id`;
    *  - the cell has to be `closed`, read under the lock of its row ([[RetireResult.NotClosed]]): a cell opened again after the caller looked is not deleted;
    *  - unless `lost`, the cell has to hold no user in the directory and be part of no unfinished move, checked in the same transaction. A user of no cell
    *    is held by the cell when `unplacedHere` (it is the cell of the configured `auth`, [[versola.central.users.UserPlacement]]). */
  def retireCell(id: CellId, heir: Option[CellId], retirement: Option[UUID], lost: Boolean, unplacedHere: Boolean, now: Instant): Task[RetireResult]

  /** The region of every edge that has one. */
  def getEdgeRegions: Task[Map[EdgeId, RegionId]]

  /** Partitions, regions, cells, edge regions and retired cells as one read, which is what a sync answer is made of: five reads of their own
    * could be told a cell that was created and a region that was not yet deleted. The default is the five reads in turn (a fake has no
    * transaction); the database's is one transaction that reads one snapshot. */
  def getTopology: Task[Topology] =
    for
      partitions <- getPartitions
      regions <- getRegions
      cells <- getCells
      edgeRegions <- getEdgeRegions
      retired <- getRetiredCells
    yield Topology(partitions = partitions, regions = regions, cells = cells, edgeRegions = edgeRegions, retired = retired)

  /** @return `false` when there is no such edge. */
  def setEdgeRegion(edgeId: EdgeId, regionId: Option[RegionId]): Task[Boolean]

/** What [[TopologyRepository.createCell]] did. */
enum CellCreation:
  /** The cell and its key are written. */
  case Created

  /** A cell with this id is registered. */
  case Exists

  /** The id is one of a cell that was deleted, or of one that answers for a deleted cell: it is not used again. */
  case Retired

  /** A key or a `kid` of the cell is one another cell holds ([[CellKeys.clash]]), decided in the transaction, under the lock that serialises the writes of
    * the cells' keys: nothing was written. */
  case KeyClash(reason: String)

/** What [[TopologyRepository.updateCell]] did. */
enum CellUpdate:
  case Updated

  /** There is no such cell. */
  case NoSuchCell

  /** The cell is being retired and the record gives it a state other than `closed`. Nothing was written. */
  case Retiring

  /** A key or a `kid` of the cell is one another cell holds ([[CellKeys.clash]]), decided in the transaction, under the lock that serialises the writes of
    * the cells' keys. Nothing was written. */
  case KeyClash(reason: String)

/** What [[TopologyRepository.retireCell]] did. */
enum RetireResult:
  /** The cell is deleted. */
  case Retired

  /** There is no such cell. */
  case NoSuchCell

  /** The cell is not `closed`: it was opened again after the caller looked. Nothing was deleted. */
  case NotClosed

  /** The retirement that was to be completed is gone: an operator cancelled it. Nothing was deleted. */
  case NoSuchRetirement

  /** The heir is not a registered cell, or is the cell itself. Nothing was deleted. */
  case HeirGone

  /** The directory places users in the cell. Nothing was deleted. */
  case HoldsUsers

  /** The cell is part of a move that is not finished. Nothing was deleted. */
  case MoveInProgress

  /** The heir is itself being retired: a cell is not handed over to one that is going away. Nothing was deleted. */
  case HeirRetiring

  /** The cell is the heir of a retirement under way: the cell handing over to it needs it to stay. Nothing was deleted. */
  case IsHeir
