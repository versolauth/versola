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

  /** The handoff key of every cell that has one (the private half still encrypted at rest). */
  def getHandoffKeys: Task[Vector[CellHandoffKey]]

  /** Writes the cell and its handoff key in one transaction. @return `false` when a cell with this id already exists; it is left as it was,
    * and so is its key. */
  def createCell(record: CellRecord, handoffKey: CellHandoffKey): Task[Boolean]

  /** Replaces everything but the id and the region of the cell. @return `false` when there is no such cell. */
  def updateCell(record: CellRecord): Task[Boolean]

  /** Removes the cell and its handoff key in one transaction. @return `false` when there was no such cell. */
  def deleteCell(id: CellId): Task[Boolean]

  /** The cells that were deleted, each with the cell that answers for it now ([[RetiredCell]]). An id in it is never registered again. */
  def getRetiredCells: Task[Vector[RetiredCell]]

  /** Deletes the cell, its handoff key and records the cell that answers for it, in one transaction ([[RetireResult]] says why nothing was done).
    *
    *  - `retirement` is the retirement the deletion completes: its row is removed with the cell, and a deletion whose retirement is gone
    *    (cancelled) is not made;
    *  - `heir` is recorded as `retired_cells(id, heir, now)`, and the rows that named `id` are changed to name `heir`, so that no row names
    *    a cell that is gone. The heir has to be a registered cell other than `id`;
    *  - unless `lost`, the cell has to hold no user in the directory and be part of no unfinished move, checked in the same transaction. */
  def retireCell(id: CellId, heir: Option[CellId], retirement: Option[UUID], lost: Boolean, now: Instant): Task[RetireResult]

  /** The region of every edge that has one. */
  def getEdgeRegions: Task[Map[EdgeId, RegionId]]

  /** @return `false` when there is no such edge. */
  def setEdgeRegion(edgeId: EdgeId, regionId: Option[RegionId]): Task[Boolean]

/** What [[TopologyRepository.retireCell]] did. */
enum RetireResult:
  /** The cell is deleted. */
  case Retired

  /** There is no such cell. */
  case NoSuchCell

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
