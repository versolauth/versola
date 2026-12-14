package versola.central.antifraud

import versola.central.configuration.topology.CellId
import zio.Task

import java.time.Instant

/** The rows of `antifraud_cell_limits`: what a cell applies in place of the settings (see [[AntifraudCellLimits]]). A row goes
  * with its cell. */
trait AntifraudCellLimitsRepository:
  def find(cell: CellId): Task[Option[AntifraudCellLimits]]

  /** Every override, by the id of the cell. */
  def all: Task[List[AntifraudCellOverride]]

  /** Replaces the cell's override, or makes it; `false`, and nothing stored, when the cell is not registered (it was deleted since the caller looked:
    * the storage decides that at the write, not the caller before it). A write that has to wait for a deletion of the cell gives up after a few
    * seconds, as a failure, and does not wait for as long as the deletion takes. */
  def put(cell: CellId, limits: AntifraudCellLimits, actor: String, at: Instant): Task[Boolean]

  /** Removes the override; whether there was one. */
  def delete(cell: CellId): Task[Boolean]
