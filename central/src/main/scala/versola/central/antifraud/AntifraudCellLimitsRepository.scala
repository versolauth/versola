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

  /** Replaces the cell's override, or makes it; the cell is a registered one (the caller checks, and the storage refuses a cell
    * that is not). */
  def put(cell: CellId, limits: AntifraudCellLimits, actor: String, at: Instant): Task[Unit]

  /** Removes the override; whether there was one. */
  def delete(cell: CellId): Task[Boolean]
