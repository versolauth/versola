package versola.central.audit

import versola.central.CentralConfig
import versola.central.configuration.topology.CellId
import versola.central.users.{FormerCell, UserId, UserMoveRepository, UserRepository}
import versola.util.audit.AuditEvents
import zio.{Duration, Task, URLayer, ZIO, ZLayer, durationInt}

import java.time.Instant

/** Which cells hold a part of the audit log of a user (versolauth/versola#557). The audit log does not travel with a user that is moved, so
  * what happened to them before the move stays in the cell they left until its retention ends: the report reads the cell that holds the
  * user and every cell the user left within the retention. */
trait AuditSources:
  /** The cells of `userId` as of `now`: the one that holds them, and those they left at or after `retentionFrom`. */
  def of(userId: UserId, retentionFrom: Instant): Task[AuditSources.Cells]

object AuditSources:

  /** How long a cell keeps the audit log, as central assumes it: the one `AuditEvents.Settings.standard` says, which every `auth` runs
    * with (its retention is not configurable). A departure older than this has no audit history left in the cell it names. */
  val Retention: Duration = AuditEvents.Settings.standard.retention

  /** How far past the instant a user left a cell the cell is still asked for their rows: the clocks of central and of the cell differ,
    * and the cell may write a row about the departure itself (the completion of the move) a moment after the flip. Rows of the user in the
    * cell are older than the flip by construction, so this only widens the read, it never reaches into the user's life in the next cell. */
  val Margin: Duration = 5.minutes

  /** The most former cells a report reads. A user moved more often than this inside the retention has the oldest cells left out, and the
    * report says so (`olderCellsOmitted`). */
  val MaxFormerCells = 5

  /** The departure records read for one report: enough for [[MaxFormerCells]] distinct cells when a user went back and forth between two. */
  private val MaxRecords = 50

  /** @param current the cell that holds the user: the one the directory names, else the cell the configured `auth` names itself, else none
    * @param former the cells the user left, newest departure first, one entry per cell (the latest departure), never the current cell and at
    *   most [[MaxFormerCells]]
    * @param omitted older former cells exist that are not in `former` */
  case class Cells(current: Option[CellId], former: Vector[FormerCell], omitted: Boolean)

  val live: URLayer[UserRepository & UserMoveRepository & CentralConfig, AuditSources] =
    ZLayer.fromFunction((users: UserRepository, moves: UserMoveRepository, config: CentralConfig) => Impl(users, moves, config.auth.cellId))

  private[audit] class Impl(users: UserRepository, moves: UserMoveRepository, configuredCell: Option[CellId]) extends AuditSources:
    override def of(userId: UserId, retentionFrom: Instant): Task[Cells] =
      for
        (record, records) <- users.find(userId).zipPar(moves.formerCells(userId, retentionFrom, MaxRecords))
        current = record.flatMap(_.cellId).orElse(configuredCell)
        // A user that went back to a cell they left has one cell, which is the current one and holds all they did there. Each other cell
        // once, as of the latest departure: the earlier stay is in the same database.
        distinct = records.filterNot(departure => current.contains(departure.cell)).foldLeft(Vector.empty[FormerCell]): (kept, departure) =>
          if kept.exists(_.cell == departure.cell) then kept else kept :+ departure
      yield Cells(
        current = current,
        former = distinct.take(MaxFormerCells),
        omitted = distinct.size > MaxFormerCells || records.size >= MaxRecords,
      )
