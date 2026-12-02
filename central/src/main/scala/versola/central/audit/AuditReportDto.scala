package versola.central.audit

import versola.central.configuration.topology.CellId
import versola.central.users.UserId
import versola.util.audit.AuditEvent
import zio.json.ast.Json
import zio.json.{JsonCodec, JsonDecoder, JsonEncoder}

import java.time.Instant

/** The report of one user (`GET /users/audit?id=`): what auth recorded about them (sign-ins, tokens, sessions, account
  * changes) and what administrators did to them, as one list, newest first.
  *
  * @param summary    auth's summary of the window as it answered it, with `adminActions` from central's own rows added; only on
  *                   the first page. Without auth's part (see `partial`) it holds `adminActions` alone.
  * @param nextCursor opaque, the key of the last event of the page; absent on the last page
  * @param truncated  the administrators' changes in the summary were more than their bound and the oldest were left out; the events are
  *                   never cut, `nextCursor` reaches all of them
  * @param partial    the services whose part is missing from the report: `["auth"]` when the cell that holds the user did not answer. A cell
  *                   the user left that did not answer is in `cells`, not here
  * @param cells      the cells the report is read from: the one that holds the user and each one they left within the audit retention
  *                   (their audit log stays in the cell they left), each with the span it answers for and, when its part is missing,
  *                   why. The same on every page of a walk, so that a part that went missing on the first page is named on the next
  * @param olderCellsOmitted the user left more cells inside the retention than a report reads ([[AuditSources.MaxFormerCells]]); the
  *                   history before the oldest cell listed is not in the report
  */
case class UserAuditReport(
    userId: UserId,
    window: ReportWindow,
    summary: Option[Json.Obj],
    events: List[ReportedEvent],
    nextCursor: Option[String],
    partial: List[String],
    truncated: Boolean,
    cells: List[ReportedCell],
    olderCellsOmitted: Boolean,
) derives JsonCodec

/** Why a cell's part of a report is missing: a closed set, which is also the label of `audit_report_partial_total`. */
enum MissingReason(val code: String):
  /** The cell is down, busy, or answered 5xx: it may be back shortly. */
  case Unavailable extends MissingReason("unavailable")

  /** The cell has no such endpoint (an older release): it will not pass by itself. */
  case EndpointMissing extends MissingReason("endpoint_missing")

  /** The cell answered with something central cannot read. */
  case Unreadable extends MissingReason("unreadable")

  /** The cell is not registered any more: its database, and the history in it, are gone. */
  case CellDeleted extends MissingReason("cell_deleted")

object MissingReason:
  def from(code: String): Either[String, MissingReason] =
    values.find(_.code == code).toRight(s"unknown reason '$code'")

  given JsonCodec[MissingReason] = JsonCodec(
    JsonEncoder.string.contramap(_.code),
    JsonDecoder.string.mapOrFail(from),
  )

/** A cell the report is read from.
  *
  * @param cell    its id; absent for the cell of an installation with no cell (the configured `auth` names none)
  * @param current the cell holds the user now
  * @param leftAt  when the user left the cell; absent for the current one
  * @param from    the start of the span the cell answers for: the start of the report's window, or for the current cell of a user that
  *                moved, when they arrived (the departure from the last cell they left)
  * @param until   the end of that span: when the user left the cell (but not after the report's window ends), for the current cell the end of the window
  * @param missing why the cell's events are not in the report, when they are not
  * @param summaryMissing the cell's events are in the report and its summary is not (only the first page has a summary)
  */
case class ReportedCell(
    cell: Option[CellId],
    current: Boolean,
    leftAt: Option[Instant],
    from: Instant,
    until: Instant,
    missing: Option[MissingReason],
    summaryMissing: Boolean,
) derives JsonCodec

/** The time the report covers, and how far back the log reaches at all. */
case class ReportWindow(from: Instant, to: Instant, retentionFrom: Instant) derives JsonCodec

/** What an administrator did to the user, for the summary: one line per action, newest first. */
case class AdminAction(
    at: Instant,
    actorId: Option[String],
    kind: String,
    targetType: Option[String],
    targetId: Option[String],
    changed: List[String],
) derives JsonCodec

enum AuditReportError:
  /** The window, the page size or the cursor is not valid. */
  case Invalid(message: String)

  /** Too many reports are running: none of the places freed in time. */
  case Busy
