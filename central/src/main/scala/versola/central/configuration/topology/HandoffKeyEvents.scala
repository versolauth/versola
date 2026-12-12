package versola.central.configuration.topology

import versola.central.audit.CentralAudit
import versola.util.audit.{AuditDetails, AuditDraft, AuditEvents, AuditKind, AuditOutcome}
import zio.UIO
import zio.json.ast.Json
import zio.metrics.{Metric, MetricLabel}

/** What central says of the changes of the handoff keys of the cells (versolauth/versola#557): the audit record of each, with the service as
  * actor, and the count of keys made by a rotation. */
object HandoffKeyEvents:
  /** What started a rotation: the schedule of [[HandoffKeyProcessor]], or an administrator's request ([[TopologyService.rotateHandoffKey]]). The
    * closed set of the label `trigger` of `central_handoff_keys_rotated_total`. */
  enum Trigger(val label: String):
    case Schedule extends Trigger("schedule")
    case Request extends Trigger("request")

  private val rotated = Metric.counter("central_handoff_keys_rotated_total")

  def countRotated(trigger: Trigger): UIO[Unit] = rotated.tagged(Set(MetricLabel("trigger", trigger.label))).increment

  /** The record of a change of `key`: the cell is the target, the details are the key id and the instant it signs from, and never anything of
    * the key itself. Best effort: a change that has happened is not undone by a log that is full. */
  def record(audit: AuditEvents, kind: AuditKind, key: CellHandoffKey): UIO[Unit] =
    audit.recordBestEffort(
      AuditDraft(
        kind = kind,
        outcome = AuditOutcome.success,
        reason = None,
        actor = Some((CentralAudit.Actors.Service, None)),
        userId = None,
        target = Some(("cell", key.cellId.toString)),
        details = new AuditDetails:
          override def toJson: Json.Obj = Json.Obj("keyId" -> Json.Str(key.keyId), "signFrom" -> Json.Str(key.signFrom.toString)),
      ),
    )
