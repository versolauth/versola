package versola.oauth

import versola.oauth.authorize.model.AuthorizeResponse
import versola.oauth.conversation.model.ConversationRecord
import versola.user.move.DepartureRefusal
import zio.metrics.MetricKeyType.Histogram.Boundaries
import zio.metrics.{Metric, MetricLabel}
import zio.{Chunk, UIO}

/** Business-level authentication metrics.
  *
  * These metrics deliberately do not contain `client_id` or any user identifier. Use the
  * request logs, keyed by `auth.id`, when a distinct-user view is required.
  */
object AuthMetrics:
  private val authorizeTotal = Metric.counter("auth_authorize_total")
  private val conversationStartedTotal = Metric.counter("auth_conversation_started_total")
  private val conversationCompletedTotal = Metric.counter("auth_conversation_completed_total")
  private val conversationStepTotal = Metric.counter("auth_conversation_step_total")
  private val movedAnswersTotal = Metric.counter("auth_moved_answers_total")
  private val clientCertificateRelayTotal = Metric.counter("auth_client_certificate_relay_total")
  private val movedOutChangedTotal = Metric.counter("auth_moved_out_changed_total")
  private val moveRowsLeftOutTotal = Metric.counter("auth_move_rows_left_out_total")
  private val refreshTokenReboundTotal = Metric.counter("auth_refresh_token_rebound_total")
  private val userWriteRefusedTotal = Metric.counter("auth_user_write_refused_total")

  /** A certificate-bound grant of a client registered by an edge-group name was bound to another certificate of its group
    * (RFC 8705 §7.1). Its rate is the rate at which sessions move between the edges of a group or meet a renewed certificate. */
  def refreshTokenRebound: UIO[Unit] =
    refreshTokenReboundTotal.increment

  /** A request was answered `421 moved`: the user, or the refresh token, went to another cell (versolauth/versola#1051). `endpoint` is one
    * of `token`, `userinfo`, `revoke`, `introspect`, `authorize`, `logout` (the last two for a session cookie). Its rate says how many clients still call the cell a user left. */
  def movedAnswered(endpoint: String): UIO[Unit] =
    movedAnswersTotal.tagged(label("endpoint", endpoint)).increment

  /** A request that named a client certificate in `Client-Cert`: `outcome` is `accepted` or why the certificate was not taken (a closed
    * set, `RelayedCertificates`), `edge` the edge that relayed it, `unknown` when the caller was not one. `accepted` says the certificate
    * was taken from the edge, not that the endpoint then served the client. `outside_relay_path` is the field on an endpoint clients
    * reach directly. A rate of anything but `accepted` and `client_certificate_untrusted` means an edge is relaying without what it
    * needs, or something that is not an edge is trying. */
  def clientCertificateRelayed(edge: String, outcome: String): UIO[Unit] =
    clientCertificateRelayTotal.tagged(Set(MetricLabel("edge", edge), MetricLabel("outcome", outcome))).increment

  /** A user's move was completed here although their rows had changed since the export that travelled: what was written in between
    * did not move with them. Rare; any is worth looking at. */
  def movedOutChanged: UIO[Unit] =
    movedOutChangedTotal.increment

  /** Rows of a user that did not travel with them (versolauth/versola#1051) because they could no longer be used where they were written,
    * or the document was over its cap. `kind` is a `MoveShape.LeftOut.code`, a closed set. */
  def rowsLeftOut(kind: String, count: Int): UIO[Unit] =
    moveRowsLeftOutTotal.tagged(label("kind", kind)).incrementBy(count.toLong)

  /** A write of a user's rows passed the check an endpoint makes first and was stopped by the one inside its transaction, because the move of
    * the user began in between: the case the check inside the transaction exists for, so that its rate says how often it is what
    * stopped a write. `state` is `leaving` or `moved`, as the departure of the user said. */
  def userWriteRefused(refusal: DepartureRefusal): UIO[Unit] =
    userWriteRefusedTotal.tagged(label(
      "state",
      refusal match
        case DepartureRefusal.Leaving => "leaving"
        case DepartureRefusal.Moved(_) => "moved",
    )).increment

  private val directoryUnavailableTotal = Metric.counter("auth_directory_unavailable_total")

  /** A call to central's directory (which cell holds an address, the claim of a registration, ...) was answered as unavailable, so that the step it
    * belongs to was refused or failed. `reason` is a `UserDirectory.Unavailable.reason`, a closed set: `timeout` (no answer within `directory-timeout`),
    * `unreachable` (the call did not get to central or did not come back), `refused` (central answered with a status that is not an answer), `invalid_answer`
    * (central answered what this build cannot read). A rise of `timeout` or `unreachable` is central or the network between; of `refused`, central
    * failing; of `invalid_answer`, a version that does not match. */
  def directoryUnavailable(reason: String): UIO[Unit] =
    directoryUnavailableTotal.tagged(label("reason", reason)).increment

  private val handoffRefusedTotal = Metric.counter("auth_handoff_refused_total")

  /** A seal another cell handed this one was refused. `reason` is a `CellHandoff.Refused.code`, a closed set: a rise of `forged` is a seal that was
    * not made by a cell (a key that leaked, or an attempt), of `expired` or `replayed` a browser that repeats itself or cells whose clocks differ. */
  def handoffRefused(reason: String): UIO[Unit] =
    handoffRefusedTotal.tagged(label("reason", reason)).increment

  /** The upper bounds of `auth_handoff_seal_chars`: up to the cap of a seal (`HandoffForward.MaxSealChars`, 262144), which is the last bound, so that a
    * seal over it is the only thing in `+Inf`. The parameters of a request are held to 128 KiB, so a typical seal is a few KiB. */
  val HandoffSealBoundaries: Boundaries =
    Boundaries.fromChunk(Chunk(500.0, 1000.0, 2000.0, 4000.0, 8000.0, 16000.0, 32000.0, 64000.0, 128000.0, 192000.0, 262144.0))

  private val handoffSealChars = Metric.histogram("auth_handoff_seal_chars", HandoffSealBoundaries)

  /** The length of a seal this cell made to hand a sign-in over, whether it could be sent or not: how near the requests of the clients
    * come to the cap. `kind` is the purpose of the seal, `address`, `submission`, `registration`, `authorize` or `sso`, a closed set. */
  def handoffSealed(kind: String, length: Int): UIO[Unit] =
    handoffSealChars.tagged(label("kind", kind)).update(length.toDouble)

  private val handoffUnforwardedTotal = Metric.counter("auth_handoff_unforwarded_total")

  /** A sign-in had to be handed to another cell and the request did not come through an edge that forwards it (no `X-Versola-Forward-Handoff`
    * header): nothing was sent and the person was told the step is unavailable. `purpose` is the purpose the seal would have had. A rise is an auth
    * reached without its edge, or an edge older than the cell. */
  def handoffUnforwarded(purpose: String): UIO[Unit] =
    handoffUnforwardedTotal.tagged(label("purpose", purpose)).increment

  private val handoffTakenTotal = Metric.counter("auth_handoff_taken_total")

  /** A seal handed to this cell was taken, and the sign-in it carried goes on here. `purpose` is its purpose, a closed set. */
  def handoffTaken(purpose: String): UIO[Unit] =
    handoffTakenTotal.tagged(label("purpose", purpose)).increment

  private val handoffCellUnknownTotal = Metric.counter("auth_handoff_cell_unknown_total")

  /** A browser's session names a cell that central does not list, so no request can be handed to it: the request goes on as a sign-in without the
    * session, as for an unknown cookie. `purpose` is the purpose the seal would have had. A rise is a session of a cell that was deleted without a
    * heir, or a cell this auth has not read yet. */
  def handoffCellUnknown(purpose: String): UIO[Unit] =
    handoffCellUnknownTotal.tagged(label("purpose", purpose)).increment

  private val handoffBudgetTotal = Metric.counter("auth_handoff_budget_total")

  /** A sign-in that stays in this cell was handed over as often as one may be ([[versola.oauth.handoff.CellHandoff.HandoffsPerConversation]]): the
    * person is told the step is unavailable. `purpose` is the purpose of the seal that was refused. */
  def handoffBudget(purpose: String): UIO[Unit] =
    handoffBudgetTotal.tagged(label("purpose", purpose)).increment

  def authorizeOutcome(response: AuthorizeResponse): UIO[Unit] =
    response match
      case _: AuthorizeResponse.Authorized => authorize("silent")
      case _: AuthorizeResponse.Initialize => authorize("interactive")
      case _: AuthorizeResponse.HandedOff => authorize("handed_off")
      case _: AuthorizeResponse.SessionElsewhere => authorize("session_elsewhere")
      case _: AuthorizeResponse.SessionMoved => authorize("session_moved")

  def authorizeError(reason: String): UIO[Unit] =
    authorize("error", Some(reason))

  def conversationStarted(record: ConversationRecord): UIO[Unit] =
    conversationStartedTotal.tagged(label("kind", conversationKind(record))).increment

  def conversationCompleted(record: ConversationRecord): UIO[Unit] =
    conversationCompletedTotal.tagged(label("kind", conversationKind(record))).increment

  def stepPassed(step: String): UIO[Unit] =
    recordStep(step, "passed")

  def stepFailed(step: String): UIO[Unit] =
    recordStep(step, "failed")

  /** The kind is inferred from persisted conversation state so completion uses the same label as
    * start without adding another field to the conversation record. A requested ACR is the
    * durable marker for a step-up; other existing-session conversations are reauthentication.
    */
  def conversationKind(record: ConversationRecord): String =
    if record.priorSessionId.isEmpty then "login"
    else if record.targetAcr.isDefined then "step_up"
    else "reauth"

  private def authorize(outcome: String, reason: Option[String] = None): UIO[Unit] =
    authorizeTotal.tagged(
      label("outcome", outcome) ++ label("reason", reason.getOrElse("none")),
    ).increment

  private def recordStep(stepName: String, result: String): UIO[Unit] =
    conversationStepTotal.tagged(
      label("step", stepName) ++ label("result", result),
    ).increment

  private def label(name: String, value: String): Set[MetricLabel] =
    Set(MetricLabel(name, value))
