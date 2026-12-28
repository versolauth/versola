package versola.oauth.conversation

import versola.antifraud.Challenge
import versola.oauth.client.model.ClientId
import versola.oauth.conversation.model.{AuthId, ConversationRecord, ConversationStep}
import versola.oauth.handoff.CellHandoff
import versola.oauth.model.{AuthorizationCode, State, UserAgentData}
import versola.oauth.session.model.{PublicSessionId, SessionId, UserAgentId}
import versola.user.model.UserId
import versola.util.{Base64Url, Email, Phone, RoutingKey}
import zio.http.URL
import zio.json.ast.Json

sealed trait ConversationResult

object ConversationResult:
  sealed trait Render extends ConversationResult
  sealed trait Decision extends ConversationResult

  /** A submission didn't match the conversation's current step, e.g. a stale form (browser
    * back/forward, double submit) or a tampered request. */
  case object BadRequest extends Render

  /** Lost an optimistic-concurrency race writing the conversation, e.g. a double-clicked or
    * duplicate-tab submission. Not a bug: the losing write is simply dropped in favor of
    * whichever submission won. */
  case object WriteConflict extends Render

  case object ServiceUnavailable extends Render

  case class RenderStep(step: ConversationStep) extends Render

  /** The request needs a proof before a code is sent: nothing was sent, and the conversation stays where it was. Only a
    * submit sent from script is answered with one; any other that would have been challenged is refused. */
  case class Challenged(challenge: Challenge) extends Render

  case class IdTokenData(
      userId: UserId,
      claims: Map[String, Json],
      clientId: ClientId,
      sessionId: PublicSessionId,
  )

  case class Complete(
      redirectUri: URL,
      state: Option[State],
      code: AuthorizationCode,
      sessionId: SessionId,
      idTokenData: Option[IdTokenData],
      userAgentId: UserAgentId,
      userAgentData: UserAgentData,
  ) extends Render

  /** What the request names belongs to another cell, and goes there: the edge that forwarded the request makes the second hop (`CellHandoff`,
    * `HandoffDirective`). The controller that took the request seals it, since the seal is bound to the cookie the request came with, keeps this
    * cell's conversation (`ConversationRouter.keep`) and answers with the directive.
    *
    * @param home the cell it is handed to
    * @param handed what is handed, and what only that kind of handoff carries
    */
  case class Handoff(home: RoutingKey.CellId, handed: Handoff.Handed) extends Render

  object Handoff:
    sealed trait Handed:
      /** What the seal says it is for. */
      def purpose: CellHandoff.Purpose = this match
        case _: Address => CellHandoff.Purpose.Address
        case _: Submission => CellHandoff.Purpose.Submission
        case _: Registration => CellHandoff.Purpose.Registration

      /** The conversation the seal is made of, when the handoff names one; a submission is sealed from the one its controller read. */
      def sealedFrom: Option[ConversationRecord] = this match
        case address: Address => Some(address.conversation)
        case _: Submission => None
        case registration: Registration => Some(registration.conversation)

    /** The user of the address typed is held by another cell: the sign-in starts again there, knowing its user.
      *
      * @param conversation the conversation as it stands, which the seal is made of
      */
    case class Address(credential: Either[Email, Phone], conversation: ConversationRecord) extends Handed

    /** What was submitted names a user another cell holds, and is to be checked there: the submission is repeated in that cell
      * (versolauth/versola#1048).
      *
      * @param passkeyRequest the assertion request a passkey submission answered
      */
    case class Submission(passkeyRequest: Option[String]) extends Handed

    /** The credential was verified in this cell, which does not take users (versolauth/versola#1052): the verified registration is
      * handed to the cell that does.
      *
      * @param conversation the conversation as it stands (its version is the current one, which keeping it needs)
      */
    case class Registration(registered: CellHandoff.Registered, conversation: ConversationRecord) extends Handed

  case class StepPassed(record: ConversationRecord) extends Decision

sealed trait Directive

object Directive:
  case class SetConversationCookie(authId: AuthId) extends Directive
