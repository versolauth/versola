package versola.oauth.authorize.model

import versola.oauth.conversation.model.{AuthId, ConversationRecord}
import versola.oauth.model.AuthorizationCode
import versola.util.{Email, Phone, RoutingKey}
import zio.http.URL

sealed trait AuthorizeResponse

object AuthorizeResponse:
  case class Authorized(
      code: AuthorizationCode,
      idToken: Option[String],
  ) extends AuthorizeResponse

  case class Initialize(
      authId: AuthId,
  ) extends AuthorizeResponse

  /** The address the request named (`login_hint`) belongs to a user of another cell (`CellHandoff`): the conversation this cell started for it was
    * never given to the browser, and the controller seals the request for `home` and answers the edge with the directive.
    *
    * @param conversation the conversation as it stands, which the seal is made of and the controller ends
    */
  case class HandedOff(
      home: RoutingKey.CellId,
      credential: Either[Email, Phone],
      authId: AuthId,
      conversation: ConversationRecord,
  ) extends AuthorizeResponse

  /** The session cookie names a session that lives in another cell, which this cell has no session of: the request is to be handed to that cell
    * (purpose `sso`), which can answer it from the session. Nothing was started or written here. What the controller does with it is its own to say
    * (see [[AuthorizeEndpointController]]). */
  case class SessionElsewhere(
      cell: RoutingKey.CellId,
  ) extends AuthorizeResponse

  /** The session cookie names a session that moved to another cell with its user (versolauth/versola#1051), or the user's move finished while
    * the request was answered from it: nothing was started or written here. What the controller answers is its own to say (see
    * [[AuthorizeEndpointController]]). */
  case class SessionMoved(
      cell: String,
  ) extends AuthorizeResponse
