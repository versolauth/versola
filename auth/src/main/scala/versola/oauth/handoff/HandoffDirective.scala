package versola.oauth.handoff

import versola.util.RoutingKey
import versola.util.http.HandoffForward
import zio.http.{Header, Request, Response, Status}
import zio.json.*

/** What a cell answers to the edge that forwards a request when the sign-in belongs to another cell (`HandoffForward`): `421` and the directive
  * the edge makes the second hop from. It never reaches a browser, because only an edge that said it forwards (the request header) is ever answered
  * with it; any other request gets `handoff_unforwarded`, which the caller counts and renders as the step's "service unavailable". */
object HandoffDirective:

  /** Whether an edge in front of this cell makes the second hop of a handoff: it marks every request it forwards for it, and removes the same
    * header from what a client sends. */
  def forwarded(request: Request): Boolean =
    request.headers.get(HandoffForward.Header).contains(HandoffForward.Value)

  /** @param replay the edge sends the body it has of the request to the cell with the seal (a submission); not for a sign-in that is to be started
    * @param fallback where the edge sends the browser when the second hop fails, an absolute URL; none for the answer to be the edge's page for a cell that is unavailable
    */
  def response(cell: RoutingKey.CellId, seal: String, replay: Boolean, fallback: Option[String]): Response =
    Response
      .json(HandoffForward.Directive(error = HandoffForward.DirectiveError, cell = cell, seal = seal, replay = replay, fallback = fallback).toJson)
      .status(Status.MisdirectedRequest)
      .addHeader(Header.CacheControl.NoStore)
