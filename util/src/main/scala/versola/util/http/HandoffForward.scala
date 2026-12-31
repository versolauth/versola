package versola.util.http

import zio.json.*
import zio.{Duration, durationInt}

/** The contract between a cell and the edge in front of it for a sign-in that belongs to another cell (versolauth/versola#547).
  *
  * A cell that takes a sign-in whose user is held by another cell does not send the browser anywhere. It answers the edge with a
  * [[Directive]] (`421`, `{"error":"handoff",...}`), and the edge sends the seal, and where the request had a body that body, to the cell it
  * names over the network between them ([[Intake]]), then relays that cell's answer as its own. The directive never reaches a browser, and
  * there is at most one such hop.
  *
  * The header is no credential: it says only that an edge in front will act on a directive. A cell answers a request without it as a sign-in that
  * cannot be handed over (`handoff_unforwarded`), and whoever sends the header can do no more than receive a directive, which is a seal the
  * cell made for that very request. What can be done with a seal is decided by the cell that opens it (signature, audience, expiry, single use,
  * purpose, and the browser's own conversation cookie where the purpose has one).
  */
object HandoffForward:

  /** The request header an edge adds to what it forwards to a cell, on the paths that can be handed over, and removes from what a client sent. */
  val Header = "X-Versola-Forward-Handoff"

  /** The value an edge sends. */
  val Value = "1"

  /** The `error` of a directive. */
  val DirectiveError = "handoff"

  /** The path of the cell's intake, served on the cell's service address only (its additional listener): never routed by an edge from the outside, never among the
    * mutual-TLS routes. */
  val Intake = "/cell/handoff"

  /** Set by the cell that refused a seal, to a code of a closed set (`CellHandoff.Refused.code`), so that an edge can count the refusal
    * without reading the page that answers it. */
  val RefusedHeader = "X-Versola-Handoff-Refused"

  /** How long an edge waits for the cell that is handed a sign-in, from the first byte it sends to the last it reads. */
  val Deadline: Duration = 10.seconds

  /** The most a seal may be, in characters: the parameters of a request are held to 128 KiB (`CellHandoff.MaxParametersBytes`), which with the
    * rest of the seal is far under this. */
  val MaxSealChars: Int = 256 * 1024

  /** The most an intake request may weigh: a seal and, for a submission, the body it was made for (a form, as base64url), with room for the rest. */
  val MaxEnvelopeBytes: Int = 512 * 1024

  /** What a cell answers an edge with: `421`.
    *
    * @param error always [[DirectiveError]]
    * @param cell the cell that holds the user, which the seal is for
    * @param seal the JWS the cell signed
    * @param replay whether the body of the request is sent with the seal: a login and password, or a passkey, is posted once and is not asked for twice
    * @param fallback only for a request that started at `/authorize`: the redirect to the client with `error=temporarily_unavailable`, which an edge
    *   answers with when it cannot hand the sign-in over
    */
  final case class Directive(error: String, cell: String, seal: String, replay: Boolean, @jsonExplicitNull fallback: Option[String])
    derives JsonCodec

  /** What an edge posts to [[Intake]].
    *
    * @param seal as in [[Directive]]
    * @param body the body of the original request as base64url, only when [[Directive.replay]]; the cell reads it as an
    *   `application/x-www-form-urlencoded` form whatever the request that carried it said, since the seal covers the bytes and not their type
    */
  final case class Envelope(seal: String, @jsonExplicitNull body: Option[String]) derives JsonCodec
