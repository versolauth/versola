package versola.oauth.model

import org.apache.commons.codec.digest.Blake3
import versola.oauth.authorize.model.ResponseMode
import versola.oauth.client.model.ClientId
import versola.oauth.conversation.model.AuthId
import versola.oauth.session.model.{SessionId, UserAgentDetails, UserAgentId}
import versola.user.model.UserId
import versola.util.{Base64, Base64Url, RoutingKey, Secret}
import zio.Duration
import zio.http.{Cookie, Path}
import zio.json.*

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

case class ConversationCookie(
    authId: AuthId,
    clientId: ClientId,
    redirectUri: String,
    state: Option[String],
    /** How the authorization response this conversation ends in is returned; `None` in a
      * cookie issued before the field existed, and in one whose conversation the response
      * mode is read off the conversation record for. */
    responseMode: Option[ResponseMode],
    /** Superseded by [[responseMode]]. Only cookies issued by an earlier release still carry
      * it, and only until they expire; nothing writes it. */
    useFragment: Option[Boolean],
) derives JsonCodec:

  /** The mode the response is returned in, falling back to what a cookie from before
    * [[responseMode]] existed said about the placement alone.
    */
  def effectiveResponseMode: ResponseMode =
    responseMode.getOrElse(
      if useFragment.getOrElse(false) then ResponseMode.Fragment else ResponseMode.Query,
    )

object ConversationCookie:
  /** `__Host-` (RFC 6265bis §4.1.3.2) makes a browser take the cookie only from this host itself: `Secure`, no
    * `Domain`, `Path=/`. A page on a sibling subdomain can otherwise set a cookie of the same name for the whole site
    * (`Domain=`), and the conversation cookie is what the CSRF token of every step and the seal of a handed submission
    * (`CellHandoff`) are tied to: with a cookie it planted, such a page could submit a step of a conversation of its
    * own in the visitor's browser. The price is the path, which the prefix fixes at `/`: the cookie is sent with every
    * request to this host and not only under `/challenge`, so an edge in front of the issuer keeps it from the
    * upstreams it proxies to (`IssuerFront.IssuerCookies`). */
  val name = "__Host-SSO_CONVERSATION"

  /** Serialises the payload as JSON, computes a Blake3 keyed-hash over those bytes,
   *  and produces a cookie whose content is `base64url(json) + "." + base64url(mac)`.
   *
   *  Under a cell id the content is written behind the routing key, `v1.<cell>.` (versolauth/versola#606), which a
   *  router reads to send the browser's next request home. The key is a hint outside the signature, like the others
   *  (`RoutingKey`): [[parse]] sets it aside and verifies the rest, so a cookie with another cell's key is no more
   *  valid than one with none, and one issued before cells existed is read as ever.
   */
  def responseCookie(payload: ConversationCookie, ttl: Duration, secret: Secret.Bytes32, cell: Option[RoutingKey.CellId]): Cookie.Response =
    val payloadBytes = payload.toJson.getBytes(StandardCharsets.UTF_8)
    val payloadB64 = Base64.urlEncode(payloadBytes)
    val sigB64 = Base64.urlEncode(computeMac(payloadBytes, secret))
    Cookie.Response(
      name = name,
      content = cell.fold(s"$payloadB64.$sigB64")(cell => RoutingKey.encode(cell, s"$payloadB64.$sigB64")),
      domain = None,
      path = Some(Path.root),
      isSecure = true,
      isHttpOnly = true,
      maxAge = Some(ttl),
      sameSite = Some(Cookie.SameSite.Lax),
    )

  /** Cookie that instructs the browser to drop the current conversation cookie. */
  def expired: Cookie.Response =
    Cookie.Response(
      name = name,
      content = "",
      domain = None,
      path = Some(Path.root),
      isSecure = true,
      isHttpOnly = true,
      maxAge = Some(Duration.Zero),
      sameSite = Some(Cookie.SameSite.Lax),
    )

  /** Parses and HMAC-verifies a cookie produced by [[responseCookie]].
   *  Returns [[Left]] if the content is malformed or the signature does not match.
   */
  def parse(presented: String, secret: Secret.Bytes32): Either[String, ConversationCookie] =
    for
      content <- RoutingKey.decode(presented).map(_.value)
      cookie <- parseSigned(content, secret)
    yield cookie

  private def parseSigned(content: String, secret: Secret.Bytes32): Either[String, ConversationCookie] =
    val dotIdx = content.lastIndexOf('.')
    if dotIdx < 0 then Left("missing signature")
    else
      val payloadB64 = content.substring(0, dotIdx)
      val sigB64 = content.substring(dotIdx + 1)
      for
        payloadBytes <- scala.util.Try(Base64.urlDecode(payloadB64)).toEither.left.map(_.getMessage)
        sigBytes <- scala.util.Try(Base64.urlDecode(sigB64)).toEither.left.map(_.getMessage)
        _ <- Either.cond(MessageDigest.isEqual(computeMac(payloadBytes, secret), sigBytes), (), "invalid signature")
        cookie <- new String(payloadBytes, StandardCharsets.UTF_8).fromJson[ConversationCookie]
      yield cookie

  private def computeMac(data: Array[Byte], key: Secret.Bytes32): Array[Byte] =
    val mac = Array.ofDim[Byte](32)
    Blake3.initKeyedHash(key).update(data).doFinalize(mac)
    mac

/** The seal of a sign-in or a registration one cell hands to another (`CellHandoff`): a short-lived cookie the first cell sets with
  * the redirect that sends the browser on, and the home cell reads and expires. It replaces a URL parameter, which a seal of this size
  * does not fit (a request line over 4096 is refused in front of the cells).
  */
object HandoffCookie:
  /** `__Secure-` and not `__Host-`: the second fixes the path at `/`, and this cookie has no business on any path but `/challenge`
    * (RFC 6265bis §4.1.3.1 for the first, which asks for `Secure` only). */
  val name = "__Secure-SSO_HANDOFF"

  /** Only the two routes that open a seal, and what an edge in front of them proxies under `/challenge`, see it. */
  private val path = Path.root / "challenge"

  /** `value` is what [[versola.oauth.handoff.CellHandoff.seal]] made, `v1.<cell it is for>.<jws>`: what is in front of the cells reads
    * the routing key of it as it reads the other cookies'. `Max-Age` is the seal's own lifetime. `SameSite=Lax`: the browser is sent
    * on by the answer to a request of this site, or by a top-level navigation from the client's, and the cookie goes with both. */
  def apply(value: String, ttl: Duration): Cookie.Response =
    Cookie.Response(
      name = name,
      content = value,
      domain = None,
      path = Some(path),
      isSecure = true,
      isHttpOnly = true,
      maxAge = Some(ttl),
      sameSite = Some(Cookie.SameSite.Lax),
    )

  /** Cookie that instructs the browser to drop the handoff cookie: the cell that opens a seal says so on every answer, taken or refused. */
  def expired: Cookie.Response =
    Cookie.Response(
      name = name,
      content = "",
      domain = None,
      path = Some(path),
      isSecure = true,
      isHttpOnly = true,
      maxAge = Some(Duration.Zero),
      sameSite = Some(Cookie.SameSite.Lax),
    )

/** The raw `User-Agent` header value seen when the device id was last (re)issued, plus
 *  the user it was bound to at that time and the parsed [[UserAgentDetails]].
 */
case class UserAgentData(
    userAgent: Option[String],
    userId: UserId,
    details: UserAgentDetails,
) derives JsonCodec

/** Cookie payload: the stable device id plus the [[UserAgentData]] seen when the id was
 *  last (re)issued. Signed as a whole, so `userAgent` can later be compared against the
 *  request's current header without an extra DB round trip.
 */
case class UserAgentCookiePayload(id: UserAgentId, data: UserAgentData) derives JsonCodec

object UserAgentCookie:
  /** `__Host-`, like the two cookies below it in the same request ([[ConversationCookie.name]]): the device a sign-in is
    * recorded for is the browser's own, not one a page on a sibling subdomain chose for it. */
  val name = "__Host-SSO_USER_AGENT_ID"

  def apply(id: UserAgentId, data: UserAgentData, ttl: Duration, secret: Secret.Bytes32): Cookie.Response =
    val payloadBytes = UserAgentCookiePayload(id, data).toJson.getBytes(StandardCharsets.UTF_8)
    val payloadB64 = Base64.urlEncode(payloadBytes)
    val sigB64 = Base64.urlEncode(computeMac(payloadBytes, secret))
    Cookie.Response(
      name = name,
      content = s"$payloadB64.$sigB64",
      domain = None,
      path = Some(Path.root),
      isSecure = true,
      isHttpOnly = true,
      maxAge = Some(ttl),
      sameSite = None,
    )

  def parse(content: String, secret: Secret.Bytes32): Either[String, UserAgentCookiePayload] =
    val dotIdx = content.lastIndexOf('.')
    if dotIdx < 0 then Left("missing signature")
    else
      val payloadB64 = content.substring(0, dotIdx)
      val sigB64 = content.substring(dotIdx + 1)
      for
        payloadBytes <- scala.util.Try(Base64.urlDecode(payloadB64)).toEither.left.map(_.getMessage)
        sigBytes <- scala.util.Try(Base64.urlDecode(sigB64)).toEither.left.map(_.getMessage)
        _ <- Either.cond(MessageDigest.isEqual(computeMac(payloadBytes, secret), sigBytes), (), "invalid signature")
        payload <- new String(payloadBytes, StandardCharsets.UTF_8).fromJson[UserAgentCookiePayload]
      yield payload

  private def computeMac(data: Array[Byte], key: Secret.Bytes32): Array[Byte] =
    val mac = Array.ofDim[Byte](32)
    Blake3.initKeyedHash(key).update(data).doFinalize(mac)
    mac

object SessionCookie:
  /** `__Host-`, for the reason [[ConversationCookie.name]] gives: a session cookie a sibling subdomain planted would
    * sign the visitor's browser in as whoever the page chose, with no step of a sign-in at all. */
  val name = "__Host-SSO_SESSION"

  /** Under a cell id the content is written behind the routing key, like [[ConversationCookie.responseCookie]]'s: what
    * is in front of the issuer sends a returning browser to the cell of its session by it (versolauth/versola#1044).
    * The key is a hint outside the signature; [[parse]] sets it aside and verifies the rest. */
  def apply(value: SessionId, ttl: Duration, secret: Secret.Bytes32, cell: Option[RoutingKey.CellId]): Cookie.Response =
    val payloadB64 = Base64.urlEncode(value)
    val sigB64 = Base64.urlEncode(computeMac(value, secret))
    Cookie.Response(
      name = name,
      content = cell.fold(s"$payloadB64.$sigB64")(cell => RoutingKey.encode(cell, s"$payloadB64.$sigB64")),
      domain = None,
      path = Some(Path.root),
      isSecure = true,
      isHttpOnly = true,
      maxAge = Some(ttl),
      sameSite = Some(Cookie.SameSite.Lax),
    )

  /** Cookie that instructs the browser to drop the current session cookie. */
  def expired: Cookie.Response =
    Cookie.Response(
      name = name,
      content = "",
      domain = None,
      path = Some(Path.root),
      isSecure = true,
      isHttpOnly = true,
      maxAge = Some(Duration.Zero),
      sameSite = Some(Cookie.SameSite.Lax),
    )

  def parse(presented: String, secret: Secret.Bytes32): Either[String, SessionId] =
    RoutingKey.decode(presented).map(_.value).flatMap(parseSigned(_, secret))

  /** The cell a presented cookie names in its routing key; none for a cookie issued before cells existed or one that does not spell a key. A
    * hint outside the signature: it says where the cookie was issued, which is where a session that has since moved with its user is not. */
  def cellOf(presented: String): Option[RoutingKey.CellId] =
    RoutingKey.decode(presented).toOption.flatMap(_.cell)

  private def parseSigned(content: String, secret: Secret.Bytes32): Either[String, SessionId] =
    val dotIdx = content.lastIndexOf('.')
    if dotIdx < 0 then Left("missing signature")
    else
      val payloadB64 = content.substring(0, dotIdx)
      val sigB64 = content.substring(dotIdx + 1)
      for
        payloadBytes <- scala.util.Try(Base64.urlDecode(payloadB64)).toEither.left.map(_.getMessage)
        sigBytes <- scala.util.Try(Base64.urlDecode(sigB64)).toEither.left.map(_.getMessage)
        _ <- Either.cond(MessageDigest.isEqual(computeMac(payloadBytes, secret), sigBytes), (), "invalid signature")
        _ <- Either.cond(payloadBytes.length == 32, (), "invalid session id length")
      yield SessionId(payloadBytes)

  private def computeMac(data: Array[Byte], key: Secret.Bytes32): Array[Byte] =
    val mac = Array.ofDim[Byte](32)
    Blake3.initKeyedHash(key).update(data).doFinalize(mac)
    mac
