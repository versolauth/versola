package versola.util

import zio.http.{Scheme, URL}
import zio.json.{JsonDecoder, JsonEncoder}
import zio.schema.Schema

import java.util.Locale

/**
 * OAuth 2.1 compliant redirect URI
 *
 */
type RedirectUri = RedirectUri.Type

object RedirectUri:
  opaque type Type <: String = String

  /** Wraps a string without checking it; use [[parse]] or [[validateForRegistration]] for input. */
  inline def apply(uri: String): RedirectUri = uri

  /** Hosts RFC 8252 §7.3 lets a native app receive a redirect on. The IPv6 literal is listed
    * both with and without brackets since URL parsers differ in which they return. */
  private val LoopbackHosts = Set("localhost", "127.0.0.1", "[::1]", "::1")

  def isLoopback(host: String): Boolean = LoopbackHosts(host.toLowerCase)

  /** Structural check applied to every decoded value, including ones stored before the
    * registration rules existed: so any scheme other than plain `http` passes here, and
    * [[validateForRegistration]] is what narrows it. */
  def parse(uri: String): Either[String, RedirectUri] =
    URL.decode(uri) match
      case Left(_) =>
        Left(s"Invalid URI format: $uri")
      case Right(url) if !url.isAbsolute =>
        Left("Redirect URI must be absolute")
      case Right(url) if url.fragment.isDefined =>
        Left("Redirect URI must not contain fragment (#)")
      case Right(url) =>
        validateScheme(url, uri)

  private def validateScheme(url: URL, originalUri: String): Either[String, RedirectUri] =
    url.scheme match
      case Some(scheme) if scheme == Scheme.HTTP =>
        Either.cond(
          url.host.exists(isLoopback),
          RedirectUri(originalUri),
          "HTTP scheme only allowed for localhost, 127.0.0.1 or [::1]",
        )

      case Some(_) =>
        Right(RedirectUri(originalUri))

      case None =>
        Left("Redirect URI must have a scheme")

  /** The rule for a newly registered redirect URI: FAPI 2.0 Security Profile §5.3.2.2-8 and
    * RFC 9700 §2.1 / §4.1.1 ask for `https`, RFC 8252 §7.3 adds loopback `http`, and §7.1
    * private-use schemes are admitted only when the tenant's profile allows them.
    */
  def validateForRegistration(uri: String, allowPrivateUseSchemes: Boolean = false): Either[String, RedirectUri] =
    parse(uri).flatMap: parsed =>
      val url = URL.decode(parsed).toOption
      val scheme = url.flatMap(_.scheme).map(_.encode).getOrElse("")
      val host = url.flatMap(_.host).filter(_.nonEmpty)
      (scheme, host) match
        case ("https", Some(_)) => Right(parsed)
        case ("http", Some(h)) if isLoopback(h) => Right(parsed)
        case ("https", None) => Left("Redirect URI must name a host")
        case (other, _) if isPrivateUseScheme(other) =>
          if allowPrivateUseSchemes then Right(parsed)
          else
            Left(
              "Redirect URI must use https:// (or http:// to a loopback address); private-use schemes are not accepted under the FAPI 2.0 security profile",
            )
        case _ =>
          Left("Redirect URI must use https:// (or http:// to a loopback address)")

  /** RFC 8252 §7.1: a private-use scheme is the reverse of a domain name the app's developer
    * controls (`com.example.app`), which is what keeps one app from claiming another's. A
    * single-label scheme such as `myapp` carries no such claim, and `http`/`https` are not
    * private-use whatever they look like.
    *
    * Held to RFC 3986 §3.1's own alphabet as well as to §7.1's shape: a scheme is
    * `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, all ASCII. `Char.isLetter` is
    * Unicode-aware, so without this a scheme spelled with Cyrillic or fullwidth letters --
    * one that no platform will ever register, and that reads as its ASCII lookalike -- would
    * pass for a reverse domain name. `split('.')` also drops a trailing empty label, so the
    * label count is checked against the separator count rather than taken from it.
    */
  def isPrivateUseScheme(scheme: String): Boolean =
    val normalized = scheme.toLowerCase(Locale.ROOT)
    val labels = normalized.split('.')
    val everyLabelKept = labels.length == normalized.count(_ == '.') + 1
    val reverseDomainName = labels.length > 1 && everyLabelKept && labels.forall(isSchemeLabel)
    normalized != "http" && normalized != "https" && reverseDomainName

  /** One label of a scheme, held to RFC 3986 §3.1: `ALPHA *( ALPHA / DIGIT / "+" / "-" )`,
    * the period that separates labels having been split on already. */
  private def isSchemeLabel(label: String): Boolean =
    label.nonEmpty && isAsciiLetter(label.head) && label.forall(isSchemeChar)

  private def isAsciiLetter(c: Char): Boolean = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')

  private def isSchemeChar(c: Char): Boolean =
    isAsciiLetter(c) || (c >= '0' && c <= '9') || c == '+' || c == '-'

  given Schema[Type] = Schema.primitive[String]
    .transformOrFail(parse, Right(_))

  given JsonEncoder[Type] = JsonEncoder.string.contramap(identity)
  given JsonDecoder[Type] = JsonDecoder.string.mapOrFail(parse)

  /** Every [[RedirectUri]] is constructed via [[parse]], which already proved it
   *  decodes into an absolute [[URL]], so this conversion is total in practice.
   */
  extension (uri: Type)
    def toUrl: URL = URL.decode(uri)
      .getOrElse(throw IllegalStateException(s"Invalid RedirectUri '$uri'"))
