package versola.util

/** Which `aud` values of a signed JWT name this server as its recipient.
  *
  * A client assertion (RFC 7523 §3) or a request object (RFC 9101 §4) is a bearer-style
  * document signed by the client. If any audience were accepted, one minted for another
  * authorization server -- or for another endpoint of this one -- could be replayed here
  * (audience confusion). The policy decides how narrowly the recipient has to be named, and
  * depends on the tenant's security profile.
  *
  * The caller hands `accepts` the claim already decoded as `Left(string)` or
  * `Right(array elements)`: the two JSON shapes are treated differently by some profiles, and
  * a parsed claim set that normalizes a string to a one-element list would hide which one the
  * token used.
  */
enum JwtAudience:

  /** FAPI 2.0 Security Profile §5.3.2.1-8: the audience is the authorization server's issuer
    * identifier (RFC 8414 §2), as a single string, and nothing else. Endpoint URLs are refused
    * because they let an assertion prepared for one endpoint be accepted at another; an array
    * is refused, even `[issuer]`, because a multi-audience token is not addressed to this
    * server alone. The comparison is exact -- no case folding, no trailing-slash tolerance.
    */
  case IssuerOnly(issuer: String)

  /** RFC 7523 §3 / RFC 9101 §4: any of the listed values identifies this server (typically its
    * issuer and its endpoint URLs). A string audience must be one of them; an array must
    * contain at least one, and may name other recipients too. An empty set accepts nothing.
    */
  case AnyOf(accepted: Set[String])

  def accepts(aud: Either[String, Set[String]]): Boolean =
    this match
      case IssuerOnly(issuer) => aud.left.exists(_ == issuer)
      case AnyOf(accepted) => aud.fold(accepted.contains, _.exists(accepted.contains))
