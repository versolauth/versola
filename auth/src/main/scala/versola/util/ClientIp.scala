package versola.util

import zio.http.{Headers, Request}

/** The address of the client of a request, from the header the tenant's `ipHeader` names.
  *
  * A proxy that appends to `X-Forwarded-For` puts the address it saw at the right-hand end; whatever is to the left
  * was sent by the client or by an earlier hop, and the client can write anything there. So the rightmost value is
  * taken. A single value (`X-Real-IP`, set by the proxy) is what it is.
  */
object ClientIp:

  def fromRequest(request: Request, ipHeader: String): Option[String] =
    from(request.headers, ipHeader)

  def from(headers: Headers, ipHeader: String): Option[String] =
    // A header may arrive as several lines, and each line may be a list: read them all, in order.
    headers.toList.filter(_.headerName.equalsIgnoreCase(ipHeader)).flatMap(_.renderedValue.split(',')).map(_.trim).filter(_.nonEmpty).lastOption
      .map(withoutPort)

  private val V4WithPort = """(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}""".r
  private val BracketedV6 = """\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?""".r

  /** Some proxies write the address with the port of the connection (`203.0.113.7:41000`, `[2001:db8::1]:443`), which is not an
    * address to anything that reads one: the address rules would not apply to a request behind such a proxy. Text of any other
    * shape is left as it is. */
  private[util] def withoutPort(value: String): String = value match
    case V4WithPort(address) => address
    case BracketedV6(address) => address
    case other => other
