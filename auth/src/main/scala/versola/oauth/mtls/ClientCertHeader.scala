package versola.oauth.mtls

import versola.util.ClientCertField
import zio.http.Headers

import java.io.ByteArrayInputStream
import java.security.cert.{CertificateFactory, X509Certificate}
import java.util.Base64
import scala.util.Try

/** The `Client-Cert` field of RFC 9440 §2.2, as an edge that ended a client's TLS sends it to a cell.
  *
  * Read more strictly than the RFC asks, on purpose: the only sender is an edge of this deployment, which writes one
  * exact form, so anything else is not a variation to be tolerant of but a sign that something between the edge and
  * here rewrote the request. A field read loosely is also a field two parsers can read differently.
  *
  *  - exactly one `Client-Cert` field line, and no `Client-Cert-Chain` (the edge hands over the leaf alone);
  *  - the value is one RFC 8941 byte sequence, `:` base64 `:`, in the standard alphabet with its padding, and
  *    nothing else (no list, no parameters, no spaces);
  *  - the bytes are one DER X.509 certificate, and encoding that certificate again gives the same bytes, so what is
  *    thumbprinted is what was sent;
  *  - no larger than [[MaxDerBytes]].
  *
  * This is not [[ClientCertificate.parse]], which reads a tenant's own proxy header and is tolerant by design.
  */
object ClientCertHeader:
  val Name: String = ClientCertField.Name
  val ChainName: String = ClientCertField.ChainName
  val MaxDerBytes: Int = ClientCertField.MaxDerBytes

  /** Why the field cannot be read. A closed set: `code` goes to the error context. */
  enum Problem(val code: String):
    case Missing extends Problem("client_cert_missing")
    case Repeated extends Problem("client_cert_repeated")
    case ChainPresent extends Problem("client_cert_chain_present")
    case Malformed extends Problem("client_cert_malformed")
    case TooLarge extends Problem("client_cert_too_large")
    case NotACertificate extends Problem("client_cert_not_a_certificate")

  private val ByteSequence = "^:([A-Za-z0-9+/]+={0,2}):$".r

  private def values(headers: Headers, name: String): List[String] =
    // every field line, not `headers.get`, which answers with one and would hide a second
    headers.toList.collect { case header if header.headerName.equalsIgnoreCase(name) => header.renderedValue }

  /** Whether the request carries either field at all: on every path but the relayed ones that alone is refused. */
  def present(headers: Headers): Boolean =
    values(headers, Name).nonEmpty || values(headers, ChainName).nonEmpty

  def read(headers: Headers): Either[Problem, X509Certificate] =
    if values(headers, ChainName).nonEmpty then Left(Problem.ChainPresent)
    else
      values(headers, Name) match
        case Nil => Left(Problem.Missing)
        case value :: Nil => parse(value)
        case _ => Left(Problem.Repeated)

  private[mtls] def parse(value: String): Either[Problem, X509Certificate] =
    value match
      case ByteSequence(encoded) if encoded.length % 4 == 0 =>
        // four base64 characters carry three bytes, so the size is known before anything is decoded
        if encoded.length / 4 * 3 > MaxDerBytes + 2 then Left(Problem.TooLarge)
        else
          for
            bytes <- Try(Base64.getDecoder.decode(encoded)).toEither.left.map(_ => Problem.Malformed)
            _ <- Either.cond(bytes.length <= MaxDerBytes, (), Problem.TooLarge)
            certificate <- Try(CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes))).toEither.left
              .map(_ => Problem.NotACertificate)
            x509 <- certificate match
              case x509: X509Certificate if x509.getEncoded.sameElements(bytes) => Right(x509)
              case _ => Left(Problem.NotACertificate)
          yield x509
      case _ => Left(Problem.Malformed)

  /** The field value for a certificate, as an edge writes it. */
  def render(certificate: X509Certificate): String = ClientCertField.render(certificate)
