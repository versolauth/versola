package versola.util

import java.security.cert.X509Certificate
import java.util.Base64

/** The `Client-Cert` field of RFC 9440 §2.2 as an edge writes it for a cell: the names, and the one form of the value. */
object ClientCertField:
  val Name = "Client-Cert"
  val ChainName = "Client-Cert-Chain"

  /** A client certificate is a few kilobytes at most. An edge does not relay a larger one and a cell does not read one:
    * the bound keeps the field inside the cell listener's header limit. A policy of this deployment, not of the RFC. */
  val MaxDerBytes: Int = 8 * 1024

  /** RFC 9440 §2.1: an RFC 8941 byte sequence of the DER certificate, base64 in the standard alphabet with padding. */
  def render(certificate: X509Certificate): String =
    s":${Base64.getEncoder.encodeToString(certificate.getEncoded)}:"
