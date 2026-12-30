package versola.oauth.mtls

import versola.oauth.mtls.ClientCertHeader.Problem
import versola.util.TestCertificates
import zio.http.{Header, Headers}
import zio.test.*

import java.util.Base64

object ClientCertHeaderSpec extends ZIOSpecDefault:

  private val certificate = TestCertificates.generate(subject = "CN=relayed-client").certificate
  private val value = ClientCertHeader.render(certificate)

  private def headers(values: (String, String)*): Headers =
    Headers(values.map((name, text) => Header.Custom(name, text))*)

  private def padded(bytes: Int): String =
    s":${Base64.getEncoder.encodeToString(Array.fill[Byte](bytes)(1))}:"

  def spec = suite("ClientCertHeader")(
    test("reads the certificate an edge wrote, byte for byte") {
      val read = ClientCertHeader.read(headers(ClientCertHeader.Name -> value))
      assertTrue(read.map(_.getEncoded.toVector) == Right(certificate.getEncoded.toVector))
    },
    test("the field name is matched whatever its case") {
      assertTrue(ClientCertHeader.read(headers("client-cert" -> value)).isRight)
    },
    test("a request without the field has none") {
      assertTrue(
        ClientCertHeader.read(Headers.empty) == Left(Problem.Missing),
        !ClientCertHeader.present(Headers.empty),
      )
    },
    test("two field lines are refused, even when both name the same certificate") {
      val twice = headers(ClientCertHeader.Name -> value, ClientCertHeader.Name -> value)
      assertTrue(ClientCertHeader.read(twice) == Left(Problem.Repeated), ClientCertHeader.present(twice))
    },
    test("a chain next to the certificate is refused: an edge hands over the leaf alone") {
      val withChain = headers(ClientCertHeader.Name -> value, ClientCertHeader.ChainName -> value)
      assertTrue(
        ClientCertHeader.read(withChain) == Left(Problem.ChainPresent),
        ClientCertHeader.present(headers(ClientCertHeader.ChainName -> value)),
      )
    },
    test("anything but one byte sequence is malformed") {
      val encoded = value.stripPrefix(":").stripSuffix(":")
      val malformed = List(
        encoded,                                              // no colons
        s":$encoded",                                         // one colon
        s" $value",                                           // leading space
        s"$value, $value",                                    // a list
        s"$value;a=1",                                        // parameters
        s":${encoded.replace('+', '-').replace('/', '_')}x:", // not the standard alphabet, wrong length
        "::",
        "",
      )
      assertTrue(malformed.forall(text => ClientCertHeader.parse(text) == Left(Problem.Malformed)))
    },
    test("bytes that are not a certificate are refused") {
      assertTrue(ClientCertHeader.parse(padded(300)) == Left(Problem.NotACertificate))
    },
    test("a certificate followed by more bytes is refused: what is thumbprinted is what was sent") {
      val trailing = s":${Base64.getEncoder.encodeToString(certificate.getEncoded ++ Array[Byte](0, 0, 0))}:"
      assertTrue(ClientCertHeader.parse(trailing) == Left(Problem.NotACertificate))
    },
    test("a value over the bound is refused as too large, at the bound it is read as bytes") {
      assertTrue(
        ClientCertHeader.parse(padded(ClientCertHeader.MaxDerBytes + 3)) == Left(Problem.TooLarge),
        ClientCertHeader.parse(padded(ClientCertHeader.MaxDerBytes * 2)) == Left(Problem.TooLarge),
        ClientCertHeader.parse(padded(ClientCertHeader.MaxDerBytes)) == Left(Problem.NotACertificate),
      )
    },
  )
