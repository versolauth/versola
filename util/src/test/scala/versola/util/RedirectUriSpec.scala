package versola.util

import zio.*
import zio.test.*

import java.util.Locale

object RedirectUriSpec extends ZIOSpecDefault:

  private val HttpsOnlyMessage = "Redirect URI must use https:// (or http:// to a loopback address)"
  private val LoopbackMessage = "HTTP scheme only allowed for localhost, 127.0.0.1 or [::1]"
  private val PrivateUseMessage = s"$HttpsOnlyMessage; private-use schemes are not accepted under the FAPI 2.0 security profile"

  private def registered(uri: String, privateUse: Boolean = false) =
    RedirectUri.validateForRegistration(uri, allowPrivateUseSchemes = privateUse)

  private val registrationSuite = suite("validateForRegistration")(
    test("https with a host passes, port and query included") {
      assertTrue(
        registered("https://app.example.com/cb").isRight,
        registered("https://app.example.com:8443/cb?tenant=a").isRight,
      )
    },
    test("plain http is for loopback only (RFC 8252 7.3)") {
      assertTrue(
        registered("http://localhost:8080/cb").isRight,
        registered("http://127.0.0.1/cb").isRight,
        registered("http://[::1]:3000/cb").isRight,
      )
    },
    test("plain http to any other host is refused, look-alikes included") {
      assertTrue(
        registered("http://rp.example.com/cb") == Left(LoopbackMessage),
        registered("http://localhost.evil.example/cb") == Left(LoopbackMessage),
        registered("http://10.0.0.1/cb") == Left(LoopbackMessage),
      )
    },
    test("private-use schemes are refused unless the tenant allows them") {
      assertTrue(
        registered("com.example.app://callback") == Left(PrivateUseMessage),
        registered("ftp://files.example.com/cb") == Left(HttpsOnlyMessage),
        registered("versola://callback") == Left(HttpsOnlyMessage),
      )
    },
    test("with private-use schemes allowed, only a reverse-domain scheme is added") {
      assertTrue(
        registered("com.example.app://callback", privateUse = true).isRight,
        registered("versola://callback", privateUse = true) == Left(HttpsOnlyMessage),
        registered("ftp://files.example.com/cb", privateUse = true) == Left(HttpsOnlyMessage),
        registered("http://rp.example.com/cb", privateUse = true) == Left(LoopbackMessage),
      )
    },
    // The "must name a host" arm is shadowed: the structural parse refuses a host-less https URI
    // as undecodable before registration policy sees it.
    test("https without a host is refused") {
      assertTrue(registered("https://").left.exists(_.startsWith("Invalid URI format")))
    },
    test("unparseable, relative and fragment-bearing values are refused with their own reasons") {
      assertTrue(
        registered("not a uri").left.exists(_.startsWith("Invalid URI format")),
        registered("/just/a/path") == Left("Redirect URI must be absolute"),
        RedirectUri.parse("//no-scheme.example.com/cb").isLeft,
        registered("https://app.example.com/cb#frag") == Left("Redirect URI must not contain fragment (#)"),
      )
    },
    test("scheme and host are matched without regard to case") {
      assertTrue(
        registered("HTTPS://App.Example.com/cb").isRight,
        registered("HTTP://LOCALHOST:9000/cb").isRight,
      )
    },
  )

  private val schemeSuite = suite("isPrivateUseScheme")(
    test("accepts reverse-domain names in ASCII") {
      assertTrue(
        RedirectUri.isPrivateUseScheme("com.example.app"),
        RedirectUri.isPrivateUseScheme("io.versola.app-2"),
        RedirectUri.isPrivateUseScheme("COM.Example.App"),
      )
    },
    // RFC 3986 3.1 spells a scheme in ASCII; a Cyrillic lookalike reads like an ASCII one to an
    // operator but is a scheme no platform will register.
    test("refuses lookalike letters, underscores and empty labels") {
      assertTrue(
        !RedirectUri.isPrivateUseScheme("сom.example.app"),
        !RedirectUri.isPrivateUseScheme("com.ex_ample.app"),
        !RedirectUri.isPrivateUseScheme("com."),
        !RedirectUri.isPrivateUseScheme(".com.example"),
        !RedirectUri.isPrivateUseScheme("com..example"),
      )
    },
    test("a single label, and the web schemes in any case, are not reverse-domain names") {
      assertTrue(
        !RedirectUri.isPrivateUseScheme("versola"),
        !RedirectUri.isPrivateUseScheme("https"),
        !RedirectUri.isPrivateUseScheme("http"),
        !RedirectUri.isPrivateUseScheme("HTTPS"),
      )
    },
    // The default locale must not change how a scheme is read: in Turkish, "I" lower-cases to a
    // dotless i, which is not an ASCII letter and would disqualify a valid scheme.
    test("is read the same under a Turkish default locale") {
      ZIO.acquireReleaseWith(ZIO.succeed(Locale.getDefault))(previous => ZIO.succeed(Locale.setDefault(previous))): _ =>
        ZIO.succeed:
          Locale.setDefault(Locale.forLanguageTag("tr"))
          assertTrue(RedirectUri.isPrivateUseScheme("io.example.ID"))
    },
  )

  private val loopbackSuite = suite("isLoopback")(
    test("names the loopback hosts, IPv6 with or without brackets, in any case") {
      assertTrue(
        RedirectUri.isLoopback("localhost"),
        RedirectUri.isLoopback("LocalHost"),
        RedirectUri.isLoopback("127.0.0.1"),
        RedirectUri.isLoopback("[::1]"),
        RedirectUri.isLoopback("::1"),
      )
    },
    test("does not name subdomain tricks or private addresses") {
      assertTrue(
        !RedirectUri.isLoopback("localhost.evil.example"),
        !RedirectUri.isLoopback("10.0.0.1"),
        !RedirectUri.isLoopback("127.0.0.2"),
      )
    },
  )

  private val parseSuite = suite("parse")(
    test("keeps a private-use scheme decodable, so clients stored earlier stay readable") {
      assertTrue(RedirectUri.parse("com.example.app://callback") == Right(RedirectUri("com.example.app://callback")))
    },
    test("returns the original text unchanged") {
      assertTrue(RedirectUri.parse("https://app.example.com/a?b=c") == Right(RedirectUri("https://app.example.com/a?b=c")))
    },
    test("accepts http to the IPv6 loopback and refuses it elsewhere") {
      assertTrue(
        RedirectUri.parse("http://[::1]:3000/cb").isRight,
        RedirectUri.parse("http://rp.example.com/cb") ==
          Left("HTTP scheme only allowed for localhost, 127.0.0.1 or [::1]"),
      )
    },
    test("refuses relative and fragment-bearing values with the stated reasons") {
      assertTrue(
        RedirectUri.parse("/relative") == Left("Redirect URI must be absolute"),
        RedirectUri.parse("https://a.example/cb#x") == Left("Redirect URI must not contain fragment (#)"),
      )
    },
  )

  def spec = suite("RedirectUri")(registrationSuite, schemeSuite, loopbackSuite, parseSuite) @@ TestAspect.sequential
