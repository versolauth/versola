package versola.util

import zio.test.*

object JwtAudienceSpec extends ZIOSpecDefault:
  private val issuer = "https://auth.example.com"

  def spec = suite("JwtAudience")(
    suite("IssuerOnly")(
      test("accepts the issuer as a string") {
        assertTrue(JwtAudience.IssuerOnly(issuer).accepts(Left(issuer)))
      },
      test("refuses an array, even one naming only the issuer") {
        assertTrue(!JwtAudience.IssuerOnly(issuer).accepts(Right(Set(issuer))))
      },
      test("compares case-sensitively") {
        assertTrue(!JwtAudience.IssuerOnly(issuer).accepts(Left(issuer.toUpperCase)))
      },
      test("refuses an endpoint URL and a trailing-slash variant") {
        val policy = JwtAudience.IssuerOnly(issuer)
        assertTrue(!policy.accepts(Left(issuer + "/token")), !policy.accepts(Left(issuer + "/")))
      },
    ),
    suite("AnyOf")(
      test("accepts a string that is a member") {
        assertTrue(JwtAudience.AnyOf(Set(issuer)).accepts(Left(issuer)))
      },
      test("accepts an array with at least one member, foreign elements allowed") {
        assertTrue(JwtAudience.AnyOf(Set(issuer)).accepts(Right(Set("https://other.example", issuer))))
      },
      test("refuses a value that is not a member, and accepts nothing when empty") {
        assertTrue(
          !JwtAudience.AnyOf(Set(issuer)).accepts(Left("https://other.example")),
          !JwtAudience.AnyOf(Set.empty).accepts(Left(issuer)),
          !JwtAudience.AnyOf(Set.empty).accepts(Right(Set(issuer))),
          !JwtAudience.AnyOf(Set(issuer)).accepts(Right(Set.empty)),
        )
      },
    ),
  )
