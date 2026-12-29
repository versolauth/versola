package versola.util

import zio.test.*

object EmailSpec extends ZIOSpecDefault:
  def spec = suite("Email")(
    suite("from")(
      test("an address is brought to lower case, the local part and the domain: every spelling of it is one address") {
        assertTrue(
          Email.from("Jane.Doe@Example.COM") == Right(Email("jane.doe@example.com")),
          Email.from("JANE.DOE@example.com") == Email.from("jane.doe@example.com"),
        )
      },
      test("the case is folded by the root locale, not by the default one: an I stays an i") {
        assertTrue(Email.from("INFO@EXAMPLE.COM") == Right(Email("info@example.com")))
      },
      test("text that is no address is refused") {
        assertTrue(Email.from("not an address").isLeft, Email.from("a@b").isLeft, Email.from("").isLeft)
      },
    ),
    suite("verbatim")(
      test("an address that is not a user's keeps its letters as written, and is validated the same") {
        assertTrue(Email.verbatim("No-Reply@Example.com") == Right(Email("No-Reply@Example.com")), Email.verbatim("nope").isLeft)
      },
    ),
  )
