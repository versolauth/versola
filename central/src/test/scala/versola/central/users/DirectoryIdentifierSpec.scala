package versola.central.users

import zio.test.*

object DirectoryIdentifierSpec extends ZIOSpecDefault:

  private def identifier(kind: IdentifierKind, bytes: Int*) = DirectoryIdentifier(kind, IdentifierMac(bytes.map(_.toByte).toArray))

  def spec = suite("DirectoryIdentifier.storageOrder")(
    test("sorts by kind, then by the bytes of the MAC as unsigned numbers, whatever order it is given in") {
      val email = IdentifierKind.Email
      val other = IdentifierKind.Phone
      val low = identifier(email, 0x01, 0x02)
      val high = identifier(email, 0xff, 0x00)
      val third = identifier(other, 0x00, 0x00)
      val ordered = List(high, third, low).sorted(using DirectoryIdentifier.storageOrder)
      val reversed = List(third, low, high).sorted(using DirectoryIdentifier.storageOrder)
      assertTrue(
        // 0xff is a larger byte than 0x01 although it is negative as a signed one
        ordered.indexOf(low) < ordered.indexOf(high),
        ordered == reversed,
        // the kind decides first
        ordered.map(_.kind) == ordered.map(_.kind).sortBy(_.code),
      )
    },
  )
