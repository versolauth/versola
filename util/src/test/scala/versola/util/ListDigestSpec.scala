package versola.util

import zio.test.*

import java.time.Instant
import java.util.UUID

/** The digest of the antifraud lists, which central and a cell compute apart and compare. [[Entries]] is the same
  * list and digest as in the specs of both sides: a change of the encoding fails all of them. */
object ListDigestSpec extends UnitSpecBase:

  def spec = suite("ListDigest")(
    test("the shared test vector: two entries, one with an expiry and a tenant, one without, in any order") {
      assertTrue(
        ListDigest.of(Entries) == ListDigestSpec.VectorDigest,
        ListDigest.of(Entries.reverse) == ListDigestSpec.VectorDigest,
      )
    },
    test("the empty list has a digest of its own") {
      assertTrue(ListDigest.of(Nil) == ListDigest.of(Vector.empty), ListDigest.of(Nil) != ListDigestSpec.VectorDigest)
    },
    test("every field is in the digest: changing any one of them changes it") {
      val first = Entries.head
      val changed = List(
        first.copy(id = UUID.fromString("00000000-0000-0000-0000-0000000000ff")),
        first.copy(listType = "allow"),
        first.copy(valueType = "cidr"),
        first.copy(value = "4916"),
        first.copy(tenantId = None),
        first.copy(expiresAt = first.expiresAt.map(_.plusMillis(1))),
        first.copy(expiresAt = None),
        first.copy(reason = None),
        first.copy(reason = Some("")),
        first.copy(source = "detector:velocity"),
        first.copy(shadow = !first.shadow),
      )
      assertTrue(changed.forall(entry => ListDigest.of(Entries.updated(0, entry)) != ListDigestSpec.VectorDigest))
    },
    test("an absent optional field is not an empty one, and a field is not run into the next") {
      val a = Entries.head.copy(tenantId = None, reason = Some("x"))
      val b = Entries.head.copy(tenantId = Some(""), reason = Some("x"))
      val c = Entries.head.copy(value = "49", reason = Some("15x"))
      val d = Entries.head.copy(value = "4915", reason = Some("x"))
      assertTrue(ListDigest.of(List(a)) != ListDigest.of(List(b)), ListDigest.of(List(c)) != ListDigest.of(List(d)))
    },
    test("the digest holds until the first entry that is active now expires") {
      val now = Instant.parse("2026-11-01T00:00:00Z")
      val entries = List(
        Entries.head.copy(expiresAt = Some(now.plusSeconds(60))),
        Entries(1).copy(expiresAt = Some(now.plusSeconds(10))),
        Entries.head.copy(expiresAt = Some(now.minusSeconds(5))),
        Entries.head.copy(expiresAt = None),
      )
      assertTrue(
        ListDigest.validUntil(entries, now).contains(now.plusSeconds(10)),
        ListDigest.validUntil(List(Entries.head.copy(expiresAt = None)), now).isEmpty,
      )
    },
  )

  val Entries: Vector[ListDigestEntry] = Vector(
    ListDigestEntry(
      id = UUID.fromString("00000000-0000-0000-0000-0000000000e1"),
      listType = "deny",
      valueType = "prefix",
      value = "4915",
      tenantId = Some("tenant-a"),
      expiresAt = Some(Instant.parse("2026-12-01T00:00:00.123456Z")),
      reason = Some("sms pumping"),
      source = "manual",
      shadow = false,
    ),
    ListDigestEntry(
      id = UUID.fromString("00000000-0000-0000-0000-0000000000e2"),
      listType = "watch",
      valueType = "cidr",
      value = "10.0.0.0/8",
      tenantId = None,
      expiresAt = None,
      reason = None,
      source = "detector:velocity",
      shadow = true,
    ),
  )

  val VectorDigest = "f2cb51262cfe94b9309f70a80427c64c9474c7793544e1c10f3eaed2cba9dbbe"
