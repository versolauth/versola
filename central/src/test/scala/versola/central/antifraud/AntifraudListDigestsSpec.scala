package versola.central.antifraud

import versola.central.configuration.tenants.TenantId
import versola.util.{ListDigest, UnitSpecBase}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** The digest of central's lists that every cell is told: the same one for a version until it changes, and again when an entry of it
  * expires. [[SharedVector]] is the list and digest of `versola.util.ListDigestSpec` and of the cell's spec, written through central's
  * own entry type, so that the encoding of what central stores is held to the same vector as the cell's. */
object AntifraudListDigestsSpec extends UnitSpecBase:
  private val start = Instant.parse("2026-11-01T00:00:00Z")

  private def entry(id: String, expiresAt: Option[Instant]) = ListEntryRecord(
    id = UUID.fromString(id),
    listType = AntifraudListType.deny,
    valueType = AntifraudValueType.prefix,
    value = id.takeRight(2),
    tenantId = None,
    expiresAt = expiresAt,
    reason = None,
    source = "manual",
    shadow = false,
    createdBy = "alice",
    createdAt = start,
  )

  /** The vector of `ListDigestSpec`, as central's rows: the digest does not see who created an entry or when. */
  val SharedVector: List[ListEntryRecord] = List(
    ListEntryRecord(
      id = UUID.fromString("00000000-0000-0000-0000-0000000000e1"),
      listType = AntifraudListType.deny,
      valueType = AntifraudValueType.prefix,
      value = "4915",
      tenantId = Some(TenantId("tenant-a")),
      expiresAt = Some(Instant.parse("2026-12-01T00:00:00.123456Z")),
      reason = Some("sms pumping"),
      source = "manual",
      shadow = false,
      createdBy = "alice",
      createdAt = start,
    ),
    ListEntryRecord(
      id = UUID.fromString("00000000-0000-0000-0000-0000000000e2"),
      listType = AntifraudListType.watch,
      valueType = AntifraudValueType.cidr,
      value = "10.0.0.0/8",
      tenantId = None,
      expiresAt = None,
      reason = None,
      source = "detector:velocity",
      shadow = true,
      createdBy = "bob",
      createdAt = start.plusSeconds(5),
    ),
  )

  val SharedDigest = "f2cb51262cfe94b9309f70a80427c64c9474c7793544e1c10f3eaed2cba9dbbe"

  private class Env:
    val repository = stub[AntifraudListRepository]
    val cache = Unsafe.unsafe(u ?=> Ref.unsafe.make(Option.empty[AntifraudListDigests.Cached])(using u))
    val digests = AntifraudListDigests.Impl(repository, cache)

  def spec = suite("AntifraudListDigests")(
    test("the digest of the shared vector is the one the cell computes of the same list") {
      assertTrue(ListDigest.of(SharedVector.map(_.toDigestEntry)) == SharedDigest)
    },
    test("is computed once for a version: polls that change nothing hash nothing") {
      val env = Env()
      for
        _ <- TestClock.setTime(start)
        _ <- env.repository.version.succeedsWith(3L)
        _ <- env.repository.active.succeedsWith(PolicyLists(version = 3, full = true, entries = SharedVector, removed = Nil))
        first <- env.digests.current
        second <- env.digests.current
        third <- env.digests.current
      yield assertTrue(
        first == AntifraudListDigests.Current(version = 3, digest = SharedDigest),
        second == first,
        third == first,
        env.repository.active.calls.size == 1,
      )
    },
    test("is computed again when the version moves, from the entries of that version") {
      val env = Env()
      for
        _ <- TestClock.setTime(start)
        _ <- env.repository.version.succeedsWith(3L)
        _ <- env.repository.active.succeedsWith(PolicyLists(version = 3, full = true, entries = SharedVector, removed = Nil))
        before <- env.digests.current
        _ <- env.repository.version.succeedsWith(4L)
        _ <- env.repository.active.succeedsWith(PolicyLists(version = 4, full = true, entries = SharedVector.take(1), removed = Nil))
        after <- env.digests.current
      yield assertTrue(after.version == 4, after.digest != before.digest, env.repository.active.calls.size == 2)
    },
    test("is computed again when an entry that is part of it expires, without a new version, and not before") {
      val env = Env()
      val expiring = entry("00000000-0000-0000-0000-0000000000a1", Some(start.plusSeconds(60)))
      val forever = entry("00000000-0000-0000-0000-0000000000a2", None)
      for
        _ <- TestClock.setTime(start)
        _ <- env.repository.version.succeedsWith(7L)
        _ <- env.repository.active.succeedsWith(PolicyLists(version = 7, full = true, entries = List(expiring, forever), removed = Nil))
        withBoth <- env.digests.current
        _ <- TestClock.adjust(59.seconds)
        stillBoth <- env.digests.current
        _ <- env.repository.active.succeedsWith(PolicyLists(version = 7, full = true, entries = List(forever), removed = Nil))
        _ <- TestClock.adjust(2.seconds)
        withOne <- env.digests.current
      yield assertTrue(
        stillBoth == withBoth,
        withOne.version == 7,
        withOne.digest == ListDigest.of(List(forever.toDigestEntry)),
        withOne.digest != withBoth.digest,
        env.repository.active.calls.size == 2,
      )
    },
    test("a failing read is a failure and keeps what was cached") {
      val env = Env()
      for
        _ <- TestClock.setTime(start)
        _ <- env.repository.version.succeedsWith(3L)
        _ <- env.repository.active.succeedsWith(PolicyLists(version = 3, full = true, entries = SharedVector, removed = Nil))
        first <- env.digests.current
        _ <- env.repository.version.failsWith(RuntimeException("down"))
        failed <- env.digests.current.either
        _ <- env.repository.version.succeedsWith(3L)
        again <- env.digests.current
      yield assertTrue(failed.isLeft, again == first, env.repository.active.calls.size == 1)
    },
  )
