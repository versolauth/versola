package versola.util

import java.io.{ByteArrayOutputStream, DataOutputStream}
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.{HexFormat, UUID}

/** An entry of the antifraud lists as the digest sees it: the fields both central and a cell hold and that decide what is enforced.
  * Who created it and when are left out: a cell keeps them as it was first given them. */
final case class ListDigestEntry(
    id: UUID,
    listType: String,
    valueType: String,
    value: String,
    tenantId: Option[String],
    expiresAt: Option[Instant],
    reason: Option[String],
    source: String,
    shadow: Boolean,
)

/** What central and a cell compare to know that their lists are the same list, whatever version number each has: a central restored
  * from a backup can reach a number it had before with other entries in it.
  *
  * SHA-256 over the entries in the order of their ids (the canonical form of a UUID, lower case), each as length-prefixed UTF-8
  * fields and a flag byte for what is optional, the expiry as microseconds since the epoch (the precision both databases keep), so
  * that two lists are one digest only if they are the same entries. Lower-case hex.
  */
object ListDigest:
  private val Domain = "versola/antifraud-lists/v1"

  def of(entries: Iterable[ListDigestEntry]): String =
    val bytes = ByteArrayOutputStream()
    val out = DataOutputStream(bytes)
    def text(value: String): Unit =
      val encoded = value.getBytes(StandardCharsets.UTF_8)
      out.writeInt(encoded.length)
      out.write(encoded)
    def optional(value: Option[String]): Unit =
      out.writeBoolean(value.isDefined)
      value.foreach(text)
    text(Domain)
    val ordered = entries.toVector.sortBy(_.id.toString)
    out.writeInt(ordered.size)
    ordered.foreach: entry =>
      text(entry.id.toString)
      text(entry.listType)
      text(entry.valueType)
      text(entry.value)
      optional(entry.tenantId)
      out.writeBoolean(entry.expiresAt.isDefined)
      entry.expiresAt.foreach(at => out.writeLong(ChronoUnit.MICROS.between(Instant.EPOCH, at)))
      optional(entry.reason)
      text(entry.source)
      out.writeBoolean(entry.shadow)
    out.flush()
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray))

  /** The first moment after `now` that an entry in `entries` stops being active; the digest of the entries that are active at `now`
    * holds until then. `None` when none of them expires. */
  def validUntil(entries: Iterable[ListDigestEntry], now: Instant): Option[Instant] =
    entries.flatMap(_.expiresAt).filter(_.isAfter(now)).minOption
