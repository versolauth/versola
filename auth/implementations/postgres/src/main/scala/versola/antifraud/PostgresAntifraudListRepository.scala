package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.TenantId
import versola.util.ListDigestEntry
import versola.util.postgres.{BasicCodecs, Fragments, Pipeline, Step}
import zio.{Duration, Task, ZLayer, durationInt}

import java.time.Instant
import java.util.UUID

/** @param previewTimeout   the longest a preview (a day of `af_event` read in full) may take before the creation fails
  * @param statementTimeout the longest any other statement may take: the refresh, the hit flush and the clean-up run on
  *                         fibers of their own, and one that hangs on a lock or a slow disk would stop for good without
  *                         moving `*_refresh_failed_total`
  */
class PostgresAntifraudListRepository(xa: TransactorZIO, previewTimeout: Duration = 10.seconds, statementTimeout: Duration = 10.seconds)
  extends AntifraudListRepository,
    BasicCodecs:
  import PostgresAntifraudEventRepository.CountedRequest
  import PostgresAntifraudListRepository.*

  private given DbCodec[Instant] = DbCodec.InstantCodec
  private given DbCodec[ListHit] = DbCodec.derived

  /** `SET LOCAL` holds for the transaction only, so every method runs in one. It is the first statement of the message of the method
    * ([[Pipeline]]), so the limit is set for the statements that follow it in the same round trip. */
  private def timed(limit: Duration = statementTimeout): Step[Unit] =
    Step.run(sql"SET LOCAL statement_timeout = ${SqlLiteral(s"'${limit.toMillis}ms'")}")

  /** The one statement of a method that is a single statement, under the limit, in one message. */
  private def timedRun[A](step: Step[A], limit: Duration = statementTimeout)(using DbCon): A =
    Pipeline.run(List(timed(limit), step))(step)

  override def version: Task[Long] =
    xa.transactMeasured("antifraud-list-version"):
      timedRun(Step.query[Long](sql"SELECT version FROM af_list_version WHERE id = 1")).head

  override def copied: Task[AntifraudListRepository.Copy] =
    xa.transactMeasured("antifraud-list-copy"):
      timedRun(Step.query[CopyRow](sql"SELECT version, full_copied_at FROM af_list_version WHERE id = 1")).head.toCopy

  override def replaceAll(entries: List[PolicyListEntry], version: Long, at: Instant, notBefore: Instant, seen: Long): Task[Boolean] =
    xa.transactMeasured("replace-antifraud-list-entries"):
      // The row of the version is the lock: of several instances that read the same change one writes it and the others
      // find the copy at that version. The limit and the lock are one message, and what is written after it is the other.
      val current = lockedCopy()
      // Changed since the caller looked (another instance wrote a later state): not overwritten with what the caller read before.
      if current.version != seen then false
      else if current.version == version && current.fullAt.exists(!_.isBefore(notBefore)) then false
      else
        val ids = entries.map(_.id).toArray
        val delete = Step.update(sql"DELETE FROM af_list_entry WHERE NOT (id = ANY($ids))")
        val bump = Step.update(sql"UPDATE af_list_version SET version = $version, full_copied_at = $at WHERE id = 1")
        Pipeline.run(List(delete) ++ upsert(entries) ++ List(bump))
        true

  override def applyChanges(entries: List[PolicyListEntry], removed: List[UUID], from: Long, to: Long): Task[Boolean] =
    xa.transactMeasured("apply-antifraud-list-changes"):
      if lockedCopy().version != from then false
      else
        // Removed first: an entry removed and added again under a new id holds the value the unique index is on. All of it is one message.
        val removal = Option.when(removed.nonEmpty):
          val ids = removed.toArray
          Step.update(sql"DELETE FROM af_list_entry WHERE id = ANY($ids)")
        Pipeline.run(
          removal.toList ++ evictSameValue(entries) ++ upsert(entries) :+ Step.update(sql"UPDATE af_list_version SET version = $to WHERE id = 1"),
        )
        true

  override def removeExpired(before: Instant, limit: Int): Task[Int] =
    xa.transactMeasured("remove-expired-antifraud-list-entries"):
      timedRun(Step.update(sql"""
        DELETE FROM af_list_entry
        WHERE id IN (SELECT id FROM af_list_entry WHERE expires_at < $before LIMIT $limit)
      """))

  /** The limit of the statements of the method and the lock of the version row, one message: the first statement of a method that locks. */
  private def lockedCopy()(using DbCon): AntifraudListRepository.Copy =
    timedRun(Step.query[CopyRow](sql"SELECT version, full_copied_at FROM af_list_version WHERE id = 1 FOR UPDATE")).head.toCopy

  /** Central purges an expired entry without a version bump or a removal, while this copy keeps it for a day. If the value is
    * added again, central gives it a new id and the delta carries no removal of the old one, which would hold the unique
    * index the new row needs and fail every poll. A row of the same value under another id is therefore the old entry, and goes.
    * One statement for the whole delta; the key is that of `af_list_entry_value_idx`. */
  private def evictSameValue(entries: List[PolicyListEntry]): List[Step[Int]] =
    if entries.isEmpty then Nil
    else
      val ids = entries.map(_.id).toArray
      val types = entries.map(_.listType).toArray
      val valueTypes = entries.map(_.valueType).toArray
      val values = entries.map(_.value).toArray
      val tenants = entries.map(_.tenantId.getOrElse("")).toArray
      List(Step.update(sql"""
        DELETE FROM af_list_entry e
        USING unnest($ids::uuid[], $types::text[], $valueTypes::text[], $values::text[], $tenants::text[]) AS i(id, type, value_type, value, tenant)
        WHERE e.type = i.type AND e.value_type = i.value_type AND e.value = i.value AND COALESCE(e.tenant_id, '') = i.tenant
          AND e.id <> i.id
      """))

  /** An entry that is there keeps its hit counters, which are this cell's, and is written only when a copied field differs,
    * so that a whole copy that changes nothing writes nothing. Central refreshes an entry under the id it has, so the id is
    * the key; the value of a row that was written here by hand under another id gives way. */
  private def upsert(entries: List[PolicyListEntry]): List[Step[Int]] =
    // Several rows to a statement, of which an id is written once (a statement may not touch a row twice): of an id named twice the last one is
    // what a row each would have left.
    val latest = entries.reverse.distinctBy(_.id).reverse
    latest.grouped(UpsertRows).toList.map: group =>
      val rows = group.map: entry =>
        sql"""(${entry.id}, ${entry.listType}, ${entry.valueType}, ${entry.value}, ${entry.tenantId}, ${entry.expiresAt},
               ${entry.reason}, ${entry.source}, ${entry.shadow}, ${entry.createdBy}, ${entry.createdAt})"""
      Step.update(sql"""
          INSERT INTO af_list_entry (id, type, value_type, value, tenant_id, expires_at, reason, source, shadow, created_by, created_at)
          VALUES ${Fragments.joined(rows, sql", ")}
          ON CONFLICT (id) DO UPDATE
            SET type = EXCLUDED.type, value_type = EXCLUDED.value_type, value = EXCLUDED.value, tenant_id = EXCLUDED.tenant_id,
                expires_at = EXCLUDED.expires_at, reason = EXCLUDED.reason, source = EXCLUDED.source, shadow = EXCLUDED.shadow
            WHERE (af_list_entry.type, af_list_entry.value_type, af_list_entry.value, af_list_entry.tenant_id, af_list_entry.expires_at,
                   af_list_entry.reason, af_list_entry.source, af_list_entry.shadow)
              IS DISTINCT FROM
                  (EXCLUDED.type, EXCLUDED.value_type, EXCLUDED.value, EXCLUDED.tenant_id, EXCLUDED.expires_at,
                   EXCLUDED.reason, EXCLUDED.source, EXCLUDED.shadow)
        """)

  override def preview(valueType: AntifraudValueType, value: String, tenantId: Option[TenantId], since: Instant): Task[ListPreview] =
    xa.transactMeasured("preview-antifraud-list-entry"):
      // A day of the log is read in full (the BRIN index on `at` bounds it to that day's blocks); on a log too large
      // for that the creation fails here, on time, rather than hold the connection, and the entry can be added as a
      // shadow one.
      // The limit is the first statement of the message of the count, whichever count it is.
      def counted(frag: Frag): Counts = timedRun(Step.query[Counts](frag), previewTimeout).head
      // An entry of a tenant applies to that tenant's events alone, and a global one to all of them: the share is over what
      // the entry could have matched.
      val scoped = tenantId.isDefined
      val tenant = tenantId.map(identity[String]).getOrElse("")
      // Only the columns the event log has can say what an entry would have matched.
      valueType match
        case AntifraudValueType.phone_hash =>
          val c = counted(sql"""
            SELECT COUNT(*) FILTER (WHERE subject_hash = $value), COUNT(*) FROM af_event
            WHERE at >= $since AND (NOT $scoped OR tenant_id = $tenant)
          """)
          ListPreview(matched = Some(c.matched), total = c.total)
        case AntifraudValueType.prefix if value.length > StatsPrefixLength =>
          // The statistics keep only the first `StatsPrefixLength` digits of a number, so they cannot tell a longer prefix from the
          // range it falls in, and the share of the whole range would be held against a narrow entry. The event log keeps more
          // digits per event, and is counted here for the entry alone. The events are the ones the rollup makes `requests` of (the
          // same channel and `CountedRequest`), so that matched / total is the ratio the rollup would give for the same traffic.
          val c = counted(sql"""
            SELECT COUNT(*) FILTER (WHERE starts_with(dest_prefix, $value)), COUNT(*) FROM af_event
            WHERE channel = 'sms' AND dest_prefix IS NOT NULL AND $CountedRequest
              AND at >= $since AND (NOT $scoped OR tenant_id = $tenant)
          """)
          ListPreview(matched = Some(c.matched), total = c.total)
        case AntifraudValueType.prefix =>
          // The rolled-up requests of the range per minute, not the day's events: the traffic of a range is what
          // af_dest_stats is made of, and reading it is a few hundred rows. A value of up to `StatsPrefixLength` digits is a range
          // of the statistics, or one that contains such ranges.
          val c = counted(sql"""
            SELECT COALESCE(SUM(requests) FILTER (WHERE starts_with(dest_prefix, $value) OR starts_with($value, dest_prefix)), 0),
                   COALESCE(SUM(requests), 0)
            FROM af_dest_stats
            WHERE minute >= $since AND (NOT $scoped OR tenant_id = $tenant)
          """)
          ListPreview(matched = Some(c.matched), total = c.total)
        case AntifraudValueType.asn =>
          // The AS number is normalised to digits; compared as a bigint so that a number above Int.MaxValue (no AS in use)
          // matches nothing instead of wrapping.
          val c = counted(sql"""
            SELECT COUNT(*) FILTER (WHERE asn = ${value.toLong}), COUNT(*) FROM af_event
            WHERE at >= $since AND (NOT $scoped OR tenant_id = $tenant)
          """)
          ListPreview(matched = Some(c.matched), total = c.total)
        case AntifraudValueType.country =>
          // Normalised to upper case, as the column is written.
          val c = counted(sql"""
            SELECT COUNT(*) FILTER (WHERE country = $value), COUNT(*) FROM af_event
            WHERE at >= $since AND (NOT $scoped OR tenant_id = $tenant)
          """)
          ListPreview(matched = Some(c.matched), total = c.total)
        case AntifraudValueType.ua_hash =>
          val c = counted(sql"""
            SELECT COUNT(*) FILTER (WHERE encode(sha256(convert_to(user_agent, 'UTF8')), 'hex') = $value), COUNT(*) FROM af_event
            WHERE at >= $since AND (NOT $scoped OR tenant_id = $tenant)
          """)
          ListPreview(matched = Some(c.matched), total = c.total)
        case _ =>
          val total =
            timedRun(
              Step.query[Long](sql"SELECT COUNT(*) FROM af_event WHERE at >= $since AND (NOT $scoped OR tenant_id = $tenant)"),
              previewTimeout,
            ).head
          ListPreview(matched = None, total = total)

  override def loadActive(now: Instant): Task[List[ListedValue]] =
    xa.transactMeasured("load-antifraud-list-entries"):
      timedRun(Step.query[ListedRow](sql"""
        SELECT id, type, value_type, value, tenant_id, expires_at, shadow
        FROM af_list_entry WHERE expires_at IS NULL OR expires_at > $now
      """)).iterator.flatMap(_.toListed).toList

  override def digestEntries(now: Instant): Task[List[ListDigestEntry]] =
    xa.transactMeasured("antifraud-list-digest-entries"):
      timedRun(Step.query[DigestRow](sql"""
        SELECT id, type, value_type, value, tenant_id, expires_at, reason, source, shadow
        FROM af_list_entry WHERE expires_at IS NULL OR expires_at > $now
      """)).iterator.map(_.toEntry).toList

  override def addHits(hits: List[ListHit]): Task[Unit] =
    if hits.isEmpty then zio.ZIO.unit
    else
      xa.transactMeasured("add-antifraud-list-hits"):
        // One statement for each group of hits, in one message with the limit. A statement updates a row once, so the hits of one entry are
        // added together first (the counts summed, the latest instant): what the hits one after the other would have left.
        val total = hits.groupMapReduce(_.id)(identity): (a, b) =>
          ListHit(id = a.id, count = a.count + b.count, lastAt = if b.lastAt.isAfter(a.lastAt) then b.lastAt else a.lastAt)
        // In the order of the ids, so that two instances that flush the same entries lock their rows in the same order, chunk by chunk, and
        // do not wait for each other in turn.
        val updates = total.values.toList.sortBy(_.id).grouped(HitsPerStatement).toList.map: group =>
          val rows = group.map(hit => sql"(${hit.id}::uuid, ${hit.count}::bigint, ${hit.lastAt}::timestamptz)")
          Step.update(sql"""
            UPDATE af_list_entry
            SET hit_count = af_list_entry.hit_count + v.count, last_hit_at = GREATEST(COALESCE(af_list_entry.last_hit_at, v.last_at), v.last_at)
            FROM (VALUES ${Fragments.joined(rows, sql", ")}) AS v(id, count, last_at)
            WHERE af_list_entry.id = v.id
          """)
        Pipeline.run(timed() :: updates)
      .unit

  override def hits(ids: List[UUID]): Task[List[ListHit]] =
    if ids.isEmpty then zio.ZIO.succeed(Nil)
    else
      xa.transactMeasured("antifraud-list-hits"):
        timedRun(Step.query[ListHit](sql"""
          SELECT id, hit_count, last_hit_at FROM af_list_entry
          WHERE id = ANY(${ids.toArray}) AND hit_count > 0 AND last_hit_at IS NOT NULL
        """)).toList

  // The newest row stays whatever its age: the next generation is counted from it, and one that restarted at 1 would be
  // below what the instances have applied.
  override def pruneCounterResets(before: Instant, limit: Int): Task[Int] =
    xa.transactMeasured("prune-antifraud-counter-resets"):
      timedRun(Step.update(sql"""
        DELETE FROM af_counter_reset
        WHERE generation IN (
          SELECT generation FROM af_counter_reset
          WHERE at < $before AND generation < (SELECT MAX(generation) FROM af_counter_reset)
          ORDER BY generation LIMIT $limit
        )
      """))

  // Read with the instant codec in scope, so the rows are defined here and not in the companion.
  private case class CopyRow(version: Long, fullCopiedAt: Option[Instant]) derives DbCodec:
    def toCopy: AntifraudListRepository.Copy = AntifraudListRepository.Copy(version, fullCopiedAt)

  private case class Counts(matched: Long, total: Long) derives DbCodec

  private case class DigestRow(
      id: UUID,
      listType: String,
      valueType: String,
      value: String,
      tenantId: Option[String],
      expiresAt: Option[Instant],
      reason: Option[String],
      source: String,
      shadow: Boolean,
  ) derives DbCodec:
    def toEntry: ListDigestEntry =
      ListDigestEntry(
        id = id,
        listType = listType,
        valueType = valueType,
        value = value,
        tenantId = tenantId,
        expiresAt = expiresAt,
        reason = reason,
        source = source,
        shadow = shadow,
      )

  private case class ListedRow(
      id: UUID,
      listType: String,
      valueType: String,
      value: String,
      tenantId: Option[String],
      expiresAt: Option[Instant],
      shadow: Boolean,
  ) derives DbCodec:
    /** A row whose type this version does not know is skipped, not fatal: the table is read for every refresh. */
    def toListed: Option[ListedValue] =
      for
        lt <- AntifraudListType.values.find(_.toString == listType)
        vt <- AntifraudValueType.values.find(_.toString == valueType)
      yield ListedValue(
        id = id,
        listType = lt,
        valueType = vt,
        value = value,
        tenantId = tenantId.map(TenantId(_)),
        expiresAt = expiresAt,
        shadow = shadow,
      )

object PostgresAntifraudListRepository:
  /** The digits of a number a range of `af_dest_stats` has: the rollup is run with this length. */
  private val StatsPrefixLength = AntifraudEvents.Sizing.standard.statsPrefixLength

  /** The most rows of one statement of the copy of entries: 11 parameters each. */
  private val UpsertRows = 1000

  /** The most hits of one statement of the flush: 3 parameters each. */
  private val HitsPerStatement = 5000

  val live: ZLayer[TransactorZIO, Nothing, AntifraudListRepository] =
    ZLayer.fromFunction(PostgresAntifraudListRepository(_))
