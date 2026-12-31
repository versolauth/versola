package versola.central.antifraud

import versola.central.users.AuthClient
import versola.util.ListDigest
import versola.util.{PageLimit, PageOffset}
import zio.*

import java.time.Instant
import java.util.UUID

/** The antifraud lists. Central stores them, once for the deployment, with who changed them, and every cell copies them
  * (see [[AntifraudPolicyController]]). Three things stay with the cells and are asked of them:
  *
  *  - whether an entry is valid and what its value is (a phone is hashed with a key only auth has, and what is valid belongs
  *    to the engine that enforces it): one `auth` answers;
  *  - what an entry would have matched of the last 24 hours, which each cell counts in its own event log: the sum of all;
  *  - how often an entry has matched since: the sum of what the cells counted, left out for a cell that does not answer.
  *
  * `caller` is whose scope the call is made in, from the route (see [[AntifraudCaller]], which says what a scope may do).
  *
  * ==The share of the traffic==
  * An entry that enforces something and would have matched more than [[AntifraudListService.MaxTrafficShare]] of the events
  * of the last 24 hours, over all the cells, is refused: add it as a `shadow` entry first. So an enforcing entry of a kind the cells
  * can count ([[AntifraudListService.Measured]]) needs every cell to answer, and is refused with the name of the one that does not
  * ([[AntifraudListError.CellUnavailable]]); a shadow one, and one of a kind no cell counts (an address, a network, an email domain),
  * needs one `auth` to validate it, whichever answers.
  */
trait AntifraudListService:
  def create(request: NewListEntryRequest, caller: AntifraudCaller): IO[AntifraudListError | Throwable, ListEntryResponse]

  def preview(request: NewListEntryRequest, caller: AntifraudCaller): IO[AntifraudListError | Throwable, PreviewResponse]

  def list(query: ListEntriesQuery, caller: AntifraudCaller): IO[AntifraudListError | Throwable, ListEntriesResponse]

  def delete(request: DeleteListEntryRequest, caller: AntifraudCaller): IO[AntifraudListError | Throwable, Unit]

  def audit(entryId: Option[UUID], limit: Option[PageLimit], caller: AntifraudCaller): IO[AntifraudListError | Throwable, AuditResponse]

  /** What a cell copies: the whole list, or the changes since `since` the version of its copy (see
    * [[AntifraudListRepository.lists]]), and the version they were read at, with the digest of the list in the state the answer
    * leaves the cell in. `digest` is the digest of the cell's own copy at `since`: a copy at the version central has with another
    * digest, or at a version central has not reached (central was restored from a backup), is answered the whole list. */
  def lists(since: Option[Long], digest: Option[String]): Task[PolicyListsResponse]

object AntifraudListService:

  /** An enforcing entry that would have matched more than this share of the last 24 hours of events is refused. */
  val MaxTrafficShare = 0.05

  /** The kinds of value a cell can count in its event log, so the only ones the share can be judged of: the others are previewed
    * with `matched` null (see auth's `AntifraudListRepository.preview`). */
  val Measured: Set[AntifraudValueType] =
    Set(AntifraudValueType.phone_hash, AntifraudValueType.prefix, AntifraudValueType.asn, AntifraudValueType.country, AntifraudValueType.ua_hash)

  /** A `deny` of a network with a shorter prefix than this is one no cell can measure (the event log has no column an address is
    * matched by) and wide enough to hold a whole operator: IPv4 /16 is 65 536 addresses. IPv6 has no such threshold: auth refuses an
    * IPv6 network wider than /32 (a provider's allocation) outright, so none wider than that reaches this rule. */
  val WideV4 = 16

  /** How long the same entry has to have been a shadow one before a wide `deny` is enforced without an acknowledgement: long
    * enough for `antifraud_list_hits` of the shadow entry to show what it would have refused. */
  val ShadowedFor: Duration = 1.hour

  /** Whether `cidr`, as auth wrote it (`a.b.c.d/n`, or an IPv6 network), is an IPv4 network wider than [[WideV4]]. Text that is no
    * network is not: auth has refused it before this is asked. */
  def wide(cidr: String): Boolean =
    cidr.lastIndexOf('/') match
      case -1 => false
      case at => !cidr.contains(':') && cidr.substring(at + 1).toIntOption.exists(_ < WideV4)

  /** The share is judged only over at least this many events. */
  val ShareMinEvents = 100L

  /** How long the changes behind each version of the lists are kept (versolauth/versola#1052): a cell that was away
    * longer is answered the whole list. */
  val ChangesKept: Duration = 7.days

  /** How long the audit records of changes are kept. */
  val AuditRetention: Duration = 365.days

  private val CleanUpInterval = 30.seconds
  private val PurgeBatch = 1000

  /** The service, and the fiber that removes expired entries and old audit records, which stops with the scope. */
  val live: ZLayer[AntifraudListRepository & AntifraudListDigests & AuthClient & Scope, Nothing, AntifraudListService] =
    ZLayer.fromZIO:
      for
        repository <- ZIO.service[AntifraudListRepository]
        digests <- ZIO.service[AntifraudListDigests]
        authClient <- ZIO.service[AuthClient]
        service = Impl(repository, digests, authClient)
        _ <- (ZIO.sleep(CleanUpInterval) *> service.cleanUp).forever.forkScoped
      yield service

  class Impl(repository: AntifraudListRepository, digests: AntifraudListDigests, authClient: AuthClient) extends AntifraudListService:
    private type Failure = AntifraudListError | Throwable

    private def check(request: NewListEntryRequest, caller: AntifraudCaller): IO[AntifraudListError, ListEntryCheck] =
      ZIO.fromEither(caller.entryTenant(request.tenantId)).map: tenantId =>
        ListEntryCheck(
          listType = request.listType,
          valueType = request.valueType,
          value = request.value,
          phone = request.phone,
          tenantId = tenantId,
          expiresAt = request.expiresAt,
          reason = request.reason,
          // Never the client's: a request of the API is manual, whatever its body says.
          source = ListEntrySource.Manual,
          shadow = request.shadow.getOrElse(false),
          preview = false,
        )

    override def create(request: NewListEntryRequest, caller: AntifraudCaller): IO[Failure, ListEntryResponse] =
      for
        entry <- check(request, caller)
        // The share is asked of every cell only where there is one to ask for: a kind of value the event log has no column for is
        // counted by no cell (`matched` is null), and making its entry wait for all of them would only mean that no address can be
        // denied anywhere while one cell is down.
        measured = !entry.shadow && AntifraudListService.Measured.contains(entry.valueType)
        checked <- if measured then authClient.previewAntifraudListEntry(entry) else authClient.checkAntifraudListEntry(entry)
        _ <- ZIO.foreachDiscard(checked.preview.filter(tooWide)): preview =>
          ZIO.fail(
            AntifraudListError.Invalid(
              s"it would have matched ${preview.matched.getOrElse(0L)} of ${preview.total} events of the last 24 hours: add it as a shadow entry first",
            ),
          )
        now <- Clock.instant
        // What no cell can measure and is wide enough to refuse a whole network of people: enforced only after an hour as a shadow
        // entry (its hits are then there to read), or when the admin says so in the request.
        unmeasuredWide = entry.listType == AntifraudListType.deny && entry.valueType == AntifraudValueType.cidr && !entry.shadow &&
          AntifraudListService.wide(checked.value) && !request.acknowledgeUnmeasured.contains(true)
        _ <- ZIO.when(unmeasuredWide):
          repository.findSame(entry.listType, entry.valueType, checked.value, entry.tenantId).flatMap: same =>
            ZIO.fail(
              AntifraudListError.Invalid(
                s"a deny of a network wider than /$WideV4 is not measured by any cell: keep it as a shadow entry for " +
                  s"${ShadowedFor.toMinutes} minutes first, or send acknowledgeUnmeasured: true",
              ),
            ).unless(same.exists(known => known.shadow && !known.createdAt.plus(ShadowedFor).isAfter(now)))
        stored <- repository.upsert(
          entry = ListEntryRecord(
            id = UUID.randomUUID(),
            listType = entry.listType,
            valueType = entry.valueType,
            value = checked.value,
            tenantId = entry.tenantId,
            expiresAt = entry.expiresAt,
            reason = entry.reason,
            source = entry.source,
            shadow = entry.shadow,
            createdBy = request.userId.toString,
            createdAt = now,
          ),
          actor = request.userId.toString,
          at = now,
        )
        withHits <- counted(List(stored))
      yield withHits.head

    private def tooWide(preview: PreviewResponse): Boolean =
      preview.total >= ShareMinEvents && preview.matched.exists(_.toDouble / preview.total > MaxTrafficShare)

    override def preview(request: NewListEntryRequest, caller: AntifraudCaller): IO[Failure, PreviewResponse] =
      check(request, caller).flatMap(authClient.previewAntifraudListEntry).flatMap: checked =>
        ZIO.fromOption(checked.preview).orElseFail(RuntimeException("auth answered a preview without what the entry matched"))

    override def list(query: ListEntriesQuery, caller: AntifraudCaller): IO[Failure, ListEntriesResponse] =
      for
        _ <-
          ZIO.fail(AntifraudListError.Invalid("tenantId and global exclude each other")).when(query.global.contains(true) && query.tenantId.isDefined)
        _ <- ZIO
          .fail(AntifraudListError.Forbidden("a tenant admin lists its own tenant's entries and the global ones"))
          .when(query.tenantId.exists(!caller.mayNarrowTo(_)))
        entries <- repository.list(
          filter = ListEntryFilter(
            listType = query.listType,
            valueType = query.valueType,
            tenantId = if query.global.contains(true) then Some(None) else query.tenantId.map(Some(_)),
            visibleTo = caller.visibleTo,
          ),
          limit = query.limit.getOrElse(PageLimit.Default),
          offset = query.offset.getOrElse(PageOffset.First),
        )
        withHits <- counted(entries)
      yield ListEntriesResponse(withHits)

    override def delete(request: DeleteListEntryRequest, caller: AntifraudCaller): IO[Failure, Unit] =
      for
        // Whose it is is read first: a tenant admin may not remove another tenant's entry, or a global one. A missing
        // entry is not found for every scope.
        entry <- repository.find(request.id).someOrFail(AntifraudListError.NotFound)
        _ <- ZIO.fail(AntifraudListError.Forbidden("a tenant admin removes its own tenant's entries only")).unless(caller.mayChange(entry.tenantId))
        now <- Clock.instant
        removed <- repository.delete(id = request.id, actor = request.userId.toString, at = now)
        _ <- ZIO.fail(AntifraudListError.NotFound).unless(removed)
      yield ()

    override def audit(entryId: Option[UUID], limit: Option[PageLimit], caller: AntifraudCaller): IO[Failure, AuditResponse] =
      repository.audit(entryId = entryId, limit = limit.getOrElse(PageLimit.Default), visibleTo = caller.visibleTo).map(AuditResponse(_))

    override def lists(since: Option[Long], digest: Option[String]): Task[PolicyListsResponse] =
      for
        now <- Clock.instant
        current <- digests.current
        // A cell that is ahead of central, or at central's version with other entries, has a copy of a history central does not have
        diverged = since.exists(_ > current.version) || (since.contains(current.version) && digest.exists(_ != current.digest))
        read <- if diverged then repository.active(now) else repository.lists(since, now)
        // The digest of the list as the cell holds it after the answer: central's, unless the lists moved on between the two reads
        answered <-
          if read.version == current.version then ZIO.succeed((read, current.digest))
          else if read.full then ZIO.succeed((read, ListDigest.of(read.entries.map(_.toDigestEntry))))
          else repository.active(now).map(whole => (whole, ListDigest.of(whole.entries.map(_.toDigestEntry))))
      yield
        val (lists, listsDigest) = answered
        PolicyListsResponse(version = lists.version, full = lists.full, entries = lists.entries, removed = lists.removed, digest = listsDigest)

    /** The entries with how often they matched, which the cells say. */
    private def counted(entries: List[ListEntryRecord]): Task[List[ListEntryResponse]] =
      authClient.antifraudListHits(entries.map(_.id)).map: hits =>
        val byId = hits.map(hit => hit.id -> hit).toMap
        entries.map: entry =>
          ListEntryResponse(
            id = entry.id,
            listType = entry.listType,
            valueType = entry.valueType,
            value = entry.value,
            tenantId = entry.tenantId,
            expiresAt = entry.expiresAt,
            reason = entry.reason,
            source = entry.source,
            shadow = entry.shadow,
            createdBy = entry.createdBy,
            createdAt = entry.createdAt,
            hitCount = byId.get(entry.id).fold(0L)(_.count),
            lastHitAt = byId.get(entry.id).map(_.lastAt),
          )

    /** Runs `step` in batches of [[PurgeBatch]] with a rest in between, until one comes back short. */
    private def inBatches(step: Instant => Task[Int]): UIO[Unit] =
      def loop: Task[Unit] = Clock.instant.flatMap(step).flatMap(n => if n >= PurgeBatch then ZIO.sleep(100.millis) *> loop else ZIO.unit)
      // Best effort: what is not removed now is removed by the next run, and an expired entry is not enforced meanwhile
      // (a cell honours the expiry when it looks a value up).
      loop.catchAllCause(ZIO.logWarningCause("could not clean up the antifraud lists", _))

    private[antifraud] val cleanUp: UIO[Unit] =
      inBatches(repository.purgeExpired(_, PurgeBatch)) *>
        inBatches(now => repository.pruneAudit(now.minusSeconds(AuditRetention.toSeconds), PurgeBatch)) *>
        inBatches(now => repository.pruneChanges(now.minusSeconds(ChangesKept.toSeconds), PurgeBatch))
