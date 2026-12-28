package versola.antifraud

import versola.oauth.client.CentralSyncTokenService
import versola.util.{CoreConfig, ListDigest}
import zio.*
import zio.http.{Request, Response}
import zio.json.JsonCodec
import zio.metrics.{Metric, MetricLabel}
import zio.schema.codec.JsonCodec.zioJsonBinaryCodec

import java.time.Instant
import java.util.UUID

/** What central has of the antifraud policy: the settings with their version (none at version 0), the version of the lists and
  * the digest of them at that version ([[ListDigest]]). An answer without one does not decode, and the round fails like any bad answer. */
case class PolicyState(settingsVersion: Long, settings: Option[Tuning], listsVersion: Long, listsDigest: String) derives JsonCodec

/** Central's lists at `version`: with `full`, every entry that has not expired; otherwise what changed since the version that
  * was asked for, the entries that are stored and not expired as they are now and the ids of those that are not stored any
  * more. `digest` is the digest of the whole list as the copy holds it after the answer is applied. */
case class PolicyLists(version: Long, full: Boolean, entries: List[PolicyListEntry], removed: List[UUID], digest: String)
  derives JsonCodec

/** Where the policy is read from: central's API, with the sync token. */
trait AntifraudPolicySource:
  def state: Task[PolicyState]

  /** The lists: what changed since `since`, the version of the copy, or the whole of them for `None` (and wherever central
    * cannot say what changed, which it says by answering `full`: when the copy is ahead of central, or when it is at central's
    * version with a `digest` that is not central's). `digest` is the digest of the copy at `since`. */
  def lists(since: Option[Long], digest: Option[String]): Task[PolicyLists]

object AntifraudPolicySource:
  val live: URLayer[CoreConfig & CentralSyncTokenService, AntifraudPolicySource] =
    ZLayer.fromFunction(Impl(_, _))

  class Impl(config: CoreConfig, central: CentralSyncTokenService) extends AntifraudPolicySource:
    private val StateUrl = config.central.url / "antifraud" / "policy" / "sync"
    private val ListsUrl = config.central.url / "antifraud" / "policy" / "lists" / "sync"

    private def read[A: JsonCodec](request: Request, send: Request => ZIO[Scope, Throwable, Response]): Task[A] =
      ZIO.scoped:
        send(request).flatMap: response =>
          if response.status.isSuccess then response.body.to[A]
          else ZIO.fail(RuntimeException(s"central answered ${response.status.code} to ${request.url.path.encode}"))

    override def state: Task[PolicyState] = read[PolicyState](Request.get(StateUrl), central.syncRequest)

    // Not through the configuration snapshot: a delta is an answer to a question about the copy's version, and a recorded one
    // replayed to a cell that is at another version would be applied to the wrong copy. What a cell starts from when central
    // is unreachable is its own `af_list_entry`.
    override def lists(since: Option[Long], digest: Option[String]): Task[PolicyLists] =
      val sinceUrl = since.fold(ListsUrl)(version => ListsUrl.addQueryParam("since", version.toString))
      val url = digest.filter(_ => since.isDefined).fold(sinceUrl)(sinceUrl.addQueryParam("digest", _))
      read[PolicyLists](Request.get(url), central.liveRequest)

/** Keeps this cell's copy of the antifraud policy what central has (versolauth/versola#547).
  *
  * The settings and the lists are central's, one policy for every cell (the settings with this cell's override of its limits, if it has one). Each instance asks central for the two versions
  * every `antifraud.tuning.refresh-interval` on a fiber of its own, never on a request, and where one is not the version of
  * the copy in this cell's database it writes the copy: the settings travel with the versions, the lists are read only
  * then. Several instances that see the same change write it once ([[AntifraudListRepository.replaceAll]]); the others
  * pick it up from the database, as they pick up everything else in it.
  *
  * ==When central cannot be reached==
  * Nothing on a request reads central. A cell that does not reach it goes on with its copy: what is enforced is what was
  * last copied, an entry still expires on this cell's clock, and an instance that starts reads the copy from its own
  * database. What it cannot do is learn of a change, which shows as the age of the last copy
  * (`antifraud_policy_synced_timestamp_seconds`, 0 from the start until the first success, so that an instance that never reaches
  * central is a series that is old and not no series) and as `antifraud_policy_sync_failed_total`.
  */
trait AntifraudPolicySync:
  /** One round: asks central and writes what changed. A failure is counted and logged, and leaves the copy as it is. */
  def sync: UIO[Unit]

object AntifraudPolicySync:

  private val StartupTimeout = 10.seconds

  /** How often the lists are copied whole, once for a cell and not once for each of its instances, in place of the changes
    * since the version of the copy (versolauth/versola#1052). */
  val FullCopyInterval: Duration = 6.hours

  /** Syncs once before the lists and the tuning are first read (so that an instance of a new cell starts with the policy,
    * not with everything off), then on a fiber of its own, which stops with the scope. A start without central goes on with
    * the copy there is. */
  val live: ZLayer[
    AntifraudPolicySource & AntifraudSettingsRepository & AntifraudListRepository & AntifraudTuningStore.Settings & Scope,
    Nothing,
    AntifraudPolicySync,
  ] =
    ZLayer.fromZIO:
      for
        source <- ZIO.service[AntifraudPolicySource]
        settings <- ZIO.service[AntifraudSettingsRepository]
        lists <- ZIO.service[AntifraudListRepository]
        interval <- ZIO.serviceWith[AntifraudTuningStore.Settings](_.refreshInterval)
        sync <- make(source, settings, lists)
        // A cell that has never synced has a series at 0, as old as the epoch, and not none: an alert on the age of the copy cannot see a series
        // that was never written, which is what a cell that cannot reach central at all is.
        _ <- syncedGauge.set(0.0)
        // Bounded: a central that does not answer must not hold the start, the copy in the database is there for that.
        _ <- sync.sync.timeout(StartupTimeout)
        _ <- (ZIO.sleep(interval) *> sync.sync).forever.forkScoped
      yield sync

  /** A sync with nothing remembered: no round has failed, no digest is kept. */
  def make(source: AntifraudPolicySource, settings: AntifraudSettingsRepository, lists: AntifraudListRepository): UIO[AntifraudPolicySync] =
    for
      failing <- Ref.make(false)
      digested <- Ref.make(Option.empty[Digested])
      unreconciled <- Ref.make(Option.empty[(Long, String)])
    yield Impl(source = source, settings = settings, lists = lists, failing = failing, digested = digested, unreconciled = unreconciled)

  /** What a sync remembers between its rounds, which run one at a time on one fiber:
    *
    * @param failing      whether the last round failed: a central that is down is said once, not every few seconds
    * @param digested     the digest of the copy and what it was computed for: the version and the time of the last whole copy, which together
    *                     say the copy has not changed, and the first moment an entry of it expires. Nothing is hashed on a poll that changes
    *                     nothing
    * @param unreconciled the state of central a whole copy was taken for that did not make the digests equal: central's `(version, digest)`.
    *                     An entry that expires between the two computations makes them differ for a moment, and a whole copy does not cure
    *                     it, so one is not asked again for the same state of central
    */
  private class Impl(
      source: AntifraudPolicySource,
      settings: AntifraudSettingsRepository,
      lists: AntifraudListRepository,
      failing: Ref[Boolean],
      digested: Ref[Option[Digested]],
      unreconciled: Ref[Option[(Long, String)]],
  ) extends AntifraudPolicySync:

    private def digestOfCopy(copy: AntifraudListRepository.Copy, now: Instant): Task[String] =
      val key = (copy.version, copy.fullAt)
      digested.get.flatMap:
        case Some(kept) if kept.key == key && kept.validUntil.forall(now.isBefore) => ZIO.succeed(kept.digest)
        case _ =>
          lists.digestEntries(now).flatMap: entries =>
            val digest = ListDigest.of(entries)
            digested.set(Some(Digested(key, digest, ListDigest.validUntil(entries, now)))).as(digest)

    /** A difference between this cell's lists and central's that the version did not show; counted, and said once. */
    private def mismatch(reason: String, version: Long): UIO[Unit] =
      mismatchTotal.tagged(MetricLabel("reason", reason)).increment *>
        ZIO.logWarning(s"the antifraud lists of this cell differ from central's at version $version ($reason); they are copied whole")

    override val sync: UIO[Unit] =
      (for
        state <- source.state
        now <- Clock.instant
        // A copy that cannot be read (a row with a key this build does not know) is at no version, so it is written again
        // from what central has; if the database itself is down, the write below fails and the round with it.
        copied <- settings.find.map(Option(_)).orElseSucceed(None)
        // The settings are compared as well as their version: what central answers is the settings this cell applies, with the cell's own
        // override of its limits put in (versolauth/versola#1052), and a change of that override moves no version. Another cell's
        // change does not reach this answer, so it writes nothing here.
        current = copied.exists(row => row.fold(0L)(_.version) == state.settingsVersion && row.map(_.tuning) == state.settings)
        _ <- settings.replace(
          tuning = state.settings,
          version = state.settingsVersion,
          at = now,
          seen = copied.map(_.fold(0L)(_.version)),
        ).unless(current)
        copy <- lists.copied
        // A whole copy is taken now and then whatever central has changed, so that a copy that drifted for any reason is
        // repaired; one that was never taken (a new cell, or the first round after this was added) is due.
        wholeDue = copy.fullAt.forall(at => !at.plusSeconds(FullCopyInterval.toSeconds).isAfter(now))
        // The digest of this copy: a copy at the version central has, with other entries in it, is a copy of
        // a history central does not have any more (central was restored from a backup).
        mine <- digestOfCopy(copy, now)
        differs = state.listsDigest != mine
        sameVersion = copy.version == state.listsVersion
        settled <- unreconciled.get.map(_.contains((state.listsVersion, state.listsDigest)))
        askedForDigest = differs && sameVersion && !settled
        _ <- mismatch("same_version", state.listsVersion).when(askedForDigest)
        _ <- mismatch("cell_ahead", state.listsVersion).when(copy.version > state.listsVersion)
        _ <- ZIO.when(copy.version != state.listsVersion || wholeDue || askedForDigest):
          // Central answers a delta for a version it still has the changes after, and the whole list for any other.
          source.lists(Option.unless(wholeDue)(copy.version), Option.unless(wholeDue)(mine)).flatMap: read =>
            if read.full then wholeCopy(read, now, forced = askedForDigest, central = state, seen = copy.version)
            else
              lists.applyChanges(entries = read.entries, removed = read.removed, from = copy.version, to = read.version) *>
                afterDelta(read, now, state)
        _ <- synced(now)
        _ <- failing.getAndSet(false).flatMap(failed => ZIO.logInfo("the antifraud policy is copied from central again").when(failed))
      yield ()).catchAllCause: cause =>
        syncFailedTotal.increment *>
          failing
            .getAndSet(true)
            .flatMap: failed =>
              ZIO.logWarningCause("could not copy the antifraud policy from central; this cell goes on with the copy it has", cause).unless(failed)
            .unit

    /** Stores a whole copy. A copy that was asked for because of the digest is written whatever the time of the last whole copy, which
      * at the version central has would otherwise be left as it is; and its digest is compared with central's once more. */
    private def wholeCopy(read: PolicyLists, now: Instant, forced: Boolean, central: PolicyState, seen: Long): Task[Unit] =
      // The version the entries are stored under is the one they were read at, which may be past the one that was seen.
      lists.replaceAll(
        entries = read.entries,
        version = read.version,
        at = now,
        notBefore = if forced then now else now.minusSeconds(FullCopyInterval.toSeconds),
        seen = seen,
      ) *> verify(read, now).flatMap:
        case Some(false) =>
          mismatch("full_result", read.version) *> unreconciled.set(Some((central.listsVersion, central.listsDigest)))
        case _ => unreconciled.set(None)

    /** A delta that leaves the copy with other entries than central says it has: the whole list is asked for at once. */
    private def afterDelta(read: PolicyLists, now: Instant, central: PolicyState): Task[Unit] =
      verify(read, now).flatMap:
        case Some(false) =>
          mismatch("delta_result", read.version) *>
            source.lists(None, None).flatMap(whole => wholeCopy(whole, now, forced = true, central = central, seen = read.version))
        case _ => ZIO.unit

    /** Whether the copy, as it is after `read` was applied, has the digest central said the list has then; none when there is nothing
      * to compare (the copy is at another version, another instance having applied a later change). */
    private def verify(read: PolicyLists, now: Instant): Task[Option[Boolean]] =
      lists.copied.flatMap: after =>
        if after.version != read.version then ZIO.none
        else digestOfCopy(after, now).map(own => Some(own == read.digest))

  private case class Digested(key: (Long, Option[Instant]), digest: String, validUntil: Option[Instant])

  private val mismatchTotal = Metric.counter("antifraud_list_digest_mismatch_total")

  private val syncFailedTotal = Metric.counter("antifraud_policy_sync_failed_total")
  private val syncedGauge = Metric.gauge("antifraud_policy_synced_timestamp_seconds")

  /** Central answered and the copy is what it has, at `at`: a gauge of a time, so that a cell that has lost central, or a
    * round that hangs, shows as the age of the last success. */
  private def synced(at: Instant): UIO[Unit] = syncedGauge.set(at.getEpochSecond.toDouble)
