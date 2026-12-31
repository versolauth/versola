package versola.antifraud

import versola.auth.TestEnvConfig
import versola.oauth.client.CentralSyncTokenService
import versola.util.{ListDigest, ListDigestEntry, UnitSpecBase}
import zio.*
import zio.http.{Request, Response, Status}
import zio.json.*
import zio.metrics.{Metric, MetricLabel}
import zio.test.*

import java.time.Instant
import java.util.UUID

object AntifraudPolicySyncSpec extends UnitSpecBase:

  private val tuning = Tuning.off.copy(blockAt = 80, shadowRules = Set("velocity_ip_1m"))

  private val entry = PolicyListEntry(
    id = UUID.fromString("00000000-0000-0000-0000-0000000000e1"),
    listType = "deny",
    valueType = "prefix",
    value = "4915",
    tenantId = Some("tenant-a"),
    expiresAt = None,
    reason = Some("sms pumping"),
    source = "manual",
    shadow = false,
    createdBy = "alice",
    createdAt = Instant.parse("2026-11-01T00:00:00Z"),
  )

  /** A sync of its own for a case, made where the case builds its stubs. */
  private def made(source: AntifraudPolicySource, settings: AntifraudSettingsRepository, lists: AntifraudListRepository): AntifraudPolicySync =
    Unsafe.unsafe: unsafe ?=>
      Runtime.default.unsafe.run(AntifraudPolicySync.make(source, settings, lists)).getOrThrow()

  private class Env:
    val source = stub[AntifraudPolicySource]
    val settings = stub[AntifraudSettingsRepository]
    val lists = stub[AntifraudListRepository]
    val sync = made(source, settings, lists)

    /** The copy is at the given versions: the settings row (none at all for `None`) and the lists, which were last taken
      * whole at `fullAt`: the time the test clock starts at, so a whole copy is not due unless the case says it is. */
    def copyAt(settingsVersion: Option[Long], listsVersion: Long, fullAt: Option[Instant] = Some(Instant.EPOCH)) =
      settings.find.succeedsWith(settingsVersion.map(StoredTuning(tuning, _))) *>
        lists.copied.succeedsWith(AntifraudListRepository.Copy(listsVersion, fullAt)) *>
        lists.digestEntries.succeedsWith(Nil) *>
        settings.replace.succeedsWith(true) *>
        lists.replaceAll.succeedsWith(true) *>
        lists.applyChanges.succeedsWith(true)

    def writes: Boolean =
      settings.replace.calls.nonEmpty || lists.replaceAll.calls.nonEmpty || lists.applyChanges.calls.nonEmpty

    /** What a whole copy was given: the entries and the version. */
    def whole = lists.replaceAll.calls.map(c => (c._1, c._2))

  /** The list of `ListDigestSpec` in `util`, `AntifraudListDigestsSpec` in central and here: one digest for the one list. */
  private val sharedEntries = List(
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
  private val sharedDigest = "f2cb51262cfe94b9309f70a80427c64c9474c7793544e1c10f3eaed2cba9dbbe"

  private val emptyDigest = ListDigest.of(Nil)
  private val mine = List(sharedEntries.head)
  private val central = sharedEntries
  private val mineDigest = ListDigest.of(mine)
  private val centralDigest = ListDigest.of(central)

  private def mismatches(reason: String): UIO[Double] =
    Metric.counter("antifraud_list_digest_mismatch_total").tagged(MetricLabel("reason", reason)).value.map(_.count)

  private def digestState(version: Long, digest: String) =
    PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = version, listsDigest = digest)

  private def digestAnswer(version: Long, full: Boolean, digest: String) =
    PolicyLists(version = version, full = full, entries = List(entry), removed = Nil, digest = digest)

  /** The copy is at `version`; its rows are `before` until it is written (`replaceAll` or `applyChanges`) and `after` once it is. The time of
    * the last whole copy is the epoch until a whole copy is written, as the real repository moves it. */
  private def digestCopy(env: Env, version: Long, before: List[ListDigestEntry], after: List[ListDigestEntry], becomes: Long = 0L) =
    for
      written <- Ref.make(false)
      _ <- env.settings.find.succeedsWith(Some(StoredTuning(tuning, 4)))
      _ <- env.settings.replace.succeedsWith(true)
      _ <- env.lists.copied.returnsZIO(_ =>
        written.get.map(done =>
          AntifraudListRepository.Copy(
            if done && becomes != 0L then becomes else version,
            Some(if done then Instant.EPOCH.plusSeconds(1) else Instant.EPOCH),
          ),
        ),
      )
      _ <- env.lists.digestEntries.returnsZIO(_ => written.get.map(done => if done then after else before))
      _ <- env.lists.replaceAll.returnsZIO((_, _, _, _, _) => written.set(true).as(true))
      _ <- env.lists.applyChanges.returnsZIO((_, _, _, _) => written.set(true).as(true))
    yield ()

  def spec = suite("AntifraudPolicySync")(
    test("writes nothing when the copy is at the versions central has") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(!env.writes, env.source.lists.calls.isEmpty)
    },
    test("replaces the settings with central's when their version differs, and does not read the lists when theirs is the same") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7, fullAt = Some(Instant.parse("2026-11-20T09:00:00Z")))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 5, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- TestClock.setTime(Instant.parse("2026-11-20T10:00:00Z"))
        _ <- env.sync.sync
      yield assertTrue(
        // `seen` is the version of the copy the sync looked at, so that a write decided on an older copy is refused by the repository
        env.settings.replace.calls == List((Some(tuning), 5L, Instant.parse("2026-11-20T10:00:00Z"), Some(4L))),
        env.lists.replaceAll.calls.isEmpty,
        env.source.lists.calls.isEmpty,
      )
    },
    // versolauth/versola#1052: central answers the settings this cell applies, with the cell's own override of its limits in them; a change
    // of that override moves no version of the settings, so the copy is compared by what it holds as well.
    test(
      "settings that differ from the copy's at the same version (a change of this cell's override) replace the copy, and the same ones write nothing",
    ) {
      val env = Env()
      val limit = VelocityRules.Limit(perHour = 9, weight = 20)
      val overridden = tuning.copy(thresholds = tuning.thresholds.copy(ip = limit), smsLimits = SmsLimits(SmsLimit(sentPerHour = 50), Map.empty))
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7, fullAt = Some(Instant.parse("2026-11-20T09:00:00Z")))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(overridden), listsVersion = 7, listsDigest = emptyDigest))
        _ <- TestClock.setTime(Instant.parse("2026-11-20T10:00:00Z"))
        _ <- env.sync.sync
        replaced = env.settings.replace.calls
        // the copy now holds what was written: the next round, with the same answer, writes nothing
        _ <- env.settings.find.succeedsWith(Some(StoredTuning(overridden, 4)))
        _ <- env.sync.sync
      yield assertTrue(
        replaced == List((Some(overridden), 4L, Instant.parse("2026-11-20T10:00:00Z"), Some(4L))),
        env.settings.replace.calls.size == 1,
        env.lists.replaceAll.calls.isEmpty,
      )
    },
    test("an override taken away at the same version puts the settings back: the copy is replaced by the stored ones") {
      val env = Env()
      val overridden = tuning.copy(smsLimits = SmsLimits(SmsLimit(sentPerHour = 50), Map.empty))
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.settings.find.succeedsWith(Some(StoredTuning(overridden, 4)))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.settings.replace.calls.map(c => (c._1, c._2)) == List((Some(tuning), 4L)))
    },
    test("a copy with no settings row is replaced when central has settings") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = None, listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 1, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.settings.replace.calls.map(c => (c._1, c._2)) == List((Some(tuning), 1L)))
    },
    test("central having no settings removes the copy: replace(None, 0)") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 0, settings = None, listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.settings.replace.calls.map(c => (c._1, c._2)) == List((None, 0L)))
    },
    test("central having no settings and the copy having none either writes nothing") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = None, listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 0, settings = None, listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.settings.replace.calls.isEmpty)
    },
    test("fetches the lists only when their version differs, and stores them under the version of the response") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        // central's lists moved on again between the two calls
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 9, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(
        env.source.lists.calls.size == 1,
        env.whole == List((List(entry), 9L)),
        env.settings.replace.calls.isEmpty,
      )
    },
    test("settings and lists that both differ are both written") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(1), listsVersion = 1)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 2, settings = Some(tuning), listsVersion = 2, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 2, full = true, entries = Nil, removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.settings.replace.calls.map(_._2) == List(2L), env.whole == List((Nil, 2L)))
    },
    test("a source that fails does not fail sync and leaves the copy; the next round that works writes") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.failsWith(RuntimeException("central is down"))
        down <- env.sync.sync.exit
        wroteWhileDown = env.writes
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 5, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 8, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(
        down.isSuccess,
        !wroteWhileDown,
        env.settings.replace.calls.map(_._2) == List(5L),
        env.whole == List((List(entry), 8L)),
      )
    },
    test("the age of the copy is published as 0 from the start, before the first success, and as the time of the success after it") {
      val env = Env()
      def synced = Metric.gauge("antifraud_policy_synced_timestamp_seconds").value.map(_.value)
      val at = Instant.parse("2026-12-01T10:00:00Z")
      for
        // the clock is set before the sync is built: its fiber sleeps from then, and the clock is not moved over it again
        _ <- TestClock.setTime(at)
        // another instance of the gauge may hold a time from an earlier case: the start sets it to 0
        _ <- Metric.gauge("antifraud_policy_synced_timestamp_seconds").set(12345.0)
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.failsWith(RuntimeException("central is down"))
        sync <- ZIO.scoped(
          AntifraudPolicySync.live.build.map(_.get[AntifraudPolicySync]).flatMap: sync =>
            synced.map(value => (sync, value)),
        ).provideSome[Scope](
          ZLayer.succeed[AntifraudPolicySource](env.source),
          ZLayer.succeed[AntifraudSettingsRepository](env.settings),
          ZLayer.succeed[AntifraudListRepository](env.lists),
          ZLayer.succeed(AntifraudTuningStore.Settings(refreshInterval = 1.hour)),
        )
        (_, whileDown) = sync
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 7, full = true, entries = Nil, removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
        afterSuccess <- synced
      yield assertTrue(whileDown == 0.0, afterSuccess > 0.0)
    },
    // versolauth/versola#1052: the lists are copied by delta.
    test("asks for the lists with the version of the copy") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 9, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 9, full = false, entries = Nil, removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.source.lists.calls == List((Some(7L), Some(emptyDigest))))
    },
    test("applies a delta from the version of the copy to the version it was read at, and takes nothing whole") {
      val env = Env()
      val gone = UUID.fromString("00000000-0000-0000-0000-0000000000e2")
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        // central's lists moved on again between the two calls
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 9, full = false, entries = List(entry), removed = List(gone), digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(
        env.lists.applyChanges.calls == List((List(entry), List(gone), 7L, 9L)),
        env.lists.replaceAll.calls.isEmpty,
      )
    },
    test("a delta that another instance applied first is not an error and not a second write") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.lists.applyChanges.succeedsWith(false)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 8, full = false, entries = List(entry), removed = Nil, digest = emptyDigest))
        failed <- env.sync.sync.exit
      yield assertTrue(failed.isSuccess, env.lists.applyChanges.calls.size == 1, env.lists.replaceAll.calls.isEmpty)
    },
    test("takes the whole list when central says it is whole: a copy that missed versions, or is ahead of central") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 70)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 3, listsDigest = emptyDigest))
        _ <- TestClock.setTime(Instant.parse("2026-11-20T10:00:00Z"))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 3, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(
        env.source.lists.calls == List((None, None)),
        env.lists.replaceAll.calls.map(c => (c._1, c._2)) == List((List(entry), 3L)),
        env.lists.applyChanges.calls.isEmpty,
      )
    },
    test("takes the whole list when FullCopyInterval has passed since the last whole copy, though the versions agree") {
      val env = Env()
      val now = Instant.parse("2026-11-20T10:00:00Z")
      val taken = now.minusSeconds(AntifraudPolicySync.FullCopyInterval.toSeconds)
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7, fullAt = Some(taken))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- TestClock.setTime(now)
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 7, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(
        // Asked without a version, so that central answers the whole list and not a delta.
        env.source.lists.calls == List((None, None)),
        env.lists.replaceAll.calls == List((List(entry), 7L, now, now.minusSeconds(AntifraudPolicySync.FullCopyInterval.toSeconds), 7L)),
      )
    },
    test("takes the whole list when the versions differ and the whole copy is due, not the delta") {
      val env = Env()
      val now = Instant.parse("2026-11-20T10:00:00Z")
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7, fullAt = Some(now.minusSeconds(7 * 3600)))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        _ <- TestClock.setTime(now)
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 8, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.source.lists.calls == List((None, None)), env.lists.replaceAll.calls.size == 1, env.lists.applyChanges.calls.isEmpty)
    },
    test("a whole copy that was never taken is due: the lists are asked for whole") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7, fullAt = None)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 7, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(env.source.lists.calls == List((None, None)), env.lists.replaceAll.calls.size == 1)
    },
    test("a whole copy one second before it is due is not taken") {
      val env = Env()
      val now = Instant.parse("2026-11-20T10:00:00Z")
      for
        _ <-
          env.copyAt(settingsVersion = Some(4), listsVersion = 7, fullAt = Some(now.minusSeconds(AntifraudPolicySync.FullCopyInterval.toSeconds - 1)))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- TestClock.setTime(now)
        _ <- env.sync.sync
      yield assertTrue(env.source.lists.calls.isEmpty, !env.writes)
    },
    test("a delta that fails to be read or applied changes nothing, is counted as a failed round, and is asked again next round") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        _ <- env.source.lists.failsWith(RuntimeException("central answered 500"))
        failed <- env.sync.sync.exit
        wroteWhileDown = env.writes
        failures <- Metric.counter("antifraud_policy_sync_failed_total").value.map(_.count)
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 8, full = false, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(
        failed.isSuccess,
        !wroteWhileDown,
        failures >= 1.0,
        env.source.lists.calls == List((Some(7L), Some(emptyDigest)), (Some(7L), Some(emptyDigest))),
        env.lists.applyChanges.calls == List((List(entry), Nil, 7L, 8L)),
      )
    },
    suite("the request for the lists")(
      test("carries the version of the copy and its digest, asks the whole list without it, and does not go through the snapshot") {
        val seen = scala.collection.mutable.ListBuffer.empty[(String, Boolean)]
        val central = new CentralSyncTokenService:
          override def getToken: UIO[String] = ZIO.dieMessage("Unused in test")
          override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] =
            ZIO.succeed(seen += (request.url.encode -> true)) *> ZIO.succeed(Response.status(Status.InternalServerError))
          override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] =
            ZIO.succeed(seen += (request.url.encode -> false)) *>
              ZIO.succeed(Response.json(PolicyLists(version = 9, full = false, entries = Nil, removed = Nil, digest = emptyDigest).toJson))
        val source = AntifraudPolicySource.Impl(TestEnvConfig.coreConfig, central)
        for
          delta <- source.lists(Some(7L), Some(emptyDigest))
          whole <- source.lists(None, None)
        yield assertTrue(
          delta.version == 9L,
          whole.version == 9L,
          seen.toList.map(_._1.dropWhile(_ != '?')) == List(s"?since=7&digest=$emptyDigest", ""),
          // `true` is a request that went through `syncRequest`, where a GET is recorded in and served from the snapshot.
          seen.forall(!_._2),
        )
      },
    ),
    test("a lists response that fails after the state was read does not fail sync, and the lists are read again next round") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 4, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        _ <- env.source.lists.failsWith(RuntimeException("central answered 500"))
        failed <- env.sync.sync.exit
        wroteWhileDown = env.writes
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 8, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(failed.isSuccess, !wroteWhileDown, env.whole == List((List(entry), 8L)))
    },
    test("a repository that fails does not fail sync, and the next round that works writes") {
      val env = Env()
      for
        _ <- env.copyAt(settingsVersion = Some(4), listsVersion = 7)
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 5, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 8, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        _ <- env.settings.replace.failsWith(RuntimeException("db down"))
        failed <- env.sync.sync.exit
        listsWhileDown = env.lists.replaceAll.calls
        _ <- env.settings.replace.succeedsWith(true)
        _ <- env.sync.sync
      yield assertTrue(
        failed.isSuccess,
        // the round stopped at the settings: the lists are not written ahead of them
        listsWhileDown.isEmpty,
        env.whole == List((List(entry), 8L)),
        env.settings.replace.calls.size == 2,
      )
    },
    suite("the digest of the copy against central's (a history central does not have any more)")(
      test("the digest of the list shared with central's and util's specs") {
        assertTrue(ListDigest.of(sharedEntries) == sharedDigest)
      },
      test("a copy with the digest central has asks for nothing, and is hashed once however often it polls") {
        val env = Env()
        for
          _ <- digestCopy(env, 7, before = central, after = central)
          _ <- env.source.state.succeedsWith(digestState(7, centralDigest))
          _ <- env.sync.sync
          _ <- env.sync.sync
          _ <- env.sync.sync
        yield assertTrue(env.source.lists.calls.isEmpty, env.lists.digestEntries.calls.size == 1, !env.writes || env.settings.replace.calls.isEmpty)
      },
      test("a copy at central's version with other entries is asked for with its digest, and replaced whole at once, whatever the last whole copy") {
        val env = Env()
        for
          _ <- digestCopy(env, 7, before = mine, after = central)
          _ <- env.source.state.succeedsWith(digestState(7, centralDigest))
          _ <- env.source.lists.succeedsWith(digestAnswer(7, full = true, digest = centralDigest))
          before <- mismatches("same_version")
          _ <- env.sync.sync
          after <- mismatches("same_version")
          _ <- env.sync.sync
        yield assertTrue(
          env.source.lists.calls == List((Some(7L), Some(mineDigest))),
          env.lists.replaceAll.calls.map(c => (c._1, c._2, c._4)) == List((List(entry), 7L, Instant.EPOCH)),
          after - before == 1.0,
          // the copy is now what central has: the next round asks for nothing
          env.source.lists.calls.size == 1,
        )
      },
      test("a whole copy that still differs from central's is counted, and not asked for again for the same state of central") {
        val env = Env()
        for
          _ <- digestCopy(env, 7, before = mine, after = mine)
          _ <- env.source.state.succeedsWith(digestState(7, centralDigest))
          _ <- env.source.lists.succeedsWith(digestAnswer(7, full = true, digest = centralDigest))
          before <- mismatches("full_result")
          _ <- env.sync.sync
          _ <- env.sync.sync
          _ <- env.sync.sync
          after <- mismatches("full_result")
          // central moves on: the new state is asked for
          _ <- env.source.state.succeedsWith(digestState(8, "digest-8"))
          _ <- env.source.lists.succeedsWith(digestAnswer(8, full = false, digest = mineDigest))
          _ <- env.sync.sync
        yield assertTrue(after - before == 1.0, env.source.lists.calls.size == 2)
      },
      test("a copy ahead of central is asked for with its digest and replaced by the whole list, and counted") {
        val env = Env()
        for
          _ <- digestCopy(env, 12, before = mine, after = central, becomes = 10)
          _ <- env.source.state.succeedsWith(digestState(10, centralDigest))
          _ <- env.source.lists.succeedsWith(digestAnswer(10, full = true, digest = centralDigest))
          before <- mismatches("cell_ahead")
          _ <- env.sync.sync
          after <- mismatches("cell_ahead")
        yield assertTrue(
          env.source.lists.calls == List((Some(12L), Some(mineDigest))),
          env.whole == List((List(entry), 10L)),
          after - before == 1.0,
        )
      },
      test("a delta whose result is what central says is applied and nothing more is asked") {
        val env = Env()
        for
          _ <- digestCopy(env, 7, before = mine, after = central, becomes = 8)
          _ <- env.source.state.succeedsWith(digestState(8, centralDigest))
          _ <- env.source.lists.succeedsWith(digestAnswer(8, full = false, digest = centralDigest))
          before <- mismatches("delta_result")
          _ <- env.sync.sync
          after <- mismatches("delta_result")
        yield assertTrue(
          env.source.lists.calls == List((Some(7L), Some(mineDigest))),
          env.lists.applyChanges.calls.size == 1,
          env.lists.replaceAll.calls.isEmpty,
          after == before,
        )
      },
      test("a delta whose result differs from central's is counted and the whole list is asked for at once") {
        val env = Env()
        val delta = digestAnswer(8, full = false, digest = centralDigest)
        val whole = digestAnswer(8, full = true, digest = centralDigest)
        for
          _ <- digestCopy(env, 7, before = mine, after = mine, becomes = 8)
          _ <- env.source.state.succeedsWith(digestState(8, centralDigest))
          _ <- env.source.lists.returnsZIOOnCall:
            case 1 => ZIO.succeed(delta)
            case _ => ZIO.succeed(whole)
          before <- mismatches("delta_result")
          _ <- env.sync.sync
          after <- mismatches("delta_result")
        yield assertTrue(
          env.source.lists.calls == List((Some(7L), Some(mineDigest)), (None, None)),
          env.lists.applyChanges.calls.size == 1,
          env.whole == List((List(entry), 8L)),
          after - before == 1.0,
        )
      },
      test("an answer that lacks the digest is a failed poll: it does not decode, and the copy is left alone") {
        val env = Env()
        val central = new CentralSyncTokenService:
          override def getToken: UIO[String] = ZIO.dieMessage("Unused in test")
          override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] =
            ZIO.succeed(Response.json("""{"settingsVersion":4,"listsVersion":8}"""))
          override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] =
            ZIO.succeed(Response.json("""{"version":8,"full":true,"entries":[],"removed":[]}"""))
        val source = AntifraudPolicySource.Impl(TestEnvConfig.coreConfig, central)
        val sync = made(source, env.settings, env.lists)
        for
          _ <- digestCopy(env, 7, before = mine, after = mine)
          noDigestState <- source.state.either
          noDigestLists <- source.lists(None, None).either
          failures <- Metric.counter("antifraud_policy_sync_failed_total").value.map(_.count)
          _ <- sync.sync
          after <- Metric.counter("antifraud_policy_sync_failed_total").value.map(_.count)
        yield assertTrue(noDigestState.isLeft, noDigestLists.isLeft, after > failures, !env.writes)
      },
      test("the digest of the copy is computed again when an entry of it expires, and not before") {
        val env = Env()
        val expiring = sharedEntries.head.copy(expiresAt = Some(Instant.EPOCH.plusSeconds(60)))
        for
          _ <- digestCopy(env, 7, before = List(expiring), after = List(expiring))
          _ <- env.source.state.succeedsWith(digestState(7, ListDigest.of(List(expiring))))
          _ <- env.sync.sync
          _ <- TestClock.adjust(59.seconds)
          _ <- env.sync.sync
          early = env.lists.digestEntries.calls.size
          _ <- TestClock.adjust(2.seconds)
          _ <- env.sync.sync
        yield assertTrue(early == 1, env.lists.digestEntries.calls.size == 2)
      },
    ) @@ TestAspect.sequential,
    test("a settings copy that cannot be read is at no version: it is written again from central's, whichever version central is at") {
      val env = Env()
      for
        _ <- env.lists.copied.succeedsWith(AntifraudListRepository.Copy(7L, Some(Instant.EPOCH)))
        _ <- env.lists.digestEntries.succeedsWith(Nil)
        _ <- env.settings.replace.succeedsWith(true)
        _ <- env.settings.find.failsWith(RuntimeException("invalid extra field blokAt"))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 5, settings = Some(tuning), listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.sync.sync
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 0, settings = None, listsVersion = 7, listsDigest = emptyDigest))
        _ <- env.sync.sync
      yield assertTrue(
        env.settings.replace.calls.map(c => (c._1, c._2)) == List((Some(tuning), 5L), (None, 0L)),
        env.lists.replaceAll.calls.isEmpty,
      )
    },
    test("a settings copy that cannot be read and cannot be replaced does not fail sync, and the lists are not written ahead of it") {
      val env = Env()
      for
        _ <- env.lists.copied.succeedsWith(AntifraudListRepository.Copy(7L, Some(Instant.EPOCH)))
        _ <- env.lists.digestEntries.succeedsWith(Nil)
        _ <- env.lists.replaceAll.succeedsWith(true)
        _ <- env.settings.find.failsWith(RuntimeException("invalid extra field blokAt"))
        _ <- env.settings.replace.failsWith(RuntimeException("db down"))
        _ <- env.source.state.succeedsWith(PolicyState(settingsVersion = 5, settings = Some(tuning), listsVersion = 8, listsDigest = emptyDigest))
        _ <- env.source.lists.succeedsWith(PolicyLists(version = 8, full = true, entries = List(entry), removed = Nil, digest = emptyDigest))
        failed <- env.sync.sync.exit
        _ <- env.settings.replace.succeedsWith(true)
        _ <- env.sync.sync
      yield assertTrue(
        failed.isSuccess,
        env.settings.replace.calls.size == 2,
        env.whole == List((List(entry), 8L)),
      )
    },
  ) @@ TestAspect.sequential
