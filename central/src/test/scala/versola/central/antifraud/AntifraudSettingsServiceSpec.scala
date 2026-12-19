package versola.central.antifraud

import versola.central.configuration.topology.{CellId, CellRecord, TopologyRepository}
import versola.central.users.{AuthClient, UserId}
import versola.util.{Patch, UnitSpecBase}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

object AntifraudSettingsServiceSpec extends UnitSpecBase:
  private val admin = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000f1"))
  private val now = Instant.parse("2026-11-20T10:00:00Z")

  private val limit = VelocityLimitDto(perMinute = 0, perTenMinutes = 0, perHour = 3, perDay = 0, weight = 50)
  private val tuned = AntifraudSettings(
    mode = AntifraudMode.enforce,
    challengeAt = 0,
    blockAt = 80,
    pow = PowDifficultyDto(14, 18, 15),
    thresholds = VelocityThresholdsDto(limit, limit, limit, limit, limit, 40),
    smsLimits = SmsLimitsDto(SmsLimitDto(10, 0, 0.1), Map("49" -> SmsLimitDto(2, 5, 0.2))),
    ruleWeights = Map("velocity_phone_1h" -> 40),
    shadowRules = Set("velocity_ip_1m"),
  )
  private val off = tuned.copy(mode = AntifraudMode.shadow, blockAt = 0, ruleWeights = Map.empty, shadowRules = Set.empty)
  private val patch = AntifraudSettingsPatch.empty.copy(blockAt = Some(Patch.Modified(90)))
  private val patched = tuned.copy(blockAt = 90)

  private val cellIp = VelocityLimitDto(perMinute = 0, perTenMinutes = 0, perHour = 9, perDay = 0, weight = 20)
  private val cellOverride =
    AntifraudCellLimits(ip = Some(cellIp), asn = None, prefix = None, smsLimits = Some(SmsLimitsDto(SmsLimitDto(50, 0, 0.1), Map.empty)))
  private val withOverride = tuned.copy(
    thresholds = tuned.thresholds.copy(ip = cellIp),
    smsLimits = SmsLimitsDto(SmsLimitDto(50, 0, 0.1), Map.empty),
  )

  class Env:
    val repository = stub[AntifraudSettingsRepository]
    val lists = stub[AntifraudListDigests]
    val auth = stub[AuthClient]
    val cellLimits = stub[AntifraudCellLimitsRepository]
    val topology = stub[TopologyRepository]
    val service = AntifraudSettingsService.Impl(repository, lists, auth, cellLimits, topology)

  private def cellRecord(id: String): CellRecord = versola.central.TestCentralConfig.cellRecord(id)

  private def patchRequest(version: Option[Long]) = PatchAntifraudSettingsRequest(patch = patch, userId = admin, version = version)

  def spec = suite("AntifraudSettingsService")(
    suite("get")(
      test("answers the stored settings and their version, without asking auth") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          got <- env.service.get
        yield assertTrue(got == VersionedAntifraudSettings(tuned, 4), env.auth.checkAntifraudSettings.calls.isEmpty)
      },
      test("where nothing is stored answers what auth says is everything off, at version 0") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(None)
          _ <- env.auth.checkAntifraudSettings.succeedsWith(off)
          got <- env.service.get
        yield assertTrue(
          got == VersionedAntifraudSettings(off, 0),
          env.auth.checkAntifraudSettings.calls == List(SettingsCheck(settings = None, patch = None)),
        )
      },
    ),
    suite("put")(
      test("is validated by auth, which answers the settings to store, and written as the admin on the version named") {
        val env = Env()
        for
          _ <- TestClock.setTime(now)
          _ <- env.auth.checkAntifraudSettings.succeedsWith(tuned.copy(blockAt = 81))
          _ <- env.repository.put.succeedsWith(Some(4L))
          put <- env.service.put(PutAntifraudSettingsRequest(settings = tuned, userId = admin, version = Some(3)))
        yield assertTrue(
          put == VersionedAntifraudSettings(tuned.copy(blockAt = 81), 4),
          env.auth.checkAntifraudSettings.calls == List(SettingsCheck(settings = Some(tuned), patch = None)),
          env.repository.put.calls == List((tuned.copy(blockAt = 81), admin.toString, now, Some(3L))),
        )
      },
      test("without a version replaces whatever is there") {
        val env = Env()
        for
          _ <- TestClock.setTime(now)
          _ <- env.auth.checkAntifraudSettings.succeedsWith(tuned)
          _ <- env.repository.put.succeedsWith(Some(9L))
          _ <- env.service.put(PutAntifraudSettingsRequest(settings = tuned, userId = admin, version = None))
        yield assertTrue(env.repository.put.calls.map(_._4) == List(None))
      },
      test("auth's refusal comes through and nothing is written") {
        val env = Env()
        for
          _ <- env.auth.checkAntifraudSettings.failsWith(AntifraudListError.Invalid("blockAt is out of range"))
          failed <- env.service.put(PutAntifraudSettingsRequest(settings = tuned, userId = admin, version = None)).either
        yield assertTrue(failed == Left(AntifraudListError.Invalid("blockAt is out of range")), env.repository.put.calls.isEmpty)
      },
      test("on a version the settings have left is a stale version, with the version they are at") {
        val env = Env()
        for
          _ <- env.auth.checkAntifraudSettings.succeedsWith(tuned)
          _ <- env.repository.put.succeedsWith(None)
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(off, 5)))
          failed <- env.service.put(PutAntifraudSettingsRequest(settings = tuned, userId = admin, version = Some(3))).either
        yield assertTrue(failed == Left(AntifraudListError.StaleVersion("the settings are at version 5", Some(5))))
      },
      test("on a version where nothing is stored (0 meaning none) names version 0 as the current one when it is still not there") {
        val env = Env()
        for
          _ <- env.auth.checkAntifraudSettings.succeedsWith(tuned)
          _ <- env.repository.put.succeedsWith(None)
          _ <- env.repository.find.succeedsWith(None)
          failed <- env.service.put(PutAntifraudSettingsRequest(settings = tuned, userId = admin, version = Some(2))).either
        yield assertTrue(failed == Left(AntifraudListError.StaleVersion("the settings are at version 0", Some(0))))
      },
    ),
    suite("patch")(
      test("is made by auth on the stored settings and written on the version it was made from") {
        val env = Env()
        for
          _ <- TestClock.setTime(now)
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 3)))
          _ <- env.auth.checkAntifraudSettings.succeedsWith(patched)
          _ <- env.repository.put.succeedsWith(Some(4L))
          result <- env.service.patch(patchRequest(Some(3)))
        yield assertTrue(
          result == VersionedAntifraudSettings(patched, 4),
          env.auth.checkAntifraudSettings.calls == List(SettingsCheck(settings = Some(tuned), patch = Some(patch))),
          env.repository.put.calls == List((patched, admin.toString, now, Some(3L))),
        )
      },
      test("where nothing is stored is made on none, and written on version 0") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(None)
          _ <- env.auth.checkAntifraudSettings.succeedsWith(patched)
          _ <- env.repository.put.succeedsWith(Some(1L))
          result <- env.service.patch(patchRequest(None))
        yield assertTrue(
          result == VersionedAntifraudSettings(patched, 1),
          env.auth.checkAntifraudSettings.calls == List(SettingsCheck(settings = None, patch = Some(patch))),
          env.repository.put.calls.map(_._4) == List(Some(0L)),
        )
      },
      test("on a version the settings have left is refused before auth is asked, with the version they are at") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 5)))
          failed <- env.service.patch(patchRequest(Some(3))).either
        yield assertTrue(
          failed == Left(AntifraudListError.StaleVersion("the settings are at version 5", Some(5))),
          env.auth.checkAntifraudSettings.calls.isEmpty,
          env.repository.put.calls.isEmpty,
        )
      },
      test("on a named version that is changed between the read and the write is not made again") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 3)))
          _ <- env.auth.checkAntifraudSettings.succeedsWith(patched)
          _ <- env.repository.put.succeedsWith(None)
          failed <- env.service.patch(patchRequest(Some(3))).either
        yield assertTrue(
          failed.left.exists(_.isInstanceOf[AntifraudListError.StaleVersion]),
          env.repository.put.calls.size == 1,
          env.auth.checkAntifraudSettings.calls.size == 1,
        )
      },
      test("without a version, one changed between the read and the write is made again on what was written, once") {
        val env = Env()
        for
          _ <- TestClock.setTime(now)
          reads <- Ref.make(List(Some(VersionedAntifraudSettings(tuned, 3)), Some(VersionedAntifraudSettings(tuned.copy(challengeAt = 7), 4))))
          _ <- env.repository.find.returnsZIO(_ => reads.modify(r => (r.head, if r.tail.isEmpty then r else r.tail)))
          writes <- Ref.make(List(Option.empty[Long], Some(5L)))
          _ <- env.repository.put.returnsZIO((_, _, _, _) => writes.modify(w => (w.head, w.tail)))
          _ <- env.auth.checkAntifraudSettings.returnsZIO(check => ZIO.succeed(check.settings.get.copy(blockAt = 90)))
          result <- env.service.patch(patchRequest(None))
        yield assertTrue(
          result == VersionedAntifraudSettings(tuned.copy(challengeAt = 7, blockAt = 90), 5),
          env.repository.put.calls.map(_._4) == List(Some(3L), Some(4L)),
          env.auth.checkAntifraudSettings.calls.map(_.settings.map(_.challengeAt)) == List(Some(0), Some(7)),
        )
      },
      test("without a version, a second change in between is a stale version: it is retried once and not again") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 3)))
          _ <- env.auth.checkAntifraudSettings.succeedsWith(patched)
          _ <- env.repository.put.succeedsWith(None)
          failed <- env.service.patch(patchRequest(None)).either
        yield assertTrue(
          failed.left.exists(_.isInstanceOf[AntifraudListError.StaleVersion]),
          env.repository.put.calls.size == 2,
        )
      },
      test("auth's refusal of the result comes through and nothing is written") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 3)))
          _ <- env.auth.checkAntifraudSettings.failsWith(AntifraudListError.Invalid("blockAt is below challengeAt"))
          failed <- env.service.patch(patchRequest(None)).either
        yield assertTrue(failed == Left(AntifraudListError.Invalid("blockAt is below challengeAt")), env.repository.put.calls.isEmpty)
      },
    ),
    suite("reset")(
      test("writes what auth says is everything off, as the admin, and moves the version") {
        val env = Env()
        for
          _ <- TestClock.setTime(now)
          _ <- env.auth.checkAntifraudSettings.succeedsWith(off)
          _ <- env.repository.put.succeedsWith(Some(6L))
          _ <- env.service.reset(DeleteAntifraudSettingsRequest(admin), None)
          _ <- env.service.reset(DeleteAntifraudSettingsRequest(admin), Some(6))
        yield assertTrue(
          env.auth.checkAntifraudSettings.calls.forall(_ == SettingsCheck(settings = None, patch = None)),
          env.repository.put.calls == List((off, admin.toString, now, None), (off, admin.toString, now, Some(6L))),
        )
      },
      test("on a version the settings have left is a stale version and writes nothing") {
        val env = Env()
        for
          _ <- env.auth.checkAntifraudSettings.succeedsWith(off)
          _ <- env.repository.put.succeedsWith(None)
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 8)))
          failed <- env.service.reset(DeleteAntifraudSettingsRequest(admin), Some(6)).either
        yield assertTrue(failed == Left(AntifraudListError.StaleVersion("the settings are at version 8", Some(8))))
      },
    ),
    suite("cell limits")(
      test("an override is validated by auth as the settings the cell would have, and stored for a registered cell as the admin") {
        val env = Env()
        for
          _ <- TestClock.setTime(now)
          _ <- env.topology.getCells.succeedsWith(Vector(cellRecord("kz-1")))
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.auth.checkAntifraudSettings.succeedsWith(withOverride)
          _ <- env.cellLimits.put.succeedsWith(true)
          put <- env.service.putCellLimits(PutAntifraudCellLimitsRequest(cellId = CellId("kz-1"), limits = cellOverride, userId = admin))
        yield assertTrue(
          put == AntifraudCellOverride(cellId = CellId("kz-1"), limits = cellOverride),
          env.auth.checkAntifraudSettings.calls == List(SettingsCheck(settings = Some(withOverride), patch = None)),
          env.cellLimits.put.calls == List((CellId("kz-1"), cellOverride, admin.toString, now)),
        )
      },
      test("a cell that was deleted between the check and the write is refused as one that is not registered, not as a failure of the write") {
        val env = Env()
        for
          _ <- env.topology.getCells.succeedsWith(Vector(cellRecord("kz-1")))
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.auth.checkAntifraudSettings.succeedsWith(withOverride)
          // the storage answers false: the foreign key says the cell is gone
          _ <- env.cellLimits.put.succeedsWith(false)
          result <- env.service.putCellLimits(PutAntifraudCellLimitsRequest(cellId = CellId("kz-1"), limits = cellOverride, userId = admin)).either
        yield assertTrue(result == Left(AntifraudListError.Invalid("cell 'kz-1' is not registered")), env.cellLimits.put.calls.size == 1)
      },
      test("auth's refusal of the limits (the bounds of the settings) comes through and nothing is stored") {
        val env = Env()
        for
          _ <- env.topology.getCells.succeedsWith(Vector(cellRecord("kz-1")))
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.auth.checkAntifraudSettings.failsWith(AntifraudListError.Invalid("default counts must be 0 or at least 20"))
          failed <- env.service.putCellLimits(PutAntifraudCellLimitsRequest(cellId = CellId("kz-1"), limits = cellOverride, userId = admin)).either
        yield assertTrue(failed == Left(AntifraudListError.Invalid("default counts must be 0 or at least 20")), env.cellLimits.put.calls.isEmpty)
      },
      test("a cell that is not registered, and an override that names no limit, are refused before auth is asked") {
        val env = Env()
        for
          _ <- env.topology.getCells.succeedsWith(Vector(cellRecord("kz-1")))
          unknown <- env.service.putCellLimits(PutAntifraudCellLimitsRequest(cellId = CellId("kz-9"), limits = cellOverride, userId = admin)).either
          empty <- env.service.putCellLimits(
            PutAntifraudCellLimitsRequest(cellId = CellId("kz-1"), limits = AntifraudCellLimits(None, None, None, None), userId = admin),
          ).either
        yield assertTrue(
          unknown == Left(AntifraudListError.Invalid("cell 'kz-9' is not registered")),
          empty.left.exists(_.isInstanceOf[AntifraudListError.Invalid]),
          env.auth.checkAntifraudSettings.calls.isEmpty,
          env.cellLimits.put.calls.isEmpty,
        )
      },
      test("the overrides are listed, and an override is removed, or is not found where there is none") {
        val env = Env()
        for
          _ <- env.cellLimits.all.succeedsWith(List(AntifraudCellOverride(CellId("kz-1"), cellOverride)))
          _ <- env.cellLimits.delete.returnsZIO(cell => ZIO.succeed(cell == CellId("kz-1")))
          listed <- env.service.cellLimits
          removed <- env.service.deleteCellLimits(DeleteAntifraudCellLimitsRequest(CellId("kz-1"), admin)).either
          missing <- env.service.deleteCellLimits(DeleteAntifraudCellLimitsRequest(CellId("kz-2"), admin)).either
        yield assertTrue(
          listed == AntifraudCellOverrides(List(AntifraudCellOverride(CellId("kz-1"), cellOverride))),
          removed == Right(()),
          missing == Left(AntifraudListError.NotFound),
        )
      },
    ),
    suite("state")(
      test("is the settings with their version and the version and digest of the lists") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.lists.current.succeedsWith(AntifraudListDigests.Current(version = 11, digest = "digest-11"))
          state <- env.service.state(None)
        yield assertTrue(state == PolicyState(settingsVersion = 4, settings = Some(tuned), listsVersion = 11, listsDigest = "digest-11"))
      },
      test("of a cell with an override is the settings with its limits put in, at the settings' own version") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.lists.current.succeedsWith(AntifraudListDigests.Current(version = 11, digest = "digest-11"))
          _ <- env.cellLimits.find.succeedsWith(Some(cellOverride))
          state <- env.service.state(Some(CellId("kz-1")))
        yield assertTrue(
          state == PolicyState(settingsVersion = 4, settings = Some(withOverride), listsVersion = 11, listsDigest = "digest-11"),
          env.cellLimits.find.calls == List(CellId("kz-1")),
          // what is not a limit of a cell is the settings'
          state.settings.exists(applied =>
            applied.blockAt == tuned.blockAt && applied.thresholds.phone == tuned.thresholds.phone && applied.thresholds.device == tuned.thresholds.device,
          ),
        )
      },
      test("of a cell without an override, and of an auth that is no cell, is the settings as they are") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.lists.current.succeedsWith(AntifraudListDigests.Current(version = 11, digest = "digest-11"))
          _ <- env.cellLimits.find.succeedsWith(None)
          without <- env.service.state(Some(CellId("kz-2")))
          noCell <- env.service.state(None)
        yield assertTrue(without.settings.contains(tuned), noCell.settings.contains(tuned), env.cellLimits.find.calls == List(CellId("kz-2")))
      },
      test("another cell is not disturbed by the override of one: each is answered from its own row, and the version is the settings' for both") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.lists.current.succeedsWith(AntifraudListDigests.Current(version = 11, digest = "digest-11"))
          _ <- env.cellLimits.find.returnsZIO(cell => ZIO.succeed(Option.when(cell == CellId("kz-1"))(cellOverride)))
          one <- env.service.state(Some(CellId("kz-1")))
          two <- env.service.state(Some(CellId("kz-2")))
        yield assertTrue(one.settings.contains(withOverride), two.settings.contains(tuned), one.settingsVersion == two.settingsVersion)
      },
      test("an override that is taken away puts the settings back in the next answer, with no version moved") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(Some(VersionedAntifraudSettings(tuned, 4)))
          _ <- env.lists.current.succeedsWith(AntifraudListDigests.Current(version = 11, digest = "digest-11"))
          present <- Ref.make(true)
          _ <- env.cellLimits.find.returnsZIO(_ => present.get.map(Option.when(_)(cellOverride)))
          before <- env.service.state(Some(CellId("kz-1")))
          _ <- present.set(false)
          after <- env.service.state(Some(CellId("kz-1")))
        yield assertTrue(before.settings.contains(withOverride), after.settings.contains(tuned), before.settingsVersion == after.settingsVersion)
      },
      test("of a cell with an override where nothing is stored is everything off, as auth says it is, with the limits put in, at version 0") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(None)
          _ <- env.lists.current.succeedsWith(AntifraudListDigests.Current(version = 0, digest = "digest-0"))
          _ <- env.cellLimits.find.succeedsWith(Some(cellOverride))
          _ <- env.auth.checkAntifraudSettings.succeedsWith(off)
          state <- env.service.state(Some(CellId("kz-1")))
        yield assertTrue(state.settingsVersion == 0L, state.settings.contains(cellOverride.applyTo(off)))
      },
      test("with no stored settings is version 0 and no settings, which needs no answer from auth") {
        val env = Env()
        for
          _ <- env.repository.find.succeedsWith(None)
          _ <- env.lists.current.succeedsWith(AntifraudListDigests.Current(version = 0, digest = "digest-0"))
          state <- env.service.state(None)
        yield assertTrue(
          state == PolicyState(settingsVersion = 0, settings = None, listsVersion = 0, listsDigest = "digest-0"),
          env.auth.checkAntifraudSettings.calls.isEmpty,
        )
      },
    ),
  )
