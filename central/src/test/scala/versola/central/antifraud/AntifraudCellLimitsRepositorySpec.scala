package versola.central.antifraud

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.TestCentralConfig
import versola.central.configuration.topology.{
  CellId,
  CellRecord,
  CellState,
  PartitionId,
  PartitionRecord,
  RegionId,
  RegionRecord,
  TopologyRepository,
}
import versola.util.DatabaseSpecBase
import zio.*
import zio.test.*

import java.time.Instant

/** What every [[AntifraudCellLimitsRepository]] promises: a cell has no override until one is put; a put replaces it whole; the overrides
  * are listed by cell; a delete says whether there was one; and an override goes with its cell. The cells are made through the topology
  * repository: an override is the override of a registered cell. */
trait AntifraudCellLimitsRepositorySpec extends DatabaseSpecBase[AntifraudCellLimitsRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  import AntifraudCellLimitsRepositorySpec.*

  def testCases(env: Env): List[Spec[Env & Scope, Any]] =
    val repository = env.repository
    List(
      test("a cell has no override until one is put") {
        for
          found <- repository.find(first.id)
          all <- repository.all
        yield assertTrue(found.isEmpty, all.isEmpty)
      },
      test("a put makes the override of the cell, and a put again replaces it whole") {
        for
          _ <- registered(env, first, second)
          _ <- repository.put(first.id, ipOnly, "alice", at)
          stored <- repository.find(first.id)
          _ <- repository.put(first.id, smsOnly, "bob", at.plusSeconds(60))
          replaced <- repository.find(first.id)
          other <- repository.find(second.id)
        yield assertTrue(stored.contains(ipOnly), replaced.contains(smsOnly), other.isEmpty)
      },
      test("the overrides are listed by cell, with the limits as they were put") {
        for
          _ <- registered(env, first, second)
          _ <- repository.put(second.id, smsOnly, "alice", at)
          _ <- repository.put(first.id, ipOnly, "alice", at)
          all <- repository.all
        yield assertTrue(all == List(AntifraudCellOverride(first.id, ipOnly), AntifraudCellOverride(second.id, smsOnly)))
      },
      test("a delete says whether there was an override, and leaves the others") {
        for
          _ <- registered(env, first, second)
          _ <- repository.put(first.id, ipOnly, "alice", at)
          _ <- repository.put(second.id, smsOnly, "alice", at)
          removed <- repository.delete(first.id)
          again <- repository.delete(first.id)
          left <- repository.all
        yield assertTrue(removed, !again, left == List(AntifraudCellOverride(second.id, smsOnly)))
      },
      test("the override of a cell that is deleted goes with it, and the others stay") {
        for
          _ <- registered(env, first, second)
          _ <- repository.put(first.id, ipOnly, "alice", at)
          _ <- repository.put(second.id, smsOnly, "alice", at)
          // a cell is deleted closed
          _ <- env.topology.updateCell(first.copy(state = CellState.Closed))
          _ <- env.topology.retireCell(id = first.id, heir = None, retirement = None, lost = true, unplacedHere = false, now = at)
          gone <- repository.find(first.id)
          kept <- repository.find(second.id)
        yield assertTrue(gone.isEmpty, kept.contains(smsOnly))
      },
    )

object AntifraudCellLimitsRepositorySpec:
  case class Env(repository: AntifraudCellLimitsRepository, topology: TopologyRepository)

  val at: Instant = Instant.parse("2026-11-20T10:00:00Z")

  private val partition = PartitionRecord(PartitionId("cell-limits-spec-kz"))
  private val region = RegionRecord(RegionId("cell-limits-spec-almaty"), partition.id)

  private def cell(id: String) = CellRecord(
    id = CellId(id),
    regionId = region.id,
    internalUrl = "http://auth.internal:9003",
    serviceUrl = "http://auth.internal:9007",
    mtlsUrl = None,
    trustedCertificates = Nil,
    state = CellState.Open,
    weight = 100,
    publicKeys = Nil,
  )

  val first: CellRecord = cell("cell-limits-spec-1")
  val second: CellRecord = cell("cell-limits-spec-2")

  private val limit = VelocityLimitDto(perMinute = 0, perTenMinutes = 0, perHour = 9, perDay = 0, weight = 20)

  val ipOnly: AntifraudCellLimits = AntifraudCellLimits(ip = Some(limit), asn = None, prefix = None, smsLimits = None)
  val smsOnly: AntifraudCellLimits =
    AntifraudCellLimits(
      ip = None,
      asn = None,
      prefix = None,
      smsLimits = Some(SmsLimitsDto(SmsLimitDto(50, 0, 0.1), Map("49" -> SmsLimitDto(30, 40, 0.2)))),
    )

  /** The cells exist (with the partition and the region they are in). */
  def registered(env: Env, cells: CellRecord*): Task[Unit] =
    env.topology.createPartition(partition) *> env.topology.createRegion(region) *> ZIO.foreachDiscard(cells)(cell =>
      env.topology.createCell(cell, TestCentralConfig.handoffKeyOf(cell.id)),
    )
