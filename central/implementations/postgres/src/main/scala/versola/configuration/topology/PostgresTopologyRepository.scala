package versola.configuration.topology

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.topology.{
  CellHandoffKey,
  CellId,
  CellRecord,
  CellState,
  PartitionId,
  PartitionRecord,
  RegionId,
  RegionRecord,
  RetireResult,
  TopologyRepository,
}
import versola.central.users.RetiredCell
import versola.util.postgres.BasicCodecs
import zio.json.ast.Json
import zio.{Task, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresTopologyRepository(xa: TransactorZIO) extends TopologyRepository, BasicCodecs:
  given DbCodec[PartitionId] = DbCodec.StringCodec.biMap(PartitionId(_), identity[String])
  given DbCodec[RegionId] = DbCodec.StringCodec.biMap(RegionId(_), identity[String])
  given DbCodec[CellId] = DbCodec.StringCodec.biMap(CellId(_), identity[String])
  given DbCodec[EdgeId] = DbCodec.StringCodec.biMap(EdgeId(_), identity[String])
  given DbCodec[CellState] =
    DbCodec.StringCodec.biMap(code => CellState.from(code).fold(message => throw IllegalStateException(message), identity), _.code)
  given DbCodec[List[Json.Obj]] = jsonBCodec[List[Json.Obj]]
  given DbCodec[PartitionRecord] = DbCodec.derived
  given DbCodec[RegionRecord] = DbCodec.derived
  given DbCodec[Instant] = DbCodec.InstantCodec
  given DbCodec[RetiredCell] = DbCodec.derived
  given DbCodec[CellRecord] = DbCodec.derived
  given DbCodec[Json.Obj] = jsonCodec[Json.Obj]
  given DbCodec[CellHandoffKey] = DbCodec.derived

  override def getPartitions: Task[Vector[PartitionRecord]] =
    xa.connectMeasured("get-partitions"):
      sql"SELECT id FROM partitions ORDER BY id".query[PartitionRecord].run()

  override def createPartition(record: PartitionRecord): Task[Boolean] =
    xa.connectMeasured("create-partition"):
      sql"INSERT INTO partitions (id) VALUES (${record.id}) ON CONFLICT (id) DO NOTHING".update.run() > 0

  override def getRegions: Task[Vector[RegionRecord]] =
    xa.connectMeasured("get-regions"):
      sql"SELECT id, partition_id FROM regions ORDER BY id".query[RegionRecord].run()

  override def createRegion(record: RegionRecord): Task[Boolean] =
    xa.connectMeasured("create-region"):
      sql"""
        INSERT INTO regions (id, partition_id) VALUES (${record.id}, ${record.partitionId})
        ON CONFLICT (id) DO NOTHING
      """.update.run() > 0

  override def deleteRegion(id: RegionId): Task[Boolean] =
    xa.connectMeasured("delete-region"):
      sql"DELETE FROM regions WHERE id = $id".update.run() > 0

  override def getCells: Task[Vector[CellRecord]] =
    xa.connectMeasured("get-cells"):
      sql"""
        SELECT id, region_id, internal_url, mtls_url, trusted_certificates, state, weight, public_keys
        FROM cells ORDER BY id
      """.query[CellRecord].run()

  override def getHandoffKeys: Task[Vector[CellHandoffKey]] =
    xa.connectMeasured("get-cell-handoff-keys"):
      sql"SELECT cell_id, key_id, public_key, private_key, created_at FROM cell_handoff_keys ORDER BY cell_id".query[CellHandoffKey].run()

  override def createCell(record: CellRecord, handoffKey: CellHandoffKey): Task[Boolean] =
    xa.transactMeasured("create-cell"):
      val created =
        sql"""
        INSERT INTO cells (id, region_id, internal_url, mtls_url, trusted_certificates, state, weight, public_keys)
        VALUES (${record.id}, ${record.regionId}, ${record.internalUrl}, ${record.mtlsUrl}, ${record.trustedCertificates},
                ${record.state}, ${record.weight}, ${record.publicKeys})
        ON CONFLICT (id) DO NOTHING
      """.update.run() > 0
      // The key is written only with the cell it was made for: one that already exists keeps the key it has.
      if created then
        sql"""
          INSERT INTO cell_handoff_keys (cell_id, key_id, public_key, private_key, created_at)
          VALUES (${handoffKey.cellId}, ${handoffKey.keyId}, ${handoffKey.publicKey}, ${handoffKey.privateKey}, ${handoffKey.createdAt})
        """.update.run()
      created

  override def updateCell(record: CellRecord): Task[Boolean] =
    xa.connectMeasured("update-cell"):
      sql"""
        UPDATE cells
        SET internal_url = ${record.internalUrl}, mtls_url = ${record.mtlsUrl},
            trusted_certificates = ${record.trustedCertificates}, state = ${record.state}, weight = ${record.weight},
            public_keys = ${record.publicKeys}
        WHERE id = ${record.id}
      """.update.run() > 0

  override def deleteCell(id: CellId): Task[Boolean] =
    xa.transactMeasured("delete-cell"):
      sql"DELETE FROM cell_handoff_keys WHERE cell_id = $id".update.run()
      sql"DELETE FROM cells WHERE id = $id".update.run() > 0

  override def getRetiredCells: Task[Vector[RetiredCell]] =
    xa.connectMeasured("get-retired-cells"):
      sql"SELECT cell_id, heir, retired_at FROM retired_cells ORDER BY cell_id".query[RetiredCell].run()

  override def retireCell(id: CellId, heir: Option[CellId], retirement: Option[UUID], lost: Boolean, now: Instant): Task[RetireResult] =
    xa.transactMeasured("retire-cell"):
      def count(query: Frag): Long = query.query[Long].run().head
      // The rows of the cell and of its heir are locked first, in the order of their ids (the start of a retirement takes them the same way,
      // `PostgresCellRetirementRepository.create`): what is read below stays true until this commits, so that of two retirements started at
      // once, A to B and B to C, one is refused and no row of `retired_cells` is left naming a cell that was deleted.
      (id +: heir.toList).distinct.sortBy(_.toString).foreach(cell => sql"SELECT id FROM cells WHERE id = $cell FOR UPDATE".query[String].run())
      // Everything is read before anything is written, so that a refusal leaves the retirement as it was.
      if count(sql"SELECT COUNT(*) FROM cells WHERE id = $id") == 0 then RetireResult.NoSuchCell
      else if retirement.exists(row => count(sql"SELECT COUNT(*) FROM cell_retirements WHERE id = $row AND cell_id = $id") == 0) then
        RetireResult.NoSuchRetirement
      else if heir.exists(named => named == id || count(sql"SELECT COUNT(*) FROM cells WHERE id = $named") == 0) then RetireResult.HeirGone
      else if heir.exists(named => count(sql"SELECT COUNT(*) FROM cell_retirements WHERE cell_id = $named") > 0) then RetireResult.HeirRetiring
      else if count(sql"SELECT COUNT(*) FROM cell_retirements WHERE heir = $id") > 0 then RetireResult.IsHeir
      else if !lost && count(sql"SELECT COUNT(*) FROM user_directory WHERE cell_id = $id") > 0 then RetireResult.HoldsUsers
      else if !lost && count(
          sql"SELECT COUNT(*) FROM user_moves WHERE phase NOT IN ('done', 'failed') AND (from_cell = $id OR to_cell = $id)",
        ) > 0
      then RetireResult.MoveInProgress
      else
        sql"DELETE FROM cell_retirements WHERE cell_id = $id".update.run()
        sql"DELETE FROM cell_handoff_keys WHERE cell_id = $id".update.run()
        sql"DELETE FROM cells WHERE id = $id".update.run()
        heir.foreach: named =>
          // the rows that named the cell now name its heir, and the cell itself is recorded: the table has no chain
          sql"UPDATE retired_cells SET heir = $named WHERE heir = $id".update.run()
          sql"""INSERT INTO retired_cells (cell_id, heir, retired_at) VALUES ($id, $named, $now)
                ON CONFLICT (cell_id) DO UPDATE SET heir = excluded.heir, retired_at = excluded.retired_at""".update.run()
        RetireResult.Retired

  override def getEdgeRegions: Task[Map[EdgeId, RegionId]] =
    xa.connectMeasured("get-edge-regions"):
      sql"SELECT id, region_id FROM edges WHERE region_id IS NOT NULL".query[(EdgeId, RegionId)].run().toMap

  override def setEdgeRegion(edgeId: EdgeId, regionId: Option[RegionId]): Task[Boolean] =
    xa.connectMeasured("set-edge-region"):
      sql"UPDATE edges SET region_id = $regionId WHERE id = $edgeId".update.run() > 0

object PostgresTopologyRepository:
  def live: ZLayer[TransactorZIO, Nothing, TopologyRepository] =
    ZLayer.fromFunction(PostgresTopologyRepository(_))
