package versola.configuration.topology

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.topology.{
  CellCreation,
  CellHandoffKey,
  CellId,
  CellKeys,
  CellRecord,
  CellState,
  CellUpdate,
  PartitionId,
  PartitionRecord,
  RegionId,
  RegionRecord,
  RetireResult,
  Topology,
  TopologyRepository,
}
import versola.central.users.RetiredCell
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.json.ast.Json
import zio.{Duration, Task, ZIO, ZLayer, durationInt}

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
        SELECT id, region_id, internal_url, service_url, mtls_url, trusted_certificates, state, weight, public_keys
        FROM cells ORDER BY id
      """.query[CellRecord].run()

  private val HandoffKeyColumns = SqlLiteral("cell_id, key_id, public_key, private_key, sign_from, created_at")

  override def getHandoffKeys: Task[Vector[CellHandoffKey]] =
    xa.connectMeasured("get-cell-handoff-keys"):
      sql"SELECT $HandoffKeyColumns FROM cell_handoff_keys ORDER BY cell_id, sign_from, key_id".query[CellHandoffKey].run()

  /** The steps that take the lock of the cells' keys, in the order given: the bound on the wait, then the lock of each row. They run in one
    * message with whatever follows ([[Pipeline]]); the lock of a cell's keys is the lock of its row, the same for the scheduled rotation, the rotation on
    * request and whatever else changes the cell's keys. A replica that has to wait longer than [[HandoffKeyLockTimeout]] fails and is tried again at
    * its next tick. A lock's rows say whether the cell exists. */
  private def lockSteps(cells: List[CellId]): (Step[Unit], List[Step[Vector[String]]]) =
    val timeout = Step.run(sql"SET LOCAL lock_timeout = ${SqlLiteral(PostgresTopologyRepository.HandoffKeyLockTimeout.toMillis.toString)}")
    (timeout, cells.map(cell => Step.query[String](sql"SELECT id FROM cells WHERE id = $cell FOR UPDATE")))

  private def insertHandoffKey(key: CellHandoffKey): Step[Int] =
    Step.update(sql"""
      INSERT INTO cell_handoff_keys (cell_id, key_id, public_key, private_key, sign_from, created_at)
      VALUES (${key.cellId}, ${key.keyId}, ${key.publicKey}, ${key.privateKey}, ${key.signFrom}, ${key.createdAt})
    """)

  override def addHandoffKey(key: CellHandoffKey, due: Vector[CellHandoffKey] => Boolean): Task[Boolean] =
    val (timeout, locks) = lockSteps(List(key.cellId))
    val current = Step.query[CellHandoffKey](
      sql"SELECT $HandoffKeyColumns FROM cell_handoff_keys WHERE cell_id = ${key.cellId} ORDER BY sign_from, key_id",
    )
    xa.transactMeasured("add-cell-handoff-key"):
      // One round trip for the lock and the read: the read is a statement of its own after the lock, so that what a replica that waited for another
      // sees is the other's key, which is what makes it refuse. For a cell that is gone the read finds nothing and is not used.
      val found = Pipeline.run(timeout +: locks :+ current)
      found(locks.head).nonEmpty && due(found(current)) && { Pipeline.run(List(insertHandoffKey(key))); true }

  override def replaceHandoffKeys(key: CellHandoffKey): Task[Boolean] =
    val (timeout, locks) = lockSteps(List(key.cellId))
    xa.transactMeasured("replace-cell-handoff-keys"):
      // The writes follow the lock in a message of their own: whether the cell exists decides whether they are sent at all.
      Pipeline.run(timeout +: locks)(locks.head).nonEmpty && {
        Pipeline.run(List(Step.update(sql"DELETE FROM cell_handoff_keys WHERE cell_id = ${key.cellId}"), insertHandoffKey(key)))
        true
      }

  override def deleteHandoffKeys(keyIds: Vector[String]): Task[Unit] =
    // Nothing to delete is no statement: the table announces every statement that touches it, even one that deletes no row.
    ZIO.unless(keyIds.isEmpty)(
      xa.transactMeasured("delete-cell-handoff-keys"):
        sql"DELETE FROM cell_handoff_keys WHERE key_id = ANY($keyIds)".update.run(),
    ).unit

  /** The other cells' keys, read under the lock that serialises the writes of cells' keys, which this takes: what is read stays true until this commits,
    * as far as any writer of a cell's keys goes. The lock and the read are one message ([[Pipeline]]), the read a statement of its own after the lock.
    * The clash with them ([[CellKeys.clash]]), if any. */
  private def keyClash(record: CellRecord)(using DbCon): Option[String] =
    val locked = Step.run(sql"SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext('cell-keys'))) AS locked")
    val others = Step.query[CellRecord](sql"""
      SELECT id, region_id, internal_url, service_url, mtls_url, trusted_certificates, state, weight, public_keys
      FROM cells WHERE id <> ${record.id} ORDER BY id
    """)
    CellKeys.clash(record, Pipeline.run(List(locked, others))(others))

  override def createCell(record: CellRecord, handoffKey: CellHandoffKey): Task[CellCreation] =
    xa.transactMeasured("create-cell"):
      keyClash(record) match
        case Some(reason) => CellCreation.KeyClash(reason)
        case None => insertCell(record, handoffKey)

  private def insertCell(record: CellRecord, handoffKey: CellHandoffKey)(using DbCon): CellCreation =
    val create = Step.update(sql"""
      INSERT INTO cells (id, region_id, internal_url, service_url, mtls_url, trusted_certificates, state, weight, public_keys)
      VALUES (${record.id}, ${record.regionId}, ${record.internalUrl}, ${record.serviceUrl}, ${record.mtlsUrl},
              ${record.trustedCertificates}, ${record.state}, ${record.weight}, ${record.publicKeys})
      ON CONFLICT (id) DO NOTHING
    """)
    // Read after the insert, not before: when a retirement of this very id was in flight, the insert waited for its delete of the row and went
    // on once it committed, and only a read made now (a statement of its own, after that commit) sees the row it wrote to `retired_cells`.
    // The two are one message ([[Pipeline]]), which keeps that order and gives the read its own snapshot.
    // The row inserted above is this transaction's lock of the cell, taken in the order of ids like every other lock of these rows.
    val retiredCount = Step.query[Long](sql"SELECT COUNT(*) FROM retired_cells WHERE cell_id = ${record.id} OR heir = ${record.id}")
    val found = Pipeline.run(List(create, retiredCount))
    val created = found(create) > 0
    val retired = found(retiredCount).head > 0
    if !created then CellCreation.Exists
    else if retired then
      // nothing of the cell is kept
      sql"DELETE FROM cells WHERE id = ${record.id}".update.run()
      CellCreation.Retired
    else
      // The key is written only with the cell it was made for: one that already exists keeps the key it has.
      Pipeline.run(List(insertHandoffKey(handoffKey)))
      CellCreation.Created

  override def updateCell(record: CellRecord): Task[CellUpdate] =
    xa.transactMeasured("update-cell"):
      // the lock of the keys first (see `createCell`), then the row's lock: the one `retireCell` and the start of a retirement take, so that what they read
      // of the state stays true until they commit
      keyClash(record) match
        case Some(reason) => CellUpdate.KeyClash(reason)
        case None => writeCell(record)

  private def writeCell(record: CellRecord)(using DbCon): CellUpdate =
    val (timeout, locks) = lockSteps(List(record.id))
    // The count is read after the lock in the same message, and is not used for a cell that is gone or one that is closed.
    val retirements = Step.query[Long](sql"SELECT COUNT(*) FROM cell_retirements WHERE cell_id = ${record.id}")
    val found = Pipeline.run(timeout +: locks :+ retirements)
    if found(locks.head).isEmpty then CellUpdate.NoSuchCell
    else if record.state != CellState.Closed && found(retirements).head > 0 then CellUpdate.Retiring
    else
      sql"""
        UPDATE cells
        SET internal_url = ${record.internalUrl}, service_url = ${record.serviceUrl}, mtls_url = ${record.mtlsUrl},
            trusted_certificates = ${record.trustedCertificates}, state = ${record.state}, weight = ${record.weight},
            public_keys = ${record.publicKeys}
        WHERE id = ${record.id}
      """.update.run()
      CellUpdate.Updated

  override def getRetiredCells: Task[Vector[RetiredCell]] =
    xa.connectMeasured("get-retired-cells"):
      sql"SELECT cell_id, heir, retired_at, release_ordered_at FROM retired_cells ORDER BY cell_id".query[RetiredCell].run()

  override def orderRelease(id: CellId, now: Instant): Task[Boolean] =
    xa.connectMeasured("order-retired-cell-release"):
      sql"UPDATE retired_cells SET release_ordered_at = COALESCE(release_ordered_at, $now) WHERE cell_id = $id".update.run() > 0

  override def retireCell(
      id: CellId,
      heir: Option[CellId],
      retirement: Option[UUID],
      lost: Boolean,
      unplacedHere: Boolean,
      now: Instant,
  ): Task[RetireResult] =
    xa.transactMeasured("retire-cell"):
      // One statement: each of two would read its own snapshot (READ COMMITTED), and a user the placement gives this cell in between would be
      // in neither. Each branch is an `ORDER BY ... LIMIT 1` so that it is an index probe, `user_directory_cell_idx` and the partial
      // `user_directory_unplaced_idx`: without the order the planner takes a scan of the table for a cell that has many users. The cell's branch is
      // ordered by the cell as well, with the cell as a range, so that the planner cannot walk the primary key and filter (it does, for a cell that is most of
      // the table and whose users are newer than a great many of another cell's: it reads all of those, see `UserMoveRepository.userIdRange`).
      def holdsUsers(cell: CellId, withUnplaced: Boolean): Step[Vector[Int]] =
        Step.query[Int](sql"""SELECT 1 FROM (
                (SELECT user_id FROM user_directory WHERE cell_id >= $cell AND cell_id <= $cell ORDER BY cell_id, user_id LIMIT 1)
                UNION ALL
                (SELECT user_id FROM user_directory WHERE cell_id IS NULL AND $withUnplaced ORDER BY user_id LIMIT 1)
              ) held LIMIT 1""")
      def count(query: Frag): Step[Vector[Long]] = Step.query[Long](query)
      // Lock order: see [[TopologyRepository.createCell]]. The rows of the cell and of its heir are locked first, in the order of their ids (the start of a retirement takes them the same way,
      // `PostgresCellRetirementRepository.create`): what is read below stays true until this commits, so that of two retirements started at
      // once, A to B and B to C, one is refused and no row of `retired_cells` is left naming a cell that was deleted.
      // `lockSteps` also bounds the wait (`lock_timeout`): a key being added to the cell is waited for, not forever.
      val (timeout, locks) = lockSteps((id +: heir.toList).distinct.sortBy(_.toString))
      // Everything is read before anything is written, so that a refusal leaves the retirement as it was. The locks and the reads are one message
      // ([[Pipeline]]), each read a statement of its own after the locks, so that it sees what was committed while a lock was waited for. A read
      // that the answer to an earlier one makes unnecessary is sent all the same, and not looked at: it reads and writes nothing.
      // the state is read here, under the lock, and not taken from what the caller saw: an operator may have opened the cell again meanwhile
      val state = Step.query[CellState](sql"SELECT state FROM cells WHERE id = $id")
      val retirementRows = retirement.map(row => count(sql"SELECT COUNT(*) FROM cell_retirements WHERE id = $row AND cell_id = $id"))
      val heirRows = heir.map(named => count(sql"SELECT COUNT(*) FROM cells WHERE id = $named"))
      val heirRetiring = heir.map(named => count(sql"SELECT COUNT(*) FROM cell_retirements WHERE cell_id = $named"))
      val isHeir = count(sql"SELECT COUNT(*) FROM cell_retirements WHERE heir = $id")
      val holding = Option.when(!lost)(holdsUsers(id, unplacedHere))
      val moving = Option.when(!lost)(
        count(sql"SELECT COUNT(*) FROM user_moves WHERE phase NOT IN ('done', 'failed') AND (from_cell = $id OR to_cell = $id)"),
      )
      val found = Pipeline.run(
        (timeout +: locks) ++ List(state) ++ retirementRows ++ heirRows ++ heirRetiring ++ List(isHeir) ++ holding ++ moving,
      )
      def counted(step: Option[Step[Vector[Long]]]): Option[Long] = step.map(found(_).head)
      val current = found(state).headOption
      if current.isEmpty then RetireResult.NoSuchCell
      else if !current.contains(CellState.Closed) then RetireResult.NotClosed
      else if counted(retirementRows).contains(0L) then RetireResult.NoSuchRetirement
      else if heir.exists(_ == id) || counted(heirRows).contains(0L) then RetireResult.HeirGone
      else if counted(heirRetiring).exists(_ > 0) then RetireResult.HeirRetiring
      else if found(isHeir).head > 0 then RetireResult.IsHeir
      else if holding.exists(found(_).nonEmpty) then RetireResult.HoldsUsers
      else if counted(moving).exists(_ > 0) then RetireResult.MoveInProgress
      else
        // the rows that named the cell now name its heir (nobody, when it has none), and the cell itself is recorded whether it has an heir or not,
        // so that its id is never registered again: the table has no chain
        Pipeline.run(
          List(
            Step.update(sql"DELETE FROM cell_retirements WHERE cell_id = $id"),
            Step.update(sql"DELETE FROM cell_handoff_keys WHERE cell_id = $id"),
            Step.update(sql"DELETE FROM cells WHERE id = $id"),
            Step.update(sql"UPDATE retired_cells SET heir = $heir WHERE heir = $id"),
            Step.update(sql"""INSERT INTO retired_cells (cell_id, heir, retired_at) VALUES ($id, $heir, $now)
                  ON CONFLICT (cell_id) DO UPDATE SET heir = excluded.heir, retired_at = excluded.retired_at"""),
          ),
        )
        RetireResult.Retired

  /** One transaction at REPEATABLE READ: the five tables are read from one snapshot, and in one message ([[Pipeline]]). */
  override def getTopology: Task[Topology] =
    val partitions = Step.query[PartitionRecord](sql"SELECT id FROM partitions ORDER BY id")
    val regions = Step.query[RegionRecord](sql"SELECT id, partition_id FROM regions ORDER BY id")
    val cells = Step.query[CellRecord](sql"""
      SELECT id, region_id, internal_url, service_url, mtls_url, trusted_certificates, state, weight, public_keys
      FROM cells ORDER BY id
    """)
    val edgeRegions = Step.query[(EdgeId, RegionId)](sql"SELECT id, region_id FROM edges WHERE region_id IS NOT NULL")
    val retired = Step.query[RetiredCell](sql"SELECT cell_id, heir, retired_at, release_ordered_at FROM retired_cells ORDER BY cell_id")
    xa.repeatableRead.transactMeasured("get-topology"):
      val found = Pipeline.run(List(partitions, regions, cells, edgeRegions, retired))
      Topology(
        partitions = found(partitions),
        regions = found(regions),
        cells = found(cells),
        edgeRegions = found(edgeRegions).toMap,
        retired = found(retired),
      )

  override def getEdgeRegions: Task[Map[EdgeId, RegionId]] =
    xa.connectMeasured("get-edge-regions"):
      sql"SELECT id, region_id FROM edges WHERE region_id IS NOT NULL".query[(EdgeId, RegionId)].run().toMap

  override def setEdgeRegion(edgeId: EdgeId, regionId: Option[RegionId]): Task[Boolean] =
    xa.connectMeasured("set-edge-region"):
      sql"UPDATE edges SET region_id = $regionId WHERE id = $edgeId".update.run() > 0

object PostgresTopologyRepository:
  /** How long a replica waits for another that holds the lock of a cell's keys before it gives up and tries again at its next tick. */
  val HandoffKeyLockTimeout: Duration = 3.seconds

  def live: ZLayer[TransactorZIO, Nothing, TopologyRepository] =
    ZLayer.fromFunction(PostgresTopologyRepository(_))
