package versola.users

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.topology.{CellId, CellState}
import versola.central.users.{CellRetirement, CellRetirementRepository, RetirementStart, RetirementState}
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.{Duration, Task, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresCellRetirementRepository(xa: TransactorZIO) extends CellRetirementRepository, BasicCodecs:

  given DbCodec[CellId] = DbCodec.StringCodec.biMap(CellId(_), identity[String])
  given DbCodec[Instant] = DbCodec.InstantCodec
  given DbCodec[CellState] =
    DbCodec.StringCodec.biMap(code => CellState.from(code).fold(message => throw IllegalStateException(message), identity), _.code)
  given DbCodec[RetirementState] =
    DbCodec.StringCodec.biMap(code => RetirementState.from(code).fold(message => throw IllegalStateException(message), identity), _.code)
  given DbCodec[CellRetirement] = DbCodec.derived

  override def create(retirement: CellRetirement): Task[RetirementStart] =
    xa.transactMeasured("create-cell-retirement"):
      def count(query: Frag): Step[Vector[Long]] = Step.query[Long](query)
      // The rows of both cells first, in the order of their ids (`retireCell` takes them the same way): what is read below stays true until
      // this commits, so that two retirements, A to B and B to C, started together cannot both be recorded. The locks and the reads are one message
      // ([[Pipeline]]), each read a statement of its own that begins after the locks are held; a read that an earlier answer makes unnecessary is
      // sent all the same and not looked at.
      val locks = List(retirement.cellId, retirement.heir).distinct.sortBy(_.toString).map(cell =>
        Step.run(sql"SELECT id FROM cells WHERE id = $cell FOR UPDATE"),
      )
      val cellRows = count(sql"SELECT COUNT(*) FROM cells WHERE id = ${retirement.cellId}")
      val heirRows = count(sql"SELECT COUNT(*) FROM cells WHERE id = ${retirement.heir}")
      // read under the lock: a cell opened again since the caller looked is not handed over
      val state = Step.query[CellState](sql"SELECT state FROM cells WHERE id = ${retirement.cellId}")
      val cellRetiring = count(sql"SELECT COUNT(*) FROM cell_retirements WHERE cell_id = ${retirement.cellId}")
      val heirRetiring = count(sql"SELECT COUNT(*) FROM cell_retirements WHERE cell_id = ${retirement.heir}")
      val cellIsHeir = count(sql"SELECT COUNT(*) FROM cell_retirements WHERE heir = ${retirement.cellId}")
      val found = Pipeline.run(locks ++ List(cellRows, heirRows, state, cellRetiring, heirRetiring, cellIsHeir))
      if found(cellRows).head == 0 || found(heirRows).head == 0 then RetirementStart.Gone
      else if found(state).headOption.exists(_ != CellState.Closed) then RetirementStart.NotClosed
      else if found(cellRetiring).head > 0 then RetirementStart.CellRetiring
      else if found(heirRetiring).head > 0 then RetirementStart.HeirRetiring
      else if found(cellIsHeir).head > 0 then RetirementStart.CellIsHeir
      else
        // the unique index on the cell is the last guard: a second retirement of the same cell is not inserted
        val inserted =
          sql"""INSERT INTO cell_retirements (id, cell_id, heir, state, cursor, copied, total, attempts, failure, not_before, started_at, updated_at)
                VALUES (${retirement.id}, ${retirement.cellId}, ${retirement.heir}, ${retirement.state}, ${retirement.cursor}, ${retirement.copied},
                        ${retirement.total}, ${retirement.attempts}, ${retirement.failure}, ${retirement.notBefore}, ${retirement.startedAt},
                        ${retirement.updatedAt})
                ON CONFLICT DO NOTHING""".update.run()
        if inserted > 0 then RetirementStart.Started else RetirementStart.CellRetiring

  override def all: Task[Vector[CellRetirement]] =
    xa.connectMeasured("list-cell-retirements"):
      sql"""SELECT id, cell_id, heir, state, cursor, copied, total, attempts, failure, not_before, started_at, updated_at
            FROM cell_retirements ORDER BY started_at, id""".query[CellRetirement].run()

  override def claimDue(now: Instant, limit: Int, lease: Duration): Task[Vector[CellRetirement]] =
    xa.transactMeasured("claim-cell-retirements"):
      val until = now.plus(lease)
      // `FOR UPDATE SKIP LOCKED`: two instances do not take the same retirement; the lease keeps the others off it afterwards
      sql"""UPDATE cell_retirements SET not_before = $until
            WHERE id IN (SELECT id FROM cell_retirements WHERE not_before <= $now ORDER BY not_before, id LIMIT $limit FOR UPDATE SKIP LOCKED)
            RETURNING id, cell_id, heir, state, cursor, copied, total, attempts, failure, not_before, started_at, updated_at"""
        .query[CellRetirement].run()

  override def advanced(
      id: UUID,
      previous: Option[String],
      cursor: Option[String],
      copiedMore: Long,
      now: Instant,
      notBefore: Instant,
  ): Task[Boolean] =
    xa.connectMeasured("advance-cell-retirement"):
      sql"""UPDATE cell_retirements
            SET cursor = $cursor, copied = copied + $copiedMore, attempts = 0, failure = NULL, state = ${RetirementState.Running},
                not_before = $notBefore, updated_at = $now
            WHERE id = $id AND cursor IS NOT DISTINCT FROM $previous""".update.run() > 0

  override def failed(
      id: UUID,
      attempts: Int,
      failure: String,
      state: RetirementState,
      now: Instant,
      notBefore: Instant,
      cursor: Option[String],
  ): Task[Boolean] =
    xa.connectMeasured("fail-cell-retirement"):
      sql"""UPDATE cell_retirements
            SET attempts = $attempts, failure = $failure, state = $state, not_before = $notBefore, updated_at = $now
            WHERE id = $id AND cursor IS NOT DISTINCT FROM $cursor""".update.run() > 0

  override def release(id: UUID, cursor: Option[String], now: Instant): Task[Boolean] =
    xa.connectMeasured("release-cell-retirement"):
      sql"""UPDATE cell_retirements SET not_before = $now WHERE id = $id AND cursor IS NOT DISTINCT FROM $cursor""".update.run() > 0

  override def totalKnown(id: UUID, total: Long, now: Instant): Task[Unit] =
    xa.connectMeasured("cell-retirement-total"):
      sql"UPDATE cell_retirements SET total = $total, updated_at = $now WHERE id = $id".update.run()
    .unit

  override def cancel(id: UUID): Task[Option[CellRetirement]] =
    xa.connectMeasured("cancel-cell-retirement"):
      sql"""DELETE FROM cell_retirements WHERE id = $id
            RETURNING id, cell_id, heir, state, cursor, copied, total, attempts, failure, not_before, started_at, updated_at"""
        .query[CellRetirement].run().headOption

object PostgresCellRetirementRepository:
  val live: ZLayer[TransactorZIO, Nothing, CellRetirementRepository] =
    ZLayer.fromFunction(PostgresCellRetirementRepository(_))
