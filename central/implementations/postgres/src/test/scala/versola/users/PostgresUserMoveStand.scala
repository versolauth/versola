package versola.users

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.central.configuration.topology.CellId
import versola.central.users.{
  CellRebalance,
  CellRebalanceRepositorySpec,
  MovePhase,
  OutboxEvent,
  RebalanceStart,
  RebalanceState,
  UserDirectoryRecord,
  UserId,
  UserMoveRepository,
  UserMoveRepositorySpec,
}
import versola.util.postgres.PostgresSpec
import versola.util.{DatabaseSpecBase, SecureRandom}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID
import java.util.concurrent.{CountDownLatch, TimeUnit}

/** The stand of the specs of central's moves on Postgres ([[PostgresUserMoveRepositorySpec]], [[PostgresCellRebalanceRepositorySpec]]): the
  * repositories on one transactor, the rows a repository cannot write, and the tables emptied before every case. */
trait PostgresUserMoveStand extends DatabaseSpecBase[UserMoveRepositorySpec.Env]:
  self: PostgresSpec =>

  protected val bounds = UserMoveRepository.CandidateBounds(batch = 5, rounds = 4)

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
        secureRandom <- SecureRandom.live.build.map(_.get[SecureRandom])
      yield UserMoveRepositorySpec.Env(
        moves = PostgresUserMoveRepository(xa, bounds),
        users = PostgresUserRepository(xa, secureRandom),
        rebalances = PostgresCellRebalanceRepository(xa),
        fixtures = new UserMoveRepositorySpec.Fixtures:
          override def claimWrittenAt(user: UserId, at: Instant): Task[Unit] =
            xa.connect(sql"UPDATE user_directory SET created_at = $at WHERE user_id = $user".update.run()).unit

          override def registerCells(cells: CellId*): Task[Unit] =
            xa.connect:
              sql"INSERT INTO partitions (id) VALUES ('move-spec-kz') ON CONFLICT DO NOTHING".update.run()
              sql"INSERT INTO regions (id, partition_id) VALUES ('move-spec-region', 'move-spec-kz') ON CONFLICT DO NOTHING".update.run()
              cells.foreach: cell =>
                sql"""INSERT INTO cells (id, region_id, internal_url, service_url, mtls_url, trusted_certificates, state, weight, public_keys)
                      VALUES (${cell: String}, 'move-spec-region', 'http://auth.internal:9003', 'http://auth.internal:9007', NULL, ARRAY[]::text[], 'closed', 0, '[]'::jsonb)
                      ON CONFLICT DO NOTHING""".update.run()
            .unit

          override def removeCells(cells: CellId*): Task[Unit] =
            xa.connect:
              // what names the cells goes first: a row that does, left behind, would keep the cells (and every other suite counts the cells)
              sql"TRUNCATE TABLE user_moves, user_former_cells, cell_rebalances, user_directory, identifier_directory, user_outbox, user_outbox_dead".update.run()
              sql"DELETE FROM cell_retirements WHERE cell_id IN (SELECT id FROM cells WHERE region_id = 'move-spec-region')".update.run()
              sql"DELETE FROM cells WHERE region_id = 'move-spec-region'".update.run()
              sql"DELETE FROM regions WHERE id = 'move-spec-region'".update.run()
              sql"DELETE FROM partitions WHERE id = 'move-spec-kz'".update.run()
              sql"DELETE FROM retired_cells WHERE cell_id = 'move-spec-lost'".update.run()
            .unit

          override def deleted(cell: CellId): Task[Unit] =
            xa.connect:
              sql"INSERT INTO retired_cells (cell_id, heir, retired_at, release_ordered_at) VALUES (${cell: String}, NULL, now(), NULL)".update.run()
            .unit

          override def releaseOrdered(cell: CellId): Task[Unit] =
            xa.connect:
              sql"UPDATE retired_cells SET release_ordered_at = now() WHERE cell_id = ${cell: String}".update.run()
            .unit

          override def retiring(cell: CellId): Task[Unit] =
            xa.connect:
              sql"""INSERT INTO cell_retirements (id, cell_id, heir, state, cursor, copied, total, attempts, failure, not_before, started_at, updated_at)
                    VALUES (gen_random_uuid(), ${cell: String}, 'move-spec-heir', 'running', NULL, 0, NULL, 0, NULL, now(), now(), now())""".update.run()
            .unit
        ,
        bounds = bounds,
      )

  override def beforeEach(env: UserMoveRepositorySpec.Env) =
    ZIO.serviceWithZIO[TransactorZIO] { xa =>
      xa.connect(
        sql"TRUNCATE TABLE user_moves, user_former_cells, cell_rebalances, cell_retirements, user_directory, identifier_directory, user_outbox, user_outbox_dead".update.run(),
      )
    }.unit
