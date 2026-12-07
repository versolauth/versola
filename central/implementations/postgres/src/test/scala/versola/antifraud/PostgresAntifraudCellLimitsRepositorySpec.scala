package versola.antifraud

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.antifraud.{AntifraudCellLimitsRepositorySpec, AntifraudCellOverride}
import versola.configuration.topology.PostgresTopologyRepository
import versola.util.postgres.PostgresSpec
import zio.*
import zio.test.*

object PostgresAntifraudCellLimitsRepositorySpec extends PostgresSpec, AntifraudCellLimitsRepositorySpec:

  import AntifraudCellLimitsRepositorySpec.*

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.service[TransactorZIO]
      yield AntifraudCellLimitsRepositorySpec.Env(repository = PostgresAntifraudCellLimitsRepository(xa), topology = PostgresTopologyRepository(xa))

  override def beforeEach(env: AntifraudCellLimitsRepositorySpec.Env) =
    for
      xa <- ZIO.service[TransactorZIO]
      _ <- xa.connect:
        sql"DELETE FROM antifraud_cell_limits".update.run()
        sql"DELETE FROM cell_handoff_keys WHERE cell_id LIKE 'cell-limits-spec-%'".update.run()
        sql"DELETE FROM cells WHERE id LIKE 'cell-limits-spec-%'".update.run()
        sql"DELETE FROM regions WHERE id LIKE 'cell-limits-spec-%'".update.run()
        sql"DELETE FROM partitions WHERE id LIKE 'cell-limits-spec-%'".update.run()
    yield ()

  override def implementationCases(env: AntifraudCellLimitsRepositorySpec.Env) =
    List(
      test("the storage refuses an override of a cell that is not registered (the service checks first, and this is what it relies on)") {
        for failed <- env.repository.put(first.id, ipOnly, "alice", at).exit
        yield assertTrue(failed.isFailure)
      },
      test("the cascade is the database's: deleting the cell row removes the override row") {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- registered(env, first)
          _ <- env.repository.put(first.id, ipOnly, "alice", at)
          _ <- xa.connect:
            sql"DELETE FROM cell_handoff_keys WHERE cell_id = ${first.id.toString}".update.run()
            sql"DELETE FROM cells WHERE id = ${first.id.toString}".update.run()
          rows <- xa.connect(sql"SELECT COUNT(*) FROM antifraud_cell_limits".query[Long].run().head)
        yield assertTrue(rows == 0L)
      },
    )
