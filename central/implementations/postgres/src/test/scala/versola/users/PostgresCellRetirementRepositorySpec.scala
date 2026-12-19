package versola.users

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.central.configuration.topology.RetireResult
import versola.central.users.CellRetirementRepositorySpec
import versola.central.users.RetirementStart
import versola.central.users.UserMoveRepository
import versola.configuration.topology.PostgresTopologyRepository
import versola.util.SecureRandom
import versola.util.postgres.PostgresSpec
import zio.*
import zio.test.*

import java.util.concurrent.{CountDownLatch, TimeUnit}

object PostgresCellRetirementRepositorySpec extends PostgresSpec, CellRetirementRepositorySpec:

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
        secureRandom <- SecureRandom.live.build.map(_.get[SecureRandom])
      yield CellRetirementRepositorySpec.Env(
        retirements = PostgresCellRetirementRepository(xa),
        topology = PostgresTopologyRepository(xa),
        users = PostgresUserRepository(xa, secureRandom),
        moves = PostgresUserMoveRepository(xa, UserMoveRepository.Candidates),
      )

  /** The rows the cases write. They are removed before each case and after the last one, which runs here: the specs of other repositories
    * count the cells that are there, so none is left behind, and a cleanup that fails fails the run. */
  private val removeRows =
    ZIO.serviceWithZIO[TransactorZIO] { xa =>
      xa.connect:
        sql"TRUNCATE TABLE cell_retirements, user_moves, user_directory, identifier_directory, user_outbox, user_outbox_dead".update.run()
        sql"DELETE FROM retired_cells WHERE cell_id LIKE 'retire-spec-%'".update.run()
        sql"DELETE FROM cell_handoff_keys WHERE cell_id LIKE 'retire-spec-%'".update.run()
        sql"DELETE FROM cells WHERE id LIKE 'retire-spec-%'".update.run()
        sql"DELETE FROM regions WHERE id LIKE 'retire-spec-%'".update.run()
        sql"DELETE FROM partitions WHERE id LIKE 'retire-spec-%'".update.run()
    }.unit

  override def beforeEach(env: CellRetirementRepositorySpec.Env) = removeRows

  private val Wait = 10.seconds

  /** A transaction that holds the row of the cell 2 locked, as a request that is deciding about it does, until it is released. */
  private def holdingRow(xa: TransactorZIO, entered: CountDownLatch, release: CountDownLatch) =
    xa.transact:
      sql"SELECT id FROM cells WHERE id = ${cellId(2).toString} FOR UPDATE".query[String].run()
      entered.countDown()
      release.await(Wait.toSeconds, TimeUnit.SECONDS)
      ()

  /** What only this storage promises: the rows of the two cells are locked, in the order of their ids, by the start of a retirement and by the
    * deletion of a cell, so that two requests that interleave are decided one after the other. */
  override def implementationCases(env: CellRetirementRepositorySpec.Env) =
    cases(env).map(_ @@ TestAspect.after(removeRows.orDie))

  private def cases(env: CellRetirementRepositorySpec.Env) =
    List(
      test("a retirement started while another request holds the heir's row waits, and of A to B and B to C started together only one is recorded") {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- cells(env, 1, 2, 3)
          holder <- holdingRow(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          // 1 to 2 and 2 to 3, both of which need the row of cell 2
          first <- env.retirements.create(retirement(1, from = 1, heir = 2)).fork
          second <- env.retirements.create(retirement(2, from = 2, heir = 3)).fork
          _ <- ZIO.sleep(500.millis)
          waiting <- first.poll.zip(second.poll).map((a, b) => a.isEmpty && b.isEmpty)
          none <- env.retirements.all
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          results <- first.join.zip(second.join)
          stored <- env.retirements.all
        yield assertTrue(
          waiting,
          none.isEmpty,
          // whichever got the row first is recorded; the other is refused for it
          results == (RetirementStart.Started, RetirementStart.CellIsHeir) || results == (RetirementStart.HeirRetiring, RetirementStart.Started),
          stored.size == 1,
        )
      } @@ TestAspect.withLiveClock,
      test(
        "the deletion of a cell and the start of a retirement of its heir, in flight together, leave no row that names a deleted cell as an heir",
      ) {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- cells(env, 1, 2, 3)
          holder <- holdingRow(xa, entered, release).fork
          _ <- ZIO.attemptBlocking(entered.await(Wait.toSeconds, TimeUnit.SECONDS))
          deleted <-
            env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = false, unplacedHere = false, now = t0).fork
          started <- env.retirements.create(retirement(1, from = 2, heir = 3)).fork
          _ <- ZIO.sleep(500.millis)
          waiting <- deleted.poll.zip(started.poll).map((a, b) => a.isEmpty && b.isEmpty)
          _ <- ZIO.succeed(release.countDown())
          _ <- holder.join
          results <- deleted.join.zip(started.join)
          stored <- env.topology.getCells
          retired <- env.topology.getRetiredCells.map(_.filter(_.cellId.startsWith("retire-spec-")))
          retirements <- env.retirements.all
        yield
          val ids = stored.map(_.id).toSet
          assertTrue(
            waiting,
            // either the cell 1 was deleted first and the retirement of 2 then recorded (2 is not its heir any more, the row names 2, which is there), or the
            // retirement of 2 was recorded first and the deletion of 1 into it was refused
            results == (RetireResult.Retired, RetirementStart.Started) || results == (RetireResult.HeirRetiring, RetirementStart.Started),
            retired.forall(row => row.heir.forall(ids.contains)),
            retirements.forall(row => ids.contains(row.cellId) && ids.contains(row.heir)),
          )
      } @@ TestAspect.withLiveClock,
    )
