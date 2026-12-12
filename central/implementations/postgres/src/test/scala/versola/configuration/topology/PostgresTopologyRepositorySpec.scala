package versola.configuration.topology

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.topology.{CellHandoffKey, TopologyRepositorySpec}
import versola.configuration.edges.PostgresEdgeRepository
import versola.util.postgres.{NotificationEvent, PostgresNotificationListener, PostgresSpec}
import zio.*
import zio.test.*

import java.util.concurrent.CountDownLatch

object PostgresTopologyRepositorySpec extends PostgresSpec, TopologyRepositorySpec:

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.service[TransactorZIO]
      yield TopologyRepositorySpec.Env(repository = PostgresTopologyRepository(xa), edges = PostgresEdgeRepository(xa))

  override def beforeEach(env: TopologyRepositorySpec.Env) =
    ZIO
      .serviceWithZIO[TransactorZIO](_.connect:
        sql"DELETE FROM cell_handoff_keys WHERE cell_id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM cells WHERE id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM edges WHERE id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM regions WHERE id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM partitions WHERE id LIKE 'topology-spec-%'".update.run())
      .unit

  override def implementationCases(env: TopologyRepositorySpec.Env) =
    List(
      test("two instances that both found a cell due add one key between them: the one that waited for the lock asks again, and finds the other's") {
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first", created))
          // the keys the cell has are read, and the answer given, while the lock is held: the other attempt is at the lock by then
          due = (keys: Vector[CellHandoffKey]) =>
            Thread.sleep(300)
            keys.size == 1
          results <- env.repository.addHandoffKey(handoffKey(cell.id, "key-a", created.plusSeconds(900)), due)
            .zipPar(env.repository.addHandoffKey(handoffKey(cell.id, "key-b", created.plusSeconds(901)), due))
          keys <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
        yield assertTrue(
          Set(results._1, results._2) == Set(true, false),
          keys.size == 2,
          keys.head.keyId == "key-first",
        )
      },
      test("a replica that has to wait for the lock of a cell longer than the lock timeout gives up with a failure and adds nothing") {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first", created))
          holding = CountDownLatch(1)
          // another transaction holds the cell's row for longer than the lock timeout
          holder <- xa.transact {
            sql"SELECT id FROM cells WHERE id = ${cell.id.toString} FOR UPDATE".query[String].run()
            holding.countDown()
            Thread.sleep(PostgresTopologyRepository.HandoffKeyLockTimeout.toMillis + 1500)
          }.fork
          _ <- ZIO.attemptBlocking(holding.await())
          // gives up at the lock timeout, which is shorter than the time the lock is held for
          refused <- env.repository.addHandoffKey(handoffKey(cell.id, "key-waiting", created.plusSeconds(900)), _ => true).either
          _ <- holder.join
          keys <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
        yield assertTrue(refused.isLeft, keys.map(_.keyId) == Vector("key-first"))
      },
      test("a key added, replaced or deleted is announced as a change of the cells, which is what makes every replica of central reload them") {
        (for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first", created))
          listener <- PostgresNotificationListener.make(List("cell_change")).provideSome[Scope](PostgresSpec.config)
          events <- Queue.unbounded[NotificationEvent]
          _ <- listener.notifications.runForeach(events.offer(_).unit).fork
          // the opening event of a connection, which is sent once the connection listens: what is written after it is announced to it
          opened <- events.take
          next = events.take.timeoutFail(RuntimeException("no notification"))(5.seconds)
          _ <- env.repository.addHandoffKey(handoffKey(cell.id, "key-second", created.plusSeconds(900)), _ => true)
          added <- next
          _ <- env.repository.replaceHandoffKeys(handoffKey(cell.id, "key-third", created.plusSeconds(1800)))
          replaced <- next
          _ <- env.repository.deleteHandoffKeys(Vector("key-third"))
          deleted <- next
        yield assertTrue(
          opened == NotificationEvent.Resubscribed,
          List(added, replaced, deleted).collect { case NotificationEvent.Received(notification) =>
            (notification.getName, notification.getParameter)
          } ==
            List.fill(3)(("cell_change", "")),
        )).ensuring(
          // the last case of the file: the specs of other repositories count the cells that are there, so none is left behind
          env.repository.deleteCell(cell.id).ignore,
        )
      } @@ TestAspect.withLiveClock,
    )
