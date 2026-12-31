package versola.configuration.topology

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.topology.{CellHandoffKey, CellState, RetireResult, TopologyRepositorySpec}
import versola.configuration.edges.PostgresEdgeRepository
import versola.util.postgres.{NotificationEvent, PostgresNotificationListener, PostgresSpec, RoundTrips}
import zio.*
import zio.test.*

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.{CountDownLatch, TimeUnit}

object PostgresTopologyRepositorySpec extends PostgresSpec, TopologyRepositorySpec:

  override lazy val environment =
    ZLayer:
      for xa <- ZIO.service[TransactorZIO]
      yield TopologyRepositorySpec.Env(repository = PostgresTopologyRepository(xa), edges = PostgresEdgeRepository(xa))

  /** The rows the cases write: the specs of other repositories count the cells that are there, so none is left behind. A failure of the cleanup
    * is a failure of the run, not something to ignore: it would leave rows that break the specs after this one. */
  private val removeRows =
    ZIO
      .serviceWithZIO[TransactorZIO](_.connect:
        sql"DELETE FROM cell_handoff_keys WHERE cell_id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM cells WHERE id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM retired_cells WHERE cell_id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM edges WHERE id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM regions WHERE id LIKE 'topology-spec-%'".update.run()
        sql"DELETE FROM partitions WHERE id LIKE 'topology-spec-%'".update.run())
      .unit

  override def beforeEach(env: TopologyRepositorySpec.Env) = removeRows

  override def implementationCases(env: TopologyRepositorySpec.Env) =
    cases(env).map(_ @@ TestAspect.after(removeRows.orDie))

  private def cases(env: TopologyRepositorySpec.Env) =
    List(
      test("the topology is read in one message, its five tables from one snapshot, and the commit") {
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          counted <- RoundTrips.counted(PostgresTopologyRepository(RoundTrips.shared).getTopology)
          plain <- env.repository.getTopology
        yield assertTrue(counted == (2, plain), plain.regions.exists(_.id == almaty.id))
      },
      test("the writes of a cell are counted in round trips: the lock and what is read under it travel together, then the writes, and the commit") {
        val counting = PostgresTopologyRepository(RoundTrips.shared)
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          made <- RoundTrips.counted(counting.createCell(cell, handoffKey(cell.id, "key-first")))
          added <- RoundTrips.counted(counting.addHandoffKey(handoffKey(cell.id, "key-pending", created.plusSeconds(900)), _ => true))
          replaced <- RoundTrips.counted(counting.replaceHandoffKeys(handoffKey(cell.id, "key-replacing", created.plusSeconds(1800))))
          deleted <- RoundTrips.counted(counting.deleteHandoffKeys(Vector("key-replacing", "key-none")))
          updated <- RoundTrips.counted(counting.updateCell(cell.copy(state = CellState.Closed)))
          retired <- RoundTrips.counted(
            counting.retireCell(id = cell.id, heir = None, retirement = None, lost = false, unplacedHere = false, now = created),
          )
        yield assertTrue(
          // the keys' lock with the other cells; the insert with the count of retirements; the key; the commit
          made._1 == 4,
          // the bound, the lock and the keys; the insert; the commit
          added._1 == 3,
          // the bound and the lock; the delete with the insert; the commit
          replaced._1 == 3,
          // one statement for all the ids; the commit
          deleted._1 == 2,
          // the keys' lock with the other cells; the bound, the row's lock and the count; the update; the commit
          updated._1 == 4,
          // the bound, the lock and every read; the five writes; the commit
          retired._1 == 3,
          retired._2 == RetireResult.Retired,
        )
      },
      test("two instances that both found a cell due add one key between them: the one that waited for the lock asks again, and finds the other's") {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first", created))
          // The attempt that gets the lock reads the keys and gives its answer to `due` while it holds it, and does not return from it until the other attempt is
          // waiting for that lock (the database says so: the lock is a statement of a message that holds the bound on the wait and the read of the keys too), so the other cannot have read the keys before this one's key is there. The wait is bounded, and so
          // is the lock timeout of the other attempt: nothing here hangs.
          first = AtomicBoolean(true)
          otherIsWaiting = CountDownLatch(1)
          due = (keys: Vector[CellHandoffKey]) =>
            if first.getAndSet(false) then otherIsWaiting.await(10, TimeUnit.SECONDS)
            keys.size == 1
          waiting = xa.connect:
            sql"SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%SELECT id FROM cells WHERE id = % FOR UPDATE%'"
              .query[Int].run().head
          release = waiting.repeat(Schedule.recurUntil[Int](_ > 0) && Schedule.spaced(20.millis)).timeout(10.seconds) *>
            ZIO.succeed(otherIsWaiting.countDown())
          releaser <- release.fork
          results <- env.repository.addHandoffKey(handoffKey(cell.id, "key-a", created.plusSeconds(900)), due)
            .zipPar(env.repository.addHandoffKey(handoffKey(cell.id, "key-b", created.plusSeconds(901)), due))
          _ <- releaser.join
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
          released = CountDownLatch(1)
          // another transaction holds the cell's row until the attempt below has given up, which is after the lock timeout (the wait for the release is
          // only a bound, so a failed test does not leave the lock held)
          holder <- xa.transact {
            sql"SELECT id FROM cells WHERE id = ${cell.id.toString} FOR UPDATE".query[String].run()
            holding.countDown()
            released.await(30, TimeUnit.SECONDS)
          }.fork
          _ <- ZIO.attemptBlocking(holding.await())
          // gives up at the lock timeout, with the lock still held
          refused <- env.repository.addHandoffKey(handoffKey(cell.id, "key-waiting", created.plusSeconds(900)), _ => true).either
            .ensuring(ZIO.succeed(released.countDown()))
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
        ))
      } @@ TestAspect.withLiveClock,
      test(
        "a change of a partition, a region, a retired cell or the region of an edge is announced as a change of the cells: the cells sync of the edges is answered from what is reloaded",
      ) {
        (for
          xa <- ZIO.service[TransactorZIO]
          listener <- PostgresNotificationListener.make(List("cell_change")).provideSome[Scope](PostgresSpec.config)
          events <- Queue.unbounded[NotificationEvent]
          _ <- listener.notifications.runForeach(events.offer(_).unit).fork
          _ <- events.take
          // what an earlier statement announced is not what the next one is credited with
          announced = (action: Task[Any]) =>
            ZIO.sleep(300.millis) *> events.takeAll *> action *>
              events.take.timeoutFail(RuntimeException("no notification"))(5.seconds).map:
                case NotificationEvent.Received(notification) => (notification.getName, notification.getParameter)
                case other => (other.toString, "")
          partition <- announced(env.repository.createPartition(kz))
          region <- announced(env.repository.createRegion(almaty))
          site = EdgeId("topology-spec-site")
          _ <- edge(env, site)
          regionOfEdge <- announced(env.repository.setEdgeRegion(site, Some(almaty.id)))
          retired <-
            announced(xa.connect(
              sql"INSERT INTO retired_cells (cell_id, heir, retired_at, release_ordered_at) VALUES ('topology-spec-gone', NULL, now(), NULL)".update.run(),
            ))
        yield assertTrue(List(partition, region, regionOfEdge, retired) == List.fill(4)(("cell_change", ""))))
      } @@ TestAspect.withLiveClock,
    )
