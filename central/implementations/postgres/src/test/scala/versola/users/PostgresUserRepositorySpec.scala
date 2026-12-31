package versola.users

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.{DbCodec, sql}
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.central.users.{OutboxEvent, UserDirectoryRecord, UserId, UserRepositorySpec}
import versola.util.SecureRandom
import versola.util.postgres.PostgresSpec
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.util.Try

object PostgresUserRepositorySpec extends PostgresSpec, UserRepositorySpec:

  private given DbCodec[Instant] = DbCodec.InstantCodec

  override lazy val environment =
    ZLayer:
      for
        xa <- ZIO.service[TransactorZIO]
        secureRandom <- SecureRandom.live.build.map(_.get[SecureRandom])
      yield UserRepositorySpec.Env(
        repository = PostgresUserRepository(xa, secureRandom),
        fixtures = new UserRepositorySpec.Fixtures:
          override def registerCells(cells: CellId*): Task[Unit] =
            xa.connect:
              sql"INSERT INTO partitions (id) VALUES ('user-spec-kz') ON CONFLICT DO NOTHING".update.run()
              sql"INSERT INTO regions (id, partition_id) VALUES ('user-spec-region', 'user-spec-kz') ON CONFLICT DO NOTHING".update.run()
              cells.foreach: cell =>
                sql"""INSERT INTO cells (id, region_id, internal_url, service_url, mtls_url, trusted_certificates, state, weight, public_keys)
                      VALUES (${cell: String}, 'user-spec-region', 'http://auth.internal:9003', 'http://auth.internal:9007', NULL, ARRAY[]::text[], 'closed', 0, '[]'::jsonb)
                      ON CONFLICT DO NOTHING""".update.run()
            .unit

          override def removeCells(cells: CellId*): Task[Unit] =
            xa.connect:
              // the cells, and the region and the partition made for them, so that no other suite finds them
              sql"DELETE FROM cells WHERE region_id = 'user-spec-region'".update.run()
              sql"DELETE FROM regions WHERE id = 'user-spec-region'".update.run()
              sql"DELETE FROM partitions WHERE id = 'user-spec-kz'".update.run()
            .unit

          override def deadRows: Task[Vector[(UUID, String, String)]] =
            xa.connect(sql"SELECT id, payload::text, error FROM user_outbox_dead ORDER BY id".query[(UUID, String, String)].run())

          override def failedAt(id: UUID, at: Instant): Task[Unit] =
            xa.connect(sql"UPDATE user_outbox_dead SET failed_at = $at WHERE id = $id".update.run()).unit,
      )

  override def beforeEach(env: UserRepositorySpec.Env) =
    ZIO.serviceWithZIO[TransactorZIO] { xa =>
      xa.connect(
        sql"TRUNCATE TABLE user_moves, user_directory, identifier_directory, user_outbox, user_outbox_dead".update.run(),
      )
    }.unit

  private def placedUser(env: UserRepositorySpec.Env, n: Int, cell: Option[CellId]) =
    val id = UserId(UUID.fromString(f"00000000-0000-0000-0001-$n%012d"))
    env.repository.create(
      user = UserDirectoryRecord(id, cell),
      identifiers = Nil,
      event = OutboxEvent.UpsertUser(userId = id, version = UUID.randomUUID(), email = None, phone = None, login = None),
      eventId = UUID.randomUUID(),
    ).as(id)

  private val estimatedCell = CellId("kz-est-1")
  private val otherEstimatedCell = CellId("kz-est-2")

  override def implementationCases(env: UserRepositorySpec.Env) =
    List(
      test(
        "estimateInCell is what the statistics of the last ANALYZE say of the cell, with the users of no cell when asked to, and none for a cell they do not name",
      ) {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- ZIO.foreachDiscard(1 to 3)(n => placedUser(env, n, Some(estimatedCell)))
          _ <- ZIO.foreachDiscard(4 to 5)(n => placedUser(env, n, Some(otherEstimatedCell)))
          _ <- ZIO.foreachDiscard(6 to 7)(n => placedUser(env, n, None))
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          cell <- env.repository.estimateInCell(estimatedCell, withUnplaced = false)
          withUnplaced <- env.repository.estimateInCell(estimatedCell, withUnplaced = true)
          other <- env.repository.estimateInCell(otherEstimatedCell, withUnplaced = false)
          unknown <- env.repository.estimateInCell(CellId("kz-est-none"), withUnplaced = false)
          unknownWithUnplaced <- env.repository.estimateInCell(CellId("kz-est-none"), withUnplaced = true)
        yield assertTrue(
          cell.contains(3L),
          withUnplaced.contains(5L),
          other.contains(2L),
          unknown.isEmpty,
          unknownWithUnplaced.contains(2L),
        )
      },
      test(
        "estimateInCell is as old as the statistics: users that left the cell after the last ANALYZE are still in it, which is why nothing decides on it",
      ) {
        for
          xa <- ZIO.service[TransactorZIO]
          ids <- ZIO.foreach((1 to 4).toList)(n => placedUser(env, n, Some(estimatedCell)))
          _ <- ZIO.foreachDiscard(5 to 6)(n => placedUser(env, n, Some(otherEstimatedCell)))
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          _ <- xa.connect(sql"UPDATE user_directory SET cell_id = ${otherEstimatedCell: String} WHERE user_id = ${ids.head}".update.run())
          stale <- env.repository.estimateInCell(estimatedCell, withUnplaced = false)
          exact <- env.repository.countInCellUpTo(estimatedCell, withUnplaced = false, cap = 100L)
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          fresh <- env.repository.estimateInCell(estimatedCell, withUnplaced = false)
        yield assertTrue(stale.contains(4L), exact == 3L, fresh.contains(3L))
      },
      test("estimateInCell has no number for a table whose statistics were never gathered") {
        for
          // `beforeEach` truncated the table, which leaves it as one that was never analysed
          _ <- ZIO.foreachDiscard(1 to 3)(n => placedUser(env, n, Some(estimatedCell)))
          estimate <- env.repository.estimateInCell(estimatedCell, withUnplaced = true)
        yield assertTrue(estimate.isEmpty)
      },
      test(
        "the events queued behind an event are due no earlier than it is: at the time of the one ahead when queued, and when it backs off or is deferred",
      ) {
        val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000002"))
        def upsert = OutboxEvent.UpsertUser(userId = user, version = UUID.randomUUID(), email = None, phone = None, login = None)
        def times(xa: TransactorZIO) =
          xa.connect(sql"SELECT next_attempt_at FROM user_outbox WHERE user_id = $user ORDER BY id".query[Instant].run())
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- env.repository.create(UserDirectoryRecord(user, None), Nil, upsert, UUID.randomUUID())
          _ <- env.repository.enqueueRoleUpdate(user, TenantId("tenant-a"), Set(RoleId("role-a")), Set.empty)
          head <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          // the head backs off for ten minutes: what is behind it is not due before then, so that no poll reads it
          _ <- env.repository.rescheduleEvent(head.head.id, Duration.fromSeconds(600))
          backedOff <- times(xa)
          // and one queued now is behind both
          _ <- env.repository.enqueueRoleUpdate(user, TenantId("tenant-a"), Set(RoleId("role-b")), Set.empty)
          queued <- times(xa)
          // deferred, and then delivered: the next is due at once
          _ <- env.repository.deleteEvent(head.head.id)
          afterDelete <- times(xa)
          now <- Clock.instant
          // "due at once" is by the database's clock, which wrote the time and may run a few milliseconds ahead of this machine's
          databaseNow <- xa.connect(sql"SELECT clock_timestamp()".query[Instant].run().head)
        yield assertTrue(
          backedOff.size == 2,
          backedOff(1).isAfter(now.plusSeconds(590)),
          queued.size == 3,
          queued(2).isAfter(now.plusSeconds(590)),
          afterDelete.size == 2,
          !afterDelete.head.isAfter(databaseNow),
        )
      } @@ TestAspect.withLiveClock,
      test("a deletion of a user that is chosen as the victim of a deadlock is made again, and the user is deleted") {
        val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000003"))
        val held = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- env.repository.create(
            user = UserDirectoryRecord(user, None),
            identifiers = Nil,
            event = OutboxEvent.UpsertUser(userId = user, version = UUID.randomUUID(), email = None, phone = None, login = None),
            eventId = UUID.randomUUID(),
          )
          _ <- xa.connect(sql"INSERT INTO identifier_directory (kind, mac, user_id) VALUES ('email', decode('01', 'hex'), $user)".update.run())
          // The locks of a claim of the user's address, in its order: the identifier's row, then the user's. The deletion takes them the other way round
          // (the user's row, then the identifier's by the cascade), so once it is seen waiting for the identifier and this transaction asks for the user's
          // row, the two wait for each other. The deletion waited first, so it is the one PostgreSQL ends (`40P01`) when its `deadlock_timeout` passes.
          // What happens next is not fixed: the deletion made again may take the user's row before this transaction is woken, and then either of the two
          // may be the one ended. So nothing is asserted of this transaction but that it saw the deletion wait.
          claiming <- xa.transact:
            sql"SELECT 1 FROM identifier_directory WHERE user_id = $user FOR UPDATE".query[Int].run()
            held.countDown()
            // the view of the other sessions is kept for the length of a transaction unless it is dropped: each look is a fresh one
            def waiting = sql"""SELECT COUNT(*) FROM (SELECT pg_stat_clear_snapshot()) fresh, pg_stat_activity
                                WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()
                                  AND query LIKE 'DELETE FROM user_directory WHERE user_id = %'""".query[Long].run().head
            var polls = 0
            while waiting == 0 && polls < 400 do
              Thread.sleep(25)
              polls += 1
            val seenWaiting = waiting > 0
            Try(sql"SELECT 1 FROM user_directory WHERE user_id = $user FOR UPDATE".query[Int].run())
            seenWaiting
          .fork
          _ <- ZIO.attemptBlocking(held.await(20, TimeUnit.SECONDS))
          deleted <- env.repository.delete(user).either
          seenWaiting <- claiming.join
          found <- env.repository.find(user)
          events <- env.repository.pendingEvents(user)
        yield assertTrue(
          // the deletion waited for a lock of a transaction that then waited for the deletion's: it was ended at least once, and succeeded all the same
          seenWaiting,
          deleted.isRight,
          found.isEmpty,
          events.count { case _: OutboxEvent.DeleteUser => true; case _ => false } == 1,
        )
      } @@ TestAspect.withLiveClock,
      test(
        "placeUnplaced waits for a deletion of the cell that has its row locked, and then places nobody: the cell is checked in the write itself",
      ) {
        val cell = CellId("kz-1")
        val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- env.fixtures.registerCells(cell)
          _ <- env.repository.create(
            user = UserDirectoryRecord(user, None),
            identifiers = Nil,
            event = OutboxEvent.UpsertUser(userId = user, version = UUID.randomUUID(), email = None, phone = None, login = None),
            eventId = UUID.randomUUID(),
          )
          // what `retireCell` does: the row of the cell is locked, and the cell is deleted a moment later
          deleting <- xa.transact:
            sql"SELECT 1 FROM cells WHERE id = ${cell: String} FOR UPDATE".query[Int].run()
            Thread.sleep(800)
            sql"DELETE FROM cells WHERE id = ${cell: String}".update.run()
          .fork
          _ <- Live.live(ZIO.sleep(250.millis))
          // without the lock of the row this statement would go ahead at once and place the user in a cell that is being deleted
          placed <- env.repository.placeUnplaced(cell, 10)
          _ <- deleting.join
          found <- env.repository.find(user)
          _ <- env.fixtures.removeCells(cell)
        yield assertTrue(placed == 0, found.flatMap(_.cellId).isEmpty)
      } @@ TestAspect.withLiveClock,
    )
