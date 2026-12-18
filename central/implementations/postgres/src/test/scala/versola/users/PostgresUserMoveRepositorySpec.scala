package versola.users

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.central.configuration.topology.CellId
import versola.central.users.{
  CellRebalance,
  MovePhase,
  OutboxEvent,
  RebalanceStart,
  RebalanceState,
  UserDirectoryRecord,
  UserId,
  UserMoveRepository,
  UserMoveRepositorySpec,
}
import versola.util.SecureRandom
import versola.util.postgres.PostgresSpec
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID
import java.util.concurrent.{CountDownLatch, TimeUnit}

object PostgresUserMoveRepositorySpec extends PostgresSpec, UserMoveRepositorySpec:

  private val bounds = UserMoveRepository.CandidateBounds(batch = 5, rounds = 4)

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
                sql"""INSERT INTO cells (id, region_id, internal_url, mtls_url, trusted_certificates, state, weight, public_keys)
                      VALUES (${cell: String}, 'move-spec-region', 'http://auth.internal:9003', NULL, ARRAY[]::text[], 'closed', 0, '[]'::jsonb)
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

  override def implementationCases(env: UserMoveRepositorySpec.Env) =
    List(
      test("the record of the cell the user left is written in the transaction of the flip: when it cannot be written, the flip does not happen") {
        val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
        val moveId = UUID.fromString("00000000-0000-7000-8000-0000000000e1")
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- env.users.create(
            user = UserDirectoryRecord(user, Some(CellId("kz-1"))),
            identifiers = Nil,
            event = OutboxEvent.UpsertUser(userId = user, version = UUID.randomUUID(), email = None, phone = None, login = None),
            eventId = UUID.randomUUID(),
          )
          _ <- xa.connect:
            sql"""INSERT INTO user_moves (user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, move_id)
                  VALUES ($user, 'kz-1', 'kz-2', 'arrived', now(), now(), 0, NULL, 'admin', now(), $moveId)""".update.run()
          // a table that refuses every row, as one that is full or locked would
          _ <- xa.connect(sql"ALTER TABLE user_former_cells ADD CONSTRAINT refuse_every_row CHECK (false)".update.run())
          flip <- env.moves.flip(userId = user, moveId = moveId, now = Instant.now(), notBefore = Instant.now()).either
          _ <- xa.connect(sql"ALTER TABLE user_former_cells DROP CONSTRAINT refuse_every_row".update.run())
          directory <- env.users.find(user)
          found <- env.moves.find(user)
        yield assertTrue(
          flip.isLeft,
          directory.contains(UserDirectoryRecord(user, Some(CellId("kz-1")))),
          found.map(_.phase).contains(MovePhase.Arrived),
        )
      },
      test(
        "the read of the departures of a cell is the newest rows of the (cell_id, left_at) index, at most cap + 1 of them, with no sort of the table",
      ) {
        for
          xa <- ZIO.service[TransactorZIO]
          // a drain left a row per moved user: twenty thousand, in a few cells
          _ <- xa.connect:
            sql"""INSERT INTO user_former_cells (user_id, cell_id, left_at)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, 'kz-' || (n % 3), now() - (n || ' seconds')::interval
                  FROM generate_series(1, 20000) AS n""".update.run()
          _ <- xa.connect(sql"ANALYZE user_former_cells".update.run())
          lines <- xa.connect:
            sql"""EXPLAIN SELECT user_id, left_at FROM user_former_cells
                  WHERE cell_id = 'kz-1' AND left_at >= now() - interval '7 days' ORDER BY left_at DESC LIMIT 10001""".query[String].run()
          text = lines.mkString("\n")
        yield assertTrue(text.contains("user_former_cells_cell_idx"), !text.contains("Sort"), !text.contains("Seq Scan on user_former_cells"))
      },
      test("the queue query of the processor reads the first rows of the partial index of the unfinished moves, with no sort") {
        for
          xa <- ZIO.service[TransactorZIO]
          // a few thousand moves, most of them finished as after a drain, the rest due at different times
          _ <- xa.connect:
            sql"""INSERT INTO user_moves (user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, move_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, 'kz-1', 'kz-2',
                         CASE WHEN n % 20 = 0 THEN 'leaving' ELSE 'done' END, now(), now(), 0, NULL, 'drain',
                         now() - (n || ' seconds')::interval, ('00000000-0000-7000-9000-' || lpad(n::text, 12, '0'))::uuid
                  FROM generate_series(1, 5000) AS n""".update.run()
          _ <- xa.connect(sql"ANALYZE user_moves".update.run())
          lines <- xa.connect:
            sql"""EXPLAIN UPDATE user_moves SET not_before = now() + interval '60 seconds'
                  WHERE user_id IN (
                    SELECT user_id FROM user_moves
                    WHERE phase NOT IN ('done', 'failed') AND not_before <= now()
                    ORDER BY not_before, started_at, user_id
                    LIMIT 16
                    FOR UPDATE SKIP LOCKED
                  )""".query[String].run()
          text = lines.mkString("\n")
        yield assertTrue(
          // asserted on the text of the plan: the partial index is the one used, and there is no Sort node (and no scan of the table's rows in its order)
          text.contains("user_moves_due_idx"),
          !text.contains("Sort"),
          !text.contains("Seq Scan on user_moves"),
        )
      },
      test("the drain's pick of a user of a cell reads the first entries of the (cell, user) index of the directory, with no sort") {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- xa.connect:
            sql"""INSERT INTO user_directory (user_id, cell_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, 'kz-' || (n % 10)
                  FROM generate_series(1, 6000) AS n""".update.run()
          // some of them moved before, as after earlier drains
          _ <- xa.connect:
            sql"""INSERT INTO user_moves (user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, move_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, 'kz-1', 'kz-2', 'done', now(), now(), 0, NULL, 'drain', now(),
                         ('00000000-0000-7000-9000-' || lpad(n::text, 12, '0'))::uuid
                  FROM generate_series(1, 6000, 7) AS n""".update.run()
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          _ <- xa.connect(sql"ANALYZE user_moves".update.run())
          drain <- xa.connect:
            sql"""EXPLAIN SELECT d.user_id FROM user_directory d LEFT JOIN user_moves m ON m.user_id = d.user_id
                  WHERE d.cell_id = 'kz-1'
                    AND (m.user_id IS NULL OR m.phase = 'done' OR (m.phase = 'failed' AND m.updated_at <= now()))
                  ORDER BY d.user_id LIMIT 1""".query[String].run()
          rebalance <- xa.connect:
            sql"""EXPLAIN SELECT d.user_id FROM user_directory d LEFT JOIN user_moves m ON m.user_id = d.user_id
                  WHERE d.cell_id = 'kz-1' AND (d.cell_id, d.user_id) >= ('kz-1', '00000000-0000-7000-8000-000000003000'::uuid)
                    AND (m.user_id IS NULL OR m.phase = 'done' OR (m.phase = 'failed' AND m.updated_at <= now()))
                  ORDER BY d.user_id LIMIT 1""".query[String].run()
          range <- xa.connect:
            sql"""EXPLAIN SELECT user_id FROM user_directory WHERE cell_id >= 'kz-1' AND cell_id <= 'kz-1'
                  ORDER BY cell_id DESC, user_id DESC LIMIT 1""".query[String].run()
          texts = List(drain, rebalance, range).map(_.mkString("\n"))
        yield assertTrue(
          texts.forall(_.contains("user_directory_cell_idx")),
          texts.forall(!_.contains("Sort")),
          texts.forall(!_.contains("Seq Scan on user_directory")),
        )
      },
      test(
        "the ends of a cell's ids are read from the (cell, user) index even when the cell is most of the table and the newest ids are another cell's",
      ) {
        for
          xa <- ZIO.service[TransactorZIO]
          // the old cell holds four fifths of the table, and every user that registered after them went to another cell: the shape in which a walk of the
          // primary key backwards looks cheap (a row of the cell in every other) and reads every newer row
          _ <- xa.connect:
            sql"""INSERT INTO user_directory (user_id, cell_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, CASE WHEN n <= 40000 THEN 'kz-1' ELSE 'kz-2' END
                  FROM generate_series(1, 50000) AS n""".update.run()
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          before <- xa.connect:
            sql"""EXPLAIN SELECT user_id FROM user_directory WHERE cell_id = 'kz-1' ORDER BY user_id DESC LIMIT 1""".query[String].run()
          smallest <- xa.connect:
            sql"""EXPLAIN SELECT user_id FROM user_directory WHERE cell_id >= 'kz-1' AND cell_id <= 'kz-1' ORDER BY cell_id, user_id LIMIT 1""".query[
              String,
            ].run()
          largest <- xa.connect:
            sql"""EXPLAIN SELECT user_id FROM user_directory WHERE cell_id >= 'kz-1' AND cell_id <= 'kz-1'
                  ORDER BY cell_id DESC, user_id DESC LIMIT 1""".query[String].run()
          range <- env.moves.userIdRange(CellId("kz-1"))
          texts = List(smallest, largest).map(_.mkString("\n"))
        yield assertTrue(
          // the shape is the one that matters: the statement this replaced walks the primary key
          before.mkString("\n").contains("user_directory_pkey"),
          texts.forall(_.contains("user_directory_cell_idx")),
          texts.forall(!_.contains("user_directory_pkey")),
          texts.forall(!_.contains("Seq Scan on user_directory")),
          range.map(_._2).contains(UserId(UUID.fromString("00000000-0000-7000-8000-000000040000"))),
        )
      },
      test(
        "the check that a cell holds a user, made when it is retired, reads the (cell, user) index even when the cell is the newer, larger part of the table",
      ) {
        for
          xa <- ZIO.service[TransactorZIO]
          // the cell is four fifths of the table and all its users are newer than the other cell's: ascending by the primary key would read the other's first
          _ <- xa.connect:
            sql"""INSERT INTO user_directory (user_id, cell_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, CASE WHEN n <= 10000 THEN 'kz-1' ELSE 'kz-2' END
                  FROM generate_series(1, 50000) AS n""".update.run()
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          before <- xa.connect:
            sql"""EXPLAIN SELECT user_id FROM user_directory WHERE cell_id = 'kz-2' ORDER BY user_id LIMIT 1""".query[String].run()
          held <- xa.connect:
            sql"""EXPLAIN SELECT 1 FROM (
                    (SELECT user_id FROM user_directory WHERE cell_id >= 'kz-2' AND cell_id <= 'kz-2' ORDER BY cell_id, user_id LIMIT 1)
                    UNION ALL
                    (SELECT user_id FROM user_directory WHERE cell_id IS NULL AND true ORDER BY user_id LIMIT 1)
                  ) held LIMIT 1""".query[String].run()
          text = held.mkString("\n")
        yield assertTrue(
          before.mkString("\n").contains("user_directory_pkey"),
          text.contains("user_directory_cell_idx"),
          !text.contains("user_directory_pkey"),
          !text.contains("Seq Scan on user_directory"),
        )
      },
      test("ending an exhausted rebalance reads only its own unfinished moves, by the partial index, and never the directory") {
        val rebalance = UUID.fromString("00000000-0000-7000-8000-0000000000f1")
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- xa.connect:
            sql"""INSERT INTO cell_rebalances (id, from_cell, to_cell, requested, started, state, created_at, updated_at)
                  VALUES ($rebalance, 'kz-1', 'kz-2', 5000, 5000, 'running', now(), now())""".update.run()
          // a rebalance that moved five thousand users: all done but a handful, as the end of a large one
          _ <- xa.connect:
            sql"""INSERT INTO user_moves (user_id, from_cell, to_cell, phase, started_at, updated_at, attempts, error, reason, not_before, move_id, rebalance_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, 'kz-1', 'kz-2',
                         CASE WHEN n % 1000 = 0 THEN 'leaving' ELSE 'done' END, now(), now(), 0, NULL, 'rebalance', now(),
                         ('00000000-0000-7000-9000-' || lpad(n::text, 12, '0'))::uuid, $rebalance
                  FROM generate_series(1, 5000) AS n""".update.run()
          _ <- xa.connect(sql"ANALYZE user_moves".update.run())
          lines <- xa.connect:
            sql"""EXPLAIN UPDATE cell_rebalances SET state = 'done', updated_at = now()
                  WHERE id = $rebalance AND state = 'running'
                    AND NOT EXISTS (SELECT 1 FROM user_moves WHERE rebalance_id = $rebalance AND phase NOT IN ('done', 'failed'))""".query[
              String,
            ].run()
          text = lines.mkString("\n")
        yield assertTrue(text.contains("user_moves_open_rebalance_idx"), !text.contains("user_directory"), !text.contains("Seq Scan on user_moves"))
      },
      test(
        "a batch of candidates is read from the (cell, user) index even past the last user of a cell that is most of the table, where the key's order reads every newer user",
      ) {
        for
          xa <- ZIO.service[TransactorZIO]
          // the shape of the ends of a cell's ids (above): the old cell is four fifths of the table and every later user is another cell's. A search that
          // begins at or past the last user of the old cell finds none of it on the primary key and reads every newer row to learn that
          _ <- xa.connect:
            sql"""INSERT INTO user_directory (user_id, cell_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, CASE WHEN n <= 40000 THEN 'kz-1' ELSE 'kz-2' END
                  FROM generate_series(1, 50000) AS n""".update.run()
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          before <- xa.connect:
            sql"""EXPLAIN SELECT user_id FROM user_directory
                  WHERE cell_id = 'kz-1' AND user_id >= '00000000-0000-7000-8000-000000040001'::uuid
                  ORDER BY user_id LIMIT 500""".query[String].run()
          plans <- ZIO.foreach(List("000000000001", "000000020000", "000000040001")): start =>
            val from = UUID.fromString(s"00000000-0000-7000-8000-$start")
            xa.connect:
              sql"""EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) SELECT user_id FROM user_directory
                    WHERE cell_id >= 'kz-1' AND cell_id <= 'kz-1' AND user_id >= $from AND (true OR user_id > $from)
                    ORDER BY cell_id, user_id LIMIT 500""".query[String].run().mkString("\n")
          // rows the scans went through, whatever they returned: none of them reads the ten thousand rows of the other cell
          read = plans.map(plan => "Rows Removed by Filter: (\\d+)".r.findAllMatchIn(plan).map(_.group(1).toLong).sum)
        yield assertTrue(
          // the shape is the one that matters: the statement this replaced walks the primary key
          before.mkString("\n").contains("user_directory_pkey"),
          plans.forall(_.contains("user_directory_cell_idx")),
          plans.forall(!_.contains("user_directory_pkey")),
          plans.forall(!_.contains("Seq Scan on user_directory")),
          read == List(0L, 0L, 0L),
        )
      },
      test("a search that finds nobody to move does not wait for the target cell's row: it is locked only when a move is about to be recorded") {
        val from = CellId("kz-1")
        val to = CellId("kz-2")
        val rebalance = UUID.fromString("00000000-0000-7000-8000-00000000a001")
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          now <- Clock.instant
          _ <- env.fixtures.registerCells(from, to)
          _ <- env.rebalances.create(
            CellRebalance(
              id = rebalance,
              fromCell = from,
              toCell = Some(to),
              requested = 5,
              started = 0,
              state = RebalanceState.Running,
              createdAt = now,
              updatedAt = now,
            ),
          )
          // what an update or a retirement of the target does: its row is locked until the transaction ends
          locking <- xa.transact:
            sql"SELECT 1 FROM cells WHERE id = ${to: String} FOR UPDATE".query[Int].run()
            held.countDown()
            release.await(20, TimeUnit.SECONDS)
          .fork
          _ <- ZIO.attemptBlocking(held.await(20, TimeUnit.SECONDS))
          // the cell has no user: the search reads it to its end and answers, with the target's row still locked by the other transaction
          start <- env.moves
            .startRebalanceMove(
              rebalanceId = rebalance,
              from = from,
              to = to,
              moveId = UUID.fromString("00000000-0000-7000-8000-00000000b001"),
              cap = 4,
              now = now,
              retryBefore = now,
              point = UserId(UUID(0L, 0L)),
            )
            .timeout(10.seconds)
          _ <- ZIO.succeed(release.countDown()) *> locking.join
          _ <- env.fixtures.removeCells(from, to)
        yield assertTrue(start.contains(RebalanceStart.Exhausted))
      } @@ TestAspect.withLiveClock,
      test(
        "a move is recorded under the lock of the target cell's row: it waits for a deletion of the target that holds the row, and then starts nothing",
      ) {
        val from = CellId("kz-1")
        val to = CellId("kz-2")
        val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
        val rebalance = UUID.fromString("00000000-0000-7000-8000-00000000a002")
        val held = CountDownLatch(1)
        for
          xa <- ZIO.service[TransactorZIO]
          now <- Clock.instant
          _ <- env.fixtures.registerCells(from, to)
          _ <- env.users.create(
            user = UserDirectoryRecord(user, Some(from)),
            identifiers = Nil,
            event = OutboxEvent.UpsertUser(userId = user, version = UUID.randomUUID(), email = None, phone = None, login = None),
            eventId = UUID.randomUUID(),
          )
          _ <- env.rebalances.create(
            CellRebalance(
              id = rebalance,
              fromCell = from,
              toCell = Some(to),
              requested = 5,
              started = 0,
              state = RebalanceState.Running,
              createdAt = now,
              updatedAt = now,
            ),
          )
          // the deletion of the target: its row is locked, and it is deleted once the start of the move is seen waiting for that lock
          deleting <- xa.transact:
            sql"SELECT 1 FROM cells WHERE id = ${to: String} FOR UPDATE".query[Int].run()
            held.countDown()
            // the view of the other sessions is kept for the length of a transaction unless it is dropped: each look is a fresh one
            def waiting = sql"""SELECT COUNT(*) FROM (SELECT pg_stat_clear_snapshot()) fresh, pg_stat_activity
                                WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()
                                  AND query LIKE 'SELECT id FROM cells WHERE id = % FOR SHARE'""".query[Long].run().head
            var polls = 0
            while waiting == 0 && polls < 400 do
              Thread.sleep(25)
              polls += 1
            val seenWaiting = waiting > 0
            sql"DELETE FROM cells WHERE id = ${to: String}".update.run()
            seenWaiting
          .fork
          _ <- ZIO.attemptBlocking(held.await(20, TimeUnit.SECONDS))
          start <- env.moves.startRebalanceMove(
            rebalanceId = rebalance,
            from = from,
            to = to,
            moveId = UUID.fromString("00000000-0000-7000-8000-00000000b002"),
            cap = 4,
            now = now,
            retryBefore = now,
            point = UserId(UUID(0L, 0L)),
          )
          seenWaiting <- deleting.join
          move <- env.moves.find(user)
          _ <- env.fixtures.removeCells(from, to)
        yield assertTrue(seenWaiting, start == RebalanceStart.NotStarted, move.isEmpty)
      } @@ TestAspect.withLiveClock,
      test("the release of a deleted cell's users finds them by the (cell, user) index, cell by cell, and never reads the whole directory") {
        for
          xa <- ZIO.service[TransactorZIO]
          _ <- xa.connect:
            sql"""INSERT INTO user_directory (user_id, cell_id)
                  SELECT ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, CASE WHEN n % 10 = 0 THEN 'move-spec-lost' ELSE 'kz-' || (n % 10) END
                  FROM generate_series(1, 6000) AS n""".update.run()
          _ <- xa.connect:
            sql"""INSERT INTO retired_cells (cell_id, heir, retired_at, release_ordered_at)
                  VALUES ('move-spec-lost', NULL, now(), now())""".update.run()
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          _ <- xa.connect(sql"ANALYZE retired_cells".update.run())
          plan = (limit: Int) =>
            xa.connect:
              sql"""EXPLAIN SELECT held.user_id FROM retired_cells r
                    CROSS JOIN LATERAL (
                      SELECT d.user_id FROM user_directory d WHERE d.cell_id = r.cell_id LIMIT $limit FOR UPDATE SKIP LOCKED
                    ) held
                    WHERE r.release_ordered_at IS NOT NULL
                    LIMIT $limit""".query[String].run().mkString("\n")
          held <- plan(500)
          // the cell is emptied, and its row stays: what every later pass reads
          released <- env.moves.releaseOrphans(1000)
          _ <- xa.connect(sql"ANALYZE user_directory".update.run())
          emptied <- plan(500)
        yield assertTrue(
          released == 600,
          List(held, emptied).forall(_.contains("user_directory_cell_idx")),
          List(held, emptied).forall(!_.contains("Seq Scan on user_directory")),
        )
      },
    )
