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

/** [[CellRebalanceRepositorySpec]] on Postgres, and what only this storage has: the plan of the statement that ends a rebalance. */
object PostgresCellRebalanceRepositorySpec extends PostgresSpec, CellRebalanceRepositorySpec, PostgresUserMoveStand:

  override def implementationCases(env: UserMoveRepositorySpec.Env) =
    List(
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
    )
