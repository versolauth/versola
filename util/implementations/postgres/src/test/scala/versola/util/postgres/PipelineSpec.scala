package versola.util.postgres

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import zio.ZIO
import zio.test.*

import java.sql.SQLException

/** [[Pipeline]] against a real Postgres: what the callers rely on is the driver's and the server's (the statements of one message run in
  * the order given, each with its own parameters and its own result), so it is held to here and not against a stub.
  *
  * Every case runs in one transaction with a table of its own that is dropped at the end of it.
  */
object PipelineSpec extends PostgresSpec:

  private def inTransaction[A](body: DbTx ?=> A) =
    ZIO.serviceWithZIO[TransactorZIO](_.transact {
      sql"CREATE TEMP TABLE pipeline_spec (id INT PRIMARY KEY, label TEXT NOT NULL) ON COMMIT DROP".update.run()
      body
    })

  private def insert(id: Int, label: String) = Step.update(sql"INSERT INTO pipeline_spec (id, label) VALUES ($id, $label)")

  private def labelOf(id: Int) = Step.query[String](sql"SELECT label FROM pipeline_spec WHERE id = $id")

  /** The SQLSTATE of the failure, or of what caused it. */
  private def sqlState(failure: Throwable): Option[String] =
    Iterator.iterate(Option(failure))(_.flatMap(cause => Option(cause.getCause))).takeWhile(_.nonEmpty).flatten.take(10).collectFirst {
      case sql: SQLException => sql.getSQLState
    }

  def spec = suite("Pipeline")(
    test("each step gets its own parameters and its own result, whatever the order the results are asked for in") {
      val first = insert(1, "one")
      val second = insert(2, "two")
      val readSecond = labelOf(2)
      val readFirst = labelOf(1)
      val both = Step.query[(Int, String)](sql"SELECT id, label FROM pipeline_spec WHERE id IN (${1}, ${2}) ORDER BY id")
      inTransaction {
        val results = Pipeline.run(List(first, second, readSecond, readFirst, both))
        (results(both), results(readFirst), results(readSecond), results(second), results(first))
      }.map: (rows, one, two, secondCount, firstCount) =>
        assertTrue(
          rows == Vector((1, "one"), (2, "two")),
          one == Vector("one"),
          two == Vector("two"),
          firstCount == 1,
          secondCount == 1,
        )
    },
    test("a statement sees what the statements before it in the message wrote") {
      val count = Step.query[Long](sql"SELECT COUNT(*) FROM pipeline_spec")
      val after = Step.query[Long](sql"SELECT COUNT(*) FROM pipeline_spec")
      inTransaction {
        val results = Pipeline.run(List(count, insert(1, "one"), insert(2, "two"), after))
        (results(count), results(after))
      }.map((before, later) => assertTrue(before == Vector(0L), later == Vector(2L)))
    },
    test("an update says how many rows it wrote, none included, and a query that finds nothing has no rows") {
      val all = Step.update(sql"UPDATE pipeline_spec SET label = ${"changed"}")
      val none = Step.update(sql"UPDATE pipeline_spec SET label = ${"other"} WHERE id = ${99}")
      val missing = labelOf(99)
      inTransaction {
        val results = Pipeline.run(List(insert(1, "one"), insert(2, "two"), all, none, missing, labelOf(1)))
        (results(all), results(none), results(missing))
      }.map((changed, untouched, rows) => assertTrue(changed == 2, untouched == 0, rows.isEmpty))
    },
    test("a step that is run for what it does is run, whether it returns rows or not") {
      val returning = Step.run(sql"SELECT pg_advisory_xact_lock(${4711}, ${1})")
      val silent = Step.run(sql"INSERT INTO pipeline_spec (id, label) VALUES (${1}, ${"one"})")
      val read = labelOf(1)
      inTransaction {
        val results = Pipeline.run(List(returning, silent, read))
        results(returning)
        results(silent)
        results(read)
      }.map(rows => assertTrue(rows == Vector("one")))
    },
    test("two steps of the same text are two statements, each with its result") {
      val once = insert(1, "one")
      val twice = Step.update(sql"UPDATE pipeline_spec SET label = label || ${"!"} WHERE id = ${1}")
      val again = Step.update(sql"UPDATE pipeline_spec SET label = label || ${"!"} WHERE id = ${1}")
      val read = labelOf(1)
      inTransaction {
        val results = Pipeline.run(List(once, twice, again, read))
        (results(twice), results(again), results(read))
      }.map((first, second, label) => assertTrue(first == 1, second == 1, label == Vector("one!!")))
    },
    test("steps whose parameters together pass the 65535 of one message are sent in as many as hold them, in order, each with its result") {
      def among(values: Range) =
        Step.query[Int](sql"SELECT id FROM pipeline_spec WHERE id IN (${Fragments.joined(values.map(value => sql"$value"), sql", ")})")
      val low = among(1 to 40000)
      val high = among(40001 to 80000)
      inTransaction {
        val results = Pipeline.run(List(insert(7, "low"), insert(79999, "high"), low, high))
        (results(low), results(high))
      }.map((first, second) => assertTrue(first == Vector(7), second == Vector(79999)))
    },
    test("the parameters of one message are at most 65535: steps that total exactly that are one message, and one parameter more is two") {
      // A message is one round trip, and the commit is one more.
      def withParameters(count: Int) =
        Step.query[Int](sql"SELECT 1 WHERE 0 IN (${Fragments.joined((1 to count).map(value => sql"$value"), sql", ")})")
      def trips(steps: Step[?]*) =
        RoundTrips.counted(RoundTrips.shared.transact { Pipeline.run(steps); () }).map(_._1)
      for
        whole <- trips(withParameters(65535))
        together <- trips(withParameters(65534), withParameters(1))
        split <- trips(withParameters(65534), withParameters(2))
      yield assertTrue(whole == 2, together == 2, split == 3)
    },
    test("a setting made by a step holds for the steps after it in the message: a statement timeout stops a later statement") {
      inTransaction {
        try
          Pipeline.run(List(Step.update(sql"SET LOCAL statement_timeout = '100ms'"), Step.run(sql"SELECT pg_sleep(5)")))
          None
        catch case failure: SQLException => sqlState(failure)
      }.map(state => assertTrue(state.contains("57014"))) // query_canceled
    },
    test("no steps are no statement, and the result of a step that was not run is not there") {
      val notRun = labelOf(1)
      inTransaction {
        val results = Pipeline.run(Nil)
        try
          results(notRun)
          "a result"
        catch case failure: IllegalStateException => failure.getMessage
      }.map(message => assertTrue(message == "the step was not run"))
    },
    test("a statement that fails fails the whole message, and the transaction with it") {
      val duplicate = insert(1, "again")
      inTransaction {
        val failed =
          try
            Pipeline.run(List(insert(1, "one"), duplicate, insert(2, "two")))
            None
          catch
            case failure: SQLException => Some(failure)
        // The transaction is aborted: nothing more is run in it, the write that succeeded before the failure included.
        val next =
          try
            sql"SELECT COUNT(*) FROM pipeline_spec".query[Long].run()
            None
          catch case failure: Exception => sqlState(failure)
        (failed.flatMap(sqlState), next)
      }.map: (failed, next) =>
        // unique_violation, then in_failed_sql_transaction
        assertTrue(failed.contains("23505"), next.contains("25P02"))
    },
    test("a step that is given a statement of the other kind is refused: rows from an update, none from a query") {
      val updateThatReads = Step.update(sql"SELECT ${1}")
      val queryThatWrites = Step.query[Int](sql"INSERT INTO pipeline_spec (id, label) VALUES (${1}, ${"one"})")
      def refused(step: Step[?]) =
        inTransaction {
          try
            Pipeline.run(List(step))
            "accepted"
          catch case failure: IllegalStateException => failure.getMessage
        }
      for
        reads <- refused(updateThatReads)
        writes <- refused(queryThatWrites)
      yield assertTrue(reads == "an update step returned rows", writes == "a query step returned no rows")
    },
  )
