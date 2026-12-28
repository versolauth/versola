package versola.util.postgres

import com.augustnagro.magnum.*

import java.sql.PreparedStatement

/** One statement of a message that is sent to the database in a single round trip ([[Pipeline]]), with what is read from its result.
  *
  * A `Step[A]` is a description, not a call: nothing is sent until the steps are run together. The type says what the step gives back, and
  * the result of a run is asked for by the step itself, so that a result cannot be taken for another step's.
  */
sealed abstract class Step[A] private[postgres] (val frag: Frag):
  /** Reads this step's result from the statement positioned on it. */
  private[postgres] def read(statement: PreparedStatement, isResultSet: Boolean): A

object Step:
  /** A statement that writes: the number of rows it wrote. */
  def update(frag: Frag): Step[Int] =
    new Step[Int](frag):
      override private[postgres] def read(statement: PreparedStatement, isResultSet: Boolean): Int =
        if isResultSet then throw IllegalStateException("an update step returned rows") else statement.getUpdateCount

  /** A statement that reads: its rows. */
  def query[A](frag: Frag)(using codec: DbCodec[A]): Step[Vector[A]] =
    new Step[Vector[A]](frag):
      override private[postgres] def read(statement: PreparedStatement, isResultSet: Boolean): Vector[A] =
        if !isResultSet then throw IllegalStateException("a query step returned no rows")
        else
          val rows = statement.getResultSet
          try codec.read(rows)
          finally rows.close()

  /** A statement that is run for what it does (taking a lock, say), whatever it returns. */
  def run(frag: Frag): Step[Unit] =
    new Step[Unit](frag):
      override private[postgres] def read(statement: PreparedStatement, isResultSet: Boolean): Unit =
        if isResultSet then statement.getResultSet.close()

/** What a [[Pipeline.run]] read, by step. */
final class Results private[postgres] (values: Map[Step[?], Any]):
  def apply[A](step: Step[A]): A =
    values.getOrElse(step, throw IllegalStateException("the step was not run")).asInstanceOf[A]

/** Several statements in ONE round trip, in the order given, on the caller's connection and inside its transaction.
  *
  * The driver sends the statements of a prepared statement that holds several, separated by `;`, as one message, and the server runs them
  * one after the other, each taking its own snapshot when it starts (READ COMMITTED), so that a statement that follows a lock sees what was
  * committed while the lock was waited for. That is what makes this equal to running them one by one, and it is what a single statement
  * (a subquery next to the lock call) is not: its snapshot is taken before the lock is.
  *
  * A failing statement fails the whole call, and the results of the ones before it are lost with it; the transaction is then aborted.
  */
object Pipeline:
  /** The most parameters the driver takes in one prepared statement, counted over all the statements it holds and not for each. */
  private val MaxParameters = 65535

  /** The steps in messages, each within [[MaxParameters]], in the order given. A step that is over the limit alone is a message of its own,
    * which the driver refuses. */
  private def messages(steps: Seq[Step[?]]): List[List[Step[?]]] =
    val (done, last, _) = steps.foldLeft((List.empty[List[Step[?]]], List.empty[Step[?]], 0)):
      case ((done, current, count), step) =>
        val parameters = step.frag.params.size
        if current.nonEmpty && count + parameters > MaxParameters then (current.reverse :: done, List(step), parameters)
        else (done, step :: current, count + parameters)
    (if last.isEmpty then done else last.reverse :: done).reverse

  /** One round trip for the steps, and one more for each time their parameters together pass what one message may carry (65535): the steps
    * of a call that names thousands of ids are still run in order, in as few messages as hold them. */
  def run(steps: Seq[Step[?]])(using con: DbCon): Results =
    Results(messages(steps).flatMap(send).toMap)

  private def send(steps: List[Step[?]])(using con: DbCon): List[(Step[?], Any)] =
    val sqlText = steps.map(_.frag.sqlString).mkString(";\n")
    val statement = con.connection.prepareStatement(sqlText)
    try
      var position = 1
      steps.foreach: step =>
        position = step.frag.writer.write(statement, position)
      var isResultSet = statement.execute()
      val values = List.newBuilder[(Step[?], Any)]
      steps.zipWithIndex.foreach: (step, index) =>
        values += (step -> step.read(statement, isResultSet))
        if index < steps.size - 1 then isResultSet = statement.getMoreResults()
      values.result()
    finally statement.close()
