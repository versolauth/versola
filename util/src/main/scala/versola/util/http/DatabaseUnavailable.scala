package versola.util.http

import java.sql.{SQLException, SQLNonTransientConnectionException, SQLTransientConnectionException}
import scala.annotation.tailrec

/** Whether a failure says that the database could not be reached, as against a statement that failed: the pool gave no connection in
  * time, or a connection could not be made or was lost (SQLSTATE class 08), or the database said it is shutting down or starting
  * (57P01 to 57P03).
  *
  * A request that fails this way is answered `503` without `Retry-After` ([[Observability.errorResponse]]), not `500`: the process is
  * up and can serve nothing, which is what a balancer in front of it and an edge in front of a cell have to be told (an edge sets a cell
  * aside for such an answer, and not for a `500`, which is one request that went wrong).
  */
object DatabaseUnavailable:
  /** The error code of such a request. */
  val Code = "database_unavailable"

  private val Shutdown = Set("57P01", "57P02", "57P03")

  /** How far down the causes of a failure the reason is looked for: a library wraps the driver's exception once or twice. */
  private val Depth = 8

  def is(error: Throwable): Boolean = within(error, Depth)

  @tailrec
  private def within(error: Throwable, left: Int): Boolean =
    if error == null || left == 0 then false
    else if unreachable(error) then true
    else within(error.getCause, left - 1)

  private def unreachable(error: Throwable): Boolean =
    error match
      case _: SQLTransientConnectionException | _: SQLNonTransientConnectionException => true
      case sql: SQLException => Option(sql.getSQLState).exists(state => state.startsWith("08") || Shutdown.contains(state))
      case _ => false
