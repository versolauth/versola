package versola

import java.sql.SQLException

/** What the SQLSTATE of a failure says, looked for through the whole chain of causes (Magnum wraps the driver's exception).
  * Kept here because central is its only user; auth and the shared module may take it over when they need it.
  */
object PostgresErrors:
  private val UniqueViolationSqlState = "23505"

  private val DeadlockSqlState = "40P01"

  def isUniqueViolation(t: Throwable): Boolean = hasSqlState(t, UniqueViolationSqlState)

  def isDeadlock(t: Throwable): Boolean = hasSqlState(t, DeadlockSqlState)

  private def hasSqlState(t: Throwable, state: String): Boolean = t match
    case sql: SQLException if sql.getSQLState == state => true
    case _ => Option(t.getCause).exists(hasSqlState(_, state))
