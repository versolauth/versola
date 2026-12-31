package versola.util.postgres

import com.zaxxer.hikari.HikariDataSource
import zio.*

/** Whether the pool can still give a working connection, as a background probe last found it.
  *
  * For a service that can serve nothing without its database, this is part of being ready (`VersolaApp.serving`): a process that
  * answers its probe while every request fails keeps receiving requests. The probe runs on its own schedule and the readiness
  * endpoint only reads what it found, so that a probe of the process never waits on the database.
  */
trait DatabaseHealth:
  def healthy: UIO[Boolean]

object DatabaseHealth:
  /** How often the pool is asked for a connection. */
  val Interval: Duration = 5.seconds

  /** How many probes in a row have to fail before the database is reported unreachable: one that failed alone is a connection that was
    * being replaced, or a pool that was busy for a moment. */
  val Failures: Int = 2

  /** How long the database is given to answer the check of a connection, in seconds. */
  private val ValidSeconds = 2

  /** One probe: a connection from the pool that answers. A failure to get one (the pool's `connection-timeout`) is a failed probe; see [[watching]] for one that is slow to fail. */
  private[postgres] def probe(dataSource: HikariDataSource): UIO[Boolean] =
    ZIO.attemptBlocking:
      val connection = dataSource.getConnection()
      try connection.isValid(ValidSeconds)
      finally connection.close()
    .orElseSucceed(false)

  /** `healthy` is true until `failures` probes in a row have failed, and true again after the first that succeeds.
    *
    * A probe that has not answered after `interval` is a failed one, and one more for every further `interval` it stays silent, so that the
    * answer does not wait for the pool's own `connection-timeout` (30 seconds in a configuration generated before it was lowered for `auth`):
    * a database that is gone is reported after `failures` intervals whatever that value is. No second probe is started while one is out. */
  private[postgres] def watching(probe: UIO[Boolean], interval: Duration, failures: Int): URIO[Scope, DatabaseHealth] =
    for
      failed <- Ref.make(0)
      note = (ok: Boolean) =>
        failed.modify(before => if ok then (before >= failures, 0) else (false, before + 1)).flatMap: recovered =>
          failed.get.flatMap: now =>
            ZIO.logInfo("the database answers again: the service is ready").when(recovered) *>
              ZIO.logError(s"the database did not answer $failures probes in a row: the service is not ready until it does")
                .when(!ok && now == failures)
                .unit
      // The probe blocks a thread and cannot be interrupted: it is left to end by itself when the service stops, and only the wait for it ends.
      answered = (out: Fiber[Nothing, Boolean]) =>
        out.join.timeout(interval).repeatUntilZIO:
          case Some(_) => ZIO.succeed(true)
          case None => note(false).as(false)
      _ <- probe.forkDaemon.flatMap(answered).flatMap(answer => note(answer.getOrElse(false)))
        .repeat(Schedule.spaced(interval)).delay(interval).forkScoped
    yield new DatabaseHealth:
      override def healthy: UIO[Boolean] = failed.get.map(_ < failures)

  val live: ZLayer[HikariDataSource, Nothing, DatabaseHealth] =
    ZLayer.scoped(ZIO.serviceWithZIO[HikariDataSource](dataSource => watching(probe(dataSource), Interval, Failures)))
