package versola.user.move

import com.augustnagro.magnum.magzio.TransactorZIO
import com.zaxxer.hikari.HikariDataSource
import versola.util.postgres.{PostgresHikariDataSource, PostgresSpec}
import zio.*

import java.io.PrintWriter
import java.lang.reflect.{InvocationHandler, InvocationTargetException, Method, Proxy}
import java.sql.{Connection, PreparedStatement, Statement}
import java.util.concurrent.atomic.AtomicInteger
import java.util.logging.Logger
import javax.sql.DataSource

/** Counts what a repository sends to the database, as the driver is asked for it: every `execute` of a statement is one round trip (a
  * statement that holds several, [[Pipeline]], is one, as it is one message), and every `commit` and `rollback` is one more. The `BEGIN` of
  * a transaction travels with its first statement and is not counted.
  *
  * The count is of the connections of the transactor of [[transactor]], in the process: read it only in a case that runs alone, which a
  * `DatabaseSpecBase` suite does (sequential). */
object RoundTrips:
  private val trips = AtomicInteger(0)

  /** `effect`, and how many round trips it made. */
  def counted[R, E, A](effect: ZIO[R, E, A]): ZIO[R, E, (Int, A)] =
    ZIO.succeed(trips.set(0)) *> effect.flatMap(result => ZIO.succeed((trips.get, result)))

  private val Executing = Set("execute", "executeQuery", "executeUpdate", "executeBatch", "executeLargeUpdate", "executeLargeBatch")

  private def proxy[A](iface: Class[A], target: A)(onCall: Method => Unit): A =
    Proxy
      .newProxyInstance(
        iface.getClassLoader,
        Array(iface),
        new InvocationHandler:
          override def invoke(self: Object, method: Method, args: Array[Object]): Object =
            onCall(method)
            try method.invoke(target, args*)
            catch case e: InvocationTargetException => throw e.getCause,
      )
      .asInstanceOf[A]

  private def countingStatement[S <: Statement](iface: Class[S], statement: S): S =
    proxy(iface, statement): method =>
      if Executing(method.getName) then trips.incrementAndGet()

  private def countingConnection(connection: Connection): Connection =
    Proxy
      .newProxyInstance(
        classOf[Connection].getClassLoader,
        Array(classOf[Connection]),
        new InvocationHandler:
          override def invoke(self: Object, method: Method, args: Array[Object]): Object =
            val result =
              try method.invoke(connection, args*)
              catch case e: InvocationTargetException => throw e.getCause
            method.getName match
              case "commit" | "rollback" if method.getParameterCount == 0 => trips.incrementAndGet()
              case _ =>
            result match
              case prepared: PreparedStatement => countingStatement(classOf[PreparedStatement], prepared)
              case plain: Statement => countingStatement(classOf[Statement], plain)
              case other => other,
      )
      .asInstanceOf[Connection]

  private class CountingDataSource(delegate: DataSource) extends DataSource:
    override def getConnection: Connection = countingConnection(delegate.getConnection)
    override def getConnection(username: String, password: String): Connection = countingConnection(delegate.getConnection(username, password))
    override def getLogWriter: PrintWriter = delegate.getLogWriter
    override def setLogWriter(out: PrintWriter): Unit = delegate.setLogWriter(out)
    override def setLoginTimeout(seconds: Int): Unit = delegate.setLoginTimeout(seconds)
    override def getLoginTimeout: Int = delegate.getLoginTimeout
    override def getParentLogger: Logger = delegate.getParentLogger
    override def unwrap[T](iface: Class[T]): T = delegate.unwrap(iface)
    override def isWrapperFor(iface: Class[?]): Boolean = delegate.isWrapperFor(iface)

  private def build: ZLayer[Any, Throwable, TransactorZIO] =
    val dataSource: ZLayer[Any, Throwable, DataSource] =
      PostgresSpec.config >>> (Scope.default >>> PostgresHikariDataSource.layer(
        serviceName = None,
        migrate = true,
        validateOnMigrate = false,
      )) >>> ZLayer.fromFunction((hikari: HikariDataSource) => CountingDataSource(hikari): DataSource)
    dataSource >>> TransactorZIO.layer

  /** The transactor whose connections are counted, one for the process and never closed (a test JVM ends). It is not the one a spec gets
    * from its `bootstrap`: ZIO runs the specs of a module with the bootstraps merged into one environment, in which one spec's `TransactorZIO`
    * is every spec's, so a spec that counts takes this one itself. */
  lazy val shared: TransactorZIO =
    Unsafe.unsafe: unsafe =>
      given Unsafe = unsafe
      Runtime.default.unsafe
        .run(Scope.make.flatMap(scope => scope.extend[Any](build.build)).map(_.get[TransactorZIO]))
        .getOrThrowFiberFailure()

  /** [[shared]], as a layer. */
  val transactor: ZLayer[Any, Throwable, TransactorZIO] = ZLayer.succeed(shared)
