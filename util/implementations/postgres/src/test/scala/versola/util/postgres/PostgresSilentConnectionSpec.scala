package versola.util.postgres

import com.zaxxer.hikari.HikariDataSource
import versola.util.Secret
import zio.*
import zio.test.*

import java.io.{InputStream, OutputStream}
import java.net.{InetAddress, ServerSocket, Socket}
import java.sql.SQLException
import java.util.concurrent.atomic.AtomicBoolean

/** A connection of the pool whose database went silent, against a real pool: the failure is in the network, so the database is reached
  * through a relay that can stop passing bytes while it keeps both connections open, which is what a path that drops packets looks like
  * from either end.
  */
object PostgresSilentConnectionSpec extends ZIOSpecDefault:

  private def relay: ZIO[Scope, Throwable, RelayHandle] =
    for
      address <- System.env("POSTGRES_HOST").someOrElse("localhost:5432")
      (host, port) = address.split(":", 2) match
        case Array(name, number) => (name, number.toInt)
        case _ => (address, 5432)
      handle <- ZIO.acquireRelease(ZIO.attemptBlocking {
        val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress)
        val handle = RelayHandle(server, host, port)
        handle.start()
        handle
      })(handle => ZIO.succeed(handle.close()))
    yield handle

  /** Passes bytes between a client and the database until `silent` is set; from then on it reads and drops them, and closes nothing. */
  private final class RelayHandle(server: ServerSocket, host: String, databasePort: Int):
    val silent = AtomicBoolean(false)
    @volatile private var sockets = List.empty[Socket]

    def port: Int = server.getLocalPort

    private def pump(from: InputStream, to: OutputStream): Unit =
      val thread = Thread: () =>
        val buffer = new Array[Byte](8192)
        try
          var read = from.read(buffer)
          while read >= 0 do
            if !silent.get then
              to.write(buffer, 0, read)
              to.flush()
            read = from.read(buffer)
        catch case _: Exception => ()
      thread.setDaemon(true)
      thread.start()

    def start(): Unit =
      val accepting = Thread: () =>
        try
          while true do
            val client = server.accept()
            val upstream = Socket(host, databasePort)
            sockets = client :: upstream :: sockets
            pump(client.getInputStream, upstream.getOutputStream)
            pump(upstream.getInputStream, client.getOutputStream)
        catch case _: Exception => ()
      accepting.setDaemon(true)
      accepting.start()

    def close(): Unit =
      server.close()
      sockets.foreach: socket =>
        try socket.close()
        catch case _: Exception => ()

  /** The pool as a service builds it ([[PostgresHikariDataSource.poolConfig]]), without the migrations a service's layer runs with it. */
  private def pool(port: Int, socketTimeout: Duration): ZIO[Scope, Throwable, HikariDataSource] =
    val config = PostgresConfig(
      url = s"jdbc:postgresql://127.0.0.1:$port/auth?sslmode=disable",
      notificationsUrl = None,
      sslRootCert = None,
      user = "dev",
      password = Secret.fromString("1234"),
      maximumPoolSize = 1,
      minimumIdle = 1,
      connectionTimeout = 30.seconds,
      maxLifetime = 30.minutes,
      leakDetectionThreshold = Duration.Zero,
      socketTimeout = Some(socketTimeout),
      poolMetricsInterval = None,
    )
    ZIO.acquireRelease(
      ZIO.attemptBlocking(HikariDataSource(PostgresHikariDataSource.poolConfig(
        postgres = config,
        serviceName = Some("silent-connection"),
        tracked = None,
      ))),
    )(dataSource => ZIO.succeed(dataSource.close()))

  private def show(dataSource: HikariDataSource, setting: String): Task[String] =
    ZIO.attemptBlocking:
      val connection = dataSource.getConnection()
      try
        val rows = connection.createStatement().executeQuery(s"SHOW $setting")
        rows.next()
        rows.getString(1)
      finally connection.close()

  def spec = suite("a pooled connection whose database went silent")(
    test("a statement that is never answered fails once the socket timeout has passed, and does not hold its caller") {
      for
        relay <- relay
        dataSource <- pool(relay.port, socketTimeout = 2.seconds)
        before <- show(dataSource, "server_version")
        _ <- ZIO.succeed(relay.silent.set(true))
        started <- Clock.nanoTime
        outcome <- show(dataSource, "server_version").either
        took <- Clock.nanoTime.map(now => Duration.fromNanos(now - started))
      yield assertTrue(before.nonEmpty, outcome.left.exists(_.isInstanceOf[SQLException]), took < 20.seconds)
    },
    test("a session of the pool is ended by the database when it sits idle inside a transaction") {
      for
        relay <- relay
        dataSource <- pool(relay.port, socketTimeout = 30.seconds)
        timeout <- show(dataSource, "idle_in_transaction_session_timeout")
      yield assertTrue(timeout == "1min")
    },
  ) @@ TestAspect.withLiveClock @@ TestAspect.sequential
