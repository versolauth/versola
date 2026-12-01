package versola.edge

import zio.*
import zio.http.*
import zio.test.*

import java.io.{BufferedReader, InputStreamReader}
import java.net.{ServerSocket, Socket, URLDecoder}
import java.nio.charset.StandardCharsets
import scala.util.Using

/** The path edge matches is the path the resource receives: a real zio-http server (the one edge's routes run on) reads a raw request
  * target, [[ProxyPath]] reads the segments the route hands over, and a real client writes the same path to a socket that records the
  * request line.
  */
object ProxyPathWireSpec extends ZIOSpecDefault:

  private val prefix = "/api/"

  /** An upstream that answers every request and keeps its request lines. */
  private def recordingUpstream: ZIO[Scope, Throwable, (Int, Ref[Vector[String]])] =
    for
      socket <- ZIO.acquireRelease(ZIO.attempt(ServerSocket(0)))(socket => ZIO.attempt(socket.close()).ignore)
      lines <- Ref.make(Vector.empty[String])
      // Each connection is served on its own fiber: the client's pool may open connections it never uses (empty, idle or reset), and
      // one of those must neither block the connection that carries the request nor end the accept loop. A connection without a
      // request records nothing, so the assertions below still see exactly the requests that were sent. A connection's failure is
      // only logged: a request that was not recorded and answered fails the test route, which `send` sees as a non-200.
      // The loop ends when the scope closes the server socket and `accept` throws.
      _ <- ZIO.attemptBlocking(socket.accept())
        .flatMap(connection =>
          ZIO.attemptBlocking(record(connection, lines))
            .catchAllCause(ZIO.logWarningCause("a connection to the recording upstream failed", _))
            .forkDaemon,
        )
        .forever.ignore.forkDaemon
    yield (socket.getLocalPort, lines)

  private def record(connection: Socket, lines: Ref[Vector[String]]): Unit =
    Using.resource(connection): connection =>
      connection.setSoTimeout(30000)
      val reader = BufferedReader(InputStreamReader(connection.getInputStream, StandardCharsets.ISO_8859_1))
      // EOF before any byte: the client closed a connection it did not use.
      Option(reader.readLine()).foreach: requestLine =>
        Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(lines.update(_ :+ requestLine)).getOrThrow())
        connection.getOutputStream.write(
          "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
        )

  private def send(port: Int, target: String): Task[Unit] =
    ZIO.attemptBlocking:
      Using.resource(Socket("localhost", port)): socket =>
        socket.setSoTimeout(30000)
        socket.getOutputStream.write(s"GET $target HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1))
        socket.getOutputStream.flush()
        val status = BufferedReader(InputStreamReader(socket.getInputStream, StandardCharsets.ISO_8859_1)).readLine()
        require(status == "HTTP/1.1 200 OK", s"Expected a response from the test route, got $status")

  /** What edge matched and the upstream request lines for one raw request target. */
  private def through(target: String): ZIO[Client & Server, Throwable, (Option[Vector[String]], Vector[String])] =
    ZIO.scoped:
      for
        (upstreamPort, lines) <- recordingUpstream
        client <- ZIO.service[Client]
        matched <- Ref.make(Option.empty[Vector[String]])
        backend = URL.decode(s"http://localhost:$upstreamPort/api").toOption.get
        routes = Routes(Method.GET / "resources" / string("id") / trailing -> handler { (_: String, rest: Path, _: Request) =>
          val segments = ProxyPath.segments(rest)
          matched.set(segments) *>
            ZIO.foreachDiscard(segments)(_ => ZIO.scoped(client.request(Request.get(backend.addPath(rest)))).orDie)
              .as(Response.ok)
        })
        edgePort <- Server.install(routes)
        _ <- send(edgePort, "/resources/users-api" + target)
        // the upstream is called inside the handler, before the answer to `send`
        sent <- lines.get
        segments <- matched.get
      yield (segments, sent)

  private def decoded(sent: String): Vector[String] =
    sent.stripPrefix(prefix).split('/').toVector.filter(_.nonEmpty).map(URLDecoder.decode(_, StandardCharsets.UTF_8))

  private val refused = List(
    "/users/..;/x",
    "/users/%252e%252e",
    "/users/a%2Fb",
    "/users/a%2fb",
    "/users/a%5Cb",
    "/users/a\\b",
    "/users/a%00b",
  )

  private val forwarded = List(
    "/users",
    "/users/user-1",
    "/users/a%20b",
    "/users/a/../b",
    "/users/a/%2e%2e/b",
    "/users/./a",
    "/users/a//b",
    "/users/a?x=1",
    // zio-http collapses a plain dot segment before the route: what is matched is then the collapsed path, and it is what is sent
    "/users/..",
    "/users/%2e%2e",
    "/users/%2E%2E",
  )

  private val forwardedTests = forwarded.map: target =>
    test(target) {
      through(target).map: (matched, sent) =>
        val received = sent.headOption.flatMap(_.split(' ').lift(1)).map(decoded)
        assertTrue(matched.isDefined, sent.size == 1, matched == received)
    }

  private val refusedTests = refused.map: target =>
    test(target) {
      through(target).map: (matched, sent) =>
        assertTrue(matched.isEmpty, sent.isEmpty)
    }

  def spec = suite("ProxyPath on the wire")(
    suite("a path edge matched is the path the resource received")(forwardedTests*),
    suite("a path the two could read differently is refused, and nothing is sent")(refusedTests*),
  ).provide(Client.default, Server.live, ZLayer.succeed(Server.Config.default.onAnyOpenPort)) @@ TestAspect.withLiveClock @@ TestAspect.sequential
