package versola.loadgen.protocol

import zio.*
import zio.http.*
import zio.stream.ZStream
import zio.test.*

/** The single HTTP call site: its timeout has to bound the whole exchange, and its retry has to
  * stay inside the narrow case where repeating a request cannot do anything twice.
  */
object HttpExchangeSpec extends ZIOSpecDefault:

  private val requestTimeout: Duration = 500.millis

  /** One byte every two seconds after an immediate 200: the headers arrive at once, so only a
    * timeout that also covers reading the body notices that the response never finishes.
    */
  private val stalledBody: Body =
    Body.fromStreamChunked(ZStream.repeatZIO(ZIO.sleep(2.seconds).as(1.toByte)))

  private val routes: Routes[Any, Nothing] = Routes(
    Method.GET / "slow" -> handler(Response(Status.Ok, Headers.empty, stalledBody)),
    Method.GET / "fast" -> handler(Response.text("ok")),
  )

  private def exchange: ZIO[TestClient & Client, Nothing, HttpExchange] =
    for
      _ <- TestClient.addRoutes(routes)
      client <- ZIO.service[Client]
    yield HttpExchange(client, requestTimeout)

  def spec = suite("HttpExchange")(
    test("gives up on a response whose body stalls, within the timeout") {
      for
        http <- exchange
        started <- Clock.nanoTime
        outcome <- http.send(Request.get(URL.decode("http://sut.test/slow").toOption.get)).either
        elapsed <- Clock.nanoTime.map(end => Duration.fromNanos(end - started))
      yield assertTrue(
        outcome.left.exists(_.isInstanceOf[ProtocolError.Transport]),
        // Cut by the timeout, not by an earlier failure.
        elapsed >= requestTimeout,
        elapsed < 1500.millis,
      )
    },
    test("hands back a response whose body arrives promptly") {
      for
        http <- exchange
        received <- http.send(Request.get(URL.decode("http://sut.test/fast").toOption.get))
      yield assertTrue(received.status == Status.Ok, received.body == "ok")
    },
    test("an unrouted path comes back as a 404 response, not as a transport failure") {
      for
        http <- exchange
        outcome <- http.send(Request.get(URL.decode("http://sut.test/absent").toOption.get)).either
      yield assertTrue(outcome.map(_.status) == Right(Status.NotFound))
    },
    // The unanswered request on a connection the far side retired is repeated for a safe method
    // and never for a POST, whose form may not be replayable (a code, a refresh token).
    test("repeats a GET or HEAD whose connection was closed under it, and nothing else") {
      val closed = io.netty.handler.codec.PrematureChannelClosureException()
      assertTrue(
        HttpExchange.retriable(Method.GET, closed),
        HttpExchange.retriable(Method.HEAD, closed),
        !HttpExchange.retriable(Method.POST, closed),
        !HttpExchange.retriable(Method.PUT, closed),
        !HttpExchange.retriable(Method.GET, java.util.concurrent.TimeoutException("slow")),
      )
    },
    // Everything a warm-up opened goes stale together, so one repeat can meet the next stale
    // connection of the batch; the bound keeps a far side that closes for another reason visible.
    test("repeats a closed connection up to the bound, then gives up with the last failure") {
      val closed = ProtocolError.Transport(io.netty.handler.codec.PrematureChannelClosureException())
      val onlyClosed: PartialFunction[ProtocolError, Unit] = { case ProtocolError.Transport(_) => () }
      for
        calls <- Ref.make(0)
        failing = calls.updateAndGet(_ + 1).flatMap(n => ZIO.fail(closed))
        gaveUp <- HttpExchange.retrying(failing, HttpExchange.maxRetries)(onlyClosed).either
        attempts <- calls.get
        _ <- calls.set(0)
        flaky = calls.updateAndGet(_ + 1).flatMap(n => if n <= 2 then ZIO.fail(closed) else ZIO.succeed("ok"))
        recovered <- HttpExchange.retrying(flaky, HttpExchange.maxRetries)(onlyClosed).either
        _ <- calls.set(0)
        other = calls.updateAndGet(_ + 1) *> ZIO.fail(ProtocolError.Transport(RuntimeException("refused")))
        notRetried <- HttpExchange.retrying(other, HttpExchange.maxRetries) {
          case ProtocolError.Transport(c) if c.isInstanceOf[io.netty.handler.codec.PrematureChannelClosureException] => ()
        }.either
        refusedAttempts <- calls.get
      yield assertTrue(
        gaveUp == Left(closed),
        attempts == HttpExchange.maxRetries + 1,
        recovered == Right("ok"),
        notRetried.isLeft,
        refusedAttempts == 1,
      )
    },
  ).provide(TestClient.layer) @@ TestAspect.withLiveClock
