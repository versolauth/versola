package versola

import versola.user.move.{TombstoneController, UserMoveController}
import versola.util.http.{HandoffForward, Observability}
import zio.*
import zio.http.*
import zio.http.netty.NettyConfig
import zio.logging.logContext
import zio.stream.ZStream
import zio.test.*

import java.io.{BufferedReader, IOException, InputStreamReader}
import java.net.Socket
import java.nio.charset.StandardCharsets

/** Against a real server with the configuration `auth` starts with: the arrival of a moved user (a sealed document of up to
  * `UserMoves.MaxDocumentBytes`, a few MiB in JSON) and the import of tombstones are taken up to the bound of their controller, and every
  * other route is held to what the server took of a body before. */
object RequestBodyLimitsSpec extends ZIOSpecDefault:

  private val ArrivalLimit = UserMoveController.MaxArrivalBody
  private val ImportLimit = TombstoneController.MaxImportBody

  /** A route that reads its own body as a stream bounded like its controller does. */
  private def readingItself(limit: Int) = handler { (request: Request) =>
    request.body.asStream.take(limit.toLong + 1).runCollect.map(bytes =>
      if bytes.length > limit then Response.status(Status.RequestEntityTooLarge) else Response.text(bytes.length.toString),
    )
  }

  /** `/users/arrivals` and `/cell/tombstones/import` read their own body; the others read it as every handler does. */
  private val routes = Routes(
    Method.POST / "users" / "arrivals" -> readingItself(ArrivalLimit),
    Method.PUT / "users" / "arrivals" -> readingItself(ArrivalLimit),
    Method.POST / "cell" / "tombstones" / "import" -> readingItself(ImportLimit),
    Method.POST / "cell" / "handoff" -> readingItself(HandoffForward.MaxEnvelopeBytes),
    Method.POST / "users" / "arrivals" / "keep" -> handler((request: Request) => request.body.asString.map(Response.text(_))),
    Method.POST / "token" -> handler((request: Request) => request.body.asString.map(body => Response.text(body.length.toString))),
    Method.POST / "form" -> handler((request: Request) =>
      request.body.asURLEncodedForm.map(form => Response.text(form.get("a").flatMap(_.stringValue).getOrElse(""))),
    ),
  ) @@ RequestBodyLimits.middleware(RequestBodyLimits.DefaultMax)

  private def post(config: Server.Config, path: String, body: Body, contentType: Option[Header.ContentType] = None): Task[(Status, String)] =
    // The server lives as long as the whole request: the layer is provided to all of it.
    ZIO.scoped(
      (for
        port <- Server.install(routes.handleError(error => Response.internalServerError(error.getMessage)))
        client <- (ZLayer.succeed(ZClient.Config.default) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) ++ DnsResolver.default >>>
          ZClient.live).build.map(_.get[Client])
        url = URL.decode(s"http://localhost:$port$path").toOption.get
        request = Request.post(url, body)
        response <- client.request(contentType.fold(request)(request.addHeader(_)))
        text <- response.body.asString
      yield (response.status, text)).provideSome[Scope](
        ZLayer.succeed(config.port(0)) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) >>> Server.customized,
      ),
    )

  /** The status a server answers a request that declares `declared` bytes and sends `sent` of them, over a plain socket.
    *
    * A refusal is answered before the body was read to its end and the connection is closed. A client that is still sending when that
    * happens may see the connection reset in place of the answer, so the tests of a refusal send only what the server reads before it
    * answers, and nothing is left in flight. */
  private def refusal(config: Server.Config, path: String, declared: Int, sent: Int = 0, method: String = "POST"): Task[Status] =
    (for
      port <- Server.install(routes.handleError(error => Response.internalServerError(error.getMessage)))
      code <- ZIO.attemptBlocking {
        val socket = Socket("localhost", port)
        try
          socket.setSoTimeout(20000)
          val out = socket.getOutputStream
          out.write(s"$method $path HTTP/1.1\r\nHost: localhost\r\nContent-Length: $declared\r\n\r\n".getBytes(StandardCharsets.US_ASCII))
          out.write(Array.fill(sent)('x'.toByte))
          out.flush()
          val line = BufferedReader(InputStreamReader(socket.getInputStream, StandardCharsets.US_ASCII)).readLine()
          Option(line).map(_.split(' ')(1).toInt).getOrElse(throw IOException("the server closed the connection without an answer"))
        finally socket.close()
      }
    yield Status.fromInt(code)).provide(
      ZLayer.succeed(config.port(0)) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) >>> Server.customized,
    )

  private def bytes(size: Int): Body = Body.fromChunk(Chunk.fill(size)('x'.toByte))

  private val real = PostgresOAuthApp.serverConfig
  private val baseline = Server.Config.default

  def spec = suite("RequestBodyLimits")(
    test("zio-http's default server config answers 413 to an arrival of 500 KiB: the cause of the move that never arrived") {
      post(baseline, "/users/arrivals", bytes(500 * 1024)).map((status, _) => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("the arrival of a document near the cap, sealed and wrapped (1.5 MiB), is taken with the configuration auth starts with") {
      post(real, "/users/arrivals", bytes(1536 * 1024)).map((status, text) => assertTrue(status == Status.Ok, text == (1536 * 1024).toString))
    },
    test("an arrival over its own bound is still refused, and without being read in full") {
      post(real, "/users/arrivals", bytes(ArrivalLimit + 1)).map((status, _) => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("an arrival whose length is not declared is bounded by the route as well") {
      post(real, "/users/arrivals", Body.fromStreamChunked(ZStream.fromChunk(Chunk.fill(ArrivalLimit + 1)('x'.toByte))))
        .map((status, _) => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("another route is held to the 100 KiB it always had: just under is taken, just over is 413") {
      for
        under <- post(real, "/token", bytes(RequestBodyLimits.DefaultMax))
        over <- refusal(real, "/token", declared = RequestBodyLimits.DefaultMax + 1)
      yield assertTrue(under == (Status.Ok, RequestBodyLimits.DefaultMax.toString), over == Status.RequestEntityTooLarge)
    },
    test("a body of another route that does not declare its length is bounded too") {
      post(real, "/token", Body.fromStreamChunked(ZStream.fromChunk(Chunk.fill(RequestBodyLimits.DefaultMax + 1)('x'.toByte))))
        .map((status, _) => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("the routes under /users/arrivals are not the arrival: a keep request of 1.5 MiB is 413") {
      refusal(real, "/users/arrivals/keep", declared = 1536 * 1024).map(status => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("an import of tombstones of 700 KiB is taken: it was cut at 100 KiB by the server default") {
      post(real, "/cell/tombstones/import", bytes(700 * 1024)).map((status, text) => assertTrue(status == Status.Ok, text == (700 * 1024).toString))
    },
    test("an import over its own bound is refused: MaxImportBody is taken, one byte more is 413") {
      for
        at <- post(real, "/cell/tombstones/import", bytes(ImportLimit))
        over <- post(real, "/cell/tombstones/import", bytes(ImportLimit + 1))
      yield assertTrue(at == (Status.Ok, ImportLimit.toString), over._1 == Status.RequestEntityTooLarge)
    },
    test("an import whose length is not declared is bounded by its own limit") {
      post(real, "/cell/tombstones/import", Body.fromStreamChunked(ZStream.fromChunk(Chunk.fill(ImportLimit + 1)('x'.toByte))))
        .map((status, _) => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("the intake of a handoff takes the envelope an edge sends (a seal and a form, 400 KiB), and one byte over its bound is 413") {
      for
        taken <- post(real, HandoffForward.Intake, bytes(400 * 1024))
        at <- post(real, HandoffForward.Intake, bytes(HandoffForward.MaxEnvelopeBytes))
        over <- post(real, HandoffForward.Intake, bytes(HandoffForward.MaxEnvelopeBytes + 1))
      yield assertTrue(
        taken == (Status.Ok, (400 * 1024).toString),
        at == (Status.Ok, HandoffForward.MaxEnvelopeBytes.toString),
        over._1 == Status.RequestEntityTooLarge,
      )
    },
    test("the intake of a handoff is bounded when its length is not declared") {
      post(real, HandoffForward.Intake, Body.fromStreamChunked(ZStream.fromChunk(Chunk.fill(HandoffForward.MaxEnvelopeBytes + 1)('x'.toByte))))
        .map((status, _) => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("an import is not an arrival: a body of arrival size is over the import bound") {
      // The import reads its own body and answers after one byte over its bound: that much is sent, and no more.
      refusal(real, "/cell/tombstones/import", declared = ArrivalLimit, sent = ImportLimit + 1)
        .map(status => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("the arrival path with a trailing slash is not the arrival: 1.5 MiB is 413") {
      refusal(real, "/users/arrivals/", declared = 1536 * 1024).map(status => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("another method on the arrival path is held to 100 KiB") {
      refusal(real, "/users/arrivals", declared = 1536 * 1024, method = "PUT").map(status => assertTrue(status == Status.RequestEntityTooLarge))
    },
    test("a body that cannot be read is a 400 with its own error code") {
      val failing = Body.fromStreamChunked(ZStream.fail(IOException("connection reset")))
      for
        response <- routes.handleError(error => Response.internalServerError(error.getMessage)).runZIO(Request.post(URL.root / "token", failing))
        code <- logContext.get.map(_.get(Observability.error).map(_.code))
      yield assertTrue(response.status == Status.BadRequest, code.contains("request_body_unreadable"))
    },
    test("a body over the limit sets the error code of the refusal") {
      for
        response <- routes.handleError(error => Response.internalServerError(error.getMessage)).runZIO(Request.post(
          URL.root / "token",
          bytes(RequestBodyLimits.DefaultMax + 1),
        ))
        code <- logContext.get.map(_.get(Observability.error).map(_.code))
      yield assertTrue(response.status == Status.RequestEntityTooLarge, code.contains("request_too_large"))
    },
    test("a form body is read by its route as before") {
      post(
        real,
        "/form",
        Body.fromString("a=b"),
        Some(Header.ContentType(MediaType.application.`x-www-form-urlencoded`)),
      ).map((status, text) => assertTrue(status == Status.Ok, text == "b"))
    },
    // A request that is never answered fails its test by name, and does not hold the build until the job is cancelled.
  ) @@ TestAspect.withLiveClock @@ TestAspect.timeout(2.minutes)
