package versola

import versola.user.move.{TombstoneController, UserMoveController}
import versola.util.http.{HandoffForward, Observability}
import zio.*
import zio.http.*
import zio.http.Server.RequestStreaming

/** How much of a request's body each route of `auth` takes.
  *
  * zio-http's own `Server.Config.default` aggregates every body in the server and answers `413` above 100 KiB before a handler runs. That
  * is what every route of `auth` has been held to, and it is far below what an arrival of a moved user carries (a document of up to
  * `UserMoves.MaxDocumentBytes`, sealed and wrapped in JSON: a few MiB), so a user with many sessions or refresh tokens could never be moved.
  *
  * The server is therefore set to hand the body over as a stream, and [[middleware]] gives every route but the arrival back the 100 KiB it
  * had: the body is read, bounded, before the route sees it, as the server did. The routes in [[Larger]] read their own body as a stream
  * bounded by the constant of their controller, so no route has a larger limit than before except those.
  */
object RequestBodyLimits:
  /** What the server took of a body before this existed: zio-http's default for `Server.Config.default`. */
  val DefaultMax: Int = 1024 * 100

  /** The routes that take a larger body and bound it themselves, by method and exact path: another method or a trailing slash is a route
    * this table does not know, and keeps the default. */
  private val Larger: Map[(Method, String), Int] = Map(
    (Method.POST, "/users/arrivals") -> UserMoveController.MaxArrivalBody,
    (Method.POST, "/cell/tombstones/import") -> TombstoneController.MaxImportBody,
    (Method.POST, HandoffForward.Intake) -> HandoffForward.MaxEnvelopeBytes,
  )

  def config(base: Server.Config): Server.Config = base.requestStreaming(RequestStreaming.Enabled)

  private def readsItself(request: Request): Boolean = Larger.contains((request.method, request.path.encode))

  private def tooLarge: IO[Response, Nothing] =
    // The rest of the body is not read, so the connection cannot carry another request: the client is told so and does not reuse it.
    Observability.setError("request_too_large") *>
      ZIO.fail(Response.status(Status.RequestEntityTooLarge).addHeader(Header.Connection.Close))

  private def unreadable: IO[Response, Nothing] =
    Observability.setError("request_body_unreadable") *> ZIO.fail(Response.status(Status.BadRequest))

  private def bounded(request: Request, max: Int): IO[Response, Request] =
    val declared = request.body.knownContentLength
    if declared.contains(0L) then ZIO.succeed(request)
    else
      for
        _ <- tooLarge.when(declared.exists(_ > max))
        bytes <- request.body.asStream.take(max.toLong + 1).runCollect.catchAll(_ => unreadable)
        _ <- tooLarge.when(bytes.length > max)
      yield request.updateBody: body =>
        val whole = Body.fromChunk(bytes)
        // No route of `auth` reads a multipart body (a boundary is not kept, it is not readable from here).
        body.mediaType.fold(whole)(whole.contentType(_))

  def middleware(max: Int): Middleware[Any] =
    Middleware.interceptIncomingHandler(
      Handler.fromFunctionZIO[Request]: request =>
        (if readsItself(request) then ZIO.succeed(request) else bounded(request, max)).map(taken => (taken, ())),
    )
