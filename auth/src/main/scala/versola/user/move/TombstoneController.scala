package versola.user.move

import versola.user.authorizeInternal
import versola.util.CoreConfig
import versola.util.http.{BadRequest, Controller, DatabaseUnavailable, Observability}
import zio.*
import zio.http.{Method, Request, Response, Routes, Status, handler}
import zio.json.*
import zio.json.ast.Json
import zio.telemetry.opentelemetry.tracing.Tracing

import java.nio.charset.StandardCharsets
import java.util.UUID

/** The internal endpoints central hands the tombstones of a cell that is being retired to its heir with ([[Tombstones]]); central's token, as
  * every internal endpoint, and not described in `open-api/`, which holds no internal route. Both are idempotent: a batch whose answer was lost
  * is asked for, or delivered, again.
  *
  * A refusal is the status below and `{"error":"<code>"}`, the code one of [[TombstoneError]]'s.
  */
object TombstoneController extends Controller:
  type Env = Tracing & Tombstones & CoreConfig

  /** `{retirementId, to, after, limit}`: `after` is the `next` of the batch before, none for the first. */
  final case class ExportRequest(retirementId: UUID, to: String, after: Option[String], limit: Int) derives JsonCodec

  /** `{"envelope": "<sealed for the heir>", "next": "<where the next batch starts>", "rows": <how many it holds>}`; no `next` after the last. */
  final case class ExportBody(envelope: String, @jsonExplicitNull next: Option[String], rows: Int) derives JsonCodec

  /** `{envelope, retirementId, from, after}`: what central asks an import with; the envelope is bound to all of it. */
  final case class ImportRequest(envelope: String, retirementId: UUID, from: String, after: Option[String]) derives JsonCodec

  /** The most an import's request may weigh: a batch (512 KiB) sealed and as base64, with some room for the rest. */
  val MaxImportBody = 2 * 1024 * 1024

  def routes: Routes[Env, Throwable] = Routes(exportEndpoint, importEndpoint)

  private def status(error: TombstoneError): Status = error match
    case TombstoneError.NotACell | TombstoneError.InvalidCell | TombstoneError.InvalidCursor | TombstoneError.InvalidLimit |
        TombstoneError.EnvelopeOtherCell | TombstoneError.EnvelopeOtherRetirement | TombstoneError.EnvelopeOtherBatch |
        TombstoneError.Envelope(_) | TombstoneError.Document =>
      Status.BadRequest
    case TombstoneError.TooLarge => Status.RequestEntityTooLarge
    case TombstoneError.NoCellKey => Status.ServiceUnavailable

  private def refused(error: TombstoneError): Response =
    Response.json(Json.Obj("error" -> Json.Str(error.code)).toJson).status(status(error))

  /** The error is already in the request's error context ([[Tombstones]] set it where it decided); only the answer is made here. */
  private def answered(effect: ZIO[Env, Throwable | TombstoneError, Response]): ZIO[Env, Throwable, Response] =
    effect.catchAll:
      case error: TombstoneError => ZIO.succeed(refused(error))
      // central tells a cell that has lost its database from a proxy that answered for it by this code
      case failure: Throwable if DatabaseUnavailable.is(failure) => Observability.internalDatabaseUnavailable(failure)
      case failure: Throwable => ZIO.fail(failure)

  val exportEndpoint =
    Method.POST / "cell" / "tombstones" / "export" -> handler { (request: Request) =>
      answered:
        for
          _ <- authorizeInternal(request)
          body <- request.bodyAs[ExportRequest]
          exported <- ZIO.serviceWithZIO[Tombstones](_.exportBatch(body.retirementId, body.to, body.after, body.limit))
        yield Response.json(ExportBody(envelope = exported.envelope, next = exported.next, rows = exported.rows).toJson)
    }

  /** The body is read as a stream bounded by [[MaxImportBody]], so a request that understates or omits its length cannot be buffered in full,
    * and is `413` before it is parsed. */
  private def importRequest(request: Request): ZIO[Any, Throwable | TombstoneError, ImportRequest] =
    def tooLarge = Observability.setError(TombstoneError.TooLarge.code) *> ZIO.fail(TombstoneError.TooLarge)
    for
      _ <- tooLarge.when(request.body.knownContentLength.exists(_ > MaxImportBody))
      bytes <- request.body.asStream.take(MaxImportBody.toLong + 1).runCollect
      _ <- tooLarge.when(bytes.length > MaxImportBody)
      body <- ZIO.fromEither(String(bytes.toArray, StandardCharsets.UTF_8).fromJson[ImportRequest]).mapError(error => BadRequest(error))
    yield body

  val importEndpoint =
    Method.POST / "cell" / "tombstones" / "import" -> handler { (request: Request) =>
      answered:
        for
          _ <- authorizeInternal(request)
          body <- importRequest(request)
          _ <- ZIO.serviceWithZIO[Tombstones](_.importBatch(body.envelope, body.retirementId, body.from, body.after))
        yield Response.status(Status.NoContent)
    }
