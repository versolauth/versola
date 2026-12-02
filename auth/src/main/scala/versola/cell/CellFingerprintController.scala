package versola.cell

import versola.user.authorizeInternal
import versola.util.CoreConfig
import versola.util.http.{Controller, Observability}
import zio.*
import zio.http.{Method, Request, Response, Routes, Status, handler}
import zio.json.*
import zio.telemetry.opentelemetry.tracing.Tracing

/** The internal route central compares the cells of a partition with (versolauth/versola#547); central's token, as every internal
  * route, and not described in `open-api/`, which holds no internal route.
  *
  * `GET /cell/fingerprints` is `200 {"fingerprints": {"<name>": "<lowercase hex>"}}` with the names of [[CellFingerprints.Names]];
  * what a fingerprint is, and what it is made of, is in [[CellFingerprints]]. `400 {"error":"not_a_cell"}` from an auth that is no cell,
  * as every cell-only route answers. Nothing of the answer is put in the request's log context.
  */
object CellFingerprintController extends Controller:
  type Env = Tracing & CoreConfig

  final case class Fingerprints(fingerprints: Map[String, String]) derives JsonCodec

  def routes: Routes[Env, Throwable] = Routes(fingerprintsEndpoint)

  val fingerprintsEndpoint =
    Method.GET / "cell" / "fingerprints" -> handler { (request: Request) =>
      for
        _ <- authorizeInternal(request)
        config <- ZIO.service[CoreConfig]
        response <-
          if config.cellId.isEmpty then
            Observability.setError("not_a_cell") *>
              ZIO.succeed(Response.json("""{"error":"not_a_cell"}""").status(Status.BadRequest))
          else ZIO.succeed(Response.json(Fingerprints(CellFingerprints.of(config)).toJson))
      yield response
    }
