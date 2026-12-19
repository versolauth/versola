package versola.central.users

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.authorizeBasic
import versola.central.configuration.resources.ResourceService
import versola.util.PageLimit
import versola.util.http.Observability
import zio.http.{Method, Request, Response, Status, handler}
import zio.json.EncoderOps
import zio.json.ast.Json
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.{UIO, ZIO}

import java.util.UUID

/** Moving part of a cell, as an administrator asks for it: read with `edges:read` and changed with `edges:manage`, like the cells. */
object CellRebalanceController extends AuditedController:
  type Env = Tracing & CellRebalanceService & ResourceService

  def endpoints = List(startRebalanceEndpoint, listRebalancesEndpoint, stopRebalanceEndpoint)

  /** Records the rebalance, which is done in the background: `202`, with its id. The refusals are the codes of [[RebalanceRefusal]]. */
  val startRebalanceEndpoint =
    (Method.POST / "configuration" / "cells" / "rebalance").audited(Audit.change("cell", Audit.action("rebalance"))) ->
      handler { (request: Request) =>
        (for
          _ <- authorizeBasic(request)
          body <- request.bodyAs[StartCellRebalanceRequest]
          _ <- Audit.target(body.from)
          id <- ZIO.serviceWithZIO[CellRebalanceService](_.start(body.from, body.to, body.count))
        yield Response.json(Json.Obj("id" -> Json.Str(id.toString)).toJson).status(Status.Accepted))
          .catchAll:
            case refusal: RebalanceRefusal => refused(refusal)
            case error: Throwable => ZIO.fail(error)
      }

  /** The rebalances, newest first. */
  val listRebalancesEndpoint =
    (Method.GET / "configuration" / "cells" / "rebalances").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        limit <- request.queryZIO[Option[PageLimit]]("limit")
        listed <- ZIO.serviceWithZIO[CellRebalanceService](_.list(limit.getOrElse(PageLimit.Default)))
      yield Response.json(CellRebalancesResponse(listed.map(CellRebalanceResponse.of)).toJson)
    }

  /** Stops a running rebalance; the moves it started finish. */
  val stopRebalanceEndpoint =
    (Method.DELETE / "configuration" / "cells" / "rebalances").audited(Audit.change("cell", Audit.action("stop-rebalance"))) ->
      handler { (request: Request) =>
        (for
          _ <- authorizeBasic(request)
          id <- request.queryZIO[UUID]("id")
          from <- ZIO.serviceWithZIO[CellRebalanceService](_.stop(id))
          _ <- Audit.target(from)
        yield Response.status(Status.NoContent))
          .catchAll:
            case refusal: RebalanceRefusal => refused(refusal)
            case error: Throwable => ZIO.fail(error)
      }

  private def refused(refusal: RebalanceRefusal): UIO[Response] =
    val status = refusal match
      case RebalanceRefusal.UnknownCell | RebalanceRefusal.NotRunning => Status.NotFound
      case RebalanceRefusal.InvalidCount | _: RebalanceRefusal.CountAboveUsers | RebalanceRefusal.SameCell | RebalanceRefusal.OtherPartition =>
        Status.BadRequest
      case _: RebalanceRefusal.CellUnavailable => Status.ServiceUnavailable
      case _ => Status.Conflict
    val body = refusal match
      case RebalanceRefusal.SettingsDiffer(settings) =>
        Json.Obj("error" -> Json.Str(refusal.code), "settings" -> Json.Arr(settings.map(Json.Str(_))*))
      case _ => Json.Obj("error" -> Json.Str(refusal.code))
    Observability.setError(refusal.code, Some(refusal.message)).as(Response.json(body.toJson).status(status))
