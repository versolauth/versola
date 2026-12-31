package versola.central.users

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.authorizeBasic
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.topology.CellId
import versola.util.PageLimit
import versola.util.http.Observability
import zio.http.{Method, Request, Response, Status, handler}
import zio.json.EncoderOps
import zio.json.ast.Json
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.{UIO, ZIO}

/** Moving a user between cells, as an administrator asks for it (versolauth/versola#1051). */
object UserMoveController extends AuditedController:
  type Env = Tracing & UserMoveService & ResourceService

  def endpoints = List(startMoveEndpoint, listMovesEndpoint, resolveMoveEndpoint)

  /** Starts the move, which is done in the background: `202`. The refusals are the codes of [[MoveRefusal]]. */
  val startMoveEndpoint =
    (Method.POST / "users" / "move").audited(Audit.user("user", Audit.action("move"))) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        body <- request.bodyAs[StartUserMoveRequest]
        _ <- Audit.target(body.userId)
        _ <- Observability.setUserId(body.userId.toString)
        _ <- ZIO.serviceWithZIO[UserMoveService](_.start(body.userId, body.cell))
      yield Response.status(Status.Accepted))
        .catchAll:
          case refusal: MoveRefusal => refused(refusal)
          case error: Throwable => ZIO.fail(error)
    }

  /** Gets a parked move out of the park (`{"userId", "moveId", "action": "redeliver" | "retry"}`): `204` when it was done (`retry`: the processor
    * takes the move up at once; `redeliver`: the rows were delivered again and the move is finished). The refusals are the codes of [[MoveRefusal]]
    * (`move_not_found`, `move_changed`, `move_not_parked`, `arrival_discarded`, `redelivery_failed`), as JSON with a closed `error`. */
  val resolveMoveEndpoint =
    (Method.POST / "users" / "moves" / "resolve").audited(Audit.user("user", Audit.action("resolve-move"))) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        body <- request.bodyAs[ResolveUserMoveRequest]
        _ <- Audit.target(body.userId)
        _ <- Observability.setUserId(body.userId.toString)
        _ <- ZIO.serviceWithZIO[UserMoveService](_.resolve(body.userId, body.moveId, body.action))
      yield Response.status(Status.NoContent))
        .catchAll:
          case refusal: MoveRefusal => refused(refusal)
          case error: Throwable => ZIO.fail(error)
    }

  /** The moves of a cell (`cell`: from it or to it) and of a phase, newest first. */
  val listMovesEndpoint =
    (Method.GET / "users" / "moves").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        cell <- request.queryZIO[Option[CellId]]("cell")
        phase <- request.queryZIO[Option[MovePhase]]("phase")
        limit <- request.queryZIO[Option[PageLimit]]("limit")
        moves <- ZIO.serviceWithZIO[UserMoveService](_.list(cell, phase, limit.getOrElse(PageLimit.Default)))
      yield Response.json(UserMovesResponse(moves.map(UserMoveResponse.of)).toJson)
    }

  private def refused(refusal: MoveRefusal): UIO[Response] =
    val status = refusal match
      case MoveRefusal.NoSuchUser | MoveRefusal.NoMove => Status.NotFound
      case MoveRefusal.InProgress | MoveRefusal.TargetRetiring | MoveRefusal.MoveChanged | MoveRefusal.NotParked |
          MoveRefusal.ArrivalDiscarded | _: MoveRefusal.SettingsDiffer => Status.Conflict
      case _: MoveRefusal.CellUnavailable => Status.ServiceUnavailable
      case _: MoveRefusal.RedeliveryFailed => Status.BadGateway
      case _ => Status.BadRequest
    // every refusal is JSON with a closed `error` code, which the console has a text for; nothing else is put in it but names of settings and the code of a step
    val fields = refusal match
      case MoveRefusal.SettingsDiffer(settings) => List("settings" -> Json.Arr(settings.map(Json.Str(_))*))
      case MoveRefusal.RedeliveryFailed(reason) => List("reason" -> Json.Str(reason))
      case _ => Nil
    val body = Response.json(Json.Obj(("error" -> Json.Str(refusal.code)) :: fields*).toJson)
    Observability.setError(refusal.code, Some(refusal.message)).as(body.status(status))
