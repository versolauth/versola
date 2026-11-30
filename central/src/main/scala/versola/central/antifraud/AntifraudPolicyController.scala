package versola.central.antifraud

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.topology.CellRegistry
import versola.central.{CentralConfig, authorizeAuth}
import versola.util.http.Observability
import zio.*
import zio.http.{Method, Request, Response, Status, handler}
import zio.json.EncoderOps

/** What a cell copies the antifraud policy from: internal, called by every `auth` instance in the background with its
  * sync token, never on a request of a user. Only an `auth` asks: an edge's token is refused here (`authorizeAuth`).
  *
  * An instance asks for the state every few seconds (two versions and the settings, which are one small row), and for the
  * lists only when their version or their digest is not the one of its copy, with `since` that version and `digest` the digest of
  * its copy: the answer is then the entries changed after it and the ids removed, or the whole list when the changes do not reach
  * back that far, when `since` is ahead of central, or when central is at `since` with another digest (a central restored from a
  * backup). The answer carries the digest of the list as the cell holds it once it has applied it. A cell that cannot reach central
  * goes on with the copy in its own database, so nothing here is on the path of a sign-in.
  */
object AntifraudPolicyController extends AuditedController:
  type Env = Tracing & CentralConfig & EdgeService & CellRegistry & AntifraudSettingsService & AntifraudListService

  def endpoints = List(stateEndpoint, listsEndpoint)

  val stateEndpoint =
    (Method.GET / "antifraud" / "policy" / "sync").audited(Audit.Internal) -> handler { (request: Request) =>
      for
        caller <- authorizeAuth(request)
        // The cell the token's key belongs to: what it is answered is the settings that cell applies.
        state <- ZIO.serviceWithZIO[AntifraudSettingsService](_.state(caller.cellId))
      yield Response.json(state.toJson)
    }

  val listsEndpoint =
    (Method.GET / "antifraud" / "policy" / "lists" / "sync").audited(Audit.Internal) -> handler { (request: Request) =>
      for
        _ <- authorizeAuth(request)
        since = request.url.queryParams.getAll("since").headOption
        digest = request.url.queryParams.getAll("digest").headOption
        response <- since.map(_.toLongOption) match
          case Some(None) =>
            Observability.setError("invalid_since").as(Response.text("since is the version of the copy, a whole number").status(Status.BadRequest))
          case parsed => ZIO.serviceWithZIO[AntifraudListService](_.lists(parsed.flatten, digest)).map(lists => Response.json(lists.toJson))
      yield response
    }
