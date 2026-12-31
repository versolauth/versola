package versola.edge

import versola.edge.model.ResourceId
import versola.util.JWT
import versola.util.http.Observability
import zio.http.{Body, Path, Request, Response, Status, URL}
import zio.json.JsonDecoder
import zio.metrics.{Metric, MetricLabel}
import zio.{Chunk, Task, UIO, URLayer, ZIO, ZLayer}

/** Where a call to the resource that is `auth` itself goes (the account page: a person's own sessions, password and passkeys).
  *
  * Every other resource has one address. This one is a person's own rows, which are in the cell the person is in, so with cells registered
  * the call is sent to that cell: the one the access token of the session names in its JOSE header, and when that cell answers
  * `421 {"error":"moved","cell":"<id>"}` the one it names, as the issuer's endpoints do ([[IssuerEndpoints]]). The cell is reached at its
  * service address (its additional listener, the same one the resource names with no cell registered), and is authenticated by its own pins. A `421` is never passed on: a call whose
  * cell is not known, did not answer or could not be followed is answered `503` with `Retry-After` ([[CellUnavailable]]), and so is one the cell
  * answers `503` itself, which is what it says of a person who is leaving it.
  *
  * With no cell registered there is one `auth`, and the resource's own address is used as for any other resource.
  */
trait AuthResourceRouter:
  /** The answer of the person's cell to `upstream` (the request as it was built for the resource: its path, query, fields and body), or
    * `None` when this deployment has no cells and the caller sends it to the resource's address itself.
    *
    * @param accessToken the access token of the session, whose header names the cell
    * @param restPath the path below the resource
    * @param caller the request as it came, read only for the shape of a `503` (a page or JSON)
    */
  def send(accessToken: String, restPath: Path, upstream: Request, caller: Request): Task[Option[Response]]

object AuthResourceRouter:
  /** The id central gives the resource that proxies the account page to `auth` (its `BootstrapService`). */
  val Resource: ResourceId = ResourceId("auth")

  /** Never routes by cell: what an edge without cells does, and what a test of something else is given. */
  val none: AuthResourceRouter = new AuthResourceRouter:
    override def send(accessToken: String, restPath: Path, upstream: Request, caller: Request): Task[Option[Response]] = ZIO.none

  val live: URLayer[CellTable & IssuerFront.Upstream, AuthResourceRouter] =
    ZLayer.fromFunction(Impl(_, _))

  private final case class CellHeader(cell: Option[String]) derives JsonDecoder

  /** Calls to the resource that were sent to a cell, by `outcome`, a closed set: `relayed` (the cell of the token answered), `followed`
    * (it answered `moved` and the cell it named answered), `no_cell` (the token names no cell this edge knows), `unreachable` (the cell
    * did not answer), `unavailable` (it answered `503`: the person is leaving it), `moved_refused` (a `421` that was not followed). */
  private val total = Metric.counter("edge_auth_resource_requests_total")

  private def count(outcome: String): UIO[Unit] = total.tagged(MetricLabel("outcome", outcome)).increment

  private[edge] class Impl(cells: CellTable, clients: IssuerFront.Upstream) extends AuthResourceRouter:

    override def send(accessToken: String, restPath: Path, upstream: Request, caller: Request): Task[Option[Response]] =
      cells.current.flatMap: topology =>
        // cells that are all unusable are still cells: the configured address would be some cell's, not this person's
        if topology.cells.isEmpty && topology.unusable.isEmpty then ZIO.none
        else
          for
            named <- JWT.parseHeader[CellHeader](accessToken).fold(_ => None, _.cell)
            body <- upstream.body.asChunk
            answer <- named.flatMap(topology.resolve) match
              case None => refused(caller, code = "cell_unknown", outcome = "no_cell")
              case Some(cell) =>
                ask(topology = topology, cell = cell, asked = Set.empty, restPath = restPath, upstream = upstream, body = body, caller = caller)
          yield Some(answer)

    /** One cell is asked; a `moved` is followed to a cell not asked yet, up to [[IssuerFront.MaxMovedFollows]] cells after the first. */
    private def ask(
        topology: CellTopology,
        cell: EdgeCell,
        asked: Set[String],
        restPath: Path,
        upstream: Request,
        body: Chunk[Byte],
        caller: Request,
    ): UIO[Response] =
      call(cell = cell, restPath = restPath, upstream = upstream, body = body).either.flatMap:
        case Left(error) =>
          cells.didNotServe(cell.id) *>
            Observability.setError(
              CellUnavailable.Code,
              Some(error.getClass.getSimpleName),
            ) *> count("unreachable").as(CellUnavailable.response(caller))
        case Right((answer, answered)) if answer.status == Status.MisdirectedRequest =>
          IssuerFront.movedTo(answer, answered).flatMap(topology.resolve).filterNot(next => next.id == cell.id || asked.contains(next.id)) match
            case Some(next) if IssuerFront.followsOn(asked) =>
              ask(topology = topology, cell = next, asked = asked + cell.id, restPath = restPath, upstream = upstream, body = body, caller = caller)
            case _ => refused(caller, code = "moved_cell_unknown", outcome = "moved_refused")
        // the person is leaving the cell (or the cell sheds load): the same page as for a cell that cannot be reached, and nobody's raw answer
        case Right((answer, _)) if answer.status == Status.ServiceUnavailable =>
          refused(caller, code = "cell_busy", outcome = "unavailable")
        case Right((answer, answered)) =>
          count(if asked.isEmpty then "relayed" else "followed")
            .as(Response(status = answer.status, headers = answer.headers, body = Body.fromChunk(answered)))

    private def refused(caller: Request, code: String, outcome: String): UIO[Response] =
      Observability.setError(code) *> count(outcome).as(CellUnavailable.response(caller))

    private def call(cell: EdgeCell, restPath: Path, upstream: Request, body: Chunk[Byte]): Task[(Response, Chunk[Byte])] =
      val url: URL = cell.serviceUrl.copy(path = cell.serviceUrl.path ++ restPath, queryParams = upstream.url.queryParams)
      val client = cell.trust.fold(clients.client)(clients.client.ssl)
      Observability.asInternalCall:
        ZIO.scoped(client.request(upstream.copy(url = url, body = Body.fromChunk(body))).flatMap(response =>
          response.body.asChunk.map(response -> _),
        ))
          .timeoutFail(IssuerFront.CellTimedOut(cell.id))(IssuerFront.Deadline)
