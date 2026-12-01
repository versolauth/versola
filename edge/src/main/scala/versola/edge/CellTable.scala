package versola.edge

import versola.util.{CacheSource, ReloadingCache, RoutingKey}
import zio.http.{Client, ClientSSLConfig, Header, Headers, Request, Status, URL}
import zio.json.{JsonCodec, JsonDecoder}
import zio.metrics.{Metric, MetricLabel}
import zio.schema.codec.JsonCodec.zioJsonBinaryCodec
import zio.{Clock, Duration, Ref, Scope, Task, UIO, Unsafe, ZIO, ZLayer, durationInt}

import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.MessageDigest
import java.security.cert.{CertificateFactory, X509Certificate}
import java.util.HexFormat
import java.util.concurrent.ConcurrentHashMap
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** Whether new users are placed in a cell (versolauth/versola#547). A cell in any state still serves the users it holds. */
enum EdgeCellState:
  case Open, Closed, Draining

/** A cell as this edge reaches it: `auth` with its own database, in one region.
  *
  * @param internalUrl where the cell's token, PAR and userinfo calls go
  * @param mtlsUrl the cell's mutual-TLS listener; `None` for a cell without one
  * @param trust the cell's pinned leaf certificates, the only thing its endpoints are authenticated by; `None` when it pins none
  */
final case class EdgeCell(
    id: String,
    regionId: String,
    partitionId: String,
    internalUrl: URL,
    mtlsUrl: Option[URL],
    trust: Option[ClientSSLConfig],
    state: EdgeCellState,
    weight: Int,
):
  /** Whether a call that presents a certificate can be sent here: it goes to the mutual-TLS listener, which is authenticated by the cell's pins. */
  def takesMutualTls: Boolean = mtlsUrl.isDefined && trust.isDefined

/** The cells of the deployment and the region this edge is in. Empty for an installation that registered none: the edge
  * then reaches the one `auth` its configuration names, as it always did.
  *
  * @param retired the cells that were deleted, each with the cell that answers for it now (versolauth/versola#557): central keeps the table
  *                free of chains, so the edge takes one step, and an heir that is not itself a cell of `cells` is not known
  */
final case class CellTopology(cells: Vector[EdgeCell], region: Option[String], retired: Map[String, String]):
  /** The cell an id names: the cell itself, or when it was deleted its heir, which is where what names it (a cookie, a token, a `421 moved`) is
    * sent. One step, never more; an id that no cell has and no deleted cell had is none. */
  def resolve(id: String): Option[EdgeCell] =
    cells.find(_.id == id).orElse(retired.get(id).flatMap(heir => cells.find(_.id == heir)))

  /** Only the cells that can take a call that presents a certificate: a mutual-TLS listener and the pins that authenticate it
    * ([[EdgeCell.takesMutualTls]]). What a request that needs one is placed among. */
  def takingMutualTls: CellTopology = copy(cells = cells.filter(_.takesMutualTls))

object CellTopology:
  val empty: CellTopology = CellTopology(Vector.empty, None, Map.empty)

/** Where a call goes, as far as the edge can tell before it is made. */
enum CellRouting:
  /** The call presents an opaque value (a code, a refresh token): the routing key in front of it names the cell. A value
    * without a key was issued before cells existed and belongs to the deployment the edge is configured for. */
  case ByValue(presented: String)

  /** The call presents an access token: the `cell` header of the token names it, and a token without one is the same
    * legacy case. */
  case ByHeader(cell: Option[String])

  /** Nothing yet says where the user is (a new authorization request): an open cell of this edge's region, by weight,
    * among those that are not set aside ([[CellHealth]]). */
  case Placement

  /** The same for a call that authenticates with a certificate (a native `/par`, a client registered for mutual TLS): only a cell that can
    * take such a call ([[EdgeCell.takesMutualTls]]) is a candidate, so the weights are those among them. Where none can, the refusal is the
    * same as for any placement. */
  case PlacementWithMutualTls

  /** Whether nothing yet says where the call goes, so that any cell that takes users may serve it. */
  def isPlacement: Boolean = this == CellRouting.Placement || this == CellRouting.PlacementWithMutualTls

/** Why the edge refuses a call before sending it. */
sealed abstract class CellRoutingError(message: String) extends RuntimeException(message)

object CellRoutingError:
  /** Registered cells exist and none takes new users (all closed, draining or weightless): a new login is not sent to the
    * configured `auth`, which would let it past an operator's drain. */
  case object NoOpenCell extends CellRoutingError("every registered cell is closed, draining or has no weight, so none takes a new login")

  /** The closed `Observability` code of a refusal. */
  def code(error: CellRoutingError): String = error match
    case Unknown(_) => "cell_unknown"
    case Malformed(_) => "routing_key_malformed"
    case NoOpenCell => "cell_none_open"

  final case class Unknown(cell: String) extends CellRoutingError(s"the value names cell '$cell', which this deployment does not have")
  final case class Malformed(reason: String) extends CellRoutingError(s"the value announces a routing key and does not spell one: $reason")

object CellRouting:

  /** The cell a call goes to; `None` is the deployment the edge is configured for.
    *
    * @param roll a number in `[0, 1)` that picks among the open cells by weight, so the choice is a function
    * @param aside the ids of the cells this edge could not reach lately ([[CellTable.aside]]); only a placement looks at them
    */
  def route(topology: CellTopology, routing: CellRouting, roll: Double, aside: Set[String]): Either[CellRoutingError, Option[EdgeCell]] =
    if topology.cells.isEmpty then Right(None)
    else
      routing match
        case CellRouting.ByValue(presented) =>
          RoutingKey.decode(presented).left.map(CellRoutingError.Malformed(_)).flatMap(decoded => named(topology, decoded.cell.map(identity[String])))
        case CellRouting.ByHeader(cell) => named(topology, cell)
        case CellRouting.Placement => place(topology, roll, aside).map(Some(_)).toRight(CellRoutingError.NoOpenCell)
        case CellRouting.PlacementWithMutualTls => place(topology.takingMutualTls, roll, aside).map(Some(_)).toRight(CellRoutingError.NoOpenCell)

  private def named(topology: CellTopology, id: Option[String]): Either[CellRoutingError, Option[EdgeCell]] =
    id match
      case None => Right(None)
      case Some(id) => topology.resolve(id).map(Some(_)).toRight(CellRoutingError.Unknown(id))

  /** Another cell for a request that was placed at `failed` and was not served there: placed again as a new request,
    * the cell that failed left out. `None` when no other cell takes users, in which case the answer stays the one the
    * first cell gave. A cell that is itself set aside is still tried when it is the only one left: trying beats refusing. A request that
    * needs a certificate is placed again among `topology.takingMutualTls`, which is what the caller passes. */
  def placeElsewhere(topology: CellTopology, failed: String, roll: Double, aside: Set[String]): Option[EdgeCell] =
    place(topology.copy(cells = topology.cells.filterNot(_.id == failed)), roll, aside)

  /** An open cell with a weight that is not set aside, of this edge's region when it has one, by weight; `None` when no
    * cell takes users. When every cell that takes users is set aside, all of them are used again: a cell that is
    * perhaps back is better than a refusal. The aside set is applied before the region, so a cell of another region
    * that answers is preferred to one of this region that does not. */
  private def place(topology: CellTopology, roll: Double, aside: Set[String]): Option[EdgeCell] =
    val takers = topology.cells.filter(cell => cell.state == EdgeCellState.Open && cell.weight > 0)
    val answering = takers.filterNot(cell => aside.contains(cell.id))
    val candidates = if answering.nonEmpty then answering else takers
    val local = candidates.filter(cell => topology.region.contains(cell.regionId))
    val pool = if local.nonEmpty then local else candidates
    val total = pool.map(_.weight.toLong).sum
    if total == 0 then None
    else
      val target = math.min(math.max(roll, 0.0), 0.999999999) * total
      pool
        .scanLeft((None: Option[EdgeCell], 0L)) { case ((_, upTo), cell) => (Some(cell), upTo + cell.weight) }
        .collectFirst { case (Some(cell), upTo) if target < upTo => cell }

/** What "a cell did not serve a request edge sent to it" means, and how long a cell that did not is left out of placement.
  *
  * Two things say it, both about the cell's reachability and neither about what the cell answered to the request itself:
  *
  *   - the request failed before any answer: a refused or timed-out connection, a connection closed, a TLS failure, a
  *     rejection by edge's own guard of the calls to that cell (its open circuit, [[versola.util.http.OutboundGuard]]);
  *   - the answer is `502`, `503` or `504` without `Retry-After`: what an ingress or mesh in front of the cell says when it
  *     has no cell process to hand the request to. `auth` itself answers a user who is leaving its cell `503` with `Retry-After`
  *     (versolauth/versola#1051): that is a cell serving, so a `Retry-After` makes the answer the cell's own, whatever the status.
  *     An ingress that adds `Retry-After` to its own overload answer is read as the cell's too: the cost is a cell not set aside
  *     that could have been, never one set aside that was serving.
  *
  * The existing per-peer circuit breaker is not the health view. It is off by default, needs a share of failures over many calls
  * (`minCalls`), keys on `host:port` and lives inside the client, where placement cannot ask it; this view is what placement reads
  * and has to be true with a handful of requests. Where the breaker is enabled and refuses a call to a cell, that refusal is
  * a failure here too (the first bullet), so the two agree.
  *
  * What is learned is this edge's alone: several edge instances each learn, from the requests they themselves sent, and a
  * cell that came back is found out by each of them separately after [[SetAsideFor]]. Nothing is shared between them.
  */
object CellHealth:
  /** How long a cell is left out of placement after the last time it did not serve. */
  val SetAsideFor: Duration = 30.seconds

  /** Whether an answer is the proxy layer of a cell saying it has nothing to serve with, rather than the cell's own. */
  def refused(status: Status, headers: Headers): Boolean =
    (status == Status.BadGateway || status == Status.ServiceUnavailable || status == Status.GatewayTimeout) &&
      headers.get("Retry-After").isEmpty

  private val setAside = Metric.gauge("edge_cell_set_aside")
  private val movedAway = Metric.counter("edge_cell_placements_moved_total")

  /** `cell` is an id the operator gave a registered cell, never a value of a request. */
  private[edge] def publish(cell: String, isAside: Boolean): UIO[Unit] =
    setAside.tagged(Set(MetricLabel("cell", cell))).set(if isAside then 1.0 else 0.0)

  private[edge] def placementMoved(from: String): UIO[Unit] =
    movedAway.tagged(Set(MetricLabel("cell", from))).increment

/** The cells this edge syncs from central (`/edge/sync/cells`). */
trait CellsSyncClient extends CacheSource[CellTopology]

object CellsSyncClient:
  val live: zio.URLayer[Client & EdgeConfig & CentralSyncTokenService, CellsSyncClient] =
    ZLayer.fromFunction(Impl(_, _, _))

  /** For a partner's edge, which central tells no cells: it keeps one address for the issuer. */
  val none: zio.ULayer[CellsSyncClient] =
    ZLayer.succeed[CellsSyncClient](new CellsSyncClient { override def getAll: Task[CellTopology] = ZIO.succeed(CellTopology.empty) })

  case class Impl(httpClient: Client, config: EdgeConfig, centralSyncTokenService: CentralSyncTokenService) extends CellsSyncClient:
    private val CellsURL = config.syncUrl("cells")

    override def getAll: Task[CellTopology] =
      for
        token <- centralSyncTokenService.getToken
        request = Request.get(CellsURL).addHeader(Header.Authorization.Bearer(token))
        body <- ZIO.scoped(centralSyncTokenService.syncRequest(httpClient, request).flatMap(_.bodyAs[CellsResponse]))
        unusable <-
          ZIO.foreach(body.cells.toVector)(cell => ZIO.attemptBlocking(CellsSyncClient.unusablePins(cell.trustedCertificates)).map(cell.id -> _))
        refused = unusable.collect { case (id, true) => id }.toSet
        _ <- warnOnChange(refused)
        // Fail closed for such a cell: it is left out of the table, so nothing is sent to it (and a call that names it is an unknown cell), rather
        // than reaching it with a trust that accepts whatever a certificate authority issued.
        cells <- ZIO.foreach(body.cells.toVector.filterNot(cell => refused.contains(cell.id)))(toCell)
      yield CellTopology(cells, body.region, body.retired.map(row => row.id -> row.heir).toMap)

    private val warned: Ref[Set[String]] = Unsafe.unsafe(u ?=> Ref.unsafe.make(Set.empty[String])(using u))

    /** One warning each time the set of refused cells changes, not at every refresh and never per request. */
    private def warnOnChange(refused: Set[String]): UIO[Unit] =
      warned.getAndSet(refused).flatMap: before =>
        ZIO.logWarning(
          s"cells ${refused.toList.sorted.mkString(", ")} are not used: a pinned certificate is a certificate authority or cannot be read; " +
            "a pin must be the leaf certificate the cell presents",
        ).when(refused.nonEmpty && refused != before).unit

    private def toCell(cell: CellResponse): Task[EdgeCell] =
      for
        internal <- url(cell.id, "internalUrl", cell.internalUrl)
        mtls <- ZIO.foreach(cell.mtlsUrl)(url(cell.id, "mtlsUrl", _))
        trust <- ZIO.attemptBlocking(CellsSyncClient.pinned(cell.trustedCertificates))
        state <- ZIO.fromOption(CellsSyncClient.states.get(cell.state))
          .orElseFail(RuntimeException(s"central answered cell '${cell.id}' in the unknown state '${cell.state}'"))
      yield EdgeCell(cell.id, cell.regionId, cell.partitionId, internal, mtls, trust, state, cell.weight)

    private def url(cell: String, name: String, value: String): Task[URL] =
      ZIO.fromEither(URL.decode(value)).mapError(error => RuntimeException(s"cell '$cell' has an invalid $name: ${error.getMessage}"))

  private[edge] val states: Map[String, EdgeCellState] =
    Map("open" -> EdgeCellState.Open, "closed" -> EdgeCellState.Closed, "draining" -> EdgeCellState.Draining)

  /** The trust for a cell's pins: the PEMs central sent, written to a file of this process's own (zio-http reads
    * trust from a path), once for each distinct set, so a refresh that changes nothing writes nothing and the same pins
    * are the same value. The file is created by `createTempFile`, not under a name that could be guessed: a file
    * waiting at a predictable path in a shared temporary directory would be taken for the pins. Removed on exit. */
  private[edge] def pinned(pems: List[String]): Option[ClientSSLConfig] =
    Option.when(pems.nonEmpty):
      val bundle = pems.sorted.mkString("\n").getBytes(StandardCharsets.UTF_8)
      val digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bundle))
      pinFiles.computeIfAbsent(
        digest,
        _ =>
          val path = Files.createTempFile("versola-cell-pins", ".pem").nn
          path.toFile.nn.deleteOnExit()
          Files.write(path, bundle)
          ClientSSLConfig.FromCertFile(path.toString),
      )

  /** Whether a cell's pins cannot be used for its TLS: one is a certificate authority, which zio-http (it verifies no host name) would
    * trust for any host it issued for, or one cannot be read, so that it cannot be checked. The same refusal as
    * [[EdgeConfig.validated]] makes of the configuration's pins. */
  private[edge] def unusablePins(pems: List[String]): Boolean =
    val factory = CertificateFactory.getInstance("X.509").nn
    pems.exists: pem =>
      Try:
        factory.generateCertificates(ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8))).nn.asScala.toList
      .fold(
        _ => true,
        certificates => certificates.isEmpty || certificates.exists(_.asInstanceOf[X509Certificate].getBasicConstraints != -1),
      )

  private val pinFiles = ConcurrentHashMap[String, ClientSSLConfig]()

  private case class CellResponse(
      id: String,
      regionId: String,
      partitionId: String,
      internalUrl: String,
      mtlsUrl: Option[String],
      trustedCertificates: List[String],
      state: String,
      weight: Int,
  ) derives JsonCodec

  private case class RetiredResponse(id: String, heir: String) derives JsonCodec

  private case class CellsResponse(cells: List[CellResponse], region: Option[String], retired: List[RetiredResponse]) derives JsonCodec

/** The cells this edge could not reach lately and until when ([[CellHealth]]). Only cells that failed are in it, so it is as small as
  * the set of cells; one instance is the memory of one edge process. */
final class CellHealthBook:
  private val asideUntil: Ref[Map[String, Long]] = Unsafe.unsafe(u ?=> Ref.unsafe.make(Map.empty[String, Long])(using u))

  def aside: UIO[Set[String]] =
    for
      now <- Clock.nanoTime
      (kept, expired) <- asideUntil.modify: all =>
        val (stillAside, over) = all.partition((_, until) => until > now)
        ((stillAside.keySet, over.keySet), stillAside)
      // a cell that left the set is published as such here, the one place that notices it
      _ <- ZIO.foreachDiscard(expired)(CellHealth.publish(_, isAside = false))
    yield kept

  def didNotServe(cell: String): UIO[Unit] =
    for
      now <- Clock.nanoTime
      _ <- asideUntil.update(_.updated(cell, now + CellHealth.SetAsideFor.toNanos))
      _ <- CellHealth.publish(cell, isAside = true)
    yield ()

  def placementMoved(from: String): UIO[Unit] = CellHealth.placementMoved(from)

/** The cells as the edge last synced them, and which of them this edge could not reach lately ([[CellHealth]]). */
trait CellTable:
  def current: UIO[CellTopology]

  def refreshNow: Task[Unit]

  /** The ids of the cells set aside for placement now. */
  def aside: UIO[Set[String]]

  /** A request this edge sent to `cell` was not served by it: it is left out of placement for [[CellHealth.SetAsideFor]]. */
  def didNotServe(cell: String): UIO[Unit]

  /** A request placed at `from`, which did not serve it, was placed at another cell. */
  def placementMoved(from: String): UIO[Unit]

object CellTable:
  /** No cell: every call goes to the configured `auth`. */
  val empty: CellTable = new CellTable:
    override def current: UIO[CellTopology] = ZIO.succeed(CellTopology.empty)
    override def refreshNow: Task[Unit] = ZIO.unit
    override def aside: UIO[Set[String]] = ZIO.succeed(Set.empty)
    override def didNotServe(cell: String): UIO[Unit] = ZIO.unit
    override def placementMoved(from: String): UIO[Unit] = ZIO.unit

  def live: ZLayer[CellsSyncClient & Scope & EdgeConfig, Throwable, CellTable] =
    (
      (ZLayer.fromZIO:
        ZIO.serviceWithZIO[EdgeConfig](config =>
          ReloadingCache.make[CellTopology](config.configurationCacheRefreshInterval, fromSnapshot = true),
        )
      ) ++ ZLayer.service[CellsSyncClient]
    ) >>> ZLayer.fromFunction(Impl(_, _))

  class Impl(cache: ReloadingCache[CellTopology], source: CellsSyncClient) extends CellTable:
    override def current: UIO[CellTopology] = cache.get
    override def refreshNow: Task[Unit] = source.getAll.flatMap(cache.set)

    private val health = CellHealthBook()
    override def aside: UIO[Set[String]] = health.aside
    override def didNotServe(cell: String): UIO[Unit] = health.didNotServe(cell)
    override def placementMoved(from: String): UIO[Unit] = health.placementMoved(from)
