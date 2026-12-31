package versola.central.configuration.topology

import versola.central.CentralConfig
import versola.central.audit.AuditSources
import versola.central.audit.CentralAudit
import versola.central.configuration.edges.{EdgeGroupKind, EdgeId, EdgeRecord, EdgeService, EdgeSigningKey}
import versola.central.users.{
  AuthClient,
  CellDrain,
  CellFingerprints,
  CellRetirement,
  CellRetirementRepository,
  FingerprintRefusal,
  HeldUsers,
  MoveBlockers,
  RetiredCell,
  RetirementStart,
  RetirementState,
  UserMoveRepository,
  UserMoveSettings,
  UserRepository,
}
import versola.util.audit.AuditEvents
import versola.util.{SecureRandom, SecurityService}
import zio.http.{Scheme, URL}
import zio.json.ast.Json
import zio.{Clock, Duration, IO, Ref, Task, UIO, URLayer, ZIO, ZLayer, durationInt}

import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.security.cert.{CertificateFactory, X509Certificate}
import java.time.Instant
import java.util.UUID
import scala.util.Try

/** Why a change to the topology was refused. */
enum TopologyError(val message: String):
  /** The request names something that cannot be: `400`. */
  case Invalid(reason: String) extends TopologyError(reason)

  /** There is no such partition, region, cell or edge: `404`. */
  case Missing(reason: String) extends TopologyError(reason)

  /** The request is well formed and what is stored does not allow it: `409`. */
  case Conflict(reason: String) extends TopologyError(reason)

  /** The cell is to take users and differs from another cell of its partition in the named settings: `409 cell_settings_differ`.
    * @param cells the cells it differs from: the one whose settings are to be looked at may be a closed one that takes no users */
  case SettingsDiffer(settings: List[String], cells: List[CellId])
    extends TopologyError(s"the cell differs from ${cells.mkString(", ")} in: ${settings.mkString(", ")}")

  /** The cell is to take users and did not say what it is configured with: `503 cell_unavailable`. */
  case CellUnavailable(cell: CellId) extends TopologyError(s"cell '$cell' did not answer what it is configured with")

  /** The cell still holds the audit history of users that moved out of it, which deleting it destroys before its retention ends, and the
    * request did not confirm that: `409 cell_holds_audit`. */
  case AuditHistoryKept(history: CellAuditHistory)
    extends TopologyError(
      s"cell '${history.cell}' still holds the audit history of ${if history.more then "at least " else ""}${history.users} user(s) that moved out of it, kept until ${history.keptUntil}: " +
        "discardAudit=true deletes it with the cell",
    )

/** Everything central knows of the topology, as the console and the sync read it in one piece.
  *
  * @param retired the cells that were deleted, each with the cell that answers for it now */
case class Topology(
    partitions: Vector[PartitionRecord],
    regions: Vector[RegionRecord],
    cells: Vector[CellRecord],
    edgeRegions: Map[EdgeId, RegionId],
    retired: Vector[RetiredCell],
)

/** The audit history that stays in a cell after users moved out of it (versolauth/versola#557): the cell's database is the only place it is,
  * until its retention ends, and deleting the cell deletes it.
  *
  * @param users how many users left the cell within the audit retention; at least that many when `more` (a read looks at no more than [[UserMoveRepository.DepartureCap]] departures)
  * @param keptUntil the instant the history of the last of them ends, when the cell's database no longer holds it anyway
  */
case class CellAuditHistory(cell: CellId, users: Long, more: Boolean, keptUntil: Instant)

/** What deleting a cell did. `auditDiscarded` is the audit history the deletion destroyed, confirmed by the request; none when the
  * cell held none. */
enum CellDeletion:
  /** The cell is deleted. */
  case Deleted(auditDiscarded: Option[CellAuditHistory])

  /** The cell stays, closed, while its answers are copied to `heir`; it is deleted when that is done. */
  case Retiring(retirementId: UUID, heir: CellId, auditDiscarded: Option[CellAuditHistory])

/** What the cells' own state adds to their records in the topology answer (versolauth/versola#1051).
  *
  * @param users how many users the directory places in the cell, counted up to [[RetiredCell.HeldCap]]
  * @param usersMore there are more than `users`
  * @param usersEstimate about how many there are, for a cell counted past the cap: the store's estimate ([[UserRepository.estimateInCell]]), which may
  *   be stale; none for a cell under the cap, and when the store has no estimate above the cap. Shown to an operator, and nothing is decided on it
  * @param moving the moves leaving the cell that are not finished
  * @param arriving the moves into the cell that are not finished. A user of one is taken by no other move until it ends, so a draining cell
  *   with users left, none of them moving out and some of these is waiting for them: a move that is stuck on its way in keeps the drain open
  * @param departures what the cell says of its departures and of the refresh tokens and sessions it still answers `moved` for; `None` when it
  *   did not answer in time, which is not an error of the request
  * @param retirement the retirement of the cell under way, if there is one
  * @param auditHistory what the cell still holds of the audit history of users that moved out of it; none when it holds none
  * @param drainBlocked why a draining cell cannot be emptied now ([[CellDrain.NoOpenCell]], [[CellDrain.SettingsDiffer]],
  *   [[CellDrain.CellUnavailable]])
  * @param drainBlockedSettings with [[CellDrain.SettingsDiffer]], the names of the settings the draining cell differs in from the open cells
  * @param moveBlockers the users whose last move out of the cell failed for a reason repeating does not change ([[MoveError.blocking]]): how many, and
  *   the first few, so that a drain or a rebalance that cannot finish says why
  * @param movedPerMinute how many users left the cell per minute over the last few minutes ([[UserMoveSettings.movedPerMinute]]), read from the database, so
  *   that every instance says the same; none for a cell that is neither draining nor moving users, and when nobody left lately: the rate is then unknown
  * @param settingsDiffer the names of the settings in which the cell differs from another cell of its partition that answered; empty
  *   when it agrees with them, and for a cell that did not answer
  */
case class CellStatus(
    users: Long,
    usersMore: Boolean,
    usersEstimate: Option[Long],
    moving: Long,
    arriving: Long,
    departures: Option[AuthClient.DeparturesSummary],
    drainBlocked: Option[String],
    drainBlockedSettings: List[String],
    settingsDiffer: List[String],
    retirement: Option[CellRetirement],
    auditHistory: Option[CellAuditHistory],
    moveBlockers: MoveBlockers = MoveBlockers.none,
    movedPerMinute: Option[Double],
)

/** Partitions, regions and cells, and the region of an edge site (#557). The rules of what may be stored live here:
  * the tables hold whatever they are given.
  */
trait TopologyService:
  def get: Task[Topology]

  /** What [[get]] reads, as one read of one snapshot ([[TopologyRepository.getTopology]]): for an answer that is told to a caller together with
    * its version, which two reads of two instants would not make. */
  def snapshot: Task[Topology]

  /** Writes the partition of this central when it has none: `partition-id` of the configuration. A central serves one partition (a user is placed
    * among all its open cells and moved only inside a partition; another jurisdiction is a deployment of its own), so nobody creates one: it is there
    * from the first start, and there is no call that makes a second. Run at start, by every replica; the write is one `INSERT` that a row of the same
    * id turns into nothing.
    *
    * Fails, and so stops the start, when `partition-id` is not the id of a partition this central has: the id of a partition does not change, and a
    * central started against the database of another partition is a mistake to stop. */
  def ensurePartition: Task[Unit]

  /** In a partition that exists. */
  def createRegion(record: RegionRecord): IO[Throwable | TopologyError, Unit]

  /** Only a region with no cell and no edge site in it. */
  def deleteRegion(id: RegionId): IO[Throwable | TopologyError, Unit]

  /** In a region that exists, with well-formed addresses and certificates, a weight that is not negative and the key or two
    * keys the cell's `auth` signs with, each valid and in no other cell, edge or the configured `auth` (#1050). */
  def createCell(record: CellRecord): IO[Throwable | TopologyError, Unit]

  /** Everything but the id and the region: a cell stays where its database is. The keys are replaced, not added to: the
    * request carries the one or two the cell is to have from now on. */
  def updateCell(record: CellRecord): IO[Throwable | TopologyError, Unit]

  /** Replaces the handoff key of the cell: a new key that signs from a moment before now, and every key the cell had is deleted in the same
    * transaction, so that a seal signed with the old key is refused from the moment a cell has read the change (the procedure for a key that
    * may have leaked; the scheduled rotation, which keeps the old key published for a while, is [[HandoffKeyProcessor]]). Nothing tells the cells:
    * every instance of every cell polls the cells sync (`cells-refresh-interval`, 15 seconds by default) and has the change within one interval; until
    * then the cell's own `auth` signs with the old key, and what it seals is refused, and a seal signed with the old key is still taken by a cell
    * that has not read the change yet. @return the new key, the private half encrypted at rest;
    * [[TopologyError.Missing]] when the cell does not exist. */
  def rotateHandoffKey(id: CellId): IO[Throwable | TopologyError, CellHandoffKey]

  /** Deletes a `closed` cell that the directory places no user in: one that takes new users, or is still being emptied, holds users, and
    * a closed one may still hold some that were not moved out. Refused as well while a move from or to the cell is unfinished, while a
    * retirement is under way from or to it, and, in a partition with no other cell, while the cell reports that it still answers `moved` for
    * refresh tokens or browser sessions of users that were moved out of it (or does not answer, which says nothing).
    *
    * When the partition has another cell, the cell is not deleted at once: its answers `moved` are copied to an heir ([[CellHeirs]]: the
    * `heir` asked for, else an open cell of the partition, else any other one, never a cell that is being retired itself), which has to
    * agree with the cell in the settings a move depends on ([[CellFingerprints]]), by a retirement that the background job
    * ([[versola.central.users.CellRetirementProcessor]]) carries out, and the cell is deleted in one transaction when that is done: this
    * answers [[CellDeletion.Retiring]]. Until then it stays closed and cannot be opened.
    *
    * @param force delete now, without handing the answers over: the refresh tokens, sessions and users the cell answers `moved` for are then
    *   answered by nobody and stop working, but for those whose user went to the heir, which still holds the carried rows. The only way to
    *   delete the last cell of a partition that still answers for tokens or sessions: it has no heir, and what names it is unknown to the edge afterwards.
    * @param lost the cell is gone for good and its users with it (its database was lost, a stand is taken down): it is deleted at once although
    *   the directory still places users in it, and nothing can be read from it, so nothing is handed over. Those users stay in the directory, held by
    *   a cell that is not registered, so their identifiers stay taken and nothing can sign them in until they are deleted. Never the way to
    *   retire a cell that works: that is moving its users out. The state rule holds either way.
    *
    * A cell that users moved out of within the audit retention still holds their audit history, which stays in its database and nowhere else
    * ([[AuditSources]]); deleting the cell destroys it. Without `discardAudit` that is refused ([[TopologyError.AuditHistoryKept]], with the number of
    * users and the instant the history would have been kept until), with it the deletion goes on as it would. `lost` needs no `discardAudit`: the history is
    * as good as gone with the cell that held it. The count is still taken from the directory's record of the departures (`user_former_cells`, not from the
    * cell, which may not answer), and a deletion that destroys history is audited with the same note as `discardAudit` ([[CellDeletion.Deleted]]). No second check is made where a retirement deletes the cell: it starts only for a cell that holds no
    * user and is part of no unfinished move, and a user can leave only a cell the directory places them in, so nobody can leave it while it waits and
    * the history only shrinks (its departures expire).
    *
    * With `force` or `lost` the heir is still recorded when there is one: what names the deleted cell is routed to it, so a token or session
    * carried to the heir with its user keeps working there. A cell that was deleted is never registered again. */
  def deleteCell(id: CellId, lost: Boolean, force: Boolean, heir: Option[CellId], discardAudit: Boolean): IO[Throwable | TopologyError, CellDeletion]

  /** Cancels the retirement `id`: the cell stays registered and closed, and what the heir was given stays there (it expires). */
  def cancelRetirement(id: UUID): IO[Throwable | TopologyError, Unit]

  /** Orders the users the directory still places in the deleted cell `id` to be released: the users of a cell deleted as `lost`, who can sign in
    * nowhere and whose identifiers stay taken. The directory row of each, its identifiers and the events waiting for the cell are deleted in the
    * background, in batches ([[versola.central.users.UserMoveRepository.releaseOrphans]]), after which the addresses can be registered again, by new
    * users. It cannot be undone, which is why a deletion does not start it and an operator does. Ordering it again changes nothing.
    * [[TopologyError.Missing]] when `id` is not a deleted cell.
    *
    * @return how many users the cell holds now, which are the ones to be released */
  def releaseUsers(id: CellId): IO[Throwable | TopologyError, HeldUsers]

  /** How many users the directory still places in each deleted cell; a cell that holds none is not in the answer. */
  def retiredHeld: Task[Map[CellId, HeldUsers]]

  /** The status of every cell: its users, its unfinished moves, what it reports of its departures, and why a draining one is stuck. */
  def cellStatuses: Task[Map[CellId, CellStatus]]

  /** The region of one of the operator's own edges; `None` takes it out of any region. */
  def setEdgeRegion(edgeId: EdgeId, regionId: Option[RegionId]): IO[Throwable | TopologyError, Unit]

object TopologyService:
  /** The most users of a cell that a refusal to delete it counts; past it the refusal says "at least". */
  val ShownUsers = 1000L

  val live: URLayer[
    TopologyRepository & EdgeService & UserRepository & CentralConfig & UserMoveRepository & AuthClient & CellFingerprints &
      CellRetirementRepository & SecureRandom & SecurityService & AuditEvents,
    TopologyService,
  ] =
    ZLayer.fromZIO:
      Ref.make(Map.empty[CellId, HeldMemo]).flatMap: memo =>
        for
          repository <- ZIO.service[TopologyRepository]
          edges <- ZIO.service[EdgeService]
          users <- ZIO.service[UserRepository]
          config <- ZIO.service[CentralConfig]
          moves <- ZIO.service[UserMoveRepository]
          auth <- ZIO.service[AuthClient]
          fingerprints <- ZIO.service[CellFingerprints]
          retirements <- ZIO.service[CellRetirementRepository]
          secureRandom <- ZIO.service[SecureRandom]
          security <- ZIO.service[SecurityService]
          audit <- ZIO.service[AuditEvents]
        yield Impl(repository, edges, users, config, moves, auth, fingerprints, retirements, secureRandom, security, audit, memo)

  /** How many cells' statuses are worked out at once: each is a count, a read of the departures and a call to the cell. */
  val StatusParallelism = 4

  /** What a cell's status holds that costs a count, a read of its departures and a call to the cell, and when it was worked out. */
  final case class HeldMemo(at: Instant, held: Held)

  /** The users a cell holds, what it says of its departures, and the audit history of the users that left it. */
  final case class Held(
      users: Long,
      estimate: Option[Long],
      departures: Option[AuthClient.DeparturesSummary],
      history: Option[CellAuditHistory],
      blockers: MoveBlockers = MoveBlockers.none,
      movedPerMinute: Option[Double],
  )

  /** How long a cell is given to report its departures before the topology answer goes without them. */
  val SummaryTimeout = 3.seconds

  /** How many keys a cell is registered with: the one it signs with, and a second while the first is being replaced. */
  val MaxCellKeys = 2

  /** Ids no cell is registered under: `auth` is what the configured `auth` is known as while it has no cell id, and `central` is
    * the audience of the tokens an `auth` sends. A cell with either would be indistinguishable from them in a token's header or a log
    * line. */
  val ReservedCellIds: Set[String] = Set("auth", "central")

  /** Why a cell is not created in a state other than `closed`. */
  val CreatedClosed = "a cell is created closed: it is registered first and put into the open state with PUT /configuration/cells once it answers"

  /** What a cell's record has to satisfy whatever is stored already, in the order an operator would fix it. */
  private[topology] def problems(cell: CellRecord): Option[String] =
    List(
      Option.when(cell.weight < 0)("weight must not be negative"),
      address("internalUrl", cell.internalUrl, httpsOnly = false),
      address("serviceUrl", cell.serviceUrl, httpsOnly = false),
      cell.mtlsUrl.flatMap(address("mtlsUrl", _, httpsOnly = true)),
      cell.trustedCertificates.zipWithIndex.collectFirst:
        case (pem, index) if !isCertificate(pem) => s"trustedCertificates[$index] is not a PEM certificate"
      ,
      // The connection to a cell does not verify host names, so a CA pinned here would accept any certificate it issued, for any host.
      cell.trustedCertificates.zipWithIndex.collectFirst:
        case (pem, index) if isCa(pem) => s"trustedCertificates[$index] is a CA certificate: pin the cell's own certificate, not an authority"
      ,
      Option.when(cell.trustedCertificates.distinct.size != cell.trustedCertificates.size)("trustedCertificates names a certificate twice"),
    ).flatten.headOption

  /** What a cell's keys have to satisfy against what is registered elsewhere (#1050). Central decides who calls by the key that
    * verifies the token, so a key two parties hold would make one of them pass for the other.
    *
    * The configured `auth`'s keys are the cell's own when `auth.cell-id` names this very cell: that `auth` is the cell, and
    * registering it is how it comes to be known as one. For any other cell they are another party's and refused.
    *
    * @param others every cell but this one
    * @param configured `auth.public-keys`
    * @param configuredCell `auth.cell-id`
    * @param edges every registered edge, whose keys verify the tokens that carry an `edge_id`
    */
  private[topology] def keyProblems(
      cell: CellRecord,
      others: Vector[CellRecord],
      configured: List[Json.Obj],
      configuredCell: Option[CellId],
      edges: Vector[EdgeRecord],
  ): Option[String] =
    val keys = cell.publicKeys
    lazy val valid: List[Either[String, Json.Obj]] =
      keys.zipWithIndex.map((key, index) => EdgeSigningKey.validate(key, s"publicKeys[$index]"))
    lazy val prints = keys.map(EdgeSigningKey.thumbprint)
    lazy val kids = keys.flatMap(key => key.fields.collectFirst { case ("kid", Json.Str(kid)) => kid })
    lazy val configuredIsThisCell = configuredCell.contains(cell.id)
    lazy val configuredPrints = if configuredIsThisCell then Nil else configured.map(EdgeSigningKey.thumbprint)
    lazy val configuredKids =
      if configuredIsThisCell then Nil else configured.flatMap(key => key.fields.collectFirst { case ("kid", Json.Str(kid)) => kid })
    List(
      Option.when(keys.isEmpty)("publicKeys must name at least one key: a cell with none cannot call central"),
      Option.when(
        keys.size > MaxCellKeys,
      )(s"publicKeys names ${keys.size} keys, at most $MaxCellKeys: the second is only for as long as a key is being replaced"),
      valid.collectFirst { case Left(reason) => reason },
      Option.when(kids.distinct.size != kids.size)("publicKeys names a kid twice"),
      Option.when(prints.distinct.size != prints.size)("publicKeys names a key twice"),
      // the same rule the repository applies again, under its lock, when it writes the cell
      CellKeys.clash(cell, others),
      Option.when(prints.exists(configuredPrints.contains))("a key of publicKeys is one of the keys central is configured with for its auth"),
      Option.when(kids.exists(configuredKids.contains))("a kid of publicKeys is the kid of a key central is configured with for its auth"),
      edges.collectFirst:
        case edge if (edge.publicKey.toVector ++ edge.oldPublicKey.toVector).exists(known => prints.contains(EdgeSigningKey.thumbprint(known))) =>
          s"a key of publicKeys is registered for edge '${edge.id}'",
    ).flatten.headOption

  private def address(name: String, value: String, httpsOnly: Boolean): Option[String] =
    URL.decode(value).toOption match
      case Some(url) if url.host.exists(_.nonEmpty) && url.scheme.contains(Scheme.HTTPS) => None
      case Some(url) if url.host.exists(_.nonEmpty) && url.scheme.contains(Scheme.HTTP) && !httpsOnly => None
      case _ if httpsOnly => Some(s"$name must be an absolute https URL")
      case _ => Some(s"$name must be an absolute http or https URL")

  private def certificateOf(pem: String): Option[X509Certificate] =
    Option.when(pem.contains("-----BEGIN CERTIFICATE-----")):
      Try(CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)))).toOption
    .flatten.collect { case certificate: X509Certificate => certificate }

  private def isCertificate(pem: String): Boolean = certificateOf(pem).isDefined

  /** -1 is "not a CA" (`X509Certificate#getBasicConstraints`); anything else, `Int.MaxValue` for an unconstrained path included, is one. */
  private def isCa(pem: String): Boolean = certificateOf(pem).exists(_.getBasicConstraints != -1)

  class Impl(
      repository: TopologyRepository,
      edges: EdgeService,
      users: UserRepository,
      config: CentralConfig,
      moves: UserMoveRepository,
      auth: AuthClient,
      fingerprints: CellFingerprints,
      retirements: CellRetirementRepository,
      secureRandom: SecureRandom,
      security: SecurityService,
      audit: AuditEvents,
      memo: Ref[Map[CellId, HeldMemo]],
  ) extends TopologyService:
    override def get: Task[Topology] =
      for
        partitions <- repository.getPartitions
        regions <- repository.getRegions
        cells <- repository.getCells
        edgeRegions <- repository.getEdgeRegions
        retired <- repository.getRetiredCells
      yield Topology(partitions = partitions, regions = regions, cells = cells, edgeRegions = edgeRegions, retired = retired)

    override def snapshot: Task[Topology] = repository.getTopology

    override def ensurePartition: Task[Unit] =
      val wanted = PartitionId(config.partitionId)
      repository.getPartitions.flatMap: stored =>
        if stored.isEmpty then
          repository.createPartition(PartitionRecord(wanted)).flatMap(created => ZIO.when(created)(ZIO.logInfo(s"partition '$wanted' created"))).unit
        else if stored.exists(_.id == wanted) then ZIO.unit
        else
          ZIO.fail(
            IllegalStateException(
              s"partition-id is '$wanted', and the partition of this central is '${stored.map(_.id).mkString("', '")}': a central serves one partition and its id does not change",
            ),
          )

    override def createRegion(record: RegionRecord): IO[Throwable | TopologyError, Unit] =
      for
        partitions <- repository.getPartitions
        _ <- ZIO.fail(TopologyError.Invalid(s"partition '${record.partitionId}' does not exist"))
          .unless(partitions.exists(_.id == record.partitionId))
        created <- repository.createRegion(record)
        _ <- ZIO.fail(TopologyError.Conflict(s"region '${record.id}' already exists")).unless(created)
      yield ()

    override def deleteRegion(id: RegionId): IO[Throwable | TopologyError, Unit] =
      for
        topology <- get
        _ <- ZIO.fail(TopologyError.Missing(s"region '$id' does not exist")).unless(topology.regions.exists(_.id == id))
        cells = topology.cells.filter(_.regionId == id).map(_.id)
        sites = topology.edgeRegions.collect { case (edge, region) if region == id => edge }.toList.sorted
        _ <- ZIO.fail(TopologyError.Conflict(s"region '$id' still has cells in it: ${cells.mkString(", ")}")).when(cells.nonEmpty)
        _ <- ZIO.fail(TopologyError.Conflict(s"region '$id' still has edges in it: ${sites.mkString(", ")}")).when(sites.nonEmpty)
        _ <- repository.deleteRegion(id)
      yield ()

    override def createCell(record: CellRecord): IO[Throwable | TopologyError, Unit] =
      for
        _ <- ZIO.fail(TopologyError.Invalid(s"cell id '${record.id}' is reserved")).when(ReservedCellIds.contains(record.id))
        _ <- ZIO.foreachDiscard(problems(record))(reason => ZIO.fail(TopologyError.Invalid(reason)))
        regions <- repository.getRegions
        _ <- ZIO.fail(TopologyError.Invalid(s"region '${record.regionId}' does not exist")).unless(regions.exists(_.id == record.regionId))
        retired <- repository.getRetiredCells
        // A deleted cell's id is not used again, and neither is the id of a cell that was the heir of one: the heir may be deleted in turn with
        // no heir of its own, and the row that names it would then point at a new cell that has nothing to do with the old one. Every deleted cell
        // is in the table, with an heir or without one.
        _ <- ZIO.fail(TopologyError.Conflict(s"cell id '${record.id}' belongs to a cell that was deleted, or answers for one, and is not used again"))
          .when(retired.exists(row => row.cellId == record.id || row.heir.contains(record.id)))
        _ <- checkKeys(record)
        // The opening check asks the cell, and a cell that is being created is not registered yet, so no check could pass at creation: a cell is created closed
        // and put into the open state once it answers (`updateCell`), and any other state is refused here with that reason rather than with a failed check.
        _ <- ZIO.fail(TopologyError.Invalid(CreatedClosed)).unless(record.state == CellState.Closed)
        now <- Clock.instant
        handoffKey <- CellHandoffKey.generate(
          cell = record.id,
          signFrom = now.minus(CellHandoffKey.NowSkew),
          security = security,
          secureRandom = secureRandom,
          clientSecretsSecret = config.clientSecretsSecret,
        )
        created <- repository.createCell(record, handoffKey)
        _ <- created match
          case CellCreation.Created => ZIO.unit
          // decided again inside the transaction, under the lock that serialises the writes of cells' keys: another cell may have been given the key since the check above
          case CellCreation.KeyClash(reason) => ZIO.fail(TopologyError.Invalid(reason))
          case CellCreation.Exists => ZIO.fail(TopologyError.Conflict(s"cell '${record.id}' already exists"))
          // decided again inside the transaction: a retirement of the id may have committed since the check above
          case CellCreation.Retired =>
            ZIO.fail(TopologyError.Conflict(s"cell id '${record.id}' belongs to a cell that was deleted, or answers for one, and is not used again"))
        _ <- HandoffKeyEvents.record(audit, CentralAudit.CellHandoffKeyCreated, handoffKey)
      yield ()

    override def rotateHandoffKey(id: CellId): IO[Throwable | TopologyError, CellHandoffKey] =
      for
        now <- Clock.instant
        key <- CellHandoffKey.generate(
          cell = id,
          signFrom = now.minus(CellHandoffKey.NowSkew),
          security = security,
          secureRandom = secureRandom,
          clientSecretsSecret = config.clientSecretsSecret,
        )
        replaced <- repository.replaceHandoffKeys(key)
        _ <- ZIO.fail(TopologyError.Missing(s"cell '$id' does not exist")).unless(replaced)
        _ <- HandoffKeyEvents.countRotated(HandoffKeyEvents.Trigger.Request)
      yield key

    override def updateCell(record: CellRecord): IO[Throwable | TopologyError, Unit] =
      for
        _ <- ZIO.foreachDiscard(problems(record))(reason => ZIO.fail(TopologyError.Invalid(reason)))
        cells <- repository.getCells
        current <- ZIO.fromOption(cells.find(_.id == record.id)).orElseFail(TopologyError.Missing(s"cell '${record.id}' does not exist"))
        _ <-
          ZIO.fail(TopologyError.Invalid(s"cell '${record.id}' is in region '${current.regionId}' and stays there: a cell is where its database is"))
            .when(current.regionId != record.regionId)
        _ <- checkKeys(record)
        regions <- repository.getRegions
        // the cell is being deleted: it takes no users and is not emptied again, so it stays closed until the retirement is cancelled
        retiring <- retirements.all
        _ <- ZIO.fail(TopologyError.Conflict(s"cell '${record.id}' is being retired: it stays closed, cancel the retirement first"))
          .when(retiring.exists(_.cellId == record.id) && record.state != CellState.Closed)
        // put into the state that takes new users: it has to be configured as the others are
        _ <- ZIO.when(record.state == CellState.Open && current.state != CellState.Open)(
          checkOpening(record.id, record.regionId, regions, cells),
        )
        updated <- repository.updateCell(record)
        _ <- updated match
          case CellUpdate.Updated => ZIO.unit
          // decided again inside the transaction, under the lock that serialises the writes of cells' keys
          case CellUpdate.KeyClash(reason) => ZIO.fail(TopologyError.Invalid(reason))
          case CellUpdate.NoSuchCell => ZIO.fail(TopologyError.Missing(s"cell '${record.id}' does not exist"))
          // decided again inside the transaction, under the lock of the cell's row: a retirement may have been recorded since the check above
          case CellUpdate.Retiring =>
            ZIO.fail(TopologyError.Conflict(s"cell '${record.id}' is being retired: it stays closed, cancel the retirement first"))
      yield ()

    /** A cell put into the open state answers what it is configured with, and agrees with every other cell of its partition that answers.
      * @param registered the registered cells */
    private def checkOpening(
        cell: CellId,
        region: RegionId,
        regions: Vector[RegionRecord],
        registered: Vector[CellRecord],
    ): IO[Throwable | TopologyError, Unit] =
      for
        partitionOf = regions.map(known => known.id -> known.partitionId).toMap
        peers = registered.filter(other => other.id != cell && partitionOf.get(other.regionId).exists(partitionOf.get(region).contains))
        _ <- fingerprints.checkOpening(cell, peers.map(_.id)).catchAll:
          case FingerprintRefusal.Differ(settings) =>
            // By the answers the check has just had: which of the peers the cell is at odds with. None when the peers differ among
            // themselves only, and then every one of them is named.
            ZIO.filter(peers.map(_.id))(peer => fingerprints.check(Vector(cell, peer)).fold(_.isInstanceOf[FingerprintRefusal.Differ], _ => false))
              .flatMap(odd =>
                ZIO.fail(TopologyError.SettingsDiffer(settings = settings, cells = (if odd.nonEmpty then odd else peers.map(_.id)).toList)),
              )
          case FingerprintRefusal.Unavailable(unavailable) => ZIO.fail(TopologyError.CellUnavailable(unavailable))
      yield ()

    /** Against the stored cells, as they are now rather than as a cache last saw them (a key registered a moment ago is not to be
      * registered again), and the registered edges. */
    private def checkKeys(record: CellRecord): IO[Throwable | TopologyError, Unit] =
      for
        cells <- repository.getCells
        registered <- edges.getAllEdges
        _ <- ZIO.foreachDiscard(keyProblems(record, cells.filter(_.id != record.id), config.auth.publicKeys, config.auth.cellId, registered)):
          reason =>
            ZIO.fail(TopologyError.Invalid(reason))
      yield ()

    override def deleteCell(
        id: CellId,
        lost: Boolean,
        force: Boolean,
        heir: Option[CellId],
        discardAudit: Boolean,
    ): IO[Throwable | TopologyError, CellDeletion] =
      for
        cells <- repository.getCells
        regions <- repository.getRegions
        current <- ZIO.fromOption(cells.find(_.id == id)).orElseFail(TopologyError.Missing(s"cell '$id' does not exist"))
        _ <- ZIO.fail(TopologyError.Conflict(s"cell '$id' is ${current.state.code}: only a closed cell is deleted"))
          .when(current.state != CellState.Closed)
        under <- retirements.all
        _ <- ZIO.fail(TopologyError.Conflict(s"cell '$id' is being retired: wait for it, or cancel the retirement"))
          .when(under.exists(_.cellId == id))
        _ <- ZIO.fail(TopologyError.Conflict(
          s"cell '$id' is the heir of the retirement of cell '${under.find(_.heir == id).fold("")(_.cellId)}': wait for it, or cancel it",
        ))
          .when(under.exists(_.heir == id))
        // the refusal names the number, but a read of the whole cell is not worth it: up to ShownUsers it is exact, past that it says "at least"
        held <- if lost then ZIO.succeed(0L) else users.countInCellUpTo(id, withUnplaced = config.auth.cellId.contains(id), cap = ShownUsers)
        // a user a drain cannot move stays whatever the operator waits for: the refusal says so, or "moved out first" reads as "wait"
        blocked <- if held > 0 then moves.blockedIn(id, MoveBlockers.Shown).map(_.users) else ZIO.succeed(0L)
        _ <- ZIO.fail(TopologyError.Conflict(
          s"cell '$id' still holds ${
              if held >= ShownUsers then s"at least $held" else held.toString
            } user(s) in the directory: they are moved out first${
              if blocked > 0 then
                s"; $blocked of them cannot be moved by a drain (moveBlockers of the cell names them and why): fix the cause and start their move yourself"
              else ""
            }",
        )).when(held > 0)
        _ <- ZIO.unless(lost)(checkNoMoves(id))
        // read after the two checks above: a user that left the cell before them is counted, and none can leave it after
        history <- auditHistoryOf(id)
        // a lost cell is deleted with what it held, and the history of the users that left it goes with it: the console's dialog says how many
        // (the cell's status), and the deletion is audited with the same note as `discardAudit`, with no second refusal for a cell that is gone
        _ <- ZIO.foreachDiscard(history)(kept => ZIO.fail(TopologyError.AuditHistoryKept(kept)).unless(discardAudit || lost))
        discarded = history
        chosen <- ZIO.fromEither(CellHeirs.choose(current, cells, regions, under.map(_.cellId).toSet, heir))
        // the heir is asked for what the cell is configured with only when something is copied to it
        deletion <-
          if lost || force then deleteNow(id, chosen, lost, discarded)
          else
            chosen match
              case Some(first) => startRetirement(current, heirsToTry(current, cells, regions, under, heir, first), discarded)
              case None =>
                // the last cell of its partition: nobody takes over its answers, so it says whether it still has some
                checkNothingAnswered(id) *> deleteNow(id, None, lost = false, discarded)
      yield deletion

    /** The heir asked for, or the cell [[CellHeirs.choose]] chose first and then the others in the order it prefers them: the first of them that
      * agrees with the cell in its settings is the heir. */
    private def heirsToTry(
        cell: CellRecord,
        cells: Vector[CellRecord],
        regions: Vector[RegionRecord],
        under: Vector[CellRetirement],
        asked: Option[CellId],
        first: CellId,
    ): Vector[CellId] =
      if asked.isDefined then Vector(first)
      else first +: CellHeirs.candidates(cell, cells, regions, under.map(_.cellId).toSet).map(_.id).filterNot(_ == first)

    private def deleteNow(
        id: CellId,
        heir: Option[CellId],
        lost: Boolean,
        discarded: Option[CellAuditHistory],
    ): IO[Throwable | TopologyError, CellDeletion] =
      for
        now <- Clock.instant
        result <- repository.retireCell(id, heir, retirement = None, lost = lost, unplacedHere = config.auth.cellId.contains(id), now = now)
        _ <- retired(id, result)
      yield CellDeletion.Deleted(discarded)

    override def retiredHeld: Task[Map[CellId, HeldUsers]] =
      users.countInRetiredCells(RetiredCell.HeldCap + 1).map(_.view.mapValues(HeldUsers.of).toMap)

    override def releaseUsers(id: CellId): IO[Throwable | TopologyError, HeldUsers] =
      for
        now <- Clock.instant
        ordered <- repository.orderRelease(id, now)
        _ <- ZIO.fail(TopologyError.Missing(s"'$id' is not a cell that was deleted")).unless(ordered)
        held <- retiredHeld
      yield held.getOrElse(id, HeldUsers.none)

    /** What the transaction that deletes a cell refused, as the refusal of the request. */
    private def retired(id: CellId, result: RetireResult): IO[TopologyError, Unit] = result match
      case RetireResult.Retired => ZIO.unit
      case RetireResult.NoSuchCell => ZIO.fail(TopologyError.Missing(s"cell '$id' does not exist"))
      case RetireResult.NotClosed => ZIO.fail(TopologyError.Conflict(s"cell '$id' is not closed any more: only a closed cell is deleted"))
      case RetireResult.NoSuchRetirement => ZIO.fail(TopologyError.Conflict(s"the retirement of cell '$id' was cancelled"))
      case RetireResult.HeirGone => ZIO.fail(TopologyError.Conflict(s"the heir of cell '$id' is not registered any more"))
      case RetireResult.HoldsUsers => ZIO.fail(TopologyError.Conflict(s"cell '$id' still holds user(s) in the directory: they are moved out first"))
      case RetireResult.MoveInProgress =>
        ZIO.fail(TopologyError.Conflict(s"cell '$id' is part of a move of a user that is not finished: wait for it"))
      case RetireResult.HeirRetiring => ZIO.fail(TopologyError.Conflict(s"the heir of cell '$id' is being retired itself: wait for it, or cancel it"))
      case RetireResult.IsHeir =>
        ZIO.fail(TopologyError.Conflict(s"cell '$id' is the heir of a retirement that is under way: wait for it, or cancel it"))

    /** Records the retirement with the first of `heirs` that agrees with the cell in the settings a move depends on; none that does is the refusal
      * a move to it would have had. */
    private def startRetirement(
        cell: CellRecord,
        heirs: Vector[CellId],
        discarded: Option[CellAuditHistory],
    ): IO[Throwable | TopologyError, CellDeletion] =
      for
        agreed <- ZIO.foreach(heirs)(heir => fingerprints.check(Vector(cell.id, heir)).either.map(heir -> _))
        accepted <- ZIO.fromOption(agreed.collectFirst { case (heir, Right(_)) => heir }).orElse:
          agreed.collectFirst { case (_, Left(refusal)) => refusal } match
            case Some(FingerprintRefusal.Differ(settings)) =>
              val names = agreed.collect { case (_, Left(FingerprintRefusal.Differ(names))) => names }.flatten.distinct.sorted
              ZIO.fail(
                TopologyError.SettingsDiffer(
                  settings = if names.nonEmpty then names.toList else settings,
                  cells = agreed.collect { case (heir, Left(_: FingerprintRefusal.Differ)) => heir }.toList,
                ),
              )
            case Some(FingerprintRefusal.Unavailable(unavailable)) => ZIO.fail(TopologyError.CellUnavailable(unavailable))
            case None => ZIO.fail(TopologyError.Invalid(s"cell '${cell.id}' has no heir"))
        now <- Clock.instant
        id <- secureRandom.nextUUIDv7
        started <- retirements.create(
          CellRetirement(
            id = id,
            cellId = cell.id,
            heir = accepted,
            state = RetirementState.Running,
            cursor = None,
            copied = 0L,
            total = None,
            attempts = 0,
            failure = None,
            notBefore = now,
            startedAt = now,
            updatedAt = now,
          ),
        )
        // The same rules as above, decided again inside the transaction that records the retirement, under the locks of both cells' rows: what
        // was read before may have changed with another request.
        _ <- started match
          case RetirementStart.Started => ZIO.unit
          case RetirementStart.CellRetiring =>
            ZIO.fail(TopologyError.Conflict(s"cell '${cell.id}' is being retired: wait for it, or cancel the retirement"))
          case RetirementStart.HeirRetiring =>
            ZIO.fail(TopologyError.Conflict(s"cell '$accepted' is being retired itself and cannot take over: wait for it, or cancel it"))
          case RetirementStart.CellIsHeir =>
            ZIO.fail(TopologyError.Conflict(s"cell '${cell.id}' is the heir of a retirement that is under way: wait for it, or cancel it"))
          case RetirementStart.Gone =>
            ZIO.fail(TopologyError.Conflict(s"cell '${cell.id}' or its heir '$accepted' is not registered any more"))
          case RetirementStart.NotClosed =>
            ZIO.fail(TopologyError.Conflict(s"cell '${cell.id}' is not closed any more: only a closed cell is deleted"))
      yield CellDeletion.Retiring(id, accepted, discarded)

    override def cancelRetirement(id: UUID): IO[Throwable | TopologyError, Unit] =
      retirements.cancel(id).someOrFail(TopologyError.Missing(s"retirement '$id' does not exist")).unit

    private def checkNoMoves(id: CellId): IO[Throwable | TopologyError, Unit] =
      moves.involvesUnfinished(id).flatMap: involved =>
        ZIO.fail(TopologyError.Conflict(s"cell '$id' is part of a move of a user that is not finished: wait for it")).when(involved).unit

    /** What `cell` holds of the audit history of users that moved out of it, within the audit retention: one bounded read of that cell. */
    private def auditHistoryOf(cell: CellId): Task[Option[CellAuditHistory]] =
      Clock.instant.flatMap: now =>
        moves.departuresOf(cell, now.minus(AuditSources.Retention), UserMoveRepository.DepartureCap).map(_.map: departures =>
          CellAuditHistory(
            cell = cell,
            users = departures.users,
            more = departures.more,
            keptUntil = departures.lastLeftAt.plus(AuditSources.Retention),
          ))

    /** A cell with no heir says it answers for nothing, or is deleted with `force`. */
    private def checkNothingAnswered(id: CellId): IO[Throwable | TopologyError, Unit] =
      summaryOf(id).flatMap:
        case None =>
          ZIO.fail(
            TopologyError.Conflict(
              s"cell '$id' did not say whether it still answers for refresh tokens or sessions of moved users: try again, or force=true",
            ),
          )
        case Some(summary) if summary.tokens + summary.sessions > 0 =>
          ZIO.fail(
            TopologyError.Conflict(
              s"cell '$id' is the last of its partition and still answers for ${summary.tokens} refresh token(s) and ${summary.sessions} session(s) of users moved out of it: " +
                "force=true deletes it and makes them invalid",
            ),
          )
        case Some(_) => ZIO.unit

    /** What the cell says of its departures; `None` when it does not answer in [[TopologyService.SummaryTimeout]]. The failure is
      * deliberately not the request's: it is logged, and the caller decides what the absence means. */
    private def summaryOf(cell: CellId): Task[Option[AuthClient.DeparturesSummary]] =
      auth.departuresSummary(cell).timeout(TopologyService.SummaryTimeout).catchAllCause: cause =>
        ZIO.logWarningCause(s"cell '$cell' did not report its departures", cause).as(None)

    override def cellStatuses: Task[Map[CellId, CellStatus]] =
      for
        cells <- repository.getCells
        regions <- repository.getRegions
        moving <- moves.unfinishedFromCounts
        arriving <- moves.unfinishedToCounts
        retiring <- retirements.all
        partitionOf = regions.map(region => region.id -> region.partitionId).toMap
        // the cells of each partition, compared with one another; a cell in no partition is compared with none
        differing <- ZIO.foreach(cells.groupBy(cell => partitionOf.get(cell.regionId)).collect { case (Some(_), group) => group }.toVector)(group =>
          fingerprints.differences(group.map(_.id)),
        ).map(_.flatten.toMap)
        statuses <- ZIO.withParallelism(TopologyService.StatusParallelism)(ZIO.foreachPar(cells): cell =>
          for
            held <- heldOf(cell.id, moving = cell.state == CellState.Draining || moving.getOrElse(cell.id, 0L) > 0)
            noOpen = CellDrain.blocked(cell, cells, regions)
            bySettings <-
              if noOpen.isDefined then ZIO.none
              else CellDrain.blockedBySettings(cell, CellDrain.takers(CellDrain.candidates(cell, cells, regions)), fingerprints)
          yield cell.id -> CellStatus(
            users = HeldUsers.of(held.users).users,
            usersMore = HeldUsers.of(held.users).more,
            usersEstimate = held.estimate,
            moving = moving.getOrElse(cell.id, 0L),
            arriving = arriving.getOrElse(cell.id, 0L),
            departures = held.departures,
            drainBlocked = noOpen.orElse(bySettings.map(_._1)),
            drainBlockedSettings = bySettings.fold(Nil)(_._2),
            settingsDiffer = differing.getOrElse(cell.id, Nil),
            retirement = retiring.find(_.cellId == cell.id),
            auditHistory = held.history,
            moveBlockers = held.blockers,
            movedPerMinute = held.movedPerMinute,
          ))
        // a cell that is gone is not kept
        _ <- memo.update(_.filter((id, _) => cells.exists(_.id == id)))
      yield statuses.toMap

    /** The part of a cell's status that costs a count, a read of the departures and a call to the cell, as it was worked out within
      * [[UserMoveSettings.cellStatusTtl]], so that a console that polls does not repeat it. Only the status is memoised: the checks of a deletion
      * ([[deleteCell]]) read what they decide on themselves. */
    private def heldOf(cell: CellId, moving: Boolean): Task[Held] =
      for
        now <- Clock.instant
        known <- memo.get.map(_.get(cell).filter(entry => now.isBefore(entry.at.plus(config.userMoves.cellStatusTtl))))
        held <- known.fold(
          for
            // up to the cap and one more, which is how "more" is known: a count of every row of a large cell is not worth a poll of the console
            count <- users.countInCellUpTo(cell, withUnplaced = config.auth.cellId.contains(cell), cap = RetiredCell.HeldCap + 1L)
            // past the cap the number shown is the store's estimate, when it has one. It is only shown: a status that could not read it goes without
            estimate <-
              if HeldUsers.of(count).more then
                users.estimateInCell(cell, withUnplaced = config.auth.cellId.contains(cell)).map(HeldUsers.shownEstimate)
                  .catchAllCause(cause => ZIO.logWarningCause(s"the estimate of the users of cell '$cell' could not be read", cause).as(None))
              else ZIO.none
            departures <- summaryOf(cell)
            history <- auditHistoryOf(cell)
            blockers <- moves.blockedIn(cell, MoveBlockers.Shown)
            // the rate is read for a cell that is being emptied, and only then: it is a read of the recent departures
            rate <-
              if moving then
                moves.departureWindow(
                  cell,
                  now.minus(UserMoveSettings.RateWindow),
                  UserMoveSettings.RateCap,
                ).map(UserMoveSettings.movedPerMinute(_, now))
              else ZIO.none
            held = Held(users = count, estimate = estimate, departures = departures, history = history, blockers = blockers, movedPerMinute = rate)
            _ <- memo.update(_ + (cell -> HeldMemo(at = now, held = held)))
          yield held,
        )(entry => ZIO.succeed(entry.held))
      yield held

    override def setEdgeRegion(edgeId: EdgeId, regionId: Option[RegionId]): IO[Throwable | TopologyError, Unit] =
      for
        edge <- edges.findFresh(edgeId).someOrFail(TopologyError.Missing(s"edge '$edgeId' does not exist"))
        _ <- ZIO.fail(TopologyError.Invalid(s"edge '$edgeId' is a partner's: only the operator's own edge sites are in a region"))
          .when(edge.groupKind != EdgeGroupKind.FirstParty)
        regions <- repository.getRegions
        _ <- ZIO.foreachDiscard(regionId): region =>
          ZIO.fail(TopologyError.Invalid(s"region '$region' does not exist")).unless(regions.exists(_.id == region))
        updated <- repository.setEdgeRegion(edgeId, regionId)
        _ <- ZIO.fail(TopologyError.Missing(s"edge '$edgeId' does not exist")).unless(updated)
      yield ()
