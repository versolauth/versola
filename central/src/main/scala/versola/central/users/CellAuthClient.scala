package versola.central.users

import versola.central.antifraud.*
import versola.central.audit.{AuthAuditError, UserAuditEventsQuery, UserAuditEventsResponse}
import versola.central.configuration.clients.ClientId
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.{CellId, CellRecord, CellRegistry}
import versola.util.{Email, Patch, Phone}
import zio.http.URL
import zio.json.ast.Json
import zio.{Cause, IO, Task, UIO, ZIO}

import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/** Central's calls to `auth` once there are several of them (versolauth/versola#547, Phase 2 step 3): a call about a user
  * goes to the cell that holds the user, which central's own directory says (versolauth/versola#1041), so no cell is
  * asked where the user is and none answers "elsewhere".
  *
  *  - A user of no cell, a user of the cell the configured `auth` names itself (`auth.cell-id`) while that cell is not
  *    registered, and a user the directory does not have go to the `auth` central is configured with, as every call did.
  *  - A user of any other cell that is not registered (one removed as lost) is in no database central can reach: a call about
  *    it fails with [[AuthClient.CellNotRegistered]] and is not sent to the configured `auth`, which never held the user. A
  *    deletion has nothing left to delete there and succeeds, so the directory can let the user go.
  *  - The nudge to read the configuration again goes to every cell, and to the configured `auth` unless it is one of them:
  *    each has its own caches.
  *  - The antifraud policy is central's own and no cell is written to. A check of an entry or of the settings is
  *    answered by the configured `auth`; what an entry matched, how often it fired and a reset of the counters are each
  *    cell's own and go to every cell. The rule names and the status are those of the configured `auth`.
  *
  * @param configuredCell the cell id the configured `auth` has, if any
  * @param at the client of a cell at its service address, which sends the cell, and the cell only, a token made for it
  *   (the cell's id is the audience, #1050); one is kept for each registered cell and address, and is dropped when the cell is deleted or its address changes
  * @param registry the registered cells, as every replica has them in memory
  */
final class CellAuthClient(
    configured: AuthClient,
    configuredCell: Option[CellId],
    at: (URL, CellId) => AuthClient,
    users: UserRepository,
    registry: CellRegistry,
) extends AuthClient:
  private val clients = ConcurrentHashMap[(CellId, String), AuthClient]()

  /** The registered cells the clients were last compared against: the registry hands out the same vector until a notification replaces it. */
  private val seen = AtomicReference[Vector[CellRecord]](Vector.empty)

  /** How many clients are kept: one for each registered cell and address that was called, and no more. */
  private[users] def clientCount: Int = clients.size

  /** The cells as the registry has them (read from its memory, not from the database: a cell registered or changed is here within one notification),
    * and, when they are not the ones the clients were last compared against, the clients of a cell that is not registered any more, or at another
    * address, are dropped. */
  private def current: UIO[Vector[CellRecord]] =
    registry.all.tap: cells =>
      ZIO.succeed:
        if seen.get().ne(cells) then
          seen.set(cells)
          val live = cells.map(cell => (cell.id, cell.serviceUrl)).toSet
          clients.keySet().removeIf(key => !live.contains(key))
          ()

  private def clientOf(cell: CellRecord): Task[AuthClient] =
    ZIO.fromEither(URL.decode(cell.serviceUrl))
      .mapBoth(
        error => RuntimeException(s"cell '${cell.id}' has an invalid address: ${error.getMessage}"),
        url => clients.computeIfAbsent((cell.id, cell.serviceUrl), _ => at(url, cell.id)),
      )

  /** The `auth` that holds the user. */
  private def of(id: UserId): Task[AuthClient] =
    users.find(id).map(_.flatMap(_.cellId)).flatMap:
      case None => ZIO.succeed(configured)
      case Some(cell) => ofCell(cell)

  /** The `auth` of a cell: its own client when it is registered, the configured `auth` when the cell is the one that `auth` is. */
  private def ofCell(cell: CellId): Task[AuthClient] =
    current.map(_.find(_.id == cell)).flatMap:
      case Some(registered) => clientOf(registered)
      case None if configuredCell.contains(cell) => ZIO.succeed(configured)
      case None => ZIO.fail(AuthClient.CellNotRegistered(cell))

  /** A deletion in a cell that is gone has nothing to delete. */
  private def goneIsDeleted(deletion: Task[Unit]): Task[Unit] =
    deletion.catchSome { case _: AuthClient.CellNotRegistered => ZIO.unit }

  override def upsertUser(id: UserId, version: UUID, email: Option[Email], phone: Option[Phone], login: Option[Login]): Task[Unit] =
    of(id).flatMap(_.upsertUser(id, version, email, phone, login))

  override def patchUser(
      id: UserId,
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  ): Task[Unit] =
    of(id).flatMap(_.patchUser(id, version, email, phone, login))

  override def updateUserRoles(userId: UserId, tenantId: TenantId, add: Set[RoleId], remove: Set[RoleId]): Task[Unit] =
    of(userId).flatMap(_.updateUserRoles(userId, tenantId, add, remove))

  override def deleteUser(userId: UserId): Task[Unit] =
    goneIsDeleted(of(userId).flatMap(_.deleteUser(userId)))

  override def deleteUserOf(cell: Option[CellId], userId: UserId): Task[Unit] =
    cell match
      case None => configured.deleteUser(userId)
      case Some(id) => goneIsDeleted(ofCell(id).flatMap(_.deleteUser(userId)))

  /** The client of a cell that is registered; a call of a move is not routed by the user and never falls back to the configured
    * `auth`, which would be the wrong database. */
  private def registered(cell: CellId): Task[AuthClient] =
    current.map(_.find(_.id == cell)).flatMap:
      case None => ZIO.fail(AuthClient.CellNotRegistered(cell))
      case Some(record) => clientOf(record).mapError(_ => AuthClient.CellNotRegistered(cell))

  override def depart(cell: CellId, userId: UserId, to: CellId, moveId: UUID): Task[Unit] =
    registered(cell).flatMap(_.depart(cell, userId, to, moveId))

  override def exportDeparture(cell: CellId, userId: UserId, liveAt: Option[Instant]): Task[AuthClient.DepartureExport] =
    registered(cell).flatMap(_.exportDeparture(cell, userId, liveAt))

  override def departureDigest(cell: CellId, userId: UserId, liveAt: Instant): Task[String] =
    registered(cell).flatMap(_.departureDigest(cell, userId, liveAt))

  override def arrive(cell: CellId, userId: UserId, from: CellId, moveId: UUID, envelope: String): Task[Unit] =
    registered(cell).flatMap(_.arrive(cell, userId, from, moveId, envelope))

  override def keepArrival(cell: CellId, userId: UserId, moveId: UUID): Task[Unit] =
    registered(cell).flatMap(_.keepArrival(cell, userId, moveId))

  override def completeDeparture(cell: CellId, userId: UserId, moveId: UUID, digest: String, liveAt: Instant): Task[Unit] =
    registered(cell).flatMap(_.completeDeparture(cell, userId, moveId, digest, liveAt))

  override def cancelDeparture(cell: CellId, userId: UserId, moveId: UUID): Task[Unit] =
    registered(cell).flatMap(_.cancelDeparture(cell, userId, moveId))

  override def discardArrival(cell: CellId, userId: UserId, from: CellId, moveId: UUID): Task[Unit] =
    registered(cell).flatMap(_.discardArrival(cell = cell, userId = userId, from = from, moveId = moveId))

  override def departuresSummary(cell: CellId): Task[AuthClient.DeparturesSummary] =
    registered(cell).flatMap(_.departuresSummary(cell))

  override def exportTombstones(cell: CellId, retirementId: UUID, to: CellId, after: Option[String], limit: Int): Task[AuthClient.TombstoneExport] =
    registered(cell).flatMap(_.exportTombstones(cell, retirementId, to, after, limit))

  override def importTombstones(cell: CellId, retirementId: UUID, from: CellId, after: Option[String], envelope: String): Task[Unit] =
    registered(cell).flatMap(_.importTombstones(cell, retirementId, from, after, envelope))

  override def fingerprints(cell: CellId): Task[Map[String, String]] =
    registered(cell).flatMap(_.fingerprints(cell))

  override def getUser(id: UserId): Task[Option[AuthClient.UserDto]] =
    of(id).flatMap(_.getUser(id))

  override def getUserClaims(id: UserId): Task[Option[Json.Obj]] =
    of(id).flatMap(_.getUserClaims(id))

  override def patchUserClaims(id: UserId, patch: Json.Obj): Task[Unit] =
    of(id).flatMap(_.patchUserClaims(id, patch))

  override def getUserRoles(id: UserId, tenantId: TenantId): Task[List[RoleId]] =
    of(id).flatMap(_.getUserRoles(id, tenantId))

  override def getUserSessions(id: UserId): Task[List[AuthClient.SessionDto]] =
    of(id).flatMap(_.getUserSessions(id))

  override def getUserDevices(id: UserId): Task[List[AuthClient.DeviceDto]] =
    of(id).flatMap(_.getUserDevices(id))

  override def forgetUserAgent(userId: UserId, userAgentId: String): Task[Boolean] =
    of(userId).flatMap(_.forgetUserAgent(userId, userAgentId))

  override def invalidateSession(userId: UserId): Task[Unit] =
    of(userId).flatMap(_.invalidateSession(userId))

  override def endSession(userId: UserId, sessionId: String): Task[Boolean] =
    of(userId).flatMap(_.endSession(userId, sessionId))

  override def supersedeSession(userId: UserId, sessionId: String): Task[Boolean] =
    of(userId).flatMap(_.supersedeSession(userId, sessionId))

  override def revokeRefreshTokens(userId: UserId, clientId: ClientId): Task[Unit] =
    of(userId).flatMap(_.revokeRefreshTokens(userId, clientId))

  override def getUserRefreshTokens(id: UserId): Task[List[AuthClient.RefreshTokenDto]] =
    of(id).flatMap(_.getUserRefreshTokens(id))

  override def resetUserLimits(userId: UserId, tenantId: TenantId, email: Option[Email], phone: Option[Phone]): Task[Unit] =
    of(userId).flatMap(_.resetUserLimits(userId, tenantId, email, phone))

  override def listPasskeys(userId: UserId): Task[List[PasskeyInfo]] =
    of(userId).flatMap(_.listPasskeys(userId))

  override def renamePasskey(userId: UserId, credentialId: String, name: Option[String]): Task[Unit] =
    of(userId).flatMap(_.renamePasskey(userId, credentialId, name))

  override def deletePasskey(userId: UserId, credentialId: String): Task[Unit] =
    of(userId).flatMap(_.deletePasskey(userId, credentialId))

  override def resetPassword(userId: UserId, expiresInSeconds: Long, channel: Option[DeliveryChannel]): Task[Option[String]] =
    of(userId).flatMap(_.resetPassword(userId, expiresInSeconds, channel))

  override def setPassword(userId: UserId, password: String): Task[Unit] =
    of(userId).flatMap(_.setPassword(userId, password))

  override def getUserAuditEvents(userId: UserId, query: UserAuditEventsQuery): IO[AuthAuditError | Throwable, UserAuditEventsResponse] =
    of(userId).flatMap(_.getUserAuditEvents(userId, query))

  override def getUserAuditSummary(userId: UserId, from: Option[Instant], to: Option[Instant]): IO[AuthAuditError | Throwable, Json.Obj] =
    of(userId).flatMap(_.getUserAuditSummary(userId, from, to))

  override def getUserAuditEventsOf(
      cell: CellId,
      userId: UserId,
      query: UserAuditEventsQuery,
  ): IO[AuthAuditError | Throwable, UserAuditEventsResponse] =
    ofCell(cell).flatMap(_.getUserAuditEvents(userId, query))

  override def getUserAuditSummaryOf(
      cell: CellId,
      userId: UserId,
      from: Option[Instant],
      to: Option[Instant],
  ): IO[AuthAuditError | Throwable, Json.Obj] =
    ofCell(cell).flatMap(_.getUserAuditSummary(userId, from, to))

  /** Any `auth` can say whether an entry is valid (the rule and the key of the hash are the same in all): the configured one, and
    * a cell in its place while it does not answer, so that one `auth` being down does not stop an operator from listing a value. */
  override def checkAntifraudListEntry(entry: ListEntryCheck): IO[AntifraudListError | Throwable, CheckedListEntry] =
    named.flatMap:
      // One `auth` and no cell: its failure is the failure of the call, as it was before there were cells.
      case Vector((_, only)) => only.checkAntifraudListEntry(entry)
      case clients =>
        def ask(left: List[(CellId, AuthClient)], silent: List[CellId]): IO[AntifraudListError | Throwable, CheckedListEntry] =
          left match
            case Nil => ZIO.fail(AntifraudListError.CellUnavailable(cells = silent.reverse, applied = Nil))
            case (cell, client) :: rest =>
              client.checkAntifraudListEntry(entry).catchSome { case error: Throwable => unanswered(cell, error) *> ask(rest, cell :: silent) }
        // The configured `auth` first, as before.
        ask(clients.toList.sortBy((cell, _) => !configuredCell.contains(cell)), Nil)

  /** Every cell is asked, and what the entry matched is the sum. They agree on the value (it is normalised by the same
    * rule, and a phone is hashed with the key they share), so the first one's is answered. A cell that does not answer fails
    * the call with its name ([[AntifraudListError.CellUnavailable]]): a sum without it would understate what the entry matches. */
  override def previewAntifraudListEntry(entry: ListEntryCheck): IO[AntifraudListError | Throwable, CheckedListEntry] =
    ofEvery(_.previewAntifraudListEntry(entry)).flatMap: (answers, silent) =>
      if silent.nonEmpty then ZIO.fail(AntifraudListError.CellUnavailable(cells = silent, applied = Nil))
      else
        val previews = answers.flatMap(_._2.preview)
        ZIO.succeed:
          CheckedListEntry(
            value = answers.head._2.value,
            preview = Option.when(previews.nonEmpty):
              PreviewResponse(
                // A kind of value the event log has no column for is counted by no cell.
                matched = Option.when(previews.exists(_.matched.isDefined))(previews.flatMap(_.matched).sum),
                total = previews.map(_.total).sum,
              ),
          )

  override def antifraudListHits(ids: List[UUID]): Task[List[ListHits]] =
    every.flatMap: clients =>
      ZIO.foreachPar(clients): client =>
        client.antifraudListHits(ids).catchAll: error =>
          ZIO.logWarningCause("a cell did not answer how often the antifraud list entries matched; its hits are left out", Cause.fail(error)).as(Nil)
    .map: answers =>
      answers.flatten.groupMapReduce(_.id)(identity)((a, b) =>
        ListHits(id = a.id, count = a.count + b.count, lastAt = if a.lastAt.isAfter(b.lastAt) then a.lastAt else b.lastAt),
      ).values.toList

  override def checkAntifraudSettings(check: SettingsCheck): IO[AntifraudListError | Throwable, AntifraudSettings] =
    configured.checkAntifraudSettings(check)

  /** Every cell clears its own counters. One that cannot be reached fails the call, with its name and the names of the cells
    * that did clear theirs: an operator who cleared a number must not be told it is done while a cell still refuses it, nor that
    * nothing was done where it was. */
  override def resetAntifraudCounters(request: ResetCountersRequest): IO[AntifraudListError | Throwable, ResetCountersResponse] =
    ofEvery(_.resetAntifraudCounters(request)).flatMap: (answers, silent) =>
      if silent.nonEmpty then ZIO.fail(AntifraudListError.CellUnavailable(cells = silent, applied = answers.map(_._1)))
      else ZIO.succeed(ResetCountersResponse(answers.map(_._2.generation).max))

  override def antifraudRules: IO[AntifraudListError | Throwable, AntifraudRulesResponse] = configured.antifraudRules

  override def antifraudStatus: IO[AntifraudListError | Throwable, AntifraudInstanceStatus] = configured.antifraudStatus

  override def antifraudStatusOfCells: Task[List[AntifraudCellStatus]] =
    current.flatMap: cells =>
      ZIO.foreachPar(cells.toList): cell =>
        clientOf(cell).flatMap(_.antifraudStatus).fold(
          {
            case error: Throwable => AntifraudCellStatus(cell = cell.id, status = None, error = Some(reasonOf(error)))
            case refusal: AntifraudListError => AntifraudCellStatus(cell = cell.id, status = None, error = Some(refusal.toString))
          },
          status => AntifraudCellStatus(cell = cell.id, status = Some(status), error = None),
        )

  /** Short enough to show, and never the whole of what a failed call carried. */
  private def reasonOf(error: Throwable): String =
    Option(error.getMessage).getOrElse(error.getClass.getSimpleName).take(200)

  /** Every registered cell, and the configured `auth` unless it is one of them (it is when `configuredCell` is registered). */
  private def every: Task[Vector[AuthClient]] =
    current.flatMap: cells =>
      ZIO.foreach(cells)(clientOf).map: ofCells =>
        if configuredCell.exists(own => cells.exists(_.id == own)) then ofCells else ofCells :+ this.configured

  /** [[every]], each with the cell it is the `auth` of; the configured `auth` that is no registered cell goes by the cell id it has, or by
    * [[CellAuthClient.Configured]] when it has none. */
  private def named: Task[Vector[(CellId, AuthClient)]] =
    current.flatMap: cells =>
      ZIO.foreach(cells)(cell => clientOf(cell).map(cell.id -> _)).map: ofCells =>
        if configuredCell.exists(own => cells.exists(_.id == own)) then ofCells
        else ofCells :+ (configuredCell.getOrElse(CellAuthClient.Configured) -> this.configured)

  private def unanswered(cell: CellId, error: Throwable): UIO[Unit] =
    ZIO.logWarningCause(s"cell '$cell' did not answer an antifraud call", Cause.fail(error))

  /** Asks every `auth` (see [[named]]) at once: the answers, and the cells that gave none. What an `auth` refuses (a `400`) is the
    * answer to the call and fails it, as it did; only a call that failed is a cell that did not answer. */
  private def ofEvery[A](call: AuthClient => IO[AntifraudListError | Throwable, A])
      : IO[AntifraudListError | Throwable, (List[(CellId, A)], List[CellId])] =
    named.flatMap:
      // One `auth` and no cell: its failure is the failure of the call, as it was before there were cells.
      case Vector((cell, only)) => call(only).map(answer => (List(cell -> answer), Nil))
      case clients =>
        ZIO.foreachPar(clients.toList): (cell, client) =>
          call(client).map(answer => Right(cell -> answer)).catchSome { case error: Throwable => unanswered(cell, error).as(Left(cell)) }
        .map(results => (results.collect { case Right(answer) => answer }, results.collect { case Left(cell) => cell }))

  /** The nudge: [[every]]. One that cannot be reached fails the call, as the
    * one `auth` did: the caller asked for the configuration to be read now. */
  override def syncConfiguration(): Task[Unit] =
    every.flatMap(clients => ZIO.foreachParDiscard(clients)(_.syncConfiguration()))

object CellAuthClient:

  /** What the configured `auth` goes by in an answer that names cells, while it has no cell id of its own. */
  val Configured: CellId = CellId("auth")
