package versola.user.move

import versola.audit.AuditSupport.*
import versola.audit.{AuthActors, AuthAuditDetails, AuthAuditKinds}
import versola.oauth.AuthMetrics
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, TenantId}
import versola.oauth.handoff.CellEnvelope
import versola.user.UserRepository
import versola.user.model.UserId
import versola.user.move.UserMoveRepository.{Completed, Written}
import versola.util.audit.{AuditDetails, AuditDraft, AuditEvents, AuditKind, AuditOutcome}
import versola.util.http.Observability
import versola.util.{CoreConfig, RoutingKey}
import zio.{Clock, Duration, IO, Schedule, Scope, Task, UIO, ZIO, ZLayer, durationInt}

import java.nio.charset.StandardCharsets
import java.time.{Duration as JDuration, Instant}
import java.util.UUID

/** Moving a user between cells, as the two cells see it (versolauth/versola#1051). Central drives the move; every step is
  * idempotent, so that a step whose answer was lost is repeated.
  *
  * The old cell: [[begin]] marks the user `leaving`, [[exportUser]] hands the rows over sealed for the new cell, [[complete]]
  * deletes them and leaves the user `moved`, [[cancel]] abandons the move. The new cell: [[arrive]] takes the rows in (and again,
  * when the source changed), [[keep]] keeps them once the directory names this cell, [[forgetArrival]] removes what an abandoned
  * move left. Every step carries the id of the move, and an arrival is bound to it.
  */
trait UserMoves:
  /** The user is `leaving`, to `to`, for the move `moveId`. A repeat for the same cell and move is accepted. */
  def begin(userId: UserId, to: String, moveId: UUID): IO[Throwable | MoveError, Unit]

  /** The user's rows, sealed for the cell the departure names, and the digest of the rows. Only for a `leaving` user. `liveAt` is the instant the
    * tokens and revocations that count are judged at: none for the first export of a move, which fixes it (and answers it), and the one
    * it fixed for every later one. */
  def exportUser(userId: UserId, liveAt: Option[Instant]): IO[Throwable | MoveError, UserMoves.Exported]

  /** The digest an export of the user at `liveAt` would answer, and nothing sealed: what central compares before it flips, where it needs to
    * know only whether the rows are still the ones it delivered. Refused as an export is. */
  def digestOf(userId: UserId, liveAt: Instant): IO[Throwable | MoveError, String]

  /** The departure of the move becomes `moved` and the user's rows are deleted; `digest` is the one of the last export, and
    * when the rows are no longer what it says the move is still completed (it is past its flip) and the loss is reported. A repeat
    * is accepted. */
  def complete(userId: UserId, moveId: UUID, digest: String, liveAt: Instant): IO[Throwable | MoveError, Unit]

  /** The move was abandoned: the user is served again. Nothing to do for a user that is not leaving; a `moved` one is refused. */
  def cancel(userId: UserId, moveId: UUID): IO[Throwable | MoveError, Unit]

  def summary: Task[DepartureSummary]

  /** Opens the envelope, which must have been sealed by `from` for this cell, for this user and this move, checks the document
    * against the configuration of this cell, and takes the rows in; once more for the same move, replaces them. */
  def arrive(envelope: String, userId: UserId, from: String, moveId: UUID): IO[Throwable | MoveError, Unit]

  /** The arrival of the move is kept: central flipped the directory. Refused when this cell has no arrival of that move. */
  def keep(userId: UserId, moveId: UUID): IO[Throwable | MoveError, Unit]

  /** Removes what an abandoned move left here, when the arrival of that move is still pending, and records the move as abandoned
    * (`from` is the cell it came from) so that its envelope is not taken after this. */
  def forgetArrival(userId: UserId, moveId: UUID, from: String): IO[Throwable | MoveError, Unit]

/** Why a step of a move is refused; a closed set, `code` is the recorded error and what central reads. */
enum MoveError(val code: String):
  /** An auth that is no cell has nobody to move to or from. */
  case NotACell extends MoveError("not_a_cell")

  /** `to` is not a cell id, or is this cell. */
  case InvalidCell extends MoveError("invalid_cell")

  case UserNotFound extends MoveError("user_not_found")

  /** The user has a departure of another move or to another cell already. */
  case DepartureExists extends MoveError("departure_exists")

  /** The user is not `leaving` (for that move). */
  case NotLeaving extends MoveError("not_leaving")

  /** The user has moved already, so the move cannot be abandoned. */
  case UserMoved extends MoveError("user_moved")

  /** This cell has no key to seal for the cell the user is going to (yet): the same step is tried again. */
  case NoCellKey extends MoveError("no_cell_key")

  /** A write of the user's rows did not finish in time for the move to begin: the same step is tried again. */
  case DepartBusy extends MoveError("depart_busy")

  /** The arrival's write did not finish in the time this cell gives it: nothing was written, and the same step may be tried again. */
  case ArrivalTimeout extends MoveError("arrival_timeout")

  /** The user is here, or was brought by a move that is done, or an identifier, a passkey or a token is held by someone else. */
  case UserExists extends MoveError("user_exists")

  /** The move that sent this envelope was abandoned here: the envelope is of no use any more. */
  case ArrivalDiscarded extends MoveError("arrival_discarded")

  /** This cell has no arrival of that move to keep. */
  case NoArrival extends MoveError("no_arrival")

  /** The envelope was sealed by another cell than the one central named. */
  case EnvelopeOtherCell extends MoveError("envelope_other_cell")

  /** The document is of another user than the one central named. */
  case EnvelopeOtherUser extends MoveError("envelope_other_user")

  /** The document was made for another move than the one central named. */
  case EnvelopeOtherMove extends MoveError("envelope_other_move")

  /** The document, or the request that carries it, is over what an arrival takes. */
  case TooLarge extends MoveError("too_large")

  case Envelope(refused: CellEnvelope.Refused) extends MoveError(s"envelope_${refused.code}")
  case Document(error: UserMoveDocument.DocumentError) extends MoveError(error.code)

object UserMoves:
  /** What an export answers: the sealed rows, the digest of the rows that were sealed, and the instant they were judged live at. */
  final case class Exported(envelope: String, digest: String, liveAt: Instant)

  /** The id an audit event of a move is stored under: the same for the same user, move and kind, so that the event is in the log once
    * however often it is written. Not random and not time-ordered, as the ids of the other events are, which nothing reads the order of. */
  private[move] def eventId(kind: AuditKind, userId: UserId, moveId: UUID): UUID =
    UUID.nameUUIDFromBytes(s"user-move:${kind.value}:$userId:$moveId".getBytes(StandardCharsets.UTF_8))

  /** How often the tombstones of expired refresh tokens and sessions and the stale arrivals are removed. */
  val CleanupEvery = 1.hour

  /** The least time a `moved` departure is kept after the move, whatever the access token lifetimes are: it is what answers `moved` for the
    * user's id, and the user's operators may read it. */
  val MovedRetention: Duration = 24.hours

  /** How long an arrival is remembered after its user is gone: past an envelope's life the move id cannot be replayed with it. */
  val ArrivalMemory: JDuration = JDuration.ofHours(24)

  /** The most a document may weigh, in bytes: an arrival refuses a larger one before it is parsed, and an export leaves the oldest
    * refresh tokens out, and then the sessions closest to expiry, until the document is under it ([[MoveShape.shape]]). */
  val MaxDocumentBytes = 1024 * 1024

  val live: ZLayer[
    CoreConfig & UserRepository & UserDepartureRepository & UserMoveRepository & CellEnvelope & AuditEvents & OAuthConfigurationService & Scope,
    Nothing,
    UserMoves,
  ] =
    ZLayer.fromZIO:
      for
        config <- ZIO.service[CoreConfig]
        users <- ZIO.service[UserRepository]
        departures <- ZIO.service[UserDepartureRepository]
        moves <- ZIO.service[UserMoveRepository]
        envelope <- ZIO.service[CellEnvelope]
        audit <- ZIO.service[AuditEvents]
        configuration <- ZIO.service[OAuthConfigurationService]
        // Rows past their expiry answer nothing, and are removed in the background. A failed run is tried again at the next.
        _ <- cleanup(departures, moves, configuration)
          .catchAllCause(cause =>
            ZIO.logWarningCause(
              "Could not remove the expired tombstones, the moved departures or the stale arrivals of moves; tried again later",
              cause,
            ),
          )
          .repeat(Schedule.spaced(CleanupEvery))
          .forkScoped
      yield Impl(config, users, departures, moves, envelope, audit, configuration)

  /** One pass of the cleanup: the tombstones that expired, the `moved` departures that nothing asks about any more, and the arrivals no envelope
    * can be replayed for. A `moved` departure answers `moved` for the user's id (what an access token issued before the move carries) for
    * as long as such a token can live, the widest access token lifetime the view of departures reads, and is kept for [[MovedRetention]]
    * at the least. */
  private[move] def cleanup(
      departures: UserDepartureRepository,
      moves: UserMoveRepository,
      configuration: OAuthConfigurationService,
  ): Task[Unit] =
    for
      window <- configuration.widestAccessTokenTtl
      now <- Clock.instant
      kept = if window.compareTo(MovedRetention) > 0 then window else MovedRetention
      _ <- departures.removeExpiredTombstones(movedBefore = now.minus(kept))
      _ <- moves.removeStaleArrivals(now.minus(ArrivalMemory))
    yield ()

  def make(
      config: CoreConfig,
      users: UserRepository,
      departures: UserDepartureRepository,
      moves: UserMoveRepository,
      envelope: CellEnvelope,
      audit: AuditEvents,
      configuration: OAuthConfigurationService,
  ): UserMoves = Impl(config, users, departures, moves, envelope, audit, configuration)

  private class Impl(
      config: CoreConfig,
      users: UserRepository,
      departures: UserDepartureRepository,
      moves: UserMoveRepository,
      envelope: CellEnvelope,
      audit: AuditEvents,
      configuration: OAuthConfigurationService,
  ) extends UserMoves:

    private def refuse(error: MoveError, description: Option[String] = None): ZIO[Any, MoveError, Nothing] =
      Observability.setError(error.code, description) *> ZIO.fail(error)

    private val central = Some((AuthActors.service, Some("central")))

    /** Stores the event in the audit log before it answers, under an id derived from the move and the kind and the time the row owes it at,
      * so that a repeat stores it once ([[AuditEvents.recordDurably]]); fails when it could not be stored. */
    private def audited(kind: AuditKind, userId: UserId, moveId: UUID, at: Instant, details: AuditDetails): IO[Throwable, Unit] =
      audit.recordDurably(
        draft = AuditDraft(
          kind = kind,
          outcome = AuditOutcome.success,
          reason = None,
          actor = central,
          userId = Some(userId),
          target = Some(("user", userId.toString)),
          details = details,
        ),
        id = UserMoves.eventId(kind = kind, userId = userId, moveId = moveId),
        at = at,
      )

    override def begin(userId: UserId, to: String, moveId: UUID): IO[Throwable | MoveError, Unit] =
      for
        _ <- Observability.setUserId(userId.toString)
        own <- ZIO.fromOption(config.cellId).orElse(refuse(MoveError.NotACell))
        target <- ZIO.fromEither(RoutingKey.CellId.parse(to)).orElse(refuse(MoveError.InvalidCell))
        _ <- refuse(MoveError.InvalidCell).when(target == own)
        existing <- departures.find(userId)
        _ <- existing match
          // A repeat of a step whose answer was lost.
          case Some(departure) if departure.toCell == target && departure.moveId == moveId => ZIO.unit
          case Some(_) => refuse(MoveError.DepartureExists)
          case None =>
            users.find(userId).flatMap:
              case None => refuse(MoveError.UserNotFound)
              case Some(_) =>
                Clock.instant.flatMap(departures.begin(userId, target, moveId, _)).unit.catchAll:
                  case DepartureBusy => refuse(MoveError.DepartBusy)
                  case failure: Throwable => ZIO.fail(failure)
      yield ()

    override def exportUser(userId: UserId, liveAt: Option[Instant]): IO[Throwable | MoveError, Exported] =
      for
        at <- liveAt.fold(Clock.instant)(ZIO.succeed(_))
        (to, document) <- shaped(userId, at)
        digest <- ZIO.attempt(UserMoveDocument.digest(document))
        text <- envelope.seal(to, CellEnvelope.Purpose.UserMove, UserMoveDocument.encode(document)).catchSome:
          case CellEnvelope.NoKey(_) => refuse(MoveError.NoCellKey)
          case CellEnvelope.NotACell => refuse(MoveError.NotACell)
      yield Exported(envelope = text, digest = digest, liveAt = at)

    override def digestOf(userId: UserId, liveAt: Instant): IO[Throwable | MoveError, String] =
      shaped(userId, liveAt).flatMap((_, document) => ZIO.attempt(UserMoveDocument.digest(document)))

    /** The document an export of the `leaving` user holds, the rows judged at `at`, and the cell it is for. */
    private def shaped(userId: UserId, at: Instant): IO[Throwable | MoveError, (RoutingKey.CellId, UserMoveDocument)] =
      for
        _ <- Observability.setUserId(userId.toString)
        departure <- departures.find(userId).someOrElseZIO(refuse(MoveError.NotLeaving))
        _ <- refuse(MoveError.NotLeaving).unless(departure.state == DepartureState.Leaving)
        to <- ZIO.fromEither(RoutingKey.CellId.parse(departure.toCell)).orElse(refuse(MoveError.InvalidCell))
        read <- moves.read(userId, departure.moveId, at).someOrElseZIO(refuse(MoveError.UserNotFound))
        shape <- knowledge(read.document)
        // What cannot be used here is left out, and so are the oldest tokens when the document is over the cap: a user can always be moved.
        shaped <- ZIO.fromOption(MoveShape.shape(read, shape, MaxDocumentBytes)).orElse(refuse(MoveError.TooLarge))
      yield (to, shaped.document)

    override def complete(userId: UserId, moveId: UUID, digest: String, liveAt: Instant): IO[Throwable | MoveError, Unit] =
      for
        _ <- Observability.setUserId(userId.toString)
        // The rows are shaped as the export shaped them, so that the digest is of what travelled; the rows read here only say which
        // clients and tenants the completion has to ask the configuration about.
        read <- moves.read(userId, moveId, liveAt)
        shape <- read.fold(ZIO.succeed(MoveKnowledge(clients = Map.empty, tenants = Set.empty)))(rows => knowledge(rows.document))
        result <- moves.complete(userId, moveId, digest, liveAt, shape, MaxDocumentBytes)
        _ <- result match
          // Whether this call did it or an earlier one that was cut short before the event was recorded, the event is owed until it is.
          case _: Completed.Moved | _: Completed.AlreadyMoved => recordMovedOut(userId, moveId)
          case Completed.NotLeaving => refuse(MoveError.NotLeaving)
      yield ()

    /** The event of a completion is stored once. It is owed from the completion (`movedOutOwed`, written with it) until it is stored in the
      * audit log, and only then is the debt cleared: a failure to store it leaves it owed, and the next completion call (central repeats
      * it) stores it. The write is made in the log's storage and not through its in-memory queue, which drops events when it is full and
      * loses what it holds if the node stops, so that clearing the debt after it loses nothing. A failure between the write and the
      * clearing stores it a second time under the same id and time, which the log keeps once. */
    private def recordMovedOut(userId: UserId, moveId: UUID): IO[Throwable, Unit] =
      moves.movedOutOwed(userId, moveId).flatMap:
        case None => ZIO.unit
        case Some(owed) =>
          audited(
            kind = AuthAuditKinds.UserMovedOut,
            userId = userId,
            moveId = moveId,
            at = owed.at,
            details = AuthAuditDetails.UserMovedOut(cell = owed.cell, changedAfterExport = owed.changed, leftOut = owed.leftOut),
          ) *>
            moves.movedOutRecorded(userId, moveId) *>
            AuthMetrics.movedOutChanged.when(owed.changed) *>
            ZIO.foreachDiscard(owed.leftOut)((code, count) => AuthMetrics.rowsLeftOut(code, count))

    /** The same for the event an arrival owes: `user.moved_in` for the rows written, `user.arrival_discarded` for the rows removed. */
    private def recordArrival(userId: UserId, moveId: UUID): IO[Throwable, Unit] =
      moves.arrivalOwed(userId, moveId).flatMap:
        case None => ZIO.unit
        case Some(owed) =>
          val kind = owed.event match
            case UserMoveRepository.ArrivalEvent.MovedIn => AuthAuditKinds.UserMovedIn
            case UserMoveRepository.ArrivalEvent.Discarded => AuthAuditKinds.UserArrivalDiscarded
          audited(kind = kind, userId = userId, moveId = moveId, at = owed.at, details = AuthAuditDetails.UserMoved(cell = owed.from)) *>
            moves.arrivalRecorded(userId, moveId)

    override def cancel(userId: UserId, moveId: UUID): IO[Throwable | MoveError, Unit] =
      for
        _ <- Observability.setUserId(userId.toString)
        removed <- departures.cancel(userId, moveId)
        _ <-
          if removed then ZIO.unit
          else
            departures.find(userId).flatMap:
              // the user has moved: the move that was abandoned did complete
              case Some(row) if row.moveId == moveId => refuse(MoveError.UserMoved)
              // none, or the row of another move, which a late cancel of this one does not touch
              case _ => ZIO.unit
      yield ()

    override def summary: Task[DepartureSummary] =
      for
        now <- Clock.instant
        window <- configuration.widestAccessTokenTtl
        summary <- departures.summary(now.minus(window))
      yield summary

    /** What this cell's configuration says of the tenants and clients the rows of `document` name. Roles are not checked beyond their
      * tenant: this cell has no catalogue of them. What it syncs from central is in `OAuthConfigurationService.live` (clients,
      * scopes, forms, themes, locales, templates, challenge settings, system settings, metadata, resources, authorization detail
      * types) and holds only the `defaultRoles` of a tenant (`ChallengeSettingsRecord`), a subset that is no list of the roles a
      * tenant has; `RoleRecord` in `versola.role.model` is not read by anything. Roles are central's (`RoleRepository`) and edge's
      * (`RolesSyncClient`). So what can be checked is the tenant. */
    private def knowledge(document: UserMoveDocument): UIO[MoveKnowledge] =
      for
        tenants <- ZIO.foreach(document.roles.map(_.tenantId).distinct.filter(_ != (TenantId.default: String))): tenant =>
          configuration.findByTenant(TenantId(tenant)).map(clients => Option.when(clients.nonEmpty)(tenant))
        clientIds = (document.consents.map(_.clientId) ++ document.refreshTokens.map(_.clientId) ++
          document.sessions.flatMap(_.clients.map(_.clientId))).distinct
        clients <- ZIO.foreach(clientIds)(id => configuration.find(ClientId(id)).map(id -> _))
      yield MoveKnowledge(
        clients = clients.collect { case (id, Some(client)) => id -> client.scope.map(scope => scope: String) }.toMap,
        tenants = tenants.flatten.toSet,
      )

    /** The arrival refuses what the export leaves out ([[MoveShape.unusable]], the one rule): two cells whose configuration copies
      * differ for a moment refuse, and the move is retried. */
    private def inConfiguration(document: UserMoveDocument): IO[Throwable | MoveError, Unit] =
      knowledge(document).flatMap: known =>
        MoveShape.unusable(document, known).leftOut.keys.minByOption(_.ordinal) match
          case Some(kind) =>
            refuse(MoveError.Document(UserMoveDocument.DocumentError.NotInConfiguration(kind.what)), Some(kind.what))
          case None => ZIO.unit

    override def arrive(presented: String, userId: UserId, from: String, moveId: UUID): IO[Throwable | MoveError, Unit] =
      for
        _ <- Observability.setUserId(userId.toString)
        opened <- envelope.open(CellEnvelope.Purpose.UserMove, presented).catchAll(refused => refuse(MoveError.Envelope(refused)))
        (sealer, bytes) = opened
        // The cell that made it is the one central says, and what it holds is for this user and this move: an envelope of
        // another move, replayed or swapped, is not taken.
        _ <- refuse(MoveError.EnvelopeOtherCell).unless(sealer == from)
        _ <- refuse(MoveError.TooLarge).when(bytes.length > MaxDocumentBytes)
        document <- ZIO.fromEither(UserMoveDocument.decode(bytes)).catchAll(error => refuse(MoveError.Document(error)))
        _ <- refuse(MoveError.EnvelopeOtherUser).unless(document.userId == (userId: UUID))
        _ <- refuse(MoveError.EnvelopeOtherMove).unless(document.moveId == moveId)
        _ <- inConfiguration(document)
        now <- Clock.instant
        written <- moves.write(document, sealer, now)
        _ <- written match
          // A repeat after a failure between the write and the event records the event the first did not.
          case Written.Inserted | Written.Replaced => recordArrival(userId, moveId)
          case Written.Taken => refuse(MoveError.UserExists)
          case Written.Discarded => refuse(MoveError.ArrivalDiscarded)
          case Written.TimedOut => refuse(MoveError.ArrivalTimeout)
      yield ()

    override def keep(userId: UserId, moveId: UUID): IO[Throwable | MoveError, Unit] =
      Observability.setUserId(userId.toString) *>
        Clock.instant.flatMap(moves.keep(userId, moveId, _)).flatMap:
          case true => ZIO.unit
          case false => refuse(MoveError.NoArrival)

    override def forgetArrival(userId: UserId, moveId: UUID, from: String): IO[Throwable | MoveError, Unit] =
      // `from` is stored as it comes, so it is held to what `begin` and `arrive` hold a cell id to.
      Observability.setUserId(userId.toString) *>
        ZIO.fromEither(RoutingKey.CellId.parse(from)).orElse(refuse(MoveError.InvalidCell)) *>
        Clock.instant.flatMap(at => moves.discard(userId = userId, moveId = moveId, from = from, at = at)) *>
        recordArrival(userId, moveId)
