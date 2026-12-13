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
import zio.{Clock, IO, Schedule, Scope, Task, UIO, ZIO, ZLayer, durationInt}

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

  /** How often the tombstones of expired refresh tokens and sessions and the stale arrivals are removed. */
  val CleanupEvery = 1.hour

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
        _ <- (departures.removeExpiredTombstones *>
          Clock.instant.flatMap(now => moves.removeStaleArrivals(now.minus(ArrivalMemory))))
          .catchAllCause(cause =>
            ZIO.logWarningCause(
              "Could not remove the expired tombstones of moved refresh tokens and sessions or the stale arrivals; tried again later",
              cause,
            ),
          )
          .repeat(Schedule.spaced(CleanupEvery))
          .forkScoped
      yield Impl(config, users, departures, moves, envelope, audit, configuration)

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

    private def audited(kind: AuditKind, userId: UserId, details: AuditDetails): IO[Throwable, Unit] =
      audit.log(
        AuditDraft(
          kind = kind,
          outcome = AuditOutcome.success,
          reason = None,
          actor = central,
          userId = Some(userId),
          target = Some(("user", userId.toString)),
          details = details,
        ),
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
        _ <- Observability.setUserId(userId.toString)
        at <- liveAt.fold(Clock.instant)(ZIO.succeed(_))
        departure <- departures.find(userId).someOrElseZIO(refuse(MoveError.NotLeaving))
        _ <- refuse(MoveError.NotLeaving).unless(departure.state == DepartureState.Leaving)
        to <- ZIO.fromEither(RoutingKey.CellId.parse(departure.toCell)).orElse(refuse(MoveError.InvalidCell))
        read <- moves.read(userId, departure.moveId, at).someOrElseZIO(refuse(MoveError.UserNotFound))
        shape <- knowledge(read)
        // What cannot be used here is left out, and so are the oldest tokens when the document is over the cap: a user can always be moved.
        shaped <- ZIO.fromOption(MoveShape.shape(read, shape, MaxDocumentBytes)).orElse(refuse(MoveError.TooLarge))
        document = shaped.document
        digest <- ZIO.attempt(UserMoveDocument.digest(document))
        text <- envelope.seal(to, CellEnvelope.Purpose.UserMove, UserMoveDocument.encode(document)).catchSome:
          case CellEnvelope.NoKey(_) => refuse(MoveError.NoCellKey)
          case CellEnvelope.NotACell => refuse(MoveError.NotACell)
      yield Exported(envelope = text, digest = digest, liveAt = at)

    override def complete(userId: UserId, moveId: UUID, digest: String, liveAt: Instant): IO[Throwable | MoveError, Unit] =
      for
        _ <- Observability.setUserId(userId.toString)
        // The rows are shaped as the export shaped them, so that the digest is of what travelled; the rows read here only say which
        // clients and tenants the completion has to ask the configuration about.
        read <- moves.read(userId, moveId, liveAt)
        shape <- read.fold(ZIO.succeed(MoveKnowledge(clients = Map.empty, tenants = Set.empty)))(knowledge)
        result <- moves.complete(userId, moveId, digest, liveAt, shape, MaxDocumentBytes)
        _ <- result match
          // Whether this call did it or an earlier one that was cut short before the event was recorded, the event is owed until it is.
          case _: Completed.Moved | _: Completed.AlreadyMoved => recordMovedOut(userId, moveId)
          case Completed.NotLeaving => refuse(MoveError.NotLeaving)
      yield ()

    /** The event of a completion is recorded once: it is written with the completion (`movedOutOwed`) and cleared after it is recorded, so a
      * completion repeated after a failure in between records it, and one that is repeated after it was recorded does not. A failure
      * between the recording and the clearing records it twice, never none: the log's queue is memory, and this cannot be made exact. */
    private def recordMovedOut(userId: UserId, moveId: UUID): IO[Throwable, Unit] =
      moves.movedOutOwed(userId, moveId).flatMap:
        case None => ZIO.unit
        case Some(owed) =>
          audited(
            AuthAuditKinds.UserMovedOut,
            userId,
            AuthAuditDetails.UserMovedOut(cell = owed.cell, changedAfterExport = owed.changed, leftOut = owed.leftOut),
          ) *>
            moves.movedOutRecorded(userId, moveId) *>
            AuthMetrics.movedOutChanged.when(owed.changed) *>
            ZIO.foreachDiscard(owed.leftOut)((code, count) => AuthMetrics.rowsLeftOut(code, count))

    /** The same for the event an arrival owes: `user.moved_in` for the rows written, `user.arrival_discarded` for the rows removed. */
    private def recordArrival(userId: UserId, moveId: UUID): IO[Throwable, Unit] =
      moves.arrivalOwed(userId, moveId).flatMap:
        case None => ZIO.unit
        case Some(owed) =>
          val (kind, cell) = owed.event match
            case UserMoveRepository.ArrivalEvent.MovedIn => (AuthAuditKinds.UserMovedIn, owed.from)
            case UserMoveRepository.ArrivalEvent.Discarded => (AuthAuditKinds.UserArrivalDiscarded, owed.from)
          audited(kind, userId, AuthAuditDetails.UserMoved(cell = cell)) *> moves.arrivalRecorded(userId, moveId)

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
