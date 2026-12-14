package versola.user.move

import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.model.RefreshToken
import versola.oauth.session.model.{PublicSessionId, SessionId}
import versola.user.model.UserId
import versola.util.MAC
import zio.stream.Stream
import zio.{Clock, Duration, Exit, IO, Queue, Schedule, Scope, Semaphore, UIO, ZIO, ZLayer, durationInt}

import java.time.Instant
import java.util.concurrent.atomic.AtomicReference

/** The question every request about one user asks before it reads or changes the user's rows: is this user leaving this cell,
  * or gone from it (versolauth/versola#1051)?
  *
  * One read by the key of `user_departures`, where the user is being looked at anyway. What a refusal is answered with is the
  * endpoint's to say: the sign-in step's "service unavailable", a `503` with `Retry-After`, a `421 moved`, or central's `409`.
  * A lookup that fails is a failure: a request is not served on a guess about a user that may be half way to another cell.
  *
  * In a cell where nobody is moving there is nothing to find, and the read is what every request would pay for it. So the implementation keeps a
  * view in memory of the users (and of the kinds of tombstone) that have a row, and a request about a user that is not in it is served without a
  * read ([[UserDepartures.Impl]] says when the view is believed and what its staleness is). Whatever the view cannot rule out goes to the
  * database exactly as before.
  */
trait UserDepartures:
  /** Fails with [[DepartureRefusal.Leaving]] or [[DepartureRefusal.Moved]] when there is a departure of the user. */
  def refuse(userId: UserId): IO[Throwable | DepartureRefusal, Unit]

  /** Fails with [[DepartureRefusal.Moved]] when `token` is one of a user that moved and was issued to `clientId`: to any other
    * client it is a token that does not exist. Asked only of a token this cell holds no record of, so a request with a token that
    * is here costs no read. */
  def refuseToken(token: MAC.Of[RefreshToken], clientId: ClientId): IO[Throwable | DepartureRefusal, Unit]

  /** Fails with [[DepartureRefusal.Moved]] when `id` is the stored id of a browser session of a user that moved. Asked only for a session
    * cookie that verified and names no live session here: the cookie is the secret that the answer is given for, and a request that
    * presents none learns nothing. A session that is here costs no read. */
  def refuseSession(id: MAC.Of[SessionId]): IO[Throwable | DepartureRefusal, Unit]

  /** Fails with [[DepartureRefusal.Moved]] when `publicId` is the `sid` of a browser session of a user that moved, which this cell holds no
    * session for. Asked only with the `sid` of an ID token this cell verified, for an RP-initiated logout that carries no session cookie:
    * the answer goes only to the holder of a valid ID token of that very session. */
  def refuseSessionOf(publicId: PublicSessionId): IO[Throwable | DepartureRefusal, Unit]

/** Where the writes of a departure row, or of a tombstone, are announced, so that the view of [[UserDepartures]] is replaced when they commit. */
trait DepartureNotifications:
  def notifications: Stream[Throwable, DepartureEvent]

enum DepartureEvent:
  /** The feed (re)connected, or lost an announcement it had accepted: what was announced while it was down was never delivered. */
  case Resubscribed

  /** The feed dropped announcements it had accepted because its queue was full (the connection is intact): as [[Resubscribed]], the view
    * is not believed until it has been read again. */
  case Overflowed

  /** A departure row or a tombstone was written, by this or another instance, and the announcement does not say which (a build that
    * announced nothing more, or a payload this one cannot read): the view is read again. */
  case Changed

  /** What was added: the users that have a departure row or a tombstone now, and whether a refresh token or a browser session tombstone was
    * stored. The view takes it in and stays believed. */
  case Added(users: Set[UserId], tokens: Boolean, sessions: Boolean)

object UserDepartures:
  /** @param reloadInterval how often the view is read again whatever was announced. This is the slow backstop for an announcement that never arrives
    *                       (a listener that went deaf without saying so, a row written by hand): an announcement that arrives is applied to the
    *                       view as it is, and the feed that is lost says so ([[DepartureEvent.Resubscribed]]) and the one that overflows says so ([[DepartureEvent.Overflowed]]), either of which reads the
    *                       view again at once. So this is the longest a view can be behind the database for a row nobody announced. A view is
    *                       believed for three of these at most, so a reload that keeps failing or hanging sends the requests back to the database.
    * @param maxUsers       how many users the view holds at most: the memory it takes is this many ids and the set around them (about 80 bytes each
    *                       with the set, 40 MB for the default). A view that would hold more is not believed (every request about a user is read from
    *                       the database, as without a view), and says so once per load. The users in it are those that are leaving, those that
    *                       moved within the window and the tombstones that have not expired, so this is far above a drain of a cell.
    */
  case class Settings(reloadInterval: Duration = 5.minutes, maxUsers: Int = 500_000)

  def live: ZLayer[UserDepartureRepository & DepartureNotifications & Settings & OAuthConfigurationService & Scope, Nothing, UserDepartures] =
    ZLayer.fromZIO:
      for
        repository <- ZIO.service[UserDepartureRepository]
        notifications <- ZIO.service[DepartureNotifications]
        settings <- ZIO.service[Settings]
        configuration <- ZIO.service[OAuthConfigurationService]
        service <- make(repository = repository, settings = settings, window = configuration.widestAccessTokenTtl)
        // Not allowed to fail the layer: a view that is not loaded is not believed, and every request is then answered from the database.
        _ <- service.reload
        _ <- service.reload.repeat(Schedule.spaced(settings.reloadInterval).jittered).forkScoped
        _ <- service.consume(notifications).forkScoped
      yield service

  /** @param window how long after a move the user's id is asked about by what a request carries: the widest access token lifetime, the same
    *               that bounds how long the cell hands the user's tombstone on. A `moved` row older than that is not in the view (see [[Impl]]). */
  private[versola] def make(repository: UserDepartureRepository, settings: Settings, window: UIO[Duration]): UIO[Impl] =
    for gate <- Semaphore.make(1)
    yield Impl(repository = repository, settings = settings, window = window, gate = gate)

  /** A cell that moves nobody: never refuses, reads nothing. */
  val none: UserDepartures = new UserDepartures:
    override def refuse(userId: UserId): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit
    override def refuseToken(token: MAC.Of[RefreshToken], clientId: ClientId): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit
    override def refuseSession(id: MAC.Of[SessionId]): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit
    override def refuseSessionOf(publicId: PublicSessionId): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit

  /** What a view is, when it is believed. */
  private enum View:
    case Unknown
    case Known(snapshot: DepartureSnapshot, believedUntil: Instant)

  /** The view, and what has to be remembered around a load of it.
    *
    * @param generation counted when an announcement that cannot be applied arrives (the feed was lost, or the payload is not readable): a load
    *                   that began before it may have missed what it was about, and is not kept, whenever it finishes
    * @param loading    whether a load is in progress, and `added` what was announced since it began: the load read the table at some point after
    *                   it began, so a row announced meanwhile may or may not be in what it read, and is put in what it installs
    */
  private final case class State(view: View, generation: Long, loading: Boolean, added: DepartureSnapshot)

  private val NothingAdded = DepartureSnapshot(users = Set.empty, tokens = false, sessions = false)

  /** The view is a hint that can only say "nothing here could match"; when it cannot say so, the request is answered by the reads as they always
    * were. It is not believed (so every request reads) before the first load completes, after a load failed, after an announcement that cannot
    * be applied until the view is read again, after the announcements stopped (the stream failed), and once `3 * reloadInterval` has passed
    * without a successful load.
    *
    * An announcement that says what was added ([[DepartureEvent.Added]]) is put into the view, which stays believed: a user is added to the
    * set, and the flags of the tombstone kinds are raised. The view is only ever added to between two loads: a row that goes (a cancelled
    * departure, an expired tombstone, a user that arrived) stays in it until the next load, which sends a request about that user to the
    * database, and answers nothing wrongly, since what is in the view is a reason to ask, never an answer. That is also why announcements
    * that arrive late or out of order cannot bring back a stale state: an entry is a question put to the table, whose answer is read at the
    * time of the question, and an announcement that arrives while the view is not believed does nothing but get put in the load in progress.
    * The load that follows a lost feed, an overflow or a restart is what makes it believed again.
    *
    * Staleness, for a view that is believed: behind the database by a write whose announcement has not arrived. The announcement is sent in the
    * transaction of the write and arrives within milliseconds while the listener is up. If it never arrives, the view is behind by at most
    * `reloadInterval` (the next load reads the write). What a request served in that window can do is what it could have done a moment before
    * the move began: the user's rows are still here, and they are not changed by it. The writes are another matter and are not read from the
    * view: [[UserWriteFence]] decides them, in the database, and a departure `begin` waits for the writers that hold the user and is visible
    * to every writer after it. Missing the announcement therefore lets a request be served, for up to one interval, that the guard would have
    * refused, and never lets a write through.
    *
    * What the view holds of the users is those that are `leaving`, those that moved within `window` (what carries a user's id after that is
    * an access token, which has expired by then) and the handed-over tombstones that have not expired: not every user that ever moved, which
    * grew with each move and was read in full every interval. The row of an older `moved` user stays in the database, and what decides a
    * write of the user's rows (the fence, [[UserWriteFence]]), a repeated completion and an import of tombstones reads it there; a request
    * that asks about such a user by id and is served by the view finds no rows of the user in this cell to read or change.
    *
    * The memory is bounded by `Settings.maxUsers` ids: the loaded ones, and those added since, between two loads; past it the view is not
    * believed (see [[Settings]]).
    */
  private[versola] class Impl(repository: UserDepartureRepository, settings: Settings, window: UIO[Duration], gate: Semaphore) extends UserDepartures:
    private val state = AtomicReference[State](State(view = View.Unknown, generation = 0, loading = false, added = NothingAdded))

    /** Whether the view cannot rule out a departure that `needs` says could match. */
    private def possibly(needs: DepartureSnapshot => Boolean): UIO[Boolean] =
      Clock.instant.map: now =>
        state.get.view match
          case View.Known(snapshot, until) if now.isBefore(until) => needs(snapshot)
          case _ => true

    /** Whether the view is believed and has `userId` in it: what a request about the user would be sent to the database for. For the specs, which
      * await an announcement being applied by it. */
    private[versola] def holds(userId: UserId): UIO[Boolean] =
      Clock.instant.map: now =>
        state.get.view match
          case View.Known(snapshot, until) => now.isBefore(until) && snapshot.users.contains(userId)
          case View.Unknown => false

    override def refuse(userId: UserId): IO[Throwable | DepartureRefusal, Unit] =
      possibly(_.users.contains(userId)).flatMap: unsure =>
        if !unsure then ZIO.unit
        else
          repository.findAway(userId).flatMap:
            case None => ZIO.unit
            case Some((DepartureState.Leaving, _)) => ZIO.fail(DepartureRefusal.Leaving)
            case Some((DepartureState.Moved, cell)) => ZIO.fail(DepartureRefusal.Moved(cell))

    override def refuseToken(token: MAC.Of[RefreshToken], clientId: ClientId): IO[Throwable | DepartureRefusal, Unit] =
      possibly(_.tokens).flatMap: unsure =>
        if !unsure then ZIO.unit
        else
          repository.findToken(token, clientId).flatMap:
            case None => ZIO.unit
            case Some(cell) => ZIO.fail(DepartureRefusal.Moved(cell))

    override def refuseSession(id: MAC.Of[SessionId]): IO[Throwable | DepartureRefusal, Unit] =
      possibly(_.sessions).flatMap: unsure =>
        if !unsure then ZIO.unit
        else
          repository.findSession(id).flatMap:
            case None => ZIO.unit
            case Some(cell) => ZIO.fail(DepartureRefusal.Moved(cell))

    override def refuseSessionOf(publicId: PublicSessionId): IO[Throwable | DepartureRefusal, Unit] =
      possibly(_.sessions).flatMap: unsure =>
        if !unsure then ZIO.unit
        else
          repository.findSessionByPublicId(publicId).flatMap:
            case None => ZIO.unit
            case Some(cell) => ZIO.fail(DepartureRefusal.Moved(cell))

    /** Reads the view again, one at a time. A failure leaves the view not believed and is told once per attempt: this runs in the background,
      * and the requests that pay for it are answered from the database. */
    private[versola] def reload: UIO[Unit] =
      gate.withPermit:
        for
          started <- ZIO.succeed(state.updateAndGet(_.copy(loading = true, added = NothingAdded)).generation)
          now <- Clock.instant
          movedWithin <- window
          loaded <- ZIO.suspend(repository.snapshot(movedSince = now.minus(movedWithin))).exit
          _ <- loaded match
            case Exit.Success(snapshot) =>
              ZIO.succeed:
                state.updateAndGet: current =>
                  val merged = DepartureSnapshot(
                    users = snapshot.users ++ current.added.users,
                    tokens = snapshot.tokens || current.added.tokens,
                    sessions = snapshot.sessions || current.added.sessions,
                  )
                  val view =
                    // An announcement that could not be applied came meanwhile: this load may not hold what it was about, and the view stays as that
                    // announcement left it, not believed.
                    if current.generation != started then current.view
                    else if merged.users.size > settings.maxUsers then View.Unknown
                    else View.Known(merged, now.plus(settings.reloadInterval.multipliedBy(3)))
                  current.copy(view = view, loading = false, added = NothingAdded)
              .flatMap: installed =>
                ZIO.logWarning(
                  s"The departures view would hold more than ${settings.maxUsers} users; requests are answered from the database",
                ).when(snapshot.users.size > settings.maxUsers && installed.generation == started).unit
            case Exit.Failure(cause) =>
              ZIO.succeed(state.updateAndGet(_.copy(view = View.Unknown, loading = false, added = NothingAdded))) *>
                ZIO.logWarningCause("Could not load the departures view; requests are answered from the database", cause)
        yield ()

    /** Puts what an announcement says was added into the view, which stays as it was (believed, or not): not believed is not made believed by
      * it, only a load does that. While a load is in progress it is also kept for the load, which may have read the table before the write. A
      * view that would hold more than `maxUsers` is not believed. */
    private def applyAdded(users: Set[UserId], tokens: Boolean, sessions: Boolean): UIO[Unit] =
      ZIO.succeed:
        state.updateAndGet: current =>
          val view = current.view match
            case View.Known(snapshot, until) =>
              val merged = DepartureSnapshot(snapshot.users ++ users, snapshot.tokens || tokens, snapshot.sessions || sessions)
              if merged.users.size > settings.maxUsers then View.Unknown else View.Known(merged, until)
            case View.Unknown => View.Unknown
          val added =
            if current.loading then
              DepartureSnapshot(current.added.users ++ users, current.added.tokens || tokens, current.added.sessions || sessions)
            else current.added
          current.copy(view = view, added = added)
      .unit

    /** Not believed from the moment an announcement that cannot be applied arrives until the view has been read after it. The reads are made by
      * a fiber of their own that a burst of such announcements wakes once: it reads again after the read in progress, whatever number arrived
      * meanwhile, and each of those arrivals has already made the view not believed, so the view is no further behind than with a read for each.
      * An announcement of what was added is applied in place and wakes nothing: a drain of a cell is not a read of the view for each move. */
    private[versola] def consume(notifications: DepartureNotifications): UIO[Unit] =
      ZIO.scoped:
        for
          pending <- Queue.dropping[Unit](1)
          _ <- (pending.take *> reload).forever.forkScoped
          unreadable = ZIO.succeed(state.updateAndGet(current => current.copy(view = View.Unknown, generation = current.generation + 1))) *>
            pending.offer(()).unit
          once =
            notifications.notifications
              .runForeach:
                case DepartureEvent.Added(users, tokens, sessions) => applyAdded(users, tokens, sessions)
                case DepartureEvent.Resubscribed | DepartureEvent.Overflowed | DepartureEvent.Changed => unreadable
              .catchAllCause: cause =>
                ZIO.succeed(state.updateAndGet(current => current.copy(view = View.Unknown, generation = current.generation + 1))) *>
                  ZIO.logWarningCause("The departures notification stream failed; requests are answered from the database until it is back", cause)
          _ <- once.repeat(Schedule.spaced(5.seconds))
        yield ()
