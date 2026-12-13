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
import java.util.concurrent.atomic.{AtomicLong, AtomicReference}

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
  /** The feed (re)connected: what was announced while it was down was never delivered. */
  case Resubscribed

  /** A departure row or a tombstone was written, by this or another instance. */
  case Changed

object UserDepartures:
  /** @param reloadInterval how often the view is read again whatever was announced. This is the backstop for an announcement that never arrives
    *                       (a listener that went deaf without saying so, or a notification dropped on the way), and so the longest a view can
    *                       be behind the database. A view is believed for three of these at most, so a reload that keeps failing or hanging
    *                       sends the requests back to the database.
    */
  case class Settings(reloadInterval: Duration = 30.seconds)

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

  /** The view is a hint that can only say "nothing here could match"; when it cannot say so, the request is answered by the reads as they always
    * were. It is not believed (so every request reads) before the first load completes, after a load failed, from the moment a write is
    * announced until the view is read again, after the announcements stopped (the stream failed), and once `3 * reloadInterval` has passed
    * without a successful load.
    *
    * Staleness, for a view that is believed: behind the database by a write whose announcement has not arrived. The announcement is sent in the
    * transaction of the write and arrives within milliseconds while the listener is up, and the view stops being believed on arrival. If it never
    * arrives, the view is behind by at most `reloadInterval` (the next reload reads the write). What a request served in that window can do is
    * what it could have done a moment before the move began: the user's rows are still here, and they are not changed by it. The writes are another
    * matter and are not read from the view: [[UserWriteFence]] decides them, in the database, and a departure `begin` waits for the writers that
    * hold the user and is visible to every writer after it. Missing the announcement therefore lets a request be served, for up to one interval,
    * that the guard would have refused, and never lets a write through.
    *
    * What the view holds of the users is those that are `leaving`, those that moved within `window` (what carries a user's id after that is
    * an access token, which has expired by then) and the handed-over tombstones that have not expired: not every user that ever moved, which
    * grew with each move and was read in full every interval. The row of an older `moved` user stays in the database, and what decides a
    * write of the user's rows (the fence, [[UserWriteFence]]), a repeated completion and an import of tombstones reads it there; a request
    * that asks about such a user by id and is served by the view finds no rows of the user in this cell to read or change.
    */
  private[versola] class Impl(repository: UserDepartureRepository, settings: Settings, window: UIO[Duration], gate: Semaphore) extends UserDepartures:
    private val view = AtomicReference[View](View.Unknown)

    // Counted when a write is announced. A load that began before it may have missed the write and so is not kept, whenever it finishes.
    private val generation = AtomicLong(0)

    /** Whether the view cannot rule out a departure that `needs` says could match. */
    private def possibly(needs: DepartureSnapshot => Boolean): UIO[Boolean] =
      Clock.instant.map: now =>
        view.get match
          case View.Known(snapshot, until) if now.isBefore(until) => needs(snapshot)
          case _ => true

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
          started <- ZIO.succeed(generation.get)
          now <- Clock.instant
          movedWithin <- window
          loaded <- ZIO.suspend(repository.snapshot(movedSince = now.minus(movedWithin))).exit
          _ <- loaded match
            case Exit.Success(snapshot) =>
              ZIO.succeed:
                // A write announced meanwhile has already made the view not believed; this one may not hold it.
                if generation.get == started then view.set(View.Known(snapshot, now.plus(settings.reloadInterval.multipliedBy(3))))
            case Exit.Failure(cause) =>
              ZIO.succeed(view.set(View.Unknown)) *>
                ZIO.logWarningCause("Could not load the departures view; requests are answered from the database", cause)
        yield ()

    /** Not believed from the moment an announcement arrives until the view has been read after it. The reads are made by a fiber of their own that
      * a burst of announcements wakes once: it reads again after the read in progress, whatever number arrived meanwhile, and each of those arrivals
      * has already made the view not believed, so the view is no further behind than with a read for each. */
    private[versola] def consume(notifications: DepartureNotifications): UIO[Unit] =
      ZIO.scoped:
        for
          pending <- Queue.dropping[Unit](1)
          _ <- (pending.take *> reload).forever.forkScoped
          once =
            notifications.notifications
              .runForeach: _ =>
                ZIO.succeed:
                  generation.incrementAndGet()
                  view.set(View.Unknown)
                *> pending.offer(()).unit
              .catchAllCause: cause =>
                ZIO.succeed(view.set(View.Unknown)) *>
                  ZIO.logWarningCause("The departures notification stream failed; requests are answered from the database until it is back", cause)
          _ <- once.repeat(Schedule.spaced(5.seconds))
        yield ()
