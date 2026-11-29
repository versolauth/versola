package versola.user.move

import versola.oauth.client.model.ClientId
import versola.oauth.model.RefreshToken
import versola.oauth.session.model.{PublicSessionId, SessionId}
import versola.user.model.UserId
import versola.util.MAC
import zio.{IO, ZIO, ZLayer}

/** The question every request about one user asks before it reads or changes the user's rows: is this user leaving this cell,
  * or gone from it (versolauth/versola#1051)?
  *
  * One read by the key of `user_departures`, where the user is being looked at anyway. What a refusal is answered with is the
  * endpoint's to say: the sign-in step's "service unavailable", a `503` with `Retry-After`, a `421 moved`, or central's `409`.
  * A lookup that fails is a failure: a request is not served on a guess about a user that may be half way to another cell.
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

object UserDepartures:
  val live: ZLayer[UserDepartureRepository, Nothing, UserDepartures] = ZLayer.fromFunction(Impl(_))

  /** A cell that moves nobody: never refuses, reads nothing. */
  val none: UserDepartures = new UserDepartures:
    override def refuse(userId: UserId): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit
    override def refuseToken(token: MAC.Of[RefreshToken], clientId: ClientId): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit
    override def refuseSession(id: MAC.Of[SessionId]): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit
    override def refuseSessionOf(publicId: PublicSessionId): IO[Throwable | DepartureRefusal, Unit] = ZIO.unit

  private class Impl(repository: UserDepartureRepository) extends UserDepartures:
    override def refuse(userId: UserId): IO[Throwable | DepartureRefusal, Unit] =
      repository.findAway(userId).flatMap:
        case None => ZIO.unit
        case Some((DepartureState.Leaving, _)) => ZIO.fail(DepartureRefusal.Leaving)
        case Some((DepartureState.Moved, cell)) => ZIO.fail(DepartureRefusal.Moved(cell))

    override def refuseToken(token: MAC.Of[RefreshToken], clientId: ClientId): IO[Throwable | DepartureRefusal, Unit] =
      repository.findToken(token, clientId).flatMap:
        case None => ZIO.unit
        case Some(cell) => ZIO.fail(DepartureRefusal.Moved(cell))

    override def refuseSession(id: MAC.Of[SessionId]): IO[Throwable | DepartureRefusal, Unit] =
      repository.findSession(id).flatMap:
        case None => ZIO.unit
        case Some(cell) => ZIO.fail(DepartureRefusal.Moved(cell))

    override def refuseSessionOf(publicId: PublicSessionId): IO[Throwable | DepartureRefusal, Unit] =
      repository.findSessionByPublicId(publicId).flatMap:
        case None => ZIO.unit
        case Some(cell) => ZIO.fail(DepartureRefusal.Moved(cell))
