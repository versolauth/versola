package versola.user.move

import versola.oauth.client.model.ClientId
import versola.oauth.model.RefreshToken
import versola.user.model.UserId
import versola.util.MAC
import zio.{IO, Task}

import java.time.Instant
import java.util.UUID

/** `user_departures` and `departed_refresh_tokens`. Which state may follow which is decided by [[UserMoves]]; this only stores
  * what it is told, and answers the one question every per-user request asks: is this user leaving. */
trait UserDepartureRepository:
  /** One read by the key of the table. */
  def find(userId: UserId): Task[Option[UserDeparture]]

  /** Marks the user `leaving` for the move `moveId` at `at`, unless there is a row for them already; whether this wrote it.
    *
    * Returns only when no write of the user's rows is in flight and every later one will see the row (the writers hold a shared lock of the
    * user, this takes it exclusively; see the Postgres implementation). Fails with [[DepartureBusy]], having written nothing, when the
    * writers that hold it do not finish within a short timeout. */
  def begin(userId: UserId, toCell: String, moveId: UUID, at: Instant): IO[Throwable | DepartureBusy.type, Boolean]

  /** Removes a `leaving` row; whether there was one. A `moved` row is not touched. */
  def cancel(userId: UserId): Task[Boolean]

  /** The cell a refresh token that moved with its user went to, while the token could still be used, when it was issued to
    * `clientId`: to any other client the token is not here. */
  def findToken(token: MAC.Of[RefreshToken], clientId: ClientId): Task[Option[String]]

  def summary: Task[DepartureSummary]

  /** Removes what is left of tokens that have expired; how many. */
  def removeExpiredTokens: Task[Int]
