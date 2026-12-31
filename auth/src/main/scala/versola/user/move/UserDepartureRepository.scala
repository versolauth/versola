package versola.user.move

import versola.oauth.client.model.ClientId
import versola.oauth.model.RefreshToken
import versola.oauth.session.model.{PublicSessionId, SessionId}
import versola.user.model.UserId
import versola.util.MAC
import zio.{Duration, IO, Task}

import java.time.Instant
import java.util.UUID

/** `user_departures`, `departed_refresh_tokens` and `departed_sessions`. Which state may follow which is decided by [[UserMoves]]; this only stores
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

  /** Removes the `leaving` row of the move `moveId`; whether there was one. A `moved` row, and the row of another move, are not touched. */
  def cancel(userId: UserId, moveId: UUID): Task[Boolean]

  /** The cell a refresh token that moved with its user went to, while the token could still be used, when it was issued to
    * `clientId`: to any other client the token is not here. */
  def findToken(token: MAC.Of[RefreshToken], clientId: ClientId): Task[Option[String]]

  /** The cell a browser session that moved with its user went to, while the session could still be used. Asked only with the id of a
    * session cookie that verified, and only of one this cell holds no row for. */
  def findSession(id: MAC.Of[SessionId]): Task[Option[String]]

  /** The cell a browser session that moved with its user went to, by the session's public id (the `sid` of its ID tokens), while the
    * session could still be used. Asked only with the `sid` of an ID token this cell verified, and only of one this cell holds no session for. */
  def findSessionByPublicId(publicId: PublicSessionId): Task[Option[String]]

  /** The cell a user who is not served here lives in, by the one read every request about a user makes: the user's `user_departures` row
    * (`moved` or `leaving`), and when there is none the tombstone of a user a retired cell handed over ([[Tombstones]]). A tombstone is never
    * stored for a user this cell holds, and a user that arrives removes theirs, so it cannot refuse a user that is here. */
  def findAway(userId: UserId): Task[Option[(DepartureState, String)]]

  /** What [[UserDepartures]] keeps in memory to tell, without a read, that nothing here could refuse a request: see [[DepartureSnapshot]]. */
  def snapshot(movedSince: Instant): Task[DepartureSnapshot]

  /** @param movedSince the moved users since then are counted as `recentUsers` */
  def summary(movedSince: Instant): Task[DepartureSummary]

  /** A batch of the tombstones this cell holds, for the cell that takes over its answers, in a stable order after `after`
    * ([[TombstoneCursor]]): the refresh tokens, then the sessions, then the users, each by its key, that have not expired. The users are the
    * `moved` departures at or after `movedSince`, each with the end of `window` from the move as its expiry, together with the user
    * tombstones this cell was handed itself (each with its own expiry), the cell's own departure winning for a user in both. `next` is none when the batch
    * is the last. */
  def tombstonesAfter(after: Option[TombstoneCursor], limit: Int, now: Instant, movedSince: Instant, window: Duration): Task[TombstoneRows]

  /** Stores the tombstones of a retired cell, idempotently: a token or session tombstone that is stored is replaced only by one whose
    * `movedAt` is later (the later move is where it is), and one this cell holds a live row for (a token, a session, a user, a departure
    * of its own) is left out, so an imported tombstone never stands in for something that is here. The users' rows are checked and written
    * under the arrival lock of each user, so an arrival of that user cannot interleave. Rows that have expired at `now` are not stored. */
  def importTombstones(rows: TombstoneRows, now: Instant): Task[Unit]

  /** Removes what is left of tokens, sessions and users that have expired, and the `moved` departures older than `movedBefore` whose
    * `user.moved_out` event is no longer owed (one that is is kept: the event is written from it); how many rows in all. It deletes in
    * batches, each one a transaction of its own and bounded, and ends after a bounded number of them: what is left is removed by the next
    * pass, so that a backlog never holds one statement or one transaction for long. */
  def removeExpiredTombstones(movedBefore: Instant): Task[Int]

/** The part of the tombstone tables a request is asked about, in a form that is held in memory: the users `findAway` could answer for in
  * the time a request carries a user's id (a `leaving` row, a `moved` one from `movedSince` on, or a handed-over tombstone that has not expired),
  * and whether any refresh token or browser session tombstone that has not expired exists. The `moved` rows from before `movedSince` stay in the
  * database and are not in it. */
case class DepartureSnapshot(users: Set[UserId], tokens: Boolean, sessions: Boolean)
