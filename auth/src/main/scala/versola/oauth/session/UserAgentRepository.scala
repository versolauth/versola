package versola.oauth.session

import versola.oauth.model.UserAgentData
import versola.oauth.session.model.{UserAgentDetails, UserAgentId, UserAgentRecord}
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import zio.{Duration, IO, Task}

trait UserAgentRepository:
  /** Looks up a previously stored user agent by id. Returns [[None]] if the id is
   *  unknown or its row has already expired.
   */
  def find(id: UserAgentId): Task[Option[UserAgentDetails]]

  /** Looks up several previously stored user agents by id in a single query. Ids that
   *  are unknown or whose row has already expired are simply absent from the result
   *  map, rather than causing a failure.
   */
  def findMany(ids: List[UserAgentId]): Task[Map[UserAgentId, UserAgentDetails]]

  /** Inserts a new `user_agents` row under the given id, owned by `data.userId`.
   *  Idempotent: a no-op if a row with this id already exists (e.g. concurrent requests
   *  racing to (re)create the same cookie-carried id).
   *
   *  A remembered device travels with its user (versolauth/versola#1051), so this is behind the check for `data.userId`: it fails with
   *  [[DepartureRefusal]], and writes nothing, when that user is leaving this cell or has left it.
   */
  def create(id: UserAgentId, data: UserAgentData, ttl: Duration): IO[Throwable | DepartureRefusal, Unit]

  /** Slides the expiry of an existing row forward and (re)binds it to `data.userId` —
   *  the user currently completing login on this device. If a different user previously
   *  owned this row, ownership is transferred to `data.userId`. Refreshes the stored
   *  [[UserAgentDetails]] with the latest parse (e.g. a browser/OS update on the same
   *  device). Returns `true` if a row was found and updated, `false` if the id is
   *  unknown (e.g. expired and cleaned up).
   *
   *  Behind the check for `data.userId` and, when the row belongs to another user, for that user as well (the device changes hands, and the
   *  previous owner's rows are what changes): it fails with [[DepartureRefusal]], and writes nothing, when either is leaving this cell or has
   *  left it.
   */
  def touch(id: UserAgentId, data: UserAgentData, ttl: Duration): IO[Throwable | DepartureRefusal, Boolean]

  /** The user's remembered user agents (rows that have not expired), most recently signed-in
   *  first, with everything the row stores.
   */
  def findByUserId(userId: UserId): Task[List[UserAgentRecord]]

  /** Forgets a user agent: deletes the row and, in the same transaction, expires the sessions
   *  that ran under it and the refresh tokens bound to those sessions. Refresh tokens name only
   *  their session, so a token whose session row has already been swept cannot be reached from
   *  here. Returns `false` when the id is not this user's.
   *
   *  Fails with [[DepartureRefusal]], and writes nothing, when the user is leaving this cell or has left it (the refresh tokens
   *  are rows that travel with the user; see [[versola.user.UserRepository]]).
   */
  def forget(id: UserAgentId, userId: UserId): IO[Throwable | DepartureRefusal, Boolean]
