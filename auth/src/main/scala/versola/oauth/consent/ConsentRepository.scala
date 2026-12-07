package versola.oauth.consent

import versola.oauth.client.model.ClientId
import versola.oauth.consent.model.ConsentRecord
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import zio.{IO, Task}

/** What records or removes a grant fails with [[DepartureRefusal]] when the user is leaving this cell or has left it, and writes nothing
  * (see [[versola.user.UserRepository]]). */
trait ConsentRepository:
  def find(userId: UserId, clientId: ClientId): Task[Option[ConsentRecord]]

  /** Records the grant, replacing any previous grant for the same (user, client) pair. */
  def upsert(record: ConsentRecord): IO[Throwable | DepartureRefusal, Unit]

  def delete(userId: UserId, clientId: ClientId): IO[Throwable | DepartureRefusal, Unit]
