package versola.oauth.challenge.passkey

import versola.auth.model.{CredentialId, PasskeyName, PasskeyRecord}
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import zio.{IO, Task}

import java.time.Instant

/** What adds, changes or removes a passkey fails with [[DepartureRefusal]] when the user is leaving this cell or has left it, and
  * writes nothing (see [[versola.user.UserRepository]]). */
trait PasskeyRepository:
  def insert(record: PasskeyRecord): IO[Throwable | DepartureRefusal, Unit]

  /** Shard-native assertion lookup: the userHandle (== userId) is always returned by the
    * authenticator, so this carries the shard key and needs no global index.
    */
  def findByCredentialIdAndUser(id: CredentialId, userId: UserId): Task[Option[PasskeyRecord]]

  /** Global credentialId uniqueness guard used by the WebAuthn library's `lookupAll`.
    *
    * This is the only operation without a shard key. When `passkeys` is sharded by `user_id`,
    * back it with a global `credentialId -> user_id` routing index (future step).
    */
  def findByCredentialId(id: CredentialId): Task[Vector[PasskeyRecord]]

  def listByUser(userId: UserId): Task[Vector[PasskeyRecord]]

  def updateUsage(id: CredentialId, userId: UserId, signatureCounter: Long, lastUsedAt: Instant): IO[Throwable | DepartureRefusal, Boolean]

  def rename(id: CredentialId, userId: UserId, name: Option[PasskeyName]): IO[Throwable | DepartureRefusal, Unit]

  def deleteByUser(id: CredentialId, userId: UserId): IO[Throwable | DepartureRefusal, Unit]
