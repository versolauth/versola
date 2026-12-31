package versola.oauth.challenge.password

import versola.auth.model.{Password, PasswordRecord}
import versola.oauth.challenge.password.model.{PasswordChangeEffect, PasswordHistoryChanged, PasswordReuseError}
import versola.oauth.revocation.RevocationTerms
import versola.oauth.session.model.SessionRecord
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.{Salt, Secret}
import zio.{IO, Task}

import java.time.Instant

/** What stores a password fails with [[DepartureRefusal]] when the user is leaving this cell or has left it, and writes nothing (see
  * [[versola.user.UserRepository]]). */
trait PasswordRepository:
  def list(userId: UserId): Task[Vector[PasswordRecord]]

  /** Creates a permanent password, evicting the oldest history entry and checking reuse.
    * Deletes any temporary passwords for the user before inserting.
    *
    * `expectedHead` is the id of the newest permanent password the caller's own reuse check ran against
    * (`None` for a user without one). Under the per-user lock the insert is refused with
    * [[PasswordHistoryChanged]] if the newest is now another, so a check made outside the transaction
    * still holds when the row goes in.
    *
    * `change` is applied in the same transaction (see [[PasswordChangeEffect]]); the sessions it ended come
    * back, for the caller to tell their relying parties.
    */
  def create(
      userId: UserId,
      passwordHash: Secret,
      salt: Salt,
      historySize: Int,
      numDifferent: Int,
      expectedHead: Option[Long],
      change: PasswordChangeEffect,
  ): IO[Throwable | DepartureRefusal | PasswordReuseError | PasswordHistoryChanged.type, List[SessionRecord]]

  /** Creates a temporary password (not counted in history, not checked for reuse).
    * Deletes any existing temporary passwords for the user before inserting.
    *
    * A temporary password is set by an administrator's reset ([[PasswordChangeEffect.EndAllSessions]], applied
    * in this transaction) or by the bootstrap ([[PasswordChangeEffect.Untouched]]). The sessions `change` ended
    * come back, for the caller to tell their relying parties.
    */
  def createTemporary(
      userId: UserId,
      passwordHash: Secret,
      salt: Salt,
      expiresAt: Instant,
      change: PasswordChangeEffect,
  ): IO[Throwable | DepartureRefusal, List[SessionRecord]]

  /** Deletes all temporary passwords for the user. */
  def deleteTemporary(userId: UserId): IO[Throwable | DepartureRefusal, Unit]
