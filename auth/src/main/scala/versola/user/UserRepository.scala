package versola.user

import versola.oauth.client.model.TenantId
import versola.oauth.revocation.RevocationTerms
import versola.role.model.RoleId
import versola.user.model.*
import versola.user.move.DepartureRefusal
import versola.util.{Email, Patch, Phone}
import zio.json.ast.Json
import zio.{IO, Task}

import java.util.UUID

/** What changes the rows of a user fails with [[DepartureRefusal]] when the user is leaving this cell or has left it (versolauth/versola#1051):
  * the check is made inside the transaction that writes, under the lock the start of a move takes, so a write that is answered
  * is a write that travels with the user, and one that is refused wrote nothing. The creation of an account is no such write
  * (see [[register]]). */
trait UserRepository:
  /** Atomically resolves or creates a registration account and grants its tenant roles. Central
    * has already claimed the credential and returned the canonical `userId` before this is called.
    *
    * A credential nobody holds is a new account, and no move can be in progress for an account that is not there. One that is held
    * already (a replica that read an older state did not see it) only gets its verified claim and the roles, and that is a write of a
    * user's rows like any other: it is behind the user write fence, and fails with the [[DepartureRefusal]] when the user is leaving or has moved.
    *
    * The credential is always one a confirmed OTP was just sent to, so the account comes back with
    * its `email_verified` / `phone_number_verified` claim already set, in the same statement.
    */
  def register(
      userId: UserId,
      credential: Either[Email, Phone],
      tenantId: TenantId,
      roleIds: Set[RoleId],
  ): IO[Throwable | DepartureRefusal, UserRecord]

  /** The account of a credential nobody holds, and nothing else: `None` when the credential is held already, and then nothing is
    * written for the user that holds it (no verified claim, no roles). It is for a registration whose proof of the credential was
    * made elsewhere, which may create an account and may not act on one that exists. The account comes back as [[register]] gives it.
    */
  def registerNew(
      userId: UserId,
      credential: Either[Email, Phone],
      tenantId: TenantId,
      roleIds: Set[RoleId],
  ): Task[Option[UserRecord]]

  def find(id: UserId): Task[Option[UserRecord]]

  def findByLogin(login: Login): Task[Option[UserRecord]]

  def findByCredential(credential: Either[Email, Phone]): Task[Option[UserRecord]]

  /** Writes central's copy of the identifiers whole, creating the account when it is not here. Ordered by `version`: a write that
    * arrives behind a newer one is ignored. Answers which identifiers the write changed, read in the statement that writes them.
    */
  def upsert(
      id: UserId,
      version: UUID,
      email: Option[Email],
      phone: Option[Phone],
      login: Option[Login],
  ): IO[Throwable | DepartureRefusal, IdentifiersChanged]

  /** Changes the identifiers named and keeps the others: `None` keeps, `Patch.Deleted` removes, `Patch.Modified`
    * replaces. Ordered by `version` like [[upsert]], so a change that arrives behind a newer one is ignored; a
    * verified flag goes with the contact it was earned for. `None` for an unknown id, and nothing is created; otherwise which
    * identifiers the write changed, read in the statement that writes them (none when the change was ignored).
    */
  def patch(
      id: UserId,
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  ): IO[Throwable | DepartureRefusal, Option[IdentifiersChanged]]

  def patchClaims(id: UserId, patch: Json.Obj): IO[Throwable | DepartureRefusal, Unit]

  /** Removes the account and every row keyed by it, in one transaction: sessions and their user
    * agents, refresh tokens, authorization codes, in-flight conversations, passkeys, passwords,
    * roles, consents, and the throttling records of the account's identifiers. A no-op for an
    * unknown id. */
  def delete(id: UserId): IO[Throwable | DepartureRefusal, Unit]

  def findRolesByUserAndTenant(userId: UserId, tenantId: TenantId): Task[List[RoleId]]

  def findRolesByUser(userId: UserId): Task[Map[TenantId, List[RoleId]]]

  /** Adds and removes roles of the user in one tenant, in one transaction.
    *
    * When it takes at least one role away, `sub:<user>` is recorded in the same transaction (see
    * [[versola.oauth.revocation.PostgresAuthRevocationRepository.upsertUser]]), so a token issued with the role
    * is refused from the moment the removal is visible. "Takes away" means a row was there to delete: removing
    * a role the user does not hold, or one the same call adds back, records nothing, and adding revokes
    * nothing. Refresh tokens are not touched: refreshing is how the user gets a token with the roles they hold now.
    *
    * The row names the user, not the tenant: sessions and tokens of auth are not tenant-scoped, and the token of
    * another tenant's client carries no role of this one but is refused all the same (documented). */
  def updateRoles(
      userId: UserId,
      tenantId: TenantId,
      add: Set[RoleId],
      remove: Set[RoleId],
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Unit]

  /** Marks the given credential as verified for this user by setting its `email_verified` /
    * `phone_number_verified` claim in `claims`, and returns the user's claims after the update.
    * Only fires when OTP verification actually succeeded – never on failure or expiry.
    * Idempotent: an already-true claim is rewritten with the same value.
    * Guards against contact replacement: the UPDATE also checks that the stored value
    * still matches the credential the OTP was sent to, so a concurrent upsert that
    * swapped in a different email/phone cannot accidentally get verified; `None` then.
    */
  def markVerified(userId: UserId, credential: Either[Email, Phone]): IO[Throwable | DepartureRefusal, Option[Json.Obj]]
