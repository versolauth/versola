package versola.oauth.revocation

import versola.oauth.client.model.TenantId
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.revocation.{Revocation, RevocationCursor, RevocationPage, RevocationRepository}
import zio.{IO, Task}

/** The durable copy of the revocation list in auth's database: what [[RevocationRepository]] reads,
  * plus how this service writes it.
  *
  * The revocations written because a session or a refresh family ended are not written through
  * here: they are written by the repository method that ends it, in its transaction (see
  * `SessionRepository`), and share the upsert of the Postgres implementation.
  */
trait AuthRevocationRepository extends RevocationRepository:
  /** Records a revocation, widening any key already recorded rather than skipping it: a key can
    * be revoked twice, and the second one covers tokens the first did not. Neither field is ever
    * narrowed, so two writes can arrive in either order.
    *
    * Every replica, including the one writing, learns about it through
    * [[versola.util.revocation.RevocationNotifications]] rather than from the return value.
    *
    * @param userId the user the revocation concerns, when there is one: it travels with the user to another cell
    *               ([[versola.user.move.UserMoveDocument]]). `None` for a token that has no user.
    *
    * With a user it is a write of that user's rows like any other: it fails with [[DepartureRefusal]], and records nothing, when the user is
    * leaving this cell or has left it (see [[versola.user.UserRepository]]). Without one nothing can be moving.
    */
  def revoke(
      revocation: Revocation,
      cause: RevocationCause,
      tenantId: Option[TenantId],
      userId: Option[UserId],
  ): IO[Throwable | DepartureRefusal, Unit]

  /** One page of what the feed serves an edge: the revocations that still matter, after `cursor`, of
    * the given tenants and of no tenant at all (`tenant_id` is `NULL` for a key no tenant owns: a
    * session or a user), in the order [[activeSince]] reads them in, so one cursor serves both.
    */
  def feedSince(cursor: RevocationCursor, limit: Int, tenantIds: Set[TenantId]): Task[RevocationPage]
