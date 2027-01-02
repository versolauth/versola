package versola.oauth.revocation

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.TenantId
import versola.user.model.UserId
import versola.user.move.UserWriteFence.FencedUser
import versola.user.move.{DepartureRefusal, UserWriteFence}
import versola.util.postgres.{Fragments, Step, TableName}
import versola.util.revocation.{
  PostgresRevocationRepository,
  Revocation,
  RevocationCursor,
  RevocationKey,
  RevocationPage,
  RevocationRepository,
  RevocationTable,
}
import zio.{Clock, IO, Task, ZEnvironment, ZIO, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresAuthRevocationRepository(xa: TransactorZIO)
  extends PostgresRevocationRepository(xa, PostgresAuthRevocationRepository.Table),
    AuthRevocationRepository:

  override def revoke(
      revocation: Revocation,
      cause: RevocationCause,
      tenantId: Option[TenantId],
      userId: Option[UserId],
  ): IO[Throwable | DepartureRefusal, Unit] =
    userId match
      case Some(user) =>
        UserWriteFence
          .transactWith(xa, "revoke-token")(user)(PostgresAuthRevocationRepository.upsertStepForUser(revocation, cause, tenantId, user))(_ => ())
      // A revocation that names no user (a client's own token) is no row of a user: nothing can be moving it.
      case None =>
        xa.transactMeasured("revoke-token"):
          PostgresAuthRevocationRepository.upsert(revocation, cause, tenantId)
        .unit

  private given DbCodec[FeedRow] = DbCodec.derived

  private val relation = SqlLiteral(TableName.validated(PostgresAuthRevocationRepository.Table.name))

  /** The tenant filter is an `ANY` over a text array bound as one parameter, so a long tenant list is
    * still one statement of fixed shape. `tenant_id IS NULL` is what the column's `NULL` means: not
    * limited to a tenant, served to every edge.
    */
  override def feedSince(cursor: RevocationCursor, limit: Int, tenantIds: Set[TenantId]): Task[RevocationPage] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("list-revocation-feed"):
        val tenants: Set[String] = tenantIds.map(identity[String])
        val rows = sql"""
          SELECT revoked_key, revoked_at, expires_at, issued_before
          FROM $relation
          WHERE expires_at > $now
            AND (revoked_at, revoked_key) > (${cursor.revokedAt}, ${cursor.revokedKey})
            AND (tenant_id IS NULL OR tenant_id = ANY($tenants))
          ORDER BY revoked_at, revoked_key
          LIMIT $limit
        """
          .query[FeedRow]
          .run()
          .toList
        RevocationPage(
          revocations = rows.flatMap(_.decoded),
          last = rows.lastOption.map(_.cursor),
          hasMore = rows.sizeIs == limit,
        )

/** A row as the feed reads it: the encoded key, not [[RevocationKey]], so that a row of a kind this
  * version has no case for moves the cursor and is skipped instead of failing the page.
  */
private case class FeedRow(revokedKey: String, revokedAt: Instant, expiresAt: Instant, issuedBefore: Option[Instant]):
  def decoded: Option[Revocation] =
    RevocationKey.decode(revokedKey).map(Revocation(_, expiresAt, issuedBefore))

  def cursor: RevocationCursor = RevocationCursor(revokedAt, revokedKey)

object PostgresAuthRevocationRepository:
  /** The table and channel of `V0032__revocations_table.sql`. */
  val Table: RevocationTable = RevocationTable(name = "auth_revocations", channel = "auth_revocation")

  def live: ZLayer[TransactorZIO, Nothing, AuthRevocationRepository & RevocationRepository] =
    ZLayer.fromZIOEnvironment:
      ZIO.serviceWith[TransactorZIO]: xa =>
        val repository = PostgresAuthRevocationRepository(xa)
        ZEnvironment[AuthRevocationRepository, RevocationRepository](repository, repository)

  /** `sub:<user>`, bounded at `now`: every token the user holds that was issued before this instant is refused,
    * and one issued after it, which the user obtained by signing in or refreshing again, is not. Written by
    * whatever changes the user in a way their old tokens no longer reflect, in the same transaction as the
    * change. */
  def upsertUser(now: Instant, terms: RevocationTerms)(using DbCon, FencedUser): Int =
    val userId = UserWriteFence.fenced
    upsertForUser(userBound(userId, now, terms), terms.cause, terms.tenantId)

  /** [[upsertUser]] as a step, for a transaction of the user that sends it in one message with its other writes. */
  def upsertUserStep(userId: UserId, now: Instant, terms: RevocationTerms): Step[Int] =
    upsertStepForUser(
      revocation = userBound(userId, now, terms),
      cause = terms.cause,
      tenantId = terms.tenantId,
      userId = userId,
    )

  private def userBound(userId: UserId, now: Instant, terms: RevocationTerms): Revocation =
    Revocation(key = RevocationKey.Sub(userId.toString), expiresAt = now.plus(terms.ttl), issuedBefore = Some(now))

  /** Writes a revocation on the caller's connection, so that a repository method which ends a
    * session or a refresh family records it in the same transaction as the ending: the two commit
    * together or not at all, and a revocation can never be missing for a session that ended.
    *
    * A key can be revoked more than once and the wider of the two governs: a second
    * administrative logout of the same user must not be swallowed as a duplicate of the first,
    * which would leave the tokens issued in between live.
    *
    * Widened on either field independently, because they do not move together. `expires_at` is
    * `revokedAt + the widest access token TTL`, and that TTL is whatever the writing replica's
    * client cache says at the time, so a second invalidation can carry a shorter one and produce
    * an earlier `expires_at` than the row already holds. Keying the guard on expiry alone would
    * then skip the write entirely, leaving `issued_before` where it was and never firing the
    * notification.
    *
    * `issued_before` follows the cache's widest-wins rule: no bound covers every token the key
    * names, so it beats any instant, and between two instants the later one rejects more. Today
    * the key kind decides whether a bound is set, so the two sides of a conflict agree; the rule
    * is written out so that a writer of a kind that can be written both ways cannot narrow an
    * entry. `cause` follows the latest write that changed the row.
    *
    * `revoked_at` comes from Postgres's own `NOW()` rather than the replica's `Clock`. It is
    * compared against other replicas' cursors, and a cursor only rewinds by a fixed overlap to
    * cover ordinary commit lag, not whatever a replica's own clock happens to be off by. The
    * database has one clock; every row taking its `revoked_at` from it is what makes the cursor
    * comparable across replicas at all.
    */
  def upsert(revocation: Revocation, cause: RevocationCause, tenantId: Option[TenantId])(using DbCon): Int =
    upsertStatement(revocation, cause.code, tenantId, None).run()

  /** [[upsert]] for a revocation that names a user, which travels with the user: a write of the user's rows, so it needs the fence of that
    * user (see [[UserWriteFence]]). */
  def upsertForUser(revocation: Revocation, cause: RevocationCause, tenantId: Option[TenantId])(using DbCon, FencedUser): Int =
    val userId = UserWriteFence.fenced
    upsertStatement(revocation, cause.code, tenantId, Some(userId)).run()

  /** [[upsertForUser]] as a step of the message the fence is sent in (see [[UserWriteFence.transactWith]]), for a caller that knows the revocation
    * before the transaction starts. Names the user, who is the one the transaction holds the fence of. */
  def upsertStepForUser(revocation: Revocation, cause: RevocationCause, tenantId: Option[TenantId], userId: UserId): Step[Int] =
    Step.update(upsertStatement(revocation, cause.code, tenantId, Some(userId)).frag)

  /** A revocation as a move document carries it (written by the arrival of the user, which is not behind the fence): the cause is the text the old cell stored, which this build may not have a case for.
    * Widens an entry already there, like [[upsert]]. */
  def upsertCarried(revocation: Revocation, cause: String, tenantId: Option[TenantId], userId: UserId)(using DbCon): Int =
    upsertStatement(revocation, cause, tenantId, Some(userId)).run()

  /** [[upsert]] for several keys of one cause at once, as one batch on the caller's connection: a method that ends
    * several families or sessions in one transaction writes their records in one round trip rather than one each.
    */
  def upsertAll(revocations: List[Revocation], cause: RevocationCause, tenantId: Option[TenantId])(using DbCon, FencedUser): Unit =
    val userId = UserWriteFence.fenced
    if revocations.nonEmpty then
      batchUpdate(revocations)(upsertStatement(_, cause.code, tenantId, Some(userId)))
      ()

  /** [[upsertCarried]] for the revocations of a move document, in as few statements as it takes: several rows to a statement. The keys are
    * distinct (the document is refused otherwise), as one statement may not touch a row twice. The statements are returned, for a transaction that
    * sends them in one message with its other writes ([[Pipeline]]). */
  def upsertCarriedSteps(revocations: List[Carried], userId: UserId): List[Step[Int]] =
    val user: Option[UUID] = Some(userId)
    revocations.grouped(UpsertRows).toList.map: group =>
      val rows = group.map: carried =>
        val tenant: Option[String] = carried.tenantId.map(identity[String])
        sql"(${carried.revocation.key.encoded}, NOW(), ${carried.revocation.expiresAt}, ${carried.revocation.issuedBefore}, ${carried.cause}, $tenant, $user)"
      Step.update(sql"$UpsertInsert VALUES ${Fragments.joined(rows, sql", ")} $UpsertOnConflict")

  /** A revocation of a move document, with the cause text its old cell stored and the tenant that limits the feed an edge pulls. */
  final case class Carried(revocation: Revocation, cause: String, tenantId: Option[TenantId])

  /** The most rows of one statement of [[upsertCarriedSteps]]: 7 values each, far below the limit of a statement's parameters. */
  private val UpsertRows = 500

  private val UpsertInsert: Frag =
    sql"INSERT INTO auth_revocations (revoked_key, revoked_at, expires_at, issued_before, cause, tenant_id, user_id)"

  private val UpsertOnConflict: Frag =
    sql"""
      ON CONFLICT (revoked_key) DO UPDATE
      SET revoked_at    = EXCLUDED.revoked_at,
          expires_at    = GREATEST(auth_revocations.expires_at, EXCLUDED.expires_at),
          issued_before = CASE
                            WHEN auth_revocations.issued_before IS NULL OR EXCLUDED.issued_before IS NULL THEN NULL
                            ELSE GREATEST(auth_revocations.issued_before, EXCLUDED.issued_before)
                          END,
          cause         = EXCLUDED.cause,
          user_id       = COALESCE(EXCLUDED.user_id, auth_revocations.user_id)
      WHERE auth_revocations.expires_at < EXCLUDED.expires_at
         OR (auth_revocations.issued_before IS NOT NULL
             AND (EXCLUDED.issued_before IS NULL OR auth_revocations.issued_before < EXCLUDED.issued_before))
    """

  /** `user_id` is the user the revocation concerns, so that a move of the user can carry it (`V0038`); a row that is not widened
    * keeps what it had, and one written without a user keeps the user it was given before. */
  private def upsertStatement(revocation: Revocation, cause: String, tenantId: Option[TenantId], userId: Option[UserId]): Update =
    val tenant: Option[String] = tenantId.map(identity[String])
    val user: Option[UUID] = userId.map(identity[UUID])
    sql"""
      $UpsertInsert
      VALUES (${revocation.key.encoded}, NOW(), ${revocation.expiresAt}, ${revocation.issuedBefore}, $cause, $tenant, $user)
      $UpsertOnConflict
    """.update
