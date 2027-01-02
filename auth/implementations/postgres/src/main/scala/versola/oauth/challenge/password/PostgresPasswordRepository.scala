package versola.oauth.challenge.password

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.auth.model.PasswordRecord
import versola.oauth.challenge.password.model.{PasswordChangeEffect, PasswordHistoryChanged, PasswordReuseError}
import versola.oauth.revocation.{PostgresAuthRevocationRepository, RevocationTerms}
import versola.oauth.session.PostgresSessionRepository
import versola.oauth.session.model.SessionRecord
import versola.user.model.UserId
import versola.user.move.UserWriteFence.FencedUser
import versola.user.move.{DepartureRefusal, UserWriteFence}
import versola.util.postgres.{BasicCodecs, Pipeline, Results, Step}
import versola.util.{Salt, Secret}
import zio.prelude.EqualOps
import zio.{Clock, IO, Task, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresPasswordRepository(xa: TransactorZIO) extends PasswordRepository, BasicCodecs:

  /** Where the SQL that ends a user's other sessions lives, so a password change that asks for it runs the
    * same statements a logout does. */
  private val sessions = PostgresSessionRepository(xa)

  given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  given DbCodec[Salt] = DbCodec.ByteArrayCodec.biMap(Salt(_), identity[Array[Byte]])
  given DbCodec[Instant] = DbCodec.InstantCodec
  given DbCodec[PasswordRecord] = DbCodec.derived[PasswordRecord]

  // Note: this read-only listing orders by created_at (the logical "password set" time) for
  // display. The reuse/prune read in `create` deliberately orders by id (physical commit order)
  // instead, because it must stay correct under concurrent changes where created_at can be
  // non-monotonic relative to insert order. The two only diverge under clock skew.
  override def list(userId: UserId): Task[Vector[PasswordRecord]] =
    xa.connectMeasured("list-passwords"):
      sql"""
        SELECT id, user_id, password, salt, created_at, expires_at
        FROM user_passwords
        WHERE user_id = $userId
        ORDER BY created_at DESC, id DESC
      """.query[PasswordRecord]
        .run()

  override def create(
      userId: UserId,
      password: Secret,
      salt: Salt,
      historySize: Int,
      numDifferent: Int,
      expectedHead: Option[Long],
      change: PasswordChangeEffect,
  ): IO[Throwable | DepartureRefusal | PasswordReuseError | PasswordHistoryChanged.type, List[SessionRecord]] =
    // The lock of the user's password history, and the history read behind it. Both are sent with the fence, in its round trip.
    val historyLock = Step.run(
      sql"SELECT 1 FROM pg_advisory_xact_lock(${PostgresPasswordRepository.PasswordHistoryLockNamespace}, hashtext(${userId.toString}))",
    )
    // Only permanent passwords count toward history and reuse checks.
    // Order by id (SERIAL), not created_at: id is assigned at INSERT inside the serialized
    // section, so it reflects the true commit order. `now` is captured before the advisory
    // lock, so created_at values of two contending changes can be inverted relative to commit
    // order — ordering by id keeps reuse/prune correct under contention.
    val history = Step.query[PasswordRecord](sql"""
      SELECT id, user_id, password, salt, created_at, expires_at
      FROM user_passwords
      WHERE user_id = $userId AND expires_at IS NULL
      ORDER BY id DESC
    """)
    for
      now <- Clock.instant
      result <- UserWriteFence.transactWith(xa, "create-password")(userId)(historyLock, history) { found =>
        // Serialise concurrent password changes for the same user. The transaction runs at
        // READ COMMITTED, so FOR UPDATE alone cannot stop a second, concurrent change from
        // missing the not-yet-visible insert of the first (phantom read); it also would not
        // lock anything when the user has no history yet. Taking a per-user advisory lock as a
        // separate statement before the history SELECT forces the second transaction to wait,
        // then read a snapshot that already includes the first transaction's committed insert.
        // The lock is released automatically on commit/rollback.
        //
        // Why an advisory lock and not the unique-index + ON CONFLICT + FOR UPDATE pattern used
        // in challenge throttling: that pattern needs a single natural-key row to anchor on.
        // Password history has no such anchor (two different passwords are both valid rows) and
        // the empty-history case has nothing to lock, so we serialise on the user id instead.
        //
        // The lock's result is intentionally ignored; it is run only to acquire the lock. It is a statement of its own in the message
        // (`historyLock`, then `history`), so the read that follows it starts once the lock is held.
        val permanents = found(history)

        // The service checked reuse before this transaction, so a change that committed since then
        // makes that check stale: refuse, and the service checks again against the new history.
        if permanents.headOption.map(_.id) != expectedHead then Left(PasswordHistoryChanged)
        else {
          val toDelete = permanents.drop(historySize - 1).map(_.id)
          // What is written is known once the history is: one message, with the refusal of the user's earlier tokens when the change asks for it.
          val (effectSteps, effectResult) = effectOf(userId = userId, now = now, change = change)
          val written = Pipeline.run(
            List(
              // Remove any temporary passwords so they are never part of history
              Step.update(sql"DELETE FROM user_passwords WHERE user_id = $userId AND expires_at IS NOT NULL"),
              Step.update(sql"""INSERT INTO user_passwords (user_id, password, salt, created_at, expires_at)
                                VALUES ($userId, $password, $salt, $now, NULL)"""),
            ) ++ Option.when(toDelete.nonEmpty)(Step.update(sql"DELETE FROM user_passwords WHERE id = ANY($toDelete)")) ++ effectSteps,
          )
          Right(effectResult(written))
        }
      }.absolve
    yield result

  override def createTemporary(
      userId: UserId,
      passwordHash: Secret,
      salt: Salt,
      expiresAt: Instant,
      change: PasswordChangeEffect,
  ): IO[Throwable | DepartureRefusal, List[SessionRecord]] =
    Clock.instant.flatMap: now =>
      // Both statements are known before anything is read, so they are sent with the fence: a user who is leaving or moved has them
      // rolled back with the transaction. So are the statements of the change, when it has any that need nothing read first.
      val (effectSteps, effectResult) = effectOf(userId = userId, now = now, change = change)
      UserWriteFence.transactWith(xa, "create-temporary-password")(userId)(
        List[Step[?]](
          // Remove any existing temporary for this user (at most one temp at a time)
          Step.update(sql"DELETE FROM user_passwords WHERE user_id = $userId AND expires_at IS NOT NULL"),
          Step.update(sql"""INSERT INTO user_passwords (user_id, password, salt, created_at, expires_at)
                            VALUES ($userId, $passwordHash, $salt, $now, $expiresAt)"""),
        ) ++ effectSteps*,
      )(effectResult(_))

  /** What the password being stored does to the user's tokens and sessions, in the password's transaction: the statements that go in the
    * message of the write, and what is read from their results (the sessions ended). Ending the other sessions reads before it writes, so it
    * is run after the message, on the transaction's connection. */
  private def effectOf(userId: UserId, now: Instant, change: PasswordChangeEffect)
      : (List[Step[?]], Results => (DbCon, FencedUser) ?=> List[SessionRecord]) =
    change match
      case PasswordChangeEffect.Untouched => (Nil, _ => Nil)
      case PasswordChangeEffect.RefuseEarlierTokens(terms) =>
        (List(PostgresAuthRevocationRepository.upsertUserStep(userId, now, terms)), _ => Nil)
      case PasswordChangeEffect.EndAllSessions(terms) =>
        val (steps, ended) = sessions.endAllSteps(userId = userId, now = now, revocation = terms)
        (steps, results => results(ended).toList)
      case PasswordChangeEffect.EndOtherSessions(keep, terms) => (Nil, _ => sessions.endOtherSessions(keep, now, terms))

  override def deleteTemporary(userId: UserId): IO[Throwable | DepartureRefusal, Unit] =
    val delete = Step.update(sql"DELETE FROM user_passwords WHERE user_id = $userId AND expires_at IS NOT NULL")
    UserWriteFence.transactWith(xa, "delete-temporary-password")(userId)(delete)(_ => ()).unit

object PostgresPasswordRepository:
  /** Namespace (first key) for the transaction-level advisory lock guarding password history
    * changes. Advisory-lock keys are global to the entire database — shared across every table,
    * feature, and service on it — so this value must be unique DB-wide, not just within this
    * module. It is `92` (the issue number) by convention; if more advisory locks are introduced,
    * move these into a single shared registry to guarantee uniqueness. The second key is derived
    * from the user id via `hashtext`.
    *
    * `hashtext` is 32-bit, so two distinct user ids can collide and briefly serialize each other's
    * password changes. This is an accepted trade-off: collisions are rare and only cost a short
    * wait, never a correctness issue.
    */
  private[password] val PasswordHistoryLockNamespace: Int = 92

  def live: ZLayer[TransactorZIO, Throwable, PasswordRepository] =
    ZLayer.fromFunction(PostgresPasswordRepository(_))
