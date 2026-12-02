package versola.user.move

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.AuthMetrics
import versola.util.postgres.BasicCodecs
import zio.{IO, Trace, ZIO}

import java.sql.SQLException
import java.util.UUID

/** The fence between the writes of a user's rows and the start of that user's move (versolauth/versola#1051).
  *
  * A move is only sound if no write of the user's rows lands after the rows were read for it. The check an endpoint makes before it writes
  * (`UserDepartures.refuse`) is a read in its own connection, and the write runs later in a transaction that does not look again, so a move
  * that begins in between is not seen. Here the check is the first thing the writing transaction does, under a lock the start of a move
  * takes exclusively:
  *
  *  - a transaction that writes the rows of a user takes the SHARED advisory lock of the user (`pg_advisory_xact_lock_shared`), then reads
  *    the user's row of `user_departures`; when the user is `leaving` or `moved` it writes nothing and the caller is told which
  *    ([[DepartureRefusal]]); otherwise it writes, and holds the lock until it commits;
  *  - [[PostgresUserDepartureRepository.begin]] takes the same lock EXCLUSIVELY (`pg_advisory_xact_lock`) before it inserts the row, so it
  *    returns only when every writer that held the shared lock has committed, and every writer after it reads the row.
  *
  * The two statements are separate on purpose. At READ COMMITTED a statement takes its snapshot before it waits for a lock, so one
  * statement that took the lock and read the departure in a subquery would wait for `begin` and then read the table as it was before
  * `begin` committed: it would not see the row it had waited for.
  *
  * Advisory lock keys, all `(namespace, key)` pairs of the two-argument form, which is a key space of its own apart from the
  * one-argument form (`pg_advisory_xact_lock(bigint)`, which the arrival of a user takes as `hashtext(user id)` in
  * `PostgresUserMoveRepository`): so the arrival, which is not behind the fence, can never be waited for by one of these or wait for it.
  *
  *  - `1051` (this object): `hashtext(<user id>)`, shared by a write of the user's rows, exclusive by the start of the user's move;
  *  - `237`: `hashtext(<refresh token family>)` (`PostgresSessionRepository`);
  *  - `92`: `hashtext(<user id>)`, the password history (`PostgresPasswordRepository`).
  *
  * A transaction takes the fence of its user FIRST, before the family or the password lock: an exclusive request that is waiting makes
  * a later shared one wait behind it, so a writer that held the family lock and asked for the fence then would wait for `begin`, which
  * waits for the writers that hold the fence, which may be waiting for that family.
  *
  * What must go through the fence, and what must not, is in the repository of each table. The type makes the first part checkable: a
  * statement that writes a row that travels with the user is in a private function that takes a [[Held]], and the only way to have
  * one is to be inside [[transactMeasured]]. One transaction writes the rows of one user, with one exception: a sign-in that replaces the session of
  * another user's (the account switch of a device) ends that user's refresh tokens too, and takes both fences, sorted by id.
  */
object UserWriteFence extends BasicCodecs:

  /** The namespace of the fence's advisory lock (see above for the keys in use). */
  val LockNamespace: Int = 1051

  /** How long [[PostgresUserDepartureRepository.begin]] waits for the writers that hold the fence before it gives up (`depart_busy`):
    * a write is a matter of milliseconds, and a move that cannot start is tried again by central. */
  val BeginLockTimeout: String = "2s"

  /** What the lock of a user is taken by the exclusive form of, for [[begin]]. */
  private val LockNotAvailable = "55P03"
  private val MaxCauseDepth = 10

  /** Proof that the transaction holds the shared fence of the user whose id it carries and found no departure. Only [[transactMeasured]] makes one. */
  opaque type Held = Set[UUID]

  /** The writer's own check that the fence it was handed is the one of the user it writes: a fence of another user is a defect, and the
    * write is not made. */
  def requireFor(userId: UUID)(using held: Held): Unit =
    if !held.contains(userId) then throw IllegalStateException("a write of a user's rows under the fence of another user")

  /** The shared fence of one user in the caller's transaction: the lock, then the departure. */
  private def acquireOne(userId: UUID)(using DbTx): Option[DepartureRefusal] =
    sql"SELECT 1 FROM pg_advisory_xact_lock_shared($LockNamespace, hashtext(${userId.toString}))".query[Int].run()
    sql"SELECT to_cell, state FROM user_departures WHERE user_id = $userId".query[(String, String)].run().headOption match
      case None => None
      case Some((toCell, state)) =>
        DepartureState.parse(state) match
          case Some(DepartureState.Leaving) => Some(DepartureRefusal.Leaving)
          case Some(DepartureState.Moved) => Some(DepartureRefusal.Moved(toCell))
          // A state this build does not know is not read as "not leaving".
          case None => throw IllegalStateException("unknown departure state")

  /** The fences of every user the transaction writes, in the order of their ids as text (the same in every transaction, so that two of them
    * that share users never wait for each other in turn); the first refusal stops the rest. */
  private def acquire(userIds: Seq[UUID])(using DbTx): Either[DepartureRefusal, Held] =
    val ordered = userIds.distinct.sortBy(_.toString)
    ordered.iterator.map(acquireOne).collectFirst { case Some(refusal) => refusal } match
      case Some(refusal) => Left(refusal)
      case None => Right(ordered.toSet)

  /** Runs `body` in a transaction that holds the shared fence of `userId`, with the fence first. When the user is leaving or has moved
    * the body is not run, nothing is written (the transaction holds a lock and read a row), and the failure is the refusal; it is counted
    * in `auth_user_write_refused_total`, since a refusal here is a write that the check of its endpoint let through. */
  def transactMeasured[A](xa: TransactorZIO, operation: String)(userIds: UUID*)(body: (DbTx, Held) ?=> A)(using
      Trace,
  ): IO[Throwable | DepartureRefusal, A] =
    xa.transactMeasured(operation):
      acquire(userIds).map(held => body(using summon[DbTx], held))
    .flatMap:
      case Right(result) => ZIO.succeed(result)
      case Left(refusal) => AuthMetrics.userWriteRefused(refusal) *> ZIO.fail(refusal)

  /** The exclusive side, for the start of a move: in the caller's transaction, the lock of the user, taken after a `lock_timeout` so that
    * a writer that does not finish does not hold a move up for ever. `set_config(..., true)` is `SET LOCAL`, with the value as a parameter. */
  def lockExclusively(userId: UUID)(using DbTx): Unit =
    sql"SELECT set_config('lock_timeout', $BeginLockTimeout, true)".query[String].run()
    sql"SELECT 1 FROM pg_advisory_xact_lock($LockNamespace, hashtext(${userId.toString}))".query[Int].run()
    ()

  /** Whether `t`, or what caused it, is the database giving up waiting for a lock. */
  def isLockTimeout(t: Throwable, depth: Int = 0): Boolean =
    depth < MaxCauseDepth && (t match
      case sql: SQLException => sql.getSQLState == LockNotAvailable
      case _ => Option(t.getCause).exists(isLockTimeout(_, depth + 1)))
