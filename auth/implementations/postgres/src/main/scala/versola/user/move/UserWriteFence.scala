package versola.user.move

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.AuthMetrics
import versola.user.model.UserId
import versola.user.move.MoveStateCodecs.given
import versola.util.postgres.{BasicCodecs, Pipeline, Results, Step}
import zio.{IO, Task, Trace, ZIO}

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
  * The lock and the read are two statements, not one: at READ COMMITTED a statement takes its snapshot before it waits for a lock, so one
  * statement that took the lock and read the departure in a subquery would wait for `begin` and then read the table as it was before
  * `begin` committed, and would not see the row it had waited for (proved with two sessions in `PostgresUserWriteFenceSpec`). They are
  * sent in ONE round trip all the same, as one message of two statements ([[Pipeline]]), and each statement of a message takes its own
  * snapshot when it starts, which is after the lock of the one before it.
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
  * statement that writes a row that travels with the user is in a private function that takes the user as a [[FencedUser]], and the only
  * way to have one is to be inside [[transactMeasured]]. One transaction writes the rows of one user, with one exception: a sign-in that replaces the session of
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

  /** A user whose shared fence the transaction holds, and for whom it found no departure. Only [[transactMeasured]] and its siblings make one,
    * and a statement that writes a row that travels with the user takes the user as this and not as an id: it cannot be handed another user's. */
  opaque type FencedUser = UUID

  extension (user: FencedUser) def id: UserId = UserId(user)

  /** The user the transaction holds the fence of. */
  def fenced(using user: FencedUser): UserId = user.id

  /** The two users of a transaction that writes the rows of both, as the caller named them. */
  final case class FencedUsers(first: FencedUser, second: FencedUser)

  /** What the fence of the users asks of the database, in the order of their ids as text (the same in every transaction, so that two of them
    * that share users never wait for each other in turn): every lock first, then every user's row of `user_departures`. All of it is one
    * message ([[Pipeline]]), and so one round trip; the departures are read by statements that start after the locks were taken, which is what
    * makes the read see the row a waited-for `begin` committed. */
  private final class Acquisition(userIds: Seq[UUID]):
    val ordered: List[UUID] = userIds.distinct.sortBy(_.toString).toList
    private val locks: List[Step[Unit]] =
      ordered.map(user => Step.run(sql"SELECT pg_advisory_xact_lock_shared($LockNamespace, hashtext(${user.toString}))"))
    private val departures: List[Step[Vector[(String, DepartureState)]]] =
      ordered.map(user => Step.query[(String, DepartureState)](awayOf(user)))
    val steps: List[Step[?]] = locks ++ departures

    /** The first refusal among the users, in the order of their ids. */
    def refusal(results: Results): Option[DepartureRefusal] =
      departures.iterator.map(step => refusalOf(results(step).headOption)).collectFirst { case Some(refusal) => refusal }

  /** What keeps a user's rows from being written here: the user's departure, or an arrival that central has not told this cell to keep
    * (`pending`: the rows are here, the directory still names the cell they came from, and a move that is abandoned deletes them with
    * whatever was written to them meanwhile). Such an arrival reads as `leaving`. A user has one or the other: an arrival is written only
    * for a user who is not here, and removes the departure. */
  private def awayOf(user: UUID): Frag =
    sql"""SELECT to_cell, state FROM user_departures WHERE user_id = $user
          UNION ALL
          SELECT from_cell, ${DepartureState.Leaving} FROM user_arrivals WHERE user_id = $user AND state = ${ArrivalState.Pending}"""

  // A state this build does not know fails the read ([[MoveStateCodecs]]): it is not read as "not leaving".
  private def refusalOf(row: Option[(String, DepartureState)]): Option[DepartureRefusal] =
    row.map:
      case (_, DepartureState.Leaving) => DepartureRefusal.Leaving
      case (toCell, DepartureState.Moved) => DepartureRefusal.Moved(toCell)

  /** The transaction holds the fence of the users and found a departure: it is rolled back, and the failure is the refusal. */
  private final case class Refused(refusal: DepartureRefusal) extends Exception(null, null, false, false)

  /** A statement that was sent together with the fence failed, so what the fence found is not known: the departure is read again. */
  private final case class Unconfirmed(failure: Throwable) extends Exception(failure)

  /** Runs `body` in a transaction that holds the shared fence of `userId`, with the fence first. When the user is leaving or has
    * moved the body is not run, the transaction is rolled back, and the failure is the refusal; it is counted in
    * `auth_user_write_refused_total`, since a refusal here is a write that the check of its endpoint let through.
    *
    * The fence is one round trip. */
  def transactMeasured[A](xa: TransactorZIO, operation: String)(userId: UUID)(body: (DbTx, FencedUser) ?=> A)(using
      Trace,
  ): IO[Throwable | DepartureRefusal, A] =
    transactWith(xa, operation)(userId)()(_ => body)

  /** [[transactMeasured]] with `steps` sent in the same round trip as the fence, after it, and their results handed to the body.
    *
    * The steps are run before what the fence found is looked at, so that a transaction that the fence refuses has run them: they are
    * undone with it (the transaction is rolled back), and a write is never made visible. Use it for the statements whose text does not
    * depend on anything the transaction reads first: a lock of another key, the one write the transaction exists for, a read the body needs.
    * Each step is a statement as it would be run alone, after the fence, in the same snapshot rules. A step that fails is reported as the
    * refusal when the user turns out to be leaving or moved, and as its own failure otherwise.
    *
    * What makes this safe is that a transaction that deletes a user's rows (`PostgresUserMoveRepository.complete` and `discard`) holds the
    * user's fence exclusively: the steps of a writer that is about to be refused never run beside such a deletion, so their row locks cannot
    * be waited for in a cycle with it. The `lock_timeout` that [[lockExclusivelySteps]] sets bounds the wait for the fence only and is reset
    * to none right after the lock, so the row-lock waits of the rest of that transaction, and its commit, are not bounded by it: a cycle is
    * broken by the deadlock detector.
    *
    * This holds for `complete` and `discard`, which hold the fence exclusively. An arrival `write` that replaces a pending arrival deletes
    * under the arrival lock only; no product route writes such a user (they are refused as leaving).
    */
  def transactWith[A](xa: TransactorZIO, operation: String)(userId: UUID)(steps: Step[?]*)(body: (DbTx, FencedUser) ?=> Results => A)(using
      Trace,
  ): IO[Throwable | DepartureRefusal, A] =
    behindFence(xa, operation, List(userId), steps)(results => body(using summon[DbTx], userId)(results))

  /** [[transactMeasured]] for the one kind of transaction that writes the rows of two users (a sign-in that replaces another user's session on
    * a device): the fences of both, taken in the order of their ids whatever the order they are named in. */
  def transactMeasuredOfTwo[A](xa: TransactorZIO, operation: String)(first: UUID, second: UUID)(body: (DbTx, FencedUsers) ?=> A)(using
      Trace,
  ): IO[Throwable | DepartureRefusal, A] =
    transactWithOfTwo(xa, operation)(first, second)()(_ => body)

  /** [[transactWith]] for two users (see [[transactMeasuredOfTwo]]). */
  def transactWithOfTwo[A](xa: TransactorZIO, operation: String)(first: UUID, second: UUID)(steps: Step[?]*)(
      body: (DbTx, FencedUsers) ?=> Results => A,
  )(using Trace): IO[Throwable | DepartureRefusal, A] =
    behindFence(xa, operation, List(first, second), steps): results =>
      body(using summon[DbTx], FencedUsers(first = first, second = second))(results)

  private def behindFence[A](xa: TransactorZIO, operation: String, userIds: Seq[UUID], steps: Seq[Step[?]])(body: DbTx ?=> Results => A)(using
      Trace,
  ): IO[Throwable | DepartureRefusal, A] =
    val acquisition = Acquisition(userIds)
    xa.transactMeasured(operation):
      val results =
        try Pipeline.run(acquisition.steps ++ steps)
        catch case failure: SQLException if steps.nonEmpty => throw Unconfirmed(failure)
      acquisition.refusal(results) match
        case Some(refusal) => throw Refused(refusal)
        case None => body(results)
    .catchSome:
      case Refused(refusal) => AuthMetrics.userWriteRefused(refusal) *> ZIO.fail(refusal)
      case Unconfirmed(failure) =>
        // The message failed as a whole and was rolled back: read the users again, outside it, so that a failure caused by a statement that
        // a departing user's request should not have reached is not reported as the failure of that statement.
        recheck(xa, acquisition).flatMap:
          case Some(refusal) => AuthMetrics.userWriteRefused(refusal) *> ZIO.fail(refusal)
          case None => ZIO.fail(failure)

  private def recheck(xa: TransactorZIO, acquisition: Acquisition)(using Trace): Task[Option[DepartureRefusal]] =
    xa.connectMeasured("recheck-user-departure"):
      acquisition.ordered.iterator
        .map: user =>
          refusalOf(awayOf(user).query[(String, DepartureState)].run().headOption)
        .collectFirst { case Some(refusal) => refusal }

  /** The exclusive side, for the start of a move: in the caller's transaction, the lock of the user, taken after a `lock_timeout` so that
    * a writer that does not finish does not hold a move up for ever. `set_config(..., true)` is `SET LOCAL`, with the value as a parameter.
    * The timeout bounds the wait for the fence only: it is set back to none once the lock is held. */
  def lockExclusively(userId: UUID)(using DbTx): Unit =
    Pipeline.run(lockExclusivelySteps(userId))
    ()

  /** [[lockExclusively]] as steps, one message of three statements (the lock starts when `lock_timeout` is set, and the timeout is cleared after
    * the lock), for a caller that sends the statements it locks for in the same message.
    *
    * `lock_timeout` is transaction-local and would otherwise stay in force for the rest of the transaction: for the row-lock waits of the
    * statements after it, and for the commit, which waits for the notification queue lock when the transaction called `pg_notify`. Only the wait
    * for the fence is bounded; what follows it is not, as it was not before the timeout existed, and a cycle is broken by the deadlock detector. */
  def lockExclusivelySteps(userId: UUID): List[Step[?]] =
    List(
      Step.run(sql"SELECT set_config('lock_timeout', $BeginLockTimeout, true)"),
      Step.run(sql"SELECT 1 FROM pg_advisory_xact_lock($LockNamespace, hashtext(${userId.toString}))"),
      Step.run(sql"SELECT set_config('lock_timeout', '0', true)"),
    )

  /** Whether `t`, or what caused it, is the database giving up waiting for a lock. */
  def isLockTimeout(t: Throwable, depth: Int = 0): Boolean =
    depth < MaxCauseDepth && (t match
      case sql: SQLException => sql.getSQLState == LockNotAvailable
      case _ => Option(t.getCause).exists(isLockTimeout(_, depth + 1)))
