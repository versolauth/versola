package versola.users

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.PostgresErrors
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.central.users.{
  DirectoryIdentifier,
  IdentifierKind,
  IdentifierMac,
  OutboxEvent,
  OutboxRecord,
  UserConflict,
  UserDirectoryRecord,
  UserEventIds,
  UserId,
  UserIndexConflict,
  UserNotFound,
  UserRepository,
}
import versola.util.SecureRandom
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
import zio.json.EncoderOps
import zio.{Duration, IO, Schedule, Task, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresUserRepository(xa: TransactorZIO, secureRandom: SecureRandom) extends UserRepository, BasicCodecs:

  given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  given DbCodec[TenantId] = DbCodec.StringCodec.biMap(TenantId(_), identity[String])
  given DbCodec[OutboxEvent] = dbCodecFromJsonCodec[OutboxEvent]
  given DbCodec[OutboxRecord] = DbCodec.derived
  given DbCodec[CellId] = DbCodec.StringCodec.biMap(CellId(_), identity[String])
  given DbCodec[IdentifierMac] = DbCodec.ByteArrayCodec.biMap(IdentifierMac(_), identity[Array[Byte]])
  given DbCodec[UserDirectoryRecord] = DbCodec.derived

  private case class Deleted(cellId: Option[CellId], lastEventId: Option[UUID]) derives DbCodec

  override def find(id: UserId): Task[Option[UserDirectoryRecord]] =
    xa.connectMeasured("find-user-by-id"):
      sql"SELECT user_id, cell_id FROM user_directory WHERE user_id = $id".query[UserDirectoryRecord].run().headOption

  override def findByIdentifier(identifier: DirectoryIdentifier): Task[Option[UserDirectoryRecord]] =
    xa.connectMeasured("find-user-by-identifier"):
      sql"""SELECT u.user_id, u.cell_id
            FROM identifier_directory i
            JOIN user_directory u ON u.user_id = i.user_id
            WHERE i.kind = ${identifier.kind.code} AND i.mac = ${identifier.mac}"""
        .query[UserDirectoryRecord].run().headOption

  override def countInRetiredCells(cap: Int): Task[Map[CellId, Long]] =
    xa.connectMeasured("count-users-in-retired-cells"):
      // a bounded range of `user_directory_cell_idx` per deleted cell, and there are few of those
      sql"""SELECT counted.cell_id, counted.held FROM (
              SELECT r.cell_id, (SELECT COUNT(*) FROM (SELECT 1 FROM user_directory d WHERE d.cell_id = r.cell_id LIMIT $cap) held) AS held
              FROM retired_cells r
            ) counted WHERE counted.held > 0""".query[(CellId, Long)].run().toMap

  override def countInCellUpTo(cell: CellId, withUnplaced: Boolean, cap: Long): Task[Long] =
    xa.connectMeasured("count-users-in-cell-up-to"):
      // each branch stops at `cap` rows of its index range, so the cost is bounded by `cap` and not by the size of the cell; the sum is cut at `cap` again
      sql"""SELECT LEAST(COALESCE(SUM(held), 0), $cap)::BIGINT FROM (
              SELECT COUNT(*) AS held FROM (SELECT 1 FROM user_directory WHERE cell_id = $cell LIMIT $cap) placed
              UNION ALL
              SELECT COUNT(*) FROM (SELECT 1 FROM user_directory WHERE cell_id IS NULL AND $withUnplaced LIMIT $cap) unplaced
            ) counted""".query[Long].run().head

  override def estimateInCell(cell: CellId, withUnplaced: Boolean): Task[Option[Long]] =
    xa.connectMeasured("estimate-users-in-cell"):
      // what the planner knows of `cell_id` since the last ANALYZE of the table (autovacuum runs one after 5% of the rows changed, V1053): the share
      // of the rows that name the cell (it is among the most common values while there are no more cells than the statistics target, 100 by default),
      // the share that names none, and the number of rows. A catalogue read of a few rows, whatever the size of the table. A table that was never
      // analysed has `reltuples` below 0 and no row here.
      sql"""SELECT ROUND((
              COALESCE((SELECT SUM(common.share) FROM unnest(s.most_common_vals::text::text[], s.most_common_freqs) AS common(cell, share)
                        WHERE common.cell = ${cell: String}), 0)
              + CASE WHEN $withUnplaced THEN s.null_frac ELSE 0 END
            ) * c.reltuples)::BIGINT
            FROM pg_stats s
            JOIN pg_namespace n ON n.nspname = s.schemaname
            JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = s.tablename
            WHERE s.schemaname = current_schema() AND s.tablename = 'user_directory' AND s.attname = 'cell_id' AND c.reltuples > 0"""
        .query[Long].run().headOption.filter(_ > 0)

  override def placeUnplaced(cell: CellId, limit: Int): Task[Int] =
    xa.connectMeasured("place-unplaced-users"):
      // the partial index `user_directory_unplaced_idx` holds exactly these rows; a row another transaction has locked (a change of that user is
      // being made) is left for the next call.
      // The cell has to be registered at the moment of the write, decided by this statement and not by what the caller read before it: the cell's row is
      // locked `FOR SHARE` for the statement, so a deletion of the cell (`retireCell` locks the row `FOR UPDATE`, then reads whether the directory places
      // anybody in the cell) either waits for this write to commit and then finds the users it placed and refuses, or has committed first and the row is
      // not there. No users are left on a cell that was deleted between a read of the cells and this write. Not a foreign key: `cell_id` names the cell
      // an `auth` calls itself, which may run before the operator registers it, and a lost cell is deleted while its users stay in the directory.
      sql"""UPDATE user_directory SET cell_id = $cell
            WHERE user_id IN (SELECT user_id FROM user_directory WHERE cell_id IS NULL ORDER BY user_id LIMIT $limit FOR UPDATE SKIP LOCKED)
              AND EXISTS (SELECT 1 FROM cells WHERE id = $cell FOR SHARE)""".update.run()

  override def place(id: UserId, cell: CellId): Task[Boolean] =
    xa.connectMeasured("place-user"):
      sql"UPDATE user_directory SET cell_id = $cell WHERE user_id = $id AND cell_id IS NULL".update.run() > 0

  override def identifierKinds(id: UserId): Task[Set[IdentifierKind]] =
    xa.connectMeasured("find-user-identifier-kinds"):
      sql"SELECT kind FROM identifier_directory WHERE user_id = $id".query[String].run().flatMap(IdentifierKind.of).toSet

  private def insertUserSql(user: UserDirectoryRecord, lastEventId: Option[UUID]): Step[Int] =
    Step.update(sql"INSERT INTO user_directory (user_id, cell_id, last_event_id) VALUES (${user.id}, ${user.cellId}, $lastEventId)")

  /** The id of the user's previous event, read under the lock of the user's row: `Some(None)` for a user that never had one, `None` when there is
    * no such user. Every event of a user is queued after this, so that their ids follow the order the locks were taken in. */
  private def lockLastEventId(id: UserId)(using DbCon): Option[Option[UUID]] =
    sql"SELECT last_event_id FROM user_directory WHERE user_id = $id FOR UPDATE".query[Option[UUID]].run().headOption

  /** The statements that queue `event` under the id that follows the user's previous event ([[UserEventIds.after]]), which `drawn` is when it is already
    * greater: they are sent together ([[Pipeline]]), in this order. */
  private def enqueueOrdered(id: UserId, previous: Option[UUID], drawn: UUID, event: OutboxEvent): List[Step[Int]] =
    val eventId = UserEventIds.after(previous, drawn)
    List(
      Step.update(sql"UPDATE user_directory SET last_event_id = $eventId WHERE user_id = $id"),
      enqueueEventSql(id, eventId, OutboxEvent.withVersion(event, eventId)),
    )

  private def insertIdentifierSql(id: UserId, identifier: DirectoryIdentifier): Step[Int] =
    Step.update(sql"INSERT INTO identifier_directory (kind, mac, user_id) VALUES (${identifier.kind.code}, ${identifier.mac}, $id)")

  /** A user's events are delivered in the order they were queued, so an event is not due before the ones queued ahead of it: it is due at the latest
    * of now and the time those are due at. Only the first event of a user is ever claimed ([[claimDueEvents]] says so itself, and that is what makes this
    * safe), and a later one that is "due" would be read and rejected by every poll for as long as the first waits: with the first of many users
    * backing off (`auth` down), that is every poll reading every user's later events. The times of the later events follow the first
    * ([[parkSuccessors]], [[promoteSuccessor]]). */
  private def enqueueEventSql(userId: UserId, id: UUID, event: OutboxEvent): Step[Int] =
    Step.update(sql"""INSERT INTO user_outbox (id, user_id, event_type, payload, attempts, next_attempt_at)
          VALUES ($id, $userId, ${event.eventType}, $event::jsonb, 0,
                  GREATEST(NOW(), COALESCE((SELECT MAX(next_attempt_at) FROM user_outbox WHERE user_id = $userId), NOW())))""")

  /** The events queued after `id` are not due before the event is (it was rescheduled or deferred to `seconds` from now). */
  private def parkSuccessors(id: UUID, seconds: Long): Step[Int] =
    Step.update(sql"""UPDATE user_outbox SET next_attempt_at = GREATEST(next_attempt_at, NOW() + ($seconds || ' seconds')::interval)
          WHERE user_id = (SELECT user_id FROM user_outbox WHERE id = $id) AND id > $id""")

  /** The event after the one that was removed is the first of its user now, and is due. Not a matter of correctness (the first event of a user is the one
    * with no event ahead of it, whatever the times say): if a writer queued it meanwhile with the time of the removed one, it waits at most until that time. */
  private def promoteSuccessor(userId: UserId): Step[Int] =
    Step.update(sql"""UPDATE user_outbox SET next_attempt_at = LEAST(next_attempt_at, NOW())
          WHERE id = (SELECT id FROM user_outbox WHERE user_id = $userId ORDER BY id LIMIT 1)""")

  override def create(
      user: UserDirectoryRecord,
      identifiers: List[DirectoryIdentifier],
      event: OutboxEvent,
      eventId: UUID,
  ): IO[UserConflict | Throwable, Unit] =
    retryingDeadlock:
      xa.transactMeasured("create-user"):
        // One message ([[Pipeline]]), nothing in it needs the result of another statement; a unique violation of any of them fails the call, as it did
        // one by one. The identifiers in the order every writer of identifiers takes them in: two creations with identifiers in common would wait for
        // each other otherwise
        val insertIdentifiers = identifiers.sorted(using DirectoryIdentifier.storageOrder).map(insertIdentifierSql(user.id, _))
        Pipeline.run(List(insertUserSql(user, Some(eventId))) ++ insertIdentifiers ++ List(enqueueEventSql(user.id, eventId, event)))
        ()
    .mapError:
      case e if PostgresErrors.isUniqueViolation(e) => UserConflict
      case e => e

  override def claim(identifiers: List[DirectoryIdentifier], candidate: UserDirectoryRecord): IO[UserIndexConflict | Throwable, UserDirectoryRecord] =
    attemptClaim(identifiers.sorted(using DirectoryIdentifier.storageOrder), candidate)
      // Two claims of an identifier nobody held: one inserts it, the other fails on the primary key and, asked
      // again, reads the row that won. The identifiers are locked and inserted in one order, whatever order the caller named them in, so that two claims
      // of the same identifiers do not wait for each other; a deadlock that happens all the same (a claim and a change of the identifiers of the
      // user that holds them) is the other one's victim, and asked again.
      .retry(Schedule.recurWhile[Throwable](error =>
        PostgresErrors.isUniqueViolation(error) || PostgresErrors.isDeadlock(error),
      ) && Schedule.recurs(3))
      .mapError:
        case PostgresUserRepository.IndexConflict => UserIndexConflict
        case e => e

  /** A transaction chosen as the victim of a deadlock (`40P01`) did nothing and is asked again, a few times. */
  private def retryingDeadlock[A](transaction: Task[A]): Task[A] =
    transaction.retry(Schedule.recurWhile[Throwable](PostgresErrors.isDeadlock) && Schedule.recurs(3))

  private def attemptClaim(identifiers: List[DirectoryIdentifier], candidate: UserDirectoryRecord): Task[UserDirectoryRecord] =
    xa.transactMeasured("claim-user-identifiers"):
      // The reads (each locks the identifier's row, in the order of the identifiers) are one message ([[Pipeline]]), and so are the inserts
      val reads = identifiers.map: identifier =>
        Step.query[UserDirectoryRecord](sql"""SELECT u.user_id, u.cell_id
              FROM identifier_directory i
              JOIN user_directory u ON u.user_id = i.user_id
              WHERE i.kind = ${identifier.kind.code} AND i.mac = ${identifier.mac}
              FOR UPDATE OF i""")
      val found = Pipeline.run(reads)
      val owners = reads.flatMap(found(_))
      owners.distinctBy(_.id) match
        case Nil =>
          Pipeline.run(insertUserSql(candidate, None) :: identifiers.map(insertIdentifierSql(candidate.id, _)))
          candidate
        case owner :: Nil => owner
        case _ => throw PostgresUserRepository.IndexConflict

  override def replaceIdentifiers(
      id: UserId,
      set: List[DirectoryIdentifier],
      remove: Set[IdentifierKind],
      event: OutboxEvent,
      eventId: UUID,
  ): IO[UserNotFound | UserConflict | Throwable, Unit] =
    retryingDeadlock:
      xa.transactMeasured("patch-user"):
        // Lock the user row to prevent lost updates and serialize events; the event id is decided after it, so that it follows the previous event
        val previous = lockLastEventId(id).getOrElse(throw PostgresUserRepository.NotFound)
        val replaced = (remove ++ set.map(_.kind)).map(_.code).toList
        // everything after the lock is one message ([[Pipeline]]); the identifiers in the order every writer of identifiers takes them in, as for a claim
        Pipeline.run(
          Option.when(replaced.nonEmpty)(Step.update(sql"DELETE FROM identifier_directory WHERE user_id = $id AND kind = ANY($replaced)")).toList ++
            set.sorted(using DirectoryIdentifier.storageOrder).map(insertIdentifierSql(id, _)) ++
            enqueueOrdered(id = id, previous = previous, drawn = eventId, event = event),
        )
        ()
    .mapError:
      case PostgresUserRepository.NotFound => UserNotFound
      case e if PostgresErrors.isUniqueViolation(e) => UserConflict
      case e => e

  override def delete(id: UserId): Task[Unit] =
    for
      eventId <- secureRandom.nextUUIDv7
      _ <- retryingDeadlock:
        xa.transactMeasured("delete-user"):
          // The cell is read by the delete itself, in the same transaction: once the row is gone nothing else says
          // which `auth` holds the user, and the event is delivered later.
          val held = sql"DELETE FROM user_directory WHERE user_id = $id RETURNING cell_id, last_event_id".returning[Deleted].run().headOption
          // the row's lock was taken by the delete: the event follows the user's previous one
          Pipeline.run(
            List(
              enqueueEventSql(
                id,
                UserEventIds.after(held.flatMap(_.lastEventId), eventId),
                OutboxEvent.DeleteUser(userId = id, cell = held.flatMap(_.cellId)),
              ),
            ),
          )
          ()
    yield ()

  override def pendingEvents(id: UserId): Task[Vector[OutboxEvent]] =
    xa.connectMeasured("find-pending-user-events"):
      sql"SELECT payload FROM user_outbox WHERE user_id = $id ORDER BY id".query[OutboxEvent].run()

  override def enqueueRoleUpdate(
      userId: UserId,
      tenantId: TenantId,
      add: Set[RoleId],
      remove: Set[RoleId],
  ): Task[Unit] =
    for
      eventId <- secureRandom.nextUUIDv7
      _ <- xa.transactMeasured("enqueue-role-update"):
        // the same lock as a change of the identifiers takes, so that a role change and a patch of one user are queued in the order of the locks
        val event = OutboxEvent.UpdateUserRoles(userId, tenantId, add, remove)
        lockLastEventId(userId) match
          case Some(previous) => Pipeline.run(enqueueOrdered(id = userId, previous = previous, drawn = eventId, event = event))
          case None => Pipeline.run(List(enqueueEventSql(userId = userId, id = eventId, event = event)))
        ()
    yield ()

  /** Atomically claims a batch by pushing `next_attempt_at` forward by `leaseSeconds`.
    * Processes events in per-user FIFO order. The events of a user with an unfinished move that is not yet `kept` are not claimed: they wait, and are
    * delivered to the cell the directory names once the move is over (or kept: the directory names the target, which holds the arrival for good) (versolauth/versola#1051).
    */
  override def claimDueEvents(limit: Int, lease: Duration): Task[Vector[OutboxRecord]] =
    val leaseSeconds = lease.toSeconds
    xa.connectMeasured("claim-due-events"):
      sql"""UPDATE user_outbox SET
              next_attempt_at = NOW() + ($leaseSeconds || ' seconds')::interval
            WHERE id IN (
              SELECT id FROM user_outbox u1
              WHERE next_attempt_at <= NOW()
              AND NOT EXISTS (
                SELECT 1 FROM user_outbox u2
                WHERE u2.user_id = u1.user_id
                AND u2.id < u1.id
              )
              AND NOT EXISTS (
                SELECT 1 FROM user_moves m
                WHERE m.user_id = u1.user_id
                AND m.phase NOT IN ('done', 'failed', 'kept')
                AND NOT (m.phase = 'abandoning' AND m.source_released_at IS NOT NULL)
              )
              ORDER BY id
              LIMIT $limit
              FOR UPDATE SKIP LOCKED
            )
            RETURNING id, user_id, payload, attempts"""
        .returning[OutboxRecord]
        .run()

  override def deleteEvent(id: UUID): Task[Unit] =
    xa.transactMeasured("delete-event"):
      // One statement: the delete and the promotion of the first event the user has left, which is found without the deleted row (the statement still sees it)
      // and for the user the delete names. A writer that queued an event while this ran is promoted if it was committed before the statement began, and
      // otherwise waits for its own time, as the comment of [[promoteSuccessor]] allows.
      sql"""WITH gone AS (DELETE FROM user_outbox WHERE id = $id RETURNING user_id)
            UPDATE user_outbox SET next_attempt_at = LEAST(next_attempt_at, NOW())
            WHERE id = (SELECT o.id FROM user_outbox o WHERE o.user_id IN (SELECT user_id FROM gone) AND o.id <> $id ORDER BY o.id LIMIT 1)""".update.run()
    .unit

  override def rescheduleEvent(id: UUID, delay: Duration): Task[Unit] =
    val seconds = delay.toSeconds
    xa.transactMeasured("reschedule-event"):
      // the event and the ones queued after it are one message ([[Pipeline]])
      Pipeline.run(
        List(
          Step.update(sql"""UPDATE user_outbox SET
              attempts = attempts + 1,
              next_attempt_at = NOW() + ($seconds || ' seconds')::interval
            WHERE id = $id"""),
          parkSuccessors(id, seconds),
        ),
      )
    .unit

  override def deferEvent(id: UUID, delay: Duration): Task[Unit] =
    val seconds = delay.toSeconds
    xa.transactMeasured("defer-event"):
      Pipeline.run(
        List(
          Step.update(sql"""UPDATE user_outbox SET
              next_attempt_at = NOW() + ($seconds || ' seconds')::interval
            WHERE id = $id"""),
          parkSuccessors(id, seconds),
        ),
      )
    .unit

  private case class Queued(userId: UserId, eventType: String, payload: OutboxEvent, attempts: Int) derives DbCodec

  override def moveToDeadLetter(id: UUID, error: String): Task[Unit] =
    xa.transactMeasured("move-event-to-dead-letter"):
      sql"SELECT user_id, event_type, payload, attempts FROM user_outbox WHERE id = $id FOR UPDATE".query[Queued].run().headOption.foreach: queued =>
        // what is kept of an event that names an identifier is a note that it was there: an email, a phone or a login is not kept once the delivery has failed
        val kept = OutboxEvent.keptWhenDead(queued.payload).fold(OutboxEvent.redactedPayload)(_.toJson)
        Pipeline.run(
          List(
            Step.update(sql"""INSERT INTO user_outbox_dead (id, user_id, event_type, payload, attempts, failed_at, error)
              VALUES ($id, ${queued.userId}, ${queued.eventType}, $kept::jsonb, ${queued.attempts}, NOW(), $error)"""),
            Step.update(sql"DELETE FROM user_outbox WHERE id = $id"),
            promoteSuccessor(queued.userId),
          ),
        )
        ()
    .unit

  override def pruneDeadEvents(before: Instant, limit: Int): Task[Int] =
    xa.connectMeasured("prune-dead-events"):
      sql"""DELETE FROM user_outbox_dead WHERE ctid IN (
              SELECT ctid FROM user_outbox_dead WHERE failed_at < $before LIMIT $limit)""".update.run()

  override def countDeadEvents: Task[Long] =
    xa.connectMeasured("count-dead-events"):
      sql"SELECT COUNT(*) FROM user_outbox_dead".query[Long].run().head

object PostgresUserRepository:
  val live: ZLayer[TransactorZIO & SecureRandom, Nothing, UserRepository] =
    ZLayer.fromFunction(PostgresUserRepository(_, _))

  /** Raised inside the patch transaction (rolling it back) when the user row does not exist. */
  private case object NotFound extends RuntimeException("User not found in index")

  /** Raised when the supplied credentials already resolve to more than one existing user. */
  private case object IndexConflict extends RuntimeException("Registration claim resolves to multiple user IDs")
