package versola.user.move

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.ClientId
import versola.oauth.model.RefreshToken
import versola.oauth.session.model.{PublicSessionId, SessionId}
import versola.user.model.UserId
import versola.user.move.MoveStateCodecs.given
import versola.util.postgres.{BasicCodecs, Fragments, Pipeline, Step}
import versola.util.{Base64, MAC}
import zio.{Chunk, Clock, Duration, IO, Task, ZIO, ZLayer}

import java.time.Instant
import java.util.UUID
import scala.util.Try

class PostgresUserDepartureRepository(xa: TransactorZIO) extends UserDepartureRepository, BasicCodecs:

  private given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  private given DbCodec[MAC] = DbCodec.ByteArrayCodec.biMap(MAC(_), identity[Array[Byte]])
  private given DbCodec[Instant] = DbCodec.InstantCodec
  private given DbCodec[Chunk[Byte]] = DbCodec.ByteArrayCodec.biMap(Chunk.fromArray, _.toArray)

  // The columns of a tombstone as stored, in the order they are selected.
  private case class TokenRow(id: Chunk[Byte], toCell: String, clientId: String, expiresAt: Instant, movedAt: Instant)
  private case class SessionRow(id: Chunk[Byte], publicId: String, toCell: String, expiresAt: Instant, movedAt: Instant)
  private given DbCodec[TokenRow] = DbCodec.derived
  private given DbCodec[SessionRow] = DbCodec.derived
  private given DbCodec[UserDeparture] = DbCodec.derived

  override def find(userId: UserId): Task[Option[UserDeparture]] =
    xa.connectMeasured("find-user-departure"):
      sql"SELECT user_id, to_cell, move_id, state, at FROM user_departures WHERE user_id = $userId".query[UserDeparture].run().headOption

  override def begin(userId: UserId, toCell: String, moveId: UUID, at: Instant): IO[Throwable | DepartureBusy.type, Boolean] =
    xa.transactMeasured("begin-user-departure"):
      // The exclusive side of the fence (see [[UserWriteFence]]): waits for every writer of the user's rows that holds the shared side, and
      // is held until this commits, so the row is visible to every writer that comes after.
      // The lock and the insert are one message ([[Pipeline]]): the insert starts when the lock is held (and `lock_timeout` is set for it).
      val insert = Step.update(
        sql"""INSERT INTO user_departures (user_id, to_cell, move_id, state, at)
            VALUES ($userId, $toCell, $moveId, ${DepartureState.Leaving}, $at)
            ON CONFLICT (user_id) DO NOTHING""",
      )
      val written = Pipeline.run(UserWriteFence.lockExclusivelySteps(userId) :+ insert)(insert) > 0
      if written then PostgresUserDepartureRepository.notifyAdded(users = List(userId), tokens = false, sessions = false)
      written
    .catchSome:
      case failure if UserWriteFence.isLockTimeout(failure) => ZIO.fail(DepartureBusy)

  override def cancel(userId: UserId, moveId: UUID): Task[Boolean] =
    xa.connectMeasured("cancel-user-departure"):
      sql"""DELETE FROM user_departures
            WHERE user_id = $userId AND move_id = $moveId AND state = ${DepartureState.Leaving}""".update.run() > 0

  override def findToken(token: MAC.Of[RefreshToken], clientId: ClientId): Task[Option[String]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-departed-refresh-token"):
        sql"SELECT to_cell FROM departed_refresh_tokens WHERE id = $token AND client_id = ${clientId: String} AND expires_at > $now"
          .query[String]
          .run()
          .headOption

  override def findSession(id: MAC.Of[SessionId]): Task[Option[String]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-departed-session"):
        sql"SELECT to_cell FROM departed_sessions WHERE id = $id AND expires_at > $now".query[String].run().headOption

  override def findSessionByPublicId(publicId: PublicSessionId): Task[Option[String]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-departed-session-by-public-id"):
        sql"SELECT to_cell FROM departed_sessions WHERE public_id = ${publicId: String} AND expires_at > $now"
          .query[String]
          .run()
          .headOption

  override def findAway(userId: UserId): Task[Option[(DepartureState, String)]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-user-away"):
        // One round trip for all three: the user's own departure first, then an arrival that central has not told this cell to keep (the
        // user's rows are here and the directory still names the cell they came from, so they are not served here yet: `leaving`, with
        // that cell), and a tombstone a retired cell handed over when there is neither.
        sql"""(SELECT state, to_cell FROM user_departures WHERE user_id = $userId)
              UNION ALL
              (SELECT ${DepartureState.Leaving}, from_cell FROM user_arrivals WHERE user_id = $userId AND state = ${ArrivalState.Pending})
              UNION ALL
              (SELECT ${DepartureState.Moved}, to_cell FROM departed_users WHERE user_id = $userId AND expires_at > $now)
              LIMIT 1""".query[(DepartureState, String)].run().headOption

  override def snapshot(movedSince: Instant): Task[DepartureSnapshot] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("user-departure-snapshot"):
        // Literals, not parameters, in the conditions on `state`: the partial indexes (`user_departures_moved_at_idx`, `user_departures_leaving_idx`)
        // are used only by a statement whose condition implies theirs, which a plan made for a parameter does not.
        // The three reads are independent: one message ([[Pipeline]]), each statement with a snapshot of its own as when they were sent apart.
        val users = Step.query[UserId](
          sql"""SELECT user_id FROM user_departures WHERE state = 'leaving'
                UNION SELECT user_id FROM user_departures WHERE state = 'moved' AND at > $movedSince
                UNION SELECT user_id FROM user_arrivals WHERE state = ${ArrivalState.Pending}
                UNION SELECT user_id FROM departed_users WHERE expires_at > $now""",
        )
        val tokens = Step.query[Boolean](sql"SELECT EXISTS (SELECT 1 FROM departed_refresh_tokens WHERE expires_at > $now)")
        val sessions = Step.query[Boolean](sql"SELECT EXISTS (SELECT 1 FROM departed_sessions WHERE expires_at > $now)")
        val read = Pipeline.run(List(users, tokens, sessions))
        DepartureSnapshot(users = read(users).toSet, tokens = read(tokens).head, sessions = read(sessions).head)

  override def summary(movedSince: Instant): Task[DepartureSummary] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("user-departure-summary"):
        // Each count reads its partial index and stops at the cap, so that the summary does not grow with every user that ever moved: a count
        // at the cap says "at least this many".
        val cap = PostgresUserDepartureRepository.SummaryCap
        // Five independent reads in one message ([[Pipeline]]).
        val leavingStep = Step.query[Long](sql"SELECT COUNT(*) FROM (SELECT 1 FROM user_departures WHERE state = 'leaving' LIMIT $cap) counted")
        val movedStep = Step.query[Long](sql"SELECT COUNT(*) FROM (SELECT 1 FROM user_departures WHERE state = 'moved' LIMIT $cap) counted")
        val recentStep = Step.query[Long](
          sql"SELECT COUNT(*) FROM (SELECT 1 FROM user_departures WHERE state = 'moved' AND at > $movedSince LIMIT $cap) counted",
        )
        val tokensStep = Step.query[(Long, Option[Instant])](
          sql"SELECT COUNT(*), MAX(expires_at) FROM departed_refresh_tokens WHERE expires_at > $now",
        )
        val sessionsStep = Step.query[(Long, Option[Instant])](sql"SELECT COUNT(*), MAX(expires_at) FROM departed_sessions WHERE expires_at > $now")
        val read = Pipeline.run(List(leavingStep, movedStep, recentStep, tokensStep, sessionsStep))
        val leaving = read(leavingStep).head
        val moved = read(movedStep).head
        val recent = read(recentStep).head
        val (tokens, tokenUntil) = read(tokensStep).head
        val (sessions, sessionUntil) = read(sessionsStep).head
        DepartureSummary(
          leaving = leaving,
          moved = moved,
          tokens = tokens,
          sessions = sessions,
          recentUsers = recent,
          tokensUntil = List(tokenUntil, sessionUntil).flatten.maxOption,
        )

  override def tombstonesAfter(
      after: Option[TombstoneCursor],
      limit: Int,
      now: Instant,
      movedSince: Instant,
      window: Duration,
  ): Task[TombstoneRows] =
    xa.connectMeasured("tombstones-after"):
      // One more than asked for tells whether the batch is the last. Each kind is read from after the cursor if the cursor is of it, from the
      // start if the cursor is of an earlier kind, and not at all if it is of a later one.
      def key(kind: TombstoneKind) = after.filter(_.kind == kind).map(_.key)
      def passed(kind: TombstoneKind) = after.exists(_.kind.ordinal > kind.ordinal)
      def bytes(text: String) = MAC(Base64.urlDecode(text))
      val wanted = limit + 1
      val tokens =
        if passed(TombstoneKind.Token) then Vector.empty
        else
          val rows = key(TombstoneKind.Token) match
            case Some(from) =>
              sql"""SELECT id, to_cell, client_id, expires_at, moved_at FROM departed_refresh_tokens
                    WHERE expires_at > $now AND id > ${bytes(from)} ORDER BY id LIMIT $wanted""".query[TokenRow].run()
            case None =>
              sql"""SELECT id, to_cell, client_id, expires_at, moved_at FROM departed_refresh_tokens
                    WHERE expires_at > $now ORDER BY id LIMIT $wanted""".query[TokenRow].run()
          rows.map(row =>
            Tombstone.Token(id = row.id, toCell = row.toCell, clientId = row.clientId, expiresAt = row.expiresAt, movedAt = row.movedAt),
          )
      val sessions =
        if passed(TombstoneKind.Session) || tokens.size >= wanted then Vector.empty
        else
          val room = wanted - tokens.size
          val rows = key(TombstoneKind.Session) match
            case Some(from) =>
              sql"""SELECT id, public_id, to_cell, expires_at, moved_at FROM departed_sessions
                    WHERE expires_at > $now AND id > ${bytes(from)} ORDER BY id LIMIT $room""".query[SessionRow].run()
            case None =>
              sql"""SELECT id, public_id, to_cell, expires_at, moved_at FROM departed_sessions
                    WHERE expires_at > $now ORDER BY id LIMIT $room""".query[SessionRow].run()
          rows.map(row =>
            Tombstone.Session(id = row.id, publicId = row.publicId, toCell = row.toCell, expiresAt = row.expiresAt, movedAt = row.movedAt),
          )
      val users =
        if tokens.size + sessions.size >= wanted then Vector.empty
        else
          val room = wanted - tokens.size - sessions.size
          // The union of the users this cell moved out itself (`user_departures`, expiring `window` after the move) and the ones a cell it
          // took over from handed it (`departed_users`, with the expiry they came with): a cell that is retired in turn hands on both. Of a user
          // in both, the cell's own departure is the better knowledge.
          // Each of the two is cut after the cursor and at the size of the page before they are put together, so that a page costs what it
          // returns and not a sort of every row there is: the first `room` users of the union are among the first `room` of each.
          def walk(afterId: Option[UUID]) =
            val lower = afterId.fold(sql"TRUE")(id => sql"user_id > $id")
            sql"""SELECT DISTINCT ON (user_id) user_id, to_cell, ts, own FROM (
                    (SELECT user_id, to_cell, at AS ts, TRUE AS own FROM user_departures
                     WHERE state = ${DepartureState.Moved} AND at > $movedSince AND $lower ORDER BY user_id LIMIT $room)
                    UNION ALL
                    (SELECT user_id, to_cell, expires_at AS ts, FALSE AS own FROM departed_users
                     WHERE expires_at > $now AND $lower ORDER BY user_id LIMIT $room)
                  ) walked ORDER BY user_id, own DESC LIMIT $room""".query[(UUID, String, Instant, Boolean)].run()
          val rows = walk(key(TombstoneKind.User).map(UUID.fromString))
          rows.map((userId, toCell, ts, own) =>
            Tombstone.User(userId = userId, toCell = toCell, expiresAt = if own then ts.plus(window) else ts),
          )
      // The rows are walked in the order token, session, user; those past `limit` are the next batch's.
      val all: Vector[Either[Tombstone.Token, Either[Tombstone.Session, Tombstone.User]]] =
        tokens.map(Left(_)) ++ sessions.map(row => Right(Left(row))) ++ users.map(row => Right(Right(row)))
      val kept = all.take(limit)
      val keptTokens = kept.collect { case Left(row) => row }
      val keptSessions = kept.collect { case Right(Left(row)) => row }
      val keptUsers = kept.collect { case Right(Right(row)) => row }
      val next =
        if all.size <= limit then None
        else
          kept.lastOption.map:
            case Left(row) => TombstoneCursor(TombstoneKind.Token, Base64.urlEncode(row.id.toArray))
            case Right(Left(row)) => TombstoneCursor(TombstoneKind.Session, Base64.urlEncode(row.id.toArray))
            case Right(Right(row)) => TombstoneCursor(TombstoneKind.User, row.userId.toString)
      TombstoneRows(tokens = keptTokens.toList, sessions = keptSessions.toList, users = keptUsers.toList, next = next)

  override def importTombstones(rows: TombstoneRows, now: Instant): Task[Unit] =
    xa.transactMeasured("import-tombstones"):
      val users = rows.users.filter(_.expiresAt.isAfter(now))
      // The users first: the arrival of a user takes its lock for the whole of its transaction, and the check below ("this cell holds no such
      // user") and the insert are one decision that an arrival of the same user, committed in between, would make wrong (the user would live
      // here with a tombstone that answers `moved` for them). All the locks are taken before anything is written, in the order of their keys.
      val locks = PostgresUserMoveRepository.lockArrivalsSteps(users.map(_.userId))
      // Each row is written only when this cell holds nothing live under the same key. An existing tombstone is replaced only by one of a
      // later move (`moved_at`): the one that went on from here to somewhere else and came back by a retired cell's batch is not undone by
      // it, and a batch delivered again changes nothing.
      //
      // The rows of a kind are written in statements of many, and every statement in one message ([[Pipeline]]): a batch is a round trip or
      // two where a row each was thousands. A statement cannot write one key twice, so of the rows of a batch that share a key only the one a
      // row each would have left is sent: the latest move's (the first of them when two are of the same moment), and the last named for a user.
      def latest[A, K](rows: List[A])(key: A => K, movedAt: A => Instant): List[A] =
        rows.groupBy(key).values.map(_.reduceLeft((kept, next) => if movedAt(next).isAfter(movedAt(kept)) then next else kept)).toList
      def statements[A](rows: List[A])(statement: Frag => Frag)(values: A => Frag): List[Step[Int]] =
        rows.grouped(PostgresUserDepartureRepository.ImportRowsPerStatement).toList.map: group =>
          Step.update(statement(Fragments.joined(group.map(values), sql", ")))
      val tokens = statements(latest(rows.tokens.filter(_.expiresAt.isAfter(now)))(_.id, _.movedAt))(values =>
        sql"""INSERT INTO departed_refresh_tokens (id, to_cell, client_id, expires_at, moved_at)
              SELECT v.id, v.to_cell, v.client_id, v.expires_at, v.moved_at
              FROM (VALUES $values) AS v(id, to_cell, client_id, expires_at, moved_at)
              WHERE NOT EXISTS (SELECT 1 FROM refresh_tokens WHERE refresh_tokens.id = v.id)
              ON CONFLICT (id) DO UPDATE
              SET to_cell = excluded.to_cell, client_id = excluded.client_id, expires_at = excluded.expires_at, moved_at = excluded.moved_at
              WHERE departed_refresh_tokens.moved_at < excluded.moved_at""",
      )(row => sql"(${row.id}, ${row.toCell}, ${row.clientId}, ${row.expiresAt}, ${row.movedAt})")
      val sessions = statements(latest(rows.sessions.filter(_.expiresAt.isAfter(now)))(_.id, _.movedAt))(values =>
        sql"""INSERT INTO departed_sessions (id, public_id, to_cell, expires_at, moved_at)
              SELECT v.id, v.public_id, v.to_cell, v.expires_at, v.moved_at
              FROM (VALUES $values) AS v(id, public_id, to_cell, expires_at, moved_at)
              WHERE NOT EXISTS (SELECT 1 FROM sso_sessions WHERE sso_sessions.id = v.id)
              ON CONFLICT (id) DO UPDATE
              SET public_id = excluded.public_id, to_cell = excluded.to_cell, expires_at = excluded.expires_at, moved_at = excluded.moved_at
              WHERE departed_sessions.moved_at < excluded.moved_at""",
      )(row => sql"(${row.id}, ${row.publicId}, ${row.toCell}, ${row.expiresAt}, ${row.movedAt})")
      val lastNamed = users.groupBy(_.userId).values.map(_.last).toList
      val departed = statements(lastNamed)(values =>
        sql"""INSERT INTO departed_users (user_id, to_cell, expires_at)
              SELECT v.user_id, v.to_cell, v.expires_at
              FROM (VALUES $values) AS v(user_id, to_cell, expires_at)
              WHERE NOT EXISTS (SELECT 1 FROM users WHERE users.id = v.user_id)
                AND NOT EXISTS (SELECT 1 FROM user_departures WHERE user_departures.user_id = v.user_id)
              ON CONFLICT (user_id) DO UPDATE SET to_cell = excluded.to_cell, expires_at = excluded.expires_at""",
      )(row => sql"(${row.userId}, ${row.toCell}, ${row.expiresAt})")
      // The locks, the rows and the notification are one message, in that order: the locks are taken before anything is written, and the
      // notification is the last statement, as it was the call after the rows.
      val notify =
        if rows.tokens.nonEmpty || rows.sessions.nonEmpty || users.nonEmpty then
          PostgresUserDepartureRepository.notifications(users = users.map(_.userId), tokens = rows.tokens.nonEmpty, sessions = rows.sessions.nonEmpty)
        else Nil
      Pipeline.run(locks ++ tokens ++ sessions ++ departed ++ notify)
      ()

  override def removeExpiredTombstones(movedBefore: Instant): Task[Int] =
    Clock.instant.flatMap: now =>
      val batch = PostgresUserDepartureRepository.CleanupBatch
      // One bounded statement in a transaction of its own, repeated while it fills the batch and for at most `CleanupBatchesPerPass` rounds of
      // each kind: what is left waits for the next pass.
      def drain(operation: String)(delete: DbTx ?=> Int): Task[Int] =
        def loop(total: Int, rounds: Int): Task[Int] =
          xa.transactMeasured(operation)(delete).flatMap: removed =>
            if removed >= batch && rounds + 1 < PostgresUserDepartureRepository.CleanupBatchesPerPass then loop(total + removed, rounds + 1)
            else ZIO.succeed(total + removed)
        loop(total = 0, rounds = 0)
      for
        tokens <- drain("remove-expired-departed-refresh-tokens"):
          sql"""DELETE FROM departed_refresh_tokens
                WHERE id IN (SELECT id FROM departed_refresh_tokens WHERE expires_at <= $now LIMIT $batch)""".update.run()
        sessions <- drain("remove-expired-departed-sessions"):
          sql"""DELETE FROM departed_sessions
                WHERE id IN (SELECT id FROM departed_sessions WHERE expires_at <= $now LIMIT $batch)""".update.run()
        users <- drain("remove-expired-departed-users"):
          sql"""DELETE FROM departed_users
                WHERE user_id IN (SELECT user_id FROM departed_users WHERE expires_at <= $now LIMIT $batch)""".update.run()
        // A literal `'moved'`, as in the other statements that read the partial index on it.
        moved <- drain("remove-moved-departures"):
          sql"""DELETE FROM user_departures
                WHERE user_id IN (
                  SELECT user_id FROM user_departures
                  WHERE state = 'moved' AND at < $movedBefore AND moved_out_audit IS NULL
                  LIMIT $batch
                )""".update.run()
      yield tokens + sessions + users + moved

object PostgresUserDepartureRepository:
  /** The most rows one statement of the cleanup of expired rows deletes. */
  val CleanupBatch: Int = 5000

  /** The most statements of one kind a pass of the cleanup runs: a pass deletes at most `CleanupBatch` times this many rows of a kind. */
  val CleanupBatchesPerPass: Int = 200

  /** The most tombstones one statement of an import writes: five parameters each. */
  val ImportRowsPerStatement: Int = 1000

  /** The most a count of the summary reads: see `summary`. */
  val SummaryCap: Int = 1000000

  /** The channel a write of a departure row, or of a tombstone, notifies on; [[PostgresDepartureNotifications]] listens on it. */
  val Channel = "user_departure"

  /** The most users one notification names: a payload is limited to 8000 bytes, and a user takes 38 of them. */
  private val UsersPerNotification = 100

  /** In the transaction of the write: delivered when it commits, so that the view of [[UserDepartures]] takes in what the write added. Only what
    * adds a row is announced. A row that goes (a cancelled departure, an expired tombstone, a user that arrived) leaves the view holding more
    * than it needs, which sends a request to the database and answers nothing wrongly; the next reload drops it.
    *
    * The payload is a list of items separated by commas: `u:<user id>` for a user that has a departure row or a tombstone now, `t` for a refresh
    * token tombstone stored, `s` for a browser session tombstone stored. A payload that this build cannot read (an item it does not know, an
    * empty one that an older build sends) is read as "something changed" and the view is read again: [[parseNotification]]. */
  private[versola] def notifyAdded(users: Seq[UUID], tokens: Boolean, sessions: Boolean)(using DbCon): Unit =
    Pipeline.run(notifications(users = users, tokens = tokens, sessions = sessions))
    ()

  /** [[notifyAdded]] as steps, for a transaction that sends them with its writes: one notification for each group of users (a payload has a
    * limit), all of them in one message ([[Pipeline]]). */
  private[versola] def notifications(users: Seq[UUID], tokens: Boolean, sessions: Boolean): List[Step[Unit]] =
    val flags = (if tokens then List("t") else Nil) ++ (if sessions then List("s") else Nil)
    val groups = users.grouped(UsersPerNotification).toList match
      case Nil => List(Nil)
      case several => several
    groups.zipWithIndex.map: (group, index) =>
      // The flags go with the first notification only.
      val items = (if index == 0 then flags else Nil) ++ group.map(user => s"u:$user")
      Step.run(sql"SELECT 1 FROM pg_notify($Channel, ${items.mkString(",")})")

  /** What a notification of [[Channel]] says; none when it cannot be read, which is a reason to read everything again. */
  private[versola] def parseNotification(payload: String): Option[DepartureEvent] =
    if payload.isBlank then None
    else
      payload
        .split(',')
        .toList
        .map(_.trim)
        .foldLeft(Option((Set.empty[UserId], false, false))):
          case (Some((users, _, sessions)), "t") => Some((users, true, sessions))
          case (Some((users, tokens, _)), "s") => Some((users, tokens, true))
          case (Some((users, tokens, sessions)), item) if item.startsWith("u:") =>
            Try(UUID.fromString(item.drop(2))).toOption.map(user => (users + UserId(user), tokens, sessions))
          case _ => None
        .map((users, tokens, sessions) => DepartureEvent.Added(users = users, tokens = tokens, sessions = sessions))

  def live: ZLayer[TransactorZIO, Nothing, UserDepartureRepository] =
    ZLayer.fromFunction(PostgresUserDepartureRepository(_))
