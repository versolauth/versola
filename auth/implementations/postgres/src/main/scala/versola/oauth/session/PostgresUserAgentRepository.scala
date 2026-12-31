package versola.oauth.session

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.model.UserAgentData
import versola.oauth.session.model.{UserAgentDetails, UserAgentId, UserAgentRecord}
import versola.user.model.UserId
import versola.user.move.UserWriteFence.{FencedUser, FencedUsers}
import versola.user.move.{DepartureRefusal, UserWriteFence}
import versola.util.postgres.{BasicCodecs, Step}
import zio.{Clock, Duration, IO, Task, ZIO, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresUserAgentRepository(xa: TransactorZIO) extends UserAgentRepository, BasicCodecs:

  given DbCodec[UserAgentId] = DbCodec.UUIDCodec.biMap(UserAgentId(_), identity[UUID])
  given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  given DbCodec[UserAgentDetails] = DbCodec.derived[UserAgentDetails]
  given DbCodec[UserAgentRecord] = DbCodec.derived[UserAgentRecord]

  override def find(id: UserAgentId): Task[Option[UserAgentDetails]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-user-agent"):
        sql"""
          SELECT platform, os, browser, version
          FROM user_agents
          WHERE id = $id AND expires_at > $now
        """.query[UserAgentDetails].run().headOption

  override def findMany(ids: List[UserAgentId]): Task[Map[UserAgentId, UserAgentDetails]] =
    if ids.isEmpty then ZIO.succeed(Map.empty)
    else
      Clock.instant.flatMap: now =>
        xa.connectMeasured("find-many-user-agents"):
          sql"""
            SELECT id, platform, os, browser, version
            FROM user_agents
            WHERE id = ANY($ids) AND expires_at > $now
          """.query[(UserAgentId, UserAgentDetails)].run().toMap

  override def create(id: UserAgentId, data: UserAgentData, ttl: Duration): IO[Throwable | DepartureRefusal, Unit] =
    Clock.instant.flatMap: now =>
      UserWriteFence.transactMeasured(xa, "create-user-agent")(data.userId):
        insertRow(id, data, now, now.plusSeconds(ttl.toSeconds))

  /** The write of [[create]], for the user the transaction holds the fence of: only [[UserWriteFence.transactMeasured]] makes one. */
  private def insertRow(id: UserAgentId, data: UserAgentData, now: Instant, expiresAt: Instant)(using DbCon, FencedUser): Unit =
    val userId = UserWriteFence.fenced
    val details = data.details
    sql"""
      INSERT INTO user_agents (id, user_id, platform, os, browser, version, raw, created_at, expires_at)
      VALUES (
        $id, $userId, ${details.platform}, ${details.os}, ${details.browser}, ${details.version}, ${data.userAgent},
        $now, $expiresAt
      )
      ON CONFLICT (id) DO NOTHING
    """.update.run()
    ()

  override def touch(id: UserAgentId, data: UserAgentData, ttl: Duration): IO[Throwable | DepartureRefusal, Boolean] =
    // The row may be another user's (the device changed hands), who is not known until it is read. The row is read, and written on the
    // assumption that it is the signing-in user's own, in the round trip of that user's fence: nothing is written when the row is another
    // user's (the update names the user), and then the transaction is started again with the fences of both, sorted by id (see
    // [[UserWriteFence]]). A row that is gone has no owner, and is the update that finds nothing.
    Clock.instant.flatMap: now =>
      val expiresAt = now.plusSeconds(ttl.toSeconds)
      val details = data.details
      val ownerStep = Step.query[UserId](sql"SELECT user_id FROM user_agents WHERE id = $id")
      val slideOwn = Step.update(sql"""
        UPDATE user_agents
        SET expires_at = $expiresAt, user_id = ${data.userId},
            platform = ${details.platform}, os = ${details.os}, browser = ${details.browser}, version = ${details.version}
        WHERE id = $id AND user_id = ${data.userId}
      """)
      UserWriteFence
        .transactWith(xa, "touch-user-agent")(data.userId)(ownerStep, slideOwn): results =>
          results(ownerStep).headOption.filter(_ != data.userId) match
            case Some(other) => throw PostgresUserAgentRepository.OtherOwner(other)
            case None => results(slideOwn) > 0
        .catchSome:
          case PostgresUserAgentRepository.OtherOwner(other) =>
            UserWriteFence.transactMeasuredOfTwo(xa, "touch-user-agent-of-two-users")(data.userId, other)(
              slideRow(id, data, expiresAt),
            )

  /** The write of [[touch]] for a row that was another user's: the second of `users` is the row's user as it was read, and the update is made
    * only while it still is, so that a row that changed hands in between (whose new owner this transaction holds no fence for) is not written. */
  private def slideRow(id: UserAgentId, data: UserAgentData, expiresAt: Instant)(using DbCon)(using users: FencedUsers): Boolean =
    val details = data.details
    sql"""
      UPDATE user_agents
      SET expires_at = $expiresAt, user_id = ${users.first.id},
          platform = ${details.platform}, os = ${details.os}, browser = ${details.browser}, version = ${details.version}
      WHERE id = $id AND user_id = ${users.second.id}
    """.update.run() > 0

  override def findByUserId(userId: UserId): Task[List[UserAgentRecord]] =
    Clock.instant.flatMap: now =>
      xa.connectMeasured("find-user-agents-by-user"):
        sql"""
          SELECT id, raw, platform, os, browser, version, created_at, expires_at
          FROM user_agents
          WHERE user_id = $userId AND expires_at > $now
          ORDER BY expires_at DESC
        """.query[UserAgentRecord].run().toList

  override def forget(id: UserAgentId, userId: UserId): IO[Throwable | DepartureRefusal, Boolean] =
    Clock.instant.flatMap: now =>
      // Three statements that are known before anything is read, sent with the fence in its round trip.
      val forgotten = Step.update(sql"DELETE FROM user_agents WHERE id = $id AND user_id = $userId")
      UserWriteFence.transactWith(xa, "forget-user-agent")(userId)(
        Step.update(sql"""
          UPDATE refresh_tokens SET expires_at = $now
          WHERE expires_at > $now
            AND session_id IN (SELECT id FROM sso_sessions WHERE user_agent_id = $id AND user_id = $userId)
        """),
        Step.update(sql"""
          UPDATE sso_sessions SET expires_at = $now
          WHERE user_agent_id = $id AND user_id = $userId AND expires_at > $now
        """),
        forgotten,
      )(_(forgotten) > 0)

object PostgresUserAgentRepository:
  /** Signals, from inside the transaction of `touch`, that the user agent is another user's, whose fence it does not hold. */
  private final case class OtherOwner(owner: UserId) extends RuntimeException("the user agent of another user", null, false, false)

  def live: ZLayer[TransactorZIO, Throwable, UserAgentRepository] =
    ZLayer.fromFunction(PostgresUserAgentRepository(_))
