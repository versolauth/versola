package versola.user.move

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import versola.user.model.UserId
import zio.Task

import java.time.Instant
import java.util.UUID

/** The departures of [[DepartureFixtures]], written as the table has them. */
class PostgresDepartureFixtures(xa: TransactorZIO) extends DepartureFixtures:
  private given DbCodec[Instant] = DbCodec.InstantCodec

  private def put(userId: UserId, cell: String, state: DepartureState): Task[Unit] =
    xa.connect:
      val user: UUID = userId
      sql"""INSERT INTO user_departures (user_id, to_cell, move_id, state, at)
            VALUES ($user, $cell, ${UUID.randomUUID()}, ${state.value}, ${Instant.parse("2026-11-28T10:00:00Z")})
            ON CONFLICT (user_id) DO UPDATE SET to_cell = excluded.to_cell, state = excluded.state""".update.run()
    .unit

  override def leaving(userId: UserId): Task[Unit] = put(userId, "kz-2", DepartureState.Leaving)

  override def moved(userId: UserId, cell: String): Task[Unit] = put(userId, cell, DepartureState.Moved)
