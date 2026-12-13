package versola.user.move

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
import versola.user.model.UserId
import versola.util.postgres.{PostgresConfig, PostgresSpec}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** What an abstract `UserDepartureRepository` cannot show: that a departure written through the repository reaches the in-memory view of
  * [[UserDepartures]] over a real `LISTEN`/`NOTIFY` connection (the announcement is sent in the transaction of the write). What the view holds
  * and when it is believed is `UserDeparturesSpec`'s, and `snapshot` is held to its behaviour in `UserMoveRepositorySpec`. */
object PostgresUserDeparturesViewSpec extends PostgresSpec:

  private val user = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000b1"))
  private val bystander = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000b2"))

  private def clean = ZIO.serviceWithZIO[TransactorZIO](_.connect(sql"DELETE FROM user_departures".update.run()))

  private def listenerConnected =
    ZIO.serviceWithZIO[TransactorZIO]:
      _.connect(
        sql"""SELECT count(*) > 0 FROM pg_stat_activity
              WHERE application_name = 'versola-notification-listener'""".query[Boolean].run().head,
      )

  // Polled, with a bound, never a fixed wait: awaited is the view refusing the user.
  private def eventually[R](condition: ZIO[R, Throwable, Boolean], label: String) =
    condition.repeatUntil(identity).delay(25.millis)
      .timeoutFail(AssertionError(s"never became true: $label"))(15.seconds)

  def spec = (suite("PostgresUserDeparturesView")(
    test(
      "a departure that is begun through the repository is refused by the view once it is announced, and another user stays served without a read",
    ) {
      (for
        xa <- ZIO.service[TransactorZIO]
        repository = PostgresUserDepartureRepository(xa)
        notifications <- ZIO.service[DepartureNotifications]
        service <- UserDepartures.make(repository, UserDepartures.Settings(), ZIO.succeed(1.hour))
        _ <- service.reload
        _ <- service.consume(notifications).forkScoped
        _ <- eventually(listenerConnected, "listener connected")
        before <- service.refuse(user).either
        // Another instance's write: its own repository on its own connection.
        begun <- repository.begin(user, "kz-2", UUID.randomUUID(), Instant.now())
        refused <- eventually(service.refuse(user).either.map(_ == Left(DepartureRefusal.Leaving)), "departure refused by the view")
        other <- service.refuse(bystander).either
      yield assertTrue(before.isRight, begun, other.isRight))
        .provideSome[TransactorZIO & PostgresConfig & Scope](PostgresDepartureNotifications.live)
    },
  ) @@ TestAspect.before(clean) @@ TestAspect.after(clean)
    @@ TestAspect.withLiveClock @@ TestAspect.sequential)
    .provideSomeLayer[TransactorZIO & TestEnvironment & Scope](PostgresSpec.config)
