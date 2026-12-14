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

  /** The repository, counting the loads of the view and the reads by user. */
  private class Counting(xa: TransactorZIO, loads: Ref[Int], reads: Ref[Int]) extends PostgresUserDepartureRepository(xa):
    override def snapshot(movedSince: Instant) = loads.update(_ + 1) *> super.snapshot(movedSince)
    override def findAway(userId: UserId) = reads.update(_ + 1) *> super.findAway(userId)

  def spec = (suite("PostgresUserDeparturesView")(
    test("a drain of 1000 moves is announced user by user and applied in place: no load of the view after the start, and a bystander costs no read") {
      val drained = (1 to 1000).map(i => UserId(UUID.fromString(f"00000000-0000-0000-0000-${i}%012d"))).toList
      (for
        xa <- ZIO.service[TransactorZIO]
        loads <- Ref.make(0)
        reads <- Ref.make(0)
        repository = Counting(xa, loads, reads)
        notifications <- ZIO.service[DepartureNotifications]
        service <- UserDepartures.make(repository, UserDepartures.Settings(), ZIO.succeed(1.hour))
        _ <- service.reload
        _ <- service.consume(notifications).forkScoped
        _ <- eventually(listenerConnected, "listener connected")
        // the first connection says it was (re)subscribed, which reads the view once more; settled before the drain starts
        _ <- eventually(loads.get.map(_ >= 2), "the view read after the first subscription")
        _ <- ZIO.sleep(300.millis)
        loadsBefore <- loads.get
        _ <- ZIO.foreachDiscard(drained)(user => repository.begin(user, "kz-2", UUID.randomUUID(), Instant.now()))
        _ <- eventually(service.holds(drained.last), "the last announcement applied")
        everyone <- ZIO.foreach(drained)(service.holds)
        loadsAfter <- loads.get
        bystander <- service.refuse(bystander).either
        readsForBystander <- reads.get
        refused <- service.refuse(drained(500)).either
        readsForDrained <- reads.get
      yield assertTrue(
        everyone.forall(identity),
        loadsAfter == loadsBefore,
        bystander.isRight,
        readsForBystander == 0,
        refused == Left(DepartureRefusal.Leaving),
        readsForDrained == 1,
      )).provideSome[TransactorZIO & PostgresConfig & Scope](PostgresDepartureNotifications.live)
    },
    test("what a write announces arrives as it was written, in as many notifications as the payload allows") {
      val users = (1 to 250).map(i => UUID.fromString(f"00000000-0000-0000-0000-${i}%012d")).toList
      (for
        xa <- ZIO.service[TransactorZIO]
        notifications <- ZIO.service[DepartureNotifications]
        events <- Ref.make(Chunk.empty[DepartureEvent])
        _ <- notifications.notifications.tap(event => events.update(_ :+ event)).runDrain.forkScoped
        _ <- eventually(listenerConnected, "listener connected")
        _ <- xa.transact(PostgresUserDepartureRepository.notifyAdded(users, tokens = true, sessions = false))
        _ <- eventually(
          events.get.map(_.collect { case added: DepartureEvent.Added => added.users.size }.sum >= 250),
          "every user announced",
        )
        added <- events.get.map(_.collect { case added: DepartureEvent.Added => added })
      yield assertTrue(
        added.size == 3,
        added.flatMap(_.users).toSet == users.map(UserId(_)).toSet,
        added.count(_.tokens) == 1,
        added.forall(!_.sessions),
      )).provideSome[TransactorZIO & PostgresConfig & Scope](PostgresDepartureNotifications.live)
    },
    test("what is announced is read as the kinds and the users it names, and what cannot be read is a change to read again") {
      val first = UUID.fromString("00000000-0000-0000-0000-000000000001")
      val second = UUID.fromString("00000000-0000-0000-0000-000000000002")
      val parsed = List(
        PostgresUserDepartureRepository.parseNotification(s"t,s,u:$first"),
        PostgresUserDepartureRepository.parseNotification(s"u:$first,u:$second"),
        PostgresUserDepartureRepository.parseNotification(""),
        PostgresUserDepartureRepository.parseNotification("u:not-a-uuid"),
        PostgresUserDepartureRepository.parseNotification("x"),
        PostgresUserDepartureRepository.parseNotification(s"t,u:$first,nonsense"),
      )
      assertTrue(
        parsed(0).contains(DepartureEvent.Added(Set(UserId(first)), tokens = true, sessions = true)),
        parsed(1).contains(DepartureEvent.Added(Set(UserId(first), UserId(second)), tokens = false, sessions = false)),
        parsed.drop(2).forall(_.isEmpty),
      )
    },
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
