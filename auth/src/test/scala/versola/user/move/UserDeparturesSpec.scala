package versola.user.move

import org.scalamock.stubs.Stub
import versola.oauth.AuthMetrics
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.session.model.PublicSessionId
import versola.user.model.UserId
import versola.user.move.UserMoveRepositorySpec.{appClient, mac, moveOne, now, otherClient, userOne}
import versola.util.UnitSpecBase
import zio.*
import zio.metrics.{Metric, MetricLabel}
import zio.stream.ZStream
import zio.test.*

import java.time.Instant

/** The guard every request about one user asks (versolauth/versola#1051): one read by user id, and a refusal that says which. */
object UserDeparturesSpec extends UnitSpecBase:

  private val userId = UserId(userOne)

  private val otherUser = UserId(java.util.UUID.fromString("00000000-0000-0000-0000-0000000000a2"))

  /** How long after a move a user's id is asked about: the widest access token lifetime of the configuration. */
  private val window = ZIO.succeed(1.hour)

  /** A notification feed that says nothing and does not end. */
  private val silent: DepartureNotifications = new DepartureNotifications:
    override def notifications = ZStream.never

  /** The service as the layer builds it, over a view that cannot be loaded: every request is answered from the repository, as it was
    * before there was a view. */
  private def departures(repository: Stub[UserDepartureRepository]): ZIO[Scope, Nothing, UserDepartures] =
    for
      _ <- repository.snapshot.failsWith(RuntimeException("not loaded"))
      configuration = stub[OAuthConfigurationService]
      _ <- configuration.widestAccessTokenTtl.succeedsWith(1.hour)
      built <- UserDepartures.live.build.map(_.get[UserDepartures]).provideSome[Scope](
        ZLayer.succeed(repository),
        ZLayer.succeed[OAuthConfigurationService](configuration),
        ZLayer.succeed(silent),
        ZLayer.succeed(UserDepartures.Settings()),
      )
    yield built

  /** The view as it has been loaded from `snapshot`. */
  private def viewed(repository: Stub[UserDepartureRepository], snapshot: DepartureSnapshot) =
    for
      _ <- repository.snapshot.succeedsWith(snapshot)
      service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
      _ <- service.reload
    yield service

  private def reads(repository: Stub[UserDepartureRepository]) =
    repository.findAway.calls.size + repository.findToken.calls.size + repository.findSession.calls.size +
      repository.findSessionByPublicId.calls.size

  private def askAll(service: UserDepartures, user: UserId) =
    service.refuse(user).either.zip(service.refuseToken(mac(1), appClient).either).zip(service.refuseSession(mac(2)).either)
      .zip(service.refuseSessionOf(PublicSessionId("v1.kz-1.sid")).either)

  def spec = suite("UserDepartures")(
    test("a user with no departure is served, at the cost of one read by user id") {
      val repository = stub[UserDepartureRepository]
      for
        _ <- repository.findAway.succeedsWith(None)
        service <- departures(repository)
        result <- service.refuse(userId).either
      yield assertTrue(result.isRight, repository.findAway.calls == List(userId), repository.findToken.calls.isEmpty)
    },
    test("a leaving user is refused as leaving, and one who moved as moved, with the cell") {
      val leaving = stub[UserDepartureRepository]
      val moved = stub[UserDepartureRepository]
      for
        _ <-
          leaving.findAway.succeedsWith(Some((DepartureState.Leaving, "kz-2")))
        _ <- moved.findAway.succeedsWith(Some((DepartureState.Moved, "kz-2")))
        first <- departures(leaving).flatMap(_.refuse(userId).either)
        second <- departures(moved).flatMap(_.refuse(userId).either)
      yield assertTrue(first == Left(DepartureRefusal.Leaving), second == Left(DepartureRefusal.Moved("kz-2")))
    },
    test("a view that has nothing in it serves every question without a read") {
      val repository = stub[UserDepartureRepository]
      for
        service <- viewed(repository, DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
        answers <- askAll(service, userId)
      yield assertTrue(answers == (Right(()), Right(()), Right(()), Right(())), reads(repository) == 0)
    },
    test("a user in the view is asked of the repository and refused as before, and another user is served without a read") {
      val repository = stub[UserDepartureRepository]
      for
        service <- viewed(repository, DepartureSnapshot(users = Set(userId), tokens = false, sessions = false))
        _ <- repository.findAway.succeedsWith(Some((DepartureState.Leaving, "kz-2")))
        leaving <- service.refuse(userId).either
        other <- service.refuse(otherUser).either
      yield assertTrue(leaving == Left(DepartureRefusal.Leaving), other.isRight, repository.findAway.calls == List(userId))
    },
    test("tokens and sessions are asked of the repository only while a tombstone of that kind exists") {
      val tokens = stub[UserDepartureRepository]
      val sessions = stub[UserDepartureRepository]
      for
        _ <- tokens.findToken.succeedsWith(Some("kz-2"))
        _ <- sessions.findSession.succeedsWith(Some("kz-2"))
        _ <- sessions.findSessionByPublicId.succeedsWith(None)
        withTokens <- viewed(tokens, DepartureSnapshot(users = Set.empty, tokens = true, sessions = false))
        withSessions <- viewed(sessions, DepartureSnapshot(users = Set.empty, tokens = false, sessions = true))
        token <- withTokens.refuseToken(mac(1), appClient).either
        sessionOfTokens <- withTokens.refuseSession(mac(2)).either
        session <- withSessions.refuseSession(mac(2)).either
        publicSession <- withSessions.refuseSessionOf(PublicSessionId("v1.kz-1.sid")).either
        tokenOfSessions <- withSessions.refuseToken(mac(1), appClient).either
      yield assertTrue(
        token == Left(DepartureRefusal.Moved("kz-2")),
        sessionOfTokens.isRight,
        session == Left(DepartureRefusal.Moved("kz-2")),
        publicSession.isRight,
        tokenOfSessions.isRight,
        tokens.findSession.calls.isEmpty,
        sessions.findToken.calls.isEmpty,
        sessions.findSessionByPublicId.calls.size == 1,
      )
    },
    test("before the first load, and after a load that failed, every question is read from the repository") {
      val repository = stub[UserDepartureRepository]
      for
        _ <- repository.snapshot.failsWith(RuntimeException("db down"))
        _ <- repository.findAway.succeedsWith(None)
        _ <- repository.findToken.succeedsWith(None)
        _ <- repository.findSession.succeedsWith(None)
        _ <- repository.findSessionByPublicId.succeedsWith(None)
        service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
        beforeLoad <- askAll(service, userId)
        readsBefore = reads(repository)
        _ <- service.reload
        afterFailure <- askAll(service, userId)
      yield assertTrue(
        beforeLoad == (Right(()), Right(()), Right(()), Right(())),
        afterFailure == beforeLoad,
        readsBefore == 4,
        reads(repository) == 8,
      )
    },
    test("a view that was loaded is not believed after a reload fails, nor once three intervals have passed without one") {
      val repository = stub[UserDepartureRepository]
      for
        state <- Ref.make[Either[Throwable, DepartureSnapshot]](Right(DepartureSnapshot(users = Set.empty, tokens = false, sessions = false)))
        _ <- repository.snapshot.returnsZIOWith(state.get.flatMap(ZIO.fromEither(_)))
        _ <- repository.findAway.succeedsWith(None)
        service <- UserDepartures.make(repository, UserDepartures.Settings(reloadInterval = 10.seconds), window)
        _ <- service.reload
        believed <- service.refuse(userId)
        readsWhileBelieved = reads(repository)
        _ <- TestClock.adjust(31.seconds)
        _ <- service.refuse(userId)
        readsWhenOld = reads(repository)
        _ <- service.reload
        _ <- service.refuse(userId)
        readsReloaded = reads(repository)
        _ <- state.set(Left(RuntimeException("db down")))
        _ <- service.reload
        _ <- service.refuse(userId)
      yield assertTrue(
        believed == (),
        readsWhileBelieved == 0,
        readsWhenOld == 1,
        readsReloaded == 1,
        reads(repository) == 2,
      )
    },
    test("a write that is announced makes the view not believed at once, and the reload that follows brings it back with the new row") {
      val repository = stub[UserDepartureRepository]
      for
        state <- Ref.make(DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
        feed <- Queue.unbounded[DepartureEvent]
        notifications = new DepartureNotifications:
          override def notifications = ZStream.fromQueue(feed)
        _ <- repository.snapshot.returnsZIOWith(state.get)
        _ <- repository.findAway.succeedsWith(Some((DepartureState.Leaving, "kz-2")))
        service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
        _ <- service.reload
        _ <- service.consume(notifications).fork
        before <- service.refuse(userId).either
        // the departure is written, announced, and the view is read again
        _ <- state.set(DepartureSnapshot(users = Set(userId), tokens = false, sessions = false))
        _ <- feed.offer(DepartureEvent.Changed)
        // awaited: the view believes again, which is when a user that is in it is the only one read from the repository
        refused <- ZIO.yieldNow.zipRight(service.refuse(userId).either).repeatUntil(_ == Left(DepartureRefusal.Leaving))
        believedAgain <- (ZIO.yieldNow *>
          ZIO.succeed(reads(repository)).flatMap(count => service.refuse(otherUser).either.as(reads(repository) == count))).repeatUntil(identity)
      yield assertTrue(before.isRight, refused == Left(DepartureRefusal.Leaving), believedAgain)
    },
    test("the view is loaded for the users that moved within the window, and the window moves with the clock") {
      val repository = stub[UserDepartureRepository]
      for
        _ <- repository.snapshot.succeedsWith(DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
        service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
        _ <- service.reload
        _ <- TestClock.adjust(2.hours)
        _ <- service.reload
      yield assertTrue(repository.snapshot.calls == List(Instant.EPOCH.minusSeconds(3600), Instant.EPOCH.plusSeconds(3600)))
    },
    test("a burst of announcements is one read of the view after the one in progress, not one for each, and the view is not believed meanwhile") {
      val repository = stub[UserDepartureRepository]
      for
        gate <- Promise.make[Nothing, Unit]
        loads <- Ref.make(0)
        feed <- Queue.unbounded[DepartureEvent]
        notifications = new DepartureNotifications:
          override def notifications = ZStream.fromQueue(feed)
        // the first read of the burst waits, so that the rest of the burst arrives while it is in progress
        _ <- repository.snapshot.returnsZIOWith(
          loads.updateAndGet(_ + 1).flatMap(count => gate.await.when(count == 1)).as(DepartureSnapshot(
            users = Set.empty,
            tokens = false,
            sessions = false,
          )),
        )
        _ <- repository.findAway.succeedsWith(None)
        service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
        _ <- service.consume(notifications).fork
        _ <- feed.offerAll(List.fill(50)(DepartureEvent.Changed))
        _ <- loads.get.repeatUntil(_ >= 1)
        _ <- ZIO.yieldNow.repeatN(20)
        _ <- gate.succeed(())
        _ <- loads.get.repeatUntil(_ >= 2)
        _ <- ZIO.yieldNow.repeatN(50)
        counted <- loads.get
      yield assertTrue(counted == 2)
    },
    test("a notification feed that fails leaves the view not believed") {
      val repository = stub[UserDepartureRepository]
      val failing = new DepartureNotifications:
        override def notifications = ZStream.fail(RuntimeException("listener down"))
      for
        _ <- repository.findAway.succeedsWith(None)
        service <- viewed(repository, DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
        _ <- service.consume(failing).fork
        _ <- ZIO.yieldNow.repeatUntilZIO(_ => service.refuse(userId).either.as(reads(repository)).map(_ > 0))
      yield assertTrue(reads(repository) > 0)
    },
    suite("an announcement of what was added")(
      test(
        "a drain of 1000 moves, each announced with its user, is no read of the view: it stays believed, holds every user, and a bystander costs no read",
      ) {
        val repository = stub[UserDepartureRepository]
        val drained = (1 to 1000).map(i => UserId(java.util.UUID.fromString(f"00000000-0000-0000-0000-${i}%012d"))).toList
        for
          feed <- Queue.unbounded[DepartureEvent]
          notifications = new DepartureNotifications:
            override def notifications = ZStream.fromQueue(feed)
          _ <- repository.snapshot.succeedsWith(DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
          _ <- repository.findAway.succeedsWith(Some((DepartureState.Leaving, "kz-2")))
          service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
          _ <- service.reload
          _ <- service.consume(notifications).fork
          _ <- feed.offerAll(drained.map(user => DepartureEvent.Added(Set(user), tokens = false, sessions = false)))
          _ <- ZIO.yieldNow.repeatUntilZIO(_ => service.holds(drained.last))
          everyone <- ZIO.foreach(drained)(service.holds)
          bystander <- service.refuse(otherUser).either
          refused <- service.refuse(drained(500)).either
        yield assertTrue(
          // the load at the start, and none for the 1000 announcements
          repository.snapshot.calls.size == 1,
          everyone.forall(identity),
          bystander.isRight,
          refused == Left(DepartureRefusal.Leaving),
          // the one read is of the user that is in the view; the bystander and the others cost none
          repository.findAway.calls == List(drained(500)),
        )
      },
      test("the kinds of tombstone that were added are asked of the repository from then on, without a load") {
        val repository = stub[UserDepartureRepository]
        for
          feed <- Queue.unbounded[DepartureEvent]
          notifications = new DepartureNotifications:
            override def notifications = ZStream.fromQueue(feed)
          _ <- repository.snapshot.succeedsWith(DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
          _ <- repository.findToken.succeedsWith(Some("kz-2"))
          service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
          _ <- service.reload
          _ <- service.consume(notifications).fork
          before <- service.refuseToken(mac(1), appClient).either
          _ <- feed.offer(DepartureEvent.Added(Set.empty, tokens = true, sessions = false))
          after <- ZIO.yieldNow.zipRight(service.refuseToken(mac(1), appClient).either).repeatUntil(_ == Left(DepartureRefusal.Moved("kz-2")))
          sessions <- service.refuseSession(mac(2)).either
        yield assertTrue(before.isRight, after == Left(DepartureRefusal.Moved("kz-2")), sessions.isRight, repository.snapshot.calls.size == 1)
      },
      test("a feed that is lost makes the view not believed, and an announcement that comes after it does not make it believed: only a load does") {
        val repository = stub[UserDepartureRepository]
        for
          feed <- Queue.unbounded[DepartureEvent]
          notifications = new DepartureNotifications:
            override def notifications = ZStream.fromQueue(feed)
          _ <- repository.snapshot.succeedsWith(DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
          _ <- repository.findAway.succeedsWith(None)
          service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
          _ <- service.reload
          _ <- service.consume(notifications).fork
          believed <- service.refuse(otherUser).either
          readsBelieved = reads(repository)
          // the listener reconnected: what was announced while it was down was not delivered
          _ <- feed.offer(DepartureEvent.Resubscribed)
          // the reload that follows is awaited, and the late announcement comes after it
          _ <- ZIO.yieldNow.repeatUntil(_ => repository.snapshot.calls.size >= 2)
          _ <- ZIO.yieldNow.repeatN(50)
          _ <- feed.offer(DepartureEvent.Added(Set(userId), tokens = false, sessions = false))
          _ <- ZIO.yieldNow.repeatUntilZIO(_ => service.holds(userId))
          again <- service.refuse(otherUser).either
        yield assertTrue(believed.isRight, readsBelieved == 0, again.isRight, repository.snapshot.calls.size == 2, reads(repository) == 0)
      },
      test(
        "a feed that dropped announcements makes the view not believed at once and reads it again: until that read succeeds the requests go to the database",
      ) {
        val repository = stub[UserDepartureRepository]
        for
          loads <- Ref.make(0)
          feed <- Queue.unbounded[DepartureEvent]
          notifications = new DepartureNotifications:
            override def notifications = ZStream.fromQueue(feed)
          // the first load succeeds, the one the overflow asks for fails, so the view stays not believed after it
          _ <- repository.snapshot.returnsZIOWith(
            loads.updateAndGet(_ + 1).flatMap: count =>
              if count == 1 then ZIO.succeed(DepartureSnapshot(users = Set.empty, tokens = false, sessions = false))
              else ZIO.fail(RuntimeException("db down")),
          )
          _ <- repository.findAway.succeedsWith(None)
          service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
          _ <- service.reload
          _ <- service.consume(notifications).fork
          believed <- service.refuse(otherUser).either
          readsBelieved = reads(repository)
          _ <- feed.offer(DepartureEvent.Overflowed)
          _ <- ZIO.yieldNow.repeatUntil(_ => repository.snapshot.calls.size >= 2)
          _ <- ZIO.yieldNow.repeatN(50)
          after <- service.refuse(otherUser).either
        yield assertTrue(believed.isRight, readsBelieved == 0, after.isRight, repository.snapshot.calls.size == 2, reads(repository) == 1)
      },
      test(
        "an announcement while the view is not believed is not applied to it, and the load in progress holds what it announced, which it may have read before",
      ) {
        val repository = stub[UserDepartureRepository]
        for
          started <- Promise.make[Nothing, Unit]
          proceed <- Promise.make[Nothing, Unit]
          loads <- Ref.make(0)
          feed <- Queue.unbounded[DepartureEvent]
          notifications = new DepartureNotifications:
            override def notifications = ZStream.fromQueue(feed)
          // the load reads the table, then waits: the departure of `userId` is committed after that read and announced while it waits
          _ <- repository.snapshot.returnsZIOWith(
            loads.updateAndGet(_ + 1).flatMap(count => (started.succeed(()) *> proceed.await).when(count == 2)).as(
              DepartureSnapshot(users = Set.empty, tokens = false, sessions = false),
            ),
          )
          _ <- repository.findAway.succeedsWith(Some((DepartureState.Leaving, "kz-2")))
          service <- UserDepartures.make(repository, UserDepartures.Settings(), window)
          _ <- service.reload
          _ <- service.consume(notifications).fork
          loading <- service.reload.fork
          _ <- started.await
          _ <- feed.offer(DepartureEvent.Added(Set(userId), tokens = false, sessions = false))
          // the announcement is taken by the consumer's fiber: the load goes on only once it has been, or it would end without it
          _ <- ZIO.yieldNow.repeatUntilZIO(_ => service.holds(userId))
          _ <- proceed.succeed(())
          _ <- loading.join
          held <- service.holds(userId)
          refused <- service.refuse(userId).either
        yield assertTrue(held, refused == Left(DepartureRefusal.Leaving))
      },
      test(
        "a user announced and gone since (a cancelled departure) is asked of the repository and served: the view only ever asks, it never answers",
      ) {
        val repository = stub[UserDepartureRepository]
        for
          _ <- repository.findAway.succeedsWith(None)
          service <- viewed(repository, DepartureSnapshot(users = Set(userId), tokens = false, sessions = false))
          served <- service.refuse(userId).either
        yield assertTrue(served.isRight, repository.findAway.calls == List(userId))
      },
      test("a view that grows past the set bound by announcements becomes a filter that still checks the users it held and the ones announced") {
        val repository = stub[UserDepartureRepository]
        val settings = UserDepartures.Settings(maxUsers = 2)
        def id(i: Int) = UserId(java.util.UUID.fromString(f"0198e5a0-0000-7000-8000-${i}%012d"))
        val held = List(id(1), id(2))
        val announced = (3 to 40).map(id).toSet
        for
          feed <- Queue.unbounded[DepartureEvent]
          notifications = new DepartureNotifications:
            override def notifications = ZStream.fromQueue(feed)
          _ <- repository.snapshot.succeedsWith(DepartureSnapshot(users = held.toSet, tokens = false, sessions = false))
          _ <- repository.findAway.succeedsWith(None)
          view <- UserDepartures.make(repository, settings, window).tap(_.reload)
          _ <- view.consume(notifications).fork
          _ <- feed.offer(DepartureEvent.Added(announced, tokens = false, sessions = false))
          _ <- ZIO.yieldNow.repeatUntilZIO(_ => view.holds(id(40)))
          _ <- ZIO.foreachDiscard(held ++ announced)(view.refuse(_))
        yield assertTrue(repository.findAway.calls.toSet == (held.toSet ++ announced))
      },
      test(
        "a view larger than the set bound answers a user that is not in it without a read, and checks every user that is, whether loaded or announced",
      ) {
        val repository = stub[UserDepartureRepository]
        val settings = UserDepartures.Settings(maxUsers = 2)
        def id(i: Int) = UserId(java.util.UUID.fromString(f"0198e5a0-0000-7000-8000-${i}%012d"))
        // far past the bound, so the view is a filter
        val away = (1 to 5000).map(id).toList
        val absent = (10001 to 11000).map(id).toList
        val announced = id(20000)
        for
          feed <- Queue.unbounded[DepartureEvent]
          notifications = new DepartureNotifications:
            override def notifications = ZStream.fromQueue(feed)
          _ <- repository.snapshot.succeedsWith(DepartureSnapshot(users = away.toSet, tokens = false, sessions = false))
          _ <- repository.findAway.succeedsWith(None)
          view <- UserDepartures.make(repository, settings, window).tap(_.reload)
          _ <- view.consume(notifications).fork
          // a user that is not away is served without a read, at any size of the view, but for the few the filter cannot rule out
          _ <- ZIO.foreachDiscard(absent)(view.refuse(_))
          readsForAbsent = repository.findAway.calls.size
          // every user that is away is checked: no one of them is missed
          _ <- ZIO.foreachDiscard(away)(view.refuse(_))
          readsForAway = repository.findAway.calls.size - readsForAbsent
          askedForAway = repository.findAway.calls.takeRight(away.size).toSet
          // a user added by an announcement is checked at once, with the view still believed
          before = repository.findAway.calls.size
          _ <- feed.offer(DepartureEvent.Added(Set(announced), tokens = false, sessions = false))
          _ <- ZIO.yieldNow.repeatUntilZIO(_ => view.holds(announced))
          _ <- view.refuse(announced)
          readForAnnounced = repository.findAway.calls.size - before
        yield assertTrue(
          // about one in a hundred, with room for the luck of one run
          readsForAbsent < absent.size / 20,
          readsForAway == away.size,
          askedForAway == away.toSet,
          readForAnnounced == 1,
        )
      },
    ),
    test("a read that fails is a failure, not a user who is served") {
      val repository = stub[UserDepartureRepository]
      val failure = RuntimeException("db down")
      for
        _ <- repository.findAway.failsWith(failure)
        result <- departures(repository).flatMap(_.refuse(userId).either)
      yield assertTrue(result == Left(failure))
    },
    test("a token of a user who moved is refused as moved, with the cell; one that is not is served") {
      val moved = stub[UserDepartureRepository]
      val unknown = stub[UserDepartureRepository]
      for
        _ <- moved.findToken.succeedsWith(Some("kz-2"))
        _ <- unknown.findToken.succeedsWith(None)
        first <- departures(moved).flatMap(_.refuseToken(mac(1), appClient).either)
        second <- departures(unknown).flatMap(_.refuseToken(mac(1), appClient).either)
      yield assertTrue(first == Left(DepartureRefusal.Moved("kz-2")), second.isRight, moved.findAway.calls.isEmpty)
    },
    test("a session named by its public id is refused as moved, with the cell, when a tombstone of it is here; one that is not is served") {
      val moved = stub[UserDepartureRepository]
      val unknown = stub[UserDepartureRepository]
      for
        _ <- moved.findSessionByPublicId.succeedsWith(Some("kz-2"))
        _ <- unknown.findSessionByPublicId.succeedsWith(None)
        first <- departures(moved).flatMap(_.refuseSessionOf(PublicSessionId("v1.kz-1.sid")).either)
        second <- departures(unknown).flatMap(_.refuseSessionOf(PublicSessionId("v1.kz-1.sid")).either)
      yield assertTrue(first == Left(DepartureRefusal.Moved("kz-2")), second.isRight, moved.findAway.calls.isEmpty)
    },
    test("a user a retired cell handed over is refused as moved, with the cell, through the same one read") {
      val repository = stub[UserDepartureRepository]
      for
        _ <- repository.findAway.succeedsWith(Some((DepartureState.Moved, "kz-3")))
        result <- departures(repository).flatMap(_.refuse(userId).either)
      yield assertTrue(result == Left(DepartureRefusal.Moved("kz-3")), repository.findAway.calls == List(userId), repository.find.calls.isEmpty)
    },
    test("a token is asked for with the client that presents it, and a tombstone of another client is not found") {
      val repository = stub[UserDepartureRepository]
      for
        _ <- repository.findToken.succeedsWith(None)
        result <- departures(repository).flatMap(_.refuseToken(mac(1), otherClient).either)
      yield assertTrue(result.isRight, repository.findToken.calls.map(_._2) == List(otherClient))
    },
    test(
      "the tombstones of expired tokens, the old moved departures and the stale arrivals are removed in the background, and a failed run is tried again",
    ) {
      val repository = stub[UserDepartureRepository]
      val moves = stub[UserMoveRepository]
      val configuration = stub[versola.oauth.client.OAuthConfigurationService]
      for
        _ <- moves.removeStaleArrivals.succeedsWith(0)
        _ <- configuration.widestAccessTokenTtl.succeedsWith(48.hours)
        _ <- repository.removeExpiredTombstones.failsWith(RuntimeException("db down"))
        _ <- repository.removeExpiredTombstones.succeedsWith(0)
        _ <- ZIO.scoped(UserMoves.live.build.provideSome[Scope](
          ZLayer.succeed(versola.auth.TestEnvConfig.coreConfig),
          ZLayer.succeed(stub[versola.user.UserRepository]),
          ZLayer.succeed(repository),
          ZLayer.succeed(moves),
          ZLayer.succeed(stub[versola.oauth.handoff.CellEnvelope]),
          ZLayer.succeed(configuration),
          ZLayer.succeed[versola.util.audit.AuditEvents](versola.util.audit.AuditEvents.noop),
        ) *> (ZIO.yieldNow *> TestClock.adjust(UserMoves.CleanupEvery + 1.second) *> ZIO.yieldNow *> TestClock.adjust(UserMoves.CleanupEvery)))
      yield assertTrue(
        repository.removeExpiredTombstones.calls.size >= 2,
        moves.removeStaleArrivals.calls.nonEmpty,
        // the cut-off is a day before the run (the test clock is within hours of its epoch), not the run's own time
        moves.removeStaleArrivals.calls.forall(cutOff => cutOff.isBefore(Instant.EPOCH)),
        // a moved departure is kept as long as the widest access token lives, when that is longer than the least it is kept for: here two days
        repository.removeExpiredTombstones.calls.forall(movedBefore => movedBefore.isBefore(Instant.EPOCH.minusSeconds(45 * 3600))),
      )
    },
    test("a moved departure is kept for the least retention when access tokens live for a shorter time than that") {
      val repository = stub[UserDepartureRepository]
      val moves = stub[UserMoveRepository]
      val configuration = stub[versola.oauth.client.OAuthConfigurationService]
      for
        _ <- moves.removeStaleArrivals.succeedsWith(0)
        _ <- configuration.widestAccessTokenTtl.succeedsWith(10.minutes)
        _ <- repository.removeExpiredTombstones.succeedsWith(0)
        _ <- UserMoves.cleanup(repository, moves, configuration)
        now <- Clock.instant
      yield assertTrue(repository.removeExpiredTombstones.calls == List(now.minus(UserMoves.MovedRetention)))
    },
    test("an answer of moved is counted by the endpoint that gave it, and by no other label") {
      // The labels are of this case alone: the counter is the process's, and the specs of the controllers that answer `moved` run at the same
      // time and count the real endpoints, which would move a count that is asserted not to move.
      val endpoints = List("spec_counted_twice", "spec_counted_once", "spec_not_counted_a", "spec_not_counted_b")
      def counted(endpoint: String) = Metric.counter("auth_moved_answers_total").tagged(Set(MetricLabel("endpoint", endpoint))).value
      for
        before <- ZIO.foreach(endpoints)(endpoint => counted(endpoint).map(endpoint -> _.count)).map(_.toMap)
        _ <- AuthMetrics.movedAnswered("spec_counted_twice")
        _ <- AuthMetrics.movedAnswered("spec_counted_twice")
        _ <- AuthMetrics.movedAnswered("spec_counted_once")
        after <- ZIO.foreach(endpoints)(endpoint => counted(endpoint).map(endpoint -> _.count)).map(_.toMap)
      yield assertTrue(
        after("spec_counted_twice") - before("spec_counted_twice") == 2.0,
        after("spec_counted_once") - before("spec_counted_once") == 1.0,
        after("spec_not_counted_a") == before("spec_not_counted_a"),
        after("spec_not_counted_b") == before("spec_not_counted_b"),
      )
    },
  )
