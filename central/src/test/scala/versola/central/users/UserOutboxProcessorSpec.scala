package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.CentralConfig.UserOutboxConfig
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.util.{Email, Patch, Phone}
import zio.json.ast.Json
import zio.test.*
import zio.{Cause, Duration, Exit, Fiber, IO, Ref, Semaphore, Task, ZIO}

import java.util.UUID

object UserOutboxProcessorSpec extends ZIOSpecDefault, ZIOStubs:

  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val eventId = UUID.fromString("00000000-0000-0000-0000-000000000099")

  private val config = UserOutboxConfig(
    pollInterval = Duration.fromSeconds(1),
    batchSize = 16,
    lease = Duration.fromSeconds(60),
    maxBackoff = Duration.fromSeconds(300),
    maxAttempts = 10,
  )

  private val record = OutboxRecord(
    id = eventId,
    userId = userId,
    event = OutboxEvent.UpsertUser(userId, eventId, Some(Email("a@b.c")), None, None),
    attempts = 0,
  )

  private def runFlush(processor: UserOutboxProcessor): Task[Unit] =
    for
      fiber <- processor.flush().fork
      _ <- ZIO.foreachDiscard(1 to 8)(_ => TestClock.adjust(Duration.fromSeconds(1)))
      _ <- fiber.join
    yield ()

  private def runFlushExit(processor: UserOutboxProcessor): Task[Exit[Throwable, Unit]] =
    for
      fiber <- processor.flush().exit.fork
      _ <- ZIO.foreachDiscard(1 to 8)(_ => TestClock.adjust(Duration.fromSeconds(1)))
      exit <- fiber.join
    yield exit

  def spec = suite("UserOutboxProcessor")(
    test("logs a warning and reschedules when dispatch fails") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(record))
        _ <- client.upsertUser.failsWith(new RuntimeException("Auth call failed: 500 boom"))
        _ <- repo.rescheduleEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield
        val warning = logs.find(e => e.logLevel == zio.LogLevel.Warning && e.message().contains(eventId.toString))
        assertTrue(
          repo.rescheduleEvent.calls.length == 1,
          repo.rescheduleEvent.calls.head._1 == eventId,
          repo.deleteEvent.calls.isEmpty,
          repo.moveToDeadLetter.calls.isEmpty,
          warning.isDefined,
          // what failed (the status of auth's answer) and nothing it said
          warning.exists(_.message().contains("Auth call failed: 500")),
          !warning.exists(_.message().contains("boom")),
        )
    },
    test(
      "a failed delivery and a dead-lettered one log the event type, its id and the user's id, and no identifier the event carries or the failure says",
    ) {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]
      val email = "private.person@example.org"
      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(
          Vector(
            record.copy(event = OutboxEvent.UpsertUser(userId, eventId, Some(Email(email)), Some(Phone("+77001234567")), None)),
            record.copy(attempts = config.maxAttempts - 1, event = OutboxEvent.UpsertUser(userId, eventId, Some(Email(email)), None, None)),
          ),
        )
        // a failure whose message names the user, as a body or a decoded value would
        _ <- client.upsertUser.failsWith(new RuntimeException(s"cannot upsert $email +77001234567"))
        _ <- repo.rescheduleEvent.succeedsWith(())
        _ <- repo.moveToDeadLetter.succeedsWith(())
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield
        val text = logs.map(entry => entry.message() + " " + entry.cause.prettyPrint).mkString("\n")
        assertTrue(
          logs.exists(_.logLevel == zio.LogLevel.Warning),
          logs.exists(_.logLevel == zio.LogLevel.Error),
          text.contains(eventId.toString),
          text.contains(userId.toString),
          text.contains("UpsertUser"),
          !text.contains(email),
          !text.contains("+77001234567"),
          // what is stored with the dead event is as free of it
          !repo.moveToDeadLetter.calls.exists(_._2.contains(email)),
        )
    },
    test("the dead events past the retention are deleted in batches and counted") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]
      for
        _ <- TestClock.setTime(java.time.Instant.parse("2027-03-01T00:00:00Z"))
        // a full batch, then one that is not: the pass stops
        _ <- repo.pruneDeadEvents.returnsZIOOnCall:
          case 1 => ZIO.succeed(UserOutboxProcessor.PruneBatch)
          case _ => ZIO.succeed(7)
        _ <- repo.countDeadEvents.succeedsWith(42L)
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.pruneDead
      yield assertTrue(
        repo.pruneDeadEvents.calls.size == 2,
        repo.pruneDeadEvents.calls.forall((before, limit) =>
          before == java.time.Instant.parse("2027-03-01T00:00:00Z").minus(config.deadRetention) && limit == UserOutboxProcessor.PruneBatch,
        ),
        repo.countDeadEvents.calls.size == 1,
      )
    },
    test("a failure to prune is logged and does not stop the loop") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]
      for
        _ <- repo.pruneDeadEvents.failsWith(new RuntimeException("database is down"))
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.pruneDead
        logs <- ZTestLogger.logOutput
      yield assertTrue(logs.exists(_.logLevel == zio.LogLevel.Warning), repo.countDeadEvents.calls.isEmpty)
    },
    test("deletes the event on successful dispatch and emits no warning") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(record))
        _ <- client.upsertUser.succeedsWith(())
        _ <- repo.deleteEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield assertTrue(
        repo.deleteEvent.calls == List(eventId),
        repo.rescheduleEvent.calls.isEmpty,
        repo.moveToDeadLetter.calls.isEmpty,
        !logs.exists(_.logLevel == zio.LogLevel.Warning),
      )
    },
    test("flush drains all due batches before returning") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.returnsZIOOnCall:
          case 1 => ZIO.succeed(Vector(record))
          case 2 => ZIO.succeed(Vector.empty)
        _ <- client.upsertUser.succeedsWith(())
        _ <- repo.deleteEvent.succeedsWith(())
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- runFlush(processor)
      yield assertTrue(
        repo.claimDueEvents.calls.length == 2,
        repo.deleteEvent.calls == List(eventId),
      )
    },
    test("flush retries a transient dispatch failure") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.returnsZIOOnCall:
          case 1 => ZIO.succeed(Vector(record))
          case 2 => ZIO.succeed(Vector.empty)
        _ <- client.upsertUser.returnsZIOOnCall:
          case 1 => ZIO.fail(new RuntimeException("temporary failure"))
          case 2 => ZIO.succeed(())
        _ <- repo.deleteEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- runFlush(processor)
      yield assertTrue(
        client.upsertUser.calls.length == 2,
        repo.deleteEvent.calls == List(eventId),
      )
    },
    test("flush fails when dispatch cannot be completed") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(record))
        _ <- client.upsertUser.failsWith(new RuntimeException("Auth unavailable"))
        _ <- repo.rescheduleEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        exit <- runFlushExit(processor)
      yield assertTrue(
        exit.isFailure,
        client.upsertUser.calls.length > 1,
        repo.rescheduleEvent.calls == List((eventId, Duration.fromSeconds(2))),
        repo.deleteEvent.calls.isEmpty,
      )
    },
    test("processOnce logs an error and returns false when claimDueEvents itself fails") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.failsWith(new RuntimeException("db unavailable"))
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        result <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield assertTrue(
        !result,
        logs.exists(e => e.logLevel == zio.LogLevel.Error && e.message().contains("user_outbox poll failed")),
      )
    },
    test("logs an error but still fails when moveToDeadLetter itself fails") {
      val failedRecord = record.copy(attempts = config.maxAttempts - 1)
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(failedRecord))
        _ <- client.upsertUser.failsWith(new RuntimeException("Permanent failure"))
        _ <- repo.moveToDeadLetter.failsWith(new RuntimeException("write failed"))

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield assertTrue(
        logs.exists(e => e.logLevel == zio.LogLevel.Error && e.message() == "moveToDeadLetter failed"),
      )
    },
    test("logs an error but still fails when rescheduleEvent itself fails") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(record))
        _ <- client.upsertUser.failsWith(new RuntimeException("Auth call failed"))
        _ <- repo.rescheduleEvent.failsWith(new RuntimeException("write failed"))

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield assertTrue(
        logs.exists(e => e.logLevel == zio.LogLevel.Error && e.message() == "reschedule failed"),
      )
    },
    test("logs an error but still reports success when deleteEvent fails after a successful dispatch") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(record))
        _ <- client.upsertUser.succeedsWith(())
        _ <- repo.deleteEvent.failsWith(new RuntimeException("delete failed"))

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield assertTrue(
        logs.exists(e => e.logLevel == zio.LogLevel.Error && e.message() == "delete failed"),
      )
    },
    test("dispatch routes UpdateUserRoles and DeleteUser events to the matching AuthClient calls") {
      val tenantId = TenantId("tenant-a")
      val roleId = RoleId("admin")
      val rolesEvent = record.copy(event = OutboxEvent.UpdateUserRoles(userId, tenantId, Set(roleId), Set.empty))
      val deleteEvent = record.copy(
        id = UUID.fromString("00000000-0000-0000-0000-000000000098"),
        event = OutboxEvent.DeleteUser(userId = userId, cell = Some(CellId("kz-1"))),
      )
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(rolesEvent, deleteEvent))
        _ <- client.updateUserRoles.succeedsWith(())
        _ <- client.deleteUserOf.succeedsWith(())
        _ <- repo.deleteEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
      yield assertTrue(
        client.updateUserRoles.calls == List((userId, tenantId, Set(roleId), Set.empty)),
        // Addressed to the cell the event names; the directory no longer says where the user was.
        client.deleteUserOf.calls == List((Some(CellId("kz-1")), userId)),
        client.deleteUser.calls.isEmpty,
      )
    },
    test("dispatch of a DeleteUser of a user of no cell is addressed to no cell") {
      val deleteEvent = record.copy(event = OutboxEvent.DeleteUser(userId = userId, cell = None))
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(deleteEvent))
        _ <- client.deleteUserOf.succeedsWith(())
        _ <- repo.deleteEvent.succeedsWith(())
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
      yield assertTrue(client.deleteUserOf.calls == List((None, userId)))
    },
    // versolauth/versola#1041
    test("dispatch sends a PatchUser as a patch: what it names, and nothing of the identifiers it does not") {
      val version = UUID.fromString("00000000-0000-0000-0000-000000000097")
      val patch = OutboxEvent.PatchUser(
        userId = userId,
        version = version,
        email = Some(Patch.Deleted),
        phone = Some(Patch.Modified(Phone("+15551234567"))),
        login = None,
      )
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(record.copy(event = patch)))
        _ <- client.patchUser.succeedsWith(())
        _ <- repo.deleteEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
      yield assertTrue(
        client.patchUser.calls == List((userId, version, Some(Patch.Deleted), Some(Patch.Modified(Phone("+15551234567"))), None)),
        client.upsertUser.calls.isEmpty,
      )
    },
    test("start forks a background poll loop that runs after the initial delay") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector.empty)
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- ZIO.scoped(processor.start() *> TestClock.adjust(Duration.fromSeconds(20)) *> TestClock.adjust(config.pollInterval))
        fiber <- fiberRef.get
      yield assertTrue(fiber.isDefined, repo.claimDueEvents.calls.nonEmpty)
    },
    test("stop interrupts the running background fiber") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector.empty)
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        stillRunning <- ZIO.scoped:
          for
            _ <- processor.start()
            _ <- TestClock.adjust(Duration.fromSeconds(20))
            _ <- processor.stop()
            fiberAfterStop <- fiberRef.get
            status <- ZIO.foreach(fiberAfterStop)(_.status)
          yield status.exists(_ != zio.Fiber.Status.Done)
      yield assertTrue(!stillRunning)
    },
    test("moves event to dead letter when max attempts exceeded") {
      val failedRecord = record.copy(attempts = config.maxAttempts - 1)
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(failedRecord))
        _ <- client.upsertUser.failsWith(new RuntimeException("Permanent failure"))
        _ <- repo.moveToDeadLetter.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield
        val error = logs.find(e => e.logLevel == zio.LogLevel.Error && e.message().contains("exceeded max attempts"))
        assertTrue(
          repo.moveToDeadLetter.calls.length == 1,
          repo.moveToDeadLetter.calls.head._1 == eventId,
          // the kind of the failure, not what it said
          repo.moveToDeadLetter.calls.head._2 == "RuntimeException",
          repo.rescheduleEvent.calls.isEmpty,
          repo.deleteEvent.calls.isEmpty,
          error.isDefined,
        )
    },
    test("an event of a user who is being moved is deferred without counting an attempt and is not dead-lettered") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]
      val atLimit = record.copy(attempts = config.maxAttempts - 1)

      for
        _ <- repo.find.succeedsWith(Some(UserDirectoryRecord(userId, None)))
        _ <- repo.claimDueEvents.succeedsWith(Vector(atLimit))
        _ <- client.upsertUser.failsWith(AuthClient.UserLeavingCell)
        _ <- repo.deferEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
      yield assertTrue(
        repo.deferEvent.calls == List((eventId, config.pollInterval)),
        repo.rescheduleEvent.calls.isEmpty,
        repo.moveToDeadLetter.calls.isEmpty,
        repo.deleteEvent.calls.isEmpty,
      )
    },
    test("a change queued for a user who was deleted meanwhile is delivered nowhere and removed") {
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.succeedsWith(None)
        _ <- repo.claimDueEvents.succeedsWith(Vector(record))
        _ <- repo.deleteEvent.succeedsWith(())

        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        _ <- processor.processOnce
        logs <- ZTestLogger.logOutput
      yield assertTrue(
        client.upsertUser.calls.isEmpty,
        repo.deleteEvent.calls == List(eventId),
        logs.count(_.logLevel == zio.LogLevel.Warning) == 1,
      )
    },
    test("an event to a cell that never answers fails within the call timeout and does not delay an event to another cell") {
      val callTimeout = Duration.fromSeconds(10)
      val silentCell = CellId("kz-1")
      val otherCell = CellId("kz-2")
      val silentUser = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000a1"))
      val silentUserLater = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000a2"))
      val otherUser = UserId(UUID.fromString("00000000-0000-0000-0000-0000000000b1"))
      val cells = Map(silentUser -> silentCell, silentUserLater -> silentCell, otherUser -> otherCell)
      def eventOf(id: String, user: UserId) =
        OutboxRecord(
          id = UUID.fromString(id),
          userId = user,
          event = OutboxEvent.UpsertUser(user, UUID.fromString(id), Some(Email("a@b.c")), None, None),
          attempts = 0,
        )
      val first = eventOf("00000000-0000-0000-0000-0000000000e1", silentUser)
      val behind = eventOf("00000000-0000-0000-0000-0000000000e2", silentUserLater)
      val other = eventOf("00000000-0000-0000-0000-0000000000e3", otherUser)
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.returnsZIO(id => ZIO.succeed(Some(UserDirectoryRecord(id, cells.get(id)))))
        _ <- repo.claimDueEvents.succeedsWith(Vector(first, other, behind))
        // the client gives every call the time of a call ([[AuthClient.Timeouts]]): a cell that does not answer fails it with CellTimedOut
        _ <- client.upsertUser.returnsZIO((id, _, _, _, _) =>
          if cells(id) == silentCell then ZIO.never.timeoutFail(AuthClient.CellTimedOut(callTimeout))(callTimeout) else ZIO.unit,
        )
        _ <- repo.deleteEvent.succeedsWith(())
        _ <- repo.rescheduleEvent.succeedsWith(())
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        pass <- processor.processOnce.fork
        // the other cell's event is delivered and removed while the silent cell is still being waited for
        _ <- (ZIO.yieldNow *> ZIO.succeed(repo.deleteEvent.calls.nonEmpty)).repeatUntil(identity)
        deliveredEarly = repo.deleteEvent.calls
        rescheduledEarly = repo.rescheduleEvent.calls
        _ <- TestClock.adjust(callTimeout)
        _ <- pass.join
      yield assertTrue(
        deliveredEarly == List(other.id),
        rescheduledEarly.isEmpty,
        // the silent cell's event failed once the time of a call was over, and counts as a failed attempt
        repo.rescheduleEvent.calls.map(_._1) == List(first.id),
        // the event behind it in the same cell was not asked for in this pass: it is left to its lease
        client.upsertUser.calls.map(_._1).toSet == Set(silentUser, otherUser),
        repo.deleteEvent.calls == List(other.id),
      )
    },
    test("the events of one cell are delivered one after the other, in the order they were claimed") {
      val cell = CellId("kz-1")
      val users = (1 to 3).map(n => UserId(UUID.fromString(f"00000000-0000-0000-0000-0000000001$n%02d"))).toVector
      val events = users.zipWithIndex.map: (user, n) =>
        val id = UUID.fromString(f"00000000-0000-0000-0000-0000000002$n%02d")
        OutboxRecord(id = id, userId = user, event = OutboxEvent.UpsertUser(user, id, Some(Email("a@b.c")), None, None), attempts = 0)
      val repo = stub[UserRepository]
      val client = stub[AuthClient]
      def awaitCalls(count: Int) = (ZIO.yieldNow *> ZIO.succeed(client.upsertUser.calls.size >= count)).repeatUntil(identity)

      for
        _ <- repo.find.returnsZIO(id => ZIO.succeed(Some(UserDirectoryRecord(id, Some(cell)))))
        _ <- repo.claimDueEvents.succeedsWith(events)
        _ <- client.upsertUser.returnsZIO((_, _, _, _, _) => ZIO.sleep(Duration.fromSeconds(1)))
        _ <- repo.deleteEvent.succeedsWith(())
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        pass <- processor.processOnce.fork
        _ <- awaitCalls(1)
        _ <- ZIO.yieldNow.repeatN(10)
        afterFirst = client.upsertUser.calls.size
        _ <- TestClock.adjust(Duration.fromSeconds(1))
        _ <- awaitCalls(2)
        _ <- ZIO.yieldNow.repeatN(10)
        afterSecond = client.upsertUser.calls.size
        _ <- TestClock.adjust(Duration.fromSeconds(1))
        _ <- awaitCalls(3)
        _ <- TestClock.adjust(Duration.fromSeconds(1))
        _ <- pass.join
      yield assertTrue(
        // the second is not started before the first is answered
        afterFirst == 1,
        afterSecond == 2,
        client.upsertUser.calls.map(_._1) == users.toList,
        repo.deleteEvent.calls == events.map(_.id).toList,
      )
    },
    test("events to different cells are delivered at the same time") {
      val users = List("1" -> CellId("kz-1"), "2" -> CellId("kz-2")).map: (n, cell) =>
        UserId(UUID.fromString(s"00000000-0000-0000-0000-00000000030$n")) -> cell
      val cells = users.toMap
      val events = users.map: (user, _) =>
        OutboxRecord(
          id = UUID.randomUUID(),
          userId = user,
          event = OutboxEvent.UpsertUser(user, UUID.randomUUID(), Some(Email("a@b.c")), None, None),
          attempts = 0,
        )
      val repo = stub[UserRepository]
      val client = stub[AuthClient]

      for
        _ <- repo.find.returnsZIO(id => ZIO.succeed(Some(UserDirectoryRecord(id, cells.get(id)))))
        _ <- repo.claimDueEvents.succeedsWith(events.toVector)
        _ <- client.upsertUser.returnsZIO((_, _, _, _, _) => ZIO.sleep(Duration.fromSeconds(5)))
        _ <- repo.deleteEvent.succeedsWith(())
        fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
        semaphore <- Semaphore.make(1)
        processor = UserOutboxProcessor.Live(config, repo, client, fiberRef, semaphore)
        pass <- processor.processOnce.fork
        _ <- (ZIO.yieldNow *> ZIO.succeed(client.upsertUser.calls.size == 2)).repeatUntil(identity)
        // both were started with no time passed: a second cell is not waited behind the first
        _ <- TestClock.adjust(Duration.fromSeconds(5))
        _ <- pass.join
      yield assertTrue(repo.deleteEvent.calls.size == 2)
    },
  )
