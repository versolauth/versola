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
          warning.exists(_.cause.failures.exists { case ex: Throwable => ex.getMessage.contains("500 boom") }),
        )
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
          repo.moveToDeadLetter.calls.head._2 == "Permanent failure",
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
  )
