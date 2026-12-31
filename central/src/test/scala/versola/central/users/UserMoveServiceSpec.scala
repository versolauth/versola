package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.topology.{
  CellId,
  CellRecord,
  CellState,
  PartitionId,
  PartitionRecord,
  RegionId,
  RegionRecord,
  TopologyRepository,
}
import versola.util.SecureRandom
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** Whether a move of a user may begin (versolauth/versola#1051): every refusal, and what a started move records. */
object UserMoveServiceSpec extends ZIOSpecDefault, ZIOStubs:

  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val kz = PartitionId("kz")
  private val uz = PartitionId("uz")
  private val regions = Vector(RegionRecord(RegionId("almaty"), kz), RegionRecord(RegionId("astana"), kz), RegionRecord(RegionId("tashkent"), uz))

  private def cell(id: String, region: String, state: CellState = CellState.Open) =
    CellRecord(
      id = CellId(id),
      regionId = RegionId(region),
      internalUrl = s"http://$id.internal:9003",
      serviceUrl = s"http://$id.internal:9007",
      mtlsUrl = None,
      trustedCertificates = Nil,
      state = state,
      weight = 100,
      publicKeys = Nil,
    )

  private val cells = Vector(
    cell("kz-1", "almaty"),
    cell("kz-2", "astana"),
    cell("kz-3", "astana", CellState.Draining),
    cell("kz-4", "astana", CellState.Closed),
    cell("uz-1", "tashkent"),
  )

  private val firstMoveId = UUID.fromString("00000000-0000-7000-8000-0000000000b1")
  private val secondMoveId = UUID.fromString("00000000-0000-7000-8000-0000000000b2")

  private class Env(
      held: Option[UserDirectoryRecord] = Some(UserDirectoryRecord(userId, Some(CellId("kz-1")))),
      registered: Vector[CellRecord] = cells,
      retiring: Vector[CellRetirement] = Vector.empty,
  ):
    val users = stub[UserRepository]
    val moves = stub[UserMoveRepository]
    val topology = stub[TopologyRepository]
    val random = stub[SecureRandom]
    val retirements = stub[CellRetirementRepository]
    val fingerprints = Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(FakeCellFingerprints.agreeing).getOrThrow())
    val processor = stub[UserMoveProcessor]
    val service = UserMoveService.Impl(users, moves, topology, random, fingerprints, retirements, None, UserMoveSettings(), processor)
    val ready: UIO[Unit] =
      retirements.all.succeedsWith(retiring) *> users.find.succeedsWith(held) *> topology.getCells.succeedsWith(
        registered,
      ) *> topology.getRegions.succeedsWith(regions) *>
        moves.start.succeedsWith(MoveStart.Started) *>
        random.nextUUIDv7.returnsZIOOnCall:
          case 1 => ZIO.succeed(firstMoveId)
          case _ => ZIO.succeed(secondMoveId)

  private def parked(
      moveId: UUID = firstMoveId,
      attempts: Int = 5,
      error: Option[String] = Some(MoveError.KeepFailed),
      phase: MovePhase = MovePhase.Flipped,
  ) =
    UserMove(
      userId = userId,
      fromCell = CellId("kz-1"),
      toCell = CellId("kz-2"),
      phase = phase,
      startedAt = Instant.EPOCH,
      updatedAt = Instant.EPOCH,
      attempts = attempts,
      error = error,
      reason = MoveReason.Admin,
      notBefore = Instant.EPOCH,
      departedAt = Some(Instant.EPOCH),
      moveId = moveId,
      digest = Some("d"),
      liveAt = Some(Instant.EPOCH),
      failures = 0,
    )
  private def refused(env: Env, to: String) = env.ready *> env.service.start(userId, CellId(to)).either

  def spec = suite("UserMoveService")(
    test("a move to another cell of the partition is recorded as leaving, by an administrator, due now") {
      val env = Env()
      for
        _ <- TestClock.setTime(Instant.parse("2027-02-01T10:00:00Z"))
        _ <- env.ready
        result <- env.service.start(userId, CellId("kz-2")).either
      yield assertTrue(
        result.isRight,
        env.moves.start.calls == List(
          UserMove(
            userId = userId,
            fromCell = CellId("kz-1"),
            toCell = CellId("kz-2"),
            phase = MovePhase.Leaving,
            startedAt = Instant.parse("2027-02-01T10:00:00Z"),
            updatedAt = Instant.parse("2027-02-01T10:00:00Z"),
            attempts = 0,
            error = None,
            reason = MoveReason.Admin,
            notBefore = Instant.parse("2027-02-01T10:00:00Z"),
            departedAt = None,
            moveId = firstMoveId,
            digest = None,
            liveAt = None,
            failures = 0,
          ),
        ),
      )
    },
    test("every move is given an id of its own, so that the next move of the same user is told apart from the one before") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.service.start(userId, CellId("kz-2"))
        _ <- env.service.start(userId, CellId("kz-4"))
      yield assertTrue(env.moves.start.calls.map(_.moveId) == List(firstMoveId, secondMoveId))
    },
    test("a closed cell may be moved to: only draining refuses") {
      val env = Env()
      for result <- refused(env, "kz-4")
      yield assertTrue(result.isRight)
    },
    test("a cell that is being retired is not moved to: it is deleted when its answers are copied, and a user there would be lost with it") {
      val retiring = CellRetirement(
        id = firstMoveId,
        cellId = CellId("kz-4"),
        heir = CellId("kz-2"),
        state = RetirementState.Running,
        cursor = None,
        copied = 0L,
        total = None,
        attempts = 0,
        failure = None,
        notBefore = Instant.EPOCH,
        startedAt = Instant.EPOCH,
        updatedAt = Instant.EPOCH,
      )
      val env = Env(retiring = Vector(retiring))
      for
        result <- refused(env, "kz-4")
        other <- refused(env, "kz-2")
      yield assertTrue(result == Left(MoveRefusal.TargetRetiring), other.isRight, env.moves.start.calls.size == 1)
    },
    test("an unknown user is not found") {
      val env = Env(held = None)
      for result <- refused(env, "kz-2")
      yield assertTrue(result == Left(MoveRefusal.NoSuchUser), env.moves.start.calls.isEmpty)
    },
    test("a user that is in no cell has no cell to leave") {
      val env = Env(held = Some(UserDirectoryRecord(userId, None)))
      for result <- refused(env, "kz-2")
      yield assertTrue(result == Left(MoveRefusal.NoCell), env.moves.start.calls.isEmpty)
    },
    test("a target that is not registered is refused") {
      val env = Env()
      for result <- refused(env, "kz-9")
      yield assertTrue(result == Left(MoveRefusal.TargetNotRegistered), env.moves.start.calls.isEmpty)
    },
    test("the user's own cell is refused") {
      val env = Env()
      for result <- refused(env, "kz-1")
      yield assertTrue(result == Left(MoveRefusal.SameCell), env.moves.start.calls.isEmpty)
    },
    test("a cell of another partition is refused") {
      val env = Env()
      for result <- refused(env, "uz-1")
      yield assertTrue(result == Left(MoveRefusal.OtherPartition), env.moves.start.calls.isEmpty)
    },
    test("a cell that is being drained is refused") {
      val env = Env()
      for result <- refused(env, "kz-3")
      yield assertTrue(result == Left(MoveRefusal.TargetDraining), env.moves.start.calls.isEmpty)
    },
    test("a user held by a cell that is not registered is refused: its partition is not known") {
      val env = Env(held = Some(UserDirectoryRecord(userId, Some(CellId("kz-9")))))
      for result <- refused(env, "kz-2")
      yield assertTrue(result == Left(MoveRefusal.SourceNotRegistered), env.moves.start.calls.isEmpty)
    },
    test("a cell whose region is not known is in no partition, and is refused") {
      val env = Env(registered = cells :+ cell("xx-1", "nowhere"))
      for result <- refused(env, "xx-1")
      yield assertTrue(result == Left(MoveRefusal.OtherPartition), env.moves.start.calls.isEmpty)
    },
    test("a user whose move is in progress is refused, the store having said so") {
      val env = Env()
      for
        _ <- env.ready
        _ <- env.moves.start.succeedsWith(MoveStart.InProgress)
        result <- env.service.start(userId, CellId("kz-2")).either
      yield assertTrue(result == Left(MoveRefusal.InProgress))
    },
    test("cells that differ in a setting are refused with the names, and nothing is recorded") {
      val env = Env()
      for
        _ <- env.fingerprints.set(CellId("kz-1"), Some(FakeCellFingerprints.of(Map.empty)))
        _ <- env.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map("issuer" -> "zz", "passwords-secret" -> "yy"))))
        result <- refused(env, "kz-2")
      yield assertTrue(result == Left(MoveRefusal.SettingsDiffer(List("issuer", "passwords-secret"))), env.moves.start.calls.isEmpty)
    },
    test("a cell that does not say what it is configured with is refused as unavailable, whichever of the two it is") {
      val env = Env()
      for
        _ <- env.fingerprints.set(CellId("kz-2"), None)
        target <- refused(env, "kz-2")
        _ <- env.fingerprints.set(CellId("kz-2"), Some(FakeCellFingerprints.of(Map.empty)))
        _ <- env.fingerprints.set(CellId("kz-1"), None)
        source <- env.service.start(userId, CellId("kz-2")).either
      yield assertTrue(
        target == Left(MoveRefusal.CellUnavailable(CellId("kz-2"))),
        source == Left(MoveRefusal.CellUnavailable(CellId("kz-1"))),
        env.moves.start.calls.isEmpty,
      )
    },
    test("the refusals of the request itself come before the cells are asked what they are configured with") {
      val env = Env()
      for
        _ <- env.fingerprints.set(CellId("kz-1"), None)
        sameCell <- refused(env, "kz-1")
        otherPartition <- env.service.start(userId, CellId("uz-1")).either
      yield assertTrue(sameCell == Left(MoveRefusal.SameCell), otherPartition == Left(MoveRefusal.OtherPartition))
    },
    suite("resolving a parked move")(
      test("a user with no move has nothing to resolve") {
        val env = Env()
        for
          _ <- env.moves.find.succeedsWith(None)
          result <- env.service.resolve(userId, firstMoveId, ResolveAction.Retry).either
        yield assertTrue(result == Left(MoveRefusal.NoMove), env.moves.unpark.calls.isEmpty, env.processor.redeliver.calls.isEmpty)
      },
      test("a move that is another one than the one named is not touched: it was finished and replaced") {
        val env = Env()
        for
          _ <- env.moves.find.succeedsWith(Some(parked(moveId = secondMoveId)))
          retry <- env.service.resolve(userId, firstMoveId, ResolveAction.Retry).either
          redeliver <- env.service.resolve(userId, firstMoveId, ResolveAction.Redeliver).either
        yield assertTrue(
          retry == Left(MoveRefusal.MoveChanged),
          redeliver == Left(MoveRefusal.MoveChanged),
          env.moves.unpark.calls.isEmpty,
          env.processor.redeliver.calls.isEmpty,
        )
      },
      test("a move that is not parked is refused: at another phase, with another error, or with attempts left") {
        val env = Env()
        for
          other <- ZIO.foreach(
            List(
              parked(phase = MovePhase.Arrived),
              parked(phase = MovePhase.Done),
              parked(error = Some(MoveError.CompleteFailed)),
              parked(error = None),
              parked(attempts = 4),
            ),
          )(move => env.moves.find.succeedsWith(Some(move)) *> env.service.resolve(userId, firstMoveId, ResolveAction.Retry).either)
        yield assertTrue(
          other.forall(_ == Left(MoveRefusal.NotParked)),
          env.moves.unpark.calls.isEmpty,
          env.processor.redeliver.calls.isEmpty,
        )
      },
      test("retry makes the move due now, by the id named") {
        val env = Env()
        for
          _ <- TestClock.setTime(Instant.parse("2027-02-01T10:00:00Z"))
          _ <- env.moves.find.succeedsWith(Some(parked()))
          _ <- env.moves.unpark.succeedsWith(true)
          result <- env.service.resolve(userId, firstMoveId, ResolveAction.Retry).either
        yield assertTrue(
          result.isRight,
          env.moves.unpark.calls == List((userId, firstMoveId, Instant.parse("2027-02-01T10:00:00Z"))),
          env.processor.redeliver.calls.isEmpty,
        )
      },
      test("retry of a move that was finished between the read and the write is refused as changed") {
        val env = Env()
        for
          _ <- env.moves.find.succeedsWith(Some(parked()))
          _ <- env.moves.unpark.succeedsWith(false)
          result <- env.service.resolve(userId, firstMoveId, ResolveAction.Retry).either
        yield assertTrue(result == Left(MoveRefusal.MoveChanged))
      },
      test("redeliver hands the parked move to the processor, and what the processor refuses is the answer") {
        val env = Env()
        val move = parked()
        for
          _ <- env.moves.find.succeedsWith(Some(move))
          _ <- env.processor.redeliver.succeedsWith(())
          done <- env.service.resolve(userId, firstMoveId, ResolveAction.Redeliver).either
          _ <- env.processor.redeliver.failsWith(MoveRefusal.RedeliveryFailed(MoveError.CellTimeout))
          failed <- env.service.resolve(userId, firstMoveId, ResolveAction.Redeliver).either
        yield assertTrue(
          done.isRight,
          failed == Left(MoveRefusal.RedeliveryFailed(MoveError.CellTimeout)),
          env.processor.redeliver.calls == List(move, move),
          env.moves.unpark.calls.isEmpty,
        )
      },
    ),
    test("the moves are listed as asked") {
      val env = Env()
      for
        _ <- env.moves.list.succeedsWith(Vector.empty)
        _ <- env.service.list(Some(CellId("kz-1")), Some(MovePhase.Flipped), 20)
      yield assertTrue(env.moves.list.calls == List((Some(CellId("kz-1")), Some(MovePhase.Flipped), 20)))
    },
  )
