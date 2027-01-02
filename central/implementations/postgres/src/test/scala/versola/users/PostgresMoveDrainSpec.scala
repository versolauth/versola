package versola.users

import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.sql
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
import versola.central.users.{
  AuthClient,
  CellDrain,
  CellFingerprints,
  CellRebalanceRepository,
  FakeCellFingerprints,
  MovePhase,
  MoveReason,
  MoveSignals,
  OutboxEvent,
  UserDirectoryRecord,
  UserId,
  UserMove,
  UserMoveProcessor,
  UserMoveRepository,
  UserMoveSettings,
}
import versola.util.SecureRandom
import versola.util.audit.{AuditDraft, AuditEvents}
import versola.util.postgres.PostgresSpec
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** The speed of a drain on the real tables (versolauth/versola#557): a move is driven to its end in one pass although the lease it keeps is written to
  * the database and read back, and however many instances of the drain loop run, the unfinished moves that leave a cell never pass the cap, which is the
  * database's to enforce. */
object PostgresMoveDrainSpec extends PostgresSpec, ZIOStubs:

  private val kz1 = CellId("kz-1")
  private val kz2 = CellId("kz-2")
  private val region = RegionRecord(RegionId("drain-spec-region"), PartitionId("drain-spec-kz"))
  private val envelope = AuthClient.DepartureExport("envelope", "digest", Instant.parse("2027-01-01T00:00:00Z"))

  private def user(n: Int) = UserId(UUID.fromString(f"00000000-0000-0000-0000-$n%012d"))

  private def cell(id: CellId, state: CellState) =
    CellRecord(id, region.id, s"http://$id.internal:9003", s"http://$id.internal:9007", None, Nil, state, 100, Nil)

  private object NoAudit extends AuditEvents:
    override def record(draft: AuditDraft) = ZIO.unit
    override def recordBestEffort(draft: AuditDraft) = ZIO.unit

  private def registerCells(xa: TransactorZIO) =
    xa.connect:
      sql"INSERT INTO partitions (id) VALUES ('drain-spec-kz') ON CONFLICT DO NOTHING".update.run()
      sql"INSERT INTO regions (id, partition_id) VALUES ('drain-spec-region', 'drain-spec-kz') ON CONFLICT DO NOTHING".update.run()
      List(kz1, kz2).foreach: cell =>
        sql"""INSERT INTO cells (id, region_id, internal_url, service_url, mtls_url, trusted_certificates, state, weight, public_keys)
              VALUES (${cell: String}, 'drain-spec-region', 'http://auth.internal:9003', 'http://auth.internal:9007', NULL, ARRAY[]::text[], 'open', 100, '[]'::jsonb)
              ON CONFLICT DO NOTHING""".update.run()
    .unit

  /** The other specs count the cells that are there, so none is left behind. */
  private val removeCells =
    ZIO.serviceWithZIO[TransactorZIO]: xa =>
      xa.connect:
        sql"TRUNCATE TABLE user_moves, user_former_cells, user_directory, identifier_directory, user_outbox, user_outbox_dead".update.run()
        sql"DELETE FROM cells WHERE region_id = 'drain-spec-region'".update.run()
        sql"DELETE FROM regions WHERE id = 'drain-spec-region'".update.run()
        sql"DELETE FROM partitions WHERE id = 'drain-spec-kz'".update.run()
      .orDie

  private def placed(users: PostgresUserRepository, n: Int) =
    users.create(
      user = UserDirectoryRecord(user(n), Some(kz1)),
      identifiers = Nil,
      event = OutboxEvent.UpsertUser(userId = user(n), version = UUID.randomUUID(), email = None, phone = None, login = None),
      eventId = UUID.randomUUID(),
    )

  private def cells =
    val client = stub[AuthClient]
    for
      _ <- client.depart.succeedsWith(())
      _ <- client.exportDeparture.succeedsWith(envelope)
      _ <- client.departureDigest.succeedsWith(envelope.digest)
      _ <- client.arrive.succeedsWith(())
      _ <- client.keepArrival.succeedsWith(())
      _ <- client.completeDeparture.succeedsWith(())
    yield client

  /** The drain loop as the service runs it: its layer, which starts the loop in the scope of the test. */
  private def drainLoop(settings: UserMoveSettings, moves: UserMoveRepository, signals: MoveSignals) =
    val topology = stub[TopologyRepository]
    val rebalances = stub[CellRebalanceRepository]
    for
      _ <- topology.getCells.succeedsWith(Vector(cell(kz1, CellState.Draining), cell(kz2, CellState.Open)))
      _ <- topology.getRegions.succeedsWith(Vector(region))
      _ <- rebalances.running.succeedsWith(Vector.empty)
      fingerprints <- FakeCellFingerprints.agreeing
      random <- SecureRandom.live.build.map(_.get[SecureRandom])
      _ <- (ZLayer.succeed(settings) ++ ZLayer.succeed[TopologyRepository](topology) ++ ZLayer.succeed(moves) ++
        ZLayer.succeed[CellRebalanceRepository](rebalances) ++ ZLayer.succeed[CellFingerprints](fingerprints) ++ ZLayer.succeed(random) ++
        ZLayer.succeed(signals) ++ ZLayer.environment[Scope] >>> CellDrain.live).build
    yield ()

  /** Real time passes while the test clock stands still: the loops are given a moment to run. */
  private val moment = live(ZIO.sleep(20.millis))

  def spec = suite("a drain on the real tables")(
    test(
      "a move that was started is driven to done by the loop in one pass: the lease it keeps reads back equal from the database, and no poll is waited for",
    ) {
      for
        xa <- ZIO.service[TransactorZIO]
        _ <- removeCells
        _ <- registerCells(xa)
        secureRandom <- SecureRandom.live.build.map(_.get[SecureRandom])
        users = PostgresUserRepository(xa, secureRandom)
        moves = PostgresUserMoveRepository(xa, UserMoveRepository.Candidates)
        client <- cells
        signals <- MoveSignals.make
        _ <- (ZLayer.succeed(UserMoveSettings()) ++ ZLayer.succeed[UserMoveRepository](moves) ++ ZLayer.succeed[AuthClient](client) ++
          ZLayer.succeed[AuditEvents](NoAudit) ++ (ZLayer.succeed[AuthClient](client) >>> CellFingerprints.live) ++ ZLayer.succeed(
            signals,
          ) ++ ZLayer.environment[Scope] >>> UserMoveProcessor.live).build
        _ <- placed(users, 1)
        now <- Clock.instant
        _ <- moves.start(
          UserMove(
            userId = user(1),
            fromCell = kz1,
            toCell = kz2,
            phase = MovePhase.Leaving,
            startedAt = now,
            updatedAt = now,
            attempts = 0,
            error = None,
            reason = MoveReason.Admin,
            notBefore = now,
            departedAt = None,
            moveId = UUID.fromString("00000000-0000-7000-8000-0000000000a1"),
            digest = None,
            liveAt = None,
            failures = 0,
          ),
        )
        _ <- signals.workDue
        _ <- ZIO.iterate(0)(tries => tries < 200)(tries =>
          moves.find(user(1)).map(_.map(_.phase)).flatMap:
            case Some(MovePhase.Done) => ZIO.succeed(200)
            case _ => moment.as(tries + 1),
        )
        move <- moves.find(user(1))
        directory <- users.find(user(1))
        after <- Clock.instant
        _ <- removeCells
      yield assertTrue(
        move.map(_.phase).contains(MovePhase.Done),
        directory.flatMap(_.cellId).contains(kz2),
        // no poll was waited for: the clock of the test never moved
        after == now,
        client.depart.calls.size == 1,
        client.completeDeparture.calls.size == 1,
      )
    },
    test("two drain loops over one database start P moves between them and never more, however often they run") {
      val parallel = 5
      val settings = UserMoveSettings().copy(parallel = parallel)
      for
        xa <- ZIO.service[TransactorZIO]
        _ <- removeCells
        _ <- registerCells(xa)
        secureRandom <- SecureRandom.live.build.map(_.get[SecureRandom])
        users = PostgresUserRepository(xa, secureRandom)
        moves = PostgresUserMoveRepository(xa, UserMoveRepository.Candidates)
        _ <- ZIO.foreachDiscard(1 to 30)(placed(users, _))
        signals <- MoveSignals.make
        other <- MoveSignals.make
        _ <- drainLoop(settings, moves, signals)
        _ <- drainLoop(settings, moves, other)
        // no move finishes, so the slots stay taken: each loop is told a slot is free over and over, at the same time as the other
        pressed = ZIO.foreachParDiscard(1 to 20)(n => (if n % 2 == 0 then signals else other).slotFreed *> moment)
        _ <- pressed
        // the loops are waited for until the slots are full (how long that takes is the machine's), and pressed again after: never more
        _ <- ZIO.iterate(0)(tries => tries < 500)(tries =>
          moves.unfinishedFromCounts.flatMap: counts =>
            if counts.get(kz1).exists(_ >= parallel) then ZIO.succeed(500) else (signals.slotFreed *> other.slotFreed *> moment).as(tries + 1),
        )
        _ <- pressed
        _ <- moment
        unfinished <- moves.unfinishedFromCounts
        listed <- moves.list(Some(kz1), None, 100)
        _ <- removeCells
      yield assertTrue(
        unfinished.get(kz1).contains(parallel.toLong),
        listed.size == parallel,
        listed.forall(_.reason == MoveReason.Drain),
      )
    },
  ) @@ TestAspect.sequential
