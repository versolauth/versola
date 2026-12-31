package versola.central.users

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.TestCentralConfig
import versola.central.configuration.topology.{
  CellId,
  CellRecord,
  CellState,
  CellUpdate,
  PartitionId,
  PartitionRecord,
  RegionId,
  RegionRecord,
  RetireResult,
  TopologyRepository,
}
import versola.util.{DatabaseSpecBase, Email, Secret}
import zio.json.ast.Json
import zio.test.*
import zio.{Duration, ZIO}

import java.time.Instant
import java.util.UUID

/** What central keeps of the retirements of cells and of the cells that were deleted (versolauth/versola#557), held to by every storage: the
  * retirement under way, its lease and progress, and the one transaction that deletes the cell and records its heir. */
trait CellRetirementRepositorySpec extends DatabaseSpecBase[CellRetirementRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  private val kz = PartitionRecord(PartitionId("retire-spec-kz"))
  private val region = RegionRecord(RegionId("retire-spec-almaty"), kz.id)
  protected val t0 = Instant.parse("2027-01-01T00:00:00Z")
  private def later(seconds: Long) = t0.plusSeconds(seconds)
  private val lease = Duration.fromSeconds(60)
  private val key = DirectoryKey.derive(Secret.Bytes32(Array.fill(32)(7.toByte)))

  protected def cellId(n: Int) = CellId(s"retire-spec-$n")
  protected def idOf(n: Int) = UUID.fromString(f"00000000-0000-7000-8000-$n%012d")

  private def jwk(kid: String) =
    Json.Obj("e" -> Json.Str("AQAB"), "n" -> Json.Str(s"modulus-of-$kid"), "kid" -> Json.Str(kid), "kty" -> Json.Str("RSA"))

  private def cell(n: Int, state: CellState = CellState.Closed) =
    CellRecord(
      id = cellId(n),
      regionId = region.id,
      internalUrl = s"http://auth-$n.internal:9003",
      serviceUrl = s"http://auth-$n.internal:9007",
      mtlsUrl = None,
      trustedCertificates = Nil,
      state = state,
      weight = 0,
      publicKeys = List(jwk(s"retire-spec-key-$n")),
    )

  protected def retirement(n: Int, from: Int, heir: Int, notBefore: Instant = t0) =
    CellRetirement(
      id = idOf(n),
      cellId = cellId(from),
      heir = cellId(heir),
      state = RetirementState.Running,
      cursor = None,
      copied = 0L,
      total = None,
      attempts = 0,
      failure = None,
      notBefore = notBefore,
      startedAt = t0,
      updatedAt = t0,
    )

  protected def cells(env: CellRetirementRepositorySpec.Env, numbers: Int*) =
    env.topology.createPartition(kz) *> env.topology.createRegion(region) *> ZIO.foreachDiscard(numbers)(n =>
      env.topology.createCell(cell(n), TestCentralConfig.handoffKeyOf(cell(n).id)),
    )

  private def moveOf(user: UserId, from: CellId, to: CellId) =
    UserMove(
      userId = user,
      fromCell = from,
      toCell = to,
      phase = MovePhase.Leaving,
      startedAt = t0,
      updatedAt = t0,
      attempts = 0,
      error = None,
      reason = MoveReason.Admin,
      notBefore = t0,
      departedAt = None,
      moveId = idOf(99),
      digest = None,
      liveAt = None,
      failures = 0,
    )

  override def testCases(env: CellRetirementRepositorySpec.Env) =
    List(
      suite("the retirements under way")(
        test("a cell has one retirement: a second for the same cell is not stored, and the ones that are stored are listed oldest first") {
          for
            _ <- cells(env, 1, 2, 3, 4)
            first <- env.retirements.create(retirement(1, from = 1, heir = 2))
            again <- env.retirements.create(retirement(2, from = 1, heir = 3))
            other <- env.retirements.create(retirement(3, from = 4, heir = 2).copy(startedAt = later(5)))
            all <- env.retirements.all
          yield assertTrue(
            first == RetirementStart.Started,
            again == RetirementStart.CellRetiring,
            other == RetirementStart.Started,
            all.map(_.id) == Vector(idOf(1), idOf(3)),
            all.head == retirement(1, from = 1, heir = 2),
          )
        },
        test("claiming takes the retirements that are due, at most the limit, and leases them: nothing is taken twice until the lease is over") {
          for
            _ <- cells(env, 1, 2, 3, 4)
            _ <- env.retirements.create(retirement(1, 1, 2, notBefore = t0))
            _ <- env.retirements.create(retirement(2, 3, 2, notBefore = later(30)))
            _ <- env.retirements.create(retirement(3, 4, 2, notBefore = t0.minusSeconds(10)))
            early <- env.retirements.claimDue(t0, 1, lease)
            second <- env.retirements.claimDue(t0, 10, lease)
            none <- env.retirements.claimDue(t0, 10, lease)
            afterOne <- env.retirements.claimDue(later(31), 10, lease)
            afterLease <- env.retirements.claimDue(later(100), 10, lease)
          yield assertTrue(
            // the longest overdue first
            early.map(_.id) == Vector(idOf(3)),
            second.map(_.id) == Vector(idOf(1)),
            none.isEmpty,
            afterOne.map(_.id) == Vector(idOf(2)),
            afterLease.map(_.id).toSet == Set(idOf(1), idOf(2), idOf(3)),
          )
        },
        test("a copied batch moves the cursor, adds to the count, forgets the failures and makes the retirement due when it says") {
          for
            _ <- cells(env, 1, 2, 3, 4)
            _ <- env.retirements.create(retirement(1, 1, 2))
            _ <-
              env.retirements.failed(idOf(1), attempts = 3, failure = RetirementError.ImportFailed, RetirementState.Running, later(1), later(5), None)
            advanced <- env.retirements.advanced(idOf(1), None, Some("t:AQID"), 40L, later(10), later(10))
            _ <- env.retirements.advanced(idOf(1), Some("t:AQID"), Some("s:AQID"), 2L, later(11), later(11))
            gone <- env.retirements.advanced(idOf(9), None, None, 1L, later(10), later(10))
            stored <- env.retirements.all
          yield assertTrue(
            advanced,
            !gone,
            stored.head.cursor.contains("s:AQID"),
            stored.head.copied == 42L,
            stored.head.attempts == 0,
            stored.head.failure.isEmpty,
            stored.head.state == RetirementState.Running,
            stored.head.notBefore == later(11),
          )
        },
        test("a batch is recorded only if the walk still stands where it was read from: a pass that lost its lease does not move the cursor back") {
          for
            _ <- cells(env, 1, 2, 3)
            _ <- env.retirements.create(retirement(1, 1, 2))
            first <- env.retirements.advanced(idOf(1), None, Some("t:AQID"), 40L, later(1), later(1))
            // another instance has taken the retirement over and gone on
            second <- env.retirements.advanced(idOf(1), Some("t:AQID"), Some("s:AQID"), 2L, later(2), later(2))
            // the first instance finishes its pass late, with what it read before: from the start
            stale <- env.retirements.advanced(idOf(1), None, Some("t:AQID"), 40L, later(3), later(3))
            staleFrom <- env.retirements.advanced(idOf(1), Some("t:AQID"), Some("s:AAAA"), 7L, later(4), later(4))
            stored <- env.retirements.all
            // a retirement that has not moved yet is advanced from no cursor, and only from it
            _ <- env.retirements.create(retirement(2, 3, 2))
            wrongStart <- env.retirements.advanced(idOf(2), Some("t:AQID"), Some("s:AQID"), 1L, later(5), later(5))
            fromStart <- env.retirements.advanced(idOf(2), None, Some("t:AQID"), 1L, later(5), later(5))
            second2 <- env.retirements.all
          yield assertTrue(
            first,
            second,
            !stale,
            !staleFrom,
            stored.head.cursor.contains("s:AQID"),
            stored.head.copied == 42L,
            stored.head.notBefore == later(2),
            !wrongStart,
            fromStart,
            second2.find(_.id == idOf(2)).exists(_.cursor.contains("t:AQID")),
          )
        },
        test(
          "a retirement is not recorded into a heir that is being retired, for a cell that is the heir of one, or for a cell that is not registered",
        ) {
          for
            _ <- cells(env, 1, 2, 3, 4)
            _ <- env.retirements.create(retirement(1, from = 1, heir = 2))
            heirRetiring <- env.retirements.create(retirement(2, from = 3, heir = 1))
            cellIsHeir <- env.retirements.create(retirement(3, from = 2, heir = 3))
            // two cells may have the same heir
            sameHeir <- env.retirements.create(retirement(4, from = 3, heir = 2))
            noCell <- env.retirements.create(retirement(5, from = 9, heir = 2))
            noHeir <- env.retirements.create(retirement(6, from = 4, heir = 9))
            all <- env.retirements.all
          yield assertTrue(
            heirRetiring == RetirementStart.HeirRetiring,
            cellIsHeir == RetirementStart.CellIsHeir,
            sameHeir == RetirementStart.Started,
            noCell == RetirementStart.Gone,
            noHeir == RetirementStart.Gone,
            all.map(_.id) == Vector(idOf(1), idOf(4)),
          )
        },
        test("a failed step records the count, the closed code, the state and when to try again; a retirement that is not there is not changed") {
          for
            _ <- cells(env, 1, 2, 3, 4)
            _ <- env.retirements.create(retirement(1, 1, 2))
            failed <- env.retirements.failed(idOf(1), 5, RetirementError.ExportFailed, RetirementState.Failed, later(1), later(21600), None)
            gone <- env.retirements.failed(idOf(9), 5, RetirementError.ExportFailed, RetirementState.Failed, later(1), later(21600), None)
            stored <- env.retirements.all
          yield assertTrue(
            failed,
            !gone,
            stored.head.attempts == 5,
            stored.head.failure.contains("export_failed"),
            stored.head.state == RetirementState.Failed,
            stored.head.notBefore == later(21600),
          )
        },
        test(
          "a failure is recorded only if the walk still stands where the failed pass read it: a duplicate's failure does not park a retirement another instance advances",
        ) {
          for
            _ <- cells(env, 1, 2)
            _ <- env.retirements.create(retirement(1, 1, 2))
            _ <- env.retirements.advanced(idOf(1), None, Some("t:AQID"), 5L, later(1), later(61))
            stale <- env.retirements.failed(idOf(1), 5, RetirementError.ExportFailed, RetirementState.Failed, later(2), later(21600), None)
            current <- env.retirements.failed(idOf(1), 1, RetirementError.ImportFailed, RetirementState.Running, later(3), later(10), Some("t:AQID"))
            stored <- env.retirements.all
          yield assertTrue(
            !stale,
            current,
            stored.head.attempts == 1,
            stored.head.state == RetirementState.Running,
            stored.head.notBefore == later(10),
          )
        },
        test("a pass that ends releases the retirement, so that it is due at once, only if the walk still stands where the pass left it") {
          for
            _ <- cells(env, 1, 2)
            _ <- env.retirements.create(retirement(1, 1, 2))
            _ <- env.retirements.advanced(idOf(1), None, Some("t:AQID"), 5L, later(1), later(61))
            wrong <- env.retirements.release(idOf(1), None, later(2))
            held <- env.retirements.all
            released <- env.retirements.release(idOf(1), Some("t:AQID"), later(3))
            after <- env.retirements.all
            gone <- env.retirements.release(idOf(9), None, later(3))
          yield assertTrue(!wrong, held.head.notBefore == later(61), released, after.head.notBefore == later(3), !gone)
        },
        test("the total is stored once it is known") {
          for
            _ <- cells(env, 1, 2, 3, 4)
            _ <- env.retirements.create(retirement(1, 1, 2))
            _ <- env.retirements.totalKnown(idOf(1), 123L, later(1))
            stored <- env.retirements.all
          yield assertTrue(stored.head.total.contains(123L))
        },
        test("a retirement is cancelled once, and the cell can be retired again after") {
          for
            _ <- cells(env, 1, 2, 3, 4)
            _ <- env.retirements.create(retirement(1, 1, 2))
            cancelled <- env.retirements.cancel(idOf(1))
            again <- env.retirements.cancel(idOf(1))
            created <- env.retirements.create(retirement(2, 1, 3))
          yield assertTrue(cancelled.map(_.cellId).contains(cellId(1)), again.isEmpty, created == RetirementStart.Started)
        },
      ),
      suite("deleting the cell and recording its heir")(
        test("the cell and its retirement are deleted, and the heir is recorded, in one transaction") {
          for
            _ <- cells(env, 1, 2)
            _ <- env.retirements.create(retirement(1, from = 1, heir = 2))
            result <- env.topology.retireCell(
              id = cellId(1),
              heir = Some(cellId(2)),
              retirement = Some(idOf(1)),
              lost = false,
              unplacedHere = false,
              now = later(3),
            )
            stored <- env.topology.getCells
            retired <- env.topology.getRetiredCells
            retirements <- env.retirements.all
          yield assertTrue(
            result == RetireResult.Retired,
            stored.map(_.id) == Vector(cellId(2)),
            retired.filter(_.cellId.startsWith("retire-spec-")) == Vector(RetiredCell(
              cellId = cellId(1),
              heir = Some(cellId(2)),
              retiredAt = later(3),
              releaseOrderedAt = None,
            )),
            retirements.isEmpty,
          )
        },
        test("when the heir is retired in turn, the rows that named it name its heir, so that the table has no chains") {
          for
            _ <- cells(env, 1, 2, 3)
            _ <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = true, unplacedHere = false, now = later(1))
            _ <-
              env.topology.retireCell(id = cellId(2), heir = Some(cellId(3)), retirement = None, lost = false, unplacedHere = false, now = later(2))
            retired <- env.topology.getRetiredCells
          yield assertTrue(
            retired.filter(_.cellId.startsWith("retire-spec-")).map(row => row.cellId -> row.heir).toMap ==
              Map(cellId(1) -> Some(cellId(3)), cellId(2) -> Some(cellId(3))),
          )
        },
        test("a cell deleted with no heir is recorded with no heir, so that its id is taken all the same, and one that is not there is not deleted") {
          for
            _ <- cells(env, 1)
            result <- env.topology.retireCell(id = cellId(1), heir = None, retirement = None, lost = false, unplacedHere = false, now = t0)
            retired <- env.topology.getRetiredCells
            missing <- env.topology.retireCell(id = cellId(1), heir = None, retirement = None, lost = false, unplacedHere = false, now = t0)
          yield assertTrue(
            result == RetireResult.Retired,
            retired.filter(_.cellId.startsWith("retire-spec-")) == Vector(RetiredCell(
              cellId = cellId(1),
              heir = None,
              retiredAt = t0,
              releaseOrderedAt = None,
            )),
            missing == RetireResult.NoSuchCell,
          )
        },
        test("when the cell that answered for a deleted one is deleted with no heir, the row names nobody: no row names a cell that is gone") {
          for
            _ <- cells(env, 1, 2)
            _ <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = true, unplacedHere = false, now = later(1))
            _ <- env.topology.retireCell(id = cellId(2), heir = None, retirement = None, lost = false, unplacedHere = false, now = later(2))
            retired <- env.topology.getRetiredCells
          yield assertTrue(
            retired.filter(_.cellId.startsWith("retire-spec-")).map(row => row.cellId -> row.heir).toMap ==
              Map(cellId(1) -> None, cellId(2) -> None),
          )
        },
        test("nothing is deleted when the retirement was cancelled, when the heir is not registered or is the cell itself") {
          for
            _ <- cells(env, 1, 2)
            _ <- env.retirements.create(retirement(1, from = 1, heir = 2))
            _ <- env.retirements.cancel(idOf(1))
            cancelled <- env.topology.retireCell(
              id = cellId(1),
              heir = Some(cellId(2)),
              retirement = Some(idOf(1)),
              lost = false,
              unplacedHere = false,
              now = t0,
            )
            noHeir <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(9)), retirement = None, lost = false, unplacedHere = false, now = t0)
            itself <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(1)), retirement = None, lost = false, unplacedHere = false, now = t0)
            stored <- env.topology.getCells
            retired <- env.topology.getRetiredCells
          yield assertTrue(
            cancelled == RetireResult.NoSuchRetirement,
            noHeir == RetireResult.HeirGone,
            itself == RetireResult.HeirGone,
            stored.size == 2,
            !retired.exists(_.cellId.startsWith("retire-spec-")),
          )
        },
        test("a retirement of another cell is not the retirement of this one: the cell is not deleted by it") {
          for
            _ <- cells(env, 1, 2, 3)
            _ <- env.retirements.create(retirement(1, from = 3, heir = 2))
            result <- env.topology.retireCell(
              id = cellId(1),
              heir = Some(cellId(2)),
              retirement = Some(idOf(1)),
              lost = false,
              unplacedHere = false,
              now = t0,
            )
            stored <- env.topology.getCells
          yield assertTrue(result == RetireResult.NoSuchRetirement, stored.size == 3)
        },
        test("a cell is not deleted while its heir is being retired, or while it is the heir of a retirement under way, lost or not") {
          for
            _ <- cells(env, 1, 2, 3)
            _ <- env.retirements.create(retirement(1, from = 2, heir = 3))
            // 1 to 2, while 2 is being retired to 3
            heirRetiring <-
              env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = false, unplacedHere = false, now = t0)
            // 3 is the heir of the retirement of 2
            isHeir <- env.topology.retireCell(id = cellId(3), heir = None, retirement = None, lost = false, unplacedHere = false, now = t0)
            lostIsHeir <- env.topology.retireCell(id = cellId(3), heir = None, retirement = None, lost = true, unplacedHere = false, now = t0)
            // the retirement under way is completed: 2 is deleted with its own retirement, which is not a retirement of its heir
            done <- env.topology.retireCell(
              id = cellId(2),
              heir = Some(cellId(3)),
              retirement = Some(idOf(1)),
              lost = false,
              unplacedHere = false,
              now = t0,
            )
            stored <- env.topology.getCells
            retired <- env.topology.getRetiredCells
          yield assertTrue(
            heirRetiring == RetireResult.HeirRetiring,
            isHeir == RetireResult.IsHeir,
            lostIsHeir == RetireResult.IsHeir,
            done == RetireResult.Retired,
            stored.map(_.id) == Vector(cellId(1), cellId(3)),
            retired.filter(_.cellId.startsWith("retire-spec-")).map(_.cellId) == Vector(cellId(2)),
          )
        },
        test("a user of no cell is held by the cell of the configured auth, and by no other") {
          val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000005"))
          for
            _ <- cells(env, 1, 2, 3)
            _ <- env.users.create(
              user = UserDirectoryRecord(user, None),
              identifiers = List(key.email(Email("unplaced-spec@example.com"))),
              event = OutboxEvent.UpsertUser(userId = user, version = idOf(5), email = None, phone = None, login = None),
              eventId = UUID.randomUUID(),
            )
            other <- env.topology.retireCell(id = cellId(2), heir = Some(cellId(3)), retirement = None, lost = false, unplacedHere = false, now = t0)
            held <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(3)), retirement = None, lost = false, unplacedHere = true, now = t0)
            lost <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(3)), retirement = None, lost = true, unplacedHere = true, now = t0)
          yield assertTrue(other == RetireResult.Retired, held == RetireResult.HoldsUsers, lost == RetireResult.Retired)
        },
        test(
          "the users a cell holds are one decision: its own users hold it whether or not it is the configured one, the unplaced ones only when it is",
        ) {
          val placed = UserId(UUID.fromString("00000000-0000-0000-0000-000000000006"))
          val unplaced = UserId(UUID.fromString("00000000-0000-0000-0000-000000000007"))
          def create(user: UserId, in: Option[CellId], email: String) =
            env.users.create(
              user = UserDirectoryRecord(user, in),
              identifiers = List(key.email(Email(email))),
              event = OutboxEvent.UpsertUser(userId = user, version = UUID.randomUUID(), email = None, phone = None, login = None),
              eventId = UUID.randomUUID(),
            )
          for
            _ <- cells(env, 1, 2, 3)
            _ <- create(placed, Some(cellId(1)), "held-placed-spec@example.com")
            _ <- create(unplaced, None, "held-unplaced-spec@example.com")
            ownAsOther <-
              env.topology.retireCell(id = cellId(1), heir = Some(cellId(3)), retirement = None, lost = false, unplacedHere = false, now = t0)
            ownAsConfigured <-
              env.topology.retireCell(id = cellId(1), heir = Some(cellId(3)), retirement = None, lost = false, unplacedHere = true, now = t0)
            // the user of no cell is placed in cell 3 by the placement; cell 2 has none of its own and the unplaced one is no longer there
            placedNow <- env.users.placeUnplaced(cellId(3), 10)
            emptyAsConfigured <-
              env.topology.retireCell(id = cellId(2), heir = Some(cellId(3)), retirement = None, lost = false, unplacedHere = true, now = t0)
          yield assertTrue(
            ownAsOther == RetireResult.HoldsUsers,
            ownAsConfigured == RetireResult.HoldsUsers,
            placedNow == 1,
            emptyAsConfigured == RetireResult.Retired,
          )
        },
        test("a cell that was opened again after the caller looked is not deleted, and one that is closed again is") {
          for
            _ <- cells(env, 1, 2)
            _ <- env.topology.updateCell(cell(1, CellState.Open))
            open <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = false, unplacedHere = false, now = t0)
            openLost <-
              env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = true, unplacedHere = false, now = t0)
            _ <- env.topology.updateCell(cell(1, CellState.Closed))
            closed <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = false, unplacedHere = false, now = t0)
          yield assertTrue(open == RetireResult.NotClosed, openLost == RetireResult.NotClosed, closed == RetireResult.Retired)
        },
        test("a cell that has a retirement is not given a state but closed, and one that has none is") {
          for
            _ <- cells(env, 1, 2)
            _ <- env.retirements.create(retirement(1, from = 1, heir = 2))
            refused <- env.topology.updateCell(cell(1, CellState.Open))
            stillClosed <- env.topology.updateCell(cell(1, CellState.Closed))
            free <- env.topology.updateCell(cell(2, CellState.Open))
            stored <- env.topology.getCells
          yield assertTrue(
            refused == CellUpdate.Retiring,
            stillClosed == CellUpdate.Updated,
            free == CellUpdate.Updated,
            stored.map(c => (c.id, c.state)) == Vector((cellId(1), CellState.Closed), (cellId(2), CellState.Open)),
          )
        },
        test("a cell the directory places users in, or that is part of an unfinished move, is not deleted, unless it is lost") {
          val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
          for
            _ <- cells(env, 1, 2, 3)
            _ <- env.users.create(
              user = UserDirectoryRecord(user, Some(cellId(1))),
              identifiers = List(key.email(Email("retire-spec@example.com"))),
              event = OutboxEvent.UpsertUser(userId = user, version = idOf(1), email = None, phone = None, login = None),
              eventId = UUID.randomUUID(),
            )
            holds <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = false, unplacedHere = false, now = t0)
            lost <- env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = true, unplacedHere = false, now = t0)
            _ <- env.moves.start(moveOf(UserId(UUID.fromString("00000000-0000-0000-0000-000000000002")), cellId(2), cellId(3)))
            // the cell 2 is the source of an unfinished move
            moving <- env.topology.retireCell(id = cellId(2), heir = None, retirement = None, lost = false, unplacedHere = false, now = t0)
            stored <- env.topology.getCells
          yield assertTrue(
            holds == RetireResult.HoldsUsers,
            lost == RetireResult.Retired,
            moving == RetireResult.MoveInProgress,
            stored.map(_.id) == Vector(cellId(2), cellId(3)),
          )
        },
        test("the retired cells are listed, and the cell that is gone can be registered by the storage: refusing it is the service's rule") {
          for
            _ <- cells(env, 1, 2)
            _ <-
              env.topology.retireCell(id = cellId(1), heir = Some(cellId(2)), retirement = None, lost = false, unplacedHere = false, now = later(7))
            retired <- env.topology.getRetiredCells
          yield assertTrue(retired.exists(row => row.cellId == cellId(1) && row.heir == Some(cellId(2)) && row.retiredAt == later(7)))
        },
      ),
    )

object CellRetirementRepositorySpec:
  case class Env(retirements: CellRetirementRepository, topology: TopologyRepository, users: UserRepository, moves: UserMoveRepository)
