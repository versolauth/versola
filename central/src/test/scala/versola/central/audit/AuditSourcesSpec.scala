package versola.central.audit

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.topology.CellId
import versola.central.users.{FormerCell, UserDirectoryRecord, UserId, UserMoveRepository, UserRepository}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

object AuditSourcesSpec extends ZIOSpecDefault, ZIOStubs:
  private val userId = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val retentionFrom = Instant.parse("2026-11-04T00:00:00Z")
  private def left(hours: Long) = retentionFrom.plusSeconds(hours * 3600)
  private val kz1 = CellId("kz-1")
  private val kz2 = CellId("kz-2")
  private val kz3 = CellId("kz-3")

  private class Env(departures: Vector[FormerCell], placed: Option[CellId], configured: Option[CellId] = None):
    val users = stub[UserRepository]
    val moves = stub[UserMoveRepository]
    val sources = AuditSources.Impl(users, moves, configured)
    val install: UIO[Unit] =
      users.find.succeedsWith(placed.map(cell => UserDirectoryRecord(userId, Some(cell)))) *> moves.formerCells.succeedsWith(departures)

  def spec = suite("AuditSources")(
    test("a user that left no cell has the cell that holds them and nothing else, and only the departures inside the retention are asked for") {
      val env = Env(Vector.empty, Some(kz2))
      for
        _ <- env.install
        cells <- env.sources.of(userId, retentionFrom)
      yield assertTrue(
        cells == AuditSources.Cells(current = Some(kz2), former = Vector.empty, omitted = false),
        env.moves.formerCells.calls.map(call => (call._1, call._2)) == List((userId, retentionFrom)),
      )
    },
    test("the cells a user left come newest departure first, each once, as of the latest departure") {
      val env = Env(Vector(FormerCell(kz1, left(30)), FormerCell(kz3, left(20)), FormerCell(kz1, left(10))), Some(kz2))
      for
        _ <- env.install
        cells <- env.sources.of(userId, retentionFrom)
      yield assertTrue(cells.former == Vector(FormerCell(kz1, left(30)), FormerCell(kz3, left(20))), !cells.omitted)
    },
    test("a cell the user went back to is the current one and not a former one: it holds all they did there") {
      val env = Env(Vector(FormerCell(kz2, left(30)), FormerCell(kz1, left(10))), Some(kz2))
      for
        _ <- env.install
        cells <- env.sources.of(userId, retentionFrom)
      yield assertTrue(cells.current.contains(kz2), cells.former == Vector(FormerCell(kz1, left(10))))
    },
    test("a user the directory does not have, or one of no cell, is the configured auth's, which names itself when it has a cell id") {
      val named = Env(Vector(FormerCell(kz1, left(10))), placed = None, configured = Some(kz2))
      val unnamed = Env(Vector.empty, placed = None)
      for
        _ <- named.install
        _ <- unnamed.install
        withName <- named.sources.of(userId, retentionFrom)
        without <- unnamed.sources.of(userId, retentionFrom)
      yield assertTrue(withName.current.contains(kz2), withName.former.map(_.cell) == Vector(kz1), without.current.isEmpty)
    },
    test("a user moved more often than a report reads has the oldest cells left out, and the report says so") {
      val many = (1 to AuditSources.MaxFormerCells + 2).toVector.map(n => FormerCell(CellId(s"old-$n"), left(100L - n)))
      val env = Env(many, Some(kz2))
      for
        _ <- env.install
        cells <- env.sources.of(userId, retentionFrom)
      yield assertTrue(
        cells.former == many.take(AuditSources.MaxFormerCells),
        cells.omitted,
      )
    },
    test("exactly as many cells as a report reads are not a reason to say cells are left out") {
      val exact = (1 to AuditSources.MaxFormerCells).toVector.map(n => FormerCell(CellId(s"old-$n"), left(100L - n)))
      val env = Env(exact, Some(kz2))
      for
        _ <- env.install
        cells <- env.sources.of(userId, retentionFrom)
      yield assertTrue(cells.former == exact, !cells.omitted)
    },
  )
