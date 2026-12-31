package versola.central.configuration.topology

import versola.central.TestCentralConfig
import versola.util.{Secret, UnitSpecBase}
import zio.*
import zio.json.ast.Json
import zio.test.*

import java.time.Instant

object CellRegistrySpec extends UnitSpecBase:

  def spec = suite("CellRegistry")(
    test("a cell that was removed stops being returned when the notification is applied, with no refresh tick") {
      val kz1 = TestCentralConfig.cellRecord("kz-1")
      val kz2 = TestCentralConfig.cellRecord("kz-2")
      val repository = stub[TopologyRepository]
      ZIO.scoped:
        for
          _ <- repository.getHandoffKeys.succeedsWith(Vector.empty)
          _ <- repository.getTopology.returnsZIOOnCall:
            case 1 => ZIO.succeed(TestCentralConfig.topologyOf(Vector(kz1, kz2)))
            case _ => ZIO.succeed(TestCentralConfig.topologyOf(Vector(kz1)))
          registry <- CellRegistry.live.build.provideSome[Scope](
            ZLayer.succeed[TopologyRepository](repository),
            ZLayer.succeed(TestCentralConfig.config),
          ).map(_.get[CellRegistry])
          before <- registry.all
          _ <- registry.sync()
          after <- registry.all
        yield assertTrue(before.map(_.id) == Vector(kz1.id, kz2.id), after.map(_.id) == Vector(kz1.id))
    },
    test("a cell's handoff key is held with the cell and replaced with it, so a sync reads no database") {
      val kz1 = TestCentralConfig.cellRecord("kz-1")
      val kz2 = TestCentralConfig.cellRecord("kz-2")
      def keyOf(cell: CellRecord) = CellHandoffKey(
        cellId = cell.id,
        keyId = s"key-of-${cell.id}",
        publicKey = Json.Obj("kid" -> Json.Str(s"key-of-${cell.id}")),
        privateKey = Secret("sealed".getBytes),
        signFrom = Instant.parse("2026-12-02T10:00:00Z"),
        createdAt = Instant.parse("2026-12-02T10:00:00Z"),
      )
      val repository = stub[TopologyRepository]
      ZIO.scoped:
        for
          _ <- repository.getTopology.returnsZIOOnCall:
            case 1 => ZIO.succeed(TestCentralConfig.topologyOf(Vector(kz1)))
            case _ => ZIO.succeed(TestCentralConfig.topologyOf(Vector(kz1, kz2)))
          _ <- repository.getHandoffKeys.returnsZIOOnCall:
            case 1 => ZIO.succeed(Vector(keyOf(kz1)))
            case _ => ZIO.succeed(Vector(keyOf(kz1), keyOf(kz2)))
          registry <- CellRegistry.live.build.provideSome[Scope](
            ZLayer.succeed[TopologyRepository](repository),
            ZLayer.succeed(TestCentralConfig.config),
          ).map(_.get[CellRegistry])
          before <- registry.handoffKeys
          _ <- registry.sync()
          after <- registry.handoffKeys
          reads = (repository.getTopology.calls.size, repository.getHandoffKeys.calls.size)
          _ <- registry.all *> registry.handoffKeys
        yield assertTrue(
          before.keySet == Set(kz1.id),
          after.keySet == Set(kz1.id, kz2.id),
          after(kz2.id).map(_.keyId) == Vector("key-of-kz-2"),
          // reading the registry does not read the repository again
          repository.getTopology.calls.size == reads._1,
          repository.getHandoffKeys.calls.size == reads._2,
        )
    },
  )
