package versola.central.configuration.topology

import versola.central.TestCentralConfig
import versola.util.UnitSpecBase
import zio.*
import zio.test.*

object CellRegistrySpec extends UnitSpecBase:

  def spec = suite("CellRegistry")(
    test("a cell that was removed stops being returned when the notification is applied, with no refresh tick") {
      val kz1 = TestCentralConfig.cellRecord("kz-1")
      val kz2 = TestCentralConfig.cellRecord("kz-2")
      val repository = stub[TopologyRepository]
      ZIO.scoped:
        for
          _ <- repository.getCells.returnsZIOOnCall:
            case 1 => ZIO.succeed(Vector(kz1, kz2))
            case _ => ZIO.succeed(Vector(kz1))
          registry <- CellRegistry.live.build.provideSome[Scope](
            ZLayer.succeed[TopologyRepository](repository),
            ZLayer.succeed(TestCentralConfig.config),
          ).map(_.get[CellRegistry])
          before <- registry.all
          _ <- registry.sync()
          after <- registry.all
        yield assertTrue(before.map(_.id) == Vector(kz1.id, kz2.id), after.map(_.id) == Vector(kz1.id))
    },
  )
