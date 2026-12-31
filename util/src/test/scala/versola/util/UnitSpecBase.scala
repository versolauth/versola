package versola.util

import org.scalamock.stubs.ZIOStubs
import zio.test.{TestAspect, TestAspectAtLeastR, TestEnvironment, ZIOSpec}
import zio.{Chunk, ZLayer, durationInt}

abstract class UnitSpecBase extends ZIOSpec[Any], ZIOStubs:
  val bootstrap = ZLayer.empty

  /** A test that never ends fails by its name after ten minutes of the machine's clock. Without it one fiber that waits for a test clock nobody moves
    * holds the whole run until the job's own limit, and the log of that run names no test: a module's results are printed when it is done. No
    * test here takes minutes, so the limit is not one a slow machine meets. */
  override def aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] =
    super.aspects :+ TestAspect.timeout(10.minutes)
