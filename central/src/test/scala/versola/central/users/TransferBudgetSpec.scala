package versola.central.users

import versola.central.users.AuthClient.DepartureExport
import zio.*
import zio.test.*

import java.time.Instant

/** What an instance of central holds of users' exports while it delivers them. */
object TransferBudgetSpec extends ZIOSpecDefault:

  private val one = TransferBudget.MaxExportBytes.toInt
  private def exportOf(chars: Int) = DepartureExport(envelope = "e" * chars, digest = "d", liveAt = Instant.EPOCH)

  /** `count` transfers of exports of `chars`, whose deliveries wait for `gate`: how many were read and how many are being delivered. */
  private def started(budget: TransferBudget, count: Int, chars: Int, gate: Promise[Nothing, Unit]) =
    for
      read <- Ref.make(0)
      delivering <- Ref.make(0)
      fibers <- ZIO.foreach(1 to count): _ =>
        budget.transfer(read.update(_ + 1).as(exportOf(chars)))(_ => delivering.update(_ + 1) *> gate.await).fork
    yield (read, delivering, fibers)

  /** The fibers run on the live clock's executor: the counts are read once they have had the time to get as far as they can. */
  private val settled = Live.live(ZIO.sleep(300.millis))

  def spec = suite("TransferBudget")(
    test("exports of the largest size are delivered as many at a time as the budget holds, and no more are read than as many again") {
      for
        budget <- TransferBudget.make(UserMoveSettings(transferMemoryBytes = 2L * one))
        gate <- Promise.make[Nothing, Unit]
        (read, delivering, fibers) <- started(budget, count = 7, chars = one, gate = gate)
        _ <- settled
        readWhileHeld <- read.get
        deliveringWhileHeld <- delivering.get
        _ <- gate.succeed(())
        _ <- ZIO.foreachDiscard(fibers)(_.join)
        readInTheEnd <- read.get
      yield assertTrue(
        deliveringWhileHeld == 2,
        // two more were read and wait for their bytes: twice the budget in all, and the rest are not read yet
        readWhileHeld == 4,
        readInTheEnd == 7,
      )
    },
    test("exports of ordinary users do not wait for one another: the budget is of bytes, not of moves") {
      for
        budget <- TransferBudget.make(UserMoveSettings(transferMemoryBytes = 1L * one))
        gate <- Promise.make[Nothing, Unit]
        (_, delivering, fibers) <- started(budget, count = 200, chars = 4096, gate = gate)
        _ <- settled
        deliveringWhileHeld <- delivering.get
        _ <- gate.succeed(())
        _ <- ZIO.foreachDiscard(fibers)(_.join)
      yield assertTrue(deliveringWhileHeld == 200)
    },
    test("an export larger than the whole budget is delivered alone, not never") {
      for
        budget <- TransferBudget.make(UserMoveSettings(transferMemoryBytes = 1L * one))
        result <- budget.transfer(ZIO.succeed(exportOf(one + 10)))(exported => ZIO.succeed(exported.envelope.length))
      yield assertTrue(result == one + 10)
    },
    test("a read or a delivery that fails, or is interrupted, gives back what it held") {
      for
        budget <- TransferBudget.make(UserMoveSettings(transferMemoryBytes = 1L * one))
        failedRead <- budget.transfer(ZIO.fail("export_failed"))(_ => ZIO.unit).either
        failedDelivery <- budget.transfer(ZIO.succeed(exportOf(one)))(_ => ZIO.fail("arrive_failed")).either
        stuck <- budget.transfer(ZIO.succeed(exportOf(one)))(_ => ZIO.never).fork
        _ <- settled
        _ <- stuck.interrupt
        // the whole budget again: it is there only if each of the three gave its own back
        after <- Live.live(budget.transfer(ZIO.succeed(exportOf(one)))(_ => ZIO.succeed("delivered")).timeout(5.seconds))
      yield assertTrue(failedRead == Left("export_failed"), failedDelivery == Left("arrive_failed"), after.contains("delivered"))
    },
  )
