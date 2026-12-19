package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.topology.{CellId, TopologyRepository}
import zio.{Duration, Fiber, Ref, Schedule, Scope, Task, UIO, URIO, ZIO, ZLayer, durationInt}

/** Background service that gives the users that have no cell the cell of the configured `auth` (`auth.cell-id`), once that cell is registered.
  *
  * A user created while the installation had one `auth` that named no cell has no cell in the directory (`cell_id` is null) and is delivered to the
  * configured `auth`. When the operator gives that `auth` a cell id and registers the cell, those users are the cell's: every answer of central about where
  * a user is already says so ([[UserPlacement]]), and this writes it into the rows, so that a move, a drain and the counts, which look at the rows, find
  * them there. Every [[DirectoryPlacementProcessor.Every]], on every instance, in batches of [[DirectoryPlacementProcessor.Batch]] rows until a batch
  * is not full, each batch its own transaction (a row another transaction holds is left for the next pass); nothing is done with no `auth.cell-id`, or
  * while that cell is not registered. The statement reads a partial index of the rows with no cell, so a pass with none to place is one index probe.
  * Repeating it changes nothing.
  */
trait DirectoryPlacementProcessor:
  def start(): URIO[Scope, Unit]
  def stop(): UIO[Unit]

  /** One pass. @return how many users were given the cell */
  def place: Task[Long]

object DirectoryPlacementProcessor:
  val Every: Duration = 10.seconds
  val Batch = 5000

  val live: ZLayer[UserRepository & TopologyRepository & CentralConfig & Scope, Nothing, DirectoryPlacementProcessor] =
    ZLayer:
      ZIO.acquireRelease(
        acquire =
          for
            users <- ZIO.service[UserRepository]
            topology <- ZIO.service[TopologyRepository]
            config <- ZIO.service[CentralConfig]
            fiberRef <- Ref.make(Option.empty[Fiber.Runtime[Nothing, Unit]])
            processor: DirectoryPlacementProcessor =
              Live(users = users, topology = topology, configuredCell = config.auth.cellId, fiberRef = fiberRef)
          yield processor,
      )(_.stop())
        // Outside `acquire` on purpose, as for the other processors: acquire is uninterruptible and so would be the fiber.
        .tap(_.start())

  private[users] class Live(
      users: UserRepository,
      topology: TopologyRepository,
      configuredCell: Option[CellId],
      fiberRef: Ref[Option[Fiber.Runtime[Nothing, Unit]]],
  ) extends DirectoryPlacementProcessor:

    override def start(): URIO[Scope, Unit] =
      // a failure is logged and the next pass tries again; it is not an outcome of a request
      place.unit.catchAllCause(cause => ZIO.logWarningCause("the users of no cell could not be given the cell of the configured auth", cause))
        .repeat(Schedule.spaced(Every)).unit.forkScoped.flatMap(fiber => fiberRef.set(Some(fiber)))

    override def stop(): UIO[Unit] =
      fiberRef.get.flatMap(fiber => ZIO.foreachDiscard(fiber)(_.interrupt))

    override def place: Task[Long] =
      configuredCell match
        case None => ZIO.succeed(0L)
        case Some(cell) =>
          topology.getCells.flatMap: cells =>
            if cells.exists(_.id == cell) then batches(cell, 0L) else ZIO.succeed(0L)

    private def batches(cell: CellId, placed: Long): Task[Long] =
      users.placeUnplaced(cell, Batch).flatMap: count =>
        if count >= Batch then batches(cell, placed + count) else ZIO.succeed(placed + count)
