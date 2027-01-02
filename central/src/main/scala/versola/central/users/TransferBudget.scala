package versola.central.users

import versola.central.users.AuthClient.DepartureExport
import zio.{Exit, Semaphore, UIO, ZIO}

/** How much of users' rows this instance holds in memory at a time while it moves them.
  *
  * An export is held from the source's answer until the target has taken it, and a target that does not answer holds it for the whole
  * `user-moves.transfer-timeout`. A user's export is a few kilobytes as a rule and up to [[TransferBudget.MaxExportBytes]] for one with
  * thousands of tokens and sessions, so the number of moves in flight says nothing of the memory they take: this does.
  *
  * Two bounds, since the size of an export is known only once it is read. `reading` is how many exports are being read at a time, each of
  * them at most `MaxExportBytes`; `held` is the bytes of the exports that were read and are being delivered. An export waits for its bytes
  * of `held` with its place in `reading` still taken, so what is read and waiting is bounded too: at most twice the budget is held in all.
  *
  * So at most `transfer memory / 3 MiB` exports are read from the source cells at a time (10 at the defaults): a `parallel` above that number does not
  * raise the number of concurrent source reads.
  */
final class TransferBudget private (reading: Semaphore, held: Semaphore, bytes: Long):

  /** `read` and then `deliver` what it answered, inside the budget. */
  def transfer[R, E, A](read: ZIO[R, E, DepartureExport])(deliver: DepartureExport => ZIO[R, E, A]): ZIO[R, E, A] =
    ZIO.scopedWith: scope =>
      for
        place <- scope.fork
        _ <- place.extend(reading.withPermitScoped)
        exported <- read
        // an export larger than the whole budget goes alone and not never
        _ <- scope.extend(held.withPermitsScoped(math.min(math.max(exported.envelope.length.toLong, 1L), bytes)))
        _ <- place.close(Exit.unit)
        result <- deliver(exported)
      yield result

object TransferBudget:
  /** The most an export weighs: what `auth` takes as an arrival (a document of 1 MiB as base64, sealed, with room for the rest). */
  val MaxExportBytes: Long = 3L * 1024 * 1024

  def make(settings: UserMoveSettings): UIO[TransferBudget] =
    val bytes = settings.transferMemoryBytes
    for
      reading <- Semaphore.make(math.max(1L, bytes / MaxExportBytes))
      held <- Semaphore.make(bytes)
    yield TransferBudget(reading, held, bytes)
