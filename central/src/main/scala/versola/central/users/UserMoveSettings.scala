package versola.central.users

import versola.central.CentralConfig
import zio.{Duration, ZLayer}

import java.time.Instant

/** How moves of users between cells are driven (versolauth/versola#1051). The optional block `user-moves` of central's configuration
  * (`CentralConfig.userMoves`): every key is optional and has the value below as its default.
  *
  * @param maxAttempts consecutive failures of one step before the flip after which the move is abandoned
  * @param arrivalTimeouts consecutive arrivals the target cell did not answer in time after which the move is abandoned, without waiting for
  *   `maxAttempts`: the user is locked in the source while the move waits, and a cell that is silent is not sent further users until it answers
  * @param maxRedeliveries how many times, before the flip, the rows are delivered to the target again because the source changed
  *   them since the last delivery, before the move is abandoned as `source_changed`
  * @param parallel how many moves of one draining cell (or of one rebalance) are unfinished at a time, across all instances of central: one move needs about a
  *   second of a heavy user's calls and a few hundredths of that for a light one, and a freed slot is filled at once, so a drain of a cell moves about `parallel`
  *   users per move time. Each unit costs the source cell one connection and about 45 statements per move, the target about 22 and central about 21
  *   ([[UserMoveSettings.MaxParallel]] is the most it may be set to)
  * @param retryAfter how long after a move failed the drain of the cell tries the same user again
  * @param pollInterval how often the processor and the drain look for work that no signal woke them for: another instance's moves, a backoff or a lease that
  *   ran out, a cell or a rebalance that began. A move that starts or ends on the instance is taken up at once, not at the next poll
  * @param batchSize how many moves this instance drives at once, whichever cell they leave: at least `parallel`, and as many as the cells that are emptied
  *   at the same time need together
  * @param lease how long a move belongs to the instance that took it, before another may. While a step of the move runs the instance renews it every
  *   [[leaseRenewal]], so it does not have to outlast the step: it is how long the user of a move waits when the instance that drove it is gone (killed, or
  *   cut off from the database) before another takes the move. It must be longer than `2 x leaseRenewal` ([[UserMoveSettings.problem]]), so that one
  *   renewal that is late or lost does not hand a running step to a second instance
  * @param leaseRenewal how often the instance that drives a move renews its lease while a step runs
  * @param maxBackoff the longest wait between two attempts of a step
  * @param parkedFor the wait between two attempts of a step after the flip that the cell refuses for good (the target has no arrival
  *   to keep) once `maxAttempts` of them are spent: long, so that it is not hammered, and not never, so that a repaired cell completes it; also the wait of a retirement of a cell
  *   that failed `maxAttempts` batches in a row
  * @param formerCellsEvery how often the records of the cells users left are pruned (they are kept for the audit retention, see [[versola.central.audit.AuditSources.Retention]])
  * @param formerCellsBatch how many such records one delete removes; a pass repeats it while a batch is full, at most [[UserMoveSettings.MaxPruneBatches]] times
  * @param tombstoneBatch how many tombstones one batch of a retirement copies to the heir (1 to 1000: a cell refuses a batch of more, and the retirement then fails as `export_failed`)
  * @param cellStatusTtl how long what the topology answer says of a cell that costs a count, a read and a call to the cell (its users, what it reports
  *   of its departures, the audit history of the users that left it) is kept before it is worked out again; a deletion of a cell never reads it from here
  * @param callTimeout how long one call of central to a cell that moves little (the departure, the keep, the completion, the cancel, the discard, the
  *   fingerprints, the summary of the departures) may take before it is given up as `cell_timeout`
  * @param transferTimeout the same for a call that carries the user's rows or a batch of tombstones (the export, the arrival, the export and the import
  *   of the tombstones): an arrival is up to 3 MiB (the limit of `auth`), which a slow link needs longer for than a call of a few bytes. The default
  *   is below the 50 s after which the HTTP client closes a connection that carries nothing, so a cell that takes the request and stays silent is
  *   given up at this time; a longer value helps a link that is slow but moving, and a silent cell is then given up at those 50 s
  * @param transferMemoryBytes how many bytes of users' exports this instance holds at a time while it delivers them ([[TransferBudget]]): the moves of
  *   users whose exports would go over it wait for the ones in flight. A user's export is a few kilobytes as a rule and up to 3 MiB for one with
  *   thousands of tokens and sessions, and one that is being read is not yet counted, so the instance holds up to twice this. The heap is sized
  *   for it: an export in flight is in memory about three times (as it was read, as the request that carries it, and in the client's buffer).
  *   At most `transferMemoryBytes / 3 MiB` exports are read from the source cells at a time (10 at the default 32 MiB), so a `parallel` above that number
  *   does not raise the number of concurrent source reads
  */
case class UserMoveSettings(
    maxAttempts: Int = 5,
    arrivalTimeouts: Int = 2,
    maxRedeliveries: Int = 3,
    parallel: Int = 12,
    retryAfter: Duration = Duration.fromSeconds(600),
    pollInterval: Duration = Duration.fromSeconds(1),
    batchSize: Int = 64,
    lease: Duration = Duration.fromSeconds(30),
    leaseRenewal: Duration = Duration.fromSeconds(10),
    maxBackoff: Duration = Duration.fromSeconds(300),
    parkedFor: Duration = Duration.fromSeconds(21600),
    tombstoneBatch: Int = 500,
    formerCellsEvery: Duration = Duration.fromSeconds(600),
    formerCellsBatch: Int = 500,
    cellStatusTtl: Duration = Duration.fromSeconds(15),
    callTimeout: Duration = Duration.fromSeconds(10),
    transferTimeout: Duration = Duration.fromSeconds(45),
    transferMemoryBytes: Long = 32L * 1024 * 1024,
):
  /** A move parked at `flipped`: the target keeps saying it has no arrival to keep (`keep_failed`), `maxAttempts` times, and the processor tries again only
    * every [[parkedFor]] ([[UserMoveProcessor]]). The same move shows in `GET /users/moves` and in `central_user_moves{phase="flipped"}`, and is what
    * `POST /users/moves/resolve` is for. */
  /** How long a retirement of a cell belongs to the instance that took it. Nothing renews it while a batch is copied, so it outlasts the longest batch:
    * an export and an import of tombstones, and what the database takes. No user waits for it. */
  def retirementLease: Duration = transferTimeout.multipliedBy(2).plus(callTimeout).plus(Duration.fromSeconds(50))

  def parked(move: UserMove): Boolean =
    move.phase == MovePhase.Flipped && move.error.contains(MoveError.KeepFailed) && move.attempts >= maxAttempts

object UserMoveSettings:
  /** The most `parallel` may be: past it the source cell's connections, the target's envelope openings (`cell-envelope.max-concurrent-openings` of `auth`,
    * 8 at a time on each instance) and the statements a drain adds to a cell that is also serving people are the limit, and a configuration that asks for
    * more is refused at start, not found out in a drain. */
  val MaxParallel = 32

  /** How far back the observed rate of a drain looks, and how many departures it reads at most (a drain at the ceiling moves a few thousand users a minute). */
  val RateWindow: Duration = Duration.fromSeconds(300)
  val RateCap = 100000

  /** The shortest time a rate is worked out over, so that the first user to leave is not a rate of thousands a minute. */
  val RateMinSpan: Duration = Duration.fromSeconds(30)

  /** With no user leaving for this long the cell is not moving users now, and an estimate from the earlier rate would promise what is not happening. */
  val RateStale: Duration = Duration.fromSeconds(120)

  /** Users that left a cell per minute over the last [[RateWindow]] (or since the first of them left, when that is less, and at least [[RateMinSpan]]);
    * `None` when nobody left in the window or nobody has for [[RateStale]]: the rate is unknown, and nothing is estimated from it. */
  def movedPerMinute(window: Option[DepartureWindow], now: Instant): Option[Double] =
    window.filter(counted => Duration.fromInterval(counted.lastLeftAt, now).compareTo(RateStale) <= 0).map: counted =>
      val span = Duration.fromInterval(counted.firstLeftAt, now)
      val seconds = math.max(span.toMillis, RateMinSpan.toMillis) / 1000.0
      counted.users * 60.0 / seconds

  /** Why the settings cannot be used, if they cannot, in the key names of the configuration. */
  def problem(settings: UserMoveSettings): Option[String] =
    if settings.parallel < 1 || settings.parallel > MaxParallel then Some(s"user-moves.parallel must be from 1 to $MaxParallel")
    else if settings.batchSize < settings.parallel then Some("user-moves.batch-size must be at least user-moves.parallel")
    else if settings.pollInterval.compareTo(Duration.Zero) <= 0 then Some("user-moves.poll-interval must be positive")
    else if settings.maxAttempts < 1 then Some("user-moves.max-attempts must be at least 1")
    else if settings.arrivalTimeouts < 1 then Some("user-moves.arrival-timeouts must be at least 1")
    else if settings.callTimeout.compareTo(Duration.Zero) <= 0 || settings.transferTimeout.compareTo(Duration.Zero) <= 0 then
      Some("user-moves.call-timeout and user-moves.transfer-timeout must be positive")
    else if settings.transferMemoryBytes < TransferBudget.MaxExportBytes then
      Some(s"user-moves.transfer-memory-bytes must be at least ${TransferBudget.MaxExportBytes} (one export)")
    else if settings.leaseRenewal.compareTo(Duration.Zero) <= 0 then Some("user-moves.lease-renewal must be positive")
    else if settings.lease.compareTo(settings.leaseRenewal.multipliedBy(2)) <= 0 then
      Some("user-moves.lease must be longer than twice user-moves.lease-renewal")
    else None

  /** The batches one pruning pass of the records of former cells deletes at most, so that a long backlog is worked off over several passes
    * and a pass never holds the instance. */
  val MaxPruneBatches = 20

  val live: ZLayer[CentralConfig, Nothing, UserMoveSettings] = ZLayer.fromFunction((config: CentralConfig) => config.userMoves)
