package versola.central.users

import versola.central.CentralConfig
import zio.{Duration, ZLayer}

/** How moves of users between cells are driven (versolauth/versola#1051). The optional block `user-moves` of central's configuration
  * (`CentralConfig.userMoves`): every key is optional and has the value below as its default.
  *
  * @param maxAttempts consecutive failures of one step before the flip after which the move is abandoned
  * @param maxRedeliveries how many times, before the flip, the rows are delivered to the target again because the source changed
  *   them since the last delivery, before the move is abandoned as `source_changed`
  * @param parallel how many moves of one draining cell are unfinished at a time
  * @param retryAfter how long after a move failed the drain of the cell tries the same user again
  * @param pollInterval how often the processor and the drain look for work
  * @param batchSize how many moves one pass of the processor takes
  * @param lease how long a move belongs to the instance that took it, before another may
  * @param maxBackoff the longest wait between two attempts of a step
  * @param parkedFor the wait between two attempts of a step after the flip that the cell refuses for good (the target has no arrival
  *   to keep) once `maxAttempts` of them are spent: long, so that it is not hammered, and not never, so that a repaired cell completes it; also the wait of a retirement of a cell
  *   that failed `maxAttempts` batches in a row
  * @param formerCellsEvery how often the records of the cells users left are pruned (they are kept for the audit retention, see [[versola.central.audit.AuditSources.Retention]])
  * @param formerCellsBatch how many such records one delete removes; a pass repeats it while a batch is full, at most [[UserMoveSettings.MaxPruneBatches]] times
  * @param tombstoneBatch how many tombstones one batch of a retirement copies to the heir (1 to 1000: a cell refuses a batch of more, and the retirement then fails as `export_failed`)
  * @param cellStatusTtl how long what the topology answer says of a cell that costs a count, a read and a call to the cell (its users, what it reports
  *   of its departures, the audit history of the users that left it) is kept before it is worked out again; a deletion of a cell never reads it from here
  */
case class UserMoveSettings(
    maxAttempts: Int = 5,
    maxRedeliveries: Int = 3,
    parallel: Int = 4,
    retryAfter: Duration = Duration.fromSeconds(600),
    pollInterval: Duration = Duration.fromSeconds(1),
    batchSize: Int = 16,
    lease: Duration = Duration.fromSeconds(60),
    maxBackoff: Duration = Duration.fromSeconds(300),
    parkedFor: Duration = Duration.fromSeconds(21600),
    tombstoneBatch: Int = 500,
    formerCellsEvery: Duration = Duration.fromSeconds(600),
    formerCellsBatch: Int = 500,
    cellStatusTtl: Duration = Duration.fromSeconds(15),
)

object UserMoveSettings:
  /** The batches one pruning pass of the records of former cells deletes at most, so that a long backlog is worked off over several passes
    * and a pass never holds the instance. */
  val MaxPruneBatches = 20

  val live: ZLayer[CentralConfig, Nothing, UserMoveSettings] = ZLayer.fromFunction((config: CentralConfig) => config.userMoves)
