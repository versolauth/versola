package versola.antifraud

import zio.Task

import java.time.Instant

/** The row of `af_settings` as stored: the [[Tuning]] and the `version` of the row, which is the version of central's
  * settings it was copied at. */
case class StoredTuning(tuning: Tuning, version: Long)

/** This cell's copy of the settings (`af_settings`), which are central's. Every method runs under a statement timeout. */
trait AntifraudSettingsRepository:
  /** Makes the copy what central has: the row is replaced by `tuning` at `version`, central's, or removed where central
    * has none (`None`, which is everything off at version 0). The signal that makes the instances read it again
    * (`af_settings_version`) moves in the same transaction.
    *
    * `seen` is the version of the copy (0 for none) the caller looked at when it decided to replace it, `None` for a copy it could not read.
    * It is compared under a lock with the copy as it is now, and nothing is written (false) when another instance has changed the copy since: an instance
    * that read an older state of central must not overwrite a newer copy another instance wrote meanwhile. A copy that is ahead of central
    * when the caller looked (central restored from a backup) is replaced all the same, which is why this is not a comparison of the
    * versions. True when it wrote. */
  def replace(tuning: Option[Tuning], version: Long, at: Instant, seen: Option[Long]): Task[Boolean]

  def find: Task[Option[StoredTuning]]

  /** A number that changes (0 before the first change) with every change made through this repository: what tells an
    * instance that it has to read the row again. */
  def version: Task[Long]
