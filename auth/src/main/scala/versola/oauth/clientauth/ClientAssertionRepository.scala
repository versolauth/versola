package versola.oauth.clientauth

import zio.Task

import java.time.Instant

/** Replay protection for RFC 7523 client assertions (§3): a `jti` must not be accepted twice
  * while the assertion bearing it is still valid. Scoped by client id too, so an accidental
  * `jti` collision between two unrelated clients cannot reject a legitimate assertion as a
  * replay.
  */
trait ClientAssertionRepository:

  /** Atomically records an assertion's `(clientId, jti)` pair.
    *
    * @param expiresAt the assertion's signed `exp`, which decides how long the record is kept:
    *   past it the assertion is refused on `exp` alone, so the record guards nothing and the
    *   space can be reclaimed. Taken from the signed claim rather than from the clock, which
    *   is also what stops a captured assertion from being replayed into a fresh record.
    * @return true if this is the first time the pair has been seen and it is now recorded,
    *   false if it was already recorded -- a replay.
    */
  def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant): Task[Boolean]

  /** Atomically records the first of `jtis`, in the order given, that is not recorded yet, as [[recordIfAbsent]] would: a bounded number
    * of marks of one kind (`CellHandoff.HandoffSlots`) taken in one call, the cap being the number of `jtis`. `expiresAt` is the one of
    * every record, as for [[recordIfAbsent]].
    *
    * @return true if one was recorded; false if every one of `jtis` was recorded already, and nothing is written.
    */
  def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant): Task[Boolean]

  /** Whether the pair is recorded: for a record that is a mark to be found later and not a guard against a second presentation
    * (`CellHandoff.HandedSessions`). A record is found until the `expiresAt` it was recorded with at least, and for no longer than
    * the storage keeps what has expired, so the answer is not an exact expiry and is not to be used as one.
    */
  def isRecorded(clientId: String, jti: String): Task[Boolean]
