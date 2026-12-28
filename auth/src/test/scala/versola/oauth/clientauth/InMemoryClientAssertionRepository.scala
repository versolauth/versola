package versola.oauth.clientauth

import zio.{Ref, Task, Unsafe}

import java.time.Instant

/** A replay guard backed by a set held in memory. A real one rather than a stub, because the
  * behaviour specs care about is the second presentation being refused. The pair
  * `(clientId, jti)` is the key. The expiry is deliberately ignored: a record never lapses, so
  * a case that depends on expiry must use a different double. */
final class InMemoryClientAssertionRepository private (recorded: Ref[Set[(String, String)]]) extends ClientAssertionRepository:

  override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant): Task[Boolean] =
    val key = (clientId, jti)
    recorded.modify(seen => (!seen.contains(key), seen + key))

  /** What has been recorded so far, for assertions on the guard itself. */
  val entries: Task[Set[(String, String)]] = recorded.get

  override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant): Task[Boolean] =
    recorded.modify: seen =>
      jtis.find(jti => !seen.contains((clientId, jti))) match
        case Some(jti) => (true, seen + ((clientId, jti)))
        case None => (false, seen)

  override def isRecorded(clientId: String, jti: String): Task[Boolean] =
    recorded.get.map(_.contains((clientId, jti)))

object InMemoryClientAssertionRepository:

  /** Builds one without an effect, for fixtures that are plain values. */
  def make: InMemoryClientAssertionRepository =
    Unsafe.unsafe: unsafe ?=>
      InMemoryClientAssertionRepository(Ref.unsafe.make(Set.empty[(String, String)]))
