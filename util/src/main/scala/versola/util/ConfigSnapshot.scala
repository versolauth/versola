package versola.util

import zio.*
import zio.http.{Body, Request, Response, Status}

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.time.temporal.ChronoUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** The last configuration central served, kept so that a service can start while central is
  * unreachable (#566).
  *
  * What is kept is the raw body of each sync response, not the value decoded from it. The
  * secrets in a body are still encrypted to the service that received it, so nothing is stored
  * in the clear, and a body read back goes through exactly the decoding a live one does.
  *
  * Each record is authenticated with an HMAC under a key derived from key material the service
  * already holds. Whoever has that material can already read everything the snapshot holds from
  * central directly, so a central signature would add a key to distribute and no protection. A
  * record that fails the check is never served.
  */
trait ConfigSnapshot:

  /** Runs `fetch` and records a successful body under the request's path and query (the path
    * by its segments, so a central URL with and without a trailing slash records the same key).
    * While a cache is being started from the snapshot (see [[ReloadingCache.make]]), answers
    * from the record instead and does not run `fetch` at all.
    *
    * A 5xx answer fails with [[ConfigSnapshot.SourceFailed]] rather than being passed on: central
    * is there but cannot serve the configuration, which is a case the snapshot stands in for.
    * Any other unsuccessful answer is passed on as it is.
    *
    * A `304` to a request that carried `If-None-Match` is the source confirming that what the
    * caller holds, which is the last body recorded here, is still current: the record is kept
    * as it is and its save time moves to now, so that its age keeps bounding how long ago the
    * source last confirmed it, which on a system where nothing changes would otherwise grow
    * without end. Any other non-success answer confirms nothing.
    */
  def through(request: Request)(fetch: ZIO[Scope, Throwable, Response]): ZIO[Scope, Throwable, Response]

object ConfigSnapshot:

  case class Record(key: String, body: Array[Byte], savedAt: Instant, mac: Array[Byte])

  trait Repository:
    def find(key: String): Task[Option[Record]]
    def save(record: Record): Task[Unit]

  final case class Missing(key: String)
    extends RuntimeException(s"No configuration snapshot of '$key'")

  final case class Rejected(key: String)
    extends RuntimeException(s"The configuration snapshot of '$key' failed verification")

  /** A request that failed after the snapshot has already been served in this process: the
    * source is known to be down, so a cache starting now goes to the snapshot without waiting
    * for it again.
    */
  final case class SourceDown(key: String, cause: Throwable)
    extends RuntimeException(s"'$key' is unreachable and the configuration snapshot is being served", cause)

  /** The source answered, and the answer says it could not serve the request. */
  final case class SourceFailed(key: String, status: Status)
    extends RuntimeException(s"'$key' answered ${status.code}")

  /** An unchanged body is written again once this old, so that the age of a record stays a
    * bound on how long ago central last confirmed it, not on when it last changed.
    */
  private val ConfirmInterval: Duration = 10.minutes

  private val Version: Array[Byte] = Array(1)

  /** Set while a cache is started from the snapshot. Collects the oldest save time of the
    * records read, which is the age the cache is served at.
    */
  private val replaying: FiberRef[Option[Ref[Option[Instant]]]] =
    Unsafe.unsafe(FiberRef.unsafe.make(Option.empty[Ref[Option[Instant]]])(using _))

  /** Runs `load` with every request answered from the snapshot. The save time is `None` when no
    * request went through a snapshot, i.e. the value was loaded live.
    */
  private[util] def replay[A](load: Task[A]): Task[(A, Option[Instant])] =
    for
      oldest <- Ref.make(Option.empty[Instant])
      value <- replaying.locally(Some(oldest))(load)
      savedAt <- oldest.get
    yield (value, savedAt)

  val disabled: ConfigSnapshot = new ConfigSnapshot:
    override def through(request: Request)(fetch: ZIO[Scope, Throwable, Response]): ZIO[Scope, Throwable, Response] =
      fetch

  /** `keyPrefix` goes in front of every record key. Services whose records are authenticated
    * under different keys but share a table -- two edges, each with its own private key, on one
    * database -- would otherwise overwrite each other's rows and refuse each other's on a cold
    * start. The prefix is covered by the HMAC like the rest of the key.
    */
  def make(repository: Repository, keyMaterial: Array[Byte], keyPrefix: String = ""): UIO[ConfigSnapshot] =
    for
      saved <- Ref.make(Map.empty[String, Saved])
      serving <- Ref.make(false)
      gate <- Semaphore.make(1)
    yield Impl(repository, deriveKey(keyMaterial), keyPrefix, saved, serving, gate)

  /** One HMAC step with a fixed label, so that the stored MACs are under a key of their own
    * rather than the raw material the service uses elsewhere.
    */
  private def deriveKey(keyMaterial: Array[Byte]): SecretKeySpec =
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(keyMaterial, "HmacSHA256"))
    SecretKeySpec(mac.doFinal("versola-config-snapshot-v1".getBytes(StandardCharsets.UTF_8)), "HmacSHA256")

  private case class Saved(digest: Array[Byte], savedAt: Instant)

  private class Impl(
      repository: Repository,
      key: SecretKeySpec,
      keyPrefix: String,
      saved: Ref[Map[String, Saved]],
      serving: Ref[Boolean],
      // One write of a record at a time: a confirmation reads the record and writes it again, and must not land after a newer body.
      gate: Semaphore,
  ) extends ConfigSnapshot:

    override def through(request: Request)(fetch: ZIO[Scope, Throwable, Response]): ZIO[Scope, Throwable, Response] =
      val recordKey = this.recordKey(request)
      replaying.get.flatMap:
        case Some(oldest) =>
          load(recordKey).flatMap: record =>
            oldest.update(current => Some(current.fold(record.savedAt)(c => if c.isBefore(record.savedAt) then c else record.savedAt))) *>
              serving.set(true).as(Response.ok.copy(body = Body.fromArray(record.body)))
        case None =>
          fetch
            .catchAll(error => serving.get.flatMap(down => ZIO.fail(if down then SourceDown(recordKey, error) else error)))
            .flatMap: response =>
              if response.status.isServerError then ZIO.fail(SourceFailed(recordKey, response.status))
              else if response.status == Status.NotModified && request.headers.get("If-None-Match").isDefined then
                serving.set(false) *> confirm(recordKey).forkDaemon.as(response)
              else if !response.status.isSuccess then ZIO.succeed(response)
              else
                response.body.asArray.flatMap: body =>
                  serving.set(false) *> save(recordKey, body).forkDaemon.as(response.copy(body = Body.fromArray(body)))

    private def recordKey(request: Request): String =
      val query = request.url.queryParams
      keyPrefix + request.url.path.segments.mkString("/", "/", "") +
        (if query.isEmpty then "" else "?" + query.encode.stripPrefix("?"))

    private def load(recordKey: String): Task[Record] =
      repository.find(recordKey)
        .someOrFail(Missing(recordKey))
        .filterOrFail(record => MessageDigest.isEqual(record.mac, mac(record.key, record.savedAt, record.body)))(
          Rejected(recordKey),
        )

    /** Never fails the sync it is part of: a snapshot that cannot be written only matters on a
      * later cold start without central. It also does not delay it: callers set what they fetched
      * into a cache, and a database write between the fetch and that `set` lets a slower, older
      * fetch of a concurrent sync land after a newer one -- a client registered a moment ago is
      * then missing until the next refresh.
      */
    private def save(recordKey: String, body: Array[Byte]): UIO[Unit] =
      gate.withPermit(write(recordKey, body))

    private def write(recordKey: String, body: Array[Byte]): UIO[Unit] =
      (for
        now <- Clock.instant.map(_.truncatedTo(ChronoUnit.MILLIS))
        digest = MessageDigest.getInstance("SHA-256").digest(body)
        previous <- saved.get.map(_.get(recordKey))
        confirmed = previous.exists(p => MessageDigest.isEqual(p.digest, digest) && now.isBefore(p.savedAt.plus(ConfirmInterval)))
        _ <- ZIO.unless(confirmed):
          repository.save(Record(recordKey, body, now, mac(recordKey, now, body))) *>
            saved.update(_.updated(recordKey, Saved(digest, now)))
      yield ()).catchAllCause: cause =>
        // What is stored is no longer known to be the last body seen, so a `304` confirms nothing until the next body is saved.
        saved.update(_ - recordKey) *> ZIO.logWarningCause(s"Couldn't save the configuration snapshot of '$recordKey'", cause)

    /** The source said that the body it last gave is still current: the stored record, if it is that body, is written again with the
      * time of now. Not more often than [[ConfirmInterval]], as for an unchanged body. Never fails the request it is part of. */
    private def confirm(recordKey: String): UIO[Unit] =
      gate.withPermit:
        (for
          now <- Clock.instant.map(_.truncatedTo(ChronoUnit.MILLIS))
          held <- saved.get.map(_.get(recordKey))
          _ <- ZIO.foreachDiscard(held.filterNot(known => now.isBefore(known.savedAt.plus(ConfirmInterval)))): known =>
            load(recordKey).flatMap: record =>
              ZIO.when(MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(record.body), known.digest)):
                repository.save(Record(recordKey, record.body, now, mac(recordKey, now, record.body))) *>
                  saved.update(_.updated(recordKey, Saved(known.digest, now)))
        yield ()).catchAllCause(cause => ZIO.logWarningCause(s"Couldn't confirm the configuration snapshot of '$recordKey'", cause))

    /** Covers the key and the save time as well as the body, so that a record can be neither
      * moved to another key nor made to look younger than it is.
      */
    private def mac(recordKey: String, savedAt: Instant, body: Array[Byte]): Array[Byte] =
      val keyBytes = recordKey.getBytes(StandardCharsets.UTF_8)
      val mac = Mac.getInstance("HmacSHA256")
      mac.init(key)
      mac.update(Version)
      mac.update(ByteBuffer.allocate(4).putInt(keyBytes.length).array())
      mac.update(keyBytes)
      mac.update(ByteBuffer.allocate(8).putLong(savedAt.toEpochMilli).array())
      mac.doFinal(body)
