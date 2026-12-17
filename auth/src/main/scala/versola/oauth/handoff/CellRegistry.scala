package versola.oauth.handoff

import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet, RSAKey}
import versola.util.{CacheSource, CoreConfig, JWT, ReloadingCache}
import zio.json.EncoderOps
import zio.json.ast.Json
import zio.metrics.Metric
import zio.{Clock, Duration, Ref, Schedule, Scope, Task, UIO, ZIO, ZLayer, durationInt}

import java.security.interfaces.RSAPublicKey
import java.time.Instant
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** The cells as this auth knows them, which is what it needs of them to hand a sign-in over (versolauth/versola#1050):
  * the public keys a cell signs its seals with and takes them under.
  *
  * Read from central like the rest of the configuration, kept in a [[ReloadingCache]] but on an interval of its own, `cells-refresh-interval`
  * (15 seconds by default: a key central replaced reaches every instance of every cell within it), and served from the stored snapshot while
  * central is down at start. Every poll sends the version of the last answer and is answered `304` while nothing changed ([[CellSyncClient]]). An `auth` that is no cell never hands anything over and never asks
  * central for the list: it starts, and works, without it.
  *
  * A cell whose record holds no usable key is known, and has no keys: a seal for it is not made and a seal from it is not
  * opened.
  */
trait CellRegistry:
  /** The keys a seal from `cell` is verified with; none for a cell this auth does not know, or one with no usable key. */
  def keysOf(cell: String): UIO[Option[JWT.PublicKeys]]

  /** The keys a handoff or registration seal from `cell` is verified with (ES256 keys with a `kid` and nothing else); none for a cell this
    * auth does not know, or one that lists none usable. */
  def handoffKeysOf(cell: String): UIO[Option[JWT.PublicKeys]]

  /** The key this cell signs its seals with, and its `kid`; none for an auth that is no cell, while central has not served one it can
    * be read from, and, so that this cell never signs with a key central may have removed, when
    *  - the last successful read of central is older than the `signableFor` central named,
    *  - the key is past its `notAfter` (another key follows it and central removes it from then),
    *  - this auth started from the stored snapshot and has not read central since.
    * Nothing is signed then and the sign-in goes on in this cell: a step that needs the key is unavailable, as for a directory that does not answer. */
  def ownHandoffKey: UIO[Option[CellSyncClient.OwnHandoffKey]]

  /** The key a seal for `cell` is encrypted to: the first of the keys central lists for it. */
  def encryptionKeyOf(cell: String): UIO[Option[RSAPublicKey]]

  def all: UIO[List[CellInfo]]

  /** The one cell of that id as central lists it, none when it lists no such cell. */
  def find(cell: String): UIO[Option[CellInfo]]

  /** Reads the cells from central now, instead of at the next refresh interval (`cells-refresh-interval`). For the non-prod
    * `/service/configuration/sync`, which exists so that a test need not wait one out. */
  def refresh: UIO[Unit]

  /** The same when a cell that should be known is not: a cell registered a moment ago is unknown to this auth until
    * its next refresh, and a sign-in for one of its users would be refused for that long. At most once in
    * [[CellRegistry.MissRefreshEvery]], whoever asks: the name of a cell in a seal is the sender's to choose, and must
    * not be a way to make this auth call central at will. */
  def refreshAfterMiss: UIO[Unit]

object CellRegistry:
  val MissRefreshEvery: Duration = 5.seconds

  private case class Entry(info: CellInfo, keys: Option[JWT.PublicKeys], encryption: Option[RSAPublicKey], handoff: Option[JWT.PublicKeys])

  /** What the cache holds: the cells, and this cell's own signing key. The key is in memory only: the stored snapshot is the body of
    * central's answer, where it is still encrypted to this auth's key.
    *
    * @param confirmedAt when central last answered this auth successfully (an answer or `304`); none for what was read from the stored
    *   snapshot at start
    * @param signableFor how long after `confirmedAt` the key may still be signed with */
  private case class Known(
      entries: Map[String, Entry],
      own: Option[CellSyncClient.OwnHandoffKey],
      confirmedAt: Option[Instant],
      signableFor: Option[Duration],
  ):
    /** The key, if it may be signed with at `now`. */
    def signingKey(now: Instant): Option[CellSyncClient.OwnHandoffKey] =
      own
        .filter(_ => confirmedAt.exists(at => signableFor.exists(limit => now.isBefore(at.plus(limit)))))
        .filter(key => key.notAfter.forall(now.isBefore))

  /** 1 when this instance has a key it may sign a handoff with, 0 when it has none or may not use it: a cell with 0 cannot hand a sign-in over. Only
    * a cell publishes it. */
  private val keyUsable = Metric.gauge("auth_handoff_key_usable")

  /** How often the gauge is worked out again for the staleness rule, which trips by the clock and not by a change. */
  private val GaugeEvery: Duration = 5.seconds

  /** Only a public RSA key with a `kid` is a key of a cell: anything else in the list is left out rather than failing the
    * sync, which would blind this auth to every other cell. A key that is left out is never a key a seal is made for, or
    * accepted from. */
  private def entryOf(info: CellInfo): Entry =
    def parse(json: Json.Obj): Option[RSAKey] =
      Try(JWK.parse(json.toJson)).toOption.collect:
        case key: RSAKey if !key.isPrivate && Option(key.getKeyID).exists(_.nonEmpty) => key
    val usable = info.publicKeys.flatMap(parse(_).toList)
    // The same rule for a seal's key: public, with a `kid`, and EC on P-256, the only curve ES256 signs on.
    val handoff = info.handoffKeys.flatMap: json =>
      Try(JWK.parse(json.toJson)).toOption.collect:
        case key: ECKey if !key.isPrivate && key.getCurve == Curve.P_256 && Option(key.getKeyID).exists(_.nonEmpty) => key: JWK
    Entry(
      info = info,
      keys = Option.when(usable.nonEmpty)(JWT.PublicKeys(JWKSet(usable.map(key => key: JWK).asJava))),
      // The first of the list, and not the first that parses: which key to encrypt to is central's word.
      encryption = info.publicKeys.headOption.flatMap(parse).flatMap(key => Try(key.toRSAPublicKey).toOption),
      handoff = Option.when(handoff.nonEmpty)(JWT.PublicKeys(JWKSet(handoff.asJava))),
    )

  val live: ZLayer[Scope & CoreConfig & CellSyncClient, Throwable, CellRegistry] =
    ZLayer.fromZIO:
      for
        config <- ZIO.service[CoreConfig]
        source <- ZIO.service[CellSyncClient]
        _ <- ZIO.foreachDiscard(config.cellsRefreshIntervalProblem)(reason => ZIO.fail(IllegalArgumentException(reason)))
        registry <- make(isCell = config.cellId.isDefined, source = source, config = config)
      yield registry

  /** `isCell` false gives a registry that has no cell, without ever calling `source`. */
  def make(isCell: Boolean, source: CellSyncClient, config: CoreConfig): ZIO[Scope, Throwable, CellRegistry] =
    if !isCell then ZIO.succeed(Empty)
    else
      val entries = new CacheSource[Known]:
        override def getAll: Task[Known] =
          for
            cells <- source.getAll
            now <- Clock.instant
          yield Known(
            entries = cells.cells.map(info => info.id -> entryOf(info)).toMap,
            own = cells.handoffKey,
            confirmedAt = Option.when(cells.confirmed)(now),
            signableFor = cells.signableFor,
          )
      for
        cache <- ReloadingCache.make[Known](config.cellsRefreshIntervalOrDefault, fromSnapshot = true)
          .provideSomeLayer[Scope](ZLayer.succeed[CacheSource[Known]](entries))
        lastMiss <- Ref.make(Instant.EPOCH)
        publish = Clock.instant.flatMap(now => cache.get.flatMap(known => keyUsable.set(if known.signingKey(now).isDefined then 1.0 else 0.0)))
        // A reload that fails keeps what there is: the cells this auth knows stay known, and the key is signed with only for as long as central said.
        reload =
          entries.getAll.flatMap(cache.set).catchAllCause(cause => ZIO.logWarningCause("could not read the cells from central", cause)) *> publish
        _ <- publish
        _ <- publish.repeat(Schedule.spaced(GaugeEvery)).forkScoped
      yield Impl(cache, reload, lastMiss)

  /** The registry of an auth that is no cell: it knows none and asks central for none. */
  val none: CellRegistry = Empty

  private object Empty extends CellRegistry:
    override def keysOf(cell: String): UIO[Option[JWT.PublicKeys]] = ZIO.none
    override def encryptionKeyOf(cell: String): UIO[Option[RSAPublicKey]] = ZIO.none
    override def handoffKeysOf(cell: String): UIO[Option[JWT.PublicKeys]] = ZIO.none
    override def ownHandoffKey: UIO[Option[CellSyncClient.OwnHandoffKey]] = ZIO.none
    override def all: UIO[List[CellInfo]] = ZIO.succeed(Nil)
    override def find(cell: String): UIO[Option[CellInfo]] = ZIO.none
    override def refresh: UIO[Unit] = ZIO.unit
    override def refreshAfterMiss: UIO[Unit] = ZIO.unit

  private class Impl(cache: ReloadingCache[Known], reload: UIO[Unit], lastMiss: Ref[Instant]) extends CellRegistry:
    override def refresh: UIO[Unit] = reload

    override def refreshAfterMiss: UIO[Unit] =
      Clock.instant.flatMap: now =>
        lastMiss
          .modify(last => if Duration.fromInterval(last, now).compareTo(MissRefreshEvery) >= 0 then (true, now) else (false, last))
          .flatMap(due => reload.when(due).unit)

    override def keysOf(cell: String): UIO[Option[JWT.PublicKeys]] = cache.get.map(_.entries.get(cell).flatMap(_.keys))

    override def encryptionKeyOf(cell: String): UIO[Option[RSAPublicKey]] = cache.get.map(_.entries.get(cell).flatMap(_.encryption))

    override def handoffKeysOf(cell: String): UIO[Option[JWT.PublicKeys]] = cache.get.map(_.entries.get(cell).flatMap(_.handoff))

    override def ownHandoffKey: UIO[Option[CellSyncClient.OwnHandoffKey]] = Clock.instant.flatMap(now => cache.get.map(_.signingKey(now)))

    override def all: UIO[List[CellInfo]] = cache.get.map(_.entries.values.map(_.info).toList.sortBy(_.id))

    override def find(cell: String): UIO[Option[CellInfo]] = cache.get.map(_.entries.get(cell).map(_.info))
