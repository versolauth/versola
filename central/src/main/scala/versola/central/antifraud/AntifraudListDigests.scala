package versola.central.antifraud

import versola.util.{ListDigest, ListDigestEntry}
import zio.{Clock, Ref, Task, ZIO, ZLayer}

import java.time.Instant

/** The digest of the lists central holds ([[ListDigest]]) at their current version, which every cell that polls is told: computed
  * once for a version and kept (a poll that changes nothing hashes nothing), and again when an entry that is part of it expires,
  * since an expired entry is not in what a cell copies. */
trait AntifraudListDigests:
  def current: Task[AntifraudListDigests.Current]

object AntifraudListDigests:
  /** The version of the lists and the digest of the entries that were active at it. */
  case class Current(version: Long, digest: String)

  case class Cached(current: Current, validUntil: Option[Instant])

  val live: ZLayer[AntifraudListRepository, Nothing, AntifraudListDigests] =
    ZLayer.fromZIO:
      for
        repository <- ZIO.service[AntifraudListRepository]
        cache <- Ref.make(Option.empty[Cached])
      yield Impl(repository, cache)

  class Impl(repository: AntifraudListRepository, cache: Ref[Option[Cached]]) extends AntifraudListDigests:
    override def current: Task[Current] =
      for
        now <- Clock.instant
        version <- repository.version
        kept <- cache.get
        current <- kept.filter(c => c.current.version == version && c.validUntil.forall(now.isBefore)) match
          case Some(c) => ZIO.succeed(c.current)
          case None => computed(now)
      yield current

    private def computed(now: Instant): Task[Current] =
      repository.active(now).flatMap: read =>
        val entries: List[ListDigestEntry] = read.entries.map(_.toDigestEntry)
        val current = Current(version = read.version, digest = ListDigest.of(entries))
        cache.set(Some(Cached(current, ListDigest.validUntil(entries, now)))).as(current)
