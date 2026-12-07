package versola.user.move

import versola.oauth.client.OAuthConfigurationService
import versola.oauth.handoff.CellEnvelope
import versola.util.http.Observability
import versola.util.{Base64, CoreConfig, RoutingKey}
import zio.json.*
import zio.{Chunk, Clock, Duration, IO, UIO, ZIO, ZLayer}

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID
import scala.util.Try

/** Which kind of tombstone a [[TombstoneCursor]] stands at. The order of the cases is the order a batch walks them in. */
enum TombstoneKind(val code: String):
  case Token extends TombstoneKind("t")
  case Session extends TombstoneKind("s")
  case User extends TombstoneKind("u")

/** Where a walk over the tombstones of a cell stands: the last row handed over, by kind and key (the base64url of the stored id for a
  * token and a session, the user id for a user). The text is opaque to central, which only passes it back. */
final case class TombstoneCursor(kind: TombstoneKind, key: String):
  def text: String = s"${kind.code}:$key"

object TombstoneCursor:
  private val MaxKeyLength = 128

  /** None for text that is not a cursor: the walk is never started from a place it did not name. */
  def parse(text: String): Option[TombstoneCursor] =
    text.split(":", 2) match
      case Array(code, key) if key.nonEmpty && key.length <= MaxKeyLength =>
        TombstoneKind.values.find(_.code == code).flatMap: kind =>
          val valid = kind match
            case TombstoneKind.User => Try(UUID.fromString(key)).isSuccess
            case _ => Try(Base64.urlDecode(key)).isSuccess
          Option.when(valid)(TombstoneCursor(kind, key))
      case _ => None

object Tombstone:
  // Bytes are base64url, as in a move document
  import UserMoveDocument.given JsonCodec[Chunk[Byte]]

  /** `departed_refresh_tokens`: `id` is the MAC of the token, `movedAt` the time the token left the cell that holds the row: of two rows for
    * the same token the later one is where it is. */
  final case class Token(id: Chunk[Byte], toCell: String, clientId: String, expiresAt: Instant, movedAt: Instant) derives JsonCodec

  /** `departed_sessions`: `id` is the stored id (the MAC of the cookie's secret), `publicId` the `sid`, `movedAt` as for a token. */
  final case class Session(id: Chunk[Byte], publicId: String, toCell: String, expiresAt: Instant, movedAt: Instant) derives JsonCodec

  /** A user who moved out of the cell, as `user_departures` says it, until no access token issued before the move can still be live. */
  final case class User(userId: UUID, toCell: String, expiresAt: Instant) derives JsonCodec

/** A batch of tombstones, and where the walk is after it (`next`, none when it was the last). */
final case class TombstoneRows(
    tokens: List[Tombstone.Token],
    sessions: List[Tombstone.Session],
    users: List[Tombstone.User],
    next: Option[TombstoneCursor],
):
  def size: Int = tokens.size + sessions.size + users.size

/** What is sealed in an envelope of the purpose `tombstones`: the rows of one batch, bound to the retirement they are for, the cell that sealed
  * them and the one they are for, and the place of the walk they come from and lead to. */
final case class TombstoneDocument(
    version: Int,
    retirementId: UUID,
    from: String,
    to: String,
    after: Option[String],
    next: Option[String],
    tokens: List[Tombstone.Token],
    sessions: List[Tombstone.Session],
    users: List[Tombstone.User],
) derives JsonCodec

/** Why a tombstone call is refused; a closed set, `code` is the error recorded and what central reads. */
enum TombstoneError(val code: String):
  case NotACell extends TombstoneError("not_a_cell")
  case InvalidCell extends TombstoneError("invalid_cell")
  case InvalidCursor extends TombstoneError("invalid_cursor")
  case InvalidLimit extends TombstoneError("invalid_limit")

  /** This cell has no key to seal for the heir (yet): the same step is tried again. */
  case NoCellKey extends TombstoneError("no_cell_key")

  case EnvelopeOtherCell extends TombstoneError("envelope_other_cell")
  case EnvelopeOtherRetirement extends TombstoneError("envelope_other_retirement")
  case EnvelopeOtherBatch extends TombstoneError("envelope_other_batch")
  case TooLarge extends TombstoneError("too_large")
  case Envelope(refused: CellEnvelope.Refused) extends TombstoneError(s"envelope_${refused.code}")
  case Document extends TombstoneError("invalid_document")

/** What a cell that is being retired hands to its heir, and what the heir takes, through central (`POST /cell/tombstones/export` and
  * `/import`): the refresh tokens and browser sessions that moved out with their users, so that the heir answers `moved` for them when the
  * cell is deleted, and the users that moved out recently enough for an access token of theirs to be live, so that the heir answers for those
  * too (see [[versola.user.move.UserDepartures]]).
  *
  * Sealed as a move is ([[CellEnvelope]], purpose `tombstones`): signed by the source cell, encrypted to the heir, bound to the retirement and
  * the batch, so that central, which carries it, cannot read it and an envelope of a handoff, a move or a registration is not taken.
  *
  * Nothing but tombstones is stored by the import: no session, token, user or revocation is created, and a tombstone is never stored for
  * something this cell holds a live row of. What a registered cell that is dishonest could do with it is to make this cell answer `421 moved`
  * naming a cell, to a request that presents a credential the cell has no record of: the edge then sends that request to the cell named, which
  * judges the credential by itself. A `moved` answer carries nothing but a cell id and grants nothing, so it is no more than a request sent to
  * another cell by someone who could send it there directly.
  */
trait Tombstones:
  /** The next batch of unexpired tombstones after `after`, at most `limit` rows, sealed for `to`, the heir. */
  def exportBatch(retirementId: UUID, to: String, after: Option[String], limit: Int): IO[Throwable | TombstoneError, Tombstones.Exported]

  /** Opens `envelope`, which must have been sealed by `from` for this cell, for this retirement and the batch that starts at `after`, and
    * stores its tombstones, but those that name this cell (the carried row itself is here). Repeating a batch changes nothing. */
  def importBatch(envelope: String, retirementId: UUID, from: String, after: Option[String]): IO[Throwable | TombstoneError, Unit]

object Tombstones:
  /** @param next where the next batch starts; none after the last
    * @param rows how many tombstones the batch holds */
  final case class Exported(envelope: String, next: Option[String], rows: Int)

  /** The most rows a batch holds, and the most it weighs before it is sealed: well under what an arrival takes. */
  val MaxBatchRows = 1000
  val MaxBatchBytes = 512 * 1024

  /** The shape of the document; one that is not this is refused whole. */
  val Version = 1

  val live: ZLayer[CoreConfig & UserDepartureRepository & CellEnvelope & OAuthConfigurationService, Nothing, Tombstones] =
    ZLayer.fromFunction(Impl(_, _, _, _))

  private class Impl(
      config: CoreConfig,
      departures: UserDepartureRepository,
      envelope: CellEnvelope,
      configuration: OAuthConfigurationService,
  ) extends Tombstones:

    private def refuse(error: TombstoneError, description: Option[String] = None): ZIO[Any, TombstoneError, Nothing] =
      Observability.setError(error.code, description) *> ZIO.fail(error)

    /** The longest an access token this cell issued can live: what a moved user's tombstone is kept for. */
    private def userWindow: UIO[Duration] = configuration.widestAccessTokenTtl

    override def exportBatch(
        retirementId: UUID,
        to: String,
        after: Option[String],
        limit: Int,
    ): IO[Throwable | TombstoneError, Tombstones.Exported] =
      for
        own <- ZIO.fromOption(config.cellId).orElse(refuse(TombstoneError.NotACell))
        heir <- ZIO.fromEither(RoutingKey.CellId.parse(to)).orElse(refuse(TombstoneError.InvalidCell))
        _ <- refuse(TombstoneError.InvalidCell).when(heir == own)
        _ <- refuse(TombstoneError.InvalidLimit).when(limit < 1 || limit > MaxBatchRows)
        cursor <- ZIO.foreach(after)(text => ZIO.fromOption(TombstoneCursor.parse(text)).orElse(refuse(TombstoneError.InvalidCursor)))
        now <- Clock.instant
        window <- userWindow
        sealedBatch <- batch(retirementId, own, to, after, cursor, limit, now, window).flatMap: (document, next) =>
          envelope
            .seal(heir, CellEnvelope.Purpose.Tombstones, document.toJson.getBytes(StandardCharsets.UTF_8))
            .catchSome:
              case CellEnvelope.NoKey(_) => refuse(TombstoneError.NoCellKey)
              case CellEnvelope.NotACell => refuse(TombstoneError.NotACell)
            .map(text =>
              Tombstones.Exported(envelope = text, next = next, rows = document.tokens.size + document.sessions.size + document.users.size),
            )
      yield sealedBatch

    /** The rows of one batch as a document that fits [[MaxBatchBytes]]: a batch that is over is read again with half the rows. */
    private def batch(
        retirementId: UUID,
        own: String,
        to: String,
        after: Option[String],
        cursor: Option[TombstoneCursor],
        limit: Int,
        now: Instant,
        window: Duration,
    ): IO[Throwable | TombstoneError, (TombstoneDocument, Option[String])] =
      departures.tombstonesAfter(cursor, limit, now, now.minus(window), window).flatMap: rows =>
        val next = rows.next.map(_.text)
        val document = TombstoneDocument(
          version = Version,
          retirementId = retirementId,
          from = own,
          to = to,
          after = after,
          next = next,
          tokens = rows.tokens,
          sessions = rows.sessions,
          users = rows.users,
        )
        if document.toJson.getBytes(StandardCharsets.UTF_8).length <= MaxBatchBytes then ZIO.succeed((document, next))
        else if limit > 1 then batch(retirementId, own, to, after, cursor, limit / 2, now, window)
        else refuse(TombstoneError.TooLarge)

    override def importBatch(presented: String, retirementId: UUID, from: String, after: Option[String]): IO[Throwable | TombstoneError, Unit] =
      for
        own <- ZIO.fromOption(config.cellId).orElse(refuse(TombstoneError.NotACell))
        opened <- envelope.open(CellEnvelope.Purpose.Tombstones, presented).catchAll(refused => refuse(TombstoneError.Envelope(refused)))
        (sealer, bytes) = opened
        // The cell that made it is the one central says, it is for this cell, this retirement and this batch: an envelope of another
        // retirement, replayed or swapped, is not taken.
        _ <- refuse(TombstoneError.EnvelopeOtherCell).unless(sealer == from)
        _ <- refuse(TombstoneError.TooLarge).when(bytes.length > MaxBatchBytes)
        document <- ZIO.fromEither(String(bytes, StandardCharsets.UTF_8).fromJson[TombstoneDocument]).orElse(refuse(TombstoneError.Document))
        _ <- refuse(TombstoneError.Document).when(document.version != Version)
        _ <- refuse(TombstoneError.EnvelopeOtherCell).unless(document.from == sealer && document.to == own)
        _ <- refuse(TombstoneError.EnvelopeOtherRetirement).unless(document.retirementId == retirementId)
        _ <- refuse(TombstoneError.EnvelopeOtherBatch).unless(document.after == after)
        _ <- refuse(TombstoneError.TooLarge).when(document.tokens.size + document.sessions.size + document.users.size > MaxBatchRows)
        now <- Clock.instant
        // A cell that is named by a tombstone is a cell; and what names this one is not stored: the carried row itself is here.
        valid = (cell: String) => RoutingKey.CellId.parse(cell).isRight
        _ <- refuse(TombstoneError.Document).unless(
          document.tokens.forall(row => valid(row.toCell)) && document.sessions.forall(row => valid(row.toCell)) &&
            document.users.forall(row => valid(row.toCell)),
        )
        _ <- departures.importTombstones(
          TombstoneRows(
            tokens = document.tokens.filter(_.toCell != own),
            sessions = document.sessions.filter(_.toCell != own),
            users = document.users.filter(_.toCell != own),
            next = None,
          ),
          now,
        )
      yield ()
