package versola.central.audit

import versola.central.configuration.topology.CellId
import versola.util.Base64Url
import zio.json.*
import zio.schema.Schema

import java.time.Instant
import java.util.UUID
import scala.util.Try

/** Where the previous page of a report ended, as the client hands it back: the key `(at, id)` of the last event it held, in the order of
  * all the logs (newest first, an id by its bytes). The next page is what is strictly older.
  *
  * A source whose events could not be read on an earlier page is not asked again for the rest of the walk, which goes on without it rather
  * than with a hole in the middle: `current` says why the cell that holds the user is missing, `former` which cells the user left are.
  * It travels as one URL-safe string, and a string that is not one of these (or names more cells than a report reads) is a bad request
  * before the service reads anything. */
case class AuditCursor(at: Instant, id: UUID, current: Option[MissingReason], former: List[GoneCell]) derives JsonCodec

/** A cell the user left whose events are left out of the rest of a walk, and why. */
case class GoneCell(cell: CellId, reason: MissingReason) derives JsonCodec

object AuditCursor:
  def encode(cursor: AuditCursor): String = Base64Url.encode(cursor.toJson.getBytes("UTF-8")).toString

  def decode(raw: String): Either[String, AuditCursor] =
    Try(Base64Url.decodeStr(raw)).toEither.left.map(_ => "the cursor is not valid").flatMap(
      _.fromJson[AuditCursor].left.map(_ => "the cursor is not valid"),
    ).filterOrElse(_.former.size <= AuditSources.MaxFormerCells, "the cursor is not valid")

  given Schema[AuditCursor] = Schema.primitive[String].transformOrFail(decode, cursor => Right(encode(cursor)))
