package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.topology.{CellId, CellRecord}
import versola.util.{ByteArrayNewType, Email, IdentifierDirectory, Phone, Secret}
import zio.ZLayer
import zio.json.JsonCodec

given JsonCodec[Email] = JsonCodec.string.transform(Email(_), identity)
given JsonCodec[Phone] = JsonCodec.string.transform(Phone(_), identity)

/** The kinds of identifier a user is found by. Each is unique across the cells of a partition. */
enum IdentifierKind(val code: String):
  case Phone extends IdentifierKind(IdentifierDirectory.Phone)
  case Email extends IdentifierKind(IdentifierDirectory.Email)
  case Login extends IdentifierKind(IdentifierDirectory.Login)

object IdentifierKind:
  def of(code: String): Option[IdentifierKind] = values.find(_.code == code)

/** The keyed BLAKE3 of an identifier, which is all the directory keeps of it (versolauth/versola#1041). */
type IdentifierMac = IdentifierMac.Type

object IdentifierMac extends ByteArrayNewType

/** An identifier as the directory holds it. */
final case class DirectoryIdentifier(kind: IdentifierKind, mac: IdentifierMac)

object DirectoryIdentifier:
  /** The order every write of several identifiers locks and inserts them in: by kind, then by the MAC byte by byte. Two transactions that take overlapping
    * identifiers in opposite orders wait for each other (`40P01`), so a repository sorts what it is given by this before it touches a row, whatever order the
    * caller built it in. */
  val storageOrder: Ordering[DirectoryIdentifier] = (a, b) =>
    val byKind = a.kind.code.compareTo(b.kind.code)
    if byKind != 0 then byKind
    else
      val left: Array[Byte] = a.mac
      val right: Array[Byte] = b.mac
      java.util.Arrays.compareUnsigned(left, right)

/** A user and the cell that holds it; `None` is the one `auth` of an installation with no cell registered. */
final case class UserDirectoryRecord(id: UserId, cellId: Option[CellId])

/** Which cell a user of the directory is in, as every answer of central about where a user is gives it (`POST /users/home`, `/users/lookup`,
  * `/users/index`, the `cell` of `GET /users`, the start of a move, the counts of the Cells screen) so that they cannot differ.
  *
  * The directory row of a user that was created while the installation had one `auth` that named no cell has no cell (`cell_id` is null).
  * When the operator then gives that `auth` a cell id (`auth.cell-id`) and registers the cell, those users are that cell's: the rows are
  * written with it by [[DirectoryPlacementProcessor]], and until they are, this answers it. With no `auth.cell-id`, or while that cell is not
  * registered, a user of no cell stays a user of no cell, which is delivered to the configured `auth` as before: central does not guess.
  */
object UserPlacement:
  def cellOf(stored: Option[CellId], configured: Option[CellId], registered: Vector[CellRecord]): Option[CellId] =
    stored.orElse(configured.filter(id => registered.exists(_.id == id)))

  /** `record` with the cell [[cellOf]] says. */
  def placed(record: UserDirectoryRecord, configured: Option[CellId], registered: Vector[CellRecord]): UserDirectoryRecord =
    record.copy(cellId = cellOf(stored = record.cellId, configured = configured, registered = registered))

/** The key identifiers are MACed under ([[IdentifierDirectory.Key]]), for central's own identifier types. */
final class DirectoryKey private (key: IdentifierDirectory.Key):

  def phone(value: Phone): DirectoryIdentifier = of(IdentifierKind.Phone, value)

  def email(value: Email): DirectoryIdentifier = of(IdentifierKind.Email, value)

  def login(value: Login): DirectoryIdentifier = of(IdentifierKind.Login, value)

  private def of(kind: IdentifierKind, value: String): DirectoryIdentifier =
    DirectoryIdentifier(kind, IdentifierMac(key.mac(kind.code, value)))

object DirectoryKey:
  val live: ZLayer[CentralConfig, Nothing, DirectoryKey] =
    ZLayer.fromFunction((config: CentralConfig) => derive(config.directorySecret))

  def derive(secret: Secret.Bytes32): DirectoryKey = DirectoryKey(IdentifierDirectory.deriveKey(secret))
