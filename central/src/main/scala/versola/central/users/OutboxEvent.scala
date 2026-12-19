package versola.central.users

import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.util.{Email, Patch, Phone}
import zio.json.JsonCodec

import java.nio.ByteBuffer
import java.util.UUID

/** Events queued in `user_outbox` and dispatched to auth by [[UserOutboxProcessor]]. */
enum OutboxEvent(val eventType: String) derives JsonCodec:
  case UpsertUser(
      userId: UserId,
      version: UUID,
      email: Option[Email],
      phone: Option[Phone],
      login: Option[Login],
  ) extends OutboxEvent("UpsertUser")

  /** A change of some of a user's identifiers. Central keeps only their MACs (versolauth/versola#1041), so it can say
    * what changed and not what the rest is: an absent field is left as `auth` has it. */
  case PatchUser(
      userId: UserId,
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  ) extends OutboxEvent("PatchUser")

  case UpdateUserRoles(
      userId: UserId,
      tenantId: TenantId,
      add: Set[RoleId],
      remove: Set[RoleId],
  ) extends OutboxEvent("UpdateUserRoles")

  /** The deletion of a user. The directory row is gone by the time it is delivered, so the event carries the cell that
    * held the user (`None` for a user of no cell): it is the only place left that says which `auth` to tell.
    * The default is the documented exception: an event stored before the field existed decodes as `None`.
    */
  case DeleteUser(
      userId: UserId,
      cell: Option[CellId] = None,
  ) extends OutboxEvent("DeleteUser")

object OutboxEvent:
  /** The event as it may be kept after it is dead, and as its error may be told: with no email, phone or login, which are personal data and which the
    * outbox row held only to deliver them. The other events name a user, tenant and roles, or a cell, and are kept as they are (so that a dead one may be
    * queued again by hand); one of an identifier is [[redactedPayload]]: delivering it again would give the user none. */
  def keptWhenDead(event: OutboxEvent): Option[OutboxEvent] = event match
    case _: OutboxEvent.UpsertUser | _: OutboxEvent.PatchUser => None
    case other => Some(other)

  /** The payload of a dead event of an identifier: says only that it was removed. It does not decode as an event, so it is never delivered. */
  val redactedPayload: String = """{"redacted":true}"""

  /** The event with the version it is ordered by set to `version`; an event without a version is returned as it is. */
  def withVersion(event: OutboxEvent, version: UUID): OutboxEvent = event match
    case upsert: OutboxEvent.UpsertUser => upsert.copy(version = version)
    case patch: OutboxEvent.PatchUser => patch.copy(version = version)
    case other => other

/** The ids of the events of one user, which are what orders them: the outbox delivers a user's events by id, and the cell applies a change of
  * the user's identifiers only when its version (the event id) is greater than the one it has. */
object UserEventIds:
  private val Bits = 128
  private val Modulus = BigInt(1) << Bits

  private def unsigned(id: UUID): BigInt =
    val bytes = ByteBuffer.allocate(16).putLong(id.getMostSignificantBits).putLong(id.getLeastSignificantBits).array()
    BigInt(1, bytes)

  private def uuid(value: BigInt): UUID =
    val bytes = value.toByteArray.reverse.padTo(16, 0.toByte).take(16).reverse
    val buffer = ByteBuffer.wrap(bytes)
    UUID(buffer.getLong, buffer.getLong)

  /** `drawn` when it is greater than `previous` (compared as the database compares a `uuid`, byte by byte), otherwise the id that comes right after `previous`. */
  def after(previous: Option[UUID], drawn: UUID): UUID =
    previous match
      case Some(last) if unsigned(drawn) <= unsigned(last) => uuid((unsigned(last) + 1) % Modulus)
      case _ => drawn
