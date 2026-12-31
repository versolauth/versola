package versola.central.users

import versola.central.configuration.clients.ClientId
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.util.{Email, Patch, Phone}
import zio.json.ast.Json
import zio.json.{JsonCodec, jsonExplicitNull}
import zio.schema.{Schema, derived}

import java.time.Instant

case class CreateUserRequest(
    email: Option[Email],
    phone: Option[Phone],
    login: Option[Login],
) derives JsonCodec, Schema:
  /** The request with its address and number in the form they are stored and looked up in, or what is wrong with one of them. */
  def canonical: Either[String, CreateUserRequest] =
    for
      email <- UserIdentifiers.email(email)
      phone <- UserIdentifiers.phone(phone)
    yield CreateUserRequest(email = email, phone = phone, login = login)

/** An address and a number as an admin wrote them, brought to the one form `auth` stores, compares and hashes them in (lower
  * case, E.164): the form a sign-in looks a user up by. A body is decoded leniently (what `auth` holds is read back through the
  * same types), so what a request is to write is checked here. */
object UserIdentifiers:
  def email(value: Option[Email]): Either[String, Option[Email]] = value.fold(Right(None))(Email.from(_).map(Some(_)))
  def phone(value: Option[Phone]): Either[String, Option[Phone]] = value.fold(Right(None))(Phone.parse(_).map(Some(_)))

  def emailPatch(patch: Option[Patch[Email]]): Either[String, Option[Patch[Email]]] = patch match
    case Some(Patch.Modified(value)) => Email.from(value).map(valid => Some(Patch.Modified(valid)))
    case other => Right(other)

  def phonePatch(patch: Option[Patch[Phone]]): Either[String, Option[Patch[Phone]]] = patch match
    case Some(Patch.Modified(value)) => Phone.parse(value).map(valid => Some(Patch.Modified(valid)))
    case other => Right(other)

case class CreateUserResponse(id: UserId) derives JsonCodec, Schema

/** The claim of an account's identifiers by the `auth` that is about to create it through self-service registration
  * (versolauth/versola#1041).
  *
  * @param cell the cell the caller says it is; absent from an `auth` that is not one. It is only a statement: the cell of a
  *   new claim is the one the key of the caller's token belongs to (#1050), and a body that names another is refused
  *   (`403 cell_mismatch`). An `auth` central is configured with and that is no registered cell yet names its own here.
  */
case class RegisteredUserRequest(
    email: Option[Email],
    phone: Option[Phone],
    login: Option[Login],
    cell: Option[CellId],
) derives JsonCodec, Schema

/** Who holds the identifiers now.
  *
  * @param cell the cell that holds the user: the caller's own for a new claim, the owner's for identifiers claimed
  *   before. Absent for a user of an installation with no cell.
  */
case class RegisteredUserResponse(userId: UserId, cell: Option[CellId]) derives JsonCodec, Schema

/** What a registration claim answers: who holds the identifiers now, and whether this claim is the one that created the
  * holder.
  *
  * @param cell the cell that holds the user: the caller's own for a new claim, the owner's for identifiers claimed
  *   before. Absent for a user of an installation with no cell.
  * @param created `true` when this claim took the identifiers for a new user, `false` when they were held already (by the
  *   caller's earlier, unfinished registration or by anyone else). A cell that registers a user on a proof another cell
  *   made accepts only `true`.
  */
case class RegistrationClaimResponse(userId: UserId, cell: Option[CellId], created: Boolean) derives JsonCodec, Schema

/** The body of the `409` that refuses a registration in a cell that does not take users. `cell` is the cell that does, and is
  * absent when none does.
  */
case class CellRefusalResponse(error: String, cell: Option[CellId]) derives JsonCodec, Schema

/** Who holds a credential, asked by a cell that did not find it in its own database (versolauth/versola#1046). */
case class LookupUserRequest(
    email: Option[Email],
    phone: Option[Phone],
    login: Option[Login],
) derives JsonCodec, Schema

/** Where a sign-in that names a login, a user or an address is to be sent (versolauth/versola#1048, #1052): asked by a
  * cell that does not hold it. Exactly one of the four is given; anything else is answered as "nowhere". */
case class HomeCellRequest(
    login: Option[Login],
    userId: Option[UserId],
    email: Option[Email],
    phone: Option[Phone],
) derives JsonCodec, Schema

case class HomeCellResponse(cell: CellId) derives JsonCodec, Schema

/** A session a sign-in finished in another cell took the place of (versolauth/versola#1048): sent by the cell where the
  * sign-in finished, passed on to the cell of the session's user. */
case class SupersededSessionRequest(userId: UserId, sessionId: String) derives JsonCodec, Schema

case class PatchUserRequest(
    id: UserId,
    email: Option[Patch[Email]],
    phone: Option[Patch[Phone]],
    login: Option[Patch[Login]],
) derives JsonCodec, Schema:
  /** As [[CreateUserRequest.canonical]], for the identifiers the change sets. */
  def canonical: Either[String, PatchUserRequest] =
    for
      email <- UserIdentifiers.emailPatch(email)
      phone <- UserIdentifiers.phonePatch(phone)
    yield PatchUserRequest(id = id, email = email, phone = phone, login = login)

case class PatchUserClaimsRequest(
    id: UserId,
    claims: Json.Obj,
) derives JsonCodec, Schema

case class UpdateUserRolesRequest(
    userId: UserId,
    tenantId: TenantId,
    add: Set[RoleId],
    remove: Set[RoleId],
) derives JsonCodec, Schema

case class ResetUserLimitsRequest(
    userId: UserId,
    tenantId: TenantId,
    email: Option[Email],
    phone: Option[Phone],
) derives JsonCodec, Schema:
  /** As [[CreateUserRequest.canonical]]: the limits are kept under the stored form of the address and the number. */
  def canonical: Either[String, ResetUserLimitsRequest] =
    for
      email <- UserIdentifiers.email(email)
      phone <- UserIdentifiers.phone(phone)
    yield ResetUserLimitsRequest(userId = userId, tenantId = tenantId, email = email, phone = phone)

case class UserSearchRecord(
    id: UserId,
    email: Option[Email],
    phone: Option[Phone],
    login: Option[Login],
    claims: Json.Obj,
    cell: Option[CellId],
    move: Option[UserMoveResponse],
) derives JsonCodec, Schema

case class UserSearchResponse(users: Vector[UserSearchRecord]) derives JsonCodec, Schema

case class UserRolesResponse(roles: List[RoleId]) derives JsonCodec, Schema

case class PasskeyInfo(
    id: String,
    name: Option[String],
    deviceType: String,
    transports: List[String],
    backedUp: Boolean,
    backupEligible: Boolean,
    lastUsedAt: Option[String],
    createdAt: String,
) derives JsonCodec, Schema

case class ListPasskeysResponse(passkeys: List[PasskeyInfo]) derives JsonCodec, Schema

case class RenamePasskeyRequest(
    userId: UserId,
    credentialId: String,
    name: Option[String],
) derives JsonCodec, Schema

/** Channel used to deliver an admin-issued temporary password to the user.
  * `show` returns the plaintext to the calling admin instead of delivering it,
  * and is rejected in production.
  */
enum DeliveryChannel derives JsonCodec, Schema:
  case email, sms, show

case class ResetPasswordRequest(
    userId: UserId,
    expiresInSeconds: Long,
    channel: Option[DeliveryChannel],
) derives JsonCodec, Schema

/** Returned only for [[DeliveryChannel.show]] resets, which are non-prod only. */
case class ResetPasswordResponse(
    password: String,
) derives JsonCodec, Schema

case class SetPasswordRequest(
    userId: UserId,
    password: String,
) derives JsonCodec, Schema

/** Client entry within a session, enriched with the computed expiration (derived from the
  * client's access token TTL fetched from [[versola.central.configuration.clients.OAuthClientService]]).
  */
case class ClientSessionEntry(
    clientId: ClientId,
    enteredAt: Instant,
    expiresAt: Instant,
) derives JsonCodec, Schema

case class SessionResponse(
    /** Not rendered to end users, but kept available for internal use (e.g. a future
     *  per-session invalidation call). */
    publicId: String,
    clients: List[ClientSessionEntry],
    platform: Option[String],
    os: Option[String],
    browser: Option[String],
    version: Option[String],
    createdAt: String,
    /** When the session ends regardless of activity. */
    expiresAt: Instant,
    /** When the session ends if it stays idle; `None` when no idle timeout applies to it. */
    idleExpiresAt: Option[Instant],
    /** The user agent the session runs under; `None` only if its row has expired and been swept. */
    userAgent: Option[UserAgentResponse],
) derives JsonCodec, Schema

/** The user agent (device or browser install) as auth stores it. */
case class UserAgentResponse(
    id: String,
    /** The raw `User-Agent` header as last seen on sign-in. */
    userAgent: Option[String],
    platform: Option[String],
    os: Option[String],
    browser: Option[String],
    version: Option[String],
    createdAt: Instant,
    /** The device is remembered until then; it slides forward on every sign-in. */
    expiresAt: Instant,
) derives JsonCodec, Schema

/** One remembered device: its user agent and the live session under it, `null` once signed out. */
case class DeviceResponse(
    userAgent: Option[UserAgentResponse],
    @jsonExplicitNull session: Option[SessionResponse],
    /** Public ids of the sessions of this user agent that ended and are still stored. A refresh
     *  token names only its session, so these tie a token that outlived its session to the device. */
    endedSessionIds: List[String],
) derives JsonCodec, Schema

case class RefreshTokenResponse(
    /** The session this token was issued under. May no longer resolve to a live session:
     *  a refresh token's expiry is fixed at issuance and independent of a session's,
     *  so a token routinely outlives it. */
    sessionId: String,
    clientId: ClientId,
    scope: List[String],
    issuedAt: Instant,
    expiresAt: Instant,
    /** RFC 9449: true once this grant is bound to a DPoP key and can no longer be
     *  refreshed by anyone else who obtains a copy of it. */
    dpopBound: Boolean,
) derives JsonCodec, Schema
