package versola.loadgen.seed

import versola.loadgen.model.{CredentialKind, Platform, SessionKind, VirtualUser}
import versola.loadgen.provision.CampaignBlueprint
import versola.loadgen.store.StoreCodes
import versola.util.IdentifierDirectory

import java.time.Instant
import java.util.UUID

/** One seeded user, complete: its `vu_users` row plus whatever credentials its cohort needs in
  * the SUT. Assembled before anything is written, because the write order spans three databases
  * and a row half-derived is worse than one not written.
  */
case class SeededUser(
    user: VirtualUser,
    password: Option[HashedPassword],
    passkey: Option[PasskeyMaterial],
    refreshToken: Option[RefreshTokenMaterial],
):
  /** Set by [[PopulationPlan.userOf]] for every seeded user; unwrapped here rather than at four
    * call sites. A `VirtualUser` with no `sutUserId` has not been seeded, which is a defect in
    * this package, not a case the SQL should encode as NULL.
    */
  def sutUserId: UUID =
    user.sutUserId.getOrElse(
      throw IllegalStateException(s"seeded virtual user ${user.id} has no SUT user id"),
    )

/** Renders [[SeededUser]]s as `COPY` rows, one function per table of [[SutSchema]], with fields
  * in exactly the column order declared there.
  *
  * Field order is the only thing here that can be wrong without failing loudly -- two `uuid`
  * columns or two `bytea` columns swapped is a successful `COPY` and an unusable population -- so
  * each function is written against its [[SutSchema]] table immediately above it, and
  * `SeedRowsSpec` checks the field count against the declared column count.
  */
object SeedRows:

  /** `role_id` comes from [[versola.loadgen.provision.CampaignBlueprint]]'s constants rather than
    * from HOCON, because the campaign's two roles are the definition of the campaign and the
    * provisioner writes them into central from the same constants. A seeder with its own copy in
    * config could grant a role that does not exist, which central would accept here (there is no
    * foreign key to central from auth) and auth would resolve to no permissions -- a population
    * that logs in and then 403s on everything.
    */
  def userRole(user: VirtualUser): String =
    import versola.loadgen.model.UserRole
    user.role match
      case UserRole.RetailUser => versola.loadgen.provision.CampaignBlueprint.retailUserRoleId
      case UserRole.RetailBasic => versola.loadgen.provision.CampaignBlueprint.retailBasicRoleId

  /** `users (id, phone, claims)` */
  def users(seeded: SeededUser): String =
    CopyRow.empty
      .uuid(seeded.sutUserId)
      .text(seeded.user.phone)
      .text("{}")
      .render

  /** `user_passwords (user_id, password, salt, created_at, expires_at)` */
  def userPasswords(seeded: SeededUser, password: HashedPassword, now: Instant): String =
    CopyRow.empty
      .uuid(seeded.sutUserId)
      .bytes(password.hash)
      .bytes(password.salt)
      .instant(now)
      // NULL, not a far-future timestamp: a non-null expiry makes this a *temporary* password,
      // which `PasswordService.verifyPassword` partitions out and answers `Temporary` for.
      .nullValue()
      .render

  /** `user_roles (user_id, tenant_id, role_id)` */
  def userRoles(seeded: SeededUser, tenantId: String): String =
    CopyRow.empty
      .uuid(seeded.sutUserId)
      .text(tenantId)
      .text(userRole(seeded.user))
      .render

  /** `passkeys (id, user_id, public_key, signature_counter, device_type, backed_up,
    * backup_eligible, transports, created_at, updated_at)`
    *
    * `device_type` and `transports` are stored as the *Scala* enum case names, because
    * `PostgresPasskeyRepository` reads them back with `CredentialDeviceType.valueOf` /
    * `AuthenticatorTransport.valueOf` -- so `SingleDevice` and `Internal`, not WebAuthn's
    * `single-device` and `internal`. Getting this wrong throws on the read, not the write.
    *
    * `SingleDevice` and `backed_up = false` because a software authenticator that exists only
    * inside this process is not synced to anything; `Internal` matches the transport
    * `SoftAuthenticator.create` reports.
    */
  def passkeys(seeded: SeededUser, passkey: PasskeyMaterial, now: Instant): String =
    CopyRow.empty
      .bytes(passkey.credentialId)
      .uuid(seeded.sutUserId)
      .bytes(passkey.publicKeyCose)
      .long(0L)
      .text("SingleDevice")
      .boolean(false)
      .boolean(false)
      .textArray(List("Internal"))
      .instant(now)
      .instant(now)
      .render

  /** `refresh_tokens (id, family_id, rotated_at, idempotency_key, session_id, public_session_id,
    * user_id, client_id, audience, scope, issued_at, expires_at, requested_claims, ui_locales,
    * nonce, acr, amr, auth_time, cnf, authorization_details)`
    *
    * A row shaped like the one `/token` writes for a fresh login: nothing rotated, no nonce or
    * claims request, `auth_time` the moment of issue. `cnf` is the sender-constraint auth
    * checks on the first refresh, so it carries the user's DPoP thumbprint or stays NULL on a
    * bearer campaign.
    */
  def refreshTokens(
      seeded: SeededUser,
      material: RefreshTokenMaterial,
      clientId: String,
      audience: List[String],
      scope: List[String],
      amr: List[String],
      now: Instant,
      expiresAt: Instant,
  ): String =
    // Written out by hand: the values are never escaped, which is what the stored rows have always held.
    val cnf = material.dpopJkt.map(jkt => "{\"jkt\":\"" + jkt + "\"}")
    val identity = CopyRow.empty
      .bytes(material.tokenMac)
      .text(base64Url(material.familyId))
      .nullValue() // rotated_at
      .nullValue() // idempotency_key
      .bytes(material.sessionMac)
      .text(base64Url(material.publicSessionId))
      .uuid(seeded.sutUserId)
      .text(clientId)
    val grant = identity
      .textArray(audience)
      .textArray(scope)
      .instant(now)
      .instant(expiresAt)
    // requested_claims, ui_locales, nonce, acr: none of them applies to a seeded login.
    val authentication = nulls(grant, 4)
      .text(amr.map(value => "\"" + value + "\"").mkString("[", ",", "]"))
      .instant(now)
      .optionalText(cnf)
    nulls(authentication, 1).render // authorization_details

  /** `vu_sessions (id, user_id, kind, client_id, refresh_token, edge_cookie, sso_session,
    * access_expires_at, refresh_expires_at, acr, auth_time, generation, refresh_generation,
    * shard)`
    *
    * The shape `SessionRunner` writes after a fresh mobile login, except that the access token
    * is already expired: a seeded session is due for a refresh the first time a driver touches
    * it, which is the point of warming it.
    */
  def vuSessions(
      seeded: SeededUser,
      material: RefreshTokenMaterial,
      clientId: String,
      now: Instant,
      refreshExpiresAt: Instant,
  ): String =
    val user = seeded.user
    val session = CopyRow.empty
      .long(user.id)
      .long(user.id)
      .short(StoreCodes.sessionKind.encode(SessionKind.MobileToken))
      .text(clientId)
      .text(base64Url(material.rawToken))
    // edge_cookie and sso_session: a mobile session has neither.
    nulls(session, 2)
      .instant(now)
      .instant(refreshExpiresAt)
      .nullValue() // acr
      .instant(now)
      // Nothing has rotated, so both generations start at zero.
      .long(0L)
      .long(0L)
      .short(user.shard.toShort)
      .render

  /** `vu_sessions` as the `COPY` statement names its columns; like [[vuUsersCopyStatement]], the
    * emulator's own table and so not part of [[SutSchema]].
    */
  val vuSessionsCopyStatement: String =
    "COPY vu_sessions (id, user_id, kind, client_id, refresh_token, edge_cookie, sso_session, " +
      "access_expires_at, refresh_expires_at, acr, auth_time, generation, refresh_generation, shard) " +
      "FROM STDIN WITH (FORMAT csv, NULL '')"

  /** The client a mobile user logs in as, outside any namespace. */
  def mobileClientId(credential: CredentialKind): String =
    mobileClientId(CampaignBlueprint.Names(None), credential)

  /** [[mobileClientId]] under the campaign's namespace (`seed.namespace`, which has to be the
    * `provision.namespace` the clients were registered with). */
  def mobileClientId(names: CampaignBlueprint.Names, credential: CredentialKind): String =
    credential match
      case CredentialKind.Otp => names.mobileOtpClientId
      case CredentialKind.OtpPassword => names.mobileOtpPasswordClientId
      case CredentialKind.Passkey => names.mobilePasskeyClientId

  /** RFC 8176 `amr` values for the factor the credential stands for. */
  def amrFor(credential: CredentialKind): List[String] = credential match
    case CredentialKind.Otp => List("otp", "sms")
    case CredentialKind.OtpPassword => List("pwd")
    case CredentialKind.Passkey => List("swk", "user")

  /** Only the mobile cohort is warmed: web's full-login probability already favours a fresh
    * login, so a warm web session would be one nothing ever resumes.
    */
  def needsWarmSession(user: VirtualUser): Boolean = user.platform == Platform.Mobile

  /** `user_directory (user_id)`: the cell is left null, the user is in the one `auth` under test. */
  def userDirectory(seeded: SeededUser): String =
    CopyRow.empty
      .uuid(seeded.sutUserId)
      .render

  /** `identifier_directory (kind, mac, user_id)`, the MAC central itself computes for this phone. */
  def identifierDirectory(seeded: SeededUser, key: IdentifierDirectory.Key): String =
    CopyRow.empty
      .text(IdentifierDirectory.Phone)
      .bytes(key.mac(IdentifierDirectory.Phone, seeded.user.phone))
      .uuid(seeded.sutUserId)
      .render

  /** `vu_users`, in the column order V0001 declares and `PostgresVirtualUserRepository` reads.
    * The enum columns go through [[StoreCodes]] rather than `ordinal`, for the reason that object
    * exists: a case inserted into the middle of an enum must not reinterpret rows already on
    * disk.
    */
  def vuUsers(seeded: SeededUser): String =
    val user = seeded.user
    CopyRow.empty
      .long(user.id)
      .optionalUuid(user.sutUserId)
      .text(user.phone)
      .optionalText(user.password)
      .short(StoreCodes.activityClass.encode(user.activityClass))
      .short(StoreCodes.platform.encode(user.platform))
      .short(StoreCodes.credential.encode(user.credential))
      .short(StoreCodes.role.encode(user.role))
      .optionalBytes(seeded.passkey.map(_.privateKey))
      .optionalText(seeded.passkey.map(passkey => credentialIdOf(passkey)))
      .short(StoreCodes.userState.encode(user.state))
      .short(user.shard.toShort)
      .optionalInstant(user.lastSeenAt)
      .render

  /** The `vu_users_columns` the row above fills, as the `COPY` statement names them. Kept next to
    * the renderer rather than in [[SutSchema]]: this is the emulator's own schema, which the
    * seeder shares ownership of with the store, so it is not part of the §3.4 coupling the guard
    * watches.
    */
  val vuUsersCopyStatement: String =
    "COPY vu_users (id, sut_user_id, phone, password, activity_class, platform, credential, role, " +
      "passkey_key, passkey_cred_id, state, shard, last_seen_at) FROM STDIN WITH (FORMAT csv, NULL '')"

  /** Base64url, matching `SoftAuthenticator`'s `Credential.id` -- the driver compares the
    * credential id auth echoes in the assertion options against this string.
    */
  def credentialIdOf(passkey: PasskeyMaterial): String =
    java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(passkey.credentialId)

  /** Which cohorts need which credential, in one place so the writer and the planner cannot
    * disagree about whether a user has a password.
    */
  def needsPassword(user: VirtualUser): Boolean = user.credential == CredentialKind.OtpPassword

  def needsPasskey(user: VirtualUser): Boolean = user.credential == CredentialKind.Passkey

  private def base64Url(bytes: Array[Byte]): String =
    java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(bytes)

  private def nulls(row: CopyRow, count: Int): CopyRow =
    (0 until count).foldLeft(row)((current, _) => current.nullValue())
