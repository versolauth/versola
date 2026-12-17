package versola.user.move

import versola.util.Base64
import versola.util.revocation.RevocationKey
import zio.Chunk
import zio.json.*
import zio.json.ast.Json

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import scala.util.Try

/** The rows of one user that travel with them to another cell (versolauth/versola#1051): every column of `users`,
  * `user_passwords`, `passkeys`, `user_roles`, `user_consents` and of the `refresh_tokens`, `sso_sessions` (browser sessions) that have
  * not expired, the `user_agents` (remembered devices) that have not expired, and the
  * `auth_revocations` of the user that have not expired, as the cell that holds the user read them in one repeatable-read
  * transaction. It is JSON, bytes as base64url, and it is what
  * [[versola.oauth.handoff.CellEnvelope]] seals under the purpose `user-move`.
  *
  * The import reproduces the rows as they are: the ids, `last_version`, timestamps, hashes and salts, the passkeys' counters,
  * a refresh token's family, `cnf`, scope, expiry and `public_session_id`. A revocation is what refuses an access token before its
  * `exp`; it travels so that a token revoked in the cell the user left is refused in the one they arrive in as well.
  *
  * A browser session is the same session after the move: its `id` (the MAC of the cookie's secret under `sessions-secret`), its public
  * id (the `sid` that tokens already issued carry, kept with the routing key of the cell that issued it), `auth_time`, `amr`, clients and
  * both expiries are unchanged, so that a step-up or a `max_age` is judged against it as before. It is found in the new cell only if the
  * cells share `sessions-secret`, `session-cookie-secret` and `user-agent-cookie-secret` (`CellFingerprints`). A session that has ended
  * (an expiry in place, or idle) is not carried; its `sid:` revocation is.
  *
  * What does not travel, and ends with the move: conversations in progress, authorization codes, pushed authorization requests and
  * attempt counters.
  *
  * @param version the shape of this document; one that is not [[UserMoveDocument.Version]] is refused whole
  * @param moveId the move central made it for: an arrival is taken only for the move its envelope names
  */
final case class UserMoveDocument(
    version: Int,
    userId: UUID,
    moveId: UUID,
    user: UserMoveDocument.User,
    passwords: List[UserMoveDocument.Password],
    passkeys: List[UserMoveDocument.Passkey],
    roles: List[UserMoveDocument.Role],
    consents: List[UserMoveDocument.Consent],
    refreshTokens: List[UserMoveDocument.RefreshToken],
    sessions: List[UserMoveDocument.Session],
    userAgents: List[UserMoveDocument.UserAgent],
    revocations: List[UserMoveDocument.Revocation],
) derives JsonCodec

object UserMoveDocument:
  val Version = 1

  /** Bytes are base64url, as everywhere an id or a hash is written for a person or a peer to read. */
  given JsonCodec[Chunk[Byte]] = JsonCodec[String].transformOrFail(
    text => Try(Chunk.fromArray(Base64.urlDecode(text))).toEither.left.map(_ => "not base64url"),
    bytes => Base64.urlEncode(bytes.toArray),
  )

  /** `users`. */
  final case class User(
      id: UUID,
      email: Option[String],
      phone: Option[String],
      login: Option[String],
      claims: Json.Obj,
      uiLocales: Option[List[String]],
      lastVersion: Option[UUID],
  ) derives JsonCodec

  /** `user_passwords`: `id` orders the history of a user's passwords. */
  final case class Password(
      id: Long,
      password: Chunk[Byte],
      salt: Chunk[Byte],
      createdAt: Instant,
      expiresAt: Option[Instant],
  ) derives JsonCodec

  /** `passkeys`. */
  final case class Passkey(
      id: Chunk[Byte],
      publicKey: Chunk[Byte],
      signatureCounter: Long,
      deviceType: String,
      backedUp: Boolean,
      backupEligible: Boolean,
      transports: Option[List[String]],
      attestationObject: Option[Chunk[Byte]],
      clientDataJson: Option[Chunk[Byte]],
      aaguid: Option[Chunk[Byte]],
      name: Option[String],
      lastUsedAt: Option[Instant],
      createdAt: Instant,
      updatedAt: Instant,
  ) derives JsonCodec

  /** `user_roles`. */
  final case class Role(tenantId: String, roleId: String) derives JsonCodec

  /** `user_consents`. */
  final case class Consent(
      clientId: String,
      scope: List[String],
      grantedAt: Instant,
      expiresAt: Option[Instant],
  ) derives JsonCodec

  /** `refresh_tokens`: `id` is the MAC of the token under `REFRESH_TOKENS_SECRET`, which every cell of a partition shares. A
    * generation rotated away is carried too (`rotatedAt`, `idempotencyKey`): a replay of it must still resolve to its family.
    */
  final case class RefreshToken(
      id: Chunk[Byte],
      familyId: String,
      rotatedAt: Option[Instant],
      idempotencyKey: Option[Chunk[Byte]],
      /** `retired_by_carry_over`: the row was retired at its first use in a cell it was carried to, see [[versola.oauth.session.SessionRepository.findCarriedRetirementTip]]. */
      retiredByCarryOver: Boolean,
      sessionId: Chunk[Byte],
      publicSessionId: String,
      clientId: String,
      audience: List[String],
      scope: List[String],
      issuedAt: Instant,
      expiresAt: Instant,
      requestedClaims: Option[Json],
      uiLocales: Option[List[String]],
      nonce: Option[String],
      acr: Option[String],
      amr: Json,
      authTime: Instant,
      cnf: Option[Json],
      authorizationDetails: Option[List[Json]],
  ) derives JsonCodec

  /** A relying party that joined a session, as `sso_sessions.clients` stores it. */
  final case class SessionClient(clientId: String, enteredAt: Instant) derives JsonCodec

  /** `sso_sessions`: `id` is the MAC of the cookie's secret, `publicId` the `sid`, `userAgentId` the remembered device it was signed in on
    * (carried with it in [[UserMoveDocument.userAgents]], unless the device was forgotten or a row of another user holds the id there).
    * `amr` is the stored JSON of the passed factors and travels as it is. The row names no user: the arrival writes it for the user the
    * document is for. */
  final case class Session(
      id: Chunk[Byte],
      publicId: String,
      clients: List[SessionClient],
      userAgentId: UUID,
      createdAt: Instant,
      amr: Json,
      expiresAt: Instant,
      idleExpiresAt: Option[Instant],
  ) derives JsonCodec

  /** `user_agents`: a remembered device of the user. */
  final case class UserAgent(
      id: UUID,
      platform: Option[String],
      os: Option[String],
      browser: Option[String],
      version: Option[String],
      raw: Option[String],
      createdAt: Instant,
      expiresAt: Instant,
  ) derives JsonCodec

  /** `auth_revocations` of the user, the ones that have not expired: `key` is the stored `jti:`, `fam:`, `sid:` or `sub:` key,
    * `cause` the stored text, `tenantId` what limits the feed an edge pulls. A revocation that names no user, or expired, is not
    * carried: the first cannot be attributed, the second refuses nothing. */
  final case class Revocation(
      key: String,
      expiresAt: Instant,
      issuedBefore: Option[Instant],
      cause: String,
      tenantId: Option[String],
  ) derives JsonCodec

  /** The document with its rows in an order that depends on what they are and not on how a storage returned them. */
  def canonical(document: UserMoveDocument): UserMoveDocument =
    document.copy(
      passwords = document.passwords.sortBy(_.id),
      passkeys = document.passkeys.sortBy(passkey => key(passkey.id)),
      roles = document.roles.sortBy(role => (role.tenantId, role.roleId)),
      consents = document.consents.sortBy(_.clientId),
      refreshTokens = document.refreshTokens.sortBy(token => key(token.id)),
      sessions = document.sessions.sortBy(session => key(session.id)),
      userAgents = document.userAgents.sortBy(_.id.toString),
      revocations = document.revocations.sortBy(_.key),
    )

  /** The digest the export answers with and the completion checks (base64url SHA-256): of the document in canonical order (rows
    * sorted, the fields of every JSON object sorted by name, no white space), so that two exports of rows that did not change give
    * the same one, and a change of any column of any travelling row gives another. A refresh token, a session, a device or a revocation that expires between two
    * exports leaves the second document and so changes the digest: harmless (the target is brought up to date) and rare. */
  def digest(document: UserMoveDocument): String =
    def sorted(json: Json): Json = json match
      case Json.Obj(fields) => Json.Obj(fields.sortBy(_._1).map((name, value) => name -> sorted(value)))
      case Json.Arr(elements) => Json.Arr(elements.map(sorted))
      case other => other
    // Encoding a document to a JSON tree does not fail; if it ever did, a digest of nothing would say "unchanged" for everything.
    val tree = canonical(document).toJsonAST.fold(error => throw IllegalStateException(s"a move document is not encodable: $error"), identity)
    val text = sorted(tree).toJson
    Base64.urlEncode(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)))

  /** The document as bytes, and back; a document that is not valid, or of a version this build does not know, is not one. */
  def encode(document: UserMoveDocument): Array[Byte] = document.toJson.getBytes(StandardCharsets.UTF_8)

  def decode(bytes: Array[Byte]): Either[DocumentError, UserMoveDocument] =
    String(bytes, StandardCharsets.UTF_8).fromJson[UserMoveDocument].left.map(_ => DocumentError.Invalid).flatMap: document =>
      if document.version != Version then Left(DocumentError.UnsupportedVersion(document.version))
      else if document.user.id != document.userId then Left(DocumentError.Invalid)
      else if !document.revocations.forall(revocationOf(document.userId)) then Left(DocumentError.Invalid)
      // A session, a device or a revocation named twice is not one this build exports, and an insert of it would fail half way.
      else if document.sessions.map(session => key(session.id)).distinct.size != document.sessions.size ||
        document.sessions.map(_.publicId).distinct.size != document.sessions.size ||
        document.userAgents.map(_.id).distinct.size != document.userAgents.size ||
        // A revocation is one row to a key, and the arrival writes them several to a statement, which may not name a row twice.
        document.revocations.map(_.key).distinct.size != document.revocations.size
      then Left(DocumentError.Invalid)
      else Right(document)

  private def key(bytes: Chunk[Byte]): String = Base64.urlEncode(bytes.toArray)

  /** A revocation of the document is one of a kind this build knows, and a `sub:` one names the user the document is for: an entry
    * that refused another user's tokens is not the move of this one. */
  private def revocationOf(userId: UUID)(revocation: Revocation): Boolean =
    RevocationKey.decode(revocation.key) match
      case None => false
      case Some(RevocationKey.Sub(subject)) => subject == userId.toString
      case Some(_) => true

  /** Why a document is not taken: a closed set. */
  enum DocumentError(val code: String):
    case Invalid extends DocumentError("invalid_document")
    case UnsupportedVersion(version: Int) extends DocumentError("unsupported_version")

    /** The rows name a tenant, a client or a scope this cell's synced configuration does not know; `what` says which kind. */
    case NotInConfiguration(what: String) extends DocumentError("invalid_document")
