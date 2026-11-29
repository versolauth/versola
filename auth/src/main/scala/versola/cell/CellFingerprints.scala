package versola.cell

import versola.util.CoreConfig

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** What a cell says it shares with the other cells of its partition, without saying it (versolauth/versola#547): every cell must hold
  * the same `passwords-secret` and the way passwords are hashed, `refresh-tokens-secret`, `sessions-secret`,
  * `session-cookie-secret`, `user-agent-cookie-secret`, `security.antifraud-subject-secret`,
  * `jwt.issuer` and `mutual-tls.external-url`, or a user moved to a cell that differs cannot sign in there, and the move is never
  * rolled back.
  *
  * The three session secrets are what a browser session that travels with its user is found by: `sessions-secret` keys the stored id of
  * the session (`sso_sessions.id` is the MAC of the cookie's secret part under it), `session-cookie-secret` signs the cookie the browser
  * still presents (the new cell verifies a cookie the old one issued), and `user-agent-cookie-secret` signs the remembered-device cookie it
  * presents with it. With any of them different, a carried session is silently not found, or its cookie refused, and the user signs in again. Central asks each cell (`GET /cell/fingerprints`) and compares.
  *
  * A fingerprint is lowercase hex of 32 bytes, over the ASCII label `versola cell fingerprint v1:<name>`:
  *  - a secret: HMAC-SHA256 keyed with the secret over the label. The secret never leaves the cell, and the fingerprint gives no
  *    shortcut to it: finding the key from a HMAC is a guess at the key.
  *  - a setting that is no secret: SHA-256 over the label, `:` and the canonical string of the value. The canonical string is the
  *    value exactly as configured (no trimming, no case folding, no removal of a trailing `/`: two spellings are two values, and a
  *    false difference only stops a move). An optional value that is absent is the string `absent`, and a present one is `present:`
  *    followed by the value, so that no value can be taken for absence.
  *
  * The cell's id and its own key pair are not part of any fingerprint: they are what tells cells apart.
  *
  * `antifraud-subject-secret` is the key actually used: the configured one, or the `sessions-secret` a config without it falls back to
  * (`CoreConfig.Security.antifraudSubjectSecret`). Two cells that both leave it unset agree only when their sessions secrets do, which is
  * what their antifraud hashes depend on.
  *
  * `password-hashing` is [[PasswordHashing]]: the Argon2id parameters this build verifies a password with. The constants are
  * `SecurityService`'s private ones; `CellFingerprintsSpec` pins a real hash so that a change to them cannot pass unnoticed here.
  */
object CellFingerprints:
  val Names: List[String] =
    List(
      "passwords-secret",
      "password-hashing",
      "refresh-tokens-secret",
      "sessions-secret",
      "session-cookie-secret",
      "user-agent-cookie-secret",
      "antifraud-subject-secret",
      "issuer",
      "mutual-tls-external-url",
    )

  /** The Argon2id parameters a stored password was hashed with, as `SecurityService` applies them (OWASP: 19 MiB, 2 passes, 1 lane);
    * the pepper (`passwords-secret`) is Argon2's `additional` input and the salt is stored with the password. */
  val PasswordHashing = "argon2id;v=19;m=19456;t=2;p=1;len=32;additional=pepper"

  private def label(name: String): String = s"versola cell fingerprint v1:$name"

  private def hex(bytes: Array[Byte]): String = bytes.map(byte => f"${byte & 0xff}%02x").mkString

  def secret(name: String, key: Array[Byte]): String =
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    hex(mac.doFinal(label(name).getBytes(StandardCharsets.US_ASCII)))

  def setting(name: String, canonical: String): String =
    hex(MessageDigest.getInstance("SHA-256").digest(s"${label(name)}:$canonical".getBytes(StandardCharsets.UTF_8)))

  private def optional(value: Option[String]): String = value.fold("absent")(present => s"present:$present")

  def of(config: CoreConfig): Map[String, String] =
    val security = config.security
    Map(
      "passwords-secret" -> secret("passwords-secret", security.passwordsSecret),
      "password-hashing" -> setting("password-hashing", PasswordHashing),
      "refresh-tokens-secret" -> secret("refresh-tokens-secret", security.refreshTokensSecret),
      "sessions-secret" -> secret("sessions-secret", security.sessionsSecret),
      "session-cookie-secret" -> secret("session-cookie-secret", security.sessionCookieSecret),
      "user-agent-cookie-secret" -> secret("user-agent-cookie-secret", security.userAgentCookieSecret),
      "antifraud-subject-secret" -> secret("antifraud-subject-secret", security.antifraudSubjectSecret.getOrElse(security.sessionsSecret)),
      "issuer" -> setting("issuer", config.jwt.issuer),
      "mutual-tls-external-url" -> setting("mutual-tls-external-url", optional(config.mutualTls.map(_.externalUrl))),
    )
