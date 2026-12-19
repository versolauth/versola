package versola.cell

import versola.auth.TestEnvConfig
import versola.util.{CoreConfig, RoutingKey, Salt, Secret, SecureRandom, SecurityService, UnitSpecBase}
import zio.ZIO
import zio.test.*

/** What a cell says it shares with the others of its partition (versolauth/versola#547): equal where the settings are equal, apart
  * where one is not, and never the secret. */
object CellFingerprintsSpec extends UnitSpecBase:

  /** The test vector central's side pins as well: the key is the 16 bytes `00 01 .. 0f`. */
  private val vectorKey: Array[Byte] = Array.tabulate(16)(_.toByte)
  private val vectorPasswordsSecret = "e90b7eec5ddccf3e28066b78c41f479661ed18c9fc13480494b942d6b222f751"
  private val vectorIssuer = "3a2e6dd68b2730cc56d62fa500ba291be64b292b53fe4071bbda8f6160d9b20f"
  private val vectorMtlsAbsent = "d2d3345c21394b59eeb1fbb697310dbe02dd64a41abd8f5fbd8b2f0ec8cbe00c"
  private val vectorMtlsPresent = "0a8b557cf96d4725adc9f168e4ca2769a7ce8298f24c91ad0bb6ed0bf6def051"
  private val vectorPasswordHashing = "77587ac866c81941be72a0f02537646782d1b38639128e696e97aee3553156b9"

  /** What `SecurityService.hashPassword` makes of fixed inputs under the Argon2id parameters [[CellFingerprints.PasswordHashing]] names. */
  private val argon2Vector = "b4ffe0eba955dea2c31de4549b571de816667e9b970871379f76e4341362417e"

  private val second = RoutingKey.CellId.parse("kz-2").toOption
  private val base: CoreConfig = TestEnvConfig.cellCoreConfig
  private def bytes(n: Int, length: Int) = Array.fill(length)(n.toByte)

  private def changedOnly(changed: CoreConfig, name: String) =
    val before = CellFingerprints.of(base)
    val after = CellFingerprints.of(changed)
    CellFingerprints.Names.filter(n => before(n) != after(n)) == List(name)

  def spec = suite("CellFingerprints")(
    test("are exactly the nine names, each lowercase hex of 32 bytes") {
      val all = CellFingerprints.of(base)
      assertTrue(
        all.keySet == Set(
          "passwords-secret",
          "password-hashing",
          "refresh-tokens-secret",
          "sessions-secret",
          "session-cookie-secret",
          "user-agent-cookie-secret",
          "antifraud-subject-secret",
          "issuer",
          "mutual-tls-external-url",
        ),
        all.keySet == CellFingerprints.Names.toSet,
        all.values.forall(_.matches("[0-9a-f]{64}")),
      )
    },
    test("pin the vectors central pins: a secret by HMAC-SHA256 over the label, a setting by SHA-256 over the label and the canonical value") {
      assertTrue(
        CellFingerprints.secret("passwords-secret", vectorKey) == vectorPasswordsSecret,
        CellFingerprints.setting("issuer", "https://id.example.com") == vectorIssuer,
        CellFingerprints.setting("mutual-tls-external-url", "absent") == vectorMtlsAbsent,
        CellFingerprints.setting("mutual-tls-external-url", "present:https://mtls.example.com:8443") == vectorMtlsPresent,
        CellFingerprints.setting("password-hashing", CellFingerprints.PasswordHashing) == vectorPasswordHashing,
      )
    },
    test("a cell with another id and another key pair of its own, and the same settings, has the same fingerprints") {
      val another = TestEnvConfig.withKeyPairOf(base, TestEnvConfig.anotherCellKeyPair).copy(cellId = second)
      assertTrue(
        another.cellId != base.cellId,
        another.central.keyId != base.central.keyId,
        CellFingerprints.of(another) == CellFingerprints.of(base),
      )
    },
    test("each setting changed alone changes exactly its own fingerprint") {
      val security = base.security
      assertTrue(
        changedOnly(base.copy(security = security.copy(passwordsSecret = Secret.Bytes16(bytes(1, 16)))), "passwords-secret"),
        changedOnly(base.copy(security = security.copy(refreshTokensSecret = Secret.Bytes32(bytes(1, 32)))), "refresh-tokens-secret"),
        // two of the three secrets a carried browser session is found by (versolauth/versola#1051); the third has a test of its own below
        changedOnly(base.copy(security = security.copy(sessionCookieSecret = Secret.Bytes32(bytes(1, 32)))), "session-cookie-secret"),
        changedOnly(base.copy(security = security.copy(userAgentCookieSecret = Secret.Bytes32(bytes(1, 32)))), "user-agent-cookie-secret"),
        changedOnly(
          base.copy(security = security.copy(antifraudSubjectSecret = Some(Secret.Bytes32(bytes(1, 32))))),
          "antifraud-subject-secret",
        ),
        changedOnly(base.copy(jwt = base.jwt.copy(issuer = "https://other.example.com")), "issuer"),
        changedOnly(base.copy(mutualTls = TestEnvConfig.coreConfigWithMutualTls.mutualTls), "mutual-tls-external-url"),
      )
    },
    test("the sessions secret changes its own fingerprint, and the antifraud one only where it is the key actually used") {
      val pinned = base.copy(security = base.security.copy(antifraudSubjectSecret = Some(Secret.Bytes32(bytes(2, 32)))))
      val changed = pinned.copy(security = pinned.security.copy(sessionsSecret = Secret.Bytes32(bytes(1, 32))))
      val before = CellFingerprints.of(pinned)
      val after = CellFingerprints.of(changed)
      assertTrue(
        CellFingerprints.Names.filter(name => before(name) != after(name)) == List("sessions-secret"),
        // with none configured the antifraud key is the sessions secret, so both say so
        CellFingerprints.Names.filter(name =>
          CellFingerprints.of(base)(name) != CellFingerprints.of(
            base.copy(security = base.security.copy(sessionsSecret = Secret.Bytes32(bytes(1, 32)))),
          )(name),
        ).toSet == Set("sessions-secret", "antifraud-subject-secret"),
      )
    },
    test("the three session secrets are told apart even when they hold the same bytes") {
      val same = Secret.Bytes32(bytes(5, 32))
      val all = CellFingerprints.of(
        base.copy(security = base.security.copy(sessionsSecret = same, sessionCookieSecret = same, userAgentCookieSecret = same)),
      )
      assertTrue(Set(all("sessions-secret"), all("session-cookie-secret"), all("user-agent-cookie-secret")).size == 3)
    },
    test("a secret that is not the one the other cell holds is told apart, and a secret of another kind with the same bytes is not mistaken for it") {
      val secret = Secret.Bytes32(bytes(7, 32))
      val security = base.security.copy(refreshTokensSecret = secret, antifraudSubjectSecret = Some(secret))
      val all = CellFingerprints.of(base.copy(security = security))
      assertTrue(all("refresh-tokens-secret") != all("antifraud-subject-secret"))
    },
    test("an absent mutual-tls address and the address the word `absent` are two values") {
      val spelled = base.copy(mutualTls = TestEnvConfig.coreConfigWithMutualTls.mutualTls.map(_.copy(externalUrl = "absent")))
      assertTrue(CellFingerprints.of(spelled)("mutual-tls-external-url") != CellFingerprints.of(base)("mutual-tls-external-url"))
    },
    test("the antifraud fingerprint is of the key actually used: the sessions secret when none is configured") {
      val security = base.security.copy(sessionsSecret = Secret.Bytes32(bytes(9, 32)))
      assertTrue(
        CellFingerprints.of(base.copy(security = security))("antifraud-subject-secret") !=
          CellFingerprints.of(base)("antifraud-subject-secret"),
        CellFingerprints.of(base.copy(security = security.copy(antifraudSubjectSecret = Some(base.security.sessionsSecret))))(
          "antifraud-subject-secret",
        ) == CellFingerprints.of(base)("antifraud-subject-secret"),
      )
    },
    test("no fingerprint holds a secret: none contains the hex of any secret of the config") {
      val security = base.security.copy(passwordsSecret = Secret.Bytes16(bytes(0xab, 16)))
      val hexOfSecret = "ab" * 16
      assertTrue(CellFingerprints.of(base.copy(security = security)).values.forall(!_.contains(hexOfSecret)))
    },
    test("the Argon2id parameters the fingerprint names are the ones the password service hashes with") {
      for
        service <- ZIO.service[SecurityService]
        hash <- service.hashPassword(Secret("password".getBytes), Salt(bytes(1, 16)), Secret.Bytes16(bytes(2, 16)))
      yield assertTrue(hash.map(byte => f"${byte & 0xff}%02x").mkString == argon2Vector)
    },
  ).provide(SecureRandom.live, SecurityService.live)
