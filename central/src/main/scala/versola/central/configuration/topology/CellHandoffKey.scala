package versola.central.configuration.topology

import versola.util.{Secret, SecureRandom, SecurityService}
import zio.json.ast.Json
import zio.{Clock, Duration, Task}

import java.time.Instant
import javax.crypto.spec.SecretKeySpec

/** A key a cell seals a hand-over with (versolauth/versola#557): an EC P-256 pair central generated, when it created the cell or when the key
  * was rotated ([[CellHandoffKey.generate]]). A cell has one key, and a second while the first is being replaced.
  *
  * @param keyId the `kid` of every seal signed with the key, random and not derived from the cell
  * @param publicKey the public JWK as an `auth` verifies a seal with: `kty` `EC`, `crv` `P-256`, `x`, `y`, `kid`, `alg` `ES256`, `use` `sig`
  * @param privateKey the PKCS#8 bytes of the private half, AES-GCM encrypted under `client-secrets-secret` as the private signing keys of
  *                   the tenants are ([[versola.central.configuration.jwks.JwksRecord]]). It leaves central only encrypted to the cell it
  *                   belongs to ([[versola.central.SecretTransport]]), and is shown by no admin route
  * @param signFrom the instant from which the cell signs with this key; the key is published from the moment it exists, so that the cells
  *                 that verify have read it before the first seal signed with it arrives
  */
final case class CellHandoffKey(
    cellId: CellId,
    keyId: String,
    publicKey: Json.Obj,
    privateKey: Secret,
    signFrom: Instant,
    createdAt: Instant,
):
  /** What stands in for the key in a log line or an error: the private half is never printed. */
  override def toString: String = s"CellHandoffKey(cell=$cellId, keyId=$keyId)"

object CellHandoffKey:
  /** The length, in hex characters, of the id of a handoff key: 128 bits. */
  val IdLength = 32

  /** The pair a cell seals a hand-over with: the id is random and has nothing of the cell in it, and the private half is encrypted under
    * `client-secrets-secret` before it goes anywhere, as the private signing keys of the tenants are. Made here for every key there is, the
    * first of a cell and each that replaces it. */
  def generate(
      cell: CellId,
      signFrom: Instant,
      security: SecurityService,
      secureRandom: SecureRandom,
      clientSecretsSecret: Secret,
  ): Task[CellHandoffKey] =
    for
      pair <- security.generateEcKeyPair
      keyId <- secureRandom.nextHex(IdLength)
      now <- Clock.instant
      encrypted <- security.encryptAes256(pair.privateKey.getEncoded, SecretKeySpec(clientSecretsSecret, "AES"))
    yield CellHandoffKey(
      cellId = cell,
      keyId = keyId,
      publicKey = pair.copy(keyId = keyId).toPublicJwk,
      privateKey = Secret(encrypted),
      signFrom = signFrom,
      createdAt = now,
    )

  /** The key a cell signs with at `now`: of the keys of the cell, the one with the greatest `sign_from` that is not after `now`. None when
    * the cell has none yet in force (a key whose time has not come is published, and signs nothing). */
  def signing(keys: Iterable[CellHandoffKey], now: Instant): Option[CellHandoffKey] =
    keys.filterNot(_.signFrom.isAfter(now)).maxByOption(key => (key.signFrom, key.keyId))

  /** How far before `now` a key made now signs from, so that a replica of central whose clock is a little behind still serves it as the key in
    * force instead of the one it replaces. */
  val NowSkew: Duration = Duration.fromSeconds(5)

  /** The instant the key a cell signs with is removed, when a key follows it: that key's `sign_from` and `keepFor`, as [[retired]] works it out
    * (the key is deleted at the first check after). None while no key follows. */
  def notAfter(keys: Iterable[CellHandoffKey], signing: CellHandoffKey, keepFor: Duration): Option[Instant] =
    keys.map(_.signFrom).filter(_.isAfter(signing.signFrom)).reduceOption((a, b) => if a.isBefore(b) then a else b).map(_.plus(keepFor))

  /** Whether the keys of one cell call for a new one at `now`: the key it signs with has done so for more than `rotateEvery`, and no key waits
    * for its time (a replacement already published). A cell with no key in force is not rotated: there is nothing to replace. */
  def isDue(keys: Iterable[CellHandoffKey], now: Instant, rotateEvery: Duration): Boolean =
    !keys.exists(_.signFrom.isAfter(now)) && signing(keys, now).exists(key => key.signFrom.plus(rotateEvery).isBefore(now))

  /** The keys of one cell that no seal is left to verify: not the key it signs with, and followed by a key that began signing more than `keepFor`
    * ago, which is longer than a seal lives and than a cell takes to learn of the change. */
  def retired(keys: Vector[CellHandoffKey], now: Instant, keepFor: Duration): Vector[CellHandoffKey] =
    val before = now.minus(keepFor)
    keys.filter(key => keys.exists(next => next.signFrom.isAfter(key.signFrom) && next.signFrom.isBefore(before)))
