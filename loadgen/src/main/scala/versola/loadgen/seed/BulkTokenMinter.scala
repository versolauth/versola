package versola.loadgen.seed

import versola.loadgen.protocol.DpopKeyPool
import versola.util.{MAC, Secret, SecureRandom, SecurityService}
import zio.{Chunk, Task, ZIO}

/** Draws the refresh-token material of the warm mobile cohort (dev spec §10 step 6).
  *
  * The MACs go through [[SecurityService.mac]], auth's own keyed hash, rather than being
  * recomputed here: what auth looks up on presentation has to be byte-for-byte what is stored.
  * A MAC is cheap next to Argon2, so the only bound needed is the fiber budget.
  *
  * @param parallelism
  *   concurrent ids; the same budget the password hasher uses
  * @param dpop
  *   the pool the drivers sign with, so the seeded `cnf.jkt` is the key a driver will present;
  *   `None` on a bearer campaign
  */
final class BulkTokenMinter(
    security: SecurityService,
    secureRandom: SecureRandom,
    refreshTokensSecret: Secret.Bytes32,
    sessionsSecret: Secret.Bytes32,
    parallelism: Int,
    dpop: Option[DpopKeyPool],
):

  def mintAll(ids: Chunk[Long]): Task[Chunk[(Long, RefreshTokenMaterial)]] =
    ZIO
      .foreachPar(ids)(id => mint(id).map((id, _)))
      .withParallelism(parallelism)

  private def mint(id: Long): Task[RefreshTokenMaterial] =
    for
      (rawToken, tokenMac) <- drawMaced(refreshTokensSecret)
      // Only the MAC is kept: a refresh exchange never reads the raw session id back.
      (_, sessionMac) <- drawMaced(sessionsSecret)
      familyId <- secureRandom.nextBytes(BulkTokenMinter.IdBytes)
      publicSessionId <- secureRandom.nextBytes(BulkTokenMinter.IdBytes)
    yield RefreshTokenMaterial(
      rawToken = rawToken,
      tokenMac = tokenMac,
      sessionMac = sessionMac,
      familyId = familyId,
      publicSessionId = publicSessionId,
      dpopJkt = dpop.map(_.keyFor(id).jkt),
    )

  /** Fresh random bytes and their MAC under `secret`. */
  private def drawMaced(secret: Secret.Bytes32): Task[(Array[Byte], MAC)] =
    for
      raw <- secureRandom.nextBytes(BulkTokenMinter.TokenBytes)
      mac <- security.mac(Secret(raw), secret)
    yield (raw, mac)

object BulkTokenMinter:
  /** Width of a raw refresh token and of a raw session id. */
  val TokenBytes = 32

  /** Width of a family id and of a public session id. */
  val IdBytes = 16
