package versola.central.configuration.topology

import versola.util.Secret
import zio.json.ast.Json

import java.time.Instant

/** The key a cell seals a hand-over with (versolauth/versola#557): an EC P-256 pair central generated when it created the cell.
  *
  * @param keyId the `kid` of every seal the cell signs, random and not derived from the cell
  * @param publicKey the public JWK as an `auth` verifies a seal with: `kty` `EC`, `crv` `P-256`, `x`, `y`, `kid`, `alg` `ES256`, `use` `sig`
  * @param privateKey the PKCS#8 bytes of the private half, AES-GCM encrypted under `client-secrets-secret` as the private signing keys of
  *                   the tenants are ([[versola.central.configuration.jwks.JwksRecord]]). It leaves central only encrypted to the cell it
  *                   belongs to ([[versola.central.SecretTransport]]), and is shown by no admin route
  */
final case class CellHandoffKey(
    cellId: CellId,
    keyId: String,
    publicKey: Json.Obj,
    privateKey: Secret,
    createdAt: Instant,
):
  /** What stands in for the key in a log line or an error: the private half is never printed. */
  override def toString: String = s"CellHandoffKey(cell=$cellId, keyId=$keyId)"
