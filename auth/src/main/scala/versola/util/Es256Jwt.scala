package versola.util

import zio.json.JsonDecoder
import zio.{IO, ZIO}

/** Verification of the JWTs a cell signs to another cell with its handoff key (a sign-in or a registration handed over): ES256 and
  * nothing else, and one that carries an expiry and an id.
  *
  * What [[Rs256Jwt]] does for the keys cells and central know each other by, for the P-256 key central makes for a cell. The
  * algorithm is the one this names, not the one the token's header asks for, and not what the key behind its `kid` could verify.
  */
object Es256Jwt:
  private case class Algorithm(alg: String) derives JsonDecoder

  private case class Expiring(exp: Long, jti: String) derives JsonDecoder

  /** Verified against `keys` (looked up by the token's `kid`), `typ` `JWT`, `exp` and `jti` present, `exp` not past unless `validateExpiry` is off (a caller that allows for a clock skew judges it itself). The caller still
    * checks what the claims say: `iss`, `aud`, and takes the `jti` once. */
  def deserialize[A: JsonDecoder](token: String, keys: JWT.PublicKeys, validateExpiry: Boolean = true): IO[JWT.Error, A] =
    for
      header <- JWT.parseHeader[Algorithm](token)
      _ <- ZIO.fail(JWT.Error.InvalidSignature).unless(header.alg == "ES256")
      _ <- JWT.parseClaims[Expiring](token)
      claims <- JWT.deserialize[A](token, keys, JWT.Type.JWT, validateExpiry)
    yield claims
