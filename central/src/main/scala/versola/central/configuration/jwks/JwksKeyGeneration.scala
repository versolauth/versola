package versola.central.configuration.jwks

import versola.util.{JWT, Secret, SecurityService}
import zio.json.ast.Json
import zio.{Task, ZIO}

import javax.crypto.SecretKey

/** Generating a signing key is the same operation whether an operator asks for one or
  * bootstrap seeds the first set, and the two must not drift: a seeded key that is encrypted
  * or published differently from a generated one is a key auth can only sign with by accident.
  */
object JwksKeyGeneration:
  /** A generated key, ready to store: the public half as it will be published, the private
    * half already encrypted at rest.
    */
  case class Generated(kid: String, jwk: Json.Obj, privateKey: Secret)

  /** `HS256` is rejected rather than represented: it is a shared secret, so there would be
    * nothing to publish in a JWKS that is not itself the signing key. `RS256` is generated
    * like any other: only a `standard` tenant may select it to sign with (see
    * `ChallengeSettingsService`), and a `fapi2` tenant is refused the selection there rather
    * than the key being refused here, since the key is not tied to a tenant until it is picked.
    */
  def generate(
      securityService: SecurityService,
      algorithm: JWT.Algorithm,
      encryptionKey: SecretKey,
  ): Task[Generated] =
    for
      (baseKeyId, publicJwk, pkcs8) <- algorithm match
        case JWT.Algorithm.RS256 | JWT.Algorithm.PS256 =>
          // Both are RSA-2048. A separate keypair per kid rather than one published twice:
          // using one key with two padding schemes trades key separation for nothing, since
          // generating a keypair is a one-off cost paid at rotation.
          securityService.generateRsaKeyPair.map(pair =>
            (pair.keyId, pair.toPublicJwk, pair.privateKey.getEncoded),
          )
        case JWT.Algorithm.ES256 =>
          securityService.generateEcKeyPair.map(pair =>
            (pair.keyId, pair.toPublicJwk, pair.privateKey.getEncoded),
          )
        case JWT.Algorithm.HS256 =>
          ZIO.fail(JwksService.Error("HS256 is not a JWKS signing algorithm"))
      // Kids are timestamps to the second, so seeding every algorithm in one second would
      // otherwise collide on the primary key.
      kid = s"$baseKeyId-${algorithm.toString.toLowerCase}"
      encrypted <- securityService.encryptAes256(pkcs8, encryptionKey)
    yield Generated(
      kid = kid,
      // RsaKeyPair publishes itself as PS256, being what the services sign to one another with. The
      // `alg` is what a verifier goes by, so it is set from the algorithm asked for.
      jwk = withField(withField(publicJwk, "kid", kid), "alg", algorithm.toString),
      privateKey = Secret(encrypted),
    )

  private def withField(jwk: Json.Obj, name: String, value: String): Json.Obj =
    Json.Obj(jwk.fields.filterNot(_._1 == name) :+ (name -> Json.Str(value)))
