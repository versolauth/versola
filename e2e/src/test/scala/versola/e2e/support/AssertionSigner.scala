package versola.e2e.support

import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.{Curve, ECKey}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader, JWSObject, Payload}
import zio.*
import zio.json.*
import zio.json.ast.Json

import java.security.interfaces.{ECPrivateKey, ECPublicKey}
import java.util.UUID

/** The client half of RFC 7523 `private_key_jwt`: one key pair, the JWK Set a client
  * registers its public half as, and the assertions it signs with the private half.
  *
  * Held for a whole test, like [[DpopProver]], and for the same reason -- the keys a client
  * registered are the only ones its assertions are verified against, so a helper that
  * generated a fresh pair per call would authenticate nothing.
  *
  * `ES256`, which is what auth advertises by default in
  * `token_endpoint_auth_signing_alg_values_supported`.
  */
final class AssertionSigner private (private val signingKey: ECPrivateKey, publicJwk: ECKey):

  /** The `jwks` document to register the client with. */
  val jwks: Json.Obj =
    Json.Obj("keys" -> Json.Arr(publicJwk.toJSONString.fromJson[Json.Obj].toOption.get))

  /** The private half of the same key, as central stores it for an edge fronting this client.
    *
    * Carries the `alg` the public half in [[jwks]] leaves out: a signer has to state which
    * algorithm it used, while a verifier can work it out from the signature's own header.
    */
  val privateJwk: Json.Obj =
    ECKey.Builder(publicJwk)
      .privateKey(signingKey)
      .algorithm(JWSAlgorithm.ES256)
      .build()
      .toJSONString.fromJson[Json.Obj].toOption.get

  /** One assertion.
    *
    * @param audience RFC 7523 §3 requires this to name the server the assertion is sent to. The `fapi2` profile
    *   accepts the issuer identifier alone (FAPI 2.0 §5.3.2.1-8); `standard` also accepts the endpoint URL.
    * @param jti reused deliberately by the replay test -- every other caller wants a fresh one, which is the default.
    * @param lifetime how far ahead `exp` sits, which the tenant's configured ceiling bounds.
    * @param signWith a key other than the registered one, for the assertion that has to be refused.
    * @param audienceAsArray sends `aud` as a one-element JSON array. The payload is written by hand: Nimbus
    *   normalises a single audience back to a string.
    * @param notBefore offset of `nbf` from now, absent leaves the claim out.
    * @param issuedAt offset of `iat` from now, absent leaves the claim out.
    */
  def assertion(
      clientId: String,
      audience: String,
      jti: Option[String] = None,
      lifetime: Duration = 60.seconds,
      signWith: Option[ECPrivateKey] = None,
      audienceAsArray: Boolean = false,
      notBefore: Option[Duration] = None,
      issuedAt: Option[Duration] = None,
  ): Task[String] =
    // Wall time, not the test clock: the server judges `exp` and `nbf` against its own.
    Clock.ClockLive.instant.flatMap: now =>
      def at(offset: Duration): Json = Json.Num(now.plusSeconds(offset.toSeconds).getEpochSecond)
      val claims = Chunk[(String, Json)](
        "iss" -> Json.Str(clientId),
        "sub" -> Json.Str(clientId),
        "aud" -> (if audienceAsArray then Json.Arr(Json.Str(audience)) else Json.Str(audience)),
        "jti" -> Json.Str(jti.getOrElse(UUID.randomUUID().toString)),
        "exp" -> at(lifetime),
      ) ++ notBefore.map("nbf" -> at(_)) ++ issuedAt.map("iat" -> at(_))
      sign(Json.Obj(claims), signWith)

  /** The private half of a pair this client never registered, for the assertion that has to
    * be refused however well formed it is. */
  def foreignKey: Task[ECPrivateKey] = AssertionSigner.make.map(_.signingKey)

  /** RFC 9101 §4: a signed request object, carrying whatever claims the caller supplies
    * (typically the same parameters a plain authorization request would have sent, plus
    * `iss`/`aud`/`exp`/`client_id`) rather than the fixed assertion shape [[assertion]] signs.
    */
  def requestObject(claims: (String, Json)*)(signWith: Option[ECPrivateKey] = None): Task[String] =
    sign(Json.Obj(Chunk.fromIterable(claims)), signWith)

  private def sign(claims: Json.Obj, signWith: Option[ECPrivateKey]): Task[String] =
    ZIO.attempt:
      val header = JWSHeader.Builder(JWSAlgorithm.ES256).keyID(publicJwk.getKeyID).build()
      val jws = JWSObject(header, Payload(claims.toJson))
      jws.sign(ECDSASigner(signWith.getOrElse(signingKey)))
      jws.serialize()

object AssertionSigner:

  /** RFC 7523 §2.2: the fixed `client_assertion_type` a token request carries. */
  val Type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

  /** A signer for a key central generated at registration, rather than one made here and
    * registered.
    *
    * The point of the distinction: [[make]] proves an assertion signed with a key the test
    * already held is accepted, which says nothing about the key central hands back. Only a
    * signer built from that document shows it arrives usable -- carrying its private half,
    * naming a `kid` the stored set publishes, and signing something auth verifies.
    */
  def fromPrivateJwk(document: Json.Obj): Task[AssertionSigner] =
    ZIO.attempt:
      val key = ECKey.parse(document.toString).nn
      AssertionSigner(key.toECPrivateKey.nn, key.toPublicJWK.nn)

  def make: Task[AssertionSigner] =
    ZIO.attempt:
      val generator = java.security.KeyPairGenerator.getInstance("EC").nn
      generator.initialize(Curve.P_256.toECParameterSpec)
      val pair = generator.generateKeyPair().nn
      AssertionSigner(
        pair.getPrivate.asInstanceOf[ECPrivateKey],
        ECKey.Builder(Curve.P_256, pair.getPublic.asInstanceOf[ECPublicKey])
          .keyID(UUID.randomUUID().toString)
          .build(),
      )
