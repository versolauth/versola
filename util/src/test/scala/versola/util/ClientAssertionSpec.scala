package versola.util

import com.nimbusds.jose.crypto.{ECDSASigner, MACSigner, RSASSASigner}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet, KeyUse, RSAKey}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader, JWSObject, JWSSigner, Payload}
import com.nimbusds.jwt.SignedJWT
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.{ECPrivateKey, ECPublicKey, RSAPrivateKey, RSAPublicKey}
import java.time.Instant
import scala.jdk.CollectionConverters.*

object ClientAssertionSpec extends ZIOSpecDefault:

  private type Err = ClientAssertion.Error

  // Key material -----------------------------------------------------------------------------

  private val ecGenerator = KeyPairGenerator.getInstance("EC")
  ecGenerator.initialize(Curve.P_256.toECParameterSpec)
  private val ecPair = ecGenerator.generateKeyPair()
  private val ecSecret = ecPair.getPrivate.asInstanceOf[ECPrivateKey]
  private val ecPublic = ecPair.getPublic.asInstanceOf[ECPublicKey]
  private val ecJwk = ECKey.Builder(Curve.P_256, ecPublic).keyID("ec-1").build()

  private val strangerPair = ecGenerator.generateKeyPair()
  private val strangerSecret = strangerPair.getPrivate.asInstanceOf[ECPrivateKey]
  private val strangerJwk =
    ECKey.Builder(Curve.P_256, strangerPair.getPublic.asInstanceOf[ECPublicKey]).keyID("ec-2").build()

  private val rsaGenerator = KeyPairGenerator.getInstance("RSA")
  rsaGenerator.initialize(2048)
  private val rsaPair = rsaGenerator.generateKeyPair()
  private val rsaSecret = rsaPair.getPrivate.asInstanceOf[RSAPrivateKey]
  private val rsaJwk = RSAKey.Builder(rsaPair.getPublic.asInstanceOf[RSAPublicKey]).keyID("rsa-1").build()

  private def registered(jwks: JWK*): JWT.PublicKeys = JWT.PublicKeys(JWKSet(jwks.toList.asJava))

  // Fixtures ----------------------------------------------------------------------------------

  private val Client = "client-1"
  private val Issuer = "https://auth.example.com"
  private val TokenUrl = s"$Issuer/token"

  private val fapiAudience = JwtAudience.IssuerOnly(Issuer)
  private val lenientAudience = JwtAudience.AnyOf(Set(Issuer, TokenUrl))

  private val now = Instant.parse("2024-01-01T00:00:00Z")
  private val lifetimeCap = 5.minutes
  private val AnyAlgorithm = ClientAssertion.Algorithm.values.toSet

  private def at(offsetSeconds: Long): Json.Num = Json.Num(now.plusSeconds(offsetSeconds).getEpochSecond)

  /** A complete, valid claim set. `Some` replaces a claim, `None` removes it. */
  private def payload(changes: (String, Option[Json])*): Json.Obj =
    val base = Map[String, Json](
      "iss" -> Json.Str(Client),
      "sub" -> Json.Str(Client),
      "aud" -> Json.Str(Issuer),
      "jti" -> Json.Str("jti-1"),
      "exp" -> at(60),
    )
    val merged = changes.foldLeft(base):
      case (acc, (name, Some(value))) => acc.updated(name, value)
      case (acc, (name, None)) => acc - name
    Json.Obj(Chunk.fromIterable(merged))

  private def set(name: String, value: Json): (String, Option[Json]) = name -> Some(value)
  private def drop(name: String): (String, Option[Json]) = name -> None

  /** Signs the claims exactly as written. Going through a JWS object instead of `JWTClaimsSet`
    * is what lets a test send `aud` as a one-element array, which Nimbus would otherwise fold
    * into a string. */
  private def sign(
      claims: Json.Obj,
      alg: JWSAlgorithm = JWSAlgorithm.ES256,
      signer: JWSSigner = ECDSASigner(ecSecret),
      kid: Option[String] = Some("ec-1"),
  ): String =
    val header = JWSHeader.Builder(alg)
    kid.foreach(header.keyID)
    val jws = JWSObject(header.build(), Payload(claims.toString))
    jws.sign(signer)
    jws.serialize()

  /** A payload written by hand so that `aud` appears twice, which a JSON object model cannot express. */
  private val duplicatedAud =
    s"""{"iss":"$Client","sub":"$Client","aud":"$Issuer","aud":"$TokenUrl","jti":"jti-1","exp":${now.plusSeconds(60).getEpochSecond}}"""

  private def rawSigned(rawPayload: String): String =
    val jws = JWSObject(JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-1").build(), Payload(rawPayload))
    jws.sign(ECDSASigner(ecSecret))
    jws.serialize()

  private def signed(changes: (String, Option[Json])*): String = sign(payload(changes*))

  private def check(
      token: String,
      keys: JWT.PublicKeys = registered(ecJwk),
      audience: JwtAudience = fapiAudience,
      algorithms: Set[ClientAssertion.Algorithm] = AnyAlgorithm,
  ): IO[Err, ClientAssertion.Assertion] =
    ClientAssertion.verify(
      token = token,
      keys = keys,
      allowedAlgorithms = algorithms,
      clientId = Client,
      audience = audience,
      now = now,
      maxLifetime = lifetimeCap,
    )

  private def outcome(token: String, audience: JwtAudience = fapiAudience): UIO[Either[Err, ClientAssertion.Assertion]] =
    check(token, audience = audience).either

  private def metadata(json: String): Json.Obj =
    json.fromJson[Json.Obj].fold(msg => sys.error(s"fixture is not a JSON object: $msg"), identity)

  // Suites ------------------------------------------------------------------------------------

  private val acceptedSuite = suite("what is accepted")(
    test("an ES256 assertion yields the jti and the signed expiry for replay bookkeeping") {
      outcome(signed()).map: result =>
        assertTrue(
          result.map(_.jti) == Right("jti-1"),
          result.map(_.expiresAt) == Right(now.plusSeconds(60)),
        )
    },
    test("PS256 and RS256 signatures from a registered RSA key") {
      def rsa(alg: JWSAlgorithm) =
        check(
          sign(payload(), alg, RSASSASigner(rsaSecret), Some("rsa-1")),
          keys = registered(rsaJwk),
        ).either
      for
        ps <- rsa(JWSAlgorithm.PS256)
        rs <- rsa(JWSAlgorithm.RS256)
      yield assertTrue(ps.isRight, rs.isRight)
    },
    test("an iat in the recent past") {
      outcome(signed(set("iat", at(-30)))).map(r => assertTrue(r.isRight))
    },
    test("an assertion minted by issue() under the issuer-only rule") {
      for
        token <- ClientAssertion.issue(
          clientId = Client,
          audience = Issuer,
          algorithm = ClientAssertion.Algorithm.ES256,
          keyId = "ec-1",
          privateKey = ecSecret,
        )
        stamp <- Clock.instant
        result <- ClientAssertion.verify(
          token = token,
          keys = registered(ecJwk),
          allowedAlgorithms = AnyAlgorithm,
          clientId = Client,
          audience = fapiAudience,
          now = stamp,
          maxLifetime = lifetimeCap,
        ).either
      yield assertTrue(result.isRight)
    },
  )

  private val audienceSuite = suite("audience")(
    test("fapi: the issuer as a string is the only accepted form") {
      outcome(signed(set("aud", Json.Str(Issuer)))).map(r => assertTrue(r.isRight))
    },
    test("fapi: an endpoint URL is refused") {
      outcome(signed(set("aud", Json.Str(TokenUrl)))).map(r => assertTrue(r == Left(ClientAssertion.Error.AudienceMismatch)))
    },
    test("fapi: an array is refused even when it names only the issuer") {
      for
        single <- outcome(signed(set("aud", Json.Arr(Json.Str(Issuer)))))
        pair <- outcome(signed(set("aud", Json.Arr(Json.Str(Issuer), Json.Str("https://other.example")))))
      yield assertTrue(
        single == Left(ClientAssertion.Error.AudienceMismatch),
        pair == Left(ClientAssertion.Error.AudienceMismatch),
      )
    },
    test("standard: the endpoint URL as a string is accepted") {
      outcome(signed(set("aud", Json.Str(TokenUrl))), lenientAudience).map(r => assertTrue(r.isRight))
    },
    test("standard: an array passes on one accepted member, foreign siblings notwithstanding") {
      val mixed = Json.Arr(Json.Str("https://foreign.example"), Json.Str(TokenUrl))
      outcome(signed(set("aud", mixed)), lenientAudience).map(r => assertTrue(r.isRight))
    },
    test("a foreign audience string is refused under both policies") {
      val foreign = signed(set("aud", Json.Str("https://foreign.example")))
      for
        strict <- outcome(foreign, fapiAudience)
        lenient <- outcome(foreign, lenientAudience)
      yield assertTrue(
        strict == Left(ClientAssertion.Error.AudienceMismatch),
        lenient == Left(ClientAssertion.Error.AudienceMismatch),
      )
    },
    test("an array of only foreign names is refused under the lenient policy") {
      val foreign = Json.Arr(Json.Str("https://a.example"), Json.Str("https://b.example"))
      outcome(signed(set("aud", foreign)), lenientAudience)
        .map(r => assertTrue(r == Left(ClientAssertion.Error.AudienceMismatch)))
    },
    test("repeated array members collapse and still count as the one name they are") {
      val repeated = Json.Arr(Json.Str(TokenUrl), Json.Str(TokenUrl))
      outcome(signed(set("aud", repeated)), lenientAudience).map(r => assertTrue(r.isRight))
    },
    // Nimbus decodes the whole claim set before the raw `aud` reader runs, so a wrongly typed aud
    // never reaches it: the token is rejected as not a JWT.
    test("a number, an object, or an array holding a non-string cannot be decoded at all") {
      val shapes = List(
        Json.Num(7),
        Json.Obj("x" -> Json.Str(Issuer)),
        Json.Arr(Json.Str(Issuer), Json.Num(1)),
        Json.Bool(true),
      )
      ZIO.foreach(shapes)(shape => outcome(signed(set("aud", shape)), lenientAudience)).map: results =>
        assertTrue(results == shapes.map(_ => Left(ClientAssertion.Error.NotJWT)))
    },
    test("an aud that is JSON null counts as missing") {
      outcome(signed(set("aud", Json.Null)), lenientAudience)
        .map(r => assertTrue(r == Left(ClientAssertion.Error.MissingClaim("aud"))))
    },
    // Nimbus refuses a duplicated key outright, and `aud` is read from that same parse, so the
    // token can never be judged by one `aud` while another parser would have seen a second.
    test("a payload with two aud keys is judged by Nimbus' parse, which refuses it") {
      val token = rawSigned(duplicatedAud)
      val nimbusRefuses = scala.util.Try(SignedJWT.parse(token).getJWTClaimsSet).isFailure
      outcome(token, lenientAudience).map(r => assertTrue(nimbusRefuses, r == Left(ClientAssertion.Error.NotJWT)))
    },
    test("an empty array names nobody and counts as missing") {
      outcome(signed(set("aud", Json.Arr())), lenientAudience)
        .map(r => assertTrue(r == Left(ClientAssertion.Error.MissingClaim("aud"))))
    },
    test("the Set[String] overload behaves as an any-of policy") {
      val viaSet = ClientAssertion.verify(
        token = signed(set("aud", Json.Str(TokenUrl))),
        keys = registered(ecJwk),
        allowedAlgorithms = AnyAlgorithm,
        clientId = Client,
        acceptedAudiences = Set(Issuer, TokenUrl),
        now = now,
        maxLifetime = lifetimeCap,
      ).either
      val refused = ClientAssertion.verify(
        token = signed(set("aud", Json.Str("https://foreign.example"))),
        keys = registered(ecJwk),
        allowedAlgorithms = AnyAlgorithm,
        clientId = Client,
        acceptedAudiences = Set(Issuer, TokenUrl),
        now = now,
        maxLifetime = lifetimeCap,
      ).either
      for
        ok <- viaSet
        no <- refused
      yield assertTrue(ok.isRight, no == Left(ClientAssertion.Error.AudienceMismatch))
    },
  )

  private val timingSuite = suite("timing claims")(
    test("exp in the past is expired, and exp equal to now already is") {
      for
        past <- outcome(signed(set("exp", at(-1))))
        exactlyNow <- outcome(signed(set("exp", at(0))))
      yield assertTrue(
        past == Left(ClientAssertion.Error.Expired),
        exactlyNow == Left(ClientAssertion.Error.Expired),
      )
    },
    test("the lifetime cap is inclusive: now + cap passes, one second more does not") {
      val cap = lifetimeCap.toSeconds
      for
        edge <- outcome(signed(set("exp", at(cap))))
        beyond <- outcome(signed(set("exp", at(cap + 1))))
      yield assertTrue(
        edge.isRight,
        beyond == Left(ClientAssertion.Error.LifetimeTooLong),
      )
    },
    test("FutureLeeway is sixty seconds") {
      assertTrue(ClientAssertion.FutureLeeway == 60.seconds)
    },
    test("nbf may lead by up to the leeway and no further (FAPI 2.0 5.3.2.1-13)") {
      def run(lead: Long) = outcome(signed(set("exp", at(120)), set("nbf", at(lead))))
      for
        within <- ZIO.foreach(List(9L, 10L, 11L, 60L))(run)
        beyond <- run(61)
      yield assertTrue(
        within.forall(_.isRight),
        beyond == Left(ClientAssertion.Error.NotYetValid),
      )
    },
    test("iat may lead by up to the leeway and no further") {
      def run(lead: Long) = outcome(signed(set("exp", at(120)), set("iat", at(lead))))
      for
        within <- ZIO.foreach(List(10L, 60L))(run)
        beyond <- run(61)
      yield assertTrue(
        within.forall(_.isRight),
        beyond == Left(ClientAssertion.Error.IssuedInFuture),
      )
    },
  )

  private val claimSuite = suite("claims")(
    test("each of jti, exp, iss, sub and aud is required, and the error names it") {
      ZIO.foreach(List("jti", "exp", "iss", "sub", "aud")): name =>
        outcome(signed(drop(name))).map(name -> _)
      .map: results =>
        assertTrue(results.forall((name, result) => result == Left(ClientAssertion.Error.MissingClaim(name))))
    },
    // Same reason as for aud: the claim set fails to decode before any single claim is read.
    test("a claim of the wrong type makes the token undecodable rather than missing a claim") {
      for
        iss <- outcome(signed(set("iss", Json.Num(5))))
        jti <- outcome(signed(set("jti", Json.Arr())))
        exp <- outcome(signed(set("exp", Json.Str("soon"))))
      yield assertTrue(
        iss == Left(ClientAssertion.Error.NotJWT),
        jti == Left(ClientAssertion.Error.NotJWT),
        exp == Left(ClientAssertion.Error.NotJWT),
      )
    },
    test("iss and sub must both be the client being authenticated") {
      for
        iss <- outcome(signed(set("iss", Json.Str("someone-else"))))
        sub <- outcome(signed(set("sub", Json.Str("someone-else"))))
      yield assertTrue(
        iss == Left(ClientAssertion.Error.IssuerMismatch),
        sub == Left(ClientAssertion.Error.IssuerMismatch),
      )
    },
  )

  private val keySuite = suite("keys and algorithms")(
    test("a signature by a key the client never registered") {
      outcome(sign(payload(), signer = ECDSASigner(strangerSecret), kid = None))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.InvalidSignature)))
    },
    test("a kid that names no registered key is not retried against the others") {
      check(sign(payload(), kid = Some("missing")), keys = registered(ecJwk, strangerJwk)).either
        .map(r => assertTrue(r == Left(ClientAssertion.Error.UnknownKey)))
    },
    test("the kid selects among several registered keys") {
      check(signed(), keys = registered(strangerJwk, ecJwk)).either.map(r => assertTrue(r.isRight))
    },
    test("without a kid every usable key is tried") {
      check(sign(payload(), kid = None), keys = registered(strangerJwk, ecJwk)).either
        .map(r => assertTrue(r.isRight))
    },
    test("an algorithm outside the advertised set") {
      check(signed(), algorithms = Set(ClientAssertion.Algorithm.PS256)).either
        .map(r => assertTrue(r == Left(ClientAssertion.Error.UnsupportedAlgorithm)))
    },
    test("HMAC is client_secret_jwt and is not recognised here") {
      val token = sign(payload(), JWSAlgorithm.HS256, MACSigner(Array.fill[Byte](32)(7)), kid = None)
      outcome(token).map(r => assertTrue(r == Left(ClientAssertion.Error.UnsupportedAlgorithm)))
    },
    test("a key pinned to another alg is unusable") {
      val pinned = ECKey.Builder(Curve.P_256, ecPublic).keyID("ec-1").algorithm(JWSAlgorithm.ES384).build()
      check(signed(), keys = registered(pinned)).either
        .map(r => assertTrue(r == Left(ClientAssertion.Error.UnknownKey)))
    },
    test("a key registered for encryption is unusable") {
      val encryption = ECKey.Builder(Curve.P_256, ecPublic).keyID("ec-1").keyUse(KeyUse.ENCRYPTION).build()
      check(signed(), keys = registered(encryption)).either
        .map(r => assertTrue(r == Left(ClientAssertion.Error.UnknownKey)))
    },
    test("text that is not a JWS") {
      outcome("not-a-jwt").map(r => assertTrue(r == Left(ClientAssertion.Error.NotJWT)))
    },
    test("a JWS whose payload is not a JSON object") {
      val jws = JWSObject(JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-1").build(), Payload("[1,2]"))
      jws.sign(ECDSASigner(ecSecret))
      outcome(jws.serialize()).map(r => assertTrue(r == Left(ClientAssertion.Error.NotJWT)))
    },
  )

  /** The order in which independent defects are reported is observable, and callers audit it. */
  private val orderSuite = suite("order of checks")(
    test("algorithm is judged before the signature") {
      val forged = sign(payload(), signer = ECDSASigner(strangerSecret))
      check(forged, algorithms = Set(ClientAssertion.Algorithm.RS256)).either
        .map(r => assertTrue(r == Left(ClientAssertion.Error.UnsupportedAlgorithm)))
    },
    test("signature is judged before any claim") {
      val forged = sign(payload(set("iss", Json.Str("someone-else"))), signer = ECDSASigner(strangerSecret))
      outcome(forged).map(r => assertTrue(r == Left(ClientAssertion.Error.InvalidSignature)))
    },
    test("a missing jti is reported ahead of an issuer mismatch") {
      outcome(signed(set("iss", Json.Str("someone-else")), drop("jti")))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.MissingClaim("jti"))))
    },
    test("a missing exp is reported ahead of an issuer mismatch") {
      outcome(signed(set("iss", Json.Str("someone-else")), drop("exp")))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.MissingClaim("exp"))))
    },
    test("issuer mismatch is reported ahead of audience mismatch") {
      outcome(signed(set("iss", Json.Str("someone-else")), set("aud", Json.Str("https://x.example"))))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.IssuerMismatch)))
    },
    test("a missing audience is reported ahead of a missing jti") {
      outcome(signed(drop("aud"), drop("jti")))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.MissingClaim("aud"))))
    },
    test("a missing jti or exp is reported ahead of an audience mismatch") {
      val foreign = set("aud", Json.Str("https://x.example"))
      for
        noJti <- outcome(signed(foreign, drop("jti")))
        noExp <- outcome(signed(foreign, drop("exp")))
        both <- outcome(signed(foreign))
      yield assertTrue(
        noJti == Left(ClientAssertion.Error.MissingClaim("jti")),
        noExp == Left(ClientAssertion.Error.MissingClaim("exp")),
        both == Left(ClientAssertion.Error.AudienceMismatch),
      )
    },
    test("audience mismatch is reported ahead of expiry") {
      outcome(signed(set("aud", Json.Str("https://x.example")), set("exp", at(-5))))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.AudienceMismatch)))
    },
    test("expiry is reported ahead of a premature nbf") {
      outcome(signed(set("exp", at(-5)), set("nbf", at(500))))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.Expired)))
    },
    test("an excessive lifetime is reported ahead of a premature nbf") {
      outcome(signed(set("exp", at(3600)), set("nbf", at(500))))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.LifetimeTooLong)))
    },
    test("a premature nbf is reported ahead of a premature iat") {
      outcome(signed(set("nbf", at(500)), set("iat", at(500))))
        .map(r => assertTrue(r == Left(ClientAssertion.Error.NotYetValid)))
    },
  )

  private val algorithmMetadataSuite = suite("Algorithm.fromMetadata")(
    test("reads the advertised names") {
      val document = metadata("""{"token_endpoint_auth_signing_alg_values_supported":["RS256"]}""")
      assertTrue(ClientAssertion.Algorithm.fromMetadata(document) == Set(ClientAssertion.Algorithm.RS256))
    },
    test("only an absent field means the default; a field of unknown names means nothing is allowed") {
      val absent = metadata("{}")
      val unknown = metadata("""{"token_endpoint_auth_signing_alg_values_supported":["EdDSA"]}""")
      assertTrue(
        ClientAssertion.Algorithm.fromMetadata(absent) == ClientAssertion.Algorithm.Default,
        ClientAssertion.Algorithm.fromMetadata(unknown).isEmpty,
      )
    },
  )

  def spec = suite("ClientAssertion")(
    suite("verify")(acceptedSuite, audienceSuite, timingSuite, claimSuite, keySuite, orderSuite),
    algorithmMetadataSuite,
  )
