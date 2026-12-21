package versola.util

import com.nimbusds.jose.crypto.{ECDSASigner, RSASSASigner}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet, RSAKey}
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader, JWSObject, JWSSigner, Payload}
import com.nimbusds.jwt.SignedJWT
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.{ECPrivateKey, ECPublicKey, RSAPrivateKey, RSAPublicKey}
import java.time.Instant
import scala.jdk.CollectionConverters.*

object RequestObjectSpec extends ZIOSpecDefault:

  private type Err = RequestObject.Error

  // Key material -----------------------------------------------------------------------------

  private val ecGenerator = KeyPairGenerator.getInstance("EC")
  ecGenerator.initialize(Curve.P_256.toECParameterSpec)
  private val ecPair = ecGenerator.generateKeyPair()
  private val ecSecret = ecPair.getPrivate.asInstanceOf[ECPrivateKey]
  private val ecJwk = ECKey.Builder(Curve.P_256, ecPair.getPublic.asInstanceOf[ECPublicKey]).keyID("ec-1").build()

  private val strangerSecret = ecGenerator.generateKeyPair().getPrivate.asInstanceOf[ECPrivateKey]

  private val rsaGenerator = KeyPairGenerator.getInstance("RSA")
  rsaGenerator.initialize(2048)
  private val rsaPair = rsaGenerator.generateKeyPair()
  private val rsaSecret = rsaPair.getPrivate.asInstanceOf[RSAPrivateKey]
  private val rsaJwk = RSAKey.Builder(rsaPair.getPublic.asInstanceOf[RSAPublicKey]).keyID("rsa-1").build()

  private def registered(jwks: JWK*): JWT.PublicKeys = JWT.PublicKeys(JWKSet(jwks.toList.asJava))

  // Fixtures ----------------------------------------------------------------------------------

  private val Client = "client-1"
  private val Issuer = "https://auth.example.com"
  private val AuthorizeUrl = s"$Issuer/authorize"

  private val fapiAudience = JwtAudience.IssuerOnly(Issuer)
  private val lenientAudience = JwtAudience.AnyOf(Set(Issuer, AuthorizeUrl))

  private val now = Instant.parse("2024-01-01T00:00:00Z")
  private val lifetimeCap = 5.minutes
  private val AnyAlgorithm = ClientAssertion.Algorithm.values.toSet
  private val HourSeconds = 3600L

  private def at(offsetSeconds: Long): Json.Num = Json.Num(now.plusSeconds(offsetSeconds).getEpochSecond)

  /** A complete object: `Some` replaces a claim, `None` removes it. */
  private def body(changes: (String, Option[Json])*): Json.Obj =
    val base = Map[String, Json](
      "iss" -> Json.Str(Client),
      "aud" -> Json.Str(Issuer),
      "exp" -> at(60),
      "nbf" -> at(0),
      "client_id" -> Json.Str(Client),
      "response_type" -> Json.Str("code"),
      "redirect_uri" -> Json.Str("https://client.example.com/callback"),
      "scope" -> Json.Str("openid"),
    )
    val merged = changes.foldLeft(base):
      case (acc, (name, Some(value))) => acc.updated(name, value)
      case (acc, (name, None)) => acc - name
    Json.Obj(Chunk.fromIterable(merged))

  private def set(name: String, value: Json): (String, Option[Json]) = name -> Some(value)
  private def drop(name: String): (String, Option[Json]) = name -> None

  /** Signs the payload text as given: `JWTClaimsSet` would round fractional dates and fold a
    * one-element `aud` array into a string, and both are under test. */
  private def sign(
      claims: Json.Obj,
      alg: JWSAlgorithm = JWSAlgorithm.ES256,
      signer: JWSSigner = ECDSASigner(ecSecret),
      kid: Option[String] = Some("ec-1"),
      typ: Option[String] = None,
  ): String =
    val header = JWSHeader.Builder(alg)
    kid.foreach(header.keyID)
    typ.foreach(value => header.`type`(JOSEObjectType(value)))
    val jws = JWSObject(header.build(), Payload(claims.toString))
    jws.sign(signer)
    jws.serialize()

  private def signed(changes: (String, Option[Json])*): String = sign(body(changes*))

  private def check(
      token: String,
      keys: JWT.PublicKeys = registered(ecJwk),
      audience: JwtAudience = fapiAudience,
      algorithms: Set[ClientAssertion.Algorithm] = AnyAlgorithm,
      requireNotBefore: Boolean = true,
  ): IO[Err, Json.Obj] =
    RequestObject.verify(
      token = token,
      keys = keys,
      allowedAlgorithms = algorithms,
      clientId = Client,
      audience = audience,
      now = now,
      maxLifetime = lifetimeCap,
      requireNotBefore = requireNotBefore,
    )

  private def outcome(token: String): UIO[Either[Err, Json.Obj]] = check(token).either

  private def refused(error: Err)(result: Either[Err, Json.Obj]) = result == Left(error)

  private def jsonObject(text: String): Json.Obj =
    text.fromJson[Json.Obj].fold(message => sys.error(s"fixture is not a JSON object: $message"), identity)

  // Suites ------------------------------------------------------------------------------------

  private val acceptedSuite = suite("what is accepted")(
    test("a complete object hands back its request parameters") {
      outcome(signed()).map: result =>
        assertTrue(
          result.map(_.get("response_type")) == Right(Some(Json.Str("code"))),
          result.map(_.get("scope")) == Right(Some(Json.Str("openid"))),
        )
    },
    test("a PS256 signature from a registered RSA key") {
      check(sign(body(), JWSAlgorithm.PS256, RSASSASigner(rsaSecret), Some("rsa-1")), registered(rsaJwk)).either
        .map(r => assertTrue(r.isRight))
    },
    test("an object minted by sign() passes the fapi2 settings straight away") {
      for
        token <- RequestObject.sign(
          parameters = Map("client_id" -> Chunk(Client)),
          clientId = Client,
          audience = Issuer,
          algorithm = ClientAssertion.Algorithm.ES256,
          keyId = "ec-1",
          privateKey = ecSecret,
        )
        stamp <- Clock.instant
        result <- RequestObject.verify(
          token = token,
          keys = registered(ecJwk),
          allowedAlgorithms = AnyAlgorithm,
          clientId = Client,
          audience = fapiAudience,
          now = stamp,
          maxLifetime = lifetimeCap,
          requireNotBefore = true,
        ).either
      yield assertTrue(result.isRight)
    },
    test("the Set[String] overload is any-of with nbf optional") {
      val token = sign(body(set("aud", Json.Str(AuthorizeUrl)), drop("nbf")))
      RequestObject.verify(
        token = token,
        keys = registered(ecJwk),
        allowedAlgorithms = AnyAlgorithm,
        clientId = Client,
        acceptedAudiences = Set(Issuer, AuthorizeUrl),
        now = now,
        maxLifetime = lifetimeCap,
      ).either.map(r => assertTrue(r.isRight))
    },
  )

  private val audienceSuite = suite("audience")(
    test("fapi: the authorization endpoint URL is not the issuer") {
      outcome(signed(set("aud", Json.Str(AuthorizeUrl)))).map(r => assertTrue(refused(RequestObject.Error.AudienceMismatch)(r)))
    },
    test("fapi: an array is refused even when it holds just the issuer") {
      outcome(signed(set("aud", Json.Arr(Json.Str(Issuer)))))
        .map(r => assertTrue(refused(RequestObject.Error.AudienceMismatch)(r)))
    },
    test("standard: the endpoint string, or an array holding the issuer among others, is accepted") {
      def run(aud: Json) = check(signed(set("aud", aud)), audience = lenientAudience).either
      for
        endpoint <- run(Json.Str(AuthorizeUrl))
        array <- run(Json.Arr(Json.Str(Issuer), Json.Str("https://foreign.example")))
      yield assertTrue(endpoint.isRight, array.isRight)
    },
    test("another server's name is refused under either policy") {
      val token = signed(set("aud", Json.Str("https://elsewhere.example")))
      for
        strict <- check(token).either
        lenient <- check(token, audience = lenientAudience).either
      yield assertTrue(
        refused(RequestObject.Error.AudienceMismatch)(strict),
        refused(RequestObject.Error.AudienceMismatch)(lenient),
      )
    },
    test("a missing, empty or malformed aud") {
      for
        missing <- outcome(signed(drop("aud")))
        empty <- outcome(signed(set("aud", Json.Arr())))
        number <- outcome(signed(set("aud", Json.Num(1))))
        mixed <- outcome(signed(set("aud", Json.Arr(Json.Str(Issuer), Json.Bool(true)))))
      yield assertTrue(
        missing == Left(RequestObject.Error.MissingClaim("aud")),
        empty == Left(RequestObject.Error.MissingClaim("aud")),
        number == Left(RequestObject.Error.MalformedClaim("aud")),
        mixed == Left(RequestObject.Error.MalformedClaim("aud")),
      )
    },
  )

  private val windowSuite = suite("validity window")(
    test("fapi2 demands nbf; a standard tenant does not") {
      val undated = signed(drop("nbf"))
      for
        strict <- check(undated).either
        lenient <- check(undated, audience = lenientAudience, requireNotBefore = false).either
      yield assertTrue(strict == Left(RequestObject.Error.MissingClaim("nbf")), lenient.isRight)
    },
    test("an nbf older than an hour is refused, one inside the hour is not (FAPI 1.0 Advanced 5.2.2-17)") {
      for
        stale <- outcome(signed(set("nbf", at(-(HourSeconds + 1))), set("exp", at(60))))
        fresh <- outcome(signed(set("nbf", at(-3500)), set("exp", at(60))))
      yield assertTrue(stale == Left(RequestObject.Error.NotBeforeTooOld), fresh.isRight)
    },
    test("exp may not sit more than an hour after nbf") {
      outcome(signed(set("nbf", at(-3500)), set("exp", at(-3500 + HourSeconds + 1))))
        .map(r => assertTrue(r == Left(RequestObject.Error.LifetimeTooLong)))
    },
    test("exp is required and must still lie ahead") {
      for
        absent <- outcome(signed(drop("exp")))
        past <- outcome(signed(set("exp", at(-1))))
        exactlyNow <- outcome(signed(set("exp", at(0))))
      yield assertTrue(
        absent == Left(RequestObject.Error.MissingClaim("exp")),
        past == Left(RequestObject.Error.Expired),
        exactlyNow == Left(RequestObject.Error.Expired),
      )
    },
    test("exp is bounded by the tenant's lifetime cap, inclusively") {
      for
        edge <- outcome(signed(set("exp", at(lifetimeCap.toSeconds))))
        beyond <- outcome(signed(set("exp", at(lifetimeCap.toSeconds + 1))))
      yield assertTrue(edge.isRight, beyond == Left(RequestObject.Error.LifetimeTooLong))
    },
    test("nbf and iat may lead by at most the sixty second leeway") {
      def nbf(lead: Long) = outcome(signed(set("exp", at(120)), set("nbf", at(lead))))
      def iat(lead: Long) = outcome(signed(set("exp", at(120)), set("iat", at(lead))))
      for
        nbfInside <- ZIO.foreach(List(9L, 10L, 11L, 60L))(nbf)
        nbfOutside <- nbf(61)
        iatInside <- ZIO.foreach(List(10L, 60L))(iat)
        iatOutside <- iat(61)
      yield assertTrue(
        nbfInside.forall(_.isRight),
        nbfOutside == Left(RequestObject.Error.NotYetValid),
        iatInside.forall(_.isRight),
        iatOutside == Left(RequestObject.Error.IssuedInFuture),
      )
    },
    // RFC 7519 section 2: NumericDate may carry a fraction. Dropping it would widen the window.
    test("a fractional date is read at its exact instant") {
      for
        notYet <- outcome(signed(set("exp", at(120)), set("nbf", Json.Num(BigDecimal(now.getEpochSecond) + 60.5))))
        expired <- outcome(signed(set("exp", Json.Num(BigDecimal(now.getEpochSecond) - 0.5))))
      yield assertTrue(
        notYet == Left(RequestObject.Error.NotYetValid),
        expired == Left(RequestObject.Error.Expired),
      )
    },
    test("a remainder below a nanosecond rounds nbf towards the future") {
      val sliver = BigDecimal(now.getEpochSecond + 60) + BigDecimal("0.0000000001")
      outcome(signed(set("exp", at(120)), set("nbf", Json.Num(sliver))))
        .map(r => assertTrue(r == Left(RequestObject.Error.NotYetValid)))
    },
    // The window must never widen: exp rounds down and nbf and iat round up, at nanosecond
    // granularity. A tenth of a nanosecond past the boundary is what tells the directions apart.
    test("exp rounds down: a sliver past now is not yet in the future") {
      outcome(signed(set("exp", Json.Num(BigDecimal(now.getEpochSecond) + BigDecimal("0.0000000001")))))
        .map(r => assertTrue(r == Left(RequestObject.Error.Expired)))
    },
    test("exp rounds down at the lifetime cap too: a sliver past it still fits") {
      val sliver = BigDecimal(now.getEpochSecond + lifetimeCap.toSeconds) + BigDecimal("0.0000000001")
      for
        within <- outcome(signed(set("exp", Json.Num(sliver))))
        beyond <- outcome(signed(set("exp", Json.Num(BigDecimal(now.getEpochSecond + lifetimeCap.toSeconds) + BigDecimal("0.000000001")))))
      yield assertTrue(within.isRight, beyond == Left(RequestObject.Error.LifetimeTooLong))
    },
    test("iat rounds up: a sliver past the leeway is in the future") {
      outcome(signed(set("exp", at(120)), set("iat", Json.Num(BigDecimal(now.getEpochSecond + 60) + BigDecimal("0.0000000001")))))
        .map(r => assertTrue(r == Left(RequestObject.Error.IssuedInFuture)))
    },
    test("a NumericDate beyond the range of an Instant is malformed, for nbf and iat") {
      val huge = Json.Num(BigDecimal("1e30"))
      for
        nbf <- outcome(signed(set("nbf", huge)))
        iat <- outcome(signed(set("iat", huge)))
        iatText <- outcome(signed(set("iat", Json.Str("later"))))
      yield assertTrue(
        nbf == Left(RequestObject.Error.MalformedClaim("nbf")),
        iat == Left(RequestObject.Error.MalformedClaim("iat")),
        iatText == Left(RequestObject.Error.MalformedClaim("iat")),
      )
    },
    test("an nbf exactly an hour old passes the age check; its exp then cannot also lie ahead") {
      outcome(signed(set("nbf", at(-HourSeconds)), set("exp", at(60))))
        .map(r => assertTrue(r == Left(RequestObject.Error.LifetimeTooLong)))
    },
    test("exp exactly an hour after nbf is within the window") {
      outcome(signed(set("nbf", at(-3500)), set("exp", at(-3500 + HourSeconds))))
        .map(r => assertTrue(r.isRight))
    },
    test("without the fapi2 requirement an nbf is still held to its age and to the leeway") {
      def lenient(nbf: Long) =
        check(signed(set("nbf", at(nbf)), set("exp", at(60))), audience = lenientAudience, requireNotBefore = false).either
      for
        stale <- lenient(-(HourSeconds + 1))
        premature <- lenient(61)
      yield assertTrue(
        stale == Left(RequestObject.Error.NotBeforeTooOld),
        premature == Left(RequestObject.Error.NotYetValid),
      )
    },
    test("a date that is not a number is malformed") {
      outcome(signed(set("exp", Json.Str("tomorrow"))))
        .map(r => assertTrue(r == Left(RequestObject.Error.MalformedClaim("exp"))))
    },
  )

  private val headerSuite = suite("header type")(
    test("the registered type and plain JWT pass; another type does not") {
      for
        typed <- outcome(sign(body(), typ = Some(RequestObject.Type)))
        plain <- outcome(sign(body(), typ = Some("JWT")))
        foreign <- outcome(sign(body(), typ = Some("dpop+jwt")))
      yield assertTrue(typed.isRight, plain.isRight, foreign == Left(RequestObject.Error.UnexpectedType))
    },
  )

  private val identitySuite = suite("who signed what")(
    test("a client_id inside that differs from the one outside") {
      outcome(signed(set("client_id", Json.Str("other-client"))))
        .map(r => assertTrue(r == Left(RequestObject.Error.ClientIdMismatch)))
    },
    test("client_id is required and must be a string") {
      for
        absent <- outcome(signed(drop("client_id")))
        numeric <- outcome(signed(set("client_id", Json.Num(3))))
      yield assertTrue(
        absent == Left(RequestObject.Error.MissingClaim("client_id")),
        numeric == Left(RequestObject.Error.MalformedClaim("client_id")),
      )
    },
    test("an issuer other than the client") {
      outcome(signed(set("iss", Json.Str("https://third-party.example"))))
        .map(r => assertTrue(r == Left(RequestObject.Error.IssuerMismatch)))
    },
    test("an object shaped like a client assertion, which carries sub") {
      outcome(signed(set("sub", Json.Str(Client))))
        .map(r => assertTrue(r == Left(RequestObject.Error.ImpersonatesClientAssertion)))
    },
    test("an object that points at another request, by value or by reference") {
      for
        value <- outcome(signed(set("request", Json.Str("ey.x.y"))))
        reference <- outcome(signed(set("request_uri", Json.Str("urn:example:1"))))
      yield assertTrue(
        value == Left(RequestObject.Error.NestedRequest),
        reference == Left(RequestObject.Error.NestedRequest),
      )
    },
  )

  private val transportSuite = suite("signature and framing")(
    test("a signature by an unregistered key") {
      outcome(sign(body(), signer = ECDSASigner(strangerSecret)))
        .map(r => assertTrue(r == Left(RequestObject.Error.InvalidSignature)))
    },
    test("a kid that names no registered key") {
      outcome(sign(body(), kid = Some("ec-unknown")))
        .map(r => assertTrue(r == Left(RequestObject.Error.UnknownKey)))
    },
    test("an algorithm the deployment does not advertise") {
      check(signed(), algorithms = Set(ClientAssertion.Algorithm.PS256)).either
        .map(r => assertTrue(r == Left(RequestObject.Error.UnsupportedAlgorithm)))
    },
    test("text that is not a JWT, and a JWS whose payload is not an object") {
      val scalar = JWSObject(JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-1").build(), Payload("42"))
      scalar.sign(ECDSASigner(ecSecret))
      for
        garbage <- outcome("not-a-jwt")
        notObject <- outcome(scalar.serialize())
      yield assertTrue(
        garbage == Left(RequestObject.Error.NotJWT),
        notObject == Left(RequestObject.Error.NotJWT),
      )
    },
  )

  /** Independent defects are reported in a fixed order; each case holds two and expects the earlier. */
  private val orderSuite = suite("order of checks")(
    test("algorithm before type") {
      check(sign(body(), typ = Some("dpop+jwt")), algorithms = Set(ClientAssertion.Algorithm.PS256)).either
        .map(r => assertTrue(r == Left(RequestObject.Error.UnsupportedAlgorithm)))
    },
    test("type before signature") {
      outcome(sign(body(), signer = ECDSASigner(strangerSecret), typ = Some("dpop+jwt")))
        .map(r => assertTrue(r == Left(RequestObject.Error.UnexpectedType)))
    },
    test("signature before the nested-request check") {
      outcome(sign(body(set("request", Json.Str("x"))), signer = ECDSASigner(strangerSecret)))
        .map(r => assertTrue(r == Left(RequestObject.Error.InvalidSignature)))
    },
    test("nested request before client_id") {
      outcome(signed(set("request", Json.Str("x")), set("client_id", Json.Str("other"))))
        .map(r => assertTrue(r == Left(RequestObject.Error.NestedRequest)))
    },
    test("client_id before issuer") {
      outcome(signed(set("client_id", Json.Str("other")), set("iss", Json.Str("third-party"))))
        .map(r => assertTrue(r == Left(RequestObject.Error.ClientIdMismatch)))
    },
    test("issuer before sub") {
      outcome(signed(set("iss", Json.Str("third-party")), set("sub", Json.Str(Client))))
        .map(r => assertTrue(r == Left(RequestObject.Error.IssuerMismatch)))
    },
    test("sub before audience") {
      outcome(signed(set("sub", Json.Str(Client)), set("aud", Json.Str("https://elsewhere.example"))))
        .map(r => assertTrue(r == Left(RequestObject.Error.ImpersonatesClientAssertion)))
    },
    test("audience before the validity window") {
      outcome(signed(set("aud", Json.Str("https://elsewhere.example")), set("exp", at(-5))))
        .map(r => assertTrue(r == Left(RequestObject.Error.AudienceMismatch)))
    },
  )

  private val replayKeySuite = suite("replayKey")(
    test("pairs the jti with the signed expiry") {
      RequestObject.replayKey(body(set("jti", Json.Str("j-1")))).map: key =>
        assertTrue(key == Some(RequestObject.ReplayKey("j-1", now.plusSeconds(60))))
    },
    test("is absent when the object has no jti") {
      RequestObject.replayKey(body()).map(key => assertTrue(key.isEmpty))
    },
    test("needs a readable exp to pair with the jti, and rounds a sub-nanosecond one down") {
      for
        missing <- RequestObject.replayKey(body(set("jti", Json.Str("j")), drop("exp"))).either
        text <- RequestObject.replayKey(body(set("jti", Json.Str("j")), set("exp", Json.Str("soon")))).either
        fractional <- RequestObject.replayKey(body(
          set("jti", Json.Str("j")),
          set("exp", Json.Num(BigDecimal(now.getEpochSecond + 60) + BigDecimal("0.0000000001"))),
        )).either
      yield assertTrue(
        missing == Left(RequestObject.Error.MissingClaim("exp")),
        text == Left(RequestObject.Error.MalformedClaim("exp")),
        fractional == Right(Some(RequestObject.ReplayKey("j", now.plusSeconds(60)))),
      )
    },
    test("refuses a jti that is not a string") {
      RequestObject.replayKey(body(set("jti", Json.Num(5)))).either
        .map(r => assertTrue(r == Left(RequestObject.Error.MalformedClaim("jti"))))
    },
  )

  private val parametersSuite = suite("parameters")(
    test("control claims are not parameters") {
      assertTrue(
        RequestObject.parameters(body(set("jti", Json.Str("x")), set("iat", at(0)), set("sub", Json.Str(Client)))).keySet ==
          Set("client_id", "response_type", "redirect_uri", "scope"),
      )
    },
    test("numbers become plain decimal strings") {
      val params = RequestObject.parameters(body(set("max_age", Json.Num(86400))))
      assertTrue(params.get("max_age") == Some(Chunk("86400")))
    },
    test("booleans become true or false") {
      assertTrue(RequestObject.parameters(body(set("flag", Json.Bool(false)))).get("flag") == Some(Chunk("false")))
    },
    test("a string array is a repeated parameter") {
      val params = RequestObject.parameters(body(set("resource", Json.Arr(Json.Str("https://a"), Json.Str("https://b")))))
      assertTrue(params.get("resource") == Some(Chunk("https://a", "https://b")))
    },
    test("authorization_details stays as JSON text") {
      val details = Json.Arr(Json.Obj("type" -> Json.Str("payment")))
      assertTrue(RequestObject.parameters(body(set("authorization_details", details))).get("authorization_details") == Some(Chunk(details.toString)))
    },
    test("a string array under authorization_details or claims stays JSON text; under another name it is repeated") {
      val strings = Json.Arr(Json.Str("a"), Json.Str("b"))
      val params = RequestObject.parameters(body(
        set("authorization_details", strings),
        set("claims", Json.Arr(Json.Str("a"))),
        set("resource", strings),
      ))
      assertTrue(
        params.get("authorization_details") == Some(Chunk("""["a","b"]""")),
        params.get("claims") == Some(Chunk("""["a"]""")),
        params.get("resource") == Some(Chunk("a", "b")),
      )
    },
    test("an object or a mixed array becomes its compact JSON text") {
      val params = RequestObject.parameters(body(
        set("obj", Json.Obj("k" -> Json.Num(1))),
        set("mixed", Json.Arr(Json.Str("a"), Json.Num(2))),
      ))
      assertTrue(
        params.get("obj") == Some(Chunk("""{"k":1}""")),
        params.get("mixed") == Some(Chunk("""["a",2]""")),
      )
    },
    test("numbers carry no exponent and no trailing zeros") {
      val params = RequestObject.parameters(body(
        set("a", Json.Num(BigDecimal("1.50"))),
        set("b", Json.Num(BigDecimal("1e3"))),
      ))
      assertTrue(params.get("a") == Some(Chunk("1.5")), params.get("b") == Some(Chunk("1000")))
    },
    test("true is rendered as true") {
      assertTrue(RequestObject.parameters(body(set("flag", Json.Bool(true)))).get("flag") == Some(Chunk("true")))
    },
    test("null is dropped") {
      assertTrue(!RequestObject.parameters(body(set("prompt", Json.Null))).contains("prompt"))
    },
  )

  private def minted(
      parameters: Map[String, Chunk[String]],
      ttl: Duration = RequestObject.Ttl,
  ): Task[(SignedJWT, Json.Obj)] =
    RequestObject.sign(
      parameters = parameters,
      clientId = Client,
      audience = Issuer,
      algorithm = ClientAssertion.Algorithm.ES256,
      keyId = "ec-1",
      privateKey = ecSecret,
      ttl = ttl,
    ).map: token =>
      val parsed = SignedJWT.parse(token)
      (parsed, jsonObject(parsed.getPayload.toString))

  private def seconds(claims: Json.Obj, name: String): Option[Long] =
    claims.get(name).flatMap(_.as[Long].toOption)

  private val signSuite = suite("sign")(
    test("stamps type, kid, issuer, a string audience, a jti and no sub") {
      minted(Map("scope" -> Chunk("openid"))).map: (parsed, claims) =>
        assertTrue(
          parsed.getHeader.getType.getType == RequestObject.Type,
          parsed.getHeader.getKeyID == "ec-1",
          claims.get("iss") == Some(Json.Str(Client)),
          claims.get("aud") == Some(Json.Str(Issuer)),
          claims.get("jti").exists(_.isInstanceOf[Json.Str]),
          claims.get("sub").isEmpty,
        )
    },
    test("iat and nbf are the signing instant, exp is the ttl later") {
      // the test clock stands at the epoch
      for
        default <- minted(Map.empty)
        custom <- minted(Map.empty, ttl = 10.minutes)
      yield assertTrue(
        seconds(default._2, "iat") == Some(0L),
        seconds(default._2, "nbf") == Some(0L),
        seconds(default._2, "exp") == Some(RequestObject.Ttl.toSeconds),
        seconds(custom._2, "exp") == Some(600L),
      )
    },
    test("a caller cannot set a control claim through the parameters") {
      val hostile = Map(
        "iss" -> Chunk("evil"),
        "sub" -> Chunk("evil"),
        "aud" -> Chunk("evil"),
        "exp" -> Chunk("99999999999"),
        "nbf" -> Chunk("99999999999"),
        "iat" -> Chunk("99999999999"),
        "jti" -> Chunk("evil"),
      )
      minted(hostile).map: (_, claims) =>
        assertTrue(
          claims.get("iss") == Some(Json.Str(Client)),
          claims.get("aud") == Some(Json.Str(Issuer)),
          claims.get("sub").isEmpty,
          seconds(claims, "exp") == Some(RequestObject.Ttl.toSeconds),
          seconds(claims, "nbf") == Some(0L),
          seconds(claims, "iat") == Some(0L),
          claims.get("jti") != Some(Json.Str("evil")),
        )
    },
    test("a parameter without values makes no claim, not an explicit null") {
      minted(Map("prompt" -> Chunk.empty)).map: (_, claims) =>
        assertTrue(!claims.fields.exists(_._1 == "prompt"))
    },
    test("one value is a string, several are an array of strings") {
      minted(Map("scope" -> Chunk("openid email"), "resource" -> Chunk("https://a", "https://b"))).map: (_, claims) =>
        assertTrue(
          claims.get("scope") == Some(Json.Str("openid email")),
          claims.get("resource") == Some(Json.Arr(Json.Str("https://a"), Json.Str("https://b"))),
        )
    },
    test("a single authorization_details or claims value is embedded as JSON, or kept as text when it is not JSON") {
      val parameters = Map(
        "authorization_details" -> Chunk("""[{"type":"payment"}]"""),
        "claims" -> Chunk("""{"id_token":{}}"""),
      )
      for
        parsed <- minted(parameters)
        raw <- minted(Map("claims" -> Chunk("not json")))
      yield assertTrue(
        parsed._2.get("authorization_details") == Some(Json.Arr(Json.Obj("type" -> Json.Str("payment")))),
        parsed._2.get("claims") == Some(Json.Obj("id_token" -> Json.Obj())),
        raw._2.get("claims") == Some(Json.Str("not json")),
      )
    },
  )

  private val algorithmSuite = suite("Algorithm.fromMetadata")(
    test("absent field gives the default") {
      assertTrue(RequestObject.Algorithm.fromMetadata(Json.Obj()) == RequestObject.Algorithm.Default)
    },
    test("unknown names are dropped, and a field of only unknown names leaves nothing") {
      def doc(names: String*) = Json.Obj(RequestObject.Algorithm.MetadataField -> Json.Arr(names.map(Json.Str(_))*))
      assertTrue(
        RequestObject.Algorithm.fromMetadata(doc("RS256", "HS256")) == Set(ClientAssertion.Algorithm.RS256),
        RequestObject.Algorithm.fromMetadata(doc("HS256")).isEmpty,
      )
    },
    test("is independent of the client assertion field") {
      val document = Json.Obj(
        RequestObject.Algorithm.MetadataField -> Json.Arr(Json.Str("RS256")),
        ClientAssertion.Algorithm.MetadataField -> Json.Arr(Json.Str("ES256")),
      )
      assertTrue(
        RequestObject.Algorithm.fromMetadata(document) == Set(ClientAssertion.Algorithm.RS256),
        ClientAssertion.Algorithm.fromMetadata(document) == Set(ClientAssertion.Algorithm.ES256),
      )
    },
  )

  def spec = suite("RequestObject")(
    suite("verify")(acceptedSuite, audienceSuite, windowSuite, headerSuite, identitySuite, transportSuite),
    orderSuite,
    replayKeySuite,
    parametersSuite,
    signSuite,
    algorithmSuite,
  )
