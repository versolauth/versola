package versola.util

import com.nimbusds.jose.{JOSEObjectType, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import zio.json.*
import zio.json.ast.Json
import zio.{Chunk, Clock, Duration, IO, Task, ZIO, durationInt}

import java.security.PrivateKey
import java.time.Instant
import java.util.{Date, UUID}
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** RFC 9101 JWT-Secured Authorization Request (JAR): the authorization request parameters
  * arrive as the claims of a JWT the client signed, instead of as query parameters a user
  * agent could have tampered with on the way.
  *
  * The signature is checked against the same registered JWK Set `private_key_jwt` uses -- see
  * [[JsonWebKeySet]] -- so a client that can authenticate with a key can sign a request with
  * it, and [[ClientAssertion.Algorithm]] is the algorithm set for both. That reuse is also
  * what makes RFC 9101 §10.8's cross-JWT confusion a live concern here rather than a
  * theoretical one, which is why [[verify]] refuses an object shaped like an assertion.
  *
  * Only the by-value `request` parameter is implemented. `request_uri` in this server always
  * names a pushed authorization request (RFC 9126), never a document to be fetched over the
  * network: JAR §10.4 makes that fetch a request-forgery and denial-of-service surface, and
  * PAR obtains the same request object over an authenticated back channel instead.
  */
object RequestObject:

  /** RFC 9101 §5: the request parameter carrying the object by value. */
  val Parameter = "request"

  /** RFC 9101 §9.4.1: the media type, and so the `typ` header of an explicitly typed object.
    * Accepted but not required -- §10.8 notes that requiring it breaks clients that have been
    * sending untyped objects since OpenID Connect Core -- and a `typ` naming anything else is
    * refused rather than ignored.
    */
  val Type = "oauth-authz-req+jwt"

  /** Header and JWT claims that carry the object itself rather than an authorization request
    * parameter. RFC 9101 §9.1 registers each as a request parameter too, to reserve the name;
    * none of them is a parameter this server reads, and passing them on as one would let a
    * request object introduce a parameter no plain request could.
    */
  private val ControlClaims = Set("iss", "sub", "aud", "exp", "nbf", "iat", "jti")

  /** RFC 9396 `authorization_details` is a JSON array in the request object and a JSON string
    * in a plain request. It cannot follow the repeated-parameter rule the other arrays here
    * follow (`resource`), so it is re-serialized rather than spread.
    */
  private val JsonValuedParameters = Set("authorization_details", "claims")

  object Algorithm:
    /** RFC 8414 §2: the metadata field naming the algorithms a request object may be signed
      * with, read off the served document for the same reason the DPoP and client assertion
      * sets are -- advertising the set and enforcing it stay one decision.
      */
    val MetadataField = "request_object_signing_alg_values_supported"

    /** The set assumed where the document names none: the two FAPI permits, as with
      * [[ClientAssertion.Algorithm.Default]]. */
    val Default: Set[ClientAssertion.Algorithm] = ClientAssertion.Algorithm.Default

    def fromMetadata(document: Json.Obj): Set[ClientAssertion.Algorithm] =
      document.get(MetadataField) match
        case None => Default
        case Some(field) =>
          field.as[Set[String]].toOption.fold(Default)(_.flatMap(ClientAssertion.Algorithm.fromName))

  enum Error:
    case NotJWT
    case UnsupportedAlgorithm
    case UnknownKey
    case InvalidSignature
    case UnexpectedType
    case MissingClaim(name: String)
    case MalformedClaim(name: String)
    case IssuerMismatch
    case ClientIdMismatch
    case AudienceMismatch
    case Expired
    case NotYetValid
    case NotBeforeTooOld
    case IssuedInFuture
    case LifetimeTooLong
    case NestedRequest
    case ImpersonatesClientAssertion

  /** How long a signed object stays valid. Minted per authorization request and spent on the
    * redirect that carries it, so the only thing a longer life buys is a wider window for an
    * object recovered from browser history or a referrer to be replayed. Well inside the
    * `maxLifetime` [[verify]] is called with.
    */
  val Ttl: Duration = 5.minutes

  /** FAPI 1.0 Advanced §5.2.2-17 / FAPI 2.0 Message Signing: an object may not have been valid
    * for longer than this -- `nbf` no further back than this from now, and `exp` no further
    * ahead than this from `nbf`.
    */
  val MaxValidityWindow: Duration = 1.hour

  /** What the server remembers of a verified object so a second presentation can be refused:
    * its `jti`, and how long that record has to live (the signed `exp`, past which the object
    * is refused on its own).
    */
  final case class ReplayKey(jti: String, expiresAt: Instant)

  /** Signs an authorization request as a request object -- the counterpart of [[verify]], for
    * a caller acting as the client rather than as the server (`versola.edge.SSOClient`).
    *
    * Kept beside [[verify]] so the two cannot drift: what is set here is exactly what is
    * required there. Two of those rules are why this cannot go through [[JWT.serialize]] --
    * §10.8 refuses an object carrying `sub`, which `serialize` always sets, and §9.4.1's `typ`
    * is not one of [[JWT.Type]]'s. The signer itself is still [[JWT.signerFor]].
    *
    * `nbf` is set to the signing instant because FAPI 2.0 Message Signing requires it, and
    * `aud` is a single string (the issuer) for the same reason as in [[ClientAssertion.issue]].
    *
    * @param parameters the authorization request, in the shape a plain query would have
    *   carried it -- the inverse of [[parameters]]. Must include `client_id`, which §6.3
    *   requires to match the one sent alongside the object. Claims that carry the object
    *   rather than a parameter are set here and dropped from this map, so a caller cannot
    *   introduce an `iss` or `exp` of its own.
    */
  def sign(
      parameters: Map[String, Chunk[String]],
      clientId: String,
      audience: String,
      algorithm: ClientAssertion.Algorithm,
      keyId: String,
      privateKey: PrivateKey,
      ttl: Duration = Ttl,
  ): Task[String] =
    Clock.instant.flatMap: now =>
      ZIO.attemptBlocking:
        val header = JWSHeader.Builder(algorithm.jwsAlgorithm)
          .keyID(keyId)
          .`type`(JOSEObjectType(Type))
          .build()

        val signedAt = Date.from(now)
        val builder = JWTClaimsSet.Builder()
          .issuer(clientId)
          .audience(audience)
          .jwtID(UUID.randomUUID().toString)
          .issueTime(signedAt)
          .notBeforeTime(signedAt)
          .expirationTime(Date.from(now.plusSeconds(ttl.toSeconds)))

        parameters.iterator
          .filterNot((name, _) => ControlClaims.contains(name))
          .foreach((name, values) => claim(name, values).foreach(builder.claim(name, _)))

        val jwt = SignedJWT(header, builder.build())
        jwt.sign(JWT.signerFor(JWT.Signature.Asymmetric(algorithm.jwtAlgorithm, keyId, privateKey)))
        jwt.serialize()

  /** A parameter's values as the claim [[parameter]] would have read them back from. A
    * parameter whose value is itself JSON is re-parsed rather than embedded as a string, since
    * that is the form the object is required to carry it in; one that does not parse is
    * carried verbatim, which fails at the server rather than silently dropping the parameter
    * the caller asked for. A parameter with no values contributes no claim at all -- an
    * explicit null would be read as a value the client chose to send.
    */
  private def claim(name: String, values: Chunk[String]): Option[AnyRef] =
    values match
      case Chunk() => None
      case Chunk(single) if JsonValuedParameters.contains(name) =>
        Some(single.fromJson[Json].fold(_ => single, JsonJava.toJava))
      case Chunk(single) => Some(single)
      case many => Some(many.asJava)

  /** Verifies a request object and returns the claims it carries, control claims included.
    *
    * @param token the raw `request` parameter
    * @param keys the client's registered public keys, the only ones the signature is checked
    *   against -- a key travelling with the object would be the request vouching for itself
    * @param allowedAlgorithms the algorithms this deployment advertises ([[Algorithm.MetadataField]])
    * @param clientId the client named by the `client_id` parameter outside the object, which
    *   RFC 9101 §6.3 requires the object's own `client_id` claim to match
    * @param audience which `aud` values name this server (see [[JwtAudience]])
    * @param now current time
    * @param maxLifetime furthest into the future `exp` may sit, bounding how long an observed
    *   object stays replayable
    * @param requireNotBefore whether `nbf` must be present, as FAPI 2.0 Message Signing
    *   demands of a tenant on that profile
    */
  def verify(
      token: String,
      keys: JWT.PublicKeys,
      allowedAlgorithms: Set[ClientAssertion.Algorithm],
      clientId: String,
      audience: JwtAudience,
      now: Instant,
      maxLifetime: Duration,
      requireNotBefore: Boolean,
  ): IO[Error, Json.Obj] =
    for
      jwt <- ZIO.attempt(SignedJWT.parse(token)).orElseFail(Error.NotJWT)
      algorithm <- verifyAlgorithm(jwt, allowedAlgorithms)
      _ <- verifyType(jwt)
      _ <- ClientAssertion.verifySignature(jwt, keys, algorithm).mapError {
        case ClientAssertion.Error.UnknownKey => Error.UnknownKey
        case _ => Error.InvalidSignature
      }

      // Nimbus parses the payload lazily, so a well-formed JWS whose payload is not a JSON
      // object only fails here rather than at the parse above.
      claims <- ZIO.attempt(jwt.getPayload.toString).orElseFail(Error.NotJWT)
        .flatMap(payload => ZIO.fromEither(payload.fromJson[Json.Obj]).orElseFail(Error.NotJWT))

      // RFC 9101 §4: a request object states the request, so it cannot in turn refer to
      // another one -- §10.7 makes this the same concern as the client_id match below.
      _ <- ZIO.fail(Error.NestedRequest).when(claims.get(Parameter).isDefined || claims.get("request_uri").isDefined)

      // §6.3: the client_id outside and the claim inside name the same client, so a captured
      // object cannot be presented under another client's identity.
      objectClientId <- requireString(claims, "client_id")
      _ <- ZIO.fail(Error.ClientIdMismatch).unless(objectClientId == clientId)

      // §4: `iss` is the client for a client-signed object. A request object may also be
      // signed by a third party attesting to the request (§1(d)), which this server has no
      // key set for -- so the only issuer it can verify is the client itself.
      iss <- requireString(claims, "iss")
      _ <- ZIO.fail(Error.IssuerMismatch).unless(iss == clientId)

      // §10.8: an object carrying `sub` = the client is indistinguishable from an RFC 7523
      // client assertion, and both are verified against the same registered keys -- so one
      // observed in a URL could be replayed as client authentication at the token endpoint.
      _ <- ZIO.fail(Error.ImpersonatesClientAssertion).when(claims.get("sub").isDefined)

      aud <- readAudience(claims)
      _ <- ZIO.fail(Error.AudienceMismatch).unless(audience.accepts(aud))

      _ <- verifyValidityWindow(claims, now, maxLifetime, requireNotBefore)
    yield claims

  /** Source-compatible form for callers holding a plain set of acceptable audiences; `nbf`
    * stays optional there. */
  def verify(
      token: String,
      keys: JWT.PublicKeys,
      allowedAlgorithms: Set[ClientAssertion.Algorithm],
      clientId: String,
      acceptedAudiences: Set[String],
      now: Instant,
      maxLifetime: Duration,
  ): IO[Error, Json.Obj] =
    verify(
      token = token,
      keys = keys,
      allowedAlgorithms = allowedAlgorithms,
      clientId = clientId,
      audience = JwtAudience.AnyOf(acceptedAudiences),
      now = now,
      maxLifetime = maxLifetime,
      requireNotBefore = false,
    )

  /** What to remember so the same object cannot be spent twice. `None` when the object carries
    * no `jti` -- whether that is acceptable is the caller's policy, not this object's.
    * `exp` is read the same way [[verify]] reads it, so the record never outlives the object.
    */
  def replayKey(claims: Json.Obj): IO[Error, Option[ReplayKey]] =
    ZIO.foreach(claims.get("jti")):
      case Json.Str(jti) =>
        requireInstant(claims, "exp", BigDecimal.RoundingMode.FLOOR).map(ReplayKey(jti, _))
      case _ => ZIO.fail(Error.MalformedClaim("jti"))

  /** When the object is valid for, and for how long: `exp`, `nbf` and `iat` read together,
    * since each bound is only meaningful against the others.
    *
    * The two roundings go opposite ways on purpose. A claim may carry a fraction finer than
    * the nanosecond `Instant` holds, and dropping it must never widen the window: `exp` is
    * floored towards the epoch, so the object cannot be reconstructed as expiring later than
    * the client signed, and `nbf` and `iat` are ceilinged away from it, so a moment less than
    * a nanosecond from now cannot reconstruct as already past and be accepted immediately.
    */
  private def verifyValidityWindow(
      claims: Json.Obj,
      now: Instant,
      maxLifetime: Duration,
      requireNotBefore: Boolean,
  ): IO[Error, Unit] =
    for
      // RFC 9101 leaves `exp` optional. It is required here: an object with no expiry is a
      // signed instruction that stays valid for as long as the client's key does, and it
      // travels through a user agent's history and referrers.
      expiresAt <- requireInstant(claims, "exp", BigDecimal.RoundingMode.FLOOR)
      _ <- ZIO.fail(Error.Expired).unless(expiresAt.isAfter(now))
      _ <- ZIO.fail(Error.LifetimeTooLong).when(expiresAt.isAfter(now.plus(maxLifetime)))

      notBefore <- optionalInstant(claims, "nbf", BigDecimal.RoundingMode.CEILING)
      _ <- ZIO.fail(Error.MissingClaim("nbf")).when(requireNotBefore && notBefore.isEmpty)
      latestAllowed = now.plus(ClientAssertion.FutureLeeway)
      _ <- ZIO.foreachDiscard(notBefore): nbf =>
        ZIO.fail(Error.NotBeforeTooOld).when(nbf.isBefore(now.minus(MaxValidityWindow))) *>
          ZIO.fail(Error.LifetimeTooLong).when(expiresAt.isAfter(nbf.plus(MaxValidityWindow))) *>
          ZIO.fail(Error.NotYetValid).when(nbf.isAfter(latestAllowed))

      issuedAt <- optionalInstant(claims, "iat", BigDecimal.RoundingMode.CEILING)
      _ <- ZIO.fail(Error.IssuedInFuture).when(issuedAt.exists(_.isAfter(latestAllowed)))
    yield ()

  /** The authorization request parameters a verified object's claims stand for, in the shape
    * a plain query or form request would have produced.
    */
  def parameters(claims: Json.Obj): Map[String, Chunk[String]] =
    claims.fields.iterator
      .filterNot((name, _) => ControlClaims.contains(name))
      .flatMap((name, value) => parameter(name, value).map(name -> _))
      .toMap

  /** A claim as the values the parameter it stands for would have had. A repeated parameter
    * (`resource`) is an array of strings; a parameter whose value is itself JSON keeps its
    * JSON text, which is what a plain request would have carried.
    */
  private def parameter(name: String, value: Json): Option[Chunk[String]] =
    value match
      case Json.Str(string) => Some(Chunk(string))
      case Json.Num(number) => Some(Chunk(BigDecimal(number).bigDecimal.stripTrailingZeros.toPlainString))
      case Json.Bool(bool) => Some(Chunk(bool.toString))
      case Json.Arr(elements) if !JsonValuedParameters.contains(name) && elements.forall(_.isInstanceOf[Json.Str]) =>
        Some(Chunk.fromIterable(elements.collect { case Json.Str(string) => string }))
      case Json.Null => None
      case json => Some(Chunk(json.toJson))

  private def verifyAlgorithm(jwt: SignedJWT, allowed: Set[ClientAssertion.Algorithm]): IO[Error, ClientAssertion.Algorithm] =
    ZIO.fromOption(Option(jwt.getHeader.getAlgorithm).flatMap(ClientAssertion.Algorithm.fromJws))
      .orElseFail(Error.UnsupportedAlgorithm)
      .filterOrFail(allowed.contains)(Error.UnsupportedAlgorithm)

  private def verifyType(jwt: SignedJWT): IO[Error, Unit] =
    ZIO.attempt(Option(jwt.getHeader.getType).map(_.getType))
      .orElseFail(Error.UnexpectedType)
      .filterOrFail(_.forall(typ => typ == Type || typ == "JWT" || typ == "jwt"))(Error.UnexpectedType)
      .unit

  private def requireString(claims: Json.Obj, name: String): IO[Error, String] =
    ZIO.fromOption(claims.get(name)).orElseFail(Error.MissingClaim(name))
      .flatMap(json => ZIO.fromEither(json.as[String]).orElseFail(Error.MalformedClaim(name)))

  /** `aud` with its JSON shape kept (`Left` for a string, `Right` for an array), as
    * [[ClientAssertion]] reads it: the issuer-only rule has to tell the two apart. */
  private def readAudience(claims: Json.Obj): IO[Error, Either[String, Set[String]]] =
    ZIO.fromOption(claims.get("aud")).orElseFail(Error.MissingClaim("aud"))
      .flatMap:
        case Json.Str(single) => ZIO.left(single)
        case json =>
          ZIO.fromEither(json.as[Set[String]]).orElseFail(Error.MalformedClaim("aud"))
            .filterOrFail(_.nonEmpty)(Error.MissingClaim("aud"))
            .map(Right.apply)

  private def requireInstant(claims: Json.Obj, name: String, rounding: BigDecimal.RoundingMode.Value): IO[Error, Instant] =
    ZIO.fromOption(claims.get(name)).orElseFail(Error.MissingClaim(name)).flatMap(instant(_, name, rounding))

  private def optionalInstant(claims: Json.Obj, name: String, rounding: BigDecimal.RoundingMode.Value): IO[Error, Option[Instant]] =
    claims.get(name) match
      case None => ZIO.none
      case Some(json) => instant(json, name, rounding).asSome

  /** RFC 7519 §2: a `NumericDate` is seconds since the epoch, and may be fractional -- kept
    * rather than truncated towards the epoch, which would move `nbf` earlier and `exp` later.
    *
    * `Instant` itself bottoms out at one nanosecond, finer than a `NumericDate` is required to
    * go, so a remainder below that still has to land somewhere. Which way is not free: for
    * `nbf` only rounding away from the epoch (`CEILING`) guarantees the reconstructed instant
    * is never earlier than signed, and for `exp` only rounding towards it (`FLOOR`) guarantees
    * it is never later -- the caller supplies the direction its own claim needs.
    */
  private def instant(json: Json, name: String, rounding: BigDecimal.RoundingMode.Value): IO[Error, Instant] =
    ZIO.fromEither(json.as[BigDecimal]).orElseFail(Error.MalformedClaim(name))
      .flatMap: seconds =>
        val whole = seconds.setScale(0, BigDecimal.RoundingMode.FLOOR)
        val nanos = ((seconds - whole) * 1_000_000_000).setScale(0, rounding).toLongExact
        ZIO.fromOption(Try(Instant.ofEpochSecond(whole.toLongExact, nanos)).toOption)
          .orElseFail(Error.MalformedClaim(name))
