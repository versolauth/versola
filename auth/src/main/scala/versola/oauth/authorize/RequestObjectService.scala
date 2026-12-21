package versola.oauth.authorize

import versola.oauth.authorize.model.Error
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, SecurityProfile}
import versola.oauth.clientauth.ClientAssertionRepository
import versola.util.http.Observability
import versola.util.{CoreConfig, JwtAudience, RequestObject}
import zio.json.ast.Json
import zio.{Chunk, Clock, IO, ZIO, ZLayer}

/** RFC 9101 §6: resolves a `request` parameter into the authorization request parameters it
  * carries, having verified it against the keys the named client registered.
  *
  * The client is looked up by the `client_id` sent outside the object, because that is the
  * only thing about the request that is readable before there is a key to verify it with --
  * §6.3 then requires the object's own `client_id` to be the same value, so nothing is
  * decided on the outer one. Mirrors `versola.oauth.clientauth.ClientAssertionService`, which
  * does the same for a client assertion signed by the same key set.
  */
trait RequestObjectService:
  /** The parameter set to validate the request against.
    *
    * Without a `request` parameter this is the caller's own set, unchanged. With one, it is
    * the object's claims and nothing else: RFC 9101 §5 has the server use only what the
    * object carries, even where a query parameter repeats it, so a parameter added outside
    * the signature cannot reach the request.
    */
  def resolve(params: Map[String, Chunk[String]]): IO[Error, Map[String, Chunk[String]]]

object RequestObjectService:

  def live: ZLayer[CoreConfig & OAuthConfigurationService & ClientAssertionRepository, Nothing, RequestObjectService] =
    ZLayer.fromFunction(Impl(_, _, _))

  /** @param replayGuard shared with client assertions: a `jti` is recorded once per client
    *   whichever kind of JWT carried it, so one spent on an assertion cannot be reused on a
    *   request object, or the reverse
    */
  class Impl(
      config: CoreConfig,
      configurationService: OAuthConfigurationService,
      replayGuard: ClientAssertionRepository,
  ) extends RequestObjectService:

    override def resolve(params: Map[String, Chunk[String]]): IO[Error, Map[String, Chunk[String]]] =
      params.get(RequestObject.Parameter) match
        case None => ZIO.succeed(params)
        case Some(Chunk(token)) => verify(token, params)
        case Some(_) => ZIO.fail(Error.InvalidRequestObject("the request parameter was sent more than once"))

    private def verify(token: String, params: Map[String, Chunk[String]]): IO[Error, Map[String, Chunk[String]]] =
      for
        // §5: the outer client_id is required alongside a request object, and is what selects
        // the key set the signature is checked against.
        clientId <- ZIO.fromOption(params.get("client_id").collect { case Chunk(one) => ClientId(one) })
          .orElseFail(Error.InvalidRequestObject("no single client_id accompanies the request object"))
        // `/authorize` has authenticated nobody, so this is the first point at which the
        // request can be attributed to a client at all -- and every error below is reported
        // without naming its cause, which leaves the log nothing to attribute it by.
        _ <- Observability.setClientId(clientId)

        client <- configurationService.find(clientId)
          .someOrFail(Error.InvalidRequestObject("no such client"))

        keys <- ZIO.fromEither(client.jwks.toRight(()).flatMap(_.publicKeys.left.map(_ => ())))
          // A client with no usable key set cannot sign a request at all, which is a
          // registration the operator has to fix rather than something the caller can.
          .orElseFail(Error.InvalidRequestObject("the client has no usable registered JWK Set"))

        allowedAlgorithms <- configurationService.getRequestObjectSigningAlgorithms
        // The tenant's bound on how far ahead a client-signed JWT may expire. It is the same
        // question for a request object as for an assertion -- how long an observed one stays
        // replayable -- so it is the same setting rather than a second one to keep in step.
        maxLifetime <- configurationService.getClientAssertionMaxLifetime(clientId)
        securityProfile <- configurationService.getSecurityProfile(clientId)
        now <- Clock.instant

        claims <- RequestObject.verify(
          token = token,
          keys = keys,
          allowedAlgorithms = allowedAlgorithms,
          clientId = clientId,
          audience = audienceFor(securityProfile),
          now = now,
          maxLifetime = maxLifetime,
          requireNotBefore = securityProfile == SecurityProfile.fapi2,
        ).mapError(reason => Error.InvalidRequestObject(reason.toString))

        _ <- guardAgainstReplay(clientId, securityProfile, claims)
      yield RequestObject.parameters(claims)

    /** Refuses an object whose `jti` was already spent. Under `fapi2` an object without a `jti`
      * is refused too, since it could not be tracked; a `standard` tenant's is admitted unprotected.
      */
    private def guardAgainstReplay(clientId: ClientId, profile: SecurityProfile, claims: Json.Obj): IO[Error, Unit] =
      RequestObject.replayKey(claims)
        .mapError(reason => Error.InvalidRequestObject(reason.toString))
        .flatMap:
          case None if profile == SecurityProfile.fapi2 =>
            ZIO.fail(Error.InvalidRequestObject("no jti"))
          case None =>
            ZIO.unit
          case Some(key) =>
            // A store that cannot answer must not admit the request, so this is a defect
            // (a 500) rather than a refusal the client could retry around.
            replayGuard.recordIfAbsent(clientId = clientId, jti = key.jti, expiresAt = key.expiresAt).orDie.flatMap: firstUse =>
              ZIO.unless(firstUse)(ZIO.fail(Error.InvalidRequestObject("jti replayed"))).unit

    /** FAPI 2.0 §5.3.2.1-8 names the issuer identifier alone. Otherwise RFC 9101 §4 names the
      * issuer; §10.3 recommends naming the endpoint the request is for, and clients built
      * against OpenID Connect Core §6.1 send that instead.
      */
    private def audienceFor(profile: SecurityProfile): JwtAudience =
      val issuer = config.jwt.issuer
      profile match
        case SecurityProfile.standard =>
          val base = issuer.stripSuffix("/")
          JwtAudience.AnyOf(Set(issuer, base, s"$base/authorize"))
        case SecurityProfile.fapi2 => JwtAudience.IssuerOnly(issuer)
