package versola.oauth.clientauth

import versola.audit.ClientAuthFailures
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{
  AuthMethod,
  ClientCredentials,
  ClientId,
  ClientIdWithAssertion,
  ClientIdWithSecret,
  MutualTlsAuth,
  OAuthClientRecord,
  SecurityProfile,
}
import versola.oauth.mtls.{ClientCertificate, EdgeCertificateTrust, RelayedCaller}
import versola.util.http.Observability
import versola.util.{CoreConfig, JwtAudience}
import zio.*
import zio.http.Request

import java.security.cert.X509Certificate

/** How a client proves who it is, shared by every endpoint that authenticates one: `/token`,
  * `/introspect`, `/revoke` and `/par`.
  *
  * Four methods reach here: a secret (RFC 6749 §2.3), an mTLS subject (RFC 8705 §2.1), a
  * certificate whose public key the client registered (RFC 8705 §2.2), and a JWK Set it
  * signs assertions with (RFC 7523 §2.2). A client registers exactly one of them as its
  * `authMethod`, and that one is the only thing that authenticates it -- anything else it
  * presents is not consulted, or the client would be only as hard to impersonate as
  * whichever credential an attacker found easier.
  *
  * The registered method is what decides here, rather than which of the client's columns are
  * populated. The two agree, Central having refused the registration otherwise, but §2.2 and
  * RFC 7523 read the same `jwks` column, so the columns alone cannot say which reading is in
  * force -- and a client that registered §2.2 is refused an assertion signed with those same
  * keys, two credentials for one client being the weaker of the two.
  *
  * Each endpoint reports failure in its own error format, so the operations here fail with a
  * raw value — the unparseable header's reason, or nothing beyond "invalid" — leaving the
  * caller to `mapError`/`orElseFail` it into that endpoint's own error type.
  */
trait ClientAuthentication:
  /** Reads the client certificate the tenant's reverse proxy validated and forwarded, per the
    * header and encoding that tenant configured — RFC 8705 §6.5 leaves how an intermediary
    * passes a certificate it terminated mTLS for to the application entirely unspecified.
    *
    * The header is read only for a client the certificate can affect, which `relevance`
    * decides: authenticating by certificate at every endpoint, and additionally being bound to
    * one at `/token`. For anything else the header is irrelevant, and reading it anyway would
    * let a proxy misconfiguration fail requests that authenticate perfectly well by secret.
    *
    * A header that is present but unreadable fails the request rather than being treated as an
    * absent certificate: something did arrive for a client whose authentication depends on it,
    * and proceeding as though nothing had would fall back to a weaker credential than the
    * client's registration calls for. The failure carries the reason the certificate could not
    * be read, describing the deployment's proxy rather than the caller — the caller logs it
    * rather than returning it verbatim.
    */
  def certificate(
      request: Request,
      credentials: ClientCredentials,
      relevance: CertificateRelevance,
  ): IO[String, Option[ClientCertificate]]

  /** The same header, for a caller that holds an access token rather than client credentials.
    *
    * `/userinfo` is reached with a token, so the client whose tenant names the header is the
    * one the token was issued to. There is no [[CertificateRelevance]] here either: the reason
    * to read the header is that the token says it is bound to a certificate (RFC 8705 §3), a
    * fact the caller already has in hand, and not anything about how the client registered —
    * a token bound at issuance has to stay bound however the client's registration changes
    * afterwards.
    *
    * Fails the same way and for the same reason as [[certificate]]: with the reason the
    * header could not be read.
    */
  def certificateForClient(
      request: Request,
      clientId: ClientId,
  ): IO[String, Option[ClientCertificate]]

  /** Authenticates the client named by the request's credentials.
    *
    * RFC 8705 §2.1: a client that registered `mtlsAuth` authenticates with its certificate,
    * and only with its certificate — the registered subject is the credential, so a secret
    * presented alongside one is not consulted, and a missing or non-matching certificate
    * fails. RFC 7523 §2.2 works the same way for a client that registered `jwks`: only an
    * assertion its keys verify authenticates it. Every other client authenticates by secret
    * as it always did.
    *
    * Fails with `()` for every way the caller could be at fault — there is only one failure
    * mode worth reporting, "not this client", and the caller already knows which error value
    * that becomes at its own endpoint. A `Throwable` is the replay guard being unreachable,
    * which is this server failing rather than the client, and is left for the caller to
    * surface as such.
    *
    * A public client of a tenant on the `fapi2` profile is refused at every endpoint, whatever
    * `secretRequired` says (#353): FAPI 2.0 has no public clients. On a `standard` tenant it
    * authenticates by its bare `client_id` as before.
    *
    * @param endpoint which endpoint is authenticating, which decides the `aud` an RFC 7523
    *                 assertion may name. Ignored by the other two methods.
    * @param secretRequired refuses a client that presents only its id. `verifySecret` treats a
    *                       bare `client_id` as authentication for a public client, which is
    *                       what the token endpoint's PKCE exchange needs; at an endpoint that
    *                       reads or revokes tokens it would let anyone knowing a public id act
    *                       for that client. A certificate or an assertion still authenticates
    *                       one — the point is that no credential at all does not.
    */
  def authenticate(
      credentials: ClientCredentials,
      certificate: Option[ClientCertificate],
      endpoint: AuthenticatedEndpoint,
      secretRequired: Boolean = false,
  ): IO[Throwable | Unit, OAuthClientRecord]

/** Why an endpoint asks [[ClientAuthentication.certificate]] to read the header at all -- a
  * closed set of reasons rather than an arbitrary `OAuthClientRecord => Boolean`, so a call
  * site states its reason and [[appliesTo]] is the one place that reason is turned into a
  * check on the client's registration.
  */
enum CertificateRelevance:
  /** RFC 8705 §2.1: the certificate is how this client authenticates, checked at every
    * endpoint that authenticates a client -- `/token`, `/introspect`, `/revoke`, `/par`. */
  case Authentication

  /** RFC 8705 §3: the certificate additionally binds the tokens `/token` issues to a client
    * that authenticates by secret and asked for that binding, so the header is read there for
    * a wider set of clients than the ones [[Authentication]] alone would cover. */
  case TokenIssuance

  def appliesTo(client: OAuthClientRecord): Boolean = this match
    case CertificateRelevance.Authentication => client.authenticatesWithCertificate
    // An edge-fronted native client authenticates with a certificate yet binds no token to
    // it, and a client that binds without authenticating by certificate needs it read too.
    case CertificateRelevance.TokenIssuance => client.bindsAccessTokens || client.authenticatesWithCertificate

/** The endpoints that authenticate a client, and the path each is served at.
  *
  * RFC 7523 §3 requires an assertion's `aud` to name the server it is sent to. OpenID Connect
  * Core §9 reads that as the endpoint's own URL while the OAuth security BCP reads it as the
  * issuer identifier. A `standard` tenant accepts either; a FAPI 2.0 tenant accepts the issuer
  * alone (Security Profile §5.3.2.1-8), see [[audience]].
  */
enum AuthenticatedEndpoint(val path: String):
  case Token extends AuthenticatedEndpoint("/token")
  case PushedAuthorizationRequest extends AuthenticatedEndpoint("/par")
  case Introspection extends AuthenticatedEndpoint("/introspect")
  case Revocation extends AuthenticatedEndpoint("/revoke")

  def acceptedAudiences(issuer: String): Set[String] =
    val base = issuer.stripSuffix("/")
    Set(issuer, base, base + path)

  def audience(issuer: String, profile: SecurityProfile): JwtAudience =
    profile match
      case SecurityProfile.standard => JwtAudience.AnyOf(acceptedAudiences(issuer))
      case SecurityProfile.fapi2 => JwtAudience.IssuerOnly(issuer)

object ClientAuthentication:
  def live: ZLayer[
    OAuthConfigurationService & ClientAssertionService & CoreConfig & ClientAuthFailures & EdgeCertificateTrust,
    Nothing,
    ClientAuthentication,
  ] =
    ZLayer.fromFunction(Impl(_, _, _, _, _))

  /** The tenant of the client does not take a certificate from the edge that relayed the request. Said of the tenant and
    * not of the certificate: nothing about the certificate was wrong. */
  private val TenantDoesNotAcceptRelay = "this edge may not relay a client certificate for this client"

  class Impl(
      oauthClientService: OAuthConfigurationService,
      clientAssertionService: ClientAssertionService,
      config: CoreConfig,
      failures: ClientAuthFailures,
      edgeTrust: EdgeCertificateTrust = EdgeCertificateTrust.none,
  ) extends ClientAuthentication:

    override def certificate(
        request: Request,
        credentials: ClientCredentials,
        relevance: CertificateRelevance,
    ): IO[String, Option[ClientCertificate]] =
      val clientId = credentials.clientId

      (RelayedCaller.get <*> oauthClientService.find(clientId)).flatMap: (relayed, found) =>
        // Before anything is read or checked, and whether or not this client needs a certificate: a request an edge
        // relayed is refused for a client that edge may not speak for, a client with a secret included. Otherwise the
        // relayed endpoints would be a second way in for every client of a tenant that has a terminator of its own.
        refusesRelay(relayed, found).flatMap:
          case true => ZIO.fail(TenantDoesNotAcceptRelay)
          case false =>
            found match
              case Some(client) if relevance.appliesTo(client) => readCertificate(request, clientId)
              case _ => ZIO.none

    override def certificateForClient(
        request: Request,
        clientId: ClientId,
    ): IO[String, Option[ClientCertificate]] =
      (RelayedCaller.get <*> oauthClientService.find(clientId)).flatMap:
        // here an unknown client is refused too: there is nobody the edge could be speaking for
        case (Some(_), None) => ZIO.fail(TenantDoesNotAcceptRelay)
        case (relayed, found) =>
          refusesRelay(relayed, found).flatMap:
            case true => ZIO.fail(TenantDoesNotAcceptRelay)
            case false => readCertificate(request, clientId)

    /** Whether the request came through an edge that may not speak for this client ([[RelayedCaller.serves]]). A request
      * that was not relayed is never refused here, and neither is one for a client this cell does not know: nothing is
      * read for it anyway. */
    private def refusesRelay(relayed: Option[RelayedCaller], found: Option[OAuthClientRecord]): UIO[Boolean] =
      (relayed, found) match
        case (Some(caller), Some(client)) =>
          oauthClientService.getMtlsCertificateSource(client.id).map(source => !caller.serves(client, ownTerminator = source.isDefined))
        case _ => ZIO.succeed(false)

    /** Three sources. A certificate an edge relayed comes first, then the TLS session, then the tenant's header.
      *
      * On a relayed request ([[RelayedCaller]]) the session's certificate is the edge's own, and the client's is the one
      * the gate took from the edge and validated; nothing else is consulted there.
      *
      * Otherwise two sources, and the TLS session wins.
      *
      * A certificate on the session came off a handshake this process performed, against
      * anchors it was configured with. A certificate in a header is an assertion by whatever
      * spoke HTTP to us, believable exactly insofar as nothing but the tenant's proxy can
      * reach this port -- so where both exist, preferring the header would let a request that
      * arrived over the mutual-TLS listener talk its way out of the certificate it actually
      * presented.
      *
      * The header is not consulted at all on such a request, rather than consulted and
      * compared: a mismatch has no honest reading, and "they must agree" is a rule whose
      * failure mode is a puzzling rejection of a client doing nothing wrong.
      */
    private def readCertificate(
        request: Request,
        clientId: ClientId,
    ): IO[String, Option[ClientCertificate]] =
      RelayedCaller.get.flatMap:
        case Some(caller) =>
          ZIO.some(ClientCertificate.of(caller.certificate))
        case None =>
          request.remoteCertificate match
            case Some(x509: X509Certificate) =>
              // A certificate of an edge id that central has put out of use (a copied key) is no client's credential
              // either: a client an edge fronts authenticates with the edge's own certificate.
              ZIO.fail("the certificate names an edge and is older than that edge's certificates may be")
                .whenZIO(edgeTrust.outOfUse(x509)).as(Some(ClientCertificate.of(x509)))
            case _ =>
              // The header of the tenant's own terminator, where the tenant names one. Such a tenant takes nothing an
              // edge relays ([[RelayedCaller.serves]]), so the two sources never hold for one tenant.
              oauthClientService.getMtlsCertificateSource(clientId).flatMap: source =>
                source.flatMap(s => request.headers.get(s.header).map(_ -> s.encoding)) match
                  case None =>
                    ZIO.none
                  case Some((headerValue, encoding)) =>
                    ZIO.fromEither(ClientCertificate.parse(headerValue, encoding))
                      .tapError(reason =>
                        ZIO.logWarning(s"Couldn't parse the client certificate of $clientId: $reason"),
                      )
                      .asSome

    override def authenticate(
        credentials: ClientCredentials,
        certificate: Option[ClientCertificate],
        endpoint: AuthenticatedEndpoint,
        secretRequired: Boolean = false,
    ): IO[Throwable | Unit, OAuthClientRecord] =
      // A refusal is told to the audit log (`client.auth_failed`, coalesced) with the reason, which the caller never learns.
      def refuse(reason: String, method: String): IO[Unit, Nothing] =
        failures.failed(credentials.clientId, reason, method) *> ZIO.fail(())
      Observability.setClientId(credentials.clientId) *> (credentials match
        case ClientIdWithAssertion(clientId, assertion) =>
          oauthClientService.find(clientId).flatMap:
            // Only a client that registered the method is authenticated by an assertion,
            // whatever the assertion says -- a client that authenticates by secret must not
            // become assertion-authenticable just by being sent one, and neither must one
            // whose keys are there for RFC 8705 §2.2: those keys are matched against a
            // certificate, and accepting a signature from them would hand the client a
            // second credential it never registered.
            case Some(client) if client.authMethod == AuthMethod.private_key_jwt =>
              verifyAssertion(client, assertion, endpoint)
                .mapError {
                  case error: Throwable => error
                  case _: ClientAssertionService.Error => ()
                }
                .tapError:
                  case _: Throwable => ZIO.unit
                  case _ => failures.failed(clientId, "invalid_assertion", AuthMethod.private_key_jwt.toString)
                .as(client)
            case _ =>
              refuse("method_mismatch", AuthMethod.private_key_jwt.toString)

        case ClientIdWithSecret(clientId, clientSecret) =>
          oauthClientService.find(clientId).flatMap:
            // RFC 8705 §2.2 reads the certificate's public key against the same `jwks` §2.1
            // has no use for, so which of the two methods the client registered decides what
            // the presented certificate is compared against.
            case Some(client) if client.authenticatesWithCertificate =>
              ZIO.succeed(client).filterOrFail(
                _.mtlsAuth.exists:
                  case auth: MutualTlsAuth.TlsClientAuth =>
                    certificate.exists(_.matches(auth))
                  case MutualTlsAuth.SelfSignedTlsClientAuth() =>
                    certificate.exists(cert => client.jwks.exists(cert.matchesKey)),
              )(()).tapError(_ => failures.failed(clientId, "certificate_mismatch", client.authMethod.toString))
            // The client registered an assertion as its credential, so a secret is not one.
            // Accepting one here would leave `private_key_jwt` an option an attacker can
            // simply decline to use.
            case Some(client) if client.authMethod == AuthMethod.private_key_jwt =>
              refuse("method_mismatch", AuthMethod.client_secret.toString)
            case _ if secretRequired && clientSecret.isEmpty =>
              refuse("secret_required", AuthMethod.client_secret.toString)
            case _ =>
              oauthClientService.verifySecret(clientId, clientSecret)
                .someOrFail(())
                // an unknown client and a wrong secret are one answer, and one reason here
                .tapError(_ => failures.failed(clientId, "invalid_credentials", AuthMethod.client_secret.toString))
      ).tap(client => refuse("profile_refused", client.authMethod.toString).whenZIO(refusedByProfile(client)))

    private def verifyAssertion(
        client: OAuthClientRecord,
        assertion: String,
        endpoint: AuthenticatedEndpoint,
    ): IO[Throwable | ClientAssertionService.Error, Unit] =
      for
        profile <- oauthClientService.getSecurityProfile(client.id)
        _ <- clientAssertionService.verify(client, assertion, endpoint.audience(config.jwt.issuer, profile))
      yield ()

    /** FAPI 2.0 has no public clients. The profile is read only for a public client, so a
      * confidential one costs no lookup. */
    private def refusedByProfile(client: OAuthClientRecord): UIO[Boolean] =
      ZIO.when(client.isPublic)(oauthClientService.getSecurityProfile(client.id).map(_ == SecurityProfile.fapi2))
        .map(_.contains(true))
