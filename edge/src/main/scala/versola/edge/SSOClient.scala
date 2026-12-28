package versola.edge

import versola.edge.model.{
  AccessToken,
  AuthorizationPreset,
  ClientCredential,
  ClientId,
  Code,
  CodeVerifier,
  OAuthClient,
  RefreshToken,
  State,
  TokenResponse,
}
import versola.util.http.Observability
import versola.util.{Base64, ClientAssertion, JWT, PrivateClientCertificate, RedirectUri, RequestObject, RoutingKey, Secret}
import zio.Chunk
import zio.http.*
import zio.json.ast.Json
import zio.json.{JsonCodec, JsonDecoder, jsonField}
import zio.schema.codec.JsonCodec.zioJsonBinaryCodec
import zio.{IO, Random, Task, UIO, URLayer, ZIO, ZLayer}

trait SSOClient:
  /** Where the browser is sent to start a login.
    *
    * Effectful, and not only because of the network: what the URL carries depends on what the
    * client registered. A client that requires a signed request object (RFC 9101) gets its
    * request signed with that client's key, and one that requires pushed authorization
    * requests (RFC 9126) has the request POSTed to `/par` first, leaving the browser a
    * `request_uri` to carry instead of the request itself.
    */
  def authorizeUri(
      preset: AuthorizationPreset,
      client: OAuthClient,
      codeChallenge: String,
      state: State,
      overrideParams: Map[String, String] = Map.empty,
  ): Task[URL]

  def exchangeAuthorizationCode(
      code: Code,
      codeVerifier: CodeVerifier,
      redirectUri: RedirectUri,
      clientId: ClientId,
      credential: ClientCredential,
  ): Task[TokenResponse]

  /** Makes the first call this client's credential has to make cheap, before a user waits for it.
    *
    * What is slow is not auth but this process: the first call over a certificate builds the TLS
    * context and handshakes, which on a freshly started edge was ~0.5 s of the first login. A
    * credential that authenticates in the request has no such first call, so for it this does
    * nothing.
    *
    * Only the connection is wanted, never the answer: the request carries no token and auth
    * refuses it, and a refusal is as good as an answer for this. A failure to connect is the caller's
    * to ignore -- the login that would have used the connection fails or succeeds on its own terms.
    */
  def warmUp(client: OAuthClient): Task[Unit]

  def exchangeRefreshToken(
      refreshToken: RefreshToken,
      clientId: ClientId,
      credential: ClientCredential,
  ): IO[Throwable | SSOClient.InvalidGrant.type, TokenResponse]

  /** `binding` names what the caller already knows about `accessToken` -- what its `cnf` claim
    * binds it to -- so this brings only what that binding obliges it to, and nothing at all
    * for the common case of a plain bearer token, which auth accepts over `Bearer` as it is. */
  def userInfo(
      accessToken: AccessToken,
      binding: SSOClient.TokenBinding,
  ): IO[Throwable | SSOClient.UserInfoUnauthorized.type, Json.Obj]

object SSOClient:
  /** How much of a warm-up's answer is read before the connection is let go of, in bytes. */
  private[edge] val WarmUpBodyLimit: Int = 4096

  case object InvalidGrant
  case object UserInfoUnauthorized

  /** What a token's `cnf` claim says about the call made with it. Auth enforces the binding on
    * `/userinfo` too, so the caller names which one it holds rather than this guessing from the
    * token.
    *
    * Every binding is answered by the connection, never by a header: a certificate-bound token by
    * the certificate this client authenticates with, and a token whose holder edge verified at
    * its own boundary by this edge's own certificate.
    */
  enum TokenBinding:
    /** A plain bearer token: auth asks nothing of the call beyond the token. */
    case Unbound

    /** RFC 9449 §6.1 `cnf.jkt`. Edge has already checked the proof of the key at its own
      * boundary and holds no key to mint another for this call. What lets auth tell this call
      * from the `Bearer` downgrade of a key-bound token (RFC 9449 §7.2) is the certificate of
      * this edge in the handshake, which auth trusts to have done that check. */
    case Key

    /** RFC 8705 §3.1 `cnf.x5t#S256` of a token edge holds for one of its own sessions: the token
      * is honoured over the certificate it names, which is the one this client authenticates
      * with. */
    case Certificate(clientId: ClientId, credential: ClientCredential)

    /** RFC 8705 §3.1 `cnf.x5t#S256` of a token a caller presented over this edge's own
      * mutual-TLS listener: edge has already compared the certificate of that handshake with the
      * thumbprint, and cannot present the caller's certificate to auth. Like [[Key]], auth takes
      * this edge's certificate as the proof. */
    case CallerCertificate

  /** A token bound to a certificate this edge does not hold -- central registered the client
    * for some other credential after the token was issued. Raised rather than calling without
    * it and reading back a bare refusal that names nothing about the certificate that was
    * missing.
    */
  case class TokenBoundToAbsentCertificate(clientId: ClientId)
    extends RuntimeException(
      s"the access token is bound to a client certificate (RFC 8705 §3.1), but this edge holds " +
        s"no certificate for client '$clientId' -- central sent some other credential",
    )

  /** A token whose holder only this edge verified cannot be checked by auth without this edge's
    * own certificate. Raised rather than calling with plain `Bearer`, which auth refuses as the
    * downgrade of a bound token and reports as an `invalid_token` that names nothing missing here.
    */
  case class EdgeCertificateUnavailable(reason: String)
    extends RuntimeException(
      s"the access token is bound to a key or a certificate, and auth takes it from this edge only over " +
        s"the edge's own client certificate (RFC 8705): $reason",
    )

  /** A client whose registration demands something the credential central sent cannot
    * produce -- a signed request object from a client edge holds only a secret for. Raised
    * rather than quietly sending the plain request auth is registered to refuse, which would
    * surface as an `invalid_request` with nothing at either end naming the cause.
    */
  case class CredentialCannotSign(clientId: ClientId)
    extends RuntimeException(
      s"client '$clientId' requires a signed request object, but this edge holds no signing " +
        "key for it -- central sent only a client secret",
    )

  /** A certificate can only be presented in a handshake there is one of. Raised rather than
    * calling anyway, which would send the request unauthenticated over plaintext and read back
    * an `invalid_client` that names the certificate nothing asked for.
    */
  case class CredentialNeedsTls(clientId: ClientId, endpoint: URL)
    extends RuntimeException(
      s"client '$clientId' authenticates with a certificate, which cannot be presented to " +
        s"'${endpoint.encode}' -- it is reached over plaintext, so nothing terminates TLS " +
        "for auth to read a certificate from",
    )

  /** A client authenticates with a certificate and the cell it is sent to registered no mutual-TLS listener. */
  case class CellWithoutMutualTls(clientId: ClientId, cell: String)
    extends RuntimeException(s"client '$clientId' authenticates with a certificate, and cell '$cell' has no mutual-TLS address")

  /** A handshake whose far side is not authenticated is one any host that can intercept the
    * route may complete. Raised rather than presenting the certificate to it: zio-http's
    * `ClientSSLConfig.Default` is Netty's `InsecureTrustManagerFactory`, which accepts every
    * server certificate, so falling back to it would carry an authenticated session -- and
    * the tokens it returns -- over a connection to whatever answered.
    */
  case class CredentialNeedsTrustedServer(clientId: ClientId, endpoint: URL)
    extends RuntimeException(
      s"client '$clientId' authenticates with a certificate, which cannot be presented to " +
        s"'${endpoint.encode}' -- no trust anchors are configured for it, so the server at " +
        "that address would not be authenticated. Set `versola-internal-trusted-certificates`",
    )

  /** A cell answered `421 moved`: the user it was asked for now lives in `cell`. Replayed once at that cell, for `/token`,
    * `/par` and `/userinfo`, and for `/revoke` of a native client; a second answer is the caller's. A moved user's tokens are
    * honoured and revoked at the new cell, so what was asked is asked there unchanged. */
  final case class CellMoved(cell: String) extends RuntimeException(s"the user moved to cell '$cell'")

  /** A cell a request was placed at did not serve it ([[CellHealth]]): the connection failed, or its proxy layer answered `502`,
    * `503` or `504`. Placed again once, at another cell, for `/par`: a new sign-in has no state in the cell it was placed at. */
  final case class CellDidNotServe(cell: String, reason: String) extends RuntimeException(s"cell '$cell' did not serve the request: $reason")

  private case class MovedResponse(error: String, cell: Option[String]) derives JsonCodec

  /** The routing information of an access token's JOSE header (`cell`, versolauth/versola#558). */
  private case class CellHeader(cell: Option[String]) derives JsonDecoder

  /** RFC 9126 §2.2: what `/par` hands back in place of the request. */
  private case class PushedAuthorizationResponse(
      @jsonField("request_uri") requestUri: String,
  ) derives JsonCodec

  private case class ErrorResponse(
      error: String,
      @jsonField("error_description") errorDescription: Option[String],
  ) derives JsonCodec

  val live: URLayer[Client & EdgeConfig & ClientCertificateFiles & EdgeIdentity & CellTable, SSOClient] =
    ZLayer.fromFunction(Impl(_, _, _, _, _))

  class Impl(
      httpClient: Client,
      config: EdgeConfig,
      certificateFiles: ClientCertificateFiles,
      identity: EdgeIdentity,
      cells: CellTable,
  ) extends SSOClient:
    // authorizeUrl is where the browser gets redirected -- it must stay on
    // versolaUrl (public-facing), never internalUrl. tokenUrl and
    // userInfoUrl are real calls this process makes itself below, so they
    // use internalUrl -- see the comments on EdgeConfig for why these two
    // aren't the same address everywhere.
    private val authorizeUrl: URL = config.versolaUrl / "authorize"
    private val tokenUrl: URL = config.internalUrl / "token"
    private val pushedAuthorizationUrl: URL = config.internalUrl / "par"
    private val userInfoUrl = config.internalUrl / "userinfo"

    /** Where a call that presents a certificate goes, and the anchors it is checked against
      * there: a certificate is only presented in a TLS handshake, so such a call cannot take
      * `internalUrl` when that is plaintext.
      *
      * Two places can receive it. A TLS terminator in front of auth reads the certificate off the
      * handshake and forwards it; it is what `internalUrl` names where that is `https`, and an
      * operator says so by pinning it (`versola-internal-trusted-certificates`). Auth's own
      * mutual-TLS listener (the `native` back channel) takes the certificate itself, pinned to
      * the certificate it presents; it serves exactly the endpoints edge calls for a client
      * (`/token`, `/par`, `/userinfo`) and refuses any connection without a certificate, which is
      * why only these calls move and the ones that carry none (a key-bound `/userinfo`) stay on
      * `internalUrl`.
      *
      * The terminator is kept where it was set up: `internalUrl` is `https` and pinned. Everywhere
      * else an edge with the `native` back channel uses the listener. An `https` `internalUrl`
      * with no pins is not a terminator, it is the public name of auth (what `versola configure
      * vps` writes), and a certificate sent there is refused by the missing pins -- which is how
      * `central-admin` could not sign in on such a deployment.
      *
      * With neither, the route is `internalUrl` again and the call is refused as before
      * (`CredentialNeedsTls`, `CredentialNeedsTrustedServer`), not made unauthenticated.
      *
      * This is the route of a *client's* certificate. The certificate of this edge itself
      * ([[edgeRoute]]) only ever goes to the listener.
      */
    private val certificateRoute: CertificateRoute =
      val terminator = CertificateRoute(config.internalUrl, internalTrustOf(config.versolaInternalTrustedCertificates))
      val pinnedTerminator = config.internalUrl.scheme.contains(Scheme.HTTPS) && config.versolaInternalTrustedCertificates.nonEmpty
      if pinnedTerminator then terminator
      else config.native.fold(terminator)(native => CertificateRoute(native.authMutualTlsUrl, internalTrustOf(native.trustedCertificates)))

    /** Where this edge's own certificate goes: auth's mutual-TLS listener (`native.auth-mutual-tls-url`,
      * pinned by `native.trusted-certificates`), always, whatever `internalUrl` is or is pinned to.
      *
      * Not [[certificateRoute]], whose terminator branch is for a client's certificate: a terminator
      * forwards the certificate in a header, which auth reads for a client of a tenant that named one --
      * and never for the edge's call, since an edge is recognised by the certificate of the handshake
      * auth itself terminated, not by one a proxy vouched for. A terminator would also only ask for
      * certificates of the issuer it advertises. And `internalUrl` is, on a `versola configure vps`
      * deployment, auth's public https name, which is no listener at all (#774).
      *
      * Without `native` there is no such listener: `None`, and the call is refused rather than made without
      * the certificate or sent to something that cannot read it.
      */
    private val edgeRoute: Option[CertificateRoute] =
      config.native.map(native => CertificateRoute(native.authMutualTlsUrl, internalTrustOf(native.trustedCertificates)))

    private def internalTrustOf(pins: Set[String]): Option[ClientSSLConfig] =
      Option.when(pins.nonEmpty)(EdgeConfig.pinnedTrust(pins))

    /** The client every call to `internalUrl` is made with when nothing on the connection authenticates this
      * side: a secret or an assertion goes in the request, so the connection only has to authenticate auth. An
      * operator who pinned the internal endpoint (`versola-internal-trusted-certificates`) named the certificate
      * that answers there, usually a terminator's private one, and the pin is what authenticates it; with no pin
      * the shared client's own trust does, the JVM's CAs, which is what auth's public https name carries. Before
      * the shared client verified anything, these calls went to whatever answered the address. */
    private val internalClient: Client =
      internalTrustOf(config.versolaInternalTrustedCertificates).fold(httpClient)(httpClient.ssl)

    /** `path` on the route the credential's calls take: the listener or terminator for a
      * certificate, `internalUrl` for everything else. */
    private[edge] def endpoint(credential: ClientCredential, path: String): URL =
      credential match
        case ClientCredential.MutualTls(_) => certificateRoute.base / path
        case _ => config.internalUrl / path

    /** The cell a call goes to (versolauth/versola#559); `None` is the `auth` the edge is configured for, which is what an
      * installation with no registered cell always gets. */
    private def pick(routing: CellRouting): Task[Option[EdgeCell]] =
      for
        topology <- cells.current
        roll <- Random.nextDouble
        aside <- cells.aside
        cell <- ZIO.fromEither(CellRouting.route(topology, routing, roll, aside))
          .tapError(error => Observability.setError(CellRoutingError.code(error), Some(error.getMessage)))
      yield cell

    /** Runs `call` at `initial` and, when that cell answers that the user moved, at the cell it names, and on from there while the answer
      * is `moved` again (a user who moved more than once since the value was issued): only at a cell this edge knows and has not asked for
      * this call, and at no more than [[IssuerFront.MaxMovedFollows]] cells after the first. */
    private def routed[E, A](initial: Option[EdgeCell])(call: Option[EdgeCell] => IO[E | Throwable, A]): IO[E | Throwable, A] =
      def from(cell: Option[EdgeCell], asked: Set[String]): IO[E | Throwable, A] =
        call(cell).catchSome:
          case SSOClient.CellMoved(to) =>
            cells.current.flatMap: topology =>
              IssuerFront.movedTarget(topology, asked, to) match
                case Some(target) => from(Some(target), asked + target.id)
                case None => ZIO.fail(SSOClient.CellMoved(to))
      from(initial, initial.map(_.id).toSet)

    /** `421` is auth's answer that the user is in another cell. Any other `421` (a proxy's Misdirected Request) is a
      * failure said as such: its body is read here, so it is not handed on to be read a second time. */
    private def refuseMoved(response: Response): Task[Unit] =
      if response.status.code != 421 then ZIO.unit
      else
        response.bodyAs[SSOClient.MovedResponse].option.flatMap:
          case Some(SSOClient.MovedResponse("moved", Some(cell))) => ZIO.fail(SSOClient.CellMoved(cell))
          case _ => ZIO.fail(new RuntimeException("auth answered 421 without naming the cell the user moved to"))

    /** The `cell` JOSE header of an access token, which a cell writes and the edge only reads to route: not verified here,
      * the token is verified where it is presented. An opaque or malformed token names none. */
    private def cellOf(accessToken: AccessToken): UIO[Option[String]] =
      JWT.parseHeader[SSOClient.CellHeader](accessToken.toString).map(_.cell).orElseSucceed(None)

    private def internalOf(cell: Option[EdgeCell]): URL = cell.fold(config.internalUrl)(_.internalUrl)

    /** The client calls to a cell are made with: its own pins authenticate it; a cell that pins none is reached with the
      * shared client's own trust. The configured `auth` keeps [[internalClient]]. */
    private def clientOf(cell: Option[EdgeCell]): Client =
      cell.fold(internalClient)(c => c.trust.fold(httpClient)(httpClient.ssl))

    /** `path` where a call that presents a certificate goes for `cell`: its mutual-TLS listener, pinned by the cell's own
      * certificates. A cell with none cannot take such a call, and the call is refused rather than sent elsewhere. */
    private def certificateTargetOf(cell: Option[EdgeCell], clientId: ClientId, path: String): Task[(URL, Option[ClientSSLConfig])] =
      cell match
        case None => ZIO.succeed((certificateRoute.base / path, certificateRoute.trust))
        case Some(c) =>
          ZIO.fromOption(c.mtlsUrl).orElseFail(SSOClient.CellWithoutMutualTls(clientId, c.id)).map(base => (base / path, c.trust))

    /** What auth accepts as the `aud` of an assertion or a request object. Both take the
      * issuer identifier (`ClientAssertionService`, `RequestObjectService`), and the issuer is
      * the public address -- `internalUrl` is how this process reaches auth, not what auth
      * calls itself, and the two differ wherever edge and auth sit on separate networks.
      */
    private val audience: String = config.versolaUrl.encode

    /** How the certificate auth's internal endpoint presents is validated, for the calls that
      * authenticate in the handshake. Only those: every other call goes over the client's own
      * configuration, which this never touches.
      *
      * Absent is not a default to fall back on but a refusal (`CredentialNeedsTrustedServer`):
      * the only untrusted option zio-http offers is one that authenticates no server at all.
      */

    override def authorizeUri(
        preset: AuthorizationPreset,
        client: OAuthClient,
        codeChallenge: String,
        state: State,
        overrideParams: Map[String, String] = Map.empty,
    ): Task[URL] =
      val params = List(
        "client_id" -> preset.clientId,
        "redirect_uri" -> preset.redirectUri,
        "response_type" -> preset.responseType,
        "code_challenge" -> codeChallenge,
        "code_challenge_method" -> "S256",
        "state" -> state,
      ) ++ Option.when(preset.scope.nonEmpty)("scope" -> preset.scope.mkString(" ")).toList
        ++ preset.uiLocales
          .filterNot(_ => overrideParams.contains("ui_locales"))
          .map(locales => "ui_locales" -> locales.mkString(" "))
        ++ preset.customParameters
          .filterNot { case (key, _) => overrideParams.contains(key) }
          .flatMap { case (key, values) => values.map(value => key -> value) }
        ++ overrideParams.toList

      for
        // Signing first: a pushed request carrying a request object is what RFC 9126 §3 asks
        // of a client registered for both, and signing after pushing would leave the object
        // stating a request auth has already stored under a different one.
        signed <- signRequestObject(params, client)
        url <-
          if client.requirePushedAuthorizationRequests then push(signed, client)
          else ZIO.succeed(authorizeUrl.addQueryParams(signed))
      yield url

    /** RFC 9101 §4: the request as a JWT the client signed, sent as the `request` parameter
      * alongside the `client_id` §6.3 requires to match the object's own claim.
      *
      * Left alone for a client that did not register the requirement. A request object is not
      * free -- it is verified against the client's key set on every authorization request --
      * and sending one unasked would hold clients to a check they never registered for.
      */
    private def signRequestObject(
        params: List[(String, String)],
        client: OAuthClient,
    ): Task[List[(String, String)]] =
      if !client.requireSignedRequestObject then ZIO.succeed(params)
      else
        for
          signing <- ZIO.fromOption(client.credential.signingKey)
            .orElseFail(SSOClient.CredentialCannotSign(client.id))
          token <- RequestObject.sign(
            parameters = params.groupMap(_._1)(_._2).view.mapValues(Chunk.fromIterable).toMap,
            clientId = client.id,
            audience = audience,
            algorithm = signing.algorithm,
            keyId = signing.keyId,
            privateKey = signing.privateKey,
          )
        yield List("client_id" -> client.id, RequestObject.Parameter -> token)

    /** RFC 9126 §2: the request is POSTed to `/par` over an authenticated back channel, and
      * the browser is sent to `/authorize` with only the `request_uri` it hands back.
      *
      * What reaches the user agent is then a single-use reference the client is bound to,
      * rather than a request a user agent could have rewritten on the way -- which is the
      * whole of what §6.2's requirement buys, and why the request itself must not also be
      * appended to the redirect.
      */
    private def push(params: List[(String, String)], client: OAuthClient): Task[URL] =
      // A client that authenticates with a certificate is placed only at a cell that can take it, as its call goes to the cell's mutual-TLS listener.
      val needsMutualTls = client.credential match
        case ClientCredential.MutualTls(_) => true
        case _ => false
      val placement = if needsMutualTls then CellRouting.PlacementWithMutualTls else CellRouting.Placement
      for
        initial <- pick(placement)
        pushed <- pushedAt(initial, params, client).catchSome:
          // placed at a cell that did not serve: once more, at another one, as a new request is placed
          case SSOClient.CellDidNotServe(failed, _) if initial.exists(_.id == failed) =>
            for
              topology <- cells.current
              roll <- Random.nextDouble
              aside <- cells.aside
              other = CellRouting.placeElsewhere(
                if needsMutualTls then topology.takingMutualTls else topology,
                failed = failed,
                roll = roll,
                aside = aside,
              )
              pushed <-
                other.fold(pushedAt(initial, params, client))(target => cells.placementMoved(failed) *> pushedAt(Some(target), params, client))
            yield pushed
      yield authorizeUrl.addQueryParams(List(
        "client_id" -> client.id,
        "request_uri" -> pushed.requestUri,
      ))

    private def pushedAt(cell: Option[EdgeCell], params: List[(String, String)], client: OAuthClient): Task[SSOClient.PushedAuthorizationResponse] =
      routed(cell): target =>
        submit(
          cell = target,
          clientId = client.id,
          credential = client.credential,
          path = "par",
          form = Form(params.map(FormField.simpleField(_, _))*),
          onNoAnswer = failure => target.fold(failure)(c => SSOClient.CellDidNotServe(c.id, failure.getClass.getSimpleName)),
        ): response =>
          if response.status.isSuccess then response.bodyAs[SSOClient.PushedAuthorizationResponse]
          else if target.isDefined && CellHealth.refused(response.status, response.headers) then
            ZIO.fail(SSOClient.CellDidNotServe(target.fold("")(_.id), s"status ${response.status.code}"))
          else
            response.bodyAs[ErrorResponse].flatMap: error =>
              ZIO.fail(new RuntimeException(
                s"Pushed authorization request failed: ${response.status.code} ${error.error}" +
                  error.errorDescription.fold("")(d => s" - $d"),
              ))

    /** A request to `cell` that was not served is set aside for placement ([[CellHealth]]). */
    private def noteUnserved(cell: Option[EdgeCell]): UIO[Unit] = ZIO.foreachDiscard(cell)(target => cells.didNotServe(target.id))

    /** One authenticated form POST to `path` of `cell`, whose answer `handle` reads. A `421 moved` answer is raised as
      * [[SSOClient.CellMoved]] before `handle` sees it.
      *
      * @param onNoAnswer what a failure of the request itself (no answer at all) is raised as; the cell is set aside either way */
    private def submit[E, A](
        cell: Option[EdgeCell],
        clientId: ClientId,
        credential: ClientCredential,
        path: String,
        form: Form,
        onNoAnswer: Throwable => Throwable,
    )(handle: Response => IO[E | Throwable, A]): IO[E | Throwable, A] =
      for
        target <- credential match
          case ClientCredential.MutualTls(_) => certificateTargetOf(cell, clientId, path)
          case _ => ZIO.succeed((internalOf(cell) / path, None))
        (url, trust) = target
        authenticated <- authenticate(form, clientId, credential, url, trust)
        request = Request
          .post(url, Body.fromURLEncodedForm(authenticated.form))
          .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
          .addHeaders(authenticated.headers)
        response <- ZIO.scoped(authenticated.over(httpClient, clientOf(cell)).request(request))
          .tapBoth(_ => noteUnserved(cell), answer => noteUnserved(cell).when(CellHealth.refused(answer.status, answer.headers)))
          .mapError(onNoAnswer)
        _ <- refuseMoved(response)
        result <- handle(response)
      yield result

    /** A form, the headers and the connection that authenticate a call as `clientId`.
      *
      * The three methods land in three different places -- RFC 6749 §2.3.1 puts a secret in
      * the `Authorization` header, RFC 7523 §2.2 puts an assertion in the body, and RFC 8705
      * §2 puts a certificate in the handshake, which is not in the request at all -- so this
      * hands back all of them rather than one, and every authenticated call goes through it
      * instead of each deciding for itself.
      */
    private def authenticate(
        form: Form,
        clientId: ClientId,
        credential: ClientCredential,
        endpoint: URL,
        trust: Option[ClientSSLConfig],
    ): Task[Authenticated] =
      credential match
        case ClientCredential.ClientSecret(secret) =>
          ZIO.succeed(Authenticated(
            form,
            Headers(Header.Authorization.Basic(clientId, Base64.urlEncode(secret))),
            ssl = None,
          ))

        case ClientCredential.PrivateKeyJwt(signing) =>
          ClientAssertion.issue(
            clientId = clientId,
            audience = audience,
            algorithm = signing.algorithm,
            keyId = signing.keyId,
            privateKey = signing.privateKey,
          ).map: assertion =>
            // RFC 7521 §4.2 lets the assertion stand for `client_id`, but auth reads the
            // parameter too and a request that omits it is harder to trace at either end.
            // Only where the caller has not already named the client, though: RFC 6749 §3.1
            // allows a parameter once, and a pushed request carries the `client_id` RFC 9101
            // §6.3 requires beside the request object -- a second copy decodes on the far
            // side as one comma-joined value naming no client at all.
            val identified =
              if form.get("client_id").isDefined then form
              else form.append(FormField.simpleField("client_id", clientId))

            Authenticated(
              identified
                .append(FormField.simpleField("client_assertion_type", ClientAssertion.Type))
                .append(FormField.simpleField("client_assertion", assertion)),
              Headers.empty,
              ssl = None,
            )

        case ClientCredential.MutualTls(certificate) =>
          mutualTlsConnection(clientId, certificate, endpoint, trust).map: connection =>
            // RFC 8705 §2: the certificate is the whole credential and the request carries
            // none of it. `client_id` still has to name the client -- §2.1 requires it, the
            // certificate being matched against what that client registered -- unless the
            // caller has already named it, on the same terms as the assertion above.
            val identified =
              if form.get("client_id").isDefined then form
              else form.append(FormField.simpleField("client_id", clientId))

            Authenticated(identified, Headers.empty, Some(connection))

    /** The connection a certificate is presented over: the certificate itself, and the anchors
      * the server answering the far side is checked against. Shared by the calls that
      * authenticate with it and by the one that only has to prove a token's binding
      * (`userInfo`) -- both hand the same certificate to the same server, and both are refused
      * on the same terms if the connection cannot carry it safely.
      */
    private def mutualTlsConnection(
        clientId: ClientId,
        certificate: PrivateClientCertificate.Material,
        endpoint: URL,
        trustAnchors: Option[ClientSSLConfig],
    ): Task[ClientSSLConfig] =
      for
        _ <- ZIO.fail(SSOClient.CredentialNeedsTls(clientId, endpoint))
          .unless(endpoint.scheme.contains(Scheme.HTTPS))
        trust <- ZIO.fromOption(trustAnchors)
          .orElseFail(SSOClient.CredentialNeedsTrustedServer(clientId, endpoint))
        certificateConfig <- certificateFiles.present(certificate)
      yield ClientSSLConfig.FromClientAndServerCert(trust, certificateConfig)

    /** The connection this edge's own certificate is presented over: [[edgeRoute]], its far side authenticated
      * by the pins configured for it. */
    private def edgeConnection(edgeRoute: Option[CertificateRoute]): Task[ClientSSLConfig] =
      for
        route <- ZIO.fromOption(edgeRoute)
          .orElseFail(SSOClient.EdgeCertificateUnavailable("no `native` block names auth's mutual-TLS listener"))
        _ <- ZIO.fail(SSOClient.EdgeCertificateUnavailable(s"'${route.base.encode}' is reached over plaintext"))
          .unless(route.base.scheme.contains(Scheme.HTTPS))
        trust <- ZIO.fromOption(route.trust)
          .orElseFail(SSOClient.EdgeCertificateUnavailable(s"no trust anchors are configured for '${route.base.encode}'"))
        certificate <- identity.certificate
          .someOrFail(SSOClient.EdgeCertificateUnavailable("this edge holds no certificate yet"))
        certificateConfig <- certificateFiles.present(certificate)
      yield ClientSSLConfig.FromClientAndServerCert(trust, certificateConfig)

    private case class CertificateRoute(base: URL, trust: Option[ClientSSLConfig])

    /** @param ssl how the connection this is sent over authenticates, for the one method that
      *            authenticates there rather than in the request. `None` sends the call over
      *            [[internalClient]], which authenticates auth and nothing else. */
    private case class Authenticated(form: Form, headers: Headers, ssl: Option[ClientSSLConfig]):
      def over(client: Client, plain: Client): Client = ssl.fold(plain)(client.ssl)

    override def warmUp(client: OAuthClient): Task[Unit] =
      client.credential match
        case credential: ClientCredential.MutualTls =>
          val url = endpoint(credential, "userinfo")
          for
            connection <- mutualTlsConnection(client.id, credential.certificate, url, certificateRoute.trust)
            // Not `Authenticated`: no form and no `client_id` -- nothing is being asked of auth.
            // The body is read so the connection goes back to the pool open; one left unread is
            // closed with the scope, and the warm connection is the point of this. Bounded, because
            // the answer is of no interest and an error body is a few dozen bytes.
            _ <- ZIO.scoped(
              httpClient.ssl(connection).request(Request.get(url))
                .flatMap(_.body.asStream.take(SSOClient.WarmUpBodyLimit).runDrain),
            )
          yield ()
        case _ => ZIO.unit

    override def exchangeAuthorizationCode(
        code: Code,
        codeVerifier: CodeVerifier,
        redirectUri: RedirectUri,
        clientId: ClientId,
        credential: ClientCredential,
    ): Task[TokenResponse] =
      val form = Form(
        FormField.simpleField("grant_type", "authorization_code"),
        FormField.simpleField("code", code),
        FormField.simpleField("redirect_uri", redirectUri),
        FormField.simpleField("code_verifier", codeVerifier),
      )

      for
        initial <- pick(CellRouting.ByValue(code))
        tokenResponse <- routed(initial): cell =>
          submit(cell, clientId, credential, "token", form, onNoAnswer = failure => failure): response =>
            if response.status.isSuccess then response.bodyAs[TokenResponse]
            else
              response.bodyAs[ErrorResponse].flatMap: error =>
                ZIO.fail(new RuntimeException(
                  s"Authorization code exchange failed: ${response.status.code} ${error.error}${error.errorDescription.fold("")(d => s" - $d")}",
                ))
      yield tokenResponse

    override def exchangeRefreshToken(
        refreshToken: RefreshToken,
        clientId: ClientId,
        credential: ClientCredential,
    ): IO[Throwable | InvalidGrant.type, TokenResponse] =
      val form = Form(
        FormField.simpleField("grant_type", "refresh_token"),
        FormField.simpleField("refresh_token", refreshToken),
      )

      for
        // A refresh token naming a cell this deployment does not have is one it never issued.
        initial <- pick(CellRouting.ByValue(refreshToken)).catchSome:
          case _: (CellRoutingError.Unknown | CellRoutingError.Malformed) => ZIO.fail(InvalidGrant)
        result <- routed(initial): cell =>
          submit(cell, clientId, credential, "token", form, onNoAnswer = failure => failure): response =>
            if response.status.isSuccess then response.bodyAs[TokenResponse]
            else
              response.bodyAs[ErrorResponse].flatMap: error =>
                if error.error == "invalid_grant" then ZIO.fail(InvalidGrant)
                else ZIO.fail(new RuntimeException(s"Token exchange failed: ${response.status.code} ${error.error}"))
      yield result

    override def userInfo(
        accessToken: AccessToken,
        binding: SSOClient.TokenBinding,
    ): IO[Throwable | SSOClient.UserInfoUnauthorized.type, Json.Obj] =
      for
        named <- cellOf(accessToken)
        initial <- pick(CellRouting.ByHeader(named)).catchSome:
          case _: (CellRoutingError.Unknown | CellRoutingError.Malformed) => ZIO.fail(SSOClient.UserInfoUnauthorized)
        result <- routed(initial)(userInfoAt(_, accessToken, binding))
      yield result

    /** One `/userinfo` call at `cell`: the same token, and the connection the token's binding obliges, built for that cell
      * (its listener, its pins). A `421 moved` answer is raised as [[SSOClient.CellMoved]], which [[routed]] follows once. */
    private def userInfoAt(
        cell: Option[EdgeCell],
        accessToken: AccessToken,
        binding: SSOClient.TokenBinding,
    ): IO[Throwable | SSOClient.UserInfoUnauthorized.type, Json.Obj] =
      for
        // The edge's own certificate goes to the mutual-TLS listener of the cell the token names, or, with no cell, to the
        // configured one.
        listener = cell.fold(edgeRoute)(c => c.mtlsUrl.map(base => CertificateRoute(base, c.trust)))
        // auth enforces RFC 9449 §7 and RFC 8705 §3 on this token too, and this call has no proof
        // of either to forward: the client's key signed the proof edge already checked, and edge
        // holds neither that key nor the certificate of a caller that is not its own client.
        // Both are answered by the connection instead. A certificate-bound token of one of this
        // edge's own sessions is presented over the certificate it names; one whose holder this
        // edge verified at its own boundary is presented over this edge's certificate, which auth
        // accepts only from an edge it trusts (see `UserInfoController`).
        connection <- binding match
          case SSOClient.TokenBinding.Certificate(clientId, ClientCredential.MutualTls(certificate)) =>
            certificateTargetOf(cell, clientId, "userinfo").flatMap: (url, trust) =>
              mutualTlsConnection(clientId, certificate, url, trust).asSome
          case SSOClient.TokenBinding.Certificate(clientId, _) =>
            ZIO.fail(SSOClient.TokenBoundToAbsentCertificate(clientId))
          case SSOClient.TokenBinding.Key | SSOClient.TokenBinding.CallerCertificate =>
            edgeConnection(listener).asSome
          case SSOClient.TokenBinding.Unbound =>
            ZIO.none
        userInfo = binding match
          case SSOClient.TokenBinding.Certificate(_, _: ClientCredential.MutualTls) =>
            cell.flatMap(_.mtlsUrl).getOrElse(certificateRoute.base) / "userinfo"
          case SSOClient.TokenBinding.Key | SSOClient.TokenBinding.CallerCertificate =>
            listener.fold(internalOf(cell) / "userinfo")(_.base / "userinfo")
          case _ => internalOf(cell) / "userinfo"

        request = Request
          .get(userInfo)
          .addHeader(Header.Authorization.Bearer(accessToken.toString))

        response <- ZIO.scoped(connection.fold(clientOf(cell))(httpClient.ssl).request(request))
          .tapBoth(_ => noteUnserved(cell), answer => noteUnserved(cell).when(CellHealth.refused(answer.status, answer.headers)))
        _ <- refuseMoved(response)

        result <-
          if response.status.isSuccess then
            response.bodyAs[Json].flatMap {
              case obj: Json.Obj =>
                ZIO.succeed(obj)

              case _ =>
                ZIO.fail(
                  new RuntimeException("UserInfo endpoint returned non-object JSON"),
                )
            }
          else if response.status == Status.Unauthorized then
            ZIO.fail(SSOClient.UserInfoUnauthorized)
          else
            ZIO.fail(
              new RuntimeException(
                s"UserInfo request failed with status ${response.status.code}",
              ),
            )
      yield result
