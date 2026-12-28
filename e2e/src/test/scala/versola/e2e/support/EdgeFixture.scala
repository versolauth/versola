package versola.e2e.support

import zio.*
import zio.http.{Client, Method, Status}
import zio.json.ast.Json
import zio.test.ZIOSpec

import java.util.UUID

/** Everything an edge test needs: a client the edge fronts, a login preset, a user who can
  * sign in, and a proxied resource with endpoints the user's role does — and does not — reach.
  *
  * Registered in central and then pushed into auth and edge with explicit cache syncs, because
  * neither service picks up a configuration change on its own inside a test's lifetime.
  */
case class EdgeFixture(
    clientId: String,
    clientSecret: String,
    presetId: String,
    postLoginRedirectUri: String,
    userId: UUID,
    login: String,
    password: String,
    roleId: String,
    /** The single permission the role carries, which is what `/permissions/me` reports. */
    permission: String,
    resourceId: String,
    resourceUri: String,
    /** Endpoint ids by the name the spec gave them, so tests never spell out a UUID. */
    endpoints: Map[String, String],
    /** The key pair backing `private_key_jwt`, for a fixture configured with it. The edge
      * holds the private half; this is the same pair, so a spec can check what auth saw. */
    signer: Option[AssertionSigner],
    /** The certificate backing RFC 8705 mutual TLS, for a fixture configured with it. The
      * edge holds the same certificate and its private key, which is what it presents at the
      * handshake edge's own SSOClient makes to auth. */
    certificate: Option[EdgeCertificate],
):
  def endpoint(name: String): String =
    endpoints.getOrElse(name, throw java.util.NoSuchElementException(s"No endpoint registered under '$name'"))

object EdgeFixture:

  /** One endpoint of the proxied resource, and whether the fixture's role reaches it.
    *
    * `permitted = false` is what makes a 403 test meaningful: the endpoint exists and routes,
    * and the only reason the call fails is edge's deny-by-default permission check.
    */
  case class Endpoint(
      name: String,
      method: String,
      path: String,
      permitted: Boolean,
      fetchUserInfo: Boolean,
      allow: Option[String],
      inject: List[Json],
      stepUpCondition: Option[String],
      stepUpAcr: Option[String],
      maxAge: Option[Int],
  )

  /** @param resourceId       a stable id, so a run that failed before cleaning up cannot leave a
    *                         second resource behind under a fresh name.
    * @param resourceUri      the upstream origin. Every spec must claim a different one: auth
    *                         resolves a token's audience by looking a resource up by URI, so
    *                         two resources sharing one would be ambiguous.
    * @param awaitProxyReady  waits until the edge actually proxies to this resource before the
    *                         first test runs. `/service/configuration/sync` refreshes every
    *                         edge cache this fixture writes to, but it pulls from central,
    *                         whose own caches are brought up to date by a notification the
    *                         registering request does not wait for -- so a sync issued right
    *                         after a write can still carry the previous snapshot.
    */
  case class Config(
      resourceId: String,
      resourceUri: String,
      endpoints: List[Endpoint],
      scopes: Set[String],
      presetScope: Set[String],
      postLogoutRedirectUri: Option[String],
      cookiePath: Option[String],
      awaitProxyReady: Boolean,
      /** Register the client for RFC 7523 `private_key_jwt` instead of a secret, and hand the
        * private half to the edge as its `edgeSigningKey`. The fixture generates the pair and
        * exposes it as [[EdgeFixture.signer]]. */
      privateKeyJwt: Boolean,
      /** RFC 9101 §10.5. Needs `privateKeyJwt`: a request object is verified against the
        * client's registered keys, so there is nothing to sign one with otherwise. */
      requireSignedRequestObject: Boolean,
      /** RFC 9126 §6.2: the edge must push the authorization request to `/par` before
        * redirecting the browser. */
      requirePushedAuthorizationRequests: Boolean,
      /** Register the client for RFC 8705 §2.2 self-signed mutual TLS instead of a secret,
        * and hand the certificate -- private key included -- to the edge as its
        * `edgeClientCertificate`. Mutually exclusive with `privateKeyJwt`: a client
        * authenticates one way. The fixture generates the certificate and exposes it as
        * [[EdgeFixture.certificate]]. */
      mutualTls: Boolean,
      /** #420/#421: an app on a device rather than a web client -- registered `applicationType = native`,
        * PAR required and its tokens bound to the device's DPoP key, signing in through edge's `/native`
        * endpoints, which authenticate to auth with a certificate by subject. On its own the fixture
        * generates that certificate from auth's listener CA ([[EdgeFixture.certificate]]); with
        * [[issuedCertificate]] or [[enrolledCertificate]] central or the edge supplies it. No login preset. */
      nativeApp: Boolean,
      /** #440: central issues the certificate edge presents, from its own CA, rather than the
        * fixture supplying one -- `tls_client_auth` by the issued certificate's subject. Alone,
        * a web client edge authenticates through the TLS terminator; with `nativeApp`, the
        * native one it authenticates on auth's own listener. The fixture never sees the
        * certificate, so [[EdgeFixture.certificate]] is empty. Mutually exclusive with
        * `privateKeyJwt` and `mutualTls`. */
      issuedCertificate: Boolean,
      /** #463: the edge generates its own key and enrols for the certificate, central storing
        * neither -- the same registration by subject as [[issuedCertificate]], with the certificate
        * made by the edge instead of by central. Mutually exclusive with it. */
      enrolledCertificate: Boolean,
      /** Register the client `tls_client_auth` by the name of this edge group (`san_uri`
        * `urn:versola:edge-group:<id>`), with a certificate that carries the name, signed by the terminator's CA
        * and handed to the edge as `edgeClientCertificate` ([[EdgeFixture.certificate]]). It stands for the
        * certificate of an edge of that group: the client auth lets a refresh grant follow from one certificate of
        * the group to another (#1008). Mutually exclusive with every other credential above. */
      groupCertificate: Option[String],
  )

  def layer(config: Config): ZLayer[OAuthClient & CentralApi & EdgeApi, Throwable, EdgeFixture] =
    ZLayer.fromZIO(make(config))

  def make(config: Config): ZIO[OAuthClient & CentralApi & EdgeApi, Throwable, EdgeFixture] =
    for
      auth <- ZIO.service[OAuthClient]
      central <- ZIO.service[CentralApi]
      edge <- ZIO.service[EdgeApi]

      clientId <- CentralApi.id("edge-client")
      presetId <- CentralApi.id("edge-preset")
      roleId <- CentralApi.id("edge-role")
      login <- CentralApi.login("edge-user")
      password = s"Edge-${login.takeRight(8)}-1!"
      endpointIds <- ZIO.foreach(config.endpoints)(e => CentralApi.uuid.map(id => e.name -> id.toString))
      byName = endpointIds.toMap

      // A previous run that failed before its cleanup would otherwise leave a resource
      // holding this URI, and central resolves a token's audience by URI.
      _ <- central.delete("/configuration/resources", "resourceId" -> config.resourceId)

      credential <- credentialOf(config, clientId)

      // Central refuses to register an mtlsAuth client until the tenant names a header for it, and a spec's
      // bootstrap, unlike `Flows.layer`, never runs the shared setup that configures one. The vocabulary is
      // the exact one `Flows.layer` uses: this call overwrites every field, and a spec run after
      // `Flows.layer` has configured the tenant must not clear it out from under specs sharing this backend.
      _ <- ZIO.when(credential.needsCertificateHeader)(
        auth.upsertChallengeSettings(
          acrVocabulary = Map(
            Acr.OtpLevel -> List("otp"),
            Acr.PasswordLevel -> List("password"),
            Acr.PasskeyLevel -> List("passkey"),
          ),
          mtlsCertificateHeader = Some(OAuthClient.mtlsCertificateHeader),
          mtlsCertificateEncoding = Some("urlEncodedPem"),
        ) *> auth.syncConfiguration(),
      )

      registered <- auth.registerClient(
        clientId,
        "Edge Test Client",
        redirectUris = Set(if config.nativeApp then nativeRedirectUri else edge.completeUri),
        allowedScopes = config.scopes,
        authFlow = Some(Flows.loginPasswordAuthFlow),
        authMethod = credential.authMethod,
        mtlsAuth = credential.mtlsAuth,
        certificateBoundAccessTokens = config.mutualTls || credential.needsCertificateHeader,
        jwks = credential.signer.map(_.jwks).orElse(credential.certificate.filter(_ => config.mutualTls).map(_.jwks)),
        requireSignedRequestObject = config.requireSignedRequestObject,
        requirePushedAuthorizationRequests = config.requirePushedAuthorizationRequests || config.nativeApp,
        edgeSigningKey = credential.signer.map(_.privateJwk),
        edgeClientCertificate = credential.certificate.map(_.edgeClientCertificate),
        dpopBoundAccessTokens = config.nativeApp,
        issueEdgeClientCertificate = config.issuedCertificate,
        enrollEdgeClientCertificate = config.enrolledCertificate,
        applicationType = Option.when(config.nativeApp)("native"),
      ).success

      userId <- auth.registerUser(login = Some(login))
      _ <- auth.flushUserOutbox()
      _ <- auth.setUserPassword(userId, password)

      _ <- central.post(
        "/configuration/resources",
        Fixtures.resource(
          resourceId = config.resourceId,
          resource = config.resourceUri,
          audience = Set(clientId),
          endpoints = config.endpoints.map(e =>
            Fixtures.endpoint(
              id = byName(e.name),
              method = e.method,
              path = e.path,
              fetchUserInfo = e.fetchUserInfo,
              allow = e.allow,
              inject = e.inject,
              stepUpCondition = e.stepUpCondition,
              stepUpAcr = e.stepUpAcr,
              maxAge = e.maxAge,
            ),
          ),
        ),
      ).flatMap(expect("register the proxied resource"))

      // One permission covering every endpoint the fixture's user is meant to reach. Edge denies by default,
      // so the endpoints left out of this set are unreachable without any further configuration.
      permission <- CentralApi.permission("edge")
      _ <- central.post(
        "/configuration/permissions",
        Fixtures.permission(
          permission,
          endpointIds = config.endpoints.filter(_.permitted).map(e => byName(e.name)).toSet,
        ),
      ).flatMap(expect("register the endpoint permission"))

      _ <- central.post("/configuration/roles", Fixtures.role(roleId, permissions = Set(permission)))
        .flatMap(expect("register the role"))

      _ <- auth.assignUserRoles(userId, Set(roleId))
      _ <- auth.flushUserOutbox()

      // A native app starts its sign-in through `/native/start`, not through a preset.
      _ <- ZIO.unless(config.nativeApp):
        central.post(
          "/configuration/auth-request-presets",
          Fixtures.presets(
            clientId,
            Fixtures.preset(
              presetId,
              redirectUri = edge.completeUri,
              postLoginRedirectUri = postLoginRedirectUri,
              postLogoutRedirectUri = config.postLogoutRedirectUri,
              scope = config.presetScope,
              cookiePath = config.cookiePath,
            ),
          ),
        ).flatMap(expect("register the login preset"))

      _ <- auth.syncConfiguration()
      _ <- edge.syncConfiguration

      _ <- ZIO.when(config.awaitProxyReady)(awaitProxy(auth, edge, presetId, login, password, config))
    yield EdgeFixture(
      clientId = clientId,
      clientSecret = registered.secret,
      presetId = presetId,
      postLoginRedirectUri = postLoginRedirectUri,
      userId = userId,
      login = login,
      password = password,
      roleId = roleId,
      permission = permission,
      resourceId = config.resourceId,
      resourceUri = config.resourceUri,
      endpoints = byName,
      signer = credential.signer,
      certificate = credential.certificate,
    )

  /** What the client authenticates with, generated for the mode the config names. */
  private case class Credential(
      signer: Option[AssertionSigner],
      certificate: Option[EdgeCertificate],
      authMethod: String,
      mtlsAuth: Option[Json],
      needsCertificateHeader: Boolean,
  )

  private def credentialOf(config: Config, clientId: String): Task[Credential] =
    val centralSupplied = config.issuedCertificate || config.enrolledCertificate
    for
      signer <- ZIO.when(config.privateKeyJwt)(AssertionSigner.make)
      selfSigned <- ZIO.when(config.mutualTls)(EdgeCertificate.make())
      group <- ZIO.foreach(config.groupCertificate)(id => EdgeCertificate.make(uris = List(groupName(id))))
      native <- ZIO.when(config.nativeApp && !centralSupplied)(EdgeCertificate.forAuthListener(nativeCommonName(clientId)))
    yield Credential(
      signer = signer,
      certificate = selfSigned.orElse(group).orElse(native),
      authMethod =
        if config.privateKeyJwt then "private_key_jwt"
        // Publishing keys is registering the method that reads them: central refuses a client_secret client
        // that carries a jwks nothing would ever verify against.
        else if config.mutualTls then "self_signed_tls_client_auth"
        else if config.nativeApp || centralSupplied || config.groupCertificate.isDefined then "tls_client_auth"
        else "client_secret",
      mtlsAuth =
        if config.nativeApp && !centralSupplied then Some(Fixtures.mutualTlsAuth("subject_dn", s"CN=${nativeCommonName(clientId)}"))
        else if config.mutualTls then Some(Fixtures.selfSignedTlsClientAuth)
        else config.groupCertificate.map(id => Fixtures.mutualTlsAuth("san_uri", groupName(id))),
      needsCertificateHeader =
        config.mutualTls || config.groupCertificate.isDefined || (centralSupplied && !config.nativeApp),
    )

  /** The subject of the certificate a native client's edge presents, which its `mtlsAuth` names. */
  private def nativeCommonName(clientId: String): String = s"e2e-native-${clientId.takeRight(12)}"

  /** The name central puts in the certificate of every edge of a group (`EdgeIdentityNames.groupUri`). */
  def groupName(groupId: String): String = s"urn:versola:edge-group:$groupId"

  /** Where a completed edge login sends the browser. Any absolute URI the client is allowed to
    * be redirected to works; this one is the app origin the rest of the e2e setup uses.
    */
  val postLoginRedirectUri = "http://localhost:3000"

  /** The App Link a native app's sign-in returns to. Never served: the test reads the redirect. */
  val nativeRedirectUri = "https://app.e2e.versola.test/callback"

  /** Blocks until the edge's resource and permission caches carry this fixture.
    *
    * Convergence is observed through the proxy itself rather than through a cache endpoint,
    * because the proxy is what the tests assert on: a 404 means the resource is not there yet,
    * a 403 means the permission is not, and anything else means both arrived.
    *
    * Each attempt re-issues the edge sync rather than only re-probing: what it is waiting out
    * is central's own notification-driven cache update, so a probe that fails means the last
    * pull was too early and the next one has to be a fresh pull, not a re-read of the same
    * cached answer.
    *
    * The login is inside the attempt for the same reason: the preset is read from the very
    * caches that may still be stale, so an early pull makes `/login` fail rather than the
    * probe. A failed attempt counts as not settled yet and is retried; its error is kept so
    * that a window that expires still names what went wrong last.
    */
  private def awaitProxy(
      auth: OAuthClient,
      edge: EdgeApi,
      presetId: String,
      login: String,
      password: String,
      config: Config,
  ): Task[Unit] =
    for
      // A templated path would have to be filled in to route, so probe a literal one.
      probe <- ZIO.fromOption(config.endpoints.find(endpoint => endpoint.permitted && !endpoint.path.contains("{")))
        .orElseFail(IllegalArgumentException("awaitProxyReady needs a permitted endpoint with a literal path to probe"))
      lastError <- Ref.make(Option.empty[Throwable])
      probeOnce = edge.browserLogin(auth, presetId, login, password)
        .flatMap(session =>
          edge.proxy(Method.fromString(probe.method), config.resourceId, probe.path, session.auth),
        )
        .map(result => result.status != Status.NotFound && result.status != Status.Forbidden)
      settled <- (edge.syncConfiguration *> probeOnce)
        .catchAll(error => lastError.set(Some(error)).as(false))
        .repeat(Schedule.spaced(1.second) *> Schedule.recurUntilEquals(true))
        .timeout(90.seconds)
        .withClock(Clock.ClockLive)
      error <- lastError.get
      _ <- ZIO.unless(settled.contains(true))(
        ZIO.fail(
          RuntimeException(
            s"edge never picked up resource '${config.resourceId}': its configuration caches still " +
              "answer 404/403 for a permitted endpoint, or do not carry the login preset yet",
            error.orNull,
          ),
        ),
      )
    yield ()

  private def expect(what: String)(result: ApiResult): Task[Unit] =
    ZIO.unless(result.status.isSuccess)(
      ZIO.fail(RuntimeException(s"Failed to $what: status=${result.status} body=${result.body}")),
    ).unit

/** Base class for the edge specs: the edge's own web login, its logout endpoints and its
  * resource proxy. Each spec declares the resource it proxies, which is registered once for
  * the whole suite.
  */
abstract class EdgeSpec(config: EdgeFixture.Config)
  extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & EdgeFixture]:

  override val bootstrap: ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & EdgeFixture] =
    val clients = (E2EConfig.live ++ Client.default) >>> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)
    clients >+> EdgeFixture.layer(config)

  val edge: URIO[EdgeApi, EdgeApi] = ZIO.service[EdgeApi]
  val auth: URIO[OAuthClient, OAuthClient] = ZIO.service[OAuthClient]
  val central: URIO[CentralApi, CentralApi] = ZIO.service[CentralApi]
  val fixture: URIO[EdgeFixture, EdgeFixture] = ZIO.service[EdgeFixture]

  /** A fresh browser session for the fixture's user. */
  val signIn: ZIO[EdgeApi & OAuthClient & EdgeFixture, Throwable, EdgeSession] =
    for
      edgeApi <- edge
      authApi <- auth
      f <- fixture
      session <- edgeApi.browserLogin(authApi, f.presetId, f.login, f.password)
    yield session
