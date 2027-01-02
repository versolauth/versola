package versola.e2e.flows.cells

import versola.e2e.support.{*, given}
import zio.*
import zio.http.{Body, Client, ClientSSLConfig, Header, MediaType, Request, Response, Status, URL}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.net.URLEncoder
import java.util.{Base64, UUID}

/** Mutual TLS of the issuer's clients where the deployment has two cells (versolauth/versola#547): edge ends the TLS of a client that
  * authenticates with a certificate (RFC 8705) on its own mutual-TLS listener and relays the certificate to the user's cell in `Client-Cert`
  * (RFC 9440), over the cell's mutual-TLS listener under `/relayed`.
  *
  * The unit specs prove each rule against stubs. What only this level shows is that they meet: what central holds about an edge and about a tenant's
  * own terminator travels from central's API to both cells, a certificate off a real handshake with edge is the one the cell binds a token to, and a cell
  * reached around edge believes the field from nobody but an edge.
  *
  * Every call that is the point of a case is made to edge's listener ([[E2EConfig.edgeMutualTlsUrl]]) unless the case is about what a cell answers
  * a caller that is not edge. A code is obtained at the cell itself: no certificate takes part in the browser's leg.
  *
  * A cell limits failed client authentications of one address (a burst of 10, 20 a minute by default), and every client here has the same one, so
  * the cases make each refused call once, and the polls that wait for a refusal stop at the first.
  */
object CellClientCertificateRelaySpec
  extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & CellClientCertificateRelaySpec.Relay & E2EConfig & Client & CellStand]:

  // In non-prod the OTP is always the first N digits of "1234567890"; default length is 6.
  private val fixedOtp = "123456"

  private val RedirectUri = "http://localhost:3000"

  /** The edge `gen-env.scala` stages, the one the spec's calls go to. */
  private val StagedEdge = "edge-default"

  private val EdgeRelayPath = "/configuration/edges/client-certificate-relay"
  private val EdgeBoundPath = "/configuration/edges/certificates-not-before"

  /** RFC 9440 §2.2. */
  private val ClientCert = "Client-Cert"

  /** The ports of the edge one case starts for itself. */
  private val NarrowEdgePorts = Map("PORT" -> "9151", "DPORT" -> "9152", "MPORT" -> "9153")

  /** What the cases share: a tenant of its own that takes relayed certificates (the suite's tenant names a header of its terminator, which excludes
    * that) and one client of it.
    *
    * @param clientId `tls_client_auth` by the subject of `certificate`, its tokens bound to the certificate they are issued over
    * @param other a certificate of the same CA, which every listener trusts, that is no client's
    */
  final case class Relay(
      tenantId: String,
      clientId: String,
      certificate: EdgeCertificate,
      other: EdgeCertificate,
  )

  private def accepted(what: String, result: ApiResult): Task[Unit] =
    ZIO.fail(RuntimeException(s"$what refused: ${result.status} ${result.body}")).unless(result.status.isSuccess).unit

  private def permit(central: CentralApi, edgeId: String, relays: Boolean): Task[Unit] =
    central
      .put(EdgeRelayPath, Json.Obj("relaysClientCertificates" -> Json.Bool(relays)), "edgeId" -> edgeId)
      .flatMap(accepted(s"the relay permission ($relays) of edge $edgeId", _))

  /** `decision` is the one field of the body: `notBefore`, `fromLatestCertificate` or `remove`. */
  private def certificatesBound(central: CentralApi, edgeId: String, decision: (String, Json)): Task[Unit] =
    central
      .put(EdgeBoundPath, Json.Obj(decision), "edgeId" -> edgeId)
      .flatMap(accepted(s"the bound of the certificates of edge $edgeId (${decision._1})", _))

  /** Names, or with `None` clears, the header the tenant's own TLS terminator forwards a client certificate in (RFC 8705 §6.5). */
  private def ownTerminator(central: CentralApi, tenantId: String, header: Option[String]): Task[Unit] =
    for
      current <- central.get("/configuration/challenges/challenge-settings", "tenantId" -> tenantId).flatMap(_.obj)
      settings <- ZIO.fromOption(current.obj("settings")).orElseFail(RuntimeException(s"tenant '$tenantId' has no challenge settings: $current"))
      written <- central.put(
        "/configuration/challenges/challenge-settings",
        Json.Obj(
          settings.fields.filterNot(field => Set("mtlsCertificateHeader", "mtlsCertificateEncoding").contains(field._1)) :+
            ("mtlsCertificateHeader" -> header.fold[Json](Json.Null)(Json.Str(_))) :+
            ("mtlsCertificateEncoding" -> header.fold[Json](Json.Null)(_ => Json.Str("urlEncodedPem"))),
        ),
      )
      _ <- accepted(s"the certificate header ($header) of tenant $tenantId", written)
    yield ()

  /** The tenant and the client, taken back when the scope closes. Nothing is decided about the staged edge: an edge of the operator relays unless
    * its permission is withdrawn, and a case that withdraws it is put back to relaying here if it was cut short. */
  private val relay: ZLayer[OAuthClient & CentralApi, Throwable, Relay] =
    ZLayer.scoped:
      for
        auth <- ZIO.service[OAuthClient]
        central <- ZIO.service[CentralApi]
        tenantId <- CentralApi.id("e2e-relay")
        clientId <- CentralApi.id("e2e-relay-client")
        // served by the group of the staged edge, as the tenant `default` is
        tenants <- central.get("/configuration/tenants").flatMap(_.items("tenants"))
        group <- ZIO.fromOption(tenants.find(_.str("id").contains(Fixtures.defaultTenant)).flatMap(_.str("edgeGroupId")))
          .orElseFail(RuntimeException("the tenant 'default' is served by no edge group"))
        // Added first, so run last: once all of this is taken back the cells are told, and the next spec finds them as this one did.
        _ <- ZIO.addFinalizer(auth.syncConfiguration().ignore)
        _ <- ZIO.acquireRelease(
          central
            .post("/configuration/tenants", Fixtures.tenant(id = tenantId, edgeGroupId = Some(group), securityProfile = Some("standard")))
            .flatMap(accepted(s"tenant $tenantId", _)),
        )(_ => central.delete("/configuration/tenants", "tenantId" -> tenantId).ignore)
        _ <- SecurityProfiles.awaitProfile(central, tenantId, "standard")
        _ <- ZIO.addFinalizer(
          central.get(EdgeRelayPath).flatMap(_.items("edges"))
            .map(_.find(_.str("edgeId").contains(StagedEdge)).flatMap(_.bool("relaysClientCertificates")).contains(true))
            .flatMap(relays => permit(central, StagedEdge, relays = true).unless(relays))
            .catchAll(error => ZIO.logWarning(s"the relay permission of $StagedEdge was not put back: $error")),
        )
        certificate <- EdgeCertificate.forAuthListener(clientId)
        other <- EdgeCertificate.forAuthListener(s"$clientId-other")
        // central takes a client that authenticates by certificate because a group of the operator's edges serves the tenant
        _ <- auth.registerClient(
          clientId,
          "Relayed client certificate",
          redirectUris = Set(RedirectUri),
          tenantId = tenantId,
          allowedScopes = Set("openid", "offline_access"),
          authFlow = Some(Flows.loginPasswordAuthFlow),
          authMethod = "tls_client_auth",
          mtlsAuth = Some(Fixtures.mutualTlsAuth("subject_dn", s"CN=$clientId")),
          certificateBoundAccessTokens = true,
        ).success
      yield Relay(
        tenantId = tenantId,
        clientId = clientId,
        certificate = certificate,
        other = other,
      )

  // The client first and the stand after it, as in `CellNativeSpec`: the second cell reads the configuration when it starts, and the client has
  // to be in it.
  override val bootstrap: ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & Relay & E2EConfig & Client & CellStand] =
    val base = E2EConfig.live ++ Client.default
    val clients = base >>> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)
    base ++ ((base ++ (clients >+> relay)) >+> CellStand.layer)

  override val aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] =
    Chunk(TestAspect.withLiveClock, TestAspect.sequential, TestAspect.timeout(10.minutes))

  // ── Calls ───────────────────────────────────────────────────────────────

  private def form(fields: (String, String)*): Body =
    Body.fromString(fields.map((name, value) => s"${URLEncoder.encode(name, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}").mkString("&"))

  private def tokenRequest(url: String, headers: List[(String, String)], fields: (String, String)*): Request =
    headers.foldLeft(
      Request.post(url, form(fields*)).addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`)),
    )((request, header) => request.addHeader(Header.Custom(header._1, header._2)))

  /** One request on a connection of its own, `ssl` deciding what is presented in the handshake. */
  private def over(ssl: ClientSSLConfig, request: Request): Task[Response] =
    ZIO.scoped:
      for
        client <- Client.default.build.map(_.get[Client])
        response <- client.ssl(ssl).batched(request)
        // Read inside the scope: the body belongs to the connection, which closes with it.
        body <- response.body.asString
      yield response.copy(body = Body.fromString(body))

  /** The same at edge's mutual-TLS listener, presenting `certificate`. */
  private def atEdge(certificate: EdgeCertificate, request: E2EConfig => Request): RIO[E2EConfig, Response] =
    for
      config <- ZIO.service[E2EConfig]
      ssl <- certificate.clientSsl(config.edgeMutualTlsTrustedCertificates)
      response <- over(ssl, request(config))
    yield response

  /** The same at the mutual-TLS listener of `cell`, around edge. */
  private def atCell(cell: CellStand.Cell, certificate: EdgeCertificate, request: Request): RIO[E2EConfig, Response] =
    for
      config <- ZIO.service[E2EConfig]
      ssl <- certificate.clientSsl(config.authMutualTlsTrustedCertificates)
      response <- over(ssl, request)
    yield response

  /** `client_credentials`: a token with no user, for the cases about who the client is. Edge places it in the cell that takes users, cell 1. */
  private def clientToken(certificate: EdgeCertificate, headers: (String, String)*): RIO[E2EConfig & Relay, Response] =
    ZIO.serviceWithZIO[Relay]: relay =>
      atEdge(
        certificate,
        config =>
          tokenRequest(s"${config.edgeMutualTlsUrl}/token", headers.toList, "grant_type" -> "client_credentials", "client_id" -> relay.clientId),
      )

  /** A form posted to one of the issuer's endpoints at edge. The client names itself in the form and proves it by `certificate` alone. */
  private def posted(certificate: EdgeCertificate, path: String, fields: (String, String)*): RIO[E2EConfig & Relay, Response] =
    ZIO.serviceWithZIO[Relay]: relay =>
      atEdge(certificate, config => tokenRequest(s"${config.edgeMutualTlsUrl}$path", Nil, (fields :+ ("client_id" -> relay.clientId))*))

  private def refresh(certificate: EdgeCertificate, refreshToken: String): RIO[E2EConfig & Relay, Response] =
    ZIO.serviceWithZIO[Relay]: relay =>
      atEdge(
        certificate,
        config =>
          tokenRequest(
            s"${config.edgeMutualTlsUrl}/token",
            Nil,
            "grant_type" -> "refresh_token",
            "refresh_token" -> refreshToken,
            "client_id" -> relay.clientId,
          ),
      )

  private def userinfoRequest(base: String, accessToken: String): Request =
    Request.get(s"$base/userinfo").addHeader(Header.Authorization.Bearer(accessToken))

  private def userinfo(certificate: EdgeCertificate, accessToken: String): RIO[E2EConfig, Response] =
    atEdge(certificate, config => userinfoRequest(config.edgeMutualTlsUrl, accessToken))

  /** `call` until `done`, with every cell told to read its configuration before each try. What is awaited is a decision made in central (a permission,
    * a tenant's header, a new edge) reaching the cells: central answers them from caches a notification refreshes after the write. Bounded; the last answer is
    * returned for the caller to assert on. */
  private def eventually[R](call: RIO[R, Response])(done: Response => Boolean): RIO[R & OAuthClient, Response] =
    ZIO.serviceWithZIO[OAuthClient]: auth =>
      (auth.syncConfiguration() *> call)
        .repeat(Schedule.recurUntil[Response](done) && Schedule.spaced(1.second) && Schedule.recurs(30))
        .map(_._1)

  /** Waits until the client is served through edge again, after a decision was put back: the cases that follow need it. */
  private val servedAgain: RIO[OAuthClient & E2EConfig & Relay, Unit] =
    for
      relay <- ZIO.service[Relay]
      response <- eventually(clientToken(relay.certificate))(_.status == Status.Ok)
      body <- response.body.asString
      _ <- ZIO.fail(RuntimeException(s"the client is not served through edge again: ${response.status} $body")).unless(response.status == Status.Ok)
    yield ()

  // ── What an answer says ─────────────────────────────────────────────────

  private def segment(jwt: String, index: Int): Task[Json.Obj] =
    for
      text <- ZIO.attempt(String(Base64.getUrlDecoder.decode(jwt.split('.')(index)), "UTF-8"))
      json <- ZIO.fromEither(text.fromJson[Json.Obj]).mapError(RuntimeException(_))
    yield json

  private def cellOf(accessToken: String): Task[Option[String]] = segment(accessToken, 0).map(_.str("cell"))

  private def thumbprintOf(accessToken: String): Task[Option[String]] =
    segment(accessToken, 1).map(_.obj("cnf").flatMap(_.str("x5t#S256")))

  private def issued(response: Response): Task[TokenResult.Success] = TokenResult.parse(response).success

  private def refreshTokenOf(tokens: TokenResult.Success): Task[String] =
    ZIO.fromOption(tokens.refreshToken).orElseFail(RuntimeException("no refresh token was issued"))

  private def errorOf(response: Response): Task[Option[String]] =
    response.body.asString.map(_.fromJson[Json.Obj].toOption.flatMap(_.str("error")))

  private def subjectOf(response: Response): Task[Option[String]] =
    response.body.asString.map(_.fromJson[Json.Obj].toOption.flatMap(_.str("sub")))

  /** `401 {"error":"invalid_client"}` (RFC 6749 §5.2): the client could not be authenticated. */
  private def refusedClient(response: Response, what: String): Task[TestResult] =
    errorOf(response).map: error =>
      assertTrue(response.status == Status.Unauthorized, error.contains("invalid_client")).label(s"$what: ${response.status} $error")

  /** `401` with `invalid_token` in the challenge (RFC 6750 §3): the token is not accepted from this caller. */
  private def refusedToken(response: Response, what: String): TestResult =
    val challenge = response.rawHeader(Header.WWWAuthenticate)
    assertTrue(response.status == Status.Unauthorized, challenge.exists(_.contains("invalid_token")))
      .label(s"$what: ${response.status} $challenge")

  /** Edge's own answer when no cell took the request, for a reason that is not the client's. */
  private def askedToComeBack(response: Response, what: String): Task[TestResult] =
    response.body.asString.map: body =>
      assertTrue(
        response.status == Status.ServiceUnavailable,
        body.fromJson[Json.Obj].toOption.flatMap(_.str("error")).contains("temporarily_unavailable"),
        response.rawHeader("Retry-After").exists(_.nonEmpty),
        !body.contains("relay_refused"),
        !body.contains("invalid_client"),
      ).label(s"$what: ${response.status} $body, Retry-After ${response.rawHeader("Retry-After")}")

  // ── Users ───────────────────────────────────────────────────────────────

  private final case class LoginUser(userId: UUID, login: String, password: String)

  /** The code a sign-in with the login and password at `cell` ends in, with the verifier it is exchanged with. */
  private def codeAt(cell: CellStand.Cell, clientId: String, scope: String, user: LoginUser): Task[(String, String)] =
    for
      authorize <- cell.auth.authorize(scope = scope, clientId = Some(clientId), redirectUri = Some(RedirectUri)).assertChallengeRedirect
      cookie <- ZIO.fromOption(authorize.conversationCookie).orElseFail(RuntimeException("no conversation was begun"))
      card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      code <- cell.auth.submitLoginPassword(cookie, user.login, user.password, card.csrf).flatMap(_.assertRedirect)
    yield (code, authorize.verifier)

  /** A user of `cell` with a login and a password: registered there by email, then given both through central, which sets them in the cell that holds
    * the user (as `CellStandSpec` and `CellNativeSpec` make theirs). */
  private def userOf(cell: CellStand.Cell): RIO[OAuthClient & CentralApi & CellStand, LoginUser] =
    for
      s <- ZIO.service[CellStand]
      auth <- ZIO.service[OAuthClient]
      central <- ZIO.service[CentralApi]
      setup <- s.nextRegistrationAt(cell)
      email <- ZIO.fromOption(setup.email).orElseFail(RuntimeException("the registration setup has no address"))
      // An address nobody holds is registered in the cell central names for it: `cell` is the one that takes users while this user registers.
      tokens <- s.takesUsers(cell):
        for
          authorize <- cell.auth.authorize(clientId = Some(setup.clientId), redirectUri = Some(setup.redirectUri)).assertChallengeRedirect
          cookie <- ZIO.fromOption(authorize.conversationCookie).orElseFail(RuntimeException("no conversation was begun"))
          card <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
          _ <- cell.auth.submitEmail(cookie, email, card.csrf)
          otp <- cell.auth.getChallenge(cookie).assertStep(ConversationStep.Otp)
          code <- cell.auth.submitOtp(cookie, fixedOtp, otp.csrf).flatMap(_.assertRedirect)
          tokens <- cell.auth.token(
            code,
            authorize.verifier,
            clientId = Some(setup.clientId),
            clientSecret = Some(setup.clientSecret),
            redirectUri = Some(setup.redirectUri),
          ).success
        yield tokens
      subject <- segment(tokens.accessToken, 1).map(_.str("sub"))
      userId <- ZIO.fromOption(subject).mapBoth(_ => RuntimeException("the token has no sub"), UUID.fromString)
      login <- CentralApi.login("cellrelay")
      user = LoginUser(userId = userId, login = login, password = "Cell-Relay-Pass-1!")
      patched <- central.patch("/users", Json.Obj("id" -> Json.Str(userId.toString), "login" -> Json.Str(login)))
      _ <- accepted(s"the login of user $userId", patched)
      _ <- auth.flushUserOutbox()
      _ <- auth.setUserPassword(userId, user.password)
      // The login travels by central's outbox. Awaited: the cell knows it, seen at a client of the suite's tenant, which has no limit on attempts.
      _ <- codeAt(cell, s.loginClient.clientId, "openid", user).retry(Schedule.spaced(200.millis) && Schedule.recurs(50))
    yield user

  /** The tokens of a sign-in of `user` at `cell`, the code exchanged at edge's mutual-TLS listener with the client's certificate. */
  private def signedIn(cell: CellStand.Cell, user: LoginUser): RIO[E2EConfig & Relay, TokenResult.Success] =
    for
      relay <- ZIO.service[Relay]
      (code, verifier) <- codeAt(cell, relay.clientId, "openid offline_access", user)
      response <- atEdge(
        relay.certificate,
        config =>
          tokenRequest(
            s"${config.edgeMutualTlsUrl}/token",
            Nil,
            "grant_type" -> "authorization_code",
            "code" -> code,
            "code_verifier" -> verifier,
            "redirect_uri" -> RedirectUri,
            "client_id" -> relay.clientId,
          ),
      )
      tokens <- issued(response)
    yield tokens

  /** Asks central to move the user to `cell`. Awaited, with a bound: central names that cell for the user and the move is done. */
  private def moved(userId: UUID, cell: CellStand.Cell): RIO[CentralApi, Unit] =
    for
      central <- ZIO.service[CentralApi]
      started <- central.post("/users/move", Json.Obj("userId" -> Json.Str(userId.toString), "cell" -> Json.Str(cell.id)))
      _ <- ZIO.fail(RuntimeException(s"central did not start the move: ${started.status} ${started.body}")).unless(started.status == Status.Accepted)
      finished = (user: Json.Obj) => user.str("cell").contains(cell.id) && user.obj("move").flatMap(_.str("phase")).contains("done")
      record <- central.get("/users", "id" -> userId.toString).flatMap(_.items("users")).map(_.headOption)
        .repeat(Schedule.recurUntil[Option[Json.Obj]](_.exists(finished)) && Schedule.spaced(500.millis) && Schedule.recurs(120))
        .map(_._1)
      _ <- ZIO.fail(RuntimeException(s"the move did not finish within a minute: ${record.map(_.toJson)}")).unless(record.exists(finished))
    yield ()

  /** An edge registered for the scope in the group that serves the tenant, with nothing decided about it, and the certificate it would hold: issued by
    * the CA that issues edges' certificates and naming it. No process runs as it: the spec presents the certificate to a cell itself. */
  private val registeredEdge: RIO[Scope & OAuthClient & CentralApi, (String, EdgeCertificate)] =
    for
      auth <- ZIO.service[OAuthClient]
      central <- ZIO.service[CentralApi]
      edgeId <- CentralApi.id("e2e-relay-edge")
      _ <- ZIO.acquireRelease(
        central.post("/configuration/edges", Json.Obj("id" -> Json.Str(edgeId))).flatMap(accepted(s"edge $edgeId", _)),
      )(_ => (central.delete("/configuration/edges", "edgeId" -> edgeId) *> auth.syncConfiguration()).ignore)
      certificate <- EdgeCertificate.forCentralListener(Some(edgeId))
    yield (edgeId, certificate)

  /** The samples of `edge_issuer_endpoint_total` for an outcome of `/token` at the edge whose diagnostics listener is `url`. */
  private def tokenOutcomes(url: String, outcome: String): RIO[Client, Boolean] =
    for
      client <- ZIO.service[Client]
      response <- client.batched(Request.get(s"$url/metrics"))
      body <- response.body.asString
    yield body.linesIterator.exists(line =>
      line.startsWith("edge_issuer_endpoint_total{") && line.contains("""endpoint="token"""") && line.contains(s"""outcome="$outcome""""),
    )

  override def spec = suite("Client certificates relayed by edge, two cells")(
    test(
      "a user of cell 2: the code and the refresh token are exchanged at edge with the certificate, and the token is bound to it and serves userinfo",
    ) {
      for
        s <- ZIO.service[CellStand]
        relay <- ZIO.service[Relay]
        user <- userOf(s.second)
        tokens <- signedIn(s.second, user)
        cell <- cellOf(tokens.accessToken)
        bound <- thumbprintOf(tokens.accessToken)
        refreshToken <- refreshTokenOf(tokens)
        refreshed <- refresh(relay.certificate, refreshToken).flatMap(issued)
        refreshedCell <- cellOf(refreshed.accessToken)
        refreshedBound <- thumbprintOf(refreshed.accessToken)
        info <- userinfo(relay.certificate, refreshed.accessToken)
        subject <- subjectOf(info)
      yield assertTrue(cell.contains(s.second.id), refreshedCell.contains(s.second.id))
        .label(s"both tokens are cell 2's: $cell $refreshedCell") &&
        assertTrue(bound.contains(relay.certificate.thumbprint), refreshedBound.contains(relay.certificate.thumbprint))
          .label("both are bound to the certificate of the client's own TLS session with edge, not to edge's") &&
        assertTrue(info.status == Status.Ok, subject.contains(user.userId.toString)).label(s"userinfo is the user's: ${info.status} $subject")
    },
    test("a pushed request, an introspection and a revocation at edge authenticate the client by the certificate relayed, and refuse another") {
      for
        auth <- ZIO.service[OAuthClient]
        relay <- ZIO.service[Relay]
        // introspection answers a caller the token is for: a resource whose audience is the client
        resource = s"https://${relay.clientId}.example.test"
        _ <- auth.registerResource(s"res-${relay.clientId}", resource, audience = Set(relay.clientId), tenantId = relay.tenantId)
        (_, challenge) = PkceHelper.generate()
        push = (certificate: EdgeCertificate) =>
          posted(
            certificate,
            "/par",
            "redirect_uri" -> RedirectUri,
            "response_type" -> "code",
            "scope" -> "openid",
            "state" -> "relayed",
            "code_challenge" -> challenge,
            "code_challenge_method" -> "S256",
          )
        pushed <- push(relay.certificate)
        requestUri <- pushed.body.asString.map(_.fromJson[Json.Obj].toOption.flatMap(_.str("request_uri")))
        pushRefused <- push(relay.other).flatMap(refusedClient(_, "a pushed request over another certificate"))
        // Awaited: the cells know the resource.
        token <- eventually(
          posted(relay.certificate, "/token", "grant_type" -> "client_credentials", "resource" -> resource),
        )(_.status == Status.Ok).flatMap(issued)
        introspected <- posted(relay.certificate, "/introspect", "token" -> token.accessToken)
        introspection <- introspected.body.asString.map(_.fromJson[Json.Obj].toOption)
        introspectRefused <- posted(relay.other, "/introspect", "token" -> token.accessToken)
          .flatMap(refusedClient(_, "an introspection over another certificate"))
        revokeRefused <- posted(relay.other, "/revoke", "token" -> token.accessToken)
          .flatMap(refusedClient(_, "a revocation over another certificate"))
        stillActive <- posted(relay.certificate, "/introspect", "token" -> token.accessToken)
          .flatMap(_.body.asString.map(_.fromJson[Json.Obj].toOption.flatMap(_.bool("active"))))
        revoked <- posted(relay.certificate, "/revoke", "token" -> token.accessToken)
        after <- posted(relay.certificate, "/introspect", "token" -> token.accessToken)
          .flatMap(_.body.asString.map(_.fromJson[Json.Obj].toOption.flatMap(_.bool("active"))))
      yield assertTrue(pushed.status == Status.Created, requestUri.exists(_.startsWith("urn:ietf:params:oauth:request_uri:")))
        .label(s"RFC 9126 §2.1: the push is the client's: ${pushed.status} $requestUri") && pushRefused &&
        assertTrue(
          introspected.status == Status.Ok,
          introspection.flatMap(_.bool("active")).contains(true),
          introspection.flatMap(_.obj("cnf")).flatMap(_.str("x5t#S256")).contains(relay.certificate.thumbprint),
        ).label(
          s"RFC 8705 §3.2: the introspection names the certificate the token is bound to: ${introspected.status} ${introspection.map(_.toJson)}",
        ) &&
        introspectRefused && revokeRefused &&
        assertTrue(stillActive.contains(true)).label("a revocation that was refused revoked nothing") &&
        assertTrue(
          revoked.status == Status.Ok,
          after.contains(false),
        ).label(s"RFC 7009 §2.2: revoked by the client itself: ${revoked.status}, active $after")
    },
    test("a user moved to the other cell while the tokens are live: refresh and userinfo at edge follow the user with the same certificate") {
      for
        s <- ZIO.service[CellStand]
        relay <- ZIO.service[Relay]
        user <- userOf(s.first)
        tokens <- signedIn(s.first, user)
        before <- cellOf(tokens.accessToken)
        refreshToken <- refreshTokenOf(tokens)
        _ <- moved(user.userId, s.second)
        // The control: the cell the token names answers `moved`, so an answer through edge is one edge followed.
        left <- atCell(s.first, relay.certificate, userinfoRequest(s.first.mutualTlsUrl, tokens.accessToken))
        info <- userinfo(relay.certificate, tokens.accessToken)
        subject <- subjectOf(info)
        answer <- refresh(relay.certificate, refreshToken)
        refreshed <- issued(answer)
        after <- cellOf(refreshed.accessToken)
        bound <- thumbprintOf(refreshed.accessToken)
        again <- userinfo(relay.certificate, refreshed.accessToken)
      yield assertTrue(before.contains(s.first.id), left.status == Status.MisdirectedRequest)
        .label(s"the token is of cell 1, which says the user left: $before ${left.status}") &&
        assertTrue(info.status == Status.Ok, subject.contains(user.userId.toString))
          .label(s"userinfo with the token of the cell the user left: ${info.status} $subject") &&
        assertTrue(answer.status == Status.Ok, after.contains(s.second.id), bound.contains(relay.certificate.thumbprint))
          .label(s"the refresh is answered by cell 2, for the same certificate: ${answer.status} $after") &&
        assertTrue(again.status == Status.Ok).label(s"userinfo with the new token: ${again.status}")
    },
    test(
      "a certificate every listener trusts that is not the client's: invalid_client at token, invalid_token at userinfo for a token bound to another",
    ) {
      for
        s <- ZIO.service[CellStand]
        relay <- ZIO.service[Relay]
        user <- userOf(s.second)
        tokens <- signedIn(s.second, user)
        refreshToken <- refreshTokenOf(tokens)
        token <- refresh(relay.other, refreshToken).flatMap(refusedClient(_, "another certificate at token"))
        info <- userinfo(relay.other, tokens.accessToken).map(refusedToken(_, "a token bound to another certificate at userinfo"))
        // The controls: nothing but the certificate was wrong, and the refused calls used nothing up.
        own <- userinfo(relay.certificate, tokens.accessToken)
        refreshed <- refresh(relay.certificate, refreshToken)
      yield token && info &&
        assertTrue(own.status == Status.Ok, refreshed.status == Status.Ok)
          .label(s"the client's own certificate still serves both: ${own.status} ${refreshed.status}")
    },
    // The staged edge cannot show this: its handshake and its issuer endpoints trust the same CA (`auth/dev/mtls/ca.crt`), so a certificate that
    // passes one passes the other. A second edge of the same build trusts another CA for the issuer's endpoints only. Which of edge and cell
    // refused is read from that edge's own counter: the cell would have taken the certificate, as the control shows.
    test("a certificate the handshake accepts and the anchors of the issuer's endpoints do not lead to is refused by edge itself") {
      ZIO.scoped:
        for
          config <- ZIO.service[E2EConfig]
          relay <- ZIO.service[Relay]
          stranger <- EdgeCertificate.strangerAuthority
          narrow <- ExtraService.start(
            launcher = config.edgeLauncher,
            envConf = config.edgeEnvConf,
            extraConfig = s"""mutual-tls.issuer-trusted-certificates = "$stranger/ca.crt"""",
            ports = NarrowEdgePorts,
          )
          _ <- ExtraService.awaitReady(narrow)
          narrowConfig = config.copy(edgeMutualTlsUrl = s"https://localhost:${NarrowEdgePorts("MPORT")}")
          served <- clientToken(relay.certificate)
          accessToken <- issued(served).map(_.accessToken)
          token <- clientToken(relay.certificate).provideSomeLayer[Relay](ZLayer.succeed(narrowConfig))
            .flatMap(refusedClient(_, "token at the edge that trusts another CA"))
          info <- userinfo(relay.certificate, accessToken).provideEnvironment(ZEnvironment(narrowConfig))
            .map(refusedToken(_, "userinfo at the edge that trusts another CA"))
          // Awaited: the diagnostics listener serves a snapshot the service publishes every second.
          byEdge <- tokenOutcomes(s"http://localhost:${NarrowEdgePorts("DPORT")}", "certificate_refused")
            .repeat(Schedule.recurUntilEquals(true) && Schedule.spaced(250.millis) && Schedule.recurs(60))
            .map(_._1)
        yield assertTrue(served.status == Status.Ok).label(s"the control: the staged edge and the cell take the certificate: ${served.status}") &&
          token && info && assertTrue(byEdge).label("the refusal was edge's own (`certificate_refused`), before any cell was asked")
    },
    test("a connection to edge's listener that presents no certificate, or an expired one, fails in the handshake") {
      for
        config <- ZIO.service[E2EConfig]
        relay <- ZIO.service[Relay]
        request = tokenRequest(
          s"${config.edgeMutualTlsUrl}/token",
          Nil,
          "grant_type" -> "client_credentials",
          "client_id" -> relay.clientId,
        )
        served <- clientToken(relay.certificate)
        // The listener demands a certificate: there is no HTTP response to read, only a connection that fails. A call that hangs is not that, so
        // it is bounded and does not count.
        none <- over(ClientSSLConfig.FromCertFile(config.edgeMutualTlsTrustedCertificates), request).either.timeout(30.seconds)
        // The subject the client is registered by, on a certificate of the same CA: nothing but the dates is wrong.
        expired <- EdgeCertificate.expired(commonName = relay.clientId, caDirectory = EdgeCertificate.AuthListenerCaDirectory)
        old <- atEdge(expired, _ => request).either.timeout(30.seconds)
      yield assertTrue(served.status == Status.Ok).label(s"the control: the same request with the client's certificate: ${served.status}") &&
        assertTrue(none.exists(_.isLeft)).label(s"no certificate: ${none.map(_.map(_.status))}") &&
        assertTrue(old.exists(_.isLeft)).label(s"an expired certificate: ${old.map(_.map(_.status))}")
    },
    test("a Client-Cert field a client sends to edge is dropped: the certificate of its TLS session alone decides who it is") {
      for
        relay <- ZIO.service[Relay]
        own <- clientToken(relay.certificate, ClientCert -> relay.other.clientCertField)
        bound <- issued(own).flatMap(tokens => thumbprintOf(tokens.accessToken))
        pretended <- clientToken(relay.other, ClientCert -> relay.certificate.clientCertField)
          .flatMap(refusedClient(_, "a certificate named in the field and not presented"))
      yield assertTrue(bound.contains(relay.certificate.thumbprint)).label(s"the token is bound to the certificate presented: $bound") && pretended
    },
    test("a client at a cell's own mutual-TLS listener: no relayed path for it, and a Client-Cert field is an invalid request on the direct one") {
      for
        s <- ZIO.service[CellStand]
        relay <- ZIO.service[Relay]
        fields = List("grant_type" -> "client_credentials", "client_id" -> relay.clientId)
        field = List(ClientCert -> relay.certificate.clientCertField)
        direct <- atCell(s.first, relay.certificate, tokenRequest(s"${s.first.mutualTlsUrl}/token", Nil, fields*))
        relayed <- atCell(s.first, relay.certificate, tokenRequest(s"${s.first.mutualTlsUrl}/relayed/token", field, fields*))
        withField <- atCell(s.first, relay.certificate, tokenRequest(s"${s.first.mutualTlsUrl}/token", field, fields*))
        error <- errorOf(withField)
      yield assertTrue(direct.status == Status.Ok).label(s"the control: the client itself is served there: ${direct.status}") &&
        assertTrue(relayed.status == Status.NotFound).label(s"/relayed/token with a client's certificate: ${relayed.status}") &&
        assertTrue(withField.status == Status.BadRequest, error.contains("invalid_request"))
          .label(s"/token with the field: ${withField.status} $error")
    },
    test("a Client-Cert field at a cell's main listener authenticates nobody, and there is no relayed path there") {
      for
        s <- ZIO.service[CellStand]
        relay <- ZIO.service[Relay]
        client <- ZIO.service[Client]
        fields = List("grant_type" -> "client_credentials", "client_id" -> relay.clientId)
        field = List(ClientCert -> relay.certificate.clientCertField)
        token <- client.batched(tokenRequest(s"${s.first.url}/token", field, fields*)).flatMap(refusedClient(_, "the field at the main listener"))
        relayed <- client.batched(tokenRequest(s"${s.first.url}/relayed/token", field, fields*))
      yield token && assertTrue(relayed.status == Status.NotFound).label(s"/relayed/token at the main listener: ${relayed.status}")
    },
    test(
      "a registered edge at a cell relays without being told to: relay_refused once central withdraws the permission and while its certificate is older than central allows, else the client is served, by a certificate the cell checks itself",
    ) {
      ZIO.scoped:
        for
          s <- ZIO.service[CellStand]
          relay <- ZIO.service[Relay]
          central <- ZIO.service[CentralApi]
          (edgeId, edge) <- registeredEdge
          relayedAs = (certificate: Option[EdgeCertificate]) =>
            atCell(
              s.first,
              edge,
              tokenRequest(
                s"${s.first.mutualTlsUrl}/relayed/token",
                certificate.map(ClientCert -> _.clientCertField).toList,
                "grant_type" -> "client_credentials",
                "client_id" -> relay.clientId,
              ),
            )
          // Awaited: the cell knows the edge. Until then the certificate is nobody's edge and the path does not exist for it.
          // Nobody permitted this edge: an edge of the operator relays from the moment it is registered.
          served <- eventually(relayedAs(Some(relay.certificate)))(_.status != Status.NotFound)
          bound <- issued(served).flatMap(tokens => thumbprintOf(tokens.accessToken))
          _ <- permit(central, edgeId, relays = false)
          // Awaited: the cell knows the permission is withdrawn.
          refused <- eventually(relayedAs(Some(relay.certificate)))(_.status != Status.Ok)
          refusedError <- errorOf(refused)
          _ <- permit(central, edgeId, relays = true)
          // Awaited: the cell knows the permission is back.
          permittedAgain <- eventually(relayedAs(Some(relay.certificate)))(_.status == Status.Ok)
          // The same edge without the field is at fault itself, and is told so rather than the client.
          bare <- relayedAs(None)
          bareError <- errorOf(bare)
          expired <- EdgeCertificate.expired(commonName = relay.clientId, caDirectory = EdgeCertificate.AuthListenerCaDirectory)
            .flatMap(certificate => relayedAs(Some(certificate)))
            .flatMap(refusedClient(_, "an expired certificate, relayed"))
          strange <- EdgeCertificate.strangerAuthority
            .flatMap(authority => EdgeCertificate.make(commonName = relay.clientId, caDirectory = authority))
            .flatMap(certificate => relayedAs(Some(certificate)))
            .flatMap(refusedClient(_, "a certificate of an unknown CA, relayed"))
          // Central puts every certificate of the edge that starts before this moment out of use: the one presented here does.
          now <- Clock.instant
          _ <- certificatesBound(central, edgeId, "notBefore" -> Json.Str(now.toString))
          // Awaited: the cell knows the bound.
          outOfUse <- eventually(relayedAs(Some(relay.certificate)))(_.status != Status.Ok)
          outOfUseError <- errorOf(outOfUse)
          _ <- certificatesBound(central, edgeId, "remove" -> Json.Bool(true))
          // Awaited: the cell knows the bound is gone.
          inUseAgain <- eventually(relayedAs(Some(relay.certificate)))(_.status == Status.Ok)
        yield assertTrue(refused.status == Status.ServiceUnavailable, refusedError.contains("relay_refused"))
          .label(s"a known edge whose permission was withdrawn: ${refused.status} $refusedError") &&
          assertTrue(permittedAgain.status == Status.Ok).label(s"the permission given back: ${permittedAgain.status}") &&
          assertTrue(outOfUse.status == Status.ServiceUnavailable, outOfUseError.contains("relay_refused"))
            .label(s"a certificate older than central lets the edge's be: ${outOfUse.status} $outOfUseError") &&
          assertTrue(inUseAgain.status == Status.Ok).label(s"the bound removed: ${inUseAgain.status}") &&
          assertTrue(bound.contains(relay.certificate.thumbprint)).label(s"undecided: the token is bound to the certificate relayed: $bound") &&
          assertTrue(bare.status == Status.ServiceUnavailable, bareError.contains("relay_refused"))
            .label(s"permitted, with no field: ${bare.status} $bareError") && expired && strange
    },
    test("edge whose permission central withdrew: the client is asked to come back, and is served again once it is restored") {
      for
        relay <- ZIO.service[Relay]
        central <- ZIO.service[CentralApi]
        before <- clientToken(relay.certificate)
        // Awaited: the cell has read that the edge may not relay.
        withdrawn <- (permit(central, StagedEdge, relays = false) *> eventually(clientToken(relay.certificate))(_.status != Status.Ok)).exit
        // Put back whatever the wait came to, and not in a finalizer: a request made with a client built for it does not
        // complete where interruption is off. A run cut short here is put back by the layer.
        _ <- permit(central, StagedEdge, relays = true) *> servedAgain
        refused <- withdrawn
        answer <- askedToComeBack(refused, "the client of an edge that may not relay")
        after <- clientToken(relay.certificate)
      yield assertTrue(before.status == Status.Ok, after.status == Status.Ok)
        .label(s"the controls, before and after: ${before.status} ${after.status}") && answer
    },
    test(
      "tenant that names a header of its own terminator: the relayed certificate is no credential of its client, and is one again once the header is cleared",
    ) {
      for
        relay <- ZIO.service[Relay]
        central <- ZIO.service[CentralApi]
        before <- clientToken(relay.certificate)
        // Awaited: the cell has read that the tenant takes its client certificates from its own terminator.
        named <- (ownTerminator(central, relay.tenantId, Some(OAuthClient.mtlsCertificateHeader)) *>
          eventually(clientToken(relay.certificate))(_.status != Status.Ok)).exit
        // as above: put back outside a finalizer; the tenant itself goes with the layer
        _ <- ownTerminator(central, relay.tenantId, None) *> servedAgain
        refused <- named
        answer <- refusedClient(refused, "a client of a tenant that has a TLS terminator of its own")
        after <- clientToken(relay.certificate)
      yield assertTrue(before.status == Status.Ok, after.status == Status.Ok)
        .label(s"the controls, before and after: ${before.status} ${after.status}") && answer
    },
  )
