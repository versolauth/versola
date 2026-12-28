package versola.e2e.flows.basic

import versola.e2e.support.{*, given}
import zio.*
import zio.http.{Status, URL}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.nio.charset.StandardCharsets
import java.util.{Base64, UUID}

/** Request Objects (RFC 9101, JAR): an authorization request carried in a JWT the client signed with a key it
  * registered, by value (`request`) or pushed (`request_uri` from `/par`).
  *
  * The audience of an object is the issuer identifier; FAPI 2.0 (§5.3.2.1) pins that and also requires `nbf` and `jti`,
  * with at most a minute of leeway for the clock. Tests that assert what only FAPI 2.0 refuses register their client in a
  * tenant of their own on that profile; the rest use the suite's tenant, which is `standard`.
  */
object JarFlowSpec extends E2ESpec:

  private val Fapi2RedirectUri = "https://app.example.test/callback"
  private val ObjectLifetime = 60

  /** `FutureLeeway` of the verifier: how far ahead of the server's clock `nbf` and `iat` may be. */
  private val FutureLeeway = 60

  /** A client that registered `signer`'s key, and a user who can sign in to it. */
  private case class JarClient(setup: Flows.Setup, signer: AssertionSigner):
    def clientId: String = setup.clientId
    def redirectUri: String = setup.redirectUri

  private def jarClient(auth: OAuthClient, requireSignedRequestObject: Boolean = false): Task[JarClient] =
    for
      signer <- AssertionSigner.make
      clientId <- CentralApi.id("e2e-jar")
      login <- CentralApi.login("jar-user")
      password = s"Jar-${login.takeRight(8)}-1!"
      redirectUri = "http://localhost:3000"
      _ <- auth.registerClient(
        clientId,
        "JAR client",
        Set(redirectUri),
        authFlow = Some(Flows.loginPasswordAuthFlow),
        authMethod = "private_key_jwt",
        jwks = Some(signer.jwks),
        requireSignedRequestObject = requireSignedRequestObject,
      ).success
      userId <- auth.registerUser(login = Some(login))
      _ <- auth.flushUserOutbox()
      _ <- auth.setUserPassword(userId, password)
      _ <- auth.syncConfiguration()
    yield JarClient(Flows.Setup(clientId, "", redirectUri, userId, Some(login), None, None, password), signer)

  /** A client of a FAPI 2.0 tenant. It needs no login flow: the tests only need an object refused, and `/authorize`
    * verifies the object before it asks whether PAR was required. */
  private def fapi2JarClient(auth: OAuthClient, tenantId: String): Task[JarClient] =
    for
      signer <- AssertionSigner.make
      clientId <- CentralApi.id("e2e-jar-fapi")
      _ <- auth.registerClient(
        clientId,
        "JAR client of a FAPI 2.0 tenant",
        Set(Fapi2RedirectUri),
        tenantId = tenantId,
        authMethod = "private_key_jwt",
        jwks = Some(signer.jwks),
        dpopBoundAccessTokens = true,
        requirePushedAuthorizationRequests = true,
      ).success
    yield JarClient(Flows.Setup(clientId, "", Fapi2RedirectUri, UUID(0L, 0L), None, None, None, ""), signer)

  private val authClient: URIO[Flows.Setups, OAuthClient] = ZIO.serviceWith[Flows.Setups](_.client)

  private def withFapi2Client[A](auth: OAuthClient)(use: JarClient => Task[A]): Task[A] =
    SecurityProfiles.withFapi2Tenant(auth.central)(tenantId => fapi2JarClient(auth, tenantId).flatMap(use))

  private def now: UIO[Long] = Clock.ClockLive.instant.map(_.getEpochSecond)

  private def number(value: Long): Json = Json.Num(value)

  /** The claims of a request object a conforming client sends; `overrides` replace claims of the same name. */
  private def requestClaims(
      client: JarClient,
      auth: OAuthClient,
      codeChallenge: String,
      overrides: (String, Json)*,
  ): UIO[List[(String, Json)]] =
    now.map: issuedAt =>
      val defaults = List[(String, Json)](
        "iss" -> Json.Str(client.clientId),
        "aud" -> Json.Str(auth.issuer),
        "exp" -> number(issuedAt + ObjectLifetime),
        "nbf" -> number(issuedAt),
        "jti" -> Json.Str(UUID.randomUUID().toString),
        "client_id" -> Json.Str(client.clientId),
        "redirect_uri" -> Json.Str(client.redirectUri),
        "response_type" -> Json.Str("code"),
        "scope" -> Json.Str("openid"),
        "state" -> Json.Str(UUID.randomUUID().toString),
        "code_challenge" -> Json.Str(codeChallenge),
        "code_challenge_method" -> Json.Str("S256"),
      )
      val replaced = overrides.map(_._1).toSet
      defaults.filterNot((name, _) => replaced.contains(name)) ++ overrides

  /** A signed request object, and the PKCE verifier its challenge belongs to. */
  private def signedObject(
      client: JarClient,
      auth: OAuthClient,
      claims: List[(String, Json)] => List[(String, Json)] = identity,
      overrides: List[(String, Json)] = Nil,
  ): Task[(String, String)] =
    val (verifier, challenge) = PkceHelper.generate()
    requestClaims(client, auth, challenge, overrides*).flatMap(all => client.signer.requestObject(claims(all)*)()).map(_ -> verifier)

  private def sendObject(client: JarClient, auth: OAuthClient, jwt: String, nonce: Option[String] = None): Task[AuthorizeResult] =
    auth.authorizeRaw(client.clientId, client.redirectUri, request = Some(jwt), nonce = nonce)

  private def without(name: String): List[(String, Json)] => List[(String, Json)] = _.filterNot(_._1 == name)

  /** Signs the user in at the conversation `authorize` started; answers where the OP redirects to. */
  private def logIn(client: JarClient, auth: OAuthClient, authorize: AuthorizeResult): Task[SubmitResult] =
    for
      cookie <- ZIO.fromOption(authorize.conversationCookie).orElseFail(RuntimeException("The OP started no conversation"))
      challenge <- auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      submitted <- auth.submitLoginPassword(cookie, client.setup.login.getOrElse(""), client.setup.password, challenge.csrf)
    yield submitted

  /** A code is redeemed with an assertion: a client holding a key set can no longer use its secret. */
  private def redeem(client: JarClient, auth: OAuthClient, code: String, verifier: String): Task[TokenResult.Success] =
    for
      assertion <- client.signer.assertion(client.clientId, auth.issuer)
      issued <- auth.token(
        code,
        verifier,
        clientId = Some(client.clientId),
        clientSecret = Some(""),
        redirectUri = Some(client.redirectUri),
        assertion = Some(assertion),
      ).success
    yield issued

  private def queryOf(location: String, name: String): Task[Option[String]] =
    ZIO.fromEither(URL.decode(location)).mapError(RuntimeException(_)).map(_.queryParams.getAll(name).headOption)

  private def payloadOf(jwt: String): Task[Json.Obj] =
    ZIO.attempt(String(Base64.getUrlDecoder.decode(jwt.split('.')(1)), StandardCharsets.UTF_8))
      .flatMap(json => ZIO.fromEither(json.fromJson[Json.Obj]).mapError(RuntimeException(_)))

  /** What `/authorize` answers a request object it refuses with, whatever rule the object broke: auth deliberately names
    * no rule on the wire (`Error.InvalidRequestObject`), the cause is only in its log and audit trail. So what is
    * asserted is the code and description RFC 9101 §6.2 gives, which a refusal for any other reason (an unknown
    * client is `invalid_request` / `Bad Request`) does not carry. */
  private val InvalidObject =
    ("invalid_request_object", "The request parameter does not contain a valid Request Object for this client")

  private def refusal(result: AuthorizeResult): Task[(Status, String, String)] =
    result.response.body.asString.flatMap: body =>
      ZIO.fromEither(body.fromJson[Json.Obj]).mapError(error => RuntimeException(s"Unparsable /authorize error body [$error]: $body"))
        .map(json => (result.response.status, json.str("error").getOrElse(""), json.str("error_description").getOrElse("")))

  /** A request object that passed verification in a client of a FAPI 2.0 tenant: such a client then fails only on not having
    * pushed the request, which is a redirect to its redirect URI with `invalid_request` and not a refusal of the object. */
  private def passedVerification(result: AuthorizeResult): Task[Boolean] =
    if result.response.status != Status.SeeOther then ZIO.succeed(false)
    else queryOf(result.location, "error").map(_.contains("invalid_request"))

  /** The same client sends a conformant object, then the one under test. The first shows the client is known to auth and
    * the tenant admits a conformant object, so the second is refused for its own defect and for no other reason. */
  private def conformantThenRefused(
      auth: OAuthClient,
      claims: List[(String, Json)] => List[(String, Json)] = identity,
      overrides: List[(String, Json)] = Nil,
  ): Task[TestResult] =
    withFapi2Client(auth): client =>
      for
        conformant <- signedObject(client, auth).flatMap((jwt, _) => sendObject(client, auth, jwt))
        controlPassed <- passedVerification(conformant)
        refused <- signedObject(client, auth, claims, overrides).flatMap((jwt, _) => sendObject(client, auth, jwt))
        outcome <- refusal(refused)
      yield assertTrue(controlPassed).label("a conformant object of the same client in the same tenant is not refused") &&
        assertTrue(outcome == (Status.BadRequest, InvalidObject._1, InvalidObject._2))

  private def isChallengeRedirect(result: AuthorizeResult): Boolean =
    result.response.status == Status.SeeOther && result.location.contains("/challenge")

  def spec = suite("Request Objects (RFC 9101, JAR)")(
    // Protects: a JWK Set survives central registration and auth's cache, and a flow completes from parameters carried by the object.
    test("a signed request object starts a login that ends in a code, redeemed with an assertion") {
      for
        auth <- authClient
        client <- jarClient(auth)
        (jwt, verifier) <- signedObject(client, auth)
        authorize <- sendObject(client, auth, jwt).assertChallengeRedirect
        code <- logIn(client, auth, authorize).flatMap(_.assertRedirect)
        issued <- redeem(client, auth, code, verifier)
        userinfo <- auth.userinfo(issued.accessToken).success
      yield assertTrue(userinfo.sub == client.setup.userId)
    },
    // RFC 9101 §6.3: what the object states wins, and nothing is merged in from outside it.
    test("parameters outside the object are ignored: its state is the one returned and an injected nonce never reaches the id_token") {
      for
        auth <- authClient
        client <- jarClient(auth)
        objectState = s"object-state-${UUID.randomUUID()}"
        (jwt, verifier) <- signedObject(client, auth, overrides = List("state" -> Json.Str(objectState)))
        authorize <- sendObject(client, auth, jwt, nonce = Some("nonce-the-object-never-carried")).assertChallengeRedirect
        submitted <- logIn(client, auth, authorize)
        code <- submitted.assertRedirect
        returnedState <- queryOf(submitted.location, "state")
        issued <- redeem(client, auth, code, verifier)
        idToken <- ZIO.fromOption(issued.idToken).orElseFail(RuntimeException("An openid request returned no id_token"))
        claims <- payloadOf(idToken)
      yield assertTrue(
        returnedState.contains(objectState),
        !returnedState.contains(authorize.state),
        claims.get("nonce").isEmpty,
      )
    },
    test("an object that names another client than the request it arrives in is refused") {
      for
        auth <- authClient
        client <- jarClient(auth)
        (jwt, _) <- signedObject(client, auth, overrides = List("client_id" -> Json.Str("some-other-client")))
        refused <- sendObject(client, auth, jwt)
      yield assertTrue(refused.response.status.isClientError)
    },
    test("an object whose iss is not its client_id is refused") {
      for
        auth <- authClient
        client <- jarClient(auth)
        (jwt, _) <- signedObject(client, auth, overrides = List("iss" -> Json.Str("some-other-client")))
        refused <- sendObject(client, auth, jwt)
      yield assertTrue(refused.response.status.isClientError)
    },
    test("an object that expired long ago is refused") {
      for
        auth <- authClient
        client <- jarClient(auth)
        issuedAt <- now
        (jwt, _) <- signedObject(
          client,
          auth,
          overrides = List("exp" -> number(issuedAt - 3600), "nbf" -> number(issuedAt - 7200)),
        )
        refused <- sendObject(client, auth, jwt)
      yield assertTrue(refused.response.status.isClientError)
    },
    // FAPI 2.0 §5.3.2.1-8: the audience is the issuer identifier alone, as a string.
    test("in a FAPI 2.0 tenant an object whose aud is the authorization endpoint URL is refused") {
      authClient.flatMap(auth =>
        conformantThenRefused(auth, overrides = List("aud" -> Json.Str(s"${auth.issuer}/authorize"))),
      )
    },
    test("in a FAPI 2.0 tenant an object whose aud is an array is refused") {
      authClient.flatMap(auth => conformantThenRefused(auth, overrides = List("aud" -> Json.Arr(Json.Str(auth.issuer)))))
    },
    // FAPI 2.0 §5.3.2.1-13 together with the 60 s `FutureLeeway`: nbf and iat may run ahead of the server's clock by that much.
    test("an object dated ten seconds ahead is accepted") {
      for
        auth <- authClient
        client <- jarClient(auth)
        issuedAt <- now
        (jwt, _) <- signedObject(client, auth, overrides = List("nbf" -> number(issuedAt + 10), "iat" -> number(issuedAt + 10)))
        accepted <- sendObject(client, auth, jwt)
      yield assertTrue(isChallengeRedirect(accepted))
    },
    test("an object dated two minutes ahead is refused, even with an exp that outlives the leeway") {
      for
        auth <- authClient
        client <- jarClient(auth)
        issuedAt <- now
        (jwt, _) <- signedObject(client, auth, overrides = List("nbf" -> number(issuedAt + 120), "exp" -> number(issuedAt + 180)))
        refused <- sendObject(client, auth, jwt)
      yield assertTrue(refused.response.status == Status.BadRequest)
    },
    // The verifier truncates to whole seconds and the request takes some time to arrive, so an object dated exactly at
    // the limit or one second past it can land on either side. The boundary of the leeway is probed from just inside
    // (a second of margin) and from well outside it (five seconds), where no normal latency can flip the answer.
    test("the leeway ends between fifty-nine and sixty-five seconds ahead") {
      for
        auth <- authClient
        client <- jarClient(auth)
        issuedAt <- now
        ahead = (seconds: Long) => List("nbf" -> number(issuedAt + seconds), "exp" -> number(issuedAt + seconds + ObjectLifetime))
        (atLimit, _) <- signedObject(client, auth, overrides = ahead(FutureLeeway - 1))
        (pastLimit, _) <- signedObject(client, auth, overrides = ahead(FutureLeeway + 5))
        accepted <- sendObject(client, auth, atLimit)
        refused <- sendObject(client, auth, pastLimit)
      yield assertTrue(isChallengeRedirect(accepted), refused.response.status == Status.BadRequest)
    },
    // FAPI 2.0 Message Signing: the object states when it starts to be valid, and says which one it is.
    test("in a FAPI 2.0 tenant an object without nbf is refused") {
      authClient.flatMap(auth => conformantThenRefused(auth, claims = without("nbf")))
    },
    test("in a FAPI 2.0 tenant an object without jti is refused") {
      authClient.flatMap(auth => conformantThenRefused(auth, claims = without("jti")))
    },
    // #358: the jti is what makes an object single-use.
    test("an object is accepted once and refused when sent again") {
      for
        auth <- authClient
        client <- jarClient(auth)
        (jwt, _) <- signedObject(client, auth)
        first <- sendObject(client, auth, jwt)
        second <- sendObject(client, auth, jwt)
      yield assertTrue(isChallengeRedirect(first), second.response.status == Status.BadRequest)
    },
    test("an object signed with a key the client never registered is refused") {
      for
        auth <- authClient
        client <- jarClient(auth)
        foreign <- client.signer.foreignKey
        (_, challenge) = PkceHelper.generate()
        claims <- requestClaims(client, auth, challenge)
        jwt <- client.signer.requestObject(claims*)(Some(foreign))
        refused <- sendObject(client, auth, jwt)
      yield assertTrue(refused.response.status.isClientError)
    },
    test("a client that registered no key cannot send a signed object") {
      for
        (s, auth) <- setup(Flows.Id.LoginPassword)
        stranger <- AssertionSigner.make
        issuedAt <- now
        refused <- stranger
          .requestObject(
            "iss" -> Json.Str(s.clientId),
            "aud" -> Json.Str(auth.issuer),
            "exp" -> number(issuedAt + ObjectLifetime),
            "client_id" -> Json.Str(s.clientId),
            "redirect_uri" -> Json.Str(s.redirectUri),
            "response_type" -> Json.Str("code"),
            "scope" -> Json.Str("openid"),
          )()
          .flatMap(jwt => auth.authorizeRaw(s.clientId, s.redirectUri, request = Some(jwt)))
      yield assertTrue(refused.response.status.isClientError)
    },
    // Protects: redeeming a request_uri does not verify the object's own exp again.
    test("an object pushed to /par is redeemed through its request_uri and the login ends in a token") {
      for
        auth <- authClient
        client <- jarClient(auth)
        (jwt, verifier) <- signedObject(client, auth)
        pushAssertion <- client.signer.assertion(client.clientId, auth.issuer)
        pushed <- auth.pushAuthorization(
          client.clientId,
          "",
          client.redirectUri,
          assertion = Some(pushAssertion),
          extraParams = Map("request" -> jwt),
        ).flatMap(_.success)
        authorize <- auth.authorizeRaw(client.clientId, client.redirectUri, requestUri = Some(pushed.requestUri)).assertChallengeRedirect
        code <- logIn(client, auth, authorize).flatMap(_.assertRedirect)
        issued <- redeem(client, auth, code, verifier)
      yield assertTrue(issued.accessToken.nonEmpty)
    },
    suite("a client that requires a signed request object")(
      test("is redirected back with invalid_request when it sends plain parameters to /authorize") {
        for
          auth <- authClient
          client <- jarClient(auth, requireSignedRequestObject = true)
          _ <- auth.authorizeRaw(client.clientId, client.redirectUri).assertErrorRedirect("invalid_request")
        yield assertCompletes
      },
      test("is refused with invalid_request when it pushes plain parameters to /par") {
        for
          auth <- authClient
          client <- jarClient(auth, requireSignedRequestObject = true)
          assertion <- client.signer.assertion(client.clientId, auth.issuer)
          pushed <- auth.pushAuthorization(client.clientId, "", client.redirectUri, assertion = Some(assertion))
        yield assertTrue(
          pushed.response.status == Status.BadRequest,
          pushed.isInstanceOf[PushedAuthorizationResult.Failure],
          pushed match
            case PushedAuthorizationResult.Failure(_, _, error) => error.contains("invalid_request")
            case _ => false,
        )
      },
      test("is accepted when it sends a signed object") {
        for
          auth <- authClient
          client <- jarClient(auth, requireSignedRequestObject = true)
          (jwt, _) <- signedObject(client, auth)
          accepted <- sendObject(client, auth, jwt)
        yield assertTrue(isChallengeRedirect(accepted))
      },
    ),
  ) @@ TestAspect.sequential @@ TestAspect.timeout(60.seconds)
