package versola.e2e.flows.clientauth

import com.nimbusds.jose.jwk.{Curve, ECKey}
import versola.e2e.support.{*, given}
import zio.*
import zio.http.Status
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.util.UUID

/** RFC 7523 §2.2 `private_key_jwt` client authentication, end to end.
  *
  * The unit suites already prove the assertion rules against a stubbed configuration service and an in-memory replay
  * guard. What only this level can show is that a JWK Set survives the trip through central's registration API and
  * auth's configuration cache, that a form-encoded `client_assertion` is read the way the standard expects, and that
  * the replay guard behind Postgres rejects the second use of a `jti` the first use recorded.
  *
  * Every call mints an assertion of its own: a `jti` is remembered for as long as the assertion is acceptable, so one
  * assertion spent at an endpoint cannot be shown at another. The one deliberate reuse is the replay test's.
  */
object PrivateKeyJwtSpec extends E2ESpec:

  private val redirectUri = "http://localhost:3000"
  private val Fapi2RedirectUri = "https://app.example.test/callback"
  private val ProbeAttempts = 100
  private val ProbeSpacing = 100.millis

  /** `FutureLeeway` of the verifier: how far ahead of the server's clock `nbf` and `iat` may be. */
  private val FutureLeeway = 10.seconds
  private val BeyondFutureLeeway = 120.seconds
  private val LongerThanFiveMinutes = 1.hour
  private val LongAgo = 1.hour

  /** A registered client and the key it signs with. `secret` is the one central issues to every web client. */
  private case class Registered(id: String, secret: String, signer: AssertionSigner)

  private def uid: UIO[String] =
    ZIO.succeed(UUID.randomUUID().toString.replace("-", "").take(8))

  /** Waits until auth knows the client it was just told about.
    *
    * `syncConfiguration` makes auth reload from central's configuration cache, and central keeps that cache current
    * from a Postgres notification, so on a slow runner the reload can run before central has seen the registration:
    * /token then answers "Client not exist" for a client that is in the database. What is awaited is exactly that
    * answer going away (any other outcome, a refusal included, means auth has the client). Each attempt reloads again,
    * because one that ran too early does not repeat on its own, signs an assertion of its own so that it spends none
    * the test will present, and the whole is bounded, never a fixed sleep. */
  private def awaitKnownToAuth(auth: OAuthClient, signer: AssertionSigner, clientId: String): Task[Unit] =
    val probe =
      for
        _ <- auth.syncConfiguration()
        assertion <- signer.assertion(clientId, auth.issuer)
        result <- auth.clientCredentials(clientId, "", useBasicAuth = false, assertion = Some(assertion))
        unknown = result match
          case TokenResult.Failure(_, body) => body.contains("Client not exist")
          case _ => false
        _ <- ZIO.when(unknown)(ZIO.fail(RuntimeException(s"auth does not know client $clientId yet")))
      yield ()
    probe.retry(Schedule.spaced(ProbeSpacing) && Schedule.recurs(ProbeAttempts))

  /** A client that authenticates by assertion. Central still issues a secret -- every `web` client gets one -- but a
    * client with `jwks` never authenticates with it (RFC 7523 §2.2, read the way RFC 8705 §2.1 is read for certificates). */
  private def assertionClient(auth: OAuthClient, scopes: Set[String] = Set("openid", "email")): Task[Registered] =
    for
      signer <- AssertionSigner.make
      id <- uid.map(suffix => s"jwt-client-$suffix")
      result <- auth.registerClient(
        id,
        "Private Key JWT Test Client",
        Set(redirectUri),
        allowedScopes = scopes,
        authMethod = "private_key_jwt",
        jwks = Some(signer.jwks),
      ).success
      _ <- awaitKnownToAuth(auth, signer, id)
    yield Registered(id, result.secret, signer)

  /** The same client in a FAPI 2.0 tenant -- see [[SecurityProfiles.withFapi2Tenant]] for why `default` cannot be that
    * tenant. FAPI 2.0 admits it only as `private_key_jwt` with DPoP-bound tokens, PAR and an `https` redirect URI; a
    * test that only has it refuse an assertion never reaches any of those. */
  private def fapi2AssertionClient(auth: OAuthClient, tenantId: String): Task[Registered] =
    for
      signer <- AssertionSigner.make
      id <- uid.map(suffix => s"jwt-fapi-client-$suffix")
      result <- auth.registerClient(
        id,
        "Private Key JWT FAPI 2.0 Test Client",
        Set(Fapi2RedirectUri),
        tenantId = tenantId,
        authMethod = "private_key_jwt",
        jwks = Some(signer.jwks),
        dpopBoundAccessTokens = true,
        requirePushedAuthorizationRequests = true,
      ).success
      _ <- awaitKnownToAuth(auth, signer, id)
    yield Registered(id, result.secret, signer)

  /** The positive control of a FAPI 2.0 refusal: an assertion of the same client with the audience a conformant one has
    * is not refused as `invalid_client`. Auth answers `invalid_client` to every assertion it refuses whatever the rule
    * (the reason goes to its audit log only), so a refusal asserted alone could as well be a client auth does not know
    * yet or a tenant that refuses every assertion. The request carries a DPoP proof, which the tenant requires. */
  private def conformantIsNotRefused(auth: OAuthClient, client: Registered): Task[Boolean] =
    for
      prover <- DpopProver.make
      assertion <- fresh(auth, client)
      result <- auth.clientCredentials(client.id, "", useBasicAuth = false, assertion = Some(assertion), dpop = Some(prover))
    yield result match
      case _: TokenResult.Success => true
      case TokenResult.Failure(_, body) => !body.contains("invalid_client")

  /** A well-formed JWK Set holding a key no algorithm auth verifies with can use: `ES256` names P-256 (RFC 7518 §3.4),
    * so nothing here could ever check a signature made with this one. */
  private val unusableJwks: Task[Json.Obj] =
    for
      key <- ZIO.attempt:
        val generator = KeyPairGenerator.getInstance("EC").nn
        generator.initialize(Curve.P_384.toECParameterSpec)
        ECKey.Builder(Curve.P_384, generator.generateKeyPair().nn.getPublic.asInstanceOf[ECPublicKey])
          .keyID(UUID.randomUUID().toString)
          .build()
      jwk <- ZIO.fromEither(key.toJSONString.fromJson[Json.Obj]).mapError(RuntimeException(_))
    yield Json.Obj("keys" -> Json.Arr(jwk))

  /** RFC 6749 §5.2 error body, of which only the code is asserted on. */
  private case class OAuthError(error: String) derives JsonDecoder

  private def rejection(result: TokenResult): Task[(Status, String)] =
    result match
      case s: TokenResult.Success =>
        ZIO.fail(RuntimeException(s"Expected /token to reject the request, got ${s.response.status}"))
      case TokenResult.Failure(response, body) =>
        ZIO.fromEither(body.fromJson[OAuthError])
          .mapBoth(
            error => RuntimeException(s"Unparsable /token error body [$error]: $body"),
            parsed => response.status -> parsed.error,
          )

  /** `/token` as the client credentials grant, authenticated by `assertion` alone. */
  private def tokenWith(auth: OAuthClient, clientId: String, assertion: String): Task[TokenResult] =
    auth.clientCredentials(clientId, "", useBasicAuth = false, assertion = Some(assertion))

  /** The error code `/token` answers an assertion with, which has to be a refusal. */
  private def refusedWith(auth: OAuthClient, clientId: String, assertion: String): Task[String] =
    tokenWith(auth, clientId, assertion).flatMap(rejection).map(_._2)

  private def fresh(auth: OAuthClient, client: Registered): Task[String] =
    client.signer.assertion(client.id, auth.issuer)

  def spec = suite("Private Key JWT (RFC 7523)")(
    test("a client with registered keys authenticates at /token with an assertion") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- fresh(auth, client)
        // No secret at all: the assertion is the whole credential.
        token <- tokenWith(auth, client.id, assertion).flatMap(_.success)
      yield assertTrue(token.accessToken.nonEmpty)
        .label("RFC 7523 §2.2: a key the client registered is the credential, so no secret is needed")
    },
    suite("in a FAPI 2.0 tenant an assertion is refused unless its audience is the issuer identifier alone")(
      test("an audience that is the token endpoint URL") {
        for
          (_, auth) <- setup(Flows.Id.LoginPassword)
          outcome <- SecurityProfiles.withFapi2Tenant(auth.central): tenantId =>
            for
              client <- fapi2AssertionClient(auth, tenantId)
              control <- conformantIsNotRefused(auth, client)
              assertion <- client.signer.assertion(client.id, s"${auth.issuer}/token")
              error <- refusedWith(auth, client.id, assertion)
            yield (control, error)
          (control, error) = outcome
        yield assertTrue(control, error == "invalid_client")
          .label("the conformant assertion of the same client passes, so the refusal is for the audience")
      },
      test("an audience sent as a one-element array, even when it names only the issuer") {
        for
          (_, auth) <- setup(Flows.Id.LoginPassword)
          outcome <- SecurityProfiles.withFapi2Tenant(auth.central): tenantId =>
            for
              client <- fapi2AssertionClient(auth, tenantId)
              control <- conformantIsNotRefused(auth, client)
              assertion <- client.signer.assertion(client.id, auth.issuer, audienceAsArray = true)
              error <- refusedWith(auth, client.id, assertion)
            yield (control, error)
          (control, error) = outcome
        yield assertTrue(control, error == "invalid_client")
          .label("the conformant assertion of the same client passes, so the refusal is for the audience")
      },
    ),
    test("a client that registered keys is refused its own secret") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        // The secret central issued is presented deliberately: registering keys must not leave `private_key_jwt` as an
        // option an attacker can simply decline to use.
        result <- auth.clientCredentials(client.id, client.secret)
        (status, error) <- rejection(result)
      yield assertTrue(error == "invalid_client", status == Status.Unauthorized)
        .label("a secret must not authenticate a client that registered a key set")
    },
    test("the same assertion cannot be spent twice") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- client.signer.assertion(client.id, auth.issuer, jti = Some(UUID.randomUUID().toString))
        first <- tokenWith(auth, client.id, assertion).flatMap(_.success)
        replayError <- refusedWith(auth, client.id, assertion)
      yield assertTrue(first.accessToken.nonEmpty, replayError == "invalid_client")
        .label("RFC 7523 §3: a jti already seen is a replay, whatever else the assertion says")
    },
    test("an assertion spent at /token cannot be shown at /par") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- client.signer.assertion(client.id, auth.issuer)
        _ <- tokenWith(auth, client.id, assertion).flatMap(_.success)
        replayed <- auth.pushAuthorization(client.id, "", redirectUri, assertion = Some(assertion))
      yield assertTrue(replayed.response.status == Status.Unauthorized)
    },
    test("an assertion signed by a key the client never registered is refused") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        foreign <- client.signer.foreignKey
        assertion <- client.signer.assertion(client.id, auth.issuer, signWith = Some(foreign))
        error <- refusedWith(auth, client.id, assertion)
      yield assertTrue(error == "invalid_client")
    },
    test("an assertion addressed to somewhere else is refused") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- client.signer.assertion(client.id, "https://elsewhere.example/token")
        error <- refusedWith(auth, client.id, assertion)
      yield assertTrue(error == "invalid_client")
        .label("RFC 7523 §3: an assertion is only good for the server its aud names")
    },
    suite("an assertion dated ahead of the server's clock")(
      test("is accepted within the leeway") {
        for
          (_, auth) <- setup(Flows.Id.LoginPassword)
          client <- assertionClient(auth)
          assertion <- client.signer.assertion(client.id, auth.issuer, notBefore = Some(FutureLeeway), issuedAt = Some(FutureLeeway))
          token <- tokenWith(auth, client.id, assertion).flatMap(_.success)
        yield assertTrue(token.accessToken.nonEmpty)
      },
      test("is refused beyond it, however long it lives") {
        for
          (_, auth) <- setup(Flows.Id.LoginPassword)
          client <- assertionClient(auth)
          assertion <- client.signer.assertion(client.id, auth.issuer, lifetime = 3.minutes, issuedAt = Some(BeyondFutureLeeway))
          error <- refusedWith(auth, client.id, assertion)
        yield assertTrue(error == "invalid_client")
      },
    ),
    test("an assertion that expired is refused") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- client.signer.assertion(client.id, auth.issuer, lifetime = LongAgo.negated)
        error <- refusedWith(auth, client.id, assertion)
      yield assertTrue(error == "invalid_client")
    },
    test("an assertion valid for longer than the tenant allows is refused") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        // The default tenant's ceiling is five minutes, and a `jti` is only remembered for as long as the assertion
        // carrying it is acceptable -- an hour-long one would outlive the replay guard's memory of it.
        assertion <- client.signer.assertion(client.id, auth.issuer, lifetime = LongerThanFiveMinutes)
        error <- refusedWith(auth, client.id, assertion)
      yield assertTrue(error == "invalid_client")
    },
    test("a client that registered no keys cannot authenticate with an assertion") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        signer <- AssertionSigner.make
        id <- uid.map(suffix => s"secret-client-$suffix")
        _ <- auth.registerClient(id, "Secret Client", Set(redirectUri), allowedScopes = Set("openid")).success
        _ <- auth.syncConfiguration()
        assertion <- signer.assertion(id, auth.issuer)
        error <- refusedWith(auth, id, assertion)
      yield assertTrue(error == "invalid_client")
        .label("an assertion must not make a secret-authenticated client assertion-authenticable")
    },
    test("an assertion presented beside Basic authentication is refused as two methods") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- fresh(auth, client)
        result <- auth.clientCredentials(client.id, client.secret, assertion = Some(assertion))
        (_, error) <- rejection(result)
      yield assertTrue(error == "invalid_client")
        .label("RFC 6749 §2.3: a client uses one authentication method per request")
    },
    test("/introspect authenticates the caller by assertion") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        resource = s"https://${client.id}.example.test"
        _ <- auth.registerResource(s"res-${client.id}", resource, audience = Set(client.id))
        _ <- auth.syncConfiguration()
        tokenAssertion <- fresh(auth, client)
        token <- auth.clientCredentials(
          client.id,
          "",
          useBasicAuth = false,
          resources = Some(List(resource)),
          assertion = Some(tokenAssertion),
        ).success
        // A fresh assertion: the first one's jti is spent.
        introspectAssertion <- fresh(auth, client)
        introspection <- auth.introspect(token.accessToken, Some(client.id), assertion = Some(introspectAssertion)).success
      yield assertTrue(introspection.active)
    },
    test("/par authenticates the pushing client by assertion") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- fresh(auth, client)
        result <- auth.pushAuthorization(client.id, "", redirectUri, assertion = Some(assertion)).success
      yield assertTrue(result.requestUri.nonEmpty)
        .label("RFC 9126 authenticates the pusher the same way /token does")
    },
    test("/par refuses an assertion addressed to the token endpoint instead of /par") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        assertion <- client.signer.assertion(client.id, s"${auth.issuer}/token")
        result <- auth.pushAuthorization(client.id, "", redirectUri, assertion = Some(assertion))
      yield result match
        case PushedAuthorizationResult.Failure(response, _, error) =>
          assertTrue(response.status == Status.Unauthorized, error.contains("invalid_client"))
        case _: PushedAuthorizationResult.Success =>
          assertNever("Expected /par to refuse an assertion addressed elsewhere")
    },
    test("/revoke authenticates the caller by assertion") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        client <- assertionClient(auth)
        tokenAssertion <- fresh(auth, client)
        token <- tokenWith(auth, client.id, tokenAssertion).flatMap(_.success)
        revokeAssertion <- fresh(auth, client)
        response <- auth.revoke(token.accessToken, client.id, "", assertion = Some(revokeAssertion))
        introspectAssertion <- fresh(auth, client)
        introspection <- auth.introspect(token.accessToken, Some(client.id), assertion = Some(introspectAssertion)).success
      yield assertTrue(response.status.isSuccess, !introspection.active)
        .label("RFC 7009 accepts the same credential /token and /introspect do")
    },
    test("registration refuses a key set no supported algorithm could verify against") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        id <- uid.map(suffix => s"jwt-client-$suffix")
        jwks <- unusableJwks
        result <- auth.registerClient(id, "Private Key JWT Test Client", Set(redirectUri), authMethod = "private_key_jwt", jwks = Some(jwks))
      yield result match
        case RegisterClientResult.Failure(response, _) =>
          assertTrue(response.status == Status.BadRequest)
            .label("a credential the client could never use must fail at registration, not at /token")
        case _: RegisterClientResult.Success =>
          assertNever("Expected registration to refuse a key set that can never authenticate")
    },
    // A FAPI 2.0 tenant admits no `client_secret`, so a service client there has no credential this server issues --
    // unless registration generates its key. This is the only level that can show the generated key is usable: a unit
    // test proves central stored the public half and returned the private one, not that auth verifies an assertion
    // signed with it after the key set has been through the sync and the cache.
    test("a service client registers with a key central generated and authenticates with it") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        id <- uid.map(suffix => s"generated-key-client-$suffix")
        registered <- auth.registerClient(
          id,
          "Generated Key Service Client",
          // No redirect URIs: the client calls on its own behalf, so FAPI 2.0 asks no PAR of it, and a DPoP-bound token is
          // the sender constraint left to a client that registers no certificate.
          redirectUris = Set.empty,
          allowedScopes = Set("openid"),
          authMethod = "private_key_jwt",
          generateJwks = Some("ES256"),
          dpopBoundAccessTokens = true,
        ).success
        // Built from the document central handed back, not from a key the test already held.
        generated <- ZIO.fromOption(registered.privateKey)
          .orElseFail(RuntimeException("registration returned no private key for generateJwks"))
        document <- ZIO.fromEither(generated.toString.fromJson[Json.Obj])
          .mapError(error => RuntimeException(s"returned private key is not a JWK: $error"))
        signer <- AssertionSigner.fromPrivateJwk(document)
        _ <- awaitKnownToAuth(auth, signer, id)
        prover <- DpopProver.make
        assertion <- signer.assertion(id, auth.issuer)
        token <- auth.clientCredentials(id, "", useBasicAuth = false, assertion = Some(assertion), dpop = Some(prover)).success
      yield assertTrue(token.accessToken.nonEmpty, token.tokenType == "DPoP")
        .label("the key central generated is the whole credential: no secret was ever issued")
    },
    test("generateJwks is refused together with a registered jwks") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        signer <- AssertionSigner.make
        id <- uid.map(suffix => s"generated-key-client-$suffix")
        result <- auth.registerClient(
          id,
          "Generated Key Service Client",
          redirectUris = Set.empty,
          authMethod = "private_key_jwt",
          jwks = Some(signer.jwks),
          generateJwks = Some("ES256"),
        )
      yield result match
        case RegisterClientResult.Failure(response, _) =>
          assertTrue(response.status == Status.BadRequest)
            .label("a client registers the key it holds or asks for one, not both")
        case _: RegisterClientResult.Success =>
          assertNever("Expected registration to refuse a key set alongside generateJwks")
    },
    test("generateJwks is refused for a method other than private_key_jwt") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        id <- uid.map(suffix => s"generated-key-client-$suffix")
        // The default authMethod is client_secret, which reads no key set at all.
        result <- auth.registerClient(id, "Generated Key Service Client", Set(redirectUri), generateJwks = Some("ES256"))
      yield result match
        case RegisterClientResult.Failure(response, _) =>
          assertTrue(response.status == Status.BadRequest)
            .label("generateJwks names the key an assertion is signed with, which client_secret never reads")
        case _: RegisterClientResult.Success =>
          assertNever("Expected registration to refuse generateJwks under client_secret")
    },
    test("the metadata document advertises the method and the algorithms it will accept") {
      for
        (_, auth) <- setup(Flows.Id.LoginPassword)
        document <- auth.discoveryDocument
        methods = document.get("token_endpoint_auth_methods_supported")
        algorithms = document.get("token_endpoint_auth_signing_alg_values_supported")
      yield assertTrue(
        methods.exists(_.toString.contains("private_key_jwt")),
        algorithms.exists(_.toString.contains("ES256")),
      ).label("RFC 8414 §2: a client discovers the method and the alg it may sign with here")
    },
  )
