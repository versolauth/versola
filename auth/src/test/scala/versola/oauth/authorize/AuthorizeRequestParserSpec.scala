package versola.oauth.authorize

import com.nimbusds.jose.jwk.Curve
import versola.auth.TestEnvConfig
import versola.oauth.authorize.model.*
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.*
import versola.oauth.client.model.SecurityProfile
import versola.oauth.clientauth.InMemoryClientAssertionRepository
import versola.oauth.handoff.CellHandoff
import versola.oauth.model.{
  CodeChallenge,
  CodeChallengeMethod,
  Nonce,
  RequestUri,
  RequestUriReference,
  SessionCookie,
  State,
  UserAgentCookie,
  UserAgentCookiePayload,
  UserAgentData,
}
import versola.oauth.session.model.{SessionId, UserAgentDetails, UserAgentId}
import versola.oauth.userinfo.model.{ClaimRequest, RequestedClaims}
import versola.user.model.UserId
import versola.util.*
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.prelude.{NonEmptyList, NonEmptySet}
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.util.UUID

object AuthorizeRequestParserSpec extends UnitSpecBase:

  private val clientId = ClientId("test-client")
  private val redirectUri = URL.decode("https://example.com/callback").toOption.get
  private val tenantId = TenantId("default")

  private val clientRecord = OAuthClientRecord(
    id = clientId,
    tenantId = tenantId,
    clientName = Map("en" -> "Test Client"),
    redirectUris = Set("https://example.com/callback"),
    scope = Set(ScopeToken("openid"), ScopeToken("profile"), ScopeToken("email")),
    secret = None,
    previousSecret = None,
    accessTokenTtl = 1.hour,
    refreshTokenTtl = 30.days,
    theme = "default",
    authFlow =
      Some(AuthFlow.default.copy(primary = AuthFlow.default.primary.copy(credentials = List(PrimaryCredential.email, PrimaryCredential.phone)))),
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = false,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    authMethod = AuthMethod.client_secret,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    themeOverrides = None,
    applicationType = ApplicationType.web,
  )

  /** A tenant ACR vocabulary defining each of `acrs` as satisfied by a password. */
  private def acrVocabulary(acrs: String*): Map[Acr, NonEmptyList[PassedAuthFactor]] =
    acrs.map(acr => Acr(acr) -> NonEmptyList(PassedAuthFactor.password)).toMap

  private val schemaValidator: JsonSchemaValidator = JsonSchemaValidator.Impl()

  /** A client that registered a key set, so it can sign a JAR request object with it. */
  private val signingKeyPair =
    val generator = java.security.KeyPairGenerator.getInstance("EC")
    generator.initialize(com.nimbusds.jose.jwk.Curve.P_256.toECParameterSpec)
    generator.generateKeyPair()

  private val signingJwk = com.nimbusds.jose.jwk.ECKey
    .Builder(
      com.nimbusds.jose.jwk.Curve.P_256,
      signingKeyPair.getPublic.asInstanceOf[java.security.interfaces.ECPublicKey],
    )
    .keyID("request-object-key")
    .build()

  private val clientWithJwks = clientRecord.copy(
    jwks = JsonWebKeySet.validateForAssertions(
      com.nimbusds.jose.jwk.JWKSet(signingJwk).toString(true).fromJson[Json.Obj].toOption.get,
    ).toOption,
  )

  /** A request object signed with the key [[clientWithJwks]] registered, unless told to use
    * another one.
    */
  private def requestObject(
      claims: (String, Json)*,
  )(privateKey: java.security.interfaces.ECPrivateKey = signingKeyPair.getPrivate.asInstanceOf[java.security.interfaces.ECPrivateKey]): String =
    val payload = Json.Obj(Chunk.fromIterable(claims)*)
    val jwt = com.nimbusds.jwt.SignedJWT(
      com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.ES256).keyID(signingJwk.getKeyID).build(),
      com.nimbusds.jwt.JWTClaimsSet.parse(payload.toString),
    )
    jwt.sign(com.nimbusds.jose.crypto.ECDSASigner(privateKey))
    jwt.serialize()

  /** The claims of a request object carrying the same request [[validParams]] describes. */
  private def requestObjectClaims(overrides: (String, Json)*): Seq[(String, Json)] =
    val defaults = Seq(
      "iss" -> Json.Str(clientId),
      "aud" -> Json.Str(TestEnvConfig.coreConfig.jwt.issuer),
      // The test clock starts at the epoch: valid from it, for a minute.
      "nbf" -> Json.Num(0),
      "exp" -> Json.Num(60),
      "jti" -> Json.Str(UUID.randomUUID().toString),
      "client_id" -> Json.Str(clientId),
      "redirect_uri" -> Json.Str(redirectUri.encode),
      "response_type" -> Json.Str("code"),
      "scope" -> Json.Str("openid profile"),
      "state" -> Json.Str("from-the-object"),
      "code_challenge" -> Json.Str("a" * 43),
      "code_challenge_method" -> Json.Str("S256"),
    )
    val overridden = overrides.map(_._1).toSet
    defaults.filterNot((name, _) => overridden.contains(name)) ++ overrides

  private def signedObject(overrides: (String, Json)*): String = requestObject(requestObjectClaims(overrides*)*)()

  /** An object with some default claims left out, for the cases about a claim being absent. */
  private def signedObjectWithout(omitting: Set[String]): String =
    requestObject(requestObjectClaims().filterNot((name, _) => omitting.contains(name))*)()

  /** A GET /authorize carrying only the request object and the client_id, plus any extras. */
  private def jarRequest(token: String, extra: (String, String)*): Request =
    Request.get(URL.root.addQueryParams(Map("client_id" -> clientId.toString, "request" -> token) ++ extra))

  /** What the configuration must answer for a request object to be resolved for `client`. */
  private def jarSetup(
      env: Env,
      client: OAuthClientRecord = clientWithJwks,
      profile: SecurityProfile = SecurityProfile.standard,
  ): UIO[Unit] =
    for
      _ <- env.configuration.find.succeedsWith(Some(client))
      _ <- env.configuration.getRequestObjectSigningAlgorithms.succeedsWith(Set(ClientAssertion.Algorithm.ES256))
      _ <- env.configuration.getClientAssertionMaxLifetime.succeedsWith(5.minutes)
      _ <- env.configuration.getSecurityProfile.succeedsWith(profile)
    yield ()

  private val paymentType = AuthorizationDetailTypeRecord(
    tenantId = tenantId,
    `type` = AuthorizationDetailType("payment_initiation"),
    schema = """
      {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
          "type": { "type": "string" },
          "locations": { "type": "array", "items": { "type": "string" } },
          "instructedAmount": {
            "type": "object",
            "properties": { "currency": { "type": "string" }, "amount": { "type": "string" } },
            "required": ["currency", "amount"]
          }
        },
        "required": ["type", "instructedAmount"],
        "unevaluatedProperties": false
      }
    """.fromJson[Json.Obj].toOption.get,
  )

  class Env(config: CoreConfig = TestEnvConfig.coreConfig):
    val configuration = stub[OAuthConfigurationService]
    configuration.getResourcesForClient.returnsWith(ZIO.succeed(Nil))
    configuration.getIpHeader.returnsWith(ZIO.succeed("X-Real-IP"))
    // Overridden by the tests that are about the profile.
    configuration.getSecurityProfile.returnsWith(ZIO.succeed(SecurityProfile.standard))
    val pushedAuthorizationRepository = stub[PushedAuthorizationRepository]
    val securityService = stub[SecurityService]
    // Real rather than stubbed: what a request object resolves to is the parser's input, so
    // a stub would leave every assertion about it asserting on the stub's own answer.
    val requestObjectService = RequestObjectService.Impl(
      config,
      configuration,
      InMemoryClientAssertionRepository.make,
    )
    val parser = AuthorizeRequestParser.Impl(
      config,
      configuration,
      pushedAuthorizationRepository,
      requestObjectService,
      securityService,
      schemaValidator,
    )

  def validParams = Map(
    "client_id" -> clientId.toString,
    "redirect_uri" -> redirectUri.encode,
    "response_type" -> "code",
    "scope" -> "openid profile",
    "state" -> "test-state",
    "code_challenge" -> "a" * 43,
    "code_challenge_method" -> "S256",
  )

  private val requestUriReference = RequestUriReference(Array.fill(32)(6.toByte))
  private val requestUri = RequestUri(requestUriReference)
  private val requestUriMac = MAC(Array.fill(32)(7.toByte))
  private val pushedRecord = PushedAuthorizationRecord(clientId, validParams.view.mapValues(List(_)).toMap)

  /** The request as parsed from `extra`, and the request parsed from the parameters it says it is made of: the transport of an sso handoff. */
  def roundTrip(
      extra: Map[String, Chunk[String]],
      client: OAuthClientRecord = clientRecord,
      setup: Env => UIO[Unit] = _ => ZIO.unit,
  ) =
    val env = Env()
    val request = Request.get(URL.root)
    val params = validParams.view.mapValues(Chunk(_)).toMap ++ extra
    for
      _ <- env.configuration.find.succeedsWith(Some(client))
      _ <- setup(env)
      first <- env.parser.validate(params, request).mapError(error => RuntimeException(s"the request as made: $error"))
      carried = CellHandoff.withRegisteredRedirect(first.parameters, client.redirectUris).view.mapValues(Chunk.fromIterable).toMap
      second <-
        env.parser.validate(carried, request).mapError(error => RuntimeException(s"the request as carried ${carried.get("redirect_uri")}: $error"))
    yield (first, second, carried)

  def same(description: String, extra: Map[String, Chunk[String]], client: OAuthClientRecord = clientRecord, setup: Env => UIO[Unit] = _ => ZIO.unit)(
      also: AuthorizeRequest => Boolean = _ => true,
  ) =
    test(description) {
      roundTrip(extra, client, setup).map: (first, second, carried) =>
        assertTrue(first == second, also(second))
    }

  def one(pairs: (String, String)*): Map[String, Chunk[String]] = pairs.map((name, value) => name -> Chunk(value)).toMap

  val encoded = "https://example.com/callback?a=b&c=d%20e&f=%C3%A9#"
  val withEncoded = clientRecord.copy(redirectUris = Set("https://example.com/callback?a=b&c=d%20e"))

  private def roundTripCases: List[Spec[Any, Any]] =
    List(
      same("a redirect URI that needs encoding", one("redirect_uri" -> "https://example.com/callback?a=b&c=d%20e"), withEncoded)(
        // the parsed URL writes itself back normalized, which is why the carried parameter is the registered string (`CellHandoff.withRegisteredRedirect`)
        _.redirectUri.encode == "https://example.com/callback?a=b&c=d+e",
      ),
      same("a state of every character a form can carry", one("state" -> "a b&c=d/é+%?#"))(_.state.exists(_.toString.startsWith("a b&c=d/"))),
      same("a response_mode of query", one("response_mode" -> "query"))(_.responseMode.parameterValue == "query"),
      same("a response_mode of fragment", one("response_mode" -> "fragment"))(_.responseMode.parameterValue == "fragment"),
      same("a code challenge and its method", one("code_challenge" -> ("b" * 43), "code_challenge_method" -> "S256"))(_.codeChallenge.isDefined),
      same("a nonce", one("nonce" -> "n-0S6_WzA2Mj.~"))(_.nonce.isDefined),
      same(
        "claims of a userinfo and an ID token",
        one("claims" -> """{"userinfo":{"name":{"essential":true},"email":null},"id_token":{"acr":{"values":["urn:mfa"]}}}"""),
      )(
        _.requestedClaims.isDefined,
      ),
      same("a DPoP key thumbprint", one("dpop_jkt" -> "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"))(_.dpopJkt.isDefined),
      same(
        "several resources",
        Map("resource" -> Chunk("https://api.example.com", "https://api2.example.com")),
        setup = env =>
          env.configuration.findResource.succeedsWith(Some(ResourceRecord(
            ResourceId("api"),
            tenantId,
            ResourceUri("https://api.example.com"),
            List(clientId),
            internal = false,
          ))),
      )(_.resources.nonEmpty),
      same(
        "authorization details",
        one(
          "authorization_details" -> """[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"},"locations":["https://a.example","https://b.example"]}]""",
        ),
        setup = env =>
          env.configuration.findAuthorizationDetailType.succeedsWith(Some(paymentType)) *>
            env.configuration.findResource.succeedsWith(Some(ResourceRecord(
              ResourceId("a"),
              tenantId,
              ResourceUri("https://a.example"),
              List(clientId),
              internal = false,
            ))),
      )(_.authorizationDetails.exists(_.size == 1)),
      same(
        "acr_values of two values",
        one("acr_values" -> "urn:mfa urn:pwd"),
        setup = _.configuration.getAcrVocabulary.succeedsWith(acrVocabulary("urn:mfa", "urn:pwd")),
      )(
        _.acrValues.exists(_.size == 2),
      ),
      same("ui_locales of three tags in order", one("ui_locales" -> "ru kk en"))(_.uiLocales.contains(List("ru", "kk", "en"))),
      same("a login_hint that is an email", one("login_hint" -> "user@example.com"))(_.loginHint.contains(Left(Email("user@example.com")))),
      same(
        "a login_hint in phone form",
        one("login_hint" -> "+12025551234"),
        setup = _.configuration.getPhoneRegions.succeedsWith(Nil),
      )(_.loginHint.exists(_.isRight)),
      same("an id_token_hint", one("id_token_hint" -> "raw-jwt-value"))(_.idTokenHint.contains("raw-jwt-value")),
      same("a max_age", one("max_age" -> "300"))(_.maxAge.contains(300L)),
      same("a scope of three tokens", one("scope" -> "openid profile email"))(_.scope.size == 3),
      same("prompt of login", one("prompt" -> "login"))(_.prompt == Set(Prompt.login)),
      same("prompt of consent", one("prompt" -> "consent"))(_.prompt == Set(Prompt.consent)),
      same("prompt of login and consent", one("prompt" -> "login consent"))(_.prompt == Set(Prompt.login, Prompt.consent)),
      same("prompt of none", one("prompt" -> "none"))(_.prompt == Set(Prompt.none)),
      same(
        "everything at once",
        one(
          "response_mode" -> "fragment",
          "nonce" -> "n-1",
          "max_age" -> "60",
          "prompt" -> "login consent",
          "ui_locales" -> "kk ru",
          "login_hint" -> "user@example.com",
          "dpop_jkt" -> "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
          "claims" -> """{"id_token":{"auth_time":{"essential":true}}}""",
        ),
      )(_.prompt.size == 2),
    )

  def spec = suite("AuthorizeRequestParser")(
    suite("parse GET")(
      test("successfully parses valid request") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.clientId == clientId) &&
          assertTrue(result.redirectUri == redirectUri) &&
          assertTrue(result.scope == Set(ScopeToken("openid"), ScopeToken("profile"))) &&
          assertTrue(result.state.contains(State("test-state")))
      },
      test("uses all client scopes when scope is omitted") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "scope"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.scope == clientRecord.scope)
      },
      test("fails when client_id is missing") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "client_id"))
        for
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
      test("fails when redirect_uri is not whitelisted") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("redirect_uri" -> "https://attacker.com")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
      // A `client_credentials` client registers no redirect URI at all, which leaves it with
      // nothing an authorization request could match rather than with a wildcard.
      test("fails for a client that registered no redirect URI") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord.copy(redirectUris = Set.empty)))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
      test("successfully parses prompt parameter") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("prompt" -> "login consent")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.prompt == Set(Prompt.login, Prompt.consent))
      },
    ),
    test("retains a registered resource URI for the access-token audience") {
      val env = Env()
      val resourceUri = ResourceUri("https://api.example.com")
      val request = Request.get(URL.root.addQueryParams(validParams + ("resource" -> resourceUri)))
      for
        _ <- env.configuration.find.succeedsWith(Some(clientRecord))
        _ <- env.configuration.findResource.succeedsWith(Some(ResourceRecord(
          ResourceId("api"),
          tenantId,
          resourceUri,
          List(clientId),
          internal = false,
        )))
        result <- env.parser.parse(request)
      yield assertTrue(result.resources == List(resourceUri))
    },
    test("uses public resources and edge when resource is omitted") {
      val env = Env()
      val publicResource = ResourceUri("https://api.example.com")
      val edgeResource = ResourceUri("resource://edge")
      val resources = List(
        ResourceRecord(ResourceId("api"), tenantId, publicResource, List(clientId), internal = false),
        ResourceRecord(ResourceId("internal"), tenantId, ResourceUri("https://internal.example.com"), List(clientId), internal = true),
        ResourceRecord(ResourceId("reports"), tenantId, ResourceUri("https://reports.internal.example.com"), List(clientId), internal = true),
      )
      val request = Request.get(URL.root.addQueryParams(validParams))
      for
        _ <- env.configuration.find.succeedsWith(Some(clientRecord))
        _ <- env.configuration.getResourcesForClient.succeedsWith(resources)
        result <- env.parser.parse(request)
      yield assertTrue(result.resources == List(publicResource, edgeResource))
    },
    test("uses edge when resource is omitted and no internal resources are available") {
      val env = Env()
      val publicResource = ResourceUri("https://api.example.com")
      val request = Request.get(URL.root.addQueryParams(validParams))
      for
        _ <- env.configuration.find.succeedsWith(Some(clientRecord))
        _ <- env.configuration.getResourcesForClient.succeedsWith(List(
          ResourceRecord(ResourceId("api"), tenantId, publicResource, List(clientId), internal = false),
        ))
        result <- env.parser.parse(request)
      yield assertTrue(result.resources == List(publicResource, ResourceUri("resource://edge")))
    },
    test("resolves an internal resource indicator by resource ID") {
      val env = Env()
      val resourceId = ResourceId("internal-api")
      val resourceUri = ResourceUri(s"resource://$resourceId")
      val request = Request.get(URL.root.addQueryParams(validParams + ("resource" -> resourceUri)))
      for
        _ <- env.configuration.find.succeedsWith(Some(clientRecord))
        _ <- env.configuration.findResourceById.succeedsWith(Some(ResourceRecord(
          resourceId,
          tenantId,
          ResourceUri("https://internal.example.com"),
          List(clientId),
          internal = true,
        )))
        result <- env.parser.parse(request)
      yield assertTrue(
        result.resources == List(ResourceUri("resource://internal-api")),
        env.configuration.findResourceById.calls == List((tenantId, resourceId)),
      )
    },
    test("accepts an explicit edge resource") {
      val env = Env()
      val edgeResource = ResourceUri("resource://edge")
      val request = Request.get(URL.root.addQueryParams(validParams + ("resource" -> edgeResource)))
      for
        _ <- env.configuration.find.succeedsWith(Some(clientRecord))
        result <- env.parser.parse(request)
      yield assertTrue(result.resources == List(edgeResource))
    },
    test("rejects edge when combined with an explicit internal resource") {
      val env = Env()
      val edgeResource = ResourceUri("resource://edge")
      val internalResource = ResourceUri("resource://internal-api")
      val request = Request.post(
        URL.root,
        Body.fromURLEncodedForm(Form.fromStrings(
          (validParams.toSeq ++ Seq("resource" -> edgeResource, "resource" -> internalResource))*,
        )),
      )
      for
        _ <- env.configuration.find.succeedsWith(Some(clientRecord))
        result <- env.parser.parse(request).either
      yield assertTrue(result == Left(Error.InvalidTarget(
        clientId,
        redirectUri,
        Some(State("test-state")),
        edgeResource.toString,
        responseMode = ResponseMode.Query,
      )))
    },
    test("rejects a malformed resource value") {
      val env = Env()
      val request = Request.get(URL.root.addQueryParams(validParams + ("resource" -> "not-a-valid-resource")))
      for
        _ <- env.configuration.find.succeedsWith(Some(clientRecord))
        result <- env.parser.parse(request).either
      yield assertTrue(result == Left(Error.InvalidTarget(
        clientId,
        redirectUri,
        Some(State("test-state")),
        "not-a-valid-resource",
        responseMode = ResponseMode.Query,
      )))
    },
    suite("parse POST")(
      test("successfully parses valid form-urlencoded request") {
        val env = Env()
        val request = Request.post(URL.root, Body.fromURLEncodedForm(Form.fromStrings(validParams.toSeq*)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.clientId == clientId)
      },
      test("retains repeated resource parameters") {
        val env = Env()
        val first = ResourceUri("https://api.example.com")
        val second = ResourceUri("https://reports.example.com")
        val body = (validParams.toSeq ++ Seq("resource" -> first, "resource" -> second))
          .map((name, value) => s"$name=${java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8)}")
          .mkString("&")
        val request = Request.post(URL.root, Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findResource.returnsZIO { case (_, resource) =>
            ZIO.succeed(Map(
              first -> ResourceRecord(ResourceId("resource"), tenantId, first, List(clientId), internal = false),
              second -> ResourceRecord(ResourceId("reports"), tenantId, second, List(clientId), internal = false),
            ).get(resource))
          }
          result <- env.parser.parse(request)
        yield assertTrue(result.resources == List(first, second))
      },
      test("splits a single comma-joined resource field, as zio-http produces from a repeated form field") {
        val env = Env()
        val first = ResourceUri("https://api.example.com")
        val second = ResourceUri("resource://internal-api")
        val body = (validParams.toSeq ++ Seq("resource" -> s"$first,$second"))
          .map((name, value) => s"$name=${java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8)}")
          .mkString("&")
        val request = Request.post(URL.root, Body.fromString(body))
          .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findResource.succeedsWith(
            Some(ResourceRecord(ResourceId("resource"), tenantId, first, List(clientId), internal = false)),
          )
          _ <- env.configuration.findResourceById.succeedsWith(
            Some(ResourceRecord(ResourceId("internal-api"), tenantId, ResourceUri("https://internal.example.com"), List(clientId), internal = true)),
          )
          result <- env.parser.parse(request)
        yield assertTrue(result.resources == List(first, second))
      },
    ),
    suite("authorization_details")(
      test("retains details that satisfy the registered type schema") {
        val env = Env()
        val details = """[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"}}]"""
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> details)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findAuthorizationDetailType.succeedsWith(Some(paymentType))
          result <- env.parser.parse(request)
        yield assertTrue(
          result.authorizationDetails.map(_.map(_.`type`)) == Some(List(AuthorizationDetailType("payment_initiation"))),
        )
      },
      test("rejects an unregistered type") {
        val env = Env()
        val details = """[{"type":"unknown_type"}]"""
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> details)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findAuthorizationDetailType.succeedsWith(None)
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidAuthorizationDetails(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "unknown_type - unknown authorization details type",
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects an unknown member of a registered type") {
        val env = Env()
        val details = """[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"},"extra":1}]"""
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> details)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findAuthorizationDetailType.succeedsWith(Some(paymentType))
          result <- env.parser.parse(request).either
        yield assertTrue(result.left.exists {
          case Error.InvalidAuthorizationDetails(_, _, _, reason, _) => reason.startsWith("payment_initiation - ")
          case _ => false
        })
      },
      test("rejects a detail without a type member") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> """[{"actions":["read"]}]""")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidAuthorizationDetails(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "Authorization detail is missing the required type member",
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects a value that is not a JSON array") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> """{"type":"payment_initiation"}""")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidAuthorizationDetails(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "authorization_details must be a JSON array",
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects a location that is not a registered resource") {
        val env = Env()
        val details =
          """[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"},"locations":["https://unknown.example.com"]}]"""
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> details)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findAuthorizationDetailType.succeedsWith(Some(paymentType))
          _ <- env.configuration.findResource.succeedsWith(None)
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidAuthorizationDetails(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "payment_initiation - unknown location - https://unknown.example.com",
          responseMode = ResponseMode.Query,
        )))
      },
      test("accepts a location that is a registered resource") {
        val env = Env()
        val location = ResourceUri("https://api.example.com")
        val details = s"""[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"},"locations":["$location"]}]"""
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> details)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findAuthorizationDetailType.succeedsWith(Some(paymentType))
          _ <- env.configuration.findResource.succeedsWith(
            Some(ResourceRecord(ResourceId("api"), tenantId, location, List(clientId), internal = false)),
          )
          result <- env.parser.parse(request)
        yield assertTrue(result.authorizationDetails.map(_.map(_.locations)) == Some(List(List(location))))
      },
      test("accepts the edge resource indicator as a location, like the resource parameter") {
        val env = Env()
        val edgeResource = ResourceUri("resource://edge")
        val details = s"""[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"},"locations":["$edgeResource"]}]"""
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> details)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findAuthorizationDetailType.succeedsWith(Some(paymentType))
          result <- env.parser.parse(request)
        yield assertTrue(result.authorizationDetails.map(_.map(_.locations)) == Some(List(List(edgeResource))))
      },
      test("rejects the edge resource indicator combined with an internal resource location") {
        val env = Env()
        val edgeResource = ResourceUri("resource://edge")
        val internalResource = ResourceUri("resource://internal-api")
        val details =
          s"""[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"},"locations":["$edgeResource","$internalResource"]}]"""
        val request = Request.get(URL.root.addQueryParams(validParams + ("authorization_details" -> details)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.findAuthorizationDetailType.succeedsWith(Some(paymentType))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidAuthorizationDetails(
          clientId,
          redirectUri,
          Some(State("test-state")),
          s"payment_initiation - unknown location - $edgeResource",
          responseMode = ResponseMode.Query,
        )))
      },
    ),
    suite("state")(
      test("accepts state at the maximum allowed length") {
        val env = Env()
        val state = "a" * 128
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("state" -> state)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.state.contains(State(state)))
      },
      test("fails when state exceeds the maximum allowed length") {
        val env = Env()
        val state = "a" * 129
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("state" -> state)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.StateInvalid(clientId, redirectUri, responseMode = ResponseMode.Query)))
      },
    ),
    suite("scope")(
      test("accepts a subset of the scopes the client is registered for") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("scope" -> "openid")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.scope == Set(ScopeToken("openid")))
      },
      test("rejects a scope the client is not registered for") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("scope" -> "openid phone")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.ScopeNotGranted(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "phone",
          responseMode = ResponseMode.Query,
        )))
      },
      test("names every unregistered scope, not only the first") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("scope" -> "openid phone address")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.ScopeNotGranted(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "address phone",
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects an unregistered scope pushed through /par too") {
        val env = Env()
        val pushedParams = validParams.updated("scope", "openid phone").view.mapValues(List(_)).toMap
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.validate(pushedParams.view.mapValues(Chunk.fromIterable).toMap, Request.get(URL.root)).either
        yield assertTrue(result == Left(Error.ScopeNotGranted(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "phone",
          responseMode = ResponseMode.Query,
        )))
      },
    ),
    suite("code_challenge_method")(
      test("accepts S256") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.codeChallengeMethod.contains(CodeChallengeMethod.S256))
      },
      test("rejects plain, which FAPI 2.0 and OAuth 2.1 forbid") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("code_challenge_method" -> "plain")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMethodInvalid(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "plain",
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects a missing code_challenge_method instead of defaulting to plain") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "code_challenge_method"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMethodMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
    ),
    suite("response_mode")(
      test("defaults to query for the code flow") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.responseMode == ResponseMode.Query)
      },
      test("defaults to fragment for a response type returning an id_token") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("response_type" -> "code id_token", "nonce" -> "test-nonce")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.responseMode == ResponseMode.Fragment)
      },
      test("resolves the JARM shorthand to query.jwt for the code flow") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("response_mode" -> "jwt")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.responseMode == ResponseMode.QueryJwt)
      },
      test("resolves the JARM shorthand to fragment.jwt for a response type returning an id_token") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map(
          "response_type" -> "code id_token",
          "response_mode" -> "jwt",
          "nonce" -> "test-nonce",
        )))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.responseMode == ResponseMode.FragmentJwt)
      },
      test("accepts an explicitly named mode") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("response_mode" -> "fragment.jwt")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.responseMode == ResponseMode.FragmentJwt)
      },
      test("rejects a mode this server does not implement") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("response_mode" -> "form_post")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.ResponseModeInvalid(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "form_post",
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects a query mode for a response type OIDC requires the fragment for") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map(
          "response_type" -> "code id_token",
          "response_mode" -> "query.jwt",
        )))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.ResponseModeInvalid(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "query.jwt",
          responseMode = ResponseMode.Fragment,
        )))
      },
      test("an error raised before the response type is validated still uses the requested mode") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map(
          "response_type" -> "token",
          "response_mode" -> "jwt",
        )))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.UnsupportedResponseType(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "token",
          responseMode = ResponseMode.QueryJwt,
        )))
      },
    ),
    suite("hybrid flow response mode propagation")(
      test("fragment mode on CodeChallengeMethodMissing when response_type=code id_token") {
        val env = Env()
        val hybridParams = validParams ++ Map("response_type" -> "code id_token") - "code_challenge_method"
        val request = Request.get(URL.root.addQueryParams(hybridParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMethodMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Fragment,
        )))
      },
      test("fragment mode on CodeChallengeMissing when response_type=code id_token") {
        val env = Env()
        val hybridParams = validParams ++ Map("response_type" -> "code id_token") - "code_challenge" - "code_challenge_method"
        val request = Request.get(URL.root.addQueryParams(hybridParams))
        for
          // A public client needs PKCE on any profile; a `fapi2` tenant would refuse the hybrid
          // flow itself before this check is reached.
          _ <- env.configuration.find.succeedsWith(Some(clientRecord.copy(authMethod = AuthMethod.none)))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Fragment,
        )))
      },
      test("rejects the hybrid flow for a client of a fapi2 tenant, answering in the fragment") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("response_type" -> "code id_token")))
        for
          _ <- env.configuration.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.UnsupportedResponseType(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "code id_token",
          responseMode = ResponseMode.Fragment,
        )))
      },
      test("still accepts plain code for a client of a fapi2 tenant") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result.exists(_.responseType == NonEmptySet(ResponseTypeEntry.Code)))
      },
      test("query mode on CodeChallengeMethodMissing when response_type=code") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "code_challenge_method"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMethodMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
      test("fragment mode on UnsupportedResponseType when response_type contains id_token") {
        val env = Env()
        val params = validParams.view.mapValues(Chunk(_)).toMap + ("response_type" -> Chunk("id_token"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.validate(params, Request.get(URL.root)).either
        yield assertTrue(result == Left(Error.UnsupportedResponseType(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "id_token",
          responseMode = ResponseMode.Fragment,
        )))
      },
      test("query mode on UnsupportedResponseType when response_type does not contain id_token") {
        val env = Env()
        val params = validParams.view.mapValues(Chunk(_)).toMap + ("response_type" -> Chunk("token"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.validate(params, Request.get(URL.root)).either
        yield assertTrue(result == Left(Error.UnsupportedResponseType(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "token",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fragment mode on MultipleValuesProvided(state) when response_type=code id_token") {
        val env = Env()
        val params = validParams.view.mapValues(Chunk(_)).toMap
          + ("response_type" -> Chunk("code id_token"))
          + ("state" -> Chunk("a", "b"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.validate(params, Request.get(URL.root)).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(clientId, redirectUri, None, "state", responseMode = ResponseMode.Fragment)))
      },
      test("fragment mode on MultipleValuesProvided(response_type) when any value contains id_token") {
        val env = Env()
        val params = validParams.view.mapValues(Chunk(_)).toMap
          + ("response_type" -> Chunk("code id_token", "code"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.validate(params, Request.get(URL.root)).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "response_type",
          responseMode = ResponseMode.Fragment,
        )))
      },
      test("oversized state is not echoed in response_type error") {
        val env = Env()
        val longState = "a" * 129
        val params = validParams.view.mapValues(Chunk(_)).toMap
          + ("response_type" -> Chunk("unsupported"))
          + ("state" -> Chunk(longState))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.validate(params, Request.get(URL.root)).either
        yield assertTrue(result == Left(Error.UnsupportedResponseType(clientId, redirectUri, None, "unsupported", responseMode = ResponseMode.Query)))
      },
      test("ResponseTypeMissing echoes valid state") {
        val env = Env()
        val params = validParams.view.mapValues(Chunk(_)).toMap - "response_type"
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.validate(params, Request.get(URL.root)).either
        yield assertTrue(result == Left(Error.ResponseTypeMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
    ),
    suite("ip")(
      test("extracts the ip from the tenant-configured header") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams)).addHeader("X-Real-IP", "9.9.9.9")
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.ip.contains("9.9.9.9"))
      },
      test("takes the rightmost value for X-Forwarded-For, not one the client wrote on the left") {
        val env = Env()
        env.configuration.getIpHeader.returnsWith(ZIO.succeed("X-Forwarded-For"))
        val request = Request.get(URL.root.addQueryParams(validParams)).addHeader("X-Forwarded-For", "7.7.7.7, 10.0.0.1")
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.ip.contains("10.0.0.1"), !result.ip.contains("7.7.7.7"))
      },
      test("is None when the configured header is absent from the request") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.ip.isEmpty)
      },
    ),
    suite("login_hint")(
      test("parses email login_hint") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "user@example.com")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.loginHint == Some(Left(Email("user@example.com"))))
      },
      test("parses phone login_hint") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "+12025551234")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          result <- env.parser.parse(request)
        yield assertTrue(result.loginHint == Some(Right(Phone("+12025551234"))))
      },
      test("canonicalises a phone login_hint before the prefix check") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "+787011234567")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("KZ", "+7", 10, "7\\d{9}", true)))
          result <- env.parser.parse(request)
        yield assertTrue(result.loginHint == Some(Right(Phone("+77011234567"))))
      },
      test("ignores an email login_hint when the client does not accept email credentials") {
        val env = Env()
        val phoneOnly = clientRecord.copy(authFlow =
          clientRecord.authFlow.map(flow => flow.copy(primary = flow.primary.copy(credentials = List(PrimaryCredential.phone)))),
        )
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "user@example.com")))
        for
          _ <- env.configuration.find.succeedsWith(Some(phoneOnly))
          result <- env.parser.parse(request).either
        yield assertTrue(result.map(_.loginHint) == Right(None))
      },
      test("ignores a phone login_hint when the client does not accept phone credentials") {
        val env = Env()
        val emailOnly = clientRecord.copy(authFlow =
          clientRecord.authFlow.map(flow => flow.copy(primary = flow.primary.copy(credentials = List(PrimaryCredential.email)))),
        )
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "+12025551234")))
        for
          _ <- env.configuration.find.succeedsWith(Some(emailOnly))
          result <- env.parser.parse(request).either
        yield assertTrue(result.map(_.loginHint) == Right(None))
      },
      test("ignores a phone login_hint outside the prefixes the client allows") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "+12025551234")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("KZ", "+7", 10, "7\\d{9}", true)))
          result <- env.parser.parse(request).either
        yield assertTrue(result.map(_.loginHint) == Right(None))
      },
      test("accepts any prefix when the client restricts none") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "+12025551234")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getPhoneRegions.succeedsWith(Nil)
          result <- env.parser.parse(request)
        yield assertTrue(result.loginHint == Some(Right(Phone("+12025551234"))))
      },
      test("ignores a malformed email login_hint") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "not-an-email")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result.map(_.loginHint) == Right(None))
      },
      test("ignores a phone login_hint that is not a valid number") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("login_hint" -> "+1202")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getPhoneRegions.succeedsWith(Nil)
          result <- env.parser.parse(request).either
        yield assertTrue(result.map(_.loginHint) == Right(None))
      },
    ),
    suite("request object (JAR)")(
      test("a fapi2 client's signed object supplies the client, redirect, scope and state") {
        val env = Env()
        for
          _ <- jarSetup(env, profile = SecurityProfile.fapi2)
          result <- env.parser.parse(jarRequest(signedObject()))
        yield assertTrue(
          result.clientId == clientId,
          result.redirectUri == redirectUri,
          result.scope == Set(ScopeToken("openid"), ScopeToken("profile")),
          result.state.contains(State("from-the-object")),
        )
      },
      test("only the object counts: a query parameter that contradicts or adds to it is ignored") {
        val env = Env()
        for
          _ <- jarSetup(env)
          request = jarRequest(signedObject(), "scope" -> "openid email", "nonce" -> "injected-nonce")
          result <- env.parser.parse(request)
        yield assertTrue(
          result.scope == Set(ScopeToken("openid"), ScopeToken("profile")),
          result.nonce.isEmpty,
        )
      },
      test("the same object presented twice is refused the second time (standard tenant)") {
        val env = Env()
        for
          _ <- jarSetup(env)
          request = jarRequest(signedObject("jti" -> Json.Str("single-use")))
          first <- env.parser.parse(request).either
          replay <- env.parser.parse(request).either
        yield assertTrue(first.isRight, replay == Left(Error.InvalidRequestObject("jti replayed")))
      },
      // The cases below flip the profile on one environment. The replay guard is shared, which is
      // safe only because the fapi2 refusal happens before the jti is recorded.
      test("an object with no jti is refused under fapi2 and admitted under standard") {
        val anonymous = signedObjectWithout(Set("jti"))
        val env = Env()
        for
          _ <- jarSetup(env, profile = SecurityProfile.fapi2)
          strict <- env.parser.parse(jarRequest(anonymous)).either
          _ <- jarSetup(env, profile = SecurityProfile.standard)
          lenient <- env.parser.parse(jarRequest(anonymous)).either
        yield assertTrue(strict == Left(Error.InvalidRequestObject("no jti")), lenient.isRight)
      },
      test("an object with no nbf is refused under fapi2 and admitted under standard") {
        val undated = signedObjectWithout(Set("nbf"))
        val env = Env()
        for
          _ <- jarSetup(env, profile = SecurityProfile.fapi2)
          strict <- env.parser.parse(jarRequest(undated)).either
          _ <- jarSetup(env, profile = SecurityProfile.standard)
          lenient <- env.parser.parse(jarRequest(undated)).either
        yield assertTrue(
          strict == Left(Error.InvalidRequestObject(RequestObject.Error.MissingClaim("nbf").toString)),
          lenient.isRight,
        )
      },
      test("the audience rule follows the tenant's profile: the endpoint URL passes under standard only") {
        val issuer = TestEnvConfig.coreConfig.jwt.issuer
        val addressedToEndpoint = signedObject("aud" -> Json.Str(issuer + "/authorize"), "jti" -> Json.Str("aud-1"))
        val env = Env()
        for
          _ <- jarSetup(env, profile = SecurityProfile.fapi2)
          strict <- env.parser.parse(jarRequest(addressedToEndpoint)).either
          _ <- jarSetup(env, profile = SecurityProfile.standard)
          lenient <- env.parser.parse(jarRequest(addressedToEndpoint)).either
        yield assertTrue(
          strict == Left(Error.InvalidRequestObject(RequestObject.Error.AudienceMismatch.toString)),
          lenient.isRight,
        )
      },
      test("a standard-profile issuer is matched as configured, or with /authorize appended to it verbatim") {
        val config = TestEnvConfig.coreConfig
        val env = Env()
        val service = RequestObjectService.Impl(
          config = config.copy(jwt = config.jwt.copy(issuer = "https://id.example/")),
          configurationService = env.configuration,
          replayGuard = InMemoryClientAssertionRepository.make,
        )
        def resolve(aud: String) =
          service.resolve(Map(
            "client_id" -> Chunk(clientId.toString),
            "request" -> Chunk(signedObject("aud" -> Json.Str(aud))),
          )).either
        val mismatch = Left(Error.InvalidRequestObject(RequestObject.Error.AudienceMismatch.toString))
        for
          _ <- jarSetup(env)
          issuerAsConfigured <- resolve("https://id.example/")
          appended <- resolve("https://id.example//authorize")
          withoutSlash <- resolve("https://id.example")
          normalisedEndpoint <- resolve("https://id.example/authorize")
          trailingSlash <- resolve("https://id.example//authorize/")
        yield assertTrue(
          issuerAsConfigured.isRight,
          appended.isRight,
          withoutSlash == mismatch,
          normalisedEndpoint == mismatch,
          trailingSlash == mismatch,
        )
      },
      test("a numeric claim arrives as the parameter it stands for") {
        val env = Env()
        for
          _ <- jarSetup(env)
          result <- env.parser.parse(jarRequest(signedObject("max_age" -> Json.Num(300))))
        yield assertTrue(result.maxAge.contains(300L))
      },
      test("an object naming another client than the request around it is refused") {
        val env = Env()
        for
          _ <- jarSetup(env)
          result <- env.parser.parse(jarRequest(signedObject("client_id" -> Json.Str("other-client")))).either
        yield assertTrue(result == Left(Error.InvalidRequestObject(RequestObject.Error.ClientIdMismatch.toString)))
      },
      test("an object signed with a key the client never registered is refused") {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(Curve.P_256.toECParameterSpec)
        val foreignKey = generator.generateKeyPair().getPrivate.asInstanceOf[ECPrivateKey]
        val env = Env()
        for
          _ <- jarSetup(env)
          result <- env.parser.parse(jarRequest(requestObject(requestObjectClaims()*)(foreignKey))).either
        yield assertTrue(result == Left(Error.InvalidRequestObject(RequestObject.Error.InvalidSignature.toString)))
      },
      test("an object from a client that registered no key is refused") {
        val env = Env()
        for
          _ <- jarSetup(env, client = clientRecord)
          result <- env.parser.parse(jarRequest(signedObject())).either
        yield assertTrue(result == Left(Error.InvalidRequestObject("the client has no usable registered JWK Set")))
      },
      test("a request parameter sent twice is refused") {
        val env = Env()
        for
          _ <- jarSetup(env)
          result <- env.requestObjectService.resolve(Map(
            "client_id" -> Chunk(clientId.toString),
            "request" -> Chunk(signedObject(), signedObject()),
          )).either
        yield assertTrue(result == Left(Error.InvalidRequestObject("the request parameter was sent more than once")))
      },
      test("an object without exactly one client_id beside it is refused before any lookup") {
        val env = Env()
        for
          _ <- jarSetup(env)
          missing <- env.requestObjectService.resolve(Map("request" -> Chunk(signedObject()))).either
          doubled <- env.requestObjectService.resolve(Map(
            "client_id" -> Chunk(clientId.toString, clientId.toString),
            "request" -> Chunk(signedObject()),
          )).either
        yield assertTrue(
          missing == Left(Error.InvalidRequestObject("no single client_id accompanies the request object")),
          doubled == Left(Error.InvalidRequestObject("no single client_id accompanies the request object")),
          env.configuration.find.calls.isEmpty,
        )
      },
      test("a client the configuration does not know is refused") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(None)
          result <- env.requestObjectService.resolve(Map(
            "client_id" -> Chunk(clientId.toString),
            "request" -> Chunk(signedObject()),
          )).either
        yield assertTrue(result == Left(Error.InvalidRequestObject("no such client")))
      },
      test("a plain request is left alone by the request object step") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(Request.get(URL.root.addQueryParams(validParams)))
        yield assertTrue(
          result.clientId == clientId,
          env.configuration.getRequestObjectSigningAlgorithms.calls.isEmpty,
        )
      },
    ),
    suite("registered request form")(
      test("refuses a plain request from a client that registered require_signed_request_object") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientWithJwks.copy(requireSignedRequestObject = true)))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.SignedRequestObjectRequired(
          clientId,
          redirectUri,
          Some(State("test-state")),
          ResponseMode.Query,
        )))
      },
      test("accepts a signed request object from a client that registered require_signed_request_object") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request" -> requestObject(requestObjectClaims()*)(),
        )))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientWithJwks.copy(requireSignedRequestObject = true)))
          _ <- env.configuration.getRequestObjectSigningAlgorithms.succeedsWith(Set(ClientAssertion.Algorithm.ES256))
          _ <- env.configuration.getClientAssertionMaxLifetime.succeedsWith(5.minutes)
          result <- env.parser.parse(request)
        yield assertTrue(result.clientId == clientId)
      },
      test("accepts a pushed request from a client that registered require_signed_request_object") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> requestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          _ <- env.configuration.find.succeedsWith(Some(clientWithJwks.copy(requireSignedRequestObject = true)))
          result <- env.parser.parse(request)
        yield assertTrue(result.clientId == clientId)
      },
      test("refuses an unpushed request from a client that registered require_pushed_authorization_requests") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord.copy(requirePushedAuthorizationRequests = true)))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.PushedAuthorizationRequired(
          clientId,
          redirectUri,
          Some(State("test-state")),
          ResponseMode.Query,
        )))
      },
      test("refuses a request object sent straight to /authorize by a client that must push") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request" -> requestObject(requestObjectClaims()*)(),
        )))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientWithJwks.copy(requirePushedAuthorizationRequests = true)))
          _ <- env.configuration.getRequestObjectSigningAlgorithms.succeedsWith(Set(ClientAssertion.Algorithm.ES256))
          _ <- env.configuration.getClientAssertionMaxLifetime.succeedsWith(5.minutes)
          result <- env.parser.parse(request).either
        yield assertTrue(result.left.map(_.getClass) == Left(classOf[Error.PushedAuthorizationRequired]))
      },
      test("accepts a pushed request from a client that registered require_pushed_authorization_requests") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> requestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          _ <- env.configuration.find.succeedsWith(Some(clientRecord.copy(requirePushedAuthorizationRequests = true)))
          result <- env.parser.parse(request)
        yield assertTrue(result.clientId == clientId)
      },
      test("leaves a client that registered neither requirement alone") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.clientId == clientId)
      },
    ),
    suite("request_uri")(
      test("replaces the request payload with the pushed one") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> requestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(
          result.clientId == clientId,
          result.redirectUri == redirectUri,
          result.state == Some(State("test-state")),
          env.pushedAuthorizationRepository.consume.calls.map(_.toSeq) == List(requestUriMac.toSeq),
        )
      },
      test("ignores parameters sent alongside the request_uri") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> requestUri,
          "scope" -> "openid profile email",
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.scope == Set(ScopeToken("openid"), ScopeToken("profile")))
      },
      test("fails when the request_uri is unknown or expired") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> requestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(None)
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
      // versolauth/versola#547 §6.2: a reference issued under a cell is looked up by the MAC of
      // the whole routed reference, and one issued before the deployment became a cell by the
      // MAC of its bare bytes -- both redeem, each the way it was stored.
      test("resolves a request_uri whose reference carries a routing key") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val routedReference = RequestUriReference.issue(Some(TestEnvConfig.cellId), Array.fill(32)(6.toByte))
        val routedRequestUri = RequestUri(routedReference)
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> routedRequestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(
          routedRequestUri.startsWith(s"${RequestUri.Prefix}v1.${TestEnvConfig.cellId}."),
          result.clientId == clientId,
          env.securityService.mac.calls.map(_._1.toSeq) == List(routedReference.toSeq),
          env.pushedAuthorizationRepository.consume.calls.map(_.toSeq) == List(requestUriMac.toSeq),
        )
      },
      test("still resolves a request_uri issued without a routing key once the deployment is a cell") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> requestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(
          result.clientId == clientId,
          env.securityService.mac.calls.map(_._1.toSeq) == List(requestUriReference.toSeq),
        )
      },
      test("fails when the request_uri announces a routing key it does not spell") {
        val env = Env(TestEnvConfig.cellCoreConfig)
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> s"${RequestUri.Prefix}v1.KZ-1.${versola.util.Base64.urlEncode(requestUriReference)}",
        )))
        for
          result <- env.parser.parse(request).either
        yield assertTrue(
          result == Left(Error.BadRequest),
          env.pushedAuthorizationRepository.consume.calls.isEmpty,
        )
      },
      test("fails when the request_uri is not a pushed request reference") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> clientId.toString,
          "request_uri" -> "https://client.example.org/request.jwt",
        )))
        for
          result <- env.parser.parse(request).either
        yield assertTrue(
          result == Left(Error.BadRequest),
          env.pushedAuthorizationRepository.consume.calls.isEmpty,
        )
      },
      test("fails when the request_uri was pushed by another client") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "client_id" -> "other-client",
          "request_uri" -> requestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
      test("fails when client_id is missing alongside a request_uri") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(Map(
          "request_uri" -> requestUri,
        )))
        for
          _ <- env.securityService.mac.succeedsWith(requestUriMac)
          _ <- env.pushedAuthorizationRepository.consume.succeedsWith(Some(pushedRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
    ),
    suite("paramsFromForm")(
      test("splits the repeatable resource field but keeps other fields single-valued") {
        val form = Form.fromStrings(
          "client_id" -> "test-client",
          "resource" -> "https://a.example,https://b.example",
        )
        val params = AuthorizeRequestParser.paramsFromForm(form)
        assertTrue(
          params("client_id") == Chunk("test-client"),
          params("resource") == Chunk("https://a.example", "https://b.example"),
        )
      },
    ),
    suite("code_challenge")(
      test("a fapi2 client that omits code_challenge is refused") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "code_challenge"))
        for
          _ <- env.configuration.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
      test("a confidential client of a standard tenant may omit PKCE") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "code_challenge" - "code_challenge_method"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.codeChallenge.isEmpty, result.codeChallengeMethod.isEmpty)
      },
      test("a standard tenant's client that sends a challenge is still held to it") {
        val env = Env()
        val invalid = "a" * 42
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("code_challenge" -> invalid)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeInvalid(
          clientId,
          redirectUri,
          Some(State("test-state")),
          invalid,
          responseMode = ResponseMode.Query,
        )))
      },
      test("a standard tenant's client that sends a method without a challenge is refused") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "code_challenge"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
      test("a public client of a standard tenant must still send PKCE") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "code_challenge" - "code_challenge_method"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord.copy(authMethod = AuthMethod.none)))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
      test("an edge-fronted native client of a standard tenant must still send PKCE") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "code_challenge" - "code_challenge_method"))
        val native = clientRecord.copy(
          authMethod = AuthMethod.tls_client_auth,
          applicationType = versola.oauth.client.model.ApplicationType.native,
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(native))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects an invalid code_challenge") {
        val env = Env()
        val invalid = "a" * 42
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("code_challenge" -> invalid)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.CodeChallengeInvalid(
          clientId,
          redirectUri,
          Some(State("test-state")),
          invalid,
          responseMode = ResponseMode.Query,
        )))
      },
    ),
    suite("response_type")(
      test("accepts code id_token") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("response_type" -> "code id_token", "nonce" -> "test-nonce")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.responseType == NonEmptySet(ResponseTypeEntry.Code, ResponseTypeEntry.IdToken))
      },
      test("rejects an unsupported response_type") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("response_type" -> "token")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.UnsupportedResponseType(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "token",
          responseMode = ResponseMode.Query,
        )))
      },
      test("rejects a missing response_type") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams - "response_type"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.ResponseTypeMissing(
          clientId,
          redirectUri,
          Some(State("test-state")),
          responseMode = ResponseMode.Query,
        )))
      },
    ),
    suite("claims")(
      test("parses a valid claims JSON object") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("claims" -> """{"userinfo":{},"id_token":{}}""")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.requestedClaims == Some(RequestedClaims(Map.empty, Map.empty)))
      },
      // OIDC Core §5.5: a request may name just one of the two members. The conformance suite's
      // oidcc-claims-essential sends exactly this, and was told "must be valid JSON".
      test("accepts a request that names only the userinfo member") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(
          validParams ++ Map("claims" -> """{"userinfo":{"name":{"essential":true}}}"""),
        ))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(
          result.requestedClaims == Some(RequestedClaims(
            userinfo = Map(Claim("name") -> ClaimRequest(Some(true), None, None)),
            idToken = Map.empty,
          )),
        )
      },
      test("accepts a request that names only the id_token member") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(
          validParams ++ Map("claims" -> """{"id_token":{"email":{"essential":true}}}"""),
        ))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(
          result.requestedClaims == Some(RequestedClaims(
            userinfo = Map.empty,
            idToken = Map(Claim("email") -> ClaimRequest(Some(true), None, None)),
          )),
        )
      },
      // §5.5.1: `null` means the claim is requested with no constraints.
      test("reads a null claim request as the claim with no constraints") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(
          validParams ++ Map("claims" -> """{"userinfo":{"nickname":null,"email":{"essential":true}}}"""),
        ))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(
          result.requestedClaims == Some(RequestedClaims(
            userinfo = Map(
              Claim("nickname") -> ClaimRequest.default,
              Claim("email") -> ClaimRequest(Some(true), None, None),
            ),
            idToken = Map.empty,
          )),
        )
      },
      // §5.5: `userinfo` and `id_token` are objects when present. Only an individual claim's value may be
      // null, so a null *member* is a malformed request, not an empty one.
      test("rejects a claims object whose member is null") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("claims" -> """{"userinfo":null}""")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidClaims(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
      },
      test("still rejects a claims object whose member is not an object") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("claims" -> """{"userinfo":"name"}""")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidClaims(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
      },
      test("rejects claims that are not valid JSON") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("claims" -> "not-json")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.InvalidClaims(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
      },
    ),
    suite("ui_locales")(
      test("splits ui_locales into a list") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("ui_locales" -> "en fr")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.uiLocales == Some(List("en", "fr")))
      },
    ),
    suite("nonce")(
      test("captures the nonce parameter") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("nonce" -> "abc123")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.nonce == Some(Nonce("abc123")))
      },
      test("nonce is optional for the code flow") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.nonce.isEmpty)
      },
      test("nonce is required when response_type includes id_token") {
        val env = Env()
        val hybridParams = validParams ++ Map("response_type" -> "code id_token")
        val request = Request.get(URL.root.addQueryParams(hybridParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.NonceMissing(clientId, redirectUri, Some(State("test-state")), ResponseMode.Fragment)))
      },
      test("nonce is accepted when response_type includes id_token") {
        val env = Env()
        val hybridParams = validParams ++ Map("response_type" -> "code id_token", "nonce" -> "n1")
        val request = Request.get(URL.root.addQueryParams(hybridParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.nonce == Some(Nonce("n1")))
      },
    ),
    suite("what is carried to the cell that holds the session (AuthorizeRequest.parameters) is the same request when it is read again")(
      roundTripCases*,
    ),
    suite("dpop_jkt")(
      test("captures a thumbprint the request commits its code to") {
        val env = Env()
        val jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("dpop_jkt" -> jkt)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.dpopJkt == Some(jkt))
      },
      test("leaves the request uncommitted when the parameter is absent") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.dpopJkt.isEmpty)
      },
      test("rejects a value no JWK thumbprint could equal") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("dpop_jkt" -> "not-a-thumbprint")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.DpopJktInvalid(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
      },
      test("rejects a thumbprint of the wrong length for SHA-256") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("dpop_jkt" -> ("a" * 42))))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.DpopJktInvalid(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
      },
      // 43 base64url characters carry 258 bits, two more than a SHA-256 digest's 256, so a
      // canonical thumbprint's last character always has its low 2 bits zero -- one of 16
      // symbols, not the full alphabet. 'I' (the real thumbprint's last character, above) is
      // one of them; 'B' is not, and `computeThumbprint` can never produce it there, so this
      // value could never equal a proof's `jkt` and must be refused here rather than stranding
      // the code it would be attached to.
      test("rejects a thumbprint whose last character no canonical thumbprint ends with") {
        val env = Env()
        val jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4B"
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("dpop_jkt" -> jkt)))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.DpopJktInvalid(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
      },
    ),
    suite("prompt")(
      test("accepts prompt=none alone") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("prompt" -> "none")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.prompt == Set(Prompt.none))
      },
      test("rejects prompt=none combined with other values") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("prompt" -> "none login")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.PromptInvalid(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
      },
      test("ignores unrecognized prompt tokens") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("prompt" -> "bogus")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.prompt == Set.empty)
      },
    ),
    suite("repeated parameters in a POST body (RFC 6749 §3.1)")(
      test("refuses a parameter that occurs twice, with the same value too") {
        val env = Env()
        val body = (validParams.map((k, v) => s"$k=${java.net.URLEncoder.encode(v, "UTF-8")}").toList :+ "state=other").mkString("&")
        val request = Request.post(URL.root, Body.fromString(body))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result.left.exists(_.isInstanceOf[Error.MultipleValuesProvided]))
      },
      test("accepts the same request with each parameter once") {
        val env = Env()
        val body = validParams.map((k, v) => s"$k=${java.net.URLEncoder.encode(v, "UTF-8")}").mkString("&")
        val request = Request.post(URL.root, Body.fromString(body))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.state == Some(State("test-state")))
      },
    ),
    suite("max_age")(
      test("parses a numeric max_age") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("max_age" -> "3600")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.maxAge == Some(3600L))
      },
      test("accepts max_age=0, which is a re-authentication request (OIDC Core §3.1.2.1)") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("max_age" -> "0")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.maxAge == Some(0L))
      },
      test("treats an empty max_age as omitted (RFC 6749 §3.1)") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("max_age" -> "")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.maxAge == None)
      },
      suite("refuses a max_age that is not a non-negative whole number with invalid_request")(
        List("not-a-number", "-1", "1.5", "1e3", "3600s").map(value =>
          test(s"max_age=$value") {
            val env = Env()
            val request = Request.get(URL.root.addQueryParams(validParams ++ Map("max_age" -> value)))
            for
              _ <- env.configuration.find.succeedsWith(Some(clientRecord))
              result <- env.parser.parse(request).either
            yield assertTrue(result == Left(Error.MaxAgeInvalid(clientId, redirectUri, Some(State("test-state")), responseMode = ResponseMode.Query)))
          },
        )*,
      ),
      test("refuses a max_age sent more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("max_age", "10").addQueryParam("max_age", "20"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "max_age",
          responseMode = ResponseMode.Query,
        )))
      },
    ),
    suite("acr_values")(
      test("parses acr_values into a list of Acr") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("acr_values" -> "urn:mfa urn:pwd")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getAcrVocabulary.succeedsWith(acrVocabulary("urn:mfa", "urn:pwd"))
          result <- env.parser.parse(request)
        yield assertTrue(result.acrValues == Some(NonEmptyList(Acr("urn:mfa"), Acr("urn:pwd"))))
      },
      // OIDC Core §3.1.2.1: acr_values is voluntary. A value the tenant does not define can
      // never be satisfied, so it is dropped; the oidcc-ensure-request-with-acr-values-succeeds
      // conformance test sends `1 2` and expects the login to go ahead.
      test("refuses an empty acr_values, which names no value at all") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("acr_values" -> "")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.NoValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "acr_values",
          responseMode = ResponseMode.Query,
        )))
      },
      test("drops an acr value the tenant does not define, keeping the ones it does") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("acr_values" -> "1 urn:mfa")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getAcrVocabulary.succeedsWith(acrVocabulary("urn:mfa"))
          result <- env.parser.parse(request)
        yield assertTrue(result.acrValues == Some(NonEmptyList(Acr("urn:mfa"))))
      },
      test("treats acr_values as absent when the tenant defines none of them") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("acr_values" -> "1 2")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getAcrVocabulary.succeedsWith(acrVocabulary("urn:mfa"))
          result <- env.parser.parse(request)
        yield assertTrue(result.acrValues.isEmpty)
      },
      test("keeps a class the server defines itself even when the tenant's vocabulary does not") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("acr_values" -> "1 sensitive")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getAcrVocabulary.succeedsWith(Map.empty)
          result <- env.parser.parse(request)
        yield assertTrue(result.acrValues == Some(NonEmptyList(AcrResolutionService.Sensitive)))
      },
    ),
    suite("id_token_hint")(
      test("captures the id_token_hint parameter") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("id_token_hint" -> "raw-jwt-value")))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.idTokenHint == Some("raw-jwt-value"))
      },
    ),
    suite("user_agent")(
      test("captures the User-Agent header") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams)).addHeader("User-Agent", "TestAgent/1.0")
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.userAgent == Some("TestAgent/1.0"))
      },
    ),
    suite("cookies")(
      test("parses a signed session cookie") {
        val env = Env()
        val sessionId = SessionId(Array.fill(32)(1.toByte))
        val cookie = SessionCookie(sessionId, 1.hour, TestEnvConfig.coreConfig.security.sessionCookieSecret, cell = None)
        val request = Request.get(URL.root.addQueryParams(validParams))
          .addCookie(Cookie.Request(SessionCookie.name, cookie.content))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.sessionId.map(_.toSeq) == Some(sessionId.toSeq))
      },
      test("parses a signed user agent cookie") {
        val env = Env()
        val userAgentId = UserAgentId(UUID.fromString("018f0f2a-1c7b-7000-8000-000000000001"))
        val userAgentData = UserAgentData(
          userAgent = Some("Mozilla/5.0"),
          userId = UserId(UUID.fromString("00000000-0000-7000-8000-000000000001")),
          details = UserAgentDetails(None, None, None, None),
        )
        val cookie = UserAgentCookie(userAgentId, userAgentData, 180.days, TestEnvConfig.coreConfig.security.userAgentCookieSecret)
        val request = Request.get(URL.root.addQueryParams(validParams))
          .addCookie(Cookie.Request(UserAgentCookie.name, cookie.content))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request)
        yield assertTrue(result.userAgentCookie == Some(UserAgentCookiePayload(userAgentId, userAgentData)))
      },
    ),
    suite("redirect_uri")(
      test("rejects a relative redirect_uri") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("redirect_uri" -> "/callback")))
        for result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
      test("rejects a redirect_uri containing a fragment") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams ++ Map("redirect_uri" -> "https://example.com/callback#section")))
        for result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
      test("fails when redirect_uri is provided more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("redirect_uri", "https://other.example"))
        for result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
    ),
    suite("client_id")(
      test("fails when client_id is provided more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("client_id", "other-client"))
        for result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.BadRequest))
      },
    ),
    suite("multiple values provided")(
      test("fails when state is provided more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("state", "another"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(clientId, redirectUri, None, "state", responseMode = ResponseMode.Query)))
      },
      test("fails when response_type is provided more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("response_type", "code"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "response_type",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when code_challenge is provided more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("code_challenge", "a" * 43))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "code_challenge",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when code_challenge_method is provided more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("code_challenge_method", "S256"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "code_challenge_method",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when scope is provided more than once") {
        val env = Env()
        val request = Request.get(URL.root.addQueryParams(validParams).addQueryParam("scope", "openid"))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "scope",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when ui_locales is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("ui_locales" -> "en")).addQueryParam("ui_locales", "fr"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "ui_locales",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when claims is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("claims" -> "{}")).addQueryParam("claims", "{}"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "claims",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when nonce is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("nonce" -> "n1")).addQueryParam("nonce", "n2"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "nonce",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when prompt is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("prompt" -> "login")).addQueryParam("prompt", "consent"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "prompt",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when max_age is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("max_age" -> "60")).addQueryParam("max_age", "120"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "max_age",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when acr_values is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("acr_values" -> "urn:mfa")).addQueryParam("acr_values", "urn:pwd"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "acr_values",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when login_hint is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("login_hint" -> "user@example.com")).addQueryParam("login_hint", "user2@example.com"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "login_hint",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when id_token_hint is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("id_token_hint" -> "jwt-1")).addQueryParam("id_token_hint", "jwt-2"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "id_token_hint",
          responseMode = ResponseMode.Query,
        )))
      },
      test("fails when authorization_details is provided more than once") {
        val env = Env()
        val request = Request.get(
          URL.root.addQueryParams(validParams ++ Map("authorization_details" -> "[]")).addQueryParam("authorization_details", "[]"),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          result <- env.parser.parse(request).either
        yield assertTrue(result == Left(Error.MultipleValuesProvided(
          clientId,
          redirectUri,
          Some(State("test-state")),
          "authorization_details",
          responseMode = ResponseMode.Query,
        )))
      },
    ),
  )
