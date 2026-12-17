package versola.oauth.client

import versola.auth.TestEnvConfig
import versola.oauth.client.model.{AuthMethod, ClientId, ConsentFlow, ScopeToken, TenantId}
import versola.util.*
import versola.util.theme.{Background, BrandColor, Shape, ThemeOverrides}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.{PrivateKey, PublicKey}
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey

object OAuthClientSyncClientSpec extends ZIOSpecDefault:
  private case class SignedClaims(iss: String, sub: String, aud: List[String]) derives JsonDecoder

  private val config = TestEnvConfig.coreConfig
  private val configLayer = ZLayer.succeed(config)

  private case class EncodedClient(
      id: ClientId,
      tenantId: TenantId,
      clientName: Map[String, String],
      redirectUris: Set[String],
      scope: Set[ScopeToken],
      secret: Option[String],
      previousSecret: Option[String],
      accessTokenTtl: Duration,
      refreshTokenTtl: Duration,
      theme: String,
      otpTemplateId: String,
      frontChannelLogoutUri: Option[String],
      frontChannelLogoutSessionRequired: Boolean,
      logoUri: Option[String],
      policyUri: Option[String],
      tosUri: Option[String],
      consentFlow: Option[ConsentFlow],
      dpopBoundAccessTokens: Boolean,
      dpopSigningAlgs: Set[String],
      authMethod: AuthMethod,
      certificateBoundAccessTokens: Boolean,
      requireSignedRequestObject: Boolean,
      requirePushedAuthorizationRequests: Boolean,
      applicationType: String,
      themeOverrides: Option[ThemeOverrides],
  ) derives JsonCodec
  private case class EncodedClientsSyncResponse(clients: Vector[EncodedClient]) derives JsonCodec

  /** A `client_credentials` client: no redirect URI, since it runs no redirect-based flow. */
  private val serviceClient = EncodedClient(
    ClientId("service"),
    TenantId("default"),
    Map("en" -> "Service"),
    Set.empty,
    Set(ScopeToken.OpenId),
    None,
    None,
    300.seconds,
    7776000.seconds,
    "default",
    "default",
    None,
    false,
    None,
    None,
    None,
    None,
    false,
    Set.empty,
    AuthMethod.client_secret,
    false,
    false,
    false,
    "web",
    themeOverrides = None,
  )

  private val tokenLayer: ZLayer[Client, Throwable, CentralSyncTokenService] = ZLayer.fromZIO(
    for
      client <- ZIO.service[Client]
      token <- JWT.serialize(
        JWT.Claims("auth", "internal-auth", List("central"), Json.Obj()),
        10.minutes,
        TestEnvConfig.signedBy(TestEnvConfig.authKeyPair),
      )
    yield new CentralSyncTokenService:
      override def getToken: UIO[String] = ZIO.succeed(token)
      override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] = syncRequest(request)
      override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] =
        client.request(request.addHeader(Header.Authorization.Bearer(token))),
  )

  /** The private-key operations of the spec's [[SecurityService]]: what a sync costs. */
  private val privateKeyOperations = AtomicInteger(0)

  private val securityLayer = ZLayer.make[SecurityService](SecureRandom.live, SecurityService.live).map: environment =>
    val underlying = environment.get[SecurityService]
    ZEnvironment[SecurityService](new SecurityService:
      override def encryptAes256(data: Array[Byte], key: SecretKey) = underlying.encryptAes256(data, key)
      override def decryptAes256(data: Array[Byte], key: SecretKey) = underlying.decryptAes256(data, key)
      override def encryptRsa(data: Array[Byte], key: PublicKey) = underlying.encryptRsa(data, key)
      override def decryptRsa(data: Array[Byte], key: PrivateKey) =
        ZIO.succeed(privateKeyOperations.incrementAndGet()) *> underlying.decryptRsa(data, key)
      override def mac(secret: Secret, key: Array[Byte]) = underlying.mac(secret, key)
      override def hashPassword(password: Secret, salt: Salt, pepper: Secret.Bytes16) = underlying.hashPassword(password, salt, pepper)
      override def generateRsaKeyPair = underlying.generateRsaKeyPair
      override def generateEcKeyPair = underlying.generateEcKeyPair
      // sealing is the central's side of the sync: the real service draws its session key from its SecureRandom
      override def encryptRsaHybrid(data: Array[Byte], key: PublicKey) = underlying.encryptRsaHybrid(data, key)
      override def hybridSealer(key: PublicKey) = underlying.hybridSealer(key))

  private def encryptedTo(pair: RsaKeyPair, secret: Secret): ZIO[SecurityService, Throwable, String] =
    ZIO.serviceWithZIO[SecurityService](_.encryptRsaHybrid(secret, pair.publicKey)).map(Base64.urlEncode)

  def spec = suite("OAuthClientsClient")(
    // The payload carries every client in one document, `serviceClient` among them: a
    // `redirectUris` that insisted on at least one entry would not just misread that
    // client, it would fail the decode and leave auth holding no clients at all.
    test("fetch synced clients with bearer token and map decrypted secrets") {
      val currentSecret = Secret.fromString("current-secret")
      val previousSecret = Secret.fromString("previous-secret")
      for
        encryptedCurrent <- encryptedTo(TestEnvConfig.authKeyPair, currentSecret)
        encryptedPrevious <- encryptedTo(TestEnvConfig.authKeyPair, previousSecret)
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request] { request =>
            seen.set(Some(request)).as(
              Response.json(
                EncodedClientsSyncResponse(
                  Vector(
                    EncodedClient(
                      ClientId("web-app"),
                      TenantId("default"),
                      Map("en" -> "Web App", "de" -> "Web-Anwendung"),
                      Set("https://example.com/callback"),
                      Set(ScopeToken.OpenId, ScopeToken("profile")),
                      Some(encryptedCurrent),
                      Some(encryptedPrevious),
                      300.seconds,
                      7776000.seconds,
                      "default",
                      "default",
                      Some("https://example.com/frontchannel-logout"),
                      true,
                      Some("https://example.com/logo.png"),
                      Some("https://example.com/privacy"),
                      Some("https://example.com/terms"),
                      Some(ConsentFlow(
                        allowPartial = true,
                        rememberDuration = Some(30.days),
                        requiredScopes = Set(ScopeToken("profile")),
                        offlineAccessOptional = false,
                      )),
                      true,
                      Set.empty,
                      AuthMethod.client_secret,
                      false,
                      false,
                      false,
                      "web",
                      themeOverrides =
                        Some(ThemeOverrides(
                          brand = BrandColor.parse("#112233").toOption,
                          shape = Some(Shape.sharp),
                          surface = None,
                          mode = None,
                          background = Some(Background.horizon),
                        )),
                    ),
                    serviceClient,
                  ),
                ).toJson,
              ),
            )
          }.toRoutes,
        )
        service <- ZIO.service[OAuthClientSyncClient]
        result <- service.getAll
        request <- seen.get.someOrFail(new RuntimeException("No request captured"))
        token <- ZIO.fromOption(request.header(Header.Authorization).collect { case Header.Authorization.Bearer(v) => v.stringValue })
          .orElseFail(new RuntimeException("Missing bearer token"))
        claims <- JWT.deserialize[SignedClaims](token, TestEnvConfig.publicKeysOf(TestEnvConfig.authKeyPair), JWT.Type.JWT).mapError(e =>
          new RuntimeException(e.toString),
        )
        client = result(ClientId("web-app"))
      yield assertTrue(
        request.method == Method.GET,
        request.url.encode.contains("configuration/clients/sync"),
        claims.iss == "auth",
        claims.sub == "internal-auth",
        claims.aud == List("central"),
        result.size == 2,
        result(ClientId("service")).redirectUris.isEmpty,
        client.redirectUris == Set("https://example.com/callback"),
        client.themeOverrides == Some(ThemeOverrides(
          brand = BrandColor.parse("#112233").toOption,
          shape = Some(Shape.sharp),
          surface = None,
          mode = None,
          background = Some(Background.horizon),
        )),
        result(ClientId("service")).themeOverrides.isEmpty,
        client.scope == Set(ScopeToken.OpenId, ScopeToken("profile")),
        client.secret.exists(_.sameElements(currentSecret)),
        client.previousSecret.exists(_.sameElements(previousSecret)),
        client.accessTokenTtl == 300.seconds,
        client.frontChannelLogoutUri.contains(URL.decode("https://example.com/frontchannel-logout").toOption.get),
        client.frontChannelLogoutSessionRequired,
        client.clientName == Map("en" -> "Web App", "de" -> "Web-Anwendung"),
        client.logoUri.contains("https://example.com/logo.png"),
        client.policyUri.contains("https://example.com/privacy"),
        client.tosUri.contains("https://example.com/terms"),
        client.consentFlow.contains(ConsentFlow(
          allowPartial = true,
          rememberDuration = Some(30.days),
          requiredScopes = Set(ScopeToken("profile")),
          offlineAccessOptional = false,
        )),
        client.dpopBoundAccessTokens,
        client.mtlsAuth.isEmpty,
        !client.bindsAccessTokens,
      )
    },
    test("fails the sync for a secret encrypted to another key, rather than serving the client without it") {
      for
        forSomeoneElse <- encryptedTo(TestEnvConfig.anotherCellKeyPair, Secret.fromString("current-secret"))
        body = EncodedClientsSyncResponse(Vector(serviceClient.copy(secret = Some(forSomeoneElse)))).toJson
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        service <- ZIO.service[OAuthClientSyncClient]
        result <- service.getAll.either
      yield assertTrue(result.isLeft)
    },
    // The overrides are validated strictly, so a value the auth node does not know (a newer central, an old stored
    // format) fails that one record's decode; it must not take every other client with it.
    test("skip a client that does not decode, keep the others, and name only its id in the log") {
      val encoded = serviceClient.toJsonAST.toOption.get.asObject.get
      val unknownShape = Json.Obj(encoded.fields.filterNot(_._1 == "id").filterNot(_._1 == "themeOverrides") ++
        Chunk("id" -> Json.Str("bad-shape"), "themeOverrides" -> Json.Obj("shape" -> Json.Str("triangle-with-secret-marker"))))
      val oldFormat = Json.Obj(encoded.fields.filterNot(_._1 == "id").filterNot(_._1 == "themeOverrides") ++
        Chunk("id" -> Json.Str("bad-format"), "themeOverrides" -> Json.Str("legacy")))
      // a background a newer central added: the closed enum refuses it here, for this record only
      val unknownBackground = Json.Obj(encoded.fields.filterNot(_._1 == "id").filterNot(_._1 == "themeOverrides") ++
        Chunk("id" -> Json.Str("bad-background"), "themeOverrides" -> Json.Obj("background" -> Json.Str("aurora"))))
      val good = serviceClient.copy(id = ClientId("good"))
      val body =
        Json.Obj("clients" -> Json.Arr(unknownShape, good.toJsonAST.toOption.get, oldFormat, unknownBackground, serviceClient.toJsonAST.toOption.get))
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body.toJson)).toRoutes)
        service <- ZIO.service[OAuthClientSyncClient]
        result <- service.getAll
        logs <- ZTestLogger.logOutput
        warnings = logs.filter(_.logLevel == LogLevel.Warning).map(_.message()).filter(_.startsWith("Skipped"))
      yield assertTrue(
        result.keySet == Set(ClientId("good"), ClientId("service")),
        warnings.size == 3,
        warnings.exists(_.contains("'bad-background'")),
        warnings.exists(_.contains("'bad-shape'")),
        warnings.exists(_.contains("'bad-format'")),
        warnings.forall(!_.contains("triangle-with-secret-marker")),
      )
    },
    test("an answer whose secrets central sealed under one key costs one private-key operation, for any number of clients") {
      for
        security <- ZIO.service[SecurityService]
        seal <- security.hybridSealer(TestEnvConfig.authKeyPair.publicKey)
        clients <- ZIO.foreach((1 to 300).toVector): n =>
          for
            secret <- seal(Secret.fromString(s"secret-$n")).map(Base64.urlEncode)
            previous <- seal(Secret.fromString(s"previous-$n")).map(Base64.urlEncode)
          yield serviceClient.copy(id = ClientId(s"client-$n"), secret = Some(secret), previousSecret = Some(previous))
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(EncodedClientsSyncResponse(clients).toJson)).toRoutes)
        before <- ZIO.succeed(privateKeyOperations.get)
        service <- ZIO.service[OAuthClientSyncClient]
        result <- service.getAll
        after <- ZIO.succeed(privateKeyOperations.get)
      yield assertTrue(
        result.size == 300,
        result(ClientId("client-7")).secret.exists(_.sameElements(Secret.fromString("secret-7"))),
        result(ClientId("client-300")).previousSecret.exists(_.sameElements(Secret.fromString("previous-300"))),
        after - before == 1,
      )
    },
  ).provide(TestClient.layer, configLayer, tokenLayer, securityLayer, OAuthClientSyncClient.live) @@ TestAspect.sequential
