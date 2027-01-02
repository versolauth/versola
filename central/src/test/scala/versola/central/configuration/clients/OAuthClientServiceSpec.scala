package versola.central.configuration.clients

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.{Curve, ECKey}
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.configuration.challenges.{ChallengeSettingsRecord, ChallengeSettingsService, SecurityProfile}
import versola.central.configuration.edges.EdgeId
import versola.central.configuration.edges.{EdgeCertificate, EdgeGroupId}
import versola.central.configuration.partners.{
  PartnerClientKind,
  PartnerClientLimitReached,
  PartnerClientRequest,
  PartnerContact,
  PartnerId,
  PartnerLimits,
  PartnerRecord,
  PartnerRegistry,
  PartnerSettings,
  PartnerStatus,
}
import versola.central.configuration.permissions.Permission
import versola.central.configuration.roles.{RoleRecord, RoleRepository}
import versola.central.configuration.scopes.ScopeToken
import versola.central.configuration.sync.SyncEvent
import versola.central.configuration.tenants.{TenantId, TenantRecord, TenantRepository}
import versola.central.configuration.{
  ConsentFlowDto,
  CreateClientRequest,
  PatchClientRedirectUris,
  PatchClientScope,
  PatchPermissions,
  UpdateClientRequest,
}
import versola.central.{CentralConfig, TestCentralConfig}
import versola.util.theme.{BrandColor, Mode, ThemeOverrides}
import versola.util.{
  ClientAssertion,
  Dpop,
  EcKeyPair,
  EnvName,
  JsonWebKeySet,
  Patch,
  PrivateClientCertificate,
  PrivateJsonWebKey,
  RedirectUri,
  ReloadingCache,
  Secret,
  SecureRandom,
  SecurityService,
  TestCertificates,
}
import zio.*
import zio.http.URL
import zio.json.*
import zio.json.ast.Json
import zio.prelude.EqualOps
import zio.test.*

import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.interfaces.{ECPrivateKey, ECPublicKey}
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import javax.crypto.spec.SecretKeySpec
import scala.util.Try

object OAuthClientServiceSpec extends ZIOSpecDefault, ZIOStubs:
  private val tenantId = TenantId("tenant-a")
  private val otherTenantId = TenantId("tenant-b")
  private val clientId = ClientId("web-app")
  private val otherClientId = ClientId("mobile-app")
  private val redirectUri1 = RedirectUri("https://example.com/callback")
  private val redirectUri2 = RedirectUri("https://example.com/mobile")
  private val readScope = ScopeToken("read")
  private val writeScope = ScopeToken("write")
  private val readPermission = Permission("users:read")
  private val writePermission = Permission("users:write")

  private val keyPairGenerator = java.security.KeyPairGenerator.getInstance("EC")
  keyPairGenerator.initialize(Curve.P_256.toECParameterSpec)
  private val publicKeySet = JsonWebKeySet(
    Json.Obj(
      "keys" -> Json.Arr(
        ECKey.Builder(Curve.P_256, keyPairGenerator.generateKeyPair().getPublic.asInstanceOf[ECPublicKey])
          .keyID("ec-1").build()
          .toJSONString.fromJson[Json.Obj].toOption.get,
      ),
    ),
  )

  /** A key set no `private_key_jwt` assertion could be verified against -- no supported JWS
    * algorithm names P-384 -- but a perfectly good thing to match a certificate's public key
    * against, which is all RFC 8705 §2.2 does with it.
    */
  private val p384KeyPairGenerator = java.security.KeyPairGenerator.getInstance("EC")
  p384KeyPairGenerator.initialize(Curve.P_384.toECParameterSpec)
  private val p384KeySet = JsonWebKeySet(
    Json.Obj(
      "keys" -> Json.Arr(
        ECKey.Builder(Curve.P_384, p384KeyPairGenerator.generateKeyPair().getPublic.asInstanceOf[ECPublicKey])
          .keyID("ec-384").build()
          .toJSONString.fromJson[Json.Obj].toOption.get,
      ),
    ),
  )

  /** An edge signing key as the cache holds it: the private JWK's own bytes, decrypted, with
    * its public half in [[edgeKeySet]] so the registration is one central would have accepted.
    */
  private val edgeKeyPair =
    val generator = java.security.KeyPairGenerator.getInstance("EC")
    generator.initialize(Curve.P_256.toECParameterSpec)
    generator.generateKeyPair()

  private val edgeKey = ECKey
    .Builder(Curve.P_256, edgeKeyPair.getPublic.asInstanceOf[ECPublicKey])
    .privateKey(edgeKeyPair.getPrivate)
    .keyID("edge-1")
    .algorithm(JWSAlgorithm.ES256)
    .build()

  private val storedEdgeSigningKey =
    Secret(edgeKey.toJSONString.getBytes(StandardCharsets.UTF_8))

  /** The certificate an edge is provisioned with for a client recognised by RFC 8705 §2.2,
    * and the client as it is stored: the registered PEM, encrypted at rest. */
  private val edgeCertificate = TestCertificates.generate()

  private val storedEdgeClientCertificate =
    Secret(edgeCertificate.bundle.getBytes(StandardCharsets.UTF_8))

  private val edgeKeySet = JsonWebKeySet(
    Json.Obj("keys" -> Json.Arr(edgeKey.toPublicJWK.toJSONString.fromJson[Json.Obj].toOption.get)),
  )

  private val cachedClient = OAuthClientRecord(
    id = clientId,
    tenantId = tenantId,
    clientName = Map("en" -> "Web App"),
    redirectUris = Set(redirectUri1),
    scope = Set(readScope),
    secret = Some(Secret(Array.fill(48)(1.toByte))),
    previousSecret = None,
    accessTokenTtl = 5.minutes,
    refreshTokenTtl = 7776000.seconds,
    permissions = Set(readPermission),
    theme = "default",
    authFlow = Some(AuthFlow.default),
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
    edgeSigningKey = None,
    edgeClientCertificate = None,
    template = None,
    createdAt = Instant.EPOCH,
    themeOverrides = None,
    applicationType = ApplicationType.web,
    partnerId = None,
    approval = ClientApproval.Approved,
  )

  private val otherTenantClient = OAuthClientRecord(
    id = otherClientId,
    tenantId = otherTenantId,
    clientName = Map("en" -> "Mobile App"),
    redirectUris = Set(redirectUri2),
    scope = Set(writeScope),
    secret = Some(Secret(Array.fill(48)(2.toByte))),
    previousSecret = None,
    accessTokenTtl = 10.minutes,
    refreshTokenTtl = 7776000.seconds,
    permissions = Set(writePermission),
    theme = "default",
    authFlow = Some(AuthFlow.default),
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
    edgeSigningKey = None,
    edgeClientCertificate = None,
    template = None,
    createdAt = Instant.EPOCH,
    themeOverrides = None,
    applicationType = ApplicationType.web,
    partnerId = None,
    approval = ClientApproval.Approved,
  )

  private val groupAuth = MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_uri, EdgeCertificate.groupUriFor(EdgeGroupId("acme")))

  private val acme = PartnerRecord(
    id = PartnerId("acme"),
    tenantId = tenantId,
    displayName = "ACME",
    logoUri = None,
    contact = PartnerContact("ops@acme.example", None),
    status = PartnerStatus.Active,
    limits = PartnerLimits(
      scopes = Set(ScopeToken("openid"), readScope),
      redirectDomains = Set("acme.example"),
      maxClients = 2,
      maxEdges = 1,
      accessTokenTtlMax = 600,
      refreshTokenTtlMax = 86400,
      clientAuthMethods = Set(AuthMethod.tls_client_auth),
      resourceDomains = None,
    ),
    groupId = EdgeGroupId("acme"),
    consoleClientId = ClientId("acme-console"),
    settings = PartnerSettings.empty,
    reviewAt = None,
    createdAt = Instant.EPOCH,
    version = 0L,
  )

  private val createRequest = CreateClientRequest(
    tenantId = tenantId,
    id = clientId,
    clientName = Map("en" -> "Web App"),
    redirectUris = Set(redirectUri1),
    allowedScopes = Set(readScope),
    permissions = Set(readPermission),
    accessTokenTtl = 300,
    refreshTokenTtl = Some(7776000),
    theme = "default",
    authFlow = Some(AuthFlow.default),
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
    generateJwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    edgeSigningKey = None,
    edgeClientCertificate = None,
    template = None,
    applicationType = None,
    issueEdgeClientCertificate = false,
    enrollEdgeClientCertificate = false,
    themeOverrides = None,
    estEnrollment = false,
    partnerId = None,
  )

  /** Stands in for the pair `SecurityService` would mint, so that what the tests exercise is
    * how registration builds a key set and hands the private half back, not `KeyPairGenerator`. */
  private val generatedEcKeyPair: EcKeyPair =
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(ECGenParameterSpec("secp256r1"))
    val pair = generator.generateKeyPair()
    EcKeyPair(
      keyId = "2026-09-29_10-00-00",
      publicKey = pair.getPublic.asInstanceOf[ECPublicKey],
      privateKey = pair.getPrivate.asInstanceOf[ECPrivateKey],
    )

  /** A service calling on its own behalf in a FAPI 2.0 tenant: no redirect URIs, so no PAR is
    * asked of it, and a DPoP-bound token, which is the only sender constraint left to a client
    * that registers no certificate. Its credential is the key registration generates. */
  private val serviceClientRequest = createRequest.copy(
    redirectUris = Set.empty,
    authMethod = AuthMethod.private_key_jwt,
    generateJwks = Some(ClientAssertion.Algorithm.ES256),
    dpopBoundAccessTokens = true,
    accessTokenTtl = 3600,
    template = Some(ClientTemplate(ClientKind.service)),
  )

  /** A web client a FAPI 2.0 tenant admits: certificate-authenticated, which binds its tokens, with its requests pushed. */
  private val fapi2Request = createRequest.copy(
    authMethod = AuthMethod.tls_client_auth,
    mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "web-app.example.com")),
    requirePushedAuthorizationRequests = true,
  )

  /** An update that changes nothing: every member absent or empty. */
  private val noopUpdate = UpdateClientRequest(
    clientId = clientId,
    clientName = None,
    redirectUris = PatchClientRedirectUris(add = Set.empty, remove = Set.empty),
    scope = PatchClientScope(add = Set.empty, remove = Set.empty),
    permissions = PatchPermissions(add = Set.empty, remove = Set.empty),
    accessTokenTtl = None,
    refreshTokenTtl = None,
    theme = None,
    authFlow = None,
    otpTemplateId = None,
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = None,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = None,
    dpopSigningAlgs = None,
    dpopMinRsaKeySize = None,
    authMethod = None,
    mtlsAuth = None,
    certificateBoundAccessTokens = None,
    jwks = None,
    requireSignedRequestObject = None,
    requirePushedAuthorizationRequests = None,
    edgeSigningKey = None,
    edgeClientCertificate = None,
    applicationType = None,
    themeOverrides = None,
  )

  private val updateRequest = UpdateClientRequest(
    clientId = clientId,
    clientName = Some(Map("en" -> "Updated Web App")),
    redirectUris = PatchClientRedirectUris(add = Set(redirectUri2), remove = Set(redirectUri1)),
    scope = PatchClientScope(add = Set(writeScope), remove = Set(readScope)),
    permissions = PatchPermissions(add = Set(writePermission), remove = Set(readPermission)),
    accessTokenTtl = Some(900L),
    refreshTokenTtl = None,
    theme = None,
    authFlow = None,
    otpTemplateId = None,
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = None,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = None,
    dpopSigningAlgs = None,
    dpopMinRsaKeySize = None,
    authMethod = None,
    mtlsAuth = None,
    certificateBoundAccessTokens = None,
    jwks = None,
    requireSignedRequestObject = None,
    requirePushedAuthorizationRequests = None,
    edgeSigningKey = None,
    edgeClientCertificate = None,
    applicationType = None,
    themeOverrides = None,
  )

  /** A conforming registration of a client of `acme`. */
  private val partnerRequest = createRequest.copy(
    id = ClientId("acme-shop"),
    redirectUris = Set(RedirectUri("https://www.acme.example/cb")),
    allowedScopes = Set(ScopeToken("openid")),
    permissions = Set.empty,
    consentFlow = Some(ConsentFlowDto(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
    authMethod = AuthMethod.tls_client_auth,
    mtlsAuth = Some(groupAuth),
    template = Some(ClientTemplate(ClientKind.web)),
    refreshTokenTtl = Some(3600),
    partnerId = Some(acme.id),
  )

  /** What a partner's console sends to `POST /edge/partner/clients`. */
  private def partnerEdgeRequest(kind: PartnerClientKind, accessTokenTtl: Int = 300) = PartnerClientRequest(
    id = ClientId("acme-shop"),
    kind = kind,
    clientName = Map("en" -> "ACME Shop"),
    logoUri = None,
    policyUri = None,
    tosUri = None,
    redirectUris = Set(RedirectUri("https://www.acme.example/cb")),
    scope = Set(ScopeToken("openid")),
    authMethod = AuthMethod.tls_client_auth,
    jwks = None,
    accessTokenTtl = accessTokenTtl,
    refreshTokenTtl = Some(3600),
    backChannelLogoutUri = None,
    consentFlow = None,
  )

  private def partnerClient(id: String, approval: ClientApproval): OAuthClientRecord =
    cachedClient.copy(
      id = ClientId(id),
      redirectUris = Set(RedirectUri("https://www.acme.example/cb")),
      scope = Set(ScopeToken("openid")),
      secret = None,
      consentFlow = Some(ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
      authMethod = AuthMethod.tls_client_auth,
      mtlsAuth = Some(groupAuth),
      template = Some(ClientTemplate(ClientKind.web)),
      accessTokenTtl = 5.minutes,
      refreshTokenTtl = 3600.seconds,
      partnerId = Some(acme.id),
      approval = approval,
    )

  /** The header a tenant whose reverse proxy terminates mTLS forwards the certificate in, which RFC 8705 §6.5 makes a
    * precondition of registering `mtlsAuth` at all. */
  private val mtlsHeader = "ssl-client-cert"

  /** An edge-fronted native client: public to the user, authenticated by the certificate its edge holds, DPoP-bound, its
    * requests pushed, redirecting through an https App Link. Recognised by the certificate's own subject. */
  private def edgeFrontedNativeRequest(certificate: TestCertificates.Generated): CreateClientRequest =
    createRequest.copy(
      applicationType = Some(ApplicationType.native),
      authMethod = AuthMethod.tls_client_auth,
      mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, certificate.subjectDn)),
      edgeClientCertificate = Some(PrivateClientCertificate(certificate.bundle)),
      requirePushedAuthorizationRequests = true,
      dpopBoundAccessTokens = true,
      accessTokenTtl = 3600,
      redirectUris = Set(RedirectUri("https://app.example.com/callback")),
    )

  private val clientCa = TestCertificates.generate(subject = "CN=Versola Test Client CA", ca = true)

  private val testCertificateAuthority =
    ClientCertificateAuthority.fromPem(clientCa.certificatePem, clientCa.privateKeyPem, 30, Instant.now()).toOption.get

  class Env(
      initial: Vector[OAuthClientRecord] = Vector.empty,
      envName: EnvName = EnvName.Prod,
      certificateAuthority: ClientCertificateAuthority = testCertificateAuthority,
  ):
    val cache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(initial)))
    val repository = stub[OAuthClientRepository]
    val tenantRepository = stub[TenantRepository]
    val challengeSettingsService = stub[ChallengeSettingsService]
    val secureRandom = stub[SecureRandom]
    val securityService = stub[SecurityService]
    val partners = stub[PartnerRegistry]
    val config = TestCentralConfig.config
    val service = OAuthClientService.Impl(
      cache = cache,
      clientRepository = repository,
      tenantRepository = tenantRepository,
      challengeSettingsService = challengeSettingsService,
      secureRandom = secureRandom,
      securityService = securityService,
      certificateAuthority = certificateAuthority,
      partners = partners,
      config = config,
      envName = envName,
    )
    // No partners unless a test registers one: a first-party client never reads the registry, and the sync to auth reads it
    // for the suspended ones.
    partners.getAll.returnsWith(ZIO.succeed(Vector.empty))
    // A tenant is on the standard profile unless a test says otherwise.
    challengeSettingsService.getSecurityProfile.returnsWith(ZIO.succeed(SecurityProfile.standard))
    // No tenant takes certificates from its edges unless a test says otherwise.
    challengeSettingsService.acceptsRelayedClientCertificates.returnsWith(ZIO.succeed(false))

    /** The tenant terminates mTLS, so an `mtlsAuth` registration is not refused for the lack
      * of somewhere for a certificate to arrive from. */
    def terminatesMtls: UIO[Unit] =
      challengeSettingsService.getMtlsCertificateHeader.succeedsWith(Some(mtlsHeader))

    /** The tenant's proxy does not forward a certificate -- the case §6.5 registration has to
      * refuse. */
    def terminatesNoMtls: UIO[Unit] =
      challengeSettingsService.getMtlsCertificateHeader.succeedsWith(None)

    /** A tenant on the FAPI 2.0 profile that terminates mTLS, as the profile's own clients need. */
    def onFapi2: UIO[Unit] =
      terminatesMtls *> challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)

  /** The collaborators a registration that reaches the repository calls: a secret, its encryption, the insert. */
  private def acceptingCreate(env: Env): UIO[Unit] =
    env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte)) *>
      env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte)) *>
      env.repository.createClient.succeedsWith(())

  def spec = suite("OAuthClientService")(
    test("getTenantClients filters cache by tenant") {
      val env = new Env(Vector(cachedClient, otherTenantClient))

      for
        result <- env.service.getTenantClients(tenantId, offset = 0, limit = None)
      yield assertTrue(result === Vector(cachedClient))
    },
    test("getClientsForSync returns all clients when no edge filter") {
      val env = new Env(Vector(cachedClient, otherTenantClient))

      for
        result <- env.service.getClientsForSync(None)
      yield assertTrue(result === Vector(cachedClient, otherTenantClient))
    },
    test("getClientsForSync filters by edge id via tenants") {
      val edgeId = EdgeId("edge-1")
      val env = new Env(Vector(cachedClient, otherTenantClient))

      for
        _ <- env.tenantRepository.getServedBy.succeedsWith(Vector(tenantId))
        result <- env.service.getClientsForSync(Some(edgeId))
      yield assertTrue(result === Vector(cachedClient))
    },
    // Bootstrap seeds central-admin after this cache has loaded, and its change notification
    // is lost (no listener yet): refreshNow is what makes the seed visible to edge's sync.
    test("refreshNow replaces the cache with the repository's clients, secrets decrypted") {
      val edgeId = EdgeId("edge-1")
      val seeded = cachedClient.copy(id = ClientId("central-admin"), secret = Some(Secret.fromString("encrypted")))
      val plaintext = "plaintext".getBytes(StandardCharsets.UTF_8)
      val env = new Env(Vector.empty) // loaded before the seed

      for
        _ <- env.repository.getAll.succeedsWith(Vector(seeded))
        _ <- env.securityService.decryptAes256.succeedsWith(plaintext)
        _ <- env.tenantRepository.getServedBy.succeedsWith(Vector(tenantId))
        before <- env.service.getClientsForSync(Some(edgeId))
        _ <- env.service.refreshNow
        after <- env.service.getClientsForSync(Some(edgeId))
      yield assertTrue(
        before.isEmpty,
        after === Vector(seeded.copy(secret = Some(Secret(plaintext)))),
      )
    },
    test("getTenantClients applies pagination after filtering") {
      val env = new Env(Vector(cachedClient, cachedClient.copy(id = ClientId("spa-app"), clientName = Map("en" -> "SPA App")), otherTenantClient))
      val secondClient = cachedClient.copy(id = ClientId("spa-app"), clientName = Map("en" -> "SPA App"))

      for
        result <- env.service.getTenantClients(tenantId, offset = 1, limit = Some(1))
      yield assertTrue(result === Vector(secondClient))
    },
    test("registerClient returns generated secret and persists encrypted secret") {
      val env = new Env()
      val secretBytes = Array.fill(32)(11.toByte)
      val encryptedBytes = Array.fill(48)(17.toByte)
      val storedSecret = Secret(encryptedBytes)
      val expectedClient = OAuthClientRecord(
        id = clientId,
        tenantId = tenantId,
        clientName = Map("en" -> "Web App"),
        redirectUris = Set(redirectUri1),
        scope = Set(readScope),
        secret = Some(storedSecret),
        previousSecret = None,
        accessTokenTtl = 300.seconds,
        refreshTokenTtl = 7776000.seconds,
        permissions = Set(readPermission),
        theme = "default",
        authFlow = Some(AuthFlow.default),
        otpTemplateId = "default",
        frontChannelLogoutUri = None,
        frontChannelLogoutSessionRequired = false,
        backChannelLogoutUri = None,
        logoUri = None,
        policyUri = None,
        tosUri = None,
        // a first-party client asks for no consent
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
        edgeSigningKey = None,
        edgeClientCertificate = None,
        template = None,
        createdAt = Instant.EPOCH,
        themeOverrides = None,
        applicationType = ApplicationType.web,
        partnerId = None,
        approval = ClientApproval.Approved,
      )

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(secretBytes)
        _ <- env.securityService.encryptAes256.succeedsWith(encryptedBytes)
        _ <- env.repository.createClient.succeedsWith(())
        result <- env.service.registerClient(createRequest)
        created = env.repository.createClient.calls.head
        encryptCall = env.securityService.encryptAes256.calls.head
      yield assertTrue(
        result.secret.exists(_.sameElements(secretBytes)),
        encryptCall._1.sameElements(secretBytes),
        created === expectedClient,
      )
    },
    test("registerClient stores the template the registration named, and the time it arrived") {
      val env = new Env()
      val template = ClientTemplate(ClientKind.device)

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- TestClock.setTime(Instant.parse("2026-02-01T09:00:00Z"))
        result <- env.service.registerClient(createRequest.copy(template = Some(template)))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.template.contains(template),
        created.createdAt == Instant.parse("2026-02-01T09:00:00Z"),
        // Handed back as well as stored: the caller holding the client it just sent has no
        // other way to know when central dated it.
        result.createdAt == created.createdAt,
      )
    },
    test("registerClient stores the theme overrides it was given, and none for an empty value") {
      val env = new Env()
      val overrides = ThemeOverrides(brand = BrandColor.parse("#112233").toOption, shape = None, surface = None, mode = None, background = None)

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.partners.findFresh.succeedsWith(Some(acme))
        _ <- env.service.registerClient(partnerRequest.copy(themeOverrides = Some(overrides)))
        _ <- env.service.registerClient(partnerRequest.copy(themeOverrides =
          Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)),
        ))
        _ <- env.service.registerClient(createRequest.copy(themeOverrides =
          Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)),
        ))
        _ <- env.service.registerClient(createRequest)
        stored = env.repository.createClient.calls.map(_.themeOverrides)
      yield assertTrue(stored == List(Some(overrides), None, None, None))
    },
    test("registerClient refuses theme overrides on a client that is not owned by a partner, and stores nothing") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(themeOverrides =
          Some(ThemeOverrides(mode = Some(Mode.dark), brand = None, shape = None, surface = None, background = None)),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.startsWith("themeOverrides can only be set on a client owned by a partner")
          case _ => false,
        createCalls == 0,
      )
    },
    test("updateClient hands the theme overrides of a partner client to the repository, and an empty value to clear them") {
      val partner = cachedClient.copy(consentFlow =
        Some(ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
      )
      val env = new Env(Vector(partner))
      val overrides = ThemeOverrides(mode = Some(Mode.dark), brand = None, shape = None, surface = None, background = None)

      for
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(noopUpdate.copy(themeOverrides = Some(overrides)))
        _ <- env.service.updateClient(noopUpdate.copy(themeOverrides =
          Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)),
        ))
        _ <- env.service.updateClient(noopUpdate)
        patched = env.repository.updateClient.calls.map(_._2.themeOverrides)
      yield assertTrue(patched == List(
        Some(overrides),
        Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)),
        None,
      ))
    },
    test("updateClient refuses theme overrides for a client without a consent flow, and refuses giving it one: consent is for a partner") {
      val overrides = ThemeOverrides(mode = Some(Mode.dark), brand = None, shape = None, surface = None, background = None)
      val firstParty = new Env(Vector(cachedClient.copy(consentFlow = None)))
      val partner = new Env(Vector(cachedClient.copy(consentFlow =
        Some(ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
      )))
      val refused = (result: Either[Any, Unit]) =>
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.startsWith("themeOverrides can only be set on a client owned by a partner")
          case _ => false
      val refusedConsent = (result: Either[Any, Unit]) =>
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason == InvalidRegistrationConfiguration.ConsentOnlyForPartnerReason
          case _ => false

      for
        _ <- firstParty.repository.updateClient.succeedsWith(())
        _ <- partner.repository.updateClient.succeedsWith(())
        withoutConsent <- firstParty.service.updateClient(noopUpdate.copy(themeOverrides = Some(overrides))).either
        // giving the consent flow is refused (consent is only for a partner's client), and with it the overrides
        giving <- firstParty.service.updateClient(noopUpdate.copy(
          themeOverrides = Some(overrides),
          consentFlow = Some(Patch.Modified(ConsentFlowDto(
            allowPartial = true,
            rememberDuration = None,
            requiredScopes = Set.empty,
            offlineAccessOptional = false,
          ))),
        )).either
        // clearing is always allowed, so a client with overrides from before can be brought in line
        clearing <- firstParty.service.updateClient(noopUpdate.copy(themeOverrides =
          Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)),
        )).either
        keeping <- partner.service.updateClient(noopUpdate.copy(themeOverrides = Some(overrides))).either
        updateCalls = firstParty.repository.updateClient.times
      yield assertTrue(
        refused(withoutConsent),
        refusedConsent(giving),
        clearing.isRight,
        keeping.isRight,
        updateCalls == 1,
      )
    },
    test("registerClient leaves the template unset for a registration that names none") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest)
        created = env.repository.createClient.calls.head
      yield assertTrue(created.template.isEmpty)
    },
    test("registerClient stores no secret for a native client") {
      val env = new Env()

      for
        _ <- env.repository.createClient.succeedsWith(())
        result <- env.service.registerClient(createRequest.copy(authMethod = AuthMethod.none))
        created = env.repository.createClient.calls.head
        generatedSecrets = env.secureRandom.nextBytes.times
        encryptions = env.securityService.encryptAes256.times
      yield assertTrue(
        result.secret.isEmpty,
        created.secret.isEmpty,
        created.isPublic,
        generatedSecrets == 0,
        encryptions == 0,
      )
    },
    test("updateClient maps request to repository call") {
      val env = new Env()
      val consentFlow =
        ConsentFlowDto(allowPartial = false, rememberDuration = Some(30.days.toSeconds), requiredScopes = Set.empty, offlineAccessOptional = false)

      for
        _ <- env.repository.find.succeedsWith(None)
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(
          updateRequest.copy(consentFlow = Some(Patch.Modified(consentFlow))),
        )
      yield assertTrue(
        env.repository.updateClient.calls == List(
          (
            clientId,
            OAuthClientPatch.empty.copy(
              clientName = Some(Map("en" -> "Updated Web App")),
              redirectUris = updateRequest.redirectUris,
              scope = updateRequest.scope,
              permissions = updateRequest.permissions,
              accessTokenTtl = Some(900.seconds),
              consentFlow = Some(Patch.Modified(ConsentFlow(
                allowPartial = false,
                rememberDuration = Some(30.days),
                requiredScopes = Set.empty,
                offlineAccessOptional = false,
              ))),
            ),
          ),
        ),
      )
    },
    test("getAllClients returns everything in the cache") {
      val env = new Env(Vector(cachedClient, otherTenantClient))
      for result <- env.service.getAllClients
      yield assertTrue(result == Vector(cachedClient, otherTenantClient))
    },
    test("registerClient accepts a valid https logoUri, policyUri and tosUri") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          logoUri = Some("https://example.com/logo.png"),
          policyUri = Some("https://example.com/policy"),
          tosUri = Some("https://example.com/tos"),
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.logoUri == Some("https://example.com/logo.png"),
        created.policyUri == Some("https://example.com/policy"),
        created.tosUri == Some("https://example.com/tos"),
      )
    },
    test("registerClient trims an mtlsAuth subject value so a pasted certificate subject still matches") {
      val env = new Env()

      for
        _ <- env.terminatesMtls
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, "  CN=client,O=Example  ")),
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.mtlsAuth == Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, "CN=client,O=Example")),
        // registered without the §3.4 flag, yet still bound: §2 implies §3
        !created.certificateBoundAccessTokens,
        created.bindsAccessTokens,
      )
    },
    test("registerClient binds a client that asked for §3 binding without authenticating by certificate") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(certificateBoundAccessTokens = true))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.mtlsAuth.isEmpty,
        created.bindsAccessTokens,
      )
    },
    test("registerClient leaves a plain secret client unbound") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest)
        created = env.repository.createClient.calls.head
      yield assertTrue(!created.bindsAccessTokens)
    },
    test("updateClient trims an mtlsAuth subject value and passes a deletion through untouched") {
      // The method is the client's own, as registered: a patch cannot move it onto one.
      val mtlsClient = cachedClient.copy(
        authMethod = AuthMethod.tls_client_auth,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "old.example.com")),
      )
      val env = new Env(Vector(mtlsClient, cachedClient.copy(id = ClientId("secret-client"))))

      for
        _ <- env.terminatesMtls
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(updateRequest.copy(
          mtlsAuth = Some(Patch.Modified(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, " client.example.com "))),
        ))
        _ <- env.service.updateClient(updateRequest.copy(clientId = ClientId("secret-client"), mtlsAuth = Some(Patch.Deleted)))
        calls = env.repository.updateClient.calls
      yield assertTrue(
        calls.head._2.mtlsAuth == Some(Patch.Modified(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com"))),
        calls(1)._2.mtlsAuth == Some(Patch.Deleted),
      )
    },
    test("registerClient stores a JWK Set the client will authenticate assertions with") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.private_key_jwt,
          jwks = Some(publicKeySet),
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.jwks == Some(publicKeySet),
        // The assertion is the whole credential, so there is no secret to store beside it -
        // one would be a credential no endpoint accepts, kept encrypted at rest for nothing.
        created.secret.isEmpty,
      )
    },
    test("registerClient rejects a tls_client_auth client that also registers keys") {
      val env = new Env()

      for
        _ <- env.terminatesMtls
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com")),
          jwks = Some(publicKeySet),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("registers no jwks")
          case _ => false,
        createCalls == 0,
      )
        .label("a second credential for one client is the weaker of the two deciding")
    },
    test("registerClient rejects a credential the registered method would never read") {
      val env = new Env()

      for
        withKeys <- env.service.registerClient(createRequest.copy(jwks = Some(publicKeySet))).either
        withoutKeys <- env.service.registerClient(createRequest.copy(authMethod = AuthMethod.private_key_jwt)).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        withKeys.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("registers no keys")
          case _ => false,
        withoutKeys.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("needs jwks")
          case _ => false,
        createCalls == 0,
      )
        .label("a client_secret client with keys, and a private_key_jwt client without them")
    },
    test("registerClient rejects a key set that could never verify an assertion") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.private_key_jwt,
          jwks = Some(JsonWebKeySet(Json.Obj("keys" -> Json.Arr()))),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.startsWith("jwks")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient stores the request form a client is held to") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.private_key_jwt,
          jwks = Some(publicKeySet),
          requireSignedRequestObject = true,
          requirePushedAuthorizationRequests = true,
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.requireSignedRequestObject,
        created.requirePushedAuthorizationRequests,
      )
    },
    test("registerClient rejects requireSignedRequestObject without the keys to verify one") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(requireSignedRequestObject = true)).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("requireSignedRequestObject needs jwks")
          case _ => false,
        createCalls == 0,
      )
    },
    test("updateClient rejects requireSignedRequestObject turned on for a client with no keys") {
      val env = new Env(Vector(cachedClient))

      for
        result <- env.service.updateClient(updateRequest.copy(requireSignedRequestObject = Some(true))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("requireSignedRequestObject needs jwks")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient refuses to remove the consent flow of a partner client") {
      val partner = cachedClient.copy(consentFlow =
        Some(ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
      )
      val env = new Env(Vector(partner))

      for
        result <- env.service.updateClient(updateRequest.copy(consentFlow = Some(Patch.Deleted))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.startsWith("consentFlow cannot be removed")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient passes the request form through to the repository") {
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.private_key_jwt,
        secret = None,
        jwks = Some(publicKeySet),
      )))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(updateRequest.copy(
          requireSignedRequestObject = Some(true),
          requirePushedAuthorizationRequests = Some(true),
        ))
        patch = env.repository.updateClient.calls.head._2
      yield assertTrue(
        patch.requireSignedRequestObject == Some(true),
        patch.requirePushedAuthorizationRequests == Some(true),
      )
    },
    test("registerClient stores the DPoP proof key policy a client is held to") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          dpopSigningAlgs = Set(Dpop.Algorithm.ES256),
          dpopMinRsaKeySize = Some(4096),
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.dpopSigningAlgs == Set(Dpop.Algorithm.ES256),
        created.dpopMinRsaKeySize == Some(4096),
      )
    },
    test("registerClient rejects a dpopMinRsaKeySize below the RFC 7518 floor") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(dpopMinRsaKeySize = Some(1024))).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("dpopMinRsaKeySize")
          case _ => false,
        createCalls == 0,
      )
    },
    test("updateClient rejects a dpopMinRsaKeySize lowered below the floor") {
      val env = new Env(Vector(cachedClient))

      for
        result <- env.service.updateClient(
          updateRequest.copy(dpopMinRsaKeySize = Some(Patch.Modified(1024))),
        ).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("dpopMinRsaKeySize")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient passes the DPoP proof key policy through to the repository") {
      val env = new Env(Vector(cachedClient))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(updateRequest.copy(
          dpopSigningAlgs = Some(Set(Dpop.Algorithm.PS256)),
          dpopMinRsaKeySize = Some(Patch.Modified(3072)),
        ))
        patch = env.repository.updateClient.calls.head._2
      yield assertTrue(
        patch.dpopSigningAlgs == Some(Set(Dpop.Algorithm.PS256)),
        patch.dpopMinRsaKeySize == Some(Patch.Modified(3072)),
      )
    },
    test("updateClient rejects keys added to a client that already authenticates by certificate") {
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com")),
      )))

      for
        _ <- env.terminatesMtls
        result <- env.service.updateClient(updateRequest.copy(
          jwks = Some(Patch.Modified(publicKeySet)),
        )).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("registers no jwks")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("registerClient accepts self_signed_tls_client_auth alongside the keys it matches against") {
      val env = new Env()

      for
        _ <- env.terminatesMtls
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.self_signed_tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
          jwks = Some(publicKeySet),
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.mtlsAuth == Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
        created.jwks == Some(publicKeySet),
        // §2.2 registers no subject value, so there is nothing for normalisation to do to it
        created.bindsAccessTokens,
      )
    },
    // V1030 rewrites every pre-existing mtls_auth row into this shape. The migration writes
    // the discriminator as a literal, so nothing but a test keeps it agreeing with the codec
    // that has to read those rows back.
    test("the shape V1030 migrates a stored tls_client_auth row into is the shape the codec reads") {
      val migrated = """{"type":"tls_client_auth","subjectType":"san_dns","subjectValue":"client.example.com"}"""
      val selfSigned = """{"type":"self_signed_tls_client_auth"}"""
      assertTrue(
        migrated.fromJson[MutualTlsAuth] ==
          Right(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com")),
        selfSigned.fromJson[MutualTlsAuth] == Right(MutualTlsAuth.SelfSignedTlsClientAuth()),
        (MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com"): MutualTlsAuth).toJson == migrated,
      )
    },
    test("registerClient accepts a self_signed_tls_client_auth key set on a curve no assertion could use") {
      val env = new Env()

      for
        _ <- env.terminatesMtls
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.self_signed_tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
          jwks = Some(p384KeySet),
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(created.jwks == Some(p384KeySet))
    },
    test("registerClient still refuses the same key set from a private_key_jwt client") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.private_key_jwt,
          jwks = Some(p384KeySet),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("P-256")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient rejects self_signed_tls_client_auth with no keys to match a certificate against") {
      val env = new Env()

      for
        _ <- env.terminatesMtls
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.self_signed_tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("self_signed_tls_client_auth needs jwks")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient refuses mtlsAuth under a tenant whose proxy forwards no certificate") {
      val env = new Env()

      for
        _ <- env.terminatesNoMtls
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com")),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("mtlsCertificateHeader")
          case _ => false,
        createCalls == 0,
      )
        .label("RFC 8705 §6.5: nothing would ever look for this client's certificate")
    },
    test("registerClient accepts mtlsAuth under a tenant that names no header and takes the certificate from its edges") {
      val env = new Env()

      for
        _ <- env.terminatesNoMtls
        _ <- env.challengeSettingsService.acceptsRelayedClientCertificates.succeedsWith(true)
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com")),
        ))
        createCalls = env.repository.createClient.times
      yield assertTrue(createCalls == 1)
        .label("RFC 8705 §6.5: the edges that serve the tenant hand the certificate over")
    },
    test("registerClient refuses mtlsAuth under a tenant with no challenge settings at all") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getMtlsCertificateHeader.succeedsWith(None)
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.self_signed_tls_client_auth,
          mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
          jwks = Some(publicKeySet),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("mtlsCertificateHeader")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient does not consult the tenant's mTLS termination for a client that registers no mtlsAuth") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.challengeSettingsService.getMtlsCertificateHeader.succeedsWith(None)
        _ <- env.service.registerClient(createRequest)
        lookups = env.challengeSettingsService.getMtlsCertificateHeader.times
        createCalls = env.repository.createClient.times
      yield assertTrue(lookups == 0, createCalls == 1)
        .label("every other registration would pay for a lookup whose answer it has no use for")
    },
    test("updateClient refuses mtlsAuth added under a tenant whose proxy forwards no certificate") {
      val env = new Env(Vector(cachedClient.copy(authMethod = AuthMethod.tls_client_auth)))

      for
        _ <- env.terminatesNoMtls
        result <- env.service.updateClient(updateRequest.copy(
          mtlsAuth = Some(Patch.Modified(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com"))),
        )).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("mtlsCertificateHeader")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient refuses a patch that names another method than the client registered with") {
      val env = new Env(Vector(cachedClient))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        result <- env.service.updateClient(updateRequest.copy(authMethod = Some(AuthMethod.private_key_jwt))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration =>
            error.reason.contains("authMethod is client_secret and cannot be changed to private_key_jwt")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient refuses a patch that moves the method and adds an invalid redirect URI as the method change") {
      val env = new Env(Vector(cachedClient))
      val insecure = PatchClientRedirectUris(add = Set(RedirectUri("http://app.example.com/callback")), remove = Set.empty)

      for
        _ <- env.repository.updateClient.succeedsWith(())
        result <- env.service.updateClient(
          updateRequest.copy(authMethod = Some(AuthMethod.private_key_jwt), redirectUris = insecure),
        ).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("authMethod is client_secret and cannot be changed")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient accepts a patch that restates the method the client registered with") {
      val env = new Env(Vector(cachedClient))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(updateRequest.copy(authMethod = Some(cachedClient.authMethod)))
        updateCalls = env.repository.updateClient.times
      yield assertTrue(updateCalls == 1)
    },
    test("updateClient refuses mtlsAuth added without moving the method that would read it") {
      val env = new Env(Vector(cachedClient))

      for
        _ <- env.terminatesMtls
        result <- env.service.updateClient(updateRequest.copy(
          mtlsAuth = Some(Patch.Modified(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com"))),
        )).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("registers no certificate")
          case _ => false,
        updateCalls == 0,
      )
        .label("the stored client_secret still decides, so the certificate would never be looked at")
    },
    test("updateClient refuses the same mtlsAuth patch when the client has not yet reached the cache") {
      // A client registered a moment ago may not have reached the cache yet -- exactly the miss
      // `rejectSecretlessClient` already guards against elsewhere. Falling back to the repository
      // is what keeps this the same rejection as the populated-cache case above, rather than one
      // that lets an unvalidated patch through because the cache merely hadn't caught up.
      val env = new Env()

      for
        _ <- env.repository.find.succeedsWith(Some(cachedClient))
        _ <- env.securityService.decryptAes256.succeedsWith(Array.fill(32)(1.toByte))
        _ <- env.terminatesMtls
        result <- env.service.updateClient(updateRequest.copy(
          mtlsAuth = Some(Patch.Modified(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com"))),
        )).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("registers no certificate")
          case _ => false,
        updateCalls == 0,
      )
        .label("a cache miss must not read as \"no such client\" and skip validation")
    },
    test("updateClient leaves a stored mtlsAuth it does not mention alone when the tenant terminates mTLS") {
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com")),
      )))

      for
        _ <- env.terminatesMtls
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(updateRequest)
        patch = env.repository.updateClient.calls.head._2
      yield assertTrue(patch.mtlsAuth.isEmpty)
        .label("the effective value is still the stored one, which the tenant still supports")
    },
    // Redirect URI policy: what a tenant's profile admits is read from the stored profile when a URI is added.
    test("registerClient on a fapi2 tenant refuses a private-use scheme redirect, and creates nothing") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        result <- env.service.registerClient(createRequest.copy(redirectUris = Set(RedirectUri("com.example.app://callback")))).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "redirectUris"
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient holds a tenant without settings to the default profile when it adds a private-use scheme") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(ChallengeSettingsRecord.DefaultSecurityProfile)
        result <- env.service.registerClient(createRequest.copy(redirectUris = Set(RedirectUri("com.example.app://callback")))).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "redirectUris"
          case _ => false,
        createCalls == 0,
      )
    },
    // The profile source is the stored one: a tenant created a moment ago is held to the profile it was created with.
    test("registerClient reads the profile for the redirect rule only when a URI fails the strict rule") {
      val strict = new Env()
      val lenient = new Env()
      val privateUse = createRequest.copy(redirectUris = Set(RedirectUri("com.example.app://callback")))

      for
        _ <- acceptingCreate(strict)
        _ <- acceptingCreate(lenient)
        _ <- strict.service.registerClient(createRequest)
        _ <- lenient.service.registerClient(privateUse)
        readsWithoutStrictFailure = strict.challengeSettingsService.getSecurityProfile.calls
        readsWithStrictFailure = lenient.challengeSettingsService.getSecurityProfile.calls
      yield assertTrue(
        // the two requests differ only in the URI: what the second one adds is the redirect rule's own read, for this tenant
        readsWithStrictFailure.size == readsWithoutStrictFailure.size + 1,
        readsWithStrictFailure.forall(_ == tenantId),
      )
    },
    test("registerClient on a standard tenant stores a reverse-domain private-use scheme as written") {
      val env = new Env()

      for
        _ <- acceptingCreate(env)
        _ <- env.service.registerClient(createRequest.copy(redirectUris = Set(RedirectUri("com.example.app://callback"))))
        created = env.repository.createClient.calls.head
      yield assertTrue(created.redirectUris == Set(RedirectUri("com.example.app://callback")))
    },
    test("registerClient refuses a scheme that is not a reverse domain name even on a standard tenant") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(redirectUris = Set(RedirectUri("myapp://callback")))).either
        createCalls = env.repository.createClient.times
      yield assertTrue(result.left.toOption.exists(_.isInstanceOf[InvalidConsentUri]), createCalls == 0)
    },
    test("registerClient refuses plain http to a host that is not loopback, on either profile") {
      val insecure = createRequest.copy(redirectUris = Set(RedirectUri("http://app.example.com/callback")))
      val standard = new Env()
      val strict = new Env()

      for
        _ <- strict.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        underStandard <- standard.service.registerClient(insecure).either
        underFapi2 <- strict.service.registerClient(insecure).either
        created = standard.repository.createClient.times + strict.repository.createClient.times
      yield assertTrue(
        underStandard.left.toOption.exists(_.isInstanceOf[InvalidConsentUri]),
        underFapi2.left.toOption.exists(_.isInstanceOf[InvalidConsentUri]),
        created == 0,
      )
    },
    test("registerClient accepts https and loopback http redirects") {
      val env = new Env()
      val loopback = List("http://localhost:8080/cb", "http://127.0.0.1:8080/cb", "http://[::1]:8080/cb")

      for
        _ <- acceptingCreate(env)
        _ <- ZIO.foreachDiscard(loopback)(uri =>
          env.service.registerClient(createRequest.copy(redirectUris = Set(redirectUri1, RedirectUri(uri)))),
        )
        stored = env.repository.createClient.calls.map(_.redirectUris)
      yield assertTrue(
        stored == loopback.map(uri => Set(redirectUri1, RedirectUri(uri))),
      )
    },
    test("updateClient refuses a private-use redirect the patch adds, on a fapi2 tenant") {
      val env = new Env(Vector(cachedClient))

      for
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        result <- env.service.updateClient(
          noopUpdate.copy(redirectUris = PatchClientRedirectUris(add = Set(RedirectUri("com.example.app://callback")), remove = Set.empty)),
        ).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "redirectUris"
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient lets a fapi2 tenant remove a private-use redirect stored before the rule, with the profile enforced") {
      val legacy = RedirectUri("com.example.app://callback")
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "web-app.example.com")),
        requirePushedAuthorizationRequests = true,
        redirectUris = Set(redirectUri1, legacy),
      )))

      for
        _ <- env.onFapi2
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(
          noopUpdate.copy(redirectUris = PatchClientRedirectUris(add = Set.empty, remove = Set(legacy))),
        )
        patch = env.repository.updateClient.calls.head._2
      yield assertTrue(patch.redirectUris == PatchClientRedirectUris(add = Set.empty, remove = Set(legacy)))
    },
    test("registerClient rejects a non-HTTPS logoUri instead of silently dropping it") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(logoUri = Some("http://example.com/logo.png"))).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "logoUri"
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient rejects a malformed policyUri instead of silently dropping it") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(policyUri = Some("not a url"))).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "policyUri"
          case _ => false,
        createCalls == 0,
      )
    },
    test("updateClient rejects a non-HTTPS tosUri patch instead of silently dropping it") {
      val env = new Env()

      for
        result <- env.service.updateClient(updateRequest.copy(tosUri = Some(Patch.Modified("http://example.com/tos")))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "tosUri"
          case _ => false,
        updateCalls == 0,
      )
    },
    test("registerClient accepts an https frontChannelLogoutUri") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(frontChannelLogoutUri = Some("https://rp.example.com/front-logout")))
        created = env.repository.createClient.calls.head
      yield assertTrue(created.frontChannelLogoutUri.map(_.encode) == Some("https://rp.example.com/front-logout"))
    },
    test("registerClient accepts an http://localhost backChannelLogoutUri") {
      val env = new Env()

      for
        _ <- env.secureRandom.nextBytes.succeedsWith(Array.fill(32)(11.toByte))
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(backChannelLogoutUri = Some("http://localhost:3000/back-logout")))
        created = env.repository.createClient.calls.head
      yield assertTrue(created.backChannelLogoutUri.map(_.encode) == Some("http://localhost:3000/back-logout"))
    },
    test("registerClient rejects a non-HTTPS, non-localhost frontChannelLogoutUri instead of silently dropping it") {
      val env = new Env()

      for
        result <- env.service
          .registerClient(createRequest.copy(frontChannelLogoutUri = Some("http://rp.example.com/front-logout")))
          .either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "frontChannelLogoutUri"
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient rejects a malformed backChannelLogoutUri instead of silently dropping it") {
      val env = new Env()

      for
        result <- env.service
          .registerClient(createRequest.copy(backChannelLogoutUri = Some("not a url")))
          .either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "backChannelLogoutUri"
          case _ => false,
        createCalls == 0,
      )
    },
    test("updateClient rejects a non-HTTPS, non-localhost frontChannelLogoutUri instead of silently dropping it") {
      val env = new Env()

      for
        result <- env.service
          .updateClient(updateRequest.copy(frontChannelLogoutUri = Some(Patch.Modified("http://rp.example.com/front-logout"))))
          .either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "frontChannelLogoutUri"
          case _ => false,
        updateCalls == 0,
      )
    },
    test("registerClient rejects a relative frontChannelLogoutUri instead of silently dropping it") {
      val env = new Env()

      for
        result <- env.service.registerClient(createRequest.copy(frontChannelLogoutUri = Some("/relative/front-logout"))).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidConsentUri => error.field == "frontChannelLogoutUri"
          case _ => false,
        createCalls == 0,
      )
    },
    test("updateClient clears frontChannelLogoutUri and consentFlow when the patch is an explicit deletion") {
      val env = new Env()

      for
        _ <- env.repository.find.succeedsWith(None)
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(
          updateRequest.copy(
            frontChannelLogoutUri = Some(Patch.Deleted),
            consentFlow = Some(Patch.Deleted),
          ),
        )
        patch = env.repository.updateClient.calls.head._2
      yield assertTrue(patch.frontChannelLogoutUri == Some(Patch.Deleted), patch.consentFlow == Some(Patch.Deleted))
    },
    test("updateClient stores a frontChannelLogoutUri with surrounding whitespace instead of clearing it") {
      val env = new Env()

      for
        _ <- env.repository.find.succeedsWith(None)
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(
          updateRequest.copy(frontChannelLogoutUri = Some(Patch.Modified(" https://rp.example.com/front-logout "))),
        )
        patched = env.repository.updateClient.calls.head._2.frontChannelLogoutUri
      yield assertTrue(patched == Some(Patch.Modified(URL.decode("https://rp.example.com/front-logout").toOption.get)))
    },
    // The patch names no signing key, so validating only what it carries would let this
    // through and leave the edge holding a key auth can no longer verify anything against.
    test("updateClient refuses a jwks patch that leaves the stored edge signing key unpublished") {
      val env = new Env(Vector(cachedClient.copy(jwks = Some(edgeKeySet), edgeSigningKey = Some(storedEdgeSigningKey))))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        result <- env.service.updateClient(updateRequest.copy(jwks = Some(Patch.Deleted))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("edgeSigningKey needs jwks")
          case _ => false,
        updateCalls == 0,
      )
    },
    // The complement, so the rule above cannot become "a client with a signing key can no
    // longer be patched at all".
    test("updateClient leaves a stored edge signing key alone when the patch does not touch jwks") {
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.private_key_jwt,
        jwks = Some(edgeKeySet),
        edgeSigningKey = Some(storedEdgeSigningKey),
      )))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        result <- env.service.updateClient(updateRequest).either
        patched = env.repository.updateClient.calls.head._2.edgeSigningKey
      yield assertTrue(result.isRight, patched.isEmpty)
    },
    // The certificate half of the same rule: the patch names no certificate, and dropping the
    // jwks a self-signed registration matches it against leaves an edge presenting one that
    // authenticates nothing.
    test("updateClient refuses a jwks patch that unpublishes the stored certificate's key") {
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.self_signed_tls_client_auth,
        mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
        jwks = Some(edgeCertificate.jwks),
        edgeClientCertificate = Some(storedEdgeClientCertificate),
      )))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.terminatesMtls
        result <- env.service.updateClient(updateRequest.copy(jwks = Some(Patch.Modified(p384KeySet)))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration =>
            error.reason.contains("edgeClientCertificate") && error.reason.contains("does not publish")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient stores a new certificate encrypted rather than as the PEM it was given") {
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.self_signed_tls_client_auth,
        mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
        jwks = Some(edgeCertificate.jwks),
      )))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.terminatesMtls
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(32)(9.toByte))
        result <- env.service.updateClient(updateRequest.copy(
          edgeClientCertificate = Some(Patch.Modified(PrivateClientCertificate(edgeCertificate.bundle))),
        )).either
        patched = env.repository.updateClient.calls.head._2.edgeClientCertificate
      yield assertTrue(
        result.isRight,
        patched.exists:
          case Patch.Modified(stored) => !stored.sameElements(storedEdgeClientCertificate)
          case Patch.Deleted => false,
      )
    },
    test("rotateClientSecret returns new secret and stores encrypted secret") {
      val env = new Env()
      val secretBytes = Array.fill(32)(21.toByte)
      val encryptedBytes = Array.fill(48)(27.toByte)
      val storedSecret = Secret(encryptedBytes)

      for
        _ <- env.repository.find.succeedsWith(Some(cachedClient))
        _ <- env.secureRandom.nextBytes.succeedsWith(secretBytes)
        _ <- env.securityService.encryptAes256.succeedsWith(encryptedBytes)
        _ <- env.repository.rotateClientSecret.succeedsWith(())
        result <- env.service.rotateClientSecret(clientId)
        rotateCall = env.repository.rotateClientSecret.calls.head
        encryptCall = env.securityService.encryptAes256.calls.head
      yield assertTrue(
        result.sameElements(secretBytes),
        encryptCall._1.sameElements(secretBytes),
        rotateCall._1 == clientId,
        rotateCall._2.sameElements(storedSecret),
      )
    },
    test("deletePreviousClientSecret and deleteClient delegate to repository") {
      val env = new Env()

      for
        _ <- env.repository.find.succeedsWith(Some(cachedClient))
        _ <- env.repository.deletePreviousClientSecret.succeedsWith(())
        _ <- env.repository.deleteClient.succeedsWith(())
        _ <- env.service.deletePreviousClientSecret(clientId)
        _ <- env.service.deleteClient(clientId)
      yield assertTrue(
        env.repository.deletePreviousClientSecret.calls === List(clientId),
        env.repository.deleteClient.calls === List(clientId),
      )
    },
    test("rotateClientSecret is rejected for a public client") {
      val env = new Env()

      for
        _ <- env.repository.find.succeedsWith(Some(cachedClient.copy(authMethod = AuthMethod.none, secret = None)))
        result <- env.service.rotateClientSecret(clientId).either
        rotations = env.repository.rotateClientSecret.times
      yield assertTrue(
        result == Left(ClientHasNoSecret(clientId)),
        rotations == 0,
      )
    },
    test("rotateClientSecret is rejected for a confidential client that authenticates some other way") {
      val env = new Env()

      for
        _ <- env.repository.find.succeedsWith(Some(cachedClient.copy(
          authMethod = AuthMethod.private_key_jwt,
          secret = None,
          jwks = Some(publicKeySet),
        )))
        result <- env.service.rotateClientSecret(clientId).either
        rotations = env.repository.rotateClientSecret.times
      yield assertTrue(
        result == Left(ClientHasNoSecret(clientId)),
        rotations == 0,
      )
        .label("a rotated secret the token endpoint refuses reads exactly like one it accepts")
    },
    test("deletePreviousClientSecret is rejected for a public client") {
      val env = new Env()

      for
        _ <- env.repository.find.succeedsWith(Some(cachedClient.copy(authMethod = AuthMethod.none, secret = None)))
        result <- env.service.deletePreviousClientSecret(clientId).either
        deletions = env.repository.deletePreviousClientSecret.times
      yield assertTrue(
        result == Left(ClientHasNoSecret(clientId)),
        deletions == 0,
      )
    },
    test("sync removes cached client on delete event") {
      val env = new Env(Vector(cachedClient, otherTenantClient))

      for
        _ <- env.service.sync(SyncEvent.ClientsUpdated(clientId, SyncEvent.Op.DELETE))
        cached <- env.cache.get
      yield assertTrue(cached === Vector(otherTenantClient))
    },
    test("sync upserts fetched client with decrypted secret for non-delete event") {
      val env = new Env(Vector(cachedClient, otherTenantClient))
      val decryptedBytes = Array.fill(32)(9.toByte)
      val updatedClient = cachedClient.copy(clientName = Map("en" -> "Updated Web App"), permissions = Set(readPermission, writePermission))
      val decryptedClient = updatedClient.copy(secret = Some(Secret(decryptedBytes)))

      for
        _ <- env.securityService.decryptAes256.succeedsWith(decryptedBytes)
        _ <- env.repository.find.succeedsWith(Some(updatedClient))
        _ <- env.service.sync(SyncEvent.ClientsUpdated(clientId, SyncEvent.Op.UPDATE))
        cached <- env.cache.get
      yield assertTrue(
        env.repository.find.calls === List(clientId),
        cached === Vector(otherTenantClient, decryptedClient), // sorted by ID: mobile-app, web-app
      )
    },
    test("sync removes cached client when record is missing on non-delete event") {
      val env = new Env(Vector(cachedClient, otherTenantClient))

      for
        _ <- env.repository.find.succeedsWith(None)
        _ <- env.service.sync(SyncEvent.ClientsUpdated(clientId, SyncEvent.Op.UPDATE))
        cached <- env.cache.get
      yield assertTrue(
        env.repository.find.calls === List(clientId),
        cached === Vector(otherTenantClient),
      )
    },
    test("verifySecret accepts the central-admin client's current secret") {
      val currentSecret = Secret(Array.fill(32)(1.toByte))
      val adminClient = cachedClient.copy(id = CentralConfig.centralClientId, secret = Some(currentSecret))
      val env = new Env(Vector(adminClient))
      for result <- env.service.verifySecret(currentSecret)
      yield assertTrue(result)
    },
    test("verifySecret accepts the central-admin client's previous secret") {
      val currentSecret = Secret(Array.fill(32)(1.toByte))
      val previousSecret = Secret(Array.fill(32)(2.toByte))
      val adminClient = cachedClient.copy(id = CentralConfig.centralClientId, secret = Some(currentSecret), previousSecret = Some(previousSecret))
      val env = new Env(Vector(adminClient))
      for result <- env.service.verifySecret(previousSecret)
      yield assertTrue(result)
    },
    test("verifySecret rejects a secret that matches neither current nor previous") {
      val adminClient = cachedClient.copy(id = CentralConfig.centralClientId, secret = Some(Secret(Array.fill(32)(1.toByte))))
      val env = new Env(Vector(adminClient))
      for result <- env.service.verifySecret(Secret(Array.fill(32)(9.toByte)))
      yield assertTrue(!result)
    },
    // An edge-fronted native client: the tenant's mTLS header is never consulted, its edge presents the certificate on auth's own listener.
    test("registerClient accepts an edge-fronted native client without the tenant forwarding certificates") {
      val env = new Env()
      val request = edgeFrontedNativeRequest(edgeCertificate)

      for
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        result <- env.service.registerClient(request)
        created = env.repository.createClient.calls.head
        lookups = env.challengeSettingsService.getMtlsCertificateHeader.times
      yield assertTrue(
        lookups == 0,
        result.secret.isEmpty,
        created.applicationType == ApplicationType.native,
        created.isEdgeFrontedNative,
        created.isConfidential,
        !created.bindsAccessTokens,
      )
    },
    test("registerClient accepts an edge-fronted native client under a fapi2 tenant, without the tenant forwarding certificates") {
      val env = new Env()

      for
        // not `onFapi2`: no header is stubbed, so a lookup would fail the registration
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        result <- env.service.registerClient(edgeFrontedNativeRequest(edgeCertificate)).either
        createCalls = env.repository.createClient.times
        lookups = env.challengeSettingsService.getMtlsCertificateHeader.times
      yield assertTrue(result.isRight, createCalls == 1, lookups == 0)
        .label("its tokens are sender-constrained by DPoP, not by the certificate edge shares")
    },
    test("registerClient refuses an edge-fronted native client without DPoP, under any profile, naming the field") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        result <- env.service.registerClient(
          edgeFrontedNativeRequest(edgeCertificate).copy(dpopBoundAccessTokens = false),
        ).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("dpopBoundAccessTokens")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient reads the same request without an applicationType as a web client, whose tokens are bound") {
      val env = new Env()
      val request = edgeFrontedNativeRequest(edgeCertificate).copy(applicationType = None)

      for
        _ <- env.terminatesMtls
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(request)
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.applicationType == ApplicationType.web,
        !created.isEdgeFrontedNative,
        created.bindsAccessTokens,
      )
    },
    test("registerClient refuses a native client that does not require pushed authorization requests, naming the field") {
      val env = new Env()

      for
        result <- env.service.registerClient(
          edgeFrontedNativeRequest(edgeCertificate).copy(requirePushedAuthorizationRequests = false),
        ).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("requirePushedAuthorizationRequests")
          case _ => false,
        createCalls == 0,
      )
    },
    // #440: the certificate edge presents, issued by central rather than supplied.
    test("registerClient issues the edge's certificate from central's CA and registers the client by its subject") {
      val env = new Env()
      val request = edgeFrontedNativeRequest(TestCertificates.generate(subject = "CN=unused"))
        .copy(mtlsAuth = None, edgeClientCertificate = None, issueEdgeClientCertificate = true)

      for
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        result <- env.service.registerClient(request)
        created = env.repository.createClient.calls.head
        encrypted = env.securityService.encryptAes256.calls.map((plain, _) => String(plain, StandardCharsets.UTF_8))
        // the encrypted values are the certificate bundle and nothing else here, but pick it by shape rather than by position
        material = encrypted.find(_.contains("BEGIN CERTIFICATE")).flatMap(PrivateClientCertificate(_).material.toOption)
      yield assertTrue(
        created.mtlsAuth == Some(MutualTlsAuth.TlsClientAuth(
          MutualTlsSubjectType.subject_dn,
          s"CN=$clientId,OU=$tenantId,O=Versola",
        )),
        created.edgeClientCertificate.isDefined,
        // Nothing about the certificate comes back to the caller.
        result.secret.isEmpty,
        result.privateKey.isEmpty,
      ) && assertTrue(
        material.isDefined,
        material.exists(_.subjectDn == s"CN=$clientId,OU=$tenantId,O=Versola"),
        material.exists(_.leaf.getIssuerX500Principal == clientCa.certificate.getSubjectX500Principal),
        material.exists(m => Try(m.leaf.verify(clientCa.certificate.getPublicKey)).isSuccess),
      ).label("the certificate stored for edge is the one issued, signed by the CA")
    },
    test("registerClient issues the certificate of an edge-fronted web client too") {
      val env = new Env()

      for
        _ <- env.terminatesMtls
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        _ <- env.repository.createClient.succeedsWith(())
        _ <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.tls_client_auth,
          issueEdgeClientCertificate = true,
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        created.mtlsAuth == Some(MutualTlsAuth.TlsClientAuth(
          MutualTlsSubjectType.subject_dn,
          s"CN=$clientId,OU=$tenantId,O=Versola",
        )),
        created.edgeClientCertificate.isDefined,
        created.applicationType == ApplicationType.web,
      )
    },
    test("registerClient refuses to issue a certificate when central has no CA") {
      val env = new Env(certificateAuthority = ClientCertificateAuthority.Unconfigured)

      for
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.tls_client_auth,
          issueEdgeClientCertificate = true,
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("client-certificate-authority")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient refuses to issue a certificate once central's CA has expired") {
      val expiredAt = Instant.parse("2026-01-01T00:00:00Z")
      val expired = new ClientCertificateAuthority:
        override def issue(tenantId: TenantId, clientId: ClientId) =
          ZIO.fail(ClientCertificateAuthority.Expired(expiredAt))
      val env = new Env(certificateAuthority = expired)

      for
        result <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.tls_client_auth,
          issueEdgeClientCertificate = true,
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains(s"expired at $expiredAt")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient refuses to issue a certificate beside a supplied one, before issuing") {
      val certificate = TestCertificates.generate(subject = "CN=supplied")
      val authority = stub[ClientCertificateAuthority]
      val env = new Env(certificateAuthority = authority)

      for
        result <- env.service.registerClient(
          edgeFrontedNativeRequest(certificate).copy(mtlsAuth = None, issueEdgeClientCertificate = true),
        ).either
        issued = authority.issue.times
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("cannot be combined with edgeClientCertificate")
          case _ => false,
        issued == 0,
        createCalls == 0,
      )
    },
    // #463: a client whose edge generates the certificate stores none, which an update must not read
    // as a native client missing the one it is required to have.
    test("updateClient keeps an enrolled native client, which stores no certificate, from reading as missing one") {
      val env = new Env(Vector(cachedClient.copy(
        applicationType = ApplicationType.native,
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, "CN=ios-app")),
        edgeClientCertificate = None,
        accessTokenTtl = 3600.seconds,
        dpopBoundAccessTokens = true,
        requirePushedAuthorizationRequests = true,
        redirectUris = Set(redirectUri1),
      )))
      val renaming = updateRequest.copy(accessTokenTtl = None, redirectUris = PatchClientRedirectUris(Set.empty, Set.empty))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        withoutEnrolment <- env.service.updateClient(renaming).either
        enrolled <- env.service.updateClient(renaming, edgeCertificateEnrolled = true).either
      yield assertTrue(
        withoutEnrolment.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("edgeClientCertificate")
          case _ => false,
        enrolled.isRight,
      )
    },
    test("updateClient of an edge-fronted native client that changes its mtlsAuth does not consult the tenant's mTLS header") {
      val env = new Env(Vector(cachedClient.copy(
        applicationType = ApplicationType.native,
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, edgeCertificate.subjectDn)),
        edgeClientCertificate = Some(storedEdgeClientCertificate),
        accessTokenTtl = 3600.seconds,
        dpopBoundAccessTokens = true,
        requirePushedAuthorizationRequests = true,
        redirectUris = Set(redirectUri1),
      )))

      for
        _ <- env.repository.updateClient.succeedsWith(())
        result <- env.service.updateClient(
          noopUpdate.copy(mtlsAuth = Some(Patch.Modified(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, edgeCertificate.subjectDn)))),
        ).either
        lookups = env.challengeSettingsService.getMtlsCertificateHeader.times
      yield assertTrue(result.isRight, lookups == 0)
    },
    test("checkRegistration of an edge-fronted native client, with no partner, answers and writes nothing") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        _ <- env.securityService.encryptAes256.succeedsWith(Array.fill(48)(17.toByte))
        fine <- env.service.checkRegistration(edgeFrontedNativeRequest(edgeCertificate), None).either
        refused <- env.service.checkRegistration(
          edgeFrontedNativeRequest(edgeCertificate).copy(requirePushedAuthorizationRequests = false),
          None,
        ).either
        createCalls = env.repository.createClient.times
        lookups = env.challengeSettingsService.getMtlsCertificateHeader.times
      yield assertTrue(
        fine.isRight,
        refused.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("requirePushedAuthorizationRequests")
          case _ => false,
        createCalls == 0,
        lookups == 0,
      )
    },
    test("updateClient refuses to turn DPoP off on an edge-fronted native client, naming the field") {
      val env = new Env(Vector(cachedClient.copy(
        applicationType = ApplicationType.native,
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, edgeCertificate.subjectDn)),
        edgeClientCertificate = Some(storedEdgeClientCertificate),
        accessTokenTtl = 3600.seconds,
        dpopBoundAccessTokens = true,
        requirePushedAuthorizationRequests = true,
        redirectUris = Set(redirectUri1),
      )))

      for
        result <- env.service.updateClient(noopUpdate.copy(dpopBoundAccessTokens = Some(false))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("dpopBoundAccessTokens")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("verifySecret rejects when no central-admin client is cached") {
      val env = new Env(Vector(cachedClient))
      for result <- env.service.verifySecret(Secret(Array.fill(32)(1.toByte)))
      yield assertTrue(!result)
    },
    // Profile enforcement: the tenant's profile is read when a client is registered or updated, and held to every reason at once.
    test("registerClient on a fapi2 tenant refuses a client_secret client with every reason in one message") {
      val env = new Env()

      for
        _ <- env.terminatesMtls
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        _ <- acceptingCreate(env)
        result <- env.service.registerClient(createRequest).either
        createCalls = env.repository.createClient.times
        reason = result.left.toOption.collect { case error: InvalidRegistrationConfiguration => error.reason }
      yield assertTrue(
        reason.exists(_.contains("not client_secret")),
        reason.exists(_.contains("sender-constrained")),
        reason.exists(_.contains("pushed authorization")),
        createCalls == 0,
      )
    },
    test("registerClient on a fapi2 tenant accepts the web client the profile describes, with no secret") {
      val env = new Env()

      for
        _ <- env.onFapi2
        _ <- env.repository.createClient.succeedsWith(())
        result <- env.service.registerClient(fapi2Request)
        createCalls = env.repository.createClient.times
      yield assertTrue(result.secret.isEmpty, createCalls == 1)
    },
    test("registerClient on a fapi2 tenant refuses a public client") {
      val env = new Env()

      for
        _ <- env.onFapi2
        result <- env.service.registerClient(fapi2Request.copy(authMethod = AuthMethod.none, mtlsAuth = None)).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("not none")
          case _ => false,
        createCalls == 0,
      )
    },
    test("registerClient refuses a loopback http redirect for a web client in production, and admits it outside production") {
      val loopback = fapi2Request.copy(redirectUris = Set(RedirectUri("http://127.0.0.1:9005/complete")))
      val production = new Env(envName = EnvName.Prod)
      val local = new Env(envName = EnvName.Test("local"))

      for
        _ <- production.onFapi2
        _ <- local.onFapi2
        _ <- local.repository.createClient.succeedsWith(())
        refused <- production.service.registerClient(loopback).either
        admitted <- local.service.registerClient(loopback).either
        productionCreates = production.repository.createClient.times
      yield assertTrue(
        refused.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("https redirect URIs")
          case _ => false,
        productionCreates == 0,
        admitted.isRight,
      )
    },
    test("registerClient with enforceSecurityProfile off seeds a client outside the profile") {
      val env = new Env()

      for
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        _ <- acceptingCreate(env)
        result <- env.service.registerClient(createRequest, enforceSecurityProfile = false)
        createCalls = env.repository.createClient.times
      yield assertTrue(result.secret.isDefined, createCalls == 1)
    },
    test("updateClient holds a client registered outside the profile to it, even for a patch that has nothing to do with it") {
      val env = new Env(Vector(cachedClient))

      for
        _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
        result <- env.service.updateClient(noopUpdate.copy(theme = Some("dark"))).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("not client_secret")
          case _ => false,
        updateCalls == 0,
      )
    },
    test("updateClient admits the patch that brings a client into the profile") {
      // The client already authenticates by certificate, the method it was registered with,
      // and is only short of the pushed requests the profile asks of it.
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "web-app.example.com")),
        requirePushedAuthorizationRequests = false,
      )))

      for
        _ <- env.onFapi2
        _ <- env.repository.updateClient.succeedsWith(())
        _ <- env.service.updateClient(noopUpdate.copy(requirePushedAuthorizationRequests = Some(true)))
        updateCalls = env.repository.updateClient.times
      yield assertTrue(updateCalls == 1)
    },
    test("updateClient reads the redirect URIs a patch adds against the profile") {
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "web-app.example.com")),
        requirePushedAuthorizationRequests = true,
      )))

      for
        _ <- env.onFapi2
        result <- env.service.updateClient(
          noopUpdate.copy(redirectUris = PatchClientRedirectUris(add = Set(RedirectUri("http://127.0.0.1:9005/complete")), remove = Set.empty)),
        ).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("https redirect URIs")
          case _ => false,
        updateCalls == 0,
      )
    },
    // The repository folds `-- remove ++ add`, so a URI named in both sets is stored. Folding
    // it the other way round for the profile check dropped it from the check while the row
    // kept it -- a loopback http redirect that FAPI 2.0 admits only for a native client.
    test("updateClient holds a redirect URI named in both add and remove to the profile") {
      val loopback = RedirectUri("http://localhost:9005/complete")
      val env = new Env(Vector(cachedClient.copy(
        authMethod = AuthMethod.tls_client_auth,
        secret = None,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "web-app.example.com")),
        requirePushedAuthorizationRequests = true,
      )))

      for
        _ <- env.onFapi2
        result <- env.service.updateClient(
          noopUpdate.copy(redirectUris = PatchClientRedirectUris(add = Set(loopback), remove = Set(loopback))),
        ).either
        updateCalls = env.repository.updateClient.times
      yield assertTrue(
        result.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("https redirect URIs")
          case _ => false,
        updateCalls == 0,
      )
    },
    // #421 made `applicationType` where a registration states it is a mobile binary; before
    // this the profile read it off the console's `device` template instead, so a native client
    // registered through the API was refused the loopback redirect RFC 8252 §7.3 grants it.
    test("registerClient reads native off applicationType, not only the console template") {
      val env = new Env()

      for
        _ <- env.onFapi2
        result <- env.service.registerClient(fapi2Request.copy(
          applicationType = Some(ApplicationType.native),
          authMethod = AuthMethod.none,
          mtlsAuth = None,
          accessTokenTtl = 3600,
          redirectUris = Set(RedirectUri("http://127.0.0.1:9005/complete")),
        )).either
        reason = result.left.toOption.collect { case error: InvalidRegistrationConfiguration => error.reason }
      yield assertTrue(
        // Public, which a fapi2 tenant refuses -- but not for the loopback redirect URI,
        // which RFC 8252 §7.3 grants a native app.
        reason.exists(_.contains("not none")),
        !reason.exists(_.contains("https redirect URIs")),
      )
    },
    // A FAPI 2.0 tenant admits no `client_secret`, so registration issuing one is no help
    // there: without these, the caller has to arrive already holding a key, and obtaining one
    // is exactly the step that has no answer inside the product.
    test("registerClient generates the key a private_key_jwt client signs with, keeping only its public half") {
      val env = new Env()

      for
        _ <- env.securityService.generateEcKeyPair.succeedsWith(generatedEcKeyPair)
        _ <- env.repository.createClient.succeedsWith(())
        registered <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.private_key_jwt,
          generateJwks = Some(ClientAssertion.Algorithm.ES256),
        ))
        created = env.repository.createClient.calls.head
      yield assertTrue(
        // The half that was handed back verifies against the half that was stored -- the
        // client could not authenticate with it otherwise.
        registered.privateKey.exists: key =>
          created.jwks.exists(keySet => PrivateJsonWebKey.publishedIn(key, keySet).isRight),
        // `JsonWebKeySet.validate` refuses private key material, so passing it is what says
        // the stored set carries none.
        created.jwks.exists(keySet => JsonWebKeySet.validateForAssertions(keySet.document).isRight),
        created.authMethod == AuthMethod.private_key_jwt,
        created.secret.isEmpty,
      )
    },
    test("registerClient refuses generateJwks alongside jwks, or for a method that reads neither") {
      val env = new Env()

      for
        _ <- env.repository.createClient.succeedsWith(())
        both <- env.service.registerClient(createRequest.copy(
          authMethod = AuthMethod.private_key_jwt,
          jwks = Some(publicKeySet),
          generateJwks = Some(ClientAssertion.Algorithm.ES256),
        )).either
        wrongMethod <- env.service.registerClient(createRequest.copy(
          generateJwks = Some(ClientAssertion.Algorithm.ES256),
        )).either
        createCalls = env.repository.createClient.times
      yield assertTrue(
        both.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("cannot be combined with jwks")
          case _ => false,
        wrongMethod.left.toOption.exists:
          case error: InvalidRegistrationConfiguration => error.reason.contains("which client_secret does not read")
          case _ => false,
        createCalls == 0,
      )
    },
    test("a service client whose key registration generated is admitted by FAPI 2.0") {
      val env = new Env()

      for
        _ <- env.securityService.generateEcKeyPair.succeedsWith(generatedEcKeyPair)
        _ <- env.repository.createClient.succeedsWith(())
        registered <- env.service.registerClient(serviceClientRequest)
        created = env.repository.createClient.calls.head
        violations = InvalidRegistrationConfiguration.profileViolations(
          SecurityProfile.fapi2,
          InvalidRegistrationConfiguration.ProfileSubject.of(created),
          allowHttpLoopback = false,
        )
      yield assertTrue(
        violations.isEmpty,
        registered.privateKey.isDefined,
      )
    },
    suite("a partner's client (#549, #962)")(
      // Recorded for the owner's decision (#962): what a `fapi2` tenant does with a partner's client. `PartnerClientRequest` is what a
      // partner's console sends through `/edge/partner/clients`; `toCreateClientRequest` is exactly what central registers for it
      // (PartnerClientService.create calls registerClient with it, `Pending`, `allowOutsideLimits`), and the operator's
      // `POST /configuration/clients/web` with `partnerId` reaches the same registerClient.
      suite("under a fapi2 tenant")(
        test(
          "a partner's web client (tls_client_auth, the group's certificate) is accepted: its tokens are certificate-bound, so sender-constrained",
        ) {
          val env = new Env()
          val registration = partnerEdgeRequest(PartnerClientKind.web).toCreateClientRequest(acme)
          for
            _ <- env.partners.findFresh.succeedsWith(Some(acme))
            _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
            _ <- env.repository.createClient.succeedsWith(())
            result <- env.service.registerClient(registration, approval = ClientApproval.Pending, allowOutsideLimits = true).either
            stored = env.repository.createClient.calls.headOption
          yield assertTrue(
            !registration.dpopBoundAccessTokens,
            result.isRight,
            // bound by what it authenticates with, like any tls_client_auth client, with no flag of its own
            stored.exists(_.bindsAccessTokens),
          )
        },
        // Not the profile's doing: the rule for a native client in any tenant (#421) wants it public or edge-fronted with an
        // `edgeClientCertificate`, which a partner's client does not have (its credential is the group's certificate, which central does
        // not hold). So a partner's native client cannot be registered at all, `standard` tenant included, and the profile is never reached.
        test("a partner's native (device) client is refused in a fapi2 tenant, and in a standard one, by the native rule and not by the profile") {
          val registration = partnerEdgeRequest(PartnerClientKind.native, accessTokenTtl = 3600).toCreateClientRequest(acme)
          def refusal(profile: SecurityProfile) =
            val env = new Env()
            for
              _ <- env.partners.findFresh.succeedsWith(Some(acme))
              _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(profile)
              result <- env.service.registerClient(registration, approval = ClientApproval.Pending, allowOutsideLimits = true).either
            yield (result.left.toOption.collect { case error: InvalidRegistrationConfiguration => error.reason }, env.repository.createClient.calls)
          for
            fapi2 <- refusal(SecurityProfile.fapi2)
            standard <- refusal(SecurityProfile.standard)
          yield assertTrue(
            registration.dpopBoundAccessTokens,
            fapi2._1.exists(_.contains("needs edgeClientCertificate")),
            standard._1.exists(_.contains("needs edgeClientCertificate")),
            fapi2._2.isEmpty,
            standard._2.isEmpty,
          )
        },
        test("the console client of a partner (a web client, as the partner service registers it) is accepted for the same reason") {
          val env = new Env()
          // what PartnerService.consoleClient registers: web, tls_client_auth by the group, no DPoP, no certificate-bound tokens, no consent
          val console =
            partnerEdgeRequest(PartnerClientKind.web).toCreateClientRequest(acme).copy(id = ClientId("acme-console"), consentFlow = None)
          for
            _ <- env.partners.findFresh.succeedsWith(Some(acme))
            _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
            _ <- env.repository.createClient.succeedsWith(())
            result <- env.service.registerClient(console, allowOutsideLimits = true).either
          yield assertTrue(result.isRight, env.repository.createClient.calls.headOption.exists(_.bindsAccessTokens))
        },
        test("checkRegistration answers what registerClient would (the profile, the redirect URI, the partner's rules), and writes nothing") {
          val env = new Env()
          val console = partnerEdgeRequest(PartnerClientKind.web).toCreateClientRequest(acme).copy(id = ClientId("acme-console"), consentFlow = None)
          // what the partner's rules refuse: a client that authenticates with a secret
          val unbound = console.copy(authMethod = AuthMethod.client_secret, mtlsAuth = None)
          for
            _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
            fine <- env.service.checkRegistration(console, Some(acme)).either
            refused <- env.service.checkRegistration(unbound, Some(acme)).either
            badRedirect <- env.service.checkRegistration(console.copy(redirectUris = Set(RedirectUri("http://example.com/cb"))), Some(acme)).either
          yield assertTrue(
            fine.isRight,
            badRedirect.isLeft,
            refused.left.toOption.exists:
              case error: InvalidRegistrationConfiguration => error.reason.contains("not client_secret")
              case _ => false,
            env.repository.createClient.calls.isEmpty,
          )
        },
        test("the operator's POST /configuration/clients/web with partnerId is accepted the same way (the same registerClient, profile enforced)") {
          val env = new Env()
          for
            _ <- env.partners.findFresh.succeedsWith(Some(acme))
            _ <- env.challengeSettingsService.getSecurityProfile.succeedsWith(SecurityProfile.fapi2)
            _ <- env.repository.createClient.succeedsWith(())
            result <- env.service.registerClient(partnerRequest.copy(requirePushedAuthorizationRequests = true)).either
          yield assertTrue(result.isRight)
        },
        // not about the profile: the rule that a DPoP-bound access token lives at least an hour holds in every tenant, and a partner's
        // native client is DPoP-bound, so a native client that asks for fewer seconds is refused in a standard tenant as well
        test("a partner's native client whose access token lives under an hour is refused, whatever the tenant's profile") {
          val env = new Env()
          val registration = partnerEdgeRequest(PartnerClientKind.native).toCreateClientRequest(acme)
          for
            _ <- env.partners.findFresh.succeedsWith(Some(acme))
            result <- env.service.registerClient(registration, approval = ClientApproval.Pending, allowOutsideLimits = true).either
          yield assertTrue(
            result.left.toOption.exists:
              case error: InvalidRegistrationConfiguration => error.reason.contains("at least 3600s")
              case _ => false,
          )
        },
      ),
      test("registerClient never stores a partner's client without consent: none sent is the default screen") {
        val env = new Env()
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.createClient.succeedsWith(())
          _ <- env.service.registerClient(partnerRequest.copy(consentFlow = None))
          stored = env.repository.createClient.calls.head
        yield assertTrue(
          stored.consentFlow.contains(PartnerClientRequest.DefaultConsent.toDomain),
          stored.partnerId == Some(acme.id),
        )
      },
      test("registerClient refuses a client with a consent flow and no partner, whichever kind, and stores nothing") {
        val env = new Env()
        val consent = Some(PartnerClientRequest.DefaultConsent)
        for
          web <- env.service.registerClient(createRequest.copy(consentFlow = consent)).either
          native <- env.service.registerClient(createRequest.copy(consentFlow = consent, template = Some(ClientTemplate(ClientKind.device)))).either
          fapi2Style <- env.service.registerClient(fapi2Request.copy(consentFlow = consent)).either
        yield assertTrue(
          List(web, native, fapi2Style).forall(
            _.left.toOption.exists:
              case error: InvalidRegistrationConfiguration => error.reason == InvalidRegistrationConfiguration.ConsentOnlyForPartnerReason
              case _ => false,
          ),
          env.repository.createClient.calls.isEmpty,
        )
      },
      test("the partner's console is the one client of a partner without consent: registered with none, and consent cannot be given to it") {
        val acmeConsole = partnerRequest.copy(id = ClientId("acme-console"), consentFlow = None)
        val env = new Env(Vector(partnerClient("acme-console", ClientApproval.Approved).copy(consentFlow = None)))
        val own = ConsentFlowDto(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.createClient.succeedsWith(())
          _ <- env.repository.updateClient.succeedsWith(())
          registered <- env.service.registerClient(acmeConsole, allowOutsideLimits = true).either
          storedConsole = env.repository.createClient.calls.head
          withConsent <- env.service.registerClient(acmeConsole.copy(consentFlow = Some(own)), allowOutsideLimits = true).either
          adding <- env.service.updateClient(noopUpdate.copy(clientId = ClientId("acme-console"), consentFlow = Some(Patch.Modified(own)))).either
          // every other client of the partner still gets one
          _ <- env.service.registerClient(partnerRequest.copy(consentFlow = None))
          other = env.repository.createClient.calls.last
          refused = (result: Either[Any, Any]) =>
            result.left.toOption.exists:
              case error: InvalidRegistrationConfiguration => error.reason.contains("console")
              case _ => false
        yield assertTrue(
          registered.isRight,
          storedConsole.consentFlow.isEmpty,
          refused(withConsent),
          refused(adding),
          env.repository.createClient.calls.size == 2,
          other.consentFlow.contains(PartnerClientRequest.DefaultConsent.toDomain),
        )
      },
      test("a partner that is full is the registration's refusal: what the repository answers under the lock is the client's 400") {
        val env = new Env()
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.createClient.failsWith(PartnerClientLimitReached(acme.id, 5))
          result <- env.service.registerClient(partnerRequest).either
        yield assertTrue(
          result.left.toOption.exists:
            case error: InvalidRegistrationConfiguration => error.reason.contains("at most 5 clients")
            case _ => false,
        )
      },
      test("registerClient keeps the consent a partner's client was sent, as sent") {
        val env = new Env()
        val own = ConsentFlowDto(allowPartial = true, rememberDuration = Some(3600), requiredScopes = Set.empty, offlineAccessOptional = true)
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.createClient.succeedsWith(())
          _ <- env.service.registerClient(partnerRequest.copy(consentFlow = Some(own)))
        yield assertTrue(env.repository.createClient.calls.head.consentFlow.contains(own.toDomain))
      },
      test("updateClient: a first-party client without consent cannot be given one; one that has some (from before) stays editable") {
        val withConsent = cachedClient.copy(consentFlow =
          Some(ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
        )
        val without = new Env(Vector(cachedClient.copy(consentFlow = None)))
        val before = new Env(Vector(withConsent))
        val owned = new Env(Vector(partnerClient("web-app", ClientApproval.Approved)))
        val own = ConsentFlowDto(allowPartial = true, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)
        for
          _ <- before.repository.updateClient.succeedsWith(())
          _ <- owned.repository.updateClient.succeedsWith(())
          _ <- owned.partners.findFresh.succeedsWith(Some(acme))
          adding <- without.service.updateClient(noopUpdate.copy(consentFlow = Some(Patch.Modified(own)))).either
          modifying <- before.service.updateClient(noopUpdate.copy(consentFlow = Some(Patch.Modified(own)))).either
          keeping <- before.service.updateClient(noopUpdate).either
          removing <- before.service.updateClient(noopUpdate.copy(consentFlow = Some(Patch.Deleted))).either
          ownedModifying <- owned.service.updateClient(noopUpdate.copy(consentFlow = Some(Patch.Modified(own)))).either
        yield assertTrue(
          adding.left.toOption.exists:
            case error: InvalidRegistrationConfiguration => error.reason == InvalidRegistrationConfiguration.ConsentOnlyForPartnerReason
            case _ => false,
          without.repository.updateClient.calls.isEmpty,
          modifying.isRight,
          keeping.isRight,
          // the existing rule stays as it was: consent is not taken away
          removing.left.toOption.exists:
            case error: InvalidRegistrationConfiguration => error.reason.startsWith("consentFlow cannot be removed")
            case _ => false,
          ownedModifying.isRight,
        )
      },
      test(
        "registerClient refuses one outside the partner's limits, unless the caller records a request for approval, and then stores it as the caller says",
      ) {
        val env = new Env()
        val wide = partnerRequest.copy(allowedScopes = Set(ScopeToken("openid"), ScopeToken("email")))
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.createClient.succeedsWith(())
          refused <- env.service.registerClient(wide).either
          _ <- env.service.registerClient(wide, approval = ClientApproval.Pending, allowOutsideLimits = true)
          created = env.repository.createClient.calls.head
        yield assertTrue(
          refused.left.toOption.exists:
            case error: InvalidRegistrationConfiguration => error.reason.contains("scope")
            case _ => false,
          env.repository.createClient.calls.size == 1,
          created.partnerId == Some(acme.id),
          created.approval == ClientApproval.Pending,
        )
      },
      test(
        "a partner's tls_client_auth web client binds its tokens like any other, and needs no mTLS header from its tenant: its edge presents the group's certificate on auth's own listener",
      ) {
        val env = new Env()
        for
          _ <- env.terminatesNoMtls
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.createClient.succeedsWith(())
          _ <- env.service.registerClient(partnerRequest)
          created = env.repository.createClient.calls.head
          lookups = env.challengeSettingsService.getMtlsCertificateHeader.times
        yield assertTrue(
          lookups == 0,
          created.mtlsAuth == Some(groupAuth),
          // no flag of its own: authenticating with a certificate binds the tokens, as for a first-party client, and a refresh through
          // another edge of the group re-binds them (auth, `authenticatesByEdgeGroup`)
          !created.certificateBoundAccessTokens,
          created.bindsAccessTokens,
          created.copy(partnerId = None).bindsAccessTokens,
        )
      },
      test("registerClient refuses a client over the partner's maxClients, pending ones counted") {
        val env = new Env(Vector(partnerClient("acme-one", ClientApproval.Approved), partnerClient("acme-two", ClientApproval.Pending)))
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          refused <- env.service.registerClient(partnerRequest.copy(id = ClientId("acme-three"))).either
        yield assertTrue(
          refused.left.toOption.exists:
            case error: InvalidRegistrationConfiguration => error.reason.contains("at most 2")
            case _ => false,
          env.repository.createClient.calls.isEmpty,
        )
      },
      test("updateClient holds a partner's client to the same rules, as the patch would leave it") {
        val stored = partnerClient("acme-one", ClientApproval.Approved)
        val env = new Env(Vector(stored))
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.updateClient.succeedsWith(())
          refused <- env.service.updateClient(
            noopUpdate.copy(
              clientId = stored.id,
              redirectUris = PatchClientRedirectUris(Set(RedirectUri("https://evil.test/cb")), Set.empty),
            ),
          ).either
        yield assertTrue(
          refused.left.toOption.exists:
            case error: InvalidRegistrationConfiguration => error.reason.contains("redirectUris")
            case _ => false,
          env.repository.updateClient.calls.isEmpty,
        )
      },
      test("updateClient of a partner's client that restates its mtlsAuth does not consult the tenant's mTLS header") {
        val stored = partnerClient("acme-one", ClientApproval.Approved)
        val env = new Env(Vector(stored))
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.updateClient.succeedsWith(())
          result <- env.service.updateClient(noopUpdate.copy(clientId = stored.id, mtlsAuth = Some(Patch.Modified(groupAuth)))).either
          lookups = env.challengeSettingsService.getMtlsCertificateHeader.times
        yield assertTrue(result.isRight, lookups == 0)
      },
      test("the partner's console is not held to its limits when the operator changes it, nor counted among its clients") {
        val console = partnerClient("acme-console", ClientApproval.Approved).copy(consentFlow = None)
        val own = Vector(partnerClient("acme-one", ClientApproval.Approved), partnerClient("acme-two", ClientApproval.Pending))
        val env = new Env(console +: own)
        def widen(clientId: ClientId): UpdateClientRequest =
          noopUpdate.copy(clientId = clientId, scope = PatchClientScope(Set(ScopeToken("phone")), Set.empty))
        for
          _ <- env.partners.findFresh.succeedsWith(Some(acme))
          _ <- env.repository.updateClient.succeedsWith(())
          // `phone` is not among the partner's scopes: for its console that is the operator's own choice
          console <- env.service.updateClient(widen(ClientId("acme-console"))).either
          // a client of the partner's own is held to them
          client <- env.service.updateClient(widen(ClientId("acme-one"))).either
          // two clients are what the limit counts: the console is the third row, and does not take a slot
          _ <- env.repository.createClient.succeedsWith(())
          refused <- env.service.registerClient(partnerRequest.copy(id = ClientId("acme-three"))).either
        yield assertTrue(
          console.isRight,
          client.isLeft,
          env.repository.updateClient.calls.map(_._1) == List(ClientId("acme-console")),
          refused.isLeft,
        )
      },
      test("the sync to auth leaves out a pending client and every client of a suspended partner; a first-party edge gets none of a partner's") {
        val approved = partnerClient("acme-one", ClientApproval.Approved)
        val pending = partnerClient("acme-two", ClientApproval.Pending)
        val globexClient = partnerClient("globex-one", ClientApproval.Approved).copy(partnerId = Some(PartnerId("globex")))
        val env = new Env(Vector(cachedClient, approved, pending, globexClient))
        val globex = acme.copy(id = PartnerId("globex"), groupId = EdgeGroupId("globex"), status = PartnerStatus.Suspended)
        for
          _ <- env.partners.getAll.succeedsWith(Vector(acme, globex))
          _ <- env.tenantRepository.getServedBy.succeedsWith(Vector(tenantId))
          forAuth <- env.service.getClientsForSync(None)
          forEdge <- env.service.getClientsForSync(Some(EdgeId("edge-1")))
          ofAcme <- env.service.getPartnerClients(acme.id)
        yield assertTrue(
          forAuth.map(_.id) == Vector(cachedClient.id, approved.id),
          forEdge.map(_.id) == Vector(cachedClient.id),
          ofAcme.map(_.id) == Vector(approved.id, pending.id),
        )
      },
    ),
  )
