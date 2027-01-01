package versola

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.{Curve, JWK}
import org.scalamock.stubs.ZIOStubs
import versola.central.audit.AuditRoutes
import versola.central.configuration.challenges.{
  ChallengeSettingsRecord,
  ChallengeSettingsRepository,
  ChallengeSettingsService,
  MtlsCertificateEncoding,
}
import versola.central.configuration.clients.ApplicationType
import versola.central.configuration.clients.{
  AuthFactor,
  AuthFactorType,
  AuthMethod,
  ClientApproval,
  ClientId,
  MutualTlsAuth,
  MutualTlsSubjectType,
  OAuthClientRecord,
  OAuthClientService,
}
import versola.central.configuration.edges.{EdgeGroup, EdgeGroupId}
import versola.central.configuration.forms.FormPreviews
import versola.central.configuration.permissions.{Permission, PermissionRecord, PermissionRepository}
import versola.central.configuration.roles.RoleGrantGuard
import versola.central.configuration.scopes.ScopeToken
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.themes.{ThemeRecord, ThemeRepository}
import versola.central.configuration.{InjectRule, InjectTarget}
import versola.central.{CentralConfig, TestClients}
import versola.util.http.DeclaredRateLimitBy
import versola.util.http.{DeclaredRateLimit, GuardMode, RateLimitWindow}
import versola.util.theme.{ThemeOverrides, ThemeTokens}
import versola.util.{Base64Url, EnvName, Phone, Secret, SecureRandom, TestCertificates}
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID

object BootstrapServiceSpec extends ZIOSpecDefault, ZIOStubs:

  private def endpointId(method: String, path: String) =
    versola.central.configuration.resources.ResourceEndpointId(
      UUID.nameUUIDFromBytes(s"$method $path".getBytes(StandardCharsets.UTF_8)),
    )

  private def mtlsSeed(certificate: Option[String]): CentralConfig.BootstrapConfig.CentralAdminMtlsSeed =
    CentralConfig.BootstrapConfig.CentralAdminMtlsSeed(certificate, "ssl-client-cert", "urlEncodedPem")

  /** The stored `central-admin` a previous boot left behind, varying only the one column
    * [[BootstrapService.authMethodMismatch]] reads. */
  private def centralAdminRecord(authMethod: AuthMethod): OAuthClientRecord =
    TestClients
      .holding(CentralConfig.centralClientId, CentralConfig.defaultTenantId, Set.empty)
      .copy(authMethod = authMethod)

  private val utilityKey = ECKeyGenerator(Curve.P_256).keyID("utils-1").algorithm(JWSAlgorithm.ES256).generate()

  private def jwkOf(key: JWK): Json.Obj = key.toJSONString.fromJson[Json.Obj].toOption.get

  private def utilitySeed(secret: Option[Secret] = None, publicKeyJwk: Option[Json.Obj] = None) =
    CentralConfig.BootstrapConfig.UtilityClientSeed(ClientId("utils"), secret, publicKeyJwk)

  private def seedMtls(
      repository: ChallengeSettingsRepository,
      seed: Option[CentralConfig.BootstrapConfig.CentralAdminMtlsSeed],
  ): Task[Unit] =
    BootstrapService.seedMtlsTermination(repository, CentralConfig.defaultTenantId, seed)

  private def seedMtlsRecord(header: Option[String], encoding: Option[MtlsCertificateEncoding]): ChallengeSettingsRecord =
    BootstrapService
      .defaultChallengeSettings(CentralConfig.defaultTenantId, CentralConfig.PasskeyConfig("localhost", List("http://localhost")))
      .copy(mtlsCertificateHeader = header, mtlsCertificateEncoding = encoding)

  private def mtlsSuite = suite("seedMtlsTermination")(
    test("writes the seeded header and encoding where the tenant has none") {
      val repository = stub[ChallengeSettingsRepository]
      // non-default values elsewhere in the row prove the write keeps what is stored
      val stored = seedMtlsRecord(None, None).copy(otpLength = 7, sessionTtlSeconds = 1234)
      for
        _ <- repository.findByTenant.succeedsWith(Some(stored))
        _ <- repository.upsert.succeedsWith(true)
        _ <- seedMtls(repository, Some(mtlsSeed(None)))
        written = repository.upsert.calls
      yield assertTrue(
        written == List(
          stored.copy(
            mtlsCertificateHeader = Some("ssl-client-cert"),
            mtlsCertificateEncoding = Some(MtlsCertificateEncoding.urlEncodedPem),
          ),
        ),
      )
    },
    test("keeps the header an operator already chose") {
      val repository = stub[ChallengeSettingsRepository]
      for
        _ <- repository.findByTenant.succeedsWith(
          Some(seedMtlsRecord(Some("x-forwarded-client-cert"), Some(MtlsCertificateEncoding.base64Der))),
        )
        _ <- seedMtls(repository, Some(mtlsSeed(None)))
        writes = repository.upsert.times
      yield assertTrue(writes == 0)
    },
    test("writes nothing, and does not fail the boot, for a tenant without a settings row") {
      val repository = stub[ChallengeSettingsRepository]
      for
        _ <- repository.findByTenant.succeedsWith(None)
        outcome <- seedMtls(repository, Some(mtlsSeed(None))).either
        writes = repository.upsert.times
      yield assertTrue(outcome.isRight, writes == 0)
    },
    test("leaves the header an operator chose, whatever the configured one is, and writes nothing") {
      val repository = stub[ChallengeSettingsRepository]
      val blank = CentralConfig.BootstrapConfig.CentralAdminMtlsSeed(None, "  ", "urlEncodedPem")
      for
        _ <- repository.findByTenant.succeedsWith(
          Some(seedMtlsRecord(Some("x-forwarded-client-cert"), Some(MtlsCertificateEncoding.base64Der))),
        )
        outcome <- seedMtls(repository, Some(blank)).either
        writes = repository.upsert.times
      yield assertTrue(outcome.isRight, writes == 0)
    },
    test("does not judge the certificate header: a blank one is written like any other where the tenant has none") {
      val repository = stub[ChallengeSettingsRepository]
      val blank = CentralConfig.BootstrapConfig.CentralAdminMtlsSeed(None, "  ", "urlEncodedPem")
      val stored = seedMtlsRecord(None, None)
      for
        _ <- repository.findByTenant.succeedsWith(Some(stored))
        _ <- repository.upsert.succeedsWith(true)
        outcome <- seedMtls(repository, Some(blank)).either
        written = repository.upsert.calls
      yield assertTrue(
        outcome.isRight,
        written == List(stored.copy(mtlsCertificateHeader = Some("  "), mtlsCertificateEncoding = Some(MtlsCertificateEncoding.urlEncodedPem))),
      )
    },
    test("refuses an encoding that is none of the known ones, naming it and the known ones") {
      val repository = stub[ChallengeSettingsRepository]
      val unknown = CentralConfig.BootstrapConfig.CentralAdminMtlsSeed(None, "ssl-client-cert", "rot13")
      for
        outcome <- seedMtls(repository, Some(unknown)).either
        reads = repository.findByTenant.times
        writes = repository.upsert.times
        message = outcome.left.toOption.map(_.getMessage).getOrElse("")
      yield assertTrue(
        outcome.isLeft,
        message.contains("certificate-encoding 'rot13'"),
        message.contains("urlEncodedPem") && message.contains("base64Der"),
        reads == 0,
        writes == 0,
      )
    },
    test("does nothing without a seed") {
      val repository = stub[ChallengeSettingsRepository]
      for
        _ <- seedMtls(repository, None)
        reads = repository.findByTenant.times
      yield assertTrue(reads == 0)
    },
  ) @@ TestAspect.silentLogging

  def spec = suite("BootstrapService")(
    // #557: a tenant is served by a group of edges; bootstrap links the default tenant to the group of the seeded edge.
    test("links the default tenant to the group the seeded edge is in, so that it syncs central-admin") {
      assertTrue(
        BootstrapService.groupToLink(current = None, seededEdgeGroup = Some(EdgeGroup.DefaultId)) == Some(EdgeGroup.DefaultId),
        BootstrapService.groupToLink(current = None, seededEdgeGroup = Some(EdgeGroupId("almaty"))) == Some(EdgeGroupId("almaty")),
      )
    },
    test("leaves the group a tenant already names alone on every later start, the default one and an operator's own alike") {
      assertTrue(
        BootstrapService.groupToLink(current = Some(EdgeGroup.DefaultId), seededEdgeGroup = Some(EdgeGroupId("almaty"))).isEmpty,
        BootstrapService.groupToLink(current = Some(EdgeGroupId("almaty")), seededEdgeGroup = Some(EdgeGroup.DefaultId)).isEmpty,
      )
    },
    test("links nothing in a deployment that seeds no edge: no edge would serve the tenant through the group") {
      assertTrue(BootstrapService.groupToLink(current = None, seededEdgeGroup = None).isEmpty)
    },
    mtlsSuite,
    test("a tenant created later starts with the catalog that bootstrap writes: its permissions, its roles and the registration role") {
      val access = BootstrapService.builtInAccess
      assertTrue(
        access.permissions == BootstrapService.permissionCatalog,
        access.roles.map(_._1).toSet == BootstrapService.roleCatalog.map(_._1).toSet + ChallengeSettingsRecord.DefaultRoleId,
        // every role is made of permissions the catalog defines, so a new tenant has none that names nothing
        access.roles.flatMap(_._3).toSet.subsetOf(access.permissions.map(_._1).toSet),
      )
    },
    test("a start gives the built-in permissions of every other tenant the endpoints of this release, keeping their descriptions") {
      val permissions = stub[PermissionRepository]
      val default = TenantId("default")
      val second = TenantId("second")
      val (permission, _, endpoints) = BootstrapService.permissionCatalog.find(_._3.size > 1).get
      val behind =
        PermissionRecord(tenantId = second, id = permission, description = Map("en" -> "Their own words"), endpointIds = Set(endpoints.head))
      for
        _ <- permissions.upsertPermission.succeedsWith(())
        _ <- permissions.getAll.succeedsWith(Vector(behind))
        _ <- BootstrapService.convergePermissions(permissions, default)
        written = permissions.upsertPermission.calls
      yield assertTrue(
        written.collect { case (`default`, id, description, ids) => (id, description, ids) } == BootstrapService.permissionCatalog,
        written.filter(_._1 == second) == List((second, permission, Map("en" -> "Their own words"), endpoints)),
      )
    },
    test(
      "in another tenant a start takes away an endpoint its administrator added to a built-in permission: additions go in a permission of their own",
    ) {
      val permissions = stub[PermissionRepository]
      val second = TenantId("second")
      val (permission, description, endpoints) = BootstrapService.permissionCatalog.head
      val added = BootstrapService.permissionCatalog.flatMap(_._3).find(!endpoints.contains(_)).get
      val widened = PermissionRecord(tenantId = second, id = permission, description = description, endpointIds = endpoints + added)
      for
        _ <- permissions.upsertPermission.succeedsWith(())
        _ <- permissions.getAll.succeedsWith(Vector(widened))
        _ <- BootstrapService.convergePermissions(permissions, TenantId("default"))
      yield assertTrue(permissions.upsertPermission.calls.filter(_._1 == second) == List((second, permission, description, endpoints)))
    },
    test("in another tenant a start leaves alone a built-in permission that is current, one its administrator made, and one that was deleted") {
      val permissions = stub[PermissionRepository]
      val second = TenantId("second")
      val (permission, description, endpoints) = BootstrapService.permissionCatalog.head
      val current = PermissionRecord(tenantId = second, id = permission, description = description, endpointIds = endpoints)
      val theirOwn = PermissionRecord(tenantId = second, id = Permission("orders:read"), description = Map.empty, endpointIds = Set.empty)
      for
        _ <- permissions.upsertPermission.succeedsWith(())
        // every other built-in permission is absent from the tenant: deleted there
        _ <- permissions.getAll.succeedsWith(Vector(current, theirOwn))
        _ <- BootstrapService.convergePermissions(permissions, TenantId("default"))
      yield assertTrue(!permissions.upsertPermission.calls.exists(_._1 == second))
    },
    test("a tenant whose permissions cannot be read fails the start: it is not left silently on the endpoints of the previous release") {
      val permissions = stub[PermissionRepository]
      val failure = new RuntimeException("read refused")
      for
        _ <- permissions.upsertPermission.succeedsWith(())
        _ <- permissions.getAll.failsWith(failure)
        result <- BootstrapService.convergePermissions(permissions, TenantId("default")).either
      yield assertTrue(result == Left(failure))
    },
    test("starts a tenant with an otp class that asks for a one-time code and a passkey class that asks for a passkey") {
      val settings = BootstrapService.defaultChallengeSettings(
        versola.central.configuration.tenants.TenantId("default"),
        versola.central.CentralConfig.PasskeyConfig("localhost", List("http://localhost")),
      )
      assertTrue(settings.acrVocabulary == Some(Map("otp" -> List("otp"), "passkey" -> List("passkey"))))
    },
    test("starts a tenant with no post-logout address: the deployment's own comes from the seeded presets, not from the code") {
      val settings = BootstrapService.defaultChallengeSettings(
        versola.central.configuration.tenants.TenantId("default"),
        versola.central.CentralConfig.PasskeyConfig("localhost", List("http://localhost")),
      )
      assertTrue(settings.postLogoutRedirectUris.isEmpty)
    },
    test("names each seeded locale in its own language, as the login forms' language selector shows it") {
      assertTrue(
        BootstrapService.defaultLocales.map(locale => locale.code -> locale.name).toMap ==
          Map("en" -> "English", "ru" -> "Русский"),
      )
    },
    test("seeds default as a visual theme on the versola base with no CSS when it is absent") {
      val themes = stub[ThemeRepository]
      for
        _ <- themes.getAll.succeedsWith(Vector.empty)
        _ <- themes.create.succeedsWith(())
        _ <- BootstrapService.seedDefaultTheme(themes)
        created = themes.create.calls
        updates = themes.update.times
      yield assertTrue(
        created == List(ThemeRecord("default", "", None, Some(ThemeTokens(base = "versola", overrides = None, variables = None)))),
        updates == 0,
      )
    },
    test("converts a stylesheet default (tokens NULL) to the visual theme, keeping its tenant") {
      val themes = stub[ThemeRepository]
      for
        _ <- themes.getAll.succeedsWith(Vector(ThemeRecord("default", ":root{--brand:red}", None, tokens = None)))
        _ <- themes.update.succeedsWith(())
        _ <- BootstrapService.seedDefaultTheme(themes)
        updated = themes.update.calls
        creates = themes.create.times
      yield assertTrue(
        updated == List(ThemeRecord("default", "", None, Some(ThemeTokens(base = "versola", overrides = None, variables = None)))),
        creates == 0,
      )
    },
    test("leaves a token default alone: the administrator may have changed its base or overrides") {
      val themes = stub[ThemeRepository]
      val custom = ThemeRecord(
        "default",
        "a{}",
        None,
        Some(ThemeTokens(
          base = "versola",
          overrides = Some(ThemeOverrides.empty.copy(shape = Some(versola.util.theme.Shape.sharp))),
          variables = None,
        )),
      )
      for
        _ <- themes.getAll.succeedsWith(Vector(custom))
        _ <- BootstrapService.seedDefaultTheme(themes)
        creates = themes.create.times
        updates = themes.update.times
      yield assertTrue(creates == 0, updates == 0)
    },
    // The client and challenge-settings caches load before bootstrap seeds central-admin, and
    // the seed's notifications are lost: without this reload edge's first sync misses it.
    test("refreshCachesAfterBootstrap reloads the client and challenge-settings caches") {
      val clients = stub[OAuthClientService]
      val settings = stub[ChallengeSettingsService]
      for
        _ <- clients.refreshNow.succeedsWith(())
        _ <- settings.refreshNow.succeedsWith(())
        _ <- BootstrapService.refreshCachesAfterBootstrap.provide(
          ZLayer.succeed[OAuthClientService](clients),
          ZLayer.succeed[ChallengeSettingsService](settings),
        )
        clientRefreshes = clients.refreshNow.times
        settingsRefreshes = settings.refreshNow.times
      yield assertTrue(clientRefreshes == 1, settingsRefreshes == 1)
    },
    test("central-admin presents the certificate the seed carries: tls_client_auth on its subject, inside the profile") {
      val generated = TestCertificates.generate(subject = "CN=central-admin,O=Versola")
      val credential = BootstrapService.centralAdminCredential(Some(mtlsSeed(Some(generated.bundle))))
      assertTrue(
        credential.map(_.authMethod) == Right(AuthMethod.tls_client_auth),
        credential.map(_.mtlsAuth) == Right(Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, generated.subjectDn))),
        credential.map(_.edgeClientCertificate.map(_.pem)) == Right(Some(generated.bundle)),
        credential.map(_.issueEdgeClientCertificate) == Right(false),
        credential.map(_.requirePushedAuthorizationRequests) == Right(true),
        credential.exists(_.conformant),
      )
    },
    test("central-admin asks central's CA for its certificate when the seed carries none") {
      val credential = BootstrapService.centralAdminCredential(Some(mtlsSeed(None)))
      assertTrue(
        credential.map(_.authMethod) == Right(AuthMethod.tls_client_auth),
        credential.map(_.mtlsAuth) == Right(None),
        credential.map(_.edgeClientCertificate) == Right(None),
        credential.map(_.issueEdgeClientCertificate) == Right(true),
        credential.map(_.requirePushedAuthorizationRequests) == Right(true),
        credential.exists(_.conformant),
      )
    },
    test("central-admin keeps its client secret, outside the FAPI 2.0 profile, when there is no mTLS seed") {
      val credential = BootstrapService.centralAdminCredential(None)
      assertTrue(
        credential.map(_.authMethod) == Right(AuthMethod.client_secret),
        credential.map(_.mtlsAuth) == Right(None),
        credential.map(_.issueEdgeClientCertificate) == Right(false),
        credential.exists(!_.conformant),
      )
    },
    test("boot is refused when the seeded certificate is not a certificate") {
      assertTrue(BootstrapService.centralAdminCredential(Some(mtlsSeed(Some("not a pem")))).isLeft)
    },
    test("the refusal of an unreadable certificate names the setting that carried it") {
      assertTrue(
        BootstrapService.centralAdminCredential(Some(mtlsSeed(Some("not a pem"))))
          .left.exists(_.startsWith("bootstrap.central-admin-mtls.certificate")),
      )
    },
    test("adds an OTP factor and phone outside production") {
      val envName = EnvName.Test("local")

      assertTrue(
        BootstrapService.adminPhone(envName).contains(Phone("+12025551234")),
        BootstrapService.adminAuthFactors(envName) == List(
          AuthFactor(AuthFactorType.otp, required = true),
          AuthFactor(AuthFactorType.passkeyEnroll, required = true),
        ),
        BootstrapService.adminAuthFlow(envName).passkey.isDefined,
      )
    },
    test("does not add an OTP factor or phone in production") {
      assertTrue(
        BootstrapService.adminPhone(EnvName.Prod).isEmpty,
        BootstrapService.adminAuthFactors(EnvName.Prod) == List(
          AuthFactor(AuthFactorType.passkeyEnroll, required = true),
        ),
        BootstrapService.adminAuthFlow(EnvName.Prod).passkey.isDefined,
      )
    },
    test("uses the configured resource secret") {
      val configured = Secret(Array.fill(32)(7.toByte))
      val secureRandom = stub[SecureRandom]

      BootstrapService.resolveResourceSecret(Some(configured), secureRandom)
        .map(secret => assertTrue(Base64Url.encode(secret) == Base64Url.encode(configured)))
    },
    test("generates a resource secret when configuration is absent") {
      val generated = Array.fill(32)(9.toByte)
      val secureRandom = stub[SecureRandom]

      for
        _ <- secureRandom.nextBytes.succeedsWith(generated)
        secret <- BootstrapService.resolveResourceSecret(None, secureRandom)
      yield assertTrue(Base64Url.encode(secret) == Base64Url.encode(Secret(generated)))
    },
    test("resources:manage includes resource secret lifecycle endpoints") {
      assertTrue(
        BootstrapService.resourceManagementEndpointIds.contains(
          endpointId("POST", "/configuration/resources/rotate-secret"),
        ),
        BootstrapService.resourceManagementEndpointIds.contains(
          endpointId("DELETE", "/configuration/resources/previous-secret"),
        ),
      )
    },
    test("the edge policies API is reachable from the console: registered as endpoints, read with edges:read and changed with edges:manage") {
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)
      def grantedBy(permission: String) =
        BootstrapService.permissionCatalog.find(
          _._1 == versola.central.configuration.permissions.Permission(permission),
        ).map(_._3).getOrElse(Set.empty)
      assertTrue(
        prod.contains("GET" -> "/configuration/edges/policies"),
        prod.contains("PATCH" -> "/configuration/edges/policies"),
        prod.contains("GET" -> "/configuration/edges/rate-limits/recommended"),
        grantedBy("edges:read").contains(endpointId("GET", "/configuration/edges/policies")),
        grantedBy("edges:read").contains(endpointId("GET", "/configuration/edges/rate-limits/recommended")),
        grantedBy("edges:manage").contains(endpointId("PATCH", "/configuration/edges/policies")),
        // reading is not changing: edges:read must not carry the patch
        !grantedBy("edges:read").contains(endpointId("PATCH", "/configuration/edges/policies")),
      )
    },
    test("the edge group, enrollment token and DPoP routes are registered and granted, read with edges:read and changed with edges:manage (#962)") {
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)
      def grantedBy(permission: String) =
        BootstrapService.permissionCatalog.find(
          _._1 == versola.central.configuration.permissions.Permission(permission),
        ).map(_._3).getOrElse(Set.empty)
      assertTrue(
        prod.contains("GET" -> "/configuration/edge-groups"),
        prod.contains("POST" -> "/configuration/edge-groups"),
        prod.contains("POST" -> "/configuration/edges/enrollment-tokens"),
        prod.contains("PUT" -> "/configuration/edges/dpop"),
        grantedBy("edges:read").contains(endpointId("GET", "/configuration/edge-groups")),
        grantedBy("edges:manage").contains(endpointId("POST", "/configuration/edge-groups")),
        grantedBy("edges:manage").contains(endpointId("POST", "/configuration/edges/enrollment-tokens")),
        grantedBy("edges:manage").contains(endpointId("PUT", "/configuration/edges/dpop")),
        !grantedBy("edges:read").contains(endpointId("POST", "/configuration/edge-groups")),
      )
    },
    test(
      "the partner routes are registered, read with partners:read and changed with partners:manage, and partners:read goes to the viewer roles (#962)",
    ) {
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)
      def grantedBy(permission: String) =
        BootstrapService.permissionCatalog.find(
          _._1 == versola.central.configuration.permissions.Permission(permission),
        ).map(_._3).getOrElse(Set.empty)
      def holders(permission: String) =
        BootstrapService.roleCatalog.collect {
          case (role, _, permissions) if permissions.contains(versola.central.configuration.permissions.Permission(permission)) => role.toString
        }.toSet
      val reads = Set(("GET", "/configuration/partners"), ("GET", "/configuration/partners/approvals"))
      val changes = Set(
        ("POST", "/configuration/partners"),
        ("PUT", "/configuration/partners"),
        ("POST", "/configuration/partners/suspend"),
        ("POST", "/configuration/partners/resume"),
        ("PUT", "/configuration/partners/limits"),
        ("POST", "/configuration/partners/approvals/approve"),
        ("POST", "/configuration/partners/approvals/reject"),
      )
      assertTrue(
        (reads ++ changes).forall(prod.contains),
        grantedBy("partners:read") == reads.map(endpointId),
        grantedBy("partners:manage") == changes.map(endpointId),
        holders("partners:read") == Set("oauth-admin", "frontend-developer", "auditor", "viewer"),
        holders("partners:manage") == Set("oauth-admin"),
      )
    },
    test("every endpoint the edge permissions grant is registered as an endpoint of the central resource") {
      val registered = BootstrapService.centralEndpoints(EnvName.Prod).toSet
      val granted = BootstrapService.permissionCatalog
        .filter(entry => Set("edges:read", "edges:manage").contains(entry._1.toString))
        .flatMap(_._3)
      val missing = granted.filterNot(id => registered.exists((method, path) => endpointId(method, path) == id))
      assertTrue(granted.nonEmpty, missing.isEmpty)
    },
    test("registers central's service endpoints outside production only") {
      val nonProd = BootstrapService.centralEndpoints(EnvName.Test("local"))
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)

      assertTrue(
        nonProd.contains("POST" -> "/service/configuration/sync"),
        nonProd.contains("POST" -> "/service/users/outbox/flush"),
        !prod.exists((_, path) => path.startsWith("/service")),
        prod.forall(nonProd.contains),
        nonProd.size == prod.size + 2,
      )
    },
    test(
      "central's antifraud endpoints are registered in production, and the ones that change something are told who the admin is from the verified token",
    ) {
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)
      val antifraud = prod.filter((_, path) => path.startsWith("/antifraud/"))
      // what the controllers read from the body or the query; the actor headers have a test of their own
      def injected(method: String, path: String) =
        BootstrapService.centralInjects(method, path).filterNot(_.name.startsWith("actor")).map(r => (r.target, r.name, r.expression))
      val user = (method: String) => (if method == "GET" then InjectTarget.query else InjectTarget.body, "userId", "token.sub")
      assertTrue(
        antifraud.size == 20,
        antifraud.toSet == Set(
          "GET" -> "/antifraud/lists",
          "POST" -> "/antifraud/lists",
          "DELETE" -> "/antifraud/lists",
          "POST" -> "/antifraud/lists/preview",
          "GET" -> "/antifraud/lists/audit",
          "GET" -> "/antifraud/global/lists",
          "POST" -> "/antifraud/global/lists",
          "DELETE" -> "/antifraud/global/lists",
          "POST" -> "/antifraud/global/lists/preview",
          "GET" -> "/antifraud/global/lists/audit",
          "GET" -> "/antifraud/settings",
          "PUT" -> "/antifraud/settings",
          "PATCH" -> "/antifraud/settings",
          "DELETE" -> "/antifraud/settings",
          "GET" -> "/antifraud/settings/cells",
          "PUT" -> "/antifraud/settings/cells",
          "DELETE" -> "/antifraud/settings/cells",
          "POST" -> "/antifraud/counters/reset",
          "GET" -> "/antifraud/rules",
          "GET" -> "/antifraud/status",
        ),
        // a change names the admin, a read names nobody
        injected("POST", "/antifraud/global/lists") == Vector(user("POST")),
        injected("DELETE", "/antifraud/global/lists") == Vector(user("DELETE")),
        injected("POST", "/antifraud/global/lists/preview") == Vector(user("POST")),
        injected("PUT", "/antifraud/settings") == Vector(user("PUT")),
        injected("PATCH", "/antifraud/settings") == Vector(user("PATCH")),
        injected("DELETE", "/antifraud/settings") == Vector(user("DELETE")),
        injected("PUT", "/antifraud/settings/cells") == Vector(user("PUT")),
        injected("DELETE", "/antifraud/settings/cells") == Vector(user("DELETE")),
        injected("POST", "/antifraud/counters/reset") == Vector(user("POST")),
        injected("GET", "/antifraud/global/lists").isEmpty,
        injected("GET", "/antifraud/global/lists/audit").isEmpty,
        injected("GET", "/antifraud/settings").isEmpty,
        injected("GET", "/antifraud/settings/cells").isEmpty,
        injected("GET", "/antifraud/rules").isEmpty,
        injected("GET", "/antifraud/status").isEmpty,
        injected("GET", "/users").isEmpty,
      )
    },
    test("the tenant routes of the lists are told the tenant of the token as well, reads included, and the operator routes are not") {
      def injected(method: String, path: String) =
        BootstrapService.centralInjects(method, path).filterNot(_.name.startsWith("actor")).map(r => (r.target, r.name, r.expression)).toSet
      val tenant = (method: String) => (if method == "GET" then InjectTarget.query else InjectTarget.body, "callerTenantId", "token.tenant_id")
      val user = (method: String) => (if method == "GET" then InjectTarget.query else InjectTarget.body, "userId", "token.sub")
      val tenantRoutes = List(
        "POST" -> "/antifraud/lists",
        "DELETE" -> "/antifraud/lists",
        "POST" -> "/antifraud/lists/preview",
        "GET" -> "/antifraud/lists",
        "GET" -> "/antifraud/lists/audit",
      )
      val operatorRoutes = List(
        "POST" -> "/antifraud/global/lists",
        "DELETE" -> "/antifraud/global/lists",
        "POST" -> "/antifraud/global/lists/preview",
        "GET" -> "/antifraud/global/lists",
        "GET" -> "/antifraud/global/lists/audit",
        "PUT" -> "/antifraud/settings",
        "PATCH" -> "/antifraud/settings",
        "DELETE" -> "/antifraud/settings",
        "POST" -> "/antifraud/counters/reset",
      )
      assertTrue(
        tenantRoutes.forall((method, path) => injected(method, path).contains(tenant(method))),
        // a change is told the admin too, a read is not
        tenantRoutes.filter(_._1 != "GET").forall((method, path) => injected(method, path) == Set(tenant(method), user(method))),
        tenantRoutes.filter(_._1 == "GET").forall((method, path) => injected(method, path) == Set(tenant(method))),
        operatorRoutes.forall((method, path) => !injected(method, path).exists(_._2 == "callerTenantId")),
      )
    },
    test(
      "antifraud:manage is the tenant's lists, antifraud:operate the global lists, the settings writes and the counters, and antifraud:read the reads",
    ) {
      def endpoints(permission: String) =
        BootstrapService.permissionCatalog.find(
          _._1 == versola.central.configuration.permissions.Permission(permission),
        ).map(_._3).getOrElse(Set.empty)
      def id(method: String, path: String) = endpointId(method, path)
      val operate = endpoints("antifraud:operate")
      val manage = endpoints("antifraud:manage")
      val read = endpoints("antifraud:read")
      assertTrue(
        manage == Set(id("POST", "/antifraud/lists"), id("POST", "/antifraud/lists/preview"), id("DELETE", "/antifraud/lists")),
        operate == Set(
          id("GET", "/antifraud/global/lists"),
          id("POST", "/antifraud/global/lists"),
          id("DELETE", "/antifraud/global/lists"),
          id("POST", "/antifraud/global/lists/preview"),
          id("GET", "/antifraud/global/lists/audit"),
          id("PUT", "/antifraud/settings"),
          id("PATCH", "/antifraud/settings"),
          id("DELETE", "/antifraud/settings"),
          id("PUT", "/antifraud/settings/cells"),
          id("DELETE", "/antifraud/settings/cells"),
          id("POST", "/antifraud/counters/reset"),
        ),
        read == Set(
          id("GET", "/antifraud/lists"),
          id("GET", "/antifraud/lists/audit"),
          id("GET", "/antifraud/settings"),
          id("GET", "/antifraud/settings/cells"),
          id("GET", "/antifraud/rules"),
          id("GET", "/antifraud/status"),
        ),
        // every endpoint of the catalogue belongs to one permission
        (operate.intersect(manage)).isEmpty,
        (operate.intersect(read)).isEmpty,
        (manage.intersect(read)).isEmpty,
        BootstrapService.centralEndpoints(EnvName.Prod).filter(_._2.startsWith("/antifraud/")).map((method, path) =>
          id(method, path),
        ).toSet == operate ++ manage ++ read,
      )
    },
    test("antifraud:operate is seeded into the administrator role only, and the security officer manages a tenant's lists, not the deployment's") {
      def holders(permission: String) =
        BootstrapService.roleCatalog.collect {
          case (role, _, permissions) if permissions.contains(versola.central.configuration.permissions.Permission(permission)) => role.toString
        }.toSet
      assertTrue(
        holders("antifraud:operate") == Set("oauth-admin"),
        holders("antifraud:manage") == Set("oauth-admin", "security"),
        holders("antifraud:read").contains("oauth-admin"),
        holders("antifraud:read").contains("security"),
        !holders("antifraud:read").contains("viewer"),
      )
    },
    test("the routes that change how a user signs in are users:credentials, not users:manage, and the default roles that could call them still can") {
      val credentials = Set(endpointId("PATCH", "/users"), endpointId("DELETE", "/users/passkeys"), endpointId("POST", "/users/password/reset"))
      def grantedBy(permission: String) =
        BootstrapService.permissionCatalog.find(_._1 == Permission(permission)).map(_._3).getOrElse(Set.empty)
      def holders(permission: String) =
        BootstrapService.roleCatalog.collect { case (role, _, permissions) if permissions.contains(Permission(permission)) => role.toString }.toSet
      // what a role can call: the endpoints of the permissions it holds
      def callable(role: String) =
        BootstrapService.roleCatalog.collect { case (r, _, permissions) if r.toString == role => permissions }.flatten
          .flatMap(permission => grantedBy(permission.toString)).toSet
      assertTrue(
        grantedBy("users:credentials") == credentials,
        credentials.forall(!grantedBy("users:manage").contains(_)),
        // the account's own claims, sessions and passkey names stay with users:manage, and so does creating and deleting a user
        grantedBy("users:manage").contains(endpointId("POST", "/users")),
        grantedBy("users:manage").contains(endpointId("PATCH", "/users/claims")),
        grantedBy("users:manage").contains(endpointId("PATCH", "/users/passkeys")),
        holders("users:credentials") == holders("users:manage"),
        holders("users:credentials") == Set("oauth-admin", "security", "support"),
        holders("users:manage").forall(role => credentials.subsetOf(callable(role))),
      )
    },
    test("access:escalate opens no endpoint, is held by the administrator role only, and by the client that provisions a deployment") {
      val escalate = RoleGrantGuard.EscalatePermission
      def holders(permission: versola.central.configuration.permissions.Permission) =
        BootstrapService.roleCatalog.collect { case (role, _, permissions) if permissions.contains(permission) => role.toString }.toSet
      assertTrue(
        BootstrapService.permissionCatalog.find(_._1 == escalate).exists(_._3.isEmpty),
        holders(escalate) == Set("oauth-admin"),
        BootstrapService.utilityClientPermissions.contains(escalate),
      )
    },
    test("every endpoint central serves to the console is told who the caller is by query parameters, and the service endpoints are not") {
      val params = BootstrapService.actorInjects.map(r => (r.target, r.name, r.expression))
      def injected(method: String, path: String) =
        BootstrapService.centralInjects(method, path).filter(_.name.startsWith("actor")).map(r => (r.target, r.name, r.expression))
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)
      val service = BootstrapService.centralEndpoints(EnvName.Test("local")).filter(_._2.startsWith("/service/"))
      assertTrue(
        params == Vector(
          (InjectTarget.query, "actorId", "token.sub"),
          (InjectTarget.query, "actorTenantId", "token.tenant_id"),
          (InjectTarget.query, "actorClientId", "token.client_id"),
          // a token without a session sends none: the rule evaluates to nothing and edge does not forward it
          (InjectTarget.query, "actorSessionId", "has(token.sid) ? token.sid : ''"),
          // an edge that finds no address for the caller (or has none to offer) sends none
          (InjectTarget.query, "actorIp", "has(request.clientIp) ? request.clientIp : ''"),
        ),
        prod.nonEmpty,
        // reads and changes alike, a call without a body as well as one with: a query parameter needs neither
        prod.forall((method, path) => injected(method, path) == params),
        // no header is injected
        prod.forall((method, path) => BootstrapService.centralInjects(method, path).forall(_.target != InjectTarget.header)),
        service.nonEmpty,
        service.forall((method, path) => BootstrapService.centralInjects(method, path).isEmpty),
        // the user routes keep `userId` for the target: nothing here is injected into a body, and the names are the actor's own
        BootstrapService.centralInjects("POST", "/users/password/reset") == BootstrapService.actorInjects,
        BootstrapService.centralInjects("DELETE", "/configuration/clients") == BootstrapService.actorInjects,
        prod.contains("GET" -> "/users/audit"),
        // the routes the role-grant guard reads the caller of are served, and so told who the caller is (`PATCH` of the challenge settings
        // and the EST enrolment-token route are not registered, so no administrator reaches them through edge)
        List(
          "PATCH" -> "/users/roles",
          "POST" -> "/configuration/roles",
          "PUT" -> "/configuration/roles",
          "DELETE" -> "/configuration/roles",
          "PUT" -> "/configuration/challenges/challenge-settings",
          "POST" -> "/configuration/permissions",
          "PUT" -> "/configuration/permissions",
          "DELETE" -> "/configuration/permissions",
          "POST" -> "/configuration/clients/web",
          "POST" -> "/configuration/clients/native",
          "POST" -> "/configuration/clients/service",
          "PUT" -> "/configuration/clients/web",
          "PUT" -> "/configuration/clients/native",
          "PUT" -> "/configuration/clients/service",
          "POST" -> "/configuration/clients/rotate-secret",
          "DELETE" -> "/configuration/clients",
          "PUT" -> "/configuration/resources",
          "DELETE" -> "/configuration/resources",
          "POST" -> "/users/password/reset",
          "PATCH" -> "/users",
          "DELETE" -> "/users/passkeys",
          "DELETE" -> "/users",
          "POST" -> "/users/limits/reset",
        ).forall(route => prod.contains(route) && injected(route._1, route._2) == params),
      )
    },
    test(
      "audit:read is the report, seeded to the administrator, security officer and auditor, and not to the roles that must not read people's trails",
    ) {
      def endpoints(permission: String) =
        BootstrapService.permissionCatalog.find(_._1 == versola.central.configuration.permissions.Permission(permission)).map(_._3)
      def holders(permission: String) =
        BootstrapService.roleCatalog.collect {
          case (role, _, permissions) if permissions.contains(versola.central.configuration.permissions.Permission(permission)) => role.toString
        }.toSet
      assertTrue(
        endpoints("audit:read").contains(Set(endpointId("GET", "/users/audit"))),
        // reserved: nothing is managed yet
        endpoints("audit:manage").contains(Set.empty),
        holders("audit:read") == Set("oauth-admin", "security", "auditor"),
        holders("audit:manage") == Set("oauth-admin"),
        // the path is under /users, but the endpoint is its own: no other permission grants a look at the trail (edge matches a path to
        // an endpoint segment by segment, not by prefix)
        BootstrapService.permissionCatalog.filter(_._3.contains(endpointId("GET", "/users/audit"))).map(_._1.toString) == List("audit:read"),
      )
    },
    test("moving a user is registered for the console: the write with users:manage and the list with users:read, and with no other permission") {
      def endpoints(permission: String) =
        BootstrapService.permissionCatalog.find(
          _._1 == versola.central.configuration.permissions.Permission(permission),
        ).map(_._3).getOrElse(Set.empty)
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)
      val grantedBy = (method: String, path: String) =>
        BootstrapService.permissionCatalog.filter(_._3.contains(endpointId(method, path))).map(_._1.toString)
      assertTrue(
        prod.contains("POST" -> "/users/move"),
        prod.contains("GET" -> "/users/moves"),
        prod.contains("POST" -> "/users/moves/resolve"),
        endpoints("users:manage").contains(endpointId("POST", "/users/moves/resolve")),
        !endpoints("users:read").contains(endpointId("POST", "/users/moves/resolve")),
        grantedBy("POST", "/users/moves/resolve") == List("users:manage"),
        BootstrapService.centralInjects("POST", "/users/moves/resolve") == BootstrapService.actorInjects,
        endpoints("users:manage").contains(endpointId("POST", "/users/move")),
        endpoints("users:read").contains(endpointId("GET", "/users/moves")),
        // a read does not move anybody, and a write is not granted by the right to look
        !endpoints("users:read").contains(endpointId("POST", "/users/move")),
        !endpoints("users:manage").contains(endpointId("GET", "/users/moves")),
        grantedBy("POST", "/users/move") == List("users:manage"),
        grantedBy("GET", "/users/moves") == List("users:read"),
        // told who the administrator is, as every other route of the console, so that the audit row names them
        BootstrapService.centralInjects("POST", "/users/move") == BootstrapService.actorInjects,
        BootstrapService.centralInjects("GET", "/users/moves") == BootstrapService.actorInjects,
      )
    },
    test(
      "moving part of a cell is registered for the console: the write and the stop with edges:manage, the list with edges:read, and with no other permission",
    ) {
      def endpoints(permission: String) =
        BootstrapService.permissionCatalog.find(
          _._1 == versola.central.configuration.permissions.Permission(permission),
        ).map(_._3).getOrElse(Set.empty)
      val prod = BootstrapService.centralEndpoints(EnvName.Prod)
      val grantedBy = (method: String, path: String) =>
        BootstrapService.permissionCatalog.filter(_._3.contains(endpointId(method, path))).map(_._1.toString)
      assertTrue(
        prod.contains("POST" -> "/configuration/cells/rebalance"),
        prod.contains("GET" -> "/configuration/cells/rebalances"),
        prod.contains("DELETE" -> "/configuration/cells/rebalances"),
        grantedBy("POST", "/configuration/cells/rebalance") == List("edges:manage"),
        grantedBy("DELETE", "/configuration/cells/rebalances") == List("edges:manage"),
        grantedBy("GET", "/configuration/cells/rebalances") == List("edges:read"),
        !endpoints("edges:read").contains(endpointId("POST", "/configuration/cells/rebalance")),
        !endpoints("edges:read").contains(endpointId("DELETE", "/configuration/cells/rebalances")),
        BootstrapService.centralInjects("POST", "/configuration/cells/rebalance") == BootstrapService.actorInjects,
        BootstrapService.centralInjects("DELETE", "/configuration/cells/rebalances") == BootstrapService.actorInjects,
      )
    },
    test("cancelling a retirement is registered for the console with edges:manage and no other permission") {
      val grantedBy = (method: String, path: String) =>
        BootstrapService.permissionCatalog.filter(_._3.contains(endpointId(method, path))).map(_._1.toString)
      assertTrue(
        BootstrapService.centralEndpoints(EnvName.Prod).contains("DELETE" -> "/configuration/cells/retirements"),
        grantedBy("DELETE", "/configuration/cells/retirements") == List("edges:manage"),
        BootstrapService.centralInjects("DELETE", "/configuration/cells/retirements") == BootstrapService.actorInjects,
      )
    },
    test("replacing a cell's handoff key is registered for the console with edges:manage and no other permission") {
      val grantedBy = (method: String, path: String) =>
        BootstrapService.permissionCatalog.filter(_._3.contains(endpointId(method, path))).map(_._1.toString)
      assertTrue(
        BootstrapService.centralEndpoints(EnvName.Prod).contains("POST" -> "/configuration/cells/handoff-key/rotate"),
        grantedBy("POST", "/configuration/cells/handoff-key/rotate") == List("edges:manage"),
        BootstrapService.centralInjects("POST", "/configuration/cells/handoff-key/rotate") == BootstrapService.actorInjects,
      )
    },
    test("releasing the users of a deleted cell is registered for the console with edges:manage and no other permission") {
      val grantedBy = (method: String, path: String) =>
        BootstrapService.permissionCatalog.filter(_._3.contains(endpointId(method, path))).map(_._1.toString)
      assertTrue(
        BootstrapService.centralEndpoints(EnvName.Prod).contains("POST" -> "/configuration/cells/retired/release"),
        grantedBy("POST", "/configuration/cells/retired/release") == List("edges:manage"),
        BootstrapService.centralInjects("POST", "/configuration/cells/retired/release") == BootstrapService.actorInjects,
      )
    },
    test("every route central serves for an administrator is in the endpoint catalogue and in some permission, but the known gaps") {
      // Routes served and documented that no permission names yet: a gap that predates this check. A route added without a catalogue entry
      // fails here, and so does one of these that is catalogued, so that the list only shrinks.
      val knownGaps = Set(
        "POST" -> "/configuration/clients/est/enrollment-tokens",
        "POST" -> "/configuration/clients/est/extend",
        "POST" -> "/configuration/clients/est/revoke",
        "GET" -> "/configuration/themes/variables",
        "PATCH" -> "/configuration/challenges/challenge-settings",
        "POST" -> "/users/password/set",
      )
      val granted = BootstrapService.permissionCatalog.flatMap(_._3).toSet
      val served = PostgresCentralApp.adminEndpoints
        .filterNot(_.entry == AuditRoutes.Entry.Internal)
        .map(route => route.route.routePattern.method.render -> route.route.routePattern.pathCodec.render)
      val catalogue = BootstrapService.centralEndpoints(EnvName.Test("dev")).toSet
      val missing = served.filterNot(catalogue.contains)
      val ungranted = served.filterNot((method, path) => granted.contains(endpointId(method, path)))
      assertTrue(served.nonEmpty, missing.toSet == knownGaps, ungranted.toSet == knownGaps)
    },
    test("a deployment that registered the endpoints with older inject rules gets the current ones, and nothing but the inject rules is rewritten") {
      def record(method: String, path: String, inject: Vector[InjectRule], allow: Option[String] = None) =
        versola.central.configuration.resources.ResourceEndpointRecord(
          id = endpointId(method, path),
          path = path,
          method = method,
          fetchUserInfo = false,
          allowExpression = allow,
          inject = inject,
          stepUpCondition = None,
          stepUpAcr = None,
          maxAge = None,
          rateLimit = None,
        )
      val user = InjectRule(InjectTarget.body, "userId", "token.sub")
      val customHeader = InjectRule(InjectTarget.header, "X-Custom", "token.sub")
      val custom = InjectRule(InjectTarget.query, "custom", "token.sub")
      def wanted(method: String, path: String) = record(method, path, BootstrapService.centralInjects(method, path))
      val catalogue =
        List(
          wanted("POST", "/antifraud/lists"),
          wanted("GET", "/antifraud/lists"),
          wanted("GET", "/users"),
          wanted("PUT", "/antifraud/settings"),
          wanted("POST", "/users"),
          wanted("DELETE", "/users"),
        )
      // as an earlier release left them: a tenant route with the user only, one with a rule the code no longer has, a custom allow
      // rule on another, an operator's own rule on a user route, and one that is current
      val existing = Vector(
        record("POST", "/antifraud/lists", Vector(user), allow = Some("token.sub != ''")),
        record("GET", "/antifraud/lists", Vector(InjectRule(InjectTarget.query, "userId", "token.sub"))),
        record("PUT", "/antifraud/settings", Vector(user)),
        record("GET", "/users", Vector(custom)),
        record("POST", "/users", BootstrapService.actorInjects),
        // an operator's own header rule on a route that has no actor rules yet
        record("DELETE", "/users", Vector(customHeader)),
        record("GET", "/antifraud/gone", Vector.empty),
      )
      val drifted = BootstrapService.injectDrift(existing, catalogue)
      def of(method: String, path: String) = drifted.find(e => e.method == method && e.path == path)
      assertTrue(
        drifted.map(e => (e.method, e.path)).toSet == Set(
          "POST" -> "/antifraud/lists",
          "GET" -> "/antifraud/lists",
          "PUT" -> "/antifraud/settings",
          "GET" -> "/users",
          "DELETE" -> "/users",
        ),
        // the antifraud endpoints have exactly the current rules, as they always had
        drifted.filter(_.path.startsWith("/antifraud/")).forall(e => e.inject == BootstrapService.centralInjects(e.method, e.path)),
        // another endpoint keeps what an operator added and gains the code's rules
        of("GET", "/users").exists(e => e.inject.toSet == (BootstrapService.actorInjects :+ custom).toSet),
        // the actor rules are in, and the operator's own header stays
        of("DELETE", "/users").exists(e => e.inject.toSet == (BootstrapService.actorInjects :+ customHeader).toSet),
        // the rest of the record is the operator's: the custom allow rule stays
        of("POST", "/antifraud/lists").flatMap(_.allowExpression).contains("token.sub != ''"),
        // a second pass finds nothing to do
        BootstrapService.injectDrift(
          drifted ++ existing.filter(e => e.path == "/antifraud/gone" || e.path == "/users" && e.method == "POST"),
          catalogue,
        ).isEmpty,
      )
    },
    test("offline_access is described without the word refresh, which users do not know") {
      val description = BootstrapService.scopeDescriptions(ScopeToken("offline_access"))
      assertTrue(
        description == Map("en" -> "Long-lived access", "ru" -> "Длительный доступ"),
      )
    },
    test("the consent previews describe the standard scopes exactly as bootstrap seeds them") {
      val matches =
        for
          form <- FormPreviews.all if form.formId == "consent"
          scenario <- form.scenarios
          scope <- scenario.step.asObject.flatMap(_.get("scopes")).flatMap(_.asArray).toList.flatMap(_.toList)
        yield
          val token = scope.asObject.flatMap(_.get("scope")).flatMap(_.asString).map(ScopeToken(_))
          val localizations = scope.asObject
            .flatMap(_.get("descriptionLocalizations"))
            .flatMap(_.asObject)
            .toList
            .flatMap(_.fields.collect { case (language, Json.Str(text)) => language -> text })
            .toMap
          token.flatMap(BootstrapService.scopeDescriptions.get).contains(localizations)
      assertTrue(matches.nonEmpty, matches.forall(identity))
    },
    test("service:operate covers exactly the service endpoints") {
      assertTrue(
        BootstrapService.serviceEndpointIds == Set(
          endpointId("POST", "/service/configuration/sync"),
          endpointId("POST", "/service/users/outbox/flush"),
        ),
      )
    },
    test("auth-settings:manage covers the account page and every one of its APIs") {
      assertTrue(
        BootstrapService.accountEndpointIds == Set(
          endpointId("GET", "/settings"),
          endpointId("DELETE", "/settings/sessions"),
          endpointId("PATCH", "/settings/passkeys"),
          endpointId("DELETE", "/settings/passkeys"),
          endpointId("POST", "/settings/passkeys/register/start"),
          endpointId("POST", "/settings/passkeys/register/finish"),
          endpointId("PATCH", "/settings/password"),
        ),
      )
    },
    test("account endpoints inject trusted caller context") {
      val expectedQueryInjects = Vector(
        InjectRule(InjectTarget.query, "userId", "token.sub"),
        InjectRule(InjectTarget.query, "clientId", "token.client_id"),
        InjectRule(InjectTarget.query, "sessionId", "token.sid"),
      )
      val expectedBodyInjects = Vector(
        InjectRule(InjectTarget.body, "userId", "token.sub"),
        InjectRule(InjectTarget.body, "clientId", "token.client_id"),
      )
      assertTrue(
        BootstrapService.accountEndpointRecords.forall: endpoint =>
          endpoint.inject == BootstrapService.accountCallerInjects(endpoint.method, endpoint.path),
        BootstrapService.accountEndpointRecords.exists(_.inject == expectedQueryInjects),
        BootstrapService.accountEndpointRecords.exists(_.inject == expectedBodyInjects),
      )
    },
    test("only the password change is told which session it came from, and an absent sid is sent as empty") {
      val withSession = BootstrapService.accountEndpointRecords.filter: endpoint =>
        endpoint.inject.contains(InjectRule(InjectTarget.body, "sessionId", "has(token.sid) ? token.sid : ''"))
      assertTrue(
        withSession.map(endpoint => endpoint.method -> endpoint.path) == List("PATCH" -> "/settings/password"),
        // Every other body-injecting endpoint is exactly the caller context, nothing more.
        BootstrapService.accountEndpointRecords
          .filter(endpoint => endpoint.method != "GET" && endpoint.path != "/settings/password")
          .forall(_.inject.map(_.name) == Vector("userId", "clientId")),
      )
    },
    test("removing a passkey, starting to add one and signing a session out ask for a fresh sensitive sign-in") {
      val asking = BootstrapService.accountEndpointRecords.filter(_.stepUpAcr.isDefined)
      assertTrue(
        asking.map(endpoint => endpoint.method -> endpoint.path).toSet == Set(
          "DELETE" -> "/settings/sessions",
          "DELETE" -> "/settings/passkeys",
          "POST" -> "/settings/passkeys/register/start",
        ),
        asking.forall(_.stepUpCondition.contains("true")),
        asking.forall(_.stepUpAcr.contains("sensitive")),
        asking.forall(_.maxAge.contains(300)),
      )
    },
    test("a resource that already exists keeps the step-up it has, so an upgrade changes nothing for it") {
      val seeded = BootstrapService.accountEndpointRecords
      val running = seeded.map(_.copy(stepUpCondition = None, stepUpAcr = None, maxAge = None))
      val tuned = seeded.map(endpoint =>
        endpoint.copy(stepUpCondition = Some("request.body.amount > 1"), stepUpAcr = Some("mfa"), maxAge = Some(60)),
      )
      assertTrue(
        BootstrapService.mergeAccountEndpoints(seeded, running.map(endpoint => endpoint.id -> endpoint).toMap) == running,
        BootstrapService.mergeAccountEndpoints(seeded, tuned.map(endpoint => endpoint.id -> endpoint).toMap) == tuned,
      )
    },
    test("a rate limit an operator put on an account endpoint is kept when bootstrap converges the catalog") {
      val seeded = BootstrapService.accountEndpointRecords
      val limit = DeclaredRateLimit(
        limits = List(RateLimitWindow(limit = 30, windowSeconds = 60)),
        burst = 5,
        mode = GuardMode.Enforce,
        by = DeclaredRateLimitBy.None,
      )
      val tuned = seeded.map(endpoint => endpoint.copy(rateLimit = Some(limit)))
      assertTrue(BootstrapService.mergeAccountEndpoints(seeded, tuned.map(endpoint => endpoint.id -> endpoint).toMap) == tuned)
    },
    test("an endpoint a running resource does not have yet arrives with the seeded step-up") {
      val seeded = BootstrapService.accountEndpointRecords
      val withoutDelete = seeded.filterNot(endpoint => endpoint.method == "DELETE" && endpoint.path == "/settings/passkeys")
      val merged = BootstrapService.mergeAccountEndpoints(seeded, withoutDelete.map(endpoint => endpoint.id -> endpoint).toMap)
      assertTrue(merged == seeded)
    },
    test("reading the page, renaming a passkey, finishing an enrollment and changing the password ask for nothing more") {
      val quiet = BootstrapService.accountEndpointRecords.filter(_.stepUpAcr.isEmpty)
      assertTrue(
        quiet.map(endpoint => endpoint.method -> endpoint.path).toSet == Set(
          "GET" -> "/settings",
          "PATCH" -> "/settings/passkeys",
          "POST" -> "/settings/passkeys/register/finish",
          "PATCH" -> "/settings/password",
        ),
        quiet.forall(_.stepUpCondition.isEmpty),
        quiet.forall(_.maxAge.isEmpty),
      )
    },
    test("session revocation is denied for the caller's own session") {
      assertTrue(
        BootstrapService.accountEndpointRecords
          .filter(endpoint => endpoint.method == "DELETE" && endpoint.path == "/settings/sessions")
          .map(_.allowExpression) == List(Some("token.sid != request.body.targetSessionId")),
        BootstrapService.accountEndpointRecords
          .filterNot(endpoint => endpoint.method == "DELETE" && endpoint.path == "/settings/sessions")
          .forall(_.allowExpression.isEmpty),
      )
    },
    // A client's method is fixed when it is created, so a boot whose configuration calls for
    // another one refuses -- in either direction -- rather than apply it or carry on unchanged.
    test("refuses a boot whose configuration calls for another method than the client holds") {
      assertTrue(
        BootstrapService.authMethodMismatch(
          Some(centralAdminRecord(AuthMethod.tls_client_auth)),
          AuthMethod.client_secret,
          "bootstrap.central-admin-mtls",
        ).exists(reason =>
          reason.contains("'central-admin' is registered with tls_client_auth") &&
            reason.contains("bootstrap.central-admin-mtls calls for client_secret") &&
            reason.contains("fixed when it is created"),
        ),
        BootstrapService.authMethodMismatch(
          Some(centralAdminRecord(AuthMethod.client_secret)),
          AuthMethod.tls_client_auth,
          "bootstrap.central-admin-mtls",
        ).exists(_.contains("registered with client_secret")),
        BootstrapService.authMethodMismatch(
          Some(centralAdminRecord(AuthMethod.private_key_jwt)),
          AuthMethod.client_secret,
          "bootstrap.utility-client",
        ).exists(_.contains("bootstrap.utility-client calls for client_secret")),
      )
    },
    test("the refusal says which client, which two methods, which setting and what to do about it") {
      val reason = BootstrapService.authMethodMismatch(
        Some(centralAdminRecord(AuthMethod.tls_client_auth)),
        AuthMethod.client_secret,
        "bootstrap.central-admin-mtls",
      )
      assertTrue(
        reason == Some(
          "'central-admin' is registered with tls_client_auth, but bootstrap.central-admin-mtls calls for client_secret. " +
            "A client's authentication method is fixed when it is created: restore the configuration " +
            "it was created under, or delete the client so that this boot registers it again",
        ),
      )
    },
    test("does not refuse a boot that calls for the method the client already holds") {
      assertTrue(
        BootstrapService.authMethodMismatch(
          Some(centralAdminRecord(AuthMethod.client_secret)),
          AuthMethod.client_secret,
          "bootstrap.central-admin-mtls",
        ).isEmpty,
        BootstrapService.authMethodMismatch(
          Some(centralAdminRecord(AuthMethod.tls_client_auth)),
          AuthMethod.tls_client_auth,
          "bootstrap.central-admin-mtls",
        ).isEmpty,
      )
    },
    test("does not refuse a boot with no prior client to hold a method") {
      assertTrue(
        BootstrapService.authMethodMismatch(None, AuthMethod.client_secret, "bootstrap.central-admin-mtls").isEmpty,
      )
    },
    // #424: the default tenant is FAPI 2.0, and private_key_jwt with DPoP-bound tokens is what
    // it admits for a service client with no redirect URIs.
    test("registers utils as private_key_jwt against its configured public key, over a secret also given") {
      val credential = BootstrapService.utilityClientCredential(
        utilitySeed(secret = Some(Secret(Array[Byte](1))), publicKeyJwk = Some(jwkOf(utilityKey.toPublicJWK))),
      )
      assertTrue(
        credential.map(_.authMethod) == Right(AuthMethod.private_key_jwt),
        credential.exists(_.secret.isEmpty),
        credential.exists(_.jwks.exists(_.publicKeys.isRight)),
        credential.exists(_.conformant),
      )
    },
    test("keeps utils on client_secret, outside the profile, without a public key") {
      val credential = BootstrapService.utilityClientCredential(utilitySeed(secret = Some(Secret(Array[Byte](1)))))
      assertTrue(
        credential.map(_.authMethod) == Right(AuthMethod.client_secret),
        credential.exists(_.secret.nonEmpty),
        credential.exists(_.jwks.isEmpty),
        credential.exists(!_.conformant),
      )
    },
    test("refuses to boot with neither a public key nor a secret for utils") {
      assertTrue(
        BootstrapService.utilityClientCredential(utilitySeed()) ==
          Left("bootstrap.utility-client needs a public-key-jwk or a secret"),
      )
    },
    test("refuses to boot on a utils key that carries its private half") {
      assertTrue(
        BootstrapService.utilityClientCredential(utilitySeed(publicKeyJwk = Some(jwkOf(utilityKey))))
          .left.exists(_.contains("public keys only")),
      )
    },
  )
