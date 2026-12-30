package versola

import versola.central.CentralConfig
import versola.central.audit.{AuditHook, CentralAudit}
import versola.central.configuration.challenges.{
  AuditSettings,
  ChallengeSettingsRecord,
  ChallengeSettingsRepository,
  ChallengeSettingsService,
  EmailRegistration,
  MtlsCertificateEncoding,
  OtpChallengeRepository,
  OtpTemplateChannel,
  OtpTemplatePurpose,
  OtpTemplateRecord,
  PasskeySettings,
  SubmissionLimits,
}
import versola.central.configuration.clients.certificates.ClientCertificateService
import versola.central.configuration.clients.{
  AuthFactor,
  AuthFactorType,
  AuthFlow,
  AuthMethod,
  AuthorizationPreset,
  AuthorizationPresetRepository,
  ClientAlreadyExists,
  ClientId,
  InvalidRegistrationConfiguration,
  MutualTlsAuth,
  MutualTlsSubjectType,
  OAuthClientRecord,
  OAuthClientRepository,
  OAuthClientService,
  OtpType,
  PasskeyAuthFlow,
  PresetId,
  PrimaryAuthFlow,
  PrimaryCredential,
  ResponseType,
}
import versola.central.configuration.edges.{ClientCertificateRelayRepository, EdgeGroup, EdgeGroupId, EdgeId, EdgeRecord, EdgeRepository}
import versola.central.configuration.forms.{BackendProperty, BooleanProperty, FormId, FormRepository, NumberProperty, StringArrayProperty}
import versola.central.configuration.jwks.{JwksKeyGeneration, JwksRecord, JwksRepository}
import versola.central.configuration.locales.{LocaleRecord, LocaleRepository}
import versola.central.configuration.metadata.ServerMetadataRepository
import versola.central.configuration.permissions.{Permission, PermissionRepository}
import versola.central.configuration.resources.{ResourceConflict, ResourceEndpointId, ResourceEndpointRecord, ResourceId, ResourceRepository}
import versola.central.configuration.roles.{BuiltInAccess, RoleGrantGuard, RoleId, RoleRepository}
import versola.central.configuration.scopes.{Claim, OAuthScopeRepository, ScopeToken}
import versola.central.configuration.system.{SystemSettingsRecord, SystemSettingsRepository}
import versola.central.configuration.tenants.{TenantId, TenantRepository}
import versola.central.configuration.themes.{ThemeRecord, ThemeRepository}
import versola.central.configuration.{
  CreateClaim,
  CreateClientRequest,
  InjectRule,
  InjectTarget,
  PatchAudience,
  PatchClientRedirectUris,
  PatchClientScope,
  PatchPermissions,
  ResourceUri,
  UpdateClientRequest,
}
import versola.central.users.{DirectoryKey, Login, OutboxEvent, UserConflict, UserDirectoryRecord, UserId, UserRepository}
import versola.util.SequentialLayers.*
import versola.util.audit.{ActorType, AuditDetails, AuditDraft, AuditEvents, AuditOutcome}
import versola.util.theme.{ThemePresets, ThemeTokens}
import versola.util.{EnvName, JsonWebKeySet, Patch, Phone, PrivateClientCertificate, RedirectUri, Secret, SecureRandom, SecurityService}
import zio.json.DecoderOps
import zio.json.ast.Json
import zio.{IO, Task, UIO, ZIO, ZLayer}

import java.nio.charset.StandardCharsets
import java.util.UUID
import javax.crypto.spec.SecretKeySpec
import scala.io.Source

trait BootstrapService:
  def bootstrap: Task[Unit]

object BootstrapService:
  /** The platform's own resources are written at start-up; one that a resource of the tenant already holds the address of stops the start. */
  private[versola] def resourceWritten(effect: IO[ResourceConflict | Throwable, Unit]): Task[Unit] =
    effect.mapError:
      case conflict: ResourceConflict =>
        IllegalStateException(s"resource '${conflict.resourceId}' cannot be written: its id or address is taken by another resource of the tenant")
      case error: Throwable => error

  private val NonProdAdminPhone = Phone("+12025551234")

  /** The edge group bootstrap links the default tenant to, if any (#557): the group the first seeded edge is in now,
    * which is `default` unless an operator moved it. A tenant is served by a group, and linking the tenant to that group
    * is what has the seeded edge sync the central-admin client and its presets. A tenant that already names a group
    * keeps it, so that an operator's own assignment survives every later start; a deployment that seeds no edge links
    * nothing.
    */
  private[versola] def groupToLink(current: Option[EdgeGroupId], seededEdgeGroup: Option[EdgeGroupId]): Option[EdgeGroupId] =
    seededEdgeGroup.filter(_ => current.isEmpty)

  private[versola] def adminPhone(envName: EnvName): Option[Phone] =
    Option.when(envName.isTest)(NonProdAdminPhone)

  private[versola] def adminAuthFactors(envName: EnvName): List[AuthFactor] =
    Option
      .when(envName.isTest)(AuthFactor(`type` = AuthFactorType.otp, required = true))
      .toList :+ AuthFactor(`type` = AuthFactorType.passkeyEnroll, required = true)

  /** How `central-admin` authenticates, decided by whether bootstrap was given a
    * [[CentralConfig.BootstrapConfig.CentralAdminMtlsSeed]] (#353).
    *
    * With the seed: RFC 8705 §2.1 `tls_client_auth`, which the default tenant's FAPI 2.0 profile admits, behind PAR. The
    * certificate the seed carries is presented by the edge, and the client is recognised by its own subject DN. Its tokens
    * are bound to that certificate by the method itself, so DPoP stays off.
    *
    * With the seed but no certificate in it: the same, except that central issues the
    * certificate itself (`issueEdgeClientCertificate`) and renews it, so there is no
    * certificate here to read the subject from -- the registration is recognised by the
    * subject central's CA signs it for.
    *
    * Without a seed: the `client_secret` it has always had, seeded outside the profile.
    */
  private[versola] case class CentralAdminCredential(
      authMethod: AuthMethod,
      mtlsAuth: Option[MutualTlsAuth],
      edgeClientCertificate: Option[PrivateClientCertificate],
      requirePushedAuthorizationRequests: Boolean,
      issueEdgeClientCertificate: Boolean,
  ):
    def conformant: Boolean = authMethod == AuthMethod.tls_client_auth

  /** `Left` names a seed that could not be presented, so that boot is refused rather than leaving the console locked out. */
  private[versola] def centralAdminCredential(
      seed: Option[CentralConfig.BootstrapConfig.CentralAdminMtlsSeed],
  ): Either[String, CentralAdminCredential] =
    def viaEdge(mtlsAuth: Option[MutualTlsAuth], certificate: Option[PrivateClientCertificate], issued: Boolean) =
      CentralAdminCredential(
        authMethod = AuthMethod.tls_client_auth,
        mtlsAuth = mtlsAuth,
        edgeClientCertificate = certificate,
        requirePushedAuthorizationRequests = true,
        issueEdgeClientCertificate = issued,
      )

    seed.fold(Right(centralAdminSecretFallback)): mtls =>
      mtls.certificate match
        case None => Right(viaEdge(mtlsAuth = None, certificate = None, issued = true))
        case Some(pem) =>
          PrivateClientCertificate.validate(pem)
            .left.map(reason => s"bootstrap.central-admin-mtls.certificate $reason")
            .flatMap: certificate =>
              certificate.material.map: material =>
                val subject = MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, material.subjectDn)
                viaEdge(mtlsAuth = Some(subject), certificate = Some(certificate), issued = false)

  private val centralAdminSecretFallback: CentralAdminCredential =
    CentralAdminCredential(
      authMethod = AuthMethod.client_secret,
      mtlsAuth = None,
      edgeClientCertificate = None,
      requirePushedAuthorizationRequests = false,
      issueEdgeClientCertificate = false,
    )

  /** `central-admin` and `utils` are registered with the method bootstrap's configuration calls
    * for, and keep it: a client's authentication method is fixed when it is created. A boot
    * whose configuration calls for another method than the client already holds therefore
    * refuses to start, rather than carry on with a client that no longer matches what was
    * configured -- or apply the change and leave it without the credential it had.
    *
    * `existing` is read from the repository, not the cache, which a client seeded a moment ago
    * may not have reached yet.
    *
    * @param setting the configuration that decides `wanted`, named in the reason
    * @return the reason to refuse booting, if `existing` holds a method other than `wanted`.
    */
  private[versola] def authMethodMismatch(
      existing: Option[OAuthClientRecord],
      wanted: AuthMethod,
      setting: String,
  ): Option[String] =
    existing.collect:
      case client if client.authMethod != wanted =>
        s"'${client.id}' is registered with ${client.authMethod}, but $setting calls for $wanted. " +
          "A client's authentication method is fixed when it is created: restore the configuration " +
          "it was created under, or delete the client so that this boot registers it again"

  /** How the `utils` service client authenticates, decided by whether bootstrap was given a
    * public key for it (#424).
    *
    * With one: RFC 7523 `private_key_jwt` against that key, with DPoP-bound tokens -- what the
    * default tenant's FAPI 2.0 profile asks of a client with no redirect URIs. Without one: the
    * `client_secret` it has always had, seeded outside the profile.
    */
  private[versola] case class UtilityClientCredential(
      authMethod: AuthMethod,
      secret: Option[Secret],
      jwks: Option[JsonWebKeySet],
  ):
    def conformant: Boolean = authMethod == AuthMethod.private_key_jwt

  private[versola] def utilityClientCredential(
      seed: CentralConfig.BootstrapConfig.UtilityClientSeed,
  ): Either[String, UtilityClientCredential] =
    (seed.publicKeyJwk, seed.secret) match
      case (Some(jwk), _) =>
        JsonWebKeySet.validateForAssertions(Json.Obj("keys" -> Json.Arr(jwk)))
          .left.map(reason => s"bootstrap.utility-client.public-key-jwk, as a key set, $reason")
          .map(keySet => UtilityClientCredential(AuthMethod.private_key_jwt, None, Some(keySet)))
      case (None, Some(secret)) =>
        Right(UtilityClientCredential(AuthMethod.client_secret, Some(secret), None))
      case (None, None) =>
        Left("bootstrap.utility-client needs a public-key-jwk or a secret")

  private[versola] def adminAuthFlow(envName: EnvName): AuthFlow =
    AuthFlow(
      primary = PrimaryAuthFlow(
        credentials = List(PrimaryCredential.login),
        inlinePassword = true,
        factors = adminAuthFactors(envName),
      ),
      passkey = Some(PasskeyAuthFlow(factors = Nil)),
      equivalents = Map.empty,
      otpType = OtpType.sms,
    )

  private[versola] def resolveResourceSecret(
      configured: Option[Secret],
      secureRandom: SecureRandom,
  ): UIO[Secret] =
    configured.fold(secureRandom.nextBytes(32).map(Secret(_)))(ZIO.succeed(_))

  private def localized(en: String, ru: String): Map[String, String] =
    Map("en" -> en, "ru" -> ru)

  private def claim(id: String, en: String, ru: String): CreateClaim =
    CreateClaim(Claim(id), localized(en, ru))

  private case class ScopeSeed(
      token: ScopeToken,
      description: Map[String, String],
      claims: List[CreateClaim],
  )

  private def endpointId(method: String, path: String): ResourceEndpointId =
    ResourceEndpointId(UUID.nameUUIDFromBytes(s"$method $path".getBytes(StandardCharsets.UTF_8)))

  /** central's own `/service` tooling (`users.ServiceController`), proxied so a caller
    * outside the cluster reaches it the way it reaches the rest of the admin API. Registered
    * only outside production, where the endpoints themselves answer 404 regardless.
    */
  private[versola] val serviceEndpointCatalog: List[(String, String)] = List(
    "POST" -> "/service/configuration/sync",
    "POST" -> "/service/users/outbox/flush",
  )

  private[versola] val serviceEndpointIds: Set[ResourceEndpointId] =
    serviceEndpointCatalog.map((method, path) => endpointId(method, path)).toSet

  private[versola] val resourceManagementEndpointIds: Set[ResourceEndpointId] = Set(
    endpointId("POST", "/configuration/resources"),
    endpointId("PUT", "/configuration/resources"),
    endpointId("DELETE", "/configuration/resources"),
    endpointId("POST", "/configuration/resources/rotate-secret"),
    endpointId("DELETE", "/configuration/resources/previous-secret"),
  )

  /** Hard-coded resourceId for the edge-facing resource that proxies the account page
    * back to auth. */
  private val authResourceId = ResourceId("auth")

  /** The self-service account surface exposed through edge and backed by auth's additional port. */
  private val authEndpointCatalog: List[(String, String)] = List(
    "GET" -> "/settings",
    "DELETE" -> "/settings/sessions",
    "PATCH" -> "/settings/passkeys",
    "DELETE" -> "/settings/passkeys",
    "POST" -> "/settings/passkeys/register/start",
    "POST" -> "/settings/passkeys/register/finish",
    "PATCH" -> "/settings/password",
  )

  /** Endpoints of the account page. Granted to every seeded role - each of them belongs to
    * a human who owns an account - and to the self-registration role on creation. */
  private[versola] val accountEndpointIds: Set[ResourceEndpointId] =
    authEndpointCatalog.map((method, path) => endpointId(method, path)).toSet

  private val accountPermission: Permission = Permission("auth-settings:manage")

  /** Query/body parameter names edge injects the caller's token claims under. Must match
    * what `AccountSettingsController` in auth reads them back as. */
  private val accountCallerQueryInjects = Vector(
    InjectRule(InjectTarget.query, "userId", "token.sub"),
    InjectRule(InjectTarget.query, "clientId", "token.client_id"),
    InjectRule(InjectTarget.query, "sessionId", "token.sid"),
  )

  private val accountCallerBodyInjects = Vector(
    InjectRule(InjectTarget.body, "userId", "token.sub"),
    InjectRule(InjectTarget.body, "clientId", "token.client_id"),
  )

  /** A password change can ask to end the user's other sessions, and "other" needs the session the request
    * came from: edge fills it from the token, so the browser cannot name another one. Empty when the token has
    * no `sid`, which auth reads as "unknown" and refuses to end sessions on. */
  private val accountPasswordBodyInjects = accountCallerBodyInjects :+
    InjectRule(InjectTarget.body, "sessionId", "has(token.sid) ? token.sid : ''")

  private[versola] def accountCallerInjects(method: String, path: String) =
    if method == "GET" then accountCallerQueryInjects
    else if method == "PATCH" && path == "/settings/password" then accountPasswordBodyInjects
    else accountCallerBodyInjects

  /** The caller may not revoke the session the page is being viewed from: edge compares the
    * requested session against the `sid` of the token it authenticated and rejects the match
    * before auth is called at all. */
  private[versola] def accountAllowExpression(method: String, path: String): Option[String] =
    Option.when(method == "DELETE" && path == "/settings/sessions")("token.sid != request.body.targetSessionId")

  /** The class `auth` defines itself (`AcrResolutionService.Sensitive`): the strongest sign-in the user has,
    * a passkey if they have one. Which factor that is depends on the user, so it is named here and resolved
    * by `auth`, not listed in the tenant's vocabulary. */
  private val sensitiveAcr = "sensitive"

  /** How old the sign-in behind a request to a step-up endpoint may be. */
  private val accountStepUpMaxAgeSeconds = 300

  /** The calls that change who can sign in to the account or who is signed in: removing a passkey, starting
    * to add one, and signing another session out. Seeded asking for [[sensitiveAcr]], so a session that
    * only passed a one-time code cannot do them for an account that has a passkey. Reading the page and
    * renaming a passkey change neither, the second half of an enrollment is bound by the ticket its first
    * half returned, and a password change asks for the current password, which is what an attacker holding only a
    * one-time code lacks, so none of those asks. An operator can change any of this; a restart keeps what they set. */
  private val accountStepUpEndpoints: Set[(String, String)] = Set(
    "DELETE" -> "/settings/sessions",
    "DELETE" -> "/settings/passkeys",
    "POST" -> "/settings/passkeys/register/start",
  )

  /** The catalog, its injects and its access rules belong to bootstrap and converge on every start; step-up
    * policy is operator-tuned and is kept as found. So the step-up seeded above reaches a resource only when
    * it is created, or an endpoint is new to it: a deployment that already runs keeps what it has, which an
    * operator turns on for it. The same goes for an endpoint's `rateLimit`, which only an operator sets. */
  private[versola] def mergeAccountEndpoints(
      desired: List[ResourceEndpointRecord],
      existingById: Map[ResourceEndpointId, ResourceEndpointRecord],
  ): List[ResourceEndpointRecord] =
    desired.map: endpoint =>
      existingById.get(endpoint.id).fold(endpoint): current =>
        endpoint.copy(
          stepUpCondition = current.stepUpCondition,
          stepUpAcr = current.stepUpAcr,
          maxAge = current.maxAge,
          rateLimit = current.rateLimit,
        )

  private[versola] val accountEndpointRecords = authEndpointCatalog.map: (method, path) =>
    val stepUp = accountStepUpEndpoints.contains(method -> path)
    ResourceEndpointRecord(
      id = endpointId(method, path),
      path = path,
      method = method,
      fetchUserInfo = false,
      allowExpression = accountAllowExpression(method, path),
      inject = accountCallerInjects(method, path),
      stepUpCondition = Option.when(stepUp)("true"),
      stepUpAcr = Option.when(stepUp)(sensitiveAcr),
      maxAge = Option.when(stepUp)(accountStepUpMaxAgeSeconds),
      rateLimit = None,
    )

  private[versola] val permissionCatalog: List[(Permission, Map[String, String], Set[ResourceEndpointId])] = List(
    (
      Permission("oauth:read"),
      localized("View OAuth clients and scopes", "Просмотр OAuth клиентов и скоупов"),
      Set(
        endpointId("GET", "/configuration/clients"),
        endpointId("GET", "/configuration/scopes"),
        endpointId("GET", "/configuration/auth-request-presets"),
      ),
    ),
    (
      Permission("oauth:manage"),
      localized("Manage OAuth clients and scopes", "Управление OAuth клиентами и скоупами"),
      Set(
        endpointId("POST", "/configuration/clients/web"),
        endpointId("PUT", "/configuration/clients/web"),
        endpointId("POST", "/configuration/clients/native"),
        endpointId("PUT", "/configuration/clients/native"),
        endpointId("POST", "/configuration/clients/service"),
        endpointId("PUT", "/configuration/clients/service"),
        endpointId("DELETE", "/configuration/clients"),
        endpointId("POST", "/configuration/clients/edge-certificate/renew"),
        endpointId("POST", "/configuration/scopes"),
        endpointId("PUT", "/configuration/scopes"),
        endpointId("DELETE", "/configuration/scopes"),
        endpointId("POST", "/configuration/auth-request-presets"),
        endpointId("DELETE", "/configuration/auth-request-presets"),
      ),
    ),
    (
      Permission("oauth:secrets"),
      localized("View OAuth client secrets", "Просмотр секретов OAuth клиентов"),
      Set(
        endpointId("POST", "/configuration/clients/rotate-secret"),
        endpointId("DELETE", "/configuration/clients/previous-secret"),
      ),
    ),
    (
      Permission("access:read"),
      localized("View roles and permissions", "Просмотр ролей и прав"),
      Set(
        endpointId("GET", "/configuration/permissions"),
        endpointId("GET", "/configuration/roles"),
      ),
    ),
    (
      Permission("access:manage"),
      localized("Manage roles and permissions", "Управление ролями и правами"),
      Set(
        endpointId("POST", "/configuration/permissions"),
        endpointId("PUT", "/configuration/permissions"),
        endpointId("DELETE", "/configuration/permissions"),
        endpointId("POST", "/configuration/roles"),
        endpointId("PUT", "/configuration/roles"),
        endpointId("DELETE", "/configuration/roles"),
      ),
    ),
    (
      Permission("security:read"),
      localized("View security policies and challenges", "Просмотр политик безопасности"),
      Set(
        endpointId("GET", "/configuration/challenges/challenge-settings"),
        endpointId("GET", "/configuration/challenges/otp-templates"),
        endpointId("GET", "/configuration/authorization-detail-types"),
        endpointId("GET", "/configuration/jwks"),
        endpointId("GET", "/configuration/jwks/keys"),
        endpointId("GET", "/configuration/system-settings"),
        endpointId("GET", "/configuration/delivery-settings"),
      ),
    ),
    (
      Permission("security:manage"),
      localized("Manage security policies and challenges", "Управление политиками безопасности"),
      Set(
        endpointId("PUT", "/configuration/challenges/challenge-settings"),
        endpointId("POST", "/configuration/jwks/generate"),
        endpointId("PUT", "/configuration/challenges/otp-templates"),
        endpointId("DELETE", "/configuration/challenges/otp-templates"),
        endpointId("POST", "/configuration/authorization-detail-types"),
        endpointId("PUT", "/configuration/authorization-detail-types"),
        endpointId("DELETE", "/configuration/authorization-detail-types"),
        endpointId("POST", "/configuration/jwks"),
        endpointId("PUT", "/configuration/jwks"),
        endpointId("DELETE", "/configuration/jwks"),
        endpointId("PUT", "/configuration/system-settings"),
        endpointId("PUT", "/configuration/delivery-settings"),
        endpointId("DELETE", "/configuration/delivery-settings"),
      ),
    ),
    (
      Permission("users:read"),
      localized("View users", "Просмотр пользователей"),
      Set(
        endpointId("GET", "/users"),
        endpointId("GET", "/users/passkeys"),
        endpointId("GET", "/users/roles"),
        endpointId("GET", "/users/sessions"),
        endpointId("GET", "/users/user-agents"),
        endpointId("GET", "/users/refresh-tokens"),
        endpointId("GET", "/users/moves"),
      ),
    ),
    (
      Permission("users:manage"),
      localized("Manage users", "Управление пользователями"),
      Set(
        endpointId("POST", "/users"),
        endpointId("DELETE", "/users"),
        endpointId("PATCH", "/users/claims"),
        endpointId("PATCH", "/users/passkeys"),
        endpointId("PATCH", "/users/roles"),
        endpointId("DELETE", "/users/sessions"),
        endpointId("DELETE", "/users/user-agents"),
        endpointId("DELETE", "/users/refresh-tokens"),
        endpointId("POST", "/users/limits/reset"),
        endpointId("POST", "/users/move"),
        endpointId("POST", "/users/moves/resolve"),
      ),
    ),
    (
      Permission("users:credentials"),
      localized(
        "Change how a user signs in: password reset, email, phone, login, passkey removal",
        "Изменение способов входа пользователя: сброс пароля, почта, телефон, логин, удаление ключей доступа",
      ),
      Set(
        endpointId("PATCH", "/users"),
        endpointId("DELETE", "/users/passkeys"),
        endpointId("POST", "/users/password/reset"),
      ),
    ),
    (
      Permission("antifraud:read"),
      localized("View antifraud lists, settings and status", "Просмотр списков, настроек и состояния антифрода"),
      Set(
        endpointId("GET", "/antifraud/lists"),
        endpointId("GET", "/antifraud/lists/audit"),
        endpointId("GET", "/antifraud/settings"),
        endpointId("GET", "/antifraud/settings/cells"),
        endpointId("GET", "/antifraud/rules"),
        endpointId("GET", "/antifraud/status"),
      ),
    ),
    // The routes of a tenant's admin: they act in the scope of the tenant of the token (see AntifraudScope in auth).
    (
      Permission("antifraud:manage"),
      localized("Manage the antifraud lists of the tenant", "Управление списками антифрода тенанта"),
      Set(
        endpointId("POST", "/antifraud/lists"),
        endpointId("POST", "/antifraud/lists/preview"),
        endpointId("DELETE", "/antifraud/lists"),
      ),
    ),
    // The routes of the operator of the deployment: global entries and any tenant's, the settings and the counters. Seeded
    // into the default tenant's administrator role only.
    (
      Permission("antifraud:operate"),
      localized("Operate antifraud for every tenant", "Антифрод: операции по всем тенантам"),
      Set(
        endpointId("GET", "/antifraud/global/lists"),
        endpointId("POST", "/antifraud/global/lists"),
        endpointId("DELETE", "/antifraud/global/lists"),
        endpointId("POST", "/antifraud/global/lists/preview"),
        endpointId("GET", "/antifraud/global/lists/audit"),
        endpointId("PUT", "/antifraud/settings"),
        endpointId("PATCH", "/antifraud/settings"),
        endpointId("DELETE", "/antifraud/settings"),
        endpointId("PUT", "/antifraud/settings/cells"),
        endpointId("DELETE", "/antifraud/settings/cells"),
        endpointId("POST", "/antifraud/counters/reset"),
      ),
    ),
    (
      Permission("audit:read"),
      localized("View the audit report of a user", "Просмотр отчёта аудита по пользователю"),
      Set(endpointId("GET", "/users/audit")),
    ),
    // Reserved (#469): nothing is managed through the console yet (the log is configured in a file). Not granted by
    // `users:manage`, nor by anything else but the administrator role.
    (
      Permission("audit:manage"),
      localized("Manage the audit log", "Управление журналом аудита"),
      Set.empty[ResourceEndpointId],
    ),
    (
      Permission("resources:read"),
      localized("View protected resources", "Просмотр защищенных ресурсов"),
      Set(
        endpointId("GET", "/configuration/resources"),
      ),
    ),
    (Permission("resources:manage"), localized("Manage protected resources", "Управление защищенными ресурсами"), resourceManagementEndpointIds),
    (
      Permission("forms:read"),
      localized("View forms", "Просмотр форм"),
      Set(
        endpointId("GET", "/configuration/forms"),
        endpointId("GET", "/configuration/forms/previews"),
        endpointId("GET", "/configuration/themes"),
        endpointId("GET", "/configuration/themes/presets"),
        endpointId("POST", "/configuration/themes/css"),
      ),
    ),
    (
      Permission("forms:manage"),
      localized("Manage forms", "Управление формами"),
      Set(
        endpointId("PUT", "/configuration/forms"),
        endpointId("PUT", "/configuration/forms/active"),
        endpointId("POST", "/configuration/themes"),
        endpointId("PUT", "/configuration/themes"),
        endpointId("DELETE", "/configuration/themes"),
      ),
    ),
    (
      Permission("locales:read"),
      localized("View locales", "Просмотр локалей"),
      Set(
        endpointId("GET", "/configuration/locales"),
      ),
    ),
    (
      Permission("locales:manage"),
      localized("Manage locales", "Управление локалями"),
      Set(
        endpointId("PUT", "/configuration/locales"),
        endpointId("PUT", "/configuration/locales/default"),
      ),
    ),
    (
      Permission("tenants:read"),
      localized("View tenants", "Просмотр тенантов"),
      Set(
        endpointId("GET", "/configuration/tenants"),
      ),
    ),
    (
      Permission("tenants:manage"),
      localized("Manage tenants", "Управление тенантами"),
      Set(
        endpointId("POST", "/configuration/tenants"),
        endpointId("PUT", "/configuration/tenants"),
        endpointId("DELETE", "/configuration/tenants"),
        // the tenant's half of the decision; the edge's half is under `edges:manage`, so that one role does not say both
        endpointId("PUT", "/configuration/tenants/client-certificate-relay"),
      ),
    ),
    (
      Permission("edges:read"),
      localized("View edges", "Просмотр эджей"),
      Set(
        endpointId("GET", "/configuration/edges"),
        endpointId("GET", "/configuration/edges/policies"),
        endpointId("GET", "/configuration/edges/client-certificate-relay"),
        endpointId("GET", "/configuration/edges/rate-limits/recommended"),
        endpointId("GET", "/configuration/edge-groups"),
        endpointId("GET", "/configuration/topology"),
        endpointId("GET", "/configuration/cells/rebalances"),
      ),
    ),
    (
      Permission("edges:manage"),
      localized("Manage edges", "Управление эджами"),
      Set(
        endpointId("POST", "/configuration/edges"),
        endpointId("DELETE", "/configuration/edges"),
        endpointId("POST", "/configuration/edges/rotate-key"),
        endpointId("DELETE", "/configuration/edges/old-key"),
        endpointId("PATCH", "/configuration/edges/policies"),
        endpointId("PUT", "/configuration/edges/dpop"),
        endpointId("POST", "/configuration/edges/enrollment-tokens"),
        endpointId("POST", "/configuration/edge-groups"),
        endpointId("PUT", "/configuration/edges/region"),
        endpointId("PUT", "/configuration/edges/client-certificate-relay"),
        endpointId("PUT", "/configuration/edges/certificates-not-before"),
        endpointId("POST", "/configuration/regions"),
        endpointId("DELETE", "/configuration/regions"),
        endpointId("POST", "/configuration/cells"),
        endpointId("PUT", "/configuration/cells"),
        endpointId("DELETE", "/configuration/cells"),
        endpointId("POST", "/configuration/cells/handoff-key/rotate"),
        endpointId("POST", "/configuration/cells/rebalance"),
        endpointId("DELETE", "/configuration/cells/rebalances"),
        endpointId("DELETE", "/configuration/cells/retirements"),
        endpointId("POST", "/configuration/cells/retired/release"),
      ),
    ),
    (
      Permission("partners:read"),
      localized("View partners and their requests", "Просмотр партнёров и их запросов"),
      Set(
        endpointId("GET", "/configuration/partners"),
        endpointId("GET", "/configuration/partners/approvals"),
      ),
    ),
    (
      Permission("partners:manage"),
      localized("Manage partners: limits, suspension, approvals", "Управление партнёрами: лимиты, приостановка, согласования"),
      Set(
        endpointId("POST", "/configuration/partners"),
        endpointId("PUT", "/configuration/partners"),
        endpointId("POST", "/configuration/partners/suspend"),
        endpointId("POST", "/configuration/partners/resume"),
        endpointId("PUT", "/configuration/partners/limits"),
        endpointId("POST", "/configuration/partners/approvals/approve"),
        endpointId("POST", "/configuration/partners/approvals/reject"),
      ),
    ),
    (
      Permission("jwks:read"),
      localized("View JWKS and Server Metadata", "Просмотр JWKS и серверных метаданных"),
      Set(
        endpointId("GET", "/configuration/jwks"),
        endpointId("GET", "/configuration/jwks/keys"),
        endpointId("GET", "/configuration/server-metadata"),
      ),
    ),
    (
      Permission("jwks:manage"),
      localized("Manage JWKS and Server Metadata", "Управление JWKS и серверными метаданными"),
      Set(
        endpointId("POST", "/configuration/jwks"),
        endpointId("POST", "/configuration/jwks/generate"),
        endpointId("PUT", "/configuration/jwks"),
        endpointId("DELETE", "/configuration/jwks"),
        endpointId("POST", "/configuration/server-metadata"),
      ),
    ),
    (
      Permission("service:operate"),
      localized("Run configuration sync and outbox flush", "Запуск синхронизации конфигурации и сброса очереди"),
      serviceEndpointIds,
    ),
    (accountPermission, localized("Manage own account", "Управление своим аккаунтом"), accountEndpointIds),
    (
      RoleGrantGuard.EscalatePermission,
      localized(
        "Grant beyond one's own permissions: give roles and permissions the holder does not hold",
        "Выдача сверх собственных прав: назначение ролей и прав, которых у владельца нет",
      ),
      Set.empty,
    ),
  )

  private val allPermissions: List[Permission] = permissionCatalog.map(_._1)

  private[versola] val roleCatalog: List[(RoleId, Map[String, String], List[Permission])] =
    val readOnly = allPermissions.filter(_.endsWith(":read"))
    List(
      (
        RoleId("oauth-admin"),
        localized("OAuth Administrator", "Администратор OAuth"),
        allPermissions,
      ),
      (
        RoleId("security"),
        localized("Security Officer", "Сотрудник безопасности (ИБ)"),
        List(
          "oauth:read",
          "oauth:manage",
          "users:read",
          "users:manage",
          "users:credentials",
          "access:read",
          "security:read",
          "resources:read",
          "antifraud:read",
          "antifraud:manage",
          "audit:read",
        ).map(Permission(_)) :+ accountPermission,
      ),
      (
        RoleId("support"),
        localized("Support Engineer", "Инженер поддержки"),
        List(
          "users:read",
          "users:manage",
          "users:credentials",
          "oauth:read",
          "access:read",
          "security:read",
          "resources:read",
        ).map(Permission(_)) :+ accountPermission,
      ),
      (
        RoleId("frontend-developer"),
        localized("Frontend Developer", "Фронтенд-разработчик"),
        // the audit report is PII of every user and what was done to them: not for a role that builds forms
        readOnly.filter(_ != "audit:read") ++ List(Permission("forms:manage"), accountPermission),
      ),
      (
        RoleId("auditor"),
        localized("Auditor", "Аудитор"),
        readOnly :+ accountPermission,
      ),
      (
        RoleId("viewer"),
        localized("Read-only Viewer (No PII)", "Наблюдатель (без ПДн)"),
        readOnly.filter(p => p != "users:read" && p != "antifraud:read" && p != "audit:read") :+ accountPermission,
      ),
    )

  /** The role granted to self-registered users, with the access to their own account and nothing else. */
  private[versola] val registrationRole: (RoleId, Map[String, String], List[Permission]) =
    (ChallengeSettingsRecord.DefaultRoleId, localized("User", "Пользователь"), List(accountPermission))

  /** What every tenant starts with: the default tenant gets it from bootstrap on every start (the registration role once),
    * a tenant created later gets what it lacks when it is created. */
  private[versola] val builtInAccess: BuiltInAccess = BuiltInAccess(permissionCatalog, roleCatalog :+ registrationRole)

  /** What the consent screen shows for each seeded scope, by token. */
  private[versola] def scopeDescriptions: Map[ScopeToken, Map[String, String]] =
    scopeCatalog.map(scope => scope.token -> scope.description).toMap

  /** Standard OpenID Connect scopes and their claims (OpenID Connect Core 1.0, §5.4). */
  private val scopeCatalog: List[ScopeSeed] = List(
    ScopeSeed(
      ScopeToken("openid"),
      localized("OpenID Connect authentication", "Аутентификация OpenID Connect"),
      List(claim("sub", "Unique identifier of the user", "Уникальный идентификатор пользователя")),
    ),
    ScopeSeed(
      ScopeToken("profile"),
      localized("Basic profile information", "Основная информация профиля"),
      List(
        claim("name", "Full name", "Полное имя"),
        claim("family_name", "Family name", "Фамилия"),
        claim("given_name", "Given name", "Имя"),
        claim("middle_name", "Middle name", "Отчество"),
        claim("nickname", "Casual name", "Псевдоним"),
        claim("preferred_username", "Preferred username", "Предпочитаемое имя пользователя"),
        claim("profile", "Profile page URL", "URL страницы профиля"),
        claim("picture", "Profile picture URL", "URL изображения профиля"),
        claim("website", "Web page or blog URL", "URL веб-сайта или блога"),
        claim("gender", "Gender", "Пол"),
        claim("birthdate", "Date of birth", "Дата рождения"),
        claim("zoneinfo", "Time zone", "Часовой пояс"),
        claim("locale", "Locale", "Локаль"),
        claim("updated_at", "Time the profile was last updated", "Время последнего обновления профиля"),
      ),
    ),
    ScopeSeed(
      ScopeToken("email"),
      localized("Email address", "Адрес электронной почты"),
      List(
        claim("email", "Email address", "Адрес электронной почты"),
        claim("email_verified", "Email address verification status", "Статус подтверждения адреса электронной почты"),
      ),
    ),
    ScopeSeed(
      ScopeToken("address"),
      localized("Postal address", "Почтовый адрес"),
      List(claim("address", "Postal address", "Почтовый адрес")),
    ),
    ScopeSeed(
      ScopeToken("phone"),
      localized("Phone number", "Номер телефона"),
      List(
        claim("phone_number", "Phone number", "Номер телефона"),
        claim("phone_number_verified", "Phone number verification status", "Статус подтверждения номера телефона"),
      ),
    ),
    ScopeSeed(
      ScopeToken("offline_access"),
      localized("Long-lived access", "Длительный доступ"),
      List.empty,
    ),
  )

  /** Scopes granted to the central admin client. */
  private val clientScopes: Set[ScopeToken] =
    List[String]( /*"openid", "profile", "email"*/ ).map(ScopeToken(_)).toSet

  /** Default OTP message template referenced by the bootstrapped clients. */
  private val defaultOtpTemplateId = "default"
  private val defaultOtpTemplate: Map[String, String] =
    localized(
      "You are entering Versola. Your verification code is: {{code}}",
      "Вы входите в Versola. Ваш код подтверждения: {{code}}",
    )

  /** SMS template for partner clients (those with a consent flow); names the app being signed in to. */
  private val partnerOtpTemplateId = "partner"
  private val partnerOtpTemplate: Map[String, String] =
    localized(
      "Your verification code for {{appName}}: {{code}}",
      "Ваш код для входа в {{appName}}: {{code}}",
    )
  private val defaultEmailOtpTemplateId = defaultOtpTemplateId
  private val defaultEmailOtpTemplate: Map[String, String] =
    localized(
      """|<!doctype html>
         |<html>
         |  <body style="margin:0;padding:20px;background:#f6f8fa;font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#15171c">
         |    <table role="presentation" style="width:100%;border-collapse:collapse">
         |      <tr>
         |        <td align="center">
         |          <table role="presentation" style="width:100%;max-width:540px;background:#fff;border:1px solid #e3e6eb;border-radius:24px">
         |            <tr>
         |              <td style="padding:48px 44px;text-align:center">
         |                <div style="font-size:20px;font-weight:700;margin-bottom:28px">Versola</div>
         |                <h1 style="font-size:26px;font-weight:600;margin:0 0 14px">Verify your identity</h1>
         |                <p style="font-size:16px;line-height:1.6;color:#6b7280;margin:0 0 24px">Your verification code is:</p>
         |                <div style="display:inline-block;padding:15px 24px;background:#f6f7f9;border:1px solid #e3e6eb;border-radius:14px;font-size:28px;font-weight:700;letter-spacing:8px;color:#15171c">{{code}}</div>
         |              </td>
         |            </tr>
         |          </table>
         |        </td>
         |      </tr>
         |    </table>
         |  </body>
         |</html>""".stripMargin,
      """|<!doctype html>
         |<html>
         |  <body style="margin:0;padding:20px;background:#f6f8fa;font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#15171c">
         |    <table role="presentation" style="width:100%;border-collapse:collapse">
         |      <tr>
         |        <td align="center">
         |          <table role="presentation" style="width:100%;max-width:540px;background:#fff;border:1px solid #e3e6eb;border-radius:24px">
         |            <tr>
         |              <td style="padding:48px 44px;text-align:center">
         |                <div style="font-size:20px;font-weight:700;margin-bottom:28px">Versola</div>
         |                <h1 style="font-size:26px;font-weight:600;margin:0 0 14px">Подтвердите личность</h1>
         |                <p style="font-size:16px;line-height:1.6;color:#6b7280;margin:0 0 24px">Ваш код подтверждения:</p>
         |                <div style="display:inline-block;padding:15px 24px;background:#f6f7f9;border:1px solid #e3e6eb;border-radius:14px;font-size:28px;font-weight:700;letter-spacing:8px;color:#15171c">{{code}}</div>
         |              </td>
         |            </tr>
         |          </table>
         |        </td>
         |      </tr>
         |    </table>
         |  </body>
         |</html>""".stripMargin,
    )

  /** Default per-tenant template used to deliver an admin-issued temporary password. */
  private val passwordTemplateId = defaultOtpTemplateId
  private val defaultPasswordSmsTemplate: Map[String, String] =
    localized(
      "Your temporary password is {{password}}. It expires in {{expiresHours}} hours.",
      "Ваш временный пароль: {{password}}. Он истекает через {{expiresHours}} часов.",
    )
  private val defaultPasswordTemplate: Map[String, String] =
    localized(
      """|<!doctype html>
         |<html>
         |  <body style="margin:0;padding:20px;background:#f6f8fa;font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#15171c">
         |    <table role="presentation" style="width:100%;border-collapse:collapse">
         |      <tr>
         |        <td align="center">
         |          <table role="presentation" style="width:100%;max-width:540px;background:#fff;border:1px solid #e3e6eb;border-radius:24px">
         |            <tr>
         |              <td style="padding:48px 44px;text-align:center">
         |                <div style="font-size:20px;font-weight:700;margin-bottom:28px">Versola</div>
         |                <h1 style="font-size:26px;font-weight:600;margin:0 0 14px">Your temporary password</h1>
         |                <p style="font-size:16px;line-height:1.6;color:#6b7280;margin:0 0 24px">Use this password to sign in:</p>
         |                <div style="display:inline-block;padding:15px 24px;background:#f6f7f9;border:1px solid #e3e6eb;border-radius:14px;font-size:20px;font-weight:700;color:#15171c">{{password}}</div>
         |                <p style="font-size:14px;line-height:1.6;color:#6b7280;margin:24px 0 0">It expires in {{expiresHours}} hours.</p>
         |              </td>
         |            </tr>
         |          </table>
         |        </td>
         |      </tr>
         |    </table>
         |  </body>
         |</html>""".stripMargin,
      """|<!doctype html>
         |<html>
         |  <body style="margin:0;padding:20px;background:#f6f8fa;font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#15171c">
         |    <table role="presentation" style="width:100%;border-collapse:collapse">
         |      <tr>
         |        <td align="center">
         |          <table role="presentation" style="width:100%;max-width:540px;background:#fff;border:1px solid #e3e6eb;border-radius:24px">
         |            <tr>
         |              <td style="padding:48px 44px;text-align:center">
         |                <div style="font-size:20px;font-weight:700;margin-bottom:28px">Versola</div>
         |                <h1 style="font-size:26px;font-weight:600;margin:0 0 14px">Ваш временный пароль</h1>
         |                <p style="font-size:16px;line-height:1.6;color:#6b7280;margin:0 0 24px">Используйте этот пароль для входа:</p>
         |                <div style="display:inline-block;padding:15px 24px;background:#f6f7f9;border:1px solid #e3e6eb;border-radius:14px;font-size:20px;font-weight:700;color:#15171c">{{password}}</div>
         |                <p style="font-size:14px;line-height:1.6;color:#6b7280;margin:24px 0 0">Он истекает через {{expiresHours}} часов.</p>
         |              </td>
         |            </tr>
         |          </table>
         |        </td>
         |      </tr>
         |    </table>
         |  </body>
         |</html>""".stripMargin,
    )

  /** Default authentication challenge settings seeded for the default tenant. */
  /** The authentication context classes a new tenant starts with, each named for the factor it requires: `otp` asks for
    * a one-time code and `passkey` for a passkey. A session that already passed the factor satisfies the class; a
    * client that wants it asked for again on every request says `prompt=login`. */
  private[versola] val DefaultAcrVocabulary: Map[String, List[String]] =
    Map("otp" -> List("otp"), "passkey" -> List("passkey"))

  private[versola] def defaultChallengeSettings(
      tenantId: TenantId,
      passkeyConfig: CentralConfig.PasskeyConfig,
  ): ChallengeSettingsRecord =
    ChallengeSettingsRecord(
      tenantId = tenantId,
      phoneRegions = List.empty,
      emailRegistration = EmailRegistration.Closed,
      defaultRoles = Set(ChallengeSettingsRecord.DefaultRoleId),
      submissionLimits = SubmissionLimits.recommended,
      otpLength = 6,
      otpResendAfter = 60,
      passkeySettings = PasskeySettings(
        rpId = passkeyConfig.rpId,
        rpName = "Versola",
        origins = passkeyConfig.origins,
        userVerification = "preferred",
      ),
      authConversationTtlSeconds = 900,
      sessionTtlSeconds = 86400,
      sessionIdleTtlSeconds = None,
      userAgentTtlSeconds = 15552000,
      ipHeader = "X-Real-IP",
      acrVocabulary = Some(DefaultAcrVocabulary),
      // Empty on purpose: the allow-list gets the console's post-logout address from `bootstrap.presets`
      // (`registerPostLogoutRedirectUri`, derived from the deployment's AUTH_URL), not from a hostname baked in here.
      postLogoutRedirectUris = Nil,
      requireDpopNonce = false,
      mtlsCertificateHeader = None,
      mtlsCertificateEncoding = None,
      // Filled in by the caller from the stored key set: the baseline itself cannot know
      // which keys exist.
      signingKeyId = None,
      clientAssertionMaxLifetimeSeconds = ChallengeSettingsRecord.DefaultClientAssertionMaxLifetimeSeconds,
      securityProfile = ChallengeSettingsRecord.DefaultSecurityProfile,
      logoLight = None,
      logoDark = None,
      auditSettings = AuditSettings.default,
    )

  /** Default theme seeded from the shared CSS resource. */
  private val defaultThemeId = "default"

  /** Default locales seeded for the console. A locale's name is written in that language (`Русский`, not
    * `Russian`): the login forms' language selector shows it as it is, so a visitor can find their own. */
  private[versola] val defaultLocales: Vector[LocaleRecord] = Vector(
    LocaleRecord("en", "English", isDefault = true, active = true),
    LocaleRecord("ru", "Русский", isDefault = false, active = true),
  )

  /** Default forms loaded from classpath resources, with their backend properties. */
  private val defaultForms: Vector[(String, Vector[BackendProperty])] = Vector(
    "credential" -> Vector(
      StringArrayProperty("primaryCredentials", Vector("email", "phone", "login")),
      BooleanProperty("inlinePassword"),
      BooleanProperty("passkey"),
    ),
    "otp" -> Vector(
      NumberProperty("length", 6, Some(4), Some(6)),
      NumberProperty("resendAfter", 60, None, None),
    ),
    "password" -> Vector.empty,
    "set-password" -> Vector.empty,
    "access-denied" -> Vector.empty,
    "conversation-expired" -> Vector.empty,
    "service-unavailable" -> Vector.empty,
    "passkey-enroll" -> Vector.empty,
    "confirm-logout" -> Vector.empty,
    "signed-out" -> Vector.empty,
    "consent" -> Vector.empty,
    "auth-settings" -> Vector.empty,
  )

  /** Hard-coded resourceId for the edge-facing resource that proxies central's admin API. */
  private val centralResourceId = ResourceId("central")

  /** Admin API surface exposed to the console through the edge proxy. Each
    * (method, path) is registered as a resource endpoint; the edge validates the
    * caller's session token and performs the real per-user authorization
    * (deny-by-default, against synced role/permission mappings), then forwards the
    * request to central using HTTP Basic auth with the shared central-admin client
    * secret. The user's access token is never forwarded; central only verifies the
    * shared secret (see authorizeBasic).
    */
  private val centralEndpointCatalog: List[(String, String)] = List(
    "GET" -> "/configuration/auth-request-presets",
    "POST" -> "/configuration/auth-request-presets",
    "GET" -> "/configuration/challenges/challenge-settings",
    "PUT" -> "/configuration/challenges/challenge-settings",
    "GET" -> "/configuration/system-settings",
    "PUT" -> "/configuration/system-settings",
    "GET" -> "/configuration/delivery-settings",
    "PUT" -> "/configuration/delivery-settings",
    "DELETE" -> "/configuration/delivery-settings",
    "GET" -> "/configuration/challenges/otp-templates",
    "PUT" -> "/configuration/challenges/otp-templates",
    "DELETE" -> "/configuration/challenges/otp-templates",
    "GET" -> "/configuration/authorization-detail-types",
    "POST" -> "/configuration/authorization-detail-types",
    "PUT" -> "/configuration/authorization-detail-types",
    "DELETE" -> "/configuration/authorization-detail-types",
    "GET" -> "/configuration/clients",
    "POST" -> "/configuration/clients/web",
    "PUT" -> "/configuration/clients/web",
    "POST" -> "/configuration/clients/native",
    "PUT" -> "/configuration/clients/native",
    "POST" -> "/configuration/clients/service",
    "PUT" -> "/configuration/clients/service",
    "DELETE" -> "/configuration/clients",
    "POST" -> "/configuration/clients/rotate-secret",
    "DELETE" -> "/configuration/clients/previous-secret",
    "POST" -> "/configuration/clients/edge-certificate/renew",
    "GET" -> "/configuration/edges",
    "POST" -> "/configuration/edges",
    "DELETE" -> "/configuration/edges",
    "POST" -> "/configuration/edges/rotate-key",
    "DELETE" -> "/configuration/edges/old-key",
    "GET" -> "/configuration/edges/policies",
    "PATCH" -> "/configuration/edges/policies",
    "GET" -> "/configuration/edges/rate-limits/recommended",
    "PUT" -> "/configuration/edges/dpop",
    "POST" -> "/configuration/edges/enrollment-tokens",
    "GET" -> "/configuration/edge-groups",
    "POST" -> "/configuration/edge-groups",
    "PUT" -> "/configuration/edges/region",
    "GET" -> "/configuration/edges/client-certificate-relay",
    "PUT" -> "/configuration/edges/client-certificate-relay",
    "PUT" -> "/configuration/edges/certificates-not-before",
    "PUT" -> "/configuration/tenants/client-certificate-relay",
    "GET" -> "/configuration/topology",
    "GET" -> "/configuration/cells/rebalances",
    "POST" -> "/configuration/regions",
    "DELETE" -> "/configuration/regions",
    "POST" -> "/configuration/cells",
    "PUT" -> "/configuration/cells",
    "DELETE" -> "/configuration/cells",
    "POST" -> "/configuration/cells/handoff-key/rotate",
    "POST" -> "/configuration/cells/rebalance",
    "DELETE" -> "/configuration/cells/rebalances",
    "DELETE" -> "/configuration/cells/retirements",
    "POST" -> "/configuration/cells/retired/release",
    "GET" -> "/configuration/partners",
    "POST" -> "/configuration/partners",
    "PUT" -> "/configuration/partners",
    "POST" -> "/configuration/partners/suspend",
    "POST" -> "/configuration/partners/resume",
    "PUT" -> "/configuration/partners/limits",
    "GET" -> "/configuration/partners/approvals",
    "POST" -> "/configuration/partners/approvals/approve",
    "POST" -> "/configuration/partners/approvals/reject",
    "GET" -> "/configuration/forms",
    "GET" -> "/configuration/forms/previews",
    "PUT" -> "/configuration/forms",
    "PUT" -> "/configuration/forms/active",
    "GET" -> "/configuration/jwks",
    "GET" -> "/configuration/jwks/keys",
    "POST" -> "/configuration/jwks",
    "POST" -> "/configuration/jwks/generate",
    "PUT" -> "/configuration/jwks",
    "DELETE" -> "/configuration/jwks",
    "GET" -> "/configuration/server-metadata",
    "POST" -> "/configuration/server-metadata",
    "GET" -> "/configuration/locales",
    "PUT" -> "/configuration/locales",
    "PUT" -> "/configuration/locales/default",
    "GET" -> "/configuration/permissions",
    "POST" -> "/configuration/permissions",
    "PUT" -> "/configuration/permissions",
    "DELETE" -> "/configuration/permissions",
    "GET" -> "/configuration/resources",
    "POST" -> "/configuration/resources",
    "PUT" -> "/configuration/resources",
    "DELETE" -> "/configuration/resources",
    "POST" -> "/configuration/resources/rotate-secret",
    "DELETE" -> "/configuration/resources/previous-secret",
    "GET" -> "/configuration/roles",
    "POST" -> "/configuration/roles",
    "PUT" -> "/configuration/roles",
    "DELETE" -> "/configuration/roles",
    "GET" -> "/configuration/scopes",
    "POST" -> "/configuration/scopes",
    "PUT" -> "/configuration/scopes",
    "DELETE" -> "/configuration/scopes",
    "GET" -> "/configuration/tenants",
    "POST" -> "/configuration/tenants",
    "PUT" -> "/configuration/tenants",
    "DELETE" -> "/configuration/tenants",
    "GET" -> "/configuration/themes",
    "GET" -> "/configuration/themes/presets",
    "POST" -> "/configuration/themes/css",
    "POST" -> "/configuration/themes",
    "PUT" -> "/configuration/themes",
    "DELETE" -> "/configuration/themes",
    "GET" -> "/users",
    "POST" -> "/users",
    "PATCH" -> "/users",
    "DELETE" -> "/users",
    "PATCH" -> "/users/claims",
    "GET" -> "/users/passkeys",
    "PATCH" -> "/users/passkeys",
    "DELETE" -> "/users/passkeys",
    "GET" -> "/users/roles",
    "PATCH" -> "/users/roles",
    "GET" -> "/users/sessions",
    "DELETE" -> "/users/sessions",
    "GET" -> "/users/user-agents",
    "DELETE" -> "/users/user-agents",
    "GET" -> "/users/refresh-tokens",
    "DELETE" -> "/users/refresh-tokens",
    "POST" -> "/users/limits/reset",
    "POST" -> "/users/password/reset",
    "GET" -> "/users/moves",
    "POST" -> "/users/move",
    "POST" -> "/users/moves/resolve",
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
    "GET" -> "/users/audit",
  )

  /** The routes that act in the scope of a tenant, the tenant of the token (the lists' `/antifraud/lists/...`; the
    * operator's twins under `/antifraud/global/...` act in none). */
  private val antifraudTenantRoutes: Set[(String, String)] =
    Set(
      "GET" -> "/antifraud/lists",
      "POST" -> "/antifraud/lists",
      "DELETE" -> "/antifraud/lists",
      "POST" -> "/antifraud/lists/preview",
      "GET" -> "/antifraud/lists/audit",
    )

  /** Who is calling, for the audit log (#469): the `sub`, the tenant, the client and the session of the token edge has verified, and
    * the address the call came from, as query parameters (`AuditHook`). A query parameter and not a body field: a `userId` in a body is the *target* user on the user
    * routes (edge overwrites a field of the same name, so the administrator would reset their own password), and a call without a
    * body or a JSON one (a `DELETE`, a rotation) has nothing to carry a field; a query parameter works on every method. Edge removes
    * a parameter of the same name that the caller sent. The session is empty, and so not sent, for a token that has none. Every
    * administrator's route has them, reads included: looking at a user and asking for the audit report are events. */
  private[versola] val actorInjects: Vector[InjectRule] = Vector(
    InjectRule(InjectTarget.query, AuditHook.ActorIdParam, "token.sub"),
    InjectRule(InjectTarget.query, AuditHook.ActorTenantParam, "token.tenant_id"),
    InjectRule(InjectTarget.query, AuditHook.ActorClientParam, "token.client_id"),
    InjectRule(InjectTarget.query, AuditHook.ActorSessionParam, "has(token.sid) ? token.sid : ''"),
    // The caller's address as this edge's own `client-ip` setting finds it; none (and so not sent) where it does not, or on an edge
    // that does not offer one to a rule yet.
    InjectRule(InjectTarget.query, AuditHook.ActorIpParam, "has(request.clientIp) ? request.clientIp : ''"),
  )

  /** What central's endpoints are told of the caller, from the token edge has verified (not from the caller: edge overwrites
    * what the caller sent under the same name):
    *  - the actor parameters ([[actorInjects]]) on every endpoint but the `/service` ones, which are the operator's tooling;
    *  - the antifraud endpoints besides, which auth needs to know the caller of, as it always has:
    *    - `userId` on every call that is not a `GET`: auth records it as who made the change. A read is told nobody, since
    *      nothing there records who read.
    *    - `callerTenantId`, the tenant of the token, on the tenant routes, reads included: it is the scope central asks auth to
    *      enforce. The operator routes carry none; their scope is the route's.
    *    As for the account endpoints ([[accountCallerInjects]]): a query parameter for a `GET`, a body field for the rest. */
  private[versola] def centralInjects(method: String, path: String): Vector[InjectRule] =
    if path.startsWith("/service/") then Vector.empty
    else if !path.startsWith("/antifraud/") then actorInjects
    else
      val target = if method == "GET" then InjectTarget.query else InjectTarget.body
      val user = Option.when(method != "GET")(InjectRule(target, "userId", "token.sub"))
      val tenant = Option.when(antifraudTenantRoutes.contains(method -> path))(InjectRule(target, "callerTenantId", "token.tenant_id"))
      (user ++ tenant).toVector ++ actorInjects

  /** The endpoints a deployment registered earlier with other inject rules than the ones the code needs now, with the rules
    * brought up to date and nothing else touched. Central's controllers read what edge injects (the antifraud ones `userId` and
    * `callerTenantId`, which they answer `400` without for ever, the audit hook the actor parameters), so an endpoint registered before
    * a rule was added needs it added at bootstrap. The antifraud endpoints' rules are replaced by the current ones, as they always
    * were; any other endpoint keeps the rules an operator added and has the code's own put in place of the ones of the same
    * target and name. Everything but the inject rules is an operator's to change and is left alone. */
  private[versola] def injectDrift(
      existing: Vector[ResourceEndpointRecord],
      wanted: List[ResourceEndpointRecord],
  ): Vector[ResourceEndpointRecord] =
    val byId = wanted.map(e => e.id -> e).toMap
    existing.flatMap: endpoint =>
      byId.get(endpoint.id).flatMap: current =>
        val inject =
          if current.path.startsWith("/antifraud/") then current.inject
          else
            endpoint.inject
              .filterNot(own => current.inject.exists(code => code.target == own.target && code.name == own.name)) ++ current.inject
        Option.when(inject.toSet != endpoint.inject.toSet)(endpoint.copy(inject = inject))

  private[versola] def centralEndpoints(envName: EnvName): List[(String, String)] =
    if envName.isProd then centralEndpointCatalog else centralEndpointCatalog ++ serviceEndpointCatalog

  /** RFC 8705 §6.5: auth receives the certificate in the header a TLS terminator forwards it in, and central refuses an
    * `mtlsAuth` registration until the tenant names one. Written only where the tenant has none, so an operator's choice
    * stands; a tenant without a settings row is left for `seedChallengeSettings`. */
  private[versola] def seedMtlsTermination(
      challengeSettingsRepo: ChallengeSettingsRepository,
      relays: ClientCertificateRelayRepository,
      tenantId: TenantId,
      seed: Option[CentralConfig.BootstrapConfig.CentralAdminMtlsSeed],
  ): Task[Unit] =
    ZIO.foreachDiscard(seed): seed =>
      val encodingNames = MtlsCertificateEncoding.values.mkString(", ")
      for
        encoding <- ZIO.fromOption(MtlsCertificateEncoding.values.find(_.toString == seed.certificateEncoding))
          .orElseFail(RuntimeException(
            s"bootstrap.central-admin-mtls.certificate-encoding '${seed.certificateEncoding}' is none of $encodingNames",
          ))
        stored <- challengeSettingsRepo.findByTenant(tenantId)
        // A tenant takes its clients' certificates from its own terminator or from the edges that serve it, never both
        // (`ClientCertificateRelayService.setTenant`), and the operator's later choice stands here too.
        relayed <- relays.acceptsTenant(tenantId)
        _ <- stored match
          case Some(settings) if settings.mtlsCertificateHeader.isEmpty && relayed =>
            ZIO.logWarning(
              s"bootstrap.central-admin-mtls names a certificate header, but tenant '$tenantId' accepts client certificates " +
                "relayed by its edges: the header is not written",
            )
          case Some(settings) if settings.mtlsCertificateHeader.isEmpty =>
            challengeSettingsRepo.upsert(
              settings.copy(
                mtlsCertificateHeader = Some(seed.certificateHeader),
                mtlsCertificateEncoding = Some(encoding),
              ),
            )
          case _ => ZIO.unit
      yield ()

  /** What a campaign's provisioning writes, and only that: its tenant, clients, resources, roles,
    * permissions, presets and challenge settings, plus the syncs. The tenant because a campaign's
    * security profile is fixed when its tenant is created, so `loadgen provision` creates one;
    * `tenants:manage` also admits deleting a tenant, which provisioning never does, but the
    * permission model has no narrower grant. Deliberately without
    * `users:read` and `users:manage` -- `loadgen provision` creates no users, and the resource
    * secret this client replaces could read every one of them.
    */
  /** `default` is a visual theme: the built-in `versola` base, no overrides, no CSS of its own. The foundation stylesheet
    * every token theme is composed on is not stored in it (it is a resource of `util`, see `ThemeCss.baseStylesheet`).
    * A stylesheet `default` row is what earlier versions seeded from `common.css` at every start, so it is converted
    * and nothing is lost; a token row is the administrator's and is left alone.
    */
  private[versola] def seedDefaultTheme(themeRepo: ThemeRepository): Task[Unit] =
    val tokens = Some(ThemeTokens(base = ThemePresets.DefaultId, overrides = None, variables = None))
    for
      _ <- ZIO.logInfo("Seeding default theme...")
      themes <- themeRepo.getAll
      _ <- themes.find(_.id == defaultThemeId) match
        case None => themeRepo.create(ThemeRecord(defaultThemeId, "", None, tokens))
        case Some(theme) if theme.tokens.isEmpty =>
          ZIO.logInfo("Converting the default theme from a stylesheet to a visual theme (base versola)") *>
            themeRepo.update(ThemeRecord(defaultThemeId, "", theme.tenantId, tokens))
        case Some(_) => ZIO.unit
    yield ()

  private[versola] val utilityClientPermissions: Set[Permission] = Set(
    Permission("oauth:read"),
    Permission("oauth:manage"),
    Permission("oauth:secrets"),
    Permission("access:read"),
    Permission("access:manage"),
    Permission("resources:read"),
    Permission("resources:manage"),
    Permission("security:read"),
    Permission("security:manage"),
    Permission("tenants:read"),
    Permission("tenants:manage"),
    Permission("service:operate"),
    // `loadgen provision` writes roles with permissions of the campaign that the client itself does not hold
    RoleGrantGuard.EscalatePermission,
  )

  private def readResource(path: String): Task[String] =
    ZIO.blocking:
      ZIO.attemptBlocking:
        val source = Source.fromResource(path)
        try source.mkString
        finally source.close()

  val live: ZLayer[
    TenantRepository & PermissionRepository & OAuthScopeRepository & RoleRepository & OtpChallengeRepository & ChallengeSettingsRepository & SystemSettingsRepository & ThemeRepository & LocaleRepository & FormRepository & OAuthClientRepository & OAuthClientService & ClientCertificateService & ChallengeSettingsService & AuthorizationPresetRepository & EdgeRepository & ResourceRepository & JwksRepository & ServerMetadataRepository & UserRepository & CentralConfig & SecurityService & SecureRandom & EnvName & AuditEvents & ClientCertificateRelayRepository,
    Throwable,
    BootstrapService,
  ] =
    ZLayer.fromFunction(Collaborators(_, _, _, _)) >+>
      ZLayer.fromFunction(Impl(_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _)) >++>
      ZLayer(ZIO.serviceWithZIO[BootstrapService](_.bootstrap)) >++>
      ZLayer(refreshCachesAfterBootstrap)

  /** The two services that register a client, and the audit log the first run is recorded in, as one dependency:
    * `ZLayer.fromFunction` takes at most 22, which [[Impl]] would otherwise exceed. */
  private final case class Collaborators(
      clients: OAuthClientService,
      certificates: ClientCertificateService,
      audit: AuditEvents,
      relays: ClientCertificateRelayRepository,
  )

  /** Reloads the two caches built before bootstrap -- it registers central-admin through
    * OAuthClientService, which reads challenge settings -- so they loaded before the seed, and
    * the seed's change notifications fired before CacheSyncService listens. Run after
    * bootstrap, before central reports ready; otherwise edge and auth sync without
    * central-admin until the next scheduled refresh (404 on /login/central-admin). */
  def refreshCachesAfterBootstrap: ZIO[OAuthClientService & ChallengeSettingsService, Throwable, Unit] =
    ZIO.serviceWithZIO[OAuthClientService](_.refreshNow) *>
      ZIO.serviceWithZIO[ChallengeSettingsService](_.refreshNow)

  private final class Impl(
      tenantRepo: TenantRepository,
      permissionRepo: PermissionRepository,
      scopeRepo: OAuthScopeRepository,
      roleRepo: RoleRepository,
      otpTemplateRepo: OtpChallengeRepository,
      challengeSettingsRepo: ChallengeSettingsRepository,
      systemSettingsRepo: SystemSettingsRepository,
      themeRepo: ThemeRepository,
      localeRepo: LocaleRepository,
      formRepo: FormRepository,
      clientRepo: OAuthClientRepository,
      clientServices: Collaborators,
      presetRepo: AuthorizationPresetRepository,
      edgeRepo: EdgeRepository,
      resourceRepo: ResourceRepository,
      jwksRepo: JwksRepository,
      metadataRepo: ServerMetadataRepository,
      userRepo: UserRepository,
      config: CentralConfig,
      securityService: SecurityService,
      secureRandom: SecureRandom,
      envName: EnvName,
  ) extends BootstrapService:

    private def clientService: OAuthClientService = clientServices.clients
    private def certificateService: ClientCertificateService = clientServices.certificates

    /** The first run of a deployment, in the audit log (`system.bootstrap`): what bootstrap created that nobody asked for through
      * the API. Recorded when bootstrap created something, so a restart that changes nothing adds nothing. */
    private def recordCreated(step: String, id: String): UIO[Unit] =
      clientServices.audit.recordBestEffort(
        AuditDraft(
          kind = CentralAudit.SystemBootstrap,
          outcome = AuditOutcome.success,
          reason = None,
          actor = Some((ActorType.system, None)),
          userId = None,
          target = Some((step, id)),
          details = new AuditDetails:
            override def toJson: Json.Obj = Json.Obj("step" -> Json.Str(step)),
        ),
      )

    def bootstrap: Task[Unit] =
      ZIO.foreach(config.bootstrap) { config =>
        val tenantId = CentralConfig.defaultTenantId
        for
          tenants <- tenantRepo.getAll
          _ <- ZIO.unless(tenants.exists(_.id == tenantId)):
            tenantRepo.createTenant(tenantId, "Default", None) *> recordCreated("tenant", tenantId)
          _ <- seedPermissions(tenantId)
          _ <- seedScopes(tenantId)
          _ <- seedRoles(tenantId)
          _ <- seedRegistrationRole(tenantId)
          _ <- seedOtpTemplates(tenantId)
          _ <- seedPasswordTemplate(tenantId)
          _ <- seedJwks(config)
          _ <- seedChallengeSettings(tenantId, config.passkey)
          // After the settings row exists, and before the clients: registering central-admin reads the header.
          _ <- seedMtlsTermination(
            challengeSettingsRepo = challengeSettingsRepo,
            relays = clientServices.relays,
            tenantId = tenantId,
            seed = config.centralAdminMtls,
          )
          _ <- seedSystemSettings()
          _ <- seedTheme()
          _ <- seedLocales()
          _ <- seedForms()
          _ <- seedAdminUser(config)
          _ <- seedClient(config)
          _ <- seedUtilityClient(config)
          _ <- seedPresets(config)
          _ <- seedEdges(config)
          _ <- linkTenantEdge(tenantId, config)
          _ <- seedCentralResource(config)
          _ <- seedAuthResource(tenantId, config)
          _ <- seedMetadata(config)
        yield ()
      }.unit

    private def seedPermissions(tenantId: TenantId): Task[Unit] =
      ZIO.foreachDiscard(permissionCatalog): (perm, desc, endpoints) =>
        permissionRepo.upsertPermission(tenantId, perm, desc, endpoints)

    private def seedScopes(tenantId: TenantId): Task[Unit] =
      ZIO.foreachDiscard(scopeCatalog): scope =>
        scopeRepo.findScope(tenantId, scope.token).flatMap:
          case Some(_) => ZIO.unit
          case None => scopeRepo.createScope(tenantId, scope.token, scope.description, scope.claims)

    private def seedRoles(tenantId: TenantId): Task[Unit] =
      ZIO.foreachDiscard(roleCatalog): (roleId, desc, perms) =>
        roleRepo.upsertRole(tenantId, roleId, desc, perms)

    /** The role granted to self-registered users. Seeded with self-service access to their
      * own account and never overwritten, so permissions an administrator grants (or
      * revokes) later survive a restart.
      */
    private def seedRegistrationRole(tenantId: TenantId): Task[Unit] =
      roleRepo.findRole(tenantId, ChallengeSettingsRecord.DefaultRoleId).flatMap:
        case Some(_) => ZIO.unit
        case None =>
          val (id, description, permissions) = BootstrapService.registrationRole
          roleRepo.upsertRole(tenantId, id, description, permissions)

    private def seedOtpTemplates(tenantId: TenantId): Task[Unit] =
      ZIO.foreachDiscard(
        List(
          (defaultOtpTemplateId, defaultOtpTemplate, OtpTemplateChannel.sms),
          (partnerOtpTemplateId, partnerOtpTemplate, OtpTemplateChannel.sms),
          (defaultEmailOtpTemplateId, defaultEmailOtpTemplate, OtpTemplateChannel.email),
        ),
      ): (id, localizations, channel) =>
        otpTemplateRepo.find(id, tenantId, OtpTemplatePurpose.otp, channel).flatMap:
          case Some(_) => ZIO.unit
          case None =>
            otpTemplateRepo.upsertTemplate(OtpTemplateRecord(id, tenantId, localizations, purpose = OtpTemplatePurpose.otp, channel = channel))

    private def seedPasswordTemplate(tenantId: TenantId): Task[Unit] =
      ZIO.foreachDiscard(
        List(
          (defaultPasswordSmsTemplate, OtpTemplateChannel.sms),
          (defaultPasswordTemplate, OtpTemplateChannel.email),
        ),
      ): (localizations, channel) =>
        otpTemplateRepo.find(passwordTemplateId, tenantId, OtpTemplatePurpose.password, channel).flatMap:
          case Some(_) => ZIO.unit
          case None =>
            otpTemplateRepo.upsertTemplate(
              OtpTemplateRecord(passwordTemplateId, tenantId, localizations, purpose = OtpTemplatePurpose.password, channel = channel),
            )

    private def seedChallengeSettings(
        tenantId: TenantId,
        passkeyConfig: CentralConfig.PasskeyConfig,
    ): Task[Unit] =
      challengeSettingsRepo.findByTenant(tenantId).flatMap:
        case Some(_) => ZIO.unit
        case None =>
          for
            keys <- jwksRepo.getAll
            signingKeyId = JwksRecord.preferredSigningKey(keys).map(_.kid)
            _ <- challengeSettingsRepo.upsert(
              defaultChallengeSettings(tenantId, passkeyConfig).copy(
                signingKeyId = signingKeyId,
              ),
            )
          yield ()

    private def seedSystemSettings(): Task[Unit] =
      systemSettingsRepo.getAll.unit.catchAll: _ =>
        systemSettingsRepo.upsert(SystemSettingsRecord.default)

    private def seedTheme(): Task[Unit] = seedDefaultTheme(themeRepo)

    private def seedLocales(): Task[Unit] =
      for
        _ <- ZIO.logInfo("Seeding default locales...")
        existing <- localeRepo.getAll.map(_.map(_.code).toSet)
        missing = defaultLocales.filterNot(locale => existing.contains(locale.code))
        _ <- ZIO.unless(missing.isEmpty):
          localeRepo.update(add = missing, delete = Vector.empty)
      yield ()

    private def seedForms(): Task[Unit] =
      for
        _ <- ZIO.logInfo("Seeding default forms from resources...")
        all <- formRepo.getAll
        active = all.filter(_.active).map(form => form.id -> form).toMap
        _ <- ZIO.foreachDiscard(defaultForms): (formId, properties) =>
          val current = active.get(FormId(formId))
          (for
            jsSource <- readResource(s"forms/$formId.tsx")
            jsCompiled <- readResource(s"forms/$formId.js")
            style <- readResource(s"forms/$formId.css")
            i18nJson <- readResource(s"forms/$formId.i18n.json")
            localizations <- ZIO.fromEither(i18nJson.fromJson[Map[String, Map[String, String]]])
              .mapError(message => new RuntimeException(s"Invalid i18n for form $formId: $message"))
            unchanged = current.exists(form =>
              form.style == style && form.jsSource.contains(jsSource) && form.localizations == localizations && form.properties == properties,
            )
            _ <- ZIO.unless(unchanged):
              formRepo.upsertForm(FormId(formId), style, Some(jsSource), Some(jsCompiled), localizations, properties, activate = true)
          yield ()).catchAll(error => ZIO.logError(s"Failed to seed form $formId: ${error.getMessage}"))
      yield ()

    private def seedAdminUser(config: CentralConfig.BootstrapConfig): Task[Unit] =
      val adminUserId = UserId(config.adminUserId)
      val key = DirectoryKey.derive(this.config.directorySecret)
      val phone = BootstrapService.adminPhone(envName)
      val login = Login(config.login)
      userRepo.find(adminUserId).flatMap:
        case Some(_) => ZIO.logInfo(s"Admin user '${config.login}' already exists in the directory, skipping")
        case None =>
          secureRandom.nextUUIDv7.flatMap: version =>
            userRepo.create(
              // The cell the configured `auth` names itself, when it names one: the administrator is created in that `auth`, and the other cells of
              // an installation that registers more can then learn where to hand a sign-in to. With none the user is of no cell, as before.
              user = UserDirectoryRecord(adminUserId, cellId = this.config.auth.cellId),
              identifiers = phone.map(key.phone).toList :+ key.login(login),
              event = OutboxEvent.UpsertUser(userId = adminUserId, version = version, email = None, phone = phone, login = Some(login)),
              eventId = version,
            )
          .foldZIO(
            {
              case _: UserConflict => ZIO.logInfo(s"Admin user '${config.login}' already exists in user index (conflict), skipping")
              case t: Throwable => ZIO.fail(t)
            },
            _ =>
              ZIO.logInfo(s"Seeded admin user '${config.login}' with id $adminUserId in user index") *>
                recordCreated("admin-user", adminUserId.toString),
          )

    private def seedClient(config: CentralConfig.BootstrapConfig): Task[Unit] =
      ZIO.fromEither(BootstrapService.centralAdminCredential(config.centralAdminMtls)).mapError(RuntimeException(_))
        .flatMap(seedClient(config, _))

    private def seedClient(config: CentralConfig.BootstrapConfig, credential: CentralAdminCredential): Task[Unit] =
      val redirectUris = config.redirectUris.map(RedirectUri(_)).toSet
      val authFlow = BootstrapService.adminAuthFlow(envName)
      val request = CreateClientRequest(
        tenantId = CentralConfig.defaultTenantId,
        id = CentralConfig.centralClientId,
        clientName = localized("Central Admin", "Central Admin"),
        redirectUris = redirectUris,
        allowedScopes = clientScopes,
        permissions = Set.empty,
        accessTokenTtl = 3600,
        refreshTokenTtl = None,
        theme = "default",
        authFlow = Some(authFlow),
        otpTemplateId = "default",
        frontChannelLogoutUri = config.frontChannelLogoutUri,
        frontChannelLogoutSessionRequired = true,
        backChannelLogoutUri = None,
        logoUri = None,
        policyUri = None,
        tosUri = None,
        consentFlow = None,
        dpopBoundAccessTokens = false,
        dpopSigningAlgs = Set.empty,
        dpopMinRsaKeySize = None,
        authMethod = credential.authMethod,
        mtlsAuth = credential.mtlsAuth,
        certificateBoundAccessTokens = false,
        jwks = None,
        generateJwks = None,
        requireSignedRequestObject = false,
        requirePushedAuthorizationRequests = credential.requirePushedAuthorizationRequests,
        edgeSigningKey = None,
        edgeClientCertificate = credential.edgeClientCertificate,
        template = None,
        applicationType = None,
        issueEdgeClientCertificate = credential.issueEdgeClientCertificate,
        enrollEdgeClientCertificate = false,
        themeOverrides = None,
        estEnrollment = false,
        partnerId = None,
      )
      // A locked-out admin console is worse than a non-conformant one, so the fallback is seeded anyway.
      val warnNonConformant = warnOutsideProfile(
        CentralConfig.centralClientId,
        "bootstrap.central-admin-mtls to have edge authenticate as it with tls_client_auth instead",
      ).unless(credential.conformant)
      // Issued by central: `register` takes the profile enforcement as it is, which for the one
      // credential that issues (tls_client_auth) is the enforcement `conformant` asks for anyway.
      val register =
        if credential.issueEdgeClientCertificate then certificateService.register(request)
        else clientService.registerClient(request, enforceSecurityProfile = credential.conformant)
      warnNonConformant *> register.foldZIO(
        {
          case _: ClientAlreadyExists =>
            refuseAuthMethodMismatch(
              CentralConfig.centralClientId,
              credential.authMethod,
              "bootstrap.central-admin-mtls",
            ) *> clientService.updateClient(
              UpdateClientRequest(
                clientId = CentralConfig.centralClientId,
                clientName = None,
                redirectUris = PatchClientRedirectUris(Set.empty, Set.empty),
                scope = PatchClientScope(Set.empty, Set.empty),
                permissions = PatchPermissions(Set.empty, Set.empty),
                accessTokenTtl = None,
                refreshTokenTtl = None,
                theme = None,
                authFlow = Some(Patch.Modified(authFlow)),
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
                // Reasserted on every boot, like the auth flow: a deployment whose certificate
                // was replaced has edge present the new one. The method itself is not -- it is
                // fixed at creation, and `refuseAuthMethodMismatch` has already refused a boot
                // that calls for another.
                // A certificate central issues is not reasserted: its renewal replaces it, and
                // what the client is recognised by is the subject that issuance chose.
                mtlsAuth =
                  if credential.issueEdgeClientCertificate then None
                  else Some(credential.mtlsAuth.fold(Patch.Deleted)(Patch.Modified(_))),
                certificateBoundAccessTokens = None,
                jwks = None,
                requireSignedRequestObject = None,
                requirePushedAuthorizationRequests = Some(credential.requirePushedAuthorizationRequests),
                edgeSigningKey = None,
                edgeClientCertificate =
                  if credential.issueEdgeClientCertificate then None
                  else Some(credential.edgeClientCertificate.fold(Patch.Deleted)(Patch.Modified(_))),
                applicationType = None,
                themeOverrides = None,
              ),
              enforceSecurityProfile = credential.conformant,
            ).mapError(registrationConfigurationError)
          case e: InvalidRegistrationConfiguration => ZIO.fail(registrationConfigurationError(e))
          case e: Throwable => ZIO.fail(e)
        },
        _ => ZIO.unit,
      )

    /** Seeds the `client_credentials` utility client tooling such as `loadgen provision`
      * authenticates as. Its secret is configured rather than generated, since central returns a
      * generated one once and a caller has to be configured separately; its permissions are the
      * campaign's writes and nothing else, which is what makes it a narrower credential than the
      * resource secret it replaces. Seeded in every environment, production included, since an
      * admin API with no obtainable credential is the failure this client exists to avoid.
      */
    private def seedUtilityClient(config: CentralConfig.BootstrapConfig): Task[Unit] =
      ZIO.foreachDiscard(config.utilityClient): seed =>
        ZIO.fromEither(BootstrapService.utilityClientCredential(seed)).mapError(RuntimeException(_))
          .flatMap(seedUtilityClient(seed, _))

    private def seedUtilityClient(
        seed: CentralConfig.BootstrapConfig.UtilityClientSeed,
        credential: UtilityClientCredential,
    ): Task[Unit] =
      val request = CreateClientRequest(
        tenantId = CentralConfig.defaultTenantId,
        id = seed.clientId,
        clientName = localized("Utilities", "Утилиты"),
        redirectUris = Set.empty,
        allowedScopes = Set.empty,
        permissions = utilityClientPermissions,
        accessTokenTtl = 3600,
        refreshTokenTtl = None,
        theme = "default",
        authFlow = None,
        otpTemplateId = "default",
        frontChannelLogoutUri = None,
        frontChannelLogoutSessionRequired = false,
        backChannelLogoutUri = None,
        logoUri = None,
        policyUri = None,
        tosUri = None,
        consentFlow = None,
        dpopBoundAccessTokens = credential.conformant,
        dpopSigningAlgs = Set.empty,
        dpopMinRsaKeySize = None,
        authMethod = credential.authMethod,
        mtlsAuth = None,
        certificateBoundAccessTokens = false,
        jwks = credential.jwks,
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
      // Outside the profile, but still seeded for a deployment that configured no key for it.
      val warnNonConformant = warnOutsideProfile(
        seed.clientId,
        "bootstrap.utility-client.public-key-jwk to have it authenticate with private_key_jwt instead",
      ).unless(credential.conformant)
      warnNonConformant *> clientService.registerClient(
        request,
        presetSecret = credential.secret,
        enforceSecurityProfile = credential.conformant,
      ).foldZIO(
        {
          // Already seeded by an earlier boot: a secret stays whatever central holds, since
          // rotating it here would break a loadgen configured with the previous value, but the
          // permission set is reasserted so a catalog change reaches an existing deployment --
          // and so is a configured key, so that a rotated one reaches central.
          case _: ClientAlreadyExists =>
            refuseAuthMethodMismatch(seed.clientId, credential.authMethod, "bootstrap.utility-client") *> clientService.updateClient(
              UpdateClientRequest(
                clientId = seed.clientId,
                clientName = None,
                redirectUris = PatchClientRedirectUris(Set.empty, Set.empty),
                scope = PatchClientScope(Set.empty, Set.empty),
                permissions = PatchPermissions(add = utilityClientPermissions, remove = Set.empty),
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
                dpopBoundAccessTokens = Option.when(credential.conformant)(true),
                dpopSigningAlgs = None,
                dpopMinRsaKeySize = None,
                authMethod = None,
                mtlsAuth = None,
                certificateBoundAccessTokens = None,
                jwks = credential.jwks.map(Patch.Modified(_)),
                requireSignedRequestObject = None,
                requirePushedAuthorizationRequests = None,
                edgeSigningKey = None,
                edgeClientCertificate = None,
                applicationType = None,
                themeOverrides = None,
              ),
              enforceSecurityProfile = credential.conformant,
            ).mapError(registrationConfigurationError)
          case e: InvalidRegistrationConfiguration => ZIO.fail(registrationConfigurationError(e))
          case e: Throwable => ZIO.fail(e)
        },
        _ => ZIO.unit,
      )

    private def warnOutsideProfile(clientId: ClientId, remedy: String): UIO[Unit] =
      ZIO.logWarning(
        s"'$clientId' is seeded with client_secret, which the FAPI 2.0 profile of tenant " +
          s"'${CentralConfig.defaultTenantId}' does not admit -- configure $remedy",
      )

    private def registrationConfigurationError(error: InvalidRegistrationConfiguration | Throwable): Throwable =
      error match
        case e: InvalidRegistrationConfiguration =>
          new RuntimeException(s"Invalid registration configuration for central client: ${e.reason}")
        case e: Throwable => e

    private def refuseAuthMethodMismatch(clientId: ClientId, wanted: AuthMethod, setting: String): Task[Unit] =
      clientRepo.find(clientId).flatMap: existing =>
        ZIO.foreachDiscard(BootstrapService.authMethodMismatch(existing, wanted, setting)): reason =>
          ZIO.fail(RuntimeException(reason))

    private def seedPresets(config: CentralConfig.BootstrapConfig): Task[Unit] =
      ZIO.foreachDiscard(config.presets.getOrElse(Nil)): seed =>
        for
          _ <- presetRepo.find(PresetId(seed.id)).flatMap:
            case Some(_) => ZIO.unit
            case None =>
              val preset = AuthorizationPreset(
                id = PresetId(seed.id),
                clientId = CentralConfig.centralClientId,
                description = seed.description,
                redirectUri = RedirectUri(seed.redirectUri),
                postLoginRedirectUri = RedirectUri(seed.postLoginRedirectUri),
                postLogoutRedirectUri = seed.postLogoutRedirectUri.map(RedirectUri(_)).orElse(Some(RedirectUri(seed.postLoginRedirectUri))),
                scope = clientScopes,
                responseType = ResponseType.Code,
                uiLocales = None,
                customParameters = Map.empty,
                cookieDomain = seed.cookieDomain,
                cookiePath = seed.cookiePath,
              )
              presetRepo.replace(CentralConfig.centralClientId, Seq(preset))
          _ <- ZIO.foreachDiscard(seed.postLogoutRedirectUri)(registerPostLogoutRedirectUri(CentralConfig.defaultTenantId, _))
        yield ()

    /** Ensures the given `postLogoutRedirectUri` is present in the tenant's
      * `ChallengeSettingsRecord.postLogoutRedirectUris` allow-list, so the auth server accepts it
      * during RP-initiated logout. Runs on every bootstrap (not just first-time preset creation)
      * so config changes converge even when the preset/settings already exist.
      */
    private def registerPostLogoutRedirectUri(tenantId: TenantId, uri: String): Task[Unit] =
      challengeSettingsRepo.findByTenant(tenantId).flatMap:
        case Some(settings) =>
          val merged = (settings.postLogoutRedirectUris :+ uri).distinct
          ZIO.when(merged != settings.postLogoutRedirectUris)(
            challengeSettingsRepo.upsert(settings.copy(postLogoutRedirectUris = merged)),
          ).unit
        case None => ZIO.unit

    private def seedEdges(config: CentralConfig.BootstrapConfig): Task[Unit] =
      ZIO.foreachDiscard(config.edges.getOrElse(Nil)): seed =>
        edgeRepo.find(seed.id).flatMap:
          case Some(_) => ZIO.unit
          case None => edgeRepo.createEdge(
              id = seed.id,
              publicKeyJwk = Some(seed.publicKeyJwk),
              requireDpopNonce = EdgeRecord.DefaultRequireDpopNonce,
              groupId = EdgeGroup.DefaultId,
              publicUrl = None,
            )

    /** Links the default tenant to the group the first seeded edge is in, so the central-admin
      * client (and its presets) are synced to them. Only applied when the
      * tenant has no group yet, to preserve manual assignments on re-runs.
      */
    private def linkTenantEdge(tenantId: TenantId, config: CentralConfig.BootstrapConfig): Task[Unit] =
      for
        seededEdge <- ZIO.foreach(config.edges.getOrElse(Nil).headOption)(seed => edgeRepo.find(seed.id)).map(_.flatten)
        tenants <- tenantRepo.getAll
        _ <- ZIO.foreachDiscard(tenants.find(_.id == tenantId)): tenant =>
          ZIO.foreachDiscard(BootstrapService.groupToLink(current = tenant.edgeGroupId, seededEdgeGroup = seededEdge.map(_.groupId))): group =>
            tenantRepo.updateTenant(id = tenant.id, description = tenant.description, edgeGroupId = Some(group))
      yield ()

    /** Seeds the edge-facing resource that proxies the admin API back to central.
      * Created for the default tenant (linked to the bootstrap edge) so it syncs
      * to the edge. Skipped if a resource with the same resourceId already exists.
      *
      * Its configured secret is encrypted at rest with the shared
      * `clientSecretsSecret` AES key before it is persisted. Edge authenticates
      * to central with this resource secret instead of forwarding the caller's
      * access token.
      */
    private def seedCentralResource(bootstrapConfig: CentralConfig.BootstrapConfig): Task[Unit] =
      ZIO.foreachDiscard(bootstrapConfig.centralUrl): url =>
        val tenantId = CentralConfig.defaultTenantId
        // The utility client has to be in the audience for auth to issue it a `resource://central`
        // token at all, which is what edge's proxy checks before forwarding.
        val utilityClientId = bootstrapConfig.utilityClient.map(_.clientId)
        val allEndpoints = centralEndpoints(envName).map: (method, path) =>
          ResourceEndpointRecord(
            id = endpointId(method, path),
            path = path,
            method = method,
            fetchUserInfo = false,
            allowExpression = None,
            inject = centralInjects(method, path),
            stepUpCondition = None,
            stepUpAcr = None,
            maxAge = None,
            rateLimit = None,
          )
        for
          resources <- resourceRepo.getAll
          _ <- resources.find(r => r.tenantId == tenantId && r.resourceId == centralResourceId) match
            case None =>
              for
                resourceSecret <- BootstrapService.resolveResourceSecret(bootstrapConfig.resourceSecret, secureRandom)
                encryptedSecret <- securityService.encryptAes256(resourceSecret, SecretKeySpec(this.config.clientSecretsSecret, "AES"))
                _ <- BootstrapService.resourceWritten(resourceRepo.createResource(
                  tenantId,
                  centralResourceId,
                  ResourceUri(url),
                  CentralConfig.centralClientId :: utilityClientId.toList,
                  allEndpoints.toVector,
                  Some(encryptedSecret),
                  None,
                  Nil,
                ))
              yield ()
            case Some(existing) =>
              val existingIds = existing.endpoints.map(_.id).toSet
              val missing = allEndpoints.filterNot(e => existingIds.contains(e.id))
              // Only ever the `/service/*` ids, and only once an environment that had them
              // becomes prod: every other registration, including any an operator added, stays.
              val stale = existingIds.intersect(serviceEndpointIds).diff(allEndpoints.map(_.id).toSet)
              val audience = PatchAudience(
                add = utilityClientId.toSet,
                // Dropped from the configuration: the client may still exist, but nothing should
                // be issuing it tokens for this resource.
                remove = existing.audience.filterNot(id => id == CentralConfig.centralClientId || utilityClientId.contains(id)).toSet,
              )
              val audienceUnchanged = audience.patch(existing.audience) == existing.audience
              val drifted = injectDrift(existing.endpoints, allEndpoints)
              if missing.isEmpty && stale.isEmpty && drifted.isEmpty && audienceUnchanged then
                ZIO.logInfo(s"Central resource '$centralResourceId' endpoints are up to date, skipping")
              else
                ZIO.logInfo(
                  s"Adding ${missing.size} missing and removing ${stale.size} stale endpoint(s), and updating the inject rules of ${drifted.size} endpoint(s), on central resource '$centralResourceId'",
                ) *>
                  BootstrapService.resourceWritten(
                    resourceRepo.updateResource(centralResourceId, None, audience, missing.toVector ++ drifted, stale),
                  )
        yield ()

    /** Seeds the internal resource that proxies Account Settings to auth's additional port.
      * Edge owns authorization and future step-up policy, replaces the caller headers below,
      * and authenticates to auth with the resource secret.
      */
    private def seedAuthResource(tenantId: TenantId, bootstrapConfig: CentralConfig.BootstrapConfig): Task[Unit] =
      val desiredEndpoints = accountEndpointRecords
      for
        encryptedSecret <- securityService.encryptAes256(
          bootstrapConfig.authResourceSecret,
          SecretKeySpec(this.config.clientSecretsSecret, "AES"),
        )
        resources <- resourceRepo.getAll
        _ <- resources.find(r => r.tenantId == tenantId && r.resourceId == authResourceId) match
          case None =>
            BootstrapService.resourceWritten(resourceRepo.createResource(
              tenantId,
              authResourceId,
              ResourceUri(bootstrapConfig.authAdditionalUrl.encode),
              List(CentralConfig.centralClientId),
              desiredEndpoints.toVector,
              Some(encryptedSecret),
              None,
              Nil,
            ))
          case Some(existing) =>
            val existingById = existing.endpoints.map(endpoint => endpoint.id -> endpoint).toMap
            val mergedEndpoints = mergeAccountEndpoints(desiredEndpoints, existingById)
            val staleEndpoints = existingById.keySet -- desiredEndpoints.map(_.id).toSet
            val desiredUrl = ResourceUri(bootstrapConfig.authAdditionalUrl.encode)
            val needsUpdate = existing.resource != desiredUrl || existing.endpoints != mergedEndpoints
            ZIO.when(existing.secret.isEmpty)(resourceRepo.initializeSecret(authResourceId, encryptedSecret).unit) *>
              ZIO.when(needsUpdate)(
                BootstrapService.resourceWritten(
                  resourceRepo.updateResource(authResourceId, Some(desiredUrl), PatchAudience.empty, mergedEndpoints.toVector, staleEndpoints),
                ),
              ).unit
      yield ()

    /** Keys configured in `bootstrap.jwks` are public halves an operator supplied, so they are
      * stored verify-only -- central was never given anything to sign with. Where no keys are
      * configured at all and none have been stored yet, central generates its own set instead,
      * which is the only way a fresh deployment gets a key it can rotate.
      */
    private def seedJwks(config: CentralConfig.BootstrapConfig): Task[Unit] =
      val configured: Vector[Json.Obj] = config.jwks match
        case Some(set) =>
          set.fields
            .collectFirst { case ("keys", Json.Arr(elements)) => elements }
            .getOrElse(zio.Chunk.empty)
            .collect { case obj: Json.Obj => obj }
            .toVector
        case None => Vector.empty

      val seedConfigured =
        ZIO.foreachDiscard(configured): jwk =>
          jwk.fields.collectFirst { case ("kid", Json.Str(kid)) => kid } match
            case Some(kid) =>
              jwksRepo.find(kid).flatMap:
                case Some(_) => ZIO.unit
                case None => jwksRepo.create(kid, jwk, privateKey = None)
            case None =>
              ZIO.logWarning("Skipping bootstrap JWK without a 'kid' field")

      for
        _ <- seedConfigured
        stored <- jwksRepo.getAll
        // Only for a deployment with no keys at all: generating alongside an operator's own
        // key set would publish keys they did not ask for, and silently give central a
        // signing key where they had deliberately kept the private halves elsewhere.
        _ <- ZIO.when(stored.isEmpty && configured.isEmpty):
          ZIO.logInfo("No JWKS configured or stored; generating a signing key per algorithm...") *>
            ZIO.foreachDiscard(JwksRecord.algorithmPreference): algorithm =>
              JwksKeyGeneration
                .generate(securityService, algorithm, SecretKeySpec(this.config.clientSecretsSecret, "AES"))
                .flatMap(key => jwksRepo.create(key.kid, key.jwk, Some(key.privateKey)))
      yield ()

    private def seedMetadata(config: CentralConfig.BootstrapConfig): Task[Unit] =
      ZIO.foreachDiscard(config.metadata): metadata =>
        ZIO.logInfo("Seeding server metadata from bootstrap config...") *>
          metadataRepo.upsert(metadata)
