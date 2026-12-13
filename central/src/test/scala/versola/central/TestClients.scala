package versola.central

import versola.central.configuration.clients.*
import versola.central.configuration.permissions.Permission
import versola.central.configuration.roles.RoleGrantGuard
import versola.central.configuration.scopes.ScopeToken
import versola.central.configuration.tenants.TenantId
import versola.util.RedirectUri
import zio.*

import java.time.Instant

/** A client record for a spec of what a client may do: only who it is, the tenant it belongs to and the permissions it holds are
  * meaningful. */
object TestClients:

  /** A client that holds `access:escalate`: not held to the ceiling of the role-grant guard, which is what a spec of a route that is not
    * about the guard wants of the caller it sends. */
  def escalating(id: String): OAuthClientRecord =
    holding(id, TenantId("tenant-a"), Set(RoleGrantGuard.EscalatePermission))

  def holding(id: String, tenantId: TenantId, permissions: Set[Permission]): OAuthClientRecord =
    OAuthClientRecord(
      id = ClientId(id),
      tenantId = tenantId,
      clientName = Map("en" -> id),
      redirectUris = Set(RedirectUri("https://app.example/cb")),
      scope = Set(ScopeToken("openid")),
      secret = None,
      previousSecret = None,
      accessTokenTtl = 5.minutes,
      refreshTokenTtl = 3600.seconds,
      permissions = permissions,
      theme = "default",
      authFlow = Some(AuthFlow.default),
      otpTemplateId = "default",
      frontChannelLogoutUri = None,
      frontChannelLogoutSessionRequired = false,
      backChannelLogoutUri = None,
      logoUri = None,
      policyUri = None,
      tosUri = None,
      consentFlow = Some(ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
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
      template = Some(ClientTemplate(ClientKind.web)),
      createdAt = Instant.parse("2026-01-01T00:00:00Z"),
      applicationType = ApplicationType.web,
      themeOverrides = None,
      partnerId = None,
      approval = ClientApproval.Approved,
    )
