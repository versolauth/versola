/**
 * The mocked backend behind the console: the Playwright specs route requests into it, and the public
 * demo (see ./install.ts) routes the page's own `fetch` into it. It talks to a transport through the
 * three small interfaces below, which Playwright's `Page`, `Route` and `Request` satisfy as they are,
 * so nothing in here depends on a browser-automation library.
 */
import themeVariableCatalog from '../utils/theme-variables.json' with { type: 'json' };
import type { ThemeVariableCatalog } from '../utils/theme-variables';
import { partnerLimitViolations } from '../utils/partners';

export interface MockRequest {
  url(): string;
  method(): string;
  postData(): string | null;
}

export interface MockRoute {
  request(): MockRequest;
  fulfill(response: { status?: number; contentType?: string; body?: string }): Promise<void>;
  /** Hands the request to the route registered before this one, and to the network after the last. */
  fallback(): Promise<void>;
}

export interface MockPage {
  route(url: string, handler: (route: MockRoute) => Promise<void>): Promise<void>;
}

type Request = MockRequest;
type Page = MockPage;

/**
 * The console addresses everything under the /central prefix (see
 * CONSOLE_PREFIX in central-api.ts) so that the EDGE_SESSION cookie can be
 * scoped to that path. In a real deployment nginx unwraps the prefix — mapping
 * /central/{x} to edge's /resources/central/{x} and /central/permissions/me
 * back to /permissions/me — before anything reaches a backend.
 *
 * These mocks stand in for the backend and so have to unwrap it themselves;
 * stripping the single leading /central segment covers all three shapes at
 * once, since what follows it is already the backend path in each case.
 */
function backendPath(pathname: string): string {
  // The lookahead requires the match to end at a "/" or the end of the
  // string, so this only strips the /central path segment itself — not a
  // same-prefixed segment like /central-admin/... — mirroring nginx's
  // location-prefix matching, which only ever matches on a path boundary.
  return pathname.replace(/^\/central(?=\/|$)/, '');
}

type CellDto = {
  id: string; regionId: string; internalUrl: string; mtlsUrl?: string | null; trustedCertificates: string[]; state: 'open' | 'closed' | 'draining'; weight: number;
  publicKeys?: Array<Record<string, unknown>>;
  /** What the topology adds to a cell: the users the directory places in it, the carried refresh tokens it reports (0 when absent; `null`: it did not answer), a blocked drain. */
  users?: number; usersMore?: boolean; tokens?: number | null; tokensUntil?: string;
  /** The carried browser sessions it reports (0 when absent; `null`: it did not answer), and a retirement in progress or failed. */
  sessions?: number | null; retirement?: { id: string; heir: string; state: 'running' | 'failed'; copied: number; total: number | null; failure: string | null; startedAt: string; updatedAt: string } | null; drainBlocked?: 'no_open_cell' | 'settings_differ' | 'cell_unavailable';
  /** With `settings_differ`: the names the draining cell differs in. */
  drainBlockedSettings?: string[];
  /** The names of the settings the cell differs in from another cell of its partition; it is not opened, and no user is moved to or from it, while there are any. */
  settingsDiffer?: string[];
  /** The key the cell signs a hand-over with, as the topology says it (never the key). */
  handoffKey?: { keyId: string; since: string; next?: string } | null;
  /** The cell does not say what it is configured with: it is not opened, and no user is moved to or from it. */
  silent?: boolean;
  /** The audit history of users that moved out of the cell, which only it holds: deleting it needs `discardAudit=true` (`409 cell_holds_audit` without). */
  auditHistory?: { users: number; more: boolean; keptUntil: string } | null;
  /** The users the directory places in the cell whose last move failed for a reason that repeating does not change: how many and the first few. */
  moveBlockers?: { users: number; first: Array<{ userId: string; error: string }> };
  /** The users that left the cell per minute lately; absent when the rate is unknown. */
  movedPerMinute?: number;
};
type CellRebalanceDto = {
  id: string; from: string; to?: string; count: number; moved: number; failed: number; remaining: number; state: 'running' | 'done' | 'stopped';
  startedAt: string; updatedAt: string;
};
type UserMoveDto = {
  userId: string; moveId?: string; from: string; to: string; phase: 'leaving' | 'exported' | 'arrived' | 'flipped' | 'kept' | 'abandoning' | 'done' | 'failed'; reason: 'admin' | 'drain';
  startedAt: string; updatedAt: string; attempts: number; error?: string;
};
type SecurityProfileDto = 'standard' | 'fapi2';
type TenantDto = { id: string; description: string; edgeGroupId?: string | null; securityProfile?: SecurityProfileDto; signingKeyId?: string | null };
type BackendAuthFactor = { type: string; required: boolean };
type BackendAuthFlow = { primary: { credentials: string[]; inlinePassword: boolean; factors: BackendAuthFactor[] }; passkey?: { factors: BackendAuthFactor[] } | null; otpType: 'sms' | 'email' };
type BackendConsentFlow = { allowPartial: boolean; rememberDuration: number | null };
type AuthMethodDto = 'client_secret' | 'private_key_jwt' | 'tls_client_auth' | 'self_signed_tls_client_auth' | 'none';
type ClientTemplateDto = { kind: string };
type ClientKindDto = 'web' | 'device' | 'service';
export type ClientDto = { kind?: ClientKindDto; id: string; clientName: Record<string, string>; redirectUris: string[]; scope: string[]; permissions: string[]; secretRotation: boolean; authMethod?: AuthMethodDto; refreshTokenTtl?: number; accessTokenTtl?: number; edgeId?: string; authFlow?: BackendAuthFlow | null; consentFlow?: BackendConsentFlow | null; theme?: string; otpTemplateId?: string; frontChannelLogoutUri?: string | null; frontChannelLogoutSessionRequired?: boolean; backChannelLogoutUri?: string | null; logoUri?: string | null; policyUri?: string | null; tosUri?: string | null; mtlsAuth?: Record<string, unknown> | null; certificateBoundAccessTokens?: boolean; requirePushedAuthorizationRequests?: boolean; dpopBoundAccessTokens?: boolean; template?: ClientTemplateDto | null; createdAt?: string; themeOverrides?: ThemeOverridesDto | null; partnerId?: string | null; approval?: 'pending' | 'approved' | 'rejected' };
type ScopeDto = { scope: string; description: Record<string, string>; claims: Array<{ claim: string; description: Record<string, string> }> };
type PermissionDto = { permission: string; description: Record<string, string>; endpointIds: ResourceEndpointId[] };
export type DeclaredRateLimitDto = { limits: Array<{ limit: number; windowSeconds: number }>; burst?: number; by?: 'subject' | 'client' | 'none'; mode?: 'off' | 'shadow' | 'enforce' };
type InjectTargetDto = 'header' | 'query' | 'body';
type InjectRuleDto = { target: InjectTargetDto; name: string; expression: string };
type ResourceEndpointId = string | number;
type ResourceEndpointDto = {
  id: ResourceEndpointId; method: string; path: string; fetchUserInfo: boolean; allow?: string | null; inject: InjectRuleDto[];
  stepUpCondition?: string | null; stepUpAcr?: string | null; maxAge?: number | null; rateLimit?: DeclaredRateLimitDto;
};
export type AudienceRateLimitDto = { clientId: string; rateLimit: DeclaredRateLimitDto };
export type ResourceDto = { resourceId: string; resource: string; audience?: string[]; endpoints: ResourceEndpointDto[]; internal?: boolean; secretRotation?: boolean; audienceRateLimits?: AudienceRateLimitDto[]; partnerId?: string | null };
export type RoleDto = { id: string; description: Record<string, string>; permissions: string[]; active: boolean };
type AuthorizationDetailTypeDto = { type: string; description: Record<string, string>; schema: Record<string, unknown> };
/** What `GET /configuration/edges/rate-limits/recommended` serves (`RateLimitPolicies.recommended`). */
const RECOMMENDED_RATE_LIMITS = {
  policies: [
    { name: 'per-client', by: ['client'], scope: 'edge-wide', limits: [{ limit: 120000, windowSeconds: 60 }], burst: 5000, cost: 1, mode: 'shadow' },
    { name: 'per-user', by: ['subject'], scope: 'edge-wide', limits: [{ limit: 300, windowSeconds: 60 }, { limit: 5000, windowSeconds: 3600 }], burst: 60, cost: 1, mode: 'shadow' },
    { name: 'per-user-endpoint', by: ['subject'], scope: 'endpoint', limits: [{ limit: 120, windowSeconds: 60 }], burst: 30, cost: 1, mode: 'shadow' },
    { name: 'per-address', by: ['ip'], scope: 'edge-wide', limits: [{ limit: 600, windowSeconds: 60 }], burst: 100, cost: 1, mode: 'shadow' },
    { name: 'per-certificate', by: ['certificate'], scope: 'edge-wide', limits: [{ limit: 60000, windowSeconds: 60 }], burst: 2000, cost: 1, mode: 'shadow' },
  ],
};

export type EdgeDto = {
  id: string; hasOldKey?: boolean; requireDpopNonce?: boolean; overloadPolicy?: Record<string, unknown>; accessLogPolicy?: Record<string, unknown>;
  rateLimitPolicies?: Record<string, unknown>; policyRevisions?: Record<string, number>; tenants?: string[]; clients?: EdgeClientLinkDto[];
  // #549: the edge group and, for a partner edge, its partner and certificate. An edge seeded without a group is a first-party one of group `default`.
  regionId?: string | null;
  groupId?: string; groupKind?: 'first_party' | 'partner'; partnerId?: string | null; partnerDisplayName?: string | null; partnerTenantId?: string | null; publicUrl?: string; certificateNotAfter?: string; lastRenewedAt?: string;
};

// ── Partners (#549): the DTOs the P0 backend implements ─────────────────────────────────────
export type PartnerStatusDto = 'onboarding' | 'active' | 'suspended';
export type PartnerLimitsDto = {
  scopes: string[];
  redirectDomains: string[];
  maxClients: number; maxEdges: number;
  accessTokenTtlMax: number; refreshTokenTtlMax: number;
  clientAuthMethods: Array<'tls_client_auth' | 'private_key_jwt'>;
};
export type PartnerDto = {
  id: string; version: number; tenantId: string; displayName: string; logoUri?: string | null;
  contact: { email: string; phone?: string | null };
  status: PartnerStatusDto; limits: PartnerLimitsDto; groupId: string; consoleClientId: string;
  reviewAt?: string | null; createdAt: string;
};
export type PartnerApprovalDto = {
  id: string; partnerId: string; kind: 'client_create' | 'client_change' | 'profile_change' | 'rate_limits_change';
  targetId: string;
  requested: Record<string, unknown>;
  current?: Record<string, unknown>;
  outsideLimits: string[];
  applied?: Record<string, unknown>;
  requestedBy: string; requestedAt: string;
  status: 'waiting' | 'approved' | 'rejected' | 'withdrawn';
  decidedBy?: string; decidedAt?: string; note?: string;
};
type CreatePartnerRequestDto = {
  partner: Omit<PartnerDto, 'status' | 'groupId' | 'consoleClientId' | 'createdAt'>;
  consoleClient: { redirectUri: string };
  firstEdge: { id: string; publicUrl: string };
};

/** An enrollment token as central issues it: `vtk1.<base64url(enroll address)>.<32-byte secret>`. */
export function enrollmentToken(issuer: string): string {
  const host = new URL(issuer).host.replace(/^id\./, '');
  const address = btoa(`https://central.${host}/edge/enroll`).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const secret = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `vtk1.${address}.${secret}`;
}
type EdgeClientLinkDto = { tenantId: string; clientId: string };
type AuthorizationPresetDto = {
  id: string;
  clientId: string;
  description: string;
  redirectUri: string;
  postLoginRedirectUri: string;
  postLogoutRedirectUri?: string;
  scope: string[];
  responseType: string;
  uiLocales?: string[];
  customParameters?: Record<string, string[]>;
  cookieDomain?: string;
  cookiePath?: string;
};
type FormPropertyDto =
  | { type: 'BooleanProperty'; name: string }
  | { type: 'StringArrayProperty'; name: string; allowedValues: string[] };
type FormDto = {
  id: string;
  version: number;
  active: boolean;
  style: string;
  jsSource: string | null;
  jsCompiled: string | null;
  localizations: Record<string, Record<string, string>>;
  properties: FormPropertyDto[];
};
type FormPreviewDto = {
  formId: string;
  scenarios: Array<{ id: string; title: Record<string, string>; step: Record<string, unknown>; error?: string }>;
};
type FormLocaleDto = { code: string; name: string };
type ThemeOverridesDto = { brand?: string; shape?: string; surface?: string; mode?: string; background?: string };
type ThemeTokensDto = { base: string; overrides?: ThemeOverridesDto; variables?: Record<string, string | { light: string; dark: string }> };
type ThemeDto = { id: string; css: string; tenantId: string | null; tokens?: ThemeTokensDto | null };
type ThemePresetDto = { id: string; title: Record<string, string>; tokens: { brand: string; shape: string; surface: string; mode: string; background: string } };
type SystemSettingsDto = { passwordRegex: string; passwordHistorySize: number; passwordNumDifferent: number };
type SmtpDeliverySettings = { host: string; port: number; username: string; from: string; subject: string; startTls: boolean; enabled: boolean };
type OtpProviderDeliverySettings = { method: string; url: string; username?: string | null; body: Record<string, string>; enabled: boolean };
type SetPatch<T> = { add?: T[]; remove?: T[] };
type DescriptionPatch = { add?: Record<string, string>; delete?: string[] };
type CreateClientRequest = {
  tenantId: string;
  partnerId?: string | null;
  id: string;
  clientName: Record<string, string>;
  redirectUris?: string[];
  allowedScopes: string[];
  audience: string[];
  permissions?: string[];
  accessTokenTtl: number;
  refreshTokenTtl?: number;
  authFlow?: BackendAuthFlow | null;
  consentFlow?: BackendConsentFlow | null;
  authMethod?: AuthMethodDto;
  template?: ClientTemplateDto | null;
  themeOverrides?: ThemeOverridesDto;
};
type UpdateClientRequest = {
  clientId: string;
  clientName?: Record<string, string>;
  redirectUris?: SetPatch<string>;
  scope?: SetPatch<string>;
  permissions?: SetPatch<string>;
  accessTokenTtl?: number;
  refreshTokenTtl?: number;
  authFlow?: BackendAuthFlow | null;
  consentFlow?: BackendConsentFlow | null;
  themeOverrides?: ThemeOverridesDto;
};
type CreateScopeRequest = {
  tenantId: string;
  id: string;
  description: Record<string, string>;
  claims: Array<{ id: string; description: Record<string, string> }>;
};
type CreateResourceRequest = {
  tenantId: string;
  resourceId: string;
  resource: string;
  audience?: string[];
  endpoints: Array<{ id?: ResourceEndpointId; method: string; path: string; fetchUserInfo: boolean; allow?: string | null; inject: InjectRuleDto[]; stepUpCondition?: string | null; stepUpAcr?: string | null; maxAge?: number | null; rateLimit?: DeclaredRateLimitDto }>;
  internal?: boolean;
};
type UpdateResourceRequest = {
  resourceId: string;
  resource?: string;
  audience?: { add: string[]; remove: string[] };
  audienceRateLimits?: AudienceRateLimitDto[];
  deleteEndpoints: ResourceEndpointId[];
  createEndpoints: Array<{ id: ResourceEndpointId; method: string; path: string; fetchUserInfo: boolean; allow?: string | null; inject: InjectRuleDto[]; stepUpCondition?: string | null; stepUpAcr?: string | null; maxAge?: number | null; rateLimit?: DeclaredRateLimitDto }>;
};
type CreatePermissionRequest = {
  tenantId: string;
  permission: string;
  description: Record<string, string>;
  endpointIds: ResourceEndpointId[];
};
type UpdatePermissionRequest = {
  tenantId: string;
  permission: string;
  description: DescriptionPatch;
  endpointIds?: ResourceEndpointId[];
};
type CreateRoleRequest = {
  tenantId: string;
  id: string;
  description: Record<string, string>;
  permissions: string[];
  active?: boolean;
};
type UpdateRoleRequest = {
  tenantId: string;
  id: string;
  description: DescriptionPatch;
  permissions: SetPatch<string>;
  active?: boolean | null;
};
type UpdateScopeRequest = {
  tenantId: string;
  id: string;
  patch: {
    add?: Array<{ id: string; description: Record<string, string> }>;
    update?: Array<{ id: string; description: DescriptionPatch }>;
    delete?: string[];
    description?: DescriptionPatch;
  };
};

export type RequestLog = {
  method: string;
  pathname: string;
  searchParams: Record<string, string>;
  body: unknown;
};

type PasskeyInfoDto = {
  id: string;
  name?: string | null;
  deviceType: string;
  transports: string[];
  backedUp: boolean;
  backupEligible: boolean;
  lastUsedAt?: string | null;
  createdAt: string;
};

type SessionClientEntryDto = { clientId: string; enteredAt: string; expiresAt: string };
type UserAgentDto = {
  id: string;
  userAgent?: string;
  platform?: 'ios' | 'android' | 'desktop';
  os?: string;
  browser?: string;
  version?: string;
  createdAt: string;
  expiresAt: string;
};
type UserSessionDto = {
  publicId?: string;
  clients: SessionClientEntryDto[];
  createdAt?: string;
  platform?: 'ios' | 'android' | 'desktop';
  os?: string;
  browser?: string;
  version?: string;
  expiresAt?: string;
  idleExpiresAt?: string;
  userAgent?: UserAgentDto;
};
/** A remembered user agent as the mock stores it; the device listing pairs it with the live session
 *  that names it and adds the ended sessions of the agent, the way auth does. */
type UserAgentRecordDto = UserAgentDto & { endedSessionIds?: string[] };

type UserRefreshTokenDto = {
  sessionId: string;
  clientId: string;
  scope: string[];
  issuedAt: string;
  expiresAt: string;
  dpopBound: boolean;
};

type UserDto = {
  id: string;
  email?: string;
  phone?: string;
  login?: string;
  claims: Record<string, unknown>;
  rolesByTenant?: Record<string, string[]>;
  passkeys?: PasskeyInfoDto[];
  sessions?: UserSessionDto[];
  /** Every user agent the user has, signed in or not. */
  userAgents?: UserAgentRecordDto[];
  refreshTokens?: UserRefreshTokenDto[];
};

type RateLimitDto = { maxAttempts: number; windowSeconds: number };
type SubmissionLimitsDto = {
  otpRequest: RateLimitDto[];
  otpSubmit: RateLimitDto[];
  passwordSubmit: RateLimitDto[];
  passkeyAssertion?: RateLimitDto[];
  banDurationSeconds: number;
};
type PasskeySettingsDto = { rpId: string; rpName: string; origins: string[]; userVerification: string };
type OtpTemplateDto = { id: string; tenantId: string; localizations: Record<string, string>; purpose: string; channel: 'sms' | 'email' };
type ChallengeSettingsDto = {
  tenantId: string;
  securityProfile?: SecurityProfileDto;
  phoneRegions: Array<{ region: string; dialCode: string; length: number; regex: string; registration: boolean }>;
  passwordRegex?: string | null;
  emailRegistration?: { mode: 'closed' | 'open' | 'allowlist'; domains: string[]; blockSubaddress: boolean };
  defaultRoles?: string[];
  submissionLimits: SubmissionLimitsDto;
  otpLength: number;
  otpResendAfter: number;
  passkeySettings?: PasskeySettingsDto | null;
  authConversationTtlSeconds?: number;
  sessionTtlSeconds?: number;
  sessionIdleTtlSeconds?: number | null;
  userAgentTtlSeconds?: number;
  ipHeader?: string;
  acrVocabulary?: Record<string, string[]> | null;
  postLogoutRedirectUris?: string[] | null;
  requireDpopNonce?: boolean | null;
  signingKeyId?: string | null;
  mtlsCertificateHeader?: string | null;
  mtlsCertificateEncoding?: string | null;
  clientAssertionMaxLifetimeSeconds?: number | null;
  logoLight?: string | null;
  logoDark?: string | null;
  auditSettings?: { log: boolean; tokenRefresh: boolean };
};
type JwksKeyDto = { kid: string; kty: string; alg?: string; use?: string };
type JwksKeySummaryDto = {
  kid: string;
  algorithm?: string | null;
  keyType?: string | null;
  curve?: string | null;
  canSign: boolean;
};
type LocaleDto = { code: string; name: string; isDefault: boolean; active: boolean };

const emptySubmissionLimits = (): SubmissionLimitsDto => ({
  otpRequest: [],
  otpSubmit: [],
  passwordSubmit: [],
  banDurationSeconds: 0,
});

export const defaultChallengeSettings = (tenantId: string): ChallengeSettingsDto => ({
  tenantId,
  phoneRegions: [],
  emailRegistration: { mode: 'closed', domains: [], blockSubaddress: false },
  defaultRoles: ['user'],
  passwordRegex: null,
  submissionLimits: emptySubmissionLimits(),
  otpLength: 6,
  otpResendAfter: 60,
  passkeySettings: null,
  requireDpopNonce: false,
  signingKeyId: null,
  mtlsCertificateHeader: null,
  logoLight: null,
  logoDark: null,
  auditSettings: { log: true, tokenRefresh: false },
});

/** A tenant's profile is seeded on the tenant (or on its challenge settings) and defaults to FAPI 2.0. */
const profileOf = (state: MockConfigState, tenantId: string): SecurityProfileDto =>
  state.challengeSettings[tenantId]?.securityProfile
    ?? state.tenants.find(tenant => tenant.id === tenantId)?.securityProfile
    ?? 'fapi2';

/** The signing key, like the profile, lives in the challenge settings; a seed on the tenant stands in for a settings row. */
const signingKeyOf = (state: MockConfigState, tenantId: string): string | null =>
  state.challengeSettings[tenantId]?.signingKeyId
    ?? state.tenants.find(tenant => tenant.id === tenantId)?.signingKeyId
    ?? null;

/** `TenantResponse`: the stored tenant plus what central reads from its challenge settings. */
const tenantResponse = (state: MockConfigState, tenant: TenantDto) => ({
  id: tenant.id,
  description: tenant.description,
  edgeGroupId: tenant.edgeGroupId ?? null,
  securityProfile: profileOf(state, tenant.id),
  signingKeyId: signingKeyOf(state, tenant.id),
});

// One key central generated (both halves, so it can sign) and one seeded from
// `bootstrap.jwks` (public half only, so it can only verify) -- the two states the key list
// and the signing-key picker have to tell apart.
const defaultJwksKeys: JwksKeyDto[] = [
  { kid: 'ps-kid', kty: 'RSA', alg: 'PS256', use: 'sig' },
  { kid: 'bootstrap-kid', kty: 'RSA', use: 'sig' },
];

const defaultJwksKeySummaries: JwksKeySummaryDto[] = [
  { kid: 'ps-kid', algorithm: 'PS256', keyType: 'RSA', curve: null, canSign: true },
  { kid: 'bootstrap-kid', algorithm: null, keyType: 'RSA', curve: null, canSign: false },
];

type MyPermissionsDto = {
  resources: Record<string, { permissions: string[] }>;
  isProd: boolean;
};

/** Stands for the foundation stylesheet central lays every visual theme on. */
export const baseStylesheetMock = 'BASE-STYLESHEET';

export type MockConfigState = {
  tenants: TenantDto[];
  clients: Record<string, ClientDto[]>;
  scopes: Record<string, ScopeDto[]>;
  permissions: Record<string, PermissionDto[]>;
  resources: Record<string, ResourceDto[]>;
  roles: Record<string, RoleDto[]>;
  edges: EdgeDto[];
  /** Partitions, regions and cells (#557); the region of an edge is on the edge. */
  partitions: Array<{ id: string }>;
  regions: Array<{ id: string; partitionId: string }>;
  cells: CellDto[];
  /** The deleted cells and the heirs that answer for them, with the users the directory still places in them (a cell deleted as lost keeps its users). */
  retiredCells: Array<{ cellId: string; heir?: string; retiredAt: string; users?: number; usersMore?: boolean; releaseOrderedAt?: string; releaseReads?: number }>;
  /** With true an ordered release does not progress: `users` stay, so a test can look at the Releasing state. */
  releaseHolds?: boolean;
  /** The latest move of each user (`GET /users/moves`), and which cell the directory places each user in (what `POST /users/move` checks the target against). */
  moves: UserMoveDto[];
  /** With a code, `POST /users/moves/resolve` with `redeliver` answers `502 redelivery_failed` with it as the reason. */
  redeliveryFails?: string;
  userCells: Record<string, string>;
  /** The rebalances of cells (`GET /configuration/cells/rebalances`), newest first. */
  rebalances: CellRebalanceDto[];
  /** Users whose per-user writes answer `409 user_moving`. */
  movingUsers: string[];
  /** The partners of every tenant (#549) and their approval requests. */
  partners: PartnerDto[];
  partnerApprovals: PartnerApprovalDto[];
  /** Makes `PATCH /configuration/edges/policies` answer 400 for the `overload` section with this message, as central does for a policy that fails validation. */
  overloadRejection?: string;
  /** Holds a `PATCH /configuration/edges/policies` that names `overload` for this long, to look at the saving state. */
  overloadDelayMs?: number;
  /** Makes a `PATCH /configuration/edges/policies` that names `accessLog` answer 400 with this message. */
  accessLogRejection?: string;
  /** Holds a patch that names `accessLog` for this long. */
  accessLogDelayMs?: number;
  /** Makes a patch that names `rateLimits` answer 400 with this message. */
  rateLimitRejection?: string;
  /** Holds a patch that names `rateLimits` for this long. */
  rateLimitDelayMs?: number;
  /** Makes a suspension or resumption of a partner answer `207 {authSynced:false}`: central saved it, auth was not told. */
  partnerAuthUnreachable?: boolean;
  /** The clients a `PUT /configuration/partners/limits` names as now outside the limits. */
  partnerOutsideLimits?: Array<{ clientId: string; fields: string[] }>;
  /** Makes a policies patch that names this section answer 409, as if someone else had changed it after the console read it. */
  policyConflict?: 'overload' | 'accessLog' | 'rateLimits';
  authorizationPresets: Record<string, AuthorizationPresetDto[]>; // keyed by clientId
  users: UserDto[];
  /** What `GET /users/audit?id=` serves, keyed by user id; a user with no entry has an empty report. */
  userAudit: Record<string, UserAuditMock>;
  forms: FormDto[];
  // The states central lists for the built-in forms; null stands for a central that has no such endpoint.
  formPreviews: FormPreviewDto[] | null;
  formLocales: FormLocaleDto[];
  themes: ThemeDto[];
  // The built-in themes; null stands for a central that has none.
  themePresets: ThemePresetDto[] | null;
  // The tokens a theme may set one by one (central's list); null stands for a central that has none.
  themeVariables: ThemeVariableCatalog | null;
  // When set, central refuses to render a stylesheet with this message (a 500), to see how a preview shows it.
  themeRenderError: string | null;
  systemSettings: SystemSettingsDto;
  // The delivery settings central stores; null stands for nothing saved yet. The passwords are kept only so the mock can
  // answer the has-a-password flags the way central does: no response carries one.
  deliverySettings: { smtp?: SmtpDeliverySettings; smtpPassword?: string; otpProvider?: OtpProviderDeliverySettings; otpProviderPassword?: string } | null;
  // Makes `PUT /configuration/delivery-settings` answer 400 with this message, as central does for a block that fails validation.
  deliveryRejection?: string;
  // Holds `PUT` and `DELETE /configuration/delivery-settings` for this long, to look at the pending state.
  deliveryDelayMs?: number;
  // Makes `GET /configuration/delivery-settings` answer 500 with this message, to look at the load failure.
  deliveryFailure?: string;
  // Makes `GET /configuration/delivery-settings` carry the stored passwords too, as central never does: a hostile answer, to prove the page renders none.
  deliveryLeaksPasswords?: boolean;
  // Makes `DELETE /configuration/delivery-settings` answer 500 with this message.
  deliveryDeleteFailure?: string;
  otpTemplates: Record<string, OtpTemplateDto[]>; // keyed by tenantId
  challengeSettings: Record<string, ChallengeSettingsDto>; // keyed by tenantId
  jwksKeys: JwksKeyDto[];
  jwksKeySummaries: JwksKeySummaryDto[];
  authorizationDetailTypes: Record<string, AuthorizationDetailTypeDto[]>; // keyed by tenantId
  locales: LocaleDto[];
  localeActivationMissing: Record<string, string[]>;
  serverMetadata: Record<string, unknown> | null;
  myPermissions: MyPermissionsDto;
  /** The antifraud settings central stores (`GET /antifraud/settings`), as far as the limits of a cell go, and the override of each cell (`/antifraud/settings/cells`). */
  antifraudSettings: AntifraudSettingsMock;
  cellLimits: Array<{ cellId: string; limits: Record<string, unknown> }>;
  /** Makes `PUT /antifraud/settings/cells` answer 400 with this message, as central does for limits auth refuses. */
  cellLimitsRejection?: string;
};

type AntifraudSettingsMock = {
  thresholds: Record<'phone' | 'ip' | 'device' | 'asn' | 'prefix', Record<string, number>> & { trustedDiscount: number };
  smsLimits: { default: Record<string, number>; byPrefix: Record<string, Record<string, number>> };
} & Record<string, unknown>;

/** A user's audit report as the mock serves it: the events newest first (windowed, paged by cursor and cut to `limit` like the
 *  API), the summary of the first page, and switches for the cases a screen has to survive. */
export type UserAuditMock = {
  events: Record<string, unknown>[];
  /** Served with the first page. */
  summary?: Record<string, unknown>;
  partial?: string[];
  truncated?: boolean;
  /** The cells the report says it was read from (`cells` of `GET /users/audit`); none when a central does not send them. */
  cells?: Record<string, unknown>[];
  olderCellsOmitted?: boolean;
  /** The start of retention the report says; defaults to seven days back. */
  retentionFrom?: string;
  /** Answers every report request with this status and `body`. */
  status?: number;
  body?: string;
  /** Holds every report request this long. */
  delayMs?: number;
  /** The server's clock, ISO; defaults to the real one. A spec that pins the page's clock pins this too. */
  now?: string;
};

export type MockConfigHarness = {
  state: MockConfigState;
  requests: RequestLog[];
};

export const defaultMyPermissions: MyPermissionsDto = {
  resources: {
    central: {
      permissions: [
        'oauth:read', 'oauth:manage', 'oauth:secrets',
        'access:read', 'access:manage',
        'security:read', 'security:manage',
        'users:read', 'users:manage', 'users:credentials',
        'audit:read',
        'resources:read', 'resources:manage',
        'forms:read', 'forms:manage',
        'locales:read', 'locales:manage',
        'tenants:read', 'tenants:manage',
        'edges:read', 'edges:manage',
        'jwks:read', 'jwks:manage',
        'partners:read', 'partners:manage',
        'antifraud:read', 'antifraud:operate'
      ]
    }
  },
  isProd: false
};

const defaultState: MockConfigState = {
  tenants: [
    { id: 'tenant-alpha', description: 'Alpha Workspace', edgeGroupId: null },
    { id: 'tenant-bravo', description: 'Bravo Workspace', edgeGroupId: null },
  ],
  myPermissions: defaultMyPermissions,
  antifraudSettings: {
    mode: 'enforce', challengeAt: 40, blockAt: 80, pow: { minDifficulty: 14, maxDifficulty: 18, scoreStep: 15 },
    thresholds: {
      phone: { perMinute: 0, perTenMinutes: 0, perHour: 5, perDay: 20, weight: 50 },
      ip: { perMinute: 0, perTenMinutes: 0, perHour: 100, perDay: 0, weight: 20 },
      device: { perMinute: 0, perTenMinutes: 0, perHour: 5, perDay: 0, weight: 60 },
      asn: { perMinute: 0, perTenMinutes: 0, perHour: 0, perDay: 5000, weight: 20 },
      prefix: { perMinute: 0, perTenMinutes: 0, perHour: 400, perDay: 0, weight: 30 },
      trustedDiscount: 40,
    },
    smsLimits: { default: { sentPerHour: 200, minVolume: 50, minConversion: 0.1 }, byPrefix: { '7701': { sentPerHour: 80, minVolume: 0, minConversion: 0.1 } } },
    ruleWeights: {}, shadowRules: [], version: 4,
  },
  cellLimits: [],
  clients: {
    'tenant-alpha': [{ id: 'alpha-web', clientName: { en: 'Alpha Web' }, redirectUris: ['https://alpha.example/callback'], scope: ['openid'], permissions: ['alpha:read'], secretRotation: false }],
    'tenant-bravo': [{ id: 'bravo-web', clientName: { en: 'Bravo Web' }, redirectUris: ['https://bravo.example/callback'], scope: ['email'], permissions: ['bravo:read'], secretRotation: false }],
  },
  scopes: {
    'tenant-alpha': [{ scope: 'openid', description: { en: 'OpenID scope' }, claims: [{ claim: 'sub', description: { en: 'Subject' } }] }],
    'tenant-bravo': [{ scope: 'email', description: { en: 'Email scope' }, claims: [{ claim: 'email', description: { en: 'Email address' } }] }],
  },
  permissions: {
    'tenant-alpha': [{ permission: 'alpha:read', description: { en: 'Read alpha resources' }, endpointIds: [101] }],
    'tenant-bravo': [{ permission: 'bravo:read', description: { en: 'Read bravo resources' }, endpointIds: [201] }],
  },
  resources: {
    'tenant-alpha': [{ resourceId: 'alpha-api', resource: 'https://alpha.example/api', endpoints: [{ id: 101, method: 'GET', path: '/alpha/items', fetchUserInfo: false, allow: 'true', inject: [] }] }],
    'tenant-bravo': [{ resourceId: 'bravo-api', resource: 'https://bravo.example/api', endpoints: [{ id: 201, method: 'GET', path: '/bravo/items', fetchUserInfo: false, allow: 'true', inject: [] }] }],
  },
  roles: {
    'tenant-alpha': [{ id: 'alpha-admin', description: { en: 'Alpha admin' }, permissions: ['alpha:read'], active: true }],
    'tenant-bravo': [{ id: 'bravo-admin', description: { en: 'Bravo admin' }, permissions: ['bravo:read'], active: true }],
  },
  edges: [],
  partitions: [],
  regions: [],
  cells: [],
  retiredCells: [],
  moves: [],
  rebalances: [],
  userCells: {},
  movingUsers: [],
  partners: [],
  partnerApprovals: [],
  authorizationPresets: {},
  users: [],
  userAudit: {},
  forms: [],
  formPreviews: [],
  formLocales: [],
  themes: [],
  themePresets: [],
  themeVariables: themeVariableCatalog as ThemeVariableCatalog,
  themeRenderError: null,
  systemSettings: {
    passwordRegex: '^(?=.*[A-Za-z])(?=.*\\d).{8,}$',
    passwordHistorySize: 5,
    passwordNumDifferent: 3,
  },
  deliverySettings: null,
  otpTemplates: {},
  challengeSettings: {},
  jwksKeys: defaultJwksKeys,
  jwksKeySummaries: defaultJwksKeySummaries,
  authorizationDetailTypes: {},
  locales: [],
  localeActivationMissing: {},
  serverMetadata: { issuer: 'https://auth.example' },
};

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function mergeState(overrides: Partial<MockConfigState> = {}): MockConfigState {
  return {
    tenants: clone(overrides.tenants ?? defaultState.tenants),
    clients: clone({ ...defaultState.clients, ...overrides.clients }),
    authorizationPresets: clone({ ...defaultState.authorizationPresets, ...overrides.authorizationPresets }),
    scopes: clone({ ...defaultState.scopes, ...overrides.scopes }),
    permissions: clone({ ...defaultState.permissions, ...overrides.permissions }),
    resources: clone({ ...defaultState.resources, ...overrides.resources }),
    edges: clone(overrides.edges ?? defaultState.edges),
    partitions: clone(overrides.partitions ?? defaultState.partitions),
    regions: clone(overrides.regions ?? defaultState.regions),
    cells: clone(overrides.cells ?? defaultState.cells),
    retiredCells: clone(overrides.retiredCells ?? defaultState.retiredCells),
    moves: clone(overrides.moves ?? defaultState.moves),
    rebalances: clone(overrides.rebalances ?? defaultState.rebalances),
    userCells: clone(overrides.userCells ?? defaultState.userCells),
    movingUsers: clone(overrides.movingUsers ?? defaultState.movingUsers),
    partners: clone(overrides.partners ?? defaultState.partners),
    partnerApprovals: clone(overrides.partnerApprovals ?? defaultState.partnerApprovals),
    redeliveryFails: overrides.redeliveryFails,
    overloadRejection: overrides.overloadRejection,
    overloadDelayMs: overrides.overloadDelayMs,
    accessLogRejection: overrides.accessLogRejection,
    accessLogDelayMs: overrides.accessLogDelayMs,
    rateLimitRejection: overrides.rateLimitRejection,
    rateLimitDelayMs: overrides.rateLimitDelayMs,
    partnerAuthUnreachable: overrides.partnerAuthUnreachable,
    partnerOutsideLimits: overrides.partnerOutsideLimits,
    policyConflict: overrides.policyConflict,
    roles: clone({ ...defaultState.roles, ...overrides.roles }),
    users: clone(overrides.users ?? defaultState.users),
    userAudit: clone(overrides.userAudit ?? defaultState.userAudit),
    forms: clone(overrides.forms ?? defaultState.forms),
    formPreviews: clone(overrides.formPreviews === undefined ? defaultState.formPreviews : overrides.formPreviews),
    formLocales: clone(overrides.formLocales ?? defaultState.formLocales),
    themes: clone(overrides.themes ?? defaultState.themes),
    themePresets: clone(overrides.themePresets === undefined ? defaultState.themePresets : overrides.themePresets),
    themeVariables: clone(overrides.themeVariables === undefined ? defaultState.themeVariables : overrides.themeVariables),
    themeRenderError: overrides.themeRenderError ?? null,
    systemSettings: clone(overrides.systemSettings ?? defaultState.systemSettings),
    deliverySettings: clone(overrides.deliverySettings === undefined ? defaultState.deliverySettings : overrides.deliverySettings),
    deliveryRejection: overrides.deliveryRejection,
    deliveryDelayMs: overrides.deliveryDelayMs,
    deliveryFailure: overrides.deliveryFailure,
    deliveryLeaksPasswords: overrides.deliveryLeaksPasswords,
    deliveryDeleteFailure: overrides.deliveryDeleteFailure,
    otpTemplates: clone({ ...defaultState.otpTemplates, ...overrides.otpTemplates }),
    challengeSettings: clone({ ...defaultState.challengeSettings, ...overrides.challengeSettings }),
    jwksKeys: clone(overrides.jwksKeys ?? defaultState.jwksKeys),
    jwksKeySummaries: clone(overrides.jwksKeySummaries ?? defaultState.jwksKeySummaries),
    authorizationDetailTypes: clone({ ...defaultState.authorizationDetailTypes, ...overrides.authorizationDetailTypes }),
    locales: clone(overrides.locales ?? defaultState.locales),
    localeActivationMissing: clone(overrides.localeActivationMissing ?? defaultState.localeActivationMissing),
    serverMetadata: 'serverMetadata' in overrides ? clone(overrides.serverMetadata ?? null) : clone(defaultState.serverMetadata),
    myPermissions: clone(overrides.myPermissions ?? defaultState.myPermissions),
    antifraudSettings: clone(overrides.antifraudSettings ?? defaultState.antifraudSettings),
    cellLimits: clone(overrides.cellLimits ?? defaultState.cellLimits),
    cellLimitsRejection: overrides.cellLimitsRejection,
  };
}

function readBody(request: Request): unknown {
  const body = request.postData();
  return body ? JSON.parse(body) : undefined;
}

/** Remembers an ended session on its user agent, as auth keeps ended sessions until it sweeps them. */
function endedSession(user: UserDto, session: UserSessionDto) {
  const agent = user.userAgents?.find(candidate => candidate.id === session.userAgent?.id);
  if (agent && session.publicId) agent.endedSessionIds = [...(agent.endedSessionIds ?? []), session.publicId];
}

function pageSlice<T>(items: T[], url: URL): T[] {
  const offset = Number(url.searchParams.get('offset') ?? '0');
  const limit = Number(url.searchParams.get('limit') ?? `${items.length || 30}`);
  return items.slice(offset, offset + limit);
}

function json(data: unknown, status = 200) {
  return { status, contentType: 'application/json', body: JSON.stringify(data) };
}

/**
 * What each kind's request declares (central's `Create{Web,Native,Service}ClientRequest` and the
 * `Update...` ones). Central refuses a member outside them rather than ignoring it, so the mock
 * does the same: a console that sends a setting its kind fixes fails here, not in production.
 */
const KIND_BY_PATH: Record<string, ClientKindDto> = { web: 'web', native: 'device', service: 'service' };

const CREATE_MEMBERS: Record<ClientKindDto, string[]> = {
  web: [
    'tenantId', 'id', 'clientName', 'redirectUris', 'allowedScopes', 'accessTokenTtl', 'refreshTokenTtl', 'theme',
    'authFlow', 'otpTemplateId', 'frontChannelLogoutUri', 'frontChannelLogoutSessionRequired',
    'backChannelLogoutUri', 'logoUri', 'policyUri', 'tosUri', 'consentFlow', 'dpopBoundAccessTokens', 'dpopSigningAlgs',
    'dpopMinRsaKeySize', 'authMethod', 'mtlsAuth', 'certificateBoundAccessTokens', 'jwks', 'generateJwks',
    'requireSignedRequestObject', 'requirePushedAuthorizationRequests', 'edgeSigningKey', 'edgeClientCertificate',
    'issueEdgeClientCertificate', 'enrollEdgeClientCertificate', 'themeOverrides', 'estEnrollment', 'partnerId',
  ],
  device: [
    'tenantId', 'id', 'clientName', 'redirectUris', 'allowedScopes', 'accessTokenTtl', 'refreshTokenTtl', 'theme',
    'authFlow', 'otpTemplateId', 'frontChannelLogoutUri', 'frontChannelLogoutSessionRequired',
    'backChannelLogoutUri', 'logoUri', 'policyUri', 'tosUri', 'consentFlow', 'dpopBoundAccessTokens', 'dpopSigningAlgs',
    'dpopMinRsaKeySize', 'authMethod', 'mtlsAuth', 'edgeClientCertificate', 'issueEdgeClientCertificate', 'enrollEdgeClientCertificate', 'themeOverrides', 'partnerId',
  ],
  service: [
    'tenantId', 'id', 'clientName', 'allowedScopes', 'permissions', 'accessTokenTtl', 'dpopBoundAccessTokens', 'dpopSigningAlgs',
    'dpopMinRsaKeySize', 'authMethod', 'mtlsAuth', 'certificateBoundAccessTokens', 'jwks', 'generateJwks', 'estEnrollment',
  ],
};

const UPDATE_MEMBERS: Record<ClientKindDto, string[]> = {
  web: [
    'clientId', 'clientName', 'redirectUris', 'scope', 'accessTokenTtl', 'refreshTokenTtl', 'theme', 'authFlow',
    'otpTemplateId', 'frontChannelLogoutUri', 'frontChannelLogoutSessionRequired', 'backChannelLogoutUri',
    'logoUri', 'policyUri', 'tosUri', 'consentFlow', 'dpopBoundAccessTokens', 'dpopSigningAlgs', 'dpopMinRsaKeySize', 'mtlsAuth',
    'certificateBoundAccessTokens', 'jwks', 'requireSignedRequestObject', 'requirePushedAuthorizationRequests', 'edgeSigningKey',
    'edgeClientCertificate', 'themeOverrides',
  ],
  device: [
    'clientId', 'clientName', 'redirectUris', 'scope', 'accessTokenTtl', 'refreshTokenTtl', 'theme', 'authFlow',
    'otpTemplateId', 'frontChannelLogoutUri', 'frontChannelLogoutSessionRequired', 'backChannelLogoutUri',
    'logoUri', 'policyUri', 'tosUri', 'consentFlow', 'dpopBoundAccessTokens', 'dpopSigningAlgs', 'dpopMinRsaKeySize',
    'edgeClientCertificate', 'themeOverrides',
  ],
  service: [
    'clientId', 'clientName', 'scope', 'permissions', 'accessTokenTtl', 'dpopBoundAccessTokens', 'dpopSigningAlgs',
    'dpopMinRsaKeySize', 'mtlsAuth', 'certificateBoundAccessTokens', 'jwks',
  ],
};

/**
 * The members central's requests declare without a default (`TypedClientRequests`, `dto.scala`): a body that leaves one out is
 * refused with 400 there, so it is here, and a console that forgets one fails its test and not a user.
 */
const REQUIRED_CREATE: Record<ClientKindDto, string[]> = {
  web: [
    'tenantId', 'id', 'clientName', 'redirectUris', 'allowedScopes', 'accessTokenTtl', 'theme', 'otpTemplateId',
    'frontChannelLogoutSessionRequired', 'dpopBoundAccessTokens', 'dpopSigningAlgs', 'authMethod', 'certificateBoundAccessTokens',
    'requireSignedRequestObject', 'requirePushedAuthorizationRequests', 'issueEdgeClientCertificate', 'enrollEdgeClientCertificate',
    'estEnrollment',
  ],
  device: [
    'tenantId', 'id', 'clientName', 'redirectUris', 'allowedScopes', 'accessTokenTtl', 'theme', 'otpTemplateId',
    'frontChannelLogoutSessionRequired', 'dpopSigningAlgs', 'authMethod', 'issueEdgeClientCertificate', 'enrollEdgeClientCertificate',
  ],
  service: [
    'tenantId', 'id', 'clientName', 'allowedScopes', 'permissions', 'accessTokenTtl', 'dpopBoundAccessTokens', 'dpopSigningAlgs',
    'authMethod', 'certificateBoundAccessTokens', 'estEnrollment',
  ],
};

const REQUIRED_UPDATE: Record<ClientKindDto, string[]> = {
  web: ['clientId', 'redirectUris', 'scope'],
  device: ['clientId', 'redirectUris', 'scope'],
  service: ['clientId', 'scope', 'permissions'],
};

const REQUIRED_RESOURCE_CREATE = ['tenantId', 'resourceId', 'resource', 'audience', 'endpoints', 'internal', 'audienceRateLimits'];

function missingMembers(body: unknown, required: string[]): string[] {
  const present = (body ?? {}) as Record<string, unknown>;
  return required.filter(name => present[name] === undefined);
}

function unknownMembers(body: unknown, allowed: string[]): string[] {
  return Object.keys((body ?? {}) as Record<string, unknown>).filter(name => !allowed.includes(name));
}

function applyPatchSet<T>(items: T[], patch?: SetPatch<T>): T[] {
  if (!patch) {
    return items;
  }

  const next = items.filter(item => !(patch.remove ?? []).includes(item));
  for (const item of patch.add ?? []) {
    if (!next.includes(item)) {
      next.push(item);
    }
  }

  return next;
}

function applyDescriptionPatch(description: Record<string, string>, patch?: DescriptionPatch): Record<string, string> {
  const next = { ...description };

  for (const key of patch?.delete ?? []) {
    delete next[key];
  }

  Object.assign(next, patch?.add ?? {});
  return next;
}

function nextEndpointId(state: MockConfigState) {
  return Math.max(
    100,
    ...Object.values(state.resources)
      .flat()
      .flatMap(resource => resource.endpoints.map(endpoint => typeof endpoint.id === 'number' ? endpoint.id : 0)),
  ) + 1;
}

export async function setupConfigApiMocks(page: Page, overrides: Partial<MockConfigState> = {}): Promise<MockConfigHarness> {
  const state = mergeState(overrides);
  const requests: RequestLog[] = [];

  await page.route('**/configuration/**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = backendPath(url.pathname);
    const method = request.method();
    const body = readBody(request);

    requests.push({
      method,
      pathname,
      searchParams: Object.fromEntries(url.searchParams.entries()),
      body,
    });

    if (pathname === '/configuration/system-settings') {
      if (method === 'GET') {
        await route.fulfill(json(state.systemSettings));
        return;
      }

      if (method === 'PUT') {
        state.systemSettings = clone(body as SystemSettingsDto);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/delivery-settings') {
      if (method === 'GET') {
        if (state.deliveryFailure) {
          await route.fulfill(json({ message: state.deliveryFailure }, 500));
          return;
        }
        const stored = state.deliverySettings;
        await route.fulfill(json({
          ...(stored?.smtp ? { smtp: stored.smtp } : {}),
          hasSmtpPassword: !!stored?.smtpPassword,
          ...(stored?.otpProvider ? { otpProvider: stored.otpProvider } : {}),
          hasOtpProviderPassword: !!stored?.otpProviderPassword,
          ...(state.deliveryLeaksPasswords ? { smtpPassword: stored?.smtpPassword, otpProviderPassword: stored?.otpProviderPassword } : {}),
        }));
        return;
      }

      if (method === 'PUT') {
        if (state.deliveryDelayMs) await new Promise(resolve => setTimeout(resolve, state.deliveryDelayMs));
        if (state.deliveryRejection) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: state.deliveryRejection });
          return;
        }
        const update = body as { smtp?: SmtpDeliverySettings; smtpPassword?: string | null; otpProvider?: OtpProviderDeliverySettings; otpProviderPassword?: string | null };
        // A password left out or null keeps the stored one, '' clears it, a block left out goes with its password.
        const password = (kept: string | undefined, sent: string | null | undefined, present: boolean) =>
          !present ? undefined : sent === undefined || sent === null ? kept : sent === '' ? undefined : sent;
        const previous = state.deliverySettings;
        state.deliverySettings = {
          smtp: update.smtp,
          smtpPassword: password(previous?.smtpPassword, update.smtpPassword, !!update.smtp),
          otpProvider: update.otpProvider,
          otpProviderPassword: password(previous?.otpProviderPassword, update.otpProviderPassword, !!update.otpProvider),
        };
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        if (state.deliveryDelayMs) await new Promise(resolve => setTimeout(resolve, state.deliveryDelayMs));
        if (state.deliveryDeleteFailure) {
          await route.fulfill(json({ message: state.deliveryDeleteFailure }, 500));
          return;
        }
        state.deliverySettings = null;
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/tenants') {
      if (method === 'GET') {
        await route.fulfill(json({ tenants: state.tenants.map(tenant => tenantResponse(state, tenant)) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as TenantDto;
        if (state.tenants.some(tenant => tenant.id === payload.id)) {
          await route.fulfill(json({ message: `Tenant ${payload.id} already exists` }, 409));
          return;
        }

        const administrator = state.users.find(user => user.id === (payload as TenantDto & { adminUserId?: string }).adminUserId);
        if (!administrator) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: `user '${(payload as TenantDto & { adminUserId?: string }).adminUserId}' is not known, so it cannot administer the tenant` });
          return;
        }

        state.tenants.push({ id: payload.id, description: payload.description, securityProfile: payload.securityProfile ?? 'fapi2' });
        administrator.rolesByTenant = { ...(administrator.rolesByTenant ?? {}), [payload.id]: ['oauth-admin'] };
        state.clients[payload.id] = [];
        state.scopes[payload.id] = [];
        state.permissions[payload.id] = [];
        state.resources[payload.id] = [];
        state.roles[payload.id] = [];
        await route.fulfill({ status: 201, body: '' });
        return;
      }

      if (method === 'PUT') {
        const payload = body as TenantDto;
        const tenant = state.tenants.find(candidate => candidate.id === payload.id);
        if (!tenant) {
          await route.fulfill(json({ message: `Tenant ${payload.id} was not found` }, 404));
          return;
        }

        tenant.description = payload.description;
        tenant.edgeGroupId = payload.edgeGroupId ?? null;
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const tenantId = url.searchParams.get('tenantId');
        state.tenants = state.tenants.filter(tenant => tenant.id !== tenantId);
        if (tenantId) {
          delete state.clients[tenantId];
          delete state.scopes[tenantId];
          delete state.permissions[tenantId];
          delete state.resources[tenantId];
          delete state.roles[tenantId];
        }
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    const tenantId = url.searchParams.get('tenantId') ?? '';
    const typedKind = KIND_BY_PATH[pathname.match(/^\/configuration\/clients\/(web|native|service)$/)?.[1] ?? ''];
    if (pathname === '/configuration/clients' || (typedKind && (method === 'POST' || method === 'PUT'))) {
      if (method === 'GET') {
        await route.fulfill(json({ clients: pageSlice(state.clients[tenantId] ?? [], url) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as CreateClientRequest;
        const tenantClients = state.clients[payload.tenantId] ?? [];

        const missing = typedKind ? missingMembers(body, REQUIRED_CREATE[typedKind]) : [];
        if (missing.length > 0) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: `Failed to decode JSON: ${missing.map(name => `.${name}(missing)`).join(' ')}` });
          return;
        }
        const extra = typedKind ? unknownMembers(body, CREATE_MEMBERS[typedKind]) : [];
        if (extra.length > 0) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: `Unknown members: ${extra.join(', ')}` });
          return;
        }

        if (tenantClients.some(client => client.id === payload.id)) {
          await route.fulfill(json({ message: `Client ${payload.id} already exists` }, 409));
          return;
        }

        // A partner-owned client is held to the partner's limits (#549); the operator's own registration is approved at once.
        const owner = payload.partnerId ? state.partners.find(partner => partner.id === payload.partnerId) : undefined;
        if (payload.partnerId && !owner) {
          await route.fulfill(json({ message: `Partner ${payload.partnerId} was not found` }, 404));
          return;
        }
        if (owner) {
          const outside = partnerLimitViolations(owner.limits, { redirectUris: payload.redirectUris ?? [], scope: payload.allowedScopes, accessTokenTtl: payload.accessTokenTtl, refreshTokenTtl: payload.refreshTokenTtl });
          if (outside.length > 0) {
            await route.fulfill(json({ error: 'outside_limits', fields: outside }, 403));
            return;
          }
          if (tenantClients.filter(client => client.partnerId === owner.id).length >= owner.limits.maxClients) {
            await route.fulfill(json({ error: 'outside_limits', fields: ['maxClients'] }, 403));
            return;
          }
        }

        // Central dates the registration itself and hands that back, so the console never
        // has to invent one for the client it just sent.
        const createdAt = new Date().toISOString();
        const createdClient: ClientDto = {
          id: payload.id,
          clientName: payload.clientName,
          redirectUris: [...(payload.redirectUris ?? [])],
          scope: [...payload.allowedScopes],
          permissions: [...(payload.permissions ?? [])],
          secretRotation: false,
          authMethod: payload.authMethod ?? 'client_secret',
          refreshTokenTtl: payload.refreshTokenTtl ?? 180 * 24 * 60 * 60,
          authFlow: payload.authFlow ?? null,
          consentFlow: payload.consentFlow ?? null,
          // The endpoint a client was registered at is what it is, as central records it.
          template: typedKind ? { kind: typedKind } : payload.template ?? null,
          kind: typedKind ?? (payload.template?.kind as ClientKindDto | undefined),
          createdAt,
          ...(payload.themeOverrides && Object.keys(payload.themeOverrides).length > 0 ? { themeOverrides: payload.themeOverrides } : {}),
          ...(owner ? { partnerId: owner.id, approval: 'approved' as const } : {}),
        };

        state.clients[payload.tenantId] = [createdClient, ...tenantClients];
        // Only a client that registers client_secret gets one back; every other method
        // authenticates some other way, and a secret alongside it is one nothing would check.
        const createResponse = createdClient.authMethod === 'client_secret'
          ? { secret: `secret-${payload.id}`, createdAt }
          : { createdAt };
        await route.fulfill(json(createResponse, 201));
        return;
      }

      if (method === 'PUT') {
        const payload = body as UpdateClientRequest;
        // Central's real update endpoint takes no tenantId - the client is looked up by ID alone,
        // same as rotate-secret and previous-secret below.
        let client: ClientDto | undefined;
        for (const clients of Object.values(state.clients)) {
          client = clients.find(candidate => candidate.id === payload.clientId);
          if (client) break;
        }

        if (!client) {
          await route.fulfill(json({ message: `Client ${payload.clientId} was not found` }, 404));
          return;
        }

        if (typedKind) {
          const missing = missingMembers(body, REQUIRED_UPDATE[typedKind]);
          if (missing.length > 0) {
            await route.fulfill({ status: 400, contentType: 'text/plain', body: `Failed to decode JSON: ${missing.map(name => `.${name}(missing)`).join(' ')}` });
            return;
          }
          const extra = unknownMembers(body, UPDATE_MEMBERS[typedKind]);
          if (extra.length > 0) {
            await route.fulfill({ status: 400, contentType: 'text/plain', body: `Unknown members: ${extra.join(', ')}` });
            return;
          }
          const stored = client.kind ?? client.template?.kind;
          if (stored && stored !== typedKind) {
            await route.fulfill({ status: 409, contentType: 'text/plain', body: `Client ${payload.clientId} is a ${stored} client` });
            return;
          }
        }

        if (payload.clientName !== undefined) {
          client.clientName = payload.clientName;
        }

        client.redirectUris = applyPatchSet(client.redirectUris, payload.redirectUris);
        client.scope = applyPatchSet(client.scope, payload.scope);
        client.permissions = applyPatchSet(client.permissions, payload.permissions);
        if (payload.refreshTokenTtl !== undefined) {
          client.refreshTokenTtl = payload.refreshTokenTtl;
        }
        if ('authFlow' in payload) {
          client.authFlow = payload.authFlow ?? null;
        }
        if ('consentFlow' in payload) {
          client.consentFlow = payload.consentFlow ?? null;
        }
        // An empty object clears the overrides, as central does.
        if (payload.themeOverrides !== undefined) {
          client.themeOverrides = Object.keys(payload.themeOverrides).length > 0 ? payload.themeOverrides : null;
        }

        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const clientId = url.searchParams.get('clientId');
        state.clients[tenantId] = (state.clients[tenantId] ?? []).filter(client => client.id !== clientId);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/clients/rotate-secret' && method === 'POST') {
      const clientId = url.searchParams.get('clientId');
      // Find client across all tenants since tenantId is not in the request
      let client: ClientDto | undefined;
      for (const clients of Object.values(state.clients)) {
        client = clients.find(candidate => candidate.id === clientId);
        if (client) break;
      }

      if (!client || !clientId) {
        await route.fulfill(json({ message: `Client ${clientId} was not found` }, 404));
        return;
      }

      if ((client.authMethod ?? 'client_secret') !== 'client_secret') {
        await route.fulfill(json({ message: `Client ${clientId} has no secret` }, 409));
        return;
      }

      client.secretRotation = true;
      await route.fulfill(json({ secret: `rotated-${clientId}` }));
      return;
    }

    if (pathname === '/configuration/clients/previous-secret' && method === 'DELETE') {
      const clientId = url.searchParams.get('clientId');
      // Find client across all tenants since tenantId is not in the request
      let client: ClientDto | undefined;
      for (const clients of Object.values(state.clients)) {
        client = clients.find(candidate => candidate.id === clientId);
        if (client) break;
      }

      if (!client || !clientId) {
        await route.fulfill(json({ message: `Client ${clientId} was not found` }, 404));
        return;
      }

      client.secretRotation = false;
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/auth-request-presets') {
      const clientId = url.searchParams.get('clientId');

      if (method === 'GET' && clientId) {
        const presets = state.authorizationPresets[clientId] ?? [];
        await route.fulfill(json(presets));
        return;
      }

      if (method === 'POST') {
        const payload = body as { tenantId: string; clientId: string; presets: AuthorizationPresetDto[] };
        state.authorizationPresets[payload.clientId] = payload.presets;
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const presetId = url.searchParams.get('id');
        if (clientId && presetId) {
          state.authorizationPresets[clientId] = (state.authorizationPresets[clientId] ?? []).filter(p => p.id !== presetId);
        }
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/authorization-detail-types') {
      const tenantTypes = state.authorizationDetailTypes[tenantId] ?? [];

      if (method === 'GET') {
        await route.fulfill(json({ types: pageSlice(tenantTypes, url) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as { tenantId: string; type: string; description: Record<string, string>; schema: Record<string, unknown> };
        const types = state.authorizationDetailTypes[payload.tenantId] ?? [];
        if (types.some(detailType => detailType.type === payload.type)) {
          await route.fulfill(json({ message: `Authorization detail type ${payload.type} already exists` }, 409));
          return;
        }
        state.authorizationDetailTypes[payload.tenantId] = [
          { type: payload.type, description: { ...payload.description }, schema: { ...payload.schema } },
          ...types,
        ];
        await route.fulfill({ status: 201, body: '' });
        return;
      }

      if (method === 'PUT') {
        const payload = body as { tenantId: string; type: string; description: Record<string, string>; schema: Record<string, unknown> };
        const detailType = (state.authorizationDetailTypes[payload.tenantId] ?? []).find(candidate => candidate.type === payload.type);
        if (!detailType) {
          await route.fulfill(json({ message: `Authorization detail type ${payload.type} was not found` }, 404));
          return;
        }
        detailType.description = { ...payload.description };
        detailType.schema = { ...payload.schema };
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const type = url.searchParams.get('type');
        state.authorizationDetailTypes[tenantId] = tenantTypes.filter(detailType => detailType.type !== type);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/scopes') {
      if (method === 'GET') {
        await route.fulfill(json({ scopes: pageSlice(state.scopes[tenantId] ?? [], url) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as CreateScopeRequest;
        const tenantScopes = state.scopes[payload.tenantId] ?? [];

        if (tenantScopes.some(scope => scope.scope === payload.id)) {
          await route.fulfill(json({ message: `Scope ${payload.id} already exists` }, 409));
          return;
        }

        state.scopes[payload.tenantId] = [
          {
            scope: payload.id,
            description: { ...payload.description },
            claims: payload.claims.map(claim => ({ claim: claim.id, description: { ...claim.description } })),
          },
          ...tenantScopes,
        ];
        await route.fulfill({ status: 201, body: '' });
        return;
      }

      if (method === 'PUT') {
        const payload = body as UpdateScopeRequest;
        const scope = (state.scopes[payload.tenantId] ?? []).find(candidate => candidate.scope === payload.id);

        if (!scope) {
          await route.fulfill(json({ message: `Scope ${payload.id} was not found` }, 404));
          return;
        }

        scope.description = applyDescriptionPatch(scope.description, payload.patch.description);
        scope.claims = scope.claims.filter(claim => !(payload.patch.delete ?? []).includes(claim.claim));

        for (const claim of payload.patch.update ?? []) {
          const existingClaim = scope.claims.find(candidate => candidate.claim === claim.id);
          if (existingClaim) {
            existingClaim.description = applyDescriptionPatch(existingClaim.description, claim.description);
          }
        }

        for (const claim of payload.patch.add ?? []) {
          if (!scope.claims.some(candidate => candidate.claim === claim.id)) {
            scope.claims.push({ claim: claim.id, description: { ...claim.description } });
          }
        }

        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const scopeId = url.searchParams.get('scopeId');
        state.scopes[tenantId] = (state.scopes[tenantId] ?? []).filter(scope => scope.scope !== scopeId);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/permissions') {
      if (method === 'GET') {
        await route.fulfill(json({ permissions: pageSlice(state.permissions[tenantId] ?? [], url) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as CreatePermissionRequest;
        const tenantPermissions = state.permissions[payload.tenantId] ?? [];

        if (tenantPermissions.some(candidate => candidate.permission === payload.permission)) {
          await route.fulfill(json({ message: `Permission ${payload.permission} already exists` }, 409));
          return;
        }

        state.permissions[payload.tenantId] = [{
          permission: payload.permission,
          description: { ...payload.description },
          endpointIds: [...payload.endpointIds],
        }, ...tenantPermissions];
        await route.fulfill({ status: 201, body: '' });
        return;
      }

      if (method === 'PUT') {
        const payload = body as UpdatePermissionRequest;
        const permission = (state.permissions[payload.tenantId] ?? []).find(candidate => candidate.permission === payload.permission);

        if (!permission) {
          await route.fulfill(json({ message: `Permission ${payload.permission} was not found` }, 404));
          return;
        }

        permission.description = applyDescriptionPatch(permission.description, payload.description);
        if (payload.endpointIds) {
          permission.endpointIds = [...payload.endpointIds];
        }

        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const permissionId = url.searchParams.get('permission');
        state.permissions[tenantId] = (state.permissions[tenantId] ?? []).filter(permission => permission.permission !== permissionId);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/resources') {
      if (method === 'GET') {
        await route.fulfill(json({ resources: state.resources[tenantId] ?? [] }));
        return;
      }

      if (method === 'POST') {
        const missingResource = missingMembers(body, REQUIRED_RESOURCE_CREATE);
        if (missingResource.length > 0) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: `Failed to decode JSON: ${missingResource.map(name => `.${name}(missing)`).join(' ')}` });
          return;
        }
        const payload = body as CreateResourceRequest;
        let endpointId = nextEndpointId(state);
        const createdResource: ResourceDto = {
          resourceId: payload.resourceId,
          resource: payload.resource,
          audience: [...(payload.audience ?? [])],
          endpoints: payload.endpoints.map(endpoint => ({
            id: endpoint.id ?? endpointId++,
            method: endpoint.method,
            path: endpoint.path,
            fetchUserInfo: endpoint.fetchUserInfo,
            ...(endpoint.allow != null && endpoint.allow.length > 0 ? { allow: endpoint.allow } : {}),
            inject: endpoint.inject.map(rule => ({ ...rule })),
            ...(endpoint.stepUpCondition != null ? { stepUpCondition: endpoint.stepUpCondition } : {}),
            ...(endpoint.stepUpAcr != null ? { stepUpAcr: endpoint.stepUpAcr } : {}),
            ...(endpoint.maxAge != null ? { maxAge: endpoint.maxAge } : {}),
            ...(endpoint.rateLimit ? { rateLimit: endpoint.rateLimit } : {}),
          })),
          internal: payload.internal ?? false,
          secretRotation: false,
        };

        state.resources[payload.tenantId] = [createdResource, ...(state.resources[payload.tenantId] ?? [])];
        await route.fulfill(json({
          resourceId: createdResource.resourceId,
          secret: payload.internal ? `generated-${createdResource.resourceId}` : null,
        }, 201));
        return;
      }

      if (method === 'PUT') {
        const payload = body as UpdateResourceRequest;
        const resource = Object.values(state.resources).flat().find(candidate => candidate.resourceId === payload.resourceId);

        if (!resource) {
          await route.fulfill(json({ message: `Resource ${payload.resourceId} was not found` }, 404));
          return;
        }

        if (payload.resource !== undefined) resource.resource = payload.resource;
        if (payload.audience) {
          resource.audience = [...(resource.audience ?? []).filter(id => !payload.audience!.remove.includes(id)), ...payload.audience.add];
        }
        // As central does: the new set replaces the old one, and a client that left the audience keeps no limit.
        if (payload.audienceRateLimits !== undefined) resource.audienceRateLimits = payload.audienceRateLimits;
        if (resource.audienceRateLimits) {
          resource.audienceRateLimits = resource.audienceRateLimits.filter(limit => (resource.audience ?? []).includes(limit.clientId));
        }

        const replacedEndpointIds = new Set<ResourceEndpointId>(payload.deleteEndpoints);
        for (const endpoint of payload.createEndpoints) replacedEndpointIds.add(endpoint.id);

        resource.endpoints = resource.endpoints
          .filter(endpoint => !replacedEndpointIds.has(endpoint.id))
          .concat(payload.createEndpoints.map(endpoint => ({
            id: endpoint.id,
            method: endpoint.method,
            path: endpoint.path,
            fetchUserInfo: endpoint.fetchUserInfo,
            ...(endpoint.allow != null && endpoint.allow.length > 0 ? { allow: endpoint.allow } : {}),
            inject: endpoint.inject.map(rule => ({ ...rule })),
            ...(endpoint.stepUpCondition != null ? { stepUpCondition: endpoint.stepUpCondition } : {}),
            ...(endpoint.stepUpAcr != null ? { stepUpAcr: endpoint.stepUpAcr } : {}),
            ...(endpoint.maxAge != null ? { maxAge: endpoint.maxAge } : {}),
            ...(endpoint.rateLimit ? { rateLimit: endpoint.rateLimit } : {}),
          })));

        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const resourceId = url.searchParams.get('resourceId');
        for (const tenantResources of Object.values(state.resources)) {
          const index = tenantResources.findIndex(resource => resource.resourceId === resourceId);
          if (index >= 0) {
            tenantResources.splice(index, 1);
            break;
          }
        }
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/resources/rotate-secret' && method === 'POST') {
      const resourceId = url.searchParams.get('resourceId');
      const resource = Object.values(state.resources).flat().find(candidate => candidate.resourceId === resourceId);

      if (!resource || !resourceId) {
        await route.fulfill(json({ message: `Resource ${resourceId} was not found` }, 404));
        return;
      }

      resource.internal = true;
      resource.secretRotation = true;
      await route.fulfill(json({ secret: `rotated-${resourceId}` }));
      return;
    }

    if (pathname === '/configuration/resources/previous-secret' && method === 'DELETE') {
      const resourceId = url.searchParams.get('resourceId');
      const resource = Object.values(state.resources).flat().find(candidate => candidate.resourceId === resourceId);

      if (!resource || !resourceId) {
        await route.fulfill(json({ message: `Resource ${resourceId} was not found` }, 404));
        return;
      }

      resource.secretRotation = false;
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/roles') {
      if (method === 'GET') {
        await route.fulfill(json({ roles: pageSlice(state.roles[tenantId] ?? [], url) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as CreateRoleRequest;
        const tenantRoles = state.roles[payload.tenantId] ?? [];

        if (tenantRoles.some(candidate => candidate.id === payload.id)) {
          await route.fulfill(json({ message: `Role ${payload.id} already exists` }, 409));
          return;
        }

        state.roles[payload.tenantId] = [{
          id: payload.id,
          description: { ...payload.description },
          permissions: [...payload.permissions],
          // Like central: a body without the flag creates an active role.
          active: payload.active ?? true,
        }, ...tenantRoles];
        await route.fulfill({ status: 201, body: '' });
        return;
      }

      if (method === 'PUT') {
        const payload = body as UpdateRoleRequest;
        const role = (state.roles[payload.tenantId] ?? []).find(candidate => candidate.id === payload.id);

        if (!role) {
          await route.fulfill(json({ message: `Role ${payload.id} was not found` }, 404));
          return;
        }

        role.description = applyDescriptionPatch(role.description, payload.description);
        role.permissions = applyPatchSet(role.permissions, payload.permissions);
        if (payload.active != null) role.active = payload.active;
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const roleId = url.searchParams.get('roleId');
        state.roles[tenantId] = (state.roles[tenantId] ?? []).filter(role => role.id !== roleId);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    // The groups central knows: `default`, which every deployment has, and whichever groups the edges are in.
    if (pathname === '/configuration/edge-groups' && method === 'GET') {
      const groups = new Map<string, 'first_party' | 'partner'>([['default', 'first_party']]);
      for (const edge of state.edges) groups.set(edge.groupId ?? 'default', edge.groupKind ?? 'first_party');
      await route.fulfill(json({ groups: [...groups].map(([id, kind]) => ({ id, kind })) }));
      return;
    }

    if (pathname === '/configuration/edges') {
      if (method === 'GET') {
        await route.fulfill(json({ edges: state.edges.map(edge => {
          // Edges is a global view: a partner edge carries its partner's name and tenant, whichever tenant is selected.
          const partner = edge.partnerId ? state.partners.find(candidate => candidate.id === edge.partnerId) : undefined;
          return { groupId: 'default', groupKind: 'first_party', partnerId: null, ...(partner ? { partnerDisplayName: partner.displayName, partnerTenantId: partner.tenantId } : {}), ...edge };
        }) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as { id: string };
        if (state.edges.some(edge => edge.id === payload.id)) {
          await route.fulfill(json({ message: `Edge ${payload.id} already exists` }, 409));
          return;
        }

        state.edges = [{ id: payload.id, hasOldKey: false, requireDpopNonce: true, tenants: [], clients: [], groupId: 'default', groupKind: 'first_party', partnerId: null }, ...state.edges];
        const mockKeyId = `${new Date().toISOString().split('T')[0]}_12-00-00`;
        const mockPrivateKey = `mock-private-key-${payload.id}-${Date.now()}`;
        await route.fulfill(json({ keyId: mockKeyId, privateKey: mockPrivateKey }, 201));
        return;
      }

      if (method === 'PUT') {
        const payload = body as { id: string; tenants: string[]; clients: EdgeClientLinkDto[] };
        const edge = state.edges.find(e => e.id === payload.id);
        if (!edge) {
          await route.fulfill(json({ message: `Edge ${payload.id} not found` }, 404));
          return;
        }

        edge.tenants = payload.tenants;
        edge.clients = payload.clients.map(c => ({ tenantId: c.tenantId, clientId: c.clientId }));
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const edgeId = url.searchParams.get('edgeId');
        state.edges = state.edges.filter(edge => edge.id !== edgeId);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    // The topology (#557), with the rules central applies: a region needs its partition and is deleted only when empty, a cell
    // needs its region and is deleted only when closed.
    if (pathname === '/configuration/topology' && method === 'GET') {
      const unfinished = (move: UserMoveDto) => move.phase !== 'done' && move.phase !== 'failed';
      const cells = state.cells.map(({ tokens, sessions, ...cell }) => ({
        ...cell,
        ...(tokens === null ? {} : { tokens: tokens ?? 0 }),
        ...(sessions === null ? {} : { sessions: sessions ?? 0 }),
        retirement: cell.retirement ?? null,
        // central counts the users of a cell up to 10,000 only
        users: Math.min(cell.users ?? 0, 10000),
        usersMore: (cell.usersMore ?? false) || (cell.users ?? 0) > 10000,
        moving: state.moves.filter(move => move.from === cell.id && unfinished(move)).length,
        settingsDiffer: cell.settingsDiffer ?? [],
        drainBlockedSettings: cell.drainBlockedSettings ?? [],
        moveBlockers: cell.moveBlockers ?? { users: 0, first: [] },
      }));
      // An ordered release runs in the background in central: the first read after the order still counts the users, the next finds none.
      const retiredCells = state.retiredCells.map(({ releaseReads, ...retired }) => {
        if (retired.releaseOrderedAt && !state.releaseHolds) {
          const reads = releaseReads ?? 0;
          const item = state.retiredCells.find(candidate => candidate.cellId === retired.cellId);
          if (item) item.releaseReads = reads + 1;
          if (reads >= 1) {
            if (item) { item.users = 0; item.usersMore = false; }
            return { ...retired, users: 0, usersMore: false };
          }
        }
        return { ...retired, users: retired.users ?? 0, usersMore: retired.usersMore ?? false };
      });
      await route.fulfill(json({ partitions: state.partitions, regions: state.regions, cells, retiredCells }));
      return;
    }

    if (pathname === '/configuration/partitions' && method === 'POST') {
      const payload = body as { id: string };
      if (state.partitions.some(partition => partition.id === payload.id)) {
        await route.fulfill({ status: 409, contentType: 'text/plain', body: `partition '${payload.id}' already exists` });
        return;
      }
      // a central serves one partition
      if (state.partitions.length > 0) {
        await route.fulfill({
          status: 409,
          contentType: 'text/plain',
          body: `this central already has the partition '${state.partitions[0].id}': a central serves one partition, and another jurisdiction is a deployment of its own`,
        });
        return;
      }
      state.partitions = [...state.partitions, { id: payload.id }];
      await route.fulfill({ status: 201, body: '' });
      return;
    }

    if (pathname === '/configuration/regions') {
      if (method === 'POST') {
        const payload = body as { id: string; partitionId: string };
        if (!state.partitions.some(partition => partition.id === payload.partitionId)) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: `partition '${payload.partitionId}' does not exist` });
          return;
        }
        if (state.regions.some(region => region.id === payload.id)) {
          await route.fulfill({ status: 409, contentType: 'text/plain', body: `region '${payload.id}' already exists` });
          return;
        }
        state.regions = [...state.regions, { id: payload.id, partitionId: payload.partitionId }];
        await route.fulfill({ status: 201, body: '' });
        return;
      }
      if (method === 'DELETE') {
        const regionId = url.searchParams.get('regionId');
        const cells = state.cells.filter(cell => cell.regionId === regionId).map(cell => cell.id);
        const edges = state.edges.filter(edge => edge.regionId === regionId).map(edge => edge.id);
        if (cells.length || edges.length) {
          const what = cells.length ? `cells in it: ${cells.join(', ')}` : `edges in it: ${edges.join(', ')}`;
          await route.fulfill({ status: 409, contentType: 'text/plain', body: `region '${regionId}' still has ${what}` });
          return;
        }
        state.regions = state.regions.filter(region => region.id !== regionId);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/cells') {
      if (method === 'POST' || method === 'PUT') {
        const payload = body as CellDto;
        const existing = state.cells.find(cell => cell.id === payload.id);
        const keys = payload.publicKeys ?? [];
        if (keys.length < 1 || keys.length > 2) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'publicKeys must hold one or two keys' });
          return;
        }
        if (keys.some(key => key.kty !== 'RSA' || !key.kid || ['d', 'p', 'q', 'dp', 'dq', 'qi'].some(member => member in key))) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'publicKeys[0] is not a public RSA JWK with a kid' });
          return;
        }
        if (payload.weight < 0) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'weight must not be negative' });
          return;
        }
        if (method === 'POST' && existing) {
          await route.fulfill({ status: 409, contentType: 'text/plain', body: `cell '${payload.id}' already exists` });
          return;
        }
        if (method === 'PUT' && !existing) {
          await route.fulfill({ status: 404, contentType: 'text/plain', body: `cell '${payload.id}' does not exist` });
          return;
        }
        // A cell put into the open state has to answer what it is configured with and agree with the others of its partition.
        if (payload.state !== 'closed' && existing?.retirement) {
          await route.fulfill({ status: 409, contentType: 'text/plain', body: `cell '${payload.id}' is being retired and stays closed` });
          return;
        }
        if (method === 'POST' && state.retiredCells.some(retired => retired.cellId === payload.id)) {
          await route.fulfill({ status: 409, contentType: 'text/plain', body: `cell '${payload.id}' was retired: its ID is not registered again` });
          return;
        }
        if (payload.state === 'open' && existing?.state !== 'open') {
          const candidate = existing ?? payload;
          const refuseOpen = (status: number, answer: Record<string, unknown>) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(answer) });
          if (candidate.silent) return refuseOpen(503, { error: 'cell_unavailable' });
          if (candidate.settingsDiffer?.length) return refuseOpen(409, { error: 'cell_settings_differ', settings: candidate.settingsDiffer });
        }
        state.cells = method === 'POST' ? [...state.cells, payload] : state.cells.map(cell => cell.id === payload.id ? { ...cell, ...payload, regionId: cell.regionId } : cell);
        await route.fulfill({ status: method === 'POST' ? 201 : 204, body: '' });
        return;
      }
      if (method === 'DELETE') {
        const cellId = url.searchParams.get('cellId');
        const cell = state.cells.find(candidate => candidate.id === cellId);
        if (cell && cell.state !== 'closed') {
          await route.fulfill({ status: 409, contentType: 'text/plain', body: `cell '${cellId}' is ${cell.state}: only a closed cell is deleted` });
          return;
        }
        // The refusals of central, in the order it applies them: users it still holds, a move not finished, refresh tokens it still answers for.
        const lost = url.searchParams.get('lost') === 'true';
        const force = url.searchParams.get('force') === 'true';
        const refuse = (text: string) => route.fulfill({ status: 409, contentType: 'text/plain', body: text });
        if (cell?.retirement) {
          await refuse(`cell '${cellId}' is being retired`);
          return;
        }
        // With another cell of the partition to hand the answers to, and neither `force` nor `lost`, a retirement starts and the cell stays.
        const partitionOfCell = (candidate: CellDto) => state.regions.find(region => region.id === candidate.regionId)?.partitionId;
        const others = cell ? state.cells.filter(other => other.id !== cell.id && !other.retirement && partitionOfCell(other) === partitionOfCell(cell)) : [];
        const wanted = url.searchParams.get('heir');
        const unfinished = state.moves.some(move => (move.from === cellId || move.to === cellId) && move.phase !== 'done' && move.phase !== 'failed');
        // After the directory and the moves, before anything is deleted or recorded: the history that exists only in this cell is not destroyed unconfirmed.
        if (cell && !lost && (cell.users ?? 0) === 0 && !unfinished && (cell.auditHistory?.users ?? 0) > 0 && url.searchParams.get('discardAudit') !== 'true') {
          await route.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'cell_holds_audit', ...cell.auditHistory }) });
          return;
        }
        if (cell && !lost && !force && others.length > 0 && (cell.users ?? 0) === 0 && !unfinished) {
          const heir = wanted ? others.find(other => other.id === wanted) : others.find(other => other.state === 'open') ?? others[0];
          if (!heir) {
            await refuse(`heir '${wanted}' is not a cell of the partition that can take the answers`);
            return;
          }
          if (heir.settingsDiffer?.length) {
            await route.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'cell_settings_differ', settings: heir.settingsDiffer }) });
            return;
          }
          if (heir.silent) {
            await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'cell_unavailable' }) });
            return;
          }
          const now = new Date().toISOString();
          const id = `00000000-0000-7000-8000-${String(state.cells.indexOf(cell) + 1).padStart(12, '0')}`;
          cell.retirement = { id, heir: heir.id, state: 'running', copied: 0, total: (cell.tokens ?? 0) + (cell.sessions ?? 0), failure: null, startedAt: now, updatedAt: now };
          await route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ retirementId: id, heir: heir.id }) });
          return;
        }
        if (cell && !lost && (cell.users ?? 0) > 0) {
          await refuse(`cell '${cellId}' still holds ${cell.users} user(s) in the directory: they are moved out first`);
          return;
        }
        if (cell && !lost && state.moves.some(move => (move.from === cellId || move.to === cellId) && move.phase !== 'done' && move.phase !== 'failed')) {
          await refuse(`cell '${cellId}' is part of a move of a user that is not finished: wait for it`);
          return;
        }
        if (cell && !lost && !force && cell.tokens === null) {
          await refuse(`cell '${cellId}' did not say whether it still answers for refresh tokens of moved users: try again, or force=true`);
          return;
        }
        if (cell && !lost && !force && (cell.tokens ?? 0) > 0) {
          await refuse(`cell '${cellId}' still answers for ${cell.tokens} refresh token(s) of users moved out of it: force=true deletes it and makes them invalid`);
          return;
        }
        state.cells = state.cells.filter(candidate => candidate.id !== cellId);
        // A cell deleted as lost leaves its users in the directory: it is listed as deleted with them until their addresses are released.
        if (cell && lost) state.retiredCells = [...state.retiredCells, { cellId: cell.id, retiredAt: new Date().toISOString(), users: cell.users ?? 0, usersMore: false }];
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    // The release of the addresses of a deleted cell's users: ordered, it runs in the background; ordering again answers the same.
    if (pathname === '/configuration/cells/retired/release' && method === 'POST') {
      const retired = state.retiredCells.find(candidate => candidate.cellId === (body as { cellId?: string }).cellId);
      if (!retired) {
        await route.fulfill({ status: 404, contentType: 'text/plain', body: 'topology_missing' });
        return;
      }
      retired.releaseOrderedAt ??= new Date().toISOString();
      await route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify({ users: retired.users ?? 0, more: retired.usersMore ?? false }) });
      return;
    }

    // The key of a cell replaced on request: the new one signs from now, every earlier one (a waiting replacement too) is deleted.
    if (pathname === '/configuration/cells/handoff-key/rotate' && method === 'POST') {
      const cell = state.cells.find(candidate => candidate.id === (body as { cellId?: string }).cellId);
      if (!cell) {
        await route.fulfill({ status: 404, contentType: 'text/plain', body: `cell '${(body as { cellId?: string }).cellId}' does not exist` });
        return;
      }
      const generation = Number(/-(\d+)$/.exec(cell.handoffKey?.keyId ?? '')?.[1] ?? 0) + 1;
      const keyId = `${cell.id}-handoff-${generation}`;
      cell.handoffKey = { keyId, since: new Date().toISOString() };
      await route.fulfill(json({ keyId }));
      return;
    }

    if (pathname === '/configuration/cells/retirements' && method === 'DELETE') {
      const cell = state.cells.find(candidate => candidate.retirement?.id === url.searchParams.get('id'));
      if (!cell) {
        await route.fulfill({ status: 404, contentType: 'text/plain', body: 'there is no such retirement' });
        return;
      }
      cell.retirement = null;
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/edges/region' && method === 'PUT') {
      const edge = state.edges.find(candidate => candidate.id === url.searchParams.get('edgeId'));
      if (!edge) {
        await route.fulfill({ status: 404, contentType: 'text/plain', body: 'No edge is registered under that id' });
        return;
      }
      edge.regionId = (body as { regionId?: string | null }).regionId ?? null;
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/edges/dpop' && method === 'PUT') {
      const edgeId = url.searchParams.get('edgeId');
      const edge = state.edges.find(e => e.id === edgeId);
      if (!edge) {
        await route.fulfill(json({ message: `Edge ${edgeId} not found` }, 404));
        return;
      }

      edge.requireDpopNonce = (body as { requireDpopNonce: boolean }).requireDpopNonce;
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/edges/policies' && (method === 'GET' || method === 'PATCH')) {
      const edgeId = url.searchParams.get('edgeId');
      const edge = state.edges.find(e => e.id === edgeId);
      if (!edge) {
        await route.fulfill({ status: 404, body: '' });
        return;
      }
      const view = () => ({
        edgeId: edge.id,
        ...(edge.overloadPolicy ? { overload: edge.overloadPolicy } : {}),
        ...(edge.accessLogPolicy ? { accessLog: edge.accessLogPolicy } : {}),
        ...(edge.rateLimitPolicies ? { rateLimits: edge.rateLimitPolicies } : {}),
        revisions: edge.policyRevisions ?? {},
      });
      if (method === 'GET') {
        await route.fulfill(json(view()));
        return;
      }
      const patch = body as Record<string, unknown> & { expectedRevisions?: Record<string, number> };
      const sections = (['overload', 'accessLog', 'rateLimits'] as const).filter(section => section in patch);
      if (edge.groupKind === 'partner' && sections.includes('rateLimits')) {
        await route.fulfill({ status: 422, contentType: 'text/plain', body: `rateLimits of edge '${edge.id}' are its partner's setting, one for the whole group '${edge.groupId}': the partner sets them. overload and accessLog stay yours, per edge` });
        return;
      }
      const delay = Math.max(0, ...sections.map(section => ({ overload: state.overloadDelayMs, accessLog: state.accessLogDelayMs, rateLimits: state.rateLimitDelayMs })[section] ?? 0));
      if (delay) await new Promise(resolve => setTimeout(resolve, delay));
      for (const section of sections) {
        const rejection = { overload: state.overloadRejection, accessLog: state.accessLogRejection, rateLimits: state.rateLimitRejection }[section];
        if (rejection) {
          await route.fulfill({ status: 400, body: '' }); // central gives no body: the reason is in its log
          return;
        }
      }
      const stale = Object.entries(patch.expectedRevisions ?? {}).find(([section, revision]) => (edge.policyRevisions?.[section] ?? 0) !== revision)?.[0]
        ?? sections.find(section => section === state.policyConflict);
      if (stale) {
        await route.fulfill({ status: 409, body: '' }); // no body: the client reads the state again
        return;
      }
      const dryRun = url.searchParams.get('dryRun') === 'true';
      const stored = { overload: 'overloadPolicy', accessLog: 'accessLogPolicy', rateLimits: 'rateLimitPolicies' } as const;
      const target = dryRun ? structuredClone(edge) : edge;
      for (const section of sections) {
        const value = patch[section] as Record<string, unknown> | null;
        const field = stored[section];
        const empty = value === null || Object.keys(value).length === 0 || (section === 'rateLimits' && (value as { policies?: unknown[] }).policies?.length === 0 && !(value as { nativeStart?: unknown }).nativeStart);
        const before = JSON.stringify(target[field] ?? null);
        if (empty) delete target[field];
        else target[field] = value;
        if (before !== JSON.stringify(target[field] ?? null)) target.policyRevisions = { ...(target.policyRevisions ?? {}), [section]: (target.policyRevisions?.[section] ?? 0) + 1 };
      }
      await route.fulfill(json({
        edgeId: target.id,
        ...(target.overloadPolicy ? { overload: target.overloadPolicy } : {}),
        ...(target.accessLogPolicy ? { accessLog: target.accessLogPolicy } : {}),
        ...(target.rateLimitPolicies ? { rateLimits: target.rateLimitPolicies } : {}),
        revisions: target.policyRevisions ?? {},
      }));
      return;
    }

    if (pathname === '/configuration/edges/rate-limits/recommended' && method === 'GET') {
      await route.fulfill(json(RECOMMENDED_RATE_LIMITS));
      return;
    }

    if (pathname === '/configuration/edges/rotate-key' && method === 'POST') {
      const edgeId = url.searchParams.get('edgeId');
      const edge = state.edges.find(e => e.id === edgeId);
      if (!edge) {
        await route.fulfill(json({ message: `Edge ${edgeId} not found` }, 404));
        return;
      }

      edge.hasOldKey = true;
      const mockKeyId = `${new Date().toISOString().split('T')[0]}_${new Date().toISOString().split('T')[1].substring(0, 8).replace(/:/g, '-')}`;
      const mockPrivateKey = `rotated-key-${edgeId}-${Date.now()}`;
      await route.fulfill(json({ keyId: mockKeyId, privateKey: mockPrivateKey }));
      return;
    }

    if (pathname === '/configuration/edges/old-key' && method === 'DELETE') {
      const edgeId = url.searchParams.get('edgeId');
      const edge = state.edges.find(e => e.id === edgeId);
      if (!edge) {
        await route.fulfill(json({ message: `Edge ${edgeId} not found` }, 404));
        return;
      }

      edge.hasOldKey = false;
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    // ── Partners (#549) ──
    if (pathname === '/configuration/partners') {
      if (method === 'GET') {
        await route.fulfill(json({ partners: state.partners.filter(partner => !tenantId || partner.tenantId === tenantId) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as CreatePartnerRequestDto;
        const draft = payload.partner;
        if (!draft?.id || !draft.tenantId || !draft.displayName || !draft.contact?.email || !draft.limits || !payload.consoleClient?.redirectUri || !payload.firstEdge?.id) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'partner.id, partner.tenantId, partner.displayName, partner.contact.email, partner.limits, consoleClient.redirectUri and firstEdge.id are required' });
          return;
        }
        if (!/^[a-z0-9][a-z0-9-]*$/.test(draft.id)) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'partner.id must be a slug: lowercase letters, digits and dashes' });
          return;
        }
        if (state.partners.some(partner => partner.id === draft.id)) {
          await route.fulfill(json({ message: `Partner ${draft.id} already exists` }, 409));
          return;
        }
        if (state.edges.some(edge => edge.id === payload.firstEdge.id)) {
          await route.fulfill(json({ message: `Edge ${payload.firstEdge.id} already exists` }, 409));
          return;
        }
        const createdAt = new Date().toISOString();
        const partner: PartnerDto = {
          id: draft.id, version: 1, tenantId: draft.tenantId, displayName: draft.displayName, logoUri: draft.logoUri ?? null,
          contact: { email: draft.contact.email, phone: draft.contact.phone ?? null },
          status: 'onboarding',
          limits: { ...draft.limits, scopes: [...new Set(['openid', ...(draft.limits.scopes ?? [])])] },
          groupId: draft.id, consoleClientId: `${draft.id}-console`,
          reviewAt: draft.reviewAt ?? null, createdAt,
        };
        state.partners = [...state.partners, partner];
        const consoleClient: ClientDto = {
          id: partner.consoleClientId, kind: 'web', clientName: { en: `${partner.displayName} console` },
          redirectUris: [payload.consoleClient.redirectUri], scope: ['openid', 'phone', 'email'], permissions: [], secretRotation: false,
          authMethod: 'tls_client_auth', mtlsAuth: { type: 'san_uri', value: `urn:versola:edge-group:${partner.groupId}` },
          requirePushedAuthorizationRequests: true, certificateBoundAccessTokens: false, accessTokenTtl: 600, refreshTokenTtl: 12 * 3600,
          authFlow: null, consentFlow: null, template: { kind: 'web' }, createdAt, partnerId: partner.id, approval: 'approved',
        };
        state.clients[partner.tenantId] = [consoleClient, ...(state.clients[partner.tenantId] ?? [])];
        const edge: EdgeDto = {
          id: payload.firstEdge.id, hasOldKey: false, requireDpopNonce: true, tenants: [], clients: [],
          groupId: partner.groupId, groupKind: 'partner', partnerId: partner.id, publicUrl: payload.firstEdge.publicUrl,
        };
        state.edges = [...state.edges, edge];
        const issuer = String((state.serverMetadata as { issuer?: string } | null)?.issuer ?? 'https://id.example');
        await route.fulfill(json({ partner, edge, enrollmentToken: enrollmentToken(issuer), expiresAt: new Date(Date.now() + 24 * 3_600_000).toISOString() }, 201));
        return;
      }

      if (method === 'PUT') {
        const payload = body as Partial<PartnerDto> & { id: string };
        const partner = state.partners.find(candidate => candidate.id === payload.id);
        if (!partner) {
          await route.fulfill(json({ message: `Partner ${payload.id} was not found` }, 404));
          return;
        }
        if (typeof payload.version !== 'number') {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'version is required: send the version of the partner you read' });
          return;
        }
        if (payload.version !== partner.version) {
          await route.fulfill({ status: 409, contentType: 'text/plain', body: `${partner.displayName} was changed since you read it. Reload and try again.` });
          return;
        }
        partner.version += 1;
        if (payload.displayName !== undefined) partner.displayName = payload.displayName;
        if (payload.logoUri !== undefined) partner.logoUri = payload.logoUri;
        if (payload.contact !== undefined) partner.contact = { email: payload.contact.email, phone: payload.contact.phone ?? null };
        if (payload.reviewAt !== undefined) partner.reviewAt = payload.reviewAt;
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/partners/suspend' && method === 'POST') {
      const payload = body as { id: string; note?: string };
      const partner = state.partners.find(candidate => candidate.id === payload.id);
      if (!partner) {
        await route.fulfill(json({ message: `Partner ${payload.id} was not found` }, 404));
        return;
      }
      if (!payload.note?.trim()) {
        await route.fulfill({ status: 400, contentType: 'text/plain', body: 'A note is required' });
        return;
      }
      partner.status = 'suspended';
      partner.version += 1;
      await route.fulfill(state.partnerAuthUnreachable ? json({ authSynced: false }, 207) : { status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/partners/resume' && method === 'POST') {
      const payload = body as { id: string };
      const partner = state.partners.find(candidate => candidate.id === payload.id);
      if (!partner) {
        await route.fulfill(json({ message: `Partner ${payload.id} was not found` }, 404));
        return;
      }
      partner.status = 'active';
      partner.version += 1;
      await route.fulfill(state.partnerAuthUnreachable ? json({ authSynced: false }, 207) : { status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/partners/limits' && method === 'PUT') {
      const payload = body as { id: string; limits: PartnerLimitsDto };
      const partner = state.partners.find(candidate => candidate.id === payload.id);
      if (!partner) {
        await route.fulfill(json({ message: `Partner ${payload.id} was not found` }, 404));
        return;
      }
      partner.limits = { ...clone(payload.limits), scopes: [...new Set(['openid', ...payload.limits.scopes])] };
      partner.version += 1;
      await route.fulfill(json({ outsideLimits: state.partnerOutsideLimits ?? [] }));
      return;
    }

    if (pathname === '/configuration/partners/approvals' && method === 'GET') {
      const status = url.searchParams.get('status');
      const partnerIds = new Set(state.partners.filter(partner => !tenantId || partner.tenantId === tenantId).map(partner => partner.id));
      await route.fulfill(json({ approvals: state.partnerApprovals.filter(approval => partnerIds.has(approval.partnerId) && (!status || approval.status === status)) }));
      return;
    }

    const decision = pathname.match(/^\/configuration\/partners\/approvals\/(approve|reject)$/);
    if (decision && method === 'POST') {
      const decided = (body ?? {}) as { id?: string };
      const approval = state.partnerApprovals.find(candidate => candidate.id === decided.id);
      if (!approval) {
        await route.fulfill(json({ message: `Approval ${decided.id ?? '(no id)'} was not found` }, 404));
        return;
      }
      if (approval.status !== 'waiting') {
        await route.fulfill(json({ message: `Approval ${approval.id} is already ${approval.status}` }, 409));
        return;
      }
      const payload = (body ?? {}) as { note?: string; overrides?: Record<string, unknown> };
      approval.status = decision[1] === 'approve' ? 'approved' : 'rejected';
      approval.decidedBy = 'operator';
      approval.decidedAt = new Date().toISOString();
      approval.note = payload.note ?? '';
      if (approval.status === 'approved') {
        const applied = { ...approval.requested, ...(payload.overrides ?? {}) };
        // What the partner asked for stays on the record; what the operator registered instead is kept apart.
        if (payload.overrides && Object.keys(payload.overrides).length > 0) approval.applied = applied;
        const partner = state.partners.find(candidate => candidate.id === approval.partnerId);
        if (approval.kind === 'profile_change' && partner) {
          if (typeof applied.displayName === 'string') partner.displayName = applied.displayName;
          if ('logoUri' in applied) partner.logoUri = (applied.logoUri as string | null) ?? null;
        } else if (approval.kind === 'rate_limits_change' && partner) {
          // The limit is laid over the rate limits of the group: every edge of the partner is served it.
          for (const edge of state.edges.filter(candidate => candidate.partnerId === partner.id)) {
            edge.rateLimitPolicies = { ...(edge.rateLimitPolicies ?? { policies: [], replicas: 1 }), nativeStart: applied.nativeStart } as typeof edge.rateLimitPolicies;
          }
        } else if (partner) {
          const client = (state.clients[partner.tenantId] ?? []).find(candidate => candidate.id === approval.targetId);
          if (client) {
            client.approval = 'approved';
            if (typeof applied.clientName === 'string') client.clientName = { ...client.clientName, en: applied.clientName };
            if (Array.isArray(applied.redirectUris)) client.redirectUris = applied.redirectUris as string[];
            if (Array.isArray(applied.scope)) client.scope = applied.scope as string[];
            if ('logoUri' in applied) client.logoUri = (applied.logoUri as string | null) ?? null;
          }
        }
      } else if (approval.kind === 'client_create') {
        const partner = state.partners.find(candidate => candidate.id === approval.partnerId);
        const client = partner && (state.clients[partner.tenantId] ?? []).find(candidate => candidate.id === approval.targetId);
        if (client) client.approval = 'rejected';
      }
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/forms/previews' && method === 'GET') {
      if (state.formPreviews === null) {
        await route.fulfill({ status: 404, body: '' });
        return;
      }
      await route.fulfill(json({ previews: state.formPreviews }));
      return;
    }

    if (pathname === '/configuration/forms/locales') {
      if (method === 'GET') {
        await route.fulfill(json({ locales: state.formLocales }));
        return;
      }

      if (method === 'PUT') {
        const payload = body as { add?: FormLocaleDto[]; delete?: string[] };
        const removed = new Set(payload.delete ?? []);
        state.formLocales = state.formLocales.filter(locale => !removed.has(locale.code));
        for (const locale of payload.add ?? []) {
          if (!state.formLocales.some(existing => existing.code === locale.code)) {
            state.formLocales.push({ ...locale });
          }
        }
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/forms/active' && method === 'PUT') {
      const payload = body as { id: string; version: number };
      state.forms = state.forms.map(form =>
        form.id === payload.id ? { ...form, active: form.version === payload.version } : form,
      );
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/forms') {
      if (method === 'GET') {
        await route.fulfill(json({ forms: state.forms }));
        return;
      }

      if (method === 'PUT') {
        const payload = body as Omit<FormDto, 'version' | 'active'>;
        const versions = state.forms.filter(form => form.id === payload.id);
        const nextVersion = versions.reduce((max, form) => Math.max(max, form.version), 0) + 1;
        state.forms.push({
          id: payload.id,
          version: nextVersion,
          active: versions.length === 0,
          style: payload.style,
          jsSource: payload.jsSource,
          jsCompiled: payload.jsCompiled,
          localizations: payload.localizations,
          properties: payload.properties,
        });
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/themes/presets' && method === 'GET') {
      if (state.themePresets === null) {
        await route.fulfill({ status: 404, body: '' });
        return;
      }
      await route.fulfill(json({ presets: state.themePresets }));
      return;
    }

    if (pathname === '/configuration/themes/variables' && method === 'GET') {
      if (state.themeVariables === null) {
        await route.fulfill({ status: 404, body: '' });
        return;
      }
      await route.fulfill(json(state.themeVariables));
      return;
    }

    // What central renders: for a theme with tokens the base stylesheet, a line naming the tokens, then the theme's custom CSS; for a
    // theme stored with CSS only (no tokens) its CSS alone; then, when the request carries a client's overrides, a line naming them.
    if (pathname === '/configuration/themes/css' && method === 'POST') {
      const payload = body as { tokens?: ThemeTokensDto; css?: string; overrides?: ThemeOverridesDto };
      if (state.themeRenderError !== null) {
        await route.fulfill(json({ message: state.themeRenderError }, 500));
        return;
      }
      const overridden = payload.overrides && Object.keys(payload.overrides).length > 0
        ? `/* client overrides ${JSON.stringify(payload.overrides)} */`
        : '';
      if (!payload.tokens) {
        await route.fulfill(json({ css: [payload.css ?? '', overridden].filter(Boolean).join('\n'), generated: '' }));
        return;
      }
      const base = (state.themePresets ?? []).find(preset => preset.id === payload.tokens!.base);
      if (!base) {
        await route.fulfill(json({ message: `'${payload.tokens.base}' is not a built-in theme` }, 400));
        return;
      }
      const resolved = { ...base.tokens, ...(payload.tokens.overrides ?? {}) };
      const generated = `:root{--brand:${resolved.brand};--shape:${resolved.shape};--surface:${resolved.surface};--mode:${resolved.mode};--background:${resolved.background}}`;
      const variables = Object.entries(payload.tokens.variables ?? {});
      const own = variables.length > 0 ? `/* token overrides */:root{${variables.map(([name, value]) => `${name}:${typeof value === 'string' ? value : `light-dark(${value.light},${value.dark})`};`).join('')}}` : '';
      await route.fulfill(json({ css: [baseStylesheetMock, generated, own, payload.css ?? '', overridden].filter(Boolean).join('\n'), generated: [generated, own].filter(Boolean).join('\n') }));
      return;
    }

    if (pathname === '/configuration/themes') {
      if (method === 'GET') {
        const visible = state.themes.filter(theme => !theme.tenantId || theme.tenantId === tenantId);
        await route.fulfill(json({ themes: visible }));
        return;
      }

      if (method === 'POST') {
        const payload = body as ThemeDto;
        const scopedTenantId = payload.tenantId ?? null;
        if (state.themes.some(theme => theme.id === payload.id && (theme.tenantId ?? null) === scopedTenantId)) {
          await route.fulfill(json({ message: `Theme ${payload.id} already exists` }, 409));
          return;
        }

        state.themes.push({ id: payload.id, css: payload.css, tenantId: scopedTenantId, ...(payload.tokens ? { tokens: payload.tokens } : {}) });
        await route.fulfill({ status: 201, body: '' });
        return;
      }

      if (method === 'PUT') {
        const payload = body as { id: string; css: string; tokens?: ThemeTokensDto };
        const theme = state.themes.find(candidate => candidate.id === payload.id);
        if (!theme) {
          await route.fulfill(json({ message: `Theme ${payload.id} was not found` }, 404));
          return;
        }

        theme.css = payload.css;
        theme.tokens = payload.tokens ?? null;
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const id = url.searchParams.get('id');
        if (!id) {
          await route.fulfill(json({ message: 'Missing theme ID' }, 400));
          return;
        }
        state.themes = state.themes.filter(theme => theme.id !== id);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname.startsWith('/configuration/themes/') && method === 'DELETE') {
      const themeId = decodeURIComponent(pathname.substring('/configuration/themes/'.length));
      state.themes = state.themes.filter(theme => theme.id !== themeId);
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/locales') {
      if (method === 'GET') {
        await route.fulfill(json({ locales: state.locales }));
        return;
      }

      if (method === 'PUT') {
        const payload = body as { add?: LocaleDto[]; delete?: string[] };
        const currentLocales = new Map(state.locales.map(locale => [locale.code, locale]));
        for (const locale of payload.add ?? []) {
          const missing = state.localeActivationMissing[locale.code] ?? [];
          if (locale.active && !currentLocales.get(locale.code)?.active && missing.length > 0) {
            await route.fulfill(json({ locale: locale.code, missing }, 400));
            return;
          }
        }
        const removed = new Set(payload.delete ?? []);
        state.locales = state.locales.filter(locale => !removed.has(locale.code));
        for (const locale of payload.add ?? []) {
          const existing = state.locales.find(candidate => candidate.code === locale.code);
          if (existing) {
            existing.name = locale.name;
            existing.active = locale.active;
            existing.isDefault = locale.isDefault;
          } else {
            state.locales.push({ ...locale });
          }
        }
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/locales/default' && method === 'PUT') {
      const payload = body as { code: string };
      state.locales = state.locales.map(locale => ({ ...locale, isDefault: locale.code === payload.code }));
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/configuration/challenges/otp-templates') {
      if (method === 'GET') {
        await route.fulfill(json({ templates: state.otpTemplates[tenantId] ?? [] }));
        return;
      }

      if (method === 'PUT') {
        const payload = body as OtpTemplateDto;
        const templates = state.otpTemplates[payload.tenantId] ?? [];
        const existing = templates.find(template => template.id === payload.id && template.purpose === payload.purpose && template.channel === payload.channel);
        if (existing) {
          existing.localizations = { ...payload.localizations };
          existing.purpose = payload.purpose;
          existing.channel = payload.channel;
        } else {
          templates.push({
            id: payload.id,
            tenantId: payload.tenantId,
            localizations: { ...payload.localizations },
            purpose: payload.purpose,
            channel: payload.channel,
          });
        }
        state.otpTemplates[payload.tenantId] = templates;
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const payload = body as { id: string; tenantId: string; purpose: string; channel: 'sms' | 'email' };
        state.otpTemplates[payload.tenantId] = (state.otpTemplates[payload.tenantId] ?? [])
          .filter(template => !(template.id === payload.id && template.purpose === payload.purpose && template.channel === payload.channel));
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/challenges/challenge-settings') {
      if (method === 'GET') {
        const settings = { ...(state.challengeSettings[tenantId] ?? defaultChallengeSettings(tenantId)), securityProfile: profileOf(state, tenantId) };
        await route.fulfill(json({ settings }));
        return;
      }

      if (method === 'PUT') {
        const payload = body as ChallengeSettingsDto;
        // Central requires both members on PUT, so a console that forgets them fails here.
        if (!payload.emailRegistration || !Array.isArray(payload.defaultRoles) || payload.defaultRoles.length === 0) {
          await route.fulfill({ status: 400, contentType: 'application/json', body: JSON.stringify({ message: 'emailRegistration and defaultRoles are required' }) });
          return;
        }
        // Central refuses one logo file without the other: a single file would vanish on one scheme.
        if (!payload.logoLight !== !payload.logoDark) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'logoLight and logoDark must be set or cleared together' });
          return;
        }
        state.challengeSettings[payload.tenantId] = {
          ...clone(payload),
          securityProfile: profileOf(state, payload.tenantId),
          passwordRegex: payload.passwordRegex ?? null,
          passkeySettings: payload.passkeySettings ?? null,
          requireDpopNonce: payload.requireDpopNonce ?? false,
          signingKeyId: payload.signingKeyId ?? null,
          mtlsCertificateHeader: payload.mtlsCertificateHeader ?? null,
          logoLight: payload.logoLight ?? null,
          logoDark: payload.logoDark ?? null,
          // Absent keeps what is stored, and on a first save the defaults: the log on, without the refreshes.
          auditSettings: payload.auditSettings ?? state.challengeSettings[payload.tenantId]?.auditSettings ?? { log: true, tokenRefresh: false },
        };
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'PATCH') {
        // Central's merge patch (RFC 7396) of the record's members: absent keeps the stored value, a value replaces it,
        // null clears an optional member. The mock refuses what central refuses, so a console that sends the whole
        // record back, a null for a required member or a misspelt key fails here as it would there.
        const payload = body as Record<string, unknown> & { tenantId?: string };
        const optional = new Set(['sessionIdleTtlSeconds', 'acrVocabulary', 'mtlsCertificateHeader', 'mtlsCertificateEncoding', 'signingKeyId', 'logoLight', 'logoDark']);
        const members = new Set([
          'tenantId', 'phoneRegions', 'emailRegistration', 'defaultRoles', 'submissionLimits', 'otpLength', 'otpResendAfter', 'passkeySettings',
          'authConversationTtlSeconds', 'sessionTtlSeconds', 'sessionIdleTtlSeconds', 'userAgentTtlSeconds', 'ipHeader', 'acrVocabulary',
          'postLogoutRedirectUris', 'requireDpopNonce', 'mtlsCertificateHeader', 'mtlsCertificateEncoding', 'signingKeyId',
          'clientAssertionMaxLifetimeSeconds', 'securityProfile', 'logoLight', 'logoDark', 'auditSettings',
        ]);
        const stored = payload.tenantId ? state.challengeSettings[payload.tenantId] : undefined;
        if (!stored) {
          await route.fulfill({ status: 404, body: '' });
          return;
        }
        const unknown = Object.keys(payload).find(key => !members.has(key));
        const cleared = Object.keys(payload).find(key => key !== 'tenantId' && payload[key] === null && !optional.has(key));
        if (unknown || cleared) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: unknown ? `Unknown key ${unknown}` : `${cleared} cannot be cleared: it is not optional` });
          return;
        }
        const merged = { ...stored, ...clone(payload) } as ChallengeSettingsDto;
        if (!merged.logoLight !== !merged.logoDark) {
          await route.fulfill({ status: 400, contentType: 'text/plain', body: 'logoLight and logoDark must be set or cleared together' });
          return;
        }
        state.challengeSettings[merged.tenantId] = merged;
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/jwks') {
      if (method === 'GET') {
        await route.fulfill(json({ keys: state.jwksKeys }));
        return;
      }

      if (method === 'POST' || method === 'PUT') {
        const payload = body as JwksKeyDto;
        const existing = state.jwksKeys.findIndex(key => key.kid === payload.kid);
        if (method === 'POST' && existing >= 0) {
          await route.fulfill(json({ message: `Key ${payload.kid} already exists` }, 409));
          return;
        }
        if (existing >= 0) state.jwksKeys[existing] = clone(payload);
        else {
          state.jwksKeys = [...state.jwksKeys, clone(payload)];
          // A pasted key is its public half: central can verify with it, not sign.
          state.jwksKeySummaries = [...state.jwksKeySummaries, { kid: payload.kid, algorithm: payload.alg ?? null, keyType: payload.kty, curve: null, canSign: false }];
        }
        await route.fulfill({ status: method === 'POST' ? 201 : 204, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const kid = url.searchParams.get('kid');
        state.jwksKeys = state.jwksKeys.filter(key => key.kid !== kid);
        state.jwksKeySummaries = state.jwksKeySummaries.filter(key => key.kid !== kid);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/configuration/jwks/keys') {
      if (method === 'GET') {
        await route.fulfill(json({ keys: state.jwksKeySummaries }));
        return;
      }
    }

    if (pathname === '/configuration/jwks/generate') {
      if (method === 'POST') {
        const alg = url.searchParams.get('alg') ?? 'PS256';
        const kid = `generated-${alg.toLowerCase()}`;
        state.jwksKeys = [...state.jwksKeys, { kid, kty: alg === 'ES256' ? 'EC' : 'RSA', alg, use: 'sig' }];
        state.jwksKeySummaries = [...state.jwksKeySummaries, {
          kid,
          algorithm: alg,
          keyType: alg === 'ES256' ? 'EC' : 'RSA',
          curve: alg === 'ES256' ? 'P-256' : null,
          canSign: true,
        }];
        await route.fulfill(json({ kid, alg }, 201));
        return;
      }
    }

    if (pathname === '/configuration/server-metadata') {
      if (method === 'GET') {
        await route.fulfill(json(state.serverMetadata));
        return;
      }

      if (method === 'POST') {
        state.serverMetadata = clone(body as Record<string, unknown>);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    // Moving part of a cell: the refusals of central in the order it applies them, as `{"error": code}`.
    if (pathname === '/configuration/cells/rebalance' && method === 'POST') {
      const payload = body as { from: string; to?: string; count: number };
      const refuse = (status: number, answer: Record<string, unknown>) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(answer) });
      if (!Number.isInteger(payload.count) || payload.count < 1) return refuse(400, { error: 'invalid_count' });
      const from = state.cells.find(cell => cell.id === payload.from);
      const to = payload.to ? state.cells.find(cell => cell.id === payload.to) : undefined;
      if (!from || (payload.to && !to)) return refuse(404, { error: 'cell_unknown' });
      if (payload.to === payload.from) return refuse(400, { error: 'same_cell' });
      const partitionOf = (cell: CellDto) => state.regions.find(region => region.id === cell.regionId)?.partitionId;
      if (to && partitionOf(to) !== partitionOf(from)) return refuse(400, { error: 'other_partition' });
      if (from.state === 'draining') return refuse(409, { error: 'drain_running' });
      const takers = state.cells.filter(cell => cell.id !== from.id && cell.state === 'open' && cell.weight > 0 && partitionOf(cell) === partitionOf(from));
      if (to ? to.state !== 'open' : takers.length === 0) return refuse(409, { error: 'target_not_open' });
      if (state.rebalances.some(rebalance => rebalance.from === from.id && rebalance.state === 'running')) return refuse(409, { error: 'rebalance_running' });
      const targets = to ? [to] : takers;
      if (from.silent || targets.every(target => target.silent)) return refuse(503, { error: 'cell_unavailable' });
      const differing = [...new Set(targets.flatMap(target => [...(from.settingsDiffer ?? []), ...(target.settingsDiffer ?? [])]))].sort();
      if (differing.length && targets.every(target => (target.settingsDiffer?.length ?? 0) > 0 || (from.settingsDiffer?.length ?? 0) > 0)) {
        return refuse(409, { error: 'cell_settings_differ', settings: differing });
      }
      const now = new Date().toISOString();
      const id = `00000000-0000-7000-8000-${String(state.rebalances.length + 1).padStart(12, '0')}`;
      state.rebalances = [{ id, from: from.id, ...(to ? { to: to.id } : {}), count: payload.count, moved: 0, failed: 0, remaining: payload.count, state: 'running', startedAt: now, updatedAt: now },
        ...state.rebalances];
      await route.fulfill(json({ id }, 202));
      return;
    }

    if (pathname === '/configuration/cells/rebalances' && method === 'GET') {
      const limit = Number(url.searchParams.get('limit') ?? 100);
      await route.fulfill(json({ rebalances: state.rebalances.slice(0, limit) }));
      return;
    }

    if (pathname === '/configuration/cells/rebalances' && method === 'DELETE') {
      const found = state.rebalances.find(rebalance => rebalance.id === url.searchParams.get('id'));
      if (!found || found.state !== 'running') {
        await route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'rebalance_not_running' }) });
        return;
      }
      found.state = 'stopped';
      found.updatedAt = new Date().toISOString();
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    await route.fulfill(json({ message: `No mock handler for ${method} ${pathname}` }, 404));
  });

  await page.route('**/antifraud/**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = backendPath(url.pathname);
    const method = request.method();
    const body = readBody(request);

    if (!pathname.startsWith('/antifraud/')) {
      await route.fallback();
      return;
    }
    requests.push({ method, pathname, searchParams: Object.fromEntries(url.searchParams.entries()), body });

    if (pathname === '/antifraud/settings' && method === 'GET') {
      await route.fulfill(json(state.antifraudSettings));
      return;
    }
    if (pathname === '/antifraud/settings/cells' && method === 'GET') {
      await route.fulfill(json({ cells: state.cellLimits }));
      return;
    }
    if (pathname === '/antifraud/settings/cells' && method === 'PUT') {
      const payload = body as { cellId: string; limits: Record<string, unknown> };
      if (state.cellLimitsRejection) {
        await route.fulfill({ status: 400, contentType: 'text/plain', body: state.cellLimitsRejection });
        return;
      }
      if (!state.cells.some(cell => cell.id === payload.cellId)) {
        await route.fulfill({ status: 400, contentType: 'text/plain', body: `cell '${payload.cellId}' is not registered` });
        return;
      }
      state.cellLimits = [...state.cellLimits.filter(entry => entry.cellId !== payload.cellId), { cellId: payload.cellId, limits: payload.limits }];
      await route.fulfill(json({ cellId: payload.cellId, limits: payload.limits }));
      return;
    }
    if (pathname === '/antifraud/settings/cells' && method === 'DELETE') {
      const payload = body as { cellId: string };
      if (!state.cellLimits.some(entry => entry.cellId === payload.cellId)) {
        await route.fulfill({ status: 404, body: '' });
        return;
      }
      state.cellLimits = state.cellLimits.filter(entry => entry.cellId !== payload.cellId);
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    await route.fulfill(json({ message: `No mock handler for ${method} ${pathname}` }, 404));
  });

  await page.route('**/users**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = backendPath(url.pathname);
    const method = request.method();
    const body = readBody(request);

    if (!pathname.startsWith('/users')) {
      await route.fallback();
      return;
    }

    requests.push({
      method,
      pathname,
      searchParams: Object.fromEntries(url.searchParams.entries()),
      body,
    });

    // The record as central answers it: the cell the directory places the user in (the new one from the flip on), the latest move,
    // and no identifiers or claims while the old cell is not answering for the user.
    const userToRecord = (user: UserDto) => {
      const move = state.moves.find(candidate => candidate.userId === user.id) ?? null;
      const cell = move && (move.phase === 'flipped' || move.phase === 'kept' || move.phase === 'done') ? move.to : state.userCells[user.id] ?? null;
      const leaving = move !== null && (move.phase === 'leaving' || move.phase === 'exported' || move.phase === 'arrived');
      return {
        id: user.id,
        ...(!leaving && user.email !== undefined ? { email: user.email } : {}),
        ...(!leaving && user.phone !== undefined ? { phone: user.phone } : {}),
        ...(!leaving && user.login !== undefined ? { login: user.login } : {}),
        claims: leaving ? {} : user.claims ?? {},
        cell,
        move,
      };
    };

    if (pathname === '/users/audit' && method === 'GET') {
      const audit = state.userAudit[url.searchParams.get('id') ?? ''] ?? { events: [] };
      if (audit.delayMs) await new Promise(resolve => setTimeout(resolve, audit.delayMs));
      if (audit.status) {
        await route.fulfill({ status: audit.status, body: audit.body ?? '' });
        return;
      }
      const now = audit.now ? Date.parse(audit.now) : Date.now();
      const retentionFrom = audit.retentionFrom ?? new Date(now - 7 * 86_400_000).toISOString();
      const asked = (name: string) => {
        const value = url.searchParams.get(name);
        return value ? Date.parse(value) : null;
      };
      const from = Math.max(asked('from') ?? Date.parse(retentionFrom), Date.parse(retentionFrom));
      const to = Math.min(asked('to') ?? now, now);
      if (to < from) {
        await route.fulfill({ status: 400, body: 'audit_window_reversed: to is before from' });
        return;
      }
      const cursor = url.searchParams.get('cursor');
      const [cursorAt, cursorId] = cursor ? atob(cursor).split('|') : [null, null];
      const limit = Math.min(Number(url.searchParams.get('limit') ?? 100) || 100, 500);
      const at = (event: Record<string, unknown>) => Date.parse(String(event.at));
      const inWindow = audit.events.filter(event => at(event) >= from && at(event) <= to
        && (cursorAt === null || at(event) < Number(cursorAt) || (at(event) === Number(cursorAt) && String(event.id) < String(cursorId))));
      const page = inWindow.slice(0, limit);
      const last = page[page.length - 1];
      await route.fulfill(json({
        userId: url.searchParams.get('id'),
        window: { from: new Date(from).toISOString(), to: new Date(to).toISOString(), retentionFrom },
        ...(cursor || !audit.summary ? {} : { summary: audit.summary }),
        events: page,
        ...(inWindow.length > limit && last ? { nextCursor: btoa(`${at(last)}|${String(last.id)}`) } : {}),
        partial: audit.partial ?? [],
        ...(audit.truncated ? { truncated: true } : {}),
        ...(audit.cells ? { cells: audit.cells, olderCellsOmitted: audit.olderCellsOmitted ?? false } : {}),
      }));
      return;
    }

    // Per-user writes while the user has a move that is not finished (`409 user_moving`).
    if (['/users', '/users/claims', '/users/roles'].includes(pathname) && method === 'PATCH') {
      const userId = (body as { id?: string; userId?: string } | null)?.id ?? (body as { userId?: string } | null)?.userId;
      if (userId && state.movingUsers.includes(userId)) {
        await route.fulfill({ status: 409, contentType: 'text/plain', body: 'the user is being moved to another cell, try again when the move is over' });
        return;
      }
    }

    if (pathname === '/users') {
      if (method === 'GET') {
        const id = url.searchParams.get('id');
        const email = url.searchParams.get('email');
        const phone = url.searchParams.get('phone');
        const login = url.searchParams.get('login');
        const matches = state.users.filter(user => {
          if (id) return user.id === id;
          if (email) return user.email === email;
          if (phone) return user.phone === phone;
          if (login) return user.login === login;
          return false;
        });
        if (matches.length === 0) {
          await route.fulfill({ status: 404, body: '' });
          return;
        }
        await route.fulfill(json({ users: matches.map(userToRecord) }));
        return;
      }

      if (method === 'POST') {
        const payload = body as { email?: string; phone?: string; login?: string };
        const conflict = state.users.some(user =>
          (payload.email && user.email === payload.email) ||
          (payload.phone && user.phone === payload.phone) ||
          (payload.login && user.login === payload.login),
        );
        if (conflict) {
          await route.fulfill(json({ message: 'User already exists' }, 409));
          return;
        }
        const generatedId = `00000000-0000-0000-0000-${String(state.users.length + 1).padStart(12, '0')}`;
        state.users.push({
          id: generatedId,
          email: payload.email,
          phone: payload.phone,
          login: payload.login,
          claims: {},
          rolesByTenant: {},
        });
        await route.fulfill(json({ id: generatedId }, 201));
        return;
      }

      if (method === 'DELETE') {
        const id = url.searchParams.get('id') ?? '';
        const index = state.users.findIndex(candidate => candidate.id === id);
        if (index < 0) {
          await route.fulfill(json({ message: `User ${id} not found` }, 404));
          return;
        }
        state.users.splice(index, 1);
        await route.fulfill({ status: 204, body: '' });
        return;
      }

      if (method === 'PATCH') {
        const payload = body as { id: string; email?: string | null; phone?: string | null; login?: string | null };
        const user = state.users.find(candidate => candidate.id === payload.id);
        if (!user) {
          await route.fulfill(json({ message: `User ${payload.id} not found` }, 404));
          return;
        }
        const taken = state.users.some(other => other.id !== user.id && (
          (payload.email && other.email === payload.email) ||
          (payload.phone && other.phone === payload.phone) ||
          (payload.login && other.login === payload.login)));
        if (taken) {
          await route.fulfill(json({ message: 'Identifier already taken' }, 409));
          return;
        }
        if (payload.email !== undefined) user.email = payload.email ?? undefined;
        if (payload.phone !== undefined) user.phone = payload.phone ?? undefined;
        if (payload.login !== undefined) user.login = payload.login ?? undefined;
        await route.fulfill({ status: 202, body: '' });
        return;
      }
    }

    if (pathname === '/users/move' && method === 'POST') {
      const payload = body as { userId: string; cell: string };
      // every refusal is JSON with a closed `error` code, as central answers
      const refuse = (status: number, error: string) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify({ error }) });
      if (!state.users.some(candidate => candidate.id === payload.userId)) return refuse(404, 'user_not_found');
      if (state.moves.some(move => move.userId === payload.userId && move.phase !== 'done' && move.phase !== 'failed')) return refuse(409, 'move_in_progress');
      const from = state.userCells[payload.userId];
      if (!from) return refuse(400, 'user_without_cell');
      const target = state.cells.find(cell => cell.id === payload.cell);
      if (!target) return refuse(400, 'target_cell_not_registered');
      if (target.id === from) return refuse(400, 'same_cell');
      const regionOf = (cellId: string) => state.regions.find(region => region.id === state.cells.find(cell => cell.id === cellId)?.regionId);
      if (regionOf(from)?.partitionId !== regionOf(target.id)?.partitionId) return refuse(400, 'other_partition');
      if (target.state === 'draining') return refuse(400, 'target_cell_draining');
      if (target.retirement) return refuse(409, 'target_cell_retiring');
      const source = state.cells.find(cell => cell.id === from);
      const refuseJson = (status: number, answer: Record<string, unknown>) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(answer) });
      if (source?.silent || target.silent) return refuseJson(503, { error: 'cell_unavailable' });
      const differing = [...new Set([...(source?.settingsDiffer ?? []), ...(target.settingsDiffer ?? [])])].sort();
      if (differing.length) return refuseJson(409, { error: 'cell_settings_differ', settings: differing });
      const now = new Date().toISOString();
      state.moves = [{ userId: payload.userId, moveId: `move-${state.moves.length + 1}`, from, to: target.id, phase: 'leaving', reason: 'admin', startedAt: now, updatedAt: now, attempts: 0 },
        ...state.moves.filter(move => move.userId !== payload.userId)];
      await route.fulfill({ status: 202, body: '' });
      return;
    }

    // What an operator does with a move parked at `flipped` (the new cell keeps refusing the keep): `redeliver` hands the rows over again, `retry` makes it due now.
    if (pathname === '/users/moves/resolve' && method === 'POST') {
      const payload = body as { userId: string; moveId: string; action: 'redeliver' | 'retry' };
      const refuse = (status: number, error: string, more: Record<string, unknown> = {}) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify({ error, ...more }) });
      const move = state.moves.find(candidate => candidate.userId === payload.userId);
      if (!move) return refuse(404, 'move_not_found');
      if (move.moveId !== payload.moveId) return refuse(409, 'move_changed');
      if (move.phase !== 'flipped' || move.error !== 'keep_failed') return refuse(409, 'move_not_parked');
      if (payload.action === 'redeliver' && state.redeliveryFails) return refuse(502, 'redelivery_failed', { reason: state.redeliveryFails });
      // the target keeps the arrival now: the move completes
      state.moves = state.moves.map(candidate => candidate.userId === payload.userId
        ? { ...candidate, phase: 'done', attempts: 0, error: undefined, updatedAt: new Date().toISOString() } : candidate);
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/users/moves' && method === 'GET') {
      const cell = url.searchParams.get('cell');
      const phase = url.searchParams.get('phase');
      const limit = Number(url.searchParams.get('limit') ?? 100);
      const moves = state.moves
        .filter(move => (!cell || move.from === cell || move.to === cell) && (!phase || move.phase === phase))
        .slice(0, limit);
      await route.fulfill(json({ moves }));
      return;
    }

    if (pathname === '/users/claims' && method === 'PATCH') {
      const payload = body as { id: string; claims: Record<string, unknown> };
      const user = state.users.find(candidate => candidate.id === payload.id);
      if (!user) {
        await route.fulfill(json({ message: `User ${payload.id} not found` }, 404));
        return;
      }
      const next = { ...user.claims };
      for (const [key, value] of Object.entries(payload.claims)) {
        if (value === null) delete next[key];
        else next[key] = value;
      }
      user.claims = next;
      await route.fulfill({ status: 202, body: '' });
      return;
    }

    if (pathname === '/users/roles') {
      if (method === 'GET') {
        const id = url.searchParams.get('id') ?? '';
        const tenantId = url.searchParams.get('tenantId') ?? '';
        const user = state.users.find(candidate => candidate.id === id);
        const roles = user?.rolesByTenant?.[tenantId] ?? [];
        await route.fulfill(json({ roles }));
        return;
      }

      if (method === 'PATCH') {
        const payload = body as { userId: string; tenantId: string; add: string[]; remove: string[] };
        const user = state.users.find(candidate => candidate.id === payload.userId);
        if (!user) {
          await route.fulfill(json({ message: `User ${payload.userId} not found` }, 404));
          return;
        }
        user.rolesByTenant = user.rolesByTenant ?? {};
        const current = new Set(user.rolesByTenant[payload.tenantId] ?? []);
        for (const roleId of payload.remove) current.delete(roleId);
        for (const roleId of payload.add) current.add(roleId);
        user.rolesByTenant[payload.tenantId] = [...current];
        await route.fulfill({ status: 202, body: '' });
        return;
      }
    }

    if (pathname === '/users/sessions') {
      if (method === 'GET') {
        const id = url.searchParams.get('id') ?? '';
        const user = state.users.find(candidate => candidate.id === id);
        if (!user) {
          await route.fulfill(json({ message: `User ${id} not found` }, 404));
          return;
        }
        await route.fulfill(json(user.sessions ?? []));
        return;
      }

      if (method === 'DELETE') {
        // Mirrors central: `userId` alone signs the user out everywhere (and revokes every
        // refresh token); `id` with `sessionId` ends that one session, 404 for a foreign one.
        const sessionId = url.searchParams.get('sessionId');
        if (sessionId) {
          const user = state.users.find(candidate => candidate.id === url.searchParams.get('id'));
          const session = user?.sessions?.find(candidate => candidate.publicId === sessionId);
          if (!user || !session) {
            await route.fulfill(json({ message: 'Session not found' }, 404));
            return;
          }
          user.sessions = (user.sessions ?? []).filter(candidate => candidate.publicId !== sessionId);
          endedSession(user, session);
          await route.fulfill({ status: 204, body: '' });
          return;
        }
        const userId = url.searchParams.get('userId') ?? '';
        const user = state.users.find(candidate => candidate.id === userId);
        if (user) {
          (user.sessions ?? []).forEach(session => endedSession(user, session));
          user.sessions = [];
          user.refreshTokens = [];
        }
        await route.fulfill({ status: 202, body: '' });
        return;
      }
    }

    if (pathname === '/users/user-agents') {
      if (method === 'GET') {
        // Mirrors central: every remembered user agent with the live session under it, `session: null` once signed out.
        const id = url.searchParams.get('id') ?? '';
        const user = state.users.find(candidate => candidate.id === id);
        if (!user) {
          await route.fulfill(json({ message: `User ${id} not found` }, 404));
          return;
        }
        const agents = user.userAgents ?? [];
        const devices = agents.map(({ endedSessionIds, ...userAgent }) => {
          const session = (user.sessions ?? []).find(candidate => candidate.userAgent?.id === userAgent.id) ?? null;
          return { userAgent, session, endedSessionIds: session ? [] : (endedSessionIds ?? []) };
        });
        // A live session whose user agent row is gone is listed without one.
        const orphans = (user.sessions ?? [])
          .filter(session => !agents.some(agent => agent.id === session.userAgent?.id))
          .map(session => ({ session, endedSessionIds: [] as string[] }));
        await route.fulfill(json([...devices, ...orphans]));
        return;
      }

      if (method === 'DELETE') {
        // `userAgentId` that is not the user's: 404. Otherwise the agent, its session and the refresh
        // tokens bound to its sessions (live or ended) go.
        const user = state.users.find(candidate => candidate.id === url.searchParams.get('id'));
        const userAgentId = url.searchParams.get('userAgentId');
        const agent = user?.userAgents?.find(candidate => candidate.id === userAgentId);
        if (!user || !agent) {
          await route.fulfill(json({ message: 'User agent not found' }, 404));
          return;
        }
        const live = (user.sessions ?? []).filter(session => session.userAgent?.id === agent.id);
        const sessionIds = new Set([...live.map(session => session.publicId), ...(agent.endedSessionIds ?? [])]);
        user.sessions = (user.sessions ?? []).filter(session => session.userAgent?.id !== agent.id);
        user.refreshTokens = (user.refreshTokens ?? []).filter(token => !sessionIds.has(token.sessionId));
        user.userAgents = (user.userAgents ?? []).filter(candidate => candidate.id !== agent.id);
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/users/refresh-tokens') {
      if (method === 'GET') {
        const id = url.searchParams.get('id') ?? '';
        const user = state.users.find(candidate => candidate.id === id);
        if (!user) {
          await route.fulfill(json({ message: `User ${id} not found` }, 404));
          return;
        }
        await route.fulfill(json(user.refreshTokens ?? []));
        return;
      }

      if (method === 'DELETE') {
        const user = state.users.find(candidate => candidate.id === url.searchParams.get('id'));
        const clientId = url.searchParams.get('clientId');
        if (user) {
          user.refreshTokens = (user.refreshTokens ?? []).filter(token => token.clientId !== clientId);
        }
        await route.fulfill({ status: 204, body: '' });
        return;
      }
    }

    if (pathname === '/users/passkeys') {
      if (method === 'GET') {
        const id = url.searchParams.get('id') ?? '';
        const user = state.users.find(candidate => candidate.id === id);
        if (!user) {
          await route.fulfill(json({ message: `User ${id} not found` }, 404));
          return;
        }
        await route.fulfill(json({ passkeys: user.passkeys ?? [] }));
        return;
      }

      if (method === 'PATCH') {
        const payload = body as { userId: string; credentialId: string; name: string | null };
        const user = state.users.find(candidate => candidate.id === payload.userId);
        if (!user) {
          await route.fulfill(json({ message: `User ${payload.userId} not found` }, 404));
          return;
        }
        const passkey = (user.passkeys ?? []).find(candidate => candidate.id === payload.credentialId);
        if (!passkey) {
          await route.fulfill(json({ message: `Passkey ${payload.credentialId} not found` }, 404));
          return;
        }
        passkey.name = payload.name;
        await route.fulfill({ status: 202, body: '' });
        return;
      }

      if (method === 'DELETE') {
        const id = url.searchParams.get('id') ?? '';
        const credentialId = url.searchParams.get('credentialId') ?? '';
        const user = state.users.find(candidate => candidate.id === id);
        if (user) {
          user.passkeys = (user.passkeys ?? []).filter(passkey => passkey.id !== credentialId);
        }
        await route.fulfill({ status: 202, body: '' });
        return;
      }
    }

    if (pathname === '/users/password/reset' && method === 'POST') {
      const payload = body as { userId: string; channel: string | null };
      const user = state.users.find(candidate => candidate.id === payload.userId);
      if (!user) {
        await route.fulfill(json({ message: `User ${payload.userId} not found` }, 404));
        return;
      }
      // `show` is rejected in prod, mirroring central; otherwise it returns the plaintext.
      if (payload.channel === 'show') {
        if (state.myPermissions.isProd) {
          await route.fulfill(json({ message: 'Not Found' }, 404));
          return;
        }
        await route.fulfill(json({ password: 'Temp1234!' }));
        return;
      }
      await route.fulfill({ status: 204, body: '' });
      return;
    }

    if (pathname === '/users/limits/reset' && method === 'POST') {
      const payload = body as { userId: string };
      const user = state.users.find(candidate => candidate.id === payload.userId);
      if (!user) {
        await route.fulfill(json({ message: `User ${payload.userId} not found` }, 404));
        return;
      }
      await route.fulfill({ status: 202, body: '' });
      return;
    }

    await route.fulfill(json({ message: `No mock handler for ${method} ${pathname}` }, 404));
  });

  await page.route('**/permissions/me**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = backendPath(url.pathname);
    const method = request.method();

    if (pathname === '/permissions/me' && method === 'GET') {
      requests.push({ method, pathname, searchParams: Object.fromEntries(url.searchParams.entries()), body: undefined });
      await route.fulfill(json(state.myPermissions));
      return;
    }

    await route.fallback();
  });

  return { state, requests };
}