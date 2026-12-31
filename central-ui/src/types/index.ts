// Tenant
export interface Tenant {
  id: string;
  name: string;
  description?: string;
  /** The group of edges that serves the tenant: every edge of it syncs the tenant's configuration. */
  edgeGroupId?: string | null;
  /** Fixed when the tenant is created; `GET /configuration/tenants` reads it from the challenge settings. */
  securityProfile: SecurityProfile;
  /** The `kid` the tenant's tokens are signed with; `null` when it falls back to auth's configured key. */
  signingKeyId: string | null;
}

// Authorization Preset
export interface AuthorizationPreset {
  id: string;
  description: string;
  redirectUri: string;
  postLoginRedirectUri: string;
  postLogoutRedirectUri?: string;
  scope: string[];
  responseType: 'code' | 'code id_token';
  uiLocales?: string[];
  customParameters?: Record<string, string[]>;
  cookieDomain?: string;
  cookiePath?: string;
}

export type EmailRegistrationMode = 'closed' | 'open' | 'allowlist';

/**
 * `domains` is a blocklist in `open` mode and an allowlist in `allowlist` mode; `closed` stores
 * it but ignores it.
 */
export interface EmailRegistration {
  mode: EmailRegistrationMode;
  domains: string[];
  blockSubaddress: boolean;
}

// Authentication flow (cards: credential -> factor -> factor)
export type PrimaryCredential = 'email' | 'phone' | 'login';
export type OtpType = 'sms' | 'email';
export type AuthFactorType = 'otp' | 'password' | 'passkeyEnroll';

// A challenge the user can pass; used as the key/value type of the equivalences map.
export type PassedAuthFactor = 'otp' | 'password' | 'passkey';

export interface AuthFactor {
  type: AuthFactorType;
  required: boolean;
}

export interface AuthFlow {
  primaryCredentials: PrimaryCredential[];  // first card: one or more options the user can pick
  otpType: OtpType;                          // OTP delivery channel; selected for login + password flows
  inlinePassword: boolean;                  // first card: ask for password inline
  passkey: boolean;                         // first card: offer passkey
  factors: AuthFactor[];                    // subsequent challenge cards for the primary flow (0-2)
  passkeyFactors: AuthFactor[];             // subsequent challenge cards for the passkey flow (0-1)
  equivalents: Record<string, string[]>;    // challenge equivalences: a passed key-factor satisfies each listed value-factor
}

// Registration flow (self-service account creation)
// Consent screen shown before an authorization code is issued. Absent for first-party
// clients, which never prompt.
export interface ConsentFlow {
  allowPartial: boolean;  // let the user deselect optional scopes and grant a subset
  rememberDurationDays: number | null;  // how long a grant is reused; null = until revoked
  offlineAccessOptional: boolean;  // let the user deselect offline_access (no refresh token then)
  requiredScopes: string[];  // scopes the user cannot deselect (besides openid and offline_access)
}

// Whether a client can hold a secret. Chosen once, at creation: a web client is
// confidential and is issued one, a native client is public and never has one.
// Derived from authMethod ('none' is native, everything else is web) rather than stored
// under this name - see AuthMethod.
export type ClientType = 'web' | 'native';

// How a client authenticates at the token endpoint, as it registered. Only client_secret
// puts anything in the client's secret; every other method authenticates with a
// certificate, a signed assertion, or nothing at all, and issuing a secret alongside one of
// those would be a credential no endpoint ever reads.
export type AuthMethod = 'client_secret' | 'private_key_jwt' | 'tls_client_auth' | 'self_signed_tls_client_auth' | 'none';

// RFC 8705 section 2.1.2: which registered value a client's certificate is recognised by.
export type MtlsSubjectType = 'subject_dn' | 'san_dns' | 'san_uri' | 'san_ip' | 'san_email';

// RFC 8705: which of the two mutual-TLS client authentication methods a client registered.
// The two are alternatives, not settings of one method - see OAuthClientRecord.mtlsAuth.
export type MutualTlsAuth =
  | { type: 'tls_client_auth'; subjectType: MtlsSubjectType; subjectValue: string }
  | { type: 'self_signed_tls_client_auth' };

// OAuth Client
/** The registration wizard's combination, as the client was registered from it. Absent for a
 *  client registered before templates were stored, or through the API without naming one -
 *  neither has a template its current settings can be shown against. */
export interface ClientTemplate {
  kind: 'web' | 'device' | 'service';
}

/** Which profile a tenant's clients are held to. Chosen when the tenant is created. */
export type SecurityProfile = 'standard' | 'fapi2';

export interface OAuthClient {
  id: string;
  clientName: Record<string, string>;
  redirectUris: string[];
  scope: string[];
  clientType: ClientType;
  /** The stored source of truth behind clientType and behind whether a secret exists to
   *  rotate - see AuthMethod. */
  authMethod: AuthMethod;
  hasPreviousSecret: boolean;
  accessTokenTtl: number;
  refreshTokenTtl?: number;
  permissions: string[];
  theme: string;
  otpTemplateId?: string | null;
  authFlow: AuthFlow | null;
  frontChannelLogoutUri?: string | null;
  frontChannelLogoutSessionRequired: boolean;
  backChannelLogoutUri?: string | null;
  logoUri?: string | null;
  policyUri?: string | null;
  tosUri?: string | null;
  consentFlow?: ConsentFlow | null;
  /** RFC 9449 section 5.2: the client always uses DPoP, so a token request from it without a
   *  proof is refused rather than answered with a bearer token. */
  dpopBoundAccessTokens: boolean;
  /** RFC 9449 section 5.1: the signing algorithms a proof from this client may use, narrowing
   *  what the metadata document advertises. Empty or absent registers no narrowing. */
  dpopSigningAlgs?: string[];
  /** The modulus an RSA proof key from this client must reach. Absent leaves the RFC 7518
   *  section 3.3 floor of 2048 bits, which applies to every client regardless. */
  dpopMinRsaKeySize?: number | null;
  /** RFC 8705 section 2.1/2.2 mutual-TLS client authentication; absent when the client
   *  authenticates with a secret or private_key_jwt instead. */
  mtlsAuth?: MutualTlsAuth | null;
  /** RFC 8705 section 3.4: bind this client's access tokens to the certificate it presents,
   *  for a client that authenticates some other way. Implied - and redundant to set - when
   *  mtlsAuth is registered. */
  certificateBoundAccessTokens: boolean;
  /** RFC 7523 section 2.2 private_key_jwt, or RFC 8705 section 2.2 self_signed_tls_client_auth:
   *  the public keys this client registered, as the raw JWK Set document. Absent when the
   *  client uses neither. */
  jwks?: Record<string, unknown> | null;
  /** RFC 9101 section 10.5: the client states its authorization request in a request object
   *  it signed. Requires jwks - a request object is verified against no other keys. */
  requireSignedRequestObject: boolean;
  /** RFC 9126 section 6.2: the client pushes its authorization request to /par first. */
  requirePushedAuthorizationRequests: boolean;
  template?: ClientTemplate | null;
  /** What kind of client central says this is, which an update is sent to the endpoint of. Fixed for
   *  the client's life; absent for a client being built that has not been registered yet. */
  kind?: ClientTemplate['kind'];
  /** Creation only: edge authenticates as this client with a certificate central provisions, so
   *  there is no credential for the operator to register. A native app's edge enrols for it; a
   *  web client's is issued once, because its tokens are bound to the certificate and every
   *  replica has to present the same one. */
  edgeFronted?: boolean;
  /** When the registration was accepted, as an ISO-8601 instant; absent for a client the
   *  backend did not report one for. */
  createdAt?: string | null;
  /** Where the client stands when it obtains its mTLS certificate through EST (RFC 7030);
   *  absent or null when it does not. */
  est?: ClientEstState | null;
  /** What this client changes in the theme it uses (a partner app with its own brand); absent or
   *  null when it changes nothing. */
  themeOverrides?: ThemeOverrides | null;
  /** The partner that owns the client (#549); absent or null for a first-party client. */
  partnerId?: string | null;
  /** Where a partner-owned client stands with the operator; absent for a first-party client. */
  approval?: ClientApproval;
  tenantId?: string;  // Tenant scope (clients inherit edge from their tenant)
  authorizationPresets?: AuthorizationPreset[];
}

export type ClientApproval = 'pending' | 'approved' | 'rejected';

/** A client that obtains its certificate through EST: `pending` until its first certificate is
 *  issued, then when the latest one expires and, where chains end, when the chain does (renewing is
 *  refused from then until an operator extends it). */
export interface ClientEstState {
  pending: boolean;
  certificateExpiresAt?: string | null;
  chainEndsAt?: string | null;
}

// OTP Template
export interface OtpTemplateRecord {
  id: string;
  tenantId: string;
  localizations: Record<string, string>;
  purpose: string;
  channel: 'sms' | 'email';
}

export interface RateLimit {
  maxAttempts: number;
  windowSeconds: number;
}

export interface StepUpLimits {
  otpRequest: RateLimit[];
  otpSubmit: RateLimit[];
  passwordSubmit: RateLimit[];
  passkeyAssertion: RateLimit[];
  banDurationSeconds: number;
}

export interface SubmissionLimits {
  otpRequest: RateLimit[];
  otpSubmit: RateLimit[];
  passwordSubmit: RateLimit[];
  passkeyAssertion: RateLimit[];
  banDurationSeconds: number;
  /** Absent: step-up follows the sign-in limits (with its own counters). Present: replaces them for step-up. */
  stepUp?: StepUpLimits;
}

// Passkey (WebAuthn) settings
export interface PasskeySettings {
  rpId: string;
  rpName: string;
  origins: string[];
  userVerification: string;
}

// Challenge Settings
// How the reverse proxy in front of a tenant delivers a client certificate it terminated
// mTLS for. There's no standard header or encoding for this across proxies (nginx's
// `$ssl_client_escaped_cert`, Traefik's `passTLSClientCert`, cloud load balancers' own
// headers again), so `auth` has to be told which shape to expect.
export type MtlsCertificateEncoding = 'urlEncodedPem' | 'base64Der';

export interface PhoneRegion {
  /** ISO 3166-1 alpha-2, unique within the list. */
  region: string;
  /** '+' and 1-4 digits; several regions may share one. */
  dialCode: string;
  /** Digits after the dial code, 4..14; dial code digits + length <= 15. */
  length: number;
  /** Java regex matched in full against those digits. */
  regex: string;
  /** A number from this region may create an account by phone; no region listed means nobody can. */
  registration: boolean;
}

export interface ChallengeSettingsRecord {
  tenantId: string;
  /** The profile the tenant's clients are held to; fixed when the tenant is created. */
  securityProfile?: SecurityProfile;
  /** Order is the order the login form lists the codes; empty accepts any E.164 number. */
  phoneRegions: PhoneRegion[];
  /** Who may create an account by email; `closed` unless the tenant opted in. */
  emailRegistration?: EmailRegistration;
  /** Role ids granted to every self-registered account; at least one. */
  defaultRoles?: string[];
  submissionLimits: SubmissionLimits;
  otpLength: number;
  otpResendAfter: number;
  passkeySettings?: PasskeySettings | null;
  authConversationTtlSeconds: number;
  sessionTtlSeconds: number;
  sessionIdleTtlSeconds?: number | null;
  userAgentTtlSeconds: number;
  ipHeader: string;
  acrVocabulary?: Record<string, string[]> | null;
  postLogoutRedirectUris: string[];
  /** RFC 9449 section 8: whether a DPoP proof from one of this tenant's clients must carry a
   * nonce the authorization server issued. */
  requireDpopNonce: boolean;
  mtlsCertificateHeader?: string | null;
  mtlsCertificateEncoding?: MtlsCertificateEncoding | null;
  /** The `kid` of the JWKS key this tenant's tokens are signed with. Null means no key was
   * selected, leaving auth to sign with its own configured private key. */
  signingKeyId?: string | null;
  /** RFC 7523 section 3: how far into the future a `private_key_jwt` client assertion from
   * one of this tenant's clients may set its `exp`. */
  clientAssertionMaxLifetimeSeconds?: number;
  /** The tenant's logo above its sign-in card: the file for the light colour scheme (dark artwork) and the one for the
   * dark scheme (light artwork). Both or neither. */
  logoLight?: string | null;
  logoDark?: string | null;
  /** What the tenant's audit log records; central answers the defaults for a tenant that has not chosen. */
  auditSettings?: AuditSettings;
}

/** The two switches of a tenant's audit log, sent and stored as one object. */
export interface AuditSettings {
  /** Off, none of the tenant's events is recorded. Events that belong to no tenant are recorded either way. */
  log: boolean;
  /** Whether a refresh_token grant is an event of the log. Refusals and the reuse of a refresh token are recorded either way. */
  tokenRefresh: boolean;
}

/** The members of a challenge-settings record a PATCH names: absent keeps the stored value, a value replaces it, `null`
 * clears an optional member. The tenant is named beside them and the profile cannot be patched. */
export type ChallengeSettingsChanges = Partial<Omit<ChallengeSettingsRecord, 'tenantId' | 'securityProfile'>>;

// One row of the JWKS key list: what a key is published as, and whether central holds the
// private half needed to sign with it. Never carries the key material itself.
export interface JwksKeySummary {
  kid: string;
  algorithm?: string | null;
  keyType?: string | null;
  curve?: string | null;
  canSign: boolean;
}

// Global (non-tenant-scoped) password policy
export interface SystemSettingsRecord {
  passwordRegex: string;
  passwordHistorySize: number;
  passwordNumDifferent: number;
}

// A registered passkey credential for a user
export interface PasskeyInfo {
  id: string;
  name?: string | null;
  deviceType: string;
  transports: string[];
  backedUp: boolean;
  backupEligible: boolean;
  lastUsedAt?: string | null;
  createdAt: string;
}

// OAuth Scope
export interface OAuthScope {
  id: string;
  description: Record<string, string>; // e.g., { "en": "User profile data", "ru": "Данные профиля" }
  claims: OAuthClaim[];
}

// OAuth Claim
export interface OAuthClaim {
  id: string;
  scopeId: string;
  description: Record<string, string>;
}

// RFC 9396 authorization detail type: a registered `type` value clients may request in
// `authorization_details`, and the JSON Schema (2020-12) its objects are validated against.
export interface AuthorizationDetailType {
  type: string;
  description: Record<string, string>;
  schema: Record<string, unknown>;
}

// CEL-based authorization and request injection
export type InjectTarget = 'header' | 'query' | 'body';

export interface InjectRule {
  target: InjectTarget;
  name: string;
  expression: string;
}

// Permission
export interface Permission {
  id: string;  // Renamed from "permission"
  description: Record<string, string>;
  endpointIds?: ResourceEndpointId[];
  resource?: string;
  deprecated?: boolean;
}

// Helper to extract category from permission string
export function getPermissionCategory(permissionId: string): string {
  const parts = permissionId.split(':');
  return parts.length > 1 ? parts[0] : 'other';
}

// Role
export interface Role {
  id: string;
  description: Record<string, string>;
  active: boolean;
  permissions: Permission[];
  deletionInitiatedAt?: string;
  createdAt: string;
  updatedAt: string;
}

export type ResourceEndpointId = string | number;

export interface ResourceEndpoint {
  id: ResourceEndpointId;
  method: string;
  path: string;
  fetchUserInfo: boolean;
  allow?: string;
  inject: InjectRule[];
  stepUpCondition?: string;
  stepUpAcr?: string;
  maxAge?: number;
  /** A limit on how often this endpoint is called, checked by the edge with its own policies (the smallest wins). Absent: none. */
  rateLimit?: DeclaredRateLimit;
}

export interface Resource {
  resourceId: string;
  resource: string;
  audience: string[];
  endpoints: ResourceEndpoint[];
  // Internal resources carry a secret edge authenticates with (Basic auth) instead
  // of forwarding the caller's own access token. Public resources have neither.
  hasSecret: boolean;
  hasPreviousSecret: boolean;
  /** What the resource lets each of its audience clients take, one per client; absent when it sets none. */
  audienceRateLimits?: AudienceRateLimit[];
  /** The partner that owns the resource; absent or null for a first-party one. */
  partnerId?: string | null;
}

// Pagination
export interface PaginationParams {
  offset: number;
  limit: number;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  offset: number;
  limit: number;
}

// Edge
export type { OverloadPolicy } from '../utils/overload-policy';
import type { OverloadPolicy } from '../utils/overload-policy';
export type { AccessLogPolicy } from '../utils/access-log-policy';
import type { AccessLogPolicy } from '../utils/access-log-policy';
export type { RateLimitPolicies, RateLimitPolicy } from '../utils/rate-limit-policies';
export type { AudienceRateLimit, DeclaredRateLimit } from '../utils/declared-rate-limit';
import type { AudienceRateLimit, DeclaredRateLimit } from '../utils/declared-rate-limit';
import type { RateLimitPolicies } from '../utils/rate-limit-policies';
import type { VariableValue } from '../utils/theme-variables';
export interface Edge {
  id: string;
  hasOldKey?: boolean;  // True if old key exists during rotation
  requireDpopNonce: boolean;  // RFC 9449 section 9 on the calls this edge proxies
  overloadPolicy?: OverloadPolicy;  // absent when none is set: the edge uses its deployment's values
  accessLogPolicy?: AccessLogPolicy;  // absent when none is set: the edge uses its built-in defaults
  rateLimitPolicies?: RateLimitPolicies;  // absent when none are set: the edge applies no rate limit
  policyRevisions?: Record<string, number>;  // how often each policy section changed, for the compare-and-set of the policies patch
  /** The edge group the edge belongs to; `first_party` edges serve the operator, `partner` edges a partner (#549). */
  groupId: string;
  groupKind: EdgeGroupKind;
  partnerId?: string | null;
  /** The partner's name and tenant, so the global Edges view can name and open a partner of another tenant. */
  partnerDisplayName?: string | null;
  partnerTenantId?: string | null;
  publicUrl?: string;
  /** The region the edge site is in; absent for an edge in none. */
  regionId?: string | null;
  /** The not-after of the edge's current certificate and when it was last renewed; absent until enrolled. */
  certificateNotAfter?: string;
  lastRenewedAt?: string;
}

export type EdgeGroupKind = 'first_party' | 'partner';

/** One metro inside a partition: a cell and an edge site are each in one region. */
export interface Region {
  id: string;
  partitionId: string;
}

/** One jurisdiction, with its own issuer, keys and directory. A deployment has one. */
export interface Partition {
  id: string;
}

/** Whether new users are placed in a cell; a cell in any state still serves the users it holds. */
export type CellState = 'open' | 'closed' | 'draining';

/** The capacity unit: one `auth` deployment with its own database, holding a fixed set of users. */
export interface Cell {
  id: string;
  regionId: string;
  internalUrl: string;
  /** The cell's additional listener: where central and an edge make their own calls to it. */
  serviceUrl: string;
  mtlsUrl?: string | null;
  /** The leaf certificates (PEM) the cell's endpoints are pinned by. */
  trustedCertificates: string[];
  state: CellState;
  /** The cell's share of new users among the open cells of the deployment. */
  weight: number;
  /** One public RSA JWK, or two while a key is being replaced: what the cell signs its calls to central with. The first is the one
   *  other cells encrypt to. Required by central on create and edit. */
  publicKeys: PublicJwk[];
}

/** A public RSA key (`kty`, `kid`, `n`, `e`; no private member); other members such as `alg` or `use` are kept as they were pasted. */
export interface PublicJwk {
  kty: 'RSA';
  kid: string;
  n: string;
  e: string;
  [member: string]: unknown;
}

/** A cell as `GET /configuration/topology` answers it: the record, and what the users and the moves add to it. */
export interface CellStatus extends Cell {
  /** How many users the directory places in the cell, counted up to a cap (10,000); `usersMore` says there are more. */
  users: number;
  usersMore: boolean;
  /** About how many there are when `usersMore`: central's estimate from the statistics of the directory's database, which may lag. Absent when it has none. */
  usersEstimate?: number | null;
  /** How many moves that leave the cell are not finished. */
  moving: number;
  /** How many moves into the cell are not finished: a user of one is taken by no other move, so a drain of this cell waits for them. */
  arriving?: number;
  /** The refresh tokens of moved-out users the cell still answers `moved` for. Absent when the cell did not answer: unknown, not zero. */
  tokens?: number;
  /** When the last of those tokens expires. */
  tokensUntil?: string;
  /** The browser sessions of moved-out users the cell still answers `moved` for. Absent when the cell did not answer: unknown, not zero. */
  sessions?: number;
  /** The retirement of the cell in progress or failed (`DELETE /configuration/cells` with an heir); absent when there is none. */
  retirement?: CellRetirement | null;
  /** A draining cell that cannot be emptied now: no open cell of its partition (weight above 0) can take its users (`no_open_cell`), the
   *  open cells are not configured as it is (`settings_differ`, the names in `drainBlockedSettings`), or they did not answer. */
  drainBlocked?: 'no_open_cell' | 'settings_differ' | 'cell_unavailable';
  /** With `settings_differ`: the names of the settings the draining cell differs in from the open cells. */
  drainBlockedSettings?: string[];
  /** The names of the settings (fingerprints) in which the cell differs from another cell of its partition that answered; empty or
   *  absent when it agrees with them or did not answer. */
  settingsDiffer?: string[];
  /** What the cell still holds of the audit history of users that moved out of it: deleting the cell destroys it, so the console asks
   *  first. Absent or null when no user left the cell inside the audit retention. */
  auditHistory?: CellAuditHistory | null;
  /** The key the cell signs the sign-ins it hands to another cell with, as central says it: its id, since when, and when a replacement
   *  that is already published takes over. Never the key. Absent for a cell with no key. */
  handoffKey?: CellHandoffKey | null;
  /** The users whose last move out of the cell failed for a reason that trying again does not change: how many, and the first few with the closed
   *  code of the move. A drain or a rebalance does not empty the cell while there are any. Absent from an older central. */
  moveBlockers?: CellMoveBlockers;
  /** How many users left the cell per minute over the last few minutes, from central's record of departures (the same on every instance). Present
   *  for a cell that is draining or has a move leaving it; absent when nobody left lately, which is an unknown rate, and no time left is estimated from it. */
  movedPerMinute?: number;
}

/** `moveBlockers` of a cell: `users` of them, and the first few. */
export interface CellMoveBlockers {
  users: number;
  first: Array<{ userId: string; error: UserMoveError }>;
}

/** The facts about a cell's handoff key (`handoffKey` of `GET /configuration/topology`). */
export interface CellHandoffKey {
  keyId: string;
  /** When the cell began to sign with it (ISO instant), as central says it. Absent only in the console between a replacement and the next read. */
  since?: string;
  /** When a published replacement begins to sign; absent when none waits. */
  next?: string;
}

/** The audit log does not travel with a user: after a move it stays in the cell the user left, until the retention ends. */
export interface CellAuditHistory {
  /** How many users left the cell inside the retention (central looks at no more than 10 000 departures: with `more` there were more). */
  users: number;
  /** `users` is where central stopped reading, and there were more. */
  more: boolean;
  /** When the history of the last of them ends of itself. */
  keptUntil: string;
}

export type CellRetirementState = 'running' | 'failed';

/** A closed cell whose answers for moved-out users (refresh tokens, browser sessions) are being copied to its heir before it is deleted. */
export interface CellRetirement {
  id: string;
  heir: string;
  state: CellRetirementState;
  /** Tombstones copied so far, and how many there are (`null` until counted). */
  copied: number;
  total: number | null;
  /** The closed code of the last failure; see `src/utils/retirement.ts`. */
  failure: string | null;
  startedAt: string;
  updatedAt: string;
}

/** A deleted cell: values that name it are answered by its heir, when it has one (a cell deleted with none is listed all the same, so that its id is not used again). */
export interface RetiredCell {
  cellId: string;
  heir?: string;
  retiredAt: string;
  /** How many users the directory still places in the deleted cell, counted up to a cap (10,000); `usersMore` says there are more. */
  users: number;
  usersMore: boolean;
  /** When an operator ordered the addresses of those users released; absent when not ordered. */
  releaseOrderedAt?: string;
}

/** What `POST /configuration/cells/retired/release` answers: how many users are to be released. */
export interface RetiredCellRelease {
  users: number;
  more: boolean;
}

export type UserMovePhase = 'leaving' | 'exported' | 'arrived' | 'flipped' | 'kept' | 'abandoning' | 'done' | 'failed';
export type UserMoveReason = 'admin' | 'drain' | 'rebalance';
export type UserMoveError = 'depart_failed' | 'depart_busy' | 'source_lacks_user' | 'export_failed' | 'arrive_failed' | 'target_has_user'
  | 'user_gone' | 'flip_failed' | 'complete_failed' | 'cell_unavailable' | 'source_changed' | 'departure_exists' | 'arrive_rejected' | 'arrive_too_large' | 'export_too_large'
  | 'invalid_document' | 'keep_failed' | 'claim_released' | 'arrive_blocked' | 'envelope_busy' | 'cell_timeout';

/** One move of a user between cells; there is one per user, the latest. */
export interface UserMove {
  userId: string;
  /** Names this move; what `POST /users/moves/resolve` is told, so that a move that was replaced meanwhile is not touched. */
  moveId: string;
  from: string;
  to: string;
  phase: UserMovePhase;
  reason: UserMoveReason;
  startedAt: string;
  updatedAt: string;
  attempts: number;
  error?: UserMoveError;
}

export type CellRebalanceState = 'running' | 'done' | 'stopped';

/** Part of a cell moved to other cells (`GET /configuration/cells/rebalances`): `count` users of `from`, to `to` or, with none, to the
 *  open cells of the partition by weight. `from` keeps its state and keeps serving. */
export interface CellRebalance {
  id: string;
  from: string;
  to?: string;
  /** How many users were asked for. */
  count: number;
  /** Moves it started that are done. */
  moved: number;
  /** Moves it started that were abandoned; not tried again by the rebalance. */
  failed: number;
  /** What is not moved yet: `count` less `moved` and `failed`. */
  remaining: number;
  state: CellRebalanceState;
  startedAt: string;
  updatedAt: string;
}

/** What `GET /configuration/topology` answers. */
export interface Topology {
  partitions: Partition[];
  regions: Region[];
  cells: CellStatus[];
  retiredCells?: RetiredCell[];
}

/** A group of edges, as `GET /configuration/edge-groups` lists it. */
export interface EdgeGroup {
  id: string;
  kind: EdgeGroupKind;
}

// Partners (#549): an organisation that runs its own edge and owns clients inside the operator's tenant.
export type PartnerStatus = 'onboarding' | 'active' | 'suspended';

export type PartnerAuthMethod = 'tls_client_auth' | 'private_key_jwt';

export interface PartnerLimits {
  /** What a partner client may request; `openid` is always in. */
  scopes: string[];
  /** Redirect URIs must be https and under one of these. */
  redirectDomains: string[];
  maxClients: number;
  maxEdges: number;
  /** Seconds. */
  accessTokenTtlMax: number;
  refreshTokenTtlMax: number;
  clientAuthMethods: PartnerAuthMethod[];
}

export interface Partner {
  id: string;
  /** Sent back on every update: central refuses a write made on a stale copy. */
  version: number;
  tenantId: string;
  displayName: string;
  logoUri?: string | null;
  contact: { email: string; phone?: string | null };
  status: PartnerStatus;
  limits: PartnerLimits;
  groupId: string;
  consoleClientId: string;
  reviewAt?: string | null;
  createdAt: string;
}

export type PartnerApprovalKind = 'client_create' | 'client_change' | 'profile_change' | 'rate_limits_change';
export type PartnerApprovalStatus = 'waiting' | 'approved' | 'rejected' | 'withdrawn';

export interface PartnerApproval {
  id: string;
  partnerId: string;
  kind: PartnerApprovalKind;
  /** The client id or the partner id. */
  targetId: string;
  /** The fields as requested. */
  requested: Record<string, unknown>;
  /** The fields as registered; absent for `client_create`. */
  current?: Record<string, unknown>;
  /** The field names that need the operator. */
  outsideLimits: string[];
  /** What the operator registered when they approved with overrides; `requested` is never rewritten. Absent when approved as asked. */
  applied?: Record<string, unknown>;
  requestedBy: string;
  requestedAt: string;
  status: PartnerApprovalStatus;
  decidedBy?: string;
  decidedAt?: string;
  note?: string;
}

/** What `POST /configuration/partners` creates in one go. */
export interface CreatePartnerRequest {
  partner: Omit<Partner, 'version' | 'tenantId' | 'status' | 'groupId' | 'consoleClientId' | 'createdAt'> & { tenantId: string };
  consoleClient: { redirectUri: string };
  firstEdge: { id: string; publicUrl: string };
}

export interface CreatedPartner {
  partner: Partner;
  edge: Edge;
  /** `vtk1.<enroll address>.<secret>`: the one thing the operator copies, shown once. */
  enrollmentToken: string;
  /** When the token stops working, as central answered it. */
  expiresAt: string;
}

export interface ServiceKey {
  keyId: string;
  privateKey: string;
}

// User
export interface User {
  id: string;
  email?: string;
  phone?: string;
  login?: string;
  claims: Record<string, unknown>;
  /** The cell the directory places the user in; null: a user of no cell, which cannot be moved. */
  cell?: string | null;
  /** The user's latest move. While it is unfinished and the user is leaving its cell, the identifiers and claims above are empty. */
  move?: UserMove | null;
}

// Role assignment for a user in a specific tenant
export interface UserRoleAssignment {
  tenantId: string;
  roleId: string;
}

export type UserSearchField = 'id' | 'email' | 'phone' | 'login';

// Theme
export type ThemeShape = 'round' | 'soft' | 'sharp';
export type ThemeSurface = 'bold' | 'soft' | 'neutral';
export type ThemeMode = 'auto' | 'light' | 'dark';
// What is drawn over the page colour behind the card; the CSS of each is generated by central (ThemeCss in util).
export type ThemeBackground = 'glow' | 'linear' | 'horizon' | 'flat';

// What a theme sets over its base; an absent value is the base's.
export interface ThemeOverrides {
  brand?: string;
  shape?: ThemeShape;
  surface?: ThemeSurface;
  mode?: ThemeMode;
  background?: ThemeBackground;
}

// A built-in base theme and the values a theme overrides on it.
export interface ThemeTokens {
  base: string;
  overrides?: ThemeOverrides;
  /** Token overrides: CSS variables of the forms' theming API (`--rs` -> `8px`), laid after the five values. */
  variables?: Record<string, VariableValue>;
}

// Every token with a value: a built-in theme's own.
export interface ResolvedThemeTokens {
  brand: string;
  shape: ThemeShape;
  surface: ThemeSurface;
  mode: ThemeMode;
  background: ThemeBackground;
}

// A theme that ships with Versola: what a theme can be based on. Fixed by the central build.
export interface ThemePreset {
  id: string;
  title: Record<string, string>;
  tokens: ResolvedThemeTokens;
}

// A ready-made look: a stylesheet that is copied into a theme's own CSS. The theme then has no tokens and no link to it.
export interface ThemeTemplate {
  id: string;
  title: Record<string, string>;
  css: string;
}

// A theme is either a built-in base with overrides (`tokens`) and optional custom CSS (`css`), which is laid after the CSS
// generated from the tokens, or CSS alone (no `tokens`): then the CSS is the whole look and nothing else changes it.
export interface ThemeRecord {
  id: string;
  css: string;
  tenantId: string | null;
  tokens?: ThemeTokens | null;
}

// Backend properties
export interface BooleanProperty {
  type: 'BooleanProperty';
  name: string;
}

export interface StringArrayProperty {
  type: 'StringArrayProperty';
  name: string;
  allowedValues: string[];
}

export interface NumberProperty {
  type: 'NumberProperty';
  name: string;
  default: number;
  min?: number;
  max?: number;
}

export type BackendProperty = BooleanProperty | StringArrayProperty | NumberProperty;

// One state of a built-in form, as central lists it: the `step` the form receives (shaped like the
// step auth serialises) and the error key shown above it. Fixed by the central build.
export interface FormPreviewScenario {
  id: string;
  title: Record<string, string>;
  step: Record<string, unknown>;
  error?: string | null;
}

export interface FormPreview {
  formId: string;
  scenarios: FormPreviewScenario[];
}

// Auth Forms
export interface FormRecord {
  id: string;
  version: number;
  active: boolean;
  style: string;
  jsSource: string | null;
  jsCompiled: string | null;
  localizations: Record<string, Record<string, string>>;
  properties: BackendProperty[];
}

export interface Locale {
  code: string;
  name: string;
  isDefault: boolean;
  active: boolean;
}

// Form state
export type FormMode = 'create' | 'edit';

// Table sort
export interface SortConfig {
  field: string;
  direction: 'asc' | 'desc';
}

export interface SessionClientEntry {
  clientId: string;
  enteredAt: string;
  expiresAt: string;
}

/** The user agent (browser or app install) as auth stores it. */
export interface UserAgent {
  id: string;
  /** The raw `User-Agent` header as last seen on sign-in. */
  userAgent?: string;
  platform?: 'ios' | 'android' | 'desktop';
  os?: string;
  browser?: string;
  version?: string;
  createdAt: string;
  /** The device is remembered until then; it slides forward on every sign-in. */
  expiresAt: string;
}

export interface UserSession {
  /** What `endUserSession` takes to end this one session. */
  publicId?: string;
  clients: SessionClientEntry[];
  createdAt?: string;
  platform?: 'ios' | 'android' | 'desktop';
  os?: string;
  browser?: string;
  version?: string;
  /** When the session ends regardless of activity. */
  expiresAt?: string;
  /** When it ends if it stays idle; absent when no idle timeout applies. */
  idleExpiresAt?: string;
  userAgent?: UserAgent;
}

/** One remembered device: its user agent and the session under it, `null` once signed out. */
export interface UserDevice {
  /** Absent only for a live session whose user agent row has expired and been swept. */
  userAgent?: UserAgent;
  session: UserSession | null;
  /** Public ids of this user agent's sessions that ended and are still stored: what ties a refresh
   *  token (it names only its session) to a signed-out device. */
  endedSessionIds: string[];
}

/** A live refresh token, one per grant; it outlives the session it was issued under. */
export interface UserRefreshToken {
  sessionId: string;
  clientId: string;
  scope: string[];
  issuedAt: string;
  expiresAt: string;
  dpopBound: boolean;
}


// Global (not tenant-scoped) delivery settings: the SMTP server and the SMS provider auth sends codes and temporary
// passwords through. Passwords are write-only: central reports only whether one is stored.
export interface SmtpDeliverySettings {
  host: string;
  port: number;
  username: string;
  from: string;
  subject: string;
  startTls: boolean;
  enabled: boolean;
}

export interface OtpProviderDeliverySettings {
  method: string;
  url: string;
  username?: string | null;
  body: Record<string, string>;
  enabled: boolean;
}

export interface DeliverySettingsRecord {
  smtp?: SmtpDeliverySettings;
  hasSmtpPassword: boolean;
  otpProvider?: OtpProviderDeliverySettings;
  hasOtpProviderPassword: boolean;
}

/** A save replaces both blocks: one left out is removed with its password. A password left out or `null` keeps the
 * stored one, `''` clears it, any other value replaces it. */
export interface DeliverySettingsUpdate {
  smtp?: SmtpDeliverySettings;
  smtpPassword?: string | null;
  otpProvider?: OtpProviderDeliverySettings;
  otpProviderPassword?: string | null;
}
