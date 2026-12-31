package versola.central

import versola.central.configuration.clients.ClientId
import versola.central.configuration.edges.{EdgeId, EdgeSigningKey}
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.{CellId, HandoffKeySettings, PartitionId}
import versola.central.users.UserMoveSettings
import versola.util.Secret
import zio.http.URL
import zio.json.ast.Json
import zio.{Config, Duration, ZIO, ZLayer}

import java.security.PrivateKey

case class CentralConfig(
    bootstrap: Option[CentralConfig.BootstrapConfig],
    clientSecretsSecret: Secret,
    /** What the key of the identifier MACs in the directory of users is derived from (`IdentifierDirectory`). A secret of its
      * own, which no `auth` is given: with a fresh one no phone, email or login is found in the directory. */
    directorySecret: Secret.Bytes32,
    /** Central's own key pair (#1050), the service key: the private half signs the tokens it sends `auth`, the public half is
      * what every `auth` is configured with (`central.public-key-jwk`). */
    serviceKey: CentralConfig.ServiceKey,
    auth: CentralConfig.AuthConfig,
    userOutbox: CentralConfig.UserOutboxConfig,
    configurationCacheRefreshInterval: Duration,
    /** The id of the partition this central serves (`partition-id`): one jurisdiction, with its own issuer, keys and directory. Required: central writes
      * it at its first start ([[versola.central.configuration.topology.TopologyService.ensurePartition]]) and the id does not change afterwards, so it is
      * the operator's to choose. With an id other than the stored one central does not start. */
    partitionId: String,
    /** The CA central issues edge client certificates from, for a registration that asks for one
      * (`CreateClientRequest.issueEdgeClientCertificate`) rather than supplying it. Absent, such a
      * registration is refused, and edge-fronted mTLS clients need an operator-supplied
      * certificate as before. */
    clientCertificateAuthority: Option[CentralConfig.ClientCertificateAuthorityConfig] = None,
    /** #440: how central issues and renews edge-fronted clients' certificates. Absent leaves
      * issuance to the operator, who supplies `edgeClientCertificate` PEMs as before. */
    clientCertificates: Option[CentralConfig.ClientCertificatesConfig] = None,
    /** How central issues the certificates of edges (`POST /edge/enroll`, `/edge/certificate/renew`), when that is not
      * the CA that issues clients' certificates. Edge certificates are what central's mutual-TLS listener and auth
      * trust for edges, clients' what auth trusts for clients, so the two are signed by different CAs. Same shape as
      * [[clientCertificates]]. */
    edgeCertificates: Option[CentralConfig.ClientCertificatesConfig] = None,
    /** The same, for a deployment where central holds the edge CA's own key (certificate and PKCS#8 key files), the
      * way `client-certificate-authority` does for clients. Central is the one authority on which edges exist --
      * registering one and enrolling it are both its admin API -- so the key gives it no power it lacks. */
    edgeCertificateAuthority: Option[CentralConfig.ClientCertificateAuthorityConfig] = None,
    /** How long the certificate chain of a client that gets its certificate through EST may run, and what happens at the
      * end of it. */
    clientIdentity: CentralConfig.ClientIdentityConfig = CentralConfig.ClientIdentityConfig(),
    /** The listener the edge surface (under `/edge`) is served on, and nowhere else (#554). Absent,
      * central has no such listener and no edge can sync from it -- there is deliberately no
      * fallback to the main listener, which is the admin console's and auth's. */
    mutualTls: Option[CentralConfig.MutualTlsConfig] = None,
    /** Where a partner's edge reaches central from outside (#549): the enrollment listener and the mutual-TLS listener by
      * their public names. `enroll` is the address inside every enrollment token (`vtk1.<base64url(enroll)>.<secret>`) and
      * `mtls` is told to the edge when it enrols; absent, no partner (or partner edge) can be created, because a token has to
      * say where to enrol. */
    publicUrls: Option[CentralConfig.PublicUrlsConfig] = None,
    /** How the moves of users between cells are driven (`user-moves { parallel, batch-size, poll-interval, max-attempts, retry-after,
      * parked-for, max-redeliveries, lease, max-backoff, tombstone-batch, former-cells-every, former-cells-batch, cell-status-ttl, call-timeout,
      * transfer-timeout, transfer-memory-bytes }`); absent, or any key absent, is the default of [[UserMoveSettings]]. */
    userMoves: UserMoveSettings = UserMoveSettings(),
    /** How the handoff keys of the cells are rotated (`handoff-keys { rotate-every, publish-for, keep-for, check-every }`); absent, or any key
      * absent, is the default of [[HandoffKeySettings]]. A value outside its limits is refused at start ([[CentralConfig.validated]]). */
    handoffKeys: HandoffKeySettings = HandoffKeySettings(),
):
  /** `client-certificates` only where it names a CA. A config with no such block still decodes to
    * `Some(defaults)` -- every field has a default, so an absent block parses -- and must read as
    * absent, not as a block with no backend. */
  def certificateBackends: Option[CentralConfig.ClientCertificatesConfig] =
    clientCertificates.filter(settings => settings.stepCa.isDefined || settings.certManager.isDefined)

  /** `edge-certificates` only where it names a CA, for the reason given on [[certificateBackends]]. */
  def edgeCertificateBackends: Option[CentralConfig.ClientCertificatesConfig] =
    edgeCertificates.filter(settings => settings.stepCa.isDefined || settings.certManager.isDefined)

object CentralConfig:
  /** The configuration as it is let run: `auth.public-keys` are public RSA keys of a size central accepts, each with a `kid` of its
    * own, and no key is in the list twice. A key that is not is refused at start, not when the first call fails to verify. */
  val validated: ZLayer[CentralConfig, Throwable, CentralConfig] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[CentralConfig]: config =>
        val keys = config.auth.publicKeys
        val kids = keys.flatMap(key => key.fields.collectFirst { case ("kid", Json.Str(kid)) => kid })
        val prints = keys.map(EdgeSigningKey.thumbprint)
        val invalid = keys.zipWithIndex
          .map((key, index) => EdgeSigningKey.validate(key, s"auth.public-keys[$index]"))
          .collectFirst { case Left(reason) => reason }
        val problem = invalid
          .orElse(HandoffKeySettings.problem(config.handoffKeys))
          .orElse(UserMoveSettings.problem(config.userMoves))
          .orElse(PartitionId.from(config.partitionId).left.toOption.map(reason => s"partition-id: $reason"))
          .orElse(Option.when(kids.distinct.size != kids.size)("auth.public-keys names a kid twice"))
          .orElse(Option.when(prints.distinct.size != prints.size)("auth.public-keys names a key twice"))
        ZIO.foreachDiscard(problem)(reason => ZIO.fail(IllegalArgumentException(reason))).as(config)

  val centralClientId: ClientId = ClientId("central-admin")
  val defaultTenantId: TenantId = TenantId("default")

  /** The key pair central signs its calls to `auth` with (#1050): `key-id` is the `kid` of the token, `private-key` a
    * base64-encoded PKCS#8 RSA key, read the way an edge's `private-key` is.
    *
    * @param keyId the token's `kid`, and the `kid` of the public JWK every `auth` is configured with
    */
  case class ServiceKey(keyId: String, privateKey: PrivateKey)

  /** @param mtlsUrl the public name of auth's mutual-TLS listener (`MPORT`), where a partner's edge authenticates its clients
    *                with the group's certificate; told to the edge in `/edge/partner/me` and when it enrols.
    * @param publicKeys the public RSA JWKs of "the configured auth", the one at [[url]] (#1050): what a call from an `auth`
    *                   is verified with for an installation with no cell registered, and for an `auth` that runs before its cell
    *                   is. Each is validated at start ([[CentralConfig.validated]]). Empty, only the keys of the registered cells
    *                   verify a caller.
    * @param cellId the cell id that `auth` is configured with, if any: the cell it is, and the audience of the tokens central
    *               sends it. Absent, the audience is `auth`.
    */
  case class AuthConfig(
      url: URL,
      mtlsUrl: Option[URL] = None,
      publicKeys: List[Json.Obj] = Nil,
      cellId: Option[CellId] = None,
  )

  case class PublicUrlsConfig(enroll: URL, mtls: URL)

  /** Central terminates mutual TLS itself for the edge surface, which is reachable from outside
    * the cluster: the handshake demands a client certificate that chains to
    * [[trustedCertificates]], and `authorizeEdge` then requires it to be the one registered for
    * the edge the token names (`PUT /configuration/edges/certificate`).
    *
    * @param certificate PEM path to the certificate this listener presents.
    * @param privateKey PEM path to its key, unencrypted PKCS#8 -- the only form the TLS stack
    *   here reads back.
    * @param trustedCertificates PEM path to the anchors an edge's certificate is validated
    *   against. Required, with no default: left unset, Netty falls back to the JDK's trust store
    *   and every publicly-trusted CA would vouch for edges.
    */
  case class MutualTlsConfig(
      certificate: String,
      privateKey: String,
      trustedCertificates: String,
  )

  /** A client whose certificate is obtained through EST (`estEnrollment`) renews it by itself, with the certificate it
    * has, for as long as it is registered. That is a chain, and it begins at the client's enrolment.
    *
    * @param maxAge how old a chain may get before it needs more than a renewal.
    * @param autoExtend what happens then. Off (the default), central stops renewing the client's certificate at `maxAge`
    *   until an operator extends it (`POST /configuration/clients/est/extend`) or enrols it again with a new token: every
    *   client is re-approved on a schedule, which is what a partner relationship asks for. On, central extends the chain
    *   itself and the client never stops for want of anyone approving it. The client is told the date in every answer, and
    *   so is the console.
    * @param renewWindow the part of a certificate's life, at its end, in which it may be renewed: a third by default, so
    *   that a certificate is not renewed in its first days. A renewal outside it is refused (`403`).
    */
  case class ClientIdentityConfig(
      maxAge: Duration = Duration.fromSeconds(365 * 24 * 3600L),
      autoExtend: Boolean = false,
      renewWindow: Double = 1.0 / 3,
  )

  /** @param certificate PEM path to the CA certificate. It has to be one every party an edge
    *                    presents an issued certificate to trusts: auth's
    *                    `mutual-tls.trusted-certificates` for an edge-fronted native client, and
    *                    the issuer the TLS terminator in front of auth advertises for a web one.
    * @param privateKey PEM path to the CA's key, unencrypted PKCS#8.
    * @param validityDays how long an issued certificate is valid, capped at the CA's own expiry.
    */
  case class ClientCertificateAuthorityConfig(
      certificate: String,
      privateKey: String,
      validityDays: Option[Int],
  )

  /** Exactly one of [[stepCa]] and [[certManager]] names the CA that signs; central holds no
    * CA key itself (#440). Certificates are short-lived and renewed by central before they
    * expire, so revocation is expiry.
    *
    * @param validity lifetime requested for each certificate.
    * @param renewBefore a certificate with less than this left is renewed.
    * @param checkInterval how often stored certificates are examined for renewal.
    * @param partnerValidity read under `edge-certificates` only: the lifetime of the certificate of an edge of a
    *   `partner` group ([[versola.central.configuration.edges.EdgeCertificateIssuer.validity]]). Short, so that a
    *   suspended partner's edges expire within days; the edge renews at a third of it left.
    */
  case class ClientCertificatesConfig(
      validity: Duration = Duration.fromSeconds(14 * 24 * 3600L),
      renewBefore: Duration = Duration.fromSeconds(4 * 24 * 3600L),
      checkInterval: Duration = Duration.fromSeconds(3600),
      stepCa: Option[StepCaConfig] = None,
      certManager: Option[CertManagerConfig] = None,
      partnerValidity: Duration = Duration.fromSeconds(14 * 24 * 3600L),
  )

  /** step-ca's `/1.0/sign` with a one-time token from a JWK provisioner.
    *
    * @param url the CA's address.
    * @param rootCertificate PEM path of the CA's root, which the connection is validated against
    *   and whose fingerprint the token names.
    * @param provisioner the JWK provisioner's name.
    * @param provisionerKey path of the provisioner's private key, a JSON Web Key (unencrypted).
    */
  case class StepCaConfig(
      url: URL,
      rootCertificate: String,
      provisioner: String,
      provisionerKey: String,
  )

  /** cert-manager's `CertificateRequest`, created through the Kubernetes API with the pod's own
    * service account.
    *
    * @param issuerName the (Cluster)Issuer that signs.
    * @param namespace where requests are created; absent reads the pod's own namespace.
    */
  case class CertManagerConfig(
      issuerName: String,
      issuerKind: String = "ClusterIssuer",
      issuerGroup: String = "cert-manager.io",
      namespace: Option[String] = None,
      apiUrl: String = "https://kubernetes.default.svc",
      tokenPath: String = "/var/run/secrets/kubernetes.io/serviceaccount/token",
      caPath: String = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
      namespacePath: String = "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
  )

  case class PasskeyConfig(
      rpId: String,
      origins: List[String],
  )

  case class BootstrapConfig(
      login: String,
      adminUserId: java.util.UUID,
      redirectUris: List[String],
      edges: Option[List[CentralConfig.BootstrapConfig.EdgeSeed]],
      jwks: Option[Json.Obj],
      metadata: Option[Json.Obj],
      presets: Option[List[CentralConfig.BootstrapConfig.PresetSeed]],
      centralUrl: Option[String],
      /** Optional Base64Url-encoded secret for the central resource used by edge-to-central calls.
        * When absent, bootstrap generates a random secret before storing it in the central resource record.
        */
      resourceSecret: Option[Secret],
      /** OP-initiated front-channel logout endpoint notified so the browser-facing edge can
        * clear its session cookie when this session is logged out elsewhere. Must be a
        * publicly reachable URL (loaded by the browser), not necessarily edge's own address —
        * by default the edge is path-routed on the same origin as auth (see deploy.md), so
        * this is typically "$authUrl/logout/frontchannel".
        */
      frontChannelLogoutUri: Option[String],
      passkey: CentralConfig.PasskeyConfig,
      /** Internal URL of auth's additional listener (Account Settings). Used to seed
        * the internal "auth" resource record that proxies Account Settings through edge.
        */
      authAdditionalUrl: URL,
      /** Base64Url-encoded secret shared with auth's additional listener, used to
        * authenticate the seeded "auth" resource record. Always required — unlike
        * the central resource secret, this is not auto-generated. Auth is not
        * configured with it: it receives the value through the configuration sync
        * from central (`accountResourceSecrets`).
        */
      authResourceSecret: Secret,
      /** Optional confidential client for tooling such as `loadgen provision`, seeded with the
        * permissions a campaign's writes need and added to the central resource's audience. It
        * reaches this admin API through edge's proxy with a `client_credentials` token, so
        * nothing outside the cluster needs the central resource secret. Absent seeds no such
        * client; seeded in every environment, production included, since a locked-out admin
        * API is exactly the failure mode it exists to avoid.
        */
      utilityClient: Option[CentralConfig.BootstrapConfig.UtilityClientSeed] = None,
      /** How the edge fronting `central-admin` authenticates as it: RFC 8705 §2.1 `tls_client_auth` (#353). Absent, the client
        * stays on `client_secret`, which the default tenant's FAPI 2.0 profile does not admit; bootstrap still seeds it, with a
        * warning, because a locked-out admin console is worse than a non-conformant one. Only a deployment with a TLS
        * terminator in front of auth for edge can set it. */
      centralAdminMtls: Option[CentralConfig.BootstrapConfig.CentralAdminMtlsSeed] = None,
  )

  object BootstrapConfig:
    case class EdgeSeed(id: EdgeId, publicKeyJwk: Json.Obj)

    /** The credential is operator-supplied rather than generated, for the reason
      * `authResourceSecret` is: a caller such as loadgen has to be configured with its other half
      * out of band.
      *
      * `publicKeyJwk` registers the client as RFC 7523 `private_key_jwt` with DPoP-bound tokens,
      * which the default tenant's FAPI 2.0 profile admits; loadgen signs with the private half.
      * Without it, `secret` seeds the `client_secret` the client has always had, outside the
      * profile. One of the two is required; given both, the key wins. */
    case class UtilityClientSeed(
        clientId: ClientId,
        secret: Option[Secret] = None,
        publicKeyJwk: Option[Json.Obj] = None,
    )

    /** How an edge authenticates as `central-admin`, and where the default tenant's TLS
      * terminator forwards its certificate to auth.
      * `certificate` is the certificate (with its PKCS#8 private key, one PEM) the edge
      * presents. The client is registered to be recognised by the certificate's own subject DN.
      * It has to be issued by a CA the terminator advertises -- a JDK TLS client offers no
      * certificate otherwise (see `gen-env.scala`).
      *
      * Absent, central issues the certificate itself, through `client-certificates` (or
      * `client-certificate-authority`), exactly as for any client registered with
      * `issueEdgeClientCertificate`: short-lived, renewed by central before it expires, and
      * presented to auth's own mutual-TLS listener when nothing terminates TLS in front of it.
      * Boot is refused when no CA is configured to issue from.
      *
      * `certificateHeader` names the HTTP header the terminator forwards the certificate in, and
      * `certificateEncoding` how it is encoded (a `MtlsCertificateEncoding` case name: `urlEncodedPem`
      * or `base64Der`). Both are written to the default tenant's challenge settings only when that
      * tenant has no header yet, so an operator's own choice is never overridden. */
    case class CentralAdminMtlsSeed(
        certificate: Option[String] = None,
        certificateHeader: String,
        certificateEncoding: String,
    )

    /** Seed data for an authorization preset.
      *
      * `cookieDomain` / `cookiePath` scope the EDGE_SESSION cookie that edge
      * sets after login. Both default to None, which leaves the cookie at the
      * host origin and path "/" — i.e. shared by everything on the domain.
      * Setting a path confines the session to one application, so several apps
      * behind the same edge can hold independent sessions; that only works if
      * every URL the app touches (its assets, its API, its permissions lookup)
      * lives under that path, since a cookie is never sent above its own path.
      */
    case class PresetSeed(
        id: String,
        description: String,
        redirectUri: String,
        postLoginRedirectUri: String,
        postLogoutRedirectUri: Option[String] = None,
        cookieDomain: Option[String] = None,
        cookiePath: Option[String] = None,
    )

  /** @param deadRetention how long an event that was given up (`user_outbox_dead`) is kept; past it the row is deleted (`dead-retention`; the row keeps no
    *   identifier of a user, only the event type, the user id, the error and the time)
    * @param deadCleanupEvery how often the dead events past the retention are deleted (`dead-cleanup-every`)
    */
  case class UserOutboxConfig(
      pollInterval: Duration,
      batchSize: Int,
      lease: Duration,
      maxBackoff: Duration,
      maxAttempts: Int,
      deadRetention: Duration = Duration.fromSeconds(30 * 24 * 3600L),
      deadCleanupEvery: Duration = Duration.fromSeconds(3600L),
  )
