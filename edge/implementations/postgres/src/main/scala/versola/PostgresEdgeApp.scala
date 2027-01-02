package versola

import com.augustnagro.magnum.magzio.TransactorZIO
import com.typesafe.config.ConfigFactory
import versola.cleanup.PostgresCleanupManager
import versola.edge.dpop.{DpopPolicyService, DpopProofRepository, DpopReplayGuard, DpopVerifier}
import versola.edge.login.LoginRepository
import versola.edge.nativeapp.{NativeAuthClient, NativeController, NativeService, NativeStartLimit}
import versola.edge.partner.{PartnerEnrollment, PartnerSurface, PostgresStaffRepository, StaffRepository}
import versola.edge.revocation.{EdgeRevocationRepository, RevocationFeedClient, RevocationFeedPuller, TokenRevocationService}
import versola.edge.session.EdgeSessionRepository
import versola.edge.{
  AccessLogPolicyService,
  AddressLimit,
  AuthResourceRouter,
  CellTable,
  ClientCertificateFiles,
  ClientCertificateRelay,
  ConfigurationSource,
  DeclaredRateLimitService,
  EdgeCertificateHolder,
  EdgeConfig,
  EdgeController,
  EdgeIdentity,
  EdgeMode,
  EdgeRateLimiter,
  EdgeReplicas,
  EdgeService,
  InternalSurface,
  IssuerEndpoints,
  IssuerFront,
  JwksService,
  OAuthClientService,
  OverloadPolicyService,
  PermissionService,
  PostgresDpopProofRepository,
  PostgresEdgeRevocationRepository,
  PostgresEdgeSessionRepository,
  PostgresLoginRepository,
  PostgresRevocationCursorRepository,
  RateLimitPolicyService,
  RateLimitPolicySource,
  ResourceService,
  SSOClient,
  SSOClientWarmUp,
  ServiceController,
}
import versola.util.*
import versola.util.SequentialLayers.*
import versola.util.cel.CelEvaluator
import versola.util.http.{RateLimiter, VersolaApp}
import versola.util.postgres.{PostgresConfig, PostgresConfigSnapshotRepository, PostgresHikariDataSource, PostgresWalMetrics}
import versola.util.revocation.{PostgresRevocationNotifications, RevocationCache, RevocationConfig, RevocationNotifications, RevocationRepository}
import zio.*
import zio.config.magnolia.{DeriveConfig, deriveConfig}
import zio.config.typesafe.*
import zio.http.*
import zio.http.Client
import zio.telemetry.opentelemetry.tracing.Tracing

object PostgresEdgeApp extends VersolaApp("edge"):
  val environmentTag = Tag[Environment]

  override given Tag[Dependencies] = Tag[Dependencies]

  type Dependencies =
    EdgeConfig &
      SecureRandom &
      SecurityService &
      ConfigurationSource &
      EdgeCertificateHolder &
      EdgeIdentity &
      DpopPolicyService &
      OverloadPolicyService &
      AccessLogPolicyService &
      DeclaredRateLimitService &
      RateLimitPolicyService &
      CellTable &
      RateLimiter &
      OAuthClientService &
      ResourceService &
      PermissionService &
      CelEvaluator &
      LoginRepository &
      EdgeSessionRepository &
      EdgeRevocationRepository &
      RevocationRepository &
      RevocationNotifications &
      RevocationConfig &
      RevocationCache &
      TokenRevocationService &
      JwksService &
      ClientCertificateFiles &
      SSOClient &
      DpopProofRepository &
      DpopReplayGuard &
      DpopVerifier &
      EdgeService &
      NativeAuthClient &
      NativeService &
      IssuerFront.Upstream &
      ClientCertificateRelay &
      PartnerSurface

  override protected def admissionTiers = Some(versola.edge.EdgeAdmission.tierOf)

  // what an operator sets for this edge in central, applied to the admission and the outbound guard as it changes
  override protected def overloadPolicy = Some(ZIO.serviceWithZIO[OverloadPolicyService](_.current))

  // central is the one peer the edge cannot work without and waits for at start-up
  override protected def guardExemptPeers =
    ZIO.serviceWith[EdgeConfig](config => Set(versola.util.http.OutboundGuard.peerOf(config.central.url)))

  // Per-request success lines are most of the edge's log and the metrics have them; failures and slow requests stay.
  // The only place these defaults are declared: there is no HTTP_ACCESS_LOG* environment. An operator's policy in central
  // is applied over them as it changes. auth and central always log every request.
  override protected def accessLogDefaults =
    versola.util.http.AccessLogSettings.default.copy(mode = versola.util.http.AccessLogMode.Off)
  override protected def accessLogPolicy = Some(ZIO.serviceWithZIO[AccessLogPolicyService](_.current))

  override protected def internalPeers =
    ZIO.serviceWith[EdgeConfig]: config =>
      import versola.util.http.OutboundGuard.peerOf
      Set(config.central.url, config.internalUrl, config.versolaUrl).map(peerOf)

  /** The surface every mode serves. The internal one is added by [[mountedRoutes]], which is
    * where the mode is known. */
  override def routes: Routes[Dependencies & Tracing & EnvName, Throwable] =
    AddressLimit[Dependencies & Tracing & EnvName, Throwable](
      List(
        EdgeController.routes,
        NativeController.routes,
        IssuerFront.routes,
        IssuerEndpoints.routes,
      ).reduce(_ ++ _),
      AddressLimit.Listener.Plain,
    )

  /** The proxy alone, on the listener that reads the caller's certificate (`EdgeConfig.mutualTls`). */
  override def mutualTlsRoutes: Option[Routes[Dependencies & Tracing & EnvName, Throwable]] =
    Some(AddressLimit[Dependencies & Tracing & EnvName, Throwable](EdgeController.resourceRoutes, AddressLimit.Listener.MutualTls))

  /** With `mutual-tls.issuer-trusted-certificates`, the issuer's endpoints for clients that present a certificate are served there too.
    * Not under the address limit, which on this listener counts every call by certificate: as on the main listener, what is
    * counted and refused on the issuer's endpoints is the cell's to decide, by the address this edge names. */
  override def mountedMutualTlsRoutes: ZIO[Dependencies, Throwable, Option[Routes[Dependencies & Tracing & EnvName, Throwable]]] =
    ZIO.serviceWith[EdgeConfig]: config =>
      val relaying = config.mode == EdgeMode.FirstParty && config.mutualTls.exists(_.issuerTrustedCertificates.isDefined)
      mutualTlsRoutes.map(resources => if relaying then resources ++ IssuerEndpoints.relayedRoutes else resources)

  /** `ClientAuth.Required`, for the reason auth's listener gives (zio-http 3.6.0 drops a connection with an
    * optional certificate the peer did not present). A caller with no certificate has nothing to prove here
    * that the plain listener would not serve, and is refused in the handshake. */
  override def mutualTlsServerConfig: ZIO[Dependencies, Throwable, Option[Server.Config]] =
    ZIO.serviceWithZIO[EdgeConfig]: config =>
      ZIO.foreach(config.mutualTls): mtls =>
        // what the listener serves is what is read here, once, at start (#1001)
        CertificateMetrics.listenerFromFile("edge", CertificateMetrics.MutualTlsListener, mtls.certificate).as(
          Server.Config.default.binding(mutualTlsBindHost, mutualTlsPort).ssl(
            SSLConfig.fromFile(
              behaviour = SSLConfig.HttpBehaviour.Fail,
              certPath = mtls.certificate,
              keyPath = mtls.privateKey,
              clientAuth = Some(ClientAuth.Required),
              trustCertCollectionPath = Some(mtls.trustedCertificates),
              // Without this the handshake still validates the certificate and the handler cannot see which one.
              includeClientCert = true,
            ),
          ),
        )

  override def mountedRoutes: ZIO[Dependencies, Throwable, Routes[Dependencies & Tracing & EnvName, Throwable]] =
    for
      config <- ZIO.service[EdgeConfig]
      surface <- ZIO.service[PartnerSurface]
    yield routes ++ InternalSurface.routes(config.mode) ++
      // the partner console's API and files, on the plain listener like the rest of what browsers reach; absent on a first-party edge
      AddressLimit[Dependencies & Tracing & EnvName, Throwable](surface.routes, AddressLimit.Listener.Plain)

  val dependencies: ZLayer[Scope & EnvName & ConfigProvider & Tracing & Client, Throwable, Dependencies] =
    // EdgeConfig.validated rejects a `versola-internal-trusted-certificates` that names a CA
    // rather than the leaf it is documented to require -- see that field's own comment.
    (edgeConfig >>> EdgeConfig.validated) >++>
      // `>++>` rather than `>>>`: PostgresRevocationNotifications needs the PostgresConfig the
      // transactor loaded, to open a connection of its own to park on LISTEN.
      (PostgresHikariDataSource.transactor(serviceName = Some("edge"), migrate = runMigrations) >++>
        (ZLayer.fromFunction(PostgresLoginRepository(_)) ++
          ZLayer.fromFunction(PostgresEdgeSessionRepository(_)) ++
          PostgresEdgeRevocationRepository.live ++
          PostgresRevocationCursorRepository.live ++
          PostgresStaffRepository.live ++
          PostgresDpopProofRepository.live ++
          PostgresCleanupManager.live ++
          PostgresWalMetrics.live())) >++>
      PostgresRevocationNotifications.live(PostgresEdgeRevocationRepository.Table) >++>
      SecureRandom.live >++>
      SecurityService.live >++>
      configSnapshot >++>
      CelEvaluator.live >++>
      // The three mode boundaries of #555. `EdgeConfig.validated` above has already refused a
      // mode none of them implements, so each selects by mode without a failure path of its own
      // to reach; the internal surface is mounted in `mountedRoutes`.
      ConfigurationSource.live >++>
      EdgeIdentity.live >++>
      DpopPolicyService.live >++>
      OverloadPolicyService.live >++>
      AccessLogPolicyService.live >++>
      OAuthClientService.live >++>
      ResourceService.live >++>
      RateLimitPolicyService.live >++>
      DeclaredRateLimitService.live >++>
      RateLimitPolicySource.fromCentral >++>
      EdgeReplicas.live >++>
      EdgeRateLimiter.live >++>
      PermissionService.live >++>
      JwksService.live >++>
      ZLayer.fromFunction((config: EdgeConfig) => config.revocation.cache) >++>
      RevocationCache.live >++>
      TokenRevocationService.live >++>
      ClientCertificateFiles.live >++>
      CellTable.live >++>
      SSOClient.live >++>
      RevocationFeedClient.live >++>
      RevocationFeedClient.Factory.live >++>
      RevocationFeedPuller.live >++>
      DpopReplayGuard.shared >++>
      DpopVerifier.live >++>
      IssuerFront.upstream >++>
      ClientCertificateRelay.live >++>
      AuthResourceRouter.live >++>
      EdgeService.live >++>
      NativeAuthClient.live >++>
      NativeStartLimit.live >++>
      NativeService.live >++>
      PartnerSurface.live >++>
      SSOClientWarmUp.live

  /** The configuration of the file, and for a partner edge the values its enrollment fixed (`id`, group, central's and auth's
    * addresses, the signing key: see [[versola.edge.partner.PartnerEnrollment]]), which enrolls first where it has to. */
  private def edgeConfig: ZLayer[ConfigProvider & Client, Throwable, EdgeConfig] =
    ZLayer.fromZIO:
      for
        base <- ZIO.service[ConfigProvider]
        provider <- PartnerEnrollment.resolve(base)
        config <- provider.load(deriveConfig[EdgeConfig])
      yield config

  /** Keyed off this edge's private key; the records are prefixed with the edge id, so two edges
    * on one database keep their own. See [[ConfigSnapshot]].
    */
  private val configSnapshot: ZLayer[TransactorZIO & EdgeConfig, Nothing, ConfigSnapshot] =
    (PostgresConfigSnapshotRepository.live("edge_config_snapshots") ++ ZLayer.service[EdgeConfig]) >>>
      ZLayer.fromZIO:
        for
          repository <- ZIO.service[ConfigSnapshot.Repository]
          config <- ZIO.service[EdgeConfig]
          // a partner edge replaces its signing key at every renewal, and a snapshot MAC'd with it would not survive one: its own
          // secret, which is stable, is the key of the snapshot
          material = if config.mode == EdgeMode.Partner then config.security.tokenEncryption.key else config.privateKey.getEncoded
          snapshot <- ConfigSnapshot.make(repository, material, keyPrefix = s"${config.id}:")
        yield snapshot

  given DeriveConfig[versola.edge.model.EdgeId] = DeriveConfig[String].map(versola.edge.model.EdgeId(_))

  given DeriveConfig[Secret] = DeriveConfig[String]
    .mapOrFail(SecretConfig.secret)

  given DeriveConfig[Secret.Bytes16] = DeriveConfig[String]
    .mapOrFail(SecretConfig.fixedLength(Secret.Bytes16))

  given DeriveConfig[Secret.Bytes32] = DeriveConfig[String]
    .mapOrFail(SecretConfig.fixedLength(Secret.Bytes32))

  given DeriveConfig[URL] = DeriveConfig[String]
    .mapOrFail(URL.decode(_).left.map(ex => zio.Config.Error.InvalidData(message = ex.getMessage)))

  given DeriveConfig[java.security.PrivateKey] = DeriveConfig[String]
    .mapOrFail(SecretConfig.rsaPrivateKey)
