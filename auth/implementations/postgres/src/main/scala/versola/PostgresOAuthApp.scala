package versola

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.antifraud.{
  Antifraud,
  AntifraudCounterResetRepository,
  AntifraudCounters,
  AntifraudCountersController,
  AntifraudDetectors,
  AntifraudEventRepository,
  AntifraudEvents,
  AntifraudListController,
  AntifraudListRepository,
  AntifraudLists,
  AntifraudPolicySource,
  AntifraudPolicySync,
  AntifraudProposalRepository,
  AntifraudSettingsController,
  AntifraudSettingsRepository,
  AntifraudStatusController,
  AntifraudTuning,
  AntifraudTuningStore,
  ChallengeVerifier,
  PostgresAntifraudCounterResetRepository,
  PostgresAntifraudEventRepository,
  PostgresAntifraudListRepository,
  PostgresAntifraudProposalRepository,
  PostgresAntifraudSettingsRepository,
  PostgresSmsBudgetRepository,
  PostgresVelocityRepository,
  PowChallengeVerifier,
  SmsBudgetRepository,
  VelocityCounters,
  VelocityRepository,
  VelocityRules,
}
import versola.audit.{AuditReadRepository, AuditReportService, AuthAudit, AuthAuditTenants, ClientAuthFailures, PostgresAuditEventRepository}
import versola.cell.CellFingerprintController
import versola.cleanup.PostgresCleanupManager
import versola.oauth.account.{AccountSettingsController, AccountSettingsService}
import versola.oauth.authorize.{
  AcrResolutionService,
  AuthorizationResponseService,
  AuthorizeEndpointController,
  AuthorizeEndpointService,
  AuthorizeRequestParser,
  CellHandoffController,
  PushedAuthorizationController,
  PushedAuthorizationRepository,
  PushedAuthorizationService,
  RequestObjectService,
}
import versola.oauth.challenge.passkey.{PasskeyRepository, PostgresPasskeyRepository, WebAuthnService}
import versola.oauth.challenge.password.{PasswordRepository, PasswordService, PostgresPasswordRepository}
import versola.oauth.client.CentralSyncTokenService
import versola.oauth.client.{OAuthClientSyncClient, OAuthConfigurationService, OAuthScopeSyncClient, ServiceController}
import versola.oauth.clientauth.{
  ClientAssertionRepository,
  ClientAssertionService,
  ClientAuthThrottle,
  ClientAuthentication,
  PostgresClientAssertionRepository,
}
import versola.oauth.consent.{ConsentRepository, ConsentService, PostgresConsentRepository}
import versola.oauth.conversation.limit.{ChallengeThrottleRepository, PostgresChallengeThrottleRepository, SubmissionLimiter}
import versola.oauth.conversation.otp.{EmailOtpProvider, OtpGenerationService, OtpService, SmsOtpProvider}
import versola.oauth.conversation.{
  CodeAlternativeService,
  ConversationController,
  ConversationRenderService,
  ConversationRepository,
  ConversationRouter,
  ConversationService,
  PostgresConversationRepository,
}
import versola.oauth.delivery.DeliveryChannels
import versola.oauth.dpop.{DpopNonceService, DpopProofRepository, DpopService, PostgresDpopProofRepository}
import versola.oauth.est.{EstCentralClient, EstController, EstService}
import versola.oauth.handoff.{CellEnvelope, CellHandoff, CellRegistry, CellSyncClient}
import versola.oauth.introspect.{IntrospectionController, IntrospectionService}
import versola.oauth.jwks.{JwksController, JwksService, JwksSyncClient}
import versola.oauth.logout.{BackChannelDispatcher, BackChannelOutbox, LogoutController, LogoutService}
import versola.oauth.metadata.{MetadataController, MetadataSyncClient}
import versola.oauth.mtls.{EdgeCertificateTrust, RelayedCertificates, RelayedClientAnchors}
import versola.oauth.revocation.{AuthRevocationRepository, PostgresAuthRevocationRepository, RevocationFeedController}
import versola.oauth.revoke.{AccessTokenRevocationService, RevocationController, RevocationService}
import versola.oauth.session.{PostgresSessionRepository, PostgresUserAgentRepository, SessionRepository, SessionService, UserAgentRepository}
import versola.oauth.token.{AuthorizationCodeRepository, OAuthTokenService, TokenEndpointController}
import versola.oauth.userinfo.{UserInfoController, UserInfoService}
import versola.oauth.{PostgresAuthorizationCodeRepository, PostgresPushedAuthorizationRepository}
import versola.user.move.{
  PostgresDepartureNotifications,
  PostgresUserDepartureRepository,
  PostgresUserMoveRepository,
  TombstoneController,
  Tombstones,
  UserDepartureRepository,
  UserDepartures,
  UserMoveController,
  UserMoveRepository,
  UserMoves,
}
import versola.user.{PostgresUserRepository, UserAdministration, UserController, UserDirectory, UserRepository, UserService}
import versola.util.*
import versola.util.SequentialLayers.*
import versola.util.audit.{AuditEventRepository, AuditEvents, AuditTenants}
import versola.util.http.VersolaApp
import versola.util.net.{AsnResolver, AsnSettings, GeoResolver, GeoSettings}
import versola.util.postgres.{DatabaseHealth, PostgresConfig, PostgresConfigSnapshotRepository, PostgresHikariDataSource, PostgresWalMetrics}
import versola.util.revocation.{PostgresRevocationNotifications, RevocationCache}
import zio.*
import zio.config.magnolia.{DeriveConfig, deriveConfig}
import zio.http.*
import zio.telemetry.opentelemetry.tracing.Tracing

import java.security.PrivateKey
import java.security.interfaces.RSAPrivateKey
import java.util.UUID
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

object PostgresOAuthApp extends VersolaApp("auth"):
  val environmentTag = Tag[Environment]

  override given Tag[Dependencies] = Tag[Dependencies]

  type Dependencies =
    CoreConfig &
      DatabaseHealth &
      DpopProofRepository &
      DpopNonceService &
      ClientAssertionRepository &
      ClientAssertionService &
      DpopService &
      EdgeCertificateTrust &
      ClientAnchorTrust &
      UserRepository &
      UserService & UserAdministration &
      OAuthConfigurationService &
      ClientAuthentication &
      ConversationRepository &
      ConsentRepository &
      ConsentService &
      AuthorizationCodeRepository &
      PushedAuthorizationRepository &
      SessionRepository &
      UserAgentRepository &
      PasswordRepository &
      PasswordService &
      PasskeyRepository &
      WebAuthnService &
      SecureRandom &
      SecurityService &
      JsonSchemaValidator &
      AuthPropertyGenerator &
      OAuthTokenService &
      IntrospectionService &
      RevocationService &
      AccessTokenRevocationService &
      AuthRevocationRepository &
      BackChannelDispatcher &
      BackChannelOutbox &
      AuthorizeRequestParser &
      PushedAuthorizationService &
      AuthorizeEndpointService &
      AuthorizationResponseService &
      ConversationRouter &
      CellSyncClient &
      CellRegistry &
      CellEnvelope &
      CellHandoff &
      UserDepartureRepository &
      UserMoveRepository &
      UserDepartures &
      UserMoves &
      Tombstones &
      ConversationService &
      AntifraudEvents &
      AntifraudCounters &
      ChallengeVerifier &
      AntifraudEventRepository &
      VelocityRepository &
      AntifraudCounterResetRepository &
      VelocityCounters &
      AntifraudListRepository &
      AntifraudLists &
      AntifraudProposalRepository &
      AntifraudSettingsRepository &
      SmsBudgetRepository &
      AntifraudTuning &
      AntifraudTuningStore &
      AntifraudEvents.Settings &
      AntifraudDetectors &
      ConversationRenderService &
      OtpService &
      OtpGenerationService &
      DeliveryChannels &
      SmsOtpProvider &
      EmailOtpProvider &
      UserInfoService &
      JwksService &
      SubmissionLimiter &
      ClientAuthThrottle &
      AccountSettingsService &
      ChallengeThrottleRepository &
      LogoutService &
      SessionService &
      UserDirectory &
      EstCentralClient &
      EstService &
      AuditEvents &
      AuditEvents.Settings &
      AuditTenants &
      AuditReadRepository &
      AuditReportService &
      ClientAuthFailures

  // central is the one peer auth cannot work without and waits for at start-up
  override protected def guardExemptPeers =
    ZIO.serviceWith[CoreConfig](config => Set(versola.util.http.OutboundGuard.peerOf(config.central.url)))

  override protected def internalPeers =
    ZIO.serviceWith[CoreConfig](config => Set(versola.util.http.OutboundGuard.peerOf(config.central.url)))

  // A cell without its database can serve no request: it leaves the rotation until the database answers again.
  override def serving: URIO[Dependencies, Boolean] = ZIO.serviceWithZIO[DatabaseHealth](_.healthy)

  override def routes: Routes[Dependencies & Tracing & EnvName, Throwable] =
    ClientAuthThrottle[Dependencies & Tracing & EnvName, Throwable](mainRoutes) @@ RequestBodyLimits.middleware(RequestBodyLimits.DefaultMax)

  // Bodies arrive as a stream, and `RequestBodyLimits.middleware` bounds every route.
  override def serverConfig: Server.Config = RequestBodyLimits.config(super.serverConfig)

  /** What a client, a browser and an edge that forwards them ask of `auth`: the OAuth and OpenID Connect surface, and nothing else. */
  private def mainRoutes: Routes[Dependencies & Tracing & EnvName, Throwable] =
    List(
      AuthorizeEndpointController.routes,
      PushedAuthorizationController.routes,
      TokenEndpointController.routes,
      IntrospectionController.routes,
      RevocationController.routes,
      ConversationController.routes,
      UserInfoController.routes,
      JwksController.routes,
      MetadataController.routes,
      LogoutController.routes,
      EstController.routes,
    ).reduce(_ ++ _)

  /** What the deployment's own services ask of `auth`, on the additional listener (`APORT`), which is never published: central's calls about
    * users, their moves, the tombstones, the antifraud lists and the caches, and an edge's account page and handoff of a request between
    * cells. Each route still authenticates its caller (central's token, the resource's secret, the seal of a handoff); the listener adds
    * that a request from outside the deployment has no route to them at all.
    */
  private def serviceRoutes: Routes[Dependencies & Tracing & EnvName, Throwable] =
    List(
      AccountSettingsController.routes,
      CellHandoffController.routes,
      UserController.routes,
      UserMoveController.routes,
      TombstoneController.routes,
      CellFingerprintController.routes,
      AntifraudListController.routes,
      AntifraudCountersController.routes,
      AntifraudSettingsController.routes,
      AntifraudStatusController.routes,
      ServiceController.routes,
    ).reduce(_ ++ _)

  override def additionalRoutes: Option[Routes[Dependencies & Tracing & EnvName, Throwable]] =
    Some(serviceRoutes @@ RequestBodyLimits.middleware(RequestBodyLimits.DefaultMax))

  // The arrival of a moved user, an import of tombstones and a handoff are read as a stream, each bounded by its own route.
  override def additionalConfig: Server.Config = RequestBodyLimits.config(super.additionalConfig)

  /** RFC 8705 §5: the endpoints a client certificate is relevant to, served a second time on
    * the listener that demands one.
    *
    * Exactly the five the metadata advertises as aliases, EST's `simplereenroll` (RFC 7030), which
    * is authenticated by the certificate this listener validated and so can be served nowhere else, and the
    * revocation feed edges pull (`GET /revocations`), which only an edge's certificate may read.
    * Not the whole route set: the
    * rest either authenticate nobody (`/jwks` and the discovery documents) or are the
    * browser's (`/authorize`, the conversation pages), and a browser arriving here is
    * answered with a certificate prompt before it ever sends a request.
    */
  override def mutualTlsRoutes: Option[Routes[Dependencies & Tracing & EnvName, Throwable]] =
    Some(
      // The caller's address goes into the log context of every answer here, the refusal of the field included.
      ClientAuthThrottle.withAddress(
        // A certificate named in a field is believed on the relayed routes below and nowhere else on this listener.
        // Nothing is limited (a certificate is not a guessable secret).
        RelayedCertificates.refuseField(
          List(
            TokenEndpointController.routes,
            IntrospectionController.routes,
            RevocationController.routes,
            PushedAuthorizationController.routes,
            UserInfoController.routes,
            RevocationFeedController.routes,
            EstController.reenrollmentRoutes,
          ).reduce(_ ++ _),
        ),
      ),
    )

  /** The five endpoints once more under `/relayed`, for an edge that ended the client's TLS and hands over the certificate
    * the client presented (RFC 9440). Mounted only where `mutual-tls.edge-trusted-certificates` says which certificates are edges': on any
    * other cell the paths do not exist.
    *
    * The gate is outside and the limit inside: a relayed request is limited by the certificate it carries, believed only
    * after the gate has established that an edge sent it. Outermost, the address of the connection goes into the log
    * context, so that what the gate refuses names where it came from; past the gate the address the edge names replaces it.
    */
  private def relayedRoutes: Routes[Dependencies & Tracing & EnvName, Throwable] =
    ClientAuthThrottle.withAddress(
      RelayedCertificates.gate(
        ClientAuthThrottle.relayed(
          RelayedCertificates.relayable(
            List(
              TokenEndpointController.routes,
              IntrospectionController.routes,
              RevocationController.routes,
              PushedAuthorizationController.routes,
              UserInfoController.routes,
            ).reduce(_ ++ _),
          ).nest(RelayedCertificates.Prefix),
        ),
      ),
    )

  override def mountedMutualTlsRoutes: ZIO[Dependencies, Throwable, Option[Routes[Dependencies & Tracing & EnvName, Throwable]]] =
    ZIO.serviceWith[CoreConfig]: config =>
      val relaying = config.mutualTls.exists(_.edgeTrustedCertificates.isDefined)
      mutualTlsRoutes.map(direct => if relaying then direct ++ relayedRoutes else direct)

  /** `ClientAuth.Required`, not `Optional`, and that is not a preference.
    *
    * `Optional` combined with `includeClientCert` is unusable in zio-http 3.6.0: the request
    * decoder reads `SSLSession.getPeerCertificates` unguarded, which throws
    * `SSLPeerUnverifiedException` when the peer presented nothing, and the connection is
    * dropped before any handler runs. Verified against 3.6.0 -- with `includeClientCert` off
    * the same certificate-less request is answered normally, so it is the read and not the
    * handshake that fails.
    *
    * `Required` is what this listener wants regardless: a request here with no certificate
    * has no endpoint to reach that the main listener does not serve better, and refusing it
    * in the handshake is a clearer answer than a 401 several layers later.
    */
  override def mutualTlsServerConfig: ZIO[Dependencies, Throwable, Option[Server.Config]] =
    ZIO.serviceWithZIO[CoreConfig]: config =>
      ZIO.foreach(config.mutualTls): mtls =>
        // what the listener serves is what is read here, once, at start (#1001)
        CertificateMetrics.listenerFromFile("auth", CertificateMetrics.MutualTlsListener, mtls.certificate).as(
          // Room for the `Client-Cert` field of a relayed request: a certificate of `ClientCertHeader.MaxDerBytes` is about
          // 11 KiB in base64, over the 8 KiB all the headers of a request are otherwise held to.
          Server.Config.default.binding(mutualTlsBindHost, mutualTlsPort).maxHeaderSize(MutualTlsMaxHeaderBytes).ssl(
            SSLConfig.fromFile(
              behaviour = SSLConfig.HttpBehaviour.Fail,
              certPath = mtls.certificate,
              keyPath = mtls.privateKey,
              clientAuth = Some(ClientAuth.Required),
              trustCertCollectionPath = Some(mtls.trustedCertificates),
              // Without this the handshake still demands a certificate and validates it, and
              // the handler simply cannot see which one -- which would authenticate every
              // client as none of them.
              includeClientCert = true,
            ),
          ),
        )

  private val MutualTlsMaxHeaderBytes = 32 * 1024

  val repositories = PostgresHikariDataSource.transactor(serviceName = Some("auth"), migrate = runMigrations) >++> (
    DatabaseHealth.live >++>
      PostgresWalMetrics.live() >++>
      PostgresUserRepository.live >++>
      PostgresUserDepartureRepository.live >++>
      PostgresUserMoveRepository.live >++>
      PostgresConversationRepository.live >++>
      PostgresConsentRepository.live >++>
      PostgresAuthorizationCodeRepository.live >++>
      PostgresPushedAuthorizationRepository.live >++>
      PostgresSessionRepository.live >++>
      PostgresAuthRevocationRepository.live >++>
      PostgresUserAgentRepository.live >++>
      PostgresPasswordRepository.live >++>
      PostgresPasskeyRepository.live >++>
      PostgresChallengeThrottleRepository.live >++>
      PostgresAntifraudEventRepository.live >++>
      PostgresAuditEventRepository.live >++>
      PostgresVelocityRepository.live >++>
      PostgresAntifraudCounterResetRepository.live >++>
      PostgresAntifraudListRepository.live >++>
      PostgresAntifraudProposalRepository.live >++>
      PostgresAntifraudSettingsRepository.live >++>
      PostgresSmsBudgetRepository.live >++>
      PostgresCleanupManager.live
  )

  /** Argon2id hashing runs on the unbounded blocking pool; this applies the configured
    * concurrency cap (see `Argon2Config`).
    */
  private val securityService: URLayer[SecureRandom & CoreConfig, SecurityService] =
    ZLayer.service[CoreConfig].flatMap { env =>
      SecurityService.live(env.get[CoreConfig].argon2OrDefault)
    }

  /** One per process: what tells the rows of one instance from another's in the audit log, as the velocity counters' instance id does. */
  private val auditNodeId: String = UUID.randomUUID().toString

  /** The `antifraud` block of the config; every key has its value in `versola-defaults.conf`. */
  private val antifraudSettings: ZLayer[ConfigProvider, Config.Error, AntifraudEvents.Settings] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](_.load(Config.Nested("antifraud", deriveConfig[AntifraudEvents.Settings]))).flatMap: settings =>
        // The rollup works in whole minutes and the instances share it by the interval: refused at start, not run wrongly.
        ZIO.foreachDiscard(AntifraudEvents.statsIntervalError(settings.statsInterval))(message =>
          ZIO.fail(Config.Error.InvalidData(message = message)),
        ).as(settings)

  /** `antifraud.asn`: every key, and the whole block, may be left out of a config written before it existed; the feature is then off. */
  private val antifraudAsnSettings: ZLayer[ConfigProvider, Config.Error, AsnSettings] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](_.load(Config.Nested("antifraud", Config.Nested("asn", AsnSettings.config))))

  /** `antifraud.geo`: the same, for the country database. */
  private val antifraudGeoSettings: ZLayer[ConfigProvider, Config.Error, GeoSettings] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](_.load(Config.Nested("antifraud", Config.Nested("geo", GeoSettings.config))))

  /** `antifraud.challenge` */
  private val antifraudChallengeSettings: ZLayer[ConfigProvider, Config.Error, PowChallengeVerifier.Settings] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](
        _.load(Config.Nested("antifraud", Config.Nested("challenge", deriveConfig[PowChallengeVerifier.Settings]))),
      )

  /** `antifraud.lists` */
  private val antifraudListSettings: ZLayer[ConfigProvider, Config.Error, AntifraudLists.Settings] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](_.load(Config.Nested("antifraud", Config.Nested("lists", deriveConfig[AntifraudLists.Settings]))))

  /** `antifraud.tuning` */
  private val antifraudTuningSettings: ZLayer[ConfigProvider, Config.Error, AntifraudTuningStore.Settings] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](_.load(Config.Nested("antifraud", Config.Nested("tuning", deriveConfig[AntifraudTuningStore.Settings]))))

  /** `antifraud.detectors` */
  private val antifraudDetectorSettings: ZLayer[ConfigProvider, Config.Error, AntifraudDetectors.Settings] =
    ZLayer.fromZIO:
      ZIO.serviceWithZIO[ConfigProvider](
        _.load(Config.Nested("antifraud", Config.Nested("detectors", deriveConfig[AntifraudDetectors.Settings]))),
      )

  /** Keyed off this auth's own private key, see [[ConfigSnapshot]] and [[CoreConfig.CentralSyncConfig.snapshotKey]]. */
  private val configSnapshot: ZLayer[TransactorZIO & CoreConfig, Nothing, ConfigSnapshot] =
    (PostgresConfigSnapshotRepository.live("auth_config_snapshots") ++ ZLayer.service[CoreConfig]) >>>
      ZLayer.fromZIO:
        for
          repository <- ZIO.service[ConfigSnapshot.Repository]
          config <- ZIO.service[CoreConfig]
          snapshot <- ConfigSnapshot.make(repository, config.central.snapshotKey)
        yield snapshot

  val dependencies: ZLayer[Scope & EnvName & ConfigProvider & Tracing & Client, Throwable, Dependencies] =
    repositories >++>
      parseConfig[CoreConfig] >++>
      configSnapshot >++>
      SecureRandom.live >++>
      securityService >++>
      // The tenants' settings, which say whose events the audit log records: before the writer, which asks them.
      JsonSchemaValidator.live >++>
      OAuthConfigurationService.live >++>
      AuthAuditTenants.live >++>
      // The audit writer and its partition maintenance: before everything that records into it. Its settings are the same for every
      // deployment; a tenant's switches are in its Security settings.
      ZLayer.succeed(AuditEvents.Settings.standard) >++>
      AuditEvents.live(AuthAudit.source, auditNodeId, AuthAudit.catalog, PostgresAuditEventRepository.Table) >++>
      // The country of an address in the per-user report is read from the same database as antifraud's, from `antifraud.geo.file`.
      antifraudGeoSettings >++>
      GeoResolver.live >++>
      AuditReportService.live >++>
      ClientAuthFailures.live >++>
      // Sizes its own expiry ring from `dpop.iat-leeway`, so it has to follow the config.
      PostgresDpopProofRepository.live >++>
      PostgresClientAssertionRepository.live >++>
      DpopNonceService.live >++>
      // The issuer of edges' certificates, read once: `/userinfo` takes a call over one as an edge's.
      EdgeCertificateTrust.live >++>
      RelayedClientAnchors.live >++>
      DpopService.live >++>
      // Reads the algorithms an assertion may be signed with off the same document.
      ClientAssertionService.live >++>
      // And the algorithms a JAR request object may be signed with, likewise.
      RequestObjectService.live >++>
      ClientAuthentication.live >++>
      CentralSyncTokenService.live >++>
      JwksSyncClient.live >++>
      MetadataSyncClient.live >++>
      JwksService.live >++>
      AuthPropertyGenerator.live >++>
      // What every request about one user asks first: is the user leaving this cell, or gone from it.
      // Told when a departure or a tombstone is written, over LISTEN/NOTIFY like the revocation list below, so that it is read from memory.
      PostgresDepartureNotifications.live >++>
      ZLayer.fromFunction((config: CoreConfig) => config.departuresOrDefault) >++>
      UserDepartures.live >++>
      SessionService.live >++>
      BackChannelDispatcher.live >++>
      BackChannelOutbox.live >++>
      // The list of revoked access tokens `/userinfo` and `/introspect` answer from: loaded before auth
      // starts serving (it does not start without it), kept current over LISTEN/NOTIFY on its own
      // connection, which needs `postgres.notifications-url` behind a transaction-mode pooler.
      PostgresRevocationNotifications.live(PostgresAuthRevocationRepository.Table) >++>
      ZLayer.fromFunction((config: CoreConfig) => config.revocationOrDefault) >++>
      RevocationCache.live >++>
      AccessTokenRevocationService.live >++>
      OAuthTokenService.live >++>
      IntrospectionService.live >++>
      RevocationService.live >++>
      AuthorizeRequestParser.live >++>
      PushedAuthorizationService.live >++>
      OtpGenerationService.live >++>
      ZLayer.succeed(versola.oauth.conversation.otp.OtpDecisionService.Impl()) >++>
      // The SMTP server and SMS provider saved in central, else the blocks of auth.conf; reloaded on the configuration interval.
      DeliveryChannels.live >++>
      EmailOtpProvider.live >++>
      SmsOtpProvider.live >++>
      OtpService.live >++>
      PasswordService.live >++>
      // Before the administrator's bootstrap, which asks it where the administrator lives.
      UserDirectory.live >++>
      AuthBootstrapService.live >++>
      WebAuthnService.live >++>
      UserInfoService.live >++>
      SubmissionLimiter.live >++>
      ClientAuthThrottle.live >++>
      LogoutService.live >++>
      AccountSettingsService.live >++>
      AcrResolutionService.live >++>
      EstCentralClient.live >++>
      EstService.live >++>
      UserService.live >++>
      UserAdministration.live >++>
      ConsentService.live >++>
      antifraudSettings >++>
      antifraudListSettings >++>
      antifraudTuningSettings >++>
      // Before the lists and the tuning are first read: they read this cell's copy of central's policy, which this makes current.
      AntifraudPolicySource.live >++>
      AntifraudPolicySync.live >++>
      AntifraudLists.live >++>
      AntifraudTuningStore.live >++>
      VelocityCounters.live >++>
      // The cells' keys a handoff is sealed for and opened with, and the weights a limit by address is shared out by; an
      // auth that is no cell never reads them.
      CellSyncClient.live >++>
      CellRegistry.live >++>
      Antifraud.live >++>
      // The database the ASN of a request's address is looked up in: read from `antifraud.asn.file`, refreshed in the
      // background, nothing at all while the block is absent.
      antifraudAsnSettings >++>
      AsnResolver.live >++>
      AntifraudEvents.live >++>
      AntifraudCounters.live >++>
      antifraudDetectorSettings >++>
      AntifraudDetectors.live >++>
      antifraudChallengeSettings >++>
      PowChallengeVerifier.live >++>
      CodeAlternativeService.live >++>
      ConversationService.live >++>
      // Sealing for another cell, and opening what another cell sealed: a handoff and a moved user are both made with it.
      CellEnvelope.live >++>
      CellHandoff.live >++>
      UserMoves.live >++>
      Tombstones.live >++>
      ConversationRouter.live >++>
      AuthorizationResponseService.live >++>
      AuthorizeEndpointService.live >++>
      ConversationRenderService.live

  given DeriveConfig[Secret.Bytes16] = DeriveConfig[String]
    .mapOrFail(SecretConfig.fixedLength(Secret.Bytes16))

  given DeriveConfig[Secret.Bytes32] = DeriveConfig[String]
    .mapOrFail(SecretConfig.fixedLength(Secret.Bytes32))

  given DeriveConfig[Secret] = DeriveConfig[String]
    .mapOrFail(SecretConfig.secret)

  given DeriveConfig[SecretKey] = DeriveConfig[String]
    .mapOrFail(SecretConfig.fixedLength(Secret.Bytes32))
    .map(bytes => SecretKeySpec(bytes, "AES"))

  /** `central.private-key`: read as an edge reads its `private-key`, RSA only, whereas `jwt.private-key` may be EC. */
  given DeriveConfig[RSAPrivateKey] = DeriveConfig[String]
    .mapOrFail(CoreConfig.CentralSyncConfig.decodePrivateKey(_).left.map(message => Config.Error.InvalidData(message = message)))

  /** `central.public-key-jwk`: central's public RSA JWK, as the JSON text of the key. */
  given DeriveConfig[JWT.PublicKeys] = DeriveConfig[String]
    .mapOrFail(CoreConfig.CentralSyncConfig.decodePublicKey(_).left.map(message => Config.Error.InvalidData(message = message)))

  given DeriveConfig[URL] = DeriveConfig[String]
    .mapOrFail(URL.decode(_).left.map(ex => Config.Error.InvalidData(message = ex.getMessage)))

  given DeriveConfig[Method] = DeriveConfig[String].map(Method.fromString)

  given DeriveConfig[Email] = DeriveConfig[String]
    .mapOrFail(Email.verbatim(_).left.map(message => Config.Error.InvalidData(message = message)))

  given DeriveConfig[PrivateKey] = DeriveConfig[String]
    .mapOrFail(SecretConfig.signingPrivateKey)

  given DeriveConfig[EnvName] = DeriveConfig[String].map(EnvName.parse)
