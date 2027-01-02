package versola.oauth.clientauth

import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.{Curve, ECKey}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import org.scalamock.stubs.ZIOStubs
import versola.audit.{AuthAuditDetails, ClientAuthFailures}
import versola.auth.TestEnvConfig
import versola.oauth.client.EdgeRegistrySyncClient.{RegisteredEdge, Registry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{
  ApplicationType,
  AuthMethod,
  ClientId,
  ClientIdWithAssertion,
  ClientIdWithSecret,
  MtlsCertificateSource,
  MutualTlsAuth,
  OAuthClientRecord,
  SecurityProfile,
  TenantId,
}
import versola.oauth.mtls.{ClientCertificate, EdgeCertificateTrust, RelayedCaller}
import versola.util.audit.{AuditKind, AuditOutcome}
import versola.util.{ClientAssertion, JsonWebKeySet, JwtAudience, Secret, TestCertificates}
import zio.*
import zio.http.{Request, URL}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.interfaces.{ECPrivateKey, ECPublicKey}
import java.time.Instant
import java.util.Date

/** How the authenticator turns a presented credential into a decision: which credential a
  * client's registration makes acceptable, what the tenant's security profile adds, and what
  * is told to the audit log.
  *
  * The assertion service and the replay guard are real; only the configuration it reads is a
  * stub, because the rule under test is how verification, replay and profile combine.
  */
object ClientAuthenticationSpec extends ZIOSpecDefault, ZIOStubs:

  // Keys and clients -------------------------------------------------------------------------

  private val generator = KeyPairGenerator.getInstance("EC")
  generator.initialize(Curve.P_256.toECParameterSpec)
  private val pair = generator.generateKeyPair()
  private val signingKey = pair.getPrivate.asInstanceOf[ECPrivateKey]
  private val registeredJwk = ECKey.Builder(Curve.P_256, pair.getPublic.asInstanceOf[ECPublicKey]).keyID("ec-1").build()

  private val clientId = ClientId("assertion-client")
  private val issuer = TestEnvConfig.coreConfig.jwt.issuer

  private val registeredKeys = JsonWebKeySet(
    Json.Obj("keys" -> Json.Arr(registeredJwk.toJSONString.fromJson[Json.Obj].fold(message => sys.error(message), identity))),
  )

  private val SessionSubject = "CN=tls-session,O=Versola,C=KZ"
  private val sessionCertificate = TestCertificates.generate(subject = SessionSubject)

  /** Authenticates by assertion yet still carries the secret every web client is issued, so that
    * "the secret no longer works" is a rule being checked rather than a consequence of there
    * being none. */
  private val assertionClient = TestEnvConfig.mtlsClient(clientId).copy(
    authMethod = AuthMethod.private_key_jwt,
    mtlsAuth = None,
    secret = Some(Secret(Array.fill(32)(1.toByte))),
    jwks = Some(registeredKeys),
  )

  private val selfSignedClient = TestEnvConfig.mtlsClient(clientId).copy(
    authMethod = AuthMethod.self_signed_tls_client_auth,
    mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
    jwks = Some(TestEnvConfig.clientCertificateKeySet),
  )

  private val publicClient = TestEnvConfig.mtlsClient(ClientId("public-client")).copy(
    authMethod = AuthMethod.none,
    mtlsAuth = None,
    secret = None,
    jwks = None,
  )

  private val secretClient = TestEnvConfig.mtlsClient(ClientId("secret-client")).copy(
    authMethod = AuthMethod.client_secret,
    mtlsAuth = None,
    secret = Some(Secret(Array.fill(32)(2.toByte))),
  )

  private val nativeClient = TestEnvConfig.mtlsClient(ClientId("native-client")).copy(
    applicationType = ApplicationType.native,
  )

  // Collaborators ----------------------------------------------------------------------------

  private def signAssertion(now: Instant, jti: String = "jti-1", aud: String = issuer, subject: String = clientId): String =
    val claims = JWTClaimsSet.Builder()
      .issuer(subject)
      .subject(subject)
      .audience(aud)
      .jwtID(jti)
      .expirationTime(Date.from(now.plusSeconds(60)))
      .build()
    val jwt = SignedJWT(JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-1").build(), claims)
    jwt.sign(ECDSASigner(signingKey))
    jwt.serialize()

  private object UnreachableGuard extends ClientAssertionRepository:
    override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant): Task[Boolean] =
      ZIO.fail(RuntimeException("no connection"))

    override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant): Task[Boolean] =
      ZIO.fail(RuntimeException("no connection"))

    override def isRecorded(clientId: String, jti: String): Task[Boolean] = ZIO.fail(RuntimeException("no connection"))

  /** Keeps the refusals the authenticator reports, as (client, reason, method). */
  private final class Reporter(seen: Ref[List[(String, String, String)]]) extends ClientAuthFailures:
    override def failed(clientId: String, reason: String, method: String): UIO[Unit] =
      seen.update(_ :+ ((clientId, reason, method)))
    override def refused(
        kind: AuditKind,
        outcome: AuditOutcome,
        clientId: Option[String],
        reason: String,
        details: AuthAuditDetails.Coalesced,
    ): UIO[Unit] = ZIO.unit
    val all: UIO[List[(String, String, String)]] = seen.get

  private val reporter: UIO[Reporter] = Ref.make(List.empty[(String, String, String)]).map(Reporter(_))

  /** An authenticator over a configuration that knows `client`, and the stub it reads, so a case
    * can see which questions were asked. */
  private def rig(
      client: Option[OAuthClientRecord],
      profile: SecurityProfile = SecurityProfile.fapi2,
      guard: ClientAssertionRepository = InMemoryClientAssertionRepository.make,
      failures: ClientAuthFailures = ClientAuthFailures.noop,
      certificateSource: Option[MtlsCertificateSource] = None,
      edgeTrust: EdgeCertificateTrust = EdgeCertificateTrust.none,
  ) =
    val configuration = stub[OAuthConfigurationService]
    configuration.find.returnsWith(ZIO.succeed(client))
    configuration.verifySecret.returnsWith(ZIO.succeed(client))
    configuration.getSecurityProfile.returnsWith(ZIO.succeed(profile))
    configuration.getClientAssertionSigningAlgorithms.returnsWith(ZIO.succeed(ClientAssertion.Algorithm.Default))
    configuration.getClientAssertionMaxLifetime.returnsWith(ZIO.succeed(5.minutes))
    configuration.getMtlsCertificateSource.returnsWith(ZIO.succeed(certificateSource))
    val authenticator = ClientAuthentication.Impl(
      oauthClientService = configuration,
      clientAssertionService = ClientAssertionService.Impl(repository = guard, configurationService = configuration),
      config = TestEnvConfig.coreConfig,
      failures = failures,
      edgeTrust = edgeTrust,
    )
    (configuration, authenticator)

  private def authenticator(
      client: Option[OAuthClientRecord],
      profile: SecurityProfile = SecurityProfile.fapi2,
      guard: ClientAssertionRepository = InMemoryClientAssertionRepository.make,
      failures: ClientAuthFailures = ClientAuthFailures.noop,
  ): ClientAuthentication = rig(client, profile, guard, failures)._2

  private def byAssertion(
      auth: ClientAuthentication,
      assertion: String,
      endpoint: AuthenticatedEndpoint = AuthenticatedEndpoint.Token,
  ) =
    auth.authenticate(ClientIdWithAssertion(clientId, assertion), certificate = None, endpoint = endpoint).either

  private def bySecret(
      auth: ClientAuthentication,
      id: ClientId = clientId,
      secret: Option[Secret] = None,
      certificate: Option[ClientCertificate] = None,
      endpoint: AuthenticatedEndpoint = AuthenticatedEndpoint.Token,
  ) =
    auth.authenticate(ClientIdWithSecret(id, secret), certificate = certificate, endpoint = endpoint).either

  private def connectionRequest(certificate: Option[X509Certificate]): Request =
    Request.get(URL.empty).copy(remoteCertificate = certificate)

  // Suites -----------------------------------------------------------------------------------

  private val assertionSuite = suite("private_key_jwt")(
    test("a client whose registered keys verify its assertion is authenticated") {
      for
        now <- Clock.instant
        result <- byAssertion(authenticator(Some(assertionClient)), signAssertion(now))
      yield assertTrue(result.map(_.id) == Right(clientId))
    },
    test("an assertion carrying a different client's name is refused") {
      for
        now <- Clock.instant
        result <- byAssertion(authenticator(Some(assertionClient)), signAssertion(now, subject = "intruder"))
      yield assertTrue(result == Left(()))
    },
    test("a client that never registered the method is refused however well the assertion verifies") {
      for
        now <- Clock.instant
        result <- byAssertion(
          authenticator(Some(assertionClient.copy(authMethod = AuthMethod.client_secret, jwks = None))),
          signAssertion(now),
        )
      yield assertTrue(result == Left(()))
    },
    test("an unknown client is refused") {
      for
        now <- Clock.instant
        result <- byAssertion(authenticator(None), signAssertion(now))
      yield assertTrue(result == Left(()))
    },
    test("the secret of a client that registered keys is not a credential") {
      bySecret(authenticator(Some(assertionClient)), secret = assertionClient.secret)
        .map(result => assertTrue(result == Left(())))
    },
    test("keys a self-signed client registered for its certificate do not verify an assertion") {
      for
        now <- Clock.instant
        result <- byAssertion(authenticator(Some(selfSignedClient.copy(jwks = Some(registeredKeys)))), signAssertion(now))
      yield assertTrue(result == Left(()))
    },
    test("a jti the guard has already recorded for the client is refused") {
      for
        now <- Clock.instant
        auth = authenticator(Some(assertionClient))
        first <- byAssertion(auth, signAssertion(now))
        replay <- byAssertion(auth, signAssertion(now))
      yield assertTrue(first.isRight, replay == Left(()))
    },
    test("the guard keys on client and jti, so two clients may use the same jti") {
      val other = ClientId("other-assertion-client")
      val guard = InMemoryClientAssertionRepository.make
      for
        now <- Clock.instant
        mine <- byAssertion(authenticator(Some(assertionClient), guard = guard), signAssertion(now))
        theirs <- authenticator(Some(assertionClient.copy(id = other)), guard = guard)
          .authenticate(
            ClientIdWithAssertion(other, signAssertion(now, subject = other)),
            certificate = None,
            endpoint = AuthenticatedEndpoint.Token,
          ).either
        recorded <- guard.entries
      yield assertTrue(mine.isRight, theirs.isRight, recorded.size == 2)
    },
    test("an unreachable guard is this server's failure, not the client's") {
      for
        now <- Clock.instant
        result <- byAssertion(authenticator(Some(assertionClient), guard = UnreachableGuard), signAssertion(now))
      yield assertTrue(result.left.exists(_.isInstanceOf[Throwable]))
    },
  )

  private val InvalidAssertion = List((clientId: String, "invalid_assertion", "private_key_jwt"))

  /** One assertion presented for `aud`: the verdict, what the audit log was told, and how often
    * the tenant's profile was asked for. */
  private def present(
      profile: SecurityProfile,
      aud: String,
      endpoint: AuthenticatedEndpoint = AuthenticatedEndpoint.Token,
      jti: String = "jti-1",
  ) =
    for
      now <- Clock.instant
      reported <- reporter
      rigged = rig(Some(assertionClient), profile, failures = reported)
      result <- byAssertion(rigged._2, signAssertion(now, jti = jti, aud = aud), endpoint)
      seen <- reported.all
    yield (result, seen, rigged._1.getSecurityProfile.calls.size)

  private val audienceSuite = suite("audience by security profile")(
    test("fapi2: an assertion addressed to the token endpoint is refused as invalid_assertion") {
      present(SecurityProfile.fapi2, s"$issuer/token").map: (result, seen, lookups) =>
        assertTrue(result == Left(()), seen == InvalidAssertion, lookups == 1)
    },
    test("fapi2: an assertion addressed to the issuer is accepted, with nothing reported") {
      present(SecurityProfile.fapi2, issuer).map: (result, seen, lookups) =>
        assertTrue(result.isRight, seen.isEmpty, lookups == 1)
    },
    test("standard: the endpoint reached is an accepted audience") {
      present(SecurityProfile.standard, s"$issuer/par", AuthenticatedEndpoint.PushedAuthorizationRequest)
        .map((result, seen, _) => assertTrue(result.isRight, seen.isEmpty))
    },
    test("standard: another endpoint's URL is refused as invalid_assertion") {
      present(SecurityProfile.standard, s"$issuer/par", AuthenticatedEndpoint.Revocation)
        .map((result, seen, _) => assertTrue(result == Left(()), seen == InvalidAssertion))
    },
    test("standard: the bare issuer is accepted, with or without a trailing slash") {
      val base = issuer.stripSuffix("/")
      for
        plain <- present(SecurityProfile.standard, base, jti = "jti-plain")
        slashed <- present(SecurityProfile.standard, issuer, jti = "jti-issuer")
      yield assertTrue(plain._1.isRight, slashed._1.isRight)
    },
    test("standard: an audience that merely contains the issuer is refused") {
      present(SecurityProfile.standard, s"$issuer/elsewhere")
        .map((result, seen, _) => assertTrue(result == Left(()), seen == InvalidAssertion))
    },
    test("AuthenticatedEndpoint.audience is issuer-only for fapi2 and issuer-or-endpoint for standard") {
      val withSlash = "https://idp.test/"
      assertTrue(
        AuthenticatedEndpoint.Token.audience("https://idp.test", SecurityProfile.fapi2) ==
          JwtAudience.IssuerOnly("https://idp.test"),
        AuthenticatedEndpoint.Token.audience("https://idp.test", SecurityProfile.standard) ==
          JwtAudience.AnyOf(Set("https://idp.test", "https://idp.test/token")),
        AuthenticatedEndpoint.Introspection.acceptedAudiences(withSlash) ==
          Set("https://idp.test/", "https://idp.test", "https://idp.test/introspect"),
        !AuthenticatedEndpoint.Revocation.acceptedAudiences("https://idp.test").contains("https://idp.test/token"),
        AuthenticatedEndpoint.values.map(_.path).toSet == Set("/token", "/par", "/introspect", "/revoke"),
      )
    },
  )

  private val certificateSuite = suite("tls client authentication")(
    test("a self-signed client whose certificate carries a key it registered") {
      bySecret(authenticator(Some(selfSignedClient)), certificate = Some(TestEnvConfig.clientCertificate))
        .map(result => assertTrue(result.map(_.id) == Right(clientId)))
    },
    test("a self-signed client presenting a certificate with a key it never registered") {
      bySecret(authenticator(Some(selfSignedClient)), certificate = Some(TestEnvConfig.otherClientCertificate))
        .map(result => assertTrue(result == Left(())))
    },
    test("a self-signed client presenting no certificate") {
      bySecret(authenticator(Some(selfSignedClient))).map(result => assertTrue(result == Left(())))
    },
    test("a subject-matched client accepts its own certificate and not another's") {
      val auth = authenticator(Some(TestEnvConfig.mtlsClient(clientId)))
      for
        matched <- bySecret(auth, certificate = Some(TestEnvConfig.clientCertificate))
        other <- bySecret(auth, certificate = Some(TestEnvConfig.otherClientCertificate))
      yield assertTrue(matched.map(_.id) == Right(clientId), other == Left(()))
    },
  )

  private val certificateReadingSuite = suite("reading the certificate")(
    test("the certificate of the connection is used when the listener terminated one") {
      val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)))
      auth.certificate(
        connectionRequest(Some(sessionCertificate.certificate)),
        ClientIdWithSecret(clientId, None),
        CertificateRelevance.Authentication,
      ).map(read => assertTrue(read.map(_.subjectDn) == Some(SessionSubject)))
    },
    test("the connection's certificate wins over a header naming another one") {
      val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)), certificateSource = Some(TestEnvConfig.nginxCertificateSource))
      val request = connectionRequest(Some(sessionCertificate.certificate))
        .addHeader("ssl-client-cert", TestEnvConfig.escapedClientCertificatePem)
      auth.certificate(request, ClientIdWithSecret(clientId, None), CertificateRelevance.Authentication)
        .map(read => assertTrue(read.map(_.subjectDn) == Some(SessionSubject)))
    },
    test("the header is read when nothing came off the connection") {
      val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)), certificateSource = Some(TestEnvConfig.nginxCertificateSource))
      val request = connectionRequest(None).addHeader("ssl-client-cert", TestEnvConfig.escapedClientCertificatePem)
      auth.certificate(request, ClientIdWithSecret(clientId, None), CertificateRelevance.Authentication)
        .map(read => assertTrue(read.map(_.subjectDn) == Some(TestEnvConfig.clientCertificateSubjectDn)))
    },
    test("an edge-fronted native client authenticates with the certificate but binds nothing to it") {
      val (_, auth) = rig(Some(nativeClient))
      auth.certificate(
        connectionRequest(Some(sessionCertificate.certificate)),
        ClientIdWithSecret(nativeClient.id, None),
        CertificateRelevance.TokenIssuance,
      ).map: read =>
        assertTrue(
          !nativeClient.bindsAccessTokens,
          nativeClient.authenticatesWithCertificate,
          read.map(_.subjectDn) == Some(SessionSubject),
        )
    },
    test("a web client of the same registration is read too, for authentication and for issuance") {
      val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)))
      def read(relevance: CertificateRelevance) =
        auth.certificate(connectionRequest(Some(sessionCertificate.certificate)), ClientIdWithSecret(clientId, None), relevance)
      for
        authentication <- read(CertificateRelevance.Authentication)
        issuance <- read(CertificateRelevance.TokenIssuance)
      yield assertTrue(authentication.isDefined, issuance.isDefined)
    },
    test("nothing is read for a client that neither authenticates with a certificate nor binds tokens") {
      val (_, auth) = rig(Some(secretClient))
      def read(relevance: CertificateRelevance) =
        auth.certificate(connectionRequest(Some(sessionCertificate.certificate)), ClientIdWithSecret(secretClient.id, None), relevance)
      for
        authentication <- read(CertificateRelevance.Authentication)
        issuance <- read(CertificateRelevance.TokenIssuance)
      yield assertTrue(authentication.isEmpty, issuance.isEmpty)
    },
    test("a client that binds tokens without authenticating by certificate is read only for issuance") {
      val binder = secretClient.copy(certificateBoundAccessTokens = true)
      val (_, auth) = rig(Some(binder))
      def read(relevance: CertificateRelevance) =
        auth.certificate(connectionRequest(Some(sessionCertificate.certificate)), ClientIdWithSecret(binder.id, None), relevance)
      for
        authentication <- read(CertificateRelevance.Authentication)
        issuance <- read(CertificateRelevance.TokenIssuance)
      yield assertTrue(authentication.isEmpty, issuance.isDefined)
    },
  )

  // A request an edge relayed (`RelayedCaller`): the certificate is the one the edge handed over, and the edge has to be one that may speak for the client.
  private val relayedTenant = TestEnvConfig.mtlsClient(clientId).tenantId
  private val relayedCertificate = TestCertificates.generate(subject = "CN=relayed-client")
  private val edgeSession = TestCertificates.generate(subject = "CN=edge-1")

  private def relayedFor(tenants: Set[TenantId]) =
    RelayedCaller(edgeId = "edge-1", certificate = relayedCertificate.certificate, relayTenantIds = tenants)

  /** Central lists an edge that relays for `tenants`. */
  private def relayingFor(tenants: Set[TenantId]): EdgeCertificateTrust =
    EdgeCertificateTrust.Impl(
      issuers = Nil,
      registry = ZIO.succeed(
        Registry.of(Map(
          "edge-1" -> RegisteredEdge(
            tenantIds = tenants,
            relaysClientCertificates = true,
            relayTenantIds = tenants,
          ),
        )),
      ),
    )

  private val relayedSuite = suite("a request an edge relayed")(
    test("the certificate is the one the edge handed over, not the edge's own on the connection") {
      val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)))
      RelayedCaller.duringForTest(relayedFor(Set(relayedTenant))):
        auth.certificate(
          connectionRequest(Some(edgeSession.certificate)),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.Authentication,
        )
      .map(read => assertTrue(read.map(_.thumbprint) == Some(ClientCertificate.of(relayedCertificate.certificate).thumbprint)))
    },
    test("and it is that one for a token's holder too") {
      val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)))
      RelayedCaller.duringForTest(relayedFor(Set(relayedTenant))):
        auth.certificateForClient(connectionRequest(Some(edgeSession.certificate)), clientId)
      .map(read => assertTrue(read.map(_.thumbprint) == Some(ClientCertificate.of(relayedCertificate.certificate).thumbprint)))
    },
    // A client an edge fronts authenticates with the edge's own certificate, so a copied edge key would otherwise go on
    // being its credential after central put the certificate out of use.
    test("a certificate of the TLS session that central put out of use is no client's credential, and any other still is") {
      val outOfUse = stub[EdgeCertificateTrust]
      val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)), edgeTrust = outOfUse)
      for
        _ <- outOfUse.outOfUse.returnsZIO(certificate => ZIO.succeed(certificate == edgeSession.certificate))
        refused <- auth.certificate(
          connectionRequest(Some(edgeSession.certificate)),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.Authentication,
        ).either
        holder <- auth.certificateForClient(connectionRequest(Some(edgeSession.certificate)), clientId).either
        other <- auth.certificate(
          connectionRequest(Some(relayedCertificate.certificate)),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.Authentication,
        )
      yield assertTrue(
        refused.isLeft,
        holder.isLeft,
        other.map(_.thumbprint) == Some(ClientCertificate.of(relayedCertificate.certificate).thumbprint),
      )
    },
    test("a client of a tenant the edge does not relay for is refused, whatever it authenticates with") {
      val otherTenants = Set(TenantId("some-other-tenant"))
      def refused(client: OAuthClientRecord) =
        val (_, auth) = rig(Some(client))
        RelayedCaller.duringForTest(relayedFor(otherTenants)):
          for
            authentication <- auth.certificate(
              connectionRequest(Some(edgeSession.certificate)),
              ClientIdWithSecret(client.id, None),
              CertificateRelevance.Authentication,
            ).either
            issuance <- auth.certificate(
              connectionRequest(Some(edgeSession.certificate)),
              ClientIdWithSecret(client.id, None),
              CertificateRelevance.TokenIssuance,
            ).either
            holder <- auth.certificateForClient(connectionRequest(Some(edgeSession.certificate)), client.id).either
          yield authentication.isLeft && issuance.isLeft && holder.isLeft
      for
        certificateClient <- refused(TestEnvConfig.mtlsClient(clientId))
        // nothing would be read for these two on a direct request; relayed, they are turned away all the same
        withSecret <- refused(secretClient)
        withAssertion <- refused(assertionClient)
      yield assertTrue(certificateClient, withSecret, withAssertion)
    },
    test("a client with a secret of a tenant the edge relays for is served, and no certificate is read for it") {
      val (_, auth) = rig(Some(secretClient))
      RelayedCaller.duringForTest(relayedFor(Set(secretClient.tenantId))):
        auth.certificate(
          connectionRequest(Some(edgeSession.certificate)),
          ClientIdWithSecret(secretClient.id, None),
          CertificateRelevance.Authentication,
        ).either
      .map(read => assertTrue(read == Right(None)))
    },
    test("an unknown client's token holder is refused on a relayed request") {
      val (_, auth) = rig(None)
      RelayedCaller.duringForTest(relayedFor(Set(relayedTenant))):
        auth.certificateForClient(connectionRequest(Some(edgeSession.certificate)), clientId).either
      .map(read => assertTrue(read.isLeft))
    },
    // One source for a tenant, decided by what this cell itself knows of the tenant: central's list of relayed tenants
    // arrives by another cache and may lag behind a header that was just set.
    test("a client of a tenant that names a header of its own proxy is refused on a relayed request, though central lists the tenant") {
      def read(certificateSource: Option[MtlsCertificateSource]) =
        val (_, auth) = rig(Some(TestEnvConfig.mtlsClient(clientId)), certificateSource = certificateSource)
        RelayedCaller.duringForTest(relayedFor(Set(relayedTenant))):
          for
            authentication <- auth.certificate(
              connectionRequest(Some(edgeSession.certificate)),
              ClientIdWithSecret(clientId, None),
              CertificateRelevance.Authentication,
            ).either
            holder <- auth.certificateForClient(connectionRequest(Some(edgeSession.certificate)), clientId).either
          yield (authentication.isRight, holder.isRight)
      for
        ownTerminator <- read(Some(TestEnvConfig.nginxCertificateSource))
        noHeader <- read(None)
      yield assertTrue(ownTerminator == (false, false), noHeader == (true, true))
    },
    test("the header of a tenant's own proxy is read whatever central lists of relaying") {
      val request = connectionRequest(None).addHeader("ssl-client-cert", TestEnvConfig.escapedClientCertificatePem)
      rig(
        Some(TestEnvConfig.mtlsClient(clientId)),
        certificateSource = Some(TestEnvConfig.nginxCertificateSource),
        edgeTrust = relayingFor(Set(relayedTenant)),
      )._2.certificate(request, ClientIdWithSecret(clientId, None), CertificateRelevance.Authentication)
        .map(read => assertTrue(read.map(_.subjectDn) == Some(TestEnvConfig.clientCertificateSubjectDn)))
    },
    // Such a client authenticates with the edge's own certificate on the cell's listener; a certificate relayed for it
    // would let the holder of an edge's key present it without the client's key.
    test("a native app behind an edge is refused on a relayed request, and served on the edge's own connection") {
      val native = TestEnvConfig.mtlsClient(clientId).copy(applicationType = ApplicationType.native)
      val (_, auth) = rig(Some(native))
      for
        relayed <- RelayedCaller.duringForTest(relayedFor(Set(native.tenantId))):
          auth.certificate(
            connectionRequest(Some(edgeSession.certificate)),
            ClientIdWithSecret(clientId, None),
            CertificateRelevance.Authentication,
          ).either
        direct <- auth.certificate(
          connectionRequest(Some(edgeSession.certificate)),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.Authentication,
        ).either
      yield assertTrue(
        native.isEdgeFrontedNative,
        relayed.isLeft,
        direct.map(_.map(_.thumbprint)) == Right(Some(ClientCertificate.of(edgeSession.certificate).thumbprint)),
      )
    },
  )

  private val profileSuite = suite("public clients and the security profile")(
    test("a fapi2 tenant refuses a public client at every endpoint") {
      ZIO.foreach(AuthenticatedEndpoint.values.toList): endpoint =>
        bySecret(authenticator(Some(publicClient), SecurityProfile.fapi2), id = publicClient.id, endpoint = endpoint)
      .map(results => assertTrue(results.forall(_ == Left(()))))
    },
    test("a fapi2 tenant refuses a public client whether or not the caller demands a secret") {
      ZIO.foreach(List(true, false)): demanded =>
        authenticator(Some(publicClient), SecurityProfile.fapi2)
          .authenticate(ClientIdWithSecret(publicClient.id, None), None, AuthenticatedEndpoint.Token, secretRequired = demanded)
          .either
      .map(results => assertTrue(results.forall(_ == Left(()))))
    },
    test("a standard tenant authenticates a public client by its bare client_id, at /token and /revoke") {
      def at(endpoint: AuthenticatedEndpoint) =
        bySecret(authenticator(Some(publicClient), SecurityProfile.standard), id = publicClient.id, endpoint = endpoint)
      for
        token <- at(AuthenticatedEndpoint.Token)
        revocation <- at(AuthenticatedEndpoint.Revocation)
      yield assertTrue(token.map(_.id) == Right(publicClient.id), revocation.map(_.id) == Right(publicClient.id))
    },
    test("a confidential client is authenticated without asking for the tenant's profile") {
      val (configuration, auth) = rig(Some(secretClient), SecurityProfile.fapi2)
      for result <- bySecret(auth, id = secretClient.id, secret = secretClient.secret)
      yield assertTrue(result.isRight, configuration.getSecurityProfile.calls.isEmpty)
    },
  )

  private val auditSuite = suite("audit log (client.auth_failed)")(
    test("a wrong secret, or one for no client, is invalid_credentials under client_secret") {
      for
        reported <- reporter
        result <- bySecret(authenticator(None, failures = reported), secret = Some(Secret(Array.fill(32)(9.toByte))))
        seen <- reported.all
      yield assertTrue(result == Left(()), seen == List((clientId: String, "invalid_credentials", "client_secret")))
    },
    test("a secret for a client that registered keys is method_mismatch") {
      for
        reported <- reporter
        _ <- bySecret(authenticator(Some(assertionClient), failures = reported), secret = assertionClient.secret)
        seen <- reported.all
      yield assertTrue(seen == List((clientId: String, "method_mismatch", "client_secret")))
    },
    test("an assertion for the wrong audience is invalid_assertion under private_key_jwt") {
      for
        now <- Clock.instant
        reported <- reporter
        result <- byAssertion(authenticator(Some(assertionClient), failures = reported), signAssertion(now, aud = "https://elsewhere.example"))
        seen <- reported.all
      yield assertTrue(result == Left(()), seen == List((clientId: String, "invalid_assertion", "private_key_jwt")))
    },
    test("an assertion from a client without the method is method_mismatch under private_key_jwt") {
      for
        now <- Clock.instant
        reported <- reporter
        _ <- byAssertion(authenticator(Some(secretClient.copy(id = clientId)), failures = reported), signAssertion(now))
        seen <- reported.all
      yield assertTrue(seen == List((clientId: String, "method_mismatch", "private_key_jwt")))
    },
    test("a replayed jti is reported once, the first success not at all") {
      for
        now <- Clock.instant
        reported <- reporter
        auth = authenticator(Some(assertionClient), failures = reported)
        _ <- byAssertion(auth, signAssertion(now))
        afterFirst <- reported.all
        _ <- byAssertion(auth, signAssertion(now))
        afterReplay <- reported.all
      yield assertTrue(afterFirst.isEmpty, afterReplay.map(_._2) == List("invalid_assertion"))
    },
    test("a missing or unregistered certificate is certificate_mismatch each time") {
      for
        reported <- reporter
        auth = authenticator(Some(selfSignedClient), failures = reported)
        _ <- bySecret(auth)
        _ <- bySecret(auth, certificate = Some(TestEnvConfig.otherClientCertificate))
        seen <- reported.all
      yield assertTrue(seen.map(_._2) == List("certificate_mismatch", "certificate_mismatch"))
    },
    test("a missing secret where one is required is secret_required") {
      for
        reported <- reporter
        _ <- authenticator(Some(secretClient), failures = reported)
          .authenticate(ClientIdWithSecret(secretClient.id, None), None, AuthenticatedEndpoint.Token, secretRequired = true)
          .either
        seen <- reported.all
      yield assertTrue(seen.map(_._2) == List("secret_required"))
    },
    test("a public client of a fapi2 tenant is profile_refused, under the method it registered") {
      for
        reported <- reporter
        _ <- bySecret(authenticator(Some(publicClient), SecurityProfile.fapi2, failures = reported), id = publicClient.id)
        seen <- reported.all
      yield assertTrue(seen == List((publicClient.id: String, "profile_refused", AuthMethod.none.toString)))
    },
    test("success and an unreachable guard report nothing") {
      for
        now <- Clock.instant
        reported <- reporter
        ok <- byAssertion(authenticator(Some(assertionClient), failures = reported), signAssertion(now))
        down <- byAssertion(
          authenticator(Some(assertionClient), guard = UnreachableGuard, failures = reported),
          signAssertion(now, jti = "other"),
        )
        seen <- reported.all
      yield assertTrue(ok.isRight, down.isLeft, seen.isEmpty)
    },
  )

  def spec = suite("ClientAuthentication")(
    assertionSuite,
    audienceSuite,
    certificateSuite,
    certificateReadingSuite,
    relayedSuite,
    profileSuite,
    auditSuite,
  ) @@ TestAspect.silentLogging
