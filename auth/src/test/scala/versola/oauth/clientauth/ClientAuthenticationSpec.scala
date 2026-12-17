package versola.oauth.clientauth

import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.{Curve, ECKey}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import org.scalamock.stubs.ZIOStubs
import versola.audit.ClientAuthFailures
import versola.auth.TestEnvConfig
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
}
import versola.util.{ClientAssertion, JsonWebKeySet, Secret, TestCertificates}
import zio.*
import zio.http.{Request, URL}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.{ECPrivateKey, ECPublicKey}
import java.time.Instant
import java.util.Date

/** RFC 7523 §2.2 `private_key_jwt` and RFC 8705 §2.2 `self_signed_tls_client_auth` as the
  * authenticator sees them: which credential a client's registration makes acceptable -- the
  * two read the same `jwks` column and must not be interchangeable -- and what the replay
  * guard's answer does to the request.
  *
  * The assertion service under test is the real one -- the rule being checked is how
  * verification and replay combine into an authentication decision, so only the repository the
  * replay guard reads is stood in for.
  */
object ClientAuthenticationSpec extends ZIOSpecDefault, ZIOStubs:

  private val keyPairGenerator = KeyPairGenerator.getInstance("EC")
  keyPairGenerator.initialize(Curve.P_256.toECParameterSpec)
  private val keyPair = keyPairGenerator.generateKeyPair()
  private val privateKey = keyPair.getPrivate.asInstanceOf[ECPrivateKey]
  private val jwk = ECKey.Builder(Curve.P_256, keyPair.getPublic.asInstanceOf[ECPublicKey]).keyID("ec-1").build()

  private val clientId = ClientId("assertion-client")
  private val issuer = TestEnvConfig.coreConfig.jwt.issuer

  private val keySet = JsonWebKeySet(
    Json.Obj("keys" -> Json.Arr(jwk.toJSONString.fromJson[Json.Obj].toOption.get)),
  )

  /** A client that authenticates by assertion. It keeps the secret every `web` client is
    * issued, which is what makes "the secret is no longer accepted" a rule to check rather
    * than a consequence of there being none. */
  private val assertionClient = TestEnvConfig.mtlsClient(clientId).copy(
    authMethod = AuthMethod.private_key_jwt,
    mtlsAuth = None,
    secret = Some(Secret(Array.fill(32)(1.toByte))),
    jwks = Some(keySet),
  )

  private def assertion(
      now: Instant,
      audience: String = issuer,
      jti: String = "jti-1",
      subject: String = clientId,
  ): String =
    val claims = JWTClaimsSet.Builder()
      .issuer(subject)
      .subject(subject)
      .audience(audience)
      .jwtID(jti)
      .expirationTime(Date.from(now.plusSeconds(60)))
      .build()
    val jwt = SignedJWT(JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-1").build(), claims)
    jwt.sign(ECDSASigner(privateKey))
    jwt.serialize()

  private val failures: ClientAuthFailures = ClientAuthFailures.noop

  /** Remembers what it is given, which is all the authenticator's decision depends on. */
  private class RecordingRepository(seen: Ref[Set[(String, String)]]) extends ClientAssertionRepository:
    override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant): Task[Boolean] =
      seen.modify(recorded => (!recorded((clientId, jti)), recorded + ((clientId, jti))))

    override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant): Task[Boolean] = ZIO.succeed(false)

    override def isRecorded(clientId: String, jti: String): Task[Boolean] = seen.get.map(_.contains((clientId, jti)))

  private def authentication(
      client: Option[OAuthClientRecord],
      repository: ClientAssertionRepository,
      profile: SecurityProfile = SecurityProfile.fapi2,
      reported: ClientAuthFailures = failures,
  ) =
    val configuration = stub[OAuthConfigurationService]
    configuration.getSecurityProfile.returnsWith(ZIO.succeed(profile))
    configuration.find.returnsWith(ZIO.succeed(client))
    configuration.verifySecret.returnsWith(ZIO.succeed(client))
    configuration.getClientAssertionSigningAlgorithms.returnsWith(
      ZIO.succeed(ClientAssertion.Algorithm.Default),
    )
    configuration.getClientAssertionMaxLifetime.returnsWith(ZIO.succeed(5.minutes))
    ClientAuthentication.Impl(
      configuration,
      ClientAssertionService.Impl(repository, configuration),
      TestEnvConfig.coreConfig,
      reported,
    )

  /** Keeps what the authenticator tells the audit log, which is all a case about it needs. */
  private final class RecordingFailures(seen: Ref[List[(String, String, String)]]) extends ClientAuthFailures:
    override def failed(clientId: String, reason: String, method: String): UIO[Unit] = seen.update(_ :+ ((clientId, reason, method)))
    override def refused(
        kind: versola.util.audit.AuditKind,
        outcome: versola.util.audit.AuditOutcome,
        clientId: Option[String],
        reason: String,
        details: versola.audit.AuthAuditDetails.Coalesced,
    ): UIO[Unit] = ZIO.unit
    val all: UIO[List[(String, String, String)]] = seen.get

  private object UnreachableRepository extends ClientAssertionRepository:
    override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant): Task[Boolean] =
      ZIO.fail(RuntimeException("no connection"))

    override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant): Task[Boolean] =
      ZIO.fail(RuntimeException("no connection"))

    override def isRecorded(clientId: String, jti: String): Task[Boolean] = ZIO.fail(RuntimeException("no connection"))

  private def reporting = Ref.make(List.empty[(String, String, String)]).map(RecordingFailures(_))

  private def recording = Ref.make(Set.empty[(String, String)]).map(RecordingRepository(_))

  /** A certificate that exists only for these tests, so which source a value came from is
    * visible in the subject: nothing else in the fixtures carries this DN. */
  private val sessionCertificate = TestCertificates.generate(subject = "CN=tls-session,O=Versola,C=KZ")

  private val sessionSubjectDn = "CN=tls-session,O=Versola,C=KZ"

  /** An authenticator whose tenant reads nginx's header, for the cases that turn on which of
    * the two certificate sources is consulted. */
  private def certificateReader(source: Option[MtlsCertificateSource]) =
    val configuration = stub[OAuthConfigurationService]
    configuration.find.returnsWith(ZIO.succeed(Some(TestEnvConfig.mtlsClient(clientId))))
    configuration.getMtlsCertificateSource.returnsWith(ZIO.succeed(source))
    ClientAuthentication.Impl(
      configuration,
      ClientAssertionService.Impl(RecordingRepository(null), configuration),
      TestEnvConfig.coreConfig,
      failures,
    )

  private def requestWith(
      certificate: Option[java.security.cert.X509Certificate],
      header: Option[String],
  ): Request =
    val base = Request.get(URL.empty).copy(remoteCertificate = certificate)
    header.fold(base)(value => base.addHeader("ssl-client-cert", value))

  /** A client that authenticates by RFC 8705 §2.2: its certificate's public key is one of the
    * keys it registered, and there is no subject value anywhere in its registration. */
  private val selfSignedClient = TestEnvConfig.mtlsClient(clientId).copy(
    authMethod = AuthMethod.self_signed_tls_client_auth,
    mtlsAuth = Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
    jwks = Some(TestEnvConfig.clientCertificateKeySet),
  )

  /** A public client, which a bare `client_id` authenticates -- unless its tenant asserts
    * FAPI 2.0 (#353). */
  private val publicClient = TestEnvConfig.mtlsClient(ClientId("public-client")).copy(
    authMethod = AuthMethod.none,
    mtlsAuth = None,
    secret = None,
    jwks = None,
  )

  private def profiled(client: OAuthClientRecord, profile: SecurityProfile) =
    val configuration = stub[OAuthConfigurationService]
    configuration.find.returnsWith(ZIO.succeed(Some(client)))
    configuration.verifySecret.returnsWith(ZIO.succeed(Some(client)))
    configuration.getSecurityProfile.returnsWith(ZIO.succeed(profile))
    configuration.getClientAssertionSigningAlgorithms.returnsWith(ZIO.succeed(ClientAssertion.Algorithm.Default))
    configuration.getClientAssertionMaxLifetime.returnsWith(ZIO.succeed(5.minutes))
    (
      ClientAuthentication.Impl(
        configuration,
        ClientAssertionService.Impl(RecordingRepository(null), configuration),
        TestEnvConfig.coreConfig,
        failures,
      ),
      configuration,
    )

  private val securityProfileSuite = suite("security profile")(
    test("refuses a public client of a fapi2 tenant at every endpoint") {
      val (authenticator, _) = profiled(publicClient, SecurityProfile.fapi2)
      for results <- ZIO.foreach(AuthenticatedEndpoint.values.toList)(endpoint =>
          authenticator.authenticate(ClientIdWithSecret(publicClient.id, None), None, endpoint).either,
        )
      yield assertTrue(results.forall(_ == Left(())))
    },
    // #352: on a standard tenant a public client still revokes its own tokens by client_id --
    // RFC 7009 §2.1 has it prove the token was issued to it, not a credential it has none of.
    test("authenticates a public client of a standard tenant by its bare client_id, as before") {
      val (authenticator, _) = profiled(publicClient, SecurityProfile.standard)
      for
        token <- authenticator.authenticate(ClientIdWithSecret(publicClient.id, None), None, AuthenticatedEndpoint.Token).either
        revoke <- authenticator.authenticate(ClientIdWithSecret(publicClient.id, None), None, AuthenticatedEndpoint.Revocation).either
      yield assertTrue(token == Right(publicClient), revoke == Right(publicClient))
    },
    test("never reads the profile for a confidential client") {
      val confidential = publicClient.copy(authMethod = AuthMethod.client_secret, secret = Some(Secret(Array.fill(32)(1.toByte))))
      val (authenticator, configuration) = profiled(confidential, SecurityProfile.fapi2)
      for
        result <- authenticator.authenticate(
          ClientIdWithSecret(confidential.id, Some(Secret(Array.fill(32)(1.toByte)))),
          None,
          AuthenticatedEndpoint.Token,
        ).either
        lookups = configuration.getSecurityProfile.times
      yield assertTrue(result == Right(confidential), lookups == 0)
    },
  )

  def spec = suite("ClientAuthentication")(
    securityProfileSuite,
    test("authenticates a client whose registered keys verify the assertion it presented") {
      for
        now <- Clock.instant
        repository <- recording
        result <- authentication(Some(assertionClient), repository).authenticate(
          ClientIdWithAssertion(clientId, assertion(now)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result.map(_.id) == Right(clientId))
    },
    test("FAPI 2.0 §5.3.2.1-8: refuses an assertion addressed to the endpoint rather than the issuer") {
      for
        now <- Clock.instant
        repository <- recording
        result <- authentication(Some(assertionClient), repository).authenticate(
          ClientIdWithAssertion(clientId, assertion(now, audience = s"$issuer/token")),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result == Left(()))
    },
    test("a standard-profile tenant accepts an assertion addressed to the endpoint it arrived at, and not to another") {
      for
        now <- Clock.instant
        repository <- recording
        authenticator = authentication(Some(assertionClient), repository, SecurityProfile.standard)
        atPar <- authenticator.authenticate(
          ClientIdWithAssertion(clientId, assertion(now, audience = s"$issuer/par")),
          certificate = None,
          endpoint = AuthenticatedEndpoint.PushedAuthorizationRequest,
        ).either
        // The same assertion at a different endpoint: `aud` names a server this request did
        // not reach, which is what RFC 7523 §3's audience check is for.
        atRevocation <- authenticator.authenticate(
          ClientIdWithAssertion(clientId, assertion(now, audience = s"$issuer/par", jti = "jti-2")),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Revocation,
        ).either
      yield assertTrue(atPar.isRight, atRevocation == Left(()))
    },
    test("accepts the issuer identifier as the audience, which FAPI 2.0 and the OAuth security BCP read it as") {
      for
        now <- Clock.instant
        repository <- recording
        result <- authentication(Some(assertionClient), repository).authenticate(
          ClientIdWithAssertion(clientId, assertion(now, audience = issuer)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result.isRight)
    },
    test("refuses an assertion for a client that registered no keys, however well it verifies") {
      for
        now <- Clock.instant
        repository <- recording
        result <- authentication(
          Some(assertionClient.copy(authMethod = AuthMethod.client_secret, jwks = None)),
          repository,
        ).authenticate(
          ClientIdWithAssertion(clientId, assertion(now)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result == Left(()))
    },
    test("refuses the secret of a client that registered keys, so the method cannot be declined") {
      for
        repository <- recording
        result <- authentication(Some(assertionClient), repository).authenticate(
          ClientIdWithSecret(clientId, assertionClient.secret),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result == Left(()))
    },
    test("refuses a jti the replay guard has already recorded for that client") {
      for
        now <- Clock.instant
        repository <- recording
        authenticator = authentication(Some(assertionClient), repository)
        first <- authenticator.authenticate(
          ClientIdWithAssertion(clientId, assertion(now)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
        replay <- authenticator.authenticate(
          ClientIdWithAssertion(clientId, assertion(now)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(first.isRight, replay == Left(()))
    },
    test("reports an unreachable replay guard as this server's failure, not the client's") {
      val unreachable = new ClientAssertionRepository:
        override def recordIfAbsent(clientId: String, jti: String, expiresAt: Instant): Task[Boolean] =
          ZIO.fail(RuntimeException("no connection"))

        override def recordFirstAbsent(clientId: String, jtis: List[String], expiresAt: Instant): Task[Boolean] =
          ZIO.fail(RuntimeException("no connection"))

        override def isRecorded(clientId: String, jti: String): Task[Boolean] = ZIO.fail(RuntimeException("no connection"))

      for
        now <- Clock.instant
        result <- authentication(Some(assertionClient), unreachable).authenticate(
          ClientIdWithAssertion(clientId, assertion(now)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result.left.exists(_.isInstanceOf[Throwable]))
    },
    test("authenticates a self-signed client whose certificate carries a key it registered") {
      for
        repository <- recording
        result <- authentication(Some(selfSignedClient), repository).authenticate(
          ClientIdWithSecret(clientId, None),
          certificate = Some(TestEnvConfig.clientCertificate),
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result.map(_.id) == Right(clientId))
        .label("RFC 8705 §2.2: the key is the credential, so no subject is compared")
    },
    test("refuses a self-signed client presenting a certificate whose key it never registered") {
      for
        repository <- recording
        result <- authentication(Some(selfSignedClient), repository).authenticate(
          ClientIdWithSecret(clientId, None),
          certificate = Some(TestEnvConfig.otherClientCertificate),
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result == Left(()))
    },
    test("refuses a self-signed client that presented no certificate at all") {
      for
        repository <- recording
        result <- authentication(Some(selfSignedClient), repository).authenticate(
          ClientIdWithSecret(clientId, None),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result == Left(()))
    },
    test("refuses an assertion signed with the keys a self-signed client registered for §2.2") {
      for
        now <- Clock.instant
        repository <- recording
        result <- authentication(
          Some(selfSignedClient.copy(jwks = Some(keySet))),
          repository,
        ).authenticate(
          ClientIdWithAssertion(clientId, assertion(now)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(result == Left(()))
        .label("those keys are matched against a certificate; an assertion is a second credential")
    },
    test("still matches a §2.1 client by subject, keys or no keys in the picture") {
      for
        repository <- recording
        authenticator = authentication(Some(TestEnvConfig.mtlsClient(clientId)), repository)
        matched <- authenticator.authenticate(
          ClientIdWithSecret(clientId, None),
          certificate = Some(TestEnvConfig.clientCertificate),
          endpoint = AuthenticatedEndpoint.Token,
        ).either
        mismatched <- authenticator.authenticate(
          ClientIdWithSecret(clientId, None),
          certificate = Some(TestEnvConfig.otherClientCertificate),
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(matched.map(_.id) == Right(clientId), mismatched == Left(()))
    },
    // RFC 8705 §5: a listener `auth` terminates itself validates the chain against anchors it
    // was configured with, which is a stronger fact than a header asserting the same thing.
    // Where both exist the header is not consulted at all -- see `readCertificate`.
    test("reads the certificate off the connection when the listener terminated one") {
      for
        result <- certificateReader(source = None).certificate(
          requestWith(Some(sessionCertificate.certificate), header = None),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.Authentication,
        )
      yield assertTrue(result.map(_.subjectDn) == Some(sessionSubjectDn))
        .label("no header is configured for this tenant, and a certificate is still found")
    },
    test("prefers the connection's certificate over a header naming a different one") {
      for
        result <- certificateReader(source = Some(TestEnvConfig.nginxCertificateSource)).certificate(
          requestWith(
            Some(sessionCertificate.certificate),
            header = Some(TestEnvConfig.escapedClientCertificatePem),
          ),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.Authentication,
        )
      yield assertTrue(
        result.map(_.subjectDn) == Some(sessionSubjectDn),
        result.map(_.subjectDn) != Some(TestEnvConfig.clientCertificateSubjectDn),
      ).label("a request over the mTLS listener cannot talk its way out of what it presented")
    },
    // #420: an edge-fronted native client binds nothing to its certificate, but still
    // authenticates with it -- so /token has to read it for the client's sake alone.
    test("reads the certificate at /token for an edge-fronted native client whose tokens it does not bind") {
      val native = TestEnvConfig.mtlsClient(clientId).copy(applicationType = ApplicationType.native)
      val configuration = stub[OAuthConfigurationService]
      configuration.find.returnsWith(ZIO.succeed(Some(native)))
      configuration.getMtlsCertificateSource.returnsWith(ZIO.succeed(None))
      val reader = ClientAuthentication.Impl(
        configuration,
        ClientAssertionService.Impl(RecordingRepository(null), configuration),
        TestEnvConfig.coreConfig,
        failures,
      )
      for
        result <- reader.certificate(
          requestWith(Some(sessionCertificate.certificate), header = None),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.TokenIssuance,
        )
      yield assertTrue(!native.bindsAccessTokens, result.map(_.subjectDn) == Some(sessionSubjectDn))
    },
    test("still reads the header when nothing came off the connection") {
      for
        result <- certificateReader(source = Some(TestEnvConfig.nginxCertificateSource)).certificate(
          requestWith(certificate = None, header = Some(TestEnvConfig.escapedClientCertificatePem)),
          ClientIdWithSecret(clientId, None),
          CertificateRelevance.Authentication,
        )
      yield assertTrue(result.map(_.subjectDn) == Some(TestEnvConfig.clientCertificateSubjectDn))
        .label("§6.5 is how every tenant works today and is not disturbed by the listener")
    },
    test("records the jti against the client, so two clients may use the same one") {
      val otherId = ClientId("other-assertion-client")
      for
        now <- Clock.instant
        repository <- recording
        mine <- authentication(Some(assertionClient), repository).authenticate(
          ClientIdWithAssertion(clientId, assertion(now)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
        theirs <- authentication(
          Some(assertionClient.copy(id = otherId)),
          repository,
        ).authenticate(
          ClientIdWithAssertion(otherId, assertion(now, subject = otherId)),
          certificate = None,
          endpoint = AuthenticatedEndpoint.Token,
        ).either
      yield assertTrue(mine.isRight, theirs.isRight)
    },
    suite("audit log (client.auth_failed)")(
      test("a wrong secret, or one for no client, is reported as invalid_credentials with the method the client registered") {
        for
          repository <- recording
          reported <- reporting
          result <- authentication(None, repository, reported = reported).authenticate(
            ClientIdWithSecret(clientId, Some(Secret(Array.fill(32)(9.toByte)))),
            certificate = None,
            endpoint = AuthenticatedEndpoint.Token,
          ).either
          seen <- reported.all
        yield assertTrue(result == Left(()), seen == List((clientId: String, "invalid_credentials", "client_secret")))
      },
      test("the secret of a client that registered keys is reported as method_mismatch") {
        for
          repository <- recording
          reported <- reporting
          _ <- authentication(Some(assertionClient), repository, reported = reported).authenticate(
            ClientIdWithSecret(clientId, assertionClient.secret),
            certificate = None,
            endpoint = AuthenticatedEndpoint.Token,
          ).either
          seen <- reported.all
        yield assertTrue(seen.map(_._2) == List("method_mismatch"))
      },
      test("an assertion that does not verify is reported as invalid_assertion, with no assertion in what is passed on") {
        for
          now <- Clock.instant
          repository <- recording
          reported <- reporting
          result <- authentication(Some(assertionClient), repository, reported = reported).authenticate(
            ClientIdWithAssertion(clientId, assertion(now, audience = s"$issuer/token")),
            certificate = None,
            endpoint = AuthenticatedEndpoint.Token,
          ).either
          seen <- reported.all
        yield assertTrue(result == Left(()), seen == List((clientId: String, "invalid_assertion", "private_key_jwt")))
      },
      test("a replayed jti is the same failure") {
        for
          now <- Clock.instant
          repository <- recording
          reported <- reporting
          authenticator = authentication(Some(assertionClient), repository, reported = reported)
          _ <- authenticator.authenticate(ClientIdWithAssertion(clientId, assertion(now)), None, AuthenticatedEndpoint.Token).either
          _ <- authenticator.authenticate(ClientIdWithAssertion(clientId, assertion(now)), None, AuthenticatedEndpoint.Token).either
          seen <- reported.all
        yield assertTrue(seen.map(_._2) == List("invalid_assertion"))
      },
      test("a certificate that is missing or is not the registered one is reported as certificate_mismatch") {
        for
          repository <- recording
          reported <- reporting
          authenticator = authentication(Some(selfSignedClient), repository, reported = reported)
          _ <- authenticator.authenticate(ClientIdWithSecret(clientId, None), None, AuthenticatedEndpoint.Token).either
          _ <- authenticator.authenticate(
            ClientIdWithSecret(clientId, None),
            Some(TestEnvConfig.otherClientCertificate),
            AuthenticatedEndpoint.Token,
          ).either
          seen <- reported.all
        yield assertTrue(seen.map(_._2) == List("certificate_mismatch", "certificate_mismatch"))
      },
      test("a public client of a fapi2 tenant is reported as profile_refused") {
        for
          repository <- recording
          reported <- reporting
          _ <- authentication(Some(publicClient), repository, SecurityProfile.fapi2, reported).authenticate(
            ClientIdWithSecret(publicClient.id, None),
            None,
            AuthenticatedEndpoint.Token,
          ).either
          seen <- reported.all
        yield assertTrue(seen.map(_._2).contains("profile_refused"))
      },
      test("a client that authenticates, and an unreachable replay guard (this server's failure), report nothing") {
        for
          now <- Clock.instant
          repository <- recording
          reported <- reporting
          ok <- authentication(Some(assertionClient), repository, reported = reported).authenticate(
            ClientIdWithAssertion(clientId, assertion(now)),
            None,
            AuthenticatedEndpoint.Token,
          ).either
          down <- authentication(Some(assertionClient), UnreachableRepository, reported = reported).authenticate(
            ClientIdWithAssertion(clientId, assertion(now, jti = "other")),
            None,
            AuthenticatedEndpoint.Token,
          ).either
          seen <- reported.all
        yield assertTrue(ok.isRight, down.isLeft, seen.isEmpty)
      },
    ),
  ) @@ TestAspect.silentLogging
