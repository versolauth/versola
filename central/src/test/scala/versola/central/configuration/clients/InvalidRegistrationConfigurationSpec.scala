package versola.central.configuration.clients

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.RSAKey
import versola.central.TestClients
import versola.central.configuration.ConsentFlowDto
import versola.central.configuration.challenges.SecurityProfile
import versola.central.configuration.tenants.TenantId
import versola.util.{JsonWebKeySet, Patch, PrivateClientCertificate, PrivateJsonWebKey, RedirectUri, TestCertificates, UnitSpecBase}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.interfaces.RSAPublicKey

object InvalidRegistrationConfigurationSpec extends UnitSpecBase:

  private val clientId = ClientId("registration-client")

  private val signingKeyPair =
    val generator = java.security.KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair()

  private def jwkDocument(kid: String, withPrivate: Boolean): Json.Obj =
    val builder = RSAKey.Builder(signingKeyPair.getPublic.nn.asInstanceOf[RSAPublicKey])
      .keyID(kid)
      .algorithm(JWSAlgorithm.PS256)
    if withPrivate then builder.privateKey(signingKeyPair.getPrivate.nn)
    builder.build().nn.toJSONString.nn.fromJson[Json.Obj].toOption.get

  private val edgeSigningKey = PrivateJsonWebKey(jwkDocument("edge-key", withPrivate = true))
  private val publishedJwks = JsonWebKeySet(
    Json.Obj("keys" -> Json.Arr(jwkDocument("edge-key", withPrivate = false))),
  )

  private val consentFlowKeptSuite =
    val consent = ConsentFlow(allowPartial = false, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)
    suite("validateConsentFlowKept")(
      test("refuses to remove the consent flow of a client that has one") {
        val result = InvalidRegistrationConfiguration.validateConsentFlowKept(clientId, Some(Patch.Deleted), Some(consent))
        assertTrue(result.exists(_.reason.startsWith("consentFlow cannot be removed")))
      },
      test("accepts changing the consent flow of a client that has one") {
        val change =
          Patch.Modified(ConsentFlowDto(allowPartial = true, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false))
        assertTrue(InvalidRegistrationConfiguration.validateConsentFlowKept(clientId, Some(change), Some(consent)).isEmpty)
      },
      test("accepts a patch that leaves the consent flow alone") {
        assertTrue(InvalidRegistrationConfiguration.validateConsentFlowKept(clientId, None, Some(consent)).isEmpty)
      },
      test("accepts clearing a consent flow the client never had") {
        assertTrue(InvalidRegistrationConfiguration.validateConsentFlowKept(clientId, Some(Patch.Deleted), None).isEmpty)
      },
    )

  private val edgeSigningKeySuite = suite("validateEdgeSigningKey")(
    test("accepts a signing key whose public half the client's jwks publishes") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeSigningKey(clientId, Some(edgeSigningKey), None, Some(publishedJwks))
          .isEmpty,
      )
    },
    test("leaves a client that registers no signing key alone") {
      assertTrue(
        InvalidRegistrationConfiguration.validateEdgeSigningKey(clientId, None, None, None).isEmpty,
      )
    },
    test("rejects a signing key with no jwks to verify what it signs") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeSigningKey(clientId, Some(edgeSigningKey), None, None)
          .exists(_.reason.contains("needs jwks")),
      )
    },
    // A `self_signed_tls_client_auth` client is the one that passes every other rule here: it
    // is required to publish jwks, and the edge key can be published in it. Auth still refuses
    // the assertion, because for an mTLS client those keys answer a certificate.
    test("rejects a signing key for a client that authenticates by certificate") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeSigningKey(
            clientId,
            Some(edgeSigningKey),
            Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
            Some(publishedJwks),
          )
          .exists(_.reason.contains("cannot be combined with mtlsAuth")),
      )
    },
    test("rejects a signing key the client's jwks does not publish") {
      val other = JsonWebKeySet(
        Json.Obj("keys" -> Json.Arr(jwkDocument("some-other-key", withPrivate = false))),
      )
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeSigningKey(clientId, Some(edgeSigningKey), None, Some(other))
          .exists(_.reason.contains("does not publish")),
      )
    },
    test("rejects a public key registered as a signing key") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeSigningKey(
            clientId,
            Some(PrivateJsonWebKey(jwkDocument("edge-key", withPrivate = false))),
            None,
            Some(publishedJwks),
          )
          .exists(_.reason.contains("private")),
      )
    },
  )

  private val clientCertificate =
    TestCertificates.generate(subject = "CN=web-app,O=Versola,C=KZ", dnsName = Some("web-app.versola.test"))

  private val edgeClientCertificate = PrivateClientCertificate(clientCertificate.bundle)

  private val edgeClientCertificateSuite = suite("validateEdgeClientCertificate")(
    test("accepts a certificate carrying the subject value the client is recognised by") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(
            clientId,
            Some(edgeClientCertificate),
            Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "web-app.versola.test")),
            None,
            requireSignedRequestObject = false,
          )
          .isEmpty,
      )
    },
    test("accepts a self-signed registration whose jwks publishes the certificate's key") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(
            clientId,
            Some(edgeClientCertificate),
            Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
            Some(clientCertificate.jwks),
            requireSignedRequestObject = false,
          )
          .isEmpty,
      )
    },
    test("leaves a client that registers no certificate alone") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(clientId, None, None, None, requireSignedRequestObject = false)
          .isEmpty,
      )
    },
    test("rejects a certificate for a client that registered no mtlsAuth") {
      // Nothing would ever read it: auth looks for a forwarded certificate only where the
      // registration says one authenticates.
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(
            clientId,
            Some(edgeClientCertificate),
            None,
            None,
            requireSignedRequestObject = false,
          )
          .exists(_.reason.contains("needs mtlsAuth")),
      )
    },
    test("rejects a certificate carrying a different subject value than the one registered") {
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(
            clientId,
            Some(edgeClientCertificate),
            Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "someone-else.versola.test")),
            None,
            requireSignedRequestObject = false,
          )
          .exists(_.reason.contains("carries no san_dns")),
      )
    },
    test("rejects a self-signed registration whose jwks publishes some other key") {
      val other = TestCertificates.generate(subject = "CN=other,O=Versola,C=KZ")
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(
            clientId,
            Some(edgeClientCertificate),
            Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
            Some(other.jwks),
            requireSignedRequestObject = false,
          )
          .exists(_.reason.contains("does not publish")),
      )
    },
    test("rejects a certificate registered beside a signed request object requirement") {
      // The edge would hold a certificate and no key to sign the object with, and would fail
      // at the first authorization request rather than here.
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(
            clientId,
            Some(edgeClientCertificate),
            Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
            Some(clientCertificate.jwks),
            requireSignedRequestObject = true,
          )
          .exists(_.reason.contains("requireSignedRequestObject")),
      )
    },
    test("rejects a certificate whose key does not belong to it") {
      val mismatched = PrivateClientCertificate(
        s"${clientCertificate.certificatePem}\n${TestCertificates.generate().privateKeyPem}",
      )
      assertTrue(
        InvalidRegistrationConfiguration
          .validateEdgeClientCertificate(
            clientId,
            Some(mismatched),
            Some(MutualTlsAuth.SelfSignedTlsClientAuth()),
            Some(clientCertificate.jwks),
            requireSignedRequestObject = false,
          )
          .exists(_.reason.contains("does not belong to its certificate")),
      )
    },
  )

  // ── tenant security profile ──────────────────────────────────────────────────────────────

  private val Https = "https://app.example/callback"

  /** A conformant web client: certificate-authenticated, sender-constrained, pushing its requests, one https redirect. */
  private val conformant = InvalidRegistrationConfiguration.ProfileSubject(
    authMethod = AuthMethod.tls_client_auth,
    senderConstrained = true,
    requirePushedAuthorizationRequests = true,
    redirectUris = Set(RedirectUri(Https)),
    native = false,
  )

  private def fapi2(subject: InvalidRegistrationConfiguration.ProfileSubject, allowHttpLoopback: Boolean = false) =
    InvalidRegistrationConfiguration.profileViolations(SecurityProfile.fapi2, subject, allowHttpLoopback)

  private def redirects(uris: String*) = uris.map(RedirectUri(_)).toSet

  private val profileViolationsSuite = suite("profileViolations")(
    test("a conformant client has none") {
      assertTrue(fapi2(conformant).isEmpty)
    },
    test("admits each credential that is not a shared secret") {
      val methods = List(AuthMethod.private_key_jwt, AuthMethod.tls_client_auth, AuthMethod.self_signed_tls_client_auth)
      assertTrue(methods.forall(method => fapi2(conformant.copy(authMethod = method)).isEmpty))
    },
    test("refuses client_secret and none, naming the method") {
      assertTrue(
        fapi2(conformant.copy(authMethod = AuthMethod.client_secret)).exists(_.contains("not client_secret")),
        fapi2(conformant.copy(authMethod = AuthMethod.none)).exists(_.contains("not none")),
      )
    },
    test("refuses a client whose tokens are not sender-constrained") {
      assertTrue(fapi2(conformant.copy(senderConstrained = false)).exists(_.contains("sender-constrained")))
    },
    test("requires pushed authorization requests of a client with redirect URIs only") {
      val service = conformant.copy(redirectUris = Set.empty, requirePushedAuthorizationRequests = false)
      assertTrue(
        fapi2(conformant.copy(requirePushedAuthorizationRequests = false)).exists(_.contains("pushed authorization")),
        fapi2(service).isEmpty,
      )
    },
    test("refuses http to a host that is not loopback, even where loopback is allowed") {
      val subject = conformant.copy(redirectUris = redirects("http://app.example/callback"))
      assertTrue(
        fapi2(subject).exists(_.contains("https")),
        fapi2(subject, allowHttpLoopback = true).exists(_.contains("https")),
        fapi2(subject.copy(native = true)).exists(_.contains("https")),
      )
    },
    test("refuses loopback http for a web client, and a private-use scheme for any client") {
      assertTrue(
        fapi2(conformant.copy(redirectUris = redirects("http://127.0.0.1:8080/cb"))).exists(_.contains("https")),
        fapi2(conformant.copy(redirectUris = redirects("com.example.app:/callback"))).exists(_.contains("https")),
        fapi2(conformant.copy(redirectUris = redirects("com.example.app:/callback"), native = true)).exists(_.contains("https")),
      )
    },
    test("admits loopback http, 127.0.0.1 and localhost, to a native client or when the environment allows it") {
      val loopback = conformant.copy(redirectUris = redirects("http://127.0.0.1:8080/cb", "http://localhost:3000/cb"))
      assertTrue(
        fapi2(loopback.copy(native = true)).isEmpty,
        fapi2(loopback, allowHttpLoopback = true).isEmpty,
      )
    },
    test("admits a native client authenticated by certificate, redirecting over https with DPoP-bound tokens") {
      assertTrue(fapi2(conformant.copy(native = true)).isEmpty)
    },
    test("compares the scheme exactly: upper-case spellings are refused, lowercase admitted") {
      assertTrue(
        fapi2(conformant.copy(redirectUris = redirects("HTTPS://a.example/cb"))).exists(_.contains("https")),
        fapi2(conformant.copy(redirectUris = redirects("Https://a.example/cb"))).exists(_.contains("https")),
        fapi2(conformant.copy(redirectUris = redirects("HTTP://localhost/cb")), allowHttpLoopback = true).exists(_.contains("https")),
        fapi2(conformant.copy(redirectUris = redirects("https://a.example/cb"))).isEmpty,
        fapi2(conformant.copy(redirectUris = redirects("http://localhost/cb")), allowHttpLoopback = true).isEmpty,
      )
    },
    test("refuses an https redirect URI that names no host") {
      assertTrue(
        fapi2(conformant.copy(redirectUris = redirects("https:///callback"))).exists(_.contains("https")),
        fapi2(conformant.copy(redirectUris = redirects("https:callback"))).exists(_.contains("https")),
      )
    },
    test("reports every defect, authentication first and then the constraint, pushing and each redirect") {
      val subject = conformant.copy(
        authMethod = AuthMethod.none,
        senderConstrained = false,
        requirePushedAuthorizationRequests = false,
        redirectUris = redirects("http://b.example/cb", "http://a.example/cb"),
      )
      val violations = fapi2(subject)
      assertTrue(
        violations.size == 5,
        violations(0).contains("not none"),
        violations(1).contains("sender-constrained"),
        violations(2).contains("pushed authorization"),
        // redirects come last, sorted, so the same client always reads the same list
        violations(3).contains("http://a.example/cb"),
        violations(4).contains("http://b.example/cb"),
      )
    },
    test("the standard profile has nothing to say about any client") {
      val defective = conformant.copy(authMethod = AuthMethod.none, senderConstrained = false, redirectUris = redirects("http://x.example"))
      assertTrue(
        InvalidRegistrationConfiguration.profileViolations(SecurityProfile.standard, defective, allowHttpLoopback = false).isEmpty,
      )
    },
  )

  private val validateSecurityProfileSuite = suite("validateSecurityProfile")(
    test("is absent under the standard profile, whatever the client is") {
      val defective = conformant.copy(authMethod = AuthMethod.none, senderConstrained = false, redirectUris = redirects("http://x.example"))
      assertTrue(
        InvalidRegistrationConfiguration.validateSecurityProfile(clientId, SecurityProfile.standard, defective, false).isEmpty,
      )
    },
    test("is absent for a client the profile admits") {
      assertTrue(
        InvalidRegistrationConfiguration.validateSecurityProfile(clientId, SecurityProfile.fapi2, conformant, false).isEmpty,
      )
    },
    test("carries every violation in one reason, joined by a semicolon, under the client's id") {
      val subject = conformant.copy(authMethod = AuthMethod.client_secret, senderConstrained = false)
      val violations = fapi2(subject)
      val failure = InvalidRegistrationConfiguration.validateSecurityProfile(clientId, SecurityProfile.fapi2, subject, false)
      assertTrue(
        violations.size == 2,
        failure.map(_.reason) == Some(violations.mkString("; ")),
        failure.map(_.clientId) == Some(clientId),
      )
    },
  )

  // ── native clients fronted by edge ────────────────────────────────────────────────────────

  private def native(
      applicationType: ApplicationType = ApplicationType.native,
      authMethod: AuthMethod = AuthMethod.tls_client_auth,
      hasEdgeClientCertificate: Boolean = true,
      requirePushedAuthorizationRequests: Boolean = true,
      dpopBoundAccessTokens: Boolean = true,
      certificateBoundAccessTokens: Boolean = false,
      redirectUris: Set[String] = Set(Https),
  ): Option[String] =
    InvalidRegistrationConfiguration.validateEdgeFrontedNative(
      clientId,
      applicationType,
      authMethod,
      hasEdgeClientCertificate,
      requirePushedAuthorizationRequests,
      dpopBoundAccessTokens,
      certificateBoundAccessTokens,
      redirectUris,
    ).map(_.reason)

  private val edgeFrontedNativeSuite = suite("validateEdgeFrontedNative")(
    test("accepts a native client holding what edge needs to act for it") {
      assertTrue(native().isEmpty)
    },
    test("ignores a public native client, and every web client whatever it sets") {
      assertTrue(
        native(authMethod = AuthMethod.none, hasEdgeClientCertificate = false, redirectUris = Set.empty).isEmpty,
        native(applicationType = ApplicationType.web, authMethod = AuthMethod.client_secret, redirectUris = Set.empty).isEmpty,
        native(applicationType = ApplicationType.web, hasEdgeClientCertificate = false, dpopBoundAccessTokens = false).isEmpty,
      )
    },
    test("refuses the methods a native app cannot present, naming the method") {
      assertTrue(
        native(authMethod = AuthMethod.client_secret).exists(_.contains("client_secret")),
        native(authMethod = AuthMethod.private_key_jwt).exists(_.contains("private_key_jwt")),
        native(authMethod = AuthMethod.self_signed_tls_client_auth).exists(_.contains("self_signed_tls_client_auth")),
      )
    },
    test("names the field each missing requirement is about") {
      assertTrue(
        native(hasEdgeClientCertificate = false).exists(_.contains("edgeClientCertificate")),
        native(requirePushedAuthorizationRequests = false).exists(_.contains("requirePushedAuthorizationRequests")),
        native(dpopBoundAccessTokens = false).exists(_.contains("dpopBoundAccessTokens")),
        native(certificateBoundAccessTokens = true).exists(_.contains("certificateBoundAccessTokens")),
        native(redirectUris = Set.empty).exists(_.contains("redirect URI")),
      )
    },
    test("refuses a custom-scheme or http redirect, naming the URI") {
      assertTrue(
        native(redirectUris = Set("com.example.app:/callback")).exists(_.contains("com.example.app:/callback")),
        native(redirectUris = Set("http://app.example/cb")).exists(_.contains("http://app.example/cb")),
      )
    },
    test("always names the first of several bad redirects in sorted order") {
      assertTrue(
        native(redirectUris = Set("http://z.example/cb", Https, "http://a.example/cb")).exists(_.contains("http://a.example/cb")),
      )
    },
    test("refuses a redirect that is not a URI at all, and an https one without a host") {
      assertTrue(
        native(redirectUris = Set("not a uri")).exists(_.contains("not a uri")),
        native(redirectUris = Set("https:///callback")).exists(_.contains("https:///callback")),
      )
    },
    test("accepts an https redirect written with an upper-case scheme") {
      assertTrue(native(redirectUris = Set("HTTPS://app.example/cb")).isEmpty)
    },
  )

  private val edgeFrontedNativeOrderSuite = suite("validateEdgeFrontedNative: which defect is named first")(
    test("every reason is prefixed as a native client's") {
      assertTrue(
        native(hasEdgeClientCertificate = false).exists(_.startsWith("native client ")),
        native(authMethod = AuthMethod.client_secret).exists(_.startsWith("native client cannot authenticate with client_secret")),
        native(redirectUris = Set.empty).exists(_.startsWith("native client ")),
      )
    },
    test("a client with every defect is told about the certificate first") {
      val everything = native(
        hasEdgeClientCertificate = false,
        requirePushedAuthorizationRequests = false,
        dpopBoundAccessTokens = false,
        certificateBoundAccessTokens = true,
        redirectUris = Set.empty,
      )
      assertTrue(everything.exists(_.contains("edgeClientCertificate")))
    },
    test("then pushed requests, then DPoP, then certificate binding, then the redirect URIs") {
      assertTrue(
        native(requirePushedAuthorizationRequests = false, dpopBoundAccessTokens = false)
          .exists(_.contains("requirePushedAuthorizationRequests")),
        native(dpopBoundAccessTokens = false, certificateBoundAccessTokens = true).exists(_.contains("dpopBoundAccessTokens")),
        native(certificateBoundAccessTokens = true, redirectUris = Set.empty).exists(_.contains("certificateBoundAccessTokens")),
        native(redirectUris = Set("http://a.example/cb")).exists(_.contains("http://a.example/cb")),
      )
    },
  )

  private val profileSubjectSuite = suite("ProfileSubject.of")(
    test("a DPoP-bound client is sender-constrained, and so is one whose tokens are bound by its certificate") {
      val client = TestClients.holding("subject", TenantId("tenant-a"), Set.empty)
      assertTrue(
        InvalidRegistrationConfiguration.ProfileSubject.of(
          client.copy(dpopBoundAccessTokens = true, mtlsAuth = None, certificateBoundAccessTokens = false),
        ).senderConstrained,
        InvalidRegistrationConfiguration.ProfileSubject.of(
          client.copy(
            dpopBoundAccessTokens = false,
            authMethod = AuthMethod.tls_client_auth,
            mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "a.example")),
          ),
        ).senderConstrained,
        !InvalidRegistrationConfiguration.ProfileSubject.of(
          client.copy(dpopBoundAccessTokens = false, mtlsAuth = None, certificateBoundAccessTokens = false),
        ).senderConstrained,
      )
    },
    test("an edge-fronted native client is sender-constrained by DPoP alone: its certificate is shared, so binds nothing") {
      val client = TestClients.holding("subject", TenantId("tenant-a"), Set.empty).copy(
        applicationType = ApplicationType.native,
        authMethod = AuthMethod.tls_client_auth,
        mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, "CN=app")),
      )
      assertTrue(
        InvalidRegistrationConfiguration.ProfileSubject.of(client.copy(dpopBoundAccessTokens = true)).senderConstrained,
        !InvalidRegistrationConfiguration.ProfileSubject.of(client.copy(dpopBoundAccessTokens = false)).senderConstrained,
      )
    },
    test("native is read off the application type, and off the device template for a client registered before it existed") {
      val client = TestClients.holding("subject", TenantId("tenant-a"), Set.empty).copy(applicationType = ApplicationType.web, template = None)
      assertTrue(
        InvalidRegistrationConfiguration.ProfileSubject.of(client.copy(applicationType = ApplicationType.native)).native,
        InvalidRegistrationConfiguration.ProfileSubject.of(client.copy(template = Some(ClientTemplate(ClientKind.device)))).native,
        !InvalidRegistrationConfiguration.ProfileSubject.of(client).native,
      )
    },
  )

  private def issued(
      authMethod: AuthMethod = AuthMethod.tls_client_auth,
      mtlsAuth: Option[MutualTlsAuth] = None,
      edgeClientCertificate: Option[PrivateClientCertificate] = None,
      issue: Boolean = true,
  ) = InvalidRegistrationConfiguration.validateIssuedEdgeClientCertificate(
    clientId,
    issue,
    authMethod,
    mtlsAuth,
    edgeClientCertificate,
  ).map(_.reason)

  private val issuedEdgeClientCertificateSuite = suite("validateIssuedEdgeClientCertificate")(
    test("accepts a tls_client_auth client stating neither its certificate nor its subject") {
      assertTrue(issued().isEmpty)
    },
    test("leaves a registration that issues nothing alone") {
      assertTrue(issued(authMethod = AuthMethod.client_secret, issue = false).isEmpty)
    },
    test("refuses every method but tls_client_auth") {
      assertTrue(
        issued(authMethod = AuthMethod.self_signed_tls_client_auth).exists(_.contains("self_signed_tls_client_auth")),
        issued(authMethod = AuthMethod.private_key_jwt).exists(_.contains("private_key_jwt")),
      )
    },
    test("refuses a certificate or a subject supplied beside the issued one") {
      val certificate = TestCertificates.generate(subject = "CN=supplied")
      assertTrue(
        issued(edgeClientCertificate = Some(PrivateClientCertificate(certificate.bundle)))
          .exists(_.contains("cannot be combined with edgeClientCertificate")),
        issued(mtlsAuth = Some(MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.subject_dn, "CN=supplied")))
          .exists(_.contains("cannot be combined with mtlsAuth")),
      )
    },
  )

  def spec = suite("InvalidRegistrationConfiguration")(
    consentFlowKeptSuite,
    edgeSigningKeySuite,
    issuedEdgeClientCertificateSuite,
    edgeClientCertificateSuite,
    profileViolationsSuite,
    validateSecurityProfileSuite,
    edgeFrontedNativeSuite,
    edgeFrontedNativeOrderSuite,
    profileSubjectSuite,
  )
