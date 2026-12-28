package versola.edge

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.RSAKey
import versola.edge.model.{ClientCredential, ClientId, EdgeId, PermissionId}
import versola.util.{Base64, Salt, Secret, SecureRandom, SecurityService, TestCertificates}
import zio.*
import zio.http.*
import zio.json.*
import zio.test.*

import java.security.interfaces.RSAPublicKey
import java.security.{KeyPairGenerator, PrivateKey, PublicKey}
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey

object OAuthClientsSyncClientSpec extends ZIOSpecDefault:

  /** Enrols nothing: no client in these specs is asked to have its certificate generated here. */
  private val noEnrollment: ClientCertificateEnrollment = (_, _) => ZIO.fail(RuntimeException("no enrolment in this spec"))
  private val decryptedSecretA = Array.fill(32)(3.toByte)
  private val syncToken = "sync-token"

  private val keyPair =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair()

  private val config = EdgeConfig(
    EdgeId("edge-1"),
    "edge-key",
    keyPair.getPrivate.nn,
    EdgeConfig.Security(
      EdgeConfig.Security.TokenEncryption(Secret.Bytes32(Array.fill(32)(1.toByte))),
      EdgeConfig.Security.EdgeSessions(Secret.Bytes32(Array.fill(32)(2.toByte)), 1.hour),
    ),
    EdgeConfig.CentralConfig(URL.decode("https://central.example").toOption.get),
    URL.decode("https://idp.example").toOption.get,
    edgeUrl = URL.decode("https://edge.example").toOption.get,
    configurationCacheRefreshInterval = 5.minutes,
  )

  private def fakeSecurityService(decryptedByCiphertext: Map[String, Array[Byte]]): SecurityService =
    new SecurityService:
      override def encryptAes256(data: Array[Byte], key: javax.crypto.SecretKey) = ZIO.dieMessage("Unused in test")
      override def decryptAes256(data: Array[Byte], key: javax.crypto.SecretKey) = ZIO.dieMessage("Unused in test")
      override def encryptRsa(data: Array[Byte], key: java.security.PublicKey) = ZIO.dieMessage("Unused in test")
      override def decryptRsa(data: Array[Byte], key: java.security.PrivateKey) = ZIO.dieMessage("Unused in test")
      override def decryptRsaHybrid(data: Array[Byte], key: java.security.PrivateKey) =
        ZIO.succeed(decryptedByCiphertext(Base64.urlEncode(data)))
      override def hybridOpener(key: java.security.PrivateKey) =
        ZIO.succeed((data: Array[Byte]) => ZIO.succeed(decryptedByCiphertext(Base64.urlEncode(data))))
      override def mac(macInput: Secret, key: Array[Byte]) = ZIO.dieMessage("Unused in test")
      override def hashPassword(pw: Secret, salt: versola.util.Salt, pepper: Secret.Bytes16) =
        ZIO.dieMessage("Unused in test")
      override def generateRsaKeyPair = ZIO.dieMessage("Unused in test")
      override def generateEcKeyPair = ZIO.dieMessage("Unused in test")

  private val centralSyncTokenService = new CentralSyncTokenService:
    override def getToken: UIO[String] = ZIO.succeed(syncToken)

  private case class SyncClientRecordMirror(
      id: ClientId,
      secret: Option[String],
      accessTokenTtl: Duration,
      permissions: Set[String],
      requireSignedRequestObject: Boolean,
      requirePushedAuthorizationRequests: Boolean,
      edgeSigningKey: Option[String],
      edgeClientCertificate: Option[String],
      applicationType: String,
      redirectUris: Set[String],
      edgeCertificateSubject: Option[versola.util.CertificateSubject],
  ) derives JsonCodec

  private case class SyncResponseMirror(clients: Vector[SyncClientRecordMirror]) derives JsonCodec

  private val signingKeyPair =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair()

  /** The private JWK central holds for a client an edge authenticates as by key. */
  private val signingKeyDocument =
    RSAKey.Builder(signingKeyPair.getPublic.nn.asInstanceOf[RSAPublicKey])
      .privateKey(signingKeyPair.getPrivate.nn)
      .keyID("client-key-1")
      .algorithm(JWSAlgorithm.PS256)
      .build().nn.toJSONString.nn

  private val signingSuite = suite("edge signing key")(
    test("decrypts the signing key and prefers it over a secret the same client also has") {
      val secretCiphertext = Base64.urlEncode(Array.fill(32)(40.toByte))
      val keyCiphertext = Base64.urlEncode(Array.fill(32)(41.toByte))
      val body = SyncResponseMirror(
        Vector(
          SyncClientRecordMirror(
            ClientId("both"),
            Some(secretCiphertext),
            15.minutes,
            requireSignedRequestObject = true,
            requirePushedAuthorizationRequests = true,
            edgeSigningKey = Some(keyCiphertext),
            permissions = Set.empty,
            edgeClientCertificate = None,
            applicationType = "web",
            redirectUris = Set.empty,
            edgeCertificateSubject = None,
          ),
        ),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(
            secretCiphertext -> decryptedSecretA,
            keyCiphertext -> signingKeyDocument.getBytes("UTF-8").nn,
          )),
          centralSyncTokenService,
          noEnrollment,
        )
        clients <- service.getAll
        synced = clients(ClientId("both"))
      yield assertTrue(
        // The key is the stronger credential and the only one that can sign a request
        // object, so a client central sent both for must not fall back to the secret.
        synced.credential.signingKey.map(_.keyId) == Some("client-key-1"),
        synced.requireSignedRequestObject,
        synced.requirePushedAuthorizationRequests,
      )
    },
    test("keeps a client that has a signing key and no secret at all") {
      val keyCiphertext = Base64.urlEncode(Array.fill(32)(42.toByte))
      val body = SyncResponseMirror(
        Vector(SyncClientRecordMirror(
          ClientId("key-only"),
          None,
          15.minutes,
          edgeSigningKey = Some(keyCiphertext),
          permissions = Set.empty,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          edgeClientCertificate = None,
          applicationType = "web",
          redirectUris = Set.empty,
          edgeCertificateSubject = None,
        )),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(keyCiphertext -> signingKeyDocument.getBytes("UTF-8").nn)),
          centralSyncTokenService,
          noEnrollment,
        )
        clients <- service.getAll
      yield assertTrue(clients.keySet == Set(ClientId("key-only")))
    },
    // A client authenticating to auth with a registered public key alone (private_key_jwt, such as
    // `utils`) is one edge holds no credential for, so `getAll` drops it. Its permissions are
    // still what authorizes its service tokens at the proxy.
    test("reports the permissions of a client edge holds no credential for") {
      val body = SyncResponseMirror(
        Vector(SyncClientRecordMirror(
          ClientId("utils"),
          None,
          15.minutes,
          permissions = Set("oauth:read", "service:operate"),
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          edgeSigningKey = None,
          edgeClientCertificate = None,
          applicationType = "web",
          redirectUris = Set.empty,
          edgeCertificateSubject = None,
        )),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(client, config, fakeSecurityService(Map.empty), centralSyncTokenService, noEnrollment)
        clients <- service.getAll
        permissions <- service.getPermissions
      yield assertTrue(
        clients.isEmpty,
        permissions == Map(ClientId("utils") -> Set(PermissionId("oauth:read"), PermissionId("service:operate"))),
      )
    },
    test("fails the whole sync on an unusable key rather than serving a doubtful snapshot") {
      val keyCiphertext = Base64.urlEncode(Array.fill(32)(43.toByte))
      val body = SyncResponseMirror(
        Vector(SyncClientRecordMirror(
          ClientId("broken"),
          None,
          15.minutes,
          edgeSigningKey = Some(keyCiphertext),
          permissions = Set.empty,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          edgeClientCertificate = None,
          applicationType = "web",
          redirectUris = Set.empty,
          edgeCertificateSubject = None,
        )),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(keyCiphertext -> "{\"kty\":\"oct\"}".getBytes("UTF-8").nn)),
          centralSyncTokenService,
          noEnrollment,
        )
        error <- service.getAll.flip
      yield assertTrue(error.getMessage.nn.contains("edge signing key"))
    },
  ).provide(TestClient.layer) @@ TestAspect.silentLogging

  /** The certificate central holds for a client an edge authenticates as by mutual TLS. */
  private val clientCertificate = TestCertificates.generate()

  private val certificateSuite = suite("edge client certificate")(
    test("decrypts the certificate and prefers it over every other credential") {
      val secretCiphertext = Base64.urlEncode(Array.fill(32)(50.toByte))
      val keyCiphertext = Base64.urlEncode(Array.fill(32)(51.toByte))
      val certificateCiphertext = Base64.urlEncode(Array.fill(32)(52.toByte))
      val body = SyncResponseMirror(
        Vector(
          SyncClientRecordMirror(
            ClientId("mtls"),
            Some(secretCiphertext),
            15.minutes,
            edgeSigningKey = Some(keyCiphertext),
            edgeClientCertificate = Some(certificateCiphertext),
            permissions = Set.empty,
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            applicationType = "web",
            redirectUris = Set.empty,
            edgeCertificateSubject = None,
          ),
        ),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(
            secretCiphertext -> decryptedSecretA,
            keyCiphertext -> signingKeyDocument.getBytes("UTF-8").nn,
            certificateCiphertext -> clientCertificate.bundle.getBytes("UTF-8").nn,
          )),
          centralSyncTokenService,
          noEnrollment,
        )
        clients <- service.getAll
        synced = clients(ClientId("mtls")).credential
      yield assertTrue(
        // A certificate registration makes mutual TLS the client's method, and auth refuses
        // an assertion or a secret from such a client -- so a fallback to either would
        // authenticate nothing.
        synced match
          case ClientCredential.MutualTls(material) =>
            material.leaf.getSubjectX500Principal.getName ==
              clientCertificate.certificate.getSubjectX500Principal.getName
          case _ => false,
      )
    },
    test("carries a native client's application type and redirect URIs, and reads an application type of web as not native") {
      val certificateCiphertext = Base64.urlEncode(Array.fill(32)(54.toByte))
      def record(id: String, applicationType: String, redirectUris: Set[String]) =
        SyncClientRecordMirror(
          id = ClientId(id),
          secret = None,
          accessTokenTtl = 15.minutes,
          permissions = Set.empty,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          edgeSigningKey = None,
          edgeClientCertificate = Some(certificateCiphertext),
          applicationType = applicationType,
          redirectUris = redirectUris,
          edgeCertificateSubject = None,
        )
      val body = SyncResponseMirror(
        Vector(record("mobile", "native", Set("https://app.example/cb")), record("legacy", "web", Set.empty)),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(certificateCiphertext -> clientCertificate.bundle.getBytes("UTF-8").nn)),
          centralSyncTokenService,
          noEnrollment,
        )
        clients <- service.getAll
      yield assertTrue(
        clients(ClientId("mobile")).isEdgeFrontedNative,
        clients(ClientId("mobile")).redirectUris == Set("https://app.example/cb"),
        !clients(ClientId("legacy")).isEdgeFrontedNative,
        clients(ClientId("legacy")).redirectUris.isEmpty,
      )
    },
    test("a native client that holds a secret instead of a certificate is not edge-fronted native") {
      val secretCiphertext = Base64.urlEncode(Array.fill(32)(55.toByte))
      val body = SyncResponseMirror(
        Vector(
          SyncClientRecordMirror(
            id = ClientId("odd"),
            secret = Some(secretCiphertext),
            accessTokenTtl = 15.minutes,
            permissions = Set.empty,
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            edgeSigningKey = None,
            edgeClientCertificate = None,
            applicationType = "native",
            redirectUris = Set("https://app.example/cb"),
            edgeCertificateSubject = None,
          ),
        ),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(secretCiphertext -> decryptedSecretA)),
          centralSyncTokenService,
          noEnrollment,
        )
        clients <- service.getAll
      yield assertTrue(!clients(ClientId("odd")).isEdgeFrontedNative)
    },
    test("fails the whole sync on an unusable certificate rather than dropping the client") {
      val certificateCiphertext = Base64.urlEncode(Array.fill(32)(53.toByte))
      val body = SyncResponseMirror(
        Vector(
          SyncClientRecordMirror(
            ClientId("broken-certificate"),
            None,
            15.minutes,
            edgeClientCertificate = Some(certificateCiphertext),
            permissions = Set.empty,
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            edgeSigningKey = None,
            applicationType = "web",
            redirectUris = Set.empty,
            edgeCertificateSubject = None,
          ),
        ),
      ).toJson
      for
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(
            certificateCiphertext -> clientCertificate.certificatePem.getBytes("UTF-8").nn,
          )),
          centralSyncTokenService,
          noEnrollment,
        )
        error <- service.getAll.flip
      yield assertTrue(error.getMessage.nn.contains("edge client certificate"))
    },
  ).provide(TestClient.layer) @@ TestAspect.silentLogging

  def spec = suite("OAuthClientsSyncClient")(
    signingSuite,
    certificateSuite,
    test("an answer sealed to the key before a switch is read with it, at one private-key operation for each key and not for each secret") {
      for
        real <- ZIO.service[SecurityService].provide(SecureRandom.live, SecurityService.live)
        newest <- real.generateRsaKeyPair
        older <- real.generateRsaKeyPair
        seal <- real.hybridSealer(older.publicKey)
        records <- ZIO.foreach((1 to 40).toVector): n =>
          seal(s"secret-$n".getBytes("UTF-8").nn).map: sealedSecret =>
            SyncClientRecordMirror(
              id = ClientId(s"client-$n"),
              secret = Some(Base64.urlEncode(sealedSecret)),
              accessTokenTtl = 15.minutes,
              permissions = Set.empty,
              requireSignedRequestObject = false,
              requirePushedAuthorizationRequests = false,
              edgeSigningKey = None,
              edgeClientCertificate = None,
              applicationType = "web",
              redirectUris = Set.empty,
              edgeCertificateSubject = None,
            )
        _ <- TestClient.addRoutes(Handler.succeed(Response.json(SyncResponseMirror(records).toJson)).toRoutes)
        client <- ZIO.service[Client]
        privateKeyOperations = AtomicInteger(0)
        counting = new SecurityService:
          override def encryptAes256(data: Array[Byte], key: SecretKey) = real.encryptAes256(data, key)
          override def decryptAes256(data: Array[Byte], key: SecretKey) = real.decryptAes256(data, key)
          override def encryptRsa(data: Array[Byte], key: PublicKey) = real.encryptRsa(data, key)
          override def decryptRsa(data: Array[Byte], key: PrivateKey) =
            ZIO.succeed(privateKeyOperations.incrementAndGet()) *> real.decryptRsa(data, key)
          override def mac(macInput: Secret, key: Array[Byte]) = real.mac(macInput, key)
          override def hashPassword(password: Secret, salt: Salt, pepper: Secret.Bytes16) = real.hashPassword(password, salt, pepper)
          override def generateRsaKeyPair = real.generateRsaKeyPair
          override def generateEcKeyPair = real.generateEcKeyPair
        twoKeys = new CentralSyncTokenService:
          override def getToken: UIO[String] = ZIO.succeed(syncToken)
          override def decryptionKeys(fallback: PrivateKey): UIO[List[PrivateKey]] = ZIO.succeed(List(newest.privateKey, older.privateKey))
        service = OAuthClientsSyncClient.Impl(client, config, counting, twoKeys, noEnrollment)
        clients <- service.getAll
      yield assertTrue(
        clients.size == 40,
        (clients(ClientId("client-17")).credential match
          case ClientCredential.ClientSecret(secret) => secret.sameElements("secret-17".getBytes("UTF-8"))
          case _ => false
        ),
        // the newest key fails once and is not tried again for this answer; the older one unwraps once
        privateKeyOperations.get == 2,
      )
    },
    test("decrypts every client with a secret and drops clients missing one") {
      val secretACiphertext = Base64.urlEncode(Array.fill(32)(30.toByte))
      val body = SyncResponseMirror(
        Vector(
          SyncClientRecordMirror(
            ClientId("with-secret"),
            Some(secretACiphertext),
            15.minutes,
            Set("oauth:read"),
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            edgeSigningKey = None,
            edgeClientCertificate = None,
            applicationType = "web",
            redirectUris = Set.empty,
            edgeCertificateSubject = None,
          ),
          SyncClientRecordMirror(
            ClientId("no-secret"),
            None,
            30.minutes,
            permissions = Set.empty,
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            edgeSigningKey = None,
            edgeClientCertificate = None,
            applicationType = "web",
            redirectUris = Set.empty,
            edgeCertificateSubject = None,
          ),
        ),
      ).toJson
      for
        seen <- Ref.make(Option.empty[Request])
        _ <- TestClient.addRoutes(
          Handler.fromFunctionZIO[Request] { request =>
            seen.set(Some(request)).as(Response.json(body))
          }.toRoutes,
        )
        client <- ZIO.service[Client]
        service = OAuthClientsSyncClient.Impl(
          client,
          config,
          fakeSecurityService(Map(secretACiphertext -> decryptedSecretA)),
          centralSyncTokenService,
          noEnrollment,
        )
        clients <- service.getAll
        request <- seen.get.someOrFail(RuntimeException("no request captured"))
      yield assertTrue(
        request.method == Method.GET,
        request.url.path.encode.contains("edge/sync/clients"),
        request.header(Header.Authorization).contains(Header.Authorization.Bearer(syncToken)),
        clients.keySet == Set(ClientId("with-secret")),
        clients(ClientId("with-secret")).credential == ClientCredential.ClientSecret(Secret(decryptedSecretA)),
        clients(ClientId("with-secret")).permissions == Set(PermissionId("oauth:read")),
        clients(ClientId("with-secret")).accessTokenTtl == 15.minutes,
      )
    },
    suite("a certificate this edge enrols for (#463)")(
      test("serves a client central sent no certificate for, with the one enrolment produced") {
        val subject = versola.util.CertificateSubject(
          "CN=mobile-app",
          "mobile-app",
          dnsNames = List("a.test"),
          uris = Nil,
          emailAddresses = Nil,
          ipAddresses = Nil,
        )
        val generated = TestCertificates.generate(subject = "CN=mobile-app", dnsName = Some("a.test"))
        val enrollment: ClientCertificateEnrollment = (id, wanted) =>
          ZIO.fromEither(versola.util.PrivateClientCertificate(generated.bundle).material).mapError(RuntimeException(_))
            .when(wanted == subject && id == ClientId("enrolled")).someOrFail(RuntimeException("unexpected request"))
        val body = SyncResponseMirror(Vector(SyncClientRecordMirror(
          ClientId("enrolled"),
          None,
          15.minutes,
          edgeCertificateSubject = Some(subject),
          permissions = Set.empty,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          edgeSigningKey = None,
          edgeClientCertificate = None,
          applicationType = "web",
          redirectUris = Set.empty,
        ))).toJson
        for
          _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
          client <- ZIO.service[Client]
          service = OAuthClientsSyncClient.Impl(client, config, fakeSecurityService(Map.empty), centralSyncTokenService, enrollment)
          clients <- service.getAll
        yield assertTrue(clients.get(ClientId("enrolled")).map(_.credential).exists:
          case ClientCredential.MutualTls(material) => material.leaf.getSubjectX500Principal.getName.contains("mobile-app")
          case _ => false)
      },
      test("drops a client whose certificate cannot be had, and keeps the rest") {
        val subject =
          versola.util.CertificateSubject("CN=mobile-app", "mobile-app", dnsNames = Nil, uris = Nil, emailAddresses = Nil, ipAddresses = Nil)
        val secretCiphertext = Base64.urlEncode(Array.fill(32)(40.toByte))
        val body = SyncResponseMirror(Vector(
          SyncClientRecordMirror(
            ClientId("enrolled"),
            None,
            15.minutes,
            edgeCertificateSubject = Some(subject),
            permissions = Set.empty,
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            edgeSigningKey = None,
            edgeClientCertificate = None,
            applicationType = "web",
            redirectUris = Set.empty,
          ),
          SyncClientRecordMirror(
            ClientId("with-secret"),
            Some(secretCiphertext),
            15.minutes,
            permissions = Set.empty,
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            edgeSigningKey = None,
            edgeClientCertificate = None,
            applicationType = "web",
            redirectUris = Set.empty,
            edgeCertificateSubject = None,
          ),
        )).toJson
        for
          _ <- TestClient.addRoutes(Handler.succeed(Response.json(body)).toRoutes)
          client <- ZIO.service[Client]
          service = OAuthClientsSyncClient.Impl(
            client,
            config,
            fakeSecurityService(Map(secretCiphertext -> decryptedSecretA)),
            centralSyncTokenService,
            noEnrollment,
          )
          clients <- service.getAll
        yield assertTrue(clients.keySet == Set(ClientId("with-secret")))
      },
    ),
  ).provide(TestClient.layer) @@ TestAspect.silentLogging
