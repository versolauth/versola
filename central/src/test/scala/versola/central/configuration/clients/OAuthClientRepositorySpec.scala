package versola.central.configuration.clients

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.partners.{PartnerClientLimitReached, PartnerId}
import versola.central.configuration.permissions.Permission
import versola.central.configuration.resources.{AudienceRateLimit, ResourceId, ResourceRepository}
import versola.central.configuration.scopes.ScopeToken
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.{PatchClientRedirectUris, PatchClientScope, PatchPermissions, ResourceUri}
import versola.util.http.{DeclaredRateLimit, DeclaredRateLimitBy, GuardMode, RateLimitWindow}
import versola.util.theme.{Background, BrandColor, Mode, Shape, Surface, ThemeOverrides}
import versola.util.{DatabaseSpecBase, Dpop, JsonWebKeySet, Patch, RedirectUri, Secret}
import zio.*
import zio.http.URL
import zio.json.ast.Json
import zio.prelude.EqualOps
import zio.test.*

import java.time.Instant

trait OAuthClientRepositorySpec extends DatabaseSpecBase[OAuthClientRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  val tenantId = TenantId("tenant-a")
  val clientId = ClientId("web-app")
  val readScope = ScopeToken("read")
  val writeScope = ScopeToken("write")
  val readPermission = Permission("users:read")
  val writePermission = Permission("users:write")
  val redirectUri1 = RedirectUri("https://example.com/callback")
  val redirectUri2 = RedirectUri("https://example.com/updated")
  val secret1 = Secret(Array.fill(48)(1.toByte))
  val secret2 = Secret(Array.fill(48)(2.toByte))
  val frontLogoutUri = URL.decode("https://example.com/front-logout").toOption.get
  val backLogoutUri = URL.decode("https://example.com/back-logout").toOption.get

  val client = OAuthClientRecord(
    id = clientId,
    tenantId = tenantId,
    clientName = Map("en" -> "Web App"),
    redirectUris = Set(redirectUri1),
    scope = Set(readScope),
    secret = Some(secret1),
    previousSecret = None,
    accessTokenTtl = 5.minutes,
    refreshTokenTtl = 7776000.seconds,
    permissions = Set(readPermission),
    theme = "default",
    authFlow = Some(AuthFlow.default),
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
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
    template = None,
    createdAt = Instant.EPOCH,
    themeOverrides = None,
    applicationType = ApplicationType.web,
    partnerId = None,
    approval = ClientApproval.Approved,
  )

  /** Applies a patch to the nullable fields, leaving every other field of the client alone. */
  private def patchNullableFields(
      env: OAuthClientRepositorySpec.Env,
      authFlow: Option[Patch[AuthFlow]] = None,
      frontChannelLogoutUri: Option[Patch[URL]] = None,
      backChannelLogoutUri: Option[Patch[URL]] = None,
  ) =
    env.repository.updateClient(
      clientId,
      OAuthClientPatch.empty.copy(
        authFlow = authFlow,
        frontChannelLogoutUri = frontChannelLogoutUri,
        backChannelLogoutUri = backChannelLogoutUri,
      ),
    )

  override def testCases(env: OAuthClientRepositorySpec.Env) =
    List(
      // #962 review: client ids are global, so one registered later under the id of a deleted client must not find itself in an audience
      test("deleting a client takes its id out of the audience of every resource, and out of the limits set for it, and no other's") {
        val deleted = clientId
        val kept = ClientId("other-app")
        val third = ClientId("third-app")
        val limit = DeclaredRateLimit(
          limits = List(RateLimitWindow(limit = 60, windowSeconds = 60)),
          burst = 10,
          by = DeclaredRateLimitBy.Client,
          mode = GuardMode.Enforce,
        )
        val resourceA = ResourceId("res-a")
        val resourceB = ResourceId("res-b")
        val resourceC = ResourceId("res-c")
        def create(id: ResourceId, audience: List[ClientId]) =
          env.resources.createResource(tenantId, id, ResourceUri(s"https://$id.example.com"), audience, Vector.empty, None, None, Nil)
        for
          _ <- env.repository.createClient(client)
          _ <- create(resourceA, List(deleted, kept, third))
          _ <- create(resourceB, List(deleted))
          _ <- create(resourceC, List(kept))
          _ <- env.resources.updateAudienceRateLimits(
            resourceA,
            List(AudienceRateLimit(kept, limit), AudienceRateLimit(deleted, limit), AudienceRateLimit(third, limit.copy(burst = 3))),
          )
          _ <- env.resources.updateAudienceRateLimits(resourceB, List(AudienceRateLimit(deleted, limit)))
          _ <- env.repository.deleteClient(deleted)
          a <- env.resources.findResource(resourceA)
          b <- env.resources.findResource(resourceB)
          c <- env.resources.findResource(resourceC)
          gone <- env.repository.find(deleted)
        yield assertTrue(
          gone.isEmpty,
          a.map(_.audience) == Some(List(kept, third)),
          a.map(_.audienceRateLimits.map(_.clientId)) == Some(List(kept, third)),
          a.map(_.audienceRateLimits.map(_.rateLimit.burst)) == Some(List(10, 3)),
          b.map(_.audience) == Some(Nil),
          b.map(_.audienceRateLimits) == Some(Nil),
          c.map(_.audience) == Some(List(kept)),
        )
      },
      // #962: the limit is the repository's to hold, whatever is created at once; the decision is made in code under the partner's lock
      test("a partner's clients are as many as its limit and no more, however many are created at once, and its console is not counted") {
        val acme = PartnerId("acme")
        def owned(n: Int) = client.copy(id = ClientId(s"acme-$n"), partnerId = Some(acme), approval = ClientApproval.Pending)
        def stored = env.repository.getAll.map(_.count(_.partnerId.contains(acme)))
        for
          console <- env.partners.partner(acme, maxClients = 2)
          results <- ZIO.foreachPar(1 to 8)(n => env.repository.createClient(owned(n)).either)
          storedAtLimit <- stored
          // the console is registered with the partner, whatever is full
          consoleResult <- env.repository.createClient(client.copy(id = console, partnerId = Some(acme))).either
          again <- env.repository.createClient(owned(99)).either
          storedAfter <- stored
          // a first-party client has no limit
          free <- ZIO.foreach(1 to 4)(n => env.repository.createClient(client.copy(id = ClientId(s"own-$n"))).either)
        yield assertTrue(
          results.count(_.isRight) == 2,
          // the refusal is the typed one, and no other failure
          results.forall:
            case Right(_) => true
            case Left(PartnerClientLimitReached(partner, 2)) => partner == acme
            case Left(_) =>
              false
          ,
          storedAtLimit == 2,
          consoleResult.isRight,
          again.left.exists(_.isInstanceOf[PartnerClientLimitReached]),
          storedAfter == 3,
          free.forall(_.isRight),
        )
      },
      test("create and find client") {
        for
          _ <- env.repository.createClient(client)
          found <- env.repository.find(clientId)
        yield assertTrue(
          found === Some(client),
        )
      },
      test("create and find a client registered from a template") {
        val templated = client.copy(
          template = Some(ClientTemplate(ClientKind.device)),
          createdAt = Instant.parse("2026-02-01T09:00:00Z"),
        )

        for
          _ <- env.repository.createClient(templated)
          found <- env.repository.find(clientId)
        yield assertTrue(
          found === Some(templated),
        )
      },
      test("update client should leave the template and the registration time alone") {
        val templated = client.copy(
          template = Some(ClientTemplate(ClientKind.web)),
          createdAt = Instant.parse("2026-02-01T09:00:00Z"),
        )

        for
          _ <- env.repository.createClient(templated)
          _ <- env.repository.updateClient(
            clientId,
            OAuthClientPatch.empty.copy(accessTokenTtl = Some(4.hours)),
          )
          found <- env.repository.find(clientId)
        yield assertTrue(
          found === Some(templated.copy(accessTokenTtl = 4.hours)),
        )
      },
      test("create client twice should fail with ClientAlreadyExists") {
        for
          _ <- env.repository.createClient(client)
          error <- env.repository.createClient(client).flip
        yield assertTrue(
          error == ClientAlreadyExists(clientId),
        )
      },
      test("update client should preserve existing name when new name is absent") {
        for
          _ <- env.repository.createClient(client)
          _ <- env.repository.updateClient(
            clientId,
            OAuthClientPatch.empty.copy(
              clientName = Some(Map("en" -> "new-name")),
              redirectUris = PatchClientRedirectUris(
                add = Set(redirectUri2),
                remove = Set(redirectUri1),
              ),
              scope = PatchClientScope(
                add = Set(writeScope),
                remove = Set(readScope),
              ),
              permissions = PatchPermissions(
                add = Set(writePermission),
                remove = Set(readPermission),
              ),
              accessTokenTtl = Some(15.minutes),
            ),
          )
          found <- env.repository.find(clientId)
        yield assertTrue(
          found === Some(
            client.copy(
              clientName = Map("en" -> "new-name"),
              redirectUris = Set(redirectUri2),
              scope = Set(writeScope),
              permissions = Set(writePermission),
              accessTokenTtl = 15.minutes,
            ),
          ),
        )
      },
      test("update client should leave the auth flow untouched when the patch is absent") {
        for
          _ <- env.repository.createClient(client)
          _ <- patchNullableFields(env, authFlow = None)
          found <- env.repository.find(clientId)
        yield assertTrue(
          found.flatMap(_.authFlow) === Some(AuthFlow.default),
        )
      },
      test("update client should clear the auth flow when the patch is an explicit delete") {
        for
          _ <- env.repository.createClient(client)
          _ <- patchNullableFields(env, authFlow = Some(Patch.Deleted))
          found <- env.repository.find(clientId)
        yield assertTrue(
          found.map(_.authFlow) === Some(None),
        )
      },
      test("update client should clear the logout URIs when the patch is an explicit delete") {
        val withLogout = client.copy(frontChannelLogoutUri = Some(frontLogoutUri))

        for
          _ <- env.repository.createClient(withLogout)
          _ <- patchNullableFields(env, frontChannelLogoutUri = Some(Patch.Deleted))
          found <- env.repository.find(clientId)
        yield assertTrue(
          found.map(_.frontChannelLogoutUri) === Some(None),
        )
      },
      test("update client should swap the logout channel when one is cleared and the other set") {
        val withLogout = client.copy(frontChannelLogoutUri = Some(frontLogoutUri))

        for
          _ <- env.repository.createClient(withLogout)
          _ <- patchNullableFields(
            env,
            frontChannelLogoutUri = Some(Patch.Deleted),
            backChannelLogoutUri = Some(Patch.Modified(backLogoutUri)),
          )
          found <- env.repository.find(clientId)
        yield assertTrue(
          found.map(_.frontChannelLogoutUri) === Some(None),
          found.flatMap(_.backChannelLogoutUri) === Some(backLogoutUri),
        )
      },
      test("create, find and update a client whose consent flow carries required scopes") {
        val consenting = client.copy(
          consentFlow =
            Some(ConsentFlow(allowPartial = true, rememberDuration = None, requiredScopes = Set(ScopeToken("phone")), offlineAccessOptional = false)),
        )
        val widened = ConsentFlow(
          allowPartial = true,
          rememberDuration = None,
          requiredScopes = Set(ScopeToken("phone"), ScopeToken("email")),
          offlineAccessOptional = false,
        )

        for
          _ <- env.repository.createClient(consenting)
          created <- env.repository.find(clientId)
          _ <- env.repository.updateClient(clientId, OAuthClientPatch.empty.copy(consentFlow = Some(Patch.Modified(widened))))
          updated <- env.repository.find(clientId)
        yield assertTrue(
          created === Some(consenting),
          updated.flatMap(_.consentFlow) === Some(widened),
        )
      },
      test("create and find a client with theme overrides, then replace and clear them") {
        val branded = client.copy(themeOverrides =
          Some(ThemeOverrides(
            brand = BrandColor.parse("#112233").toOption,
            shape = Some(Shape.sharp),
            surface = None,
            mode = None,
            background = None,
          )),
        )
        val replaced =
          ThemeOverrides(surface = Some(Surface.neutral), mode = Some(Mode.dark), brand = None, shape = None, background = Some(Background.flat))

        for
          _ <- env.repository.createClient(branded)
          created <- env.repository.find(clientId)
          _ <- env.repository.updateClient(clientId, OAuthClientPatch.empty.copy(themeOverrides = Some(replaced)))
          replacedFound <- env.repository.find(clientId)
          _ <- env.repository.updateClient(clientId, OAuthClientPatch.empty.copy(clientName = Some(Map("en" -> "patched"))))
          untouched <- env.repository.find(clientId)
          _ <- env.repository.updateClient(
            clientId,
            OAuthClientPatch.empty.copy(themeOverrides =
              Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)),
            ),
          )
          cleared <- env.repository.find(clientId)
        yield assertTrue(
          created === Some(branded),
          replacedFound.flatMap(_.themeOverrides) == Some(replaced),
          // a patch of something else changed the row, and left the overrides as they were
          untouched.map(_.clientName) == Some(Map("en" -> "patched")),
          untouched.flatMap(_.themeOverrides) == Some(replaced),
          cleared.map(_.themeOverrides) == Some(None),
        )
      },
      test("create and find a client with a DPoP proof key policy") {
        val narrowed = client.copy(
          dpopSigningAlgs = Set(Dpop.Algorithm.ES256, Dpop.Algorithm.PS256),
          dpopMinRsaKeySize = Some(4096),
        )

        for
          _ <- env.repository.createClient(narrowed)
          found <- env.repository.find(clientId)
        yield assertTrue(
          found === Some(narrowed),
        )
      },
      test("update client should replace the DPoP algorithms and clear the RSA minimum") {
        val narrowed = client.copy(
          dpopSigningAlgs = Set(Dpop.Algorithm.RS256),
          dpopMinRsaKeySize = Some(4096),
        )

        for
          _ <- env.repository.createClient(narrowed)
          _ <- env.repository.updateClient(
            clientId,
            OAuthClientPatch.empty.copy(
              dpopSigningAlgs = Some(Set(Dpop.Algorithm.ES256)),
              dpopMinRsaKeySize = Some(Patch.Deleted),
            ),
          )
          found <- env.repository.find(clientId)
        yield assertTrue(
          found.map(_.dpopSigningAlgs) === Some(Set(Dpop.Algorithm.ES256)),
          found.map(_.dpopMinRsaKeySize) === Some(None),
        )
      },
      test("update client should set, replace and clear the edge client certificate and leave the signing key alone") {
        val keyed = client.copy(edgeSigningKey = Some(secret1))
        def patchCertificate(patch: Patch[Secret]) =
          env.repository.updateClient(clientId, OAuthClientPatch.empty.copy(edgeClientCertificate = Some(patch)))
        def stored = env.repository.find(clientId).map(_.flatMap(_.edgeClientCertificate))

        for
          _ <- env.repository.createClient(keyed)
          _ <- patchCertificate(Patch.Modified(secret1))
          set <- stored
          _ <- patchCertificate(Patch.Modified(secret2))
          replaced <- stored
          _ <- env.repository.updateClient(clientId, OAuthClientPatch.empty.copy(accessTokenTtl = Some(10.minutes)))
          untouched <- stored
          _ <- patchCertificate(Patch.Deleted)
          cleared <- stored
          found <- env.repository.find(clientId)
        yield assertTrue(
          set === Some(secret1),
          replaced === Some(secret2),
          untouched === Some(secret2),
          cleared === None,
          found.map(_.edgeSigningKey) === Some(Some(secret1)),
        )
      },
      // Every field of OAuthClientPatch. Both `Some` and the add/remove sets of the three set fields are given values that differ from
      // the client's, and the client is created with the nullable fields set where a `Patch.Modified` replaces them.
      test("update client should write every patchable field to its own column") {
        val jwks = JsonWebKeySet(Json.Obj("keys" -> Json.Arr()))
        val consent = ConsentFlow(
          allowPartial = true,
          rememberDuration = Some(1.hour),
          requiredScopes = Set(writeScope),
          offlineAccessOptional = true,
        )
        val mtls = MutualTlsAuth.TlsClientAuth(MutualTlsSubjectType.san_dns, "client.example.com")
        val overrides = ThemeOverrides(
          brand = BrandColor.parse("#112233").toOption,
          shape = Some(Shape.sharp),
          surface = Some(Surface.neutral),
          mode = Some(Mode.dark),
          background = Some(Background.flat),
        )
        val patched = OAuthClientPatch.empty.copy(
          clientName = Some(Map("en" -> "Renamed")),
          redirectUris = PatchClientRedirectUris(add = Set(redirectUri2), remove = Set(redirectUri1)),
          scope = PatchClientScope(add = Set(writeScope), remove = Set(readScope)),
          permissions = PatchPermissions(add = Set(writePermission), remove = Set(readPermission)),
          accessTokenTtl = Some(11.minutes),
          refreshTokenTtl = Some(12.minutes),
          theme = Some("brand"),
          authFlow = Some(Patch.Deleted),
          otpTemplateId = Some("sms"),
          frontChannelLogoutUri = Some(Patch.Modified(frontLogoutUri)),
          frontChannelLogoutSessionRequired = Some(true),
          backChannelLogoutUri = Some(Patch.Modified(backLogoutUri)),
          logoUri = Some(Patch.Modified("https://example.com/logo.png")),
          policyUri = Some(Patch.Modified("https://example.com/policy")),
          tosUri = Some(Patch.Modified("https://example.com/tos")),
          consentFlow = Some(Patch.Modified(consent)),
          dpopBoundAccessTokens = Some(true),
          dpopSigningAlgs = Some(Set(Dpop.Algorithm.ES256)),
          dpopMinRsaKeySize = Some(Patch.Modified(3072)),
          mtlsAuth = Some(Patch.Modified(mtls)),
          certificateBoundAccessTokens = Some(true),
          jwks = Some(Patch.Modified(jwks)),
          requireSignedRequestObject = Some(true),
          requirePushedAuthorizationRequests = Some(true),
          edgeSigningKey = Some(Patch.Modified(secret2)),
          edgeClientCertificate = Some(Patch.Modified(secret2)),
          applicationType = Some(ApplicationType.native),
          themeOverrides = Some(overrides),
        )
        val expected = client.copy(
          clientName = Map("en" -> "Renamed"),
          redirectUris = Set(redirectUri2),
          scope = Set(writeScope),
          permissions = Set(writePermission),
          accessTokenTtl = 11.minutes,
          refreshTokenTtl = 12.minutes,
          theme = "brand",
          authFlow = None,
          otpTemplateId = "sms",
          frontChannelLogoutUri = Some(frontLogoutUri),
          frontChannelLogoutSessionRequired = true,
          backChannelLogoutUri = Some(backLogoutUri),
          logoUri = Some("https://example.com/logo.png"),
          policyUri = Some("https://example.com/policy"),
          tosUri = Some("https://example.com/tos"),
          consentFlow = Some(consent),
          dpopBoundAccessTokens = true,
          dpopSigningAlgs = Set(Dpop.Algorithm.ES256),
          dpopMinRsaKeySize = Some(3072),
          mtlsAuth = Some(mtls),
          certificateBoundAccessTokens = true,
          jwks = Some(jwks),
          requireSignedRequestObject = true,
          requirePushedAuthorizationRequests = true,
          edgeSigningKey = Some(secret2),
          edgeClientCertificate = Some(secret2),
          applicationType = ApplicationType.native,
          themeOverrides = Some(overrides),
        )

        for
          _ <- env.themes.theme("brand")
          _ <- env.repository.createClient(client)
          _ <- env.repository.updateClient(clientId, patched)
          found <- env.repository.find(clientId)
        yield assertTrue(found === Some(expected))
      },
      test("update client should leave the method and both secrets alone") {
        val rotated = client.copy(previousSecret = Some(secret2))

        for
          _ <- env.repository.createClient(rotated)
          _ <- env.repository.updateClient(
            clientId,
            OAuthClientPatch.empty.copy(accessTokenTtl = Some(10.minutes)),
          )
          found <- env.repository.find(clientId)
        yield assertTrue(found === Some(rotated.copy(accessTokenTtl = 10.minutes)))
          .label("a patch has no field for the method, so it can neither change it nor drop what it reads")
      },
      test("rotate secrets and delete client") {
        for
          _ <- env.repository.createClient(client)
          _ <- env.repository.rotateClientSecret(clientId, secret2)
          rotated <- env.repository.find(clientId)
          _ <- env.repository.deletePreviousClientSecret(clientId)
          withoutPrevious <- env.repository.find(clientId)
          _ <- env.repository.deleteClient(clientId)
          deleted <- env.repository.find(clientId)
        yield assertTrue(
          rotated === Some(
            client.copy(
              secret = Some(secret2),
              previousSecret = Some(secret1),
            ),
          ),
          withoutPrevious === Some(
            client.copy(
              secret = Some(secret2),
              previousSecret = None,
            ),
          ),
          deleted === None,
        )
      },
    )

object OAuthClientRepositorySpec:
  /** What a store has to be able to put in place for the tests that need a partner: its row (with `maxClients`) and the group it points
    * at. Answers the partner's console client id. */
  trait PartnerFixtures:
    def partner(id: PartnerId, maxClients: Int): Task[ClientId]

  /** A theme row, which a client's `theme` column refers to. */
  trait ThemeFixtures:
    def theme(id: String): Task[Unit]

  case class Env(
      repository: OAuthClientRepository,
      partners: PartnerFixtures,
      resources: ResourceRepository,
      themes: ThemeFixtures,
  )
