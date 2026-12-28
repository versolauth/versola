package versola.e2e.flows.central

import versola.e2e.support.{*, given}
import zio.*
import zio.http.Status
import zio.json.ast.Json
import zio.test.*

/** Tenant security profile (#353) as central's API enforces it: what a tenant is created on, the registrations and
  * patches a FAPI 2.0 tenant refuses, and a profile that is fixed once the tenant exists.
  *
  * Each test creates a tenant of its own, so none depends on the suite's own (`standard`, see [[SecurityProfiles]]);
  * one created without naming a profile is on FAPI 2.0. A tenant is deleted whatever the test did.
  */
object SecurityProfileApiSpec extends CentralApiSpec:

  private val clients = "/configuration/clients"
  private val tenants = "/configuration/tenants"
  private val challengeSettings = "/configuration/challenges/challenge-settings"
  private val HttpsRedirect = "https://app.example.test/callback"
  private val PrivateUseRedirect = "com.example.app://callback"

  /** The access token lifetime floor of FAPI 2.0, and a longer one the profile also admits. */
  private val ConformantAccessTokenTtl = 3600
  private val LongerAccessTokenTtl = 7200

  /** The profile central reports for the tenant, once its settings are readable. */
  private def profileOf(central: CentralApi, tenantId: String): Task[Option[String]] =
    eventually(SecurityProfiles.profileOf(central, tenantId))(_.isDefined)

  /** Runs `use` against a tenant created without naming a profile (so FAPI 2.0), once its settings are readable. */
  private def withNewTenant[A](central: CentralApi)(use: String => Task[A]): Task[A] =
    for
      tenantId <- CentralApi.id("e2e-fapi")
      created <- central.post(tenants, Fixtures.tenant(tenantId))
      _ <- ZIO.fail(RuntimeException(s"Could not create tenant '$tenantId': ${created.status} ${created.body}"))
        .unless(created.status.isSuccess)
      _ <- profileOf(central, tenantId)
      result <- use(tenantId).ensuring(central.delete(tenants, "tenantId" -> tenantId).ignore)
    yield result

  /** Registers `client`, hands the answer to `use`, and deletes the client again whether or not it was created. */
  private def registering[A](central: CentralApi, client: Json.Obj)(use: ApiResult => Task[A]): Task[A] =
    for
      id <- ZIO.fromOption(client.str("id")).orElseFail(RuntimeException("The client fixture has no id"))
      result <- central.post(clients, client).flatMap(use).ensuring(central.delete(clients, "clientId" -> id).ignore)
    yield result

  /** Central's answer to registering a client in a new FAPI 2.0 tenant; neither outlives the call.
    * `client` is given the id to register under and the tenant's, in that order. */
  private def registrationInNewTenant(
      central: CentralApi,
      idPrefix: String,
  )(client: (String, String) => Task[Json.Obj]): Task[ApiResult] =
    CentralApi.id(idPrefix).flatMap: clientId =>
      withNewTenant(central): tenantId =>
        client(clientId, tenantId).flatMap(registering(central, _)(ZIO.succeed(_)))

  /** Points the tenant at the header its proxy forwards a client certificate in, changing nothing else of its settings. */
  private def setMtlsHeader(central: CentralApi, tenantId: String): Task[Unit] =
    for
      current <- central.get(challengeSettings, "tenantId" -> tenantId).flatMap(_.obj)
      settings <- ZIO.fromOption(current.obj("settings")).orElseFail(RuntimeException(s"No settings: $current"))
      replaced = Set("mtlsCertificateHeader", "mtlsCertificateEncoding")
      written <- central.put(
        challengeSettings,
        Json.Obj(
          settings.fields.filterNot((name, _) => replaced.contains(name)) :+
            ("mtlsCertificateHeader" -> Json.Str(OAuthClient.mtlsCertificateHeader)) :+
            ("mtlsCertificateEncoding" -> Json.Str("urlEncodedPem")),
        ),
      )
      _ <- ZIO.fail(RuntimeException(s"Could not set the certificate header: ${written.status} ${written.body}"))
        .unless(written.status == Status.NoContent)
    yield ()

  /** What FAPI 2.0 admits: a key, DPoP-bound tokens of at least the profile's lifetime, PAR, an `https` redirect. */
  private def conformantClient(id: String, tenantId: String, signer: AssertionSigner, redirectUri: String = HttpsRedirect): Json.Obj =
    Fixtures.client(
      id = id,
      tenantId = tenantId,
      redirectUris = Set(redirectUri),
      accessTokenTtl = ConformantAccessTokenTtl,
      authMethod = "private_key_jwt",
      jwks = Some(signer.jwks),
      dpopBoundAccessTokens = true,
      requirePushedAuthorizationRequests = true,
    )

  def spec = suite("Tenant security profile")(
    test("a new tenant is on FAPI 2.0") {
      for
        central <- api
        profile <- withNewTenant(central)(profileOf(central, _))
      yield assertTrue(profile.contains("fapi2"))
    },
    test("a FAPI 2.0 tenant names every violation of a client_secret client with bearer tokens and no PAR") {
      for
        central <- api
        refused <- registrationInNewTenant(central, "e2e-secret"): (clientId, tenantId) =>
          ZIO.succeed(Fixtures.client(clientId, tenantId = tenantId, redirectUris = Set(HttpsRedirect)))
      yield assertTrue(
        refused.status == Status.BadRequest,
        refused.body.contains("not client_secret"),
        refused.body.contains("sender-constrained"),
        refused.body.contains("pushed authorization"),
      )
    },
    test("a FAPI 2.0 tenant refuses a public client") {
      for
        central <- api
        refused <- registrationInNewTenant(central, "e2e-public"): (clientId, tenantId) =>
          ZIO.succeed(Fixtures.client(clientId, tenantId = tenantId, redirectUris = Set(HttpsRedirect), authMethod = "none"))
      yield assertTrue(refused.status == Status.BadRequest, refused.body.contains("not none"))
    },
    test("a FAPI 2.0 tenant refuses a private-use redirect scheme before it looks at anything else of the client") {
      for
        central <- api
        refused <- registrationInNewTenant(central, "e2e-scheme"): (clientId, tenantId) =>
          AssertionSigner.make.map(conformantClient(clientId, tenantId, _, redirectUri = PrivateUseRedirect))
      yield assertTrue(refused.status == Status.BadRequest, refused.body.contains("private-use schemes are not accepted"))
    },
    test("a FAPI 2.0 tenant accepts a conformant client") {
      for
        central <- api
        created <- registrationInNewTenant(central, "e2e-conformant"): (clientId, tenantId) =>
          AssertionSigner.make.map(conformantClient(clientId, tenantId, _))
      yield assertTrue(created.status == Status.Created)
    },
    // Bootstrap does exactly this: names the header and registers a certificate client straight after. Registration
    // has to read the header off the repository, not off the cache a notification has not refreshed yet.
    test("a tls_client_auth client registers right after the tenant is told where to read the certificate from") {
      for
        central <- api
        created <- registrationInNewTenant(central, "e2e-mtls"): (clientId, tenantId) =>
          setMtlsHeader(central, tenantId).as:
            Fixtures.client(
              id = clientId,
              tenantId = tenantId,
              redirectUris = Set(HttpsRedirect),
              accessTokenTtl = ConformantAccessTokenTtl,
              authMethod = "tls_client_auth",
              mtlsAuth = Some(Fixtures.mutualTlsAuth("subject_dn", "CN=e2e-mtls-client")),
              certificateBoundAccessTokens = true,
              requirePushedAuthorizationRequests = true,
            )
      yield assertTrue(created.status == Status.Created)
    },
    test("a FAPI 2.0 tenant refuses a patch that takes a client out of the profile, and accepts one that does not") {
      for
        central <- api
        clientId <- CentralApi.id("e2e-patch")
        signer <- AssertionSigner.make
        (withoutPar, longerTtl) <- withNewTenant(central): tenantId =>
          registering(central, conformantClient(clientId, tenantId, signer)): _ =>
            for
              _ <- eventually(central.get(clients, "tenantId" -> tenantId).flatMap(_.items("clients")))(_.exists(_.str("id").contains(clientId)))
              withoutPar <- central.put(clients, Fixtures.clientUpdate(clientId, "requirePushedAuthorizationRequests" -> Json.Bool(false)))
              longerTtl <- central.put(clients, Fixtures.clientUpdate(clientId, "accessTokenTtl" -> Json.Num(LongerAccessTokenTtl)))
            yield (withoutPar, longerTtl)
      yield assertTrue(
        withoutPar.status == Status.BadRequest,
        withoutPar.body.contains("pushed authorization"),
        longerTtl.status == Status.NoContent,
      )
    },
    test("a tenant created on standard admits client_secret and public clients") {
      for
        central <- api
        secretClient <- CentralApi.id("e2e-secret")
        publicClient <- CentralApi.id("e2e-public")
        result <- SecurityProfiles.withTenant(central, "standard"): tenantId =>
          registering(central, Fixtures.client(secretClient, tenantId = tenantId)): secret =>
            registering(central, Fixtures.client(publicClient, tenantId = tenantId, authMethod = "none")): public =>
              ZIO.succeed((secret.status, public.status))
      yield assertTrue(result == (Status.Created, Status.Created))
    },
    test("a tenant's profile cannot be changed through its challenge settings, in either direction") {
      for
        central <- api
        toStandard <- SecurityProfiles.withTenant(central, "fapi2"): tenantId =>
          SecurityProfiles.set(central, tenantId, "standard").zip(profileOf(central, tenantId))
        toFapi2 <- SecurityProfiles.withTenant(central, "standard"): tenantId =>
          SecurityProfiles.set(central, tenantId, "fapi2").zip(profileOf(central, tenantId))
        (standardAnswer, fapi2Stays) = toStandard
        (fapi2Answer, standardStays) = toFapi2
      yield assertTrue(
        standardAnswer.status == Status.BadRequest,
        standardAnswer.body.contains("cannot be changed"),
        fapi2Stays.contains("fapi2"),
        fapi2Answer.status == Status.BadRequest,
        standardStays.contains("standard"),
      )
    },
    test("challenge settings that restate the tenant's profile are accepted") {
      for
        central <- api
        (settings, written) <- withNewTenant(central): tenantId =>
          for
            current <- central.get(challengeSettings, "tenantId" -> tenantId).flatMap(_.obj)
            settings <- ZIO.fromOption(current.obj("settings")).orElseFail(RuntimeException(s"No settings: $current"))
            written <- central.put(challengeSettings, settings)
          yield (settings, written)
      yield assertTrue(settings.str("securityProfile").contains("fapi2"), written.status == Status.NoContent)
    },
    test("posting an existing tenant again with another profile is refused and leaves the profile alone") {
      for
        central <- api
        (refused, profile) <- SecurityProfiles.withTenant(central, "fapi2"): tenantId =>
          for
            refused <- central.post(tenants, Fixtures.tenant(tenantId, securityProfile = Some("standard")))
            profile <- profileOf(central, tenantId)
          yield (refused, profile)
      yield assertTrue(
        refused.status == Status.BadRequest,
        refused.body.contains("cannot be changed"),
        profile.contains("fapi2"),
      )
    },
    // The update of a tenant states only its id, description and edge: the profile is not a member of it, so naming another
    // one there changes nothing -- the tenant's profile is read from its settings, which refuse the change.
    test("putting a tenant that names another profile updates it and leaves the profile alone") {
      for
        central <- api
        (updated, profile) <- SecurityProfiles.withTenant(central, "fapi2"): tenantId =>
          for
            updated <- central.put(tenants, Fixtures.tenant(tenantId, description = "renamed", securityProfile = Some("standard")))
            profile <- profileOf(central, tenantId)
          yield (updated, profile)
      yield assertTrue(updated.status == Status.NoContent, profile.contains("fapi2"))
    },
  )
