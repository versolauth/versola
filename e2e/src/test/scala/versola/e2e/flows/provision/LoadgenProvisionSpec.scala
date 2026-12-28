package versola.e2e.flows.provision

import versola.e2e.support.*
import versola.loadgen.config.{ProvisionConfig, ProvisionPasskeyConfig, ProvisionPresetConfig, ProvisionResourcesConfig, TargetsConfig}
import versola.loadgen.protocol.HttpAdminClient
import versola.loadgen.provision.{CampaignBlueprint, FlowResources, Provisioner}
import zio.*
import zio.http.{Client, Method, Status}
import zio.test.*

/** Loadgen's real provisioner, admin client, blueprint and flow resources, unmodified, against the staged central.
  *
  * loadgen's own specs talk to a hand-maintained `FakeCentral`, which can agree with the provisioner on a wire shape
  * central's decoders would refuse. Here the same code writes to the real one, so that drift fails in this spec. It
  * also proves the provisioner authenticates the way a production one does: `private_key_jwt` with DPoP-bound
  * tokens, over edge's proxy.
  *
  * The standard campaign writes the campaign's real, fixed client ids, so only one run per fresh database is supported.
  */
object LoadgenProvisionSpec extends ZIOSpec[Client & E2EConfig & EdgeApi & OAuthClient & CentralApi]:

  private val ProvisionAttempts = 40
  private val ProvisionSpacing = 2.seconds
  private val SyncAttempts = 5
  private val SyncSpacing = 1.second
  private val StandardPresetId = "e2e-web-otp"
  private val MobileRedirectUri = "https://app.e2e.versola.test/callback"
  private val PaymentAmountThreshold = 1_000_000L

  override val bootstrap: ZLayer[Any, Any, Client & E2EConfig & EdgeApi & OAuthClient & CentralApi] =
    (E2EConfig.live ++ Client.default) >+> (EdgeApi.live ++ OAuthClient.live ++ CentralApi.live)

  override val aspects: Chunk[TestAspectAtLeastR[TestEnvironment]] = Chunk(TestAspect.withLiveClock)

  /** The mock is never reached while provisioning, so its address only has to parse. */
  private def targets(config: E2EConfig): TargetsConfig =
    TargetsConfig(
      authUrl = config.authUrl,
      edgeUrl = config.edgeUrl,
      mockUrl = "http://mock.invalid",
      origin = config.redirectUri,
      authUrls = Nil,
    )

  private def provision(config: E2EConfig): ProvisionConfig =
    ProvisionConfig(
      tenantId = Fixtures.suiteTenant,
      provisionerClientId = config.provisionerClientId,
      provisionerSecret = None,
      provisionerPrivateKey = Some(Config.Secret(config.provisionerPrivateKey)),
      mobileRedirectUri = MobileRedirectUri,
      resources = ProvisionResourcesConfig(
        coreUri = "http://core.mock.invalid",
        payUri = "http://pay.mock.invalid",
        notifyUri = "http://notify.mock.invalid",
      ),
      preset = ProvisionPresetConfig(
        id = StandardPresetId,
        cookieDomain = None,
        cookiePath = Some("/"),
        postLogoutRedirectUri = Some(s"${config.redirectUri}/logged-out"),
      ),
      passkey = ProvisionPasskeyConfig(rpId = "localhost", rpName = "e2e", userVerification = "preferred"),
      paymentAmountThreshold = PaymentAmountThreshold,
    )

  /** A campaign of its own: a tenant it creates on the profile it is run for, and ids scoped under a namespace so
    * that it can sit beside the standard campaign in one central. A preset id is a primary key across tenants, like
    * a client id, and the standard campaign already holds `e2e-web-otp`. */
  private def fapi2Provision(config: E2EConfig, tenantId: String, namespace: String, adminId: String): ProvisionConfig =
    val base = provision(config)
    base.copy(
      tenantId = tenantId,
      namespace = Some(namespace),
      fapi2 = true,
      tenantAdminUserId = Some(adminId),
      preset = base.preset.copy(id = s"$namespace-web-otp"),
    )

  /** Retried for as long as auth's cache turns over: the campaign's clients are read by auth on its own schedule. */
  private def provisionWithRetry(
      client: Client,
      config: E2EConfig,
      campaign: ProvisionConfig,
      blueprint: CampaignBlueprint,
  ) =
    HttpAdminClient.make(client, targets(config), campaign).flatMap(admin => Provisioner.run(admin, blueprint))
      .retry(Schedule.spaced(ProvisionSpacing) && Schedule.recurs(ProvisionAttempts))

  def spec = suite("loadgen provision: the real admin client against a real central")(
    // The tenant's profile is fixed when it is created, and `default` is on fapi2: a fapi2 campaign gets a tenant of
    // its own, created by `provision`, whose clients are the certificate clients the profile admits -- registered
    // against the real central, which refuses a client_secret one outright.
    test("provisions a fapi2 campaign into a tenant of its own, beside the standard one") {
      for
        client <- ZIO.service[Client]
        config <- ZIO.service[E2EConfig]
        central <- ZIO.service[CentralApi]
        flows <- FlowResources.load
        tenantId <- CentralApi.id("e2e-lg-fapi2")
        // Becomes part of a resource id, which central holds to `^[a-z][a-z0-9-]*$`.
        namespace = "lg" + tenantId.filter(_.isLetterOrDigit).toLowerCase.takeRight(10)
        // Central creates a tenant only for an administrator: the one bootstrap seeded.
        adminId <- central.tenantAdminId
        campaign = fapi2Provision(config, tenantId, namespace, adminId)
        blueprint = CampaignBlueprint(targets(config), campaign, flows)
        created <- provisionWithRetry(client, config, campaign, blueprint)
          .ensuring(central.delete("/configuration/tenants", "tenantId" -> tenantId).ignore)
      yield assertTrue(
        created.keySet == blueprint.clients.map(_.clientId).toSet,
        blueprint.tenant.securityProfile == "fapi2",
      )
    },
    // Auth and edge read central on a schedule (`configuration-cache-refresh-interval`, a minute in the dev config),
    // which is why the sync is forced first and the provisioner retried through one turn of it.
    test("provisions the standard campaign into the suite tenant, twice, and the provisioner's client reads it back through edge") {
      for
        client <- ZIO.service[Client]
        config <- ZIO.service[E2EConfig]
        central <- ZIO.service[CentralApi]
        auth <- ZIO.service[OAuthClient]
        edge <- ZIO.service[EdgeApi]
        flows <- FlowResources.load
        campaign = provision(config)
        blueprint = CampaignBlueprint(targets(config), campaign, flows)
        synced <- central.postEmpty("/service/configuration/sync")
          .repeat(Schedule.recurUntil[ApiResult](_.status.isSuccess) && Schedule.spaced(SyncSpacing) && Schedule.recurs(SyncAttempts))
        _ <- ZIO.fail(RuntimeException(
          s"POST /service/configuration/sync never succeeded in ${SyncAttempts + 1} attempts, last status ${synced._1.status}: ${synced._1.body}",
        )).unless(synced._1.status.isSuccess)
        first <- provisionWithRetry(client, config, campaign, blueprint)
        second <- provisionWithRetry(client, config, campaign, blueprint)
        session <- ProvisionerCredential.session(auth, config, List("resource://central"))
        listed <- edge.proxyDpop(
          Method.GET,
          "central",
          "/configuration/clients",
          session,
          query = List("tenantId" -> Fixtures.suiteTenant),
        )
        registered <- listed.items("clients").map(_.flatMap(_.str("id")).toSet)
      yield assertTrue(
        first.keySet == CampaignBlueprint.clientIds.toSet,
        second.keySet == CampaignBlueprint.clientIds.toSet,
        listed.status == Status.Ok,
        CampaignBlueprint.clientIds.toSet.subsetOf(registered),
      )
    },
  ) @@ TestAspect.sequential
