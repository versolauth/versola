package versola.loadgen.provision

import versola.loadgen.config.{LoadgenConfig, LoadgenConfigSpec}
import versola.loadgen.protocol.{AdminCallFailed, AdminClient, HttpAdminClient}
import zio.*
import zio.config.magnolia.deriveConfig
import zio.config.typesafe.TypesafeConfigProvider
import zio.http.*
import zio.test.*

/** Asserts that one `provision` pass writes the whole campaign, and that a second pass over the
  * same environment converges instead of duplicating or failing.
  *
  * Re-runnability is the requirement worth a test: the run that needs it most is the one that
  * died halfway, leaving clients created and roles not, and the operator's only recovery is to
  * run the same command again.
  */
object ProvisionerSpec extends ZIOSpecDefault:

  private val blueprint = ProvisionFixtures.blueprint

  private def fakeAdmin: ZIO[TestClient & Client, Throwable, (AdminClient, FakeCentral)] =
    fakeAdminFor(ProvisionFixtures.provision)

  private def fakeAdminFor(provision: versola.loadgen.config.ProvisionConfig): ZIO[TestClient & Client, Throwable, (AdminClient, FakeCentral)] =
    for
      fake <- FakeCentral.make()
      _ <- TestClient.addRoutes(fake.handler.toRoutes)
      client <- ZIO.service[Client]
      admin <- HttpAdminClient.make(client, ProvisionFixtures.targets, provision)
    yield (admin, fake)

  private def fapi2Provision = ProvisionFixtures.provision.copy(tenantId = "loadgen-fapi2", fapi2 = true)

  private def blueprintOf(provision: versola.loadgen.config.ProvisionConfig) =
    CampaignBlueprint(ProvisionFixtures.targets, provision, ProvisionFixtures.flows)

  private def loadConfig(hocon: String): Task[LoadgenConfig] =
    TypesafeConfigProvider.fromHoconString(hocon).kebabCase.load(deriveConfig[LoadgenConfig])

  def spec = suite("Provisioner")(
    test("a tenant that does not exist is created for the administrator the config names, and not without one") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
        (withoutAdmin, fakeWithout) <- fakeAdminFor(ProvisionFixtures.provision.copy(tenantAdminUserId = None))
        failure <- Provisioner.run(withoutAdmin, blueprintOf(ProvisionFixtures.provision.copy(tenantAdminUserId = None))).exit
        stateWithout <- fakeWithout.snapshot
      yield assertTrue(
        state.callsTo(Method.POST, "/configuration/tenants").exists(_.body.contains("018f0f2a-1c7b-7000-8000-0000000000a1")),
        failure.isFailure,
        stateWithout.callsTo(Method.POST, "/configuration/tenants").isEmpty,
      )
    },
    // A tenant's profile is fixed when it is created, and `default` is created on fapi2: a standard
    // campaign needs a tenant of its own, which `provision` creates on the profile it is run for,
    // bound to the edge `default` is -- an edge only receives the tenants assigned to it.
    test("creates the campaign's tenant on its profile, on default's edge, and not a second time") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        _ <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
        created = state.callsTo(Method.POST, "/configuration/tenants")
        tenant = state.tenants.get("loadgen-standard")
      yield assertTrue(
        created.size == 1,
        tenant.map(_.profile).contains("standard"),
        tenant.flatMap(_.edgeGroupId).contains("edge-1"),
        state.tenants("default").profile == "fapi2",
      )
    },
    test("a standard campaign pointed at the fapi2 default tenant is refused, and writes nothing into it") {
      for
        (admin, fake) <- fakeAdminFor(ProvisionFixtures.provision.copy(tenantId = "default"))
        failure <- Provisioner.run(admin, blueprintOf(ProvisionFixtures.provision.copy(tenantId = "default"))).either
        state <- fake.snapshot
      yield assertTrue(
        failure.left.exists(_.isInstanceOf[versola.loadgen.protocol.TenantProfileMismatch]),
        state.clients.isEmpty,
        state.callsTo(Method.POST, "/configuration/tenants").isEmpty,
      )
    },
    test("a fapi2 campaign gets a fapi2 tenant that knows where to read client certificates, before any client") {
      val fapi = blueprintOf(fapi2Provision)
      for
        (admin, fake) <- fakeAdminFor(fapi2Provision)
        _ <- Provisioner.run(admin, fapi)
        state <- fake.snapshot
        settings = state.challengeSettings.get
        settingsAt = state.calls.indexWhere(call => call.path == "/configuration/challenges/challenge-settings" && call.method == Method.PUT)
        firstClient = state.calls.indexWhere(call => FakeCentral.isClientWrite(call) && call.method == Method.POST)
      yield assertTrue(
        state.tenants("loadgen-fapi2").profile == "fapi2",
        FakeCentral.optionalStr(settings, "mtlsCertificateHeader").contains("ssl-client-cert"),
        FakeCentral.optionalStr(settings, "mtlsCertificateEncoding").contains("urlEncodedPem"),
        settingsAt >= 0,
        settingsAt < firstClient,
      )
    },
    test("a standard campaign leaves a tenant's certificate header alone") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
      yield assertTrue(
        FakeCentral.optionalStr(state.challengeSettings.get, "mtlsCertificateHeader").isEmpty,
        FakeCentral.optionalStr(state.challengeSettings.get, "securityProfile").contains("standard"),
      )
    },
    // Client and resource ids are primary keys across tenants, so two campaigns in one central --
    // the point of giving each its own tenant -- only coexist if their ids differ.
    test("two campaigns with their own namespaces share one central without colliding") {
      val standard = ProvisionFixtures.provision.copy(namespace = Some("std"))
      val fapi = fapi2Provision.copy(namespace = Some("fapi"))
      for
        fake <- FakeCentral.make()
        _ <- TestClient.addRoutes(fake.handler.toRoutes)
        client <- ZIO.service[Client]
        first <- HttpAdminClient.make(client, ProvisionFixtures.targets, standard)
        second <- HttpAdminClient.make(client, ProvisionFixtures.targets, fapi)
        _ <- Provisioner.run(first, blueprintOf(standard))
        _ <- Provisioner.run(second, blueprintOf(fapi))
        state <- fake.snapshot
      yield assertTrue(
        state.clients.size == 8,
        state.clients.keySet.count(_.startsWith("std-")) == 4,
        state.clients.keySet.count(_.startsWith("fapi-")) == 4,
        state.resources.keySet == Set("std-core", "std-pay", "std-notify", "fapi-core", "fapi-pay", "fapi-notify"),
        state.tenants.keySet == Set("default", "loadgen-standard", "loadgen-fapi2"),
      )
    },
    test("a namespace central would refuse as a resource id is rejected before any tenant is created") {
      def provisioned(namespace: String) =
        for
          (_, fake) <- fakeAdmin
          config <- loadConfig(
            LoadgenConfigSpec.hocon.replace("payment-amount-threshold = 1000000", s"payment-amount-threshold = 1000000\n  namespace = \"$namespace\""),
          )
          result <- Provisioner.provision(config).either
          state <- fake.snapshot
        yield (result, state)
      for
        (bad, badState) <- provisioned("Fapi_1")
        (good, _) <- provisioned("fapi-1")
      yield assertTrue(
        bad.left.exists(_.isInstanceOf[InvalidNamespace]),
        badState.calls.isEmpty,
        good.isRight,
      )
    },
    test("writes the campaign's clients, resources, permissions, roles, presets and settings") {
      for
        (admin, fake) <- fakeAdmin
        creds <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
      yield assertTrue(
        creds.keySet == CampaignBlueprint.clientIds.toSet,
        state.clients.keySet == CampaignBlueprint.clientIds.toSet,
        state.resources.keySet == Set("core", "pay", "notify"),
        state.permissions.keySet == blueprint.permissions.map(_.permission).toSet,
        state.roles.keySet == Set(CampaignBlueprint.retailUserRoleId, CampaignBlueprint.retailBasicRoleId),
        state.presets.keySet == Set(CampaignBlueprint.webOtpClientId),
        state.challengeSettings.isDefined,
      )
    },
    // A permission grants an endpoint by id, so provisioning a permission before its resource
    // declared that endpoint would leave the grant pointing at nothing.
    test("declares every endpoint a permission grants before granting it") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
        declared = state.resources.values.flatMap(_.endpointIds).toSet
        granted = state.permissions.values.flatten.toSet
        firstPermission = state.calls.indexWhere(_.path == "/configuration/permissions")
        lastResource = state.calls.lastIndexWhere(_.path == "/configuration/resources")
      yield assertTrue(granted == declared, granted.size == 10, lastResource < firstPermission)
    },
    // The challenge settings name the roles a self-registered account gets, and central may
    // validate them while saving, so the roles are written before the settings.
    test("creates the roles the challenge settings grant before the settings") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
        granted = FakeCentral.strings(state.challengeSettings.get, "defaultRoles")
        lastRole = state.calls.lastIndexWhere(_.path == "/configuration/roles")
        settingsAt = state.calls.indexWhere(call => call.path == "/configuration/challenges/challenge-settings" && call.method == Method.PUT)
      yield assertTrue(
        granted.toSet == Set(CampaignBlueprint.retailUserRoleId),
        granted.toSet.subsetOf(state.roles.keySet),
        lastRole < settingsAt,
      )
    },
    // The listings the create-or-update choices are made on are cached, so a pass retried
    // straight after a partial one can be told that what it just wrote is not there.
    test("converges when the listings have not caught up with what a previous pass wrote") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        first <- fake.snapshot
        _ <- fake.staleListings
        _ <- Provisioner.run(admin, blueprint)
        second <- fake.snapshot
      yield assertTrue(
        second.resources.view.mapValues(_.endpointIds).toMap == first.resources.view.mapValues(_.endpointIds).toMap,
        second.permissions == first.permissions,
        second.roles == first.roles,
      )
    },
    // Auth reads client and preset state from central, so a sync that ran before the writes
    // leaves auth serving the previous campaign's configuration. Edge has no sync to call, so
    // what follows is a read-back proving its caches turned over.
    test("syncs auth after every write, then waits for edge to serve the campaign's resource") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
        lastWrite = state.calls.lastIndexWhere(call => !call.path.startsWith("/service") && !call.path.startsWith("/resources/"))
        authSync = state.calls.indexWhere(call => call.path == "/service/configuration/sync")
        edgeProbe = state.calls.lastIndexWhere(call => call.path == "/resources/core/accounts")
      yield assertTrue(
        state.authSyncs == 1,
        state.outboxFlushes == 1,
        lastWrite < authSync,
        authSync < edgeProbe,
      )
    },
    test("a second pass creates nothing and changes nothing") {
      for
        (admin, fake) <- fakeAdmin
        _ <- Provisioner.run(admin, blueprint)
        first <- fake.snapshot
        _ <- Provisioner.run(admin, blueprint)
        second <- fake.snapshot
      yield assertTrue(
        FakeCentral.createPaths.forall(path =>
          second.callsTo(Method.POST, path).size == first.callsTo(Method.POST, path).size,
        ),
        second.clients.keySet == first.clients.keySet,
        second.resources.view.mapValues(_.endpointIds).toMap == first.resources.view.mapValues(_.endpointIds).toMap,
        second.permissions == first.permissions,
        second.roles == first.roles,
        second.presets.view.mapValues(_.size).toMap == first.presets.view.mapValues(_.size).toMap,
        second.challengeSettings == first.challengeSettings,
      )
    },
    // The recovery case: a run that died after the clients were created must be able to finish
    // the rest on the next attempt rather than tripping over its own leftovers.
    test("finishes a run that died halfway") {
      for
        (admin, fake) <- fakeAdmin
        _ <- ZIO.foreachDiscard(blueprint.resources)(admin.registerResource)
        _ <- admin.upsertPermissions(blueprint.permissions)
        _ <- admin.upsertRoles(blueprint.roles)
        _ <- ZIO.foreachDiscard(blueprint.clients.take(1))(admin.registerClient)
        _ <- Provisioner.run(admin, blueprint)
        state <- fake.snapshot
      yield assertTrue(
        state.resources.keySet == Set("core", "pay", "notify"),
        state.permissions.values.flatten.toSet == state.resources.values.flatMap(_.endpointIds).toSet,
        state.roles(CampaignBlueprint.retailUserRoleId) == blueprint.roles.head.permissions,
      )
    },
    test("hands back usable credentials for every client, secret-bearing only where there is one") {
      for
        (admin, _) <- fakeAdmin
        creds <- Provisioner.run(admin, blueprint)
      yield assertTrue(
        creds(CampaignBlueprint.webOtpClientId).clientSecret.isDefined,
        creds(CampaignBlueprint.mobileOtpClientId).clientSecret.isEmpty,
        creds(CampaignBlueprint.mobilePasskeyClientId).clientSecret.isEmpty,
      )
    },
    // A half-provisioned environment measures the wrong system, so a failed step stops the run
    // rather than leaving the rest unwritten and the campaign to discover it.
    test("stops at the first failed step") {
      for
        _ <- TestClient.addRoutes(Handler.fromResponse(Response.status(Status.InternalServerError)).toRoutes)
        client <- ZIO.service[Client]
        admin <- HttpAdminClient.make(client, ProvisionFixtures.targets, ProvisionFixtures.provision)
        error <- Provisioner.run(admin, blueprint).flip
      yield assert(error)(Assertion.isSubtype[AdminCallFailed](Assertion.anything))
    },
    // The block is optional so that a driver's config still decodes, which makes its absence the
    // provisioner's problem to report rather than the config loader's.
    test("refuses to run without a provision configuration block") {
      for
        config <- loadConfig(LoadgenConfigSpec.hoconWithoutProvision)
        error <- Provisioner.provision(config).flip
      yield assertTrue(error == MissingProvisionConfig)
    },
    test("provisions from a config file, reading the campaign's flows off the classpath") {
      for
        (_, fake) <- fakeAdmin
        config <- loadConfig(LoadgenConfigSpec.hocon)
        _ <- Provisioner.provision(config)
        state <- fake.snapshot
        flows <- FlowResources.load
      yield assertTrue(
        state.clients.keySet == CampaignBlueprint.clientIds.toSet,
        FakeCentral.field(state.clients(CampaignBlueprint.mobileOtpClientId).spec, "authFlow")
          .contains(flows.phoneOtpAuthFlow),
      )
    },
  ).provide(TestClient.layer) @@ TestAspect.silentLogging
