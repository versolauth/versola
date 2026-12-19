package versola.loadgen.config

import versola.util.{Dpop, SecretConfigChecks}
import zio.config.magnolia.deriveConfig
import zio.config.typesafe.TypesafeConfigProvider
import zio.test.*
import zio.{Config, Duration}

/** Pure config-parsing test for [[LoadgenConfig]], mirroring EdgeConfigSpec's pattern: a
  * kebab-case [[zio.ConfigProvider]] over a raw HOCON string, loaded via
  * `deriveConfig[LoadgenConfig]` -- the same mechanism `VersolaApp.parseConfig` uses in
  * production.
  *
  * This is deliberately the first thing `loadgen` gets tested against: every parallel track
  * (protocol, store, scheduler, scenario engine, ...) reads its settings out of this tree, so a
  * decode failure here would otherwise only surface once all of them are wired together.
  */
object LoadgenConfigSpec extends ZIOSpecDefault:

  private val loadgenConfigDescriptor = deriveConfig[LoadgenConfig]

  /** Not private: [[versola.loadgen.provision.ProvisionerSpec]] loads role dispatch's input from
    * the same tree, and a second copy of it would drift the moment a field is added.
    *
    * It is also the repo's one worked example of a complete env.conf -- loadgen has no
    * scripts/gen-env.scala the way auth, central and edge do -- so it carries the whole tree a
    * pod reads, not only the part [[LoadgenConfig]] decodes. `env` below is what that costs: it
    * belongs to `VersolaApp`, every role aborts without it, and no descriptor in this file would
    * ever have noticed it missing.
    */
  val hocon: String =
    """env = "loadgen-test"
      |
      |role = driver
      |shard { index = 0, count = 8 }
      |
      |targets {
      |  auth-url    = "http://auth:8080"
      |  edge-url    = "http://edge:8095"
      |  mock-url    = "http://mockapi:8100"
      |  origin      = "https://bank.example.test"
      |}
      |
      |coordinator { url = "http://loadgen-coordinator:8100", poll-interval = 10s }
      |
      |store {
      |  postgres {
      |    url = "jdbc:postgresql://loadgen-db:5432/loadgen"
      |    user = "loadgen"
      |    password = "loadgen"
      |    maximum-pool-size = 16
      |    minimum-idle = 16
      |    connection-timeout = 30s
      |    max-lifetime = 30m
      |    leak-detection-threshold = 0s
      |  }
      |  write-behind { flush-interval = 200ms, batch-size = 500 }
      |}
      |
      |population {
      |  target = 10000000
      |  classes = [
      |    { name = heavy,   share = 0.15, active-probability = 0.90, sessions = 4 },
      |    { name = regular, share = 0.45, active-probability = 0.40, sessions = 2 },
      |    { name = light,   share = 0.30, active-probability = 0.10, sessions = 1 },
      |    { name = dormant, share = 0.10, active-probability = 0.01, sessions = 1 },
      |  ]
      |  platform { mobile = 0.88, web = 0.12 }
      |  credentials { otp = 0.35, otp-password = 0.40, passkey = 0.25 }
      |  roles { retail-user = 0.90, retail-basic = 0.10 }
      |}
      |
      |clients {
      |  mobile-otp          = "mobile-otp"
      |  mobile-otp-password = "mobile-otp-password"
      |  mobile-passkey      = "mobile-passkey"
      |  mobile-redirect-uri = "https://app.versola.test/callback"
      |  web-preset          = "web-otp"
      |  scope               = "openid profile phone offline_access"
      |  otp-length          = 6
      |}
      |
      |session {
      |  full-login-probability { mobile = 0.033, web = 0.85 }
      |  action-count { mobile-mean = 5, web-mean = 9, dispersion = 0.6 }
      |  think-time { median = 4s, sigma = 0.8 }
      |  payment-probability = 0.25
      |  extra-refresh-probability = 0.25
      |  logout-probability { mobile = 0.05, web = 0.35 }
      |  access-token-ttl = 15m
      |  refresh-token-ttl = 30d
      |  # About 8 refresh exchanges per authorization-code exchange (versolauth/versola#591), see RefreshRatioSpec
      |  refresh-count { mobile-mean = 1.1 }
      |}
      |
      |campaign {
      |  name = "c3-10m-steady"
      |  # The tenant and its FAPI profile, which a tenant is created on and keeps: `default` is
      |  # fapi2, so a standard campaign gets a tenant of its own.
      |  tenant-id = loadgen-standard
      |  security-profile = standard
      |  phases = [
      |    { name = warmup,  duration = 15m, scale = 0.1 },
      |    { name = ramp,    duration = 30m, scale-from = 0.1, scale-to = 1.0 },
      |    { name = steady,  duration = 10h, scale = 1.0 },
      |  ]
      |  diurnal { enabled = true, peak-factor = 3.0, peak-hour = 20, timezone = "Asia/Almaty" }
      |  registration { enabled = false, target = 1000000, duration = 72h }
      |}
      |
      |actions = [
      |  { name = balance, weight = 0.4, method = GET, path = "/accounts/balance" },
      |  { name = pay,     weight = 0.1, method = POST, path = "/payments", acr = "password-level" },
      |]
      |
      |plan {
      |  shard-count = 8
      |  acceptance {
      |    latency = [
      |      { scenario = "mobile-otp", name = token-refresh, ceiling = 120ms },
      |      { scenario = "mobile-otp", name = proxy-accounts, ceiling = 200ms },
      |      { name = mobile-otp-login, ceiling = 2s },
      |    ]
      |    edge-proxy    = { scenario = "mobile-otp", name = proxy-accounts }
      |    mock-backend  = { name = mock-accounts }
      |  }
      |}
      |
      |provision {
      |  tenant-id = loadgen-standard
      |  provisioner-client-id = utils
      |  provisioner-secret = "cHJvdmlzaW9uZXItc2VjcmV0"
      |  mobile-redirect-uri = "https://app.versola.test/callback"
      |  tenant-admin-user-id = "018f0f2a-1c7b-7000-8000-0000000000a1"
      |  resources {
      |    core-uri   = "http://mockapi-core:8100"
      |    pay-uri    = "http://mockapi-pay:8100"
      |    notify-uri = "http://mockapi-notify:8100"
      |  }
      |  preset {
      |    id = web-otp
      |    cookie-domain = "bank.example.test"
      |    cookie-path = "/"
      |    post-logout-redirect-uri = "https://bank.example.test/goodbye"
      |  }
      |  passkey { rp-id = "bank.example.test", rp-name = "Versola Bank", user-verification = preferred }
      |  payment-amount-threshold = 1000000
      |}
      |
      |seed {
      |  auth {
      |    url      = "jdbc:postgresql://auth-db:5432/auth"
      |    user     = "auth"
      |    password = "authpass"
      |  }
      |  central {
      |    url      = "jdbc:postgresql://central-db:5432/central"
      |    user     = "central"
      |    password = "centralpass"
      |  }
      |  tenant-id        = loadgen-standard
      |  passwords-secret = "AAECAwQFBgcICQoLDA0ODw"
      |  directory-secret = "EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8"
      |  shard-count      = 8
      |  hash-parallelism = 16
      |  batch-size       = 10000
      |}
      |
      |sut-stats {
      |  databases = [
      |    { name = auth,    database { url = "jdbc:postgresql://auth-db:5432/auth",       user = "stats", password = "[redacted]]" } },
      |    { name = central, database { url = "jdbc:postgresql://central-db:5432/central", user = "stats", password = "[redacted]]" } },
      |  ]
      |}
      |""".stripMargin

  /** The provision and seed blocks dropped, as a coordinator's config file leaves them -- the
    * `plan` block above is deliberately on the other side of the cut, since that is the one role
    * that does need it.
    */
  val hoconWithoutProvision: String = hocon.substring(0, hocon.indexOf("provision {"))

  def spec = suite("LoadgenConfig")(
    suite("parsing")(
      // Not a LoadgenConfig field, and deliberately asserted before any of the
      // decodes below: `env` is read straight off the same ConfigProvider by
      // VersolaApp.envName and jsonLoggerLayer, before a single role-specific
      // field is looked at. deriveConfig[LoadgenConfig] neither requires it nor
      // rejects it, so `hocon` above -- the one worked example of a full file
      // this repo has -- was for a while a config that parsed cleanly here and
      // died in a pod with `Missing data at env`. This test is what keeps the
      // example bootable; it fails the build rather than a deployment.
      test("carries the top-level `env` key every VersolaApp role requires") {
        for
          driverEnv <- TypesafeConfigProvider
            .fromHoconString(hocon)
            .kebabCase
            .load(Config.string("env"))
          coordinatorEnv <- TypesafeConfigProvider
            .fromHoconString(hoconWithoutProvision)
            .kebabCase
            .load(Config.string("env"))
        yield assertTrue(driverEnv.nonEmpty, coordinatorEnv == driverEnv)
      },
      test("decodes a full campaign config") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hocon)
            .kebabCase
            .load(loadgenConfigDescriptor)
        yield assertTrue(
          config.role == LoadgenRole.Driver,
          config.shard == Some(ShardConfig(index = 0, count = 8)),
          config.targets.mockUrl == "http://mockapi:8100",
          config.store.postgres.url == "jdbc:postgresql://loadgen-db:5432/loadgen",
          config.store.postgres.maximumPoolSize == 16,
          config.store.writeBehind.batchSize == 500,
          config.population.target == 10000000L,
          config.population.classes.map(_.name) == List("heavy", "regular", "light", "dormant"),
          config.clients.map(_.mobilePasskey) == Some("mobile-passkey"),
          // Without `offline_access` the campaign is all full logins and no refreshes, which
          // still passes every threshold while measuring something else entirely.
          config.clients.map(_.scope) == Some("openid profile phone offline_access"),
          config.clients.map(_.otpLength) == Some(6),
          config.session.actionCount.webMean == 9,
          config.session.refreshTokenTtl == zio.Duration.fromSeconds(2592000),
          config.campaign.phases.map(_.name) == List("warmup", "ramp", "steady"),
          config.campaign.phases(1).scaleFrom == Some(0.1),
          config.campaign.phases(1).scale == None,
          config.campaign.diurnal.timezone == "Asia/Almaty",
          config.actions.map(_.name) == List("balance", "pay"),
          config.plan.map(_.shardCount) == Some(8),
          config.plan.map(_.acceptance.latency.head) ==
            Some(LatencyThresholdConfig(Some("mobile-otp"), "token-refresh", Duration.fromMillis(120))),
          // No scenario names a flow rather than a step here too, and the ceiling is the
          // campaign's rather than a constant: §6 sets a different one per endpoint.
          config.plan.map(_.acceptance.latency.last) ==
            Some(LatencyThresholdConfig(None, "mobile-otp-login", Duration.fromSeconds(2))),
          // No scenario names a flow rather than a step (§11), so the absence has to survive the
          // decode as `None` instead of becoming an empty string.
          config.plan.map(_.acceptance.mockBackend) == Some(MeasurementRefConfig(None, "mock-accounts")),
          config.actions(1).acr == Some("password-level"),
          config.actions(0).acr == None,
          config.provision.map(_.tenantId) == Some("loadgen-standard"),
          config.campaign.tenantId == Some("loadgen-standard"),
          config.campaign.securityProfile == Some(SecurityProfile.Standard),
          config.population.phonePrefix == "+49151",
          config.population.idNamespace == "",
          config.provision.exists(_.namespace.isEmpty),
          config.provision.exists(!_.fapi2),
          config.provision.map(_.resources.coreUri) == Some("http://mockapi-core:8100"),
          config.provision.flatMap(_.preset.cookieDomain) == Some("bank.example.test"),
          config.provision.map(_.passkey.rpId) == Some("bank.example.test"),
          config.provision.map(_.paymentAmountThreshold) == Some(1000000L),
          config.provision.exists(_.provisionerSecret.nonEmpty),
          config.provision.exists(_.provisionerPrivateKey.isEmpty),
          config.seed.flatMap(_.auth).map(_.url) == Some("jdbc:postgresql://auth-db:5432/auth"),
          config.seed.map(_.central.user) == Some("central"),
          config.seed.map(_.tenantId) == Some("loadgen-standard"),
          config.seed.map(_.shardCount) == Some(8),
          config.seed.map(_.hashParallelism) == Some(16),
          config.seed.map(_.batchSize) == Some(10000),
          // base64url, the same string auth reads as PASSWORDS_SECRET -- not the raw UTF-8 bytes
          // of it, which would silently hash the whole population against the wrong pepper.
          config.seed.map(_.passwordsSecret.toSeq) == Some((0 to 15).map(_.toByte)),
          // §3 of the report is one block per SUT database, so the block is a list of named
          // databases rather than the fixed pair the seeder writes into.
          config.sutStats.map(_.databases.map(_.name)) == Some(List("auth", "central")),
          config.sutStats.map(_.databases.head.database.url) == Some("jdbc:postgresql://auth-db:5432/auth"),
          config.sutStats.map(_.databases.head.database.user) == Some("stats"),
        )
      },
      // A driver holds no admin credentials, so requiring the block here would fail its decode
      // before `role` was ever read.
      test("decodes a config that omits the provision and seed blocks") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hoconWithoutProvision)
            .kebabCase
            .load(loadgenConfigDescriptor)
        yield assertTrue(config.provision == None, config.seed == None)
      },
      // Reading another service's database is a privilege somebody has to grant, and a campaign
      // whose report has no database section is still a campaign.
      test("decodes a coordinator config that holds no SUT database credentials") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hoconWithoutProvision)
            .kebabCase
            .load(loadgenConfigDescriptor)
        yield assertTrue(config.sutStats == None)
      },
      // A campaign written before the refresh count existed must keep drawing none.
      test("session.refresh-count defaults to no extra refreshes and reads a configured mean") {
        for
          absent <- loadConfig(hocon.replace("refresh-count { mobile-mean = 1.1 }", ""))
          shipped <- loadConfig(hocon)
          present <- loadConfig(hocon.replace("mobile-mean = 1.1", "mobile-mean = 2.4"))
        yield assertTrue(
          absent.session.refreshCount == RefreshCountConfig(0.0, 0.6),
          shipped.session.refreshCount == RefreshCountConfig(1.1, 0.6),
          present.session.refreshCount == RefreshCountConfig(2.4, 0.6),
        )
      },
      test("decodes the environment block with its defaults, and its absence as no section") {
        for
          absent <- decodeSutStats("")
          present <- decodeSutStats(
            """environment { victoria-metrics-url = "http://vm:8428", namespace = versola }""",
          )
        yield assertTrue(
          absent.environment == None,
          present.environment.map(e => (e.victoriaMetricsUrl, e.namespace, e.step.getSeconds)) ==
            Some(("http://vm:8428", "versola", 30L)),
        )
      },
      // An empty list boots a coordinator that reports no database section and says nothing about
      // why, which is indistinguishable from one configured without the block at all. Duplicate
      // names collide on `(campaign, database, phase)`, and the report then shows one database's
      // statistics under the other's name.
      test("rejects an empty, unnamed or duplicated sut-stats database list") {
        for
          empty <- decodeSutStats("sut-stats { databases = [] }").exit
          duplicated <- decodeSutStats(sutStatsWith("auth", "auth")).exit
          unnamed <- decodeSutStats(sutStatsWith("", "central")).exit
          named <- decodeSutStats(sutStatsWith("auth", "central")).exit
        yield assertTrue(empty.isFailure, duplicated.isFailure, unnamed.isFailure, named.isSuccess)
      },
      // The block's presence is the switch between a bearer run and a DPoP one, so its absence
      // has to be the default rather than a decode failure -- every campaign so far has no such
      // block, and the report's `tokenMode` is read straight off this.
      test("defaults the dpop block to absent and reads the pool's size and seed when it is there") {
        for
          absent <- decodeSutStats("")
          configured <- decodeSutStats("dpop { key-pool-size = 100, key-seed = \"campaign-1\" }")
        yield assertTrue(
          absent.dpop.isEmpty,
          configured.dpop.map(_.keyPoolSize) == Some(100),
          configured.dpop.map(_.keySeed) == Some("campaign-1"),
          configured.dpop.exists(_.algorithm.isEmpty),
        )
      },
      // A deployment can restrict its served `dpop_signing_alg_values_supported` to exclude
      // ES256, so the algorithm has to be configurable rather than assumed -- see
      // `DpopConfig.algorithm`'s doc for what an unnamed deployment policy costs a driver that
      // guessed wrong.
      test("reads a named dpop algorithm, and rejects one it does not recognize") {
        for
          named <- decodeSutStats("dpop { key-pool-size = 4, key-seed = \"c\", algorithm = PS256 }")
          unknown <- decodeSutStats("dpop { key-pool-size = 4, key-seed = \"c\", algorithm = HS256 }").exit
        yield assertTrue(named.dpop.flatMap(_.algorithm) == Some(Dpop.Algorithm.PS256), unknown.isFailure)
      },
      // The two campaigns of one SUT: a fapi2 one and a standard one, each in a tenant of its own.
      // Everything they must not share -- ids, phone numbers, user ids -- is a config key.
      test("reads the keys that let a fapi2 and a standard campaign share one SUT") {
        val hoconFapi2 = hocon
          .replace("security-profile = standard", "security-profile = fapi2")
          .replace("tenant-id = loadgen-standard", "tenant-id = loadgen-fapi2")
          .replace(
            "payment-amount-threshold = 1000000",
            "payment-amount-threshold = 1000000\n  namespace = fapi\n  edge-group-id = edge-1\n  mtls-certificate-header = x-client-cert",
          )
          .replace("shard-count      = 8", "shard-count      = 8\n  namespace         = fapi")
          .replace(
            "roles { retail-user = 0.90, retail-basic = 0.10 }",
            "roles { retail-user = 0.90, retail-basic = 0.10 }\n  phone-prefix = \"+49157\"\n  id-namespace = fapi",
          )
        for
          config <- loadConfig(hoconFapi2)
          bad <- loadConfig(hocon.replace("security-profile = standard", "security-profile = fapi3")).exit
        yield assertTrue(
          config.campaign.securityProfile == Some(SecurityProfile.Fapi2),
          config.provision.flatMap(_.namespace) == Some("fapi"),
          config.provision.flatMap(_.edgeGroupId) == Some("edge-1"),
          config.provision.map(_.mtlsCertificateHeader) == Some("x-client-cert"),
          config.provision.map(_.mtlsCertificateEncoding) == Some("urlEncodedPem"),
          config.seed.flatMap(_.namespace) == Some("fapi"),
          config.population.phonePrefix == "+49157",
          config.population.idNamespace == "fapi",
          bad.isFailure,
        )
      },
      // V0006's identity index is `(campaign, pooler, phase)`, so a duplicated name has
      // sut-stats' consequence: the second reading is dropped and one pooler's numbers appear
      // under the other's name.
      test("rejects an empty, unnamed or duplicated pooler-stats list, and defaults the block to absent") {
        for
          absent <- decodeSutStats("")
          empty <- decodeSutStats("pooler-stats { poolers = [] }").exit
          duplicated <- decodeSutStats(poolerStatsWith("auth-pooler", "auth-pooler")).exit
          unnamed <- decodeSutStats(poolerStatsWith("", "edge-pooler")).exit
          named <- decodeSutStats(poolerStatsWith("auth-pooler", "edge-pooler"))
        yield assertTrue(
          absent.poolerStats.isEmpty,
          empty.isFailure,
          duplicated.isFailure,
          unnamed.isFailure,
          named.poolerStats.map(_.poolers.map(_.name)) == Some(List("auth-pooler", "edge-pooler")),
          named.poolerStats.exists(_.poolers.head.admin.url.endsWith("/pgbouncer")),
        )
      },
      // `pg_stat_wal`, `pg_stat_checkpointer` and `pg_stat_io` answer for the whole cluster, so
      // two names pointed at the same host:port -- accepted, unlike a duplicated name, because
      // that is 03-postgres-topology.md's own developer-machine topology -- read those three
      // identically. `clusterGroups` is the boot-time warning's input, not a validation: it
      // reports the shared group rather than failing the decode.
      test("names two sut-stats databases on the same host:port as one cluster group, and two on different hosts as none") {
        val samePort = SutStatsConfig(
          List(
            SutStatsDatabaseConfig("auth", SutDatabaseConfig("jdbc:postgresql://combined:5432/auth", "stats", Config.Secret("x"))),
            SutStatsDatabaseConfig("central", SutDatabaseConfig("jdbc:postgresql://combined:5432/central", "stats", Config.Secret("x"))),
          ),
        )
        val distinct = SutStatsConfig(
          List(
            SutStatsDatabaseConfig("auth", SutDatabaseConfig("jdbc:postgresql://auth-db:5432/auth", "stats", Config.Secret("x"))),
            SutStatsDatabaseConfig("central", SutDatabaseConfig("jdbc:postgresql://central-db:5432/central", "stats", Config.Secret("x"))),
          ),
        )
        assertTrue(
          SutStatsConfig.clusterGroups(samePort.databases) == List(List("auth", "central")),
          SutStatsConfig.clusterGroups(distinct.databases) == Nil,
        )
      },
      // A pepper of the wrong length is a population whose every password fails to verify, and
      // the 16-byte check is the only place that can still be said out loud -- once it has been
      // hashed with, the evidence is gone.
      test("rejects a seed pepper that is not 16 base64url-encoded bytes") {
        for
          tooShort <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("AAECAwQFBgcICQoLDA0ODw", "AAECAw"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
          notBase64 <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("AAECAwQFBgcICQoLDA0ODw", "not base64 at all!"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(tooShort.isFailure, notBase64.isFailure)
      },
      // The error goes to the coordinator's log; the pepper is the one secret here that a
      // collaborator may have pasted by hand.
      test("a rejected seed pepper is not quoted in the error") {
        def load(source: String) =
          TypesafeConfigProvider.fromHoconString(source).kebabCase.load(loadgenConfigDescriptor).either
        val forbidden = SecretConfigChecks.pieces :+ "Illegal base64"
        for
          tooLong <- load(hocon.replaceFirst("AAECAwQFBgcICQoLDA0ODw", SecretConfigChecks.longMarker))
          illegal <- load(hocon.replaceFirst("AAECAwQFBgcICQoLDA0ODw", SecretConfigChecks.marker + "+/"))
        yield
          def texts(result: Either[Config.Error, LoadgenConfig]) =
            result.left.toOption.toList.flatMap(SecretConfigChecks.rendered)
          // The failure has to come from the pepper, or the absence of the marker proves nothing.
          // The path in the error is built from the case class field names, so it may read
          // `passwordsSecret`; the kebab-case conversion is the provider's, applied to lookups only.
          def names(text: String) = text.contains("passwords-secret") || text.contains("passwordsSecret")
          val fromPepper = texts(tooLong).exists(t => names(t) && t.contains("expected 16 bytes")) &&
            texts(illegal).exists(t => names(t) && t.contains("not valid base64url"))
          val leaked = (texts(tooLong) ++ texts(illegal)).exists(text => forbidden.exists(text.contains))
          assertTrue(tooLong.isLeft, illegal.isLeft, fromPepper, !leaked)
      },
      // Absent by default (`hocon` above has no such block, and "decodes a full campaign
      // config" already proves that decodes clean), so this is the positive path: present, it
      // decodes to the block warm-session seeding actually needs, and a malformed secret in it
      // fails exactly the way `passwords-secret` does -- one rule, two secrets, not two rules.
      test("decodes seed.warm-sessions when present, and rejects a malformed secret in it") {
        val warmSessionsBlock =
          """|  warm-sessions {
             |    refresh-tokens-secret = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
             |    sessions-secret       = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
             |    audience = [
             |      "http://mockapi-core:8100",
             |      "http://mockapi-pay:8100",
             |      "http://mockapi-notify:8100",
             |    ]
             |  }
             |""".stripMargin
        val withWarmSessions = hocon.replaceFirst(
          "(?m)^\\}\\n\\nsut-stats \\{",
          warmSessionsBlock + "}\n\nsut-stats {",
        )
        for
          decoded <- TypesafeConfigProvider
            .fromHoconString(withWarmSessions)
            .kebabCase
            .load(loadgenConfigDescriptor)
          malformed <- TypesafeConfigProvider
            .fromHoconString(withWarmSessions.replaceFirst("refresh-tokens-secret = \"[^\"]+\"", "refresh-tokens-secret = \"AAECAw\""))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(
          decoded.seed.flatMap(_.warmSessions).map(_.audience) ==
            Some(List("http://mockapi-core:8100", "http://mockapi-pay:8100", "http://mockapi-notify:8100")),
          malformed.isFailure,
        )
      },
      // Both hang rather than fail when they reach the seeder: hash-parallelism = 0 builds a
      // zero-permit semaphore in SecurityService and every Argon2 hash waits on it forever,
      // and batch-size = 0 iterates the same id range forever.
      test("rejects a non-positive hash-parallelism or batch-size, which would hang the seeder") {
        for
          noHashers <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("hash-parallelism = 16", "hash-parallelism = 0"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
          negativeHashers <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("hash-parallelism = 16", "hash-parallelism = -1"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
          noBatch <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("batch-size       = 10000", "batch-size       = 0"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(noHashers.isFailure, negativeHashers.isFailure, noBatch.isFailure)
      },
      // versolauth/versola#1080. A file written before cells existed names none of the three keys.
      test("a config that names no cell and no issuer address decodes as a deployment with one auth") {
        for config <- loadConfig(hocon)
        yield assertTrue(
          config.population.cells.isEmpty,
          config.seed.exists(_.cells.isEmpty),
          config.seed.map(SeedConfig.targets(_).map(_.cell)) == Some(List(None)),
          config.targets.issuerUrl.isEmpty,
          config.targets.oidcUrl == "http://auth:8080",
        )
      },
      test("decodes the cells of the plan, a database for each, and the issuer address") {
        for config <- loadConfig(withCells(hocon))
        yield assertTrue(
          config.population.cells.map(cell => (cell.id: String, cell.share)) == List(("eu-1", 0.7), ("eu-2", 0.3)),
          config.seed.flatMap(_.auth).isEmpty,
          config.seed.map(SeedConfig.targets(_).map(target => (target.cell.map(id => id: String), target.database.url))) == Some(
            List(
              (Some("eu-1"), "jdbc:postgresql://auth-eu-1-db:5432/auth"),
              (Some("eu-2"), "jdbc:postgresql://auth-eu-2-db:5432/auth"),
            ),
          ),
          config.targets.issuerUrl == Some("https://id.example.test"),
          config.targets.oidcUrl == "https://id.example.test",
          // still read: `role = antifraud` addresses an auth itself
          config.targets.authUrl == "http://auth:8080",
        )
      },
      // Both, and the seeder would have to guess which database a user of no cell goes to; neither, and it has none.
      test("rejects a seed that names both auth and cells, neither, a cell twice, or a cell id no cell could have") {
        for
          both <- loadConfig(withCells(hocon).replace("  central {", seedAuth + "\n  central {")).exit
          neither <- loadConfig(hocon.replace(seedAuth, "")).exit
          twice <- loadConfig(withCells(hocon).replace("""{ id = "eu-2", auth""", """{ id = "eu-1", auth""")).exit
          misspelt <- loadConfig(withCells(hocon).replace("""{ id = "eu-2", share""", """{ id = "EU 2", share""")).exit
          valid <- loadConfig(withCells(hocon)).exit
        yield assertTrue(both.isFailure, neither.isFailure, twice.isFailure, misspelt.isFailure, valid.isSuccess)
      },
      test("decodes a coordinator config, which owns no shard") {
        for config <- TypesafeConfigProvider
            .fromHoconString(
              hocon
                .replaceFirst("role = driver", "role = coordinator")
                .replaceFirst("shard \\{ index = 0, count = 8 \\}", ""),
            )
            .kebabCase
            .load(loadgenConfigDescriptor)
        yield assertTrue(
          config.role == LoadgenRole.Coordinator,
          config.shard == None,
        )
      },
      // A count of zero answers 500 to every driver's poll for the whole campaign:
      // `ShardAssignment.shardOf` requires a positive count and `ArrivalProcess.shardRate`
      // divides by it.
      // Every one of these decodes to a `plan` block that boots and then grades the campaign on
      // nothing, or grades one measurement twice with two different ceilings. `Option[PlanConfig]`
      // turns a decode failure into `None` rather than an error, so the rejection has to happen
      // in validation or it does not happen at all.
      test("rejects an acceptance block that would judge no endpoint's latency") {
        val withoutThresholds = hocon.replaceFirst(
          "(?s)latency = \\[.*?\\]",
          "latency = []",
        )
        for
          empty <- TypesafeConfigProvider
            .fromHoconString(withoutThresholds)
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(withoutThresholds.contains("latency = []"), empty.isFailure)
      },
      test("rejects a non-positive latency ceiling") {
        for
          zero <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("ceiling = 120ms", "ceiling = 0s"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(zero.isFailure)
      },
      test("rejects the same measurement named twice, which would grade it against two ceilings") {
        for
          duplicated <- TypesafeConfigProvider
            .fromHoconString(
              hocon.replaceFirst(
                "\\{ scenario = \"mobile-otp\", name = proxy-accounts, ceiling = 200ms \\},",
                "{ scenario = \"mobile-otp\", name = token-refresh, ceiling = 200ms },",
              ),
            )
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(duplicated.isFailure)
      },
      test("rejects a non-positive plan shard count") {
        for
          zero <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("shard-count = 8", "shard-count = 0"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
          negative <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("shard-count = 8", "shard-count = -4"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(zero.isFailure, negative.isFailure)
      },
      test("rejects an unknown role") {
        for exit <- TypesafeConfigProvider
            .fromHoconString(hocon.replaceFirst("role = driver", "role = orchestrator"))
            .kebabCase
            .load(loadgenConfigDescriptor)
            .exit
        yield assertTrue(exit.isFailure)
      },
    ),
    suite("calibration")(
      test("decodes the gate's block alongside role = calibrate") {
        for config <- decodeCalibration(calibration)
        yield assertTrue(
          config.role == LoadgenRole.Calibrate,
          config.calibration.map(_.ratePerSecond) == Some(120.0),
          config.calibration.map(_.seed) == Some(424242L),
          config.calibration.map(_.read.p50) == Some(Duration.fromNanos(6_298_000L)),
          config.calibration.map(_.read.p99) == Some(Duration.fromNanos(47_456_000L)),
          // None of the four land on a whole millisecond (`DelaySampler.readTargets`/
          // `.writeTargets`, versolauth/versola#376), so the block has to be able to state values
          // it does not round -- hence microseconds throughout, not just for write's p50.
          config.calibration.map(_.write.p50) == Some(Duration.fromNanos(13_504_000L)),
          config.calibration.map(_.write.p99) == Some(Duration.fromNanos(49_676_000L)),
        )
      },
      // No other role runs the gate, so requiring the block would fail a driver's decode before
      // `role` was ever read -- the same cut `provision` and `seed` are on.
      test("decodes a config that omits the calibration block") {
        for config <- TypesafeConfigProvider
            .fromHoconString(hoconWithoutProvision)
            .kebabCase
            .load(loadgenConfigDescriptor)
        yield assertTrue(config.calibration == None)
      },
      // `ArrivalProcess.next` requires a positive ceiling and dies on anything else, so without
      // this the run fails some way into its own startup instead of at boot.
      test("rejects a rate that is not a positive finite number") {
        for
          zero <- decodeCalibration(calibration.replaceFirst("120.0", "0.0")).exit
          negative <- decodeCalibration(calibration.replaceFirst("120.0", "-5.0")).exit
          nonFinite <- decodeCalibration(calibration.replaceFirst("120.0", "NaN")).exit
        yield assertTrue(zero.isFailure, negative.isFailure, nonFinite.isFailure)
      },
      // A target of zero makes the reported delta the measurement itself, which reads as a driver
      // fault rather than as the config error it is. A p99 below its own p50 is not a
      // distribution any sampler can have produced.
      test("a phase is measured unless it says otherwise") {
        for
          explicit <- decodePhase("{ name = warmup, duration = 15m, scale = 0.1, measured = false }")
          absent <- decodePhase("{ name = warmup,  duration = 15m, scale = 0.1 }")
        yield assertTrue(
          !explicit.campaign.phases.head.measured,
          absent.campaign.phases.head.measured,
        )
      },
      test("rejects a non-positive target and a p99 below its own p50") {
        for
          zero <- decodeCalibration(calibration.replaceFirst("p-50 = 6298micros", "p-50 = 0micros")).exit
          negative <- decodeCalibration(calibration.replaceFirst("p-99 = 47456micros", "p-99 = -47456micros")).exit
          inverted <- decodeCalibration(calibration.replaceFirst("p-99 = 47456micros", "p-99 = 5000micros")).exit
        yield assertTrue(zero.isFailure, negative.isFailure, inverted.isFailure)
      },
    ),
    suite("campaign phases")(
      // Each of these decodes into a `CampaignPhaseConfig` the schedule cannot represent. Rejecting
      // them here rather than at first use is the point: a campaign whose volume is wrong is
      // indistinguishable from a slow SUT once it is running, so it has to be impossible to boot.
      test("rejects a phase that sets neither scale nor both ramp ends, and one that sets both") {
        for
          neither <- decodePhase("{ name = warmup, duration = 15m, scale-from = 0.1 }").exit
          both <- decodePhase("{ name = warmup, duration = 15m, scale = 0.5, scale-from = 0.1, scale-to = 1.0 }").exit
        yield assertTrue(neither.isFailure, both.isFailure)
      },
      test("rejects a negative duration but accepts a zero-length phase") {
        for
          negative <- decodePhase("{ name = warmup, duration = -10m, scale = 1.0 }").exit
          zero <- decodePhase("{ name = warmup, duration = 0s, scale = 1.0 }").exit
        yield assertTrue(negative.isFailure, zero.isSuccess)
      },
      test("rejects a negative or non-finite scale but accepts zero") {
        for
          negativeFlat <- decodePhase("{ name = warmup, duration = 15m, scale = -1.0 }").exit
          negativeRamp <- decodePhase("{ name = ramp, duration = 15m, scale-from = 0.1, scale-to = -1.0 }").exit
          nonFinite <- decodePhase("{ name = warmup, duration = 15m, scale = NaN }").exit
          idle <- decodePhase("{ name = idle, duration = 15m, scale = 0.0 }").exit
        yield assertTrue(negativeFlat.isFailure, negativeRamp.isFailure, nonFinite.isFailure, idle.isSuccess)
      },
    ),
  )

  /** The gate's own block (versolauth/versola#281), stated with `mockapi`'s configured quantiles
    * -- the figures a real calibration run compares itself against. `DelaySampler.readTargets` /
    * `.writeTargets` are the source these mirror; they do not derive from that type (`loadgen`
    * does not depend on the `mockapi` module), so a future change there has to be re-copied here
    * by hand -- see versolauth/versola#376, which is the change that produced these particular
    * values (microseconds, to match `DelaySampler`'s own rounding exactly and avoid a second
    * fractional-millisecond rounding discussion in this config).
    */
  private val calibration: String =
    """calibration {
      |  rate-per-second = 120.0
      |  seed            = 424242
      |  read  { p-50 = 6298micros,  p-99 = 47456micros }
      |  write { p-50 = 13504micros, p-99 = 49676micros }
      |}
      |""".stripMargin

  /** Two SUT databases under the names given, so the rejections above differ from the accepted
    * case in exactly the field each of them is about.
    */
  private def poolerStatsWith(first: String, second: String): String =
    s"""pooler-stats {
       |  poolers = [
       |    { name = "$first",  admin { url = "jdbc:postgresql://auth-pgb:6432/pgbouncer", user = stats, password = "[redacted]" } },
       |    { name = "$second", admin { url = "jdbc:postgresql://edge-pgb:6432/pgbouncer", user = stats, password = "[redacted]" } },
       |  ]
       |}
       |""".stripMargin

  private def sutStatsWith(first: String, second: String): String =
    s"""sut-stats {
       |  databases = [
       |    { name = "$first",  database { url = "jdbc:postgresql://auth-db:5432/auth", user = stats, password = "[redacted]]" } },
       |    { name = "$second", database { url = "jdbc:postgresql://c-db:5432/central", user = stats, password = "[redacted]]" } },
       |  ]
       |}
       |""".stripMargin

  private val seedAuth =
    """  auth {
      |    url      = "jdbc:postgresql://auth-db:5432/auth"
      |    user     = "auth"
      |    password = "authpass"
      |  }""".stripMargin

  /** The same campaign against a deployment with two cells behind one issuer address. */
  private def withCells(source: String): String =
    val changed = source
      .replace(
        seedAuth,
        """  cells = [
          |    { id = "eu-1", auth { url = "jdbc:postgresql://auth-eu-1-db:5432/auth", user = "auth", password = "authpass" } },
          |    { id = "eu-2", auth { url = "jdbc:postgresql://auth-eu-2-db:5432/auth", user = "auth", password = "authpass" } },
          |  ]""".stripMargin,
      )
      .replace(
        "population {",
        """population {
          |  cells = [
          |    { id = "eu-1", share = 0.7 },
          |    { id = "eu-2", share = 0.3 },
          |  ]""".stripMargin,
      )
      .replace(
        """  auth-url    = "http://auth:8080"""",
        """  auth-url    = "http://auth:8080"
          |  issuer-url  = "https://id.example.test"""".stripMargin,
      )
    require(
      changed.contains("auth-eu-2-db") && changed.contains("issuer-url") && changed.contains("share = 0.3"),
      "the fixture no longer has what withCells replaces",
    )
    changed

  private def loadConfig(source: String) =
    TypesafeConfigProvider.fromHoconString(source).kebabCase.load(loadgenConfigDescriptor)

  private def decodeSutStats(block: String) =
    TypesafeConfigProvider
      .fromHoconString(hoconWithoutProvision + block)
      .kebabCase
      .load(loadgenConfigDescriptor)

  private def decodeCalibration(block: String) =
    TypesafeConfigProvider
      .fromHoconString(hocon.replaceFirst("role = driver", "role = calibrate") + block)
      .kebabCase
      .load(loadgenConfigDescriptor)

  /** Decodes `hocon` with its first campaign phase replaced, so the assertions above exercise the
    * real `deriveConfig[LoadgenConfig]` path rather than calling the validator directly.
    */
  private def decodePhase(phase: String) =
    TypesafeConfigProvider
      .fromHoconString(hocon.replaceFirst("\\{ name = warmup,  duration = 15m, scale = 0.1 \\}", phase))
      .kebabCase
      .load(loadgenConfigDescriptor)
