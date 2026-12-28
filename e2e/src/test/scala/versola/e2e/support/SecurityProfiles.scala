package versola.e2e.support

import zio.*
import zio.http.Status
import zio.json.ast.Json

import java.util.concurrent.atomic.AtomicBoolean

/** Tenants on a chosen security profile (#353), and the suite tenant every spec registers its clients in.
  *
  * A tenant's profile is chosen when the tenant is created and never changed, and every tenant -- `default`
  * included -- is created on FAPI 2.0 unless the request says otherwise. FAPI 2.0 admits no `client_secret`
  * client, no public one, no bearer token and no plain `/authorize`. Almost every spec in this suite
  * registers exactly such clients, because what it tests is something else. They therefore register them in
  * [[Fixtures.suiteTenant]], which [[ensureSuiteTenant]] creates on `standard` before any spec runs, and
  * leave `default` as the deployment made it. The specs that are about the profile create a tenant of their
  * own with [[withTenant]], on whichever profile they are about.
  */
object SecurityProfiles:

  private val ChallengeSettings = "/configuration/challenges/challenge-settings"
  private val Tenants = "/configuration/tenants"

  /** Central answers from caches a Postgres notification refreshes; this is how long a read may trail a write. */
  private val CacheDeadline = 10.seconds
  private val CachePollInterval = 100.millis

  private val StandardProfile = "standard"
  private val DefaultRole = "user"

  private val suiteTenantReady = AtomicBoolean(false)

  private val suiteTenantGate = Unsafe.unsafe(unsafe ?=> Semaphore.unsafe.make(1))

  /** Creates the suite's tenant on `standard`, with what its specs register clients against.
    *
    * Every spec's layer calls this, and so does every run against a database the last one left behind, so
    * it is idempotent: posting the tenant again is accepted for the same profile (and refused for any
    * other). After the first success in a JVM it does nothing.
    *
    * A spec's layers are built concurrently, and two of them -- `OAuthClient.live` and `CentralApi.live` --
    * call this, so the calls are taken one at a time: two both creating the tenant would both try to add
    * its built-in role, and the second would be refused as a duplicate. */
  def ensureSuiteTenant(api: CentralApi): Task[Unit] =
    suiteTenantGate.withPermit:
      ZIO.unless(suiteTenantReady.get)(createSuiteTenant(api) *> ZIO.succeed(suiteTenantReady.set(true))).unit

  private def createSuiteTenant(api: CentralApi): Task[Unit] =
    for
      // Served by the same group of edges as `default`: the edge specs sync the clients and presets they
      // register here, and an edge only receives those of the tenants its group serves.
      tenants <- api.get(Tenants).flatMap(_.items("tenants"))
      edgeGroupId = tenants.find(_.str("id").contains(Fixtures.defaultTenant)).flatMap(_.str("edgeGroupId"))
      created <- api.post(
        Tenants,
        Fixtures.tenant(
          id = Fixtures.suiteTenant,
          description = "e2e suite tenant",
          edgeGroupId = edgeGroupId,
          securityProfile = Some(StandardProfile),
        ),
      )
      _ <- requireSuccess(s"create the suite tenant '${Fixtures.suiteTenant}' on the $StandardProfile profile", created)
      _ <- awaitProfile(api, Fixtures.suiteTenant, StandardProfile)
      // What a new tenant is born without: the header its proxy forwards a client certificate in (the
      // specs register `tls_client_auth` clients, which central refuses otherwise, RFC 8705 §6.5), open
      // email registration, and the role a registration grants -- which is created with the tenant.
      settings <- settingsOf(api, Fixtures.suiteTenant)
      written <- api.put(
        ChallengeSettings,
        withMembers(
          settings,
          "mtlsCertificateHeader" -> Json.Str(OAuthClient.mtlsCertificateHeader),
          "mtlsCertificateEncoding" -> Json.Str("urlEncodedPem"),
          "emailRegistration" -> OAuthClient.openEmailRegistrationJson,
          "defaultRoles" -> Json.Arr(Json.Str(DefaultRole)),
        ),
      )
      _ <- ZIO.fail(
        RuntimeException(s"Could not set the suite tenant's certificate header and registration policy: ${written.status} ${written.body}"),
      ).unless(written.status == Status.NoContent)
    yield ()

  /** Runs `use` against a tenant of its own, created on `profile`, and deletes it afterwards.
    *
    * The profile is the one thing about it that cannot be edited later, which is why it is a parameter of
    * the tenant rather than something to switch. A tenant on `fapi2` has to be given conformant clients
    * (`private_key_jwt`, DPoP-bound tokens, PAR, an `https` redirect URI); `standard` admits the plain ones. */
  def withTenant[A](api: CentralApi, profile: String)(use: String => Task[A]): Task[A] =
    for
      tenantId <- CentralApi.id(s"e2e-$profile")
      created <- api.post(Tenants, Fixtures.tenant(id = tenantId, securityProfile = Some(profile)))
      _ <- requireSuccess(s"create tenant '$tenantId'", created)
      // Wait until the cache shows the new tenant's settings, so the profile asserted on is the one it started on.
      _ <- awaitProfile(api, tenantId, profile)
      result <- use(tenantId).ensuring(api.delete(Tenants, "tenantId" -> tenantId).ignore)
    yield result

  /** A spec that asserts what only FAPI 2.0 refuses -- a stricter `aud`, a required `jti` or `nbf`, a
    * private-use redirect scheme -- registers its client in a tenant created here. */
  def withFapi2Tenant[A](api: CentralApi)(use: String => Task[A]): Task[A] =
    withTenant(api, "fapi2")(use)

  /** The `securityProfile` of the tenant's challenge settings, or `None` while central has none to show. */
  def profileOf(api: CentralApi, tenantId: String): Task[Option[String]] =
    api.get(ChallengeSettings, "tenantId" -> tenantId).flatMap: result =>
      if result.status.isSuccess then result.obj.map(_.obj("settings").flatMap(_.str("securityProfile")))
      else ZIO.none

  /** Waits for central to report `profile` for the tenant: what a tenant created a moment ago has to wait
    * for before a read of its settings can be trusted. Polls on the real clock (a test clock never advances). */
  def awaitProfile(api: CentralApi, tenantId: String, profile: String): Task[Unit] =
    poll(profileOf(api, tenantId))(_.contains(profile))
      .someOrFail(RuntimeException(s"Central does not report '$profile' for tenant '$tenantId'"))
      .unit

  /** Tries to write `profile` over the tenant's stored settings, answering what central answers: a `400` for any
    * profile but the one the tenant was created with. Restating the stored one is answered `204` without a write. */
  def set(api: CentralApi, tenantId: String, profile: String): Task[ApiResult] =
    for
      settings <- settingsOf(api, tenantId)
      result <-
        if settings.str("securityProfile").contains(profile) then
          ZIO.succeed(ApiResult(zio.http.Response.status(Status.NoContent), ""))
        else api.put(ChallengeSettings, withMembers(settings, "securityProfile" -> Json.Str(profile)))
    yield result

  /** The tenant's challenge settings, once central has any. */
  private def settingsOf(api: CentralApi, tenantId: String): Task[Json.Obj] =
    poll(api.get(ChallengeSettings, "tenantId" -> tenantId).flatMap(readSettings))(_.isDefined)
      .flatMap(found => ZIO.fromOption(found.flatten))
      .orElseFail(RuntimeException(s"Tenant '$tenantId' has no challenge settings"))

  private def readSettings(result: ApiResult): Task[Option[Json.Obj]] =
    if result.status.isSuccess then result.obj.map(_.obj("settings")) else ZIO.none

  private def withMembers(settings: Json.Obj, replaced: (String, Json)*): Json.Obj =
    val names = replaced.map(_._1).toSet
    Json.Obj(settings.fields.filterNot((name, _) => names.contains(name)) ++ replaced)

  private def poll[A](read: Task[A])(done: A => Boolean): Task[Option[A]] =
    read
      .repeat(Schedule.spaced(CachePollInterval) *> Schedule.recurUntil(done))
      .timeout(CacheDeadline)
      .withClock(Clock.ClockLive)

  private def requireSuccess(what: String, result: ApiResult): Task[Unit] =
    ZIO.fail(RuntimeException(s"Could not $what: ${result.status} ${result.body}")).unless(result.status.isSuccess).unit
