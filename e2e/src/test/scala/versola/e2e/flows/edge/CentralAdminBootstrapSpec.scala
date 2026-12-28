package versola.e2e.flows.edge

import versola.e2e.support.*
import zio.*
import zio.http.{Client, Header, Status}
import zio.json.ast.Json
import zio.test.*

/** The client bootstrap seeds for central's own admin console, as FAPI 2.0 (#353) requires it: `tls_client_auth`
  * by the certificate edge presents, pushed authorization required, and no secret anywhere.
  *
  * Bootstrap writes that client again on every start, and central lists clients from a cache, so the first test
  * waits for the listing to show the method before it reads the rest. The second shows the registration works,
  * not merely that it was stored: edge's login for the client pushes its request over a handshake whose certificate
  * the terminator forwards, and auth accepts it only if the certificate's subject is the one registered.
  */
object CentralAdminBootstrapSpec extends ZIOSpec[CentralApi & EdgeApi]:

  private val AdminClientId = "central-admin"
  private val ListingDeadline = 10.seconds
  private val ListingPollInterval = 200.millis

  override val bootstrap: ZLayer[Any, Any, CentralApi & EdgeApi] =
    (E2EConfig.live ++ Client.default) >>> (CentralApi.live ++ EdgeApi.live)

  private def adminClient(central: CentralApi): Task[Option[Json.Obj]] =
    central.get("/configuration/clients", "tenantId" -> Fixtures.defaultTenant)
      .flatMap(_.items("clients"))
      .map(_.find(_.str("id").contains(AdminClientId)))

  def spec = suite("central-admin bootstrap")(
    test("registers central-admin with tls_client_auth by subject, pushed authorization required and no secret") {
      for
        central <- ZIO.service[CentralApi]
        listed <- adminClient(central)
          .repeat(
            Schedule.spaced(ListingPollInterval) *> Schedule.recurUntil[Option[Json.Obj]](_.exists(_.str("authMethod").contains("tls_client_auth"))),
          )
          .timeout(ListingDeadline)
          .someOrFail(RuntimeException(s"The listing never showed '$AdminClientId' as tls_client_auth"))
      yield assertTrue(
        listed.flatMap(_.str("authMethod")).contains("tls_client_auth"),
        listed.flatMap(_.bool("requirePushedAuthorizationRequests")).contains(true),
        listed.flatMap(_.bool("secretRotation")).contains(false),
        listed.flatMap(_.obj("mtlsAuth")).flatMap(_.str("subjectType")).contains("subject_dn"),
      )
    },
    test("lets edge push central-admin's authorization request, authenticated by its certificate") {
      for
        edge <- ZIO.service[EdgeApi]
        started <- edge.login(AdminClientId)
        redirect = started.header(Header.Location).map(_.url)
        queryOf = (name: String) => redirect.flatMap(_.queryParams.getAll(name).headOption)
      yield assertTrue(
        started.status == Status.SeeOther,
        queryOf("request_uri").exists(_.startsWith("urn:")),
        queryOf("client_id").contains(AdminClientId),
      )
    },
  ) @@ TestAspect.withLiveClock
