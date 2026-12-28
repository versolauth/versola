package versola.loadgen.contract

import versola.central.configuration.*
import versola.central.configuration.challenges.UpsertChallengeSettingsRequest
import versola.central.configuration.clients.*
import versola.loadgen.protocol.HttpAdminClient
import versola.loadgen.provision.{CampaignBlueprint, FakeCentral, FlowResources, ProvisionFixtures, Provisioner}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.schema.Schema
import zio.test.*

/** `FakeCentral` refuses a body that leaves out a member central requires, and one that names a
  * member a client request does not declare, from two member tables written out by hand. This
  * holds those tables to central's own request decoders, so a DTO that gains a member cannot leave
  * `provision` specs passing against a contract that no longer exists.
  *
  * The bodies are the ones loadgen's real admin client sends to the fake, so each of them is also a
  * body the fake accepts: a differential check that central's decoder accepts them too. A member is
  * mandatory for central when taking it out of such a body makes the real decoder answer
  * `.<member>(missing)` -- the same words `FakeCentral` answers with -- so the mandatory set is read
  * off the decoder rather than re-derived from the case class. The declared members of a client
  * request come from its schema.
  */
object FakeCentralContractSpec extends ZIOSpecDefault:

  /** One write the fake validates, with central's decoder for it. */
  private final case class Endpoint[A](
      label: String,
      method: Method,
      path: String,
      decoder: JsonDecoder[A],
      schema: Schema[A],
      sentByLoadgen: Boolean,
  )

  private def endpoint[A](label: String, method: Method, path: String, sentByLoadgen: Boolean = true)(using
      decoder: JsonDecoder[A],
      schema: Schema[A],
  ): Endpoint[?] = Endpoint(label, method, path, decoder, schema, sentByLoadgen)

  private val endpoints: List[Endpoint[?]] = List(
    endpoint[CreateWebClientRequest]("web create", Method.POST, "/configuration/clients/web"),
    endpoint[CreateNativeClientRequest]("native create", Method.POST, "/configuration/clients/native"),
    // Loadgen registers web and native clients only, so no body for these is ever recorded.
    endpoint[CreateServiceClientRequest]("service create", Method.POST, "/configuration/clients/service", false),
    endpoint[UpdateWebClientRequest]("web update", Method.PUT, "/configuration/clients/web"),
    endpoint[UpdateNativeClientRequest]("native update", Method.PUT, "/configuration/clients/native"),
    endpoint[UpdateServiceClientRequest]("service update", Method.PUT, "/configuration/clients/service", false),
    endpoint[CreateResourceRequest]("resource create", Method.POST, "/configuration/resources"),
    endpoint[UpdateResourceRequest]("resource update", Method.PUT, "/configuration/resources"),
    endpoint[CreatePermissionRequest]("permission create", Method.POST, "/configuration/permissions"),
    endpoint[UpdatePermissionRequest]("permission update", Method.PUT, "/configuration/permissions"),
    endpoint[CreateRoleRequest]("role create", Method.POST, "/configuration/roles"),
    endpoint[UpdateRoleRequest]("role update", Method.PUT, "/configuration/roles"),
    endpoint[UpsertChallengeSettingsRequest](
      "challenge settings",
      Method.PUT,
      "/configuration/challenges/challenge-settings",
    ),
  )

  private val clientPaths = FakeCentral.clientKinds.keySet

  /** Every call the campaign's provisioning makes, twice over (create, then update) and for both
    * security profiles, as recorded by the fake that answered them.
    */
  private val recorded: ZIO[Any, Throwable, List[FakeCentral.Call]] =
    val standard = ProvisionFixtures.provision
    val fapi2 = standard.copy(tenantId = "loadgen-fapi2", fapi2 = true)
    for
      // The flows loadgen really ships: the fixture's placeholders are not shaped like an auth flow.
      flows <- FlowResources.load
      calls <- ZIO
        .foreach(List(standard, fapi2)): provision =>
          for
            fake <- FakeCentral.make()
            _ <- TestClient.addRoutes(fake.handler.toRoutes)
            client <- ZIO.service[Client]
            admin <- HttpAdminClient.make(client, ProvisionFixtures.targets, provision)
            blueprint = CampaignBlueprint(ProvisionFixtures.targets, provision, flows)
            _ <- Provisioner.run(admin, blueprint)
            _ <- Provisioner.run(admin, blueprint)
            state <- fake.snapshot
          yield state.calls.toList
        .provide(TestClient.layer)
    yield calls.flatten

  /** The dotted path of every member of `body`, nested objects included. */
  private def memberPaths(body: Json.Obj, prefix: String = ""): List[String] =
    body.fields.toList.flatMap: (name, value) =>
      val path = prefix + name
      path :: (value match
        case nested: Json.Obj => memberPaths(nested, path + ".")
        case _ => Nil)

  private def without(body: Json.Obj, path: List[String]): Json.Obj =
    path match
      case name :: Nil => Json.Obj(body.fields.filterNot(_._1 == name))
      case name :: rest =>
        Json.Obj(body.fields.map:
          case (`name`, nested: Json.Obj) => name -> without(nested, rest)
          case other => other)
      case Nil => body

  private def parsed(call: FakeCentral.Call): Json.Obj = FakeCentral.parse(call.body)

  private def bodiesOf(calls: List[FakeCentral.Call], endpoint: Endpoint[?]): List[Json.Obj] =
    calls.filter(c => c.method == endpoint.method && c.path == endpoint.path).map(parsed)

  /** The members a request declares, read through the wrappers a `@jsonNoExtraFields` annotation
    * puts around its record schema.
    */
  private def declaredMembers(schema: Schema[?]): Set[String] =
    schema match
      case record: Schema.Record[?] => record.fields.map(_.name.toString).toSet
      case transform: Schema.Transform[?, ?, ?] => declaredMembers(transform.schema)
      case lazySchema: Schema.Lazy[?] => declaredMembers(lazySchema.schema)
      case other => Set(s"not a record: $other")

  /** The members central's decoder always requires: those whose removal it reports as missing, over
    * every body sent, and whose enclosing members are required too. What an optional member such as
    * `authFlow` demands of its own members applies only when it is sent, which is not a property of
    * the request, so the fake's tables leave it out.
    */
  private def mandatoryFor(endpoint: Endpoint[?], bodies: List[Json.Obj]): Set[String] =
    val reported = reportedMissing(endpoint, bodies)
    reported.filter: path =>
      path.split('.').inits.toList.drop(1).filter(_.nonEmpty).forall(parent => reported.contains(parent.mkString(".")))

  private def reportedMissing(endpoint: Endpoint[?], bodies: List[Json.Obj]): Set[String] =
    bodies.flatMap: body =>
      memberPaths(body).filter: path =>
        endpoint.decoder
          .decodeJson(without(body, path.split('.').toList).toJson)
          .left
          .exists(_.contains(s".$path(missing)"))
    .toSet

  def spec = suite("FakeCentral against central's decoders")(
    suite("the bodies the fake accepts")(
      endpoints.filter(_.sentByLoadgen).map: endpoint =>
        test(s"${endpoint.label}: every recorded body decodes with central's own decoder") {
          recorded.map: calls =>
            val bodies = bodiesOf(calls, endpoint)
            val failures = bodies.flatMap(body => endpoint.decoder.decodeJson(body.toJson).left.toOption)
            assertTrue(bodies.nonEmpty, failures == Nil)
        },
    ),
    suite("mandatory members")(
      endpoints
        .filter(endpoint => endpoint.sentByLoadgen && FakeCentral.requiredMembers.contains((endpoint.method, endpoint.path)))
        .map: endpoint =>
          test(s"${endpoint.label}: the fake's required members are the ones central's decoder reports missing") {
            recorded.map: calls =>
              val table = FakeCentral.requiredMembers((endpoint.method, endpoint.path))
              assertTrue(mandatoryFor(endpoint, bodiesOf(calls, endpoint)) == table)
          },
    ),
    suite("declared members")(
      endpoints
        .filter(endpoint => FakeCentral.allowedMembers.contains((endpoint.method, endpoint.path)))
        .map: endpoint =>
          test(s"${endpoint.label}: the fake's allowed members are the ones the request declares") {
            assertTrue(FakeCentral.allowedMembers((endpoint.method, endpoint.path)) == declaredMembers(endpoint.schema))
          },
    ),
    // No body is ever sent for these, so the decoder cannot be asked what it requires; what can be
    // held is that the fake does not demand a member the request does not have.
    suite("requests loadgen never sends")(
      endpoints.filterNot(_.sentByLoadgen).map: endpoint =>
        test(s"${endpoint.label}: every member the fake requires is one the request declares") {
          val required = FakeCentral.requiredMembers((endpoint.method, endpoint.path))
          assertTrue(required.map(_.takeWhile(_ != '.')).diff(declaredMembers(endpoint.schema)) == Set.empty[String])
        },
    ),
  ) @@ TestAspect.silentLogging
