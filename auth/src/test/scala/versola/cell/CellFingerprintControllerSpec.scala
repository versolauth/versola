package versola.cell

import versola.auth.TestEnvConfig
import versola.util.http.{NoopTracing, Observability}
import versola.util.{CoreConfig, JWT, RsaKeyPair}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

/** `GET /cell/fingerprints` (versolauth/versola#547): served to central's token for this cell and to nobody else, and only by a cell. */
object CellFingerprintControllerSpec extends ZIOSpecDefault:

  private val cell: CoreConfig = TestEnvConfig.cellCoreConfig
  private val cellId = TestEnvConfig.cellId.toString
  private val request = Request.get(URL.decode("/cell/fingerprints").toOption.get)

  /** A token as central makes it: `iss` central, the audience the cell the call is for. */
  private def token(key: RsaKeyPair, issuer: String, audience: List[String]): Task[String] =
    JWT.serialize(
      claims = JWT.Claims(issuer, issuer, audience, Json.Obj()),
      ttl = 10.minutes,
      signature = TestEnvConfig.signedBy(key),
    )

  private def call(config: CoreConfig, bearer: Option[Task[String]]): ZIO[Client & TestClient & Scope, Throwable, Response] =
    for
      client <- ZIO.service[Client]
      tracing <- NoopTracing.layer.build
      value <- ZIO.foreach(bearer)(identity)
      _ <- TestClient.addRoutes(
        Observability.handleErrors(CellFingerprintController.routes.provideEnvironment(ZEnvironment(config) ++ tracing)),
      )
      response <- client.batched(value.fold(request)(token => request.addHeader(Header.Authorization.Bearer(token))))
    yield response

  def spec = suite("CellFingerprintController")(
    test("answers a cell with the fingerprints of its own configuration, to central's token for that cell") {
      for
        response <- call(cell, Some(token(TestEnvConfig.centralKeyPair, "central", List(cellId))))
        body <- response.body.asString
        parsed = body.fromJson[CellFingerprintController.Fingerprints]
      yield assertTrue(
        response.status == Status.Ok,
        parsed == Right(CellFingerprintController.Fingerprints(CellFingerprints.of(cell))),
        parsed.exists(_.fingerprints.keySet == CellFingerprints.Names.toSet),
      )
    },
    test("is refused without a token, with a token signed by anybody else, for another cell, or of another issuer; nothing is answered") {
      for
        none <- call(cell, None)
        impostor <- call(cell, Some(token(TestEnvConfig.impostorKeyPair, "central", List(cellId))))
        otherCell <- call(cell, Some(token(TestEnvConfig.centralKeyPair, "central", List("kz-2"))))
        notACellToken <- call(cell, Some(token(TestEnvConfig.centralKeyPair, "central", List("auth"))))
        otherIssuer <- call(cell, Some(token(TestEnvConfig.centralKeyPair, "someone", List(cellId))))
        bodies <- ZIO.foreach(List(none, impostor, otherCell, notACellToken, otherIssuer))(_.body.asString)
      yield assertTrue(
        List(none, impostor, otherCell, notACellToken, otherIssuer).forall(_.status == Status.Unauthorized),
        bodies.forall(!_.contains("fingerprints")),
      )
    },
    test("is 400 not_a_cell from an auth that is no cell, as the other cell-only routes answer") {
      for
        response <- call(TestEnvConfig.coreConfig, Some(token(TestEnvConfig.centralKeyPair, "central", List("auth"))))
        body <- response.body.asString
      yield assertTrue(response.status == Status.BadRequest, body == """{"error":"not_a_cell"}""")
    },
  ).provideSome[Scope](TestClient.layer) @@ TestAspect.silentLogging
