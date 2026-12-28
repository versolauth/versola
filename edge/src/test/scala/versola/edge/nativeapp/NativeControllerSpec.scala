package versola.edge.nativeapp

import zio.*
import zio.http.*
import zio.test.*

object NativeControllerSpec extends ZIOSpecDefault:

  private val ClientId = "mobile-app"
  private val Endpoints = List("start", "complete", "token", "revoke")

  /** A service whose four operations all fail with `failure`. */
  private def failingWith(failure: NativeError | Throwable): NativeService =
    val outcome: IO[NativeError | Throwable, Response] = ZIO.fail(failure)
    new NativeService:
      override def start(clientId: String, request: Request) = outcome
      override def complete(clientId: String, request: Request) = outcome
      override def refresh(clientId: String, request: Request) = outcome
      override def revoke(clientId: String, request: Request) = outcome

  /** A service that records which operation was reached, and answers 204. */
  private def recording(reached: Ref[List[String]]): NativeService =
    def note(name: String): IO[NativeError | Throwable, Response] =
      reached.update(_ :+ name).as(Response.status(Status.NoContent))
    new NativeService:
      override def start(clientId: String, request: Request) = note(s"start:$clientId")
      override def complete(clientId: String, request: Request) = note(s"complete:$clientId")
      override def refresh(clientId: String, request: Request) = note(s"refresh:$clientId")
      override def revoke(clientId: String, request: Request) = note(s"revoke:$clientId")

  private def post(endpoint: String) = Request.post(URL.decode(s"/native/$endpoint/$ClientId").toOption.get, Body.empty)

  private def dispatch(service: NativeService, request: Request): UIO[Response] =
    ZIO.scoped:
      NativeController.routes
        .handleError(_ => Response.status(Status.InternalServerError))
        .runZIO(request)
        .provideSomeEnvironment[Scope](_.add(service))

  private def run(service: NativeService, endpoint: String): UIO[Response] =
    dispatch(service, post(endpoint))

  private def call(failure: NativeError | Throwable, endpoint: String): UIO[Response] = run(failingWith(failure), endpoint)

  private def isJson(response: Response) = response.header(Header.ContentType).exists(_.mediaType == MediaType.application.json)

  private def noStore(response: Response) = response.header(Header.CacheControl).contains(Header.CacheControl.NoStore)

  def spec = suite("NativeController")(
    test("a client this edge does not front is a bare 404 that no intermediary keeps, on every endpoint") {
      for
        responses <- ZIO.foreach(Endpoints)(call(NativeError.UnknownClient, _))
        bodies <- ZIO.foreach(responses)(_.body.asString)
      yield assertTrue(
        responses.forall(_.status == Status.NotFound),
        responses.forall(noStore),
        bodies.forall(_.isEmpty),
      )
    },
    test("an invalid grant is a 400 with the RFC 6749 error object, and is not cached") {
      for
        response <- call(NativeError.InvalidGrant("blob has expired"), "complete")
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.BadRequest,
        body == """{"error":"invalid_grant","error_description":"blob has expired"}""",
        isJson(response),
        noStore(response),
      )
    },
    test("a refused proof is invalid_dpop_proof") {
      for
        response <- call(NativeError.InvalidDpopProof("missing"), "start")
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.BadRequest,
        body == """{"error":"invalid_dpop_proof","error_description":"missing"}""",
        isJson(response),
        noStore(response),
      )
    },
    test("an invalid request is a 400 invalid_request carrying its description") {
      for
        response <- call(NativeError.InvalidRequest("scope must not be repeated"), "token")
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.BadRequest,
        body == """{"error":"invalid_request","error_description":"scope must not be repeated"}""",
        isJson(response),
        noStore(response),
      )
    },
    test("an unsupported grant type is a 400 saying only refresh_token is served") {
      for
        response <- call(NativeError.UnsupportedGrantType, "token")
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.BadRequest,
        body == """{"error":"unsupported_grant_type","error_description":"only refresh_token is served here"}""",
        isJson(response),
        noStore(response),
      )
    },
    test("over the limit is a bare 429 with the wait in whole seconds and the RateLimit fields") {
      for
        response <- call(
          NativeError.RateLimited(
            retryAfterSeconds = 7,
            headers = List("RateLimit-Policy" -> "\"native-start\";q=60;w=60", "RateLimit" -> "\"native-start\";r=0;t=7"),
          ),
          "start",
        )
        body <- response.body.asString
      yield assertTrue(
        response.status == Status.TooManyRequests,
        response.rawHeader("Retry-After").contains("7"),
        response.rawHeader("RateLimit-Policy").contains("\"native-start\";q=60;w=60"),
        response.rawHeader("RateLimit").contains("\"native-start\";r=0;t=7"),
        body.isEmpty,
        noStore(response),
      )
    },
    test("a refusal with no RateLimit fields is a 429 with the wait alone") {
      for response <- call(NativeError.RateLimited(retryAfterSeconds = 3, headers = Nil), "start")
      yield assertTrue(
        response.status == Status.TooManyRequests,
        response.rawHeader("Retry-After").contains("3"),
        response.rawHeader("RateLimit").isEmpty,
        response.rawHeader("RateLimit-Policy").isEmpty,
        noStore(response),
      )
    },
    test("a required nonce is a bare 401 carrying the nonce to retry over") {
      for response <- call(NativeError.NonceRequired("n-1"), "start")
      yield assertTrue(
        response.status == Status.Unauthorized,
        response.rawHeader("DPoP-Nonce").contains("n-1"),
        response.rawHeader("WWW-Authenticate").contains("""DPoP error="use_dpop_nonce""""),
        noStore(response),
      )
    },
    test("a failure that is not a NativeError reaches the generic handler as a 500") {
      for response <- call(RuntimeException("auth is unreachable"), "token")
      yield assertTrue(response.status == Status.InternalServerError)
    },
    test("each route reaches its own operation with the client id from the path") {
      for
        reached <- Ref.make(List.empty[String])
        responses <- ZIO.foreach(Endpoints)(run(recording(reached), _))
        order <- reached.get
      yield assertTrue(
        responses.forall(_.status == Status.NoContent),
        order == List(s"start:$ClientId", s"complete:$ClientId", s"refresh:$ClientId", s"revoke:$ClientId"),
      )
    },
    test("only POST is routed") {
      for
        reached <- Ref.make(List.empty[String])
        response <- dispatch(recording(reached), Request.get(URL.decode(s"/native/start/$ClientId").toOption.get))
        order <- reached.get
      yield assertTrue(response.status == Status.NotFound, order.isEmpty)
    },
  )
