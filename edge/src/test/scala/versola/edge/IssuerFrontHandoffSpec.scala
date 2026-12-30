package versola.edge

import io.opentelemetry.api
import versola.edge.model.EdgeId
import versola.util.Secret
import versola.util.http.{HandoffForward, Observability}
import zio.*
import zio.http.*
import zio.json.*
import zio.logging.logContext
import zio.metrics.{Metric, MetricLabel}
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

import java.io.IOException
import java.net.ConnectException
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

/** A sign-in that belongs to another cell, carried there by edge (the second hop, [[HandoffRelay]]): the target comes from the pinned topology only,
  * is another cell than the one that answered and is usable; one hop; one repeat, and only of a connection that was not made; the directive never
  * reaches the browser; and what a client wrote in the control header is not passed on. */
object IssuerFrontHandoffSpec extends ZIOSpecDefault:

  private def url(value: String) = URL.decode(value).toOption.get

  /** The port of a cell's service address here: a handoff goes there, a forwarded request to the port that serves clients. */
  private val ServicePort = 9007

  private def cell(id: String, state: EdgeCellState = EdgeCellState.Open, weight: Int = 100) =
    EdgeCell(id, "almaty", "kz", url(s"http://auth.internal:9003/$id"), url(s"http://auth.internal:$ServicePort/$id"), None, None, state, weight)

  private val both = CellTopology(Vector(cell("kz-1"), cell("kz-2")), region = None, retired = Map.empty, unusable = Set.empty)

  private val keyPair =
    val gen = KeyPairGenerator.getInstance("RSA").nn
    gen.initialize(2048)
    gen.generateKeyPair().nn

  private val config = EdgeConfig(
    id = EdgeId("edge-1"),
    keyId = "kid-1",
    privateKey = keyPair.getPrivate.nn,
    security = EdgeConfig.Security(
      tokenEncryption = EdgeConfig.Security.TokenEncryption(Secret.Bytes32(Array.fill(32)(3.toByte))),
      edgeSessions = EdgeConfig.Security.EdgeSessions(Secret.Bytes32(Array.fill(32)(5.toByte)), 1.hour),
    ),
    central = EdgeConfig.CentralConfig(url = url("https://central.example")),
    versolaUrl = url("https://idp.example"),
    versolaInternalUrl = Some(url("http://auth.internal:9003/configured")),
    versolaInternalTrustedCertificates = Set.empty,
    edgeUrl = url("https://edge.example"),
    configurationCacheRefreshInterval = 5.minutes,
    mode = EdgeMode.FirstParty,
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](Tracing.live(logAnnotated = false), OpenTelemetry.contextZIO, ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")))

  private def table(value: CellTopology): CellTable = new CellTable:
    override def current = ZIO.succeed(value)
    override def refreshNow = ZIO.unit
    private val health = TestCellHealth.book()
    override def aside = health.aside
    override def didNotServe(cell: String) = health.didNotServe(cell)
    override def placementMoved(from: String) = health.placementMoved(from)

  /** What reaches the intake of a cell: the requests newest last, and how many times it was tried, whether or not a connection was made. */
  private final class Seen(val requests: Ref[List[Request]], val intakeTries: AtomicInteger)

  /** A front in which `answer` is what each request that reaches a cell is answered, and `connect` is asked, for each try at the intake of a cell,
    * whether it fails (with the failure) before anything is sent. */
  private def front(cells: CellTopology, connect: (String, Int) => Option[Throwable] = (_, _) => None)(answer: Request => Response) =
    for
      requests <- Ref.make(List.empty[Request])
      tries <- ZIO.succeed(AtomicInteger(0))
      _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](request => requests.update(request :: _).as(answer(request))).toRoutes)
      client <- ZIO.service[Client]
      tracing <- tracingLayer.build
      guarded = client.transform(
        client.bodyEncoder,
        client.bodyDecoder,
        new ZClient.Driver[Any, Scope, Throwable]:
          def request(
              version: Version,
              method: Method,
              url: URL,
              headers: Headers,
              body: Body,
              sslConfig: Option[ClientSSLConfig],
              proxy: Option[Proxy],
          )(using trace: Trace): ZIO[Scope, Throwable, Response] =
            val target = url.path.segments.headOption.getOrElse("")
            val intake = url.path.encode.endsWith(HandoffForward.Intake)
            val nth = if intake then tries.incrementAndGet() else 0
            // A handoff goes to the cell's service address and nothing else does: a call at the wrong one is no call at all here.
            val misplaced = url.port.contains(ServicePort) != intake
            if misplaced then ZIO.fail(IllegalStateException(s"${if intake then "a handoff" else "a forwarded request"} was sent to $url"))
            else
              connect(target, nth).filter(_ => intake).fold(client.driver.request(version, method, url, headers, body, sslConfig, proxy))(ZIO.fail(_))

          def socket[Env1 <: Any](version: Version, url: URL, headers: Headers, app: WebSocketApp[Env1])(using
              trace: Trace,
              ev: Scope =:= Scope,
          ): ZIO[Env1 & Scope, Throwable, Response] =
            client.driver.socket(version, url, headers, app),
      )
      upstream <- (ZLayer.succeed[Client](guarded) ++ ZLayer.succeed(config) >>> IssuerFront.upstreamWith(_ => ClientSSLConfig.Default)).build
      environment = ZEnvironment[CellTable](table(cells)) ++ upstream ++ ZEnvironment[EdgeConfig](config) ++ tracing
      call = (request: Request) => IssuerFront.routes.sandbox.runZIO(request).provideEnvironment(environment ++ ZEnvironment(Scope.global))
    yield (Seen(requests, tries), call)

  private def sent(seen: Seen) = seen.requests.get.map(_.reverse)

  private def cellOf(request: Request) = request.url.path.segments.headOption.getOrElse("")

  private def directive(
      cell: String,
      replay: Boolean = false,
      fallback: Option[String] = None,
      seal: String = "a.b.c",
  ) = Response.json(
    HandoffForward.Directive(error = HandoffForward.DirectiveError, cell = cell, seal = seal, replay = replay, fallback = fallback).toJson,
  ).status(Status.MisdirectedRequest)

  private val conversation = "__Host-SSO_CONVERSATION=v1.kz-1.abc.def"

  private val started = Response.status(Status.SeeOther).addHeader(Header.Location(url("/challenge")))
    .addHeader(Header.Custom("Set-Cookie", "__Host-SSO_CONVERSATION=v1.kz-2.x.y; Path=/; Secure; HttpOnly"))

  /** kz-1 asked the hand-over and kz-2 took it, as the cells do. */
  private def cells(first: Response)(request: Request): Response =
    if request.url.path.encode.endsWith(HandoffForward.Intake) then started else first

  private def step(path: String, fields: (String, String)*) =
    Request.post(url(s"https://idp.example/$path"), Body.fromURLEncodedForm(Form(fields.map(FormField.simpleField(_, _))*)))
      .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))
      .addHeader(Header.Custom("Cookie", conversation))

  private def envelopeOf(request: Request) = request.body.asString.map(_.fromJson[HandoffForward.Envelope].toOption.get)

  private def handoffs(outcome: String) = Metric.counter("edge_issuer_handoff_total").tagged(Set(MetricLabel("outcome", outcome)))

  /** Runs `call` with the clock moved past the wait before a repeat, so that a test does not sleep. */
  private def withClock[A](effect: UIO[A]): UIO[A] =
    effect.fork.flatMap(fiber => TestClock.adjust(1.second) *> fiber.join)

  def spec = suite("a sign-in handed to another cell by edge")(
    suite("which requests ask for it")(
      test("the pages that start or continue a sign-in carry the header, whatever the method, and a logout does not") {
        assertTrue(
          IssuerFront.handoffMarked(List("authorize")),
          IssuerFront.handoffMarked(List("challenge")),
          IssuerFront.handoffMarked(List("challenge", "otp")),
          IssuerFront.handoffMarked(List("challenge", "passkey", "options")),
          !IssuerFront.handoffMarked(List("logout")),
          !IssuerFront.handoffMarked(List("token")),
          !IssuerFront.handoffMarked(Nil),
        )
      },
      test("the header is edge's own, one value, on a step and on /authorize; a client's is not passed on, on those or on a logout") {
        for
          (seen, call) <- front(both)(request => Response.text(cellOf(request)))
          forged = Header.Custom(HandoffForward.Header, "1")
          _ <- call(step("challenge/otp", "code" -> "1"))
          _ <- call(Request.get(url("https://idp.example/authorize?client_id=web")).addHeader(Header.Custom("Cookie", conversation)))
          _ <- call(step("challenge/otp", "code" -> "1").addHeader(forged))
          _ <- call(Request.get(url("https://idp.example/logout")).addHeader(Header.Custom(
            "Cookie",
            "__Host-SSO_SESSION=v1.kz-1.abc.def",
          )).addHeader(forged))
          all <- sent(seen)
          counted = all.map(_.headers.toList.count(_.headerName.equalsIgnoreCase(HandoffForward.Header)))
        yield assertTrue(counted == List(1, 1, 1, 0))
      },
    ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging @@ TestAspect.sequential,
    suite("the second hop")(
      test("the directive is carried to the cell it names, and the answer of that cell is the browser's, its cookie included; the 421 is not") {
        for
          (seen, call) <- front(both)(cells(directive("kz-2")))
          before <- handoffs("relayed").value
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          after <- handoffs("relayed").value
          requests <- sent(seen)
          envelope <- envelopeOf(requests(1))
        yield assertTrue(
          answer.status == Status.SeeOther,
          answer.headers.get("Set-Cookie").exists(_.contains("v1.kz-2.x.y")),
          answer.header(Header.Location).exists(_.url.encode == "/challenge"),
          requests.map(cellOf) == List("kz-1", "kz-2"),
          requests(1).method == Method.POST,
          requests(1).url.path.encode == "/kz-2/cell/handoff",
          envelope == HandoffForward.Envelope(seal = "a.b.c", body = None),
          after.count - before.count == 1.0,
        )
      },
      test(
        "what is sent is an allow-list: the browser's cookies, its language and agent, and not the control header, the authorization or a forwarding field",
      ) {
        for
          (seen, call) <- front(both)(cells(directive("kz-2")))
          _ <- call(
            step("challenge/email", "email" -> "a@b.c")
              .addHeader(Header.Custom("User-Agent", "Browser/1"))
              .addHeader(Header.Custom("Accept-Language", "ru"))
              .addHeader(Header.Custom("Accept", "text/html"))
              .addHeader(Header.Custom("Authorization", "Bearer secret"))
              .addHeader(Header.Custom("X-Forwarded-For", "198.51.100.9"))
              .addHeader(Header.Custom("X-Custom", "x"))
              .addHeader(Header.Custom(HandoffForward.Header, "1")),
          )
          requests <- sent(seen)
          hop = requests(1)
          names = hop.headers.toList.map(_.headerName.toLowerCase).toSet
        yield assertTrue(
          hop.headers.get("Cookie").exists(_.contains("v1.kz-1.abc.def")),
          hop.headers.get("User-Agent").contains("Browser/1"),
          hop.headers.get("Accept-Language").contains("ru"),
          hop.headers.get("Accept").contains("text/html"),
          hop.headers.get("Content-Type").exists(_.startsWith("application/json")),
          !names.contains("authorization"),
          !names.contains("x-custom"),
          !names.contains(HandoffForward.Header.toLowerCase),
          !hop.headers.get("X-Forwarded-For").contains("198.51.100.9"),
        )
      },
      test("a directive that asks to replay sends the body of the request with its type; one that does not, sends none") {
        for
          (seen, call) <- front(both)(cells(directive("kz-2", replay = true)))
          _ <- call(step("challenge/login-password", "login" -> "u", "password" -> "p"))
          requests <- sent(seen)
          envelope <- envelopeOf(requests(1))
          original <- requests(0).body.asString
          replayed = envelope.body.map(encoded => String(Base64.getUrlDecoder.decode(encoded), "UTF-8"))
        yield assertTrue(
          replayed.contains(original),
          envelope.seal == "a.b.c",
        )
      },
      test("the target is read from the topology by its id: a cell it does not hold is a 503, and nothing is sent anywhere") {
        for
          (seen, call) <- front(both)(cells(directive("kz-9")))
          before <- handoffs("target_unknown").value
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          after <- handoffs("target_unknown").value
          requests <- sent(seen)
          recorded <- logContext.get.map(_.get(Observability.error))
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          answer.header(Header.RetryAfter).isDefined,
          requests.map(cellOf) == List("kz-1"),
          after.count - before.count == 1.0,
          recorded.map(_.code).contains("handoff_failed"),
        )
      },
      test("an heir is not a target: a cell that was deleted is not the cell the seal is for") {
        val retired = both.copy(retired = Map("kz-0" -> "kz-2"))
        for
          (seen, call) <- front(retired)(cells(directive("kz-0")))
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          requests <- sent(seen)
        yield assertTrue(answer.status == Status.ServiceUnavailable, requests.map(cellOf) == List("kz-1"))
      },
      test("a cell this edge leaves out for its pins is not a target") {
        val pinned = CellTopology(Vector(cell("kz-1")), region = None, retired = Map.empty, unusable = Set("kz-2"))
        for
          (seen, call) <- front(pinned)(cells(directive("kz-2")))
          before <- handoffs("target_unusable").value
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          after <- handoffs("target_unusable").value
          requests <- sent(seen)
        yield assertTrue(answer.status == Status.ServiceUnavailable, requests.map(cellOf) == List("kz-1"), after.count - before.count == 1.0)
      },
      test("a target that is the cell that answered is refused: a cell does not hand a sign-in to itself") {
        for
          (seen, call) <- front(both)(cells(directive("kz-1")))
          before <- handoffs("target_same").value
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          after <- handoffs("target_same").value
          requests <- sent(seen)
        yield assertTrue(answer.status == Status.ServiceUnavailable, requests.map(cellOf) == List("kz-1"), after.count - before.count == 1.0)
      },
      test("a second directive from the target is not followed and not passed on: one hop, and the browser is told to come back") {
        for
          (seen, call) <-
            front(both)(request => if request.url.path.encode.endsWith(HandoffForward.Intake) then directive("kz-1") else directive("kz-2"))
          before <- handoffs("second_directive").value
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          after <- handoffs("second_directive").value
          requests <- sent(seen)
        yield assertTrue(
          answer.status == Status.ServiceUnavailable,
          requests.map(cellOf) == List("kz-1", "kz-2"),
          after.count - before.count == 1.0,
        )
      },
      test("any 421 from the target is a failure and is not passed on, the cell's own `moved` included") {
        for
          (seen, call) <- front(both)(request =>
            if request.url.path.encode.endsWith(HandoffForward.Intake) then
              Response.json("""{"error":"moved","cell":"kz-1"}""").status(Status.MisdirectedRequest)
            else directive("kz-2"),
          )
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
        yield assertTrue(answer.status == Status.ServiceUnavailable)
      },
      test("a directive for a request that was not marked, and one that cannot be read, are never passed on and never followed") {
        for
          (seen, call) <- front(both)(_ => directive("kz-2"))
          logout <- call(Request.get(url("https://idp.example/logout")).addHeader(Header.Custom("Cookie", "__Host-SSO_SESSION=v1.kz-1.abc.def")))
          loggedOut <- sent(seen)
          (brokenSeen, brokenCall) <- front(both)(_ =>
            Response.json("""{"error":"handoff","cell":"kz-2"}""").status(Status.MisdirectedRequest),
          )
          broken <- brokenCall(step("challenge/email", "email" -> "a@b.c"))
          brokenSent <- sent(brokenSeen)
        yield assertTrue(
          logout.status == Status.ServiceUnavailable,
          loggedOut.map(cellOf) == List("kz-1"),
          broken.status == Status.ServiceUnavailable,
          brokenSent.map(cellOf) == List("kz-1"),
        )
      },
      test("a seal over its bound is not sent") {
        for
          (seen, call) <- front(both)(cells(directive("kz-2", seal = "a" * (HandoffForward.MaxSealChars + 1))))
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          requests <- sent(seen)
        yield assertTrue(answer.status == Status.ServiceUnavailable, requests.map(cellOf) == List("kz-1"))
      },
    ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging @@ TestAspect.sequential,
    suite("the failure of the hop")(
      test("a failure to connect is made again once after 200 ms, and the answer of the second try is the browser's") {
        for
          (seen, call) <- front(both, connect = (_, nth) => Option.when(nth == 1)(ConnectException("connection refused")))(cells(directive("kz-2")))
          answer <- withClock(call(step("challenge/email", "email" -> "a@b.c")))
        yield assertTrue(answer.status == Status.SeeOther, seen.intakeTries.get == 2)
      },
      test("a connection that cannot be made twice is a 503, after two tries and no more, and the cell is set aside") {
        for
          (seen, call) <- front(both, connect = (_, _) => Some(ConnectException("connection refused")))(cells(directive("kz-2")))
          before <- handoffs("unreachable").value
          answer <- withClock(call(step("challenge/email", "email" -> "a@b.c")))
          after <- handoffs("unreachable").value
        yield assertTrue(answer.status == Status.ServiceUnavailable, seen.intakeTries.get == 2, after.count - before.count == 1.0)
      },
      test("nothing is sent again once a connection was made: a failure after it is a 503 after one try") {
        for
          (seen, call) <- front(both, connect = (_, _) => Some(IOException("Connection reset by peer")))(cells(directive("kz-2")))
          before <- handoffs("failed").value
          answer <- withClock(call(step("challenge/login-password", "login" -> "u", "password" -> "p")))
          after <- handoffs("failed").value
        yield assertTrue(answer.status == Status.ServiceUnavailable, seen.intakeTries.get == 1, after.count - before.count == 1.0)
      },
      test("a request that started at /authorize goes to the redirect the directive carries, and not to a page") {
        val fallback = "https://client.example/cb?error=temporarily_unavailable&state=s"
        for
          (seen, call) <-
            front(both, connect = (_, _) => Some(IOException("Connection reset by peer")))(cells(directive("kz-2", fallback = Some(fallback))))
          answer <- withClock(call(Request.get(url("https://idp.example/authorize?client_id=web"))))
        yield assertTrue(
          answer.status == Status.SeeOther,
          answer.header(Header.Location).exists(_.url.encode == fallback),
          answer.header(Header.CacheControl).isDefined,
          answer.headers.get("Set-Cookie").isEmpty,
        )
      },
      test("a fallback that is not an absolute http or https URL is not followed: the 503 stands") {
        for
          answers <- ZIO.foreach(List(
            "/relative",
            "javascript:alert(1)",
            "https://client.example/cb\r\nSet-Cookie: a=b",
            "",
            // userinfo, a plain http to a host that is no loopback, a space, a backslash, and more than a redirect is
            "https://user:secret@client.example/cb",
            "https://user@client.example/cb",
            "http://client.example/cb",
            "https://client.example/cb with space",
            "https://client.example\\@evil.example/cb",
            "https://client.example/" + "a" * 5000,
          )): fallback =>
            front(
              both,
              connect = (_, _) => Some(IOException("Connection reset by peer")),
            )(cells(directive("kz-2", fallback = Some(fallback)))).flatMap: (_, call) =>
              withClock(call(Request.get(url("https://idp.example/authorize?client_id=web"))))
        yield assertTrue(answers.forall(_.status == Status.ServiceUnavailable))
      },
      test("a fallback to a loopback address over plain http is followed, as a client in development registers it") {
        val fallback = "http://localhost:3000/cb?error=temporarily_unavailable"
        for
          (_, call) <-
            front(both, connect = (_, _) => Some(IOException("Connection reset by peer")))(cells(directive("kz-2", fallback = Some(fallback))))
          answer <- withClock(call(Request.get(url("https://idp.example/authorize?client_id=web"))))
        yield assertTrue(answer.status == Status.SeeOther, answer.header(Header.Location).exists(_.url.encode == fallback))
      },
      test(
        "a path that climbs out of /challenge, or doubles a slash, is not forwarded to any cell, in any encoding: the intake of a handoff is not served from outside",
      ) {
        val paths = List(
          "/challenge/../cell/handoff",
          "/challenge/%2e%2e/cell/handoff",
          "/challenge/%2E%2E/cell/handoff",
          "/challenge/./../cell/handoff",
          "/challenge/..%2fcell/handoff",
          "/challenge/%2e%2e%2fcell%2fhandoff",
          "//cell/handoff",
          "/cell/handoff",
        )
        for
          (seen, call) <- front(both)(cells(directive("kz-2")))
          answers <- ZIO.foreach(paths): path =>
            call(Request.post(
              URL.decode(s"https://idp.example$path").toOption.get,
              Body.fromString("{}"),
            ).addHeader(Header.Custom("Cookie", conversation)))
          requests <- sent(seen)
        yield assertTrue(answers.forall(_.status == Status.NotFound), requests.isEmpty)
      },
      test("a doubled slash under /challenge is read as the step it names and forwarded as that, never as the intake") {
        for
          (seen, call) <- front(both)(cells(directive("kz-2")))
          _ <- call(Request.post(
            URL.decode("https://idp.example/challenge//cell/handoff").toOption.get,
            Body.fromString("{}"),
          ).addHeader(Header.Custom("Cookie", conversation)))
          requests <- sent(seen)
        yield assertTrue(requests.forall(request => request.url.path.segments.toList.drop(1).take(2) == List("challenge", "cell")))
      },
      test(
        "an answer of the target that says it refused the seal is counted and passed on, without the header that said so: the browser is not told the code",
      ) {
        val page = Response.text("expired").status(Status.Ok).addHeader(Header.Custom(HandoffForward.RefusedHeader, "expired"))
        for
          (seen, call) <- front(both)(request => if request.url.path.encode.endsWith(HandoffForward.Intake) then page else directive("kz-2"))
          before <- handoffs("refused").value
          answer <- call(step("challenge/email", "email" -> "a@b.c"))
          body <- answer.body.asString
          after <- handoffs("refused").value
        yield assertTrue(
          answer.status == Status.Ok,
          body == "expired",
          after.count - before.count == 1.0,
          answer.headers.get(HandoffForward.RefusedHeader).isEmpty,
        )
      },
      test("a gateway error without Retry-After from the target is a failure; one with it is the cell's own answer") {
        for
          (_, call) <- front(both)(request =>
            if request.url.path.encode.endsWith(HandoffForward.Intake) then Response.status(Status.BadGateway) else directive("kz-2"),
          )
          gateway <- call(step("challenge/email", "email" -> "a@b.c"))
          (_, leavingCall) <- front(both)(request =>
            if request.url.path.encode.endsWith(HandoffForward.Intake) then
              Response.status(Status.ServiceUnavailable).addHeader(Header.RetryAfter.ByDuration(5.seconds))
            else directive("kz-2"),
          )
          leaving <- leavingCall(step("challenge/email", "email" -> "a@b.c"))
        yield assertTrue(
          gateway.status == Status.ServiceUnavailable,
          gateway.header(Header.RetryAfter).isDefined,
          leaving.header(Header.RetryAfter).isDefined,
        )
      },
      test("the time of a hop is measured") {
        val seconds = Metric.histogram("edge_issuer_handoff_seconds", HandoffRelay.boundaries)
        for
          (_, call) <- front(both)(cells(directive("kz-2")))
          before <- seconds.value
          _ <- call(step("challenge/email", "email" -> "a@b.c"))
          after <- seconds.value
        yield assertTrue(after.count - before.count == 1L)
      },
    ).provideLayer(TestClient.layer ++ Scope.default) @@ TestAspect.silentLogging @@ TestAspect.sequential,
    suite("what a directive and a failure are")(
      test("a connection that was not made is told from one that was") {
        assertTrue(
          HandoffRelay.notConnected(ConnectException("refused")),
          HandoffRelay.notConnected(IOException("wrapped", ConnectException("refused"))),
          !HandoffRelay.notConnected(IOException("Connection reset by peer")),
          !HandoffRelay.notConnected(RuntimeException("anything")),
        )
      },
      test("only a 421 whose error is `handoff` is a directive, and one that announces itself and is incomplete is read as invalid") {
        val ok = directive("kz-2")
        def read(response: Response, body: String) = HandoffRelay.directiveOf(response, Chunk.fromArray(body.getBytes("UTF-8")))
        assertTrue(
          read(ok, """{"error":"handoff","cell":"kz-2","seal":"a.b.c","replay":false,"fallback":null}""").exists(_.isRight),
          read(ok, """{"error":"handoff","cell":"","seal":"a.b.c","replay":false,"fallback":null}""").exists(_.isLeft),
          read(ok, """{"error":"handoff"}""").exists(_.isLeft),
          read(ok, """{"error":"moved","cell":"kz-2"}""").isEmpty,
          read(Response.status(Status.Ok), """{"error":"handoff","cell":"kz-2","seal":"a","replay":false,"fallback":null}""").isEmpty,
        )
      },
    ),
    suite("the intake of a handoff is the cells' own")(
      test("is not a route edge serves from the outside, whatever the method: it is its own request to a cell, and only edge makes it") {
        val served = IssuerFront.routes.routes.map(route => (route.routePattern.method, route.routePattern.pathCodec.render))
        assertTrue(
          !served.exists((_, path) => path.startsWith(HandoffForward.Intake) || path.contains("handoff")),
          // the control: what edge does serve is in the same list
          served.exists((method, path) => method == Method.POST && path == "/authorize"),
        )
      },
    ),
  ) @@ TestAspect.sequential
