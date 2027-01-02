package versola.oauth.mtls

import versola.oauth.client.EdgeRegistrySyncClient.{RegisteredEdge, Registry}
import versola.oauth.client.model.TenantId
import versola.oauth.clientauth.ClientAuthThrottle
import versola.util.http.Observability
import versola.util.{ClientAnchorTrust, EdgeIdentityNames, TestCertificates}
import zio.*
import zio.http.*
import zio.logging.logContext
import zio.test.*

import java.net.InetAddress
import java.nio.file.Files
import java.security.cert.X509Certificate
import java.time.Instant

/** The gate in front of the relayed endpoints, over the real recognition of an edge and the real client anchors: who may
  * hand over a client certificate, and what each of the others is answered. */
object RelayedCertificatesSpec extends ZIOSpecDefault:

  private val tenantA = TenantId("tenant-a")
  private val edgeCa = TestCertificates.generate(subject = "CN=edge-ca", ca = true)
  private val clientCa = TestCertificates.generate(subject = "CN=client-ca", ca = true)

  private def edgeCertificate(id: String): X509Certificate =
    TestCertificates.generate(
      subject = s"CN=$id",
      issuer = Some(edgeCa),
      uris = List(EdgeIdentityNames.edgeUri(id), EdgeIdentityNames.groupUri("default")),
    ).certificate

  private val relayingEdge = edgeCertificate("edge-1")
  private val partnerEdge = edgeCertificate("edge-partner")
  private val client = TestCertificates.generate(subject = "CN=a-client", issuer = Some(clientCa)).certificate
  private val stranger = TestCertificates.generate(subject = "CN=a-stranger").certificate

  private val registry = Map(
    "edge-1" -> RegisteredEdge(
      tenantIds = Set(tenantA),
      relaysClientCertificates = true,
      relayTenantIds = Set(tenantA),
    ),
    // a partner's edge: central knows it and the cell's listener takes its certificate, but nobody let it relay
    "edge-partner" -> RegisteredEdge.serving(Set(tenantA)),
  )

  private val edgeTrust: EdgeCertificateTrust = EdgeCertificateTrust.Impl(
    issuers = List(edgeCa.certificate),
    registry = ZIO.succeed(Registry.of(registry)),
    reload = ZIO.unit,
    confirmedAt = Clock.instant,
    relayRegistryMaxAge = Some(1.hour),
  )

  private val anchors: Task[ClientAnchorTrust] =
    ZIO.attempt {
      val all = Files.createTempFile("anchors", ".pem")
      Files.writeString(all, s"${clientCa.certificatePem}\n${edgeCa.certificatePem}")
      val edges = Files.createTempFile("edge-issuers", ".pem")
      Files.writeString(edges, edgeCa.certificatePem)
      (all.toString, edges.toString)
    }.flatMap((all, edges) =>
      ClientAnchorTrust.make(anchorsPath = all, edgeIssuersPath = Some(edges), intermediatesPath = None, requireClientAnchor = false),
    )

  /** What the stand-in endpoints saw of the caller. */
  private def endpoints(seen: Ref[List[Option[RelayedCaller]]]): Routes[Any, Nothing] =
    Routes(
      Method.POST / "token" -> handler((_: Request) => RelayedCaller.get.flatMap(caller => seen.update(_ :+ caller)).as(Response.ok)),
      Method.GET / "userinfo" -> handler((_: Request) => RelayedCaller.get.flatMap(caller => seen.update(_ :+ caller)).as(Response.ok)),
      Method.ANY / "par" -> handler(Response.status(Status.MethodNotAllowed)),
    )

  private def request(path: String, session: Option[X509Certificate], relayed: Option[X509Certificate]): Request =
    val method = if path.endsWith("userinfo") then Method.GET else Method.POST
    val base = Request(method = method, url = URL.decode(path).toOption.get).copy(remoteCertificate = session)
    relayed.fold(base)(certificate => base.addHeader(ClientCertHeader.Name, ClientCertHeader.render(certificate)))

  private case class Outcome(
      response: Response,
      body: String,
      callers: List[Option[RelayedCaller]],
      auth: Option[Observability.AuthDetails],
      error: Option[Observability.ErrorDetails],
  )

  private def send(
      request: Request,
      trust: EdgeCertificateTrust = edgeTrust,
  ): Task[Outcome] =
    for
      clientAnchors <- anchors
      seen <- Ref.make(List.empty[Option[RelayedCaller]])
      direct = RelayedCertificates.refuseField(endpoints(seen))
      relayed = RelayedCertificates.gate(RelayedCertificates.relayable(endpoints(seen)).nest(RelayedCertificates.Prefix))
      // the log context of the request, as the line of it would carry
      (response, context) <- logContext.locallyWith(identity)(ZIO.scoped((direct ++ relayed).runZIO(request)) <*> logContext.get)
        .provideEnvironment(ZEnvironment[EdgeCertificateTrust](trust) ++ ZEnvironment[ClientAnchorTrust](clientAnchors))
      body <- response.body.asString
      callers <- seen.get
    yield Outcome(
      response = response,
      body = body,
      callers = callers,
      auth = context.get(Observability.auth),
      error = context.get(Observability.error),
    )

  private def trustOf(known: Registry, confirmedAt: UIO[Instant]): EdgeCertificateTrust =
    EdgeCertificateTrust.Impl(
      issuers = List(edgeCa.certificate),
      registry = ZIO.succeed(known),
      reload = ZIO.unit,
      confirmedAt = confirmedAt,
      relayRegistryMaxAge = Some(1.hour),
    )

  /** The gate around the relayed limit as the listener mounts them, over a token endpoint that refuses every client. */
  private def limited(throttle: ClientAuthThrottle, clientAnchors: ClientAnchorTrust)(request: Request): UIO[Response] =
    val refusing = Routes(
      Method.POST / "token" -> handler((_: Request) => Observability.setError("invalid_client").as(Response.status(Status.Unauthorized))),
    )
    val mounted = ClientAuthThrottle.withAddress(RelayedCertificates.gate(ClientAuthThrottle.relayed(refusing.nest(RelayedCertificates.Prefix))))
    logContext.locallyWith(identity)(ZIO.scoped(mounted.runZIO(request.copy(remoteAddress = Some(InetAddress.getByName("10.0.0.5"))))))
      .provideEnvironment(
        ZEnvironment[EdgeCertificateTrust](edgeTrust) ++ ZEnvironment[ClientAnchorTrust](clientAnchors) ++ ZEnvironment[ClientAuthThrottle](throttle),
      )

  private def refusedRelay(outcome: Outcome) =
    assertTrue(
      outcome.response.status == Status.ServiceUnavailable,
      outcome.body == """{"error":"relay_refused"}""",
      outcome.response.rawHeader("Cache-Control").contains("no-store"),
      outcome.callers.isEmpty,
    )

  def spec = suite("RelayedCertificates")(
    test("an edge permitted to relay hands over a client certificate the cell trusts, and the endpoint sees whose it is") {
      for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(client)))
      yield assertTrue(
        outcome.response.status == Status.Ok,
        outcome.callers.map(_.map(caller => (caller.edgeId, caller.certificate.getEncoded.toVector, caller.relayTenantIds))) ==
          List(Some(("edge-1", client.getEncoded.toVector, Set(tenantA)))),
      )
    },
    test("the caller is known for the length of that request only") {
      for
        _ <- send(request("/relayed/token", Some(relayingEdge), Some(client)))
        after <- RelayedCaller.get
      yield assertTrue(after.isEmpty)
    },
    suite("who the sender is")(
      test("a request with no certificate on the connection finds no such path") {
        for outcome <- send(request("/relayed/token", None, Some(client)))
        yield assertTrue(outcome.response.status == Status.NotFound, outcome.callers.isEmpty)
      },
      // the client itself, connecting to the listener with its own valid certificate and naming any certificate it likes
      test("a client that sends the field itself, over its own certificate, finds no such path") {
        for
          own <- send(request("/relayed/token", Some(client), Some(client)))
          other <- send(request("/relayed/userinfo", Some(client), Some(stranger)))
        yield assertTrue(
          own.response.status == Status.NotFound,
          other.response.status == Status.NotFound,
          own.callers.isEmpty,
          other.callers.isEmpty,
        )
      },
      test("an edge central did not permit to relay (a partner's) is refused as a sender, not as a client") {
        send(request("/relayed/token", Some(partnerEdge), Some(client))).map(refusedRelay)
      },
      test("an edge is refused as a sender on a cell that does not take relayed certificates") {
        val off = EdgeCertificateTrust.Impl(List(edgeCa.certificate), ZIO.succeed(Registry.of(registry)))
        send(request("/relayed/token", Some(relayingEdge), Some(client)), trust = off).map(refusedRelay)
      },
    ),
    suite("what the edge sent")(
      test("no certificate at all is the edge's fault") {
        send(request("/relayed/token", Some(relayingEdge), None)).map(refusedRelay)
      },
      test("a field that is not one certificate is the edge's fault") {
        val garbled = request("/relayed/token", Some(relayingEdge), None).addHeader(ClientCertHeader.Name, ":AAAA:")
        val twice = request("/relayed/token", Some(relayingEdge), Some(client))
          .addHeader(ClientCertHeader.Name, ClientCertHeader.render(client))
        val chained = request("/relayed/token", Some(relayingEdge), Some(client))
          .addHeader(ClientCertHeader.ChainName, ClientCertHeader.render(clientCa.certificate))
        for
          first <- send(garbled).map(refusedRelay)
          second <- send(twice).map(refusedRelay)
          third <- send(chained).map(refusedRelay)
        yield first && second && third
      },
    ),
    suite("what the client presented")(
      test("a certificate the cell's anchors do not lead to fails client authentication on the client endpoints") {
        for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(stranger)))
        yield assertTrue(
          outcome.response.status == Status.Unauthorized,
          outcome.body == """{"error":"invalid_client","error_description":"Client authentication failed"}""",
          outcome.response.rawHeader("Cache-Control").contains("no-store"),
          outcome.callers.isEmpty,
        )
      },
      test("and is an invalid token on /userinfo") {
        for outcome <- send(request("/relayed/userinfo", Some(relayingEdge), Some(stranger)))
        yield assertTrue(
          outcome.response.status == Status.Unauthorized,
          outcome.response.rawHeader("WWW-Authenticate").exists(_.contains("""error="invalid_token"""")),
          outcome.callers.isEmpty,
        )
      },
      // the listener's handshake trusts the edges' issuer; a relayed certificate it signed is still not a client's
      test("an edge's own certificate relayed as the client's is not a client certificate") {
        for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(partnerEdge)))
        yield assertTrue(outcome.response.status == Status.Unauthorized, outcome.callers.isEmpty)
      },
      test("a certificate of a client anchor that names an edge group is not a client certificate either") {
        val named = TestCertificates.generate(
          subject = "CN=a-client",
          issuer = Some(clientCa),
          uris = List(EdgeIdentityNames.groupUri("partner-acme")),
        ).certificate
        for
          refused <- send(request("/relayed/token", Some(relayingEdge), Some(named)))
          control <- send(request("/relayed/token", Some(relayingEdge), Some(client)))
        yield assertTrue(refused.response.status == Status.Unauthorized, refused.callers.isEmpty, control.response.status == Status.Ok)
      },
    ),
    suite("the field on the direct endpoints")(
      test("is refused, from a client and from an edge alike, and the endpoint does not run") {
        for
          fromClient <- send(request("/token", Some(client), Some(client)))
          fromEdge <- send(request("/userinfo", Some(relayingEdge), Some(client)))
          chain <- send(request("/token", Some(client), None).addHeader(ClientCertHeader.ChainName, ":AAAA:"))
        yield assertTrue(
          fromClient.response.status == Status.BadRequest,
          fromClient.body.contains(""""error":"invalid_request""""),
          fromEdge.response.status == Status.BadRequest,
          chain.response.status == Status.BadRequest,
          fromClient.callers.isEmpty && fromEdge.callers.isEmpty && chain.callers.isEmpty,
        )
      },
      test("a request without it runs as before, with no relayed caller") {
        for outcome <- send(request("/token", Some(client), None))
        yield assertTrue(outcome.response.status == Status.Ok, outcome.callers == List(None))
      },
    ),
    suite("what central says of the edge's certificate")(
      test("an edge whose certificate is older than central lets its certificates be is refused as a sender") {
        val bound = Registry(edges = registry, certificateBounds = Map("edge-1" -> relayingEdge.getNotBefore.toInstant.plusSeconds(1)))
        for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(client)), trust = trustOf(bound, Clock.instant))
        yield refusedRelay(outcome) && assertTrue(
          outcome.error.contains(Observability.ErrorDetails(code = "relay_refused", description = Some("certificate_too_old"))),
        )
      },
      test("and is served when the bound is no later than its certificate") {
        val bound = Registry(edges = registry, certificateBounds = Map("edge-1" -> relayingEdge.getNotBefore.toInstant))
        for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(client)), trust = trustOf(bound, Clock.instant))
        yield assertTrue(outcome.response.status == Status.Ok)
      },
      test("a cell that has not heard from central for too long refuses the sender, permitted or not") {
        val stale = trustOf(Registry.of(registry), Clock.instant.map(_.minusSeconds(7200)))
        for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(client)), trust = stale)
        yield refusedRelay(outcome) && assertTrue(outcome.error.flatMap(_.description).contains("registry_stale"))
      },
    ),
    suite("what the request leaves in the log")(
      test("a request that is served names the edge that relayed the certificate") {
        for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(client)))
        yield assertTrue(outcome.auth.flatMap(_.relayedBy).contains("edge-1"), outcome.error.isEmpty)
      },
      test("a certificate that is not trusted names the edge and why it is not") {
        for outcome <- send(request("/relayed/token", Some(relayingEdge), Some(stranger)))
        yield assertTrue(
          outcome.auth.flatMap(_.relayedBy).contains("edge-1"),
          outcome.error.map(_.code).contains("invalid_client"),
          outcome.error.flatMap(_.description).exists(_.startsWith("client_certificate_untrusted: not trusted")),
        )
      },
      test("a sender that is no edge is not named as one") {
        for outcome <- send(request("/relayed/token", Some(client), Some(client)))
        yield assertTrue(
          outcome.auth.flatMap(_.relayedBy).isEmpty,
          outcome.error.contains(Observability.ErrorDetails(code = "not_found", description = Some("not_an_edge"))),
        )
      },
      test("the field on a direct endpoint is an invalid request, relayed by nobody") {
        for outcome <- send(request("/token", Some(relayingEdge), Some(client)))
        yield assertTrue(outcome.auth.flatMap(_.relayedBy).isEmpty, outcome.error.map(_.code).contains("invalid_request"))
      },
    ),
    // The limit counts failed client authentications by the certificate relayed. What the gate turns away never reaches
    // it: no certificate was established, and a stranger must not be able to spend a client's allowance.
    test("requests the gate refuses spend none of a client's allowance of failures") {
      val relayed = request("/relayed/token", Some(relayingEdge), Some(client))
      for
        clientAnchors <- anchors
        throttle <- ClientAuthThrottle.make(ClientAuthThrottle.Settings.default.copy(failedPerMinute = 2, failedBurst = 2))
        go = limited(throttle, clientAnchors)
        notAnEdge <- ZIO.foreach(1 to 5)(_ => go(request("/relayed/token", Some(client), Some(client))))
        notPermitted <- ZIO.foreach(1 to 5)(_ => go(request("/relayed/token", Some(partnerEdge), Some(client))))
        untrusted <- ZIO.foreach(1 to 5)(_ => go(request("/relayed/token", Some(relayingEdge), Some(stranger))))
        counted <- ZIO.foreach(1 to 2)(_ => go(relayed))
        limitedNow <- go(relayed)
      yield assertTrue(
        notAnEdge.forall(_.status == Status.NotFound),
        notPermitted.forall(_.status == Status.ServiceUnavailable),
        untrusted.forall(_.status == Status.Unauthorized),
        // the endpoint's own refusals, each counted against the client's certificate
        counted.forall(_.status == Status.Unauthorized),
        limitedNow.status == Status.TooManyRequests,
      )
    },
    test("the answer to a wrong method of /par is not repeated under the prefix") {
      for outcome <- send(Request.get(URL.decode("/relayed/par").toOption.get).copy(remoteCertificate = Some(relayingEdge)))
      yield assertTrue(outcome.response.status == Status.NotFound)
    },
  ) @@ TestAspect.withLiveClock @@ TestAspect.silentLogging
