package versola.e2e.flows.edge

import versola.e2e.support.*
import zio.*
import zio.http.{Client, Method, Response, Status}
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.util.Base64

/** A native app signing in through edge (#420): `/native/start` pushes the authorization request for a device that
  * holds a DPoP key, the user signs in in a browser straight against auth, and `/native/complete`, `/native/token` and
  * `/native/revoke` relay the device's calls with its proof untouched. The app is registered `applicationType = native`
  * and authenticates, through edge, with a certificate central issues from its own CA (#440), which auth's mutual-TLS
  * listener (`MPORT`) trusts. Tokens are bound to the device's key (`cnf.jkt`), never to that shared certificate (#421).
  *
  * Needs the staged stack with auth's mutual-TLS listener, edge's `native { }` block and central's
  * `client-certificate-authority`, which `scripts/gen-env.scala`'s `local` target writes (develop.md).
  */
object NativeAppFlowSpec extends ZIOSpec[OAuthClient & CentralApi & EdgeApi & EdgeFixture & UpstreamStub]:

  private val UpstreamPort = 9109
  private val ReadyDeadline = 60.seconds
  private val ReadyPollInterval = 1.second
  private val DeviceScope = "openid offline_access"

  private def endpoint(name: String, path: String, fetchUserInfo: Boolean, inject: List[Json]): EdgeFixture.Endpoint =
    EdgeFixture.Endpoint(
      name = name,
      method = "GET",
      path = path,
      permitted = true,
      fetchUserInfo = fetchUserInfo,
      allow = None,
      inject = inject,
      stepUpCondition = None,
      stepUpAcr = None,
      maxAge = None,
    )

  private val config = EdgeFixture.Config(
    resourceId = "e2e-edge-native-app",
    resourceUri = UpstreamStub.uriOn(UpstreamPort),
    endpoints = List(
      endpoint("items", "/items", fetchUserInfo = false, inject = Nil),
      // The endpoint that makes edge call `/userinfo`, and the header built from its answer.
      endpoint("profile", "/profile", fetchUserInfo = true, inject = List(Fixtures.inject("header", "X-User-Sub", "user.sub"))),
    ),
    scopes = Set("openid", "email", "offline_access"),
    presetScope = Set("openid"),
    postLogoutRedirectUri = None,
    cookiePath = None,
    awaitProxyReady = false,
    privateKeyJwt = false,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    mutualTls = false,
    nativeApp = true,
    issuedCertificate = true,
    enrolledCertificate = false,
    groupCertificate = None,
  )

  override val bootstrap: ZLayer[Any, Any, OAuthClient & CentralApi & EdgeApi & EdgeFixture & UpstreamStub] =
    val clients = (E2EConfig.live ++ Client.default) >>> (OAuthClient.live ++ CentralApi.live ++ EdgeApi.live)
    (clients ++ UpstreamStub.liveOn(UpstreamPort)) >+> EdgeFixture.layer(config)

  /** `/native/start`'s answer, as the SDK reads it. */
  private case class Started(
      client_id: String,
      request_uri: String,
      expires_in: Long,
      authorization_endpoint: String,
      state: String,
      blob: String,
      token_endpoint: String,
      revocation_endpoint: String,
  ) derives JsonDecoder

  private type Env = EdgeApi & OAuthClient & EdgeFixture

  /** RFC 9449 §8/§9: a `DPoP-Nonce` challenge from whoever answered -- auth for the relayed calls -- answered once with
    * the nonce signed into a fresh proof. A second challenge would mean the nonce just issued is not accepted. */
  private def withNonce(call: Option[String] => Task[Response]): Task[Response] =
    call(None).flatMap: first =>
      DpopProver.nonceOf(first) match
        case Some(nonce) if first.status == Status.BadRequest || first.status == Status.Unauthorized => call(Some(nonce))
        case _ => ZIO.succeed(first)

  /** A client registered a moment ago reaches edge's cache and auth's by a notification the registering request does not
    * wait for. An early answer that says "not there yet" is a fresh sync of both and another try, not a result. */
  private def untilCachesCatchUp[R, A](call: ZIO[R, Throwable, A])(
      status: A => Status,
      pending: Set[Status],
  ): ZIO[R & EdgeApi & OAuthClient, Throwable, A] =
    for
      edgeApi <- ZIO.service[EdgeApi]
      authApi <- ZIO.service[OAuthClient]
      first <- call
      settled <-
        if !pending(status(first)) then ZIO.succeed(first)
        else
          (edgeApi.syncConfiguration *> authApi.syncConfiguration() *> call)
            .repeat(Schedule.spaced(ReadyPollInterval) *> Schedule.recurUntil[A](answer => !pending(status(answer))))
            .timeout(ReadyDeadline)
            .someOrFail(RuntimeException(
              s"edge and auth caches did not catch up within $ReadyDeadline: awaited an answer other than " +
                s"${pending.map(_.code).toList.sorted.mkString("/")}, the first answer was ${status(first)}",
            ))
    yield settled

  private def refreshTokenOf(issued: TokenResult.Success): IO[RuntimeException, String] =
    ZIO.fromOption(issued.refreshToken).orElseFail(RuntimeException("no refresh token issued"))

  private def claims(accessToken: String): Task[Json.Obj] =
    for
      payload <- ZIO.attempt(String(Base64.getUrlDecoder.decode(accessToken.split('.')(1)), "UTF-8"))
      json <- ZIO.fromEither(payload.fromJson[Json.Obj]).mapError(RuntimeException(_))
    yield json

  /** A call to one of edge's native endpoints with a proof whose `htu` is `htu`, the nonce challenge answered. */
  private def relay(endpoint: String, htu: Option[String], form: List[(String, String)], prover: Option[DpopProver]): ZIO[Env, Throwable, Response] =
    for
      edgeApi <- ZIO.service[EdgeApi]
      f <- ZIO.service[EdgeFixture]
      response <- withNonce(nonce =>
        ZIO.foreach(prover)(_.proof(Method.POST, htu.getOrElse(edgeApi.nativeUrl(endpoint, f.clientId)), nonce = nonce))
          .flatMap(proof => edgeApi.native(endpoint, f.clientId, form, proof)),
      )
    yield response

  private def startResponse(prover: DpopProver, clientId: Option[String] = None): ZIO[Env, Throwable, Response] =
    for
      edgeApi <- ZIO.service[EdgeApi]
      f <- ZIO.service[EdgeFixture]
      id = clientId.getOrElse(f.clientId)
      response <- withNonce(nonce =>
        prover.proof(Method.POST, edgeApi.nativeUrl("start", id), nonce = nonce)
          .flatMap(proof => edgeApi.native("start", id, List("scope" -> DeviceScope), Some(proof))),
      )
    yield response

  private def start(prover: DpopProver): ZIO[Env, Throwable, Started] =
    for
      response <- untilCachesCatchUp(startResponse(prover))(_.status, Set(Status.NotFound, Status.Unauthorized))
      text <- response.body.asString
      started <- ZIO.fromEither(text.fromJson[Started])
        .mapError(reason => RuntimeException(s"/native/start answered ${response.status}: $text ($reason)"))
    yield started

  /** The browser leg: the user signs in at auth with the request `/native/start` pushed. */
  private def signIn(started: Started): ZIO[Env, Throwable, NativeCallback] =
    for
      edgeApi <- ZIO.service[EdgeApi]
      authApi <- ZIO.service[OAuthClient]
      f <- ZIO.service[EdgeFixture]
      callback <- edgeApi.nativeAuthorize(
        authApi,
        started.authorization_endpoint,
        started.client_id,
        started.request_uri,
        f.login,
        f.password,
      )
    yield callback

  /** `/native/complete`: the code, state and issuer the app's link received, and the `blob` `/native/start` handed out
    * (`blob` replaces it; an empty one is left out). The proof is for auth's token endpoint, which is where it is relayed. */
  private def complete(started: Started, callback: NativeCallback, prover: DpopProver, blob: Option[String] = None): ZIO[Env, Throwable, Response] =
    val sent = blob.getOrElse(started.blob)
    relay(
      "complete",
      Some(started.token_endpoint),
      List("code" -> callback.code, "state" -> callback.state, "iss" -> callback.iss) ++ Option.when(sent.nonEmpty)("blob" -> sent),
      Some(prover),
    )

  private def refresh(started: Started, refreshToken: String, prover: DpopProver): ZIO[Env, Throwable, Response] =
    relay("token", Some(started.token_endpoint), List("refresh_token" -> refreshToken), Some(prover))

  private def tokenOf(response: Response): Task[TokenResult.Success] =
    TokenResult.parse(response).flatMap(_.success)

  /** A whole sign-in of a device holding `prover`'s key. */
  private def tokens(prover: DpopProver): ZIO[Env, Throwable, (Started, TokenResult.Success)] =
    for
      started <- start(prover)
      callback <- signIn(started)
      issued <- complete(started, callback, prover).flatMap(tokenOf)
    yield (started, issued)

  private def bodyOf(response: Response): Task[String] = response.body.asString

  def spec = suite("Native app through edge (#420)")(
    test("signs in, calls the API through edge with its key, refreshes, revokes, and is refused after revoking") {
      for
        f <- ZIO.service[EdgeFixture]
        edgeApi <- ZIO.service[EdgeApi]
        prover <- DpopProver.make
        (started, issued) <- tokens(prover)
        token <- claims(issued.accessToken)
        // Edge's caches may trail the registration: a 404 is the resource, a 403 the permission, not yet cached.
        proxied <- untilCachesCatchUp(
          edgeApi.proxyDpop(Method.GET, f.resourceId, "/items", ProvisionerSession(issued.accessToken, prover)),
        )(_.status, Set(Status.NotFound, Status.Forbidden))
        issuedRefresh <- refreshTokenOf(issued)
        refreshed <- refresh(started, issuedRefresh, prover).flatMap(tokenOf)
        refreshedToken <- refreshTokenOf(refreshed)
        revoked <- relay("revoke", Some(started.revocation_endpoint), List("token" -> refreshedToken), Some(prover))
        afterRevoke <- refresh(started, refreshedToken, prover)
        afterRevokeBody <- bodyOf(afterRevoke)
        cnf = token.obj("cnf")
      yield assertTrue(
        issued.tokenType == "DPoP",
        cnf.flatMap(_.str("jkt")).contains(prover.jkt),
        // #421: never edge's shared certificate.
        cnf.exists(_.get("x5t#S256").isEmpty),
        proxied.status == Status.Ok,
        refreshed.tokenType == "DPoP",
        revoked.status == Status.Ok,
        afterRevoke.status == Status.BadRequest,
        afterRevokeBody.contains("invalid_grant"),
      )
    },
    // The call edge makes for `fetchUserInfo` carries the device's key-bound token and no proof (the key is the
    // device's). Auth honours it because the handshake presents edge's own certificate, which names an edge auth trusts.
    test("an endpoint that needs userinfo is served for a device-bound token") {
      for
        f <- ZIO.service[EdgeFixture]
        edgeApi <- ZIO.service[EdgeApi]
        stub <- ZIO.service[UpstreamStub]
        prover <- DpopProver.make
        (_, issued) <- tokens(prover)
        proxied <- untilCachesCatchUp(
          stub.reset *> edgeApi.proxyDpop(Method.GET, f.resourceId, "/profile", ProvisionerSession(issued.accessToken, prover)),
        )(_.status, Set(Status.NotFound, Status.Forbidden))
        seen <- stub.lastRequest
      yield assertTrue(proxied.status == Status.Ok).label("a 401 here means auth did not honour edge's call for the key-bound token") &&
        assertTrue(seen.flatMap(_.header("X-User-Sub")).contains(f.userId.toString))
          .label("the injected header is built from the userinfo response, so it proves the call came back")
    },
    test("a refused completion does not burn the code: an empty or another flow's blob is refused, the right one succeeds") {
      for
        prover <- DpopProver.make
        started <- start(prover)
        other <- start(prover)
        callback <- signIn(started)
        empty <- complete(started, callback, prover, blob = Some(""))
        emptyBody <- bodyOf(empty)
        foreign <- complete(started, callback, prover, blob = Some(other.blob))
        foreignBody <- bodyOf(foreign)
        legitimate <- complete(started, callback, prover)
      yield assertTrue(
        empty.status == Status.BadRequest,
        emptyBody.contains("invalid_request"),
        foreign.status == Status.BadRequest,
        foreignBody.contains("invalid_grant"),
        legitimate.status == Status.Ok,
      )
    },
    test("a code is redeemed once") {
      for
        prover <- DpopProver.make
        started <- start(prover)
        callback <- signIn(started)
        first <- complete(started, callback, prover)
        second <- complete(started, callback, prover)
        secondBody <- bodyOf(second)
      yield assertTrue(first.status == Status.Ok, second.status == Status.BadRequest, secondBody.contains("invalid_grant"))
    },
    test("a completion with another device's key is refused, and the rightful key still redeems the code") {
      for
        prover <- DpopProver.make
        stranger <- DpopProver.make
        started <- start(prover)
        callback <- signIn(started)
        refused <- complete(started, callback, stranger)
        refusedBody <- bodyOf(refused)
        rightful <- complete(started, callback, prover)
      yield assertTrue(refused.status == Status.BadRequest, refusedBody.contains("invalid_grant"), rightful.status == Status.Ok)
    },
    test("a refresh with another device's key is relayed as invalid_grant, and the rightful key still refreshes") {
      for
        prover <- DpopProver.make
        stranger <- DpopProver.make
        (started, issued) <- tokens(prover)
        refreshToken <- refreshTokenOf(issued)
        refused <- refresh(started, refreshToken, stranger)
        refusedBody <- bodyOf(refused)
        rightful <- refresh(started, refreshToken, prover)
      yield assertTrue(refused.status == Status.BadRequest, refusedBody.contains("invalid_grant"), rightful.status == Status.Ok)
    },
    test("a login cannot be started for a client edge does not front as a native app") {
      for
        prover <- DpopProver.make
        unknown <- CentralApi.id("no-such-client")
        missing <- startResponse(prover, Some(unknown))
        confidential <- startResponse(prover, Some("central-admin"))
      yield assertTrue(missing.status == Status.NotFound, confidential.status == Status.NotFound)
    },
    test("a login cannot be started without a DPoP proof") {
      for
        started <- untilCachesCatchUp(relay("start", None, List("scope" -> DeviceScope), None))(_.status, Set(Status.NotFound, Status.Unauthorized))
        body <- bodyOf(started)
      yield assertTrue(started.status == Status.BadRequest, body.contains("invalid_dpop_proof"))
    },
    // #489. Tokens of a native client are bound to the device's key, not to edge's certificate, so a renewal must not
    // touch what a device already holds: its refresh token still works, and a new sign-in does too. Last in the suite:
    // the renewal replaces the certificate the cases above use.
    test("a device keeps authenticating after central renews the certificate edge presents") {
      for
        f <- ZIO.service[EdgeFixture]
        central <- ZIO.service[CentralApi]
        edgeApi <- ZIO.service[EdgeApi]
        authApi <- ZIO.service[OAuthClient]
        prover <- DpopProver.make
        (started, before) <- tokens(prover)
        renewal <- central.postEmpty("/configuration/clients/edge-certificate/renew", "clientId" -> f.clientId)
        // Both services read the renewed certificate from central by a notification the renewal does not wait for.
        _ <- edgeApi.syncConfiguration *> authApi.syncConfiguration()
        beforeRefresh <- refreshTokenOf(before)
        refreshed <- refresh(started, beforeRefresh, prover).flatMap(tokenOf)
        (_, fresh) <- tokens(prover)
      yield assertTrue(renewal.status == Status.NoContent).label("central renewed the certificate") &&
        assertTrue(refreshed.tokenType == "DPoP").label("the refresh token issued before the renewal is still honoured") &&
        assertTrue(fresh.tokenType == "DPoP", fresh.accessToken.nonEmpty)
          .label("and a new sign-in works, with edge authenticating to auth's listener")
    },
  ) @@ TestAspect.sequential @@ TestAspect.withLiveClock @@ TestAspect.timeout(240.seconds)
