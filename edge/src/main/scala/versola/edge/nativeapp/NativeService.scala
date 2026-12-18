package versola.edge.nativeapp

import versola.edge.EdgeConfig
import versola.edge.OAuthClientService
import versola.edge.dpop.{DpopPolicyService, DpopReplayGuard, DpopVerifier}
import versola.edge.model.ClientCredential
import versola.edge.model.ClientId
import versola.util.{Base64, Dpop, DpopNonce, PrivateClientCertificate, SecureRandom, SecurityService}
import zio.http.*
import zio.json.*
import zio.{Clock, IO, Task, URLayer, ZIO, ZLayer}

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/** FAPI 2.0 for mobile apps (#420): the four native endpoints.
  *
  * The app logs the user in through the system browser against auth. Edge is the OAuth client
  * toward auth and authenticates with the client's certificate over auth's mutual-TLS listener;
  * the device holds a DPoP key that never leaves it, and the tokens are bound to that key.
  *
  * Edge keeps no per-login state. What a web login would store (PKCE verifier, `state`, the
  * device's key thumbprint, the redirect URI, an expiry) is sealed into a [[NativeBlob]] that
  * the app carries from `/native/start` to `/native/complete`.
  *
  * Proofs for complete, token and revoke are addressed to auth's mutual-TLS alias and forwarded
  * to it unchanged, so edge checks only what it can check of them (signature, method, address,
  * age, key strength); their `jti` replay and `nonce` are auth's to judge, and a
  * `use_dpop_nonce` answer travels back untouched. The proof of `/native/start` is addressed to
  * edge itself and never reaches auth, so it is the one thing edge remembers: RFC 9449 §4.3
  * step 12 / §11.1 is applied to it with the same [[DpopReplayGuard]] the proxied path uses.
  * Otherwise an observed proof could be replayed for the whole `iat` window on an endpoint
  * without any client credential, each replay minting a pushed request at auth and a blob.
  */
trait NativeService:
  def start(clientId: String, request: Request): IO[NativeError | Throwable, Response]
  def complete(clientId: String, request: Request): IO[NativeError | Throwable, Response]

  /** `/native/token`: the refresh grant. */
  def refresh(clientId: String, request: Request): IO[NativeError | Throwable, Response]
  def revoke(clientId: String, request: Request): IO[NativeError | Throwable, Response]

/** What edge itself refuses; rendered by [[NativeController.render]]. */
enum NativeError:
  /** The client is not one this edge fronts: unknown, not native, or `native` is not configured.
    * The three are not told apart. */
  case UnknownClient
  case InvalidRequest(description: String)
  case UnsupportedGrantType

  /** RFC 9449 §7.1 `invalid_dpop_proof`. */
  case InvalidDpopProof(description: String)
  case InvalidGrant(description: String)

  /** RFC 9449 §9: this edge requires a nonce and the proof carried none it issued, or one
    * that has expired. Carries a fresh one for the retry, the same challenge shape as the
    * proxied path's `Outcome.UseDpopNonce`. */
  case NonceRequired(nonce: String)

  /** Over the limit on `/native/start` (see [[NativeStartLimit]]): the wait, in whole seconds, and the `RateLimit` fields of the refusal. */
  case RateLimited(retryAfterSeconds: Int, headers: List[(String, String)] = Nil)

object NativeService:

  final case class StartResponse(
      @jsonField("client_id") clientId: String,
      @jsonField("request_uri") requestUri: String,
      @jsonField("expires_in") expiresIn: Long,
      @jsonField("authorization_endpoint") authorizationEndpoint: String,
      state: String,
      blob: String,
      @jsonField("token_endpoint") tokenEndpoint: String,
      @jsonField("revocation_endpoint") revocationEndpoint: String,
  ) derives JsonCodec

  /** The parameters of the app's start request that are passed on to auth; nothing else it
    * sends is, so it cannot choose PKCE, `state` or the key binding. */
  val PassThroughParameters: List[String] = List(
    "scope",
    "nonce",
    "acr_values",
    "prompt",
    "login_hint",
    "ui_locales",
    "max_age",
    "claims",
    "resource",
    "authorization_details",
  )

  /** Parameters that may legitimately appear more than once (RFC 8707). */
  private val RepeatableParameters = Set("resource")

  /** Upper bound on `resource` values (RFC 8707) one request may carry: they are forwarded to auth one by one. */
  private val MaxResources = 16

  private val FormMediaType = "application/x-www-form-urlencoded"

  /** The largest form body any native endpoint reads. */
  private val MaxFormBytes = 16 * 1024

  private val CodeVerifierBytes = 32
  private val StateBytes = 16
  private val IdempotencyKey = "Idempotency-Key"
  private val DefaultIatLeeway = zio.Duration.fromSeconds(60)

  private final case class ParPushed(
      @jsonField("request_uri") requestUri: String,
      @jsonField("expires_in") expiresIn: Long,
  ) derives JsonDecoder

  val live: URLayer[
    EdgeConfig & OAuthClientService & NativeAuthClient & DpopPolicyService & DpopReplayGuard &
      SecureRandom & SecurityService & NativeStartLimit,
    NativeService,
  ] = ZLayer.fromFunction(Impl(_, _, _, _, _, _, _, _))

  /** A client of the four endpoints, resolved once per request. */
  private final case class NativeClient(
      id: String,
      native: EdgeConfig.Native,
      certificate: PrivateClientCertificate.Material,
      redirectUris: Set[String],
  )

  /** What edge decides for a start: the form that is pushed to `/par`, and the values only edge
    * knows, which the blob carries on to `/native/complete`. */
  private final case class AuthorizationRequest(
      redirectUri: String,
      codeVerifier: String,
      state: String,
      jkt: String,
      pushed: Form,
  )

  /** The inbound form, read by parameter name. */
  private final class Params(fields: List[(String, String)]):
    /** Every value given for `name`; a parameter that may not repeat and does is refused. */
    def all(name: String): IO[NativeError, List[String]] =
      val values = fields.collect { case (`name`, value) => value }
      if !RepeatableParameters.contains(name) then
        ZIO.cond(values.size <= 1, values, NativeError.InvalidRequest(s"$name must not be repeated"))
      else if values.exists(_.isEmpty) then ZIO.fail(NativeError.InvalidRequest(s"$name must not be empty"))
      else ZIO.cond(values.size <= MaxResources, values, NativeError.InvalidRequest(s"$name must not be given more than $MaxResources times"))

    /** The value of `name`; an empty one counts as not given. */
    def first(name: String): IO[NativeError, Option[String]] =
      all(name).map(_.headOption.filter(_.nonEmpty))

    def mandatory(name: String): IO[NativeError, String] =
      first(name).flatMap:
        case Some(value) => ZIO.succeed(value)
        case None => ZIO.fail(NativeError.InvalidRequest(s"$name is required"))

  class Impl(
      config: EdgeConfig,
      clientService: OAuthClientService,
      authClient: NativeAuthClient,
      dpopPolicy: DpopPolicyService,
      replayGuard: DpopReplayGuard,
      secureRandom: SecureRandom,
      securityService: SecurityService,
      startLimit: NativeStartLimit,
  ) extends NativeService:

    override def start(clientId: String, request: Request): IO[NativeError | Throwable, Response] =
      for
        // Before anything is verified, looked up or written: this is the call a flood makes.
        _ <- startLimit.enforce(request)
        client <- nativeClient(clientId)
        proof <- verifyProof(request, edgeAddressOf(request.path), checkOwnNonce = true)
        // §4.3 step 12. Ahead of the form, so a replayed proof costs no more than its verification.
        _ <- spendProof(proof)
        params <- readParams(request)
        authorization <- authorizationRequest(params, client, proof)
        answer <- authClient.par(clientId, client.certificate, authorization.pushed)
        response <-
          if answer.status.isSuccess then startResponse(client, authorization, answer)
          else ZIO.succeed(answer.toResponse)
      yield response

    override def complete(clientId: String, request: Request): IO[NativeError | Throwable, Response] =
      for
        client <- nativeClient(clientId)
        params <- readParams(request)
        code <- params.mandatory("code")
        blob <- openBlob(params, client)
        proof <- verifyProof(request, deviceUri(client.native, "token"), checkOwnNonce = false)
        // Judged here rather than by auth: a code redeemed under the wrong key would be spent.
        _ <- ensure(
          constantTimeEquals(proof.jkt, blob.jkt),
          NativeError.InvalidGrant("DPoP proof is signed by a different key than the one the flow started with"),
        )
        headers <- forwardedHeaders(request)
        answer <- authClient.token(
          clientId,
          client.certificate,
          formOf(
            "grant_type" -> "authorization_code",
            "code" -> code,
            "redirect_uri" -> blob.redirectUri,
            "code_verifier" -> blob.codeVerifier,
          ),
          headers,
        )
      yield answer.toResponse

    override def refresh(clientId: String, request: Request): IO[NativeError | Throwable, Response] =
      for
        client <- nativeClient(clientId)
        params <- readParams(request)
        grantType <- params.first("grant_type")
        _ <- ensure(grantType.forall(_ == "refresh_token"), NativeError.UnsupportedGrantType)
        refreshToken <- params.mandatory("refresh_token")
        scope <- params.first("scope")
        resources <- params.all("resource")
        _ <- verifyProof(request, deviceUri(client.native, "token"), checkOwnNonce = false)
        headers <- forwardedHeaders(request)
        answer <- authClient.token(
          client.id,
          client.certificate,
          formOf(
            (List("grant_type" -> "refresh_token", "refresh_token" -> refreshToken) ++
              scope.map("scope" -> _) ++ resources.map("resource" -> _))*,
          ),
          headers,
        )
      yield answer.toResponse

    override def revoke(clientId: String, request: Request): IO[NativeError | Throwable, Response] =
      for
        client <- nativeClient(clientId)
        params <- readParams(request)
        token <- params.mandatory("token")
        hint <- params.first("token_type_hint")
        _ <- verifyProof(request, deviceUri(client.native, "revoke"), checkOwnNonce = false)
        headers <- forwardedHeaders(request)
        answer <- authClient.revoke(
          client.id,
          client.certificate,
          formOf((List("token" -> token) ++ hint.map("token_type_hint" -> _))*),
          headers,
        )
      yield answer.toResponse

    // ---- clients -------------------------------------------------------------------------

    /** Unknown, web and unconfigured are indistinguishable on purpose. */
    private def nativeClient(clientId: String): IO[NativeError, NativeClient] =
      val unknown = NativeError.UnknownClient
      for
        native <- ZIO.fromOption(config.native).orElseFail(unknown)
        registered <- clientService.findClient(ClientId(clientId)).someOrFail(unknown)
        _ <- ensure(registered.isEdgeFrontedNative, unknown)
        certificate <- registered.credential match
          case ClientCredential.MutualTls(material) => ZIO.succeed(material)
          case _ => ZIO.fail(unknown)
      yield NativeClient(clientId, native, certificate, registered.redirectUris)

    // ---- start ---------------------------------------------------------------------------

    private def spendProof(proof: Dpop.Proof): IO[NativeError, Unit] =
      replayGuard.recordIfAbsent(proof.jkt, proof.jti, proof.iat).flatMap: unseen =>
        ensure(unseen, NativeError.InvalidDpopProof("proof has already been used"))

    private def authorizationRequest(
        params: Params,
        client: NativeClient,
        proof: Dpop.Proof,
    ): IO[NativeError, AuthorizationRequest] =
      for
        redirectUri <- redirectUriOf(params, client)
        passedOn <- ZIO.foreach(PassThroughParameters)(name => params.all(name).map(_.map(name -> _)))
        codeVerifier <- secureRandom.nextBytes(CodeVerifierBytes).map(Base64.urlEncode)
        state <- secureRandom.nextBytes(StateBytes).map(Base64.urlEncode)
      yield AuthorizationRequest(
        redirectUri = redirectUri,
        codeVerifier = codeVerifier,
        state = state,
        jkt = proof.jkt,
        pushed = formOf(
          (List(
            "response_type" -> "code",
            "redirect_uri" -> redirectUri,
            "code_challenge" -> s256(codeVerifier),
            "code_challenge_method" -> "S256",
            "state" -> state,
            Dpop.Jkt.Parameter -> proof.jkt,
          ) ++ passedOn.flatten)*,
        ),
      )

    /** A named URI must be a registered one; with none named, the only registered one is used. */
    private def redirectUriOf(params: Params, client: NativeClient): IO[NativeError, String] =
      params.first("redirect_uri").flatMap:
        case Some(named) if client.redirectUris.contains(named) => ZIO.succeed(named)
        case Some(_) => ZIO.fail(NativeError.InvalidRequest("redirect_uri is not registered for this client"))
        case None =>
          client.redirectUris.toList match
            case Nil => ZIO.fail(NativeError.InvalidRequest("client has no registered redirect_uri"))
            case single :: Nil => ZIO.succeed(single)
            case _ => ZIO.fail(NativeError.InvalidRequest("redirect_uri is required - the client registered several"))

    /** Auth accepted the pushed request: the app gets what opens the system browser, and the
      * sealed blob it must present at `/native/complete`. Both end at the earlier of auth's
      * lifetime for the `request_uri` and this edge's `blob-ttl`, since a blob that outlived the
      * request it names would be good for nothing. */
    private def startResponse(
        client: NativeClient,
        authorization: AuthorizationRequest,
        answer: NativeAuthClient.Relayed,
    ): IO[NativeError | Throwable, Response] =
      for
        pushed <- ZIO.fromEither(answer.bodyAsString.fromJson[ParPushed])
          .mapError(reason => RuntimeException(s"auth's /par answered an unreadable body: $reason"))
        _ <- ZIO.fail(RuntimeException("auth's /par answered an unusable expires_in")).when(pushed.expiresIn <= 0)
        now <- Clock.instant
        lifetime = pushed.expiresIn.min(client.native.blobTtl.toSeconds)
        sealedBlob <- NativeBlob.seal(
          NativeBlob(
            version = NativeBlob.CurrentVersion,
            clientId = client.id,
            codeVerifier = authorization.codeVerifier,
            state = authorization.state,
            jkt = authorization.jkt,
            redirectUri = authorization.redirectUri,
            expiresAt = now.getEpochSecond + lifetime,
          ),
          sealingKey(client.native),
          securityService,
        )
        body = StartResponse(
          clientId = client.id,
          requestUri = pushed.requestUri,
          expiresIn = lifetime,
          authorizationEndpoint = (config.versolaUrl / "authorize").encode,
          state = authorization.state,
          blob = sealedBlob,
          tokenEndpoint = deviceUri(client.native, "token"),
          revocationEndpoint = deviceUri(client.native, "revoke"),
        )
      yield Response.json(body.toJson).addHeader(Header.CacheControl.NoStore)

    // ---- complete ------------------------------------------------------------------------

    /** The blob `/native/start` sealed, reopened and held to what it names: this client, its own
      * lifetime, the `state` the app came back with, and the authorization server edge pushed
      * to. Edge kept no record, so a blob failing any of these is a code worth nothing. */
    private def openBlob(params: Params, client: NativeClient): IO[NativeError, NativeBlob] =
      def refuse(reason: String) = NativeError.InvalidGrant(reason)
      for
        state <- params.mandatory("state")
        iss <- params.mandatory("iss")
        presented <- params.mandatory("blob")
        blob <- NativeBlob.open(presented, sealingKey(client.native), securityService)
          .mapError(_ => refuse("blob is not one this edge issued"))
        _ <- ensure(constantTimeEquals(blob.clientId, client.id), refuse("blob was issued for another client"))
        now <- Clock.instant
        _ <- ensure(now.getEpochSecond < blob.expiresAt, refuse("blob has expired"))
        _ <- ensure(constantTimeEquals(state, blob.state), refuse("state does not match the authorization request"))
        // Against auth's own `jwt.issuer` (native.issuer), not an assumed `versolaUrl`: taking
        // the two as equal is the RFC 9207 mix-up this check is there to catch.
        expectedIss = client.native.issuer(config.versolaUrl).encode
        _ <- ensure(
          constantTimeEquals(withoutTrailingSlash(iss), withoutTrailingSlash(expectedIss)),
          refuse("iss is not the authorization server the request was pushed to"),
        )
      yield blob

    // ---- proofs --------------------------------------------------------------------------

    /** RFC 9449 §4.3: a proof for `POST htu`. These are not resource requests, so no `ath`. */
    private def verifyProof(request: Request, htu: String, checkOwnNonce: Boolean): IO[NativeError, Dpop.Proof] =
      for
        header <- DpopVerifier.proofHeader(request).mapError:
          case DpopVerifier.Error.MultipleProofs =>
            NativeError.InvalidDpopProof("request must contain exactly one DPoP header")
          case _ => NativeError.InvalidDpopProof("request must carry a DPoP proof from the device key")
        algorithms <- dpopPolicy.allowedAlgorithms
        now <- Clock.instant
        proof <- Dpop.verify(
          token = header,
          keyPolicy = Dpop.KeyPolicy(algorithms, Dpop.KeyPolicy.MinRsaKeySize),
          expectedMethod = Method.POST,
          expectedUri = htu,
          now = now,
          iatLeeway = config.dpop.fold(DefaultIatLeeway)(_.iatLeeway),
        ).mapError(error => NativeError.InvalidDpopProof(error.toString))
        _ <- demandOwnNonce(proof, now).when(checkOwnNonce)
      yield proof

    /** RFC 9449 §9 / §4.3 step 10, as [[DpopVerifier]] applies it to the proxied path: where
      * central has this edge requiring a nonce the proof must carry one this edge issued, or a
      * caller already given a challenge walks past it by retrying without (§11.3). */
    private def demandOwnNonce(proof: Dpop.Proof, now: Instant): IO[NativeError, Unit] =
      ZIO.ifZIO(dpopPolicy.requireNonce)(
        for
          // `native` cannot be configured without `dpop` (`EdgeConfig.validated`), so this never dies.
          dpop <- ZIO.fromOption(config.dpop).orDieWith: _ =>
            IllegalStateException("native configured without dpop -- EdgeConfig.validated should have refused this")
          acceptable = proof.nonce.exists(DpopNonce.verify(dpop.nonceSalt, _, now, dpop.nonceTtl).isRight)
          _ <- ensure(acceptable, NativeError.NonceRequired(DpopNonce.issue(dpop.nonceSalt, now)))
        yield (),
        ZIO.unit,
      )

    /** Edge's own address for the start proof: the configured public origin and the path as
      * sent, never the inbound `Host`, which a hop could choose. Built as [[DpopVerifier]] builds
      * the `htu` of the proxied path. */
    private def edgeAddressOf(path: Path): String =
      config.edgeUrl.copy(path = Path.empty, queryParams = QueryParams.empty, fragment = None).encode + path.encode

    /** What the device signs its token and revocation proofs for: auth's mutual-TLS listener as auth names it. */
    private def deviceUri(native: EdgeConfig.Native, endpoint: String): String =
      withoutTrailingSlash(native.externalUrl.encode) + "/" + endpoint

    /** What auth is shown of the device's headers: its proof as sent, and at most one idempotency key. */
    private def forwardedHeaders(request: Request): IO[NativeError, Headers] =
      for
        sent = request.headers.toList.filter(h => NativeAuthClient.ForwardedHeaders(h.headerName.toLowerCase))
        _ <- ensure(
          sent.count(_.headerName.equalsIgnoreCase(IdempotencyKey)) <= 1,
          NativeError.InvalidRequest("Idempotency-Key must not be repeated"),
        )
      yield Headers(sent)

    // ---- small helpers -------------------------------------------------------------------

    /** The form of a request: `application/x-www-form-urlencoded` and no larger than
      * [[MaxFormBytes]], checked on the declared length and again on what is actually read.
      * Decoded with zio-http's [[QueryParams]] and not its `Form`, which joins a repeated name
      * into one value and so would hide the repeats the rules of [[Params]] refuse. */
    private def readParams(request: Request): IO[NativeError, Params] =
      val notAForm = NativeError.InvalidRequest("body must be application/x-www-form-urlencoded")
      val tooLarge = NativeError.InvalidRequest(s"body must not exceed $MaxFormBytes bytes")
      for
        _ <- ensure(isFormContentType(request), notAForm)
        _ <- ensure(request.header(Header.ContentLength).forall(_.length <= MaxFormBytes), tooLarge)
        bytes <- request.body.asStream.take(MaxFormBytes + 1L).runCollect.orElseFail(notAForm)
        _ <- ensure(bytes.length <= MaxFormBytes, tooLarge)
        decoded = QueryParams.decode(String(bytes.toArray, StandardCharsets.UTF_8), Charsets.Utf8)
      yield Params(decoded.map.toList.flatMap((name, values) => values.toList.map(name -> _)))

    /** The media type alone: parameters such as `charset` and the letter case do not matter. zio-http
      * leaves a header whose media type is not lower case unparsed, hence the raw value. */
    private def isFormContentType(request: Request): Boolean =
      request.rawHeader(Header.ContentType.name).exists: value =>
        value.takeWhile(_ != ';').trim.equalsIgnoreCase(FormMediaType)

    private def formOf(fields: (String, String)*): Form =
      Form(fields.map((name, value) => FormField.simpleField(name, value))*)

    private def ensure(holds: Boolean, otherwise: => NativeError): IO[NativeError, Unit] =
      ZIO.cond(holds, (), otherwise)

    private def sealingKey(native: EdgeConfig.Native): SecretKey = SecretKeySpec(native.blobKey, "AES")

    /** RFC 7636 §4.2 `S256`, the only method FAPI 2.0 §5.3.2.2 admits. */
    private def s256(verifier: String): String =
      Base64.urlEncode(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)))

    private def withoutTrailingSlash(value: String): String = value.stripSuffix("/")

    private def constantTimeEquals(a: String, b: String): Boolean =
      MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8))
