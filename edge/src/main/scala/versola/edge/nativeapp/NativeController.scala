package versola.edge.nativeapp

import versola.util.http.Controller
import zio.{IO, ZIO}
import zio.http.*
import zio.json.*

/** The four native routes, all `POST`. Each hands the request to [[NativeService]]; a
  * [[NativeError]] becomes the response it stands for, and anything else fails the handler and is
  * left to the application's generic error handling. */
object NativeController extends Controller:
  type Env = NativeService

  override val routes: Routes[Env, Throwable] =
    def post(segment: String)(call: (NativeService, String, Request) => IO[NativeError | Throwable, Response]) =
      Method.POST / "native" / segment / string("clientId") ->
        handler((clientId: String, request: Request) => serve(call(_, clientId, request)))

    Routes(
      post("start")(_.start(_, _)),
      post("complete")(_.complete(_, _)),
      post("token")(_.refresh(_, _)),
      post("revoke")(_.revoke(_, _)),
    )

  /** A [[NativeError]] becomes its response; any other failure is left to the generic handler. */
  private def serve(call: NativeService => IO[NativeError | Throwable, Response]): ZIO[NativeService, Throwable, Response] =
    ZIO.serviceWithZIO[NativeService](call).catchAll:
      case refusal: NativeError => ZIO.succeed(render(refusal))
      case failure: Throwable => ZIO.fail(failure)

  /** Every refusal is `no-store`: none of them is an answer an intermediary should keep. */
  def render(error: NativeError): Response =
    val rendered = error match
      // Never cached: a 404 here says which client ids this edge fronts, and a copy kept by an
      // intermediary would go on denying a client after it is created.
      case NativeError.UnknownClient => Response.notFound
      case NativeError.InvalidRequest(description) => oauthError("invalid_request", description)
      case NativeError.UnsupportedGrantType =>
        oauthError("unsupported_grant_type", "only refresh_token is served here")
      case NativeError.InvalidDpopProof(description) => oauthError("invalid_dpop_proof", description)
      case NativeError.InvalidGrant(description) => oauthError("invalid_grant", description)
      // RFC 9449 §9: the same challenge as the proxied path's use_dpop_nonce, a bare 401.
      case NativeError.NonceRequired(nonce) =>
        Response.status(Status.Unauthorized)
          .addHeader(Header.Custom("WWW-Authenticate", """DPoP error="use_dpop_nonce""""))
          .addHeader(Header.Custom("DPoP-Nonce", nonce))
      // No body, and the same fields as the other refusals of the rate limiter (`AddressLimit`):
      // what a caller can act on is in the headers.
      case NativeError.RateLimited(retryAfterSeconds, headers) =>
        Response.status(Status.TooManyRequests)
          .addHeader(Header.Custom("Retry-After", retryAfterSeconds.toString))
          .addHeaders(Headers(headers.map((name, value) => Header.Custom(name, value))))
    rendered.addHeader(Header.CacheControl.NoStore)

  /** RFC 6749 §5.2 error object. */
  private final case class OAuthError(error: String, @jsonField("error_description") errorDescription: Option[String])

  private given JsonEncoder[OAuthError] = DeriveJsonEncoder.gen[OAuthError]

  private def oauthError(error: String, description: String): Response =
    Response.json(OAuthError(error, Some(description)).toJson).status(Status.BadRequest)
