package versola.oauth.mtls

import versola.oauth.AuthMetrics
import versola.oauth.mtls.EdgeCertificateTrust.RelayRefusal
import versola.util.ClientAnchorTrust
import versola.util.http.Observability
import zio.ZIO
import zio.http.{Body, Handler, Header, Headers, MediaType, Method, Request, Response, Routes, Status}
import zio.json.EncoderOps
import zio.json.ast.Json

import java.security.cert.X509Certificate

/** The way in for a client certificate an edge relays (RFC 9440 `Client-Cert`), and the refusal of that field everywhere
  * else on the mutual-TLS listener.
  *
  * A relayed request says two things, and they are answered differently:
  *
  *  - what the sender is. Not an edge, an edge central does not let relay, one whose certificate is older than central
  *    allows, a cell whose knowledge of all that is too old, a field the edge wrote wrongly or not at all. None of it is
  *    the client's doing, and the client must not be told its credentials are bad: the answer is `503` with
  *    `relay_refused`, which the edge turns into its own `503`. Something that is not an edge at all is answered as if
  *    the path did not exist;
  *  - what the client presented. A certificate this cell's own anchors do not lead to is the client's fault, and is
  *    answered as the endpoint answers a failed client authentication.
  *
  * Only a request that passes both runs the endpoint, with [[RelayedCaller]] set for its length.
  */
object RelayedCertificates:
  type Env = EdgeCertificateTrust & ClientAnchorTrust

  /** The path the relayed endpoints are nested under on the mutual-TLS listener. */
  val Prefix = "relayed"

  /** What an edge is told when the fault is on the sender's side. Not an OAuth error code on purpose: it is never
    * handed to a client. */
  val RelayRefused = "relay_refused"

  private val UserInfoPath = s"/$Prefix/userinfo"
  private val Accepted = "accepted"
  private val Untrusted = "client_certificate_untrusted"
  private val UnknownEdge = "unknown"
  private val OutsideRelayPath = "outside_relay_path"

  /** Runs each of `routes` only for a request an edge relayed with a client certificate this cell trusts.
    *
    * Outside the relayed throttle: a relayed request is limited by the certificate it carries, and that certificate is
    * believed only once the sender is known to be an edge.
    */
  def gate[R <: Env, Err](routes: Routes[R, Err]): Routes[R, Err] =
    Routes.fromIterable(
      routes.routes.map: route =>
        val userInfo = route.routePattern.pathCodec.render == UserInfoPath
        route.transform[R](handler => guarded(handler, userInfo)),
    )

  /** Refuses a request that carries `Client-Cert` or `Client-Cert-Chain` (RFC 9440 §4): on the routes a client reaches
    * directly the certificate is the TLS session's, and the field there is either a mistake or an attempt to have it
    * believed. Refused and not ignored, so that a field nothing reads today cannot become one something reads tomorrow. */
  def refuseField[R, Err](routes: Routes[R, Err]): Routes[R, Err] =
    routes.transform[R]: handler =>
      Handler.scoped[R]:
        Handler.fromFunctionZIO[Request]: request =>
          if ClientCertHeader.present(request.headers) then
            AuthMetrics.clientCertificateRelayed(
              edge = UnknownEdge,
              outcome = OutsideRelayPath,
            ) *> Observability.setError("invalid_request", Some("client_cert_field_not_accepted")).as(
              json(
                status = Status.BadRequest,
                error = "invalid_request",
                description = Some("The Client-Cert field is not accepted on this endpoint"),
              ),
            )
          else handler(request)

  private def guarded[R <: Env](
      handler: Handler[R, Response, Request, Response],
      userInfo: Boolean,
  ): Handler[R, Response, Request, Response] =
    Handler.scoped[R]:
      Handler.fromFunctionZIO[Request]: request =>
        request.remoteCertificate match
          case Some(session: X509Certificate) =>
            ZIO.serviceWithZIO[EdgeCertificateTrust](_.relayerOf(session)).flatMap:
              case Left(RelayRefusal.NotAnEdge) => notAnEdge
              case Left(refusal) =>
                // past `NotAnEdge` the certificate is one the edges' issuer signed for an edge central knows, so the
                // name in it is one of a known set and can be a label
                senderFault(edge = EdgeCertificateTrust.edgeIdOf(session).getOrElse(UnknownEdge), code = refusal.code)
              case Right(relayer) =>
                // which edge vouched for the certificate is part of every line a relayed request leaves, refused or served
                Observability.setRelayedBy(relayer.edgeId) *> (ClientCertHeader.read(request.headers) match
                  case Left(problem) => senderFault(edge = relayer.edgeId, code = problem.code)
                  // A certificate that names an edge or an edge group is an edge's credential, presented by the edge
                  // itself on its own connection. Relayed, it is nobody's, whichever issuer signed it: the check of the
                  // anchors refuses those of the edge issuers this cell names, and this holds for one it no longer names.
                  case Right(certificate) if EdgeCertificateTrust.namesEdgeIdentity(certificate) =>
                    AuthMetrics.clientCertificateRelayed(edge = relayer.edgeId, outcome = Untrusted) *>
                      untrusted(userInfo, "the certificate names an edge identity")
                  case Right(certificate) =>
                    ZIO.serviceWithZIO[ClientAnchorTrust](_.check(certificate)).flatMap:
                      case Left(reason) =>
                        AuthMetrics.clientCertificateRelayed(edge = relayer.edgeId, outcome = Untrusted) *>
                          untrusted(userInfo, reason)
                      case Right(()) =>
                        AuthMetrics.clientCertificateRelayed(edge = relayer.edgeId, outcome = Accepted) *>
                          RelayedCaller.during(
                            RelayedCaller(edgeId = relayer.edgeId, certificate = certificate, relayTenantIds = relayer.relayTenantIds),
                          )(handler(request)))
          case _ => notAnEdge

  private val notAnEdge: ZIO[Any, Nothing, Response] =
    AuthMetrics.clientCertificateRelayed(edge = UnknownEdge, outcome = RelayRefusal.NotAnEdge.code) *>
      Observability.setError("not_found", Some(RelayRefusal.NotAnEdge.code)).as(Response.notFound)

  private def senderFault(edge: String, code: String): ZIO[Any, Nothing, Response] =
    AuthMetrics.clientCertificateRelayed(edge = edge, outcome = code) *>
      Observability.setError(RelayRefused, Some(code)).as(json(status = Status.ServiceUnavailable, error = RelayRefused, description = None))

  /** The client's certificate is not one this cell trusts: what the endpoint itself says of a client it could not
    * authenticate (RFC 6749 §5.2), and for `/userinfo` of a token it does not accept (RFC 6750 §3). */
  private def untrusted(userInfo: Boolean, reason: String): ZIO[Any, Nothing, Response] =
    if userInfo then
      Observability.setError("invalid_token", Some(s"$Untrusted: $reason")).as(
        Response
          .status(Status.Unauthorized)
          .addHeader(
            Header.WWWAuthenticate.Bearer(
              realm = "UserInfo",
              error = Some("invalid_token"),
              errorDescription = Some("The access token is invalid or expired"),
            ),
          ),
      )
    else
      Observability.setError("invalid_client", Some(s"$Untrusted: $reason")).as(
        json(status = Status.Unauthorized, error = "invalid_client", description = Some("Client authentication failed")),
      )

  private def json(status: Status, error: String, description: Option[String]): Response =
    val fields = ("error" -> Json.Str(error)) :: description.map(text => "error_description" -> Json.Str(text)).toList
    Response(
      status = status,
      headers = Headers(Header.ContentType(MediaType.application.json), Header.CacheControl.NoStore),
      body = Body.fromString(Json.Obj(fields*).toJson),
    )

  /** The routes of `routes` a relayed request can be for: PAR's answer to a wrong method is the direct endpoint's and is
    * not repeated under the prefix. */
  def relayable[R, Err](routes: Routes[R, Err]): Routes[R, Err] =
    Routes.fromIterable(routes.routes.filterNot(_.routePattern.method == Method.ANY))
