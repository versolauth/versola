package versola.oauth.authorize.model

import versola.oauth.client.model.{Acr, AuthorizationDetail, ClientId, ResourceUri, ScopeToken}
import versola.oauth.model.UserAgentCookiePayload
import versola.oauth.model.{CodeChallenge, CodeChallengeMethod, Nonce, State}
import versola.oauth.session.model.SessionId
import versola.oauth.userinfo.model.RequestedClaims
import versola.util.{Email, Phone, RoutingKey}
import zio.http.URL
import zio.json.EncoderOps
import zio.prelude.{NonEmptyList, NonEmptySet}

private[authorize] case class AuthorizeRequest(
    clientId: ClientId,
    redirectUri: URL,
    scope: Set[ScopeToken],
    state: Option[State],
    codeChallenge: Option[CodeChallenge],
    codeChallengeMethod: Option[CodeChallengeMethod],
    responseType: NonEmptySet[ResponseTypeEntry],
    /** Where the authorization response is placed, and whether it is signed (JARM); resolved
      * from `response_mode`, or from the response type when the parameter was absent. */
    responseMode: ResponseMode,
    requestedClaims: Option[RequestedClaims],
    uiLocales: Option[List[String]],
    nonce: Option[Nonce],
    userAgent: Option[String],
    userAgentCookie: Option[UserAgentCookiePayload],
    prompt: Set[Prompt],
    maxAge: Option[Long],
    acrValues: Option[NonEmptyList[Acr]],
    sessionId: Option[SessionId],
    loginHint: Option[Either[Email, Phone]],
    idTokenHint: Option[String],
    /** RFC 8707 `resource` parameter(s), canonicalized for the access-token `aud` claim. */
    resources: List[ResourceUri],
    /** RFC 9396 `authorization_details`, validated against the tenant's type registry; `None`
      * when the parameter was absent, distinct from an empty list (which the parameter itself
      * disallows). */
    authorizationDetails: Option[List[AuthorizationDetail]],
    /** RFC 9449 §10 `dpop_jkt`: the thumbprint of the key the client says it will redeem the
      * code against. `None` when the parameter was absent, which leaves redemption open to
      * any key (or none). */
    dpopJkt: Option[String],
    ip: Option[String],
    /** The cell the session cookie of the browser names, where the cookie is a valid one of this deployment: a hint of where the session lives. */
    sessionCell: Option[RoutingKey.CellId],
):
  def promptNone: Boolean = prompt.contains(Prompt.none)
  def promptLogin: Boolean = prompt.contains(Prompt.login)
  def promptConsent: Boolean = prompt.contains(Prompt.consent)
  def isHybrid: Boolean = responseType.contains(ResponseTypeEntry.IdToken)

  /** What this request asks for as the parameters of `/authorize` that produce it again, for a request that is handed to the cell that holds the
    * browser's session (purpose `sso`). A pushed request or a request object is already resolved in it, so what is written here is the request itself.
    * The session is not written: it is the cookie, which the cell it is handed to is sent as the browser's own. */
  def parameters: Map[String, List[String]] =
    def one(name: String, value: Option[String]) = value.map(name -> List(_))
    List(
      one("client_id", Some(clientId)),
      one("redirect_uri", Some(redirectUri.encode)),
      one("response_type", Some(if isHybrid then "code id_token" else "code")),
      one(ResponseMode.Parameter, Some(responseMode.parameterValue)),
      one("scope", Option.when(scope.nonEmpty)(scope.toList.map(identity[String]).sorted.mkString(" "))),
      one("state", state.map(identity[String])),
      one("code_challenge", codeChallenge.map(identity[String])),
      one("code_challenge_method", codeChallengeMethod.map(_.toString)),
      one("nonce", nonce.map(identity[String])),
      one("claims", requestedClaims.map(_.toJson)),
      one("ui_locales", uiLocales.filter(_.nonEmpty).map(_.mkString(" "))),
      one("prompt", Option.when(prompt.nonEmpty)(prompt.toList.map(_.toString).sorted.mkString(" "))),
      one("max_age", maxAge.map(_.toString)),
      one("acr_values", acrValues.map(_.toList.map(identity[String]).mkString(" "))),
      one("login_hint", loginHint.map(_.merge)),
      one("id_token_hint", idTokenHint),
      one("authorization_details", authorizationDetails.map(_.toJson)),
      one("dpop_jkt", dpopJkt),
      Option.when(resources.nonEmpty)("resource" -> resources.map(identity[String])),
    ).flatten.toMap
