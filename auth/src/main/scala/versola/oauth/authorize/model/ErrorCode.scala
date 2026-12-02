package versola.oauth.authorize.model

private[authorize] type ErrorCode = ErrorCode.Type

private[authorize] object ErrorCode:
  opaque type Type <: String = String

  val InvalidRequest: ErrorCode = "invalid_request"
  val InvalidClient: ErrorCode = "invalid_client"
  val UnsupportedResponseType: ErrorCode = "unsupported_response_type"
  val UnauthorizedClient: ErrorCode = "unauthorized_client"
  val InvalidScope: ErrorCode = "invalid_scope"
  val LoginRequired: ErrorCode = "login_required"
  val ConsentRequired: ErrorCode = "consent_required"
  val InteractionRequired: ErrorCode = "interaction_required"
  val AccessDenied: ErrorCode = "access_denied"
  val UnmetAuthenticationRequirements: ErrorCode = "unmet_authentication_requirements"
  val InvalidTarget: ErrorCode = "invalid_target"
  val InvalidAuthorizationDetails: ErrorCode = "invalid_authorization_details"
  val InvalidRequestObject: ErrorCode = "invalid_request_object"
  val InvalidDpopProof: ErrorCode = "invalid_dpop_proof"
  val UseDpopNonce: ErrorCode = "use_dpop_nonce"
  val TemporarilyUnavailable: ErrorCode = "temporarily_unavailable"
