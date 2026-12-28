package versola.edge.model

import zio.Duration

case class OAuthClient(
    id: ClientId,
    credential: ClientCredential,
    permissions: Set[PermissionId],
    /** How long the access tokens this client is issued stay valid. Edge never sees a token's
      * `iat`, so this is what bounds how long a revocation of one has to be remembered. */
    accessTokenTtl: Duration,
    /** RFC 9101 §10.5: the authorization request must arrive as a signed request object, so
      * edge signs one instead of sending plain query parameters. */
    requireSignedRequestObject: Boolean,
    /** RFC 9126 §6.2: the authorization request must be pushed to `/par` first, so edge
      * redirects the browser to a `request_uri` rather than to the request itself. */
    requirePushedAuthorizationRequests: Boolean,
    applicationType: ApplicationType,
    redirectUris: Set[String],
):
  /** Whether edge can act for this client on the native endpoints: a native app whose
    * credential is a certificate. Central allows a native client no other method
    * (`tls_client_auth` only), so holding the certificate is the whole test; a client with any
    * other credential is not one edge fronts. */
  def isEdgeFrontedNative: Boolean =
    applicationType == ApplicationType.native && (credential match
      case ClientCredential.MutualTls(_) => true
      case ClientCredential.ClientSecret(_) | ClientCredential.PrivateKeyJwt(_) => false)
