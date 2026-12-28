package versola.loadgen.seed

import versola.loadgen.provision.CampaignBlueprint
import zio.Duration

/** What a seeded warm session needs besides the user itself (dev spec §10 step 6).
  *
  * @param audience
  *   the resolved resource URIs every campaign client is audience-listed on. This is what auth
  *   stores in `refresh_tokens.audience`: resource URIs, not client ids.
  * @param scope
  *   [[CampaignBlueprint.scopes]], which always includes `offline_access`
  * @param refreshTokenTtl
  *   the session model's `session.refresh-token-ttl`; a warm token expires this long after it is
  *   seeded
  * @param names
  *   the client ids, namespaced when the campaign is. A warm token is bound to the client it was
  *   issued to: one seeded for `mobile-otp` is refused with `invalid_grant` when the driver
  *   refreshes as `fapi-mobile-otp`.
  */
case class WarmSessionConfig(
    audience: List[String],
    scope: List[String],
    refreshTokenTtl: Duration,
    names: CampaignBlueprint.Names,
)

/** The secret and identifier material behind one seeded refresh token.
  *
  * None of it is derived from the user id: a MAC key must not be reconstructable from a value
  * that sits in a table next to it.
  *
  * @param rawToken
  *   32 random bytes; the driver presents them verbatim as the `refresh_token`
  * @param tokenMac
  *   auth's refresh-token MAC of [[rawToken]], which auth recomputes on presentation and looks up
  *   as `refresh_tokens.id`
  * @param sessionMac
  *   MAC, under the sessions secret, of a separately drawn raw session id. The raw id is thrown
  *   away: a refresh exchange never reads it back.
  * @param familyId
  *   16 random bytes
  * @param publicSessionId
  *   16 random bytes, for observability only
  * @param dpopJkt
  *   the RFC 7638 thumbprint of the DPoP key [[versola.loadgen.protocol.DpopKeyPool.keyFor]]
  *   assigns this user, written as `refresh_tokens.cnf = {"jkt": ...}`; `None` on a bearer
  *   campaign. Without it a tenant that requires a sender-constrained refresh refuses the
  *   unbound row outright.
  */
case class RefreshTokenMaterial(
    rawToken: Array[Byte],
    tokenMac: Array[Byte],
    sessionMac: Array[Byte],
    familyId: Array[Byte],
    publicSessionId: Array[Byte],
    dpopJkt: Option[String],
)
