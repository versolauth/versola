package versola.oauth.session.model

import versola.oauth.client.model.{Acr, AuthMethodRef}
import versola.oauth.revocation.RevocationTerms
import versola.util.MAC

import java.time.Instant

/** What to do with the prior session (and its refresh tokens) when creating a new session. */
enum PriorSession:
  def id: MAC.Of[SessionId]

  /** Expire the prior session and all its refresh tokens. Use for true re-authentication
   *  (prompt=login, account switch) where the old credential must be fully invalidated.
   *
   *  When the prior session is another user's (an account switch), the revocation of the access tokens issued under it is
   *  recorded with `revocation`, in the same transaction: that person's session is over, as after a logout. A session of the
   *  same user is continued by the new one (the relying parties are carried over), so its access tokens are left to expire. */
  case Invalidate(id: MAC.Of[SessionId], revocation: RevocationTerms)

  /** Expire the prior session but re-parent its refresh tokens to the new session,
   *  updating their auth context (amr, authTime, acr) to reflect the step-up.
   *  Use when the client holds refresh tokens on-device (offline_access scope). */
  case MigrateTokens(
      id: MAC.Of[SessionId],
      amr: Set[AuthMethodRef],
      authTime: Instant,
      acr: Option[Acr],
  )
