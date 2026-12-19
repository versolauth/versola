package versola.oauth.session

import versola.oauth.client.model.{ClientId, ScopeToken}
import versola.oauth.model.{Cnf, RefreshToken}
import versola.oauth.revocation.RevocationTerms
import versola.oauth.session.model.{
  EndedSession,
  PriorSession,
  PublicSessionId,
  RefreshAlreadyExchanged,
  RefreshTokenFamilyId,
  RefreshTokenRecord,
  RevokedFamily,
  SessionId,
  SessionRecord,
  StoredSession,
}
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.MAC
import zio.*

import java.time.Instant

/** What changes a session, ends one, or issues a refresh token writes rows that travel with the user, and fails with [[DepartureRefusal]]
  * when the user is leaving this cell or has left it: the check is made inside the transaction, under the lock the start of a move
  * takes, and nothing is written (see [[versola.user.UserRepository]]). A browser session travels with its user (versolauth/versola#1051), so
  * every write of one is behind it: its creation, ending, the slide of its idle expiry and the registration of a client on it. */
trait SessionRepository:
  /** Creates a new session in a single transaction.
   *  When `priorSession` is provided the INSERT and prior-session handling are atomic.
   *  [[PriorSession.Invalidate]] expires the prior session and all its refresh tokens.
   *  [[PriorSession.MigrateTokens]] expires the prior session but re-parents its refresh
   *  tokens to the new session with updated auth context.
   *
   *  Always behind the check for `session.userId`, with or without a prior session: a session made for a user that is leaving would
   *  be purged with the rest, or, made after the purge, left behind in the cell the user has gone from.
   */
  def create(
      id: MAC.Of[SessionId],
      session: SessionRecord,
      ttl: Duration,
      idleTtl: Option[Duration],
      priorSession: Option[PriorSession],
  ): IO[Throwable | DepartureRefusal, Unit]

  def findSession(id: MAC.Of[SessionId]): Task[Option[SessionRecord]]

  /** The user a session belongs to, by the id that travels in logout hints and front-channel URIs; none for a session that is not
    * here. Asked before a logout ends it, so that a user who is leaving this cell is not touched (versolauth/versola#1051). */
  def findSessionOwner(publicId: PublicSessionId): Task[Option[UserId]]

  /** What a silent authorization writes on the session it is answered from, in one transaction under the fence of `userId` (the session's
    * user, as the caller read it): slides the idle expiry forward by `idleTtl` when it is given (a no-op for a session created without an
    * idle window), and registers `clientId` as logged in on it, so that it can be notified on front/back-channel logout (idempotent: a no-op
    * if the client is already registered). Nothing of a session of another user, or of one that has ended, is written.
    *
    * One transaction and not two statements, so the fence costs one lock and one read of `user_departures` for both writes. Fails with
    * [[DepartureRefusal]], writing nothing, when the user is leaving this cell or has left it. */
  def touch(id: MAC.Of[SessionId], userId: UserId, clientId: ClientId, idleTtl: Option[Duration]): IO[Throwable | DepartureRefusal, Unit]

  /** The user's live sessions, newest first, each with its idle expiry. */
  def findByUserId(
      userId: UserId,
  ): Task[List[StoredSession]]

  /** The user's sessions that are no longer live but not yet swept (see [[EndedSession]]). */
  def findEndedByUserId(
      userId: UserId,
  ): Task[List[EndedSession]]

  /** Every currently-live refresh token issued to a user, for admin-panel display. Looked up
    * directly by `user_id` rather than through the user's sessions: a refresh token's expiry
    * is fixed at issuance (180 days by default) while a session's is not tied to it, so a token routinely outlives the
    * session it was issued under, and one whose session has already expired (or been swept)
    * must still show up here.
    */
  def findRefreshTokensByUserId(
      userId: UserId,
  ): Task[List[RefreshTokenRecord]]

  /** Atomically expires all active sessions and refresh tokens for the given user,
   *  returning the sessions that were invalidated so callers (e.g. admin-panel
   *  force-logout) can fan out back-channel logout to their participating clients
   *  without a separate lookup. Intended for admin-panel use (e.g. force-logout).
   *
   *  Reaches refresh_tokens by user_id directly rather than through the sessions just
   *  expired above -- a token can be live long after its session expired (see
   *  [[findRefreshTokensByUserId]]), and force-logout has to revoke those too.
   *
   *  Records `sub:<user>` bounded at this call's own `now` in the same transaction, whether or
   *  not a session was live: a user can hold access tokens whose session has already expired. */
  def invalidateByUserId(
      userId: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, List[SessionRecord]]

  /** Expires in place every live refresh token `clientId` holds for the user -- the client's
    * offline access, revoked by an administrator. Sessions are left alone: the user stays
    * signed in, and the client can obtain a new grant by sending them through `/authorize`
    * again.
    *
    * Records `fam:<family>` for every family it ends, in the same transaction and under the family's
    * lock, so the access tokens those grants already issued stop being accepted too. Returns the
    * families, for the caller to tell the client's back channel; none when nothing was live. */
  def revokeRefreshTokensByUserAndClient(
      userId: UserId,
      clientId: ClientId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, List[RefreshTokenFamilyId]]

  /** The three ways of ending one session below record `sid:<its public id>` in the same
    * transaction, and only when a session was actually ended: ending one that is gone already
    * says nothing new about the tokens issued under it. */
  def invalidate(id: MAC.Of[SessionId], revocation: RevocationTerms): IO[Throwable | DepartureRefusal, Option[SessionRecord]]

  /** [[invalidate]] for a caller that has read the session's user in the same request (logout reads it to ask whether the user is leaving):
    * the user is not read again, and nothing of any other user is written. */
  def invalidateOwned(
      id: MAC.Of[SessionId],
      owner: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[SessionRecord]]

  def invalidateByPublicId(
      publicId: PublicSessionId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[(MAC.Of[SessionId], SessionRecord)]]

  /** [[invalidateByPublicId]] for a caller that has read the session's user, as [[invalidateOwned]]. */
  def invalidateByPublicIdOwned(
      publicId: PublicSessionId,
      owner: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[(MAC.Of[SessionId], SessionRecord)]]

  def invalidateByPublicIdForUser(
      publicId: PublicSessionId,
      userId: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Boolean]

  /** Issues `refreshToken`. With `previous` set this is a rotation: the presented token is
    * retired in place and the new one joins its family, both under the family's advisory
    * lock, so a rotation cannot interleave with a [[revokeFamily]] and leave its successor
    * behind.
    * Fails with `RefreshAlreadyExchanged` when the presented token was already retired --
    * either sequentially or by a concurrent request that won the lock first.
    *
    * `idempotencyKey` is recorded against the token being retired, so that the exchange can
    * be recognised later if the client repeats it -- see [[findIdempotentRetry]].
    *
    * `record.familyId` starts a family and is read only when `previous` is empty. A rotation
    * takes the family off the row it retires instead: that row is read under the family lock
    * in the same statement, so the successor cannot be filed under a family the caller read
    * before the chain moved.
    */
  def createRefreshToken(
      refreshToken: MAC.Of[RefreshToken],
      previous: Option[MAC.Of[RefreshToken]],
      record: RefreshTokenRecord,
      idempotencyKey: Option[MAC],
  ): IO[Throwable | RefreshAlreadyExchanged | DepartureRefusal, Unit]

  /** [[createRefreshToken]] for a rotation, where `previous` is a token a move of the user brought from another cell: it is retired at its
    * first use here, and the retired row records that it was retired so (`retired_by_carry_over`), which is what [[findCarriedRetirementTip]]
    * reads. Nothing else sets it, so the rule it serves cannot be reached for a row an ordinary rotation or a revocation ended. */
  def createRefreshTokenInPlaceOfCarried(
      refreshToken: MAC.Of[RefreshToken],
      previous: MAC.Of[RefreshToken],
      record: RefreshTokenRecord,
      idempotencyKey: Option[MAC],
  ): IO[Throwable | RefreshAlreadyExchanged | DepartureRefusal, Unit]

  /** The live tip of the family of a bound token that carry-over retired ([[createRefreshTokenInPlaceOfCarried]]), with its id: for a client
    * that presents the carried token again, after a response it never saw or in a race with the request that retired it. A bound token is
    * never rotated otherwise, so such a repeat is not a leak, and the caller answers it from the tip, after the presenter has proven the
    * tip's key as for any bound refresh.
    *
    * `None` for a token that is not a retired, bound, carried one of `clientId` (unknown, live, retired by an ordinary rotation, retired by a
    * revocation, a bearer token, another client's), and for a family with no live tip left: each of them is read as before. */
  def findCarriedRetirementTip(
      token: MAC.Of[RefreshToken],
      clientId: ClientId,
  ): Task[Option[(MAC.Of[RefreshToken], RefreshTokenRecord)]]

  /** Resolves a repeat of an exchange that already happened, for a client that never received
    * its response. Returns the family's live tip, with its id, so the caller can continue the
    * chain from there: the original response -- and the token inside it -- is not recoverable,
    * only re-minted.
    *
    * Returns `None` unless the family's most recent exchange was made by this client carrying
    * this exact key, and left a live tip behind. Only one row in a family holds a key at a
    * time -- [[createRefreshToken]] moves it onto whichever token it retires -- so matching it
    * is the same as asking whether the chain has moved on since. It has not while the client
    * is still retrying, however many times; it has the moment the client gets through and
    * refreshes under a new key, at which point the old one stops being honoured with nothing
    * needing to expire or be cleared.
    *
    * A caller holding the token but not the key still reads as a replay, which is what keeps
    * this from weakening reuse detection.
    */
  def findIdempotentRetry(
      token: MAC.Of[RefreshToken],
      clientId: ClientId,
      idempotencyKey: MAC,
  ): Task[Option[(MAC.Of[RefreshToken], RefreshTokenRecord)]]

  def findToken(token: MAC.Of[RefreshToken]): Task[Option[RefreshTokenRecord]]

  /** The user a retired (rotated away) token of `clientId` belongs to, as [[revokeFamily]] would find the family of; none when
    * the token is not a retired one of that client. Asked before a replay revokes the family, so that a user who is leaving this
    * cell is not touched (versolauth/versola#1051). */
  def findRetiredTokenOwner(token: MAC.Of[RefreshToken], clientId: ClientId): Task[Option[UserId]]

  /** Revokes the whole rotation family of an already-retired `token`, i.e. one presented
    * after it was exchanged for its successor. That is a proven leak -- to whoever stole it,
    * or back to its rightful owner after a thief's exchange won the race -- so no member of
    * the family can be trusted anymore, however many generations have passed since.
    *
    * Every member is expired in place (collected by the cleanup manager's `expires_at` sweep
    * like any other expiry in this table, rather than deleted inline). The family's id comes
    * back with it, since that -- not a list of the access tokens its generations issued, which
    * this table does not keep -- is what the revocation names: `fam:<family>`, recorded in the
    * same transaction, and the caller's push to the client's back channel.
    *
    * `owner` is the user of the retired token, as [[findRetiredTokenOwner]] read it: the caller asks it first to refuse a user who is leaving, and
    * is not read again here. A token of another user finds nothing.
    *
    * Returns `None` when `token` is not a retired member of a family owned by `clientId`:
    * unknown, still live, or belonging to someone else. Scoping to `clientId` keeps one
    * client from using another's retired token as an oracle to kill a family it does not own.
    */
  def revokeFamily(
      owner: UserId,
      token: MAC.Of[RefreshToken],
      clientId: ClientId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Option[RevokedFamily]]

  /** Refreshes a sender-constrained (DPoP-bound) token in place: narrows `scope` to what this
    * refresh was granted, without rotating. The expiry is fixed at issuance and is never
    * touched here, so a refresh that does not narrow the grant writes nothing. Rotation exists to detect a
    * stolen token being used; a bound token cannot be used by whoever copied it, so the chain,
    * its retained generations and the idempotency key that makes rotation retryable are all
    * unnecessary here.
    *
    * `scope` is `Some` only when this refresh actually narrowed the grant. A narrowing has to
    * outlive the request that asked for it (RFC 6749 §6), or the next refresh -- which names
    * no scope of its own -- would hand back what the client just dropped; this row is the
    * grant's only record, so leaving it alone would keep the wider scope authoritative. When
    * the request named no scope, or named the one already stored, the stored value is already
    * correct and writing it buys a row version for nothing.
    *
    * `cnf` is `Some` only when this refresh re-bound the grant: the whole confirmation the row
    * carries from now on, written by the statement that renews it. The one case is a client
    * registered by an edge-group name refreshing with another certificate of its group (RFC 8705
    * §7.1; `OAuthTokenService` decides it, this only stores what it is given). `None` leaves the
    * stored confirmation alone, which is every other refresh.
    *
    * `userId` is the user of the token, which the caller has read with it: a refresh that writes is behind the check for that user, and
    * one that writes nothing (no narrowing, no re-binding) is not, as it changes no row.
    *
    * Returns false when the token is gone, expired or retired. That is checked on every call,
    * including the one that writes nothing, because revocation works by setting `expires_at`
    * to now: the caller's earlier read can be stale by the time it gets here.
    */
  def renewBoundToken(
      token: MAC.Of[RefreshToken],
      userId: UserId,
      scope: Option[Set[ScopeToken]],
      cnf: Option[Cnf],
  ): IO[Throwable | DepartureRefusal, Boolean]

  /** Revokes the chain the first exchange of a replayed authorization code started, named by
    * the family the code committed to. Nothing beyond the code row is needed to find it, which
    * is the point: the replaying caller presents no token of that chain, and the tokens it
    * issued are not recorded anywhere for the code to point at.
    *
    * Also what a client's `/revoke` of a refresh token ends: every row of the family, retired
    * generations included, since any of them could be the one in the wrong hands. Records
    * `fam:<family>` in the same transaction, naming `userId`, the user of the family, so that the record
    * travels with the user when they move to another cell.
    */
  def deleteByFamily(
      familyId: RefreshTokenFamilyId,
      userId: UserId,
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Unit]
