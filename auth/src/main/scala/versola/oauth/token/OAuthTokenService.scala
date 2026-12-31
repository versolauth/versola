package versola.oauth.token

import versola.audit.AuditSupport.*
import versola.audit.{AuditSupport, AuthActors, AuthAuditDetails, AuthAuditKinds}
import versola.oauth.AuthMetrics
import versola.oauth.client.model.{
  AuthorizationDetail,
  ClientCredentials,
  ClientId,
  ClientIdWithSecret,
  OAuthClientRecord,
  ResourceUri,
  ScopeToken,
  TenantId,
}
import versola.oauth.client.{AuthorizationDetailResolver, OAuthConfigurationService, ResourceResolver}
import versola.oauth.clientauth.{AuthenticatedEndpoint, ClientAuthentication}
import versola.oauth.model.{AccessToken, AuthorizationCodeRecord, Cnf, RefreshToken}
import versola.oauth.mtls.ClientCertificate
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.revoke.AccessTokenRevocationService
import versola.oauth.session.SessionRepository
import versola.oauth.session.model.{RefreshAlreadyExchanged, RefreshTokenFamilyId, RefreshTokenRecord, WithTtl}
import versola.oauth.token.model.{ClientCredentialsRequest, CodeExchangeRequest, IssuedTokens, RefreshTokenRequest, TokenEndpointError}
import versola.user.UserRepository
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, UserDepartures}
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.Observability
import versola.util.{AuthPropertyGenerator, Base64, CoreConfig, JsonSchemaValidator, MAC, RoutingKey, Secret, SecurityService}
import zio.prelude.These
import zio.{Duration, IO, Task, UIO, ZIO, ZLayer}

trait OAuthTokenService:

  /** @param dpopJkt thumbprint of the key that proved possession on this request, `None` when
    *   the request carried no DPoP proof and the issued tokens are therefore bearer tokens. */
  def exchangeAuthorizationCode(
      codeExchangeRequest: CodeExchangeRequest,
      tokenCredentials: ClientCredentials,
      dpopJkt: Option[String],
      /** The client certificate the tenant's proxy forwarded on this request, `None` when the
        * tenant terminates no mutual TLS or the client presented none. Both the credential an
        * RFC 8705 §2.1 client authenticates with and what §3 binds the issued tokens to. */
      certificate: Option[ClientCertificate],
  ): IO[Throwable | TokenEndpointError, IssuedTokens]

  def refreshAccessToken(
      refreshTokenRequest: RefreshTokenRequest,
      tokenCredentials: ClientCredentials,
      dpopJkt: Option[String],
      certificate: Option[ClientCertificate],
      /** `Idempotency-Key` header, when the client sent one. Lets a client that never received
        * the response to an exchange repeat it instead of being read as replaying the token.
        * Only meaningful for a bearer grant: a bound one is not rotated, so a retry of it is
        * idempotent already. */
      idempotencyKey: Option[String],
  ): IO[Throwable | TokenEndpointError, IssuedTokens]

  def clientCredentials(
      clientCredentialsRequest: ClientCredentialsRequest,
      tokenCredentials: ClientCredentials,
      dpopJkt: Option[String],
      certificate: Option[ClientCertificate],
  ): IO[Throwable | TokenEndpointError, IssuedTokens]

object OAuthTokenService:

  /** A sender-constrained refresh token being renewed rather than rotated. The client keeps
    * the value it already holds, so the response echoes that same value back.
    */
  private case class BoundRenewal(
      token: RefreshToken,
      mac: MAC.Of[RefreshToken],
      // `Some` only when this refresh actually narrowed the grant. RFC 6749 §6 lets the
      // request omit `scope` to mean "unchanged", and a request that repeats what is stored
      // means the same: in both cases the row already holds the right value, so the renewal
      // leaves the column alone rather than paying a row version to rewrite it.
      narrowedScope: Option[Set[ScopeToken]],
      // `Some` only when this refresh binds the grant to another certificate. See `Rebinding`.
      rebinding: Option[Rebinding],
  )

  /** A certificate-bound grant being bound to another certificate, from the thumbprint it was
    * issued or last renewed with to the one of the certificate this refresh presented. */
  private case class Rebinding(previousThumbprint: String, thumbprint: String)

  /** Which token the refresh actually continues from, and whether getting there needed the
    * idempotency key. Normally the one presented; for a retry, the family's live tip, since
    * the token the original response carried is not recoverable.
    */
  private case class Resolved(
      previousToken: MAC.Of[RefreshToken],
      record: RefreshTokenRecord,
      retried: Boolean,
      /** The presented token is a bound one that carry-over retired, and `previousToken` and `record` are the live tip of its family
        * (see [[SessionRepository.findCarriedRetirementTip]]): the request is answered by renewing the tip in place. */
      answeredFromCarriedTip: Boolean,
  )

  /** Admin-console client; admin roles are only embedded in tokens issued for it. */
  val centralAdminClientId: ClientId = ClientId("central-admin")

  def live = ZLayer.fromFunction(Impl(_, _, _, _, _, _, _, _, _, _, _, _))

  class Impl(
      authorizationCodeRepository: AuthorizationCodeRepository,
      oauthClientService: OAuthConfigurationService,
      clientAuthentication: ClientAuthentication,
      sessionRepository: SessionRepository,
      accessTokenRevocationService: AccessTokenRevocationService,
      securityService: SecurityService,
      authPropertyGenerator: AuthPropertyGenerator,
      userRepository: UserRepository,
      schemaValidator: JsonSchemaValidator,
      config: CoreConfig,
      audit: AuditEvents,
      departures: UserDepartures,
  ) extends OAuthTokenService:

    /** A user who is leaving this cell, or has left it, is not served here (versolauth/versola#1051): `503` for the first, `421 moved`
      * for the second. One read by user id, on a request that has found the user's record already. */
    private def refuseDeparture(userId: UserId): IO[Throwable | TokenEndpointError, Unit] =
      departures.refuse(userId).mapError(toTokenError)

    private def toTokenError(error: Throwable | DepartureRefusal): Throwable | TokenEndpointError = error match
      case DepartureRefusal.Leaving => TokenEndpointError.Leaving
      case DepartureRefusal.Moved(cell) => TokenEndpointError.Moved(cell)
      case other: Throwable => other

    /** Whether the presented token came from another cell: its string does not carry this cell's routing key (or carries none, in
      * a cell). Such a token is replaced at its first use, bound or not, by one that does (versolauth/versola#1051). */
    private def carriedFromAnotherCell(token: RefreshToken): Boolean =
      config.cellId.exists: own =>
        !RoutingKey.decode(RefreshToken.present(token)).exists(_.cell.contains(own))

    /** `token.issued`. The refresh grant is an event only where the client's tenant asked for it (`auditSettings.tokenRefresh` of its Security settings):
      * it is the most frequent event there is. The client is the actor, the user (when there is one) the subject. */
    private def refreshNotRecorded(grant: String, client: OAuthClientRecord): IO[Nothing, Boolean] =
      if grant == "refresh_token" then oauthClientService.auditTokenRefresh(client.tenantId).map(!_) else ZIO.succeed(false)

    private def auditIssued(grant: String, client: OAuthClientRecord, tokens: IssuedTokens): IO[Throwable, Unit] =
      ZIO.unlessZIO(refreshNotRecorded(grant, client)):
        AuditSupport.currentAuth.flatMap: auth =>
          audit.log(
            AuditDraft(
              kind = AuthAuditKinds.TokenIssued,
              outcome = AuditOutcome.success,
              reason = None,
              actor = Some((AuthActors.client, Some(client.id))),
              userId = tokens.userId,
              target = None,
              details = AuthAuditDetails.TokenIssued(
                grant = grant,
                scope = tokens.scope.toList.map(_.toString).sorted,
                resource = tokens.audience.map(_.toString),
                accessJti = Base64.urlEncode(tokens.accessToken),
                refreshPrefix = auth.refreshToken,
                previousRefreshPrefix = auth.previousRefreshToken,
                binding = tokens.cnf match
                  case Some(cnf) if cnf.jkt.isDefined => "dpop"
                  case Some(_) => "mtls"
                  case None => "none",
                idToken = tokens.user.isDefined && tokens.scope.contains(ScopeToken.OpenId),
                clientAuth = client.authMethod.toString,
              ),
            ),
          )
      .unit

    /** `token.reuse_detected`: a token that was already used was presented again and its family revoked. */
    private def auditReuse(client: OAuthClientRecord, tokenType: String, family: RefreshTokenFamilyId, userId: UserId): IO[Throwable, Unit] =
      AuditSupport.currentAuth.flatMap: auth =>
        audit.log(
          AuditDraft(
            kind = AuthAuditKinds.TokenReuseDetected,
            outcome = AuditOutcome.denied,
            reason = None,
            actor = Some((AuthActors.client, Some(client.id))),
            userId = Some(userId),
            target = None,
            details = AuthAuditDetails.TokenReuseDetected(
              tokenType = tokenType,
              refreshPrefix = auth.previousRefreshToken,
              familyId = family.toString,
            ),
          ),
        )

    /** `token.rebound`, and its counter, once the statement that re-binds the grant has. Recorded whatever
      * the tenant's `auditSettings.tokenRefresh` says: a bound grant is renewed in place, so nothing else shows that the refresh token was
      * used with a certificate other than the one it was bound to. */
    private def recordRebinding(client: OAuthClientRecord, record: RefreshTokenRecord, rebinding: Rebinding): UIO[Unit] =
      AuditSupport.currentAuth.flatMap: auth =>
        audit.log(
          AuditDraft(
            kind = AuthAuditKinds.TokenRebound,
            outcome = AuditOutcome.success,
            reason = None,
            actor = Some((AuthActors.client, Some(client.id))),
            userId = Some(record.userId),
            target = None,
            details = AuthAuditDetails.TokenRebound(
              familyId = record.familyId.toString,
              refreshPrefix = auth.previousRefreshToken,
              previousThumbprint = rebinding.previousThumbprint,
              thumbprint = rebinding.thumbprint,
            ),
          ),
        ) *> AuthMetrics.refreshTokenRebound

    /** Bounds how many concurrent copies of the same idempotent refresh request
      * [[continueRefresh]] will chase through the rotation chain before giving up and treating
      * a loss as a genuine replay. Real recovery chains are as long as the actual number of
      * racing duplicates, which in practice is a handful at most -- this only guards against
      * an attacker manufacturing many concurrent duplicates to keep a single request recursing.
      */
    private val MaxIdempotentRecoveryHops = 8

    /** RFC 9449 §5.2: a client registered with `dpop_bound_access_tokens` has said it always
      * uses DPoP, so a token request from it carrying no proof is refused rather than answered
      * with the bearer token it would otherwise get. Applies to every grant: the registration
      * is about the client, not about how a particular token was obtained.
      */
    private def requireDpop(
        client: OAuthClientRecord,
        dpopJkt: Option[String],
    ): IO[TokenEndpointError, Unit] =
      ZIO.fail(TokenEndpointError.InvalidDpopProof("client is registered for DPoP-bound access tokens"))
        .when(client.dpopBoundAccessTokens && dpopJkt.isEmpty)
        .unit

    /** RFC 8705 §3.4: a client whose tokens are bound has said every token it gets carries a
      * `cnf.x5t#S256`, so a request that reaches here with no certificate is refused rather
      * than answered with the bearer token it would otherwise get. A client that authenticates
      * by certificate never reaches this without one; the case this catches is the client that
      * authenticates by secret and registered the flag, whose proxy forwarded nothing.
      */
    private def requireCertificate(
        client: OAuthClientRecord,
        certificate: Option[ClientCertificate],
    ): IO[TokenEndpointError, Unit] =
      ZIO.fail(TokenEndpointError.InvalidClientCertificate("client is registered for certificate-bound access tokens"))
        .when(client.bindsAccessTokens && certificate.isEmpty)
        .unit

    /** A bare `client_id` authenticates a public client here: the PKCE exchange, not a secret,
      * is what that client proves itself with. */
    private def authenticateClient(
        tokenCredentials: ClientCredentials,
        certificate: Option[ClientCertificate],
    ): IO[Throwable | TokenEndpointError, OAuthClientRecord] =
      clientAuthentication.authenticate(
        credentials = tokenCredentials,
        certificate = certificate,
        endpoint = AuthenticatedEndpoint.Token,
      ).mapError {
        case error: Throwable => error
        case _ => TokenEndpointError.InvalidClient
      }

    /** RFC 8705 §3.1: the confirmation an issued token carries. The certificate contributes a
      * thumbprint only for a client whose tokens are bound — one that authenticated with a
      * certificate, or registered the §3.4 flag — so a certificate a tenant's proxy forwards
      * for every connection does not silently constrain tokens nobody asked to constrain. */
    private def confirmation(
        client: OAuthClientRecord,
        dpopJkt: Option[String],
        certificate: Option[ClientCertificate],
    ): Option[Cnf] =
      Cnf.from(
        jkt = dpopJkt,
        x5tS256 = certificate.map(_.thumbprint).filter(_ => client.bindsAccessTokens),
      )

    /** Completes the OAuth 2.0 Authorization Code exchange.
     * Propagates AMR and ACR from the authorization code record to the issued tokens.
     */
    override def exchangeAuthorizationCode(
        codeExchangeRequest: CodeExchangeRequest,
        tokenCredentials: ClientCredentials,
        dpopJkt: Option[String],
        certificate: Option[ClientCertificate],
    ): IO[Throwable | TokenEndpointError, IssuedTokens] =
      import codeExchangeRequest.{code, codeVerifier, redirectUri}
      for
        client <- authenticateClient(tokenCredentials, certificate)

        _ <- requireDpop(client, dpopJkt)
        _ <- requireCertificate(client, certificate)

        codeMac <- securityService.mac(Secret(code), config.security.authCodesSecret)

        codeRecord <- authorizationCodeRepository.find(codeMac)
          .someOrFail(TokenEndpointError.InvalidGrant.CodeNotFound)
          .filterOrFail(_.clientId == client.id)(TokenEndpointError.InvalidGrant.CodeClientMismatch)
          .filterOrFail(_.redirectUri == redirectUri)(TokenEndpointError.InvalidGrant.RedirectUriMismatch)
          .filterOrFail(_.verify(codeVerifier))(TokenEndpointError.InvalidGrant.PkceMismatch)
          // RFC 9449 §10.1: a code the authorization request committed to a key is redeemable
          // only by a proof for that same key. Checked before the code is marked used, so a
          // holder of the wrong key cannot burn a code the committed client still needs.
          .filterOrFail(_.dpopJkt.forall(dpopJkt.contains))(TokenEndpointError.InvalidGrant.CodeKeyMismatch)

        _ <- Observability.setSessionId(codeRecord.publicSessionId)
        _ <- Observability.setUserId(codeRecord.userId.toString)

        // Before the code is used: a client told to retry has its code still.
        _ <- refuseDeparture(codeRecord.userId)

        _ <- authorizationCodeRepository.markAsUsed(codeMac).flatMap:
          case Left(family) =>
            for
              replayedAt <- zio.Clock.instant
              // What the first exchange issued is not in hand here, and is not recorded: the
              // revocation names the family the code committed to, which every token that exchange
              // and its rotations produced carries. Its lifetime is bounded by the client's TTL
              // rather than read from any token, for want of one to read it from. Recorded in the
              // transaction that ends the family; the push to the client's back channel follows.
              _ <- sessionRepository.deleteByFamily(
                family,
                codeRecord.userId,
                RevocationTerms.forFamily(client, RevocationCause.CodeReplay),
              ).mapError(toTokenError)
              _ <- accessTokenRevocationService.announceFamily(
                client = client,
                family = family,
                subject = codeRecord.userId.toString,
                expiresAt = replayedAt.plus(client.accessTokenTtl),
              )
              _ <- auditReuse(client, "authorization_code", family, codeRecord.userId)
              _ <- ZIO.fail(TokenEndpointError.InvalidGrant.CodeReplayed)
            yield ()

          case Right(_) =>
            ZIO.unit

        now <- zio.Clock.instant
        accessToken = codeRecord.accessToken
        _ <- Observability.setToken(accessToken.encoded)

        issuedTokens <- issueTokens(
          accessToken = accessToken,
          client = client,
          record = RefreshTokenRecord(
            // Committed to at `/authorize`, not generated here: a replay of this code has only
            // the code row to name what the first exchange issued.
            familyId = codeRecord.familyId,
            sessionId = codeRecord.sessionId,
            publicSessionId = codeRecord.publicSessionId,
            userId = codeRecord.userId,
            clientId = codeRecord.clientId,
            audience = codeRecord.resources,
            authorizationDetails = codeRecord.authorizationDetails,
            scope = codeRecord.scope,
            issuedAt = now,
            expiresAt = now.plusSeconds(client.refreshTokenTtl.toSeconds),
            requestedClaims = codeRecord.requestedClaims,
            uiLocales = codeRecord.uiLocales,
            nonce = codeRecord.nonce,
            amr = codeRecord.amr,
            authTime = codeRecord.authTime,
            acr = codeRecord.acr,
            cnf = confirmation(client, dpopJkt, certificate),
          ),
          previousRefreshToken = None,
          idempotencyKey = None,
          boundRenewal = None,
          retiresCarried = false,
          accessTokenAudience = codeRecord.resources,
          accessTokenAuthorizationDetails = codeRecord.authorizationDetails.getOrElse(Nil),
        ).mapError {
          case ex: Throwable => ex
          // The user's move began after the check above: answered as that check answers it.
          case refused @ (TokenEndpointError.Leaving | _: TokenEndpointError.Moved) => refused
          case _ => TokenEndpointError.InvalidGrant.RefreshChainAlreadyExchanged // illegal state
        }
        _ <- auditIssued("authorization_code", client, issuedTokens)
      yield issuedTokens

    /** Refreshes an access token using a refresh token.
     * Preserves the original authentication context (AMR, ACR, authTime) from the refresh token record.
     */
    override def refreshAccessToken(
        refreshTokenRequest: RefreshTokenRequest,
        tokenCredentials: ClientCredentials,
        dpopJkt: Option[String],
        certificate: Option[ClientCertificate],
        idempotencyKey: Option[String],
    ): IO[Throwable | TokenEndpointError, IssuedTokens] =
      import refreshTokenRequest.{authorizationDetails, refreshToken, resources, scope}
      for
        _ <- Observability.setPreviousRefreshToken(RefreshToken.present(refreshToken))

        client <- authenticateClient(tokenCredentials, certificate)

        _ <- requireDpop(client, dpopJkt)
        _ <- requireCertificate(client, certificate)

        refreshTokenMac <- securityService.mac(Secret(refreshToken), config.security.refreshTokensSecret)

        idempotencyKeyMac <- ZIO.foreach(idempotencyKey)(macOfIdempotencyKey)

        resolved <- sessionRepository.findToken(refreshTokenMac).flatMap:
          case Some(record) if record.clientId == client.id =>
            refuseDeparture(record.userId).as(Resolved(refreshTokenMac, record, retried = false, answeredFromCarriedTip = false))
          case Some(_) =>
            ZIO.fail(TokenEndpointError.InvalidGrant.RefreshTokenClientMismatch)
          // Not here: the token of a user who moved is told where they went, before it is read as a replay of one rotated away.
          case None =>
            departures.refuseToken(refreshTokenMac, client.id).mapError(toTokenError) *>
              resolveRetry(client, refreshTokenMac, idempotencyKeyMac)

        issuedTokens <- continueRefresh(
          client,
          refreshToken,
          dpopJkt,
          certificate,
          scope,
          resources,
          authorizationDetails,
          refreshTokenMac,
          idempotencyKeyMac,
          resolved,
        )
        _ <- auditIssued("refresh_token", client, issuedTokens)
      yield issuedTokens

    /** Validates the resolved record and issues against it, recovering via the idempotency
      * key -- chasing forward through as many hops as concurrent copies of this same request
      * actually raced through -- if the rotation this attempt is riding on turns out to have
      * already been won by a concurrent presentation of the very same token.
      *
      * That race is real, not hypothetical: two requests carrying the same still-live token
      * both pass `findToken` above -- neither has rotated it yet -- then race to rotate it.
      * The loser's write fails with `RefreshChainAlreadyExchanged` despite having just read a
      * live row, and reaches here with `resolved.retried == false` because `findToken`, not
      * [[resolveRetry]], is what produced it. Without this recovery that loser reads as a
      * genuine replay and revokes the whole family -- logging the user out over a routine
      * double-submission instead of recognizing its own retry, exactly the outcome the
      * idempotency key exists to prevent.
      *
      * The recovery is [[resolveRetry]]'s own lookup, run lazily instead of eagerly, keyed on
      * `resolved.previousToken` -- the tip this attempt just failed to rotate, not the token
      * the client originally presented -- since that tip's own retirement row, not the
      * original token's, is what a concurrent winner would have stamped. A match proves this
      * request and the one that won the race carried the same key, so it is the same exchange,
      * not a leak, and gets a fresh token off the new tip precisely as `findToken` having
      * observed the rotation up front would have.
      *
      * More than two genuinely concurrent copies of the same idempotent request can lose this
      * way more than once in a row -- each loser recovers onto the tip the next winner just
      * created, only to find that tip already gone too -- so this keeps chasing rather than
      * treating a second loss as decisive proof of a leak. `recoveryHops` bounds it anyway:
      * every hop still requires a genuinely-won, idempotency-key-stamped rotation to exist, so
      * it cannot cycle, but an unbounded chase is still not something a single request should
      * offer an attacker able to force many concurrent duplicates.
      */
    private def continueRefresh(
        client: OAuthClientRecord,
        refreshToken: RefreshToken,
        dpopJkt: Option[String],
        certificate: Option[ClientCertificate],
        scope: Option[Set[ScopeToken]],
        resources: Option[List[ResourceUri]],
        authorizationDetails: Option[List[AuthorizationDetail]],
        refreshTokenMac: MAC.Of[RefreshToken],
        idempotencyKeyMac: Option[MAC],
        resolved: Resolved,
        recoveryHops: Int = 0,
    ): IO[Throwable | TokenEndpointError, IssuedTokens] =
      for
        tokenRecord = resolved.record

        _ <- Observability.setSessionId(tokenRecord.publicSessionId)
        _ <- Observability.setUserId(tokenRecord.userId.toString)

        // RFC 9449 §5: a bound grant stays bound to the key it was issued to, so the proof on
        // this request has to carry that same thumbprint. The binding is fixed at issuance and
        // never re-derived from the current proof -- otherwise presenting a stolen unbound
        // refresh token with any key of one's own would "upgrade" it into a bound one.
        _ <- ZIO.fail(TokenEndpointError.InvalidGrant.RefreshTokenKeyMismatch)
          .when(tokenRecord.cnf.flatMap(_.jkt).exists(!dpopJkt.contains(_)))

        // RFC 8705 §3: the same for a certificate-bound grant, and for the same reason. It
        // matters even where the client also authenticates by certificate: a confidential
        // client can rotate to a new certificate and would otherwise keep refreshing a grant
        // bound to the old one, which is the binding the resource server still enforces.
        //
        // Stricter than RFC 8705 asks of a confidential client (§7.1 binds its refresh token
        // through client authentication, not to one certificate), and deliberately so, with one
        // exception: a client registered by an edge-group name. Every edge of the group
        // authenticates it with a certificate of its own, renewed with a new key, so the grant
        // meets a certificate it was not issued over as a matter of course. The certificate here
        // has just authenticated that client (`authenticateClient`, unchanged), so the grant is
        // bound to it from now on and the access token with it (§6.3: a client gets a new access
        // token after a certificate change). Every other client, and every `jkt` above, keeps
        // the strict rule.
        rebinding <- (tokenRecord.cnf.flatMap(_.x5tS256), certificate.map(_.thumbprint)) match
          case (Some(bound), Some(presented)) if bound == presented => ZIO.none
          // `!resolved.retried`: only where the grant is renewed in place, which is every bound grant (a retry is
          // reached through a retired row, and a bound token is never rotated). It keeps one path writing the new
          // binding, and that path records it.
          case (Some(bound), Some(presented)) if client.authenticatesByEdgeGroup && !resolved.retried =>
            ZIO.some(Rebinding(previousThumbprint = bound, thumbprint = presented))
          case (Some(_), _) => ZIO.fail(TokenEndpointError.InvalidGrant.RefreshTokenCertificateMismatch)
          case (None, _) => ZIO.none
        grantConfirmation = rebinding.fold(tokenRecord.cnf)(to => tokenRecord.cnf.map(_.copy(x5tS256 = Some(to.thumbprint))))

        // RFC 6749 §6: the request may narrow the underlying grant but never widen it, so the
        // comparison is against what was granted, not against the client's registration —
        // which would hand back every scope the user deselected at consent on the first refresh.
        _ <- ZIO.fail(TokenEndpointError.InvalidScope)
          .when(scope.exists(!_.subsetOf(tokenRecord.scope)))

        audience <- resolveTokenAudience(client, tokenRecord.audience, resources)

        details <- resolveTokenAuthorizationDetails(client, tokenRecord.authorizationDetails.getOrElse(Nil), authorizationDetails)

        now <- zio.Clock.instant

        accessToken <- authPropertyGenerator.nextAccessToken
        _ <- Observability.setToken(accessToken.encoded)

        issuedTokens <- issueTokens(
          accessToken = accessToken,
          client = client,
          record = tokenRecord.copy(
            scope = scope.getOrElse(tokenRecord.scope),
            issuedAt = now,
            // Fixed at issuance (code exchange) and never extended: a successor inherits the
            // predecessor's absolute expiry, so a family cannot outlive it by refreshing.
            expiresAt = tokenRecord.expiresAt,
            cnf = grantConfirmation,
          ),
          previousRefreshToken = Some(resolved.previousToken),
          idempotencyKey = idempotencyKeyMac,
          // A bound grant is renewed in place instead of rotated. Rotation exists to detect a
          // stolen token being used, and a copy of this one is inert without the private key
          // its confirmation just required the presenter to hold -- so the chain, the
          // generations it retains and the idempotency key that makes rotation retryable all
          // stop paying for themselves.
          // A retry can only be reached through a retired row, which a bound token never has.
          //
          // Except a token that came from another cell: it is consumed as a rotation consumes one, and a token of this cell takes its
          // place in the response, with the same binding in its record (versolauth/versola#1051). The client does not hold this
          // cell's form of it until then, and the cell that issued the old one will answer `moved` for it, not renew it.
          //
          // And a repeat of such a token, which this cell retired when it was carried (`answeredFromCarriedTip`): the tip is renewed in place
          // and the client keeps the token it presented. The token this cell issued in its place cannot be given again, and rotating the tip
          // would retire the one a concurrent presentation just received. The proof of the key was checked above, against the tip's `cnf`.
          boundRenewal = Option.when(
            tokenRecord.cnf.isDefined && (resolved.answeredFromCarriedTip || (!resolved.retried && !carriedFromAnotherCell(refreshToken))),
          )(
            BoundRenewal(
              token = refreshToken,
              mac = resolved.previousToken,
              narrowedScope = scope.filter(_ != tokenRecord.scope),
              rebinding = rebinding,
            ),
          ),
          retiresCarried = !resolved.retried && !resolved.answeredFromCarriedTip && carriedFromAnotherCell(refreshToken),
          accessTokenAudience = audience,
          accessTokenAuthorizationDetails = details,
        ).catchSome:
          // Losing the rotation race can mean this token was presented twice concurrently by
          // an attacker and its rightful owner alike -- proven as much of a leak as a
          // sequential replay -- but it can just as well mean the same client racing itself
          // with a retry, which the idempotency key, when the request carried one, tells
          // apart from an actual leak before this falls back to treating it as one.
          //
          // Keyed on `resolved.previousToken`, the tip this exact attempt just lost the race
          // to rotate -- not the token the client originally presented, whose retirement row
          // only ever records the *first* hop. Chasing more hops than that is what lets a
          // third (or later) concurrent copy of the same idempotent request recover onto a tip
          // a second concurrent winner only just created, instead of reading its own retry as
          // a leak. `recoveryHops` still caps it: past the limit this falls through to
          // `detectReplay` exactly as a genuine replay would.
          case TokenEndpointError.InvalidGrant.RefreshChainAlreadyExchanged =>
            // A bound token carried from another cell and retired by the request that won is answered from the tip it left, as a repeat of
            // it is (see [[resolveRetry]]); the key is proven against that tip on the way. Only then the idempotency key is tried.
            val carriedTip: Task[Option[Resolved]] =
              if tokenRecord.cnf.isEmpty then ZIO.none
              else
                findCarriedTip(client, refreshTokenMac).map(_.map((tip, record) =>
                  Resolved(tip, record, retried = false, answeredFromCarriedTip = true),
                ))
            val idempotentTip: Task[Option[Resolved]] =
              idempotencyKeyMac
                .fold(ZIO.none)(sessionRepository.findIdempotentRetry(resolved.previousToken, client.id, _))
                .map(_.map((tip, record) => Resolved(tip, record, retried = true, answeredFromCarriedTip = false)))
            (if recoveryHops >= MaxIdempotentRecoveryHops then ZIO.none
             else carriedTip.flatMap(found => if found.isDefined then ZIO.succeed(found) else idempotentTip))
              .flatMap:
                case Some(next) =>
                  continueRefresh(
                    client,
                    refreshToken,
                    dpopJkt,
                    certificate,
                    scope,
                    resources,
                    authorizationDetails,
                    refreshTokenMac,
                    idempotencyKeyMac,
                    next,
                    recoveryHops + 1,
                  )
                case None =>
                  detectReplay(client, refreshTokenMac).flatMap: replayed =>
                    ZIO.fail:
                      if replayed then TokenEndpointError.InvalidGrant.RefreshTokenReplayed
                      else TokenEndpointError.InvalidGrant.RefreshChainAlreadyExchanged
      yield issuedTokens

    /** Distinguishes a repeat of an exchange the client never saw the response to from a
      * genuine replay, when the presented token is no longer live.
      *
      * A matching key continues the chain from the family's live tip: the response cannot be
      * reproduced -- the token in it was never stored -- so the client is given a fresh one
      * instead. Without a key, or with one that no longer names the family's latest exchange,
      * this is reuse of a retired token and goes to [[detectReplay]].
      */
    private def resolveRetry(
        client: OAuthClientRecord,
        refreshTokenMac: MAC.Of[RefreshToken],
        idempotencyKeyMac: Option[MAC],
    ): IO[Throwable | TokenEndpointError, Resolved] =
      // A bound token that carry-over retired is answered from the tip first, with or without a key: a key would have this retry rotate
      // the tip, and with it retire the token a concurrent presentation just received.
      findCarriedTip(client, refreshTokenMac).flatMap:
        case Some((tip, record)) =>
          refuseDeparture(record.userId).as(Resolved(tip, record, retried = false, answeredFromCarriedTip = true))
        case None =>
          idempotencyKeyMac
            .fold(ZIO.none)(sessionRepository.findIdempotentRetry(refreshTokenMac, client.id, _))
            .flatMap:
              case Some((tip, record)) =>
                refuseDeparture(record.userId).as(Resolved(tip, record, retried = true, answeredFromCarriedTip = false))
              case None =>
                detectReplay(client, refreshTokenMac).flatMap: replayed =>
                  ZIO.fail:
                    if replayed then TokenEndpointError.InvalidGrant.RefreshTokenReplayed
                    else TokenEndpointError.InvalidGrant.RefreshTokenNotFound

    /** The live tip of the family of a bound token that carry-over retired, see [[SessionRepository.findCarriedRetirementTip]]. Only a tip that is
      * itself bound is taken: it is what the presenter proves the key against, and a bearer tip would answer a token of a bound grant. */
    private def findCarriedTip(client: OAuthClientRecord, token: MAC.Of[RefreshToken]): Task[Option[(MAC.Of[RefreshToken], RefreshTokenRecord)]] =
      sessionRepository.findCarriedRetirementTip(token, client.id).map(_.filter((_, record) => record.cnf.isDefined))

    /** Labelled so a key can never collide with the MAC of a refresh token under the same
      * secret, which is what the same column is compared against elsewhere. */
    private def macOfIdempotencyKey(key: String): Task[MAC] =
      securityService.mac(
        Secret("idempotency-key:".getBytes("UTF-8") ++ key.getBytes("UTF-8")),
        config.security.refreshTokensSecret,
      )

    /** RFC 9700 §4.14.2: a refresh token presented after it was already rotated away means the
      * chain leaked -- to an attacker who redeemed it first, or back to its rightful owner
      * after an attacker's redemption already won the rotation race. Either way neither party
      * can be trusted with the chain's live end anymore, so it is expired and the family named
      * to the client's back channel, forcing a full re-authorization instead of leaving a live
      * session for whoever asks next.
      *
      * Scoped to the leaked family, not the wider SSO session: one client's leak should not
      * log the user out of every other client sharing the session. Within the family it is
      * total -- every generation is expired, however far the chain has rotated since the
      * replayed token was retired, because any of them could be the one in the wrong hands.
      *
      * Returns whether a family was found and revoked, so the caller can tell a replay apart
      * from a token that never existed -- both fail the request identically, but only the
      * former is worth surfacing in the request's error context.
      */
    private def detectReplay(client: OAuthClientRecord, replayed: MAC.Of[RefreshToken]): IO[Throwable | TokenEndpointError, Boolean] =
      // A user who is leaving is not touched: expiring the family here, after the rows were exported, would leave the copy the
      // other cell holds live (versolauth/versola#1051). The caller is told to retry, as for any other request about the user.
      sessionRepository.findRetiredTokenOwner(replayed, client.id).flatMap:
        case None => ZIO.succeed(false)
        case Some(owner) =>
          refuseDeparture(owner) *>
            sessionRepository.revokeFamily(
              owner = owner,
              token = replayed,
              clientId = client.id,
              revocation = RevocationTerms.forFamily(client, RevocationCause.RefreshReuse),
            ).mapError(toTokenError).flatMap:
              case Some(family) =>
                // The access tokens the chain issued are not in hand, and are not recorded anywhere
                // either: the revocation, written with the family's expiry above, and the push name the
                // family they all carry as their `fam` claim, which reaches every generation --
                // including ones this table no longer holds a row for. The bound is the client's
                // current accessTokenTtl from now, the only measure left once no token is being named
                // individually. It is mutable, so a TTL lowered since a token was minted makes the
                // entry expire before that token does; the alternative, recording every issued token's
                // expiry against the chain, is what naming the family exists to avoid.
                zio.Clock.instant
                  .flatMap: revokedAt =>
                    accessTokenRevocationService.announceFamily(
                      client = client,
                      family = family.familyId,
                      subject = family.userId.toString,
                      expiresAt = revokedAt.plus(client.accessTokenTtl),
                    )
                  .zipRight(auditReuse(client, "refresh_token", family.familyId, family.userId))
                  .as(true)
              case None =>
                ZIO.succeed(false)

    /** RFC 9396 §6: a token request may ask for the authorization details of the underlying
      * grant or fewer of them, never for more; §6.1 compares the requested objects with the
      * granted ones. Comparison is on the whole object (key order normalized), so a client
      * may drop details but not alter one — altering it would be asking for something that
      * was never granted.
      */
    private def resolveTokenAuthorizationDetails(
        client: OAuthClientRecord,
        granted: List[AuthorizationDetail],
        requested: Option[List[AuthorizationDetail]],
    ): IO[TokenEndpointError, List[AuthorizationDetail]] =
      requested match
        case None =>
          ZIO.succeed(granted)
        case Some(details) if details.isEmpty =>
          ZIO.fail(TokenEndpointError.InvalidRequest)
        case Some(details) =>
          val grantedCanonical = granted.map(_.canonical).toSet
          details.find(detail => !grantedCanonical.contains(detail.canonical)) match
            case Some(detail) =>
              ZIO.fail(TokenEndpointError.InvalidAuthorizationDetails(
                s"${detail.`type`} was not granted by the underlying grant",
              ))
            case None =>
              AuthorizationDetailResolver.resolve(oauthClientService, schemaValidator, client, details)
                .mapError(rejected =>
                  TokenEndpointError.InvalidAuthorizationDetails(s"${rejected.`type`} - ${rejected.reason}"),
                )

    private def resolveTokenAudience(
        client: OAuthClientRecord,
        granted: List[ResourceUri],
        requested: Option[List[ResourceUri]],
    ): IO[TokenEndpointError, List[ResourceUri]] =
      requested match
        case None =>
          ZIO.succeed(granted)
        case Some(resources) if resources.isEmpty =>
          ZIO.fail(TokenEndpointError.InvalidRequest)
        case Some(resources) =>
          val distinctResources = resources.distinct
          val invalidResource = distinctResources.find: resource =>
            !granted.contains(resource) &&
              !(granted.contains(ResourceResolver.EdgeResource) && isInternalResource(resource))

          invalidResource match
            case Some(resource) =>
              ZIO.fail(TokenEndpointError.InvalidTarget(resource))
            case None if distinctResources.exists(isInternalResource) && granted.contains(ResourceResolver.EdgeResource) =>
              ResourceResolver.resolve(oauthClientService, client, Some(distinctResources))
                .mapError(TokenEndpointError.InvalidTarget.apply)
            case None =>
              ZIO.succeed(distinctResources)

    private def isInternalResource(resource: ResourceUri): Boolean =
      resource != ResourceResolver.EdgeResource && ResourceUri.internalResourceId(resource).isDefined

    override def clientCredentials(
        request: ClientCredentialsRequest,
        tokenCredentials: ClientCredentials,
        dpopJkt: Option[String],
        certificate: Option[ClientCertificate],
    ): IO[Throwable | TokenEndpointError, IssuedTokens] =
      for
        client <- authenticateClient(tokenCredentials, certificate)

        _ <- requireDpop(client, dpopJkt)
        _ <- requireCertificate(client, certificate)

        _ <- ZIO.fail(TokenEndpointError.InvalidClient)
          .when(client.isPublic)

        _ <- ZIO.fail(TokenEndpointError.InvalidScope)
          .when(request.scope.exists(!_.subsetOf(client.scope)))

        _ <- ZIO.fail(TokenEndpointError.InvalidRequest)
          .when(request.resources.exists(_.isEmpty))

        _ <- ZIO.fail(TokenEndpointError.InvalidRequest)
          .when(request.authorizationDetails.exists(_.isEmpty))

        audience <- ResourceResolver.resolve(oauthClientService, client, request.resources)
          .mapError(TokenEndpointError.InvalidTarget.apply)

        // No underlying grant exists for client_credentials (RFC 9396 §6), so the requested
        // details are checked against the tenant's registry alone.
        details <- AuthorizationDetailResolver
          .resolve(oauthClientService, schemaValidator, client, request.authorizationDetails.getOrElse(Nil))
          .mapError(rejected =>
            TokenEndpointError.InvalidAuthorizationDetails(s"${rejected.`type`} - ${rejected.reason}"),
          )

        accessToken <- authPropertyGenerator.nextAccessToken
        _ <- Observability.setToken(accessToken.encoded)
        issued = IssuedTokens(
          accessToken = accessToken,
          clientId = client.id,
          audience = audience,
          authorizationDetails = details,
          accessTokenTtl = client.accessTokenTtl,
          userId = None,
          refreshToken = None,
          scope = request.scope.getOrElse(client.scope),
          requestedClaims = None,
          uiLocales = None,
          nonce = None,
          user = None,
          tenantId = client.tenantId,
          roles = Nil,
          sessionId = None,
          // The one grant with no chain behind it, so there is no family for the token to name.
          refreshTokenFamilyId = None,
          amr = Set.empty,
          authTime = None,
          acr = None,
          cnf = confirmation(client, dpopJkt, certificate),
        )
        _ <- auditIssued("client_credentials", client, issued)
      yield issued

    /** Orchestrates token issuance for a specific authentication session.
     * populates AMR, ACR, and user roles based on the client and user record.
     */
    private def issueTokens(
        accessToken: AccessToken,
        client: OAuthClientRecord,
        record: RefreshTokenRecord,
        previousRefreshToken: Option[MAC.Of[RefreshToken]],
        idempotencyKey: Option[MAC],
        boundRenewal: Option[BoundRenewal],
        retiresCarried: Boolean,
        accessTokenAudience: List[ResourceUri],
        accessTokenAuthorizationDetails: List[AuthorizationDetail],
    ): IO[Throwable | TokenEndpointError, IssuedTokens] =
      for
        issuesRefreshToken = record.scope.contains(ScopeToken.OfflineAccess)
        refreshToken <- boundRenewal match
          // Sender-constrained: nothing is rotated, so the client keeps the token it already
          // has and the row keeps the expiry it was issued with. The single failure mode is
          // the grant having been revoked or expired between the read and this call.
          //
          // A re-binding is of the grant, not of this response: it is written, and recorded once
          // it is, even where the request narrowed `offline_access` away and no refresh token
          // goes back. Otherwise the access token would name a certificate the grant does not,
          // and the event would say what did not happen.
          case Some(renewal) if issuesRefreshToken || renewal.rebinding.isDefined =>
            for
              _ <- Observability.setRefreshToken(RefreshToken.present(renewal.token)).when(issuesRefreshToken)
              _ <- sessionRepository
                .renewBoundToken(
                  token = renewal.mac,
                  userId = record.userId,
                  scope = renewal.narrowedScope.filter(_ => issuesRefreshToken),
                  cnf = record.cnf.filter(_ => renewal.rebinding.isDefined),
                )
                .mapError(toTokenError)
                .filterOrFail(identity)(TokenEndpointError.InvalidGrant.RefreshTokenNotFound)
              _ <- ZIO.foreachDiscard(renewal.rebinding): rebinding =>
                recordRebinding(client = client, record = record, rebinding = rebinding)
            yield Option.when(issuesRefreshToken)(renewal.token)

          case None if issuesRefreshToken =>
            for
              token <- authPropertyGenerator.nextRefreshToken
              _ <- Observability.setRefreshToken(RefreshToken.present(token))
              mac <- securityService.mac(Secret(token), config.security.refreshTokensSecret)
              created = previousRefreshToken match
                // The row retired is marked as retired by carry-over, which is what lets a repeat of a bound one be answered later.
                case Some(previous) if retiresCarried =>
                  sessionRepository.createRefreshTokenInPlaceOfCarried(mac, previous, record, idempotencyKey)
                case _ => sessionRepository.createRefreshToken(mac, previousRefreshToken, record, idempotencyKey)
              _ <- created
                .mapError:
                  case ex: Throwable => ex
                  case refusal: DepartureRefusal => toTokenError(refusal)
                  case _ => TokenEndpointError.InvalidGrant.RefreshChainAlreadyExchanged
            yield Some(token)

          case _ => ZIO.none

        // Fetch user if openid scope is present (needed for ID token generation)
        user <- ZIO.when(record.scope.contains(ScopeToken.OpenId))(
          userRepository.find(record.userId),
        )

        roles <- userRepository.findRolesByUserAndTenant(record.userId, client.tenantId)
      yield IssuedTokens(
        accessToken = accessToken,
        clientId = record.clientId,
        audience = accessTokenAudience,
        authorizationDetails = accessTokenAuthorizationDetails,
        accessTokenTtl = client.accessTokenTtl,
        userId = Some(record.userId),
        refreshToken = refreshToken,
        scope = record.scope,
        requestedClaims = record.requestedClaims,
        uiLocales = record.uiLocales,
        nonce = record.nonce,
        user = user.flatten,
        tenantId = client.tenantId,
        roles = roles,
        sessionId = Some(record.publicSessionId),
        refreshTokenFamilyId = Some(record.familyId),
        amr = record.amr,
        authTime = Some(record.authTime),
        acr = record.acr,
        cnf = record.cnf,
      )
