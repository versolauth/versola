package versola.oauth.authorize

import versola.oauth.AuthMetrics
import versola.oauth.authorize.model.{AuthorizeRequest, AuthorizeResponse, Error, ResponseTypeEntry}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.*
import versola.oauth.consent.{ConsentDecision, ConsentService}
import versola.oauth.conversation.model.{AuthId, ConversationRecord, ConversationStep}
import versola.oauth.conversation.{ConversationRepository, ConversationResult, ConversationRouter, EmailSubmission, PhoneSubmission, ProofInput}
import versola.oauth.handoff.CellHandoff
import versola.oauth.jwks.JwksService
import versola.oauth.model.{AuthorizationCode, AuthorizationCodeRecord}
import versola.oauth.session.SessionService
import versola.oauth.session.model.{SessionId, SessionInfo, SessionRecord}
import versola.oauth.token.AuthorizationCodeRepository
import versola.oauth.userinfo.UserInfoService
import versola.user.UserRepository
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.http.Observability
import versola.util.{AuthPropertyGenerator, CoreConfig, JWT, MAC, RoutingKey, Secret, SecureRandom, SecurityService}
import zio.json.ast.Json
import zio.json.{EncoderOps, JsonDecoder, ast}
import zio.prelude.{NonEmptyList, NonEmptySet}
import zio.{Chunk, Clock, Task, UIO, ZIO, ZLayer, durationInt}

import java.nio.charset.StandardCharsets
import java.util.UUID
import scala.util.control.NoStackTrace

trait AuthorizeEndpointService:

  def authorize(request: AuthorizeRequest): Task[AuthorizeResponse]

  /** A request that another cell handed to this one (`POST /cell/handoff`, `CellHandoffController`): it starts as at
    * [[authorize]], and its login hint is answered in this cell, held or not, without asking central where the address
    * goes: the cell that sent it has chosen already, and a second choice could differ (the weights may have changed
    * between the two) and send the sign-in back. */
  def authorizeHanded(request: AuthorizeRequest): Task[AuthorizeResponse]

object AuthorizeEndpointService:
  private case class HintClaims(sub: UserId, aud: Option[Json], iss: Option[String]) derives JsonDecoder

  /** The session this request is answered from moved to `cell` with its user (versolauth/versola#1051). Carries the answer out of the steps
    * between, and is turned into [[AuthorizeResponse.SessionMoved]] by [[Impl.start]]. */
  private final case class MovedAway(cell: String) extends RuntimeException(s"the session moved to cell $cell") with NoStackTrace

  /** The session cookie names a session that lives in `cell`, which is not this one: carried out of the steps between, and turned into
    * [[AuthorizeResponse.SessionElsewhere]] by [[Impl.start]]. */
  private final case class SessionIn(cell: RoutingKey.CellId) extends RuntimeException(s"the session lives in cell $cell") with NoStackTrace

  /** What to do when a known identity (session- or id_token_hint-derived) no longer resolves to a user. */
  private enum MissingUserBehavior:
    /** Step-up / re-verify of the current session: the session-bound identity must exist. */
    case Deny

    /** Fresh id_token_hint or account switch: the hint is advisory, drop it and prompt for credentials. */
    case Fallback

    /** No known identity is expected. */
    case Ignore

  def live =
    ZLayer.fromFunction(Impl(_, _, _, _, _, _, _, _, _, _, _, _, _, _))

  class Impl(
      conversationRepository: ConversationRepository,
      configurationService: OAuthConfigurationService,
      secureRandom: SecureRandom,
      config: CoreConfig,
      securityService: SecurityService,
      sessionService: SessionService,
      authPropertyGenerator: AuthPropertyGenerator,
      authorizationCodeRepository: AuthorizationCodeRepository,
      userRepository: UserRepository,
      userInfoService: UserInfoService,
      jwksService: JwksService,
      conversationRouter: ConversationRouter,
      acrResolutionService: AcrResolutionService,
      consentService: ConsentService,
  ) extends AuthorizeEndpointService:

    override def authorize(request: AuthorizeRequest): Task[AuthorizeResponse] =
      start(request, handed = false)

    override def authorizeHanded(request: AuthorizeRequest): Task[AuthorizeResponse] =
      start(request, handed = true)

    private def start(request: AuthorizeRequest, handed: Boolean): Task[AuthorizeResponse] =
      run(request, handed).catchSome:
        // The session this request is answered from moved away with its user: nothing was started or written here.
        case MovedAway(cell) => ZIO.succeed(AuthorizeResponse.SessionMoved(cell))
        case SessionIn(cell) => ZIO.succeed(AuthorizeResponse.SessionElsewhere(cell))

    private def run(request: AuthorizeRequest, handed: Boolean): Task[AuthorizeResponse] =
      for
        // Generated upfront so every log line for this request carries auth.id, and so the same
        // id is used throughout (conversation record, cookie) rather than one being minted later
        // deep inside createConversation.
        authId <- AuthId.wrapAll(secureRandom.nextUUIDv7)
        _ <- Observability.setAuth(authId.toString, request.clientId)
        _ <- ZIO.foreachDiscard(request.userAgentCookie)(cookie => Observability.setUserAgentId(cookie.id.toString))
        client <- configurationService.find(request.clientId)
        authFlow = client.flatMap(_.authFlow)
        registrationAvailable <- ZIO.foreach(client)(configurationService.registrationAvailable).map(_.contains(true))
        flow <- ZIO
          .fromOption(authFlow)
          .orElseFail(Error.AuthFlowMissing(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
        // Unreachable when authFlow resolved: the flow came off this very record.
        clientRecord <- ZIO
          .fromOption(client)
          .orElseFail(Error.AuthFlowMissing(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))

        _ <- ZIO.fail(Error.ConflictingHints(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
          .when(request.loginHint.isDefined && request.idTokenHint.isDefined)

        idTokenUserId <- extractHintSub(request)
        uiLocales <- resolveUiLocales(request)

        sessionInfo <- request.sessionId match
          case None => ZIO.none
          // A cookie that names no live session here is asked of the tombstones of the sessions that moved away, so that the request can be sent
          // to the cell the session went to; any other unknown or expired cookie is no session, as it always was.
          case Some(rawId) =>
            sessionService.find(rawId).flatMap:
              case some @ Some(_) => ZIO.succeed(some)
              case None =>
                sessionService.refuseMoved(rawId).as(None).catchAll:
                  case DepartureRefusal.Moved(cell) => ZIO.fail(MovedAway(cell))
                  // A tombstone is never `leaving`; read as no session, as an unknown cookie is.
                  case DepartureRefusal.Leaving => ZIO.none
                  case failure: Throwable => ZIO.fail(failure)
                .flatMap: found =>
                  // No session here, and the cookie says it lives in another cell: the request is to be handed there (purpose `sso`), unless it was handed
                  // here already, which is answered here whatever the cookie says: a request is handed once.
                  (request.sessionCell, config.cellId) match
                    case (Some(cell), Some(own)) if !handed && cell != own => ZIO.fail(SessionIn(cell))
                    case _ => ZIO.succeed(found)
        _ <- ZIO.foreachDiscard(sessionInfo)(info => Observability.setPriorSessionId(info.record.publicId))
        now <- Clock.instant

        response <- (sessionInfo, idTokenUserId) match
          case (None, _) if request.promptNone =>
            ZIO.fail(Error.LoginRequired(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))

          case (None, Some(userId)) =>
            request.acrValues match
              case Some(values) =>
                acrResolutionService.resolveAchievableAcr(userId, values, request.clientId, flow, Set.empty).flatMap:
                  case None =>
                    ZIO.fail(Error.UnmetAuthenticationRequirements(
                      request.clientId,
                      request.redirectUri,
                      request.state,
                      responseMode = request.responseMode,
                    ))
                  case Some(targetAcr) =>
                    createConversation(
                      authId,
                      request,
                      flow,
                      registrationAvailable,
                      uiLocales,
                      Map.empty,
                      applyHint = false,
                      knownUserId = Some(userId),
                      targetAcr = Some(targetAcr),
                      missingUser = MissingUserBehavior.Fallback,
                    )
              case None =>
                // The hint identifies the user but verifies nothing (OIDC Core §3.1.2.1 calls it a hint; its
                // expiry is not even checked). Skipping the credential card on its strength is sound only when
                // a required factor is still asked after the card: a flow that takes its password on the card
                // and asks no further factor would otherwise finish the moment it was created, with nobody
                // authenticated -- a code for any user whose ID token was ever leaked. The card is shown then,
                // as for a re-authentication below.
                createConversation(
                  authId,
                  request,
                  flow,
                  registrationAvailable,
                  uiLocales,
                  Map.empty,
                  knownUserId = Some(userId).filter(_ => leavesSomethingToVerify(flow)),
                  missingUser = MissingUserBehavior.Fallback,
                  handed = handed,
                )

          case (None, None) =>
            // ACR is voluntary (OIDC Core §3.1.2.1): without a known user we cannot verify
            // achievability, so we proceed with normal auth and omit the acr claim.
            createConversation(authId, request, flow, registrationAvailable, uiLocales, Map.empty, handed = handed)

          case (Some(SessionInfo(id, session)), _) =>
            for
              hintMismatch = idTokenUserId.exists(_ != session.userId)
              sessionTooOld = request.maxAge
                .exists(maxAge => maxAge >= 0 && session.createdAt.isBefore(now.minusSeconds(maxAge)))

              forceReauth = request.promptLogin || sessionTooOld || hintMismatch

              satisfiedAcr <- request.acrValues match
                case None => ZIO.none
                case Some(values) =>
                  acrResolutionService.checkAcrSatisfaction(request.clientId, values, session.amr.keySet, session.userId, flow)

              acrSatisfied = request.acrValues.isEmpty || satisfiedAcr.isDefined

              factorsSatisfied = request.acrValues match
                case Some(_) => true
                case None =>
                  flow.primary.factors.filter(_.required)
                    .flatMap(f => PassedAuthFactor.fromFactorType(f.`type`))
                    .forall(required => session.amr.keySet.exists(_.satisfies(required, flow.equivalents)))

              result <-
                if (forceReauth || !acrSatisfied || !factorsSatisfied) && request.promptNone then
                  ZIO.fail(Error.LoginRequired(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
                else if forceReauth then
                  val targetUserId = if request.promptLogin then idTokenUserId else idTokenUserId.orElse(Some(session.userId))
                  // Re-verifying the existing session identity must deny on a missing user; switching to a
                  // different (hint-derived) identity treats the hint as advisory and falls back to login.
                  val reauthMissingUser =
                    if targetUserId.contains(session.userId) then MissingUserBehavior.Deny
                    else MissingUserBehavior.Fallback
                  request.acrValues match
                    case Some(values) if targetUserId.isDefined =>
                      acrResolutionService.resolveAchievableAcr(targetUserId.get, values, request.clientId, flow, Set.empty).flatMap:
                        case None =>
                          ZIO.fail(Error.UnmetAuthenticationRequirements(
                            request.clientId,
                            request.redirectUri,
                            request.state,
                            responseMode = request.responseMode,
                          ))
                        case Some(targetAcr) =>
                          createConversation(
                            authId,
                            request,
                            flow,
                            registrationAvailable,
                            uiLocales,
                            Map.empty,
                            applyHint = false,
                            knownUserId = targetUserId,
                            targetAcr = Some(targetAcr),
                            missingUser = reauthMissingUser,
                            priorSessionId = Some(id),
                            priorSessionUserId = Some(session.userId),
                          )
                    case _ =>
                      // Skipping the credential card for a known user is only sound when something
                      // is still left to verify them with: a required OTP or password step. A flow
                      // whose password lives in the credential card (inline) and asks no further
                      // factor has nothing after it, so the conversation would finish the moment it
                      // was created -- a re-authentication in which nobody authenticated, and a
                      // /challenge that then finds no conversation (ConversationExpired). In that case
                      // the card is shown again, as for any login.
                      createConversation(
                        authId,
                        request,
                        flow,
                        registrationAvailable,
                        uiLocales,
                        Map.empty,
                        // A re-authentication must not take a `login_hint` as the user's answer: when the
                        // card is shown again nobody has been identified yet, and submitting the hint
                        // would identify them and, for a flow with no factor after the card, finish
                        // the login without anything having verified them.
                        applyHint = false,
                        knownUserId = targetUserId.filter(_ => leavesSomethingToVerify(flow)),
                        missingUser = reauthMissingUser,
                        priorSessionId = Some(id),
                        priorSessionUserId = Some(session.userId),
                      )
                else if !acrSatisfied then
                  // A deleted user has no auth factors registered, so resolveAchievableAcr would
                  // return None → UnmetAuthenticationRequirements instead of AccessDenied.
                  // Check existence first so the right error is returned.
                  userRepository.find(session.userId).flatMap:
                    case None =>
                      ZIO.fail(Error.AccessDenied(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
                    case Some(_) =>
                      acrResolutionService.resolveAchievableAcr(
                        session.userId,
                        request.acrValues.get,
                        request.clientId,
                        flow,
                        session.amr.keySet,
                      ).flatMap:
                        case None =>
                          ZIO.fail(Error.UnmetAuthenticationRequirements(
                            request.clientId,
                            request.redirectUri,
                            request.state,
                            responseMode = request.responseMode,
                          ))
                        case Some(targetAcr) =>
                          createConversation(
                            authId,
                            request,
                            flow,
                            registrationAvailable,
                            uiLocales,
                            session.amr,
                            applyHint = false,
                            knownUserId = Some(session.userId),
                            targetAcr = Some(targetAcr),
                            missingUser = MissingUserBehavior.Deny,
                            priorSessionId = Some(id),
                            priorSessionUserId = Some(session.userId),
                          )
                else if !factorsSatisfied then
                  createConversation(
                    authId,
                    request,
                    flow,
                    registrationAvailable,
                    uiLocales,
                    session.amr,
                    applyHint = false,
                    knownUserId = Some(session.userId),
                    missingUser = MissingUserBehavior.Deny,
                    priorSessionId = Some(id),
                    priorSessionUserId = Some(session.userId),
                  )
                else if clientRecord.consentFlow.isEmpty then
                  // No consent flow configured for this client: skip the decision entirely,
                  // matching pre-consent behavior (and avoiding a consent lookup on every
                  // silent authorization for clients that never prompt).
                  silentAuthorize(request, uiLocales, SessionInfo(id, session), satisfiedAcr, request.scope)
                else
                  // Authentication is settled; consent may still be outstanding. `prompt=none`
                  // must fail rather than render, and consent_required is the specific reason
                  // for it, taking precedence over the generic interaction_required.
                  consentService.decide(session.userId, clientRecord, request.scope, request.prompt).flatMap:
                    case ConsentDecision.Required(_) if request.promptNone =>
                      ZIO.fail(Error.ConsentRequired(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
                    case ConsentDecision.Required(_) =>
                      // The conversation's factors are all satisfied, so advancing it lands
                      // directly on the consent step.
                      createConversation(
                        authId,
                        request,
                        flow,
                        registrationAvailable,
                        uiLocales,
                        session.amr,
                        applyHint = false,
                        knownUserId = Some(session.userId),
                        targetAcr = satisfiedAcr,
                        missingUser = MissingUserBehavior.Deny,
                        priorSessionId = Some(id),
                        priorSessionUserId = Some(session.userId),
                      )
                    case ConsentDecision.Satisfied(grantedScope) =>
                      silentAuthorize(request, uiLocales, SessionInfo(id, session), satisfiedAcr, grantedScope)
            yield result
      yield response

    private def applyLoginHint(
        request: AuthorizeRequest,
        uiLocales: Option[List[String]],
        csrfToken: String,
        handed: Boolean,
    )(response: AuthorizeResponse): Task[AuthorizeResponse] =
      // The hint is submitted as the address typed on the card would be. Where it belongs to a user of another cell the
      // router has said so: the answer is then the handoff to that cell (sealed by the controller, which also ends the
      // conversation, that no browser has the cookie of), not the first step of it.
      def hinted(submitted: Task[(ConversationResult.Render, ConversationRecord)]): Task[AuthorizeResponse] =
        submitted.map:
          case (ConversationResult.Handoff(home, ConversationResult.Handoff.Address(credential, conversation)), _) =>
            response match
              case AuthorizeResponse.Initialize(authId) => AuthorizeResponse.HandedOff(home, credential, authId, conversation)
              case other => other
          case _ => response
      def submit(authId: AuthId, submission: EmailSubmission | PhoneSubmission) =
        if handed then conversationRouter.submitHanded(authId, submission, None, uiLocales.flatMap(_.headOption), None)
        else conversationRouter.submit(authId, submission, uiLocales.flatMap(_.headOption), None)
      response match
        case AuthorizeResponse.Initialize(authId) =>
          request.loginHint match
            case Some(Left(email)) => hinted(submit(authId, EmailSubmission(email, ProofInput.NoScript, csrfToken)))
            case Some(Right(phone)) => hinted(submit(authId, PhoneSubmission(phone, ProofInput.NoScript, csrfToken)))
            case None => ZIO.succeed(response)
        case _ => ZIO.succeed(response)

    private def createConversation(
        authId: AuthId,
        request: AuthorizeRequest,
        flow: AuthFlow,
        registrationAvailable: Boolean,
        uiLocales: Option[List[String]],
        amr: Map[PassedAuthFactor, PassedFactorRecord],
        applyHint: Boolean = true,
        handed: Boolean = false,
        knownUserId: Option[UserId] = None,
        targetAcr: Option[Acr] = None,
        missingUser: MissingUserBehavior = MissingUserBehavior.Ignore,
        priorSessionId: Option[MAC.Of[SessionId]] = None,
        priorSessionUserId: Option[UserId] = None,
    ): Task[AuthorizeResponse] =
      for
        userOpt <- knownUserId match
          case Some(uid) => userRepository.find(uid)
          case None => ZIO.none
        // Enforce that a known identity still resolves to a user:
        //   • Deny (step-up / re-verify): the session-bound identity must exist, otherwise fail with
        //     access_denied rather than admit a different identity.
        //   • Fallback (fresh id_token_hint or account switch): the hint is advisory, so drop the
        //     missing user and fall through to normal credential entry.
        effectiveUserId <- (knownUserId, userOpt) match
          case (Some(_), None) =>
            missingUser match
              case MissingUserBehavior.Deny =>
                ZIO.fail(Error.AccessDenied(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
              case _ => ZIO.none
          case _ => ZIO.succeed(knownUserId)
        _ <- ZIO.foreachDiscard(effectiveUserId)(uid => Observability.setUserId(uid.toString))
        // A class the server defines itself asks for a different factor of each user, so what it asks
        // of this one is settled now and kept on the conversation.
        targetFactors <- (targetAcr, effectiveUserId) match
          case (Some(acr), Some(uid)) if AcrResolutionService.isBuiltIn(acr) =>
            acrResolutionService.builtInFactors(request.clientId, acr, uid, flow).map(_.map(_.toList))
          case _ => ZIO.none
        // When a verified userId is available (from session or id_token_hint), always populate all
        // user fields so the credential step can be skipped and challenges are asked directly.
        // If no userId is known, userOpt is None and fields remain empty for normal credential entry.
        csrfToken <- secureRandom.nextAlphanumeric(16)
        conversation = ConversationRecord(
          clientId = request.clientId,
          redirectUri = request.redirectUri,
          scope = request.scope,
          codeChallenge = request.codeChallenge,
          codeChallengeMethod = request.codeChallengeMethod,
          state = request.state,
          userId = effectiveUserId,
          credential = None,
          step = ConversationStep.Credential(
            primaryCredentials = flow.primary.credentials,
            inlinePassword = flow.primary.inlinePassword,
            passkey = flow.passkey.isDefined,
            // Offering registration on a card that already knows the user would let them create a
            // second account for an identity they are in the middle of proving.
            registration = registrationAvailable && effectiveUserId.isEmpty,
          ),
          requestedClaims = request.requestedClaims,
          uiLocales = uiLocales,
          nonce = request.nonce,
          responseType = request.responseType,
          responseMode = request.responseMode,
          userEmail = userOpt.flatMap(_.email),
          userPhone = userOpt.flatMap(_.phone),
          userLogin = userOpt.flatMap(_.login),
          userClaims = userOpt.map(_.claims),
          authFlow = flow,
          registrationFlow = None,
          registrationStep = None,
          // Strip non-printable ASCII (0x20–0x7E); does not escape HTML — always escape at render time
          userAgent = request.userAgent.map(_.filter(c => c >= ' ' && c <= '~')),
          userAgentCookie = request.userAgentCookie,
          version = 0,
          amr = amr,
          needsPasswordChange = false,
          targetAcr = targetAcr,
          csrfToken = csrfToken,
          priorSessionId = priorSessionId,
          priorSessionUserId = priorSessionUserId,
          resources = request.resources,
          authorizationDetails = request.authorizationDetails,
          grantedScope = None,
          promptConsent = request.promptConsent,
          dpopJkt = request.dpopJkt,
          targetFactors = targetFactors,
        )
        // A request that is to be handed to another cell is sealed whole, and the seal is sent by an edge: what it may weigh is held where the client is
        // told, here. A cell that has no cells to hand to has no limit of its own to apply (a request this cell was handed was held to it already).
        _ <- ZIO
          .fail(Error.ParametersTooLarge(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
          .when(config.cellId.isDefined && !handed && CellHandoff.paramsOf(
            conversation,
            None,
          ).toJson.getBytes(StandardCharsets.UTF_8).length > CellHandoff.MaxParametersBytes)
        authConversationTtl <- configurationService.getAuthConversationTtl(request.clientId)
        _ <- conversationRepository.create(authId, conversation, authConversationTtl)
        _ <- AuthMetrics.conversationStarted(conversation)
        r = AuthorizeResponse.Initialize(authId)
        result <-
          // If userId is already established (from a session or id_token_hint), skip the credential
          // step entirely and advance straight to the required challenges.
          if effectiveUserId.isDefined then
            conversationRouter.advance(authId, conversation).as(r)
          else if applyHint then applyLoginHint(request, uiLocales, csrfToken, handed)(r)
          else ZIO.succeed(r)
      yield result

    private def silentAuthorize(
        request: AuthorizeRequest,
        uiLocales: Option[List[String]],
        sessionInfo: SessionInfo,
        satisfiedAcr: Option[Acr],
        grantedScope: Set[ScopeToken],
    ): Task[AuthorizeResponse] =
      val session = sessionInfo.record
      val amr = AuthMethodRef.amrClaim(session.amr)
      val acr = satisfiedAcr
      val isHybrid =
        request.responseType.contains(ResponseTypeEntry.IdToken) &&
          grantedScope.contains(ScopeToken.OpenId)
      for
        _ <- Observability.setUserId(session.userId.toString)
        idleTtl <- ZIO.unless(grantedScope.contains(ScopeToken.OfflineAccess))(
          configurationService.getSessionIdleTtl(request.clientId),
        )
        // One transaction under the fence of the session's user. A user who is leaving is asked to come back in a moment; one who left is sent
        // where they went, as a cookie of a session that moved is.
        _ <- sessionService.touch(sessionInfo, request.clientId, idleTtl.flatten).catchAll:
          case DepartureRefusal.Moved(cell) => ZIO.fail(MovedAway(cell))
          case DepartureRefusal.Leaving =>
            ZIO.fail(Error.TemporarilyUnavailable(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
          case failure: Throwable => ZIO.fail(failure)
        code <- authPropertyGenerator.nextAuthorizationCode
        accessToken <- authPropertyGenerator.nextAccessToken
        familyId <- authPropertyGenerator.nextRefreshTokenFamilyId
        codeRecord = AuthorizationCodeRecord(
          sessionId = sessionInfo.id,
          publicSessionId = session.publicId,
          clientId = request.clientId,
          userId = session.userId,
          redirectUri = request.redirectUri,
          // The granted subset, not the requested set, is what the issued tokens carry.
          scope = grantedScope,
          codeChallenge = request.codeChallenge,
          codeChallengeMethod = request.codeChallengeMethod,
          requestedClaims = request.requestedClaims,
          uiLocales = uiLocales,
          nonce = request.nonce,
          accessToken = accessToken,
          familyId = familyId,
          amr = amr,
          authTime = session.createdAt,
          acr = acr,
          resources = request.resources,
          authorizationDetails = request.authorizationDetails,
          dpopJkt = request.dpopJkt,
        )
        codeMac <- securityService.mac(Secret(code), config.security.authCodesSecret)
        _ <- authorizationCodeRepository.create(codeMac, codeRecord, zio.Duration.fromSeconds(60))
        idToken <- if isHybrid then silentIdToken(request, session, code, amr, uiLocales, acr, grantedScope)
        else ZIO.none
      yield AuthorizeResponse.Authorized(code, idToken)

    private def silentIdToken(
        request: AuthorizeRequest,
        session: SessionRecord,
        code: AuthorizationCode,
        amr: Set[AuthMethodRef],
        uiLocales: Option[List[String]],
        acr: Option[Acr],
        grantedScope: Set[ScopeToken],
    ): Task[Option[String]] =
      for
        userOpt <- userRepository.find(session.userId)
        user <- ZIO
          .fromOption(userOpt)
          .orElseFail(Error.AccessDenied(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
        userInfo <- userInfoService.getUserInfoForIdToken(
          user = user,
          clientId = request.clientId,
          scope = grantedScope,
          requestedClaims = request.requestedClaims,
          uiLocales = uiLocales,
          nonce = request.nonce,
        )
        // The signing key belongs to the client's tenant, and `c_hash` is computed with that
        // key's algorithm -- so the key has to be resolved before the hash, not alongside it.
        client <- configurationService.get(request.clientId)
        signingKey <- jwksService.signingKey(client.tenantId)
        cHash = JWT.leftHalfHash(AuthorizationCode.present(code), signingKey.algorithm)
        // FAPI 1.0 Advanced §5.2.2-4: `s_hash` binds the id_token to the `state` it was
        // issued for, the same way `c_hash` binds it to the code. Absent when the request
        // carried no state, since there is then nothing to bind to.
        sHash = request.state.map(state => "s_hash" -> Json.Str(JWT.leftHalfHash(state, signingKey.algorithm)))
        claims = userInfo.claims ++
          AuthMethodRef.idTokenClaims(amr, Some(session.createdAt), acr) ++
          sHash +
          ("c_hash" -> Json.Str(cHash)) + ("sid" -> Json.Str(session.publicId))
        token <- JWT.serialize(
          typ = JWT.Type.JWT,
          claims = JWT.Claims(
            issuer = config.jwt.issuer,
            subject = session.userId.toString,
            audience = List(request.clientId),
            custom = Json.Obj(Chunk.fromIterable(claims)),
          ),
          ttl = 15.minutes,
          signature = signingKey,
        )
      yield Some(token)

    /** Whether a user the conversation already knows (from a session or an `id_token_hint`) is still verified by
      * something once the credential card is skipped: a required factor the flow asks after the card.
      */
    private def leavesSomethingToVerify(flow: AuthFlow): Boolean =
      flow.primary.factors.exists: factor =>
        factor.required && PassedAuthFactor.fromFactorType(factor.`type`).isDefined

    private def extractHintSub(request: AuthorizeRequest): Task[Option[UserId]] =
      request.idTokenHint match
        case None => ZIO.none
        case Some(token) =>
          jwksService.getPublicKeys.flatMap: keys =>
            JWT.deserialize[HintClaims](token, keys, JWT.Type.JWT, validateExpiry = false)
              .orElseFail(Error.IdTokenHintInvalid(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))
              .flatMap: claims =>
                val audList = claims.aud match
                  case None => List.empty
                  case Some(Json.Str(s)) => List(s)
                  case Some(Json.Arr(xs)) => xs.collect { case Json.Str(s) => s }.toList
                  case _ => List.empty
                val audValid = audList.contains(request.clientId)
                val issValid = claims.iss.contains(config.jwt.issuer)

                if audValid && issValid then
                  ZIO.some(claims.sub)
                else
                  ZIO.fail(Error.IdTokenHintInvalid(request.clientId, request.redirectUri, request.state, responseMode = request.responseMode))

    /** Narrows the requested ui_locales to those configured in central, preserving the client's
     * preference order. OIDC Core §3.1.2.1 asks the server to use the best match it has, not to
     * refuse a request it has no match for, so when none is available the default locale applies.
     */
    private def resolveUiLocales(request: AuthorizeRequest): UIO[Option[List[String]]] =
      request.uiLocales match
        case None => ZIO.none
        case Some(requested) =>
          configurationService.getLocales.map: locales =>
            val available = locales.locales.map(_.code).toSet
            Some(requested.filter(available.contains)).filter(_.nonEmpty)
