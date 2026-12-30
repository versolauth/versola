package versola.oauth.conversation

import versola.antifraud.{
  AntifraudEvents,
  AntifraudOutcome,
  ChallengeResult,
  ChallengeSubject,
  ChallengeVerifier,
  Decision,
  DecisionAction,
  PowChallengeVerifier,
  SmsBudget,
}
import versola.audit.AuditSupport.*
import versola.audit.AuthAuditDetails
import versola.audit.AuthAuditKinds
import versola.auth.model.{CredentialDeviceType, OtpCode, PasskeyName, Password}
import versola.oauth.AuthMetrics
import versola.oauth.authorize.AcrResolutionService
import versola.oauth.authorize.model.{Prompt, ResponseTypeEntry}
import versola.oauth.challenge.passkey.{PasskeyRepository, WebAuthnError, WebAuthnService}
import versola.oauth.challenge.password.PasswordService
import versola.oauth.challenge.password.model.{CheckPassword, PasswordChangeEffect, PasswordReuseError}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{
  Acr,
  AuthFactor,
  AuthFactorType,
  AuthMethodRef,
  OtpType,
  PassedAuthFactor,
  PassedFactorRecord,
  PasskeySettings,
  RegistrationFlow,
  ScopeToken,
}
import versola.oauth.consent.{ConsentDecision, ConsentService}
import versola.oauth.conversation.limit.{Acquisition, ChallengeType, LimitStatus, SubmissionLimiter}
import versola.oauth.conversation.model.{AuthId, CodeAlternative, ConversationRecord, ConversationStep}
import versola.oauth.conversation.otp.OtpService
import versola.oauth.conversation.otp.model.SubmitOtpResult
import versola.oauth.model.{AuthorizationCode, AuthorizationCodeRecord, UserAgentData}
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.model.{ClientEntry, PriorSession, PublicSessionId, SessionId, SessionRecord, UserAgentDetails, UserAgentId}
import versola.oauth.session.{SessionRepository, UserAgentRepository}
import versola.oauth.token.AuthorizationCodeRepository
import versola.oauth.userinfo.UserInfoService
import versola.user.model.{Login, UserId, UserRecord}
import versola.user.move.DepartureRefusal
import versola.user.{UserDirectory, UserRepository, UserService}
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.Observability
import versola.util.{AuthPropertyGenerator, Base64, CoreConfig, Email, MAC, Phone, RoutingKey, Secret, SecureRandom, SecurityService}
import zio.*
import zio.prelude.NonEmptyList

import java.time.Instant

trait ConversationService:
  def find(authId: AuthId): Task[Option[ConversationRecord]]

  /** Sends the first code of a step, unless the antifraud decision asks for a proof first. A `Challenge` is put to a
    * client that can answer one (`proof` says so) as [[ConversationResult.Challenged]], with nothing sent and the
    * conversation left where it is, and the same request is made again with the answer; a client that cannot answer
    * one is refused, as a blocked request is. Only a verifier that is off or fails lets such a request through, as a
    * plain send.
    */
  def prepareInitialOtp(
      authId: AuthId,
      conversation: ConversationRecord,
      credential: Either[Email, Phone],
      factorIndex: Int,
      proof: ProofInput,
  ): Task[ConversationResult.Render]

  /** The page's ask for another code. Until `otpResendAfter` has passed since the last code went out (or was faked), nothing is
    * sent and nothing is counted: the answer is the same page, which shows what is left of the wait. After that it is
    * [[prepareInitialOtp]]. A step that is still pending has had no code yet and is not held here. */
  def resendOtp(
      authId: AuthId,
      conversation: ConversationRecord,
      credential: Either[Email, Phone],
      factorIndex: Int,
      proof: ProofInput,
  ): Task[ConversationResult.Render]

  def prepareInitialPassword(
      authId: AuthId,
      conversation: ConversationRecord,
      credential: Either[Email, Phone],
      factorIndex: Int,
  ): Task[ConversationResult.Render]

  def checkOtp(
      conversation: ConversationRecord,
      otp: ConversationStep.Otp,
      submittedCode: OtpCode,
      authId: AuthId,
  ): Task[ConversationResult]

  def preparePasswordStep(
      authId: AuthId,
      conversation: ConversationRecord,
      factorIndex: Int,
  ): Task[ConversationResult.Render]

  def checkPassword(
      conversation: ConversationRecord,
      passwordStep: ConversationStep.Password,
      submittedPassword: Password,
      authId: AuthId,
  ): Task[ConversationResult]

  /** Authenticate a login+password submission from the combined credential form.
    * Verifies the password of `found`, the user the caller read by `login` (none when there is no such user), and advances the conversation.
    * On failure re-renders the Credential step with `loginFailed = true`.
    */
  def checkLoginPassword(
      authId: AuthId,
      conversation: ConversationRecord,
      login: Login,
      password: Password,
      found: Option[UserRecord],
  ): Task[ConversationResult]

  /** Sets a new permanent password after the user authenticated with a temporary one.
    * Deletes the temporary password, records the password AMR factor, and returns StepPassed.
    * On reuse error re-renders the SetPassword step with `passwordReused = true`.
    */
  def setNewPassword(
      conversation: ConversationRecord,
      setPasswordStep: ConversationStep.SetPassword,
      newPassword: Password,
      authId: AuthId,
  ): Task[ConversationResult]

  /** Renders the SetPassword step after all primary auth factors have been satisfied.
    * Called by the router when `conversation.needsPasswordChange` is true and no more factors
    * remain, and when a registration flow reaches its SetPassword step.
    */
  def offerSetPassword(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render]

  /** Completes the conversation, first gating on consent: when the client requires a grant the
    * user has not given for the requested scope, the Consent step is rendered instead and no
    * authorization code is issued yet.
    */
  def finish(
      authId: AuthId,
      conversation: ConversationRecord,
  ): Task[ConversationResult.Render]

  /** Records the scope the user allowed on the consent screen and finishes the conversation.
    * Re-renders the step flagged invalid when the submitted grant is not acceptable.
    */
  def allowConsent(
      authId: AuthId,
      conversation: ConversationRecord,
      consentStep: ConversationStep.Consent,
      submittedScope: Set[ScopeToken],
  ): Task[ConversationResult.Render]

  /** Begin a discoverable assertion ceremony; stores the request state on the Credential step.
    * Returns the JSON public-key options to pass to `navigator.credentials.get()`.
    */
  def startPasskeyAssertion(
      authId: AuthId,
      conversation: ConversationRecord,
      step: ConversationStep.Credential,
      settings: PasskeySettings,
  ): Task[String]

  /** Positions the conversation on a passkey-only credential step: the user is already identified and
    * the ACR being pursued needs a passkey, so nothing else is offered. A user with no passkey the
    * client's flow can use cannot be given the step and is denied.
    */
  def promptPasskey(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render]

  /** Verify the authenticator's assertion response.
    * On success: updates the conversation with the resolved user and advances to enrollment-offer or finish.
    * On failure: clears the passkeyRequest and re-renders the Credential step.
    *
    * `ipAddress` is a server-controlled throttle subject (the client cannot influence it), used
    * alongside the client-chosen credential id so random-id probing is still rate-limited.
    */
  def finishPasskeyAssertion(
      authId: AuthId,
      record: ConversationRecord,
      response: String,
      ipAddress: Option[String],
  ): Task[ConversationResult.Render]

  /** Begins the assertion of a passkey submitted from the code page itself in place of the code, and stores the request on the
    * code step. The ceremony is the same for every conversation, discoverable with an empty allow list (passkeys are resident, so
    * the authenticator offers what it holds): one restricted to the user's passkeys would list them for a number that has an
    * account and nothing for one that has none, and the options would tell which numbers are accounts. `None` when the passkey
    * is not one of the alternatives the page may offer now.
    */
  def startPasskeyOnCode(
      authId: AuthId,
      conversation: ConversationRecord,
      otp: ConversationStep.Otp,
      settings: PasskeySettings,
  ): Task[Option[String]]

  /** Verifies the assertion of a passkey submitted from the code page. A passed passkey is `StepPassed`, recorded as passed
    * (the code is not entered, and the step stays the code step until the caller moves it on); a failed or unknown one
    * re-renders the same code page, with that said and nothing else changed. A passkey is accepted only for the user the
    * conversation identifies: another user's, one asserted for a number that is nobody's and one asserted in a registration
    * end at the access page.
    */
  def checkPasskeyOnCode(
      authId: AuthId,
      conversation: ConversationRecord,
      otp: ConversationStep.Otp,
      response: String,
      ipAddress: Option[String],
  ): Task[ConversationResult]

  /** After all primary auth factors pass: if the tenant has passkey settings and the user has no
    * passkey yet, starts a registration ceremony and renders the PasskeyEnroll step.
    * Otherwise, finishes immediately.
    */
  def offerPasskeyEnroll(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render]

  /** Finish a passkey enrollment ceremony. Returns `StepPassed` so the caller decides what
    * follows; a failed ceremony re-renders the enrollment step instead.
    */
  def finishPasskeyEnroll(
      authId: AuthId,
      conversation: ConversationRecord,
      enrollStep: ConversationStep.PasskeyEnroll,
      response: String,
      name: PasskeyName,
  ): Task[ConversationResult]

  /** Skip passkey enrollment. Returns `StepPassed` so the caller decides what follows. */
  def skipPasskey(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult]

  /** Enter the registration flow without creating an account. The credential remains pending
    * until its OTP challenge passes.
    */
  def startRegistration(
      authId: AuthId,
      conversation: ConversationRecord,
      flow: RegistrationFlow,
      credential: Either[Email, Phone],
  ): Task[RegistrationEntry | ConversationResult.WriteConflict.type]

  /** Create the account after the entry credential has been verified and before account-bound
    * setup such as password or passkey enrollment.
    *
    * @param handed the verification was made by another cell and sealed to this one: the account may only be created, and a credential
    *   that is held already is [[RegistrationEntry.Refused]] with nothing written
    */
  def registerVerifiedUser(
      authId: AuthId,
      conversation: ConversationRecord,
      flow: RegistrationFlow,
      credential: Either[Email, Phone],
      handed: Boolean,
  ): Task[RegistrationEntry | ConversationResult.WriteConflict.type | ConversationResult.ServiceUnavailable.type]

  /** Overwrite the conversation step to AccessDenied and return the render result. */
  def accessDenied(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render]

/** Outcome of entering the registration flow. */
sealed trait RegistrationEntry

object RegistrationEntry:
  /** The user is positioned on the first registration step. */
  case class Registering(conversation: ConversationRecord) extends RegistrationEntry

  /** The directory refused the registration because this cell does not take users and nobody holds the address.
    *
    * @param home the cell that takes it; `None` when no cell takes users
    */
  case class NotTaking(home: Option[RoutingKey.CellId]) extends RegistrationEntry

  /** A registration handed in by another cell would not have created a user: the credential is held already. Nothing was written.
    *
    * @param reason for the error record, never a credential
    */
  case class Refused(reason: String) extends RegistrationEntry

  /** The address is held by a user of another cell: it was nobody's when it was typed here, and was claimed there before its code was
    * confirmed. Nothing was written.
    *
    * @param home the cell that holds the user
    */
  case class HeldElsewhere(home: RoutingKey.CellId) extends RegistrationEntry

object ConversationService:
  /** What the event log names the SMS budget as when it refused a code, or, in `shadow`, would have refused one that went out. */
  private val SmsBudgetRule = "sms_budget"

  /** What the event log names the tenant's own limit on requests for a code as, so that a refusal by it can be told from one by
    * the budget: both are `throttled`. It is not a decision of the antifraud engine, so the event carries no action for it. */
  private val TenantLimitRule = "tenant_otp_request"

  /** Built from the services by name: `ZLayer.fromFunction` takes at most 22 arguments, and the constructor has more. */
  def live =
    ZLayer.fromZIO:
      for
        otpService <- ZIO.service[OtpService]
        passwordService <- ZIO.service[PasswordService]
        conversationRepository <- ZIO.service[ConversationRepository]
        userRepository <- ZIO.service[UserRepository]
        authorizationCodeRepository <- ZIO.service[AuthorizationCodeRepository]
        sessionRepository <- ZIO.service[SessionRepository]
        authPropertyGenerator <- ZIO.service[AuthPropertyGenerator]
        securityService <- ZIO.service[SecurityService]
        userInfoService <- ZIO.service[UserInfoService]
        config <- ZIO.service[CoreConfig]
        submissionLimiter <- ZIO.service[SubmissionLimiter]
        webAuthnService <- ZIO.service[WebAuthnService]
        passkeyRepository <- ZIO.service[PasskeyRepository]
        configService <- ZIO.service[OAuthConfigurationService]
        acrResolutionService <- ZIO.service[AcrResolutionService]
        userAgentRepository <- ZIO.service[UserAgentRepository]
        secureRandom <- ZIO.service[SecureRandom]
        userService <- ZIO.service[UserService]
        consentService <- ZIO.service[ConsentService]
        antifraudEvents <- ZIO.service[AntifraudEvents]
        challengeVerifier <- ZIO.service[ChallengeVerifier]
        codeAlternatives <- ZIO.service[CodeAlternativeService]
        audit <- ZIO.service[AuditEvents]
      yield Impl(
        otpService,
        passwordService,
        conversationRepository,
        userRepository,
        authorizationCodeRepository,
        sessionRepository,
        authPropertyGenerator,
        securityService,
        userInfoService,
        config,
        submissionLimiter,
        webAuthnService,
        passkeyRepository,
        configService,
        acrResolutionService,
        userAgentRepository,
        secureRandom,
        userService,
        consentService,
        antifraudEvents,
        challengeVerifier,
        codeAlternatives,
        audit,
      )

  class Impl(
      otpService: OtpService,
      passwordService: PasswordService,
      conversationRepository: ConversationRepository,
      userRepository: UserRepository,
      authorizationCodeRepository: AuthorizationCodeRepository,
      sessionRepository: SessionRepository,
      authPropertyGenerator: AuthPropertyGenerator,
      securityService: SecurityService,
      userInfoService: UserInfoService,
      config: CoreConfig,
      submissionLimiter: SubmissionLimiter,
      webAuthnService: WebAuthnService,
      passkeyRepository: PasskeyRepository,
      configService: OAuthConfigurationService,
      acrResolutionService: AcrResolutionService,
      userAgentRepository: UserAgentRepository,
      secureRandom: SecureRandom,
      userService: UserService,
      consentService: ConsentService,
      antifraudEvents: AntifraudEvents,
      challengeVerifier: ChallengeVerifier,
      codeAlternatives: CodeAlternativeService,
      audit: AuditEvents,
  ) extends ConversationService:
    export conversationRepository.find

    /** A write of the user's rows that the repository refused because the user's move began after the router's check (versolauth/versola#1051):
      * the step is the one that check renders, "service unavailable", and the user, leaving or gone, is the one nothing is written for.
      * (A step that has taken the conversation off the shelf before it writes, as the sign-in's last one does, leaves it gone: the
      * person starts the sign-in again.) */
    private def renderAway[A <: ConversationResult](
        effect: IO[Throwable | DepartureRefusal, A],
    ): Task[A | ConversationResult.ServiceUnavailable.type] =
      effect.catchAll:
        case _: DepartureRefusal => Observability.setError("user_leaving").as(ConversationResult.ServiceUnavailable)
        case failure: Throwable => ZIO.fail(failure)

    /** Step-up conversations (an existing session re-verified toward a target ACR) throttle under
      * their own challenge types, so their attempts stay out of the regular sign-in budget.
      */
    private def throttleType(conversation: ConversationRecord, base: ChallengeType): ChallengeType =
      ChallengeType.forConversation(
        stepUp = conversation.priorSessionId.isDefined && conversation.targetAcr.isDefined,
        base = base,
      )

    /** `login.step`: one step of the conversation judged. `reason` is a closed word (`locked`, `throttled`, `wrong_code`,
      * `invalid_password`, `antifraud_block`, ...). Where no account is resolved yet the keyed hash of the credential the person typed
      * stands in for it, the one antifraud keeps, so the steps of one unknown subject can be told together without storing the
      * address or number. */
    private def auditStep(
        authId: AuthId,
        conversation: ConversationRecord,
        step: String,
        outcome: AuditOutcome,
        reason: Option[String] = None,
        userId: Option[UserId] = None,
        afDecision: Option[String] = None,
    ): Task[Unit] =
      val subject = userId.orElse(conversation.userId)
      for
        hash <- if subject.isEmpty then ZIO.foreach(conversation.credential)(antifraudEvents.subjectHash(_)).orElseSucceed(None) else ZIO.none
        _ <- audit.log(
          AuditDraft(
            kind = AuthAuditKinds.LoginStep,
            outcome = outcome,
            reason = reason,
            actor = None,
            userId = subject,
            target = None,
            details = AuthAuditDetails.LoginStep(
              step = step,
              conversationId = authId.toString,
              kind = AuthMetrics.conversationKind(conversation),
              subjectHash = hash,
              afDecision = afDecision,
            ),
          ),
        )
      yield ()

    private def auditPasswordCheck(
        authId: AuthId,
        conversation: ConversationRecord,
        userId: UserId,
        check: CheckPassword,
    ): Task[Unit] =
      check match
        case CheckPassword.Success | CheckPassword.Temporary =>
          auditStep(authId, conversation, "password", AuditOutcome.success, userId = Some(userId))
        case CheckPassword.TemporaryExpired =>
          auditStep(authId, conversation, "password", AuditOutcome.failure, Some("temporary_expired"), Some(userId))
        case _: CheckPassword.OldPassword => auditStep(authId, conversation, "password", AuditOutcome.failure, Some("old_password"), Some(userId))
        case CheckPassword.Failure => auditStep(authId, conversation, "password", AuditOutcome.failure, Some("invalid_password"), Some(userId))

    private def otpRequested(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        outcome: AntifraudOutcome,
        decision: Option[Decision] = None,
    ): UIO[Unit] =
      antifraudEvents.otpRequested(authId, conversation.clientId, conversation.userAgent, credential, outcome, decision.filter(_ != Decision.allow))

    private def otpChecked(authId: AuthId, conversation: ConversationRecord, outcome: AntifraudOutcome): UIO[Unit] =
      ZIO.foreachDiscard(conversation.credential): credential =>
        antifraudEvents.otpChecked(authId, conversation.clientId, conversation.userAgent, credential, outcome)

    override def accessDenied(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render] =
      conversationRepository.overwrite(authId, conversation.copy(step = ConversationStep.AccessDenied))
        .as(ConversationResult.RenderStep(ConversationStep.AccessDenied))

    private def renderStep(authId: AuthId, conversation: ConversationRecord, step: ConversationStep): Task[ConversationResult.Render] =
      conversationRepository.overwrite(authId, conversation.copy(step = step))
        .flatMap:
          case true => ZIO.succeed(ConversationResult.RenderStep(step))
          case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)

    /** Records a failed attempt, then renders the step the failure produced — denying access on a
      * persistent ban, flagging the rate limit (with the seconds until input reopens) on a
      * short-window hit, or rendering normally otherwise.
      */
    private def worstStatus(a: LimitStatus, b: LimitStatus): LimitStatus =
      (a, b) match
        case (LimitStatus.Banned, _) | (_, LimitStatus.Banned) => LimitStatus.Banned
        case (LimitStatus.RateLimited(s), _) => LimitStatus.RateLimited(s)
        case (_, LimitStatus.RateLimited(s)) => LimitStatus.RateLimited(s)
        case _ => LimitStatus.Allowed

    private def recordLimitAndRender(
        authId: AuthId,
        conversation: ConversationRecord,
        subject: String,
        challengeType: ChallengeType,
    )(step: Option[Long] => ConversationStep): Task[ConversationResult.Render] =
      submissionLimiter.recordLimit(conversation.clientId, subject, challengeType).flatMap(renderAfterFailure(authId, conversation, _)(step))

    /** Renders what a failed attempt, already charged, produced: `status` is the one including that attempt. */
    private def renderAfterFailure(
        authId: AuthId,
        conversation: ConversationRecord,
        status: LimitStatus,
    )(step: Option[Long] => ConversationStep): Task[ConversationResult.Render] =
      status match
        case LimitStatus.Banned => accessDenied(authId, conversation)
        case LimitStatus.RateLimited(retryAfter) => renderStep(authId, conversation, step(Some(retryAfter)))
        case LimitStatus.Allowed => renderStep(authId, conversation, step(None))

    /** A real send is timed, and a fake one (see [[OtpService]]: nothing goes to the provider) waits as long as a recent real
      * one took, so that the answer to a request does not tell which of the two it was. A pumper who timed the answers
      * would otherwise find that the fast ones are never delivered. */
    private def sendTimed(
        step: ConversationStep.Otp,
        credential: Either[Email, Phone],
        authId: AuthId,
        conversation: ConversationRecord,
    ): Task[Unit] =
      // A fake send does the work around the send too (the template lookup and so on), and a real one's time covers all of
      // that: so the fake waits for what is left of the sample, not the whole of it, or it would be slower by that work.
      if step.isFake then
        otpService.sendOtp(step, credential, authId, conversation.clientId, conversation.uiLocales).timed.flatMap: (elapsed, _) =>
          antifraudEvents.fakeSendDelay.flatMap: delay =>
            val remaining = delay.minus(elapsed)
            ZIO.sleep(remaining).unless(remaining.isNegative || remaining.isZero).unit
      else
        otpService.sendOtp(step, credential, authId, conversation.clientId, conversation.uiLocales).timed.flatMap: (took, _) =>
          antifraudEvents.sendTook(took)

    private def sentOutcome(step: ConversationStep.Otp, decision: Decision): AntifraudOutcome =
      if !step.isFake then AntifraudOutcome.sent
      else if decision.action == DecisionAction.Fake then AntifraudOutcome.faked
      // A refused request that was answered as a send (see `withheld`): the event says what the decision was.
      else if decision.action == DecisionAction.Block then AntifraudOutcome.blocked
      else AntifraudOutcome.suppressed

    private def sendInitialOtp(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        decision: Decision,
        // Set once a real code has gone out: the destination's count, held since the decision, then stands (see `decideAndSend`).
        codeSent: Ref[Boolean],
        // A `Block` whose answer is the code page, nothing sent, because the person has a way past the code (see
        // [[CodeAlternativeService]]): a fake send for a refused request, so that the page cannot be told from the page of
        // a request that was let through.
        withheld: Boolean = false,
    ): Task[ConversationResult.Render] =
      for
        effectiveUserId = conversation.userId
        _ <- ZIO.foreachDiscard(effectiveUserId)(uid => Observability.setUserId(uid.toString))
        otp <- otpService.prepareOtp(
          previous = None,
          userId = effectiveUserId,
          clientId = conversation.clientId,
          isRegistering = conversation.isRegistering,
          forceFake = decision.action == DecisionAction.Fake || withheld,
        )
        // A fake send looks like a real one to the person; the log says what it was, which they are never told.
        _ <- auditStep(authId, conversation, "otp_request", AuditOutcome.denied, Some("antifraud_fake"), afDecision = Some(decision.action.toString))
          .when(decision.action == DecisionAction.Fake)
        // Asked for every phone number, a code that stands in for an unknown user included, and answered the same:
        // were a closed range to refuse only the numbers that get a real code, the refusal would tell which
        // numbers are users. Only a real code is charged, so trying numbers cannot close a range.
        charged = credential.isRight && otp.real.isDefined
        chargedAt <- Clock.instant
        // From the charge to the send nothing may leave the count standing for a code that did not go out: an
        // error, a lost write and an interruption all give it back, which is why the stretch is entered
        // uninterruptibly and the return is the exit of what follows.
        result2 <- ZIO.uninterruptibleMask: restore =>
          for
            budget <- credential match
              case Right(phone) => antifraudEvents.allowSms(conversation.clientId, phone, chargedAt, charge = otp.real.isDefined)
              case Left(_) => ZIO.succeed(SmsBudget.Decision.Allowed)
            allowed = budget != SmsBudget.Decision.Refused
            // In shadow a closed range sends the code all the same, and the event says what the budget would have done.
            // A refusal says what refused, as the shadow of one does: without the rule a closed range reads like the tenant's limit.
            recorded = budget match
              case SmsBudget.Decision.WouldRefuse =>
                decision.copy(wouldAction = DecisionAction.Block, firedRules = decision.firedRules :+ SmsBudgetRule)
              case SmsBudget.Decision.Refused =>
                decision.copy(action = DecisionAction.Block, wouldAction = DecisionAction.Block, firedRules = decision.firedRules :+ SmsBudgetRule)
              case SmsBudget.Decision.Allowed => decision
            sentOut <- Ref.make(false)
            giveBack = ZIO.foreachDiscard(credential.toOption.filter(_ => charged))(phone =>
              antifraudEvents.releaseSms(conversation.clientId, phone, chargedAt),
            )
            rendered <-
              if !allowed then
                auditStep(authId, conversation, "otp_request", AuditOutcome.denied, Some("throttled"), afDecision = Some(decision.action.toString)) *>
                  otpRequested(authId, conversation, credential, AntifraudOutcome.throttled, Some(recorded)) *> accessDenied(authId, conversation)
              else
                restore:
                  for
                    now <- Clock.instant
                    sentStep = otp.copy(factorIndex = factorIndex, timesRequested = 1, lastSentAt = Some(now))
                    updatedConversation = conversation.copy(
                      userId = effectiveUserId,
                      // Persist the credential once it has been entered or resolved from the selected flow for OTP dispatch.
                      credential = Some(credential),
                      step = sentStep,
                      userEmail = conversation.userEmail,
                      userPhone = conversation.userPhone,
                      userLogin = conversation.userLogin,
                      userClaims = conversation.userClaims,
                    )
                    written <- conversationRepository.overwrite(authId, updatedConversation)
                    sentResult <- if written then
                      // The flag goes up in the same uninterruptible step in which the send is known to have
                      // succeeded, so an interruption cannot fall between the two and give back a code that went.
                      ZIO.uninterruptibleMask(sending =>
                        sending(sendTimed(sentStep, credential, authId, conversation)) <* sentOut.set(true) <* codeSent.set(!sentStep.isFake),
                      )
                        .tapBoth(
                          _ => otpRequested(authId, conversation, credential, AntifraudOutcome.provider_error, Some(recorded)),
                          _ =>
                            otpRequested(authId, conversation, credential, sentOutcome(sentStep, decision), Some(recorded)),
                        )
                        .as(ConversationResult.RenderStep(sentStep): ConversationResult.Render)
                    else
                      Observability.setError("write_conflict").as(ConversationResult.WriteConflict)
                  yield sentResult
                .onExit(_ => ZIO.unlessZIO(sentOut.get)(giveBack))
          yield rendered
      yield result2

    override def resendOtp(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        proof: ProofInput,
    ): Task[ConversationResult.Render] =
      conversation.step match
        case otp: ConversationStep.Otp if !otp.pending =>
          for
            settings <- configService.getOtpSettings(conversation.clientId)
            now <- Clock.instant
            // In whole seconds, as the page counts what is left (see `ConversationRenderService`): the button and this agree.
            waited = otp.lastSentAt.forall(sentAt => now.getEpochSecond - sentAt.getEpochSecond >= settings.resendAfter.toLong)
            result <-
              if waited then prepareInitialOtp(authId, conversation, credential, factorIndex, proof)
              else ZIO.succeed(ConversationResult.RenderStep(otp): ConversationResult.Render)
          yield result
        case _ => prepareInitialOtp(authId, conversation, credential, factorIndex, proof)

    override def prepareInitialOtp(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        proof: ProofInput,
    ): Task[ConversationResult.Render] =
      val subject = credential.merge
      // The pause is what a request pays that cannot do work: a plain post's ask for the code from the pending step (and a script's
      // where there is no proof of work to ask for), honoured only once the pause is over. Sooner it is answered with the
      // same page and nothing else: no code, no error, not counted. A script's ask while a proof of work can be asked for is
      // not held back: it is given the challenge, at once, and pays with work.
      val asking = pending(conversation) && (proof == ProofInput.NoScript || (proof == ProofInput.Asked && !challengeVerifier.enabled))
      Clock.instant.flatMap: now =>
        conversation.step match
          case otp: ConversationStep.Otp if asking && otp.pauseRemaining(now) > 0 =>
            ZIO.succeed(ConversationResult.RenderStep(otp): ConversationResult.Render)
          case _ => requestCode(authId, conversation, credential, factorIndex, proof, subject, asking)

    private def requestCode(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        proof: ProofInput,
        subject: String,
        waited: Boolean,
    ): Task[ConversationResult.Render] =
      for
        // A ban earned by submitting wrong codes also blocks asking for new ones; the request limit
        // itself is enforced by the tryAcquire below, which checks and charges in one step.
        submitStatus <- submissionLimiter.statusFor(
          conversation.clientId,
          subject,
          List(throttleType(conversation, ChallengeType.OtpSubmit)),
        )
        // Checked before the claim (a hash and a MAC, nothing stored), so that a request that was paid for already is not
        // charged again: the one that carries the answer to a challenge it was given. A forged or wrong answer proves
        // nothing and is charged like any request. What is kept of the answer is kept in the conversation: a wrong one is
        // counted there, and a right one is spent there, so that neither the count nor a solved token can be got back by
        // sending the same token again.
        verdict <- proof match
          case ProofInput.Answered(token, solution) if submitStatus == LimitStatus.Allowed =>
            challengeSubject(
              authId,
              conversation,
              credential,
            ).flatMap(challengeVerifier.verify(_, token, solution)).flatMap(settle(authId, conversation, _)).map(Some(_))
          case _ => ZIO.none
        // The ask of a request left pending (after its pause, or a script's, which is given a proof to solve) is that request
        // made again: it took its step and was counted when it was left, and one code is one step and one count.
        paid = verdict.contains(ChallengeResult.Passed) || waited || (pending(conversation) && proof == ProofInput.Asked)
        requestStatus <- submitStatus match
          // Claimed before anything is sent: were this left until after sendOtp, concurrent requests
          // for the same credential would all observe the pre-limit state and each send an OTP.
          //
          // The claim also sits ahead of the OTP generation and the conversation write below, so a
          // flood is rejected before it costs us either. The price is that anything failing between
          // here and sendOtp — a lost optimistic-concurrency race on the conversation, most
          // plausibly a double-clicked resend — burns an attempt without an OTP going out. Charging
          // later would avoid that, but only by doing the generation and the write for every request
          // in the flood first, which is exactly the work the limit exists to shed.
          //
          // A logical request takes one step of the limit: the one that is challenged pays, and what follows from it does not.
          case LimitStatus.Allowed =>
            if paid then ZIO.succeed(LimitStatus.Allowed)
            else submissionLimiter.tryAcquire(conversation.clientId, subject, throttleType(conversation, ChallengeType.OtpRequest))
          case denied => ZIO.succeed(denied)
        result <- requestStatus match
          case LimitStatus.Banned | LimitStatus.RateLimited(_) =>
            otpRequested(
              authId,
              conversation,
              credential,
              AntifraudOutcome.throttled,
              Some(Decision(action = DecisionAction.Allow, score = 0, firedRules = List(TenantLimitRule))),
            ) *>
              accessDenied(authId, conversation)
          case LimitStatus.Allowed => decideAndSend(authId, conversation, credential, factorIndex, proof, verdict, paid, waited)
      yield result

    /** What the conversation makes of a verifier's answer: a wrong solution is counted (and the answer says how many the
      * conversation has made), a right one is spent, once; one that was spent already, or by a request that was faster,
      * is not a solution any more. */
    private def settle(authId: AuthId, conversation: ConversationRecord, result: ChallengeResult): Task[ChallengeResult] =
      def wrong = conversationRepository.recordChallengeFailure(authId).map(ChallengeResult.Failed(_))
      result match
        case ChallengeResult.Passed =>
          conversationRepository.consumeChallenge(authId, conversation.challengeSolved).flatMap:
            case true => ZIO.succeed(ChallengeResult.Passed)
            case false => wrong
        case ChallengeResult.Failed(_) => wrong
        case ChallengeResult.Expired => ZIO.succeed(ChallengeResult.Expired)

    /** The one place a request for a code is judged. A solution is checked first, and the decision then made as for any
      * request, so that a block, a fake and the lists still apply, but without counting the request a second time: it is
      * the one that was challenged, made again. A proof only answers a `Challenge`. */
    private def decideAndSend(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        proof: ProofInput,
        verdict: Option[ChallengeResult],
        paid: Boolean,
        waited: Boolean,
    ): Task[ConversationResult.Render] =
      val solved = verdict.contains(ChallengeResult.Passed)
      // The decision counts the destination before it judges (see `AntifraudEvents.decideOtpRequest`). From there to the send nothing may
      // leave that count standing for a code that did not go out: a refusal, a challenge, a fake, an error and an interruption all give
      // it back, which is why the stretch is entered uninterruptibly and the return is the exit of what follows.
      ZIO.uninterruptibleMask: restore =>
        for
          codeSent <- Ref.make(false)
          // A request that was paid for is the one already counted, made again; a wrong or forged answer is not, or any
          // request could opt out of the counters by attaching one.
          decision <- antifraudEvents.decideOtpRequest(conversation.clientId, conversation.userAgent, credential, repeated = paid)
          result <- restore(judged(authId, conversation, credential, factorIndex, proof, verdict, waited, solved, decision, codeSent))
            .onExit(_ => ZIO.unlessZIO(codeSent.get)(antifraudEvents.otpNotSent(credential)))
        yield result

    private def judged(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        proof: ProofInput,
        verdict: Option[ChallengeResult],
        waited: Boolean,
        solved: Boolean,
        decision: Decision,
        codeSent: Ref[Boolean],
    ): Task[ConversationResult.Render] =
      for
        result <-
          if decision.action == DecisionAction.Block then
            // Where the code page offers a passkey, a refused send is answered as a send: the code page, nothing sent, as
            // for a `Fake`, so that the page is the same for every number and the way past the code is on it. Where the
            // page offers nothing, there is nothing more than the access page.
            auditStep(
              authId,
              conversation,
              "otp_request",
              AuditOutcome.denied,
              Some("antifraud_block"),
              afDecision = Some(decision.action.toString),
            ) *>
              codeAlternatives.available(conversation).flatMap:
                case Nil =>
                  otpRequested(authId, conversation, credential, AntifraudOutcome.blocked, Some(decision)) *> accessDenied(authId, conversation)
                case _ => sendInitialOtp(authId, conversation, credential, factorIndex, decision, codeSent, withheld = true)
          else if decision.action != DecisionAction.Challenge then
            sendInitialOtp(authId, conversation, credential, factorIndex, decision, codeSent)
          else if solved then
            challengeStep(authId, conversation, credential, AntifraudOutcome.challenge_passed, decision, level = None) *>
              sendInitialOtp(authId, conversation, credential, factorIndex, decision, codeSent)
          // A challenge paid by waiting: the code goes out, as the ask of a request that did the work would have sent it.
          else if waited then
            challengeStep(
              authId,
              conversation,
              credential,
              AntifraudOutcome.challenge_passed,
              decision,
              level = None,
              kind = ChallengeVerifier.PauseKind,
            ) *>
              sendInitialOtp(authId, conversation, credential, factorIndex, decision, codeSent)
          else challenge(authId, conversation, credential, factorIndex, decision, proof, verdict, codeSent)
      yield result

    private def pending(conversation: ConversationRecord): Boolean =
      conversation.step match
        case otp: ConversationStep.Otp => otp.pending
        case _ => false

    /** A request that cannot answer a challenge here (a password form's post, `/authorize` with `login_hint`) is not
      * refused: it is left on the code step with nothing sent, and that page asks for the code as a resend, which it can
      * answer. A script that posts without answering gets a page and no code. */
    private def leavePending(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        decision: Decision,
    ): Task[ConversationResult.Render] =
      for
        now <- Clock.instant
        step = ConversationStep.Otp(
          real = None,
          timesRequested = 0,
          timesSubmitted = 0,
          factorIndex = factorIndex,
          rateLimitExceeded = false,
          lockedSeconds = 0,
          lastSentAt = None,
          pendingUntil = Some(now.plusMillis(challengeVerifier.pause.toMillis)),
        )
        _ <- ZIO.foreachDiscard(conversation.userId)(uid => Observability.setUserId(uid.toString))
        written <- conversationRepository.overwrite(authId, conversation.copy(credential = Some(credential), step = step))
        result <-
          if written then
            // Asked for again by the page, it is the same request: recorded once.
            ZIO.unless(pending(conversation))(challengeStep(
              authId,
              conversation,
              credential,
              AntifraudOutcome.challenged,
              decision,
              level = None,
              kind = ChallengeVerifier.PauseKind,
            ))
              .as(ConversationResult.RenderStep(step): ConversationResult.Render)
          else Observability.setError("write_conflict").as(ConversationResult.WriteConflict)
      yield result

    private def challengeSubject(authId: AuthId, conversation: ConversationRecord, credential: Either[Email, Phone]): Task[ChallengeSubject] =
      for
        hash <- antifraudEvents.subjectHash(credential)
        client <- configService.find(conversation.clientId)
        // The code last sent in this conversation: sending one spends every challenge made before it.
        generation = conversation.step match
          case otp: ConversationStep.Otp => otp.lastSentAt.fold(0L)(_.toEpochMilli)
          case _ => 0L
      yield ChallengeSubject(
        tenantId = client.map(_.tenantId),
        clientId = conversation.clientId,
        conversationId = authId,
        subjectHash = hash,
        generation = generation,
        solved = conversation.challengeSolved,
      )

    private def challengeStep(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        outcome: AntifraudOutcome,
        decision: Decision,
        level: Option[Int],
        kind: String = PowChallengeVerifier.Kind,
    ): UIO[Unit] =
      antifraudEvents.challengeStep(
        authId,
        conversation.clientId,
        conversation.userAgent,
        credential,
        outcome,
        decision,
        kind,
        level,
      )

    /** A `Challenge` that was not answered rightly: put it to the client, leave it pending when the client cannot answer
      * here, or refuse the request when the client has answered wrongly too often. A challenge that cannot be made at all
      * (the verifier is off, or failed) is the engine failing open: sent. */
    private def challenge(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
        decision: Decision,
        proof: ProofInput,
        verdict: Option[ChallengeResult],
        codeSent: Ref[Boolean],
    ): Task[ConversationResult.Render] =
      // The conversation's count, which `settle` got when the answer was wrong; an answer that came after a right one
      // (or a request that gave none) goes by what the conversation has.
      val attempts = verdict match
        case Some(ChallengeResult.Failed(made)) => made
        case _ => conversation.challengeFailed
      val wrongNow = verdict.exists(_.isInstanceOf[ChallengeResult.Failed])
      def refuse =
        otpRequested(authId, conversation, credential, AntifraudOutcome.blocked, Some(decision)) *>
          Observability.setError("challenge_refused") *> accessDenied(authId, conversation)
      for
        _ <- ZIO.when(wrongNow)(challengeStep(authId, conversation, credential, AntifraudOutcome.challenge_failed, decision, level = None))
        result <-
          if !challengeVerifier.enabled then sendInitialOtp(authId, conversation, credential, factorIndex, decision, codeSent)
          else if attempts >= challengeVerifier.maxAttempts then refuse
          else if proof == ProofInput.NoScript then leavePending(authId, conversation, credential, factorIndex, decision)
          else
            challengeSubject(authId, conversation, credential).flatMap(challengeVerifier.issue(_, decision.score)).flatMap:
              case Some(challenge) =>
                challengeStep(authId, conversation, credential, AntifraudOutcome.challenged, decision, Some(challenge.level))
                  .as(ConversationResult.Challenged(challenge): ConversationResult.Render)
              case None => sendInitialOtp(authId, conversation, credential, factorIndex, decision, codeSent)
      yield result

    override def prepareInitialPassword(
        authId: AuthId,
        conversation: ConversationRecord,
        credential: Either[Email, Phone],
        factorIndex: Int,
    ): Task[ConversationResult.Render] =
      for
        effectiveUserId = conversation.userId
        _ <- ZIO.foreachDiscard(effectiveUserId)(uid => Observability.setUserId(uid.toString))
        status <- effectiveUserId match
          case Some(userId) =>
            submissionLimiter.statusForSubjects(
              conversation.clientId,
              List(userId.toString, credential.merge),
              throttleType(conversation, ChallengeType.PasswordSubmit),
            )
          case None =>
            ZIO.succeed(LimitStatus.Allowed)

        result <- status match
          case LimitStatus.Banned | LimitStatus.RateLimited(_) =>
            accessDenied(authId, conversation)
          case LimitStatus.Allowed =>
            val passwordStep = ConversationStep.Password(
              timesSubmitted = 0,
              oldPasswordChangedAt = None,
              factorIndex = factorIndex,
              rateLimitExceeded = false,
            )
            val updatedConversation = conversation.copy(
              userId = effectiveUserId,
              credential = Some(credential),
              step = passwordStep,
              userEmail = conversation.userEmail,
              userPhone = conversation.userPhone,
              userLogin = conversation.userLogin,
              userClaims = conversation.userClaims,
            )
            conversationRepository.overwrite(authId, updatedConversation)
              .flatMap:
                case true => ZIO.succeed(ConversationResult.RenderStep(passwordStep))
                case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)
      yield result

    override def checkOtp(
        conversation: ConversationRecord,
        otp: ConversationStep.Otp,
        submittedCode: OtpCode,
        authId: AuthId,
    ): Task[ConversationResult] =
      val subject = conversation.credential.map(_.merge).getOrElse("")
      // The attempt is charged before the code is looked at (see [[SubmissionLimiter.acquireAll]]): a burst of guesses
      // is cut off after the configured number of them instead of every request of it passing a read of the status.
      submissionLimiter.acquireAll(conversation.clientId, List(subject), throttleType(conversation, ChallengeType.OtpSubmit)).flatMap:
        case Acquisition.Denied(LimitStatus.RateLimited(retryAfter)) =>
          auditStep(authId, conversation, "otp", AuditOutcome.denied, Some("throttled")) *>
            otpChecked(authId, conversation, AntifraudOutcome.locked) *>
            renderStep(
              authId,
              conversation,
              otp.copy(rateLimitExceeded = true, lockedSeconds = retryAfter.toInt, passkeyRequest = None, passkeyFailed = false),
            )
        case Acquisition.Denied(_) =>
          auditStep(authId, conversation, "otp", AuditOutcome.denied, Some("locked")) *>
            otpChecked(authId, conversation, AntifraudOutcome.locked) *>
            accessDenied(authId, conversation)
        case Acquisition.Granted(after, charges) =>
          otpService.checkOtp(otp, submittedCode).tap:
            case SubmitOtpResult.Success => auditStep(authId, conversation, "otp", AuditOutcome.success)
            // a fake code is answered as a wrong one, and the log says no more than the person was told
            case SubmitOtpResult.Failure => auditStep(authId, conversation, "otp", AuditOutcome.failure, Some("wrong_code"))
          .flatMap:
            case SubmitOtpResult.Failure =>
              otpChecked(authId, conversation, if otp.isFake then AntifraudOutcome.fake_verify else AntifraudOutcome.wrong_code) *>
                renderAfterFailure(authId, conversation, after): retryAfter =>
                  otp.copy(
                    timesSubmitted = otp.timesSubmitted + 1,
                    rateLimitExceeded = retryAfter.isDefined,
                    lockedSeconds = retryAfter.fold(0)(_.toInt),
                    passkeyRequest = None,
                    passkeyFailed = false,
                  )

            case SubmitOtpResult.Success =>
              // A right code spends none of the budget.
              submissionLimiter.refund(charges) *> renderAway(Clock.instant.flatMap: now =>
                val otpType = conversation.authFlow.otpType
                val otpMethods = Set(AuthMethodRef.otp) ++ Option.when(otpType == OtpType.sms)(AuthMethodRef.sms)
                for
                  // Before the overwrite: the flag records that the OTP passed, and a lost write race on
                  // the conversation does not unmake that. The conversation then carries the fresh claims.
                  fresh <- ZIO.foreach(conversation.userId.zip(conversation.credential)):
                    case (uid, cred) => userRepository.markVerified(uid, cred)
                  updated = conversation.copy(
                    amr = conversation.amr + (PassedAuthFactor.otp -> PassedFactorRecord(now, otpMethods)),
                    userClaims = fresh.flatten.orElse(conversation.userClaims),
                  )
                  written <- conversationRepository.overwrite(authId, updated)
                  // Recorded once the step is stored: a retry after a lost write race submits the same code
                  // again, and a second `verified` for one conversation would count a conversion twice.
                  result <-
                    if written then
                      otpChecked(authId, conversation, AntifraudOutcome.verified)
                        .as(ConversationResult.StepPassed(updated.copy(version = updated.version + 1)))
                    else Observability.setError("write_conflict").as(ConversationResult.WriteConflict)
                yield result)

    override def preparePasswordStep(
        authId: AuthId,
        conversation: ConversationRecord,
        factorIndex: Int,
    ): Task[ConversationResult.Render] =
      val passwordStep = ConversationStep.Password(
        timesSubmitted = 0,
        oldPasswordChangedAt = None,
        factorIndex = factorIndex,
        rateLimitExceeded = false,
      )
      conversationRepository.overwrite(authId, conversation.copy(step = passwordStep))
        .flatMap:
          case true => ZIO.succeed(ConversationResult.RenderStep(passwordStep))
          case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)

    override def checkPassword(
        conversation: ConversationRecord,
        passwordStep: ConversationStep.Password,
        submittedPassword: Password,
        authId: AuthId,
    ): Task[ConversationResult] =
      conversation.userId match
        case None =>
          // Reached the password step without a resolved user -- an invariant this flow should
          // guarantee. Not a client-facing error, but not safe to continue either.
          Observability.setError("illegal_state", Some("missing user id")) *> accessDenied(authId, conversation)

        case Some(userId) =>
          val userSubject = userId.toString
          val credSubjectOpt = conversation.credential.map(_.merge)
          val subjects = credSubjectOpt.fold(List(userSubject))(s => List(userSubject, s))
          for
            _ <- Observability.setUserId(userSubject)
            // The attempt is charged before the password is looked at (see [[SubmissionLimiter.acquireAll]]): a burst of
            // guesses is cut off after the configured number of them instead of every request of it passing a read of
            // the status.
            acquired <- submissionLimiter.acquireAll(conversation.clientId, subjects, throttleType(conversation, ChallengeType.PasswordSubmit))
            result <- acquired match
              case Acquisition.Denied(LimitStatus.RateLimited(_)) =>
                auditStep(authId, conversation, "password", AuditOutcome.denied, Some("throttled")) *>
                  renderStep(authId, conversation, passwordStep.copy(rateLimitExceeded = true))
              case Acquisition.Denied(_) =>
                auditStep(authId, conversation, "password", AuditOutcome.denied, Some("locked")) *>
                  accessDenied(authId, conversation)
              case Acquisition.Granted(after, charges) =>
                passwordService.verifyPassword(userId, submittedPassword).tap(auditPasswordCheck(authId, conversation, userId, _)).flatMap:
                  case CheckPassword.Success =>
                    // A right password spends none of the budget.
                    submissionLimiter.refund(charges) *> Clock.instant.flatMap: now =>
                      val updated =
                        conversation.copy(amr = conversation.amr + (PassedAuthFactor.password -> PassedFactorRecord(now, Set(AuthMethodRef.pwd))))
                      conversationRepository.overwrite(authId, updated)
                        .flatMap:
                          case true => ZIO.succeed(ConversationResult.StepPassed(updated.copy(version = updated.version + 1)))
                          case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)

                  case CheckPassword.Temporary =>
                    // Temporary password accepted – mark password factor as passed and flag that the user
                    // must set a new password after completing all remaining factors (e.g. OTP).
                    submissionLimiter.refund(charges) *> Clock.instant.flatMap: now =>
                      val updated = conversation.copy(
                        amr = conversation.amr + (PassedAuthFactor.password -> PassedFactorRecord(now, Set(AuthMethodRef.pwd))),
                        needsPasswordChange = true,
                      )
                      conversationRepository.overwrite(authId, updated)
                        .flatMap:
                          case true => ZIO.succeed(ConversationResult.StepPassed(updated.copy(version = updated.version + 1)))
                          case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)

                  case CheckPassword.TemporaryExpired =>
                    renderAfterFailure(authId, conversation, after): retryAfter =>
                      passwordStep.copy(
                        timesSubmitted = passwordStep.timesSubmitted + 1,
                        temporaryExpired = true,
                        rateLimitExceeded = retryAfter.isDefined,
                      )

                  case CheckPassword.OldPassword(changedAt) =>
                    renderAfterFailure(authId, conversation, after): retryAfter =>
                      passwordStep.copy(
                        timesSubmitted = passwordStep.timesSubmitted + 1,
                        oldPasswordChangedAt = Some(changedAt),
                        rateLimitExceeded = retryAfter.isDefined,
                      )

                  case CheckPassword.Failure =>
                    renderAfterFailure(authId, conversation, after): retryAfter =>
                      passwordStep.copy(
                        timesSubmitted = passwordStep.timesSubmitted + 1,
                        rateLimitExceeded = retryAfter.isDefined,
                      )
          yield result

    override def checkLoginPassword(
        authId: AuthId,
        conversation: ConversationRecord,
        login: Login,
        password: Password,
        found: Option[UserRecord],
    ): Task[ConversationResult] =
      conversation.step match
        case cred: ConversationStep.Credential if !cred.passkeyOnly =>
          found match
            case None =>
              // The password is hashed all the same: the time of the answer must not say that the login does not exist.
              passwordService.verifyUnknownUser(password) *>
                auditStep(authId, conversation, "password", AuditOutcome.failure, Some("unknown_login")) *>
                recordLimitAndRender(authId, conversation, login, throttleType(conversation, ChallengeType.PasswordSubmit)): _ =>
                  cred.copy(loginFailed = true)
            case Some(user) =>
              val userSubject = user.id.toString
              Observability.setUserId(userSubject) *>
                // The attempt is charged before the password is looked at, as in `checkPassword`.
                submissionLimiter.acquireAll(
                  conversation.clientId,
                  List(login, userSubject),
                  throttleType(conversation, ChallengeType.PasswordSubmit),
                ).flatMap:
                  case Acquisition.Denied(LimitStatus.RateLimited(_)) =>
                    auditStep(authId, conversation, "password", AuditOutcome.denied, Some("throttled"), Some(user.id)) *>
                      renderStep(authId, conversation, cred.copy(loginFailed = true))
                  case Acquisition.Denied(_) =>
                    auditStep(authId, conversation, "password", AuditOutcome.denied, Some("locked"), Some(user.id)) *>
                      accessDenied(authId, conversation)
                  case Acquisition.Granted(after, charges) =>
                    passwordService.verifyPassword(user.id, password).tap(auditPasswordCheck(authId, conversation, user.id, _)).flatMap:
                      case CheckPassword.Success =>
                        submissionLimiter.refund(charges) *> Clock.instant.flatMap: now =>
                          val updated = conversation.withoutIdentityState.copy(
                            userId = Some(user.id),
                            userEmail = user.email,
                            userPhone = user.phone,
                            userLogin = user.login,
                            userClaims = Some(user.claims),
                            amr = Map(PassedAuthFactor.password -> PassedFactorRecord(now, Set(AuthMethodRef.pwd))),
                          )
                          conversationRepository.overwrite(authId, updated).flatMap:
                            case true => ZIO.succeed(ConversationResult.StepPassed(updated.copy(version = updated.version + 1)))
                            case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)

                      case CheckPassword.Temporary =>
                        // Temporary password accepted – set user context, mark password as passed,
                        // and flag that the user must set a new password after all remaining factors.
                        submissionLimiter.refund(charges) *> Clock.instant.flatMap: now =>
                          val updated = conversation.withoutIdentityState.copy(
                            userId = Some(user.id),
                            userEmail = user.email,
                            userPhone = user.phone,
                            userLogin = user.login,
                            userClaims = Some(user.claims),
                            amr = Map(PassedAuthFactor.password -> PassedFactorRecord(now, Set(AuthMethodRef.pwd))),
                            needsPasswordChange = true,
                          )
                          conversationRepository.overwrite(authId, updated).flatMap:
                            case true => ZIO.succeed(ConversationResult.StepPassed(updated.copy(version = updated.version + 1)))
                            case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)

                      case _ =>
                        after match
                          case LimitStatus.Banned => accessDenied(authId, conversation)
                          case _ => renderStep(authId, conversation, cred.copy(loginFailed = true))
        case _ =>
          // A login+password submission arrived while the conversation isn't on a credential card that takes one
          // (another step, or the passkey-only card), e.g. a stale form or a tampered request.
          Observability.setError("step_mismatch").as(ConversationResult.BadRequest)

    override def offerSetPassword(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render] =
      val setPasswordStep = ConversationStep.SetPassword(
        factorIndex = conversation.authFlow.primary.factors.length,
        timesSubmitted = 0,
        rateLimitExceeded = false,
        passwordReused = false,
      )
      renderStep(authId, conversation, setPasswordStep)

    private def createUserAgent(data: UserAgentData, ttl: Duration): IO[Throwable | DepartureRefusal, UserAgentId] =
      for
        newId <- secureRandom.nextUUIDv7.map(UserAgentId(_))
        _ <- userAgentRepository.create(newId, data, ttl)
      yield newId

    override def finish(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render] =
      conversation.userId match
        case None =>
          accessDenied(authId, conversation)
        case Some(_) if conversation.grantedScope.isEmpty =>
          // Consent has not been decided for this conversation yet. Once it has, grantedScope is
          // set and this gate is skipped, so allowConsent's own call to finish issues the code.
          decideConsent(authId, conversation)
        case Some(userId) =>
          issueCode(authId, conversation, userId)

    /** Whether the factors the conversation passed cover its target ACR; a conversation with no target
      * has nothing to cover. */
    private def acrCovered(
        conversation: ConversationRecord,
        vocabulary: Map[Acr, NonEmptyList[PassedAuthFactor]],
    ): Boolean =
      conversation.targetAcr.forall: _ =>
        conversation.requiredFactors(vocabulary).exists(_.forall(required =>
          conversation.amr.keySet.exists(_.satisfies(required, conversation.authFlow.equivalents)),
        ))

    /** Renders the Consent step when a grant is still needed, otherwise records the reused grant
      * on the conversation and completes it.
      */
    private def decideConsent(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render] =
      conversation.userId match
        case None =>
          accessDenied(authId, conversation)
        case Some(userId) =>
          val prompt = Option.when(conversation.promptConsent)(Prompt.consent).toSet
          for
            client <- configService.get(conversation.clientId)
            decision <- consentService.decide(userId, client, conversation.scope, prompt)
            result <- decision match
              case ConsentDecision.Required(requestedScope) =>
                renderStep(
                  authId,
                  conversation,
                  ConversationStep.Consent(
                    requestedScope = requestedScope,
                    allowPartial = client.consentFlow.exists(_.allowPartial),
                  ),
                )
              case ConsentDecision.Satisfied(grantedScope) =>
                issueCode(authId, conversation.copy(grantedScope = Some(grantedScope)), userId)
          yield result

    override def allowConsent(
        authId: AuthId,
        conversation: ConversationRecord,
        consentStep: ConversationStep.Consent,
        submittedScope: Set[ScopeToken],
    ): Task[ConversationResult.Render] =
      conversation.userId match
        case None =>
          Observability.setError("illegal_state", Some("missing user id")) *> accessDenied(authId, conversation)
        case Some(userId) =>
          configService.get(conversation.clientId).flatMap: client =>
            consentService.validateSubmission(client, consentStep.requestedScope, submittedScope) match
              case Left(reason) =>
                Observability.setError("invalid_consent", Some(reason)) *>
                  renderStep(authId, conversation, consentStep.copy(invalidGrant = true))
              case Right(grantedScope) =>
                renderAway(
                  consentService.grant(userId, client, grantedScope) *>
                    issueCode(authId, conversation.copy(grantedScope = Some(grantedScope)), userId),
                )

    private def issueCode(
        authId: AuthId,
        conversation: ConversationRecord,
        userId: UserId,
    ): Task[ConversationResult.Render] =
      configService.getAcrVocabulary(conversation.clientId).flatMap: vocabulary =>
        if acrCovered(conversation, vocabulary) then issueCodeUnchecked(authId, conversation, userId)
        // The ACR this conversation pursued is not backed by the factors it passed, so it must not be
        // claimed in the tokens.
        else Observability.setError("acr_unsatisfied") *> accessDenied(authId, conversation)

    private def issueCodeUnchecked(
        authId: AuthId,
        conversation: ConversationRecord,
        userId: UserId,
    ): Task[ConversationResult.Render] =
      for
        code <- authPropertyGenerator.nextAuthorizationCode
        sessionId <- authPropertyGenerator.nextSessionId
        publicSessionId <- authPropertyGenerator.nextPublicSessionId
        sessionIdMac <- securityService.mac(Secret(sessionId), config.security.sessionsSecret)
        accessToken <- authPropertyGenerator.nextAccessToken
        familyId <- authPropertyGenerator.nextRefreshTokenFamilyId
        sessionTtl <- configService.getSessionTtl(conversation.clientId)
        sessionIdleTtl <- configService.getSessionIdleTtl(conversation.clientId)
        now <- Clock.instant
        amr = AuthMethodRef.amrClaim(conversation.amr)
        record = AuthorizationCodeRecord(
          sessionId = sessionIdMac,
          publicSessionId = publicSessionId,
          clientId = conversation.clientId,
          userId = userId,
          redirectUri = conversation.redirectUri,
          // The granted subset, not the requested set, is what the issued tokens carry.
          scope = conversation.effectiveScope,
          codeChallenge = conversation.codeChallenge,
          codeChallengeMethod = conversation.codeChallengeMethod,
          requestedClaims = conversation.requestedClaims,
          uiLocales = conversation.uiLocales,
          nonce = conversation.nonce,
          accessToken = accessToken,
          familyId = familyId,
          amr = amr,
          authTime = now,
          acr = conversation.targetAcr,
          resources = conversation.resources,
          authorizationDetails = conversation.authorizationDetails,
          dpopJkt = conversation.dpopJkt,
        )
        userAgentTtl <- configService.getUserAgentTtl(conversation.clientId)
        userAgentData = UserAgentData(
          userAgent = conversation.userAgent,
          userId = userId,
          details = UserAgentDetails.parse(conversation.userAgent),
        )
        // If the cookie's user-agent row is gone (e.g. expired and swept by the cleanup
        // job), touch returns false: fall back to creating a fresh row instead of
        // referencing a dangling id, which would violate sso_sessions' FK on user_agents.
        // The device is a row that travels with the user, so it is written under the fence, after the conversation is taken (below).
        resolveUserAgent = conversation.userAgentCookie match
          case Some(cookie) =>
            userAgentRepository.touch(cookie.id, userAgentData, userAgentTtl).flatMap:
              case true => ZIO.succeed(cookie.id)
              case false => createUserAgent(userAgentData, userAgentTtl)
          case None =>
            createUserAgent(userAgentData, userAgentTtl)
        codeMac <- securityService.mac(Secret(code), config.security.authCodesSecret)
        claimed <- conversationRepository.delete(authId, conversation.version)
        result <- if claimed then
          renderAway(for
            userAgentId <- resolveUserAgent
            session = SessionRecord(
              userId = userId,
              clients = List(ClientEntry(conversation.clientId, now)),
              userAgentId = userAgentId,
              createdAt = now,
              amr = conversation.amr,
              publicId = publicSessionId,
              expiresAt = now.plusSeconds(sessionTtl.toSeconds),
            )
            _ <- Observability.setSessionId(publicSessionId)
            _ <- Observability.setUserAgentId(userAgentId.toString)
            _ <- authorizationCodeRepository.create(codeMac, record, 1.minute)
            // Always create a new session (rotates the ID, issues a fresh cookie with full TTL).
            // For step-up the accumulated AMR is already in conversation.amr.
            // When offline_access is in scope the client holds a refresh token on-device:
            // migrate prior session's tokens to the new session so the device RT stays valid.
            // Otherwise (web/BFF) expire the prior session's tokens outright.
            // A device's refresh tokens move to the new session only when the same user signed in
            // again: migrating them renews *their* authentication time and methods, which another
            // user's login (an account switch, which the credential card allows) must not do. The
            // previous user's tokens are expired instead.
            // The prior session's user was recorded when /authorize looked that session up.
            // Another user's session ends for good, and the access tokens issued under it with it (see [[PriorSession.Invalidate]]).
            priorSession <- ZIO.foreach(conversation.priorSessionId): prior =>
              val sameUser = conversation.priorSessionUserId.contains(userId)
              if conversation.hasOfflineAccess && sameUser then ZIO.succeed(PriorSession.MigrateTokens(prior, amr, now, conversation.targetAcr))
              else configService.accessTokenTtls.map(ttls => PriorSession.Invalidate(prior, RevocationTerms.widest(RevocationCause.Superseded, ttls)))
            _ <- sessionRepository.create(sessionIdMac, session, sessionTtl, sessionIdleTtl, priorSession)
            _ <- audit.log(
              AuditDraft(
                kind = AuthAuditKinds.LoginCompleted,
                outcome = AuditOutcome.success,
                reason = None,
                actor = None,
                userId = Some(userId),
                target = None,
                details = AuthAuditDetails.LoginCompleted(
                  kind = AuthMetrics.conversationKind(conversation),
                  conversationId = authId.toString,
                  acr = conversation.targetAcr.map(_.toString),
                  amr = amr.toList.map(_.toString).sorted,
                  priorSession = conversation.priorSessionId.isDefined,
                ),
              ),
            )
            idTokenData <-
              if conversation.responseType.contains(ResponseTypeEntry.IdToken) && conversation.effectiveScope.contains(ScopeToken.OpenId) then
                generateIdTokenData(userId, conversation, amr, now, conversation.targetAcr, publicSessionId)
              else
                ZIO.none
            _ <- AuthMetrics.conversationCompleted(conversation)
          yield ConversationResult.Complete(
            redirectUri = conversation.redirectUri,
            state = conversation.state,
            code = code,
            sessionId = sessionId,
            idTokenData = idTokenData,
            userAgentId = userAgentId,
            userAgentData = userAgentData,
          ): ConversationResult.Render)
        else
          Observability.setError("write_conflict").as(ConversationResult.WriteConflict)
      yield result

    override def startPasskeyAssertion(
        authId: AuthId,
        conversation: ConversationRecord,
        step: ConversationStep.Credential,
        settings: PasskeySettings,
    ): Task[String] =
      val ceremony = (step.passkeyOnly, conversation.userId) match
        case (true, Some(userId)) => webAuthnService.startUserAssertion(settings, userId)
        // A passkey-only step without a user cannot be told apart from a discoverable assertion
        // that would accept anyone, so it never starts one.
        case (true, None) => ZIO.fail(WebAuthnError.CeremonyFailed("passkey-only step without a user"))
        case (false, _) => webAuthnService.startAssertion(settings)
      ceremony.foldZIO(
        ZIO.fail(_),
        ceremony =>
          val updatedStep = step.copy(
            passkeyRequest = Some(ceremony.request),
            passkeyFailed = false,
          )
          conversationRepository.overwrite(authId, conversation.copy(step = updatedStep)).flatMap:
            case true => ZIO.succeed(ceremony.publicKeyOptions)
            // The ceremony was not stored, so a response to it could not be checked: its options are not handed out.
            case false => ZIO.fail(WebAuthnError.CeremonyFailed("conversation write lost")),
      )

    /** A failed assertion offers another try on the ordinary credential card; a passkey-only step has nothing
      * else to offer and would only start the same prompt again, so it denies. */
    private def passkeyAssertionFailed(
        authId: AuthId,
        conversation: ConversationRecord,
        cred: ConversationStep.Credential,
    ): Task[ConversationResult.Render] =
      if cred.passkeyOnly then accessDenied(authId, conversation)
      else renderStep(authId, conversation, cred.copy(passkeyRequest = None, passkeyFailed = true))

    override def promptPasskey(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render] =
      conversation.userId match
        case Some(_) if conversation.authFlow.passkey.isDefined =>
          renderStep(
            authId,
            conversation,
            ConversationStep.Credential(
              primaryCredentials = conversation.authFlow.primary.credentials,
              inlinePassword = false,
              passkey = true,
              passkeyOnly = true,
            ),
          )
        case _ =>
          Observability.setError("illegal_state", Some("passkey step without a user or a passkey flow")) *>
            accessDenied(authId, conversation)

    override def finishPasskeyAssertion(
        authId: AuthId,
        conversation: ConversationRecord,
        response: String,
        ipAddress: Option[String],
    ): Task[ConversationResult.Render] =
      conversation.step match
        case cred: ConversationStep.Credential if conversation.authFlow.passkey.isDefined =>
          cred.passkeyRequest match
            case None =>
              // No ceremony is pending — a duplicate or replayed assertion submission.
              Observability.setError("step_mismatch").as(ConversationResult.BadRequest)
            case Some(request) =>
              verifyAssertion(
                authId = authId,
                conversation = conversation,
                request = request,
                response = response,
                ipAddress = ipAddress,
                failed = passkeyAssertionFailed(authId, conversation, cred),
                strictUser = false,
                passedStep = cred,
              ).flatMap:
                case ConversationResult.StepPassed(passed) => offerPasskeyEnroll(authId, passed)
                case render: ConversationResult.Render => ZIO.succeed(render)
        case _ =>
          // Passkey assertion submitted while the conversation isn't on a passkey-enabled
          // credential step, e.g. a stale form or a tampered request.
          Observability.setError("step_mismatch").as(ConversationResult.BadRequest)

    override def startPasskeyOnCode(
        authId: AuthId,
        conversation: ConversationRecord,
        otp: ConversationStep.Otp,
        settings: PasskeySettings,
    ): Task[Option[String]] =
      codeAlternatives.available(conversation).flatMap: offered =>
        if !offered.contains(CodeAlternative.Passkey) then ZIO.none
        else
          webAuthnService.startAssertion(settings).flatMap: ceremony =>
            conversationRepository.overwrite(
              authId,
              conversation.copy(step = otp.copy(passkeyRequest = Some(ceremony.request), passkeyFailed = false)),
            ).flatMap:
              case true => ZIO.succeed(Some(ceremony.publicKeyOptions))
              // The ceremony was not stored, so a response to it could not be checked: its options are not handed out.
              case false => Observability.setError("write_conflict").as(None)

    override def checkPasskeyOnCode(
        authId: AuthId,
        conversation: ConversationRecord,
        otp: ConversationStep.Otp,
        response: String,
        ipAddress: Option[String],
    ): Task[ConversationResult] =
      codeAlternatives.available(conversation).flatMap: offered =>
        (otp.passkeyRequest, offered.contains(CodeAlternative.Passkey)) match
          case (Some(request), true) =>
            verifyAssertion(
              authId = authId,
              conversation = conversation,
              request = request,
              response = response,
              ipAddress = ipAddress,
              // Nothing else changes: what was sent and when, the pause, the limits all stay as they are.
              failed = renderStep(authId, conversation, otp.copy(passkeyRequest = None, passkeyFailed = true)),
              strictUser = true,
              passedStep = otp.copy(passkeyRequest = None, passkeyFailed = false),
            ).tap:
              case ConversationResult.StepPassed(_) =>
                // A code that will never be entered: told apart from one that was sent and nobody entered.
                otpChecked(authId, conversation, AntifraudOutcome.passkey_alternative)
              case _ => ZIO.unit
          case _ =>
            // No ceremony is pending, or the passkey is not one of the alternatives of this page now: a replayed or made-up submission.
            Observability.setError("step_mismatch").as(ConversationResult.BadRequest)

    /** The assertion of a passkey, checked as one is on every step: throttled by the address and the credential, verified
      * against the request the page was given, and accepted for the user the conversation identifies. On success the passkey is
      * recorded as passed (`StepPassed`), and `passedStep` is what the step is left as; `failed` is what a failed assertion
      * renders, and `strictUser` makes a conversation with no user, or a registration, refuse it. */
    private def verifyAssertion(
        authId: AuthId,
        conversation: ConversationRecord,
        request: String,
        response: String,
        ipAddress: Option[String],
        failed: Task[ConversationResult.Render],
        strictUser: Boolean,
        passedStep: ConversationStep,
    ): Task[ConversationResult] =
      // The credential id is client-chosen and can be rotated to dodge throttling, so we
      // also throttle a server-controlled IP subject when available. The credential subject
      // still guards a specific registered credential against targeted brute force.
      // IP throttling is skipped entirely when neither X-Real-IP nor X-Forwarded-For is
      // present — we do not invent a shared fallback bucket.
      val ipSubjectOpt = ipAddress.map("ip:" + _)
      val recordIp = ipSubjectOpt.fold(ZIO.unit)(ip =>
        submissionLimiter.recordLimit(conversation.clientId, ip, throttleType(conversation, ChallengeType.PasskeyAssertion)).unit,
      )
      val resetIp = ipSubjectOpt.fold(ZIO.unit)(ip =>
        submissionLimiter.reset(conversation.clientId, ip, throttleType(conversation, ChallengeType.PasskeyAssertion)),
      )
      webAuthnService.credentialIdFromResponse(response).flatMap:
        case None =>
          // Malformed payload (no usable credential id). Throttle the IP if available and
          // clear the stale request; if there is no IP we just re-render without recording.
          val malformedSubjects = ipSubjectOpt.toList
          if malformedSubjects.isEmpty then
            failed
          else
            submissionLimiter.statusForSubjects(
              conversation.clientId,
              malformedSubjects,
              throttleType(conversation, ChallengeType.PasskeyAssertion),
            ).flatMap:
              case LimitStatus.Banned | LimitStatus.RateLimited(_) =>
                accessDenied(authId, conversation)
              case LimitStatus.Allowed =>
                recordIp *>
                  failed
        case Some(credSubject) =>
          val banSubjects = ipSubjectOpt.toList :+ credSubject
          val resetBoth =
            resetIp.zipPar(submissionLimiter.reset(conversation.clientId, credSubject, throttleType(conversation, ChallengeType.PasskeyAssertion)))
          submissionLimiter.statusForSubjects(conversation.clientId, banSubjects, throttleType(conversation, ChallengeType.PasskeyAssertion)).flatMap:
            case LimitStatus.Banned | LimitStatus.RateLimited(_) =>
              auditStep(authId, conversation, "passkey", AuditOutcome.denied, Some("throttled")) *>
                accessDenied(authId, conversation)
            case LimitStatus.Allowed =>
              configService.getPasskeySettings(conversation.clientId).flatMap:
                case None =>
                  // Passkey settings vanished mid-ceremony (e.g. disabled for the tenant
                  // after the assertion started) -- a server-side invariant violation.
                  Observability.setError("illegal_state", Some("passkey settings missing")) *>
                    accessDenied(authId, conversation)
                case Some(settings) =>
                  webAuthnService.finishAssertion(settings, request, response).foldZIO(
                    {
                      // The passkey's user is leaving this cell or has left it, and the usage was not written: not a failed assertion, so no
                      // failure is counted against the credential.
                      case WebAuthnError.UserAway(_) =>
                        Observability.setError("user_leaving").as(ConversationResult.ServiceUnavailable)
                      case _ =>
                        auditStep(authId, conversation, "passkey", AuditOutcome.failure, Some("invalid_assertion")) *>
                          (recordIp.zipPar(submissionLimiter.recordLimit(
                            conversation.clientId,
                            credSubject,
                            throttleType(conversation, ChallengeType.PasskeyAssertion),
                          ))) *>
                          failed
                    },
                    outcome =>
                      Observability.setUserId(outcome.userId.toString) *>
                        // From the code page the counters are cleared only for a passkey that is accepted below: a valid passkey of
                        // someone else must not wipe the failures of an address or a credential that has been guessing.
                        ZIO.unless(strictUser)(resetBoth).unit *>
                        userRepository.find(outcome.userId).zipPar(
                          passkeyRepository.findByCredentialIdAndUser(outcome.credentialId, outcome.userId),
                        ).flatMap:
                          case (None, _) =>
                            // The passkey ceremony resolved to a user record that no longer
                            // exists -- an invariant violation, not a client error.
                            Observability.setError("illegal_state", Some("orphaned user")) *>
                              accessDenied(authId, conversation)
                          case (Some(user), passkeyOpt) =>
                            // If the conversation already has a verified userId (from session/hint),
                            // reject a passkey that belongs to a different user.
                            // Used from the code page, only the user the conversation identifies is accepted: for a number that is
                            // nobody's, and for a registration, which has no account yet, whoever asserts is refused as one who holds
                            // another user's passkey is.
                            val identityMismatch =
                              if strictUser then conversation.isRegistering || !conversation.userId.contains(outcome.userId)
                              else conversation.userId.exists(_ != outcome.userId)
                            if identityMismatch && strictUser then
                              // The ceremony is discoverable, so a person with two accounts or a shared device can pick the wrong passkey:
                              // the same code page again, as for any assertion that does not verify (the same for every number), and the
                              // attempt counted as a failed one. The log says what it was.
                              Observability.setError("identity_mismatch") *>
                                auditStep(authId, conversation, "passkey", AuditOutcome.failure, Some("identity_mismatch")) *>
                                (recordIp.zipPar(submissionLimiter.recordLimit(
                                  conversation.clientId,
                                  credSubject,
                                  throttleType(conversation, ChallengeType.PasskeyAssertion),
                                ))) *>
                                failed
                            else if identityMismatch then
                              Observability.setError("identity_mismatch") *>
                                auditStep(authId, conversation, "passkey", AuditOutcome.denied, Some("identity_mismatch")) *>
                                accessDenied(authId, conversation)
                            else
                              (if strictUser then resetBoth else ZIO.unit) *>
                                Clock.instant.flatMap { now =>
                                  val keyType = passkeyOpt.fold(AuthMethodRef.swk)(pk =>
                                    if pk.deviceType == CredentialDeviceType.SingleDevice then AuthMethodRef.hwk
                                    else AuthMethodRef.swk,
                                  )
                                  val passkeyMethods = Set(keyType, AuthMethodRef.user, AuthMethodRef.mfa)
                                  val updated = conversation.copy(
                                    step = passedStep,
                                    userId = Some(outcome.userId),
                                    userEmail = user.email,
                                    userPhone = user.phone,
                                    userLogin = user.login,
                                    userClaims = Some(user.claims),
                                    amr = conversation.amr + (PassedAuthFactor.passkey -> PassedFactorRecord(now, passkeyMethods)),
                                  )
                                  auditStep(authId, conversation, "passkey", AuditOutcome.success, userId = Some(outcome.userId)) *>
                                    conversationRepository.overwrite(authId, updated).flatMap {
                                      case true => ZIO.succeed(ConversationResult.StepPassed(updated.copy(version = updated.version + 1)))
                                      case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict)
                                    }
                                },
                  )

    override def offerPasskeyEnroll(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult.Render] =
      conversation.userId match
        case None =>
          // Reached the passkey-enrollment offer without a resolved user -- an invariant this
          // flow should guarantee.
          Observability.setError("illegal_state", Some("missing user id")) *> accessDenied(authId, conversation)
        case Some(userId) =>
          configService.getPasskeySettings(conversation.clientId).flatMap:
            case None =>
              finish(authId, conversation)
            case Some(settings) =>
              passkeyRepository.listByUser(userId).flatMap: existing =>
                if existing.nonEmpty then finish(authId, conversation)
                else
                  // What the person signed in with names the account in their authenticator: the phone number if
                  // they entered one, the email if they entered that, the login for a login and password. The user id
                  // is never shown; with nothing else to go on the service's own name is.
                  val accountName: String =
                    conversation.credential.map(_.fold(email => email: String, phone => phone: String))
                      .orElse(conversation.userLogin.map(login => login: String))
                      .orElse(conversation.user.flatMap(_.passkeyAccountName))
                      .getOrElse(settings.rpName)
                  // The secondary label: the user's own name when they have one, else the same as the account.
                  val displayName: String = conversation.user.flatMap(_.nameClaim).getOrElse(accountName)
                  webAuthnService.startRegistration(settings, userId, accountName, displayName).foldZIO(
                    _ => finish(authId, conversation),
                    ceremony =>
                      val enrollStep = ConversationStep.PasskeyEnroll(
                        request = ceremony.request,
                        publicKeyOptions = ceremony.publicKeyOptions,
                      )
                      renderStep(authId, conversation, enrollStep),
                  )

    override def finishPasskeyEnroll(
        authId: AuthId,
        conversation: ConversationRecord,
        enrollStep: ConversationStep.PasskeyEnroll,
        response: String,
        name: PasskeyName,
    ): Task[ConversationResult] =
      conversation.userId match
        case None =>
          // Reached passkey-enrollment completion without a resolved user -- an invariant this
          // flow should guarantee.
          Observability.setError("illegal_state", Some("missing user id")) *> accessDenied(authId, conversation)
        case Some(userId) =>
          webAuthnService.finishRegistration(conversation.clientId, userId, enrollStep.request, response, Some(name)).foldZIO(
            {
              // The user's move began after the router's check: not a failed enrollment, and nothing was written.
              case WebAuthnError.UserAway(_) => Observability.setError("user_leaving").as(ConversationResult.ServiceUnavailable)
              case error =>
                ZIO.logWarning(s"Passkey enrollment failed for user $userId: ${error.getMessage}") *>
                  renderStep(authId, conversation, enrollStep.copy(enrollFailed = true))
            },
            record =>
              audit.log(
                AuditDraft(
                  kind = AuthAuditKinds.AccountPasskeyEnrolled,
                  outcome = AuditOutcome.success,
                  reason = None,
                  actor = None,
                  userId = Some(userId),
                  target = None,
                  details =
                    AuthAuditDetails.Passkey(credentialPrefix = Some(record.id.toString.take(9)), deviceType = Some(record.deviceType.toString)),
                ),
              ) *> ZIO.succeed(ConversationResult.StepPassed(conversation)),
          )

    override def skipPasskey(authId: AuthId, conversation: ConversationRecord): Task[ConversationResult] =
      ZIO.succeed(ConversationResult.StepPassed(conversation))

    override def startRegistration(
        authId: AuthId,
        conversation: ConversationRecord,
        flow: RegistrationFlow,
        credential: Either[Email, Phone],
    ): Task[RegistrationEntry | ConversationResult.WriteConflict.type] =
      val updated = conversation.copy(
        userId = None,
        credential = Some(credential),
        userEmail = None,
        userPhone = None,
        userLogin = None,
        userClaims = None,
        amr = Map.empty,
        needsPasswordChange = false,
        registrationFlow = Some(flow),
        registrationStep = Some(0),
      )
      conversationRepository.overwrite(authId, updated).map:
        case true => RegistrationEntry.Registering(updated.copy(version = updated.version + 1))
        case false => ConversationResult.WriteConflict

    override def registerVerifiedUser(
        authId: AuthId,
        conversation: ConversationRecord,
        flow: RegistrationFlow,
        credential: Either[Email, Phone],
        handed: Boolean,
    ): Task[RegistrationEntry | ConversationResult.WriteConflict.type | ConversationResult.ServiceUnavailable.type] =
      for
        client <- configService.get(conversation.clientId)
        result <- (if handed then userService.registerHanded(credential, client.tenantId, flow.roleIds)
                   else userService.register(credential, client.tenantId, flow.roleIds)).foldZIO(
          {
            case UserService.HandedRegistrationRefused(reason) => ZIO.succeed(RegistrationEntry.Refused(reason))
            case UserService.HomeCellElsewhere(home) => ZIO.succeed(RegistrationEntry.HeldElsewhere(home))
            case UserDirectory.CellNotTaking(home) => ZIO.succeed(RegistrationEntry.NotTaking(Some(home)))
            case UserDirectory.NoCellTakesUsers => ZIO.succeed(RegistrationEntry.NotTaking(None))
            // Central did not answer the claim in time: nothing was written, and the registration is refused as for a directory that is not there.
            case UserDirectory.Timeout => Observability.setError("directory_timeout").as(ConversationResult.ServiceUnavailable)
            // The credential is held by a user whose move has begun: nothing was written for it.
            case _: DepartureRefusal => Observability.setError("user_leaving").as(ConversationResult.ServiceUnavailable)
            case failure: Throwable => ZIO.fail(failure)
          },
          user =>
            val updated = conversation.copy(
              userId = Some(user.id),
              userEmail = user.email,
              userPhone = user.phone,
              userLogin = user.login,
              userClaims = Some(user.claims),
            )
            conversationRepository.overwrite(authId, updated).map:
              case true => RegistrationEntry.Registering(updated.copy(version = updated.version + 1))
              case false => ConversationResult.WriteConflict,
        )
      yield result

    override def setNewPassword(
        conversation: ConversationRecord,
        setPasswordStep: ConversationStep.SetPassword,
        newPassword: Password,
        authId: AuthId,
    ): Task[ConversationResult] =
      conversation.userId match
        case None =>
          // Reached the set-password step without a resolved user -- an invariant this flow
          // should guarantee.
          Observability.setError("illegal_state", Some("missing user id")) *> accessDenied(authId, conversation)

        case Some(userId) =>
          val subjects = List(userId.toString) ++ conversation.credential.map(_.merge)
          submissionLimiter.statusForSubjects(conversation.clientId, subjects, throttleType(conversation, ChallengeType.PasswordSubmit)).flatMap:
            case LimitStatus.Banned =>
              accessDenied(authId, conversation)
            case LimitStatus.RateLimited(_) =>
              renderStep(authId, conversation, setPasswordStep.copy(rateLimitExceeded = true))
            case LimitStatus.Allowed =>
              passwordService.setPassword(userId, newPassword, PasswordChangeEffect.Untouched).foldZIO(
                {
                  case _: versola.oauth.challenge.password.model.PasswordReuseError =>
                    submissionLimiter.recordLimitAll(
                      conversation.clientId,
                      subjects,
                      throttleType(conversation, ChallengeType.PasswordSubmit),
                    ).flatMap:
                      case LimitStatus.Banned => accessDenied(authId, conversation)
                      case LimitStatus.RateLimited(_) =>
                        renderStep(
                          authId,
                          conversation,
                          setPasswordStep.copy(
                            timesSubmitted = setPasswordStep.timesSubmitted + 1,
                            passwordReused = true,
                            rateLimitExceeded = true,
                          ),
                        )
                      case LimitStatus.Allowed =>
                        renderStep(
                          authId,
                          conversation,
                          setPasswordStep.copy(
                            timesSubmitted = setPasswordStep.timesSubmitted + 1,
                            passwordReused = true,
                          ),
                        )
                  // The user's move began after the router's check: nothing was stored.
                  case _: DepartureRefusal => Observability.setError("user_leaving").as(ConversationResult.ServiceUnavailable)
                  case ex: Throwable => ZIO.fail(ex)
                },
                _ =>
                  audit.log(
                    AuditDraft(
                      kind = AuthAuditKinds.AccountPasswordSet,
                      outcome = AuditOutcome.success,
                      reason = None,
                      actor = None,
                      userId = Some(userId),
                      target = None,
                      details = AuthAuditDetails.Account(via = "login_flow", detail = None),
                    ),
                  ) *>
                    Clock.instant.flatMap: now =>
                      val updated = conversation.copy(
                        amr = conversation.amr + (PassedAuthFactor.password -> PassedFactorRecord(now, Set(AuthMethodRef.pwd))),
                        needsPasswordChange = false,
                      )
                      conversationRepository.overwrite(authId, updated).flatMap:
                        case true => ZIO.succeed(ConversationResult.StepPassed(updated.copy(version = updated.version + 1)))
                        case false => Observability.setError("write_conflict").as(ConversationResult.WriteConflict),
              )

    private def generateIdTokenData(
        userId: UserId,
        conversation: ConversationRecord,
        amr: Set[AuthMethodRef],
        authTime: Instant,
        acr: Option[Acr],
        sessionId: PublicSessionId,
    ): Task[Option[ConversationResult.IdTokenData]] =
      val user = conversation.user.getOrElse(UserRecord.empty(userId))
      for
        userInfo <- userInfoService.getUserInfoForIdToken(
          user = user,
          clientId = conversation.clientId,
          scope = conversation.effectiveScope,
          requestedClaims = conversation.requestedClaims,
          uiLocales = conversation.uiLocales,
          nonce = conversation.nonce,
        )
      yield Some(
        ConversationResult.IdTokenData(
          userId = user.id,
          claims = userInfo.claims ++ AuthMethodRef.idTokenClaims(amr, Some(authTime), acr),
          clientId = conversation.clientId,
          sessionId = sessionId,
        ),
      )
