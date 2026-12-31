package versola.oauth.conversation.limit

import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ApplicationType
import versola.oauth.client.model.{AuthMethod, ClientId, OAuthClientRecord, RateLimit, ScopeToken, StepUpLimits, SubmissionLimits, TenantId}
import versola.util.UnitSpecBase
import zio.*
import zio.test.*

import java.time.Instant

object SubmissionLimiterSpec extends UnitSpecBase:

  private val clientId = ClientId("test-client")
  private val tenantId = TenantId("default")
  private val subject = "user@example.com"
  private val subject2 = "user-id-2"

  private val client = OAuthClientRecord(
    id = clientId,
    tenantId = tenantId,
    clientName = Map("en" -> "Test Client"),
    redirectUris = Set("https://example.com/callback"),
    scope = Set(ScopeToken("openid")),
    secret = None,
    previousSecret = None,
    accessTokenTtl = 5.minutes,
    refreshTokenTtl = 7776000.seconds,
    theme = "default",
    authFlow = None,
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = false,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    authMethod = AuthMethod.client_secret,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    themeOverrides = None,
    applicationType = ApplicationType.web,
  )

  // Short window 3/min acts as an immediate rate limit; the broadest 9/hour window applies the ban.
  private val limits = SubmissionLimits(
    otpSubmit = List(
      RateLimit(maxAttempts = 3, windowSeconds = 60),
      RateLimit(maxAttempts = 9, windowSeconds = 3600),
    ),
    banDurationSeconds = 600,
    otpRequest = Nil,
    passwordSubmit = Nil,
    passkeyAssertion = Nil,
    stepUp = None,
  )

  // A distinct window per challenge type, so a test can tell which field was actually read.
  private val allWindowsConfigured = SubmissionLimits(
    otpRequest = List(RateLimit(maxAttempts = 1, windowSeconds = 10)),
    otpSubmit = List(RateLimit(maxAttempts = 2, windowSeconds = 20)),
    passwordSubmit = List(RateLimit(maxAttempts = 3, windowSeconds = 30)),
    passkeyAssertion = List(RateLimit(maxAttempts = 4, windowSeconds = 40)),
    banDurationSeconds = 600,
    stepUp = None,
  )

  // Step-up configured apart from sign-in: distinct windows and a distinct ban duration.
  private val withStepUp = allWindowsConfigured.copy(
    stepUp = Some(
      StepUpLimits(
        otpRequest = List(RateLimit(maxAttempts = 11, windowSeconds = 110)),
        otpSubmit = List(RateLimit(maxAttempts = 12, windowSeconds = 120)),
        passwordSubmit = List(RateLimit(maxAttempts = 13, windowSeconds = 130)),
        passkeyAssertion = List(RateLimit(maxAttempts = 14, windowSeconds = 140)),
        banDurationSeconds = 7200,
      ),
    ),
  )

  private val allChallengeTypes = List(
    ChallengeType.OtpRequest -> allWindowsConfigured.otpRequest,
    ChallengeType.OtpSubmit -> allWindowsConfigured.otpSubmit,
    ChallengeType.PasswordSubmit -> allWindowsConfigured.passwordSubmit,
    ChallengeType.PasskeyAssertion -> allWindowsConfigured.passkeyAssertion,
    ChallengeType.StepUpOtpRequest -> allWindowsConfigured.otpRequest,
    ChallengeType.StepUpOtpSubmit -> allWindowsConfigured.otpSubmit,
    ChallengeType.StepUpPasswordSubmit -> allWindowsConfigured.passwordSubmit,
    ChallengeType.StepUpPasskeyAssertion -> allWindowsConfigured.passkeyAssertion,
  )

  private def throttleRecord(attempts: List[Long], bannedUntil: Option[Instant], expiresAt: Instant) =
    ChallengeThrottleRecord(tenantId, subject, ChallengeType.OtpSubmit, attempts, bannedUntil, expiresAt)

  private def granted(subj: String, after: LimitStatus, at: Instant) =
    val applied = ChallengeThrottleRecord(tenantId, subj, ChallengeType.OtpSubmit, List(at.getEpochSecond), None, at.plusSeconds(3600))
    Reservation.Granted(
      tenantId = tenantId,
      subject = subj,
      challengeType = ChallengeType.OtpSubmit,
      after = after,
      reservedAt = at,
      previous = None,
      applied = applied,
    )

  class Env:
    val throttleRepo = stub[ChallengeThrottleRepository]
    val configService = stub[OAuthConfigurationService]
    val limiter = SubmissionLimiter.Impl(throttleRepo, configService)

  /** Each challenge type reads its own field off `SubmissionLimits`; a copy-paste slip there would
    * silently throttle one type against another's windows, so every type gets checked.
    */
  private val windowSelectionTests =
    allChallengeTypes.map { (challengeType, expectedWindows) =>
      test(s"passes the $challengeType windows to recordAttempt") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(allWindowsConfigured)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.recordAttempt.succeedsWith(LimitStatus.Allowed)
          _ <- env.limiter.recordLimit(clientId, subject, challengeType)
          call = env.throttleRepo.recordAttempt.calls.head
        yield assertTrue(call._3 == challengeType, call._5.toChunk.toList == expectedWindows)
      }
    }

  val spec = suite("SubmissionLimiter")(
    suite("the key of a subject")(
      test("every casing of one address is one subject: it is charged, read, and reset under the same key") {
        val env = Env()
        val spellings = List("User@Example.com", "USER@EXAMPLE.COM", "user@example.COM", "user@example.com")
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          now <- Clock.instant
          bannedRecord = throttleRecord(Nil, Some(now.plusSeconds(300)), now.plusSeconds(300))
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(granted(subject, LimitStatus.Allowed, now))
          _ <- env.throttleRepo.recordAttempt.succeedsWith(LimitStatus.Allowed)
          _ <- env.throttleRepo.find.succeedsWith(None)
          _ <- env.throttleRepo.findAll.succeedsWith(Nil)
          _ <- env.throttleRepo.findAllForSubjects.succeedsWith(List(bannedRecord))
          _ <- env.throttleRepo.delete.succeedsWith(())
          _ <- ZIO.foreachDiscard(spellings): spelling =>
            env.limiter.tryAcquire(clientId, spelling, ChallengeType.OtpSubmit) *>
              env.limiter.recordLimit(clientId, spelling, ChallengeType.OtpSubmit) *>
              env.limiter.isBanned(clientId, spelling, ChallengeType.OtpSubmit) *>
              env.limiter.statusFor(clientId, spelling, List(ChallengeType.OtpSubmit)) *>
              env.limiter.reset(clientId, spelling, ChallengeType.OtpSubmit)
          // The stored record is under the key, and is found for a subject spelled otherwise.
          banned <- env.limiter.statusForSubjects(clientId, List("USER@example.com"), ChallengeType.OtpSubmit)
          together <- env.limiter.recordLimitAll(clientId, spellings, ChallengeType.OtpSubmit)
        yield assertTrue(
          env.throttleRepo.reserveAttempt.calls.map(_._2).distinct == List(subject),
          env.throttleRepo.recordAttempt.calls.map(_._2).distinct == List(subject),
          env.throttleRepo.find.calls.map(_._2).distinct == List(subject),
          env.throttleRepo.findAll.calls.map(_._2).distinct == List(subject),
          env.throttleRepo.delete.calls.map(_._2).distinct == List(subject),
          env.throttleRepo.findAllForSubjects.calls.map(_._2) == List(List(subject)),
          banned == LimitStatus.Banned,
          // Four spellings of one subject are one charge, not four.
          env.throttleRepo.recordAttempt.calls.size == spellings.size + 1,
          together == LimitStatus.Allowed,
        )
      },
      test("a phone number and a user id are counted as they are") {
        assertTrue(SubmissionLimiter.key("+4915123456789") == "+4915123456789", SubmissionLimiter.key("user-id-2") == "user-id-2")
      },
    ),
    suite("isBanned")(
      test("returns Allowed and skips lookups when no windows are configured") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(SubmissionLimits.empty)
          status <- env.limiter.isBanned(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(
          status == LimitStatus.Allowed,
          env.configService.find.calls.isEmpty,
          env.throttleRepo.find.calls.isEmpty,
        )
      },
      test("returns Allowed when the client is unknown") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(None)
          result <- env.limiter.isBanned(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Allowed, env.throttleRepo.find.calls.isEmpty)
      },
      test("returns Allowed when there is no throttle record") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.find.succeedsWith(None)
          result <- env.limiter.isBanned(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Allowed)
      },
      test("returns Banned while a persisted ban is still active") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.find.succeedsWith(
            Some(throttleRecord(Nil, Some(now.plusSeconds(300)), now.plusSeconds(300))),
          )
          result <- env.limiter.isBanned(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Banned)
      },
      test("returns RateLimited when a short rate-limit window is exceeded") {
        val env = Env()
        for
          now <- Clock.instant
          recent = now.getEpochSecond
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.find.succeedsWith(
            Some(throttleRecord(List(recent, recent, recent), None, now.plusSeconds(3600))),
          )
          result <- env.limiter.isBanned(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(result.isInstanceOf[LimitStatus.RateLimited])
      },
      test("returns Allowed when only the broadest window is busy but no ban is set") {
        val env = Env()
        for
          now <- Clock.instant
          nowEpoch = now.getEpochSecond
          // 8 attempts older than a minute (still inside the hour) plus one fresh attempt
          attempts = List.fill(8)(nowEpoch - 100) :+ nowEpoch
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.find.succeedsWith(
            Some(throttleRecord(attempts, None, now.plusSeconds(3600))),
          )
          result <- env.limiter.isBanned(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Allowed)
      },
    ),
    suite("statusFor")(
      test("queries all challenge types in a single lookup and returns the worst status") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.findAll.succeedsWith(
            List(
              ChallengeThrottleRecord(tenantId, subject, ChallengeType.OtpSubmit, Nil, Some(now.plusSeconds(300)), now.plusSeconds(300)),
            ),
          )
          result <- env.limiter.statusFor(clientId, subject, List(ChallengeType.OtpRequest, ChallengeType.OtpSubmit))
        yield assertTrue(
          result == LimitStatus.Banned,
          env.throttleRepo.findAll.calls.length == 1,
          env.throttleRepo.find.calls.isEmpty,
        )
      },
      test("returns Allowed when there are no throttle records") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.findAll.succeedsWith(Nil)
          result <- env.limiter.statusFor(clientId, subject, List(ChallengeType.OtpRequest, ChallengeType.OtpSubmit))
        yield assertTrue(result == LimitStatus.Allowed)
      },
      test("skips the lookup when no challenge type has configured windows") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(SubmissionLimits.empty)
          result <- env.limiter.statusFor(clientId, subject, List(ChallengeType.OtpRequest, ChallengeType.OtpSubmit))
        yield assertTrue(
          result == LimitStatus.Allowed,
          env.throttleRepo.findAll.calls.isEmpty,
        )
      },
    ),
    suite("statusForSubjects")(
      test("queries all subjects in a single lookup and returns the worst status") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.findAllForSubjects.succeedsWith(
            List(
              ChallengeThrottleRecord(tenantId, subject, ChallengeType.OtpSubmit, Nil, Some(now.plusSeconds(300)), now.plusSeconds(300)),
            ),
          )
          result <- env.limiter.statusForSubjects(clientId, List(subject, "other@example.com"), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Banned,
          env.throttleRepo.findAllForSubjects.calls.length == 1,
          env.throttleRepo.find.calls.isEmpty,
        )
      },
      test("returns Allowed when there are no throttle records") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.findAllForSubjects.succeedsWith(Nil)
          result <- env.limiter.statusForSubjects(clientId, List(subject), ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Allowed)
      },
      test("returns Allowed when the client is unknown") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(None)
          result <- env.limiter.statusForSubjects(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Allowed, env.throttleRepo.findAllForSubjects.calls.isEmpty)
      },
      test("skips the lookup when no windows are configured") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(SubmissionLimits.empty)
          result <- env.limiter.statusForSubjects(clientId, List(subject), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Allowed,
          env.throttleRepo.findAllForSubjects.calls.isEmpty,
        )
      },
      test("skips the lookup when subjects list is empty") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          result <- env.limiter.statusForSubjects(clientId, Nil, ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Allowed,
          env.throttleRepo.findAllForSubjects.calls.isEmpty,
        )
      },
    ),
    suite("reset")(
      test("deletes the throttle record for the subject") {
        val env = Env()
        for
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.delete.succeedsWith(())
          _ <- env.limiter.reset(clientId, subject, ChallengeType.OtpSubmit)
          deleteTimes = env.throttleRepo.delete.times
          deleteCall = env.throttleRepo.delete.calls.head
        yield assertTrue(
          deleteTimes == 1,
          deleteCall == (tenantId, subject, ChallengeType.OtpSubmit),
        )
      },
      test("is a no-op when the client is unknown") {
        val env = Env()
        for
          _ <- env.configService.find.succeedsWith(None)
          _ <- env.limiter.reset(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(env.throttleRepo.delete.calls.isEmpty)
      },
    ),
    suite("recordLimit")(
      test("returns Allowed and skips lookups when no windows are configured") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(SubmissionLimits.empty)
          result <- env.limiter.recordLimit(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Allowed,
          env.configService.find.calls.isEmpty,
          env.throttleRepo.recordAttempt.calls.isEmpty,
        )
      },
      test("returns Allowed and skips recordAttempt when the client is unknown") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(None)
          result <- env.limiter.recordLimit(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Allowed,
          env.throttleRepo.recordAttempt.calls.isEmpty,
        )
      },
      test("delegates to recordAttempt with the client's tenant, the configured windows, and the current time") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.recordAttempt.succeedsWith(LimitStatus.Banned)
          result <- env.limiter.recordLimit(clientId, subject, ChallengeType.OtpSubmit)
          call = env.throttleRepo.recordAttempt.calls.head
        yield assertTrue(
          result == LimitStatus.Banned,
          call._1 == tenantId,
          call._2 == subject,
          call._3 == ChallengeType.OtpSubmit,
          call._4 == now,
          call._5.toChunk.toList == limits.otpSubmit,
          call._6 == limits.banDurationSeconds.toLong,
        )
      },
      test("charges unconditionally: records the attempt even when the subject is already banned") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.recordAttempt.succeedsWith(LimitStatus.Banned)
          result <- env.limiter.recordLimit(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Banned,
          // Unlike tryAcquire, no read-only pre-check gates the write.
          env.throttleRepo.find.calls.isEmpty,
          env.throttleRepo.recordAttempt.calls.length == 1,
        )
      },
    ),
    suite("recordLimit window selection")(windowSelectionTests*),
    suite("dedicated step-up limits")(
      test("a step-up challenge uses the step-up windows and ban duration, sign-in keeps its own") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(withStepUp)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.recordAttempt.succeedsWith(LimitStatus.Allowed)
          _ <- env.limiter.recordLimit(clientId, subject, ChallengeType.StepUpPasswordSubmit)
          _ <- env.limiter.recordLimit(clientId, subject, ChallengeType.PasswordSubmit)
          List(stepUpCall, signInCall) = env.throttleRepo.recordAttempt.calls
        yield assertTrue(
          stepUpCall._5.toChunk.toList == withStepUp.stepUp.get.passwordSubmit,
          stepUpCall._6 == 7200L,
          signInCall._5.toChunk.toList == allWindowsConfigured.passwordSubmit,
          signInCall._6 == 600L,
        )
      },
      test("without a step-up section, step-up falls back to the sign-in windows") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(allWindowsConfigured)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.recordAttempt.succeedsWith(LimitStatus.Allowed)
          _ <- env.limiter.recordLimit(clientId, subject, ChallengeType.StepUpPasswordSubmit)
          call = env.throttleRepo.recordAttempt.calls.head
        yield assertTrue(
          call._3 == ChallengeType.StepUpPasswordSubmit,
          call._5.toChunk.toList == allWindowsConfigured.passwordSubmit,
          call._6 == 600L,
        )
      },
      test("an empty step-up category switches step-up throttling off even when sign-in has windows") {
        val env = Env()
        val limits = withStepUp.copy(stepUp = withStepUp.stepUp.map(_.copy(otpSubmit = Nil)))
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          status <- env.limiter.isBanned(clientId, subject, ChallengeType.StepUpOtpSubmit)
        yield assertTrue(status == LimitStatus.Allowed, env.throttleRepo.find.calls.isEmpty)
      },
      test("statusFor evaluates step-up records against the step-up windows") {
        val env = Env()
        for
          now <- Clock.instant
          nowEpoch = now.getEpochSecond
          _ <- env.configService.getSubmissionLimits.succeedsWith(withStepUp)
          _ <- env.configService.find.succeedsWith(Some(client))
          // 3 attempts would trip the sign-in otpSubmit window (2 per 20s), but not the step-up one (12 per 120s)
          _ <- env.throttleRepo.findAll.succeedsWith(
            List(
              ChallengeThrottleRecord(
                tenantId,
                subject,
                ChallengeType.StepUpOtpSubmit,
                List(nowEpoch, nowEpoch, nowEpoch),
                None,
                now.plusSeconds(3600),
              ),
            ),
          )
          status <- env.limiter.statusFor(clientId, subject, List(ChallengeType.StepUpOtpSubmit))
        yield assertTrue(status == LimitStatus.Allowed)
      },
    ),
    suite("ChallengeType.forConversation")(
      test("keeps the regular type for a sign-in") {
        assertTrue(
          ChallengeType.values.forall(ct => ChallengeType.forConversation(stepUp = false, ct) == ct),
        )
      },
      test("maps each regular type to its own step-up type, distinct from the regular one") {
        val mapped = List(
          ChallengeType.OtpRequest,
          ChallengeType.OtpSubmit,
          ChallengeType.PasswordSubmit,
          ChallengeType.PasskeyAssertion,
        ).map(ChallengeType.forConversation(stepUp = true, _))
        assertTrue(
          mapped == List(
            ChallengeType.StepUpOtpRequest,
            ChallengeType.StepUpOtpSubmit,
            ChallengeType.StepUpPasswordSubmit,
            ChallengeType.StepUpPasskeyAssertion,
          ),
        )
      },
    ),
    suite("recordLimitAll")(
      test("returns Allowed and skips lookups when no windows are configured") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(SubmissionLimits.empty)
          result <- env.limiter.recordLimitAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Allowed,
          env.configService.find.calls.isEmpty,
          env.throttleRepo.recordAttempt.calls.isEmpty,
        )
      },
      test("returns Allowed and skips recordAttempt when the client is unknown") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(None)
          result <- env.limiter.recordLimitAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Allowed,
          env.throttleRepo.recordAttempt.calls.isEmpty,
        )
      },
      test("calls recordAttempt for every subject and returns Allowed") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.recordAttempt.succeedsWith(LimitStatus.Allowed)
          result <- env.limiter.recordLimitAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
          calls = env.throttleRepo.recordAttempt.calls
          recordedSubjects = calls.map(_._2).toSet
        yield assertTrue(
          result == LimitStatus.Allowed,
          calls.length == 2,
          recordedSubjects == Set(subject, subject2),
          calls.forall(c => c._4 == now && c._5.toChunk.toList == limits.otpSubmit && c._6 == limits.banDurationSeconds.toLong),
        )
      },
      test("returns the worst status when one subject's recordAttempt reports Banned") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          // `subject` is over the ban threshold; `subject2` isn't.
          _ <- env.throttleRepo.recordAttempt.returnsZIO:
            case (_, subj, _, _, _, _) if subj == subject => ZIO.succeed(LimitStatus.Banned)
            case _ => ZIO.succeed(LimitStatus.Allowed)
          result <- env.limiter.recordLimitAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.Banned,
          env.throttleRepo.recordAttempt.calls.length == 2,
        )
      },
    ),
    suite("acquireAll")(
      test("charges nothing and grants Allowed when no windows are configured") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(SubmissionLimits.empty)
          result <- env.limiter.acquireAll(clientId, List(subject), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == Acquisition.Granted(LimitStatus.Allowed, Nil),
          env.configService.find.calls.isEmpty,
          env.throttleRepo.reserveAttempt.calls.isEmpty,
        )
      },
      test("charges nothing and grants Allowed when the client is unknown") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(None)
          result <- env.limiter.acquireAll(clientId, List(subject), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == Acquisition.Granted(LimitStatus.Allowed, Nil),
          env.throttleRepo.reserveAttempt.calls.isEmpty,
        )
      },
      test("reserves an attempt per subject with the configured windows and returns the charges") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.reserveAttempt.returnsZIO:
            case (tenant, subj, challengeType, at, _, _) => ZIO.succeed(granted(subj, LimitStatus.Allowed, at))
          result <- env.limiter.acquireAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
          calls = env.throttleRepo.reserveAttempt.calls
        yield assertTrue(
          result == Acquisition.Granted(
            LimitStatus.Allowed,
            List(granted(subject2, LimitStatus.Allowed, now), granted(subject, LimitStatus.Allowed, now)),
          ),
          calls.map(_._2).toSet == Set(subject, subject2),
          calls.forall(c => c._1 == tenantId && c._3 == ChallengeType.OtpSubmit && c._4 == now),
          calls.forall(c => c._5.toChunk.toList == limits.otpSubmit && c._6 == limits.banDurationSeconds.toLong),
          env.throttleRepo.refundAttempt.calls.isEmpty,
        )
      },
      test("grants the attempt that reaches the limit and reports the status including it") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(granted(subject, LimitStatus.RateLimited(42), now))
          result <- env.limiter.acquireAll(clientId, List(subject), ChallengeType.OtpSubmit)
        yield assertTrue(result == Acquisition.Granted(LimitStatus.RateLimited(42), List(granted(subject, LimitStatus.RateLimited(42), now))))
      },
      test("denies with Banned and charges nothing when the repository denies it") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(Reservation.Denied(LimitStatus.Banned))
          result <- env.limiter.acquireAll(clientId, List(subject), ChallengeType.OtpSubmit)
        yield assertTrue(result == Acquisition.Denied(LimitStatus.Banned), env.throttleRepo.refundAttempt.calls.isEmpty)
      },
      test("denies, and takes back what it charged to the other subjects, when one subject is refused") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          // `subject` is over the limit; `subject2` is not, and has been charged by the time that is known.
          _ <- env.throttleRepo.reserveAttempt.returnsZIO:
            case (_, subj, _, _, _, _) if subj == subject => ZIO.succeed(Reservation.Denied(LimitStatus.RateLimited(30)))
            case (_, subj, _, at, _, _) => ZIO.succeed(granted(subj, LimitStatus.Allowed, at))
          _ <- env.throttleRepo.refundAttempt.succeedsWith(())
          result <- env.limiter.acquireAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == Acquisition.Denied(LimitStatus.RateLimited(30)),
          env.throttleRepo.refundAttempt.calls == List(granted(subject2, LimitStatus.Allowed, now)),
        )
      },
      test("stops at the first refusal: the subject after it is never charged") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          // `subject2` sorts first and is over the limit.
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(Reservation.Denied(LimitStatus.Banned))
          result <- env.limiter.acquireAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == Acquisition.Denied(LimitStatus.Banned),
          env.throttleRepo.reserveAttempt.calls.map(_._2) == List(subject2),
          env.throttleRepo.refundAttempt.calls.isEmpty,
        )
      },
      test("charges the subjects in one fixed order whatever order they are given in, so two requests cannot take each other's last slot") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.reserveAttempt.returnsZIO:
            case (_, subj, _, at, _, _) => ZIO.succeed(granted(subj, LimitStatus.Allowed, at))
          _ <- env.limiter.acquireAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
          _ <- env.limiter.acquireAll(clientId, List(subject2, subject), ChallengeType.OtpSubmit)
          order = env.throttleRepo.reserveAttempt.calls.map(_._2)
        yield assertTrue(order == List(subject2, subject, subject2, subject))
      },
      test("reports the worst status of the subjects when it grants") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.reserveAttempt.returnsZIO:
            case (_, subj, _, at, _, _) if subj == subject => ZIO.succeed(granted(subj, LimitStatus.Banned, at))
            case (_, subj, _, at, _, _) => ZIO.succeed(granted(subj, LimitStatus.Allowed, at))
          result <- env.limiter.acquireAll(clientId, List(subject, subject2), ChallengeType.OtpSubmit)
        yield assertTrue(
          result == Acquisition.Granted(
            LimitStatus.Banned,
            List(granted(subject2, LimitStatus.Allowed, now), granted(subject, LimitStatus.Banned, now)),
          ),
        )
      },
    ),
    suite("refund")(
      test("a refund that fails does not fail the caller: the attempt stays charged") {
        val env = Env()
        for
          _ <- env.throttleRepo.refundAttempt.failsWith(new RuntimeException("connection lost"))
          result <- env.limiter.refund(List(granted(subject, LimitStatus.Allowed, Instant.EPOCH))).exit
        yield assertTrue(result.isSuccess, env.throttleRepo.refundAttempt.calls.length == 1)
      },
      test("takes back every charge") {
        val env = Env()
        val charges = List(granted(subject, LimitStatus.Allowed, Instant.EPOCH), granted(subject2, LimitStatus.Allowed, Instant.EPOCH))
        for
          _ <- env.throttleRepo.refundAttempt.succeedsWith(())
          _ <- env.limiter.refund(charges)
        yield assertTrue(env.throttleRepo.refundAttempt.calls.toSet == charges.toSet)
      },
    ),
    suite("tryAcquire")(
      test("returns Allowed and charges nothing when no windows are configured") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(SubmissionLimits.empty)
          result <- env.limiter.tryAcquire(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Allowed, env.throttleRepo.reserveAttempt.calls.isEmpty)
      },
      test("grants the maxAttempts-th claim: the attempt that reaches the limit is itself allowed, the next one is refused") {
        val env = Env()
        for
          now <- Clock.instant
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          // The repository charged the last attempt that fits and reports, as the page after a wrong answer needs it, that the limit is
          // now reached. As a request for a code it is still granted: an off-by-one here would give a tenant one request fewer than it configured.
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(granted(subject, LimitStatus.RateLimited(42), now))
          last <- env.limiter.tryAcquire(clientId, subject, ChallengeType.OtpSubmit)
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(Reservation.Denied(LimitStatus.RateLimited(41)))
          next <- env.limiter.tryAcquire(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(last == LimitStatus.Allowed, next == LimitStatus.RateLimited(41))
      },
      test("reports the limit when the repository denies the attempt: one check-and-charge, no separate read") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(Reservation.Denied(LimitStatus.RateLimited(30)))
          result <- env.limiter.tryAcquire(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(
          result == LimitStatus.RateLimited(30),
          env.throttleRepo.find.calls.isEmpty,
          env.throttleRepo.recordAttempt.calls.isEmpty,
        )
      },
      test("reports Banned while a ban is active") {
        val env = Env()
        for
          _ <- env.configService.getSubmissionLimits.succeedsWith(limits)
          _ <- env.configService.find.succeedsWith(Some(client))
          _ <- env.throttleRepo.reserveAttempt.succeedsWith(Reservation.Denied(LimitStatus.Banned))
          result <- env.limiter.tryAcquire(clientId, subject, ChallengeType.OtpSubmit)
        yield assertTrue(result == LimitStatus.Banned)
      },
    ),
  )
