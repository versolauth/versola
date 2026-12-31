package versola.user

import versola.audit.{AuthActors, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.model.Password
import versola.oauth.challenge.password.PasswordService
import versola.oauth.challenge.password.model.PasswordReuseError
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.clientauth.ClientAssertionRepository
import versola.oauth.conversation.limit.ChallengeThrottleRepository
import versola.oauth.handoff.CellHandoff
import versola.oauth.logout.LogoutService
import versola.oauth.revocation.RevocationCause
import versola.oauth.revoke.AccessTokenRevocationService
import versola.oauth.session.SessionService
import versola.oauth.session.model.PublicSessionId
import versola.user.UserAdministration.SessionsEnded
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.UnitSpecBase
import zio.*
import zio.test.*

import java.util.UUID

/** The rules of the actions an administrator takes on an account. What each answers over HTTP is in [[UserControllerSpec]], which runs
  * the handlers over this service. */
object UserAdministrationSpec extends UnitSpecBase:
  private val userId = UserId(UUID.fromString("00000000-0000-7000-8000-000000000001"))
  private val sessionId = PublicSessionId("public-session-1")

  class Env:
    val users = stub[UserRepository]
    val logout = stub[LogoutService]
    val passwords = stub[PasswordService]
    val configuration = stub[OAuthConfigurationService]
    val assertions = stub[ClientAssertionRepository]
    val audit = CapturingAuditEvents.shared()
    val service = UserAdministration.Impl(
      users = users,
      logout = logout,
      sessions = stub[SessionService],
      throttle = stub[ChallengeThrottleRepository],
      passwords = passwords,
      audit = audit,
      configuration = configuration,
      revocations = stub[AccessTokenRevocationService],
      assertions = assertions,
    )

  def spec = suite("UserAdministration")(
    suite("endSessions")(
      test("a session central says a sign-in elsewhere replaced is ended as superseded when this cell handed that sign-in over") {
        val env = Env()
        for
          _ <- env.assertions.isRecorded.succeedsWith(true)
          _ <- env.logout.invalidateSession.succeedsWith(true)
          ended <- env.service.endSessions(userId = userId, sessionId = Some(sessionId), superseded = true)
        yield assertTrue(
          ended == SessionsEnded.Ended,
          env.assertions.isRecorded.calls == List((CellHandoff.HandedSessions, CellHandoff.handedSessionKey(userId, sessionId))),
          env.logout.invalidateSession.calls == List((sessionId, userId, RevocationCause.Superseded)),
        )
      },
      test("and is left alone when this cell handed no sign-in over from it: naming a session does not end it") {
        val env = Env()
        for
          _ <- env.assertions.isRecorded.succeedsWith(false)
          ended <- env.service.endSessions(userId = userId, sessionId = Some(sessionId), superseded = true)
        yield assertTrue(
          ended == SessionsEnded.NotHandedOver,
          env.logout.invalidateSession.calls.isEmpty,
          env.logout.invalidateAllSessions.calls.isEmpty,
        )
      },
      test("an administrator's own action asks nothing of the handed sessions, and a session that is not the user's is not found") {
        val env = Env()
        for
          _ <- env.logout.invalidateSession.succeedsWith(false)
          ended <- env.service.endSessions(userId = userId, sessionId = Some(sessionId), superseded = false)
        yield assertTrue(
          ended == SessionsEnded.NotFound,
          env.assertions.isRecorded.calls.isEmpty,
          env.logout.invalidateSession.calls == List((sessionId, userId, RevocationCause.AdminRevoked)),
        )
      },
      test("without a session every session of the user ends, as an administrator's action whatever cause the call names") {
        val env = Env()
        for
          _ <- env.logout.invalidateAllSessions.succeedsWith(())
          ended <- env.service.endSessions(userId = userId, sessionId = None, superseded = true)
        yield assertTrue(
          ended == SessionsEnded.Ended,
          env.logout.invalidateAllSessions.calls == List((userId, RevocationCause.AdminRevoked)),
          env.assertions.isRecorded.calls.isEmpty,
        )
      },
    ),
    suite("delete")(
      test("the sessions are ended before the rows go, and the removal is recorded as the central service's") {
        val env = Env()
        for
          _ <- env.logout.invalidateAllSessions.succeedsWith(())
          _ <- env.users.delete.succeedsWith(())
          _ <- env.service.delete(userId)
          drafts <- env.audit.recorded
        yield assertTrue(
          env.logout.invalidateAllSessions.calls == List((userId, RevocationCause.UserDeleted)),
          env.users.delete.calls == List(userId),
          drafts.map(_.kind) == List(AuthAuditKinds.AccountDeleted),
          drafts.head.actor == Some((AuthActors.service, Some("central"))),
        )
      },
      test("a user who is leaving is not removed here, and nothing is recorded") {
        val env = Env()
        for
          _ <- env.logout.invalidateAllSessions.failsWith(DepartureRefusal.Leaving)
          result <- env.service.delete(userId).either
          drafts <- env.audit.recorded
        yield assertTrue(result == Left(DepartureRefusal.Leaving), env.users.delete.calls.isEmpty, drafts.isEmpty)
      },
    ),
    suite("setPassword")(
      test("a password the history refuses is answered as not set, and is not recorded as set") {
        val env = Env()
        for
          _ <- env.configuration.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.passwords.setPassword.failsWith(PasswordReuseError(5))
          set <- env.service.setPassword(userId, Password("a-password-used-before"))
          drafts <- env.audit.recorded
        yield assertTrue(!set, drafts.isEmpty)
      },
      test("a password that is stored is recorded once") {
        val env = Env()
        for
          _ <- env.configuration.accessTokenTtls.succeedsWith(Map.empty)
          _ <- env.passwords.setPassword.succeedsWith(Nil)
          set <- env.service.setPassword(userId, Password("a-new-password"))
          drafts <- env.audit.recorded
        yield assertTrue(set, drafts.map(_.kind) == List(AuthAuditKinds.AccountPasswordSet))
      },
    ),
  )
