package versola.oauth.session

import versola.auth.TestEnvConfig
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.ClientId
import versola.oauth.model.SessionCookie
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.model.{
  ClientEntry,
  EndedSession,
  PublicSessionId,
  RefreshTokenFamilyId,
  SessionId,
  SessionInfo,
  SessionRecord,
  SessionUnderUserAgent,
  StoredSession,
  UserAgentDetails,
  UserAgentId,
  UserAgentRecord,
}
import versola.oauth.token.OAuthTokenServiceSpec
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, UserDepartures}
import versola.util.{CoreConfig, MAC, RoutingKey, Secret, SecurityService, UnitSpecBase}
import zio.*
import zio.http.Cookie
import zio.http.Path
import zio.test.*

import java.time.Instant
import java.util.UUID

object SessionServiceSpec extends UnitSpecBase:

  private val userId = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  private val clientId = ClientId("client-1")
  private val publicId = PublicSessionId("public-session-1")
  private val rawId = SessionId(Array.fill(32)(9.toByte))
  private val mac = MAC(Array.fill(32)(1.toByte))

  private val defaultUserAgentId = UserAgentId(UUID.fromString("00000000-0000-0000-0000-000000000000"))

  private val record = SessionRecord(
    userId = userId,
    clients = List(ClientEntry(clientId, Instant.EPOCH)),
    userAgentId = defaultUserAgentId,
    createdAt = Instant.EPOCH,
    amr = Map.empty,
    publicId = publicId,
    expiresAt = Instant.EPOCH,
  )

  private val userAgentId1 = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000a1"))
  private val userAgentId2 = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000a2"))
  private val userAgentId3 = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000a3"))

  private def userAgent(id: UserAgentId, details: UserAgentDetails) =
    UserAgentRecord(
      id = id,
      userAgent = Some(s"raw-$id"),
      platform = details.platform,
      os = details.os,
      browser = details.browser,
      version = details.version,
      createdAt = Instant.EPOCH,
      expiresAt = Instant.ofEpochSecond(2000),
    )

  /** What the longest-lived client's access tokens last, which bounds the ones issued under a session. */
  private val shortClient = OAuthTokenServiceSpec.testClient.copy(id = ClientId("short"), accessTokenTtl = 5.minutes)
  private val clientTtls = Map(ClientId("short") -> 5.minutes, ClientId("long") -> 15.minutes)
  private val widestTtl = 15.minutes
  private def termsOf(cause: RevocationCause) = RevocationTerms(cause = cause, ttl = widestTtl, tenantId = None, ttlByClient = clientTtls)

  class Env(config: CoreConfig):
    def this() = this(TestEnvConfig.coreConfig)
    val repository = stub[SessionRepository]
    val security = stub[SecurityService]
    val userAgentRepository = stub[UserAgentRepository]
    val configuration = stub[OAuthConfigurationService]
    val departures = stub[UserDepartures]
    configuration.accessTokenTtls.returnsWith(ZIO.succeed(clientTtls))
    val service: SessionService = SessionService.Impl(repository, security, config, userAgentRepository, configuration, departures)

  private val kz1 = RoutingKey.CellId.parse("kz-1").toOption.get
  private val kz2 = RoutingKey.CellId.parse("kz-2").toOption.get
  private val cellConfig = TestEnvConfig.cellCoreConfig // this cell is kz-1
  private val cookieSecret = cellConfig.security.sessionCookieSecret
  private val live = record.copy(expiresAt = Instant.ofEpochSecond(3600))

  def spec = suite("SessionService")(
    suite("touch")(
      test("writes the idle window and the client in one repository call, under the user of the session the caller read") {
        val env = Env()
        for
          _ <- env.repository.touch.succeedsWith(())
          _ <- env.service.touch(SessionInfo(mac, record), ClientId("client-2"), Some(5.minutes))
        yield assertTrue(env.repository.touch.calls == List((mac, userId, ClientId("client-2"), Some(5.minutes))))
      },
      test("writes nothing, and opens no transaction, when there is no idle window to slide and the client is on the session already") {
        val env = Env()
        for
          _ <- env.departures.refuse.succeedsWith(())
          _ <- env.service.touch(SessionInfo(mac, record), clientId, None)
        yield assertTrue(env.repository.touch.calls.isEmpty, env.departures.refuse.calls == List(userId))
      },
      test("a user who is leaving is refused on the shortcut too, with nothing written: a silent authorization is not answered from their session") {
        val env = Env()
        for
          _ <- env.departures.refuse.failsWith(DepartureRefusal.Leaving)
          result <- env.service.touch(SessionInfo(mac, record), clientId, None).either
        yield assertTrue(result == Left(DepartureRefusal.Leaving), env.repository.touch.calls.isEmpty)
      },
      test("a user whose departure says moved is answered with the cell on the shortcut, with nothing written") {
        val env = Env()
        for
          _ <- env.departures.refuse.failsWith(DepartureRefusal.Moved("kz-2"))
          result <- env.service.touch(SessionInfo(mac, record), clientId, None).either
        yield assertTrue(result == Left(DepartureRefusal.Moved("kz-2")), env.repository.touch.calls.isEmpty)
      },
      test("a touch that writes does not read the departure itself: the fence of its transaction is the check") {
        val env = Env()
        for
          _ <- env.repository.touch.succeedsWith(())
          _ <- env.service.touch(SessionInfo(mac, record), ClientId("client-2"), None)
        yield assertTrue(env.departures.refuse.calls.isEmpty)
      },
      test("still slides the idle window of a session the client is on already, and registers a client that is not when there is no window") {
        val env = Env()
        for
          _ <- env.repository.touch.succeedsWith(())
          _ <- env.service.touch(SessionInfo(mac, record), clientId, Some(1.minute))
          _ <- env.service.touch(SessionInfo(mac, record), ClientId("client-2"), None)
        yield assertTrue(env.repository.touch.calls.map(_._4) == List(Some(1.minute), None))
      },
      test("a refusal of the fence is the caller's: the user who is leaving or gone is not touched") {
        val env = Env()
        for
          _ <- env.repository.touch.failsWith(DepartureRefusal.Moved("kz-2"))
          result <- env.service.touch(SessionInfo(mac, record), ClientId("client-2"), None).either
        yield assertTrue(result == Left(DepartureRefusal.Moved("kz-2")))
      },
    ),
    suite("refuseMoved")(
      test("asks the tombstones by the stored id of the cookie's session, and fails with the cell when one answers") {
        val env = Env()
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.departures.refuseSession.failsWith(DepartureRefusal.Moved("kz-2"))
          result <- env.service.refuseMoved(rawId).either
        yield assertTrue(result == Left(DepartureRefusal.Moved("kz-2")), env.departures.refuseSession.calls == List(mac))
      },
      test("is nothing for a session no tombstone names") {
        val env = Env()
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.departures.refuseSession.succeedsWith(())
          result <- env.service.refuseMoved(rawId).either
        yield assertTrue(result == Right(()))
      },
    ),
    suite("refuseMovedSid")(
      test("a session this cell holds is served and no tombstone is asked: the live row first") {
        val env = Env()
        for
          _ <- env.repository.findSessionOwner.succeedsWith(Some(userId))
          _ <- env.departures.refuseSessionOf.failsWith(DepartureRefusal.Moved("kz-2"))
          result <- env.service.refuseMovedSid(publicId).either
        yield assertTrue(result == Right(()), env.departures.refuseSessionOf.calls.isEmpty)
      },
      test("a sid this cell holds no session for is asked of the tombstones, and fails with the cell when one names it") {
        val env = Env()
        for
          _ <- env.repository.findSessionOwner.succeedsWith(None)
          _ <- env.departures.refuseSessionOf.failsWith(DepartureRefusal.Moved("kz-2"))
          result <- env.service.refuseMovedSid(publicId).either
        yield assertTrue(result == Left(DepartureRefusal.Moved("kz-2")), env.departures.refuseSessionOf.calls == List(publicId))
      },
      test("is nothing for a sid no tombstone names") {
        val env = Env()
        for
          _ <- env.repository.findSessionOwner.succeedsWith(None)
          _ <- env.departures.refuseSessionOf.succeedsWith(())
          result <- env.service.refuseMovedSid(publicId).either
        yield assertTrue(result == Right(()))
      },
    ),
    suite("homeCookie")(
      test("a session of another cell that this cell holds is given back under this cell's routing key, for the rest of its life") {
        val env = Env(cellConfig)
        val presented = SessionCookie(rawId, 1.hour, cookieSecret, Some(kz2)).content
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.repository.findSession.succeedsWith(Some(live))
          cookie <- env.service.homeCookie(presented)
        yield assertTrue(
          cookie.exists(_.content.startsWith("v1.kz-1.")),
          cookie.exists(_.maxAge.contains(1.hour)),
          cookie.exists(_.name == SessionCookie.name),
          // the cookie is the one it replaces but for the routing key: the same session, signed the same way
          cookie.exists(c => SessionCookie.parse(c.content, cookieSecret).map(id => (id: Array[Byte]).toSeq) == Right((rawId: Array[Byte]).toSeq)),
          cookie.exists(c => c.isSecure && c.isHttpOnly && c.path.contains(Path.root) && c.domain.isEmpty),
          cookie.exists(_.sameSite.contains(Cookie.SameSite.Lax)),
          env.security.mac.calls.map(call => (call._1: Array[Byte]).toSeq) == List((rawId: Array[Byte]).toSeq),
        )
      },
      test("none for the cookie of this cell, for one with no routing key, and when this cell has no cell id: nothing is read") {
        val own = Env(cellConfig)
        val bare = Env(cellConfig)
        val uncelled = Env()
        for
          ownCookie <- own.service.homeCookie(SessionCookie(rawId, 1.hour, cookieSecret, Some(kz1)).content)
          bareCookie <- bare.service.homeCookie(SessionCookie(rawId, 1.hour, cookieSecret, None).content)
          uncelledCookie <- uncelled.service.homeCookie(
            SessionCookie(rawId, 1.hour, TestEnvConfig.coreConfig.security.sessionCookieSecret, Some(kz2)).content,
          )
        yield assertTrue(
          ownCookie.isEmpty,
          bareCookie.isEmpty,
          uncelledCookie.isEmpty,
          own.repository.findSession.calls.isEmpty,
          bare.repository.findSession.calls.isEmpty,
          uncelled.repository.findSession.calls.isEmpty,
        )
      },
      test("none for a cookie whose signature is not this deployment's, or that is not a cookie at all: no session is looked up for it") {
        val env = Env(cellConfig)
        val forged = SessionCookie(rawId, 1.hour, Secret.Bytes32(Array.fill(32)(7.toByte)), Some(kz2)).content
        val tampered = SessionCookie(rawId, 1.hour, cookieSecret, Some(kz2)).content.dropRight(2) + "xx"
        for
          other <- env.service.homeCookie(forged)
          changed <- env.service.homeCookie(tampered)
          junk <- env.service.homeCookie("v1.kz-2.not-a-cookie")
          malformed <- env.service.homeCookie("v1.")
        yield assertTrue(other.isEmpty, changed.isEmpty, junk.isEmpty, malformed.isEmpty, env.repository.findSession.calls.isEmpty)
      },
      test("none when this cell holds no such session: a cookie is made for no session this cell does not know, or that ended") {
        val env = Env(cellConfig)
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.repository.findSession.succeedsWith(None)
          cookie <- env.service.homeCookie(SessionCookie(rawId, 1.hour, cookieSecret, Some(kz2)).content)
        yield assertTrue(cookie.isEmpty)
      },
    ),
    suite("invalidate")(
      test("Right(rawId) computes the MAC and delegates to repository.invalidate") {
        val env = Env()
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.repository.invalidate.succeedsWith(Some(record))
          result <- env.service.invalidate(Right(rawId), RevocationCause.Logout)
        yield assertTrue(result.contains(SessionInfo(mac, record)))
      },
      test("ends a session with revocation terms that last as long as the widest access token of any client") {
        val env = Env()
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.repository.invalidate.succeedsWith(Some(record))
          _ <- env.repository.invalidateByPublicId.succeedsWith(Some((mac, record)))
          _ <- env.service.invalidate(Right(rawId), RevocationCause.Logout)
          _ <- env.service.invalidate(Left(publicId), RevocationCause.AdminRevoked)
        yield assertTrue(
          // Which clients the session's tokens went to is not looked up: a token of the
          // longest-lived one is the longest a revocation has to outlive.
          env.repository.invalidate.calls == List((mac, termsOf(RevocationCause.Logout))),
          env.repository.invalidateByPublicId.calls == List((publicId, termsOf(RevocationCause.AdminRevoked))),
        )
      },
      test(
        "with the user the caller read, the repository is asked to end the session of that user by the key it was given, and does not read the user again",
      ) {
        val env = Env()
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.repository.invalidateOwned.succeedsWith(Some(record))
          _ <- env.repository.invalidateByPublicIdOwned.succeedsWith(Some((mac, record)))
          byCookie <- env.service.invalidateOwned(Right(rawId), userId, RevocationCause.Logout)
          byHint <- env.service.invalidateOwned(Left(publicId), userId, RevocationCause.Logout)
        yield assertTrue(
          byCookie.contains(SessionInfo(mac, record)),
          byHint.contains(SessionInfo(mac, record)),
          env.repository.invalidateOwned.calls == List((mac, userId, termsOf(RevocationCause.Logout))),
          env.repository.invalidateByPublicIdOwned.calls == List((publicId, userId, termsOf(RevocationCause.Logout))),
          env.repository.invalidate.calls.isEmpty,
          env.repository.invalidateByPublicId.calls.isEmpty,
        )
      },
      test("ends every session of a user with the cause it was given") {
        val env = Env()
        for
          _ <- env.repository.invalidateByUserId.succeedsWith(List(record))
          result <- env.service.invalidateAllByUser(userId, RevocationCause.UserDeleted)
        yield assertTrue(
          result == List(record),
          env.repository.invalidateByUserId.calls == List((userId, termsOf(RevocationCause.UserDeleted))),
        )
      },
      test("Right(rawId) returns None when the repository finds nothing") {
        val env = Env()
        for
          _ <- env.security.mac.succeedsWith(mac)
          _ <- env.repository.invalidate.succeedsWith(None)
          result <- env.service.invalidate(Right(rawId), RevocationCause.Logout)
        yield assertTrue(result.isEmpty)
      },
      test("Left(publicId) delegates to repository.invalidateByPublicId") {
        val env = Env()
        for
          _ <- env.repository.invalidateByPublicId.succeedsWith(Some((mac, record)))
          result <- env.service.invalidate(Left(publicId), RevocationCause.Logout)
        yield assertTrue(result.contains(SessionInfo(mac, record)))
      },
      test("Left(publicId) returns None when the repository finds nothing") {
        val env = Env()
        for
          _ <- env.repository.invalidateByPublicId.succeedsWith(None)
          result <- env.service.invalidate(Left(publicId), RevocationCause.Logout)
        yield assertTrue(result.isEmpty)
      },
      test("Left(publicId) never invokes SecurityService.mac") {
        val env = Env()
        for
          _ <- env.repository.invalidateByPublicId.succeedsWith(Some((mac, record)))
          _ <- env.service.invalidate(Left(publicId), RevocationCause.Logout)
        yield assertTrue(env.security.mac.calls.isEmpty)
      },
      test("invalidateForUser delegates the ownership check to the repository") {
        val env = Env()
        for
          _ <- env.repository.invalidateByPublicIdForUser.succeedsWith(true)
          result <- env.service.invalidateForUser(publicId, userId, RevocationCause.UserRevoked)
        yield assertTrue(
          result,
          env.repository.invalidateByPublicIdForUser.calls == List((publicId, userId, termsOf(RevocationCause.UserRevoked))),
        )
      },
    ),
    suite("revokeRefreshTokensByUserAndClient")(
      test("records the families under the client's own TTL, with the cause offline_access_revoked") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(shortClient))
          _ <- env.repository.revokeRefreshTokensByUserAndClient.succeedsWith(List(RefreshTokenFamilyId("family-1")))
          families <- env.service.revokeRefreshTokensByUserAndClient(userId, ClientId("short"))
        yield assertTrue(
          families == List(RefreshTokenFamilyId("family-1")),
          // The short-lived client's grants issued nothing that outlives its own TTL: not the widest's.
          env.repository.revokeRefreshTokensByUserAndClient.calls ==
            List(
              (
                userId,
                ClientId("short"),
                RevocationTerms(
                  cause = RevocationCause.OfflineAccessRevoked,
                  ttl = 5.minutes,
                  // The feed serves a family's record to the edges of the client's tenant.
                  tenantId = Some(shortClient.tenantId),
                  ttlByClient = Map.empty,
                ),
              ),
            ),
        )
      },
      test("falls back to the widest TTL for a client the deployment no longer knows, never to a shorter one") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(None)
          _ <- env.repository.revokeRefreshTokensByUserAndClient.succeedsWith(Nil)
          _ <- env.service.revokeRefreshTokensByUserAndClient(userId, ClientId("removed"))
        yield assertTrue(
          env.repository.revokeRefreshTokensByUserAndClient.calls ==
            List((userId, ClientId("removed"), termsOf(RevocationCause.OfflineAccessRevoked))),
        )
      },
    ),
    suite("listByUser")(
      test("produces one entry per session, enriched with its user agent's record and its expiries") {
        val env = Env()
        val agent1 = userAgent(userAgentId1, UserAgentDetails(Some("desktop"), Some("macOS 14"), Some("Chrome"), Some("120")))
        val agent2 = userAgent(userAgentId2, UserAgentDetails(Some("ios"), Some("iOS 17"), Some("Safari"), Some("17")))
        val session1 = record.copy(userAgentId = userAgentId1, publicId = PublicSessionId("s1"), expiresAt = Instant.ofEpochSecond(1000))
        val session2 = record.copy(userAgentId = userAgentId2, publicId = PublicSessionId("s2"))
        val idle = Instant.ofEpochSecond(500)
        for
          _ <- env.repository.findByUserId.succeedsWith(List(StoredSession(session1, Some(idle)), StoredSession(session2, None)))
          _ <- env.userAgentRepository.findByUserId.succeedsWith(List(agent1, agent2))
          result <- env.service.listByUser(userId)
        yield assertTrue(
          result == List(
            SessionUnderUserAgent(
              publicId = session1.publicId,
              clients = session1.clients,
              createdAt = session1.createdAt,
              platform = agent1.platform,
              os = agent1.os,
              browser = agent1.browser,
              version = agent1.version,
              expiresAt = Instant.ofEpochSecond(1000),
              idleExpiresAt = Some(idle),
              userAgent = Some(agent1),
            ),
            SessionUnderUserAgent(
              publicId = session2.publicId,
              clients = session2.clients,
              createdAt = session2.createdAt,
              platform = agent2.platform,
              os = agent2.os,
              browser = agent2.browser,
              version = agent2.version,
              expiresAt = session2.expiresAt,
              idleExpiresAt = None,
              userAgent = Some(agent2),
            ),
          ),
          env.userAgentRepository.findByUserId.calls == List(userId),
        )
      },
      test("falls back to unknown details and no user agent record when the user agent has expired") {
        val env = Env()
        val session = record.copy(userAgentId = userAgentId1)
        val unknown = UserAgentDetails.parse(None)
        for
          _ <- env.repository.findByUserId.succeedsWith(List(StoredSession(session, None)))
          _ <- env.userAgentRepository.findByUserId.succeedsWith(Nil)
          result <- env.service.listByUser(userId)
        yield assertTrue(
          result == List(SessionUnderUserAgent(
            publicId = session.publicId,
            clients = session.clients,
            createdAt = session.createdAt,
            platform = unknown.platform,
            os = unknown.os,
            browser = unknown.browser,
            version = unknown.version,
            expiresAt = session.expiresAt,
            idleExpiresAt = None,
            userAgent = None,
          )),
        )
      },
    ),
    suite("listDevicesByUser")(
      test("pairs a signed-in user agent with its session and lists the others as signed out with their ended sessions") {
        val env = Env()
        val signedIn = userAgent(userAgentId1, UserAgentDetails(Some("desktop"), Some("macOS 14"), Some("Chrome"), Some("120")))
        val signedOut = userAgent(userAgentId2, UserAgentDetails(Some("ios"), Some("iOS 17"), Some("Safari"), Some("17")))
        val neverSignedIn = userAgent(userAgentId3, UserAgentDetails(None, None, None, None))
        val live = record.copy(userAgentId = userAgentId1, publicId = PublicSessionId("live"))
        val ended = List(
          EndedSession(PublicSessionId("old-1"), userAgentId2),
          EndedSession(PublicSessionId("old-2"), userAgentId2),
          EndedSession(PublicSessionId("old-of-signed-in"), userAgentId1),
        )
        for
          _ <- env.repository.findByUserId.succeedsWith(List(StoredSession(live, None)))
          _ <- env.userAgentRepository.findByUserId.succeedsWith(List(signedIn, signedOut, neverSignedIn))
          _ <- env.repository.findEndedByUserId.succeedsWith(ended)
          devices <- env.service.listDevicesByUser(userId)
        yield assertTrue(
          devices.map(_.userAgent.map(_.id)) == List(Some(userAgentId1), Some(userAgentId2), Some(userAgentId3)),
          devices.map(_.session.map(_.publicId)) == List(Some(live.publicId), None, None),
          devices.map(_.endedSessionIds) == List(Nil, List(PublicSessionId("old-1"), PublicSessionId("old-2")), Nil),
          devices.head.session.flatMap(_.userAgent).contains(signedIn),
        )
      },
      test("lists a live session whose user agent row is gone with no user agent") {
        val env = Env()
        val live = record.copy(userAgentId = userAgentId1)
        for
          _ <- env.repository.findByUserId.succeedsWith(List(StoredSession(live, None)))
          _ <- env.userAgentRepository.findByUserId.succeedsWith(Nil)
          _ <- env.repository.findEndedByUserId.succeedsWith(Nil)
          devices <- env.service.listDevicesByUser(userId)
        yield assertTrue(devices.map(d => (d.userAgent, d.session.map(_.publicId))) == List((None, Some(live.publicId))))
      },
      test("lists nothing for a user with no user agents and no sessions") {
        val env = Env()
        for
          _ <- env.repository.findByUserId.succeedsWith(Nil)
          _ <- env.userAgentRepository.findByUserId.succeedsWith(Nil)
          _ <- env.repository.findEndedByUserId.succeedsWith(Nil)
          devices <- env.service.listDevicesByUser(userId)
        yield assertTrue(devices.isEmpty)
      },
    ),
    suite("forgetUserAgent")(
      test("delegates to the user agent repository with the user it must belong to") {
        val env = Env()
        for
          _ <- env.userAgentRepository.forget.succeedsWith(true)
          forgotten <- env.service.forgetUserAgent(userId, userAgentId1)
        yield assertTrue(forgotten, env.userAgentRepository.forget.calls == List((userAgentId1, userId)))
      },
      test("reports false when the repository does not know the user agent as the user's") {
        val env = Env()
        for
          _ <- env.userAgentRepository.forget.succeedsWith(false)
          forgotten <- env.service.forgetUserAgent(userId, userAgentId1)
        yield assertTrue(!forgotten)
      },
    ),
  )
