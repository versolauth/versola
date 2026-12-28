package versola.oauth.session

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.{AuthMethodRef, ClientId, ScopeToken}
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.model.{
  ClientEntry,
  PriorSession,
  PublicSessionId,
  RefreshTokenFamilyId,
  RefreshTokenRecord,
  SessionId,
  SessionRecord,
  UserAgentId,
}
import versola.user.model.UserId
import versola.user.move.{DepartureFixtures, FencedWrites}
import versola.util.revocation.{Revocation, RevocationCursor, RevocationKey, RevocationRepository}
import versola.util.{DatabaseSpecBase, MAC}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

trait SessionRepositorySpec extends DatabaseSpecBase[SessionRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  val sessionId1 = MAC(Array.fill(32)(1.toByte))
  val sessionId2 = MAC(Array.fill(32)(2.toByte))
  val sessionId3 = MAC(Array.fill(32)(3.toByte))
  val atomicSessionId = MAC(Array.fill(32)(77.toByte))
  val atomicTokenId = MAC(Array.fill(32)(78.toByte))

  val publicId1 = PublicSessionId("public-session-1")
  val publicId2 = PublicSessionId("public-session-2")
  val publicId3 = PublicSessionId("public-session-3")
  val atomicPublicId = PublicSessionId("public-session-atomic")

  val familyId1 = RefreshTokenFamilyId("family-1")

  val clientId1 = ClientId("client-1")
  val clientId2 = ClientId("client-2")

  val userId1 = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  val userId2 = UserId(UUID.fromString("a077fb08-9935-4a6d-8643-bf97c073bf0f"))

  val ttl = 5.minutes

  /** What the methods that end a session are told about the revocation they record. */
  val terms = RevocationTerms(
    RevocationCause.Logout,
    ttl = 10.minutes,
    tenantId = None,
    ttlByClient = Map(clientId1 -> 5.minutes, clientId2 -> 30.minutes),
  )

  /** What a sign-in is told about the revocation it records when it ends another user's session. */
  val superseded = terms.copy(cause = RevocationCause.Superseded)

  /** What the repository has recorded as revoked, by key: the whole list is small in a test. */
  def recorded(env: SessionRepositorySpec.Env): Task[Map[RevocationKey, Revocation]] =
    env.revocations.activeSince(RevocationCursor.Beginning, 100).map(_.revocations.map(r => r.key -> r).toMap)

  val userAgentId1 = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000b1"))
  val userAgentId2 = UserAgentId(UUID.fromString("00000000-0000-0000-0000-0000000000b2"))

  val session1 = SessionRecord(
    userId = userId1,
    clients = List(ClientEntry(clientId1, Instant.EPOCH)),
    userAgentId = userAgentId1,
    createdAt = Instant.EPOCH,
    amr = Map.empty,
    publicId = publicId1,
    expiresAt = Instant.EPOCH,
  )

  val session2 = SessionRecord(
    userId = userId2,
    clients = List(ClientEntry(clientId2, Instant.EPOCH)),
    userAgentId = userAgentId2,
    createdAt = Instant.EPOCH,
    amr = Map.empty,
    publicId = publicId2,
    expiresAt = Instant.EPOCH,
  )

  /** `expiresAt` is computed by the repository from the requested TTL (and mutated by
    * invalidation), so it's normalized away before comparing against `session1`/`session2`,
    * whose `expiresAt` is just the field's unused default. Expiry itself is covered by the
    * dedicated TTL/idle tests below. */
  private def withoutExpiry(r: Option[SessionRecord]): Option[SessionRecord] =
    r.map(_.copy(expiresAt = Instant.EPOCH))

  private def expiredPriorSessionLeavesTokensAlone(env: SessionRepositorySpec.Env)(
      what: String,
      prior: Instant => PriorSession,
  ): Spec[SessionRepositorySpec.Env & Scope, Any] =
    test(s"a prior session that expired while the conversation was open: $what its tokens changes nothing") {
      for
        now <- Clock.instant
        record = RefreshTokenRecord(
          familyId = familyId1,
          sessionId = sessionId1,
          publicSessionId = publicId1,
          userId = userId1,
          clientId = clientId1,
          audience = List.empty,
          authorizationDetails = None,
          scope = Set(ScopeToken("read")),
          issuedAt = now,
          expiresAt = now.plusSeconds(30.days.toSeconds),
          requestedClaims = None,
          uiLocales = None,
          nonce = None,
          amr = Set(AuthMethodRef.pwd),
          authTime = now,
          acr = None,
          cnf = None,
        )
        _ <- env.repository.create(sessionId1, session1, ttl, None, None)
        _ <- env.repository.createRefreshToken(atomicTokenId, None, record, None)
        // The session's TTL passes; the token's (30 days) does not.
        _ <- TestClock.adjust(ttl + 1.minute)
        later <- Clock.instant
        _ <- env.repository.create(sessionId2, session2, ttl, None, Some(prior(later)))
        token <- env.repository.findToken(atomicTokenId)
        newSession <- env.repository.findSession(sessionId2)
      yield assertTrue(
        newSession.isDefined,
        // Still on the prior session (a MAC is a byte array, compared by content) and not expired.
        token.exists(t => java.util.Arrays.equals(t.sessionId: Array[Byte], sessionId1: Array[Byte])),
      )
    }

  def testCases(env: SessionRepositorySpec.Env): List[Spec[SessionRepositorySpec.Env & Scope, Any]] =
    List(
      test("create and find session") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(withoutExpiry(found).contains(session1))
      },
      test("findSessionOwner names the user of a session by its public id, and nobody for a public id this cell does not have") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          owner <- env.repository.findSessionOwner(publicId1)
          unknown <- env.repository.findSessionOwner(publicId2)
        yield assertTrue(owner.contains(userId1), unknown.isEmpty)
      },
      test("find returns None for non-existent session") {
        for
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(found.isEmpty)
      },
      test("find returns None for expired session") {
        for
          _ <- env.repository.create(sessionId1, session1, 0.seconds, None, None)
          _ <- TestClock.adjust(1.second)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(found.isEmpty)
      },
      test("create multiple sessions with different IDs") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.create(sessionId2, session2, ttl, None, None)
          found1 <- env.repository.findSession(sessionId1)
          found2 <- env.repository.findSession(sessionId2)
        yield assertTrue(
          withoutExpiry(found1).contains(session1),
          withoutExpiry(found2).contains(session2),
        )
      },
      test("session expires after TTL") {
        for
          _ <- env.repository.create(sessionId1, session1, 2.minutes, None, None)
          foundBefore <- env.repository.findSession(sessionId1)
          _ <- TestClock.adjust(3.minutes)
          foundAfter <- env.repository.findSession(sessionId1)
        yield assertTrue(
          withoutExpiry(foundBefore).contains(session1),
          foundAfter.isEmpty,
        )
      },
      test("idle session expires after idle TTL even though absolute TTL remains") {
        for
          _ <- env.repository.create(sessionId1, session1, 1.hour, Some(2.minutes), None)
          foundBefore <- env.repository.findSession(sessionId1)
          _ <- TestClock.adjust(3.minutes)
          foundAfter <- env.repository.findSession(sessionId1)
        yield assertTrue(
          withoutExpiry(foundBefore).contains(session1),
          foundAfter.isEmpty,
        )
      },
      test("idle session still dies at absolute TTL despite a longer idle window") {
        for
          _ <- env.repository.create(sessionId1, session1, 2.minutes, Some(1.hour), None)
          _ <- TestClock.adjust(3.minutes)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(found.isEmpty)
      },
      test("touch slides idle expiry forward") {
        for
          _ <- env.repository.create(sessionId1, session1, 1.hour, Some(5.minutes), None)
          _ <- TestClock.adjust(4.minutes)
          _ <- env.repository.touch(sessionId1, userId1, clientId1, Some(5.minutes))
          _ <- TestClock.adjust(4.minutes)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(withoutExpiry(found).contains(session1))
      },
      test("touch does not promote a session created without an idle window") {
        for
          _ <- env.repository.create(sessionId1, session1, 1.hour, None, None)
          _ <- env.repository.touch(sessionId1, userId1, clientId1, Some(1.minute))
          _ <- TestClock.adjust(2.minutes)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(withoutExpiry(found).contains(session1))
      },
      test("findByUserId returns active sessions for user") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.create(sessionId2, session2, ttl, None, None)
          _ <- env.repository.create(
            sessionId3,
            session1.copy(clients = List(ClientEntry(clientId2, Instant.EPOCH)), publicId = publicId3),
            ttl,
            None,
            None,
          )
          results <- env.repository.findByUserId(userId1)
        yield assertTrue(
          results.size == 2,
          results.forall(_.record.userId == userId1),
          results.forall(_.idleExpiresAt.isEmpty),
        )
      },
      test("findByUserId reports the idle expiry of a session that has an idle window") {
        for
          now <- Clock.instant
          _ <- env.repository.create(sessionId1, session1, ttl, Some(1.minute), None)
          results <- env.repository.findByUserId(userId1)
        yield assertTrue(
          results.map(_.idleExpiresAt) == List(Some(now.plusSeconds(60))),
          results.map(_.record.expiresAt) == List(now.plusSeconds(ttl.toSeconds)),
        )
      },
      test("findByUserId does not return a session whose idle window has passed") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, Some(1.minute), None)
          _ <- TestClock.adjust(2.minutes)
          results <- env.repository.findByUserId(userId1)
        yield assertTrue(results.isEmpty)
      },
      test("findEndedByUserId lists expired, idle-timed-out and invalidated sessions of the user, not live ones") {
        for
          _ <- env.repository.create(sessionId1, session1, 0.seconds, None, None)
          _ <- env.repository.create(sessionId2, session2.copy(userId = userId1, userAgentId = userAgentId1), ttl, Some(0.seconds), None)
          _ <- env.repository.create(
            sessionId3,
            session1.copy(publicId = publicId3, userAgentId = userAgentId2),
            ttl,
            None,
            None,
          )
          _ <- env.repository.create(atomicSessionId, session1.copy(publicId = atomicPublicId), ttl, None, None)
          _ <- env.repository.invalidate(atomicSessionId, terms)
          _ <- TestClock.adjust(1.second)
          ended <- env.repository.findEndedByUserId(userId1)
          otherUser <- env.repository.findEndedByUserId(userId2)
        yield assertTrue(
          ended.map(_.publicId).toSet == Set(publicId1, publicId2, atomicPublicId),
          !ended.exists(_.publicId == publicId3),
          ended.find(_.publicId == publicId1).map(_.userAgentId).contains(userAgentId1),
          otherUser.isEmpty,
        )
      },
      test("findByUserId does not return expired sessions") {
        for
          _ <- env.repository.create(sessionId1, session1, 0.seconds, None, None)
          _ <- TestClock.adjust(1.second)
          results <- env.repository.findByUserId(userId1)
        yield assertTrue(results.isEmpty)
      },
      test("invalidateByUserId removes all user sessions and returns the sessions it invalidated") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.create(
            sessionId3,
            session1.copy(clients = List(ClientEntry(clientId2, Instant.EPOCH)), publicId = publicId3),
            ttl,
            None,
            None,
          )
          before <- env.repository.findByUserId(userId1)
          invalidated <- env.repository.invalidateByUserId(userId1, terms)
          after <- env.repository.findByUserId(userId1)
        yield assertTrue(
          before.size == 2,
          after.isEmpty,
          invalidated.map(_.publicId).toSet == Set(publicId1, publicId3),
        )
      },
      test("invalidateByUserId does not return already-expired sessions") {
        for
          _ <- env.repository.create(sessionId1, session1, 0.seconds, None, None)
          _ <- TestClock.adjust(1.second)
          invalidated <- env.repository.invalidateByUserId(userId1, terms)
        yield assertTrue(invalidated.isEmpty)
      },
      test("invalidateByUserId does not affect other users") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.create(sessionId2, session2, ttl, None, None)
          _ <- env.repository.invalidateByUserId(userId1, terms)
          session1After <- env.repository.findSession(sessionId1)
          session2After <- env.repository.findSession(sessionId2)
        yield assertTrue(
          session1After.isEmpty,
          session2After.isDefined,
        )
      },
      test("invalidateByUserId removes sessions and refresh tokens together") {
        for
          now <- Clock.instant
          record = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = atomicSessionId,
            publicSessionId = atomicPublicId,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = Set(ScopeToken("read")),
            issuedAt = now,
            expiresAt = now.plusSeconds(30.days.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = Set(AuthMethodRef.pwd),
            authTime = now,
            acr = None,
            cnf = None,
          )
          _ <- env.repository.create(atomicSessionId, session1, 5.minutes, None, None)
          _ <- env.repository.createRefreshToken(atomicTokenId, None, record, None)
          _ <- env.repository.invalidateByUserId(userId1, terms)
          sessionAfter <- env.repository.findSession(atomicSessionId)
          tokenAfter <- env.repository.findToken(atomicTokenId)
        yield assertTrue(sessionAfter.isEmpty, tokenAfter.isEmpty)
      },
      test("invalidateByUserId revokes a refresh token whose own session already expired") {
        // A refresh token's expiry is fixed at issuance and not tied to its session's,
        // so a live token routinely outlives the session it was issued under. Force-logout
        // has to reach that token too, not only ones under a still-active session.
        for
          now <- Clock.instant
          record = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = atomicSessionId,
            publicSessionId = atomicPublicId,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = Set(ScopeToken("read")),
            issuedAt = now,
            expiresAt = now.plusSeconds(30.days.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = Set(AuthMethodRef.pwd),
            authTime = now,
            acr = None,
            cnf = None,
          )
          _ <- env.repository.create(atomicSessionId, session1, 0.seconds, None, None)
          _ <- env.repository.createRefreshToken(atomicTokenId, None, record, None)
          _ <- TestClock.adjust(1.second)
          sessionGone <- env.repository.findSession(atomicSessionId)
          tokenBefore <- env.repository.findToken(atomicTokenId)
          _ <- env.repository.invalidateByUserId(userId1, terms)
          tokenAfter <- env.repository.findToken(atomicTokenId)
        yield assertTrue(
          sessionGone.isEmpty,
          tokenBefore.isDefined,
          tokenAfter.isEmpty,
        )
      },
      test("findRefreshTokensByUserId finds a live token whose own session already expired") {
        for
          now <- Clock.instant
          record = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = atomicSessionId,
            publicSessionId = atomicPublicId,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = Set(ScopeToken("read")),
            issuedAt = now,
            expiresAt = now.plusSeconds(30.days.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = Set(AuthMethodRef.pwd),
            authTime = now,
            acr = None,
            cnf = None,
          )
          _ <- env.repository.create(atomicSessionId, session1, 0.seconds, None, None)
          _ <- env.repository.createRefreshToken(atomicTokenId, None, record, None)
          _ <- TestClock.adjust(1.second)
          sessionGone <- env.repository.findSession(atomicSessionId)
          found <- env.repository.findRefreshTokensByUserId(userId1)
        yield assertTrue(
          sessionGone.isEmpty,
          found.exists(_.familyId == record.familyId),
        )
      },
      test("findRefreshTokensByUserId excludes another user's tokens, expired tokens, and rotated-away ones") {
        for
          now <- Clock.instant
          record = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = atomicSessionId,
            publicSessionId = atomicPublicId,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = Set(ScopeToken("read")),
            issuedAt = now,
            expiresAt = now.plusSeconds(30.days.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = Set(AuthMethodRef.pwd),
            authTime = now,
            acr = None,
            cnf = None,
          )
          liveToken = MAC(Array.fill(32)(79.toByte))
          otherUserToken = MAC(Array.fill(32)(80.toByte))
          expiredToken = MAC(Array.fill(32)(81.toByte))
          rotatedAwayToken = MAC(Array.fill(32)(82.toByte))
          successorToken = MAC(Array.fill(32)(83.toByte))
          liveFamily = RefreshTokenFamilyId("family-live")
          expiredFamily = RefreshTokenFamilyId("family-expired")
          rotatedFamily = RefreshTokenFamilyId("family-rotated")
          _ <- env.repository.create(atomicSessionId, session1, ttl, None, None)
          _ <- env.repository.createRefreshToken(liveToken, None, record.copy(familyId = liveFamily), None)
          _ <- env.repository.createRefreshToken(otherUserToken, None, record.copy(userId = userId2), None)
          _ <- env.repository.createRefreshToken(
            expiredToken,
            None,
            record.copy(familyId = expiredFamily, expiresAt = now.plusSeconds(1)),
            None,
          )
          _ <- env.repository.createRefreshToken(rotatedAwayToken, None, record.copy(familyId = rotatedFamily), None)
          _ <- env.repository.createRefreshToken(
            successorToken,
            Some(rotatedAwayToken),
            record,
            None,
          )
          _ <- TestClock.adjust(2.seconds)
          found <- env.repository.findRefreshTokensByUserId(userId1)
        yield assertTrue(
          // The successor inherits the family of the row it retired, so the rotated-away
          // generation is represented here by its live successor rather than by itself.
          found.map(_.familyId).toSet == Set(liveFamily, rotatedFamily),
        )
      },
      test("invalidate records the session as revoked, for as long as a token issued under it can live") {
        for
          now <- Clock.instant
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.invalidate(sessionId1, terms)
          entries <- recorded(env)
          user <- env.revocationUser(RevocationKey.Sid(publicId1))
        yield assertTrue(
          // The `sid` claim of an access token is the session's public id, and the entry ends
          // nothing the user's other sessions hold: `sid`, no issuance bound.
          entries.keySet == Set(RevocationKey.Sid(publicId1)),
          entries.get(RevocationKey.Sid(publicId1)).exists(_.expiresAt == now.plus(5.minutes)),
          entries.get(RevocationKey.Sid(publicId1)).exists(_.issuedBefore.isEmpty),
          // the record names the session's user, so that it goes with them when they move to another cell
          user.contains(userId1),
        )
      },
      test("a session's revocation lasts as long as the longest-lived client the session served") {
        for
          now <- Clock.instant
          _ <- env.repository.create(
            sessionId1,
            session1.copy(clients = List(ClientEntry(clientId1, Instant.EPOCH), ClientEntry(clientId2, Instant.EPOCH))),
            ttl,
            None,
            None,
          )
          _ <- env.repository.invalidate(sessionId1, terms)
          entries <- recorded(env)
        yield assertTrue(
          // The client with the 30 minute TTL bounds it, not the 10 minute default and not the 5 minute client.
          entries.get(RevocationKey.Sid(publicId1)).exists(_.expiresAt == now.plus(30.minutes)),
        )
      },
      test("a session that served a client this deployment no longer knows is held for the widest TTL") {
        for
          now <- Clock.instant
          _ <- env.repository.create(
            sessionId1,
            session1.copy(clients = List(ClientEntry(clientId1, Instant.EPOCH), ClientEntry(ClientId("removed"), Instant.EPOCH))),
            ttl,
            None,
            None,
          )
          _ <- env.repository.invalidate(sessionId1, terms)
          entries <- recorded(env)
        yield assertTrue(
          // A client that is gone could have had any TTL, so the bound goes back to the deployment-wide one: over-retained.
          entries.get(RevocationKey.Sid(publicId1)).exists(_.expiresAt == now.plus(terms.ttl)),
        )
      },
      test("invalidate records nothing for a session that is unknown or already over") {
        for
          _ <- env.repository.create(sessionId2, session2, 0.seconds, None, None)
          _ <- TestClock.adjust(1.second)
          _ <- env.repository.invalidate(sessionId1, terms)
          _ <- env.repository.invalidate(sessionId2, terms)
          entries <- recorded(env)
        yield assertTrue(entries.isEmpty)
      },
      test("invalidateByPublicId records the session as revoked, and nothing for an unknown one") {
        for
          now <- Clock.instant
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.invalidateByPublicId(publicId2, terms)
          none <- recorded(env)
          _ <- env.repository.invalidateByPublicId(publicId1, terms)
          entries <- recorded(env)
          user <- env.revocationUser(RevocationKey.Sid(publicId1))
        yield assertTrue(
          none.isEmpty,
          entries.keySet == Set(RevocationKey.Sid(publicId1)),
          entries.get(RevocationKey.Sid(publicId1)).exists(_.expiresAt == now.plus(5.minutes)),
          user.contains(userId1),
        )
      },
      test("invalidateByPublicIdForUser records the session of its owner, and nothing for another user's") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.create(sessionId2, session2, ttl, None, None)
          // Knowing a session's id is not enough to end it, or to have it recorded as revoked.
          _ <- env.repository.invalidateByPublicIdForUser(publicId2, userId1, terms)
          refused <- recorded(env)
          _ <- env.repository.invalidateByPublicIdForUser(publicId1, userId1, terms)
          entries <- recorded(env)
          user <- env.revocationUser(RevocationKey.Sid(publicId1))
        yield assertTrue(refused.isEmpty, entries.keySet == Set(RevocationKey.Sid(publicId1)), user.contains(userId1))
      },
      test("invalidateByUserId records the user as revoked up to the instant their sessions ended") {
        for
          now <- Clock.instant
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.invalidateByUserId(userId1, terms)
          entries <- recorded(env)
          entry = entries.get(RevocationKey.Sub(userId1.toString))
          user <- env.revocationUser(RevocationKey.Sub(userId1.toString))
        yield assertTrue(
          user.contains(userId1),
          // `sub`, bounded by issuance: a token the user obtains by logging in again afterwards is
          // issued after `issuedBefore` and must keep working.
          entries.keySet == Set(RevocationKey.Sub(userId1.toString)),
          entry.exists(_.issuedBefore.contains(now)),
          entry.exists(_.expiresAt == now.plus(terms.ttl)),
        )
      },
      test("invalidateByUserId records the user even when no session of theirs is live") {
        for
          // A user can hold access tokens whose session has already ended; the revocation is what
          // reaches them, so it does not depend on there being a session to end.
          ended <- env.repository.invalidateByUserId(userId2, terms)
          entries <- recorded(env)
        yield assertTrue(ended.isEmpty, entries.keySet == Set(RevocationKey.Sub(userId2.toString)))
      },
      test("invalidate returns the deleted session and removes it") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          result <- env.repository.invalidate(sessionId1, terms)
          after <- env.repository.findSession(sessionId1)
        yield assertTrue(withoutExpiry(result).contains(session1), after.isEmpty)
      },
      test("invalidate returns None for a non-existent session") {
        for result <- env.repository.invalidate(sessionId1, terms)
        yield assertTrue(result.isEmpty)
      },
      test("invalidate returns None and is a no-op for an already expired session") {
        for
          _ <- env.repository.create(sessionId1, session1, 0.seconds, None, None)
          _ <- TestClock.adjust(1.second)
          result <- env.repository.invalidate(sessionId1, terms)
        yield assertTrue(result.isEmpty)
      },
      test("invalidate removes associated refresh tokens") {
        for
          now <- Clock.instant
          record = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = atomicSessionId,
            publicSessionId = atomicPublicId,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = Set(ScopeToken("read")),
            issuedAt = now,
            expiresAt = now.plusSeconds(30.days.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = Set(AuthMethodRef.pwd),
            authTime = now,
            acr = None,
            cnf = None,
          )
          _ <- env.repository.create(atomicSessionId, session1, 5.minutes, None, None)
          _ <- env.repository.createRefreshToken(atomicTokenId, None, record, None)
          _ <- env.repository.invalidate(atomicSessionId, terms)
          tokenAfter <- env.repository.findToken(atomicTokenId)
        yield assertTrue(tokenAfter.isEmpty)
      },
      test("invalidateByPublicId returns the session id and record and removes it") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          result <- env.repository.invalidateByPublicId(publicId1, terms)
          after <- env.repository.findSession(sessionId1)
        yield assertTrue(
          result.exists { case (id, record) => id.sameElements(sessionId1) && record.copy(expiresAt = Instant.EPOCH) == session1 },
          after.isEmpty,
        )
      },
      test("invalidateByPublicId returns None for a non-existent public id") {
        for result <- env.repository.invalidateByPublicId(publicId1, terms)
        yield assertTrue(result.isEmpty)
      },
      test("invalidateByPublicId invalidates even an already expired session") {
        for
          _ <- env.repository.create(sessionId1, session1, 0.seconds, None, None)
          _ <- TestClock.adjust(1.second)
          result <- env.repository.invalidateByPublicId(publicId1, terms)
        yield assertTrue(result.exists { case (id, record) => id.sameElements(sessionId1) && record.copy(expiresAt = Instant.EPOCH) == session1 })
      },
      test("invalidateByPublicIdForUser invalidates an expired session owned by the user") {
        for
          _ <- env.repository.create(sessionId1, session1, 0.seconds, None, None)
          _ <- TestClock.adjust(1.second)
          revoked <- env.repository.invalidateByPublicIdForUser(publicId1, userId1, terms)
        yield assertTrue(revoked)
      },
      test("invalidateByPublicIdForUser does not invalidate another user's session") {
        for
          _ <- env.repository.create(sessionId2, session2, ttl, None, None)
          revoked <- env.repository.invalidateByPublicIdForUser(publicId2, userId1, terms)
          after <- env.repository.findSession(sessionId2)
        yield assertTrue(!revoked, withoutExpiry(after).contains(session2))
      },
      test("invalidateByPublicId removes associated refresh tokens") {
        for
          now <- Clock.instant
          record = RefreshTokenRecord(
            familyId = familyId1,
            sessionId = atomicSessionId,
            publicSessionId = atomicPublicId,
            userId = userId1,
            clientId = clientId1,
            audience = List.empty,
            authorizationDetails = None,
            scope = Set(ScopeToken("read")),
            issuedAt = now,
            expiresAt = now.plusSeconds(30.days.toSeconds),
            requestedClaims = None,
            uiLocales = None,
            nonce = None,
            amr = Set(AuthMethodRef.pwd),
            authTime = now,
            acr = None,
            cnf = None,
          )
          _ <- env.repository.create(atomicSessionId, session1.copy(publicId = atomicPublicId), 5.minutes, None, None)
          _ <- env.repository.createRefreshToken(atomicTokenId, None, record, None)
          _ <- env.repository.invalidateByPublicId(atomicPublicId, terms)
          tokenAfter <- env.repository.findToken(atomicTokenId)
        yield assertTrue(tokenAfter.isEmpty)
      },
      test("touch adds a client id to the session") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.touch(sessionId1, userId1, clientId2, None)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(found.exists(_.clients.map(_.clientId) == List(clientId1, clientId2)))
      },
      test("touch registers a client once") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.touch(sessionId1, userId1, clientId1, None)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(found.exists(_.clients.map(_.clientId) == List(clientId1)))
      },
      test("touch slides the idle expiry and registers the client in one call") {
        for
          _ <- env.repository.create(sessionId1, session1, 1.hour, Some(5.minutes), None)
          _ <- TestClock.adjust(4.minutes)
          _ <- env.repository.touch(sessionId1, userId1, clientId2, Some(5.minutes))
          _ <- TestClock.adjust(4.minutes)
          found <- env.repository.findSession(sessionId1)
        yield assertTrue(found.exists(_.clients.map(_.clientId) == List(clientId1, clientId2)))
      },
      test("touch writes nothing on a session of another user than the one it is made for") {
        for
          _ <- env.repository.create(sessionId1, session1, 1.hour, Some(5.minutes), None)
          _ <- env.repository.touch(sessionId1, userId2, clientId2, Some(1.hour))
          _ <- TestClock.adjust(6.minutes)
          found <- env.repository.findSession(sessionId1)
        // neither the client is registered nor the idle window slid: the session idled out as it would have
        yield assertTrue(found.isEmpty)
      },
      test("touch does not bring an ended session back, nor register a client on it") {
        for
          _ <- env.repository.create(sessionId1, session1, 1.hour, Some(5.minutes), None)
          _ <- env.repository.invalidate(sessionId1, terms)
          _ <- env.repository.touch(sessionId1, userId1, clientId2, Some(1.hour))
          found <- env.repository.findSession(sessionId1)
          ended <- env.repository.findEndedByUserId(userId1)
        yield assertTrue(found.isEmpty, ended.map(_.publicId) == List(publicId1))
      },
      // A conversation can outlive the session it started from (the session expired, or was ended
      // elsewhere). Both prior-session operations are guarded by `expires_at > now`, so completing
      // the login then neither fails nor touches the prior session's tokens: they are not moved onto
      // the new session, and not expired either.
      expiredPriorSessionLeavesTokensAlone(env)("migrating", later => PriorSession.MigrateTokens(sessionId1, Set.empty, later, None)),
      expiredPriorSessionLeavesTokensAlone(env)("invalidating", _ => PriorSession.Invalidate(sessionId1, superseded)),
      test("create carries over prior session's client ids on rotation") {
        // The same user signs in again (step-up, re-authentication): their RPs stay registered.
        val rotated = session2.copy(userId = userId1, clients = List(ClientEntry(clientId1, Instant.EPOCH)))
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.touch(sessionId1, userId1, clientId2, None)
          _ <- env.repository.create(sessionId2, rotated, ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded)))
          found <- env.repository.findSession(sessionId2)
        yield assertTrue(found.exists(_.clients.map(_.clientId).toSet == Set(clientId1, clientId2)))
      },
      // Another user signing in on the same browser (an account switch) must not inherit the previous
      // user's RPs: their logout would notify, and so log out, clients they never used.
      test("create does not carry over the prior session's client ids when another user signed in") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.touch(sessionId1, userId1, clientId2, None)
          _ <- env.repository.create(sessionId2, session2, ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded)))
          found <- env.repository.findSession(sessionId2)
        yield assertTrue(found.exists(_.clients.map(_.clientId) == List(clientId2)))
      },
      // The previous person's session is over as after a logout: the access tokens issued under it are refused, not left to expire.
      test("create for another user records the revocation of the prior session it ends, for as long as that session's clients' tokens live") {
        for
          now <- Clock.instant
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.touch(sessionId1, userId1, clientId2, None)
          _ <- env.repository.create(sessionId2, session2, ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded)))
          revoked <- recorded(env)
          user <- env.revocationUser(RevocationKey.Sid(publicId1))
          entry = revoked.get(RevocationKey.Sid(publicId1))
        yield assertTrue(
          entry.exists(e => !e.expiresAt.isBefore(now.plusSeconds(30.minutes.toSeconds))),
          user.contains(userId1),
          !revoked.contains(RevocationKey.Sid(session2.publicId)),
        )
      },
      test("create for the same user records no revocation: the new session continues the prior one") {
        val rotated = session2.copy(userId = userId1)
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.create(sessionId2, rotated, ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded)))
          revoked <- recorded(env)
        yield assertTrue(revoked.isEmpty)
      },
      test("create for another user records no revocation for a prior session that had already ended") {
        for
          _ <- env.repository.create(sessionId1, session1, ttl, None, None)
          _ <- env.repository.invalidate(sessionId1, terms)
          before <- recorded(env)
          _ <- env.repository.create(sessionId2, session2, ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded)))
          after <- recorded(env)
        yield assertTrue(before == after)
      },
    ) ++ fenceTests(env)

  /** What ends or makes a session, and the tokens and revocations that go with it, is behind the departure of the user (versolauth/versola#1051). */
  private def fenceTests(env: SessionRepositorySpec.Env): List[Spec[Any, Any]] =
    val repo = env.repository
    val live = repo.create(sessionId1, session1, ttl, None, None)
    val token = Clock.instant.flatMap(now =>
      repo.createRefreshToken(
        atomicTokenId,
        None,
        RefreshTokenRecord(
          familyId = familyId1,
          sessionId = sessionId1,
          publicSessionId = publicId1,
          userId = userId1,
          clientId = clientId1,
          audience = List.empty,
          authorizationDetails = None,
          scope = Set(ScopeToken("read")),
          issuedAt = now,
          expiresAt = now.plusSeconds(30.days.toSeconds),
          requestedClaims = None,
          uiLocales = None,
          nonce = None,
          amr = Set(AuthMethodRef.pwd),
          authTime = now,
          acr = None,
          cnf = None,
        ),
        None,
      ),
    )
    val liveWithToken = live *> token
    def state = repo.findSession(sessionId1).zip(repo.findToken(atomicTokenId)).zip(recorded(env))
    def cases(label: String)(write: IO[Any, Any], snapshot: Task[Any] = state, arrange: IO[Any, Any] = liveWithToken) =
      FencedWrites.cases(label, env.departures, userId1)(arrange, write, snapshot)
    cases("create")(live, snapshot = repo.findSession(sessionId1), arrange = ZIO.unit) ++
      cases("create that expires the prior session and its tokens")(
        repo.create(sessionId2, session1.copy(publicId = publicId3), ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded))),
      ) ++
      cases("create that carries the prior session's tokens over")(
        repo.create(
          sessionId2,
          session1.copy(publicId = publicId3),
          ttl,
          None,
          Some(PriorSession.MigrateTokens(sessionId1, Set.empty, Instant.EPOCH, None)),
        ),
        snapshot = repo.findToken(atomicTokenId).map(_.map(record => (record.sessionId: Array[Byte]).toSeq)),
      ) ++
      // Another user signing in on the device ends the previous user's session and their tokens: the previous user's departure counts, not only the new one's
      FencedWrites.cases("create for another user that expires the prior session of a user who is leaving or gone", env.departures, userId1)(
        liveWithToken,
        repo.create(sessionId2, session2, ttl, None, Some(PriorSession.Invalidate(sessionId1, superseded))),
        state,
      ) ++
      // The slide of the idle window and the registration of a client are writes of a row that travels with the user
      cases("touch")(
        repo.touch(sessionId1, userId1, clientId2, Some(5.minutes)),
        snapshot = repo.findSession(sessionId1),
        arrange = repo.create(sessionId1, session1, ttl, Some(1.minute), None),
      ) ++
      cases("invalidateByUserId")(repo.invalidateByUserId(userId1, terms)) ++
      cases("invalidate")(repo.invalidate(sessionId1, terms)) ++
      cases("invalidateByPublicId")(repo.invalidateByPublicId(publicId1, terms)) ++
      cases("invalidateByPublicIdForUser")(repo.invalidateByPublicIdForUser(publicId1, userId1, terms))

object SessionRepositorySpec:
  case class Env(
      repository: SessionRepository,
      revocations: RevocationRepository,
      // The user a stored revocation names, which no method of the trait returns: the storage's runner reads it.
      revocationUser: RevocationKey => Task[Option[UserId]],
      departures: DepartureFixtures,
  )
