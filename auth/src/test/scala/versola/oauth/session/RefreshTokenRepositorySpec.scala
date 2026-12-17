package versola.oauth.session

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.{Acr, AuthMethodRef, AuthorizationDetail, ClientId, ScopeToken}
import versola.oauth.model.{AccessToken, Cnf, RefreshToken}
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.oauth.session.model.{PublicSessionId, RefreshTokenFamilyId, RefreshTokenRecord, SessionId}
import versola.user.model.UserId
import versola.user.move.{DepartureFixtures, DepartureRefusal, FencedWrites}
import versola.util.revocation.{Revocation, RevocationCursor, RevocationKey, RevocationRepository}
import versola.util.{DatabaseSpecBase, MAC}
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.prelude.EqualOps
import zio.test.*

import java.time.Instant
import java.util.UUID

trait RefreshTokenRepositorySpec extends DatabaseSpecBase[RefreshTokenRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  val sessionId1 = MAC(Array.fill(32)(1.toByte))
  val sessionId2 = MAC(Array.fill(32)(2.toByte))

  val publicSessionId1 = PublicSessionId("public-session-1")
  val publicSessionId2 = PublicSessionId("public-session-2")

  val familyId1 = RefreshTokenFamilyId("family-1")
  val familyId2 = RefreshTokenFamilyId("family-2")

  val refreshToken1 = MAC(Array.fill(32)(20.toByte))
  val refreshToken2 = MAC(Array.fill(32)(21.toByte))
  val refreshToken3 = MAC(Array.fill(32)(22.toByte))
  val refreshToken4 = MAC(Array.fill(32)(23.toByte))
  val refreshToken5 = MAC(Array.fill(32)(24.toByte))
  val refreshToken6 = MAC(Array.fill(32)(25.toByte))
  val refreshToken7 = MAC(Array.fill(32)(26.toByte))

  val clientId1 = ClientId("client-1")
  val clientId2 = ClientId("client-2")

  val userId1 = UserId(UUID.fromString("f077fb08-9935-4a6d-8643-bf97c073bf0f"))
  val userId2 = UserId(UUID.fromString("a077fb08-9935-4a6d-8643-bf97c073bf0f"))

  val scope1 = Set(ScopeToken("read"), ScopeToken("write"))
  val scope2 = Set(ScopeToken("admin"))

  val refreshTtl = 30.days

  val idempotencyKey1 = MAC(Array.fill(32)(40.toByte))
  val idempotencyKey2 = MAC(Array.fill(32)(41.toByte))

  /** What the family methods are told about the revocation they record. */
  val terms = RevocationTerms(cause = RevocationCause.RefreshReuse, ttl = 10.minutes, tenantId = None, ttlByClient = Map.empty)

  /** What an administrator's revoking of a client's offline access is told about the revocation it records:
    * the client's own TTL, since every token the family issued went to that client. */
  val offlineTerms = RevocationTerms(cause = RevocationCause.OfflineAccessRevoked, ttl = 15.minutes, tenantId = None, ttlByClient = Map.empty)

  /** What the repository has recorded as revoked, by key: the whole list is small in a test. */
  def recorded(env: RefreshTokenRepositorySpec.Env): Task[Map[RevocationKey, Revocation]] =
    env.revocations.activeSince(RevocationCursor.Beginning, 100).map(_.revocations.map(r => r.key -> r).toMap)

  def tokenRecord1(now: Instant, ttl: Duration) = RefreshTokenRecord(
    familyId = familyId1,
    sessionId = sessionId1,
    publicSessionId = publicSessionId1,
    userId = userId1,
    clientId = clientId1,
    audience = List.empty,
    authorizationDetails = None,
    scope = scope1,
    issuedAt = now,
    expiresAt = now.plusSeconds(ttl.toSeconds),
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    amr = Set(AuthMethodRef.pwd),
    authTime = now,
    acr = None,
    cnf = None,
  )

  def tokenRecord2(now: Instant, ttl: Duration) = RefreshTokenRecord(
    familyId = familyId2,
    sessionId = sessionId2,
    publicSessionId = publicSessionId2,
    userId = userId2,
    clientId = clientId2,
    audience = List.empty,
    authorizationDetails = None,
    scope = scope2,
    issuedAt = now,
    expiresAt = now.plusSeconds(ttl.toSeconds),
    requestedClaims = None,
    uiLocales = None,
    nonce = None,
    amr = Set(AuthMethodRef.pwd),
    authTime = now,
    acr = None,
    cnf = None,
  )

  def testCases(env: RefreshTokenRepositorySpec.Env): List[Spec[RefreshTokenRepositorySpec.Env & Scope, Any]] =
    List(
      test("revokeRefreshTokensByUserAndClient expires the client's live tokens for the user and nothing else") {
        for
          now <- Clock.instant
          mine = tokenRecord1(now, refreshTtl)
          // Each of the grants that must survive is a family of its own, so that a record for it would show.
          sameUserOtherClient = tokenRecord1(now, refreshTtl).copy(clientId = clientId2, familyId = RefreshTokenFamilyId("family-other-client"))
          otherUserSameClient = tokenRecord2(now, refreshTtl).copy(clientId = clientId1, familyId = RefreshTokenFamilyId("family-other-user"))
          _ <- env.repository.createRefreshToken(refreshToken1, None, mine, None)
          _ <- env.repository.createRefreshToken(refreshToken2, None, mine.copy(familyId = familyId2), None)
          _ <- env.repository.createRefreshToken(refreshToken3, None, sameUserOtherClient, None)
          _ <- env.repository.createRefreshToken(refreshToken4, None, otherUserSameClient, None)
          revoked <- env.repository.revokeRefreshTokensByUserAndClient(userId1, clientId1, offlineTerms)
          entries <- recorded(env)
          gone1 <- env.repository.findToken(refreshToken1)
          gone2 <- env.repository.findToken(refreshToken2)
          kept3 <- env.repository.findToken(refreshToken3)
          kept4 <- env.repository.findToken(refreshToken4)
          again <- env.repository.revokeRefreshTokensByUserAndClient(userId1, clientId1, offlineTerms)
        yield assertTrue(
          revoked.toSet == Set(familyId1, familyId2),
          gone1.isEmpty && gone2.isEmpty,
          kept3.isDefined,
          kept4.isDefined,
          again.isEmpty,
          // One `fam` per family ended, bounded by the client's own TTL, and nothing for the other client's or
          // the other user's grant: their access tokens keep working.
          entries.keySet == Set(RevocationKey.Fam(familyId1), RevocationKey.Fam(familyId2)),
          entries.values.forall(_.issuedBefore.isEmpty),
          entries.values.forall(_.expiresAt == now.plus(offlineTerms.ttl)),
        )
      },
      test("revokeRefreshTokensByUserAndClient records nothing when the client holds no live token for the user") {
        for
          now <- Clock.instant
          _ <- env.repository.createRefreshToken(refreshToken3, None, tokenRecord1(now, refreshTtl).copy(clientId = clientId2), None)
          revoked <- env.repository.revokeRefreshTokensByUserAndClient(userId1, clientId1, offlineTerms)
          entries <- recorded(env)
        yield assertTrue(revoked.isEmpty, entries.isEmpty)
      },
      test("create and find multiple refresh tokens") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          record2 = tokenRecord2(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, None, record2, None)
          found1 <- env.repository.findToken(refreshToken1)
          found2 <- env.repository.findToken(refreshToken2)
        yield assertTrue(
          found1.isDefined,
          found2.isDefined,
        )
      },
      test("persist and retrieve authorization details verbatim") {
        val detail = AuthorizationDetail.parse(
          """{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"1.00"}}"""
            .fromJson[Json].toOption.get,
        ).toOption.get
        for
          now <- Clock.instant
          record = tokenRecord1(now, refreshTtl).copy(authorizationDetails = Some(List(detail)))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record, None)
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(found.map(_.authorizationDetails) == Some(Some(List(detail))))
      },
      test("persist and retrieve the DPoP binding thumbprint") {
        val jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
        for
          now <- Clock.instant
          record = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop(jkt)))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record, None)
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(found.map(_.cnf) == Some(Some(Cnf.dpop(jkt))))
      },
      test("an unbound grant round-trips with no thumbprint") {
        for
          now <- Clock.instant
          record = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record, None)
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(found.map(_.cnf) == Some(None))
      },
      test("find returns None for non-existent refresh token") {
        for
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(found.isEmpty)
      },
      test("refresh token expires after TTL") {
        val shortTtl = 2.minutes
        for
          now <- Clock.instant
          record = tokenRecord1(now, shortTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record, None)
          foundBefore <- env.repository.findToken(refreshToken1)
          _ <- TestClock.adjust(3.minutes)
          foundAfter <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          foundBefore.exists(_ === record),
          foundAfter.isEmpty,
        )
      },
      test("a chain is filed under the family id it was handed, and successors inherit it") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          root <- env.repository.findToken(refreshToken1)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1.copy(familyId = familyId2), None)
          tip <- env.repository.findToken(refreshToken2)
        yield assertTrue(
          root.map(_.familyId).contains(familyId1),
          // The successor takes its family off the row it retires, so the id on the record --
          // deliberately a different one here -- is ignored on a rotation.
          tip.map(_.familyId).contains(familyId1),
        )
      },
      test("refresh token rotation: old token deleted, new token created") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)
          oldTokenFound <- env.repository.findToken(refreshToken1)
          newTokenFound <- env.repository.findToken(refreshToken2)
        yield assertTrue(
          // Retired rather than deleted: the row stays behind so a later replay of it still
          // resolves to its family, but it is no longer usable.
          oldTokenFound.isEmpty,
          newTokenFound.isDefined,
        )
      },
      test("a bound token is renewed in place: same token, same expiry, no write") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          versionBefore <- env.rowVersion(refreshToken1)

          renewed <- env.repository.renewBoundToken(refreshToken1, userId1, None, None)
          found <- env.repository.findToken(refreshToken1)
          versionAfter <- env.rowVersion(refreshToken1)
        yield assertTrue(
          renewed,
          // Still the same token -- nothing was rotated, so the client keeps what it has.
          found.isDefined,
          // The lifetime is fixed at issuance: using the token does not move it.
          found.exists(_.expiresAt == record1.expiresAt),
          found.exists(_.cnf.flatMap(_.jkt).contains("thumbprint-1")),
          // A no-write renewal leaves the row untouched: same tuple version, so no WAL.
          versionBefore.isDefined,
          versionAfter == versionBefore,
        )
      },
      test("renewing reports failure once the grant is revoked") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.deleteByFamily(familyId1, userId1, terms)

          // The no-write path still has to refuse: revocation is an `expires_at` write, and the
          // caller's own read can be older than it.
          renewedWithoutScope <- env.repository.renewBoundToken(refreshToken1, userId1, None, None)
          renewedNarrowing <- env.repository.renewBoundToken(refreshToken1, userId1, Some(record1.scope.take(1)), None)
        yield assertTrue(!renewedWithoutScope, !renewedNarrowing)
      },
      test("renewing reports failure once the token has passed its fixed expiry") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- TestClock.adjust(refreshTtl + 1.second)

          foundAfterExpiry <- env.repository.findToken(refreshToken1)
          renewedWithoutScope <- env.repository.renewBoundToken(refreshToken1, userId1, None, None)
          renewedNarrowing <- env.repository.renewBoundToken(refreshToken1, userId1, Some(record1.scope.take(1)), None)
        yield assertTrue(foundAfterExpiry.isEmpty, !renewedWithoutScope, !renewedNarrowing)
      },
      test("renewing a bound token in place persists a narrowed scope and nothing else") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)

          // RFC 6749 §6 narrowing has to stick to the grant, as it does when a bearer token
          // rotates: the next refresh names no scope, so an unpersisted narrowing would be
          // silently undone and hand back what the client dropped.
          narrowed = record1.scope.take(1)
          renewed <- env.repository.renewBoundToken(refreshToken1, userId1, Some(narrowed), None)
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          renewed,
          narrowed.size < record1.scope.size,
          found.exists(_.scope == narrowed),
          // Only `scope` changes: the expiry stays what the token was issued with.
          found.exists(_.expiresAt == record1.expiresAt),
        )
      },
      test("renewing a bound token without a scope leaves the stored one alone") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)

          // RFC 6749 §6: a refresh naming no scope means "unchanged", so the row is already right.
          renewed <- env.repository.renewBoundToken(refreshToken1, userId1, None, None)
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          renewed,
          found.exists(_.scope == record1.scope),
        )
      },
      test("renewing a bound token with a new confirmation re-binds the row and nothing else") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf(jkt = Some("key-1"), x5tS256 = Some("certificate-1"))))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)

          // RFC 8705 §7.1: the grant of a client registered by an edge-group name follows the certificate
          // it was refreshed with. The whole confirmation is written, so the key half is what the caller says.
          rebound = Cnf(jkt = Some("key-1"), x5tS256 = Some("certificate-2"))
          renewed <- env.repository.renewBoundToken(refreshToken1, userId1, None, Some(rebound))
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          renewed,
          found.flatMap(_.cnf) == Some(rebound),
          // Only `cnf` changes: the scope and the expiry stay what the row had.
          found.exists(_.scope == record1.scope),
          found.exists(_.expiresAt == record1.expiresAt),
          found.exists(_.familyId == record1.familyId),
        )
      },
      test("renewing a bound token with a narrowed scope and a new confirmation writes both") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.certificate("certificate-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)

          narrowed = record1.scope.take(1)
          renewed <- env.repository.renewBoundToken(refreshToken1, userId1, Some(narrowed), Some(Cnf.certificate("certificate-2")))
          found <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          renewed,
          narrowed.size < record1.scope.size,
          found.exists(_.scope == narrowed),
          found.flatMap(_.cnf) == Some(Cnf.certificate("certificate-2")),
        )
      },
      test("renewing without a new confirmation leaves the stored one alone, whether or not the scope narrows") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.certificate("certificate-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)

          _ <- env.repository.renewBoundToken(refreshToken1, userId1, None, None)
          afterPlain <- env.repository.findToken(refreshToken1)
          _ <- env.repository.renewBoundToken(refreshToken1, userId1, Some(record1.scope.take(1)), None)
          afterNarrowing <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          afterPlain.flatMap(_.cnf) == Some(Cnf.certificate("certificate-1")),
          afterNarrowing.flatMap(_.cnf) == Some(Cnf.certificate("certificate-1")),
        )
      },
      test("a revoked or expired grant is not re-bound") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.certificate("certificate-1")))
          record2 = tokenRecord2(now, refreshTtl).copy(cnf = Some(Cnf.certificate("certificate-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, None, record2, None)
          _ <- env.repository.deleteByFamily(record1.familyId, userId1, terms)

          revoked <- env.repository.renewBoundToken(refreshToken1, userId1, None, Some(Cnf.certificate("certificate-2")))
          revokedNarrowing <-
            env.repository.renewBoundToken(refreshToken1, userId1, Some(record1.scope.take(1)), Some(Cnf.certificate("certificate-2")))
          _ <- TestClock.adjust(refreshTtl + 1.second)
          expired <- env.repository.renewBoundToken(refreshToken2, userId1, None, Some(Cnf.certificate("certificate-2")))
        yield assertTrue(!revoked, !revokedNarrowing, !expired)
      },
      test("re-binding one grant leaves every other grant's confirmation alone") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.certificate("certificate-1")))
          record2 = tokenRecord2(now, refreshTtl).copy(cnf = Some(Cnf.certificate("certificate-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, None, record2, None)

          _ <- env.repository.renewBoundToken(refreshToken1, userId1, None, Some(Cnf.certificate("certificate-2")))
          other <- env.repository.findToken(refreshToken2)
        yield assertTrue(other.flatMap(_.cnf) == Some(Cnf.certificate("certificate-1")))
      },
      test("a rotated successor keeps the expiry the caller hands it, so the family's lifetime is fixed") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- TestClock.adjust(10.days)
          later <- Clock.instant
          // What the service passes: the predecessor's absolute expiry, not `later + ttl`.
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1.copy(issuedAt = later, expiresAt = record1.expiresAt),
            None,
          )
          tip <- env.repository.findToken(refreshToken2)
          _ <- TestClock.adjust(refreshTtl)
          tipAfterOriginalExpiry <- env.repository.findToken(refreshToken2)
        yield assertTrue(
          tip.exists(_.expiresAt == record1.expiresAt),
          tip.exists(_.issuedAt == later),
          tipAfterOriginalExpiry.isEmpty,
        )
      },
      test("refresh token rotation: fail when old token already used") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)

          refreshTokens = List(
            refreshToken2,
            refreshToken3,
            refreshToken4,
            refreshToken5,
            refreshToken6,
            refreshToken7,
          )
          results <- ZIO.foreachPar(refreshTokens)(token =>
            env.repository
              .createRefreshToken(token, Some(refreshToken1), record1, None)
              .either,
          )
        yield assertTrue(
          results.count(_.isRight) == 1,
          results.count(_.left.toOption.contains(())) == 5,
        )
      },
      test("revokeFamily revokes the whole family when a token retired generations ago is replayed") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)
          _ <- env.repository.createRefreshToken(refreshToken3, Some(refreshToken2), record1, None)

          // The replayed token was retired two rotations ago, so a lookup that only knew the
          // immediately following generation would have missed it and left the tip live.
          revoked <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)
          tipAfter <- env.repository.findToken(refreshToken3)
        yield assertTrue(
          revoked.exists(_.userId == userId1),
          // The family, not a list of what it issued: that is what the caller pushes, and it
          // reaches the generations this table no longer holds a row for.
          revoked.exists(_.familyId === familyId1),
          // Expired, not deleted: the cleanup manager's expires_at sweep collects the family
          // later, rather than this call issuing its own DELETE inline.
          tipAfter.isEmpty,
        )
      },
      test("findRetiredTokenOwner names the user of a token rotated away, for its client only, and of no token that is live or unknown") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          retired <- env.repository.findRetiredTokenOwner(refreshToken1, clientId1)
          otherClient <- env.repository.findRetiredTokenOwner(refreshToken1, clientId2)
          live <- env.repository.findRetiredTokenOwner(refreshToken2, clientId1)
          unknown <- env.repository.findRetiredTokenOwner(refreshToken3, clientId1)
        yield assertTrue(retired.contains(userId1), otherClient.isEmpty, live.isEmpty, unknown.isEmpty)
      },
      test("revokeFamily finds nothing for the token of another user than the owner it is told") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          revoked <- env.repository.revokeFamily(userId2, refreshToken1, clientId1, terms)
          tipAfter <- env.repository.findToken(refreshToken2)
        yield assertTrue(revoked.isEmpty, tipAfter.isDefined)
      },
      test(
        "findCarriedRetirementTip gives the live tip of a bound token retired by carry-over, for its client, and the tip is the one the rotation inserted",
      ) {
        for
          now <- Clock.instant
          bound = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, bound, None)
          _ <- env.repository.createRefreshTokenInPlaceOfCarried(refreshToken2, refreshToken1, bound, None)

          found <- env.repository.findCarriedRetirementTip(refreshToken1, clientId1)
          otherClient <- env.repository.findCarriedRetirementTip(refreshToken1, clientId2)
          tipItself <- env.repository.findCarriedRetirementTip(refreshToken2, clientId1)
          unknown <- env.repository.findCarriedRetirementTip(refreshToken3, clientId1)
          retiredIsGone <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          found.exists((tip, record) =>
            tip.sameElements(refreshToken2) && record.cnf.contains(Cnf.dpop("thumbprint-1")) && record.familyId == familyId1,
          ),
          otherClient.isEmpty,
          // a live token is not a retired one, and nothing about an unknown token is told
          tipItself.isEmpty,
          unknown.isEmpty,
          retiredIsGone.isEmpty,
        )
      },
      test(
        "findCarriedRetirementTip follows a repeat: the tip is the same however often it is asked, and a second carry-over rotation of the tip is not needed",
      ) {
        for
          now <- Clock.instant
          bound = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, bound, None)
          _ <- env.repository.createRefreshTokenInPlaceOfCarried(refreshToken2, refreshToken1, bound, None)
          first <- env.repository.findCarriedRetirementTip(refreshToken1, clientId1)
          second <- env.repository.findCarriedRetirementTip(refreshToken1, clientId1)
          lost <- env.repository.createRefreshTokenInPlaceOfCarried(refreshToken3, refreshToken1, bound, None).either
        yield assertTrue(first.map(_._1.toList) == second.map(_._1.toList), first.isDefined, lost.isLeft)
      },
      test("findCarriedRetirementTip gives nothing for a bearer token that carry-over retired") {
        for
          now <- Clock.instant
          bearer = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, bearer, None)
          _ <- env.repository.createRefreshTokenInPlaceOfCarried(refreshToken2, refreshToken1, bearer, None)

          found <- env.repository.findCarriedRetirementTip(refreshToken1, clientId1)
          owner <- env.repository.findRetiredTokenOwner(refreshToken1, clientId1)
        yield assertTrue(found.isEmpty, owner.contains(userId1))
      },
      test("findCarriedRetirementTip gives nothing for a bound token an ordinary rotation retired") {
        for
          now <- Clock.instant
          bound = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, bound, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), bound, None)

          found <- env.repository.findCarriedRetirementTip(refreshToken1, clientId1)
        yield assertTrue(found.isEmpty)
      },
      test("findCarriedRetirementTip gives nothing once the family was revoked, for the retired token or for a tip that has expired") {
        for
          now <- Clock.instant
          bound = tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.dpop("thumbprint-1")))
          _ <- env.repository.createRefreshToken(refreshToken1, None, bound, None)
          _ <- env.repository.createRefreshTokenInPlaceOfCarried(refreshToken2, refreshToken1, bound, None)
          _ <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)

          found <- env.repository.findCarriedRetirementTip(refreshToken1, clientId1)
        yield assertTrue(found.isEmpty)
      },
      test("revokeFamily ignores a token that was never issued") {
        for
          now <- Clock.instant
          _ <- env.repository.createRefreshToken(refreshToken1, None, tokenRecord1(now, refreshTtl), None)

          revoked <- env.repository.revokeFamily(userId1, refreshToken2, clientId1, terms)
        yield assertTrue(revoked.isEmpty)
      },
      test("revokeFamily ignores a token that is still live") {
        for
          now <- Clock.instant
          _ <- env.repository.createRefreshToken(refreshToken1, None, tokenRecord1(now, refreshTtl), None)

          // Presenting a token that was never rotated away is not a replay, whatever else is
          // wrong with the request.
          revoked <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)
          stillLive <- env.repository.findToken(refreshToken1)
        yield assertTrue(
          revoked.isEmpty,
          stillLive.isDefined,
        )
      },
      test("revokeFamily does not act on a family owned by a different client") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          revoked <- env.repository.revokeFamily(userId1, refreshToken1, clientId2, terms)
          tipAfter <- env.repository.findToken(refreshToken2)
        yield assertTrue(
          revoked.isEmpty,
          tipAfter.isDefined,
        )
      },
      test("rotation of a family that was already revoked fails") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)
          _ <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)

          rotated <- env.repository.createRefreshToken(refreshToken3, Some(refreshToken2), record1, None).either
        yield assertTrue(rotated.isLeft)
      },
      test("a rotation racing a revocation never leaves a live successor behind") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          // Whichever wins the family lock, the invariant holds: either the rotation commits
          // first and its successor is expired by the revocation, or it finds the token it
          // meant to rotate already dead.
          _ <- env.repository.createRefreshToken(refreshToken3, Some(refreshToken2), record1, None).either
            .zipPar(env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms))

          live <- ZIO.foreach(List(refreshToken1, refreshToken2, refreshToken3))(env.repository.findToken)
        yield assertTrue(live.forall(_.isEmpty))
      },
      test("deleteByFamily expires every generation of the chain it names") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          // The path a replayed authorization code takes: nothing of the chain is presented,
          // only the family the code committed to.
          _ <- env.repository.deleteByFamily(familyId1, userId1, terms)
          tipAfter <- env.repository.findToken(refreshToken2)
        yield assertTrue(tipAfter.isEmpty)
      },
      test("revokeFamily records the family as revoked for the client's access token lifetime") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          _ <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)
          entries <- recorded(env)
          user <- env.revocationUser(RevocationKey.Fam(familyId1))
        yield assertTrue(
          // `fam`, with no issuance bound: nothing can issue a token under a revoked family.
          entries.get(RevocationKey.Fam(familyId1)).exists(_.issuedBefore.isEmpty),
          entries.get(RevocationKey.Fam(familyId1)).exists(_.expiresAt == now.plus(terms.ttl)),
          entries.size == 1,
          // the record names the user of the family, so that it travels with them
          user.contains(record1.userId),
        )
      },
      test("revokeFamily records nothing for a token that is not a retired member of the client's family") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          // Never issued, still live, and another client's family: each is refused, and none of
          // them may leave a revocation behind that would reject the real owner's tokens.
          _ <- env.repository.revokeFamily(userId1, refreshToken3, clientId1, terms)
          _ <- env.repository.revokeFamily(userId1, refreshToken2, clientId1, terms)
          _ <- env.repository.revokeFamily(userId1, refreshToken1, clientId2, terms)
          entries <- recorded(env)
        yield assertTrue(entries.isEmpty)
      },
      test("deleteByFamily records the family as revoked even when no row of it is left to expire") {
        for
          now <- Clock.instant
          // The path of a replayed authorization code after the sweep took the chain's rows:
          // the tokens the first exchange issued are still valid for their lifetime.
          _ <- env.repository.deleteByFamily(familyId2, userId2, terms)
          entries <- recorded(env)
          user <- env.revocationUser(RevocationKey.Fam(familyId2))
        yield assertTrue(
          entries.keySet == Set(RevocationKey.Fam(familyId2)),
          entries.get(RevocationKey.Fam(familyId2)).exists(_.expiresAt == now.plus(terms.ttl)),
          // the record names the user the family belongs to, so that it goes with them when they move to another cell
          user.contains(userId2),
        )
      },
      test("deleteByFamily expires the retired generations of the family as well as its tip") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)
          retiredBefore <- env.rowVersion(refreshToken1)

          // What a client's `/revoke` of its refresh token does: the whole family, not the one row
          // the client presented. The retired row names the family a later replay of it would
          // resolve to, so it must not outlive the revocation.
          _ <- env.repository.deleteByFamily(familyId1, userId1, terms)
          retiredAfter <- env.rowVersion(refreshToken1)
          tip <- env.repository.findToken(refreshToken2)
        yield assertTrue(
          tip.isEmpty,
          // A new tuple version: the retired row was written to, and so expired.
          retiredBefore.isDefined,
          retiredAfter != retiredBefore,
        )
      },
      test("deleteByFamily leaves a chain it does not name alone") {
        for
          now <- Clock.instant
          _ <- env.repository.createRefreshToken(refreshToken1, None, tokenRecord1(now, refreshTtl), None)

          _ <- env.repository.deleteByFamily(familyId2, userId2, terms)
          stillLive <- env.repository.findToken(refreshToken1)
        yield assertTrue(stillLive.isDefined)
      },
      test("a rotation racing deleteByFamily never leaves a live successor behind") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          // Same invariant as the rotation-versus-revokeFamily race above: whichever order
          // they land in, no member of the family is left live. What makes it hold here is
          // that `deleteByFamily` names the family rather than a token of it and still takes
          // the family lock -- without it the update expires only what its snapshot saw, and
          // a rotation committing afterward leaves a member that outlives the `fam` deny-list
          // entry and so keeps the replayed grant refreshable.
          //
          // `zipPar` does not force that interleaving, so this pins the invariant rather than
          // reproducing the race: it passes against an unlocked implementation too.
          _ <- env.repository.createRefreshToken(refreshToken3, Some(refreshToken2), record1, None).either
            .zipPar(env.repository.deleteByFamily(familyId1, userId1, terms))

          live <- ZIO.foreach(List(refreshToken1, refreshToken2, refreshToken3))(env.repository.findToken)
        yield assertTrue(live.forall(_.isEmpty))
      },
      test("revokeFamily is idempotent: a second replay finds the family already dead") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(refreshToken2, Some(refreshToken1), record1, None)

          _ <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)
          second <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)
        // Still resolvable, and still the same family: the retired row the replay names
        // survives the revocation, so a second replay of it is answered rather than read as an
        // unknown token.
        yield assertTrue(second.exists(_.familyId === familyId1))
      },
      test("findIdempotentRetry returns the live tip when the key names the family's last exchange") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          // The exchange whose response the client never saw.
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1,
            Some(idempotencyKey1),
          )

          retry <- env.repository.findIdempotentRetry(refreshToken1, clientId1, idempotencyKey1)
        yield assertTrue(
          // The tip, not the token presented: the one the lost response carried cannot be
          // reproduced, so the caller continues the chain from here.
          retry.exists(found => java.util.Arrays.equals(found._1, refreshToken2)),
          retry.exists(_._2.familyId === familyId1),
        )
      },
      test("findIdempotentRetry ignores a key that was never used") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1,
            Some(idempotencyKey1),
          )

          // Holding the token without the key it was exchanged under is a replay, not a retry.
          retry <- env.repository.findIdempotentRetry(refreshToken1, clientId1, idempotencyKey2)
        yield assertTrue(retry.isEmpty)
      },
      test("findIdempotentRetry ignores a key belonging to another client") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1,
            Some(idempotencyKey1),
          )

          retry <- env.repository.findIdempotentRetry(refreshToken1, clientId2, idempotencyKey1)
        yield assertTrue(retry.isEmpty)
      },
      test("the key survives repeated retries, each carrying it to the newest exchange") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1,
            Some(idempotencyKey1),
          )

          // First retry: continues from the tip, and the key moves onto that exchange.
          firstRetry <- env.repository.findIdempotentRetry(refreshToken1, clientId1, idempotencyKey1)
          _ <- env.repository.createRefreshToken(
            refreshToken3,
            Some(refreshToken2),
            record1,
            Some(idempotencyKey1),
          )

          // Second retry, because that response was lost too. A backoff loop routinely gets
          // this far, so failing here would mean the feature only ever worked once.
          secondRetry <- env.repository.findIdempotentRetry(refreshToken1, clientId1, idempotencyKey1)
        yield assertTrue(
          firstRetry.exists(found => java.util.Arrays.equals(found._1, refreshToken2)),
          secondRetry.exists(found => java.util.Arrays.equals(found._1, refreshToken3)),
        )
      },
      test("a retry is refused once the presented generation has passed the replay-detection window") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1,
            Some(idempotencyKey1),
          )
          // The row survives physically -- the cleanup sweep is a separate, asynchronous
          // process this test never runs -- but the credential's validity is bounded by the
          // recorded expiry, not by when a sweep eventually deletes the row.
          _ <- TestClock.adjust(25.hours)

          retry <- env.repository.findIdempotentRetry(refreshToken1, clientId1, idempotencyKey1)
        yield assertTrue(retry.isEmpty)
      },
      test("a key stops being honoured once the chain moves on under a different one") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1,
            Some(idempotencyKey1),
          )
          // The client got through and refreshed normally: the earlier attempt is finished
          // business, and reuse detection takes the token back.
          _ <- env.repository.createRefreshToken(
            refreshToken3,
            Some(refreshToken2),
            record1,
            Some(idempotencyKey2),
          )

          stale <- env.repository.findIdempotentRetry(refreshToken1, clientId1, idempotencyKey1)
        yield assertTrue(stale.isEmpty)
      },
      test("a key is not honoured once the family has been revoked") {
        for
          now <- Clock.instant
          record1 = tokenRecord1(now, refreshTtl)
          _ <- env.repository.createRefreshToken(refreshToken1, None, record1, None)
          _ <- env.repository.createRefreshToken(
            refreshToken2,
            Some(refreshToken1),
            record1,
            Some(idempotencyKey1),
          )
          _ <- env.repository.revokeFamily(userId1, refreshToken1, clientId1, terms)

          // No live tip left to continue from, so there is nothing to hand back.
          retry <- env.repository.findIdempotentRetry(refreshToken1, clientId1, idempotencyKey1)
        yield assertTrue(retry.isEmpty)
      },
    ) ++ fenceTests(env)

  /** Issuing, rotating, renewing and revoking a refresh token write rows that travel with the user: each is behind the departure of the user,
    * under the lock the start of a move takes (versolauth/versola#1051). */
  private def fenceTests(env: RefreshTokenRepositorySpec.Env): List[Spec[Any, Any]] =
    val repo = env.repository
    val issued = Clock.instant.flatMap(now => repo.createRefreshToken(refreshToken1, None, tokenRecord1(now, refreshTtl), None))
    val bound = Clock.instant.flatMap(now =>
      repo.createRefreshToken(refreshToken1, None, tokenRecord1(now, refreshTtl).copy(cnf = Some(Cnf.certificate("certificate-1"))), None),
    )
    val rotated =
      issued *> Clock.instant.flatMap(now => repo.createRefreshToken(refreshToken2, Some(refreshToken1), tokenRecord1(now, refreshTtl), None))
    def tokens = repo.findToken(refreshToken1).zip(repo.findToken(refreshToken2)).zip(recorded(env))
    def cases(label: String)(write: IO[Any, Any], arrange: IO[Any, Any] = ZIO.unit) =
      FencedWrites.cases(label, env.departures, userId1)(arrange, write, tokens)
    val refusedRotation =
      test("a rotation refused because the user is leaving leaves the presented token unused: still live, not read as retired, no successor") {
        for
          _ <- issued
          _ <- env.departures.leaving(userId1)
          now <- Clock.instant
          refused <- repo.createRefreshToken(refreshToken2, Some(refreshToken1), tokenRecord1(now, refreshTtl), None).either
          presented <- repo.findToken(refreshToken1)
          successor <- repo.findToken(refreshToken2)
          retiredOwner <- repo.findRetiredTokenOwner(refreshToken1, clientId1)
        yield assertTrue(refused == Left(DepartureRefusal.Leaving), presented.isDefined, successor.isEmpty, retiredOwner.isEmpty)
      }
    refusedRotation :: cases("createRefreshToken")(issued) ++
      cases("createRefreshToken that rotates a token")(
        Clock.instant.flatMap(now => repo.createRefreshToken(refreshToken2, Some(refreshToken1), tokenRecord1(now, refreshTtl), None)),
        arrange = issued,
      ) ++
      cases("renewBoundToken that narrows the scope")(
        repo.renewBoundToken(refreshToken1, userId1, Some(Set(ScopeToken("read"))), None),
        arrange = bound,
      ) ++
      cases("revokeFamily")(repo.revokeFamily(userId1, refreshToken1, clientId1, terms), arrange = rotated) ++
      cases("deleteByFamily")(repo.deleteByFamily(familyId1, userId1, terms), arrange = issued) ++
      cases("revokeRefreshTokensByUserAndClient")(repo.revokeRefreshTokensByUserAndClient(userId1, clientId1, offlineTerms), arrange = issued)

object RefreshTokenRepositorySpec:
  /** @param rowVersion
    *   the row's physical tuple version (`xmin`): it changes on any UPDATE, so equal values
    *   before and after a call prove the call wrote nothing.
    */
  case class Env(
      repository: SessionRepository,
      rowVersion: MAC => Task[Option[String]],
      revocations: RevocationRepository,
      // The user a stored revocation names, which no method of the trait returns: the storage's runner reads it.
      revocationUser: RevocationKey => Task[Option[UserId]],
      departures: DepartureFixtures,
  )
