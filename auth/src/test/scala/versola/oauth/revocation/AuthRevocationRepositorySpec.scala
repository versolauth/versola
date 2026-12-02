package versola.oauth.revocation

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.TenantId
import versola.user.model.UserId
import versola.user.move.{DepartureFixtures, FencedWrites}
import versola.util.DatabaseSpecBase
import versola.util.revocation.{Revocation, RevocationCursor, RevocationKey}
import zio.*
import zio.test.*

import java.time.Instant
import java.util.UUID

/** What every [[AuthRevocationRepository]] promises beyond the shared `RevocationRepositorySpec` (which a storage's runner binds
  * to the same table): the cause is stored with the revocation, and the feed an edge pulls serves a tenant's revocations and
  * those of no tenant, resumes after a cursor, and leaves out what has expired. The stored cause, which no method of the trait
  * reads, comes through [[AuthRevocationRepositorySpec.Fixtures]]. */
trait AuthRevocationRepositorySpec extends DatabaseSpecBase[AuthRevocationRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  def testCases(env: AuthRevocationRepositorySpec.Env): List[Spec[AuthRevocationRepositorySpec.Env & Scope, Any]] =
    val repository = env.repository
    val user = UserId(UUID.fromString("0198e5a0-0000-7000-8000-000000000001"))
    List(
      test("stores why the revocation was written") {
        for
          _ <- repository.revoke(
            Revocation(RevocationKey.Jti("token-1"), Instant.now().plusSeconds(3600), None),
            RevocationCause.CodeReplay,
            None,
            None,
          )
          cause <- env.fixtures.storedCause(RevocationKey.Jti("token-1"))
        yield assertTrue(cause == Some("code_replay"))
      } @@ TestAspect.withLiveClock,
      test("stores the user the revocation concerns, and none for a token that has no user") {
        val expiry = Instant.now().plusSeconds(3600)
        for
          _ <- repository.revoke(Revocation(RevocationKey.Jti("mine"), expiry, None), RevocationCause.Revoke, None, Some(user))
          _ <- repository.revoke(Revocation(RevocationKey.Jti("nobody's"), expiry, None), RevocationCause.Revoke, None, None)
          mine <- env.fixtures.storedUser(RevocationKey.Jti("mine"))
          nobody <- env.fixtures.storedUser(RevocationKey.Jti("nobody's"))
        yield assertTrue(mine.contains(user), nobody.isEmpty)
      } @@ TestAspect.withLiveClock,
      test("a revocation widened later keeps its user, also when the later write names none") {
        val expiry = Instant.now().plusSeconds(3600)
        for
          _ <- repository.revoke(Revocation(RevocationKey.Sid("session"), expiry, None), RevocationCause.Logout, None, Some(user))
          _ <- repository.revoke(Revocation(RevocationKey.Sid("session"), expiry.plusSeconds(60), None), RevocationCause.Logout, None, None)
          stored <- env.fixtures.storedUser(RevocationKey.Sid("session"))
        yield assertTrue(stored.contains(user))
      } @@ TestAspect.withLiveClock,
      test("the feed serves a tenant's rows and the rows of no tenant, and not another tenant's") {
        val expiry = Instant.now().plusSeconds(3600)
        for
          _ <- repository.revoke(
            Revocation(key = RevocationKey.Jti("mine"), expiresAt = expiry, issuedBefore = None),
            RevocationCause.Revoke,
            Some(TenantId("tenant-a")),
            None,
          )
          _ <- repository.revoke(
            Revocation(key = RevocationKey.Fam("theirs"), expiresAt = expiry, issuedBefore = None),
            RevocationCause.Revoke,
            Some(TenantId("tenant-b")),
            None,
          )
          _ <-
            repository.revoke(
              Revocation(key = RevocationKey.Sid("session"), expiresAt = expiry, issuedBefore = None),
              RevocationCause.Logout,
              None,
              None,
            )
          page <- repository.feedSince(RevocationCursor.Beginning, 10, Set(TenantId("tenant-a")))
          nobody <- repository.feedSince(RevocationCursor.Beginning, 10, Set.empty)
        yield assertTrue(
          page.revocations.map(_.key).toSet == Set(RevocationKey.Jti("mine"), RevocationKey.Sid("session")),
          nobody.revocations.map(_.key) == List(RevocationKey.Sid("session")),
        )
      } @@ TestAspect.withLiveClock,
      test("the feed resumes after a cursor and reports a full page") {
        val expiry = Instant.now().plusSeconds(3600)
        for
          _ <- ZIO.foreachDiscard(1 to 3)(n =>
            repository.revoke(
              Revocation(key = RevocationKey.Sid(s"s$n"), expiresAt = expiry, issuedBefore = None),
              RevocationCause.Logout,
              None,
              None,
            ),
          )
          first <- repository.feedSince(RevocationCursor.Beginning, 2, Set.empty)
          second <- repository.feedSince(first.last.get, 2, Set.empty)
          third <- repository.feedSince(second.last.get, 2, Set.empty)
        yield assertTrue(
          first.revocations.size == 2,
          first.hasMore,
          second.revocations.size == 1,
          !second.hasMore,
          (first.revocations ++ second.revocations).map(_.key).toSet == Set(1, 2, 3).map(n => RevocationKey.Sid(s"s$n")),
          third.revocations.isEmpty,
          third.last.isEmpty,
        )
      } @@ TestAspect.withLiveClock,
      test("the feed leaves out rows that have expired") {
        for
          _ <- repository.revoke(
            Revocation(key = RevocationKey.Sid("old"), expiresAt = Instant.now().minusSeconds(5), issuedBefore = None),
            RevocationCause.Logout,
            None,
            None,
          )
          page <- repository.feedSince(RevocationCursor.Beginning, 10, Set.empty)
        yield assertTrue(page.revocations.isEmpty)
      } @@ TestAspect.withLiveClock,
    ) ++ FencedWrites.cases("a revocation that names a user", env.departures, user)(
      ZIO.unit,
      repository.revoke(
        Revocation(RevocationKey.Jti("mine"), Instant.parse("2100-01-01T00:00:00Z"), None),
        RevocationCause.Revoke,
        None,
        Some(user),
      ),
      repository.feedSince(RevocationCursor.Beginning, 10, Set.empty).map(_.revocations),
    ) ++ List(
      test("a revocation that names no user is written whatever state any user is in") {
        for
          _ <- env.departures.leaving(user)
          result <- repository.revoke(
            Revocation(RevocationKey.Jti("nobody's"), Instant.parse("2100-01-01T00:00:00Z"), None),
            RevocationCause.Revoke,
            None,
            None,
          ).either
          page <- repository.feedSince(RevocationCursor.Beginning, 10, Set.empty)
        yield assertTrue(result.isRight, page.revocations.map(_.key) == List(RevocationKey.Jti("nobody's")))
      },
    )

object AuthRevocationRepositorySpec:
  case class Env(repository: AuthRevocationRepository, fixtures: Fixtures, departures: DepartureFixtures)

  /** What a case reads of what the repository wrote and no method of the trait returns: the storage's runner supplies it. */
  trait Fixtures:
    /** The cause recorded with `key`, by the name it is stored under; `None` when the key is not recorded. */
    def storedCause(key: RevocationKey): Task[Option[String]]

    /** The user recorded with `key`; `None` when the key is not recorded or names no user. */
    def storedUser(key: RevocationKey): Task[Option[UserId]]
