package versola.user.move

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.TenantId
import versola.oauth.revocation.AuthRevocationRepository
import versola.oauth.revocation.RevocationCause
import versola.oauth.session.model.PublicSessionId
import versola.user.model.UserId
import versola.user.move.UserMoveDocument.*
import versola.user.move.UserMoveRepository.{Completed, Written}
import versola.util.MAC
import versola.util.revocation.{Revocation as RevocationRecord, RevocationCursor, RevocationKey}
import versola.util.{Base64, DatabaseSpecBase}
import zio.json.ast.Json
import zio.test.*
import zio.{Chunk, Clock, Duration, Task, ZIO, durationInt}

import java.time.Instant
import java.util.UUID

/** What [[UserDepartureRepository]] is held to, whichever storage keeps it (versolauth/versola#1051): the departure of a user (leaving,
  * cancelled, moved), what is answered for a user, a refresh token or a session that is not here any more, the view and the summary of
  * them, and the tombstones a retired cell hands to its heir.
  *
  * A departure becomes `moved` by the completion of a move, which is [[UserMoveRepository]]'s, so the stand is the one of
  * [[UserMoveRepositorySpec]]: its `Env` and its [[UserMoveRepositorySpec.Fixtures]]. */
trait UserDepartureRepositorySpec extends DatabaseSpecBase[UserMoveRepositorySpec.Env]:
  self: zio.test.ZIOSpec[TransactorZIO] =>

  import UserMoveRepositorySpec.*

  private def completeNow(env: Env, userId: UserId, moveId: UUID, digest: String): Task[Completed] =
    Clock.instant.flatMap(env.moves.complete(userId, moveId, digest, _, knowsAll, UserMoves.MaxDocumentBytes))

  def testCases(env: Env): List[Spec[Env & zio.Scope, Any]] =
    List(
      departureCases(env),
      tombstoneCases(env),
    )

  private def departureCases(env: Env) =
    suite("departures")(
      test("a user is marked leaving once, for one cell; a repeat writes nothing and keeps the first") {
        for
          _ <- TestClock.setTime(now)
          first <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          again <- env.departures.begin(UserId(userOne), "kz-3", moveTwo, now.plusSeconds(5))
          found <- env.departures.find(UserId(userOne))
        yield assertTrue(
          first,
          !again,
          found.map(_.toCell).contains("kz-2"),
          found.map(_.state).contains(DepartureState.Leaving),
          found.map(_.at).contains(now),
        )
      },
      test("a departure in a state this build does not know fails every read of it and every write behind it: it is not read as not leaving") {
        val revocation = RevocationRecord(key = RevocationKey.Jti("behind-unknown"), expiresAt = now.plusSeconds(60), issuedBefore = None)
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seedDeparture(userOne, "kz-2", moveOne, "state-of-a-later-build", now)
          found <- env.departures.find(UserId(userOne)).either
          away <- env.departures.findAway(UserId(userOne)).either
          write <- env.revocations.revoke(revocation, RevocationCause.Revoke, None, Some(UserId(userOne))).either
          completed <- completeNow(env, UserId(userOne), moveOne, "digest").either
          recorded <- env.fixtures.revocations
        yield assertTrue(found.isLeft, away.isLeft, write.isLeft, completed.isLeft, recorded == 0)
      },
      test("a user whose arrival central has not told this cell to keep is leaving, for every read and every write, until it is kept") {
        def revocation(jti: String) = RevocationRecord(key = RevocationKey.Jti(jti), expiresAt = now.plusSeconds(60), issuedBefore = None)
        def write(jti: String) = env.revocations.revoke(revocation(jti), RevocationCause.Revoke, None, Some(UserId(userOne))).either
        for
          _ <- TestClock.setTime(now)
          written <- env.moves.write(documentOne, "kz-1", now)
          pending <- env.departures.findAway(UserId(userOne))
          viewed <- env.departures.snapshot(now.minusSeconds(60))
          refused <- write("while-pending")
          kept <- env.moves.keep(UserId(userOne), moveOne, now)
          served <- env.departures.findAway(UserId(userOne))
          viewedAfter <- env.departures.snapshot(now.minusSeconds(60))
          allowed <- write("once-kept")
        yield assertTrue(
          written == Written.Inserted,
          pending.contains((DepartureState.Leaving, "kz-1")),
          viewed.users.contains(UserId(userOne)),
          refused == Left(DepartureRefusal.Leaving),
          kept,
          served.isEmpty,
          !viewedAfter.users.contains(UserId(userOne)),
          allowed.isRight,
        )
      },
      test("an arrival that was abandoned keeps nobody away: its rows are gone, and the user may arrive again") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(documentOne, "kz-1", now)
          _ <- env.moves.discard(UserId(userOne), moveOne, "kz-1", now)
          away <- env.departures.findAway(UserId(userOne))
          viewed <- env.departures.snapshot(now.minusSeconds(60))
        yield assertTrue(away.isEmpty, !viewed.users.contains(UserId(userOne)))
      },
      test("a user who is not leaving has no departure") {
        for found <- env.departures.find(UserId(userOne))
        yield assertTrue(found.isEmpty)
      },
      test("a leaving departure is cancelled, and the user has none after") {
        for
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          cancelled <- env.departures.cancel(UserId(userOne), moveOne)
          again <- env.departures.cancel(UserId(userOne), moveOne)
          found <- env.departures.find(UserId(userOne))
        yield assertTrue(cancelled, !again, found.isEmpty)
      },
      test("a leaving departure of another move is not cancelled: a late cancel of an abandoned move leaves the newer one") {
        for
          _ <- env.departures.begin(UserId(userOne), "kz-3", moveTwo, now)
          cancelled <- env.departures.cancel(UserId(userOne), moveOne)
          found <- env.departures.find(UserId(userOne))
        yield assertTrue(!cancelled, found.map(_.moveId).contains(moveTwo), found.map(_.state).contains(DepartureState.Leaving))
      },
      test("a moved departure is not cancelled") {
        for
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          cancelled <- env.departures.cancel(UserId(userOne), moveOne)
          found <- env.departures.find(UserId(userOne))
        yield assertTrue(!cancelled, found.map(_.state).contains(DepartureState.Moved))
      },
      test("a moved user's token is found while it can be used, and is not found past its expiry or for another token") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.tombstone(tokenId(1), "kz-2", "app", now.plusSeconds(60))
          found <- env.departures.findToken(mac(1), appClient)
          other <- env.departures.findToken(mac(2), appClient)
          _ <- TestClock.setTime(now.plusSeconds(61))
          late <- env.departures.findToken(mac(1), appClient)
        yield assertTrue(found.contains("kz-2"), other.isEmpty, late.isEmpty)
      },
      test("a tombstone is found only for the client the token was issued to") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.tombstone(tokenId(1), "kz-2", "app", now.plusSeconds(60))
          own <- env.departures.findToken(mac(1), appClient)
          other <- env.departures.findToken(mac(1), otherClient)
        yield assertTrue(own.contains("kz-2"), other.isEmpty)
      },
      test("the cleanup removes the tombstones of tokens and of sessions that have expired and only those") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.tombstone(tokenId(1), "kz-2", "app", now.minusSeconds(1))
          _ <- env.fixtures.tombstone(tokenId(2), "kz-2", "app", now)
          _ <- env.fixtures.tombstone(tokenId(3), "kz-2", "app", now.plusSeconds(1))
          _ <- env.fixtures.sessionTombstone(tokenId(11), "sid-11", "kz-2", now.minusSeconds(1))
          _ <- env.fixtures.sessionTombstone(tokenId(12), "sid-12", "kz-2", now)
          _ <- env.fixtures.sessionTombstone(tokenId(13), "sid-13", "kz-2", now.plusSeconds(1))
          removed <- env.departures.removeExpiredTombstones(movedBefore = Instant.EPOCH)
          left <- env.fixtures.tombstones
          sessionsLeft <- env.fixtures.sessionTombstones
        yield assertTrue(removed == 4, left.map(_._1) == List(tokenId(3)), sessionsLeft.map(_._1) == List(tokenId(13)))
      },
      test(
        "the cleanup removes a moved departure older than the cut-off once its event is recorded, and keeps one that owes it, a young one and a leaving one",
      ) {
        val user = UserId(userOne)
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(user, "kz-2", moveOne, now)
          leaving <- env.departures.find(user)
          whileLeaving <- env.departures.removeExpiredTombstones(movedBefore = now.plusSeconds(100000))
          stillLeaving <- env.departures.find(user)
          _ <- completeNow(env, user, moveOne, digestOf(liveOne))
          // the event of the completion is owed: the row is kept for it
          whileOwed <- env.departures.removeExpiredTombstones(movedBefore = now.plusSeconds(100000))
          stillOwed <- env.departures.find(user)
          _ <- env.moves.movedOutRecorded(user, moveOne)
          // recorded, but not older than the cut-off
          young <- env.departures.removeExpiredTombstones(movedBefore = now)
          stillYoung <- env.departures.find(user)
          old <- env.departures.removeExpiredTombstones(movedBefore = now.plusSeconds(1))
          gone <- env.departures.find(user)
        yield assertTrue(
          leaving.exists(_.state == DepartureState.Leaving),
          whileLeaving == 0,
          stillLeaving.isDefined,
          whileOwed == 0,
          stillOwed.exists(_.state == DepartureState.Moved),
          young == 0,
          stillYoung.isDefined,
          old == 1,
          gone.isEmpty,
        )
      },
      test("the cleanup removes more expired tombstones than one statement deletes, in bounded rounds, and no live one") {
        def id(n: Int) = Chunk.fromArray(java.nio.ByteBuffer.allocate(32).putInt(n).array())
        val expired = 5100
        for
          _ <- TestClock.setTime(now)
          _ <- ZIO.foreachDiscard(0 until expired)(n => env.fixtures.tombstone(id(n), "kz-2", "app", now.minusSeconds(1)))
          _ <- ZIO.foreachDiscard(0 until 3)(n => env.fixtures.tombstone(id(expired + n), "kz-2", "app", now.plusSeconds(60)))
          removed <- env.departures.removeExpiredTombstones(movedBefore = Instant.EPOCH)
          left <- env.fixtures.tombstones
          again <- env.departures.removeExpiredTombstones(movedBefore = Instant.EPOCH)
        yield assertTrue(removed == expired, left.size == 3, again == 0)
      },
      test("a moved user's session is found while it can be used, and is not found past its expiry or for another session") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.sessionTombstone(tokenId(11), "sid-11", "kz-2", now.plusSeconds(60))
          found <- env.departures.findSession(mac(11))
          other <- env.departures.findSession(mac(12))
          // a token's id is not a session's: the two tombstones are of two tables
          asToken <- env.departures.findToken(mac(11), appClient)
          _ <- TestClock.setTime(now.plusSeconds(61))
          late <- env.departures.findSession(mac(11))
        yield assertTrue(found.contains("kz-2"), other.isEmpty, asToken.isEmpty, late.isEmpty)
      },
      test("the summary counts leaving and moved users and the live tombstones, with the latest expiry") {
        for
          _ <- TestClock.setTime(now)
          empty <- env.departures.summary(now.minusSeconds(3600))
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- env.departures.begin(UserId(userTwo), "kz-2", moveOne, now)
          _ <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          _ <- env.fixtures.tombstone(tokenId(9), "kz-2", "app", now.minusSeconds(5))
          summary <- env.departures.summary(now.minusSeconds(3600))
        yield assertTrue(
          empty == DepartureSummary(leaving = 0, moved = 0, tokens = 0, sessions = 0, recentUsers = 0, tokensUntil = None),
          summary == DepartureSummary(leaving = 1, moved = 1, tokens = 2, sessions = 2, recentUsers = 1, tokensUntil = Some(tokenExpiry)),
        )
      },
      test(
        "the snapshot holds the users with a departure and says whether tombstones of tokens and sessions exist, and nothing when there are none",
      ) {
        for
          _ <- TestClock.setTime(now)
          empty <- env.departures.snapshot(now.minusSeconds(3600))
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          leaving <- env.departures.snapshot(now.minusSeconds(3600))
          _ <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          moved <- env.departures.snapshot(now.minusSeconds(3600))
        yield assertTrue(
          empty == DepartureSnapshot(users = Set.empty, tokens = false, sessions = false),
          leaving == DepartureSnapshot(users = Set(UserId(userOne)), tokens = false, sessions = false),
          moved == DepartureSnapshot(users = Set(UserId(userOne)), tokens = true, sessions = true),
        )
      },
      test(
        "the snapshot leaves out a user who moved before the window, holds one who moved within it and one who is leaving whatever the age, and the row of the old one is still answered",
      ) {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.movedUser(userOne, "kz-2", now.minusSeconds(7200))
          _ <- env.fixtures.movedUser(userTwo, "kz-3", now.minusSeconds(60))
          leaver = UUID.fromString("0198e5a0-0000-7000-8000-000000000009")
          _ <- env.departures.begin(UserId(leaver), "kz-2", moveTwo, now.minusSeconds(86400))
          snapshot <- env.departures.snapshot(now.minusSeconds(3600))
          old <- env.departures.findAway(UserId(userOne))
          summary <- env.departures.summary(now.minusSeconds(3600))
        yield assertTrue(
          snapshot.users == Set(UserId(userTwo), UserId(leaver)),
          old.contains((DepartureState.Moved, "kz-2")),
          summary.moved == 2L,
          summary.recentUsers == 1L,
          summary.leaving == 1L,
        )
      },
    )

  private val window = Duration.fromSeconds(3600)
  private val heirUserOne = UUID.fromString("0198e5a0-0000-7000-8000-000000000011")
  private val heirUserTwo = UUID.fromString("0198e5a0-0000-7000-8000-000000000012")
  private val heirUserOld = UUID.fromString("0198e5a0-0000-7000-8000-000000000013")

  /** What a cell that is retired hands over, and what its heir stores (versolauth/versola#557): the tombstones of tokens, sessions and moved users,
    * walked in a stable order after a cursor, and taken in idempotently without ever standing in for a row that is here. */
  private def tombstoneCases(env: Env) =
    def walk(from: Option[TombstoneCursor], limit: Int, at: Instant): Task[List[TombstoneRows]] =
      env.departures.tombstonesAfter(from, limit, at, at.minus(window), window).flatMap: batch =>
        batch.next match
          case Some(next) => walk(Some(next), limit, at).map(batch :: _)
          case None => ZIO.succeed(List(batch))

    def seedTombstones: Task[Unit] =
      for
        _ <- ZIO.foreachDiscard(List(3, 1, 2))(n => env.fixtures.tombstone(tokenId(n), "kz-3", "app", now.plusSeconds(100 + n)))
        _ <- env.fixtures.tombstone(tokenId(9), "kz-3", "app", now.minusSeconds(1))
        _ <- ZIO.foreachDiscard(List(12, 11))(n => env.fixtures.sessionTombstone(tokenId(n), s"v1.kz-1.sid-$n", "kz-3", now.plusSeconds(200 + n)))
        _ <- env.fixtures.sessionTombstone(tokenId(19), "v1.kz-1.sid-19", "kz-3", now)
        _ <- env.fixtures.movedUser(heirUserTwo, "kz-3", now.minusSeconds(600))
        _ <- env.fixtures.movedUser(heirUserOne, "kz-4", now.minusSeconds(300))
        // moved longer ago than an access token lives: nothing asks for this user by a token any more
        _ <- env.fixtures.movedUser(heirUserOld, "kz-3", now.minusSeconds(7200))
      yield ()

    suite("tombstones handed to an heir")(
      test("a session that moved is found by its public id while it can be used, and by no other") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.sessionTombstone(tokenId(11), "v1.kz-1.sid-11", "kz-2", now.plusSeconds(60))
          found <- env.departures.findSessionByPublicId(PublicSessionId("v1.kz-1.sid-11"))
          other <- env.departures.findSessionByPublicId(PublicSessionId("v1.kz-1.sid-12"))
          _ <- TestClock.setTime(now.plusSeconds(61))
          late <- env.departures.findSessionByPublicId(PublicSessionId("v1.kz-1.sid-11"))
        yield assertTrue(found.contains("kz-2"), other.isEmpty, late.isEmpty)
      },
      test("the walk gives every unexpired tombstone once, tokens then sessions then users, each by its key, in batches of the size asked for") {
        for
          _ <- seedTombstones
          batches <- walk(None, 2, now)
          whole <- walk(None, 100, now)
        yield assertTrue(
          // 3 tokens, 2 sessions, 2 users in the window: seven rows in batches of two
          batches.map(_.size) == List(2, 2, 2, 1),
          batches.last.next.isEmpty,
          batches.init.forall(_.next.isDefined),
          batches.flatMap(_.tokens).map(_.id) == List(tokenId(1), tokenId(2), tokenId(3)),
          batches.flatMap(_.sessions).map(_.publicId) == List("v1.kz-1.sid-11", "v1.kz-1.sid-12"),
          batches.flatMap(_.users).map(_.userId) == List(heirUserOne, heirUserTwo),
          // the same rows whatever the size of the batch
          whole.size == 1,
          whole.head.tokens == batches.flatMap(_.tokens),
          whole.head.sessions == batches.flatMap(_.sessions),
          whole.head.users == batches.flatMap(_.users),
          // a user's tombstone lasts as long as an access token issued before the move could, counted from the move
          whole.head.users.map(row => row.userId -> row.expiresAt).toMap == Map(
            heirUserOne -> now.minusSeconds(300).plus(window),
            heirUserTwo -> now.minusSeconds(600).plus(window),
          ),
          whole.head.tokens.forall(row => row.clientId == "app" && row.toCell == "kz-3"),
        )
      },
      test(
        "a user in both tables is given once, by the cell's own departure, and the users of the two tables come in order of id in every size of page",
      ) {
        val inBoth = UUID.fromString("0198e5a0-0000-7000-8000-0000000000a1")
        val handedOnly = UUID.fromString("0198e5a0-0000-7000-8000-0000000000a2")
        val ownOnly = UUID.fromString("0198e5a0-0000-7000-8000-0000000000a3")
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.movedUser(inBoth, "kz-4", now.minusSeconds(300))
          _ <- env.fixtures.departedUsersInsert(inBoth, "kz-9", now.plusSeconds(500))
          _ <- env.fixtures.departedUsersInsert(handedOnly, "kz-5", now.plusSeconds(500))
          _ <- env.fixtures.movedUser(ownOnly, "kz-6", now.minusSeconds(100))
          // moved before the window, and a handed-over row that has expired: neither is given
          _ <- env.fixtures.movedUser(heirUserOld, "kz-3", now.minusSeconds(7200))
          _ <- env.fixtures.departedUsersInsert(UUID.fromString("0198e5a0-0000-7000-8000-0000000000a4"), "kz-5", now.minusSeconds(1))
          bySingles <- walk(None, 1, now)
          whole <- walk(None, 100, now)
        yield assertTrue(
          whole.size == 1,
          whole.head.users == List(
            Tombstone.User(inBoth, "kz-4", now.minusSeconds(300).plus(window)),
            Tombstone.User(handedOnly, "kz-5", now.plusSeconds(500)),
            Tombstone.User(ownOnly, "kz-6", now.minusSeconds(100).plus(window)),
          ),
          bySingles.flatMap(_.users) == whole.head.users,
        )
      },
      test("a walk that stops and starts again from the cursor it was given loses and repeats nothing") {
        for
          _ <- seedTombstones
          first <- env.departures.tombstonesAfter(None, 3, now, now.minus(window), window)
          second <- env.departures.tombstonesAfter(first.next, 3, now, now.minus(window), window)
          again <- env.departures.tombstonesAfter(first.next, 3, now, now.minus(window), window)
          third <- env.departures.tombstonesAfter(second.next, 3, now, now.minus(window), window)
        yield assertTrue(
          first.next.exists(_.kind == TombstoneKind.Token),
          second == again,
          first.size == 3,
          second.size == 3,
          third.size == 1,
          third.next.isEmpty,
        )
      },
      test("a cell with no tombstones has an empty, last batch") {
        for batch <- env.departures.tombstonesAfter(None, 10, now, now.minus(window), window)
        yield assertTrue(batch.size == 0, batch.next.isEmpty)
      },
      test("the cursor of a kind is read from the start of the next: after the last token the walk goes on with the sessions") {
        for
          _ <- seedTombstones
          batch <- env.departures.tombstonesAfter(
            Some(TombstoneCursor(TombstoneKind.Token, Base64.urlEncode(tokenId(3).toArray))),
            10,
            now,
            now.minus(window),
            window,
          )
          fromUsers <-
            env.departures.tombstonesAfter(Some(TombstoneCursor(TombstoneKind.User, heirUserOne.toString)), 10, now, now.minus(window), window)
        yield assertTrue(
          batch.tokens.isEmpty,
          batch.sessions.size == 2,
          batch.users.size == 2,
          fromUsers.users.map(_.userId) == List(heirUserTwo),
          fromUsers.sessions.isEmpty,
        )
      },
      test("what is imported answers as the cell it came from did, and importing a batch again changes nothing") {
        val rows = TombstoneRows(
          tokens = List(Tombstone.Token(tokenId(1), "kz-3", "app", now.plusSeconds(100), now)),
          sessions = List(Tombstone.Session(tokenId(11), "v1.kz-1.sid-11", "kz-3", now.plusSeconds(100), now)),
          users = List(Tombstone.User(heirUserOne, "kz-3", now.plusSeconds(100))),
          next = None,
        )
        for
          _ <- TestClock.setTime(now)
          _ <- env.departures.importTombstones(rows, now)
          once <- env.fixtures.tombstoneClients.zip(env.fixtures.sessionTombstoneNames.zip(env.fixtures.departedUsers))
          _ <- env.departures.importTombstones(rows, now)
          twice <- env.fixtures.tombstoneClients.zip(env.fixtures.sessionTombstoneNames.zip(env.fixtures.departedUsers))
          token <- env.departures.findToken(mac(1), appClient)
          otherClient <- env.departures.findToken(mac(1), otherClient)
          session <- env.departures.findSession(mac(11))
          bySid <- env.departures.findSessionByPublicId(PublicSessionId("v1.kz-1.sid-11"))
          away <- env.departures.findAway(UserId(heirUserOne))
        yield assertTrue(
          once == twice,
          once._1.size == 1,
          once._2._1.size == 1,
          once._2._2.size == 1,
          token.contains("kz-3"),
          otherClient.isEmpty,
          session.contains("kz-3"),
          bySid.contains("kz-3"),
          away.contains((DepartureState.Moved, "kz-3")),
        )
      },
      test("a batch that names a key more than once stores what a row each would: the latest move's, and the last word about a user") {
        val earlier = now.minusSeconds(100)
        val rows = TombstoneRows(
          tokens = List(
            Tombstone.Token(tokenId(1), "kz-3", "app", now.plusSeconds(100), earlier),
            Tombstone.Token(tokenId(1), "kz-4", "app", now.plusSeconds(200), now),
            Tombstone.Token(tokenId(1), "kz-5", "app", now.plusSeconds(300), earlier),
            Tombstone.Token(tokenId(2), "kz-3", "app", now.plusSeconds(100), now),
          ),
          sessions = List(
            Tombstone.Session(tokenId(11), "v1.kz-1.sid-11", "kz-4", now.plusSeconds(200), now),
            Tombstone.Session(tokenId(11), "v1.kz-1.sid-11", "kz-3", now.plusSeconds(100), earlier),
          ),
          users = List(
            Tombstone.User(heirUserOne, "kz-3", now.plusSeconds(100)),
            Tombstone.User(heirUserOne, "kz-4", now.plusSeconds(200)),
          ),
          next = None,
        )
        for
          _ <- TestClock.setTime(now)
          _ <- env.departures.importTombstones(rows, now)
          tokens <- env.fixtures.tombstones
          sessions <- env.fixtures.sessionTombstones
          users <- env.fixtures.departedUsers
        yield assertTrue(
          tokens.toSet == Set((tokenId(1), "kz-4", now.plusSeconds(200)), (tokenId(2), "kz-3", now.plusSeconds(100))),
          sessions == List((tokenId(11), "kz-4", now.plusSeconds(200))),
          users == List((heirUserOne, "kz-4", now.plusSeconds(200))),
        )
      },
      test("an imported tombstone replaces the one that is stored under the same key") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.tombstone(tokenId(1), "kz-3", "app", now.plusSeconds(100))
          _ <- env.departures.importTombstones(
            TombstoneRows(List(Tombstone.Token(tokenId(1), "kz-4", "app", now.plusSeconds(500), now)), Nil, Nil, None),
            now,
          )
          stored <- env.fixtures.tombstones
        yield assertTrue(stored == List((tokenId(1), "kz-4", now.plusSeconds(500))))
      },
      test("an imported tombstone replaces a stored one only when the move it tells of is later, and a batch delivered again changes nothing") {
        val earlier = now.minusSeconds(100)
        val later = now.minusSeconds(10)
        def token(to: String, movedAt: Instant) =
          TombstoneRows(List(Tombstone.Token(tokenId(1), to, "app", now.plusSeconds(100), movedAt)), Nil, Nil, None)
        def session(to: String, movedAt: Instant) =
          TombstoneRows(Nil, List(Tombstone.Session(tokenId(11), "v1.kz-1.sid-11", to, now.plusSeconds(100), movedAt)), Nil, None)
        def whereTo = env.departures.findToken(mac(1), appClient).zip(env.departures.findSession(mac(11)))
        for
          _ <- TestClock.setTime(now)
          // this cell's own word: the token and the session went on from here to kz-5 at `later`
          _ <- env.fixtures.tombstoneMovedAt(tokenId(1), "kz-5", "app", now.plusSeconds(100), later)
          _ <- env.fixtures.sessionTombstoneMovedAt(tokenId(11), "v1.kz-1.sid-11", "kz-5", now.plusSeconds(100), later)
          // a retired cell hands over what it knew of them, from before: the stale word does not replace the own one
          _ <- env.departures.importTombstones(token("kz-3", earlier), now)
          _ <- env.departures.importTombstones(session("kz-3", earlier), now)
          stale <- whereTo
          staleMoments <- env.fixtures.tombstoneMoments.zip(env.fixtures.sessionTombstoneMoments)
          // one of a later move is the better knowledge
          _ <- env.departures.importTombstones(token("kz-6", now), now)
          _ <- env.departures.importTombstones(session("kz-6", now), now)
          newer <- whereTo
          // redelivery of that batch, and of the stale one, changes nothing
          _ <- env.departures.importTombstones(token("kz-6", now), now)
          _ <- env.departures.importTombstones(session("kz-6", now), now)
          _ <- env.departures.importTombstones(token("kz-3", earlier), now)
          _ <- env.departures.importTombstones(session("kz-3", earlier), now)
          again <- whereTo
          moments <- env.fixtures.tombstoneMoments.zip(env.fixtures.sessionTombstoneMoments)
        yield assertTrue(
          stale == (Some("kz-5"), Some("kz-5")),
          staleMoments == (Map(tokenId(1) -> later), Map(tokenId(11) -> later)),
          newer == (Some("kz-6"), Some("kz-6")),
          again == newer,
          moments == (Map(tokenId(1) -> now), Map(tokenId(11) -> now)),
        )
      },
      test("a token tombstone written at the completion of a move says when it left, and one that is carried on is walked with that time") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- TestClock.adjust(5.seconds)
          _ <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          at <- Clock.instant
          moments <- env.fixtures.tombstoneMoments.zip(env.fixtures.sessionTombstoneMoments)
          batch <- env.departures.tombstonesAfter(None, 100, at, at.minus(window), window)
        yield assertTrue(
          at == now.plusSeconds(5),
          moments._1.nonEmpty,
          moments._2.nonEmpty,
          moments._1.values.forall(_ == at),
          moments._2.values.forall(_ == at),
          batch.tokens.forall(_.movedAt == at),
          batch.sessions.forall(_.movedAt == at),
        )
      },
      test("an import that comes after the arrival of the user stores nothing for them, and the arrival after an import removes the row") {
        val rows = TombstoneRows(Nil, Nil, List(Tombstone.User(userOne, "kz-3", now.plusSeconds(3600))), None)
        for
          _ <- TestClock.setTime(now)
          written <- env.moves.write(liveOne, "kz-2", now)
          _ <- env.departures.importTombstones(rows, now)
          afterArrival <- env.fixtures.departedUsers
          _ <- env.moves.keep(UserId(userOne), moveOne, now)
          away <- env.departures.findAway(UserId(userOne))
        yield assertTrue(written == Written.Inserted, afterArrival.isEmpty, away.isEmpty)
      },
      test(
        "the walk hands on the users a cell took over as well as the ones it moved out itself, its own departure winning, each with its own expiry",
      ) {
        val imported = now.plusSeconds(900)
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.movedUser(heirUserOne, "kz-4", now.minusSeconds(300))
          _ <- env.departures.importTombstones(
            TombstoneRows(
              Nil,
              Nil,
              List(Tombstone.User(heirUserTwo, "kz-3", imported), Tombstone.User(userTwo, "kz-9", imported)),
              None,
            ),
            now,
          )
          // a duplicate: the user is both in `user_departures` and in `departed_users` (it moved out of here after a tombstone was stored)
          _ <- env.fixtures.departedUsersInsert(heirUserOne, "kz-8", imported)
          _ <- env.fixtures.departedUsersInsert(heirUserOld, "kz-7", now.minusSeconds(1))
          whole <- walk(None, 100, now)
          small <- walk(None, 1, now)
        yield assertTrue(
          whole.flatMap(_.users).map(row => row.userId -> (row.toCell, row.expiresAt)).toMap == Map(
            heirUserOne -> ("kz-4", now.minusSeconds(300).plus(window)),
            heirUserTwo -> ("kz-3", imported),
            userTwo -> ("kz-9", imported),
          ),
          whole.flatMap(_.users).size == 3,
          // stable and complete however small the batch
          small.flatMap(_.users) == whole.flatMap(_.users),
          small.flatMap(_.users).map(_.userId) == List(userTwo, heirUserOne, heirUserTwo),
        )
      },
      test("an imported tombstone is never stored for what this cell holds a live row of: a token, a session, a user, a departure of its own") {
        val rows = TombstoneRows(
          tokens = List(
            Tombstone.Token(documentOne.refreshTokens.head.id, "kz-3", "app", tokenExpiry, now),
            Tombstone.Token(tokenId(77), "kz-3", "app", tokenExpiry, now),
          ),
          sessions = List(
            Tombstone.Session(sessionOne.id, sessionOne.publicId, "kz-3", tokenExpiry, now),
            Tombstone.Session(tokenId(78), "v1.kz-1.sid-78", "kz-3", tokenExpiry, now),
          ),
          users = List(
            Tombstone.User(userOne, "kz-3", tokenExpiry),
            Tombstone.User(userTwo, "kz-3", tokenExpiry),
            Tombstone.User(heirUserOne, "kz-3", tokenExpiry),
          ),
          next = None,
        )
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          // a user who lived here and moved on has a departure of their own, which is the better knowledge
          _ <- env.fixtures.movedUser(userTwo, "kz-5", now)
          _ <- env.departures.importTombstones(rows, now)
          tokens <- env.fixtures.tombstones
          sessions <- env.fixtures.sessionTombstones
          users <- env.fixtures.departedUsers
          away <- env.departures.findAway(UserId(userOne))
          awayTwo <- env.departures.findAway(UserId(userTwo))
        yield assertTrue(
          tokens.map(_._1) == List(tokenId(77)),
          sessions.map(_._1) == List(tokenId(78)),
          users.map(_._1) == List(heirUserOne),
          // the live user is served here, and the one who moved on is where their own departure says
          away.isEmpty,
          awayTwo.contains((DepartureState.Moved, "kz-5")),
        )
      },
      test("an imported tombstone that has expired is not stored, and one that expires is removed by the cleanup") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.departures.importTombstones(
            TombstoneRows(
              tokens =
                List(Tombstone.Token(tokenId(1), "kz-3", "app", now, now), Tombstone.Token(tokenId(2), "kz-3", "app", now.plusSeconds(10), now)),
              sessions = List(Tombstone.Session(tokenId(11), "v1.kz-1.sid-11", "kz-3", now.minusSeconds(1), now)),
              users = List(Tombstone.User(heirUserOne, "kz-3", now.plusSeconds(10)), Tombstone.User(heirUserTwo, "kz-3", now.minusSeconds(1))),
              next = None,
            ),
            now,
          )
          stored <- env.fixtures.tombstones
          sessions <- env.fixtures.sessionTombstones
          users <- env.fixtures.departedUsers
          _ <- TestClock.setTime(now.plusSeconds(11))
          removed <- env.departures.removeExpiredTombstones(movedBefore = Instant.EPOCH)
          left <- env.fixtures.departedUsers
        yield assertTrue(stored.map(_._1) == List(tokenId(2)), sessions.isEmpty, users.map(_._1) == List(heirUserOne), removed == 2, left.isEmpty)
      },
      test("a tombstone of a user is not answered past its expiry") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.departures.importTombstones(TombstoneRows(Nil, Nil, List(Tombstone.User(heirUserOne, "kz-3", now.plusSeconds(10))), None), now)
          during <- env.departures.findAway(UserId(heirUserOne))
          _ <- TestClock.setTime(now.plusSeconds(11))
          after <- env.departures.findAway(UserId(heirUserOne))
        yield assertTrue(during.contains((DepartureState.Moved, "kz-3")), after.isEmpty)
      },
      test("the user whose tombstone was imported arrives here: their tombstone is forgotten and they are served once the arrival is kept") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.departures.importTombstones(TombstoneRows(Nil, Nil, List(Tombstone.User(userOne, "kz-3", now.plusSeconds(3600))), None), now)
          before <- env.departures.findAway(UserId(userOne))
          written <- env.moves.write(liveOne, "kz-2", now)
          arrived <- env.departures.findAway(UserId(userOne))
          left <- env.fixtures.departedUsers
          _ <- env.moves.keep(UserId(userOne), moveOne, now)
          after <- env.departures.findAway(UserId(userOne))
        yield assertTrue(
          before.contains((DepartureState.Moved, "kz-3")),
          written == Written.Inserted,
          // not the tombstone any more: the arrival, until it is kept
          arrived.contains((DepartureState.Leaving, "kz-2")),
          left.isEmpty,
          after.isEmpty,
        )
      },
      test("the departures of a user are answered before anything imported: a leaving user is leaving, a moved one is moved") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- env.fixtures.movedUser(userTwo, "kz-4", now)
          leaving <- env.departures.findAway(UserId(userOne))
          moved <- env.departures.findAway(UserId(userTwo))
          nobody <- env.departures.findAway(UserId(heirUserTwo))
        yield assertTrue(leaving.contains((DepartureState.Leaving, "kz-2")), moved.contains((DepartureState.Moved, "kz-4")), nobody.isEmpty)
      },
      test("the summary counts the sessions that moved and the users moved recently, and the latest expiry is of both kinds") {
        for
          _ <- TestClock.setTime(now)
          _ <- seedTombstones
          summary <- env.departures.summary(now.minus(window))
        yield assertTrue(
          summary.tokens == 3,
          summary.sessions == 2,
          summary.recentUsers == 2,
          summary.moved == 3,
          summary.tokensUntil.contains(now.plusSeconds(212)),
        )
      },
    )
