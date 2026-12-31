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

import java.nio.ByteBuffer
import java.time.Instant
import java.util.UUID

/** What the rows that travel with a user are held to, whichever storage keeps them (versolauth/versola#1051): the document read from one
  * cell and written to another, and the completion that leaves nothing of the user behind but what answers `moved`. The departures and the
  * tombstones themselves are [[UserDepartureRepositorySpec]]'s.
  *
  * The rows a repository cannot write (a user with every column filled, an expired token, a session, a tombstone) are stored
  * through [[UserMoveRepositorySpec.Fixtures]]. */
trait UserMoveRepositorySpec extends DatabaseSpecBase[UserMoveRepositorySpec.Env]:
  self: zio.test.ZIOSpec[TransactorZIO] =>

  import UserMoveRepositorySpec.*

  private def sorted(document: UserMoveDocument): UserMoveDocument =
    def key(bytes: Chunk[Byte]) = Base64.urlEncode(bytes.toArray)
    document.copy(
      passwords = document.passwords.sortBy(_.id),
      passkeys = document.passkeys.sortBy(p => key(p.id)),
      roles = document.roles.sortBy(r => (r.tenantId, r.roleId)),
      consents = document.consents.sortBy(_.clientId),
      refreshTokens = document.refreshTokens.sortBy(t => key(t.id)),
      sessions = document.sessions.sortBy(session => key(session.id)),
      userAgents = document.userAgents.sortBy(_.id.toString),
      revocations = document.revocations.sortBy(_.key),
    )

  /** The rows judged live at the instant of the test clock, as the export and the completion of a move that has just begun do. */
  private def readNow(env: Env, userId: UserId, moveId: UUID): Task[Option[UserMoveDocument]] =
    Clock.instant.flatMap(env.moves.read(userId, moveId, _).map(_.map(_.document)))

  private def completeNow(env: Env, userId: UserId, moveId: UUID, digest: String): Task[Completed] =
    Clock.instant.flatMap(env.moves.complete(userId, moveId, digest, _, knowsAll, UserMoves.MaxDocumentBytes))

  def testCases(env: Env): List[Spec[Env & zio.Scope, Any]] =
    List(
      readCases(env),
      writeCases(env),
      arrivalCases(env),
      completeCases(env),
      liveAtCases(env),
      backCases(env),
      sessionCases(env),
    )

  private def readCases(env: Env) =
    suite("read")(
      test("a user this cell does not hold has no document") {
        for document <- readNow(env, UserId(userOne), moveOne)
        yield assertTrue(document.isEmpty)
      },
      test(
        "the document holds every row of the user: two passwords, two passkeys, roles of two tenants, a consent, and the tokens that have not expired",
      ) {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.fixtures.seed(documentTwo)
          document <- readNow(env, UserId(userOne), moveOne)
        yield assertTrue(
          document.map(sorted) == Some(sorted(liveOne)),
          document.exists(_.passwords.size == 2),
          document.exists(_.passkeys.size == 2),
          document.exists(_.roles.map(_.tenantId).toSet.size == 2),
          document.exists(_.refreshTokens.size == 2),
          // the revocations of the user that still refuse something, and not the one that has expired
          document.exists(_.revocations.map(_.key).sorted == List(revocationJti.key, revocationSub.key)),
        )
      },
      test("the revocations of the user that have not expired are carried, those that have are not, and another user's are not") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.fixtures.seed(documentTwo)
          before <- readNow(env, UserId(userOne), moveOne)
          _ <- TestClock.setTime(revocationSub.expiresAt)
          atExpiry <- readNow(env, UserId(userOne), moveOne)
          two <- readNow(env, UserId(userTwo), moveOne)
        yield assertTrue(
          before.exists(_.revocations.map(_.key).toSet == Set(revocationJti.key, revocationSub.key)),
          // the instant a revocation expires it refuses nothing any more
          atExpiry.exists(_.revocations.map(_.key) == List(revocationJti.key)),
          two.exists(_.revocations == documentTwo.revocations),
        )
      },
      test("a token rotated away is carried, as a replay of it must still find its family") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          document <- readNow(env, UserId(userOne), moveOne)
        yield assertTrue(
          document.exists(_.refreshTokens.exists(t => t.rotatedAt.isDefined && t.idempotencyKey.isDefined)),
          // and the record of how it was retired, which tells a repeat of a bound one from a replay
          document.exists(_.refreshTokens.filter(_.rotatedAt.isDefined).forall(_.retiredByCarryOver)),
          document.exists(_.refreshTokens.filter(_.rotatedAt.isEmpty).forall(!_.retiredByCarryOver)),
        )
      },
      test("nothing of another user is in the document") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.fixtures.seed(documentTwo)
          document <- readNow(env, UserId(userTwo), moveOne)
        yield assertTrue(document.map(sorted) == Some(sorted(documentTwo)))
      },
    )

  private def writeCases(env: Env) =
    val live = liveOne
    suite("write")(
      test("the rows written in an empty cell are the rows that were read, row for row, and the arrival is pending") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          exported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          // the cell the user is moved to holds nothing of them: the rows go, and what is left of an older move of theirs is a row
          // of another move
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "pending", now)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          _ <- env.fixtures.seedArrival(userOne, moveTwo, "kz-3", "kept", now.minusSeconds(60))
          gone <- env.fixtures.rowsOf(userOne)
          written <- env.moves.write(exported, "kz-1", now)
          imported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          arrival <- env.fixtures.arrival(userOne)
        yield assertTrue(
          gone == 0,
          written == Written.Inserted,
          imported == exported,
          imported.passwords.map(_.id) == exported.passwords.map(_.id),
          arrival == Some((moveOne, "kz-1", "pending")),
        )
      },
      test("a user whose tokens and sessions fill several statements of the arrival is read, written and read again with the same content") {
        val template = liveOne.refreshTokens.find(_.rotatedAt.isEmpty).get
        val sessionTemplate = liveOne.sessions.head
        def id(n: Int) = Chunk.fromArray(ByteBuffer.allocate(32).putInt(n).array())
        def bigToken(n: Int) =
          template.copy(
            id = id(n),
            familyId = s"family-mid-${n / 5}",
            sessionId = id(n + 1000000),
            publicSessionId = s"kz-1.session-mid-$n",
            rotatedAt = Option.when(n % 5 != 0)(now.minusSeconds(30)),
            idempotencyKey = Option.when(n % 5 != 0)(Chunk.fromArray(ByteBuffer.allocate(16).putInt(n).array())),
            expiresAt = tokenExpiry,
          )
        def bigSession(n: Int) = sessionTemplate.copy(id = id(n + 2000000), publicId = s"kz-1.mid-session-$n")
        // 700 tokens are three statements of 300, 650 sessions two of 500: each kind crosses the size of its statement.
        val big = liveOne.copy(refreshTokens = (0 until 700).toList.map(bigToken), sessions = (0 until 650).toList.map(bigSession))
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(big)
          exported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "pending", now)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          gone <- env.fixtures.rowsOf(userOne)
          _ <- env.fixtures.seedArrival(userOne, moveTwo, "kz-3", "kept", now.minusSeconds(60))
          written <- env.moves.write(exported, "kz-1", now)
          imported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          gone == 0,
          exported.refreshTokens.size == 700,
          exported.sessions.size == 650,
          written == Written.Inserted,
          sorted(imported) == sorted(exported),
        )
      },
      test("a user with five thousand refresh tokens, in a thousand families, is written whole: every row as it was, in the one step") {
        val template = liveOne.refreshTokens.find(_.rotatedAt.isEmpty).get
        def bigToken(n: Int) =
          template.copy(
            id = Chunk.fromArray(java.nio.ByteBuffer.allocate(32).putInt(n).array()),
            familyId = s"family-big-${n / 5}",
            sessionId = Chunk.fromArray(java.nio.ByteBuffer.allocate(32).putInt(n + 1000000).array()),
            publicSessionId = s"kz-1.session-big-$n",
            rotatedAt = Option.when(n % 5 != 0)(now.minusSeconds(30)),
            idempotencyKey = Option.when(n % 5 != 0)(Chunk.fromArray(java.nio.ByteBuffer.allocate(16).putInt(n).array())),
            expiresAt = tokenExpiry,
          )
        val big = liveOne.copy(refreshTokens = (0 until 5000).toList.map(bigToken))
        for
          _ <- TestClock.setTime(now)
          written <- env.moves.write(big, "kz-1", now)
          imported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          rows <- env.fixtures.rowsOf(userOne)
          again <- env.moves.write(big, "kz-1", now)
          afterwards <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          written == Written.Inserted,
          // every row was written; what is read back for a move is bounded, in whole families
          imported.refreshTokens.size == MoveShape.MostRows,
          sorted(imported) == sorted(readOf(big, imported)),
          // the same move again replaces the rows with the same rows
          again == Written.Replaced,
          sorted(afterwards) == sorted(readOf(big, afterwards)),
          rows >= 5000,
        )
      },
      test("of a user with more refresh tokens than can travel, the newest families are read, up to the bound, and the rest is counted") {
        val most = MoveShape.MostRows
        val big = manyRows(tokens = most + 500, sessions = 100, agents = 100)
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(big, "kz-1", now)
          _ <- env.moves.keep(UserId(userOne), moveOne, now)
          read <- env.moves.read(UserId(userOne), moveOne, now).someOrFail("no document")
          shaped = MoveShape.shape(read, knowsAll, UserMoves.MaxDocumentBytes)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          result <- env.moves.complete(UserId(userOne), moveOne, digestOf(shaped.get.document), now, knowsAll, UserMoves.MaxDocumentBytes)
          rows <- env.fixtures.rowsOf(userOne)
        yield assertTrue(
          // the newest families, in the order they were always read in
          read.document.refreshTokens.map(_.id) == big.refreshTokens.drop(500).map(_.id),
          read.document.sessions.size == 100,
          read.notRead == Map(MoveShape.LeftOut.TokenOverCap -> 500),
          // what travels fits, keeps the newest tokens, and counts every row that stayed behind, read or not
          shaped.exists(travelling => UserMoveDocument.encode(travelling.document).length <= UserMoves.MaxDocumentBytes),
          shaped.exists(_.document.refreshTokens.lastOption.map(_.id) == big.refreshTokens.lastOption.map(_.id)),
          shaped.exists(travelling =>
            travelling.leftOut(MoveShape.LeftOut.TokenOverCap) == big.refreshTokens.size - travelling.document.refreshTokens.size,
          ),
          // the completion shapes the same rows the same way, and deletes every row, read or not
          shaped.exists(travelling =>
            result == Completed.Moved(
              toCell = "kz-2",
              tokens = travelling.document.refreshTokens.size,
              sessions = travelling.document.sessions.size,
              changed = false,
              leftOut = travelling.leftOut,
            ),
          ),
          rows == 0,
        )
      },
      test(
        "of a user with more sessions and devices than can travel, those of the tokens and of the sessions are read first, then the latest, up to the bound",
      ) {
        val most = MoveShape.MostRows
        val big = manyRows(tokens = 100, sessions = most + 500, agents = most + 500)
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(big, "kz-1", now)
          read <- env.moves.read(UserId(userOne), moveOne, now).someOrFail("no document")
        yield assertTrue(
          read.document.refreshTokens.size == 100,
          // the sessions of the tokens, whatever their expiry, and then the furthest from expiry, in the order they were always read in
          read.document.sessions.map(_.publicId).toSet == (big.sessions.take(100) ++ big.sessions.drop(600)).map(_.publicId).toSet,
          read.document.sessions.map(_.createdAt) == read.document.sessions.map(_.createdAt).sorted,
          // the devices of the sessions, and then the most recently used
          read.document.userAgents.map(_.id).toSet == (big.userAgents.take(100) ++ big.userAgents.drop(600)).map(_.id).toSet,
          read.notRead == Map(MoveShape.LeftOut.SessionOverCap -> 500, MoveShape.LeftOut.UserAgentOverCap -> 500),
        )
      },
      test("the same move again while pending replaces the user's rows with the document's, in one step") {
        for
          _ <- TestClock.setTime(now)
          first <- env.moves.write(live, "kz-1", now)
          changed = live.copy(
            user = live.user.copy(email = Some("alice@new.example.com"), claims = Json.Obj("name" -> Json.Str("Alice B"))),
            passwords = live.passwords.take(1),
            roles = List(Role("tenant-a", "admin")),
            consents = Nil,
            refreshTokens = live.refreshTokens.take(1),
          )
          second <- env.moves.write(changed, "kz-1", now.plusSeconds(5))
          imported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          arrival <- env.fixtures.arrival(userOne)
        yield assertTrue(
          first == Written.Inserted,
          second == Written.Replaced,
          sorted(imported) == sorted(changed),
          arrival == Some((moveOne, "kz-1", "pending")),
        )
      },
      test("the revocations that arrive name the user, are not written when expired, and are in the list this cell refuses tokens by") {
        for
          _ <- TestClock.setTime(now)
          written <- env.moves.write(documentOne, "kz-1", now)
          users <- env.fixtures.revocationUsers
          // what the cell answers `/introspect` and `/userinfo` from, and what an edge pulls
          active <- env.revocations.activeSince(RevocationCursor.Beginning, 100)
          feed <- env.revocations.feedSince(RevocationCursor.Beginning, 100, Set(TenantId("tenant-a")))
          otherTenant <- env.revocations.feedSince(RevocationCursor.Beginning, 100, Set(TenantId("tenant-z")))
        yield assertTrue(
          written == Written.Inserted,
          // the expired one is not written; the rest belong to the user, which is what lets them move on again
          users == Map(revocationJti.key -> Some(userOne), revocationSub.key -> Some(userOne)),
          active.revocations.map(_.key.encoded).toSet == Set(revocationJti.key, revocationSub.key),
          active.revocations.find(_.key.encoded == revocationSub.key).exists(_.issuedBefore == revocationSub.issuedBefore),
          active.revocations.find(_.key.encoded == revocationJti.key).exists(_.expiresAt == revocationJti.expiresAt),
          feed.revocations.map(_.key.encoded).toSet == Set(revocationJti.key, revocationSub.key),
          // the tenant limit of the feed holds for what arrived: a tenant's record goes to the edges of that tenant only
          otherTenant.revocations.map(_.key.encoded) == List(revocationSub.key),
        )
      },
      test("a revocation that expires between the export and the arrival is not written") {
        for
          _ <- TestClock.setTime(now)
          written <- env.moves.write(live, "kz-1", revocationSub.expiresAt)
          users <- env.fixtures.revocationUsers
        yield assertTrue(written == Written.Inserted, users.keySet == Set(revocationJti.key))
      },
      test("a revocation the cell holds already is widened by the arrival and never narrowed") {
        val shorter = revocationJti.copy(expiresAt = revocationJti.expiresAt.minusSeconds(300), cause = "logout")
        val longer = revocationSub.copy(expiresAt = revocationSub.expiresAt.plusSeconds(300), issuedBefore = Some(now.minusSeconds(10)))
        for
          _ <- TestClock.setTime(now)
          // an older stay of the user here left the records, a longer jti and a shorter sub
          _ <- env.fixtures.seedRevocation(revocationJti.copy(expiresAt = revocationJti.expiresAt.plusSeconds(300)), Some(userOne))
          _ <- env.fixtures.seedRevocation(
            longer.copy(expiresAt = revocationSub.expiresAt.minusSeconds(300), issuedBefore = Some(now.minusSeconds(100))),
            Some(userOne),
          )
          _ <- env.moves.write(live.copy(revocations = List(shorter, longer)), "kz-1", now)
          document <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          // widest of the two on each field
          document.revocations.find(_.key == revocationJti.key).exists(_.expiresAt == revocationJti.expiresAt.plusSeconds(300)),
          document.revocations.find(_.key == revocationSub.key).exists(r => r.expiresAt == longer.expiresAt && r.issuedBefore == longer.issuedBefore),
        )
      },
      test("the same move again replaces the revocations with the document's: a record that came later is added, none is lost") {
        val later = Revocation(key = "sid:kz-1.later", expiresAt = now.plusSeconds(300), issuedBefore = None, cause = "logout", tenantId = None)
        for
          _ <- TestClock.setTime(now)
          first <- env.moves.write(live, "kz-1", now)
          second <- env.moves.write(live.copy(revocations = later :: live.revocations), "kz-1", now.plusSeconds(5))
          document <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          users <- env.fixtures.revocationUsers
        yield assertTrue(
          first == Written.Inserted,
          second == Written.Replaced,
          sorted(document).revocations == (later :: live.revocations).sortBy(_.key),
          users.values.forall(_.contains(userOne)),
        )
      },
      test("a replace that clashes with another user's identifier writes nothing and leaves the rows that are there") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(live, "kz-1", now)
          _ <- env.fixtures.seed(documentTwo)
          before <- readNow(env, UserId(userOne), moveOne)
          second <- env.moves.write(live.copy(user = live.user.copy(email = documentTwo.user.email)), "kz-1", now)
          after <- readNow(env, UserId(userOne), moveOne)
        yield assertTrue(second == Written.Taken, before == after)
      },
      test("an arrival that is kept refuses the same move again, and leaves the rows as they were") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(live, "kz-1", now)
          kept <- env.moves.keep(UserId(userOne), moveOne, now)
          before <- readNow(env, UserId(userOne), moveOne)
          again <- env.moves.write(live.copy(roles = Nil), "kz-1", now)
          after <- readNow(env, UserId(userOne), moveOne)
        yield assertTrue(kept, again == Written.Taken, before == after)
      },
      test("a move id seen is refused even when the user is gone: a replay of an old envelope resurrects nothing") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "kept", now)
          kept <- env.moves.write(live, "kz-1", now)
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "pending", now)
          pendingNoUser <- env.moves.write(live, "kz-1", now)
          rows <- env.fixtures.rowsOf(userOne)
        yield assertTrue(kept == Written.Taken, pendingNoUser == Written.Taken, rows == 0)
      },
      test("an arrival in a state this build does not know fails the write, the discard and the keeping of what is read: it is not replaced") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "state-of-a-later-build", now)
          written <- env.moves.write(live, "kz-1", now).either
          discarded <- env.moves.discard(UserId(userOne), moveOne, "kz-1", now).either
          arrival <- env.fixtures.arrival(userOne)
          rows <- env.fixtures.rowsOf(userOne)
        yield assertTrue(written.isLeft, discarded.isLeft, arrival == Some((moveOne, "kz-1", "state-of-a-later-build")), rows == 0)
      },
      test("another move id for a user who is gone is taken, and the arrival is rewritten for it") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seedArrival(userOne, moveTwo, "kz-3", "kept", now.minusSeconds(60))
          written <- env.moves.write(live, "kz-1", now)
          arrival <- env.fixtures.arrival(userOne)
        yield assertTrue(written == Written.Inserted, arrival == Some((moveOne, "kz-1", "pending")))
      },
      test("a user who is here with no pending arrival of this move is not overwritten, whatever the arrival says") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          none <- env.moves.write(documentOne.copy(roles = Nil), "kz-1", now)
          _ <- env.fixtures.seedArrival(userOne, moveTwo, "kz-3", "pending", now)
          other <- env.moves.write(documentOne.copy(roles = Nil), "kz-1", now)
          document <- readNow(env, UserId(userOne), moveOne)
        yield assertTrue(none == Written.Taken, other == Written.Taken, document.exists(_.roles.size == 2))
      },
      test("an email, phone or login another user holds is a conflict, and nothing is written") {
        for
          _ <- env.fixtures.seed(documentTwo)
          sameEmail <- env.moves.write(documentOne.copy(user = documentOne.user.copy(email = documentTwo.user.email)), "kz-1", now)
          samePhone <- env.moves.write(documentOne.copy(user = documentOne.user.copy(phone = documentTwo.user.phone)), "kz-1", now)
          sameLogin <- env.moves.write(documentOne.copy(user = documentOne.user.copy(login = documentTwo.user.login)), "kz-1", now)
          written <- env.fixtures.rowsOf(userOne)
          arrival <- env.fixtures.arrival(userOne)
        yield assertTrue(sameEmail == Written.Taken, samePhone == Written.Taken, sameLogin == Written.Taken, written == 0, arrival.isEmpty)
      },
      test("a passkey or a token that is another user's is a conflict, and nothing is written") {
        for
          _ <- env.fixtures.seed(documentTwo)
          passkey <-
            env.moves.write(documentOne.copy(passkeys = documentOne.passkeys.map(_.copy(id = documentTwo.passkeys.head.id)).take(1)), "kz-1", now)
          token <- env.moves.write(
            documentOne.copy(refreshTokens = documentOne.refreshTokens.take(1).map(_.copy(id = documentTwo.refreshTokens.head.id))),
            "kz-1",
            now,
          )
          written <- env.fixtures.rowsOf(userOne)
        yield assertTrue(passkey == Written.Taken, token == Written.Taken, written == 0)
      },
      test("password ids another user holds are not taken: the rows get ids of this cell, in the order they had") {
        for
          _ <- env.fixtures.seed(documentTwo.copy(passwords = documentOne.passwords.map(p => p.copy(password = Chunk.fill(32)(1.toByte)))))
          written <- env.moves.write(documentOne, "kz-1", now)
          imported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          written == Written.Inserted,
          imported.passwords.map(_.id).distinct.size == 2,
          imported.passwords.map(_.id) == imported.passwords.map(_.id).sorted,
          imported.passwords.map(_.password) == documentOne.passwords.sortBy(_.id).map(_.password),
          imported.passwords.map(_.id) != documentOne.passwords.map(_.id),
        )
      },
      test("a replaced write keeps the user's own password ids: they are being replaced, so they are not another user's") {
        for
          _ <- TestClock.setTime(now)
          first <- env.moves.write(documentOne, "kz-1", now)
          again <- env.moves.write(documentOne, "kz-1", now)
          imported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          first == Written.Inserted,
          again == Written.Replaced,
          imported.passwords.map(_.id) == documentOne.passwords.map(_.id),
        )
      },
      test("a document with no passwords is written, with no password row") {
        for
          written <- env.moves.write(documentOne.copy(passwords = Nil), "kz-1", now)
          imported <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(written == Written.Inserted, imported.passwords.isEmpty, imported.roles == documentOne.roles)
      },
      test("a user who moves back to a cell they left is served again there: the departure and the tombstones of their tokens are gone") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          moved <- env.departures.find(UserId(userOne))
          tokenMoved <- env.departures.findToken(mac(1), appClient)
          written <- env.moves.write(live.copy(moveId = moveTwo), "kz-2", now)
          back <- env.departures.find(UserId(userOne))
          tokenBack <- env.departures.findToken(mac(1), appClient)
        yield assertTrue(moved.isDefined, tokenMoved.contains("kz-2"), written == Written.Inserted, back.isEmpty, tokenBack.isEmpty)
      },
    )

  private def arrivalCases(env: Env) =
    val live = liveOne
    suite("keep, discard and the cleanup of arrivals")(
      test("keep makes a pending arrival kept, repeats are accepted, and an arrival of another move or none is refused") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(live, "kz-1", now)
          wrongMove <- env.moves.keep(UserId(userOne), moveTwo, now)
          wrongUser <- env.moves.keep(UserId(userTwo), moveOne, now)
          kept <- env.moves.keep(UserId(userOne), moveOne, now.plusSeconds(1))
          again <- env.moves.keep(UserId(userOne), moveOne, now.plusSeconds(2))
          arrival <- env.fixtures.arrival(userOne)
        yield assertTrue(!wrongMove, !wrongUser, kept, again, arrival == Some((moveOne, "kz-1", "kept")))
      },
      test("discard of a pending arrival deletes every row of the user and their revocations, and leaves other users alone") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(live, "kz-1", now)
          _ <- env.fixtures.seed(documentTwo)
          before <- env.fixtures.revocationUsers
          from <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          again <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          other <- env.moves.discard(userId = UserId(UUID.randomUUID()), moveId = moveOne, from = "kz-1", at = now)
          one <- env.fixtures.rowsOf(userOne)
          two <- env.fixtures.rowsOf(userTwo)
          revocationsAfter <- env.fixtures.revocationUsers
        yield assertTrue(
          from.contains("kz-1"),
          again.isEmpty,
          other.isEmpty,
          one == 0,
          two > 0,
          before.keySet == Set(revocationJti.key, revocationSub.key, "fam:family-c"),
          // nothing is added by it either (no `user_deleted`), and the other user's revocation stays
          revocationsAfter == Map("fam:family-c" -> Some(userTwo)),
        )
      },
      test("discard leaves the arrival as discarded, which is refused when the same move arrives again, and nothing is written") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(live, "kz-1", now)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now.plusSeconds(5))
          arrival <- env.fixtures.arrival(userOne)
          again <- env.moves.write(live, "kz-1", now.plusSeconds(6))
          rows <- env.fixtures.rowsOf(userOne)
          revocations <- env.fixtures.revocationUsers
          kept <- env.moves.keep(UserId(userOne), moveOne, now.plusSeconds(7))
          afterKeep <- env.fixtures.arrival(userOne)
        yield assertTrue(
          arrival == Some((moveOne, "kz-1", "discarded")),
          again == Written.Discarded,
          rows == 0,
          revocations.isEmpty,
          // an abandoned arrival is not one central can keep: there is nothing of the user here to keep
          !kept,
          afterKeep == Some((moveOne, "kz-1", "discarded")),
        )
      },
      test("another move of the same user after a discarded one is taken, and the arrival is rewritten for it") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(live, "kz-1", now)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          written <- env.moves.write(live.copy(moveId = moveTwo), "kz-3", now.plusSeconds(1))
          arrival <- env.fixtures.arrival(userOne)
        yield assertTrue(written == Written.Inserted, arrival == Some((moveTwo, "kz-3", "pending")))
      },
      test("discard does nothing for a kept arrival, for an arrival of another move, and for a user who is here with no arrival") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(live, "kz-1", now)
          wrongMove <- env.moves.discard(userId = UserId(userOne), moveId = moveTwo, from = "kz-1", at = now)
          _ <- env.moves.keep(UserId(userOne), moveOne, now)
          kept <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          _ <- env.fixtures.seed(documentTwo)
          noArrival <- env.moves.discard(userId = UserId(userTwo), moveId = moveOne, from = "kz-1", at = now)
          one <- env.fixtures.rowsOf(userOne)
          two <- env.fixtures.rowsOf(userTwo)
          arrival <- env.fixtures.arrival(userOne)
          noRow <- env.fixtures.arrival(userTwo)
        yield assertTrue(
          wrongMove.isEmpty,
          kept.isEmpty,
          noArrival.isEmpty,
          one > 0,
          two > 0,
          arrival == Some((moveOne, "kz-1", "kept")),
          // the user is theirs: no row is made for a move that is refused as taken anyway
          noRow.isEmpty,
        )
      },
      test("discard then write of the same move is refused: the envelope of an abandoned move, still valid, leaves no copy of the user here") {
        for
          _ <- TestClock.setTime(now)
          // central abandoned the move before the write reached this cell: nothing is here to remove
          discarded <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          arrival <- env.fixtures.arrival(userOne)
          written <- env.moves.write(live, "kz-1", now.plusSeconds(1))
          rows <- env.fixtures.rowsOf(userOne)
          arrivalAfter <- env.fixtures.arrival(userOne)
        yield assertTrue(
          discarded.isEmpty,
          arrival == Some((moveOne, "kz-1", "discarded")),
          written == Written.Discarded,
          rows == 0,
          arrivalAfter == Some((moveOne, "kz-1", "discarded")),
        )
      },
      test("a later move of the same user, after one that was discarded before it arrived, is still accepted") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          written <- env.moves.write(live.copy(moveId = moveTwo), "kz-3", now.plusSeconds(1))
          arrival <- env.fixtures.arrival(userOne)
          rows <- env.fixtures.rowsOf(userOne)
        yield assertTrue(written == Written.Inserted, arrival == Some((moveTwo, "kz-3", "pending")), rows > 0)
      },
      test("a discard repeated for a move that never arrived changes nothing, and does not undo a later move that did") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          _ <- env.moves.write(live.copy(moveId = moveTwo), "kz-3", now.plusSeconds(1))
          again <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now.plusSeconds(2))
          arrival <- env.fixtures.arrival(userOne)
          rows <- env.fixtures.rowsOf(userOne)
        yield assertTrue(again.isEmpty, arrival == Some((moveTwo, "kz-3", "pending")), rows > 0)
      },
      test("the cleanup removes the row a discard of a move that never arrived left, once it is older than the cut-off") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          early <- env.moves.removeStaleArrivals(now.minusSeconds(1))
          kept <- env.fixtures.arrival(userOne)
          removed <- env.moves.removeStaleArrivals(now.plusSeconds(1))
          gone <- env.fixtures.arrival(userOne)
        yield assertTrue(early == 0, kept.isDefined, removed == 1, gone.isEmpty)
      },
      test("the cleanup removes discarded arrivals older than the cut-off whose user is gone, and keeps a young one") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "discarded", now.minusSeconds(100))
          _ <- env.fixtures.seedArrival(userTwo, moveOne, "kz-1", "discarded", now.minusSeconds(10))
          removed <- env.moves.removeStaleArrivals(now.minusSeconds(50))
          old <- env.fixtures.arrival(userOne)
          young <- env.fixtures.arrival(userTwo)
        yield assertTrue(removed == 1, old.isEmpty, young.contains((moveOne, "kz-1", "discarded")))
      },
      test("the cleanup removes a pending arrival older than the cut-off only when its user is gone, and no young one") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "pending", now.minusSeconds(100))
          _ <- env.fixtures.seedArrival(userTwo, moveOne, "kz-1", "pending", now.minusSeconds(10))
          present = UUID.fromString("0198e5a0-0000-7000-8000-000000000003")
          _ <- env.fixtures.seed(documentOne.copy(
            userId = present,
            user = documentOne.user.copy(id = present, email = None, phone = None, login = None),
            passkeys = Nil,
            refreshTokens = Nil,
          ))
          _ <- env.fixtures.seedArrival(present, moveOne, "kz-1", "pending", now.minusSeconds(100))
          removed <- env.moves.removeStaleArrivals(now.minusSeconds(50))
          gone <- env.fixtures.arrival(userOne)
          young <- env.fixtures.arrival(userTwo)
          here <- env.fixtures.arrival(present)
        yield assertTrue(removed == 1, gone.isEmpty, young.isDefined, here.isDefined)
      },
      test("the cleanup keeps an arrival whose event is still owed, however old and whatever its state, and removes it once the event is recorded") {
        val user = UserId(userOne)
        for
          _ <- TestClock.setTime(now)
          // the arrival of the move owes user.moved_in until it is recorded
          written <- env.moves.write(liveOne, "kz-1", now)
          owedIn <- env.moves.arrivalOwed(user, moveOne)
          kept <- env.moves.keep(user, moveOne, now)
          whileMovedIn <- env.moves.removeStaleArrivals(now.plusSeconds(100000))
          keptStill <- env.fixtures.arrival(user)
          _ <- env.moves.arrivalRecorded(user, moveOne)
          // the discard of a pending move owes user.arrival_discarded
          _ <- env.moves.discard(userId = UserId(userTwo), moveId = moveOne, from = "kz-1", at = now)
          afterRecorded <- env.moves.removeStaleArrivals(now.plusSeconds(100000))
          goneAfterRecorded <- env.fixtures.arrival(user)
        yield assertTrue(
          written == Written.Inserted,
          owedIn.exists(owed => owed.event == UserMoveRepository.ArrivalEvent.MovedIn && owed.at == now),
          kept,
          whileMovedIn == 0,
          keptStill.isDefined,
          afterRecorded >= 1,
          goneAfterRecorded.isEmpty,
        )
      },
      test("the cleanup keeps a discarded arrival whose event is owed, and removes it when it is recorded") {
        val user = UserId(userOne)
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(liveOne, "kz-1", now)
          _ <- env.moves.arrivalRecorded(user, moveOne)
          discarded <- env.moves.discard(userId = user, moveId = moveOne, from = "kz-1", at = now)
          owed <- env.moves.arrivalOwed(user, moveOne)
          whileOwed <- env.moves.removeStaleArrivals(now.plusSeconds(100000))
          there <- env.fixtures.arrival(user)
          _ <- env.moves.arrivalRecorded(user, moveOne)
          afterRecorded <- env.moves.removeStaleArrivals(now.plusSeconds(100000))
          gone <- env.fixtures.arrival(user)
        yield assertTrue(
          discarded.isDefined,
          owed.exists(_.event == UserMoveRepository.ArrivalEvent.Discarded),
          whileOwed == 0,
          there.isDefined,
          afterRecorded == 1,
          gone.isEmpty,
        )
      },
      test(
        "the cleanup removes a kept arrival older than the cut-off whether or not its user is here: nothing is left to guard past an envelope's life",
      ) {
        for
          _ <- TestClock.setTime(now)
          present = UUID.fromString("0198e5a0-0000-7000-8000-000000000003")
          _ <- env.fixtures.seed(documentOne.copy(
            userId = present,
            user = documentOne.user.copy(id = present, email = None, phone = None, login = None),
            passkeys = Nil,
            refreshTokens = Nil,
          ))
          _ <- env.fixtures.seedArrival(present, moveOne, "kz-1", "kept", now.minusSeconds(100))
          _ <- env.fixtures.seedArrival(userOne, moveOne, "kz-1", "kept", now.minusSeconds(100))
          _ <- env.fixtures.seedArrival(userTwo, moveOne, "kz-1", "kept", now.minusSeconds(10))
          removed <- env.moves.removeStaleArrivals(now.minusSeconds(50))
          here <- env.fixtures.arrival(present)
          gone <- env.fixtures.arrival(userOne)
          young <- env.fixtures.arrival(userTwo)
          rows <- env.fixtures.rowsOf(present)
        yield assertTrue(removed == 2, here.isEmpty, gone.isEmpty, young.isDefined, rows > 0)
      },
    )

  private def completeCases(env: Env) =
    suite("complete")(
      test("a leaving user is moved: nothing of them is left, and a tombstone is left for each refresh token that has not expired") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.fixtures.seed(documentTwo)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          result <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          one <- env.fixtures.rowsOf(userOne)
          two <- env.fixtures.rowsOf(userTwo)
          tombstones <- env.fixtures.tombstones
          tombstoned <- env.fixtures.tombstoneClients
          departure <- env.departures.find(UserId(userOne))
          live <- env.departures.findToken(mac(1), appClient)
          expired <- env.departures.findToken(mac(3), appClient)
        yield assertTrue(
          result == Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = false, leftOut = Map.empty),
          one == 0,
          two > 0,
          tombstones.map(_._1).toSet == Set(tokenId(1), tokenId(2)),
          tombstones.forall(_._2 == "kz-2"),
          tombstoned.forall(_._3 == "app"),
          departure.map(_.state).contains(DepartureState.Moved),
          live.contains("kz-2"),
          expired.isEmpty,
        )
      },
      test(
        "a user with a thousand refresh tokens and as many sessions is moved whole: a tombstone for each, in the one completion, and the digest still matches",
      ) {
        val template = liveOne.refreshTokens.find(_.rotatedAt.isEmpty).get
        val sessionTemplate = liveOne.sessions.head
        def id(n: Int) = Chunk.fromArray(java.nio.ByteBuffer.allocate(32).putInt(n).array())
        def bigToken(n: Int) =
          template.copy(
            id = id(n),
            familyId = s"family-big-${n / 5}",
            sessionId = id(n + 1000000),
            publicSessionId = s"kz-1.session-big-$n",
            rotatedAt = Option.when(n % 5 != 0)(now.minusSeconds(30)),
            idempotencyKey = Option.when(n % 5 != 0)(Chunk.fromArray(java.nio.ByteBuffer.allocate(16).putInt(n).array())),
            expiresAt = tokenExpiry,
          )
        def bigSession(n: Int) = sessionTemplate.copy(id = id(n + 2000000), publicId = s"kz-1.big-session-$n")
        val big = liveOne.copy(refreshTokens = (0 until 1000).toList.map(bigToken), sessions = (0 until 1000).toList.map(bigSession))
        val roomy = 64 * 1024 * 1024
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(big)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          result <- Clock.instant.flatMap(env.moves.complete(UserId(userOne), moveOne, digestOf(big), _, knowsAll, roomy))
          one <- env.fixtures.rowsOf(userOne)
          tombstones <- env.fixtures.tombstones
          sessionTombstones <- env.fixtures.sessionTombstones
          found <- env.departures.findToken(versola.util.MAC(id(777).toArray), appClient)
        yield assertTrue(
          result == Completed.Moved(toCell = "kz-2", tokens = 1000, sessions = 1000, changed = false, leftOut = Map.empty),
          one == 0,
          tombstones.size == 1000,
          tombstones.map(_._1).toSet == (0 until 1000).map(id).toSet,
          tombstones.forall(_._2 == "kz-2"),
          sessionTombstones.size == 1000,
          found.contains("kz-2"),
        )
      },
      test("what a deletion adds is not done: no revocation is recorded, and the ones the user has stay, so the old cell refuses what it did") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          before <- env.fixtures.revocationUsers
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          after <- env.fixtures.revocationUsers
        yield assertTrue(before == after, after.size == 3)
      },
      test("a revocation written after the export is a change the completion reports, as any row of the user") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- env.fixtures.seedRevocation(
            Revocation(key = "sid:kz-1.after", expiresAt = now.plusSeconds(60), issuedBefore = None, cause = "logout", tenantId = None),
            Some(userOne),
          )
          result <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
        yield assertTrue(result == Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = true, leftOut = Map.empty))
      },
      test("rows that can no longer be used here are left out of the digest, counted, not tombstoned, and deleted with the rest") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentUnusable)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          travelling = MoveShape.unusable(liveOf(documentUnusable), knowsAll).document
          result <- completeNow(env, UserId(userOne), moveOne, digestOf(travelling))
          rows <- env.fixtures.rowsOf(userOne)
          tombstones <- env.fixtures.tombstones
          sessionTombstones <- env.fixtures.sessionTombstones
          unknownSession <- env.departures.findSession(MAC(sessionUnknownClient.id.toArray))
          unknown <- env.departures.findToken(mac(4), deletedClient)
        yield assertTrue(
          result == Completed.Moved(
            toCell = "kz-2",
            tokens = 2,
            sessions = 2,
            changed = false,
            leftOut = Map(
              MoveShape.LeftOut.RoleUnknownTenant -> 1,
              MoveShape.LeftOut.ConsentUnknownClient -> 1,
              MoveShape.LeftOut.TokenUnknownClient -> 1,
              MoveShape.LeftOut.SessionUnknownClient -> 1,
            ),
          ),
          rows == 0,
          tombstones.map(_._1).toSet == Set(tokenId(1), tokenId(2)),
          unknown.isEmpty,
          // a session of a client this cell does not know does not travel, so nothing answers `moved` for it
          sessionTombstones.map(_._1).toSet == Set(sessionOne.id, sessionTwo.id),
          unknownSession.isEmpty,
        )
      },
      test("the digest of the rows as they would have travelled whole is a change when some were left out") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentUnusable)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          result <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOf(documentUnusable)))
        yield assertTrue(result match
          case Completed.Moved(_, _, _, changed, _) => changed
          case _ => false)
      },
      test("the oldest families of refresh tokens are left out when the document is over the cap, and only what travels is tombstoned") {
        val capped = MoveShape.shape(liveOf(documentTwoFamilies), knowsAll, cap).get
        val agentsGone = liveOf(documentTwoFamilies).userAgents.size // the devices are given up before any token
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentTwoFamilies)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          result <- Clock.instant.flatMap(env.moves.complete(UserId(userOne), moveOne, digestOf(capped.document), _, knowsAll, cap))
          rows <- env.fixtures.rowsOf(userOne)
          tombstones <- env.fixtures.tombstones
        yield assertTrue(
          capped.document.refreshTokens.map(_.familyId) == List("family-c"),
          result == Completed.Moved(
            toCell = "kz-2",
            tokens = 1,
            sessions = 2,
            changed = false,
            leftOut = Map(MoveShape.LeftOut.UserAgentOverCap -> agentsGone, MoveShape.LeftOut.TokenOverCap -> 2),
          ),
          rows == 0,
          tombstones.map(_._1) == List(tokenId(5)),
        )
      },
      test("a user who is not leaving is not moved, and keeps every row") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          before <- env.fixtures.rowsOf(userOne)
          result <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          after <- env.fixtures.rowsOf(userOne)
        yield assertTrue(result == Completed.NotLeaving, before == after)
      },
      test("rows that changed since the digest are still moved, and the completion says so") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          result <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne.copy(roles = Nil)))
          rows <- env.fixtures.rowsOf(userOne)
          departure <- env.departures.find(UserId(userOne))
        yield assertTrue(
          result == Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = true, leftOut = Map.empty),
          rows == 0,
          departure.map(_.state).contains(DepartureState.Moved),
        )
      },
      test("the completion of another move than the departure's is not done, and the user keeps every row") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          before <- env.fixtures.rowsOf(userOne)
          result <- completeNow(env, UserId(userOne), moveTwo, digestOf(liveOne))
          after <- env.fixtures.rowsOf(userOne)
          departure <- env.departures.find(UserId(userOne))
        yield assertTrue(result == Completed.NotLeaving, before == after, departure.map(_.state).contains(DepartureState.Leaving))
      },
      test("a repeat of the completion is accepted and changes nothing") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          tombstones <- env.fixtures.tombstones
          again <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          tombstonesAfter <- env.fixtures.tombstones
        yield assertTrue(again == Completed.AlreadyMoved("kz-2"), tombstones == tombstonesAfter)
      },
    )

  /** The rows are judged at the instant the first export of the move fixed, not at the clock of each call (versolauth/versola#1051). */
  private def liveAtCases(env: Env) =
    suite("the instant the rows are judged at")(
      test(
        "a revocation that expires between the export and the completion is no change: the completion judges the rows at the instant of the export",
      ) {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          exported <- env.moves.read(UserId(userOne), moveOne, now).map(_.map(_.document)).someOrFail("no document")
          // the two revocations of the user (600 and 1800 seconds) are past; the tokens, which last until December, are not
          _ <- TestClock.setTime(now.plusSeconds(3600))
          result <- env.moves.complete(UserId(userOne), moveOne, digestOf(exported), now, knowsAll, UserMoves.MaxDocumentBytes)
        yield assertTrue(
          digestOf(exported) == digestOf(liveOne),
          result == Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = false, leftOut = Map.empty),
        )
      },
      test("a change of the rows is still reported when other rows expired between the export and the completion") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- TestClock.setTime(now.plusSeconds(3600))
          result <- env.moves.complete(UserId(userOne), moveOne, digestOf(liveOne.copy(roles = Nil)), now, knowsAll, UserMoves.MaxDocumentBytes)
        yield assertTrue(result == Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = true, leftOut = Map.empty))
      },
      test("a read at an instant before a row's expiry carries the row, whatever the clock says") {
        for
          _ <- TestClock.setTime(now.plusSeconds(3600))
          _ <- env.fixtures.seed(documentOne)
          early <- env.moves.read(UserId(userOne), moveOne, now).map(_.map(_.document))
          late <- env.moves.read(UserId(userOne), moveOne, now.plusSeconds(3600)).map(_.map(_.document))
        yield assertTrue(
          early.exists(_.revocations.map(_.key).toSet == Set(revocationJti.key, revocationSub.key)),
          late.exists(_.revocations.isEmpty),
        )
      },
    )

  private val window = Duration.fromSeconds(3600)

  /** A browser session travels with its user (versolauth/versola#1051): the sessions that are usable and the devices that are remembered are
    * read, written for the user of the document and no other, replaced on a redelivery, purged on a discard, and tombstoned by the completion. */
  private def sessionCases(env: Env) =
    def id(session: Session) = MAC(session.id.toArray)
    suite("browser sessions and remembered devices")(
      test("the document carries the sessions usable by both expiries and the devices still remembered, every column as stored") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          document <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          document.sessions.sortBy(_.publicId) == List(sessionOne, sessionTwo),
          document.userAgents.sortBy(_.id.toString) == List(agentOne, agentTwo),
          // the session that ended (expired in place), the one whose idle window ran out and the device that is forgotten are not
          !document.sessions.exists(session => session.publicId == sessionEnded.publicId || session.publicId == sessionIdleOut.publicId),
          !document.userAgents.exists(_.id == agentExpired.id),
        )
      },
      test("a session is judged by both expiries at the instant the read is given, and a device by its own") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          idle <- env.moves.read(UserId(userOne), moveOne, now.plusSeconds(1801)).map(_.map(_.document)).someOrFail("no document")
          absolute <- env.moves.read(UserId(userOne), moveOne, tokenExpiry).map(_.map(_.document)).someOrFail("no document")
        yield assertTrue(
          idle.sessions.map(_.publicId) == List(sessionOne.publicId),
          idle.userAgents.map(_.id) == List(agentOne.id, agentTwo.id),
          absolute.sessions.isEmpty,
          absolute.userAgents.isEmpty,
        )
      },
      test("another user's sessions and devices are not in the document") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.fixtures.seed(documentTwo)
          one <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          two <- readNow(env, UserId(userTwo), moveOne).someOrFail("no document")
        yield assertTrue(
          !one.sessions.exists(session => documentTwo.sessions.exists(_.publicId == session.publicId)),
          !one.userAgents.exists(agent => agent.id == agentOfTwo.id),
          two.sessions == documentTwo.sessions,
          two.userAgents == List(agentOfTwo),
        )
      },
      test("the arrival writes the sessions and devices for the user of the document, as they were: ids, auth_time, amr, clients and both expiries") {
        for
          _ <- TestClock.setTime(now)
          written <- env.moves.write(liveOne, "kz-2", now)
          document <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          written == Written.Inserted,
          document.sessions.sortBy(_.publicId) == List(sessionOne, sessionTwo),
          document.userAgents.sortBy(_.id.toString) == List(agentOne, agentTwo),
        )
      },
      test("a session that ran out while it travelled, by either expiry, and a device that was forgotten are not written") {
        val travelling = liveOne.copy(
          sessions = List(sessionOne.copy(expiresAt = now.plusSeconds(10)), sessionTwo),
          userAgents = List(agentOne.copy(expiresAt = now.plusSeconds(10)), agentTwo),
        )
        for
          _ <- TestClock.setTime(now.plusSeconds(1800))
          at = now.plusSeconds(1800)
          written <- env.moves.write(travelling, "kz-2", at)
          document <- env.moves.read(UserId(userOne), moveOne, at).map(_.map(_.document)).someOrFail("no document")
          // the second still has its absolute expiry, but its idle window ended at `at` exactly: both expiries must be ahead
          all <- env.moves.read(UserId(userOne), moveOne, now).map(_.map(_.document)).someOrFail("no document")
        yield assertTrue(written == Written.Inserted, document.sessions.isEmpty, all.sessions.isEmpty, all.userAgents.map(_.id) == List(agentTwo.id))
      },
      test("a session another user holds here is not overwritten and not taken: nothing of the document is written") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentTwo.copy(sessions = List(sessionOne)))
          written <- env.moves.write(liveOne, "kz-2", now)
          rows <- env.fixtures.rowsOf(userOne)
          theirs <- readNow(env, UserId(userTwo), moveOne).someOrFail("no document")
        yield assertTrue(written == Written.Taken, rows == 0, theirs.sessions == List(sessionOne))
      },
      test("a device another user's row holds the id of here is left as that row is, and the rest of the document is written") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentTwo.copy(userAgents = List(agentOne.copy(os = Some("Linux")))))
          written <- env.moves.write(liveOne, "kz-2", now)
          mine <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
          theirs <- readNow(env, UserId(userTwo), moveOne).someOrFail("no document")
        yield assertTrue(
          written == Written.Inserted,
          mine.userAgents.map(_.id) == List(agentTwo.id),
          mine.sessions.size == 2,
          theirs.userAgents.map(_.os) == List(Some("Linux")),
        )
      },
      test("a redelivery replaces the sessions and devices with the document's: one that ended at the source is gone, one that began is there") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.moves.write(liveOne, "kz-2", now)
          again <- env.moves.write(
            liveOne.copy(sessions = List(sessionTwo, sessionUnknownClient), userAgents = List(agentOne)),
            "kz-2",
            now,
          )
          document <- readNow(env, UserId(userOne), moveOne).someOrFail("no document")
        yield assertTrue(
          again == Written.Replaced,
          document.sessions.map(_.publicId).sorted == List(sessionTwo.publicId, sessionUnknownClient.publicId).sorted,
          document.userAgents.map(_.id) == List(agentOne.id),
        )
      },
      test("a discard of the arrival deletes the carried sessions and devices with the rest, and not another user's") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentTwo)
          _ <- env.moves.write(liveOne, "kz-2", now)
          before <- env.fixtures.rowsOf(userOne)
          _ <- env.moves.discard(userId = UserId(userOne), moveId = moveOne, from = "kz-1", at = now)
          one <- env.fixtures.rowsOf(userOne)
          two <- readNow(env, UserId(userTwo), moveOne).someOrFail("no document")
        yield assertTrue(before > 0, one == 0, two.sessions == documentTwo.sessions, two.userAgents == documentTwo.userAgents)
      },
      test("a user who comes back is no longer answered `moved` for the sessions that arrive with them") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.sessionTombstone(sessionOne.id, sessionOne.publicId, "kz-2", tokenExpiry)
          _ <- env.fixtures.sessionTombstone(tokenId(99), "sid-99", "kz-2", tokenExpiry)
          before <- env.departures.findSession(id(sessionOne))
          _ <- env.moves.write(liveOne, "kz-2", now)
          after <- env.departures.findSession(id(sessionOne))
          other <- env.departures.findSession(mac(99))
        yield assertTrue(before.contains("kz-2"), after.isEmpty, other.contains("kz-2"))
      },
      test("the completion leaves a tombstone for each session that travels, until its absolute expiry, and none for one that did not") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          result <- completeNow(env, UserId(userOne), moveOne, digestOf(liveOne))
          rows <- env.fixtures.rowsOf(userOne)
          tombstones <- env.fixtures.sessionTombstones
          moved <- env.departures.findSession(id(sessionOne))
          ended <- env.departures.findSession(id(sessionEnded))
          idleOut <- env.departures.findSession(id(sessionIdleOut))
        yield assertTrue(
          result == Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = false, leftOut = Map.empty),
          // nothing of the user is left: the sessions and the devices go with the rest
          rows == 0,
          tombstones.map(_._1).toSet == Set(sessionOne.id, sessionTwo.id),
          tombstones.forall(_._2 == "kz-2"),
          tombstones.map(_._3).toSet == Set(tokenExpiry),
          moved.contains("kz-2"),
          ended.isEmpty,
          idleOut.isEmpty,
        )
      },
      test(
        "the sessions closest to expiry are left out when the document is over the cap with no refresh token, and only what travels is tombstoned",
      ) {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          capped = MoveShape.shape(liveOne, knowsAll, capSessions).get
          result <- env.moves.complete(UserId(userOne), moveOne, digestOf(capped.document), now, knowsAll, capSessions)
          tombstones <- env.fixtures.sessionTombstones
        yield assertTrue(
          capped.document.sessions.map(_.publicId) == List(sessionOne.publicId),
          result == Completed.Moved(
            toCell = "kz-2",
            tokens = 0,
            sessions = 1,
            changed = false,
            leftOut = Map(
              MoveShape.LeftOut.UserAgentOverCap -> liveOne.userAgents.size,
              MoveShape.LeftOut.TokenOverCap -> 2,
              MoveShape.LeftOut.SessionOverCap -> 1,
            ),
          ),
          tombstones.map(_._1) == List(sessionOne.id),
        )
      },
    )

  /** A user that moved away and comes back to this cell is served again: the arrival takes the `moved` departure away, so that the fence does not
    * refuse every write of a user who lives here. */
  private def backCases(env: Env) =
    def write = env.revocations.revoke(
      RevocationRecord(key = RevocationKey.Jti("back"), expiresAt = now.plusSeconds(60), issuedBefore = None),
      RevocationCause.Revoke,
      None,
      Some(UserId(userOne)),
    )
    suite("a user who moves back")(
      test("is served again once the arrival is kept: the departure is gone after the arrival, and a write is accepted where it was refused") {
        for
          _ <- TestClock.setTime(now)
          _ <- env.fixtures.seed(documentOne)
          _ <- env.departures.begin(UserId(userOne), "kz-2", moveOne, now)
          _ <- env.moves.complete(UserId(userOne), moveOne, digestOf(liveOne), now, knowsAll, UserMoves.MaxDocumentBytes)
          moved <- env.departures.find(UserId(userOne))
          refused <- write.either
          written <- env.moves.write(documentOne.copy(moveId = moveTwo), "kz-2", now)
          back <- env.departures.find(UserId(userOne))
          // the rows are here and the directory still names the other cell: not written to yet
          early <- write.either
          _ <- env.moves.keep(UserId(userOne), moveTwo, now)
          accepted <- write.either
        yield assertTrue(
          moved.map(_.state).contains(DepartureState.Moved),
          refused == Left(DepartureRefusal.Moved("kz-2")),
          written == Written.Inserted,
          back.isEmpty,
          early == Left(DepartureRefusal.Leaving),
          accepted.isRight,
        )
      },
    )

object UserMoveRepositorySpec:
  case class Env(moves: UserMoveRepository, departures: UserDepartureRepository, revocations: AuthRevocationRepository, fixtures: Fixtures)

  /** [[liveOne]] with this many rows of the collections a user can fill without bound. The first hundred devices carry the sessions and
    * expire soonest, the others expire later the higher their number. The first hundred sessions are the ones the newest hundred tokens
    * were issued in and expire soonest, the others expire later the higher their number. One token to a family, issued later the higher
    * its number. */
  private def manyRows(tokens: Int, sessions: Int, agents: Int): UserMoveDocument =
    def id(n: Int) = Chunk.fromArray(java.nio.ByteBuffer.allocate(32).putInt(n).array())
    def uuid(n: Int) = UUID.fromString(f"0198e5a0-0000-7000-8000-${n.toLong + 0x2000000L}%012x")
    val tokenTemplate = liveOne.refreshTokens.filter(_.rotatedAt.isEmpty).head
    val manyAgents = (0 until agents).toList.map: n =>
      liveOne.userAgents.head.copy(id = uuid(n), createdAt = now.minusSeconds(9000), expiresAt = now.plusSeconds(5000L + n))
    val manySessions = (0 until sessions).toList.map: n =>
      liveOne.sessions.head.copy(
        id = id(n + 2000000),
        publicId = f"v1.kz-1.many-$n%05d",
        userAgentId = uuid(n % 100),
        createdAt = now.minusSeconds(8000L - n),
        expiresAt = now.plusSeconds(4000L + n),
        idleExpiresAt = None,
      )
    val manyTokens = (0 until tokens).toList.map: n =>
      tokenTemplate.copy(
        id = id(n),
        familyId = f"family-many-$n%05d",
        sessionId = if n >= tokens - 100 then manySessions(n - (tokens - 100)).id else id(n + 1000000),
        publicSessionId = if n >= tokens - 100 then manySessions(n - (tokens - 100)).publicId else s"kz-1.session-gone-$n",
        issuedAt = now.minusSeconds(20000L - n),
        expiresAt = tokenExpiry,
      )
    liveOne.copy(refreshTokens = manyTokens, sessions = manySessions, userAgents = manyAgents)

  /** `whole` with only the refresh tokens that `read` has: what a bounded read of it gives. */
  private def readOf(whole: UserMoveDocument, read: UserMoveDocument): UserMoveDocument =
    val ids = read.refreshTokens.map(_.id).toSet
    whole.copy(refreshTokens = whole.refreshTokens.filter(token => ids.contains(token.id)))

  /** What the repositories do not write: a user with every column given as the document says, a session, a tombstone, and what is
    * left in the tables after a move. The storage's runner supplies it. */
  trait Fixtures:
    /** The rows of the document, exactly as it says, expired tokens included. */
    def seed(document: UserMoveDocument): Task[Unit]

    /** How many rows the user has in every table of theirs, a session's and a remembered device's included. */
    def rowsOf(userId: UUID): Task[Int]

    /** How many revocations are recorded. */
    def revocations: Task[Int]

    /** A revocation as the table stores it, written by one of this cell's own writers and not by a move: for the user, or for none. */
    def seedRevocation(revocation: Revocation, userId: Option[UUID]): Task[Unit]

    /** The user each recorded revocation names, by key. */
    def revocationUsers: Task[Map[String, Option[UUID]]]

    def tombstones: Task[List[(Chunk[Byte], String, Instant)]]

    /** The tombstones as `(id, cell, client)`. */
    def tombstoneClients: Task[List[(Chunk[Byte], String, String)]]

    /** A tombstone of a token that left this cell at `movedAt`. */
    def tombstoneMovedAt(id: Chunk[Byte], toCell: String, clientId: String, expiresAt: Instant, movedAt: Instant): Task[Unit]

    /** One whose time of leaving does not matter to the case. */
    def tombstone(id: Chunk[Byte], toCell: String, clientId: String, expiresAt: Instant): Task[Unit] =
      tombstoneMovedAt(id, toCell, clientId, expiresAt, Instant.EPOCH)

    /** When each token tombstone says the token left. */
    def tombstoneMoments: Task[Map[Chunk[Byte], Instant]]

    /** When each session tombstone says the session left. */
    def sessionTombstoneMoments: Task[Map[Chunk[Byte], Instant]]

    /** The tombstones of sessions that moved, as `(id, cell, expiry)`. */
    def sessionTombstones: Task[List[(Chunk[Byte], String, Instant)]]

    def sessionTombstoneMovedAt(id: Chunk[Byte], publicId: String, toCell: String, expiresAt: Instant, movedAt: Instant): Task[Unit]

    def sessionTombstone(id: Chunk[Byte], publicId: String, toCell: String, expiresAt: Instant): Task[Unit] =
      sessionTombstoneMovedAt(id, publicId, toCell, expiresAt, Instant.EPOCH)

    /** A user who moved out of this cell at `at`, as a completed departure leaves them: the `user_departures` row, with nothing of the user. */
    def movedUser(userId: UUID, toCell: String, at: Instant): Task[Unit]

    /** A `user_departures` row as the table stores it, in whatever state is named. */
    def seedDeparture(userId: UUID, toCell: String, moveId: UUID, state: String, at: Instant): Task[Unit]

    /** The tombstones a retired cell handed over for users, as `(user, cell, expiry)`. */
    def departedUsers: Task[List[(UUID, String, Instant)]]

    /** A `departed_users` row as it is stored, with no check of what else the cell holds of the user. */
    def departedUsersInsert(userId: UUID, toCell: String, expiresAt: Instant): Task[Unit]

    /** The tombstones of sessions as `(id, public id, cell)`. */
    def sessionTombstoneNames: Task[List[(Chunk[Byte], String, String)]]

    /** The arrival of the user as stored: the move, the cell it came from and its state. */
    def arrival(userId: UUID): Task[Option[(UUID, String, String)]]

    /** An arrival row as the table stores it, with no rows of the user. */
    def seedArrival(userId: UUID, moveId: UUID, from: String, state: String, at: Instant): Task[Unit]

  val now: Instant = Instant.parse("2026-06-01T00:00:00Z")
  val tokenExpiry: Instant = Instant.parse("2026-12-01T00:00:00Z")

  val moveOne: UUID = UUID.fromString("0198e5a0-0000-7000-8000-0000000000b1")
  val moveTwo: UUID = UUID.fromString("0198e5a0-0000-7000-8000-0000000000b2")
  val appClient = versola.oauth.client.model.ClientId("app")
  val otherClient = versola.oauth.client.model.ClientId("other-app")
  val deletedClient = versola.oauth.client.model.ClientId("deleted-app")

  /** What a cell that has configured the client and the tenants of [[documentOne]] knows. */
  val knowsAll: MoveKnowledge =
    MoveKnowledge(clients = Map("app" -> Set("openid", "offline_access", "profile")), tenants = Set("tenant-a", "tenant-b"))

  /** The rows of `document` as they are live at [[now]]: the expired tokens and revocations are not read. */
  def liveOf(document: UserMoveDocument): UserMoveDocument =
    document.copy(
      refreshTokens = document.refreshTokens.filter(_.expiresAt.isAfter(now)),
      sessions = document.sessions.filter(session => session.expiresAt.isAfter(now) && session.idleExpiresAt.forall(_.isAfter(now))),
      userAgents = document.userAgents.filter(_.expiresAt.isAfter(now)),
      revocations = document.revocations.filter(_.expiresAt.isAfter(now)),
    )

  /** [[documentOne]] with a role of a tenant, a consent, a refresh token and a session of a client this cell does not know. */
  def documentUnusable: UserMoveDocument =
    documentOne.copy(
      sessions = documentOne.sessions :+ sessionUnknownClient,
      roles = documentOne.roles :+ Role("deleted-tenant", "admin"),
      consents = documentOne.consents :+ Consent(clientId = "deleted-app", scope = List("openid"), grantedAt = now, expiresAt = None),
      refreshTokens = documentOne.refreshTokens :+
        token(4, "family-d", userOne, tokenExpiry, rotated = false, cnf = None).copy(clientId = "deleted-app"),
    )

  /** [[documentOne]] with a newer family of one token beside its older one of two. */
  def documentTwoFamilies: UserMoveDocument =
    documentOne.copy(refreshTokens =
      documentOne.refreshTokens :+
        token(5, "family-c", userOne, tokenExpiry, rotated = false, cnf = None).copy(issuedAt = now.minusSeconds(10)),
    )

  /** A cap the live rows of [[documentTwoFamilies]] are over and the newest family alone fits under, with no remembered device (those go first). */
  def cap: Int =
    UserMoveDocument.encode(
      liveOf(documentTwoFamilies).copy(
        userAgents = Nil,
        refreshTokens = liveOf(documentTwoFamilies).refreshTokens.filter(_.familyId == "family-c"),
      ),
    ).length

  /** A cap the live rows of [[documentOne]] are over, with no refresh token, and the session of the later expiry alone fits under. */
  def capSessions: Int =
    UserMoveDocument.encode(liveOne.copy(userAgents = Nil, refreshTokens = Nil, sessions = List(sessionOne))).length

  def digestOf(document: UserMoveDocument): String = UserMoveDocument.digest(document)
  def liveOne: UserMoveDocument = liveOf(documentOne)

  val userOne: UUID = UUID.fromString("0198e5a0-0000-7000-8000-000000000001")
  val userTwo: UUID = UUID.fromString("0198e5a0-0000-7000-8000-000000000002")

  def tokenId(n: Int): Chunk[Byte] = Chunk.fill(32)(n.toByte)
  def mac(n: Int) = versola.util.MAC(tokenId(n).toArray)

  private def bytes(n: Int, length: Int = 16): Chunk[Byte] = Chunk.fill(length)(n.toByte)

  private def token(
      n: Int,
      family: String,
      user: UUID,
      expiresAt: Instant,
      rotated: Boolean,
      cnf: Option[Json],
  ): RefreshToken =
    RefreshToken(
      id = tokenId(n),
      familyId = family,
      rotatedAt = Option.when(rotated)(now.minusSeconds(30)),
      idempotencyKey = Option.when(rotated)(bytes(n + 40)),
      // the rotated one was retired by carry-over: the flag is shown to travel with the row
      retiredByCarryOver = rotated,
      // the session it was issued in: token 1 in [[sessionOne]], token 2 in [[sessionTwo]]; a higher number names a session that is gone
      sessionId = if n <= 2 then bytes(n + 60, 32) else bytes(n + 50, 32),
      publicSessionId = if n <= 2 then s"v1.kz-1.session-${n + 60}" else s"kz-1.session-$n",
      clientId = "app",
      audience = List("resource://api", "https://api.example.com"),
      scope = List("openid", "offline_access"),
      issuedAt = now.minusSeconds(3600),
      expiresAt = expiresAt,
      requestedClaims = Option.when(n == 2)(Json.Obj("userinfo" -> Json.Obj("email" -> Json.Null))),
      uiLocales = Option.when(n == 1)(List("ru")),
      nonce = Option.when(n == 2)("nonce-2"),
      acr = Some("urn:mace:incommon:iap:silver"),
      amr = Json.Arr(Json.Str("pwd")),
      authTime = now.minusSeconds(3700),
      cnf = cnf,
      authorizationDetails = Option.when(n == 2)(List(Json.Obj("type" -> Json.Str("payment_initiation")))),
    )

  /** An access token of the user that was revoked, of a tenant's client. */
  val revocationJti: Revocation =
    Revocation(key = "jti:access-token-1", expiresAt = now.plusSeconds(1800), issuedBefore = None, cause = "revoke", tenantId = Some("tenant-a"))

  /** Every token the user held before an instant, the way a password change records it: no tenant owns it. */
  val revocationSub: Revocation =
    Revocation(
      key = s"sub:$userOne",
      expiresAt = now.plusSeconds(600),
      issuedBefore = Some(now.minusSeconds(60)),
      cause = "password_changed",
      tenantId = None,
    )

  /** A session of the user that was ended, past the lifetime of any token it could have issued. */
  val revocationExpired: Revocation =
    Revocation(key = "sid:kz-1.old-session", expiresAt = now.minusSeconds(5), issuedBefore = None, cause = "logout", tenantId = None)

  val expiredToken: RefreshToken = token(3, "family-b", userOne, now.minusSeconds(86400), rotated = false, cnf = None)

  val agentOne: UserAgent = UserAgent(
    id = UUID.fromString("0198e5a0-0000-7000-8000-0000000000c1"),
    platform = Some("Web"),
    os = Some("macOS"),
    browser = Some("Safari"),
    version = Some("17"),
    raw = Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"),
    createdAt = now.minusSeconds(90000),
    expiresAt = tokenExpiry,
  )

  /** A device remembered with nothing parsed of it. */
  val agentTwo: UserAgent =
    UserAgent(
      id = UUID.fromString("0198e5a0-0000-7000-8000-0000000000c2"),
      platform = None,
      os = None,
      browser = None,
      version = None,
      raw = None,
      createdAt = now.minusSeconds(500),
      expiresAt = now.plusSeconds(86400),
    )

  /** A device that is not remembered any more. */
  val agentExpired: UserAgent = agentOne.copy(id = UUID.fromString("0198e5a0-0000-7000-8000-0000000000c3"), expiresAt = now.minusSeconds(5))

  private def session(n: Int, agent: UserAgent, clients: List[String], expiresAt: Instant, idleExpiresAt: Option[Instant]): Session =
    Session(
      id = bytes(n, 32),
      publicId = s"v1.kz-1.session-$n",
      clients = clients.map(SessionClient(_, now.minusSeconds(900))),
      userAgentId = agent.id,
      createdAt = now.minusSeconds(1000),
      amr = Json.Obj("password" -> Json.Obj("at" -> Json.Str("2026-05-31T23:00:00Z"), "methods" -> Json.Arr(Json.Str("pwd")))),
      expiresAt = expiresAt,
      idleExpiresAt = idleExpiresAt,
    )

  /** A session with no idle window. */
  val sessionOne: Session = session(61, agentOne, List("app"), tokenExpiry, None)

  /** A session that is idle in half an hour: the nearer of its two expiries is the idle one. */
  val sessionTwo: Session = session(62, agentTwo, List("app"), tokenExpiry, Some(now.plusSeconds(1800)))

  /** A session that ended: a logout and a force-logout set the expiry to the instant they happened. */
  val sessionEnded: Session = session(63, agentOne, List("app"), now.minusSeconds(5), None)

  /** A session whose idle window ran out. */
  val sessionIdleOut: Session = session(64, agentOne, List("app"), tokenExpiry, Some(now.minusSeconds(5)))

  /** A session a client this cell does not know joined. */
  val sessionUnknownClient: Session = session(65, agentOne, List("app", "deleted-app"), tokenExpiry, None)

  /** A user with every kind of row, in every shape a column takes: two passwords, one of them temporary, two passkeys, one with
    * every optional column and one with none, roles in two tenants, a consent, and three refresh tokens: one rotated away, one
    * bound to a key, one expired. */
  val documentOne: UserMoveDocument =
    UserMoveDocument(
      version = UserMoveDocument.Version,
      userId = userOne,
      moveId = moveOne,
      user = User(
        id = userOne,
        email = Some("alice@example.com"),
        phone = Some("+77001112233"),
        login = Some("alice"),
        claims = Json.Obj("name" -> Json.Str("Alice"), "email_verified" -> Json.Bool(true), "age" -> Json.Num(31)),
        uiLocales = Some(List("ru", "en")),
        lastVersion = Some(UUID.fromString("0198e5a0-0000-7000-8000-0000000000aa")),
      ),
      passwords = List(
        Password(id = 7, password = bytes(1, 32), salt = bytes(2), createdAt = now.minusSeconds(86400), expiresAt = None),
        Password(id = 9, password = bytes(3, 32), salt = bytes(4), createdAt = now.minusSeconds(60), expiresAt = Some(now.plusSeconds(3600))),
      ),
      passkeys = List(
        Passkey(
          id = bytes(11, 32),
          publicKey = bytes(12, 64),
          signatureCounter = 42L,
          deviceType = "MultiDevice",
          backedUp = true,
          backupEligible = true,
          transports = Some(List("internal", "hybrid")),
          attestationObject = Some(bytes(13, 24)),
          clientDataJson = Some(bytes(14, 24)),
          aaguid = Some(bytes(15)),
          name = Some("Alice's phone"),
          lastUsedAt = Some(now.minusSeconds(10)),
          createdAt = now.minusSeconds(100000),
          updatedAt = now.minusSeconds(10),
        ),
        Passkey(
          id = bytes(21, 32),
          publicKey = bytes(22, 64),
          signatureCounter = 0L,
          deviceType = "SingleDevice",
          backedUp = false,
          backupEligible = false,
          transports = None,
          attestationObject = None,
          clientDataJson = None,
          aaguid = None,
          name = None,
          lastUsedAt = None,
          createdAt = now.minusSeconds(200000),
          updatedAt = now.minusSeconds(200000),
        ),
      ),
      roles = List(Role("tenant-a", "admin"), Role("tenant-b", "viewer")),
      consents = List(Consent(clientId = "app", scope = List("openid", "profile"), grantedAt = now.minusSeconds(5000), expiresAt = None)),
      refreshTokens = List(
        token(1, "family-a", userOne, tokenExpiry, rotated = true, cnf = None),
        token(2, "family-a", userOne, tokenExpiry, rotated = false, cnf = Some(Json.Obj("jkt" -> Json.Str("thumbprint")))),
        expiredToken,
      ),
      sessions = List(sessionOne, sessionTwo, sessionEnded, sessionIdleOut),
      userAgents = List(agentOne, agentTwo, agentExpired),
      revocations = List(revocationJti, revocationSub, revocationExpired),
    )

  val agentOfTwo: UserAgent = agentOne.copy(id = UUID.fromString("0198e5a0-0000-7000-8000-0000000000d1"))

  /** Another user, who shares nothing with the first; has a passkey and a token of her own. */
  val documentTwo: UserMoveDocument =
    UserMoveDocument(
      version = UserMoveDocument.Version,
      userId = userTwo,
      moveId = moveOne,
      user = User(
        id = userTwo,
        email = Some("bob@example.com"),
        phone = Some("+77004445566"),
        login = Some("bob"),
        claims = Json.Obj(),
        uiLocales = None,
        lastVersion = None,
      ),
      passwords = List(Password(id = 8, password = bytes(5, 32), salt = bytes(6), createdAt = now.minusSeconds(7), expiresAt = None)),
      passkeys = List(documentOne.passkeys.head.copy(id = bytes(31, 32))),
      roles = List(Role("tenant-a", "viewer")),
      consents = Nil,
      refreshTokens = List(token(5, "family-c", userTwo, tokenExpiry, rotated = false, cnf = None)),
      sessions = List(session(71, agentOfTwo, List("app"), tokenExpiry, None)),
      userAgents = List(agentOfTwo),
      revocations = List(
        Revocation(key = "fam:family-c", expiresAt = now.plusSeconds(900), issuedBefore = None, cause = "refresh_reuse", tenantId = Some("tenant-b")),
      ),
    )
