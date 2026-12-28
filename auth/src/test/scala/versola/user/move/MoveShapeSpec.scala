package versola.user.move

import versola.oauth.client.model.TenantId
import versola.user.move.MoveShape.LeftOut
import versola.user.move.UserMoveRepositorySpec.{agentOne, documentOne, documentUnusable, knowsAll, now, sessionOne, sessionTwo, tokenExpiry}
import versola.util.UnitSpecBase
import zio.Chunk
import zio.json.ast.Json
import zio.test.*

import java.nio.ByteBuffer
import java.util.UUID

/** Which rows of a user travel (versolauth/versola#1051): the one rule the export leaves rows out by and the arrival refuses by. */
object MoveShapeSpec extends UnitSpecBase:

  private val Cap = UserMoves.MaxDocumentBytes

  private def tokenAt(n: Int, family: String, issuedAt: Long) =
    documentOne.refreshTokens.head.copy(
      id = Chunk.fromArray(ByteBuffer.allocate(32).putInt(n).array()),
      familyId = family,
      issuedAt = now.plusSeconds(issuedAt),
      expiresAt = tokenExpiry,
    )

  /** `documentOne` with no remembered devices: the order the tokens and sessions are given up in is judged with the devices out of the way. */
  /** The devices the sessions of `documentOne` belong to. */
  private val inUse = documentOne.sessions.map(_.userAgentId).toSet

  private val bare = documentOne.copy(userAgents = Nil)

  /** `bare` with no session either: the order the families of tokens are given up in, with nothing else to give up. */
  private val tokensOnly = bare.copy(sessions = Nil)

  private def in(session: UserMoveDocument.Session)(token: UserMoveDocument.RefreshToken) =
    token.copy(sessionId = session.id, publicSessionId = session.publicId)

  /** A session no refresh token was issued in, whose two expiries are `expiresIn` seconds after `now`. */
  private def spareSession(n: Int, expiresIn: Long) =
    sessionOne.copy(
      id = Chunk.fromArray(ByteBuffer.allocate(32).putInt(n).array()),
      publicId = f"v1.kz-1.spare-$n%04d",
      expiresAt = now.plusSeconds(expiresIn),
      idleExpiresAt = None,
    )

  /** A remembered device that no session of `documentOne` names, with a user agent string of `rawLength` characters; `lastUsed` seconds
    * after `now` is when its cookie expires. */
  private def spareAgent(n: Int, lastUsed: Long, rawLength: Int = 700) =
    agentOne.copy(
      id = UUID.fromString(f"0198e5a0-0000-7000-8000-${n.toLong + 0x1000000L}%012x"),
      raw = Some("M" * rawLength),
      createdAt = now.minusSeconds(100000),
      expiresAt = now.plusSeconds(lastUsed),
    )

  def spec = suite("MoveShape")(
    suite("unusable")(
      test("keeps every row a cell that knows the clients and tenants can use") {
        val shaped = MoveShape.unusable(documentOne, knowsAll)
        assertTrue(shaped.document == documentOne, shaped.leftOut.isEmpty)
      },
      test("leaves out a role of an unknown tenant, a consent of an unknown client and a token of an unknown client, by kind") {
        val shaped = MoveShape.unusable(documentUnusable, knowsAll)
        assertTrue(
          shaped.document.roles == documentOne.roles,
          shaped.document.consents == documentOne.consents,
          shaped.document.refreshTokens == documentOne.refreshTokens,
          shaped.document.sessions == documentOne.sessions,
          shaped.leftOut == Map(
            LeftOut.RoleUnknownTenant -> 1,
            LeftOut.ConsentUnknownClient -> 1,
            LeftOut.TokenUnknownClient -> 1,
            LeftOut.SessionUnknownClient -> 1,
          ),
        )
      },
      test("leaves out a session a client this cell does not know joined, whole, and not with the client's entry taken off it") {
        val stray = sessionOne.copy(
          publicId = "v1.kz-1.stray",
          id = Chunk.fill(32)(77.toByte),
          clients = sessionOne.clients :+ UserMoveDocument.SessionClient("deleted-app", now),
        )
        val shaped = MoveShape.unusable(documentOne.copy(sessions = List(sessionOne, stray)), knowsAll)
        assertTrue(shaped.document.sessions == List(sessionOne), shaped.leftOut == Map(LeftOut.SessionUnknownClient -> 1))
      },
      test("the default tenant is always known") {
        val document = documentOne.copy(roles = List(UserMoveDocument.Role(TenantId.default, "member")))
        assertTrue(MoveShape.unusable(document, knowsAll.copy(tenants = Set.empty)).leftOut.isEmpty)
      },
      test("leaves out a token whose scope its client no longer allows, and the whole family with it") {
        val narrow = knowsAll.copy(clients = Map("app" -> Set("openid")))
        val shaped = MoveShape.unusable(documentOne, narrow)
        assertTrue(
          shaped.document.refreshTokens.isEmpty,
          shaped.leftOut == Map(LeftOut.TokenScope -> 3),
        )
      },
      test("a family with one row of an unknown client goes whole, and a family beside it stays") {
        val stray = tokenAt(7, "family-a", 0).copy(clientId = "deleted-app")
        val sibling = tokenAt(8, "family-z", 0)
        val shaped = MoveShape.unusable(documentOne.copy(refreshTokens = documentOne.refreshTokens :+ stray :+ sibling), knowsAll)
        assertTrue(
          // family-b is the expired token `documentOne` carries
          shaped.document.refreshTokens.map(_.familyId).toSet == Set("family-b", "family-z"),
          shaped.document.refreshTokens.size == 2,
          shaped.leftOut(LeftOut.TokenUnknownClient) == 3,
        )
      },
      test("a document with nothing to leave out is what the arrival takes, and one with anything is what it refuses") {
        assertTrue(
          MoveShape.unusable(documentOne, knowsAll).leftOut.isEmpty,
          MoveShape.unusable(documentUnusable, knowsAll).leftOut.nonEmpty,
          MoveShape.unusable(documentOne, MoveKnowledge(clients = Map.empty, tenants = Set.empty)).leftOut.keySet ==
            Set(LeftOut.RoleUnknownTenant, LeftOut.ConsentUnknownClient, LeftOut.TokenUnknownClient, LeftOut.SessionUnknownClient),
        )
      },
    ),
    suite("shape")(
      test("a document under the cap is as unusable made it, and nothing is left out for size") {
        val shaped = MoveShape.shape(documentOne, knowsAll, Cap)
        assertTrue(shaped.exists(_.document == documentOne), shaped.exists(_.leftOut.isEmpty))
      },
      test("leaves out the oldest families, the fewest that make it fit, and counts their rows") {
        val families = (0 until 40).toList.map(n => tokenAt(n, s"family-$n", n.toLong))
        val document = tokensOnly.copy(refreshTokens = families)
        // room for a fixed number of tokens: the size of the document with the 10 newest
        val tenNewest = document.copy(refreshTokens = families.drop(30))
        val cap = UserMoveDocument.encode(tenNewest).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(
          shaped.document.refreshTokens == tenNewest.refreshTokens,
          shaped.leftOut == Map(LeftOut.TokenOverCap -> 30),
          UserMoveDocument.encode(shaped.document).length <= cap,
          // one byte less and the next family has to go as well
          MoveShape.shape(document, knowsAll, cap - 1).get.leftOut(LeftOut.TokenOverCap) == 31,
        )
      },
      test("a family goes whole, and ranks by its newest token") {
        val recent = tokenAt(1, "family-a", 100)
        val old = tokenAt(2, "family-a", 1)
        val other = tokenAt(3, "family-b", 50)
        val document = tokensOnly.copy(refreshTokens = List(recent, old, other))
        val cap = UserMoveDocument.encode(document.copy(refreshTokens = List(recent, old))).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(shaped.document.refreshTokens.map(_.id).toSet == Set(recent.id, old.id), shaped.leftOut == Map(LeftOut.TokenOverCap -> 1))
      },
      test("the sessions no refresh token was issued in go before any refresh token, the closest to expiry first, the fewest that make it fit") {
        val tokens = (0 until 5).toList.map(n => in(sessionOne)(tokenAt(n, s"family-$n", n.toLong)))
        val spare = (0 until 30).toList.map(n => spareSession(n, expiresIn = 1000L + n))
        val document = bare.copy(refreshTokens = tokens, sessions = sessionOne :: spare)
        // room for the session of the tokens and the ten spare ones furthest from expiry
        val cap = UserMoveDocument.encode(document.copy(sessions = sessionOne :: spare.drop(20))).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(
          shaped.document.refreshTokens == tokens,
          shaped.document.sessions == sessionOne :: spare.drop(20),
          shaped.leftOut == Map(LeftOut.SessionOverCap -> 20),
          // one byte less and the next spare session goes as well, and still no token
          MoveShape.shape(document, knowsAll, cap - 1).get.leftOut == Map(LeftOut.SessionOverCap -> 21),
        )
      },
      test("with every spare session gone and the document still over the cap, the oldest families go, and the sessions of the tokens stay") {
        val tokens = (0 until 40).toList.map(n => in(sessionOne)(tokenAt(n, s"family-$n", n.toLong)))
        val spare = (0 until 8000).toList.map(n => spareSession(n, expiresIn = 1000L + n))
        val document = bare.copy(refreshTokens = tokens, sessions = sessionOne :: spare)
        val cap = UserMoveDocument.encode(document.copy(refreshTokens = tokens.drop(30), sessions = List(sessionOne))).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(
          shaped.document.refreshTokens == tokens.drop(30),
          shaped.document.sessions == List(sessionOne),
          shaped.leftOut == Map(LeftOut.SessionOverCap -> 8000, LeftOut.TokenOverCap -> 30),
        )
      },
      test("a user with a few hundred tokens and thousands of sessions keeps every token") {
        val held = (0 until 500).toList.map(n => spareSession(10000 + n, expiresIn = 5000L + n))
        val tokens = held.zipWithIndex.map((session, n) => in(session)(tokenAt(n, s"family-$n", n.toLong)))
        val spare = (0 until 7500).toList.map(n => spareSession(n, expiresIn = 1000L + n))
        val document = bare.copy(refreshTokens = tokens, sessions = held ++ spare)
        val shaped = MoveShape.shape(document, knowsAll, Cap).get
        assertTrue(
          UserMoveDocument.encode(document).length > Cap,
          UserMoveDocument.encode(shaped.document).length <= Cap,
          shaped.document.refreshTokens == tokens,
          held.forall(shaped.document.sessions.contains),
          !shaped.leftOut.contains(LeftOut.TokenOverCap),
          shaped.leftOut(LeftOut.SessionOverCap) == document.sessions.size - shaped.document.sessions.size,
        )
      },
      test("with every refresh token gone and the document still over the cap, the sessions that are left go, the closest to expiry first") {
        val nearest = sessionTwo // idle in half an hour: the earlier of its two expiries
        val later = sessionOne.copy(publicId = "v1.kz-1.later", id = Chunk.fill(32)(78.toByte), idleExpiresAt = Some(now.plusSeconds(7200)))
        val sessions = List(sessionOne, nearest, later)
        // a token was issued in each of them, so none is spare
        val tokens = sessions.zipWithIndex.map((session, n) => in(session)(tokenAt(n, s"family-$n", n.toLong)))
        val document = bare.copy(refreshTokens = tokens, sessions = sessions)
        val cap = UserMoveDocument.encode(document.copy(refreshTokens = Nil, sessions = List(sessionOne, later))).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        // the session with no idle window and the one with the later idle expiry stay: the nearer expiry is the one given up
        assertTrue(
          shaped.document.refreshTokens.isEmpty,
          shaped.document.sessions.map(_.publicId).toSet == Set(sessionOne.publicId, later.publicId),
          shaped.leftOut(LeftOut.SessionOverCap) == 1,
          shaped.leftOut(LeftOut.TokenOverCap) == 3,
          UserMoveDocument.encode(shaped.document).length <= cap,
          // one byte less and the next goes as well
          MoveShape.shape(document, knowsAll, cap - 1).get.leftOut(LeftOut.SessionOverCap) == 2,
        )
      },
      test("a session a refresh token was issued in is given up only when the refresh tokens alone cannot make the document fit") {
        val families = (0 until 40).toList.map(n => in(sessionOne)(tokenAt(n, s"family-$n", n.toLong)))
        val document = bare.copy(refreshTokens = families, sessions = List(sessionOne))
        val cap = UserMoveDocument.encode(document.copy(refreshTokens = families.drop(30))).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(shaped.document.sessions == List(sessionOne), shaped.leftOut == Map(LeftOut.TokenOverCap -> 30))
      },
      test("the rows a storage did not read are counted with those left out, under the same reasons") {
        val tokens = (0 until 40).toList.map(n => tokenAt(n, s"family-$n", n.toLong))
        val document = tokensOnly.copy(refreshTokens = tokens)
        val cap = UserMoveDocument.encode(document.copy(refreshTokens = tokens.drop(30))).length
        val rows = MoveShape.MoveRows(
          document = document,
          notRead = Map(LeftOut.TokenOverCap -> 66000, LeftOut.SessionOverCap -> 7, LeftOut.UserAgentOverCap -> 0),
        )
        val shaped = MoveShape.shape(rows, knowsAll, cap).get
        val whole = MoveShape.unusable(rows, knowsAll)
        assertTrue(
          shaped.document.refreshTokens == tokens.drop(30),
          shaped.leftOut == Map(LeftOut.TokenOverCap -> 66030, LeftOut.SessionOverCap -> 7),
          whole.document == document,
          whole.leftOut == Map(LeftOut.TokenOverCap -> 66000, LeftOut.SessionOverCap -> 7),
        )
      },
      test("is none when the document is over the cap with no refresh token and no session, whatever is left out") {
        val huge = documentOne.copy(
          user = documentOne.user.copy(claims = Json.Obj("note" -> Json.Str("x" * (Cap + 1)))),
          sessions = Nil,
        )
        assertTrue(MoveShape.shape(huge, knowsAll, Cap).isEmpty)
      },
      test("is none when the document is over the cap with no refresh token at all, whatever is left out") {
        val huge = documentOne.copy(user = documentOne.user.copy(claims = Json.Obj("note" -> Json.Str("x" * (Cap + 1)))))
        assertTrue(MoveShape.shape(huge, knowsAll, Cap).isEmpty)
      },
      test("what is over the cap is judged after what cannot be used is left out") {
        val families = (0 until 40).toList.map(n => tokenAt(n, s"family-$n", n.toLong))
        val document = documentUnusable.copy(refreshTokens = documentUnusable.refreshTokens ++ families)
        val cap = UserMoveDocument.encode(MoveShape.unusable(document, knowsAll).document).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(!shaped.leftOut.contains(LeftOut.TokenOverCap), shaped.leftOut(LeftOut.TokenUnknownClient) == 1)
      },
    ),
    suite("remembered devices")(
      test(
        "two thousand devices over the cap are left out before any token or session, the fewest that make it fit, spare ones before those of a session",
      ) {
        val spare = (0 until 2000).toList.map(n => spareAgent(n, lastUsed = n.toLong + 1))
        val document = documentOne.copy(userAgents = documentOne.userAgents ++ spare)
        val shaped = MoveShape.shape(document, knowsAll, Cap).get
        val kept = shaped.document.userAgents
        val keptSpare = kept.filterNot(agent => inUse.contains(agent.id))
        val left = document.userAgents.filterNot(agent => kept.exists(_.id == agent.id))
        assertTrue(
          UserMoveDocument.encode(document).length > Cap,
          UserMoveDocument.encode(shaped.document).length <= Cap,
          // devices went, and only they
          shaped.leftOut == Map(LeftOut.UserAgentOverCap -> left.size),
          left.nonEmpty,
          shaped.document.refreshTokens == document.refreshTokens,
          shaped.document.sessions == document.sessions,
          // the devices of the sessions stay, and so do the most recently used of the others: the least recently used went first
          documentOne.userAgents.filter(agent => inUse.contains(agent.id)).forall(agent => kept.exists(_.id == agent.id)),
          keptSpare.map(_.expiresAt).min.isAfter(left.map(_.expiresAt).max),
          // the fewest: one device more would not have fit
          UserMoveDocument.encode(shaped.document.copy(userAgents = kept :+ left.maxBy(_.expiresAt))).length > Cap,
        )
      },
      test("eight thousand devices go whole when the document fits without any, and the tokens and sessions are not touched") {
        val spare = (0 until 8000).toList.map(n => spareAgent(n, lastUsed = n.toLong + 1))
        val document = documentOne.copy(userAgents = documentOne.userAgents ++ spare)
        val shaped = MoveShape.shape(document, knowsAll, Cap).get
        assertTrue(
          UserMoveDocument.encode(document).length > 2 * Cap,
          UserMoveDocument.encode(shaped.document).length <= Cap,
          shaped.document.refreshTokens == document.refreshTokens,
          shaped.document.sessions == document.sessions,
          !shaped.leftOut.contains(LeftOut.TokenOverCap),
          !shaped.leftOut.contains(LeftOut.SessionOverCap),
          shaped.leftOut(LeftOut.UserAgentOverCap) + shaped.document.userAgents.size == document.userAgents.size,
          shaped.document.userAgents.nonEmpty,
          documentOne.userAgents.filter(agent => inUse.contains(agent.id)).forall(agent => shaped.document.userAgents.exists(_.id == agent.id)),
        )
      },
      test("a device no session belongs to goes before one a session belongs to, whatever it was last used, and the least recently used first") {
        val oldest = agentOne.copy(id = UUID.fromString("0198e5a0-0000-7000-8000-0000000000d1"), expiresAt = now.plusSeconds(1))
        val older = spareAgent(1, lastUsed = 10)
        val newer = spareAgent(2, lastUsed = 20)
        // the oldest device is the one of the session; the two others are spare
        val withSession = sessionOne.copy(userAgentId = oldest.id)
        val document = documentOne.copy(userAgents = List(oldest, older, newer), sessions = List(withSession), refreshTokens = Nil)
        val withoutOlder = document.copy(userAgents = List(oldest, newer))
        val withoutBoth = document.copy(userAgents = List(oldest))
        val one = MoveShape.shape(document, knowsAll, UserMoveDocument.encode(withoutOlder).length).get
        val two = MoveShape.shape(document, knowsAll, UserMoveDocument.encode(withoutBoth).length).get
        assertTrue(
          one.document.userAgents.map(_.id) == List(oldest.id, newer.id),
          one.leftOut == Map(LeftOut.UserAgentOverCap -> 1),
          two.document.userAgents.map(_.id) == List(oldest.id),
          two.leftOut == Map(LeftOut.UserAgentOverCap -> 2),
        )
      },
      test(
        "devices are given up whole, then the tokens: with every device gone and the document still over the cap, tokens go and the devices are counted",
      ) {
        val spare = (0 until 5).toList.map(n => spareAgent(n, lastUsed = n.toLong + 1))
        val families = (0 until 40).toList.map(n => tokenAt(n, s"family-$n", n.toLong))
        val document = documentOne.copy(userAgents = documentOne.userAgents ++ spare, refreshTokens = families, sessions = Nil)
        val cap = UserMoveDocument.encode(document.copy(userAgents = Nil, refreshTokens = families.drop(30))).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(
          shaped.document.userAgents.isEmpty,
          shaped.leftOut(LeftOut.UserAgentOverCap) == document.userAgents.size,
          shaped.leftOut(LeftOut.TokenOverCap) == 30,
        )
      },
    ),
    suite("bounds")(
      test("every collection of the move document has a bound, so that a collection added to it must be given one") {
        val collections = classOf[UserMoveDocument].getDeclaredFields.toList
          .filter(field => classOf[scala.collection.Iterable[?]].isAssignableFrom(field.getType))
          .map(_.getName)
        assertTrue(
          collections.nonEmpty,
          collections.toSet == MoveShape.Bounds.keySet,
          MoveShape.Bounds.values.forall:
            case MoveShape.Bound.Limited(why) => why.nonEmpty
            case MoveShape.Bound.Trimmed(_) => true,
          // a trimmed collection is counted under a code of its own
          MoveShape.Bounds.values.collect { case MoveShape.Bound.Trimmed(leftOut) => leftOut.code }.toSet ==
            Set("token_over_cap", "session_over_cap", "user_agent_over_cap"),
        )
      },
    ),
  )
