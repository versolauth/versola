package versola.user.move

import versola.oauth.client.model.TenantId
import versola.user.move.MoveShape.LeftOut
import versola.user.move.UserMoveRepositorySpec.{documentOne, documentUnusable, knowsAll, now, tokenExpiry}
import versola.util.UnitSpecBase
import zio.Chunk
import zio.json.ast.Json
import zio.test.*

import java.nio.ByteBuffer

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
          shaped.leftOut == Map(LeftOut.RoleUnknownTenant -> 1, LeftOut.ConsentUnknownClient -> 1, LeftOut.TokenUnknownClient -> 1),
        )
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
            Set(LeftOut.RoleUnknownTenant, LeftOut.ConsentUnknownClient, LeftOut.TokenUnknownClient),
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
        val document = documentOne.copy(refreshTokens = families)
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
        val document = documentOne.copy(refreshTokens = List(recent, old, other))
        val cap = UserMoveDocument.encode(document.copy(refreshTokens = List(recent, old))).length
        val shaped = MoveShape.shape(document, knowsAll, cap).get
        assertTrue(shaped.document.refreshTokens.map(_.id).toSet == Set(recent.id, old.id), shaped.leftOut == Map(LeftOut.TokenOverCap -> 1))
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
  )
