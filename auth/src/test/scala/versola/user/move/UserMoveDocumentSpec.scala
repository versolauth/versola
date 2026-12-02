package versola.user.move

import versola.user.move.UserMoveRepositorySpec.{documentOne, documentTwo}
import zio.Chunk
import zio.json.ast.Json
import zio.test.*

/** The digest an export answers with and a completion checks (versolauth/versola#1051): the same for rows that did not change,
  * whatever order a storage returned them in, and another for a change of any travelling row. */
object UserMoveDocumentSpec extends ZIOSpecDefault:

  private val digest = UserMoveDocument.digest

  private val digests = suite("UserMoveDocument.digest")(
    test("is the same for two exports of unchanged rows, and for the rows in another order") {
      val shuffled = documentOne.copy(
        passwords = documentOne.passwords.reverse,
        passkeys = documentOne.passkeys.reverse,
        roles = documentOne.roles.reverse,
        refreshTokens = documentOne.refreshTokens.reverse,
        user = documentOne.user.copy(claims = Json.Obj(documentOne.user.claims.fields.reverse)),
      )
      assertTrue(digest(documentOne) == digest(documentOne), digest(documentOne) == digest(shuffled))
    },
    test("differs when any travelling row changed") {
      val token = documentOne.refreshTokens.head
      val changes = List(
        documentOne.copy(user = documentOne.user.copy(email = Some("other@example.com"))),
        documentOne.copy(user = documentOne.user.copy(claims = Json.Obj())),
        documentOne.copy(passwords = documentOne.passwords.tail),
        documentOne.copy(passwords = documentOne.passwords.map(p => p.copy(salt = Chunk.fill(16)(9.toByte)))),
        documentOne.copy(passkeys = documentOne.passkeys.map(p => p.copy(signatureCounter = p.signatureCounter + 1))),
        documentOne.copy(roles = documentOne.roles.tail),
        documentOne.copy(consents = Nil),
        documentOne.copy(refreshTokens = documentOne.refreshTokens.tail),
        documentOne.copy(refreshTokens = token.copy(scope = List("openid")) :: documentOne.refreshTokens.tail),
        documentOne.copy(moveId = UserMoveRepositorySpec.moveTwo),
        // a session, every column of it, and a device
        documentOne.copy(sessions = documentOne.sessions.tail),
        documentOne.copy(sessions = documentOne.sessions.map(s => s.copy(idleExpiresAt = Some(s.expiresAt)))),
        documentOne.copy(sessions = documentOne.sessions.map(s => s.copy(expiresAt = s.expiresAt.plusSeconds(1)))),
        documentOne.copy(sessions = documentOne.sessions.map(s => s.copy(createdAt = s.createdAt.minusSeconds(1)))),
        documentOne.copy(sessions = documentOne.sessions.map(s => s.copy(publicId = s.publicId + "x"))),
        documentOne.copy(sessions = documentOne.sessions.map(s => s.copy(amr = Json.Obj("otp" -> Json.Obj("at" -> Json.Str("x")))))),
        documentOne.copy(sessions = documentOne.sessions.map(s => s.copy(clients = Nil))),
        documentOne.copy(userAgents = documentOne.userAgents.tail),
        documentOne.copy(userAgents = documentOne.userAgents.map(a => a.copy(raw = Some("other")))),
        // every field of a revocation, and the set of them
        documentOne.copy(revocations = documentOne.revocations.tail),
        documentOne.copy(revocations = documentOne.revocations.map(r => r.copy(expiresAt = r.expiresAt.plusSeconds(1)))),
        documentOne.copy(revocations = documentOne.revocations.map(r => r.copy(issuedBefore = Some(r.expiresAt.minusSeconds(9))))),
        documentOne.copy(revocations = documentOne.revocations.map(r => r.copy(tenantId = Some("tenant-z")))),
        documentOne.copy(revocations = documentOne.revocations.map(r => r.copy(cause = "user_revoked"))),
        documentOne.copy(revocations = documentOne.revocations.map(r => r.copy(key = r.key + "x"))),
      )
      assertTrue(changes.forall(changed => digest(changed) != digest(documentOne)), changes.map(digest).distinct.size == changes.size)
    },
    test("is the same for sessions and devices in another order") {
      assertTrue(
        digest(documentOne) == digest(documentOne.copy(sessions = documentOne.sessions.reverse, userAgents = documentOne.userAgents.reverse)),
      )
    },
    test("is the same for revocations in another order") {
      assertTrue(digest(documentOne) == digest(documentOne.copy(revocations = documentOne.revocations.reverse)))
    },
    test("is base64url of a SHA-256: 43 characters, none of + / =") {
      assertTrue(digest(documentOne).matches("[A-Za-z0-9_-]{43}"))
    },
  )

  /** What a document is checked to be when it is decoded, before anything is asked of the configuration or the storage. */
  val decoding = suite("UserMoveDocument.decode")(
    test("takes a document whose revocations are of kinds this build knows and a `sub:` of its own user") {
      assertTrue(UserMoveDocument.decode(UserMoveDocument.encode(documentOne)) == Right(documentOne))
    },
    test("refuses a document that names a session or a device twice") {
      val twice = documentOne.copy(sessions = documentOne.sessions :+ documentOne.sessions.head)
      val samePublicId = documentOne.copy(sessions = documentOne.sessions :+ documentOne.sessions.head.copy(id = Chunk.fill(32)(1.toByte)))
      val device = documentOne.copy(userAgents = documentOne.userAgents :+ documentOne.userAgents.head)
      assertTrue(
        UserMoveDocument.decode(UserMoveDocument.encode(twice)) == Left(UserMoveDocument.DocumentError.Invalid),
        UserMoveDocument.decode(UserMoveDocument.encode(samePublicId)) == Left(UserMoveDocument.DocumentError.Invalid),
        UserMoveDocument.decode(UserMoveDocument.encode(device)) == Left(UserMoveDocument.DocumentError.Invalid),
      )
    },
    test("refuses a revocation of a kind this build does not know, an empty one, and a `sub:` of another user") {
      def decoded(key: String) =
        UserMoveDocument.decode(UserMoveDocument.encode(documentOne.copy(revocations = List(documentOne.revocations.head.copy(key = key)))))
      assertTrue(
        decoded("xyz:abc") == Left(UserMoveDocument.DocumentError.Invalid),
        decoded("jti:") == Left(UserMoveDocument.DocumentError.Invalid),
        decoded("sub:" + UserMoveRepositorySpec.userTwo) == Left(UserMoveDocument.DocumentError.Invalid),
        decoded("sub:" + UserMoveRepositorySpec.userOne).isRight,
      )
    },
  )

  def spec = suite("UserMoveDocument")(digests, decoding)
