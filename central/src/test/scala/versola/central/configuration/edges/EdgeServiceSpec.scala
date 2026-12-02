package versola.central.configuration.edges

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.tenants.TenantId
import versola.util.http.{AccessLogPolicy, InboundPolicy, OverloadPolicy, RateLimitDimension, RateLimitPolicies, RateLimitPolicy, RateLimitWindow}
import versola.util.{ReloadingCache, RsaKeyPair}
import zio.json.ast.Json
import zio.test.*
import zio.{Exit, Ref, UIO, Unsafe, ZIO}

import java.security.KeyPairGenerator
import java.security.interfaces.{RSAPrivateKey, RSAPublicKey}

object EdgeServiceSpec extends ZIOSpecDefault, ZIOStubs:

  val edgeId = EdgeId("edge-1")
  val edge2Id = EdgeId("edge-2")
  val tenant1 = TenantId("tenant-1")
  val tenant2 = TenantId("tenant-2")

  // Sample key pair for testing
  val testKeyPair: RsaKeyPair =
    val gen = KeyPairGenerator.getInstance("RSA")
    gen.initialize(2048)
    val pair = gen.generateKeyPair()
    RsaKeyPair(
      keyId = "2026-04-29_18-30-00",
      publicKey = pair.getPublic.asInstanceOf[RSAPublicKey],
      privateKey = pair.getPrivate.asInstanceOf[RSAPrivateKey],
    )

  val testJwk: Json.Obj = testKeyPair.toPublicJwk

  class Env(initial: Vector[EdgeRecord] = Vector.empty):
    val repository = stub[EdgeRepository]
    val security = stub[versola.util.SecurityService]
    val cache: ReloadingCache[Vector[EdgeRecord]] =
      ReloadingCache(Unsafe.unsafe(Ref.unsafe.make(initial)(using _)))
    val service = EdgeService.Impl(cache, repository, security)

  def record(id: EdgeId, key: Option[Json.Obj], oldKey: Option[Json.Obj]): EdgeRecord =
    EdgeRecord(
      id = id,
      publicKey = key,
      oldPublicKey = oldKey,
      requireDpopNonce = true,
      overloadPolicy = None,
      accessLogPolicy = None,
      rateLimitPolicies = None,
      policyMeta = None,
      groupId = EdgeGroup.DefaultId,
      groupKind = EdgeGroupKind.FirstParty,
      publicUrl = None,
    )

  def spec = suite("EdgeService")(
    suite("a write is visible to find at once")(
      test("registerEdge: the new edge is known, and a failed write leaves the cache alone") {
        val env = Env()
        val created = record(edgeId, Some(testJwk), None)
        for
          _ <- env.security.generateRsaKeyPair.succeedsWith(testKeyPair)
          _ <- env.repository.createEdge.failsWith(RuntimeException("down"))
          failed <- env.service.registerEdge(edgeId, EdgeGroup.DefaultId, None).either
          unknown <- env.service.find(edgeId)
          _ <- env.repository.createEdge.succeedsWith(())
          _ <- env.repository.getAll.succeedsWith(Vector(created))
          _ <- env.service.registerEdge(edgeId, EdgeGroup.DefaultId, None)
          known <- env.service.find(edgeId)
        yield assertTrue(failed.isLeft, unknown.isEmpty, env.repository.getAll.calls.size == 1, known.contains(created))
      },
      test("registerEdgeWithoutKey: the new edge is known, with no key") {
        val env = Env()
        val created = record(edgeId, None, None)
        for
          _ <- env.repository.createEdge.succeedsWith(())
          _ <- env.repository.getAll.succeedsWith(Vector(created))
          _ <- env.service.registerEdgeWithoutKey(edgeId, EdgeGroup.DefaultId, None)
          known <- env.service.find(edgeId)
        yield assertTrue(known.exists(!_.hasSigningKey))
      },
      test("setSigningKey: the key verifies at once, and nothing is refreshed when the edge had a key already") {
        val env = Env(Vector(record(edgeId, None, None)))
        for
          _ <- env.repository.setPublicKey.returnsZIO(_ => ZIO.succeed(false))
          refused <- env.service.setSigningKey(edgeId, testJwk)
          still <- env.service.find(edgeId)
          _ <- env.repository.setPublicKey.returnsZIO(_ => ZIO.succeed(true))
          _ <- env.repository.getAll.succeedsWith(Vector(record(edgeId, Some(testJwk), None)))
          set <- env.service.setSigningKey(edgeId, testJwk)
          now <- env.service.find(edgeId)
        yield assertTrue(!refused, still.exists(!_.hasSigningKey), set, now.exists(_.publicKey.contains(testJwk)))
      },
      test("replaceSigningKey: the new key is the key and the one before it the old key") {
        val oldJwk = Json.Obj("kty" -> Json.Str("RSA"), "kid" -> Json.Str("old"))
        val env = Env(Vector(record(edgeId, Some(oldJwk), None)))
        for
          _ <- env.repository.replacePublicKey.succeedsWith(true)
          _ <- env.repository.getAll.succeedsWith(Vector(record(edgeId, Some(testJwk), Some(oldJwk))))
          _ <- env.service.replaceSigningKey(edgeId, testJwk)
          now <- env.service.find(edgeId)
        yield assertTrue(now.exists(_.publicKey.contains(testJwk)), now.exists(_.oldPublicKey.contains(oldJwk)))
      },
      test("rotateEdgeKey: the cache holds the rotated keys") {
        val env = Env(Vector(record(edgeId, Some(Json.Obj()), None)))
        for
          _ <- env.security.generateRsaKeyPair.succeedsWith(testKeyPair)
          _ <- env.repository.rotateEdgeKey.succeedsWith(())
          _ <- env.repository.getAll.succeedsWith(Vector(record(edgeId, Some(testJwk), Some(Json.Obj()))))
          _ <- env.service.rotateEdgeKey(edgeId)
          now <- env.service.find(edgeId)
        yield assertTrue(now.exists(_.publicKey.contains(testJwk)), now.exists(_.oldPublicKey.isDefined))
      },
      test("deleteOldEdgeKey: the removed key stops verifying") {
        val env = Env(Vector(record(edgeId, Some(testJwk), Some(Json.Obj()))))
        for
          _ <- env.repository.deleteOldEdgeKey.succeedsWith(())
          _ <- env.repository.getAll.succeedsWith(Vector(record(edgeId, Some(testJwk), None)))
          _ <- env.service.deleteOldEdgeKey(edgeId)
          now <- env.service.find(edgeId)
        yield assertTrue(now.exists(_.oldPublicKey.isEmpty))
      },
      test("deleteEdge: the edge is unknown at once, the others stay") {
        val env = Env(Vector(record(edgeId, Some(testJwk), None), record(edge2Id, Some(testJwk), None)))
        for
          _ <- env.repository.deleteEdge.succeedsWith(())
          _ <- env.repository.getAll.succeedsWith(Vector(record(edge2Id, Some(testJwk), None)))
          _ <- env.service.deleteEdge(edgeId)
          gone <- env.service.find(edgeId)
          kept <- env.service.find(edge2Id)
        yield assertTrue(gone.isEmpty, kept.isDefined)
      },
      test("deleteEdge: a failed delete leaves the edge known") {
        val env = Env(Vector(record(edgeId, Some(testJwk), None)))
        for
          _ <- env.repository.deleteEdge.failsWith(RuntimeException("down"))
          result <- env.service.deleteEdge(edgeId).either
          known <- env.service.find(edgeId)
        yield assertTrue(result.isLeft, known.isDefined, env.repository.getAll.calls.isEmpty)
      },
      test("setRequireDpopNonce: the cache holds the new value") {
        val env = Env(Vector(record(edgeId, Some(testJwk), None)))
        for
          _ <- env.repository.setRequireDpopNonce.succeedsWith(())
          _ <- env.repository.getAll.succeedsWith(Vector(record(edgeId, Some(testJwk), None).copy(requireDpopNonce = false)))
          _ <- env.service.setRequireDpopNonce(edgeId, false)
          now <- env.service.find(edgeId)
        yield assertTrue(now.exists(!_.requireDpopNonce))
      },
    ),
    test("registerEdge creates edge and returns key pair") {
      val env = Env()
      for
        _ <- env.security.generateRsaKeyPair.succeedsWith(testKeyPair)
        _ <- env.repository.createEdge.succeedsWith(())
        _ <- env.repository.getAll.succeedsWith(Vector.empty)
        keyPair <- env.service.registerEdge(edgeId, EdgeGroup.DefaultId, None)
      yield
        val createCalls = env.repository.createEdge.calls
        assertTrue(
          keyPair.keyId == "2026-04-29_18-30-00",
          keyPair.privateKey == testKeyPair.privateKey,
          keyPair.publicKey == testKeyPair.publicKey,
          createCalls.length == 1,
          createCalls.head._1 == edgeId,
          createCalls.head._4 == EdgeGroup.DefaultId,
        )
    },
    test("rotateEdgeKey updates keys and keeps old key") {
      val env = Env()
      for
        _ <- env.security.generateRsaKeyPair.succeedsWith(testKeyPair)
        _ <- env.repository.rotateEdgeKey.succeedsWith(())
        _ <- env.repository.getAll.succeedsWith(Vector.empty)
        rotatedKey <- env.service.rotateEdgeKey(edgeId)
      yield
        val rotateCalls = env.repository.rotateEdgeKey.calls
        assertTrue(
          rotatedKey.keyId == "2026-04-29_18-30-00",
          rotateCalls.length == 1,
          rotateCalls.head._1 == edgeId,
        )
    },
    test("deleteEdge calls repository deleteEdge") {
      val env = Env()
      for
        _ <- env.repository.deleteEdge.succeedsWith(())
        _ <- env.repository.getAll.succeedsWith(Vector.empty)
        _ <- env.service.deleteEdge(edgeId)
      yield
        val deleteCalls = env.repository.deleteEdge.calls
        assertTrue(
          deleteCalls.length == 1,
          deleteCalls.head == edgeId,
        )
    },
    test("setRequireDpopNonce records the value against the named edge") {
      val env = Env()
      for
        _ <- env.repository.setRequireDpopNonce.succeedsWith(())
        _ <- env.repository.getAll.succeedsWith(Vector.empty)
        _ <- env.service.setRequireDpopNonce(edgeId, false)
      yield assertTrue(env.repository.setRequireDpopNonce.calls == List((edgeId, false)))
    },
    test("patchPolicies hands the repository a change that applies the patch, and refreshes the cache after a write") {
      val env = Env()
      val stored = EdgeRecord(
        edgeId,
        Some(testJwk),
        None,
        requireDpopNonce = true,
        overloadPolicy = None,
        accessLogPolicy = None,
        rateLimitPolicies = None,
        policyMeta = None,
        groupId = EdgeGroup.DefaultId,
        groupKind = EdgeGroupKind.FirstParty,
        publicUrl = None,
      )
      val patch = EdgePoliciesPatch(overload =
        Change.Replace(OverloadPolicy(
          inbound = Some(InboundPolicy(
            maxInFlight = Some(64),
            mode = None,
            continuationShare = None,
            startShare = None,
            retryAfterSeconds = None,
            adaptive = None,
          )),
          outbound = None,
        )),
      )
      for
        _ <- env.repository.patchPolicies.succeedsWith(Some(Right(stored)))
        _ <- env.repository.getAll.succeedsWith(Vector(stored))
        result <- env.service.patchPolicies(edgeId, patch, dryRun = false)
        (id, change) = env.repository.patchPolicies.calls.head
        applied = change(stored)
        cached <- env.service.find(edgeId)
      yield assertTrue(
        result == Some(Right(stored)),
        id == edgeId,
        applied.toOption.flatMap(_.overloadPolicy).exists(_.inbound.exists(_.maxInFlight.contains(64))),
        applied.toOption.flatMap(_.policyMeta).exists(_.get("overload").exists(_.revision == 1)),
        env.repository.getAll.calls.size == 1,
        cached.contains(stored),
      )
    },
    test("a refused patch writes nothing and leaves the cache alone") {
      val env = Env()
      val stored = EdgeRecord(
        edgeId,
        Some(testJwk),
        None,
        requireDpopNonce = true,
        overloadPolicy = None,
        accessLogPolicy = None,
        rateLimitPolicies = None,
        policyMeta = None,
        groupId = EdgeGroup.DefaultId,
        groupKind = EdgeGroupKind.FirstParty,
        publicUrl = None,
      )
      val refused = PolicyPatchError.Conflict(PolicySection.Overload, stored)
      for
        _ <- env.repository.patchPolicies.succeedsWith(Some(Left(refused)))
        result <- env.service.patchPolicies(edgeId, EdgePoliciesPatch(), dryRun = false)
      yield assertTrue(result == Some(Left(refused)), env.repository.getAll.calls.isEmpty)
    },
    test("dryRun answers the record the patch would make and writes nothing") {
      val env = Env()
      val stored = EdgeRecord(
        edgeId,
        Some(testJwk),
        None,
        requireDpopNonce = true,
        overloadPolicy = None,
        accessLogPolicy = None,
        rateLimitPolicies = None,
        policyMeta = None,
        groupId = EdgeGroup.DefaultId,
        groupKind = EdgeGroupKind.FirstParty,
        publicUrl = None,
      )
      val patch = EdgePoliciesPatch(accessLog = Change.Replace(AccessLogPolicy(mode = Some("full"), slowMillis = None, successSampleRate = None)))
      for
        _ <- env.repository.find.succeedsWith(Some(stored))
        result <- env.service.patchPolicies(edgeId, patch, dryRun = true)
      yield assertTrue(
        result.flatMap(_.toOption).flatMap(_.accessLogPolicy).contains(AccessLogPolicy(
          mode = Some("full"),
          slowMillis = None,
          successSampleRate = None,
        )),
        env.repository.patchPolicies.calls.isEmpty,
      )
    },
    test("an edge that does not exist answers None, with and without dryRun") {
      val env = Env()
      for
        _ <- env.repository.find.succeedsWith(None)
        _ <- env.repository.patchPolicies.succeedsWith(None)
        dry <- env.service.patchPolicies(edgeId, EdgePoliciesPatch(), dryRun = true)
        real <- env.service.patchPolicies(edgeId, EdgePoliciesPatch(), dryRun = false)
      yield assertTrue(dry.isEmpty, real.isEmpty)
    },
    test("findFresh reads the repository, not the cache") {
      val env = Env()
      val stored = EdgeRecord(
        edgeId,
        Some(testJwk),
        None,
        requireDpopNonce = true,
        overloadPolicy = None,
        accessLogPolicy = None,
        rateLimitPolicies = None,
        policyMeta = None,
        groupId = EdgeGroup.DefaultId,
        groupKind = EdgeGroupKind.FirstParty,
        publicUrl = None,
      )
      for
        _ <- env.repository.find.succeedsWith(Some(stored))
        fresh <- env.service.findFresh(edgeId)
      yield assertTrue(fresh.contains(stored))
    },
    test("getAllEdges returns edges from cache") {
      val edges = Vector(
        EdgeRecord(
          edge2Id,
          Some(testJwk),
          None,
          requireDpopNonce = true,
          overloadPolicy = None,
          accessLogPolicy = None,
          rateLimitPolicies = None,
          policyMeta = None,
          groupId = EdgeGroup.DefaultId,
          groupKind = EdgeGroupKind.FirstParty,
          publicUrl = None,
        ),
        EdgeRecord(
          edgeId,
          Some(testJwk),
          None,
          requireDpopNonce = true,
          overloadPolicy = None,
          accessLogPolicy = None,
          rateLimitPolicies = None,
          policyMeta = None,
          groupId = EdgeGroup.DefaultId,
          groupKind = EdgeGroupKind.FirstParty,
          publicUrl = None,
        ),
      )
      val env = Env(initial = edges)
      for all <- env.service.getAllEdges
      yield assertTrue(
        all.length == 2,
        all.map(_.id) == Vector(edgeId, edge2Id),
      )
    },
    test("find returns edge from cache") {
      val edges = Vector(EdgeRecord(
        edgeId,
        Some(testJwk),
        None,
        requireDpopNonce = true,
        overloadPolicy = None,
        accessLogPolicy = None,
        rateLimitPolicies = None,
        policyMeta = None,
        groupId = EdgeGroup.DefaultId,
        groupKind = EdgeGroupKind.FirstParty,
        publicUrl = None,
      ))
      val env = Env(initial = edges)
      for
        found <- env.service.find(edgeId)
        notFound <- env.service.find(edge2Id)
      yield assertTrue(
        found.exists(_.id == edgeId),
        notFound.isEmpty,
      )
    },
    test("sync reloads cache from repository") {
      val edges = Vector(EdgeRecord(
        edgeId,
        Some(testJwk),
        None,
        requireDpopNonce = true,
        overloadPolicy = None,
        accessLogPolicy = None,
        rateLimitPolicies = None,
        policyMeta = None,
        groupId = EdgeGroup.DefaultId,
        groupKind = EdgeGroupKind.FirstParty,
        publicUrl = None,
      ))
      val env = Env()
      for
        _ <- env.repository.getAll.succeedsWith(edges)
        _ <- env.service.sync()
        all <- env.service.getAllEdges
      yield assertTrue(
        all == edges,
      )
    },
  )
