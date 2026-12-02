package versola.oauth.handoff

import versola.auth.TestEnvConfig
import versola.oauth.client.CentralSyncTokenService
import versola.util.{Base64, ConfigSnapshot, CoreConfig, EcKeyPair, JWT, SecureRandom, SecurityService}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*
import zio.test.TestAspect.silentLogging

import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.interfaces.{ECPrivateKey, ECPublicKey, RSAPublicKey}
import java.security.spec.ECGenParameterSpec

/** The cells an auth knows (versolauth/versola#1050): what central lists, and what an auth with no cell id never asks. */
object CellRegistrySpec extends ZIOSpecDefault:

  private val kz1 = TestEnvConfig.authKeyPair
  private val kz2 = TestEnvConfig.anotherCellKeyPair

  private def generateEc(keyId: String): EcKeyPair =
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(ECGenParameterSpec("secp256r1"))
    val pair = generator.generateKeyPair()
    EcKeyPair(keyId, pair.getPublic.asInstanceOf[ECPublicKey], pair.getPrivate.asInstanceOf[ECPrivateKey])

  private val handoff1 = generateEc("handoff-1")
  private val handoff2 = generateEc("handoff-2")

  private def info(id: String, keys: List[Json.Obj], handoffKeys: List[Json.Obj] = Nil) =
    CellInfo(id = id, state = "open", weight = 100, regionId = "kz", publicKeys = keys, handoffKeys = handoffKeys)

  private def source(cells: Vector[CellInfo], own: Option[CellSyncClient.OwnHandoffKey] = None): UIO[(CellSyncClient, Ref[Int])] =
    Ref.make(0).map: calls =>
      val client = new CellSyncClient:
        override def getAll = calls.update(_ + 1).as(CellSyncClient.Cells(cells, own))
      (client, calls)

  private def registry(config: CoreConfig, cells: Vector[CellInfo], own: Option[CellSyncClient.OwnHandoffKey] = None) =
    for
      (client, calls) <- source(cells, own)
      made <- CellRegistry.make(isCell = config.cellId.isDefined, source = client, config = config)
    yield (made, calls)

  private val cells = Vector(
    info("kz-1", List(kz1.toPublicJwk)),
    info("kz-2", List(kz2.toPublicJwk)),
  )

  def spec = suite("CellRegistry")(
    test("keys by cell: the keys a seal from the cell is verified with, and the key a seal for it is encrypted to") {
      for
        (made, _) <- registry(TestEnvConfig.cellCoreConfig, cells)
        keys <- made.keysOf("kz-2")
        encryption <- made.encryptionKeyOf("kz-2")
        other <- made.encryptionKeyOf("kz-1")
      yield assertTrue(
        keys.map(_.keys.getKeys.size) == Some(1),
        keys.map(_.active.id) == Some(kz2.keyId),
        encryption.map(_.getModulus) == Some(kz2.publicKey.getModulus),
        other.map(_.getModulus) == Some(kz1.publicKey.getModulus),
      )
    },
    test("a cell central does not list has no keys") {
      for
        (made, _) <- registry(TestEnvConfig.cellCoreConfig, cells)
        keys <- made.keysOf("kz-9")
        encryption <- made.encryptionKeyOf("kz-9")
      yield assertTrue(keys.isEmpty, encryption.isEmpty)
    },
    test("two keys while one is being replaced: both verify, the first is the one to encrypt to") {
      val replaced = TestEnvConfig.impostorKeyPair.copy(keyId = "kz-2-next")
      for
        (made, _) <- registry(TestEnvConfig.cellCoreConfig, Vector(info("kz-2", List(kz2.toPublicJwk, replaced.toPublicJwk))))
        keys <- made.keysOf("kz-2")
        encryption <- made.encryptionKeyOf("kz-2")
      yield assertTrue(
        keys.map(_.keys.getKeys.size) == Some(2),
        keys.exists(_.keys.getKeyByKeyId("kz-2-next") != null),
        encryption.map(_.getModulus) == Some(kz2.publicKey.getModulus),
      )
    },
    test("a cell with no key, or with only a key that is not a public RSA key, has none: nothing is sealed for it, nothing opened from it") {
      val privateJwk = Json.Obj(kz2.toPublicJwk.fields ++ Chunk("d" -> Json.Str("AQAB")))
      val ec = Json.Obj(
        "kty" -> Json.Str("EC"),
        "crv" -> Json.Str("P-256"),
        "x" -> Json.Str("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
        "y" -> Json.Str("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
        "kid" -> Json.Str("ec"),
      )
      val noKid = Json.Obj(kz2.toPublicJwk.fields.filterNot(_._1 == "kid"))
      for
        (made, _) <- registry(
          TestEnvConfig.cellCoreConfig,
          Vector(info("none", Nil), info("private", List(privateJwk)), info("ec", List(ec)), info("no-kid", List(noKid))),
        )
        results <- ZIO.foreach(List("none", "private", "ec", "no-kid"))(cell => made.keysOf(cell).zip(made.encryptionKeyOf(cell)))
        all <- made.all
      yield assertTrue(results.forall(_ == (None, None)), all.map(_.id).toSet == Set("none", "private", "ec", "no-kid"))
    },
    test("the first key of the list is the one to encrypt to even when it is the one that is unusable") {
      val ec = Json.Obj(
        "kty" -> Json.Str("EC"),
        "crv" -> Json.Str("P-256"),
        "x" -> Json.Str("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
        "y" -> Json.Str("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
        "kid" -> Json.Str("ec"),
      )
      for
        (made, _) <- registry(TestEnvConfig.cellCoreConfig, Vector(info("kz-2", List(ec, kz2.toPublicJwk))))
        encryption <- made.encryptionKeyOf("kz-2")
        keys <- made.keysOf("kz-2")
      yield assertTrue(encryption.isEmpty, keys.exists(_.keys.getKeyByKeyId(kz2.keyId) != null))
    },
    suite("the keys of a handoff seal")(
      test("the ES256 keys of a cell, listed by central, are the keys a seal from it is verified with; the RSA keys are another list") {
        for
          (made, _) <- registry(
            TestEnvConfig.cellCoreConfig,
            Vector(info("kz-2", List(kz2.toPublicJwk), handoffKeys = List(handoff2.toPublicJwk)), info("kz-3", List(kz1.toPublicJwk))),
          )
          keys <- made.handoffKeysOf("kz-2")
          none <- made.handoffKeysOf("kz-3")
          unknown <- made.handoffKeysOf("kz-9")
        yield assertTrue(
          keys.map(_.keys.getKeys.size) == Some(1),
          keys.map(_.active.id) == Some(handoff2.keyId),
          keys.flatMap(_.active.algorithm) == Some(JWT.Algorithm.ES256),
          none.isEmpty,
          unknown.isEmpty,
        )
      },
      test("what is not a public EC P-256 key with a kid is left out, and does not fail the sync nor hide the keys beside it") {
        val rsa = kz2.toPublicJwk
        val privateEc = Json.Obj(handoff2.toPublicJwk.fields ++ Chunk("d" -> Json.Str("AQAB")))
        val noKid = Json.Obj(handoff2.toPublicJwk.fields.filterNot(_._1 == "kid"))
        val p384 = Json.Obj(
          "kty" -> Json.Str("EC"),
          "crv" -> Json.Str("P-384"),
          "x" -> Json.Str("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEUf83OJ3D2xF1Bg8vub9tL"),
          "y" -> Json.Str("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0x_FEzRu9m36HLN_tue659"),
          "kid" -> Json.Str("p384"),
        )
        val garbage = Json.Obj("kty" -> Json.Str("EC"))
        for
          (made, _) <- registry(
            TestEnvConfig.cellCoreConfig,
            Vector(
              info("rsa", Nil, handoffKeys = List(rsa)),
              info("private", Nil, handoffKeys = List(privateEc)),
              info("no-kid", Nil, handoffKeys = List(noKid)),
              info("p384", Nil, handoffKeys = List(p384)),
              info("garbage", Nil, handoffKeys = List(garbage)),
              info("mixed", Nil, handoffKeys = List(rsa, garbage, handoff2.toPublicJwk)),
            ),
          )
          results <- ZIO.foreach(List("rsa", "private", "no-kid", "p384", "garbage"))(made.handoffKeysOf)
          mixed <- made.handoffKeysOf("mixed")
          all <- made.all
        yield assertTrue(
          results.forall(_.isEmpty),
          mixed.map(_.keys.getKeys.size) == Some(1),
          mixed.map(_.active.id) == Some(handoff2.keyId),
          all.size == 6,
        )
      },
      test("two keys while one is being replaced: both verify") {
        val next = generateEc("next")
        for
          (made, _) <- registry(TestEnvConfig.cellCoreConfig, Vector(info("kz-2", Nil, handoffKeys = List(handoff2.toPublicJwk, next.toPublicJwk))))
          keys <- made.handoffKeysOf("kz-2")
        yield assertTrue(keys.map(_.keys.getKeys.size) == Some(2), keys.exists(_.keys.getKeyByKeyId("next") != null))
      },
      test("this cell's own signing key is what central gave it, and none when it gave none") {
        val own = CellSyncClient.OwnHandoffKey(handoff1.keyId, handoff1.privateKey)
        for
          (withOwn, _) <- registry(TestEnvConfig.cellCoreConfig, cells, own = Some(own))
          (without, _) <- registry(TestEnvConfig.cellCoreConfig, cells)
          given_ <- withOwn.ownHandoffKey
          absent <- without.ownHandoffKey
        yield assertTrue(
          given_.map(_.keyId) == Some(handoff1.keyId),
          given_.map(_.privateKey) == Some(handoff1.privateKey),
          // never printed
          !given_.get.toString.contains(handoff1.privateKey.toString),
          absent.isEmpty,
        )
      },
      test("an auth that is no cell has no signing key, and knows no handoff keys") {
        for
          (made, _) <- registry(TestEnvConfig.coreConfig, cells, own = Some(CellSyncClient.OwnHandoffKey(handoff1.keyId, handoff1.privateKey)))
          own <- made.ownHandoffKey
          keys <- made.handoffKeysOf("kz-2")
        yield assertTrue(own.isEmpty, keys.isEmpty)
      },
    ),
    test("an auth with no cell id never asks central for the cells, and knows none") {
      for
        (made, calls) <- registry(TestEnvConfig.coreConfig, cells)
        keys <- made.keysOf("kz-2")
        encryption <- made.encryptionKeyOf("kz-2")
        all <- made.all
        asked <- calls.get
      yield assertTrue(keys.isEmpty, encryption.isEmpty, all.isEmpty, asked == 0)
    },
    test("after a miss the cells are read again, but not more often than MissRefreshEvery, however often a cell is missed") {
      for
        (client, calls) <- source(cells)
        made <- CellRegistry.make(isCell = true, source = client, config = TestEnvConfig.cellCoreConfig)
        atStart <- calls.get
        _ <- TestClock.adjust(1.minute)
        afterInterval <- calls.get
        _ <- made.refreshAfterMiss
        once <- calls.get
        _ <- ZIO.foreachDiscard(1 to 20)(_ => made.refreshAfterMiss)
        stillOnce <- calls.get
        _ <- TestClock.adjust(CellRegistry.MissRefreshEvery)
        _ <- made.refreshAfterMiss
        again <- calls.get
      yield assertTrue(once == afterInterval + 1, stillOnce == once, again == once + 1, atStart == 1)
    },
    test("an auth with no cell id reads nothing after a miss either") {
      for
        (client, calls) <- source(cells)
        made <- CellRegistry.make(isCell = false, source = client, config = TestEnvConfig.coreConfig)
        _ <- made.refreshAfterMiss *> made.refresh
        asked <- calls.get
      yield assertTrue(asked == 0)
    },
    test("a cell reads them once at start, and again on the configuration interval") {
      for
        (client, calls) <- source(cells)
        made <- CellRegistry.make(isCell = true, source = client, config = TestEnvConfig.cellCoreConfig)
        atStart <- calls.get
        _ <- TestClock.adjust(TestEnvConfig.cellCoreConfig.configurationCacheRefreshInterval + 1.second)
        _ <- calls.get.repeatWhile(_ < 2).timeout(5.seconds)
        later <- calls.get
      yield assertTrue(atStart == 1, later >= 2)
    },
  ).provide(Scope.default) @@ silentLogging

/** What central answers `/configuration/cells/sync` with, as an auth reads it. */
object CellSyncClientSpec extends ZIOSpecDefault:

  private def tokenService(client: Client, through: ConfigSnapshot = ConfigSnapshot.disabled): CentralSyncTokenService = new CentralSyncTokenService:
    override def getToken: UIO[String] = ZIO.dieMessage("Unused in test")
    override def liveRequest(request: Request): ZIO[Scope, Throwable, Response] = client.request(request)
    override def syncRequest(request: Request): ZIO[Scope, Throwable, Response] = through.through(request)(client.request(request))

  private val ownPair =
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(ECGenParameterSpec("secp256r1"))
    val pair = generator.generateKeyPair()
    EcKeyPair("2026-12-02_10-00-01-0000a1", pair.getPublic.asInstanceOf[ECPublicKey], pair.getPrivate.asInstanceOf[ECPrivateKey])

  private def cell(jwk: Json.Obj, handoff: Json.Obj) = Json.Obj(
    "id" -> Json.Str("kz-2"),
    "state" -> Json.Str("open"),
    "weight" -> Json.Num(100),
    "regionId" -> Json.Str("kz"),
    "publicKeys" -> Json.Arr(jwk),
    "handoffKeys" -> Json.Arr(handoff),
  )

  /** central's `handoffKey`: the PKCS#8 bytes of the private key, encrypted to the key the caller proved itself with. */
  private def handoffKey(security: SecurityService, keyId: String, bytes: Array[Byte], to: RSAPublicKey): UIO[Json.Obj] =
    security.encryptRsaHybrid(bytes, to).orDie.map: encrypted =>
      Json.Obj("keyId" -> Json.Str(keyId), "privateKey" -> Json.Str(Base64.urlEncode(encrypted)))

  private def answering(body: Json, status: Status = Status.Ok) =
    TestClient.addRoutes(Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json(body.toJson).status(status))).toRoutes)

  def spec = suite("CellSyncClient")(
    test("asks central's cells sync endpoint and reads the cells with their keys, and none of this cell's own when central sends none") {
      val jwk = TestEnvConfig.anotherCellKeyPair.toPublicJwk
      val handoff = ownPair.toPublicJwk
      for
        security <- ZIO.service[SecurityService]
        seen <- Ref.make(Option.empty[Request])
        body = Json.Obj("cells" -> Json.Arr(cell(jwk, handoff)))
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](request => seen.set(Some(request)).as(Response.json(body.toJson))).toRoutes)
        client <- ZIO.service[Client]
        read <- CellSyncClient.Impl(TestEnvConfig.cellCoreConfig, tokenService(client), security).getAll
        request <- seen.get.someOrFail(RuntimeException("no request captured"))
      yield assertTrue(
        request.method == Method.GET,
        request.url.path.segments.toList == List("configuration", "cells", "sync"),
        read.cells == Vector(
          CellInfo(id = "kz-2", state = "open", weight = 100, regionId = "kz", publicKeys = List(jwk), handoffKeys = List(handoff)),
        ),
        read.handoffKey.isEmpty,
      )
    },
    test("decrypts this cell's own handoff key with the private key of the auth, as a P-256 key") {
      for
        security <- ZIO.service[SecurityService]
        sent <- handoffKey(security, ownPair.keyId, ownPair.privateKey.getEncoded, TestEnvConfig.authKeyPair.publicKey)
        _ <- answering(Json.Obj("cells" -> Json.Arr(cell(TestEnvConfig.anotherCellKeyPair.toPublicJwk, ownPair.toPublicJwk)), "handoffKey" -> sent))
        client <- ZIO.service[Client]
        read <- CellSyncClient.Impl(TestEnvConfig.cellCoreConfig, tokenService(client), security).getAll
      yield assertTrue(
        read.handoffKey.map(_.keyId) == Some(ownPair.keyId),
        read.handoffKey.map(_.privateKey.getEncoded.toList) == Some(ownPair.privateKey.getEncoded.toList),
        !read.handoffKey.get.toString.contains(Base64.urlEncode(ownPair.privateKey.getEncoded)),
      )
    },
    test("a handoff key that cannot be read is no key, and does not fail the cells: encrypted to another key, not a key, or not P-256") {
      val generator = KeyPairGenerator.getInstance("EC")
      generator.initialize(ECGenParameterSpec("secp384r1"))
      val p384 = generator.generateKeyPair().getPrivate
      def read(security: SecurityService, sent: Json.Obj) =
        for
          _ <- answering(Json.Obj("cells" -> Json.Arr(cell(TestEnvConfig.anotherCellKeyPair.toPublicJwk, ownPair.toPublicJwk)), "handoffKey" -> sent))
          client <- ZIO.service[Client]
          cells <- CellSyncClient.Impl(TestEnvConfig.cellCoreConfig, tokenService(client), security).getAll
        yield cells
      for
        security <- ZIO.service[SecurityService]
        another <-
          handoffKey(security, ownPair.keyId, ownPair.privateKey.getEncoded, TestEnvConfig.impostorKeyPair.publicKey).flatMap(read(security, _))
        notAKey <- handoffKey(security, ownPair.keyId, "not a key".getBytes, TestEnvConfig.authKeyPair.publicKey).flatMap(read(security, _))
        other <- handoffKey(security, ownPair.keyId, p384.getEncoded, TestEnvConfig.authKeyPair.publicKey).flatMap(read(security, _))
        notBase64 <- read(security, Json.Obj("keyId" -> Json.Str("k"), "privateKey" -> Json.Str("not base64!")))
      yield assertTrue(
        List(another, notAKey, other, notBase64).forall(cells => cells.handoffKey.isEmpty && cells.cells.size == 1),
      )
    } @@ silentLogging,
    test("the stored snapshot holds the private key only as central sent it, encrypted") {
      for
        security <- ZIO.service[SecurityService]
        sent <- handoffKey(security, ownPair.keyId, ownPair.privateKey.getEncoded, TestEnvConfig.authKeyPair.publicKey)
        _ <- answering(Json.Obj("cells" -> Json.Arr(cell(TestEnvConfig.anotherCellKeyPair.toPublicJwk, ownPair.toPublicJwk)), "handoffKey" -> sent))
        client <- ZIO.service[Client]
        stored <- Ref.make(List.empty[ConfigSnapshot.Record])
        repository = new ConfigSnapshot.Repository:
          override def find(key: String) = stored.get.map(_.find(_.key == key))
          override def save(record: ConfigSnapshot.Record) = stored.update(record :: _)
        snapshot <- ConfigSnapshot.make(repository, TestEnvConfig.cellCoreConfig.central.snapshotKey)
        read <- CellSyncClient.Impl(TestEnvConfig.cellCoreConfig, tokenService(client, snapshot), security).getAll
        // written by a fiber of its own, after the answer is handed on
        records <- stored.get.repeatUntil(_.nonEmpty)
        body = records.headOption.map(record => String(record.body, StandardCharsets.UTF_8)).getOrElse("")
        pkcs8 = ownPair.privateKey.getEncoded
      yield assertTrue(
        read.handoffKey.isDefined,
        records.size == 1,
        body.contains(sent.get("privateKey").flatMap(_.asString).get),
        !body.contains(Base64.urlEncode(pkcs8)),
        !body.contains(java.util.Base64.getEncoder.encodeToString(pkcs8)),
        // the scalar itself, in either of the places a JWK would write it
        !body.contains(Base64.urlEncode(ownPair.privateKey.getS.toByteArray)),
      )
    },
    test("fails, rather than reading no cells, when central refuses or answers something else") {
      for
        security <- ZIO.service[SecurityService]
        _ <- TestClient.addRoutes(Handler.fromFunctionZIO[Request](_ => ZIO.succeed(Response.json("{}").status(Status.Unauthorized))).toRoutes)
        client <- ZIO.service[Client]
        result <- CellSyncClient.Impl(TestEnvConfig.cellCoreConfig, tokenService(client), security).getAll.either
      yield assertTrue(result.isLeft)
    },
  ).provide(TestClient.layer, SecureRandom.live, SecurityService.live) @@ silentLogging
