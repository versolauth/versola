package versola.central.configuration.topology

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.edges.{EdgeGroup, EdgeId, EdgeRecord, EdgeRepository}
import versola.util.{DatabaseSpecBase, Secret}
import zio.json.ast.Json
import zio.test.*

import java.time.Instant

trait TopologyRepositorySpec extends DatabaseSpecBase[TopologyRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  val kz = PartitionRecord(PartitionId("topology-spec-kz"))
  val almaty = RegionRecord(RegionId("topology-spec-almaty"), kz.id)
  val astana = RegionRecord(RegionId("topology-spec-astana"), kz.id)

  /** Members in the order Postgres gives a JSONB object back (by length, then by name), so that what is read equals what was written;
    * the keys are not parsed here, whether they are keys is the service's to check. */
  private def jwk(kid: String) = Json.Obj(
    "e" -> Json.Str("AQAB"),
    "n" -> Json.Str(s"modulus-of-$kid"),
    "kid" -> Json.Str(kid),
    "kty" -> Json.Str("RSA"),
  )

  /** The members in the order Postgres gives a JSONB object back, as above. */
  private def handoffKey(cell: CellId, keyId: String) = CellHandoffKey(
    cellId = cell,
    keyId = keyId,
    publicKey = Json.Obj(
      "x" -> Json.Str(s"x-of-$keyId"),
      "y" -> Json.Str(s"y-of-$keyId"),
      "alg" -> Json.Str("ES256"),
      "crv" -> Json.Str("P-256"),
      "kid" -> Json.Str(keyId),
      "kty" -> Json.Str("EC"),
      "use" -> Json.Str("sig"),
    ),
    privateKey = Secret(s"encrypted-private-half-of-$keyId".getBytes),
    createdAt = Instant.parse("2026-12-02T10:00:00Z"),
  )

  val cell = CellRecord(
    id = CellId("topology-spec-1"),
    regionId = almaty.id,
    internalUrl = "http://auth-1.internal:9003",
    mtlsUrl = Some("https://auth-1.internal:9008"),
    trustedCertificates = List("PIN-A", "PIN-B"),
    state = CellState.Open,
    weight = 100,
    publicKeys = List(jwk("cell-key-1"), jwk("cell-key-2")),
  )

  private def edge(env: TopologyRepositorySpec.Env, id: EdgeId) =
    env.edges
      .createEdge(
        id = id,
        publicKeyJwk = None,
        requireDpopNonce = EdgeRecord.DefaultRequireDpopNonce,
        groupId = EdgeGroup.DefaultId,
        publicUrl = None,
      )
      .mapError:
        case failure: Throwable => failure
        case other => RuntimeException(other.toString)

  override def testCases(env: TopologyRepositorySpec.Env) =
    List(
      test("a partition and a region are created once: a second creation reports the one that exists and changes nothing") {
        for
          first <- env.repository.createPartition(kz)
          again <- env.repository.createPartition(kz)
          region <- env.repository.createRegion(almaty)
          // The same id under another partition: the stored region keeps its own.
          other <- env.repository.createPartition(PartitionRecord(PartitionId("topology-spec-other")))
          regionAgain <- env.repository.createRegion(almaty.copy(partitionId = PartitionId("topology-spec-other")))
          partitions <- env.repository.getPartitions
          regions <- env.repository.getRegions
        yield assertTrue(
          first,
          !again,
          region,
          other,
          !regionAgain,
          partitions.filter(_.id.startsWith("topology-spec-")).map(_.id) == Vector(kz.id, PartitionId("topology-spec-other")),
          regions.filter(_.id.startsWith("topology-spec-")) == Vector(almaty),
        )
      },
      test(
        "a cell is stored as it was given, pins and keys in their order, and an update replaces everything but its id and region, the keys included",
      ) {
        val changed = cell.copy(
          regionId = astana.id,
          internalUrl = "http://auth-1b.internal:9003",
          mtlsUrl = None,
          trustedCertificates = List("PIN-C"),
          state = CellState.Draining,
          weight = 0,
          publicKeys = List(jwk("cell-key-3")),
        )
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createRegion(astana)
          created <- env.repository.createCell(cell, handoffKey(cell.id, "key-of-1"))
          again <- env.repository.createCell(cell.copy(weight = 1), handoffKey(cell.id, "key-of-again"))
          stored <- env.repository.getCells
          updated <- env.repository.updateCell(changed)
          afterUpdate <- env.repository.getCells
          missing <- env.repository.updateCell(changed.copy(id = CellId("topology-spec-none")))
        yield assertTrue(
          created,
          !again,
          stored.filter(_.id == cell.id) == Vector(cell),
          updated,
          afterUpdate.filter(_.id == cell.id) == Vector(changed.copy(regionId = almaty.id)),
          !missing,
        )
      },
      test("the public keys of a cell are read back as they were written, one or two, and an update replaces the whole set") {
        val one = cell.copy(id = CellId("topology-spec-keys"), publicKeys = List(jwk("only")))
        val replacing = one.copy(publicKeys = List(jwk("old"), jwk("new")))
        val replaced = one.copy(publicKeys = List(jwk("new")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(one, handoffKey(one.id, "key-of-keys"))
          first <- env.repository.getCells
          _ <- env.repository.updateCell(replacing)
          second <- env.repository.getCells
          _ <- env.repository.updateCell(replaced)
          third <- env.repository.getCells
        yield assertTrue(
          first.filter(_.id == one.id).flatMap(_.publicKeys) == Vector(jwk("only")),
          second.filter(_.id == one.id).flatMap(_.publicKeys) == Vector(jwk("old"), jwk("new")),
          // the set is replaced, not added to
          third.filter(_.id == one.id).flatMap(_.publicKeys) == Vector(jwk("new")),
        )
      },
      test("the handoff key is written with its cell and read back as it was; a second creation of the cell keeps the first key") {
        val first = handoffKey(cell.id, "key-of-first")
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          created <- env.repository.createCell(cell, first)
          again <- env.repository.createCell(cell, handoffKey(cell.id, "key-of-second"))
          keys <- env.repository.getHandoffKeys
        yield assertTrue(
          created,
          !again,
          keys.filter(_.cellId == cell.id).map(key => (key.keyId, key.publicKey, key.createdAt)) ==
            Vector((first.keyId, first.publicKey, first.createdAt)),
          // the private half is stored as it was given: central encrypts it before, and reads it back as it is
          keys.filter(_.cellId == cell.id).map(key => new String(key.privateKey)) == Vector("encrypted-private-half-of-key-of-first"),
        )
      },
      test("a cell and its key are written together: a key that cannot be written leaves no cell behind") {
        val other = cell.copy(id = CellId("topology-spec-2"), publicKeys = List(jwk("other-cell-key")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-of-shared"))
          // a key id names one key
          refused <- env.repository.createCell(other, handoffKey(other.id, "key-of-shared")).either
          cells <- env.repository.getCells
          keys <- env.repository.getHandoffKeys
        yield assertTrue(refused.isLeft, !cells.exists(_.id == other.id), !keys.exists(_.cellId == other.id), keys.exists(_.cellId == cell.id))
      },
      test("deleting a cell removes its key, and so does retiring it") {
        val second = cell.copy(id = CellId("topology-spec-3"), publicKeys = List(jwk("third-cell-key")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-of-deleted"))
          _ <- env.repository.createCell(second, handoffKey(second.id, "key-of-retired"))
          before <- env.repository.getHandoffKeys
          _ <- env.repository.deleteCell(cell.id)
          afterDelete <- env.repository.getHandoffKeys
          retired <- env.repository.retireCell(second.id, heir = None, retirement = None, lost = true, now = Instant.parse("2026-12-02T10:00:00Z"))
          afterRetire <- env.repository.getHandoffKeys
        yield assertTrue(
          before.filter(_.cellId.startsWith("topology-spec-")).map(_.keyId).toSet == Set("key-of-deleted", "key-of-retired"),
          !afterDelete.exists(_.cellId == cell.id),
          afterDelete.exists(_.cellId == second.id),
          retired == RetireResult.Retired,
          !afterRetire.exists(_.cellId.startsWith("topology-spec-")),
        )
      },
      test("a cell and a region are deleted once, and a deletion of what is not there says so") {
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-of-1"))
          cellDeleted <- env.repository.deleteCell(cell.id)
          cellAgain <- env.repository.deleteCell(cell.id)
          regionDeleted <- env.repository.deleteRegion(almaty.id)
          regionAgain <- env.repository.deleteRegion(almaty.id)
          cells <- env.repository.getCells
          regions <- env.repository.getRegions
        yield assertTrue(
          cellDeleted,
          !cellAgain,
          regionDeleted,
          !regionAgain,
          !cells.exists(_.id == cell.id),
          !regions.exists(_.id == almaty.id),
        )
      },
      test("an edge is put in a region and taken out of it, and only the edges in a region are listed") {
        val site = EdgeId("topology-spec-edge-1")
        val unplaced = EdgeId("topology-spec-edge-2")
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- edge(env, site)
          _ <- edge(env, unplaced)
          placed <- env.repository.setEdgeRegion(site, Some(almaty.id))
          unknown <- env.repository.setEdgeRegion(EdgeId("topology-spec-nowhere"), Some(almaty.id))
          regions <- env.repository.getEdgeRegions
          removed <- env.repository.setEdgeRegion(site, None)
          afterRemoval <- env.repository.getEdgeRegions
        yield assertTrue(
          placed,
          !unknown,
          regions.get(site) == Some(almaty.id),
          !regions.contains(unplaced),
          removed,
          !afterRemoval.contains(site),
        )
      },
    )

object TopologyRepositorySpec:
  /** `edges` writes the edges a case about the region of an edge site needs. */
  case class Env(repository: TopologyRepository, edges: EdgeRepository)
