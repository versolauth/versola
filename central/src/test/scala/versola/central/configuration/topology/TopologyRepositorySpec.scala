package versola.central.configuration.topology

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.edges.{EdgeGroup, EdgeId, EdgeRecord, EdgeRepository}
import versola.util.{DatabaseSpecBase, Secret}
import zio.*
import zio.json.ast.Json
import zio.test.*

import java.time.Instant
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.collection.mutable.ListBuffer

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
  val created = Instant.parse("2026-12-02T10:00:00Z")

  def handoffKey(cell: CellId, keyId: String, signFrom: Instant = created) = CellHandoffKey(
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
    signFrom = signFrom,
    createdAt = created,
  )

  val cell = CellRecord(
    id = CellId("topology-spec-1"),
    regionId = almaty.id,
    internalUrl = "http://auth-1.internal:9003",
    serviceUrl = "http://auth-1.internal:9007",
    mtlsUrl = Some("https://auth-1.internal:9008"),
    trustedCertificates = List("PIN-A", "PIN-B"),
    state = CellState.Open,
    weight = 100,
    publicKeys = List(jwk("cell-key-1"), jwk("cell-key-2")),
  )

  protected def edge(env: TopologyRepositorySpec.Env, id: EdgeId) =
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

  /** Deletes the cell as the operator does, with no heir: a cell is deleted closed. */
  private def deleteClosed(env: TopologyRepositorySpec.Env, id: CellId) =
    env.repository.getCells.flatMap(cells =>
      ZIO.foreachDiscard(cells.find(_.id == id))(current => env.repository.updateCell(current.copy(state = CellState.Closed))),
    ) *> env.repository.retireCell(id = id, heir = None, retirement = None, lost = true, unplacedHere = false, now = created)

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
          serviceUrl = "http://auth-1b.internal:9007",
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
          missing <- env.repository.updateCell(changed.copy(id = CellId("topology-spec-none"), publicKeys = List(jwk("cell-key-none"))))
        yield assertTrue(
          created == CellCreation.Created,
          again == CellCreation.Exists,
          stored.filter(_.id == cell.id) == Vector(cell),
          updated == CellUpdate.Updated,
          afterUpdate.filter(_.id == cell.id) == Vector(changed.copy(regionId = almaty.id)),
          missing == CellUpdate.NoSuchCell,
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
          created == CellCreation.Created,
          again == CellCreation.Exists,
          keys.filter(_.cellId == cell.id).map(key => (key.keyId, key.publicKey, key.signFrom, key.createdAt)) ==
            Vector((first.keyId, first.publicKey, first.signFrom, first.createdAt)),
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
      test("a cell whose key is one another cell holds is refused in the transaction, on creation and on update, and nothing is written") {
        val other = cell.copy(id = CellId("topology-spec-2"), publicKeys = List(jwk("cell-key-1")))
        val fresh = cell.copy(id = CellId("topology-spec-3"), publicKeys = List(jwk("third-cell-key")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first"))
          refused <- env.repository.createCell(other, handoffKey(other.id, "key-of-other"))
          _ <- env.repository.createCell(fresh, handoffKey(fresh.id, "key-of-third"))
          takenOver <- env.repository.updateCell(fresh.copy(publicKeys = List(jwk("cell-key-2"))))
          cells <- env.repository.getCells
          keys <- env.repository.getHandoffKeys
        yield assertTrue(
          refused == CellCreation.KeyClash(s"a key of publicKeys is registered for cell '${cell.id}'"),
          takenOver == CellUpdate.KeyClash(s"a key of publicKeys is registered for cell '${cell.id}'"),
          !cells.exists(_.id == other.id),
          !keys.exists(_.cellId == other.id),
          cells.find(_.id == fresh.id).map(_.publicKeys).contains(List(jwk("third-cell-key"))),
        )
      },
      test("two cells created at once with one key: one is written and the other refused, whichever the order") {
        val one = cell.copy(id = CellId("topology-spec-2"), publicKeys = List(jwk("contended")))
        val two = cell.copy(id = CellId("topology-spec-3"), publicKeys = List(jwk("contended")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          results <- ZIO.foreachPar(List(one, two))(record => env.repository.createCell(record, handoffKey(record.id, s"key-of-${record.id}")))
          cells <- env.repository.getCells
        yield assertTrue(
          results.count(_ == CellCreation.Created) == 1,
          results.count { case CellCreation.KeyClash(_) => true; case _ => false } == 1,
          cells.count(_.publicKeys == List(jwk("contended"))) == 1,
        )
      },
      test("a cell may have several keys: they are read by the instant they sign from, and each cell's own are not mixed with the others'") {
        val other = cell.copy(id = CellId("topology-spec-2"), publicKeys = List(jwk("other-cell-key")))
        val later = created.plusSeconds(900)
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first"))
          _ <- env.repository.createCell(other, handoffKey(other.id, "key-of-other"))
          added <- env.repository.addHandoffKey(handoffKey(cell.id, "key-later", later), _ => true)
          // written out of order: what is read is ordered by `sign_from`
          earlier <- env.repository.addHandoffKey(handoffKey(cell.id, "key-earlier", created.minusSeconds(60)), _ => true)
          ofCell <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
          ofOther <- env.repository.getHandoffKeys.map(_.filter(_.cellId == other.id))
          ofNone <- env.repository.getHandoffKeys.map(_.filter(_.cellId == CellId("topology-spec-none")))
          all <- env.repository.getHandoffKeys
        yield assertTrue(
          added,
          earlier,
          ofCell.map(_.keyId) == Vector("key-earlier", "key-first", "key-later"),
          ofCell.map(_.signFrom) == Vector(created.minusSeconds(60), created, later),
          ofOther.map(_.keyId) == Vector("key-of-other"),
          ofNone.isEmpty,
          all.filter(_.cellId.startsWith("topology-spec-")).map(_.keyId).toSet == Set("key-earlier", "key-first", "key-later", "key-of-other"),
        )
      },
      test("a key is added only if the cell's keys, read under the lock, say so; what it was asked is the keys the cell has now") {
        val seen = ListBuffer.empty[Vector[String]]
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first"))
          refused <- env.repository.addHandoffKey(handoffKey(cell.id, "key-refused"), keys => { seen += keys.map(_.keyId); false })
          afterRefusal <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
          accepted <-
            env.repository.addHandoffKey(handoffKey(cell.id, "key-second", created.plusSeconds(900)), keys => { seen += keys.map(_.keyId); true })
          // a second attempt that was decided on the keys before the first one: it is asked again, and refuses
          stale <- env.repository.addHandoffKey(handoffKey(cell.id, "key-stale", created.plusSeconds(901)), keys => keys.size < 2)
          afterAll <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
        yield assertTrue(
          !refused,
          afterRefusal.map(_.keyId) == Vector("key-first"),
          accepted,
          !stale,
          seen.toList == List(Vector("key-first"), Vector("key-first")),
          afterAll.map(_.keyId) == Vector("key-first", "key-second"),
        )
      },
      test("a key is not added to a cell that is gone, and the question is not asked") {
        val asked = AtomicBoolean(false)
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          added <- env.repository.addHandoffKey(handoffKey(CellId("topology-spec-none"), "key-orphan"), _ => { asked.set(true); true })
          replaced <- env.repository.replaceHandoffKeys(handoffKey(CellId("topology-spec-none"), "key-orphan"))
          keys <- env.repository.getHandoffKeys
        yield assertTrue(!added, !asked.get, !replaced, !keys.exists(_.keyId == "key-orphan"))
      },
      test("replacing the keys of a cell leaves it with the new key alone, and touches no other cell") {
        val other = cell.copy(id = CellId("topology-spec-2"), publicKeys = List(jwk("other-cell-key")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first"))
          _ <- env.repository.createCell(other, handoffKey(other.id, "key-of-other"))
          _ <- env.repository.addHandoffKey(handoffKey(cell.id, "key-pending", created.plusSeconds(900)), _ => true)
          replaced <- env.repository.replaceHandoffKeys(handoffKey(cell.id, "key-new", created.plusSeconds(3600)))
          ofCell <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
          ofOther <- env.repository.getHandoffKeys.map(_.filter(_.cellId == other.id))
        yield assertTrue(
          replaced,
          ofCell.map(_.keyId) == Vector("key-new"),
          ofCell.map(_.signFrom) == Vector(created.plusSeconds(3600)),
          ofOther.map(_.keyId) == Vector("key-of-other"),
        )
      },
      test("keys are deleted by their ids: the ones named go, the others stay, a key that is gone is no error, and naming none does nothing") {
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first"))
          _ <- env.repository.addHandoffKey(handoffKey(cell.id, "key-second", created.plusSeconds(900)), _ => true)
          _ <- env.repository.addHandoffKey(handoffKey(cell.id, "key-third", created.plusSeconds(1800)), _ => true)
          _ <- env.repository.deleteHandoffKeys(Vector.empty)
          untouched <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
          _ <- env.repository.deleteHandoffKeys(Vector("key-first", "key-nowhere"))
          afterFirst <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
          _ <- env.repository.deleteHandoffKeys(Vector("key-first"))
          again <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
        yield assertTrue(
          untouched.map(_.keyId) == Vector("key-first", "key-second", "key-third"),
          afterFirst.map(_.keyId) == Vector("key-second", "key-third"),
          again.map(_.keyId) == afterFirst.map(_.keyId),
        )
      },
      test("deleting a cell waits for a key that is being added to it, and removes that key as well, instead of failing on the foreign key") {
        val inside = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holding: Vector[CellHandoffKey] => Boolean = _ =>
          inside.countDown()
          release.await(10, TimeUnit.SECONDS)
          true
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell.copy(state = CellState.Closed), handoffKey(cell.id, "key-first"))
          adding <- env.repository.addHandoffKey(handoffKey(cell.id, "key-late", created.plusSeconds(900)), holding).fork
          _ <- ZIO.attemptBlocking(inside.await(10, TimeUnit.SECONDS))
          deleting <- env.repository.retireCell(id = cell.id, heir = None, retirement = None, lost = true, unplacedHere = false, now = created).fork
          // the add holds the lock of the cell's row; the delete is behind it, and the add is let go once the delete had its chance to run ahead
          _ <- ZIO.attemptBlocking(Thread.sleep(300))
          _ <- ZIO.succeed(release.countDown())
          added <- adding.join
          deleted <- deleting.join
          keys <- env.repository.getHandoffKeys.map(_.filter(_.cellId == cell.id))
          cells <- env.repository.getCells
        yield assertTrue(added, deleted == RetireResult.Retired, keys.isEmpty, !cells.exists(_.id == cell.id))
      },
      test("deleting or retiring a cell removes all of its keys, however many it has") {
        val second = cell.copy(id = CellId("topology-spec-3"), publicKeys = List(jwk("third-cell-key")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-first"))
          _ <- env.repository.createCell(second, handoffKey(second.id, "key-of-second"))
          _ <- env.repository.addHandoffKey(handoffKey(cell.id, "key-pending", created.plusSeconds(900)), _ => true)
          _ <- env.repository.addHandoffKey(handoffKey(second.id, "key-pending-2", created.plusSeconds(900)), _ => true)
          _ <- deleteClosed(env, cell.id)
          afterDelete <- env.repository.getHandoffKeys
          _ <- env.repository.updateCell(second.copy(state = CellState.Closed))
          retired <- env.repository.retireCell(id = second.id, heir = None, retirement = None, lost = true, unplacedHere = false, now = created)
          afterRetire <- env.repository.getHandoffKeys
        yield assertTrue(
          !afterDelete.exists(_.cellId == cell.id),
          afterDelete.filter(_.cellId == second.id).map(_.keyId) == Vector("key-of-second", "key-pending-2"),
          retired == RetireResult.Retired,
          !afterRetire.exists(_.cellId.startsWith("topology-spec-")),
        )
      },
      test("the release of a deleted cell's users is ordered once and keeps the instant of the first order; a cell that was not deleted has none") {
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-of-lost"))
          registered <- env.repository.orderRelease(cell.id, created.plusSeconds(1))
          _ <- deleteClosed(env, cell.id)
          before <- env.repository.getRetiredCells
          first <- env.repository.orderRelease(cell.id, created.plusSeconds(60))
          again <- env.repository.orderRelease(cell.id, created.plusSeconds(120))
          after <- env.repository.getRetiredCells
          unknown <- env.repository.orderRelease(CellId("topology-spec-never"), created)
        yield assertTrue(
          !registered,
          before.find(_.cellId == cell.id).map(_.releaseOrderedAt).contains(None),
          first,
          again,
          after.find(_.cellId == cell.id).flatMap(_.releaseOrderedAt).contains(created.plusSeconds(60)),
          !unknown,
        )
      },
      test("deleting a cell removes its key, and so does retiring it") {
        val second = cell.copy(id = CellId("topology-spec-3"), publicKeys = List(jwk("third-cell-key")))
        for
          _ <- env.repository.createPartition(kz)
          _ <- env.repository.createRegion(almaty)
          _ <- env.repository.createCell(cell, handoffKey(cell.id, "key-of-deleted"))
          _ <- env.repository.createCell(second, handoffKey(second.id, "key-of-retired"))
          before <- env.repository.getHandoffKeys
          _ <- deleteClosed(env, cell.id)
          afterDelete <- env.repository.getHandoffKeys
          _ <- env.repository.updateCell(second.copy(state = CellState.Closed))
          retired <- env.repository.retireCell(id = second.id, heir = None, retirement = None, lost = true, unplacedHere = false, now = created)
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
          cellDeleted <- deleteClosed(env, cell.id)
          cellAgain <- deleteClosed(env, cell.id)
          regionDeleted <- env.repository.deleteRegion(almaty.id)
          regionAgain <- env.repository.deleteRegion(almaty.id)
          cells <- env.repository.getCells
          regions <- env.repository.getRegions
        yield assertTrue(
          cellDeleted == RetireResult.Retired,
          cellAgain == RetireResult.NoSuchCell,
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
