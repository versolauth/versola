package versola.central.configuration.topology

import com.nimbusds.jose.jwk.gen.{ECKeyGenerator, RSAKeyGenerator}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK}
import org.scalamock.stubs.ZIOStubs
import versola.central.audit.{AuditSources, CentralAudit, RecordedAudit}
import versola.central.configuration.edges.{EdgeGroup, EdgeGroupId, EdgeGroupKind, EdgeId, EdgeRecord, EdgeService}
import versola.central.users.{
  AuthClient,
  CellDepartures,
  CellRetirement,
  CellRetirementRepository,
  DepartureWindow,
  FakeCellFingerprints,
  HeldUsers,
  MoveBlocker,
  MoveBlockers,
  RetiredCell,
  RetirementStart,
  RetirementState,
  UserId,
  UserMoveRepository,
  UserMoveSettings,
  UserRepository,
}
import versola.central.{CentralConfig, TestCentralConfig}
import versola.util.{Base64, SecureRandom, SecurityService, TestCertificates}
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.test.*

import java.security.spec.PKCS8EncodedKeySpec
import java.security.{KeyFactory, SecureRandom as JSecureRandom, Signature}
import java.time.Instant
import java.util.{Arrays, UUID}
import javax.crypto.spec.SecretKeySpec

object TopologyServiceSpec extends ZIOSpecDefault, ZIOStubs:
  private val kz = PartitionRecord(PartitionId("kz"))
  private val almaty = RegionRecord(RegionId("almaty"), kz.id)
  private val astana = RegionRecord(RegionId("astana"), kz.id)
  private val pin = TestCertificates.generate(subject = "CN=auth-kz-1").certificatePem

  private def json(key: JWK): Json.Obj = key.toJSONString.fromJson[Json.Obj].toOption.get

  private def renamed(key: Json.Obj, kid: String): Json.Obj =
    Json.Obj(key.fields.map {
      case ("kid", _) => "kid" -> Json.Str(kid)
      case other => other
    }*)

  private def publicRsa(kid: String): Json.Obj = TestCentralConfig.newKeyPair(kid).toPublicJwk

  private val key1 = publicRsa("kz-1-key-1")
  private val key2 = publicRsa("kz-1-key-2")
  private val otherCellKey = publicRsa("kz-2-key")
  private val edgeKey = publicRsa("edge-key")

  private val cell = CellRecord(
    id = CellId("kz-1"),
    regionId = almaty.id,
    internalUrl = "http://auth-kz-1.internal:9003",
    serviceUrl = "http://auth-kz-1.internal:9007",
    mtlsUrl = Some("https://auth-kz-1.internal:9008"),
    trustedCertificates = List(pin),
    state = CellState.Open,
    weight = 100,
    publicKeys = List(key1),
  )

  /** What a cell is created as: closed. It is opened afterwards, once it answers. */
  private val closedCell = cell.copy(state = CellState.Closed)

  private def edge(id: String, kind: EdgeGroupKind, key: Option[Json.Obj] = None) = EdgeRecord(
    id = EdgeId(id),
    publicKey = key,
    oldPublicKey = None,
    requireDpopNonce = true,
    overloadPolicy = None,
    accessLogPolicy = None,
    rateLimitPolicies = None,
    policyMeta = None,
    groupId = if kind == EdgeGroupKind.Partner then EdgeGroupId("partner-acme") else EdgeGroup.DefaultId,
    groupKind = kind,
    publicUrl = None,
  )

  class Env(config: CentralConfig = TestCentralConfig.config):
    val repository = stub[TopologyRepository]
    val edges = stub[EdgeService]
    val users = stub[UserRepository]
    val moves = stub[UserMoveRepository]
    val auth = stub[AuthClient]
    val retirements = stub[CellRetirementRepository]
    val random = stub[SecureRandom]

    /** The real key generation and encryption: what a cell's key is made of is checked on the real thing. */
    val security: SecurityService =
      Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(ZIO.service[SecurityService].provide(SecureRandom.live, SecurityService.live)).getOrThrow())
    private val realRandom: SecureRandom =
      Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(ZIO.service[SecureRandom].provide(SecureRandom.live)).getOrThrow())

    /** The stub for what a test says (the ids it expects), the real generator for the id of a key. */
    private val randomOfService: SecureRandom = new SecureRandom:
      override def nextBytes(length: Int) = random.nextBytes(length)
      override def nextHex(length: Int) = realRandom.nextHex(length)
      override def nextNumeric(length: Int) = random.nextNumeric(length)
      override def nextAlphanumeric(length: Int) = random.nextAlphanumeric(length)
      override def nextUUIDv7 = random.nextUUIDv7
      override def setSeed(seed: Long) = random.setSeed(seed)
      override def execute[A](fn: JSecureRandom => A) = random.execute(fn)

    val memo = Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(Map.empty[CellId, TopologyService.HeldMemo]))
    val fingerprints = Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(FakeCellFingerprints.agreeing).getOrThrow())

    val audit = RecordedAudit.unsafe

    val service = TopologyService.Impl(
      repository = repository,
      edges = edges,
      users = users,
      config = config,
      moves = moves,
      auth = auth,
      fingerprints = fingerprints,
      retirements = retirements,
      secureRandom = randomOfService,
      security = security,
      audit = audit,
      memo = memo,
    )

    def stored(
        regions: Vector[RegionRecord] = Vector(almaty, astana),
        cells: Vector[CellRecord] = Vector.empty,
        edgeRegions: Map[EdgeId, RegionId] = Map.empty,
        registeredEdges: Vector[EdgeRecord] = Vector.empty,
        retired: Vector[RetiredCell] = Vector.empty,
        retiring: Vector[CellRetirement] = Vector.empty,
        departures: Map[CellId, CellDepartures] = Map.empty,
        windows: Map[CellId, DepartureWindow] = Map.empty,
    ): UIO[Unit] =
      moves.departuresOf.returnsZIO(args => ZIO.succeed(departures.get(args._1))) *>
        moves.departureWindow.returnsZIO(args => ZIO.succeed(windows.get(args._1))) *> repository.getRetiredCells.succeedsWith(
          retired,
        ) *> retirements.all.succeedsWith(retiring) *>
        repository.getPartitions.succeedsWith(Vector(kz)) *>
        repository.getRegions.succeedsWith(regions) *>
        repository.getCells.succeedsWith(cells) *>
        repository.getEdgeRegions.succeedsWith(edgeRegions) *>
        edges.getAllEdges.succeedsWith(registeredEdges) *>
        moves.blockedIn.succeedsWith(MoveBlockers.none)

  private def summary(tokens: Long) =
    AuthClient.DeparturesSummary(
      leaving = 0,
      moved = 2,
      tokens = tokens,
      sessions = 0,
      recentUsers = 0,
      tokensUntil = Option.when(tokens > 0)(java.time.Instant.parse("2027-01-01T00:00:00Z")),
    )

  private def invalid(result: Either[Throwable | TopologyError, ?]) = result.left.exists(_.isInstanceOf[TopologyError.Invalid])
  private def missing(result: Either[Throwable | TopologyError, ?]) = result.left.exists(_.isInstanceOf[TopologyError.Missing])
  private def conflict(result: Either[Throwable | TopologyError, ?]) = result.left.exists(_.isInstanceOf[TopologyError.Conflict])

  def differing(result: Either[Throwable | TopologyError, ?]) = result.left.exists:
    case _: TopologyError.SettingsDiffer => true
    case _ => false
  def unavailable(result: Either[Throwable | TopologyError, ?]) = result.left.exists:
    case TopologyError.CellUnavailable(_) => true
    case _ => false

  def spec = suite("TopologyService")(
    suite("partitions and regions")(
      test("a central with no partition writes the one its configuration names at start") {
        val env = new Env
        for
          _ <- env.repository.getPartitions.succeedsWith(Vector.empty)
          _ <- env.repository.createPartition.succeedsWith(true)
          _ <- env.service.ensurePartition
        yield assertTrue(env.repository.createPartition.calls == List(kz))
      },
      test("another replica that wrote the same partition first is not an error") {
        val env = new Env
        for
          _ <- env.repository.getPartitions.succeedsWith(Vector.empty)
          _ <- env.repository.createPartition.succeedsWith(false)
          result <- env.service.ensurePartition.either
        yield assertTrue(result.isRight)
      },
      test("a central that has its partition writes nothing at start") {
        val env = new Env
        for
          _ <- env.repository.getPartitions.succeedsWith(Vector(kz))
          result <- env.service.ensurePartition.either
        yield assertTrue(result.isRight, env.repository.createPartition.calls.isEmpty)
      },
      test("a central configured with another partition than the one it has does not start, and writes no second one") {
        val env = new Env(TestCentralConfig.config.copy(partitionId = "uz"))
        for
          _ <- env.repository.getPartitions.succeedsWith(Vector(kz))
          result <- env.service.ensurePartition.either
        yield assertTrue(
          result.left.exists(error => error.getMessage.contains("'uz'") && error.getMessage.contains("'kz'")),
          env.repository.createPartition.calls.isEmpty,
        )
      },
      test("a region is created in a partition that exists") {
        val env = new Env
        for
          _ <- env.stored()
          _ <- env.repository.createRegion.succeedsWith(true)
          _ <- env.service.createRegion(RegionRecord(RegionId("aktau"), kz.id))
        yield assertTrue(env.repository.createRegion.calls == List(RegionRecord(RegionId("aktau"), kz.id)))
      },
      test("a region in a partition that does not exist is refused and nothing is written") {
        val env = new Env
        for
          _ <- env.stored()
          result <- env.service.createRegion(RegionRecord(RegionId("aktau"), PartitionId("uz"))).either
        yield assertTrue(invalid(result), env.repository.createRegion.calls.isEmpty)
      },
      test("a region with a cell or an edge site in it is not deleted; an empty one is") {
        val env = new Env
        for
          _ <- env.stored(cells = Vector(cell), edgeRegions = Map(EdgeId("edge-astana") -> astana.id))
          _ <- env.repository.deleteRegion.succeedsWith(true)
          withCell <- env.service.deleteRegion(almaty.id).either
          withEdge <- env.service.deleteRegion(astana.id).either
          unknown <- env.service.deleteRegion(RegionId("aktau")).either
          _ <- env.stored()
          _ <- env.service.deleteRegion(astana.id)
        yield assertTrue(conflict(withCell), conflict(withEdge), missing(unknown), env.repository.deleteRegion.calls == List(astana.id))
      },
    ),
    suite("cells")(
      test("a well-formed cell is created in a region that exists") {
        val env = new Env
        for
          _ <- env.stored()
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          _ <- env.service.createCell(closedCell)
        yield assertTrue(env.repository.createCell.calls.map(_._1) == List(closedCell))
      },
      test("creating a cell makes its handoff key: an ES256 pair, a random id, the private half encrypted at rest and written with the cell") {
        val env = new Env
        for
          _ <- env.stored()
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          _ <- env.service.createCell(closedCell)
          (record, key) = env.repository.createCell.calls.head
          plain <- env.security.decryptAes256(key.privateKey, SecretKeySpec(TestCentralConfig.config.clientSecretsSecret, "AES"))
          pair = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(plain))
          published = ECKey.parse(key.publicKey.toJson)
          signature = {
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(pair)
            signer.update("seal".getBytes)
            signer.sign()
          }
          verifier = Signature.getInstance("SHA256withECDSA")
          _ = verifier.initVerify(published.toECPublicKey)
          _ = verifier.update("seal".getBytes)
        yield assertTrue(
          record == closedCell,
          key.cellId == cell.id,
          published.getCurve == Curve.P_256,
          published.getKeyID == key.keyId,
          published.getAlgorithm.getName == "ES256",
          published.getKeyUse.identifier == "sig",
          !published.isPrivate,
          // the stored form is not the PKCS#8 itself, and the key id has nothing of the cell in it
          !Arrays.equals(key.privateKey, plain),
          key.keyId.length == CellHandoffKey.IdLength,
          // the first key of a cell signs at once, from a moment before so that a replica whose clock is behind still serves it
          key.signFrom == key.createdAt.minus(CellHandoffKey.NowSkew),
          !key.keyId.contains(cell.id),
          verifier.verify(signature),
        )
      },
      test("rotating a cell's key on request makes a key that signs from now and replaces every other key of the cell at once") {
        val env = new Env
        val now = Instant.parse("2026-12-10T10:00:00Z")
        for
          _ <- TestClock.setTime(now)
          _ <- env.repository.replaceHandoffKeys.succeedsWith(true)
          key <- env.service.rotateHandoffKey(cell.id)
          written = env.repository.replaceHandoffKeys.calls.head
          plain <- env.security.decryptAes256(written.privateKey, SecretKeySpec(TestCentralConfig.config.clientSecretsSecret, "AES"))
        yield assertTrue(
          env.repository.replaceHandoffKeys.calls.size == 1,
          key == written,
          written.cellId == cell.id,
          written.signFrom == now.minus(CellHandoffKey.NowSkew),
          written.keyId.length == CellHandoffKey.IdLength,
          ECKey.parse(written.publicKey.toJson).getKeyID == written.keyId,
          // encrypted at rest, as the key made with the cell
          !Arrays.equals(written.privateKey, plain),
          // nothing is told to the cells: every instance of every cell polls
          env.auth.syncConfiguration().calls.isEmpty,
        )
      },
      test("the key made with a cell is recorded as the service's, naming the key and never its material") {
        val env = new Env
        for
          _ <- env.stored()
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          _ <- env.service.createCell(closedCell)
          (_, key) = env.repository.createCell.calls.head
          drafts <- env.audit.drafts
        yield assertTrue(
          drafts.map(_.kind) == Vector(CentralAudit.CellHandoffKeyCreated),
          drafts.head.actor == Some((CentralAudit.Actors.Service, None)),
          drafts.head.target == Some(("cell", cell.id.toString)),
          drafts.head.details.toJson.toString.contains(key.keyId),
          !drafts.head.details.toJson.toString.contains("private"),
        )
      },
      test("rotating the key of a cell that does not exist is refused as missing") {
        val env = new Env
        for
          _ <- env.repository.replaceHandoffKeys.succeedsWith(false)
          result <- env.service.rotateHandoffKey(CellId("kz-9")).either
        yield assertTrue(missing(result), env.auth.syncConfiguration().calls.isEmpty)
      },
      test("two cells get different keys, with different ids") {
        val env = new Env
        val two = closedCell.copy(id = CellId("kz-2"), publicKeys = List(key2))
        for
          _ <- env.stored()
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          _ <- env.service.createCell(closedCell)
          _ <- env.service.createCell(two)
          keys = env.repository.createCell.calls.map(_._2)
        yield assertTrue(
          keys.map(_.cellId) == List(cell.id, two.id),
          keys.map(_.keyId).distinct.size == 2,
          keys.map(_.publicKey).distinct.size == 2,
          keys.map(key => Base64.urlEncode(key.privateKey)).distinct.size == 2,
        )
      },
      test("a cell refused for what it holds makes no key, and a cell that already exists is not given another") {
        val env = new Env
        for
          _ <- env.stored()
          refused <- env.service.createCell(closedCell.copy(weight = -1)).either
          _ <- env.repository.createCell.succeedsWith(CellCreation.Exists)
          exists <- env.service.createCell(closedCell).either
        yield assertTrue(invalid(refused), conflict(exists), env.repository.createCell.calls.size == 1)
      },
      test("a key another cell took since the check is refused as invalid, from the transaction's answer, on creation and on update") {
        val env = new Env
        for
          // the cell is stored, so that the update finds it; the creation is decided by what the repository answers
          _ <- env.stored(cells = Vector(cell))
          _ <- env.repository.createCell.succeedsWith(CellCreation.KeyClash("a key of publicKeys is registered for cell 'kz-2'"))
          created <- env.service.createCell(closedCell).either
          _ <- env.repository.updateCell.succeedsWith(CellUpdate.KeyClash("a kid of publicKeys is used by a key of cell 'kz-2'"))
          updated <- env.service.updateCell(cell).either
        yield assertTrue(invalid(created), invalid(updated))
      },
      test("a cell is refused, and nothing is written, for each thing a record may not hold") {
        val env = new Env
        val refused = List(
          "a negative weight" -> closedCell.copy(weight = -1),
          "an address that is not a URL" -> closedCell.copy(internalUrl = "auth-kz-1"),
          "an address of another scheme" -> closedCell.copy(internalUrl = "ftp://auth-kz-1.internal"),
          "a service address that is not a URL" -> closedCell.copy(serviceUrl = "auth-kz-1"),
          "a service address of another scheme" -> closedCell.copy(serviceUrl = "ftp://auth-kz-1.internal"),
          "a mutual-TLS address without TLS" -> closedCell.copy(mtlsUrl = Some("http://auth-kz-1.internal:9008")),
          "a pin that is not a certificate" -> closedCell.copy(trustedCertificates = List("not a certificate")),
          "the same pin twice" -> closedCell.copy(trustedCertificates = List(pin, pin)),
          "a CA certificate as a pin: host names are not verified, so it would trust anything the CA issued" ->
            closedCell.copy(trustedCertificates = List(TestCertificates.generate(subject = "CN=some-ca", ca = true).certificatePem)),
          "a region that does not exist" -> closedCell.copy(regionId = RegionId("aktau")),
        )
        for
          _ <- env.stored()
          results <- ZIO.foreach(refused)((name, record) => env.service.createCell(record).either.map(name -> _))
        yield assertTrue(results.filterNot(result => invalid(result._2)).map(_._1).isEmpty, env.repository.createCell.calls.isEmpty)
      },
      test("a cell is not registered under an id that is reserved: `auth` and `central` are what an auth's token is made by and for") {
        val env = new Env
        for
          _ <- env.stored()
          reservedAuth <- env.service.createCell(closedCell.copy(id = CellId("auth"))).either
          reservedCentral <- env.service.createCell(closedCell.copy(id = CellId("central"))).either
        yield assertTrue(
          invalid(reservedAuth),
          invalid(reservedCentral),
          env.repository.createCell.calls.isEmpty,
          TopologyService.ReservedCellIds == Set("auth", "central"),
        )
      },
      test("a weight of zero, no mutual-TLS listener and no pins are allowed: a cell that takes no new users and is reached in the clear") {
        val env = new Env
        val plain = closedCell.copy(mtlsUrl = None, trustedCertificates = Nil, weight = 0)
        for
          _ <- env.stored()
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          _ <- env.service.createCell(plain)
        yield assertTrue(env.repository.createCell.calls.map(_._1) == List(plain))
      },
      test("a cell that already exists is a conflict") {
        val env = new Env
        for
          _ <- env.stored()
          _ <- env.repository.createCell.succeedsWith(CellCreation.Exists)
          result <- env.service.createCell(closedCell).either
        yield assertTrue(conflict(result))
      },
      test("an update changes a cell's addresses, pins, state and weight, and refuses to move it to another region") {
        val env = new Env
        val changed = cell.copy(state = CellState.Draining, weight = 0)
        for
          _ <- env.stored(cells = Vector(cell))
          _ <- env.repository.updateCell.succeedsWith(CellUpdate.Updated)
          _ <- env.service.updateCell(changed)
          moved <- env.service.updateCell(changed.copy(regionId = astana.id)).either
          unknown <- env.service.updateCell(changed.copy(id = CellId("kz-9"))).either
          malformed <- env.service.updateCell(changed.copy(weight = -5)).either
        yield assertTrue(env.repository.updateCell.calls == List(changed), invalid(moved), missing(unknown), invalid(malformed))
      },
      test("only a closed cell is deleted: an open or a draining one still holds users") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        val draining = cell.copy(id = CellId("kz-3"), state = CellState.Draining)
        for
          _ <- env.stored(cells = Vector(cell, closed, draining))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.involvesUnfinished.succeedsWith(false)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          _ <- env.retirements.create.succeedsWith(RetirementStart.Started)
          _ <- env.random.nextUUIDv7.succeedsWith(UUID.fromString("00000000-0000-7000-8000-0000000000c1"))
          open <- env.service.deleteCell(cell.id, lost = false, force = false, heir = None, discardAudit = false).either
          emptying <- env.service.deleteCell(draining.id, lost = false, force = false, heir = None, discardAudit = false).either
          unknown <- env.service.deleteCell(CellId("kz-9"), lost = false, force = false, heir = None, discardAudit = false).either
          _ <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false)
        yield assertTrue(
          conflict(open),
          conflict(emptying),
          missing(unknown),
          // the closed one has other cells in its partition: its answers go to one of them first, and it is deleted when that is done
          env.retirements.create.calls.map(_.cellId) == List(closed.id),
          env.repository.retireCell.calls.isEmpty,
          // The state rule is first: a cell that is not closed is refused without the directory being asked.
          env.users.countInCellUpTo.calls.map(_._1) == List(closed.id),
        )
      },
      test("a closed cell that the directory still places users in is refused with their number, and nothing is deleted") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        for
          _ <- env.stored(cells = Vector(closed))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.succeedsWith(3L)
          result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(
          conflict(result),
          result.left.exists(_.asInstanceOf[TopologyError].message.contains("3 user")),
          env.users.countInCellUpTo.calls.map(_._1) == List(closed.id),
          env.repository.retireCell.calls.isEmpty,
        )
      },
      test("a closed cell whose users a drain cannot move is refused with how many of them are blocked, and one with none says nothing of it") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        val blocker = MoveBlocker(UserId(UUID.fromString("00000000-0000-7000-8000-000000000001")), "arrive_failed")
        for
          _ <- env.stored(cells = Vector(closed))
          _ <- env.users.countInCellUpTo.succeedsWith(3L)
          free <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          _ <- env.moves.blockedIn.succeedsWith(MoveBlockers(users = 2L, first = Vector(blocker)))
          held <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(
          conflict(free),
          free.left.exists(!_.asInstanceOf[TopologyError].message.contains("cannot be moved")),
          conflict(held),
          held.left.exists(_.asInstanceOf[TopologyError].message.contains("2 of them cannot be moved by a drain")),
          // the refusal names no user: who they are is the cell's status, behind its own permission
          held.left.exists(!_.asInstanceOf[TopologyError].message.contains(blocker.userId.toString)),
          env.repository.retireCell.calls.isEmpty,
        )
      },
      test("a closed cell with many users is refused with an \"at least\" number, and the directory is read only up to the bound") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        for
          _ <- env.stored(cells = Vector(closed))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.returnsZIO((_, _, cap) => ZIO.succeed(cap))
          result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(
          conflict(result),
          result.left.exists(_.asInstanceOf[TopologyError].message.contains(s"at least ${TopologyService.ShownUsers} user")),
          env.users.countInCellUpTo.calls.map(_._3) == List(TopologyService.ShownUsers),
          env.repository.retireCell.calls.isEmpty,
        )
      },
      suite("a cell that holds the audit history of users that moved out of it")(
        test("is refused with the number of users and the instant the history is kept until, and nothing is deleted") {
          val env = new Env
          val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
          val lastLeft = Instant.parse("2027-01-03T10:00:00Z")
          for
            _ <- TestClock.setTime(Instant.parse("2027-01-04T00:00:00Z"))
            _ <- env.stored(cells = Vector(closed), departures = Map(closed.id -> CellDepartures(users = 3, lastLeftAt = lastLeft, more = false)))
            _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
            _ <- env.users.countInCellUpTo.succeedsWith(0L)
            _ <- env.moves.involvesUnfinished.succeedsWith(false)
            _ <- env.auth.departuresSummary.succeedsWith(summary(0))
            plain <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
            forced <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
          yield assertTrue(
            plain == Left(TopologyError.AuditHistoryKept(CellAuditHistory(
              closed.id,
              3,
              more = false,
              keptUntil = lastLeft.plus(AuditSources.Retention),
            ))),
            // force is about the answers the cell keeps for moved tokens, not about this: it does not confirm
            forced == plain,
            env.repository.retireCell.calls.isEmpty,
            // the departures are read for the audit retention that ends now
            env.moves.departuresOf.calls.distinct == List((
              closed.id,
              Instant.parse("2027-01-04T00:00:00Z").minus(AuditSources.Retention),
              UserMoveRepository.DepartureCap,
            )),
          )
        },
        test("is deleted when the request confirms, and says how many users' history went with it") {
          val env = new Env
          val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
          for
            _ <- env.stored(
              cells = Vector(closed),
              departures = Map(closed.id -> CellDepartures(users = 3, lastLeftAt = Instant.parse("2027-01-03T10:00:00Z"), more = false)),
            )
            _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
            _ <- env.users.countInCellUpTo.succeedsWith(0L)
            _ <- env.moves.involvesUnfinished.succeedsWith(false)
            _ <- env.auth.departuresSummary.succeedsWith(summary(0))
            result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = true).either
            forced <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = true).either
          yield assertTrue(
            result == Right(CellDeletion.Deleted(Some(CellAuditHistory(
              closed.id,
              3,
              more = false,
              keptUntil = Instant.parse("2027-01-03T10:00:00Z").plus(AuditSources.Retention),
            )))),
            forced == Right(CellDeletion.Deleted(Some(CellAuditHistory(
              closed.id,
              3,
              more = false,
              keptUntil = Instant.parse("2027-01-03T10:00:00Z").plus(AuditSources.Retention),
            )))),
            env.repository.retireCell.calls.size == 2,
          )
        },
        test(
          "does not hold a cell that is lost, and says how many users' history goes with it, counted from the directory and not asked of the cell",
        ) {
          val env = new Env
          val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
          for
            _ <- env.stored(
              cells = Vector(closed),
              departures = Map(closed.id -> CellDepartures(users = 3, lastLeftAt = Instant.parse("2027-01-03T10:00:00Z"), more = false)),
            )
            _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
            result <- env.service.deleteCell(closed.id, lost = true, force = false, heir = None, discardAudit = false).either
          yield assertTrue(
            // the same answer a deletion with discardAudit gives, so that the controller writes the same note
            result == Right(
              CellDeletion.Deleted(
                Some(CellAuditHistory(cell = closed.id, users = 3, more = false, keptUntil = Instant.parse("2027-01-10T10:00:00Z"))),
              ),
            ),
            env.moves.departuresOf.calls.size == 1,
            env.auth.departuresSummary.calls.isEmpty,
            env.repository.retireCell.calls.size == 1,
          )
        },
        test("a lost cell that no user left has no history to discard") {
          val env = new Env
          val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
          for
            _ <- env.stored(cells = Vector(closed))
            _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
            result <- env.service.deleteCell(closed.id, lost = true, force = false, heir = None, discardAudit = false).either
          yield assertTrue(result == Right(CellDeletion.Deleted(None)))
        },
        test("is not asked about when no user left a cell: the deletion goes on as it did") {
          val env = new Env
          val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
          for
            _ <- env.stored(
              cells = Vector(closed),
              departures = Map(CellId("kz-9") -> CellDepartures(users = 1, lastLeftAt = Instant.parse("2027-01-03T10:00:00Z"), more = false)),
            )
            _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
            _ <- env.users.countInCellUpTo.succeedsWith(0L)
            _ <- env.moves.involvesUnfinished.succeedsWith(false)
            _ <- env.auth.departuresSummary.succeedsWith(summary(0))
            result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          yield assertTrue(result == Right(CellDeletion.Deleted(None)))
        },
        test("is refused before a retirement is recorded, and recorded with the count when the request confirms") {
          val env = new Env
          val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
          val open = cell.copy(id = CellId("kz-3"))
          val retirementId = UUID.fromString("00000000-0000-7000-8000-0000000000aa")
          for
            _ <- env.stored(
              cells = Vector(closed, open),
              departures = Map(closed.id -> CellDepartures(users = 2, lastLeftAt = Instant.parse("2027-01-03T10:00:00Z"), more = false)),
            )
            _ <- env.users.countInCellUpTo.succeedsWith(0L)
            _ <- env.moves.involvesUnfinished.succeedsWith(false)
            _ <- env.random.nextUUIDv7.succeedsWith(retirementId)
            _ <- env.retirements.create.succeedsWith(RetirementStart.Started)
            refused <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
            retiring <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = true).either
          yield assertTrue(
            refused.left.exists(_.isInstanceOf[TopologyError.AuditHistoryKept]),
            retiring == Right(CellDeletion.Retiring(
              retirementId,
              open.id,
              Some(CellAuditHistory(closed.id, 2, more = false, keptUntil = Instant.parse("2027-01-03T10:00:00Z").plus(AuditSources.Retention))),
            )),
            env.retirements.create.calls.size == 1,
          )
        },
      ),
      test("a cell with more departures than a read looks at says so: the number is at least, in the refusal and after the confirmation") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        val lastLeft = Instant.parse("2027-01-03T10:00:00Z")
        for
          _ <- env.stored(
            cells = Vector(closed),
            departures = Map(closed.id -> CellDepartures(users = UserMoveRepository.DepartureCap, lastLeftAt = lastLeft, more = true)),
          )
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.involvesUnfinished.succeedsWith(false)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          plain <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          confirmed <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = true).either
          kept = CellAuditHistory(closed.id, UserMoveRepository.DepartureCap, more = true, keptUntil = lastLeft.plus(AuditSources.Retention))
        yield assertTrue(
          plain == Left(TopologyError.AuditHistoryKept(kept)),
          plain.left.exists(_.asInstanceOf[TopologyError].message.contains("at least 10000 user")),
          confirmed == Right(CellDeletion.Deleted(Some(kept))),
        )
      },
      test("polls of the statuses inside the window make one count of the users, one read of the departures and one call to each cell") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        for
          _ <- env.stored(cells = Vector(cell, closed))
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          _ <- ZIO.foreachDiscard(1 to 5)(_ => env.service.cellStatuses)
          inside = (env.users.countInCellUpTo.calls.size, env.moves.departuresOf.calls.size, env.auth.departuresSummary.calls.size)
          _ <- TestClock.adjust(TestCentralConfig.config.userMoves.cellStatusTtl.plus(1.second))
          _ <- env.service.cellStatuses
        yield assertTrue(
          inside == (2, 2, 2),
          env.users.countInCellUpTo.calls.size == 4,
          env.auth.departuresSummary.calls.size == 4,
        )
      },
      test("a deletion reads the departures itself: one written after the status was memoised is seen") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        val left = Instant.parse("2027-01-03T10:00:00Z")
        for
          _ <- env.stored(cells = Vector(closed))
          departures <- Ref.make(Option.empty[CellDepartures])
          _ <- env.moves.departuresOf.returnsZIO(_ => departures.get)
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.moves.involvesUnfinished.succeedsWith(false)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          before <- env.service.cellStatuses
          _ <- departures.set(Some(CellDepartures(users = 3, lastLeftAt = left, more = false)))
          memoised <- env.service.cellStatuses
          deletion <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(
          before(closed.id).auditHistory.isEmpty,
          memoised(closed.id).auditHistory.isEmpty,
          deletion == Left(TopologyError.AuditHistoryKept(CellAuditHistory(
            closed.id,
            3,
            more = false,
            keptUntil = left.plus(AuditSources.Retention),
          ))),
          env.repository.retireCell.calls.isEmpty,
        )
      },
      test("what a cell holds of the audit history of users that moved out is in its status") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        val quiet = cell.copy(id = CellId("kz-3"))
        val lastLeft = Instant.parse("2027-01-03T10:00:00Z")
        for
          _ <-
            env.stored(cells = Vector(closed, quiet), departures = Map(closed.id -> CellDepartures(users = 3, lastLeftAt = lastLeft, more = false)))
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(closed.id).auditHistory.contains(CellAuditHistory(closed.id, 3, more = false, keptUntil = lastLeft.plus(AuditSources.Retention))),
          statuses(quiet.id).auditHistory.isEmpty,
        )
      },
      test("a cell with a move from or to it that is not finished is refused, and nothing is deleted") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        for
          _ <- env.stored(cells = Vector(closed))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.involvesUnfinished.succeedsWith(true)
          result <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
        yield assertTrue(
          conflict(result),
          env.moves.involvesUnfinished.calls == List(closed.id),
          // the cell is not asked about its tokens, and `force` does not lift this rule
          env.auth.departuresSummary.calls.isEmpty,
          env.repository.retireCell.calls.isEmpty,
        )
      },
      test("a cell that still answers moved for refresh tokens is refused, unless force is given, which deletes it") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        for
          _ <- env.stored(cells = Vector(closed))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.involvesUnfinished.succeedsWith(false)
          _ <- env.auth.departuresSummary.succeedsWith(summary(4))
          refused <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          afterRefusal = env.repository.retireCell.calls
          _ <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false)
        yield assertTrue(
          conflict(refused),
          refused.left.exists(_.asInstanceOf[TopologyError].message.contains("4 refresh token")),
          afterRefusal.isEmpty,
          env.repository.retireCell.calls.map(_._1) == List(closed.id),
        )
      },
      test("a cell that does not answer is not known to hold no tokens: refused unless force, or lost") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        for
          _ <- env.stored(cells = Vector(closed))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.involvesUnfinished.succeedsWith(false)
          _ <- env.auth.departuresSummary.failsWith(new RuntimeException("connection refused"))
          refused <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          forced <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
          lost <- env.service.deleteCell(closed.id, lost = true, force = false, heir = None, discardAudit = false).either
        yield assertTrue(conflict(refused), forced.isRight, lost.isRight, env.repository.retireCell.calls.map(_._1) == List(closed.id, closed.id))
      },
      test("a cell that is slow to answer is waited for no longer than the timeout and counts as not answering") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        for
          _ <- env.stored(cells = Vector(closed))
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.involvesUnfinished.succeedsWith(false)
          _ <- env.auth.departuresSummary.returnsZIO(_ => ZIO.never)
          fiber <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either.fork
          _ <- TestClock.adjust(TopologyService.SummaryTimeout + 1.second)
          result <- fiber.join
        yield assertTrue(conflict(result))
      },
      test("a cell said to be lost is deleted with the users the directory places in it, and only when it is closed") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        val draining = cell.copy(id = CellId("kz-3"), state = CellState.Draining)
        for
          _ <- env.stored(cells = Vector(closed, draining))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.Retired)
          _ <- env.users.countInCellUpTo.succeedsWith(3L)
          emptying <- env.service.deleteCell(draining.id, lost = true, force = false, heir = None, discardAudit = false).either
          _ <- env.service.deleteCell(closed.id, lost = true, force = false, heir = None, discardAudit = false)
        yield assertTrue(
          conflict(emptying),
          env.repository.retireCell.calls.map(_._1) == List(closed.id),
          // the directory, the moves and the cell itself are not what decides here
          env.users.countInCellUpTo.calls.isEmpty,
          env.moves.involvesUnfinished.calls.isEmpty,
          env.auth.departuresSummary.calls.isEmpty,
        )
      },
      test("the users of a cell whose last move failed for good are in its status, with their codes, as many as are asked for") {
        val env = new Env
        val draining = cell.copy(id = CellId("kz-3"), state = CellState.Draining)
        val blocked = MoveBlockers(
          users = 7,
          first = Vector(
            MoveBlocker(UserId(java.util.UUID.fromString("00000000-0000-0000-0000-000000000001")), "arrive_too_large"),
            MoveBlocker(UserId(java.util.UUID.fromString("00000000-0000-0000-0000-000000000002")), "target_has_user"),
          ),
        )
        for
          _ <- env.stored(cells = Vector(draining))
          _ <- env.moves.blockedIn.succeedsWith(blocked)
          _ <- env.users.countInCellUpTo.succeedsWith(9L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(draining.id).moveBlockers == blocked,
          env.moves.blockedIn.calls == List((draining.id, MoveBlockers.Shown)),
        )
      },
      test(
        "the users of a cell are counted up to the cap and one more: a larger cell says the cap and that there are more, a smaller one its number",
      ) {
        val env = new Env
        val large = cell.copy(id = CellId("kz-3"))
        val small = cell.copy(id = CellId("kz-4"), regionId = astana.id)
        for
          _ <- env.stored(cells = Vector(large, small))
          _ <- env.users.countInCellUpTo.returnsZIO((id, _, cap) => ZIO.succeed(if id == large.id then cap else 9999L))
          _ <- env.users.estimateInCell.succeedsWith(None)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(large.id).users == RetiredCell.HeldCap.toLong,
          statuses(large.id).usersMore,
          statuses(large.id).usersEstimate.isEmpty,
          statuses(small.id).users == 9999L,
          !statuses(small.id).usersMore,
          env.users.countInCellUpTo.calls.map(_._3).distinct == List(RetiredCell.HeldCap + 1L),
        )
      },
      test("a cell counted past the cap carries the store's estimate of its users, and a cell under the cap is not estimated: its count is exact") {
        val env = new Env
        val large = cell.copy(id = CellId("kz-3"))
        val small = cell.copy(id = CellId("kz-4"), regionId = astana.id)
        for
          _ <- env.stored(cells = Vector(large, small))
          _ <- env.users.countInCellUpTo.returnsZIO((id, _, cap) => ZIO.succeed(if id == large.id then cap else 9999L))
          _ <- env.users.estimateInCell.succeedsWith(Some(83000L))
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(large.id).users == RetiredCell.HeldCap.toLong,
          statuses(large.id).usersMore,
          statuses(large.id).usersEstimate.contains(83000L),
          statuses(small.id).usersEstimate.isEmpty,
          env.users.estimateInCell.calls.map(_._1) == List(large.id),
        )
      },
      test("an estimate that is not above the cap is not shown: the count, which is exact, says there are more") {
        val env = new Env
        val large = cell.copy(id = CellId("kz-3"))
        for
          _ <- env.stored(cells = Vector(large))
          _ <- env.users.countInCellUpTo.returnsZIO((_, _, cap) => ZIO.succeed(cap))
          _ <- env.users.estimateInCell.succeedsWith(Some(RetiredCell.HeldCap.toLong))
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(statuses(large.id).usersMore, statuses(large.id).usersEstimate.isEmpty)
      },
      test("a status whose estimate could not be read goes without it: the count and the rest of the status are answered") {
        val env = new Env
        val large = cell.copy(id = CellId("kz-3"))
        for
          _ <- env.stored(cells = Vector(large))
          _ <- env.users.countInCellUpTo.returnsZIO((_, _, cap) => ZIO.succeed(cap))
          _ <- env.users.estimateInCell.failsWith(RuntimeException("statistics unavailable"))
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(large.id).users == RetiredCell.HeldCap.toLong,
          statuses(large.id).usersMore,
          statuses(large.id).usersEstimate.isEmpty,
        )
      },
      test(
        "a cell that is being emptied has the rate users leave it at, from the departures of the last minutes, and a cell that is not has none and costs no read",
      ) {
        val env = new Env
        val draining = cell.copy(id = CellId("kz-3"), state = CellState.Draining)
        val rebalancing = cell.copy(id = CellId("kz-4"), regionId = astana.id)
        val idle = cell.copy(id = CellId("kz-5"), regionId = astana.id)
        for
          now <- Clock.instant
          _ <- env.stored(
            cells = Vector(draining, rebalancing, idle),
            windows = Map(
              draining.id -> DepartureWindow(users = 120, firstLeftAt = now.minusSeconds(120), lastLeftAt = now.minusSeconds(1)),
              rebalancing.id -> DepartureWindow(users = 30, firstLeftAt = now.minusSeconds(60), lastLeftAt = now.minusSeconds(1)),
              idle.id -> DepartureWindow(users = 500, firstLeftAt = now.minusSeconds(60), lastLeftAt = now.minusSeconds(1)),
            ),
          )
          _ <- env.users.countInCellUpTo.succeedsWith(10L)
          // the open cell has a move leaving it: a rebalance
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map(rebalancing.id -> 2L))
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(draining.id).movedPerMinute.contains(60.0),
          statuses(rebalancing.id).movedPerMinute.contains(30.0),
          statuses(idle.id).movedPerMinute.isEmpty,
          env.moves.departureWindow.calls.map(_._1).toSet == Set(draining.id, rebalancing.id),
          env.moves.departureWindow.calls.forall((_, since, cap) =>
            cap == UserMoveSettings.RateCap && since == now.minus(UserMoveSettings.RateWindow),
          ),
        )
      },
      test("the status of a cell: its users, its unfinished moves, what it reports, and why a draining one is stuck") {
        val env = new Env
        val draining = cell.copy(id = CellId("kz-3"), state = CellState.Draining)
        val silent = cell.copy(id = CellId("kz-4"), regionId = astana.id)
        for
          _ <- env.stored(cells = Vector(draining, silent))
          _ <- env.users.countInCellUpTo.returnsZIO((id, _, _) => ZIO.succeed(if id == draining.id then 7L else 2L))
          // a move into the draining cell that is not finished: its user is taken by no other move, so the drain waits for it
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map(draining.id -> 2L))
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map(draining.id -> 3L))
          _ <-
            env.auth.departuresSummary.returnsZIO(id => if id == draining.id then ZIO.succeed(summary(5)) else ZIO.fail(new RuntimeException("down")))
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(draining.id) == CellStatus(
            users = 7,
            usersMore = false,
            usersEstimate = None,
            moving = 3,
            arriving = 2,
            departures = Some(summary(5)),
            drainBlocked = None,
            drainBlockedSettings = Nil,
            settingsDiffer = Nil,
            retirement = None,
            auditHistory = None,
            movedPerMinute = None,
          ),
          // the cell that does not answer is not an error of the request, and a cell that is not draining is never "blocked"
          statuses(silent.id) == CellStatus(
            users = 2,
            usersMore = false,
            usersEstimate = None,
            moving = 0,
            arriving = 0,
            departures = None,
            drainBlocked = None,
            drainBlockedSettings = Nil,
            settingsDiffer = Nil,
            retirement = None,
            auditHistory = None,
            movedPerMinute = None,
          ),
        )
      },
      test("a draining cell is blocked when no open cell of its partition can take its users") {
        val env = new Env
        val draining = cell.copy(id = CellId("kz-3"), state = CellState.Draining)
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed)
        val weightless = cell.copy(id = CellId("kz-5"), weight = 0)
        for
          _ <- env.stored(cells = Vector(draining, closed, weightless))
          _ <- env.users.countInCellUpTo.succeedsWith(1L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(statuses(draining.id).drainBlocked.contains("no_open_cell"))
      },
      test(
        "a draining cell whose open cells differ in settings is blocked as settings_differ, with the names, and as cell_unavailable when they do not answer",
      ) {
        val env = new Env
        val draining = cell.copy(id = CellId("kz-3"), state = CellState.Draining)
        val open = cell.copy(id = CellId("kz-2"), publicKeys = List(key2))
        for
          _ <- env.stored(cells = Vector(draining, open))
          _ <- env.users.countInCellUpTo.succeedsWith(1L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          _ <- env.fingerprints.set(open.id, Some(FakeCellFingerprints.of(Map("passwords-secret" -> "zz"))))
          differ <- env.service.cellStatuses
          _ <- env.fingerprints.set(open.id, None)
          silent <- env.service.cellStatuses
          _ <- env.fingerprints.set(open.id, Some(FakeCellFingerprints.of(Map.empty)))
          agree <- env.service.cellStatuses
        yield assertTrue(
          differ(draining.id).drainBlocked.contains("settings_differ"),
          differ(draining.id).drainBlockedSettings == List("passwords-secret"),
          silent(draining.id).drainBlocked.contains("cell_unavailable"),
          silent(draining.id).drainBlockedSettings.isEmpty,
          agree(draining.id).drainBlocked.isEmpty,
          agree(draining.id).drainBlockedSettings.isEmpty,
        )
      },
      test("each cell says in which settings it differs from the others of its partition, and a cell that agrees or does not answer says none") {
        val env = new Env
        val kz2 = cell.copy(id = CellId("kz-2"), publicKeys = List(key2))
        val kz3 = cell.copy(id = CellId("kz-3"), publicKeys = List(otherCellKey))
        for
          _ <- env.stored(cells = Vector(cell, kz2, kz3))
          _ <- env.users.countInCellUpTo.succeedsWith(1L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          _ <- env.fingerprints.set(kz2.id, Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
          _ <- env.fingerprints.set(kz3.id, None)
          statuses <- env.service.cellStatuses
        yield assertTrue(
          statuses(cell.id).settingsDiffer == List("issuer"),
          statuses(kz2.id).settingsDiffer == List("issuer"),
          statuses(kz3.id).settingsDiffer.isEmpty,
        )
      },
      test("cells of different partitions are not compared with each other") {
        val env = new Env
        val other = RegionRecord(RegionId("tashkent"), PartitionId("uz"))
        val uz1 = cell.copy(id = CellId("uz-1"), regionId = other.id, publicKeys = List(key2))
        for
          _ <- env.stored(regions = Vector(almaty, other), cells = Vector(cell, uz1))
          _ <- env.users.countInCellUpTo.succeedsWith(1L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          _ <- env.fingerprints.set(uz1.id, Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
          statuses <- env.service.cellStatuses
        yield assertTrue(statuses(cell.id).settingsDiffer.isEmpty, statuses(uz1.id).settingsDiffer.isEmpty)
      },
    ),
    suite("a cell that is to take new users")(
      test("a cell put into the open state that differs from another cell of its partition is refused with the names, and nothing is written") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed, publicKeys = List(key2))
        for
          _ <- env.stored(cells = Vector(cell, closed))
          _ <- env.fingerprints.set(closed.id, Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
          result <- env.service.updateCell(closed.copy(state = CellState.Open)).either
        yield assertTrue(
          result == Left(TopologyError.SettingsDiffer(List("issuer"), List(cell.id))),
          env.repository.updateCell.calls.isEmpty,
        )
      },
      test("a cell that agrees with the open one is refused for a closed cell that differs, and the refusal names that cell") {
        val env = new Env
        val opening = cell.copy(id = CellId("kz-2"), state = CellState.Closed, publicKeys = List(key2))
        val odd = cell.copy(id = CellId("kz-4"), state = CellState.Closed, publicKeys = List(publicRsa("kz-4-key")))
        for
          _ <- env.stored(cells = Vector(cell, opening, odd))
          _ <- env.fingerprints.set(odd.id, Some(FakeCellFingerprints.of(Map("passwords-secret" -> "zz"))))
          result <- env.service.updateCell(opening.copy(state = CellState.Open)).either
        yield assertTrue(
          result == Left(TopologyError.SettingsDiffer(List("passwords-secret"), List(odd.id))),
          env.repository.updateCell.calls.isEmpty,
        )
      },
      test("a cell that does not answer is not opened") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed, publicKeys = List(key2))
        for
          _ <- env.stored(cells = Vector(cell, closed))
          _ <- env.fingerprints.set(closed.id, None)
          result <- env.service.updateCell(closed.copy(state = CellState.Open)).either
        yield assertTrue(unavailable(result), env.repository.updateCell.calls.isEmpty)
      },
      test("a cell that agrees is opened, and a peer that does not answer says nothing") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed, publicKeys = List(key2))
        val silent = cell.copy(id = CellId("kz-3"), publicKeys = List(otherCellKey))
        for
          _ <- env.stored(cells = Vector(cell, closed, silent))
          _ <- env.repository.updateCell.succeedsWith(CellUpdate.Updated)
          _ <- env.fingerprints.set(silent.id, None)
          _ <- env.service.updateCell(closed.copy(state = CellState.Open))
        yield assertTrue(env.repository.updateCell.calls == List(closed.copy(state = CellState.Open)))
      },
      test("a cell of another partition is not compared with") {
        val env = new Env
        val other = RegionRecord(RegionId("tashkent"), PartitionId("uz"))
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed, publicKeys = List(key2))
        val uz1 = cell.copy(id = CellId("uz-1"), regionId = other.id, publicKeys = List(otherCellKey))
        for
          _ <- env.stored(regions = Vector(almaty, astana, other), cells = Vector(closed, uz1))
          _ <- env.repository.updateCell.succeedsWith(CellUpdate.Updated)
          _ <- env.fingerprints.set(uz1.id, Some(FakeCellFingerprints.of(Map("issuer" -> "zz"))))
          _ <- env.service.updateCell(closed.copy(state = CellState.Open))
        yield assertTrue(env.repository.updateCell.calls.size == 1)
      },
      test("a change of a cell that is open already, or that is not put into the open state, does not ask the cells") {
        val env = new Env
        val closed = cell.copy(id = CellId("kz-2"), state = CellState.Closed, publicKeys = List(key2))
        for
          _ <- env.stored(cells = Vector(cell, closed))
          _ <- env.repository.updateCell.succeedsWith(CellUpdate.Updated)
          _ <- env.fingerprints.set(cell.id, None)
          _ <- env.fingerprints.set(closed.id, None)
          stillOpen <- env.service.updateCell(cell.copy(weight = 5)).either
          draining <- env.service.updateCell(closed.copy(state = CellState.Draining)).either
        yield assertTrue(stillOpen.isRight, draining.isRight, env.repository.updateCell.calls.size == 2)
      },
      test("a cell is created closed: any other state is refused with one reason, nothing is asked of the cells and nothing is written") {
        val env = new Env
        for
          _ <- env.stored(cells = Vector(cell))
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          open <- env.service.createCell(closedCell.copy(id = CellId("kz-2"), state = CellState.Open, publicKeys = List(key2))).either
          draining <- env.service.createCell(closedCell.copy(id = CellId("kz-2"), state = CellState.Draining, publicKeys = List(key2))).either
          closed <- env.service.createCell(closedCell.copy(id = CellId("kz-2"), state = CellState.Closed, publicKeys = List(key2))).either
        yield assertTrue(
          invalid(open),
          invalid(draining),
          closed.isRight,
          env.repository.createCell.calls.map(_._1.id) == List(CellId("kz-2")),
        )
      },
    ),
    suite("the keys of a cell")(
      test("the keys are stored with the cell, one or two") {
        val env = new Env
        val two = closedCell.copy(publicKeys = List(key1, key2))
        for
          _ <- env.stored()
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          _ <- env.service.createCell(closedCell)
          _ <- env.service.createCell(two)
        yield assertTrue(env.repository.createCell.calls.map(_._1) == List(closedCell, two))
      },
      test("a cell is refused, and nothing is written, for each thing its keys may not be") {
        val env = new Env
        val withPrivate = json(RSAKeyGenerator(2048).keyID("with-private").generate())
        val refused = List(
          "no key" -> closedCell.copy(publicKeys = Nil),
          "three keys" -> closedCell.copy(publicKeys = List(key1, key2, publicRsa("third"))),
          "an EC key" -> closedCell.copy(publicKeys = List(json(ECKeyGenerator(Curve.P_256).keyID("ec").generate().toPublicJWK))),
          "a key with a private member" -> closedCell.copy(publicKeys = List(withPrivate)),
          "an RSA key under 2048 bits" -> closedCell.copy(publicKeys = List(json(RSAKeyGenerator(1024, true).keyID("small").generate().toPublicJWK))),
          "a key with no kid" -> closedCell.copy(publicKeys = List(Json.Obj(key1.fields.filterNot(_._1 == "kid")*))),
          "something that is not a JWK" -> closedCell.copy(publicKeys = List(Json.Obj("kty" -> Json.Str("nonsense")))),
          "a kid named twice" -> closedCell.copy(publicKeys = List(key1, renamed(key2, "kz-1-key-1"))),
          "a key named twice, under two kids" -> closedCell.copy(publicKeys = List(key1, renamed(key1, "another-name"))),
        )
        for
          _ <- env.stored()
          results <- ZIO.foreach(refused)((name, record) => env.service.createCell(record).either.map(name -> _))
        yield assertTrue(
          results.filterNot(result => invalid(result._2)).map(_._1).isEmpty,
          env.repository.createCell.calls.isEmpty,
        )
      },
      test("a key of another cell, or one of its kids, is refused: a call would be taken for the other cell's") {
        val env = new Env
        val other = cell.copy(id = CellId("kz-2"), publicKeys = List(otherCellKey))
        for
          _ <- env.stored(cells = Vector(other))
          sameKey <- env.service.createCell(closedCell.copy(publicKeys = List(renamed(otherCellKey, "mine")))).either
          sameKid <- env.service.createCell(closedCell.copy(publicKeys = List(renamed(key1, "kz-2-key")))).either
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          own <- env.service.createCell(closedCell).either
        yield assertTrue(invalid(sameKey), invalid(sameKid), own.isRight, env.repository.createCell.calls.map(_._1) == List(closedCell))
      },
      test("a key of an edge is refused") {
        val env = new Env
        for
          _ <- env.stored(registeredEdges = Vector(edge("edge-1", EdgeGroupKind.FirstParty, key = Some(edgeKey))))
          sameKey <- env.service.createCell(closedCell.copy(publicKeys = List(renamed(edgeKey, "mine")))).either
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          own <- env.service.createCell(closedCell).either
        yield assertTrue(invalid(sameKey), own.isRight)
      },
      test("a key of the configured auth is refused for a cell, which is none of its own, and allowed for the cell it is configured as") {
        val configured = TestCentralConfig.authConfig.publicKeys.head
        val sharing = closedCell.copy(publicKeys = List(configured))
        val asCell1 = TestCentralConfig.config.copy(auth = TestCentralConfig.authConfig.copy(cellId = Some(cell.id)))
        val asCell2 = TestCentralConfig.config.copy(auth = TestCentralConfig.authConfig.copy(cellId = Some(CellId("kz-2"))))
        val env = new Env
        val itsCell = new Env(asCell1)
        val another = new Env(asCell2)
        for
          _ <- env.stored()
          _ <- itsCell.stored()
          _ <- another.stored()
          _ <- itsCell.repository.createCell.succeedsWith(CellCreation.Created)
          unnamed <- env.service.createCell(sharing).either
          named <- another.service.createCell(sharing).either
          renamedKid <- env.service.createCell(closedCell.copy(publicKeys = List(renamed(key1, TestCentralConfig.authKeyPair.keyId)))).either
          itself <- itsCell.service.createCell(sharing).either
        yield assertTrue(
          invalid(unnamed),
          invalid(named),
          invalid(renamedKid),
          itself.isRight,
          itsCell.repository.createCell.calls.map(_._1) == List(sharing),
        )
      },
      test("an update replaces the keys, and may keep the ones the cell has: they are not another cell's") {
        val env = new Env
        val replaced = cell.copy(publicKeys = List(key1, key2))
        val next = cell.copy(publicKeys = List(key2))
        for
          _ <- env.stored(cells = Vector(cell))
          _ <- env.repository.updateCell.succeedsWith(CellUpdate.Updated)
          _ <- env.service.updateCell(replaced)
          _ <- env.service.updateCell(next)
        yield assertTrue(env.repository.updateCell.calls == List(replaced, next))
      },
      test("an update is refused, and nothing is written, for a key that is none, too many, or another cell's") {
        val env = new Env
        val other = cell.copy(id = CellId("kz-2"), publicKeys = List(otherCellKey))
        for
          _ <- env.stored(cells = Vector(cell, other))
          none <- env.service.updateCell(cell.copy(publicKeys = Nil)).either
          many <- env.service.updateCell(cell.copy(publicKeys = List(key1, key2, publicRsa("third")))).either
          stolen <- env.service.updateCell(cell.copy(publicKeys = List(key1, renamed(otherCellKey, "mine")))).either
        yield assertTrue(invalid(none), invalid(many), invalid(stolen), env.repository.updateCell.calls.isEmpty)
      },
    ),
    retiring,
    suite("the region of an edge site")(
      test("one of the operator's own edges is put in a region that exists, and taken out of any") {
        val env = new Env
        for
          _ <- env.stored()
          _ <- env.edges.findFresh.succeedsWith(Some(edge("edge-almaty", EdgeGroupKind.FirstParty)))
          _ <- env.repository.setEdgeRegion.succeedsWith(true)
          _ <- env.service.setEdgeRegion(EdgeId("edge-almaty"), Some(almaty.id))
          _ <- env.service.setEdgeRegion(EdgeId("edge-almaty"), None)
        yield assertTrue(
          env.repository.setEdgeRegion.calls == List((EdgeId("edge-almaty"), Some(almaty.id)), (EdgeId("edge-almaty"), None)),
        )
      },
      test("a partner's edge, an edge that does not exist and a region that does not exist are refused, and nothing is written") {
        val env = new Env
        for
          _ <- env.stored()
          _ <- env.edges.findFresh.succeedsWith(Some(edge("edge-acme", EdgeGroupKind.Partner)))
          partner <- env.service.setEdgeRegion(EdgeId("edge-acme"), Some(almaty.id)).either
          _ <- env.edges.findFresh.succeedsWith(None)
          unknownEdge <- env.service.setEdgeRegion(EdgeId("edge-none"), Some(almaty.id)).either
          _ <- env.edges.findFresh.succeedsWith(Some(edge("edge-almaty", EdgeGroupKind.FirstParty)))
          unknownRegion <- env.service.setEdgeRegion(EdgeId("edge-almaty"), Some(RegionId("aktau"))).either
        yield assertTrue(invalid(partner), missing(unknownEdge), invalid(unknownRegion), env.repository.setEdgeRegion.calls.isEmpty)
      },
    ),
  )

  private def retiring =
    val closed = cell.copy(id = CellId("kz-2"), regionId = astana.id, state = CellState.Closed, weight = 0, publicKeys = List(key2))
    val open = cell.copy(id = CellId("kz-3"), weight = 50, publicKeys = List(publicRsa("kz-3-key")))
    val heavier = cell.copy(id = CellId("kz-4"), weight = 80, publicKeys = List(publicRsa("kz-4-key")))
    val other = closed.copy(id = CellId("kz-5"), publicKeys = List(publicRsa("kz-5-key")))
    val draining = cell.copy(id = CellId("kz-6"), state = CellState.Draining)
    val retirementId = UUID.fromString("00000000-0000-7000-8000-0000000000c1")
    def under(from: CellRecord, heir: CellRecord) =
      CellRetirement(
        id = retirementId,
        cellId = from.id,
        heir = heir.id,
        state = RetirementState.Running,
        cursor = None,
        copied = 0L,
        total = None,
        attempts = 0,
        failure = None,
        notBefore = Instant.EPOCH,
        startedAt = Instant.EPOCH,
        updatedAt = Instant.EPOCH,
      )
    def ready(env: Env, cells: Vector[CellRecord], retiring: Vector[CellRetirement] = Vector.empty): UIO[Unit] =
      env.stored(
        cells = cells,
        retiring = retiring,
      ) *> env.users.countInCellUpTo.succeedsWith(0L) *> env.moves.involvesUnfinished.succeedsWith(false) *>
        env.retirements.create.succeedsWith(RetirementStart.Started) *> env.random.nextUUIDv7.succeedsWith(retirementId) *>
        env.repository.retireCell.succeedsWith(RetireResult.Retired)
    suite("retiring a cell: its answers go to an heir before it is deleted")(
      test("a retirement that the transaction that records it refuses is the refusal of the request, whatever was read before") {
        val env = new Env
        def refused(start: RetirementStart) =
          for
            _ <- ready(env, Vector(closed, open))
            _ <- env.retirements.create.succeedsWith(start)
            result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          yield result
        for
          retiring <- refused(RetirementStart.CellRetiring)
          heirRetiring <- refused(RetirementStart.HeirRetiring)
          isHeir <- refused(RetirementStart.CellIsHeir)
          gone <- refused(RetirementStart.Gone)
        yield assertTrue(conflict(retiring), conflict(heirRetiring), conflict(isHeir), conflict(gone))
      },
      test("a deletion that the transaction refuses because the heir is being retired, or the cell is an heir, is a conflict") {
        val env = new Env
        def refused(result: RetireResult) =
          for
            _ <- env.stored(cells = Vector(closed, open))
            _ <- env.users.countInCellUpTo.succeedsWith(0L)
            _ <- env.moves.involvesUnfinished.succeedsWith(false)
            _ <- env.repository.retireCell.succeedsWith(result)
            outcome <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
          yield outcome
        for
          heirRetiring <- refused(RetireResult.HeirRetiring)
          isHeir <- refused(RetireResult.IsHeir)
        yield assertTrue(conflict(heirRetiring), conflict(isHeir))
      },
      test(
        "a closed cell of a partition with another cell is not deleted: a retirement to the open cell is recorded, and the cell is left as it is",
      ) {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open))
          result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          recorded = env.retirements.create.calls.head
        yield assertTrue(
          result == Right(CellDeletion.Retiring(retirementId, open.id, None)),
          recorded.cellId == closed.id,
          recorded.heir == open.id,
          recorded.state == RetirementState.Running,
          recorded.cursor.isEmpty,
          recorded.copied == 0L,
          env.repository.retireCell.calls.isEmpty,
        )
      },
      test("without an heir named, an open cell is chosen before a closed one before a draining one, the heaviest open one first") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, other, draining, open, heavier))
          toHeavy <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          _ <- ready(env, Vector(closed, other, draining))
          toClosed <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          _ <- ready(env, Vector(closed, draining))
          toDraining <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(
          toHeavy == Right(CellDeletion.Retiring(retirementId, heavier.id, None)),
          toClosed == Right(CellDeletion.Retiring(retirementId, other.id, None)),
          toDraining == Right(CellDeletion.Retiring(retirementId, draining.id, None)),
        )
      },
      test("the heir that is asked for is the one used, when it is another cell of the partition") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open, heavier))
          result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(open.id), discardAudit = false).either
        yield assertTrue(
          result == Right(CellDeletion.Retiring(retirementId, open.id, None)),
          env.retirements.create.calls.map(_.heir) == List(open.id),
        )
      },
      test(
        "an heir that is the cell itself, is not registered, is of another partition, or is being retired itself is refused, and nothing is recorded",
      ) {
        val env = new Env
        val elsewhere = cell.copy(id = CellId("uz-1"), regionId = RegionId("tashkent"))
        for
          _ <- ready(env, Vector(closed, open, other, elsewhere), retiring = Vector(under(other, open)))
          itself <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(closed.id), discardAudit = false).either
          unknown <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(CellId("kz-9")), discardAudit = false).either
          retiringCell <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(other.id), discardAudit = false).either
          otherPartition <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(elsewhere.id), discardAudit = false).either
        yield assertTrue(invalid(itself), invalid(unknown), conflict(retiringCell), invalid(otherPartition), env.retirements.create.calls.isEmpty)
      },
      test("a cell that is being retired is never chosen as an heir") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, other, open), retiring = Vector(under(other, open)))
          result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(result == Right(CellDeletion.Retiring(retirementId, open.id, None)))
      },
      test(
        "the heir has to agree with the cell in its settings, as a move does: a cell that differs or does not answer is refused, and the next one is tried",
      ) {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open, heavier))
          _ <- env.fingerprints.set(closed.id, Some(FakeCellFingerprints.of(Map("issuer" -> "aaaa"))))
          _ <- env.fingerprints.set(heavier.id, Some(FakeCellFingerprints.of(Map("issuer" -> "other"))))
          next <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          differs <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(heavier.id), discardAudit = false).either
          _ <- env.fingerprints.set(open.id, None)
          unreachable <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(open.id), discardAudit = false).either
        yield assertTrue(
          next == Right(CellDeletion.Retiring(retirementId, open.id, None)),
          differing(differs),
          unavailable(unreachable),
          env.retirements.create.calls.size == 1,
        )
      },
      test("when no cell of the partition agrees, the refusal names the settings, and nothing is recorded") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open))
          _ <- env.fingerprints.set(open.id, Some(FakeCellFingerprints.of(Map("issuer" -> "other"))))
          result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(
          result.left.exists {
            case TopologyError.SettingsDiffer(names, cells) => names == List("issuer") && cells == List(open.id); case _ => false
          },
          env.retirements.create.calls.isEmpty,
        )
      },
      test("the preconditions of a deletion stay: users in the directory and an unfinished move refuse the retirement too") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open))
          _ <- env.users.countInCellUpTo.succeedsWith(2L)
          holds <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.involvesUnfinished.succeedsWith(true)
          moving <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          notClosed <- env.service.deleteCell(open.id, lost = false, force = false, heir = None, discardAudit = false).either
        yield assertTrue(conflict(holds), conflict(moving), conflict(notClosed), env.retirements.create.calls.isEmpty)
      },
      test("a cell with a retirement under way is not deleted, and neither is the heir of one") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open, other), retiring = Vector(under(closed, open)))
          again <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          forced <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
          lost <- env.service.deleteCell(closed.id, lost = true, force = false, heir = None, discardAudit = false).either
        yield assertTrue(conflict(again), conflict(forced), conflict(lost), env.repository.retireCell.calls.isEmpty)
      },
      test("the heir of a retirement under way is not deleted, whatever the flags say") {
        val env = new Env
        val heirClosed = open.copy(state = CellState.Closed)
        for
          _ <- ready(env, Vector(closed, heirClosed), retiring = Vector(under(closed, heirClosed)))
          plain <- env.service.deleteCell(heirClosed.id, lost = false, force = false, heir = None, discardAudit = false).either
          forced <- env.service.deleteCell(heirClosed.id, lost = false, force = true, heir = None, discardAudit = false).either
          lost <- env.service.deleteCell(heirClosed.id, lost = true, force = false, heir = None, discardAudit = false).either
        yield assertTrue(conflict(plain), conflict(forced), conflict(lost), env.repository.retireCell.calls.isEmpty)
      },
      test("force deletes at once without handing anything over, and still records the heir for what names the cell") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open))
          result <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
          call = env.repository.retireCell.calls.head
        yield assertTrue(
          result == Right(CellDeletion.Deleted(None)),
          call._1 == closed.id,
          call._2 == Some(open.id),
          call._3.isEmpty,
          !call._4,
          env.retirements.create.calls.isEmpty,
          env.auth.departuresSummary.calls.isEmpty,
        )
      },
      test("a cell that is lost is deleted at once, with the directory and the cell not asked, and the heir is still recorded") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open))
          result <- env.service.deleteCell(closed.id, lost = true, force = false, heir = Some(open.id), discardAudit = false).either
          call = env.repository.retireCell.calls.head
        yield assertTrue(
          result == Right(CellDeletion.Deleted(None)),
          call._2 == Some(open.id),
          call._4,
          env.users.countInCellUpTo.calls.isEmpty,
          env.moves.involvesUnfinished.calls.isEmpty,
          env.retirements.create.calls.isEmpty,
        )
      },
      test(
        "the last cell of its partition has no heir: it is deleted without one when it answers for nothing, and refused for sessions as for tokens",
      ) {
        val env = new Env
        for
          _ <- ready(env, Vector(closed))
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          empty <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          _ <- env.auth.departuresSummary.succeedsWith(summary(0).copy(sessions = 3))
          sessions <- env.service.deleteCell(closed.id, lost = false, force = false, heir = None, discardAudit = false).either
          forced <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
        yield assertTrue(
          empty == Right(CellDeletion.Deleted(None)),
          conflict(sessions),
          sessions.left.exists(_.asInstanceOf[TopologyError].message.contains("3 session")),
          forced == Right(CellDeletion.Deleted(None)),
          env.repository.retireCell.calls.map(_._2) == List(None, None),
          env.retirements.create.calls.isEmpty,
        )
      },
      test("a cell asked to be deleted with an heir of another partition when it is the last of its own is refused: there is none to name") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, cell.copy(id = CellId("uz-1"), regionId = RegionId("tashkent"))))
          result <- env.service.deleteCell(closed.id, lost = false, force = false, heir = Some(CellId("uz-1")), discardAudit = false).either
        yield assertTrue(invalid(result), env.repository.retireCell.calls.isEmpty)
      },
      test("what the transaction of the deletion refuses is a refusal of the request") {
        val env = new Env
        for
          _ <- ready(env, Vector(closed, open))
          _ <- env.repository.retireCell.succeedsWith(RetireResult.HoldsUsers)
          result <- env.service.deleteCell(closed.id, lost = false, force = true, heir = None, discardAudit = false).either
        yield assertTrue(conflict(result))
      },
      test("a retiring cell stays closed: it is not opened, put to drain or taken into any other state, and a change that keeps it closed is made") {
        val env = new Env
        for
          _ <- env.stored(cells = Vector(closed, open), retiring = Vector(under(closed, open)))
          _ <- env.repository.updateCell.succeedsWith(CellUpdate.Updated)
          opened <- env.service.updateCell(closed.copy(state = CellState.Open)).either
          drained <- env.service.updateCell(closed.copy(state = CellState.Draining)).either
          _ <- env.service.updateCell(closed.copy(weight = 7))
        yield assertTrue(conflict(opened), conflict(drained), env.repository.updateCell.calls == List(closed.copy(weight = 7)))
      },
      test("an id of a cell that was deleted is not registered again, and a cell that was not is") {
        val env = new Env
        for
          _ <- env.stored(retired =
            Vector(RetiredCell(cellId = CellId("kz-1"), heir = Some(CellId("kz-3")), retiredAt = Instant.EPOCH, releaseOrderedAt = None)),
          )
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          again <- env.service.createCell(closedCell).either
          fresh <- env.service.createCell(closedCell.copy(id = CellId("kz-7"), publicKeys = List(key2))).either
        yield assertTrue(conflict(again), fresh.isRight, env.repository.createCell.calls.map(_._1.id) == List(CellId("kz-7")))
      },
      test("the id of a cell that answered for a deleted one is not registered again either, and one deleted with no heir row is") {
        val env = new Env
        for
          _ <- env.stored(retired =
            Vector(RetiredCell(cellId = CellId("kz-1"), heir = Some(CellId("kz-3")), retiredAt = Instant.EPOCH, releaseOrderedAt = None)),
          )
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          heir <- env.service.createCell(closedCell.copy(id = CellId("kz-3"))).either
          freed <- env.service.createCell(closedCell.copy(id = CellId("kz-4"), publicKeys = List(key2))).either
        yield assertTrue(conflict(heir), freed.isRight, env.repository.createCell.calls.map(_._1.id) == List(CellId("kz-4")))
      },
      test("the id of a cell that was deleted with no heir is not registered again either: every deleted id is taken") {
        val env = new Env
        for
          _ <- env.stored(retired = Vector(RetiredCell(cellId = CellId("kz-1"), heir = None, retiredAt = Instant.EPOCH, releaseOrderedAt = None)))
          _ <- env.repository.createCell.succeedsWith(CellCreation.Created)
          again <- env.service.createCell(closedCell).either
        yield assertTrue(conflict(again), env.repository.createCell.calls.isEmpty)
      },
      test("the release of a deleted cell's users is ordered once the cell is recorded as deleted, and answers how many it holds, up to the cap") {
        val env = new Env
        val lost = CellId("kz-1")
        for
          now <- Clock.instant
          _ <- env.repository.orderRelease.succeedsWith(true)
          _ <- env.users.countInRetiredCells.succeedsWith(Map(lost -> 3L))
          few <- env.service.releaseUsers(lost)
          _ <- env.users.countInRetiredCells.succeedsWith(Map(lost -> (RetiredCell.HeldCap + 1L)))
          many <- env.service.releaseUsers(lost)
          _ <- env.users.countInRetiredCells.succeedsWith(Map.empty)
          none <- env.service.releaseUsers(lost)
        yield assertTrue(
          few == HeldUsers(users = 3L, more = false),
          many == HeldUsers(users = RetiredCell.HeldCap.toLong, more = true),
          none == HeldUsers.none,
          env.repository.orderRelease.calls == List.fill(3)((lost, now)),
          // one more than the cap is read, which is how "more" is known
          env.users.countInRetiredCells.calls.distinct == List(RetiredCell.HeldCap + 1),
        )
      },
      test("the release of the users of a cell that was not deleted is refused as missing, and nothing is counted") {
        val env = new Env
        for
          _ <- env.repository.orderRelease.succeedsWith(false)
          result <- env.service.releaseUsers(CellId("kz-9")).either
        yield assertTrue(missing(result), env.users.countInRetiredCells.calls.isEmpty)
      },
      test("a retirement is cancelled by its id, and one that is not there is missing") {
        val env = new Env
        for
          _ <- env.retirements.cancel.succeedsWith(Some(under(closed, open)))
          done <- env.service.cancelRetirement(retirementId).either
          _ <- env.retirements.cancel.succeedsWith(None)
          gone <- env.service.cancelRetirement(retirementId).either
        yield assertTrue(done.isRight, missing(gone))
      },
      test("the status of a cell shows the retirement under way") {
        val env = new Env
        for
          _ <- env.stored(cells = Vector(closed, open), retiring = Vector(under(closed, open)))
          _ <- env.users.countInCellUpTo.succeedsWith(0L)
          _ <- env.moves.unfinishedToCounts.succeedsWith(Map.empty)
          _ <- env.moves.unfinishedFromCounts.succeedsWith(Map.empty)
          _ <- env.auth.departuresSummary.succeedsWith(summary(0))
          statuses <- env.service.cellStatuses
        yield assertTrue(statuses(closed.id).retirement.map(_.heir) == Some(open.id), statuses(open.id).retirement.isEmpty)
      },
    )
