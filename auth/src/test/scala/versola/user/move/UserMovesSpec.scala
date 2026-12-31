package versola.user.move

import versola.audit.{AuthActors, AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.TestEnvConfig
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, OAuthClientRecord, ScopeToken}
import versola.oauth.handoff.{CellEnvelope, CellRegistry}
import versola.user.UserRepository
import versola.user.model.{UserId, UserRecord}
import versola.user.move.UserMoveRepository.{ArrivalEvent, Completed, MovedOut, OwedArrival, Written}
import versola.user.move.UserMoveRepositorySpec.{documentOne, knowsAll, moveOne, moveTwo, now, userOne, userTwo}
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome, AuditUnavailable}
import versola.util.{RoutingKey, RsaKeyPair, SecureRandom, SecurityService, UnitSpecBase}
import zio.*
import zio.json.*
import zio.json.ast.Json
import zio.metrics.Metric
import zio.test.*

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** A user's move as the two cells say it (versolauth/versola#1051): `kz-1` is the cell the user leaves, `kz-2` the one they
  * arrive in, and the envelope between them is the real one. */
object UserMovesSpec extends UnitSpecBase:

  private val one = RoutingKey.CellId.parse("kz-1").toOption.get
  private val two = RoutingKey.CellId.parse("kz-2").toOption.get
  private val keys: Map[String, RsaKeyPair] = Map("kz-1" -> TestEnvConfig.authKeyPair, "kz-2" -> TestEnvConfig.anotherCellKeyPair)

  private val userId = UserId(userOne)

  private def registry(known: Map[String, RsaKeyPair]): CellRegistry =
    new CellRegistry:
      override def keysOf(cell: String) = ZIO.succeed(known.get(cell).map(TestEnvConfig.publicKeysOf))
      override def encryptionKeyOf(cell: String) = ZIO.succeed(known.get(cell).map(_.publicKey))
      override def handoffKeysOf(cell: String) = ZIO.none
      override def ownHandoffKey = ZIO.none
      override def all = ZIO.succeed(Nil)
      override def find(cell: String) = ZIO.none
      override def refresh = ZIO.unit
      override def refreshAfterMiss = ZIO.unit

  /** One cell, with the collaborators of the service as stubs and an audit log of its own. */
  private class Cell(id: Option[RoutingKey.CellId], known: Map[String, RsaKeyPair] = keys, log: Option[AuditEvents] = None):
    val users = stub[UserRepository]
    val departures = stub[UserDepartureRepository]
    val moves = stub[UserMoveRepository]
    val configuration = stub[OAuthConfigurationService]
    val audit = CapturingAuditEvents.shared()

    /** Set to lose the next event the service records, as a stop of the process between the change and its event does. */
    val dying = AtomicBoolean(false)
    def service: URIO[SecurityService, UserMoves] =
      ZIO.service[SecurityService].map: security =>
        val pair = id.flatMap(cell => keys.get(cell)).getOrElse(TestEnvConfig.authKeyPair)
        val config = TestEnvConfig.withKeyPairOf(TestEnvConfig.coreConfig, pair).copy(cellId = id)
        UserMoves.make(
          config,
          users,
          departures,
          moves,
          CellEnvelope.Impl(config, security, registry(known)),
          log.getOrElse(DyingOnce(audit, dying)),
          configuration,
        )

  /** An audit log whose next record, once `armed`, is cut short: the process stops after the change was committed and before the event is queued. */
  private class DyingOnce(delegate: AuditEvents, armed: AtomicBoolean) extends AuditEvents:
    override def record(draft: AuditDraft): IO[AuditUnavailable.type, Unit] = delegate.record(draft)

    override def recordBestEffort(draft: AuditDraft): UIO[Unit] =
      ZIO.suspendSucceed(if armed.getAndSet(false) then ZIO.die(RuntimeException("the process stopped")) else delegate.recordBestEffort(draft))

  /** An audit log whose queue drops everything (a full queue under `drop`, as the log keeps no promise for it) and whose durable store keeps an
    * event under its id once, and refuses while `failing` is set (the cell's database is not answering). */
  private class DroppingQueue(failing: AtomicBoolean = AtomicBoolean(false)) extends AuditEvents:
    private val stored = scala.collection.concurrent.TrieMap.empty[java.util.UUID, (AuditDraft, Instant)]
    private val attempts = java.util.concurrent.atomic.AtomicInteger(0)

    override def record(draft: AuditDraft): IO[AuditUnavailable.type, Unit] = ZIO.unit

    override def recordBestEffort(draft: AuditDraft): UIO[Unit] = ZIO.unit

    override def recordDurably(draft: AuditDraft, id: java.util.UUID, at: Instant): Task[Unit] =
      ZIO.suspendSucceed:
        attempts.incrementAndGet()
        if failing.get then ZIO.fail(RuntimeException("the audit log's table is not answering"))
        else ZIO.succeed(stored.putIfAbsent(id, (draft, at))).unit

    def events: Map[java.util.UUID, (AuditDraft, Instant)] = stored.toMap
    def tries: Int = attempts.get

  /** The completion of the departure owes `owed` until it is recorded, as the repository keeps it. */
  private def owingMovedOut(cell: Cell, owed: MovedOut): UIO[Unit] =
    Ref.make(Option(owed)).flatMap: state =>
      cell.moves.movedOutOwed.returnsZIO(_ => state.get) *> cell.moves.movedOutRecorded.returnsZIO(_ => state.set(None))

  /** The arrival owes the event until it is recorded. */
  private def owingArrival(cell: Cell, event: ArrivalEvent = ArrivalEvent.MovedIn, from: String = "kz-1"): UIO[Unit] =
    Ref.make(Option(OwedArrival(event = event, from = from, at = now))).flatMap: state =>
      cell.moves.arrivalOwed.returnsZIO(_ => state.get) *> cell.moves.arrivalRecorded.returnsZIO(_ => state.set(None))

  private def departure(to: String, state: DepartureState) =
    UserDeparture(userId = userId, toCell = to, moveId = moveOne, state = state, at = now)

  /** A client the rows of `documentOne` name, with the scopes its refresh tokens carry. */
  private val app: OAuthClientRecord =
    TestEnvConfig.mtlsClient(ClientId("app")).copy(scope = Set(ScopeToken("openid"), ScopeToken("offline_access"), ScopeToken("profile")))

  /** A cell that knows the tenants and the client the rows of `documentOne` name. */
  private def knowing(cell: Cell): UIO[Unit] =
    cell.configuration.findByTenant.succeedsWith(Vector(app)) *> cell.configuration.find.succeedsWith(Some(app))

  private def audit(drafts: List[AuditDraft], kind: versola.util.audit.AuditKind) = drafts.filter(_.kind == kind)

  private def audited(drafts: List[AuditDraft], kind: versola.util.audit.AuditKind, details: versola.util.audit.AuditDetails) =
    drafts.size == 1 && drafts.head.kind == kind && drafts.head.userId.contains(userId) && drafts.head.outcome == AuditOutcome.success &&
      drafts.head.actor.contains((AuthActors.service, Some("central"))) && drafts.head.details == details

  /** `kz-1` exports `documentOne` for `kz-2`; the envelope is what `kz-2` is asked to take in. */
  private def exported(
      first: Cell,
      document: UserMoveDocument = documentOne,
      liveAt: Option[Instant] = None,
  ): ZIO[SecurityService, Throwable | MoveError, UserMoves.Exported] =
    first.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Leaving))) *>
      first.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = document, notRead = Map.empty))) *> knowing(first) *>
      first.service.flatMap(_.exportUser(userId, liveAt))

  private def envelopeOf(content: String, purpose: String = CellEnvelope.Purpose.UserMove) =
    ZIO.service[SecurityService].flatMap: security =>
      val config = TestEnvConfig.withKeyPairOf(TestEnvConfig.coreConfig, TestEnvConfig.authKeyPair).copy(cellId = Some(one))
      CellEnvelope.Impl(config, security, registry(keys)).seal(two, purpose, content.getBytes(StandardCharsets.UTF_8))

  private def arriveOf(cell: Cell, envelope: String, from: String = "kz-1", moveId: UUID = moveOne, user: UserId = userId) =
    cell.service.flatMap(_.arrive(envelope, user, from, moveId)).either

  def spec = suite("UserMoves")(
    suite("begin")(
      test("marks a user this cell holds as leaving, for the cell and the move named") {
        val cell = Cell(Some(one))
        for
          _ <- cell.departures.find.succeedsWith(None)
          _ <- cell.users.find.succeedsWith(Some(UserRecord.empty(userId)))
          _ <- cell.departures.begin.succeedsWith(true)
          service <- cell.service
          result <- service.begin(userId, "kz-2", moveOne).either
        yield assertTrue(result.isRight, cell.departures.begin.calls.map(call => (call._1, call._2, call._3)) == List((userId, "kz-2", moveOne)))
      },
      test("is refused with depart_busy, and nothing is recorded as begun, when the writers of the user's rows did not finish in time") {
        val cell = Cell(Some(one))
        for
          _ <- cell.departures.find.succeedsWith(None)
          _ <- cell.users.find.succeedsWith(Some(UserRecord.empty(userId)))
          _ <- cell.departures.begin.returnsZIO(_ => ZIO.fail(DepartureBusy))
          service <- cell.service
          result <- service.begin(userId, "kz-2", moveOne).either
        yield assertTrue(result == Left(MoveError.DepartBusy))
      },
      test("is accepted again for the same cell and move, writes nothing, and does not look at the user") {
        val cell = Cell(Some(one))
        for
          _ <- cell.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Leaving)))
          service <- cell.service
          result <- service.begin(userId, "kz-2", moveOne).either
        yield assertTrue(result.isRight, cell.departures.begin.calls.isEmpty, cell.users.find.calls.isEmpty)
      },
      test("is refused for another cell, and for another move to the same cell, when the user is leaving already") {
        val cell = Cell(Some(one))
        for
          _ <- cell.departures.find.succeedsWith(Some(departure("kz-3", DepartureState.Leaving)))
          otherCell <- cell.service.flatMap(_.begin(userId, "kz-2", moveOne)).either
          _ <- cell.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Leaving)))
          otherMove <- cell.service.flatMap(_.begin(userId, "kz-2", moveTwo)).either
        yield assertTrue(
          otherCell == Left(MoveError.DepartureExists),
          otherMove == Left(MoveError.DepartureExists),
          cell.departures.begin.calls.isEmpty,
        )
      },
      test("is refused for a user this cell does not hold") {
        val cell = Cell(Some(one))
        for
          _ <- cell.departures.find.succeedsWith(None)
          _ <- cell.users.find.succeedsWith(None)
          service <- cell.service
          result <- service.begin(userId, "kz-2", moveOne).either
        yield assertTrue(result == Left(MoveError.UserNotFound), cell.departures.begin.calls.isEmpty)
      },
      test("is refused for a cell that is not a cell id, and for this cell itself") {
        val cell = Cell(Some(one))
        for
          service <- cell.service
          malformed <- service.begin(userId, "KZ 2", moveOne).either
          own <- service.begin(userId, "kz-1", moveOne).either
        yield assertTrue(malformed == Left(MoveError.InvalidCell), own == Left(MoveError.InvalidCell), cell.departures.find.calls.isEmpty)
      },
      test("is refused by an auth that is no cell") {
        val cell = Cell(None)
        for
          service <- cell.service
          result <- service.begin(userId, "kz-2", moveOne).either
        yield assertTrue(result == Left(MoveError.NotACell), cell.departures.begin.calls.isEmpty)
      },
    ),
    suite("digestOf")(
      test("answers the digest the export at that instant answers, reads the rows as of it, and seals nothing") {
        val first = Cell(Some(one))
        for
          result <- exported(first)
          digest <- first.service.flatMap(_.digestOf(userId, result.liveAt))
        yield assertTrue(
          digest == result.digest,
          digest == UserMoveDocument.digest(documentOne),
          first.moves.read.calls == List((userId, moveOne, result.liveAt), (userId, moveOne, result.liveAt)),
        )
      },
      test("is refused for a user who is not leaving, and reads no rows") {
        val first = Cell(Some(one))
        for
          _ <- first.departures.find.succeedsWith(None)
          none <- first.service.flatMap(_.digestOf(userId, now)).either
          _ <- first.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Moved)))
          moved <- first.service.flatMap(_.digestOf(userId, now)).either
        yield assertTrue(none == Left(MoveError.NotLeaving), moved == Left(MoveError.NotLeaving), first.moves.read.calls.isEmpty)
      },
    ),
    suite("exportUser")(
      test(
        "seals the rows of a leaving user for the cell the departure names, with the digest of what it sealed, and that cell opens them as they were",
      ) {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          _ <- second.moves.write.succeedsWith(Written.Inserted)
          _ <- owingArrival(second)
          _ <- knowing(second)
          result <- exported(first)
          target <- second.service
          _ <- target.arrive(result.envelope, userId, "kz-1", moveOne)
          written = second.moves.write.calls.head
        yield assertTrue(
          written._1 == documentOne,
          written._2 == "kz-1",
          result.digest == UserMoveDocument.digest(documentOne),
          first.moves.read.calls == List((userId, moveOne, result.liveAt)),
          // the first export fixes the instant, here the clock's
          result.liveAt == Instant.EPOCH,
        )
      },
      test("leaves out the rows this cell cannot vouch for, and the digest is of what it sealed") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        val unusable = UserMoveRepositorySpec.documentUnusable
        val travelling = MoveShape.unusable(unusable, knowsAll).document
        for
          _ <- second.moves.write.succeedsWith(Written.Inserted)
          _ <- owingArrival(second)
          _ <- knowing(second)
          _ <- first.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Leaving)))
          _ <- first.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = unusable, notRead = Map.empty)))
          _ <- first.configuration.findByTenant.returnsZIO(tenant =>
            ZIO.succeed(if (tenant: String).startsWith("tenant-") then Vector(app) else Vector.empty),
          )
          _ <- first.configuration.find.returnsZIO(id => ZIO.succeed(Option.when(id == ClientId("app"))(app)))
          result <- first.service.flatMap(_.exportUser(userId, None))
          arrived <- arriveOf(second, result.envelope)
          written = second.moves.write.calls.head._1
        yield assertTrue(
          arrived.isRight,
          written == travelling,
          written != unusable,
          !written.consents.exists(_.clientId == "deleted-app"),
          !written.roles.exists(_.tenantId == "deleted-tenant"),
          !written.refreshTokens.exists(_.clientId == "deleted-app"),
          result.digest == UserMoveDocument.digest(travelling),
          result.digest != UserMoveDocument.digest(unusable),
        )
      },
      test("a document over the cap goes with the newest refresh tokens, whole, under the cap, with the digest of what travels") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        val template = documentOne.refreshTokens.head
        def tokenAt(n: Int) =
          template.copy(
            id = Chunk.fromArray(ByteBuffer.allocate(32).putInt(n).array()),
            familyId = s"family-$n",
            issuedAt = now.plusSeconds(n.toLong),
            expiresAt = UserMoveRepositorySpec.tokenExpiry,
            // issued in the sessions of the document: a session no token was issued in would be given up before any token
            sessionId = documentOne.sessions(n % documentOne.sessions.size).id,
            publicSessionId = documentOne.sessions(n % documentOne.sessions.size).publicId,
          )
        val many = documentOne.copy(refreshTokens = (0 until 3000).toList.map(tokenAt))
        for
          _ <- second.moves.write.succeedsWith(Written.Inserted)
          _ <- owingArrival(second)
          _ <- knowing(second)
          result <- exported(first, many)
          arrived <- arriveOf(second, result.envelope)
          written = second.moves.write.calls.head._1
          kept = written.refreshTokens.map(_.issuedAt)
          droppedLatest = many.refreshTokens.map(_.issuedAt).filterNot(kept.contains).maxOption
        yield assertTrue(
          arrived.isRight,
          UserMoveDocument.encode(many).length > UserMoves.MaxDocumentBytes,
          UserMoveDocument.encode(written).length <= UserMoves.MaxDocumentBytes,
          kept.nonEmpty,
          kept.size < many.refreshTokens.size,
          // the newest are kept: nothing that was kept is older than anything that was left out
          kept.min.isAfter(droppedLatest.get),
          kept.contains(tokenAt(2999).issuedAt),
          !kept.contains(tokenAt(0).issuedAt),
          // the remembered devices go before any token does
          written.userAgents.isEmpty,
          written.copy(refreshTokens = Nil, userAgents = Nil) == many.copy(refreshTokens = Nil, userAgents = Nil),
          result.digest == UserMoveDocument.digest(written),
          result.digest != UserMoveDocument.digest(many),
        )
      },
      test("is refused as too large when the document is over the cap with no refresh token at all") {
        val first = Cell(Some(one))
        val huge = documentOne.copy(
          user = documentOne.user.copy(claims = Json.Obj("note" -> Json.Str("x" * (UserMoves.MaxDocumentBytes + 1)))),
        )
        for outcome <- exported(first, huge).either
        yield assertTrue(outcome == Left(MoveError.TooLarge))
      },
      test("a later export of the move is judged at the instant the first one fixed, and answers it") {
        val first = Cell(Some(one))
        val fixed = Instant.parse("2026-11-28T10:00:00Z")
        for
          result <- exported(first, liveAt = Some(fixed))
        yield assertTrue(result.liveAt == fixed, first.moves.read.calls == List((userId, moveOne, fixed)))
      },
      test("is refused for a user who is not leaving, and for one who has moved; nothing is read") {
        val first = Cell(Some(one))
        for
          _ <- first.departures.find.succeedsWith(None)
          none <- first.service.flatMap(_.exportUser(userId, None)).either
          _ <- first.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Moved)))
          moved <- first.service.flatMap(_.exportUser(userId, None)).either
        yield assertTrue(none == Left(MoveError.NotLeaving), moved == Left(MoveError.NotLeaving), first.moves.read.calls.isEmpty)
      },
      test("leaves out a session a client this cell does not know joined: what is sealed is the rows that can be used, and the digest says so") {
        val first = Cell(Some(one))
        val deleted = documentOne.sessions.head.copy(
          id = Chunk.fill(32)(9.toByte),
          publicId = "v1.kz-1.deleted",
          clients = List(UserMoveDocument.SessionClient("deleted-app", now)),
        )
        for
          _ <- first.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Leaving)))
          _ <- first.moves.read.succeedsWith(Some(MoveShape.MoveRows(
            document = documentOne.copy(sessions = documentOne.sessions :+ deleted),
            notRead = Map.empty,
          )))
          _ = first.configuration.find.returns(id => ZIO.succeed(if id == ClientId("deleted-app") then None else Some(app)))
          _ <- first.configuration.findByTenant.succeedsWith(Vector(app))
          exported <- first.service.flatMap(_.exportUser(userId, None))
        yield assertTrue(exported.digest == UserMoveDocument.digest(documentOne))
      },
      test("is refused when this cell has no key for the cell the user is going to, and when the user is gone") {
        val first = Cell(Some(one), known = Map("kz-1" -> TestEnvConfig.authKeyPair))
        val other = Cell(Some(one))
        for
          _ <- first.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Leaving)))
          _ <- first.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = documentOne, notRead = Map.empty)))
          _ <- knowing(first)
          noKey <- first.service.flatMap(_.exportUser(userId, None)).either
          _ <- other.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Leaving)))
          _ <- other.moves.read.succeedsWith(None)
          gone <- other.service.flatMap(_.exportUser(userId, None)).either
        yield assertTrue(noKey == Left(MoveError.NoCellKey), gone == Left(MoveError.UserNotFound))
      },
    ),
    suite("complete")(
      test("completes the departure and records user.moved_out with the cell the user went to, and no deletion") {
        val cell = Cell(Some(one))
        for
          _ <- cell.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = documentOne, notRead = Map.empty)))
          _ <- knowing(cell)
          _ <- cell.moves.complete.succeedsWith(Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = false, leftOut = Map.empty))
          _ <- owingMovedOut(cell, MovedOut(cell = "kz-2", changed = false, leftOut = Map.empty, at = now))
          service <- cell.service
          result <- service.complete(userId, moveOne, "digest", Instant.EPOCH).either
          drafts <- cell.audit.recorded
        yield assertTrue(
          result.isRight,
          audited(
            drafts,
            AuthAuditKinds.UserMovedOut,
            AuthAuditDetails.UserMovedOut(cell = "kz-2", changedAfterExport = false, leftOut = Map.empty),
          ),
          !drafts.exists(_.kind == AuthAuditKinds.AccountDeleted),
          // the rows are shaped with what the configuration of this cell knows of the rows' clients and tenants, and the cap
          cell.moves.complete.calls == List((userId, moveOne, "digest", Instant.EPOCH, knowsAll, UserMoves.MaxDocumentBytes)),
        )
      },
      test("rows that changed after the export are still moved, and the event and the counter say so") {
        val cell = Cell(Some(one))
        def counted = Metric.counter("auth_moved_out_changed_total").value.map(_.count)
        for
          before <- counted
          _ <- cell.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = documentOne, notRead = Map.empty)))
          _ <- knowing(cell)
          _ <- cell.moves.complete.succeedsWith(Completed.Moved(toCell = "kz-2", tokens = 2, sessions = 2, changed = true, leftOut = Map.empty))
          _ <- owingMovedOut(cell, MovedOut(cell = "kz-2", changed = true, leftOut = Map.empty, at = now))
          result <- cell.service.flatMap(_.complete(userId, moveOne, "digest", Instant.EPOCH)).either
          drafts <- cell.audit.recorded
          after <- counted
        yield assertTrue(
          result.isRight,
          audited(
            drafts,
            AuthAuditKinds.UserMovedOut,
            AuthAuditDetails.UserMovedOut(cell = "kz-2", changedAfterExport = true, leftOut = Map.empty),
          ),
          after - before == 1.0,
        )
      },
      test("the rows that did not travel are named by count per kind in the event and counted per kind, with no id or name in either") {
        val cell = Cell(Some(one))
        def counted(kind: String) =
          Metric.counter("auth_move_rows_left_out_total").tagged("kind", kind).value.map(_.count)
        for
          before <- counted("token_over_cap")
          beforeClient <- counted("consent_unknown_client")
          _ <- cell.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = documentOne, notRead = Map.empty)))
          _ <- knowing(cell)
          _ <- cell.moves.complete.succeedsWith(
            Completed.Moved(
              toCell = "kz-2",
              tokens = 1,
              sessions = 0,
              changed = false,
              leftOut = Map(MoveShape.LeftOut.TokenOverCap -> 3, MoveShape.LeftOut.ConsentUnknownClient -> 1),
            ),
          )
          _ <- owingMovedOut(
            cell,
            MovedOut(cell = "kz-2", changed = false, leftOut = Map("token_over_cap" -> 3, "consent_unknown_client" -> 1), at = now),
          )
          result <- cell.service.flatMap(_.complete(userId, moveOne, "digest", Instant.EPOCH)).either
          drafts <- cell.audit.recorded
          after <- counted("token_over_cap")
          afterClient <- counted("consent_unknown_client")
        yield assertTrue(
          result.isRight,
          audited(
            drafts,
            AuthAuditKinds.UserMovedOut,
            AuthAuditDetails.UserMovedOut(
              cell = "kz-2",
              changedAfterExport = false,
              leftOut = Map("token_over_cap" -> 3, "consent_unknown_client" -> 1),
            ),
          ),
          after - before == 3.0,
          afterClient - beforeClient == 1.0,
        )
      },
      test("is accepted again, and the event that was recorded is not recorded twice") {
        val cell = Cell(Some(one))
        for
          _ <- cell.moves.read.succeedsWith(None)
          _ <- cell.moves.complete.succeedsWith(Completed.AlreadyMoved("kz-2"))
          _ <- cell.moves.movedOutOwed.succeedsWith(None)
          service <- cell.service
          result <- service.complete(userId, moveOne, "digest", Instant.EPOCH).either
          drafts <- cell.audit.recorded
        yield assertTrue(result.isRight, drafts.isEmpty)
      },
      test("a completion repeated after the event was lost between the commit and the record records it, once, as the first completion wrote it") {
        val cell = Cell(Some(one))
        // Another kind than the cases above count, and `changed = false`: the counters are the process's, and the cases of this suite run at
        // the same time, so each reads a counter that no other writes.
        def counted = Metric.counter("auth_move_rows_left_out_total").tagged("kind", "token_scope").value.map(_.count)
        val owed = MovedOut(cell = "kz-2", changed = false, leftOut = Map("token_scope" -> 3), at = now)
        for
          before <- counted
          _ <- cell.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = documentOne, notRead = Map.empty)))
          _ <- knowing(cell)
          calls <- Ref.make(0)
          // the repository commits the completion the first time; a repeat finds it done
          _ <- cell.moves.complete.returnsZIO(_ =>
            calls.getAndUpdate(_ + 1).map(n =>
              if n == 0 then
                Completed.Moved(toCell = "kz-2", tokens = 1, sessions = 0, changed = false, leftOut = Map(MoveShape.LeftOut.TokenScope -> 3))
              else Completed.AlreadyMoved("kz-2"),
            ),
          )
          _ <- owingMovedOut(cell, owed)
          service <- cell.service
          _ = cell.dying.set(true)
          first <- service.complete(userId, moveOne, "digest", Instant.EPOCH).exit
          lost <- cell.audit.recorded
          second <- service.complete(userId, moveOne, "digest", Instant.EPOCH).either
          third <- service.complete(userId, moveOne, "digest", Instant.EPOCH).either
          drafts <- cell.audit.recorded
          after <- counted
        yield assertTrue(
          first.isFailure,
          lost.isEmpty,
          second.isRight,
          third.isRight,
          audited(
            drafts,
            AuthAuditKinds.UserMovedOut,
            AuthAuditDetails.UserMovedOut(cell = "kz-2", changedAfterExport = false, leftOut = Map("token_scope" -> 3)),
          ),
          cell.moves.movedOutRecorded.calls.size == 1,
          // the count of the rows left out is made with the event, once
          after - before == 3.0,
        )
      },
      test(
        "the event of a completion is stored in the log before the flag is cleared, under an id of the move and the kind, even when the queue drops every event",
      ) {
        val failing = AtomicBoolean(true)
        val log = DroppingQueue(failing)
        val cell = Cell(Some(one), log = Some(log))
        val owed = MovedOut(cell = "kz-2", changed = false, leftOut = Map.empty, at = now)
        for
          _ <- cell.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = documentOne, notRead = Map.empty)))
          _ <- knowing(cell)
          _ <- cell.moves.complete.succeedsWith(Completed.Moved(toCell = "kz-2", tokens = 1, sessions = 0, changed = false, leftOut = Map.empty))
          _ <- owingMovedOut(cell, owed)
          service <- cell.service
          // the log's storage does not answer: the completion fails, nothing is stored and the flag stays set
          first <- service.complete(userId, moveOne, "digest", Instant.EPOCH).either
          flagAfterFailure = cell.moves.movedOutRecorded.calls.size
          _ = failing.set(false)
          // the repeat stores the event, then clears the flag; a further repeat finds no flag and stores nothing more
          second <- service.complete(userId, moveOne, "digest", Instant.EPOCH).either
          third <- service.complete(userId, moveOne, "digest", Instant.EPOCH).either
          id = UserMoves.eventId(AuthAuditKinds.UserMovedOut, userId, moveOne)
        yield assertTrue(
          first.isLeft,
          flagAfterFailure == 0,
          second.isRight,
          third.isRight,
          log.events.keySet == Set(id),
          log.events(id)._1.kind == AuthAuditKinds.UserMovedOut,
          // the time it is stored under is the time the row owes it at, so that a repeat is the same row
          log.events(id)._2 == now,
          cell.moves.movedOutRecorded.calls.size == 1,
        )
      },
      test("is refused for a user who is not leaving, or whose departure is of another move") {
        val cell = Cell(Some(one))
        for
          _ <- cell.moves.read.succeedsWith(Some(MoveShape.MoveRows(document = documentOne, notRead = Map.empty)))
          _ <- knowing(cell)
          _ <- cell.moves.complete.succeedsWith(Completed.NotLeaving)
          service <- cell.service
          result <- service.complete(userId, moveTwo, "digest", Instant.EPOCH).either
          drafts <- cell.audit.recorded
        yield assertTrue(result == Left(MoveError.NotLeaving), drafts.isEmpty)
      },
    ),
    suite("cancel")(
      test("abandons a leaving departure") {
        val cell = Cell(Some(one))
        for
          _ <- cell.departures.cancel.succeedsWith(true)
          service <- cell.service
          result <- service.cancel(userId, moveOne).either
        yield assertTrue(result.isRight, cell.departures.cancel.calls == List((userId, moveOne)))
      },
      test("is accepted for a user who is not leaving, and refused for one who has moved") {
        val none = Cell(Some(one))
        val moved = Cell(Some(one))
        for
          _ <- none.departures.cancel.succeedsWith(false)
          _ <- none.departures.find.succeedsWith(None)
          _ <- moved.departures.cancel.succeedsWith(false)
          _ <- moved.departures.find.succeedsWith(Some(departure("kz-2", DepartureState.Moved)))
          accepted <- none.service.flatMap(_.cancel(userId, moveOne)).either
          refused <- moved.service.flatMap(_.cancel(userId, moveOne)).either
        yield assertTrue(accepted.isRight, refused == Left(MoveError.UserMoved))
      },
      test("is accepted, and removes nothing, for a user whose row is of another move: a late cancel of an abandoned move") {
        val newer = Cell(Some(one))
        for
          _ <- newer.departures.cancel.succeedsWith(false)
          _ <- newer.departures.find.succeedsWith(Some(departure("kz-3", DepartureState.Leaving).copy(moveId = moveTwo)))
          result <- newer.service.flatMap(_.cancel(userId, moveOne)).either
        yield assertTrue(result.isRight, newer.departures.cancel.calls == List((userId, moveOne)))
      },
    ),
    suite("arrive")(
      test("records user.moved_in with the cell the envelope came from, once") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          _ <- second.moves.write.succeedsWith(Written.Inserted)
          _ <- owingArrival(second)
          _ <- knowing(second)
          result <- exported(first)
          _ <- arriveOf(second, result.envelope)
          drafts <- second.audit.recorded
        yield assertTrue(audited(drafts, AuthAuditKinds.UserMovedIn, AuthAuditDetails.UserMoved(cell = "kz-1")))
      },
      test("a repeat after the event was lost between the write and the record records it, once; a further repeat records nothing") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          calls <- Ref.make(0)
          _ <- second.moves.write.returnsZIO(_ => calls.getAndUpdate(_ + 1).map(n => if n == 0 then Written.Inserted else Written.Replaced))
          _ <- owingArrival(second)
          _ <- knowing(second)
          result <- exported(first)
          service <- second.service
          _ = second.dying.set(true)
          attempt <- service.arrive(envelope = result.envelope, userId = userId, from = "kz-1", moveId = moveOne).exit
          lost <- second.audit.recorded
          repeat <- service.arrive(envelope = result.envelope, userId = userId, from = "kz-1", moveId = moveOne).either
          again <- service.arrive(envelope = result.envelope, userId = userId, from = "kz-1", moveId = moveOne).either
          drafts <- second.audit.recorded
        yield assertTrue(
          attempt.isFailure,
          lost.isEmpty,
          repeat.isRight,
          again.isRight,
          audited(drafts, AuthAuditKinds.UserMovedIn, AuthAuditDetails.UserMoved(cell = "kz-1")),
        )
      },
      test("the event of an arrival is stored in the log before the flag is cleared, and a failure of the log leaves the flag set for the repeat") {
        val failing = AtomicBoolean(true)
        val log = DroppingQueue(failing)
        val first = Cell(Some(one))
        val second = Cell(Some(two), log = Some(log))
        for
          calls <- Ref.make(0)
          _ <- second.moves.write.returnsZIO(_ => calls.getAndUpdate(_ + 1).map(n => if n == 0 then Written.Inserted else Written.Replaced))
          _ <- owingArrival(second)
          _ <- knowing(second)
          result <- exported(first)
          service <- second.service
          attempt <- service.arrive(envelope = result.envelope, userId = userId, from = "kz-1", moveId = moveOne).either
          flagAfterFailure = second.moves.arrivalRecorded.calls.size
          _ = failing.set(false)
          repeat <- service.arrive(envelope = result.envelope, userId = userId, from = "kz-1", moveId = moveOne).either
          id = UserMoves.eventId(AuthAuditKinds.UserMovedIn, userId, moveOne)
        yield assertTrue(
          attempt.isLeft,
          flagAfterFailure == 0,
          repeat.isRight,
          log.events.keySet == Set(id),
          log.events(id)._2 == now,
          second.moves.arrivalRecorded.calls.size == 1,
        )
      },
      test("a catch-up for the same move replaces the rows and records no second event") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          _ <- second.moves.write.succeedsWith(Written.Replaced)
          _ <- second.moves.arrivalOwed.succeedsWith(None)
          _ <- knowing(second)
          result <- exported(first)
          outcome <- arriveOf(second, result.envelope)
          drafts <- second.audit.recorded
        yield assertTrue(outcome.isRight, drafts.isEmpty)
      },
      test(
        "the request that carries the largest document an export may make, sealed and wrapped as central sends it, is within what the route reads",
      ) {
        for
          envelope <- envelopeOf("x" * UserMoves.MaxDocumentBytes)
          body = UserMoveController.ArrivalRequest(envelope = envelope, userId = userId, from = "kz-1", moveId = moveOne).toJson
        yield assertTrue(body.length > UserMoves.MaxDocumentBytes, body.length <= UserMoveController.MaxArrivalBody)
      },
      test("is refused with user_exists when the user, the move or an identifier is held here, and nothing is recorded") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          _ <- second.moves.write.succeedsWith(Written.Taken)
          _ <- knowing(second)
          result <- exported(first)
          outcome <- arriveOf(second, result.envelope)
          drafts <- second.audit.recorded
        yield assertTrue(outcome == Left(MoveError.UserExists), drafts.isEmpty)
      },
      test("is refused with arrival_timeout when the storage gave the write up, and nothing is recorded") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          _ <- second.moves.write.succeedsWith(Written.TimedOut)
          _ <- knowing(second)
          result <- exported(first)
          outcome <- arriveOf(second, result.envelope)
          drafts <- second.audit.recorded
        yield assertTrue(outcome == Left(MoveError.ArrivalTimeout), drafts.isEmpty)
      },
      test("is refused with arrival_discarded when the move was abandoned here, and nothing is recorded") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          _ <- second.moves.write.succeedsWith(Written.Discarded)
          _ <- knowing(second)
          result <- exported(first)
          outcome <- arriveOf(second, result.envelope)
          drafts <- second.audit.recorded
        yield assertTrue(outcome == Left(MoveError.ArrivalDiscarded), MoveError.ArrivalDiscarded.code == "arrival_discarded", drafts.isEmpty)
      },
      test("is refused when the envelope was sealed by another cell than the one named, for another user, or for another move; nothing is written") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        for
          _ <- second.moves.write.succeedsWith(Written.Inserted)
          _ <- owingArrival(second)
          _ <- knowing(second)
          result <- exported(first)
          otherCell <- arriveOf(second, result.envelope, from = "kz-3")
          otherUser <- arriveOf(second, result.envelope, user = UserId(userTwo))
          otherMove <- arriveOf(second, result.envelope, moveId = moveTwo)
        yield assertTrue(
          otherCell == Left(MoveError.EnvelopeOtherCell),
          otherUser == Left(MoveError.EnvelopeOtherUser),
          otherMove == Left(MoveError.EnvelopeOtherMove),
          second.moves.write.calls.isEmpty,
        )
      },
      test("is refused for an envelope sealed for another cell, one of another purpose, one that is not one, and one that expired") {
        val first = Cell(Some(one))
        val second = Cell(Some(two))
        val third = Cell(Some(RoutingKey.CellId.parse("kz-3").toOption.get), known = keys + ("kz-3" -> TestEnvConfig.impostorKeyPair))
        for
          result <- exported(first)
          // sealed for kz-2 and presented to kz-3
          elsewhere <- arriveOf(third, result.envelope)
          // tombstones of kz-1 for kz-2: made by the same primitive, for another use
          tombstones <- envelopeOf(documentOne.toJson, CellEnvelope.Purpose.Tombstones)
          wrongUse <- arriveOf(second, tombstones)
          garbage <- arriveOf(second, "not an envelope")
          _ <- TestClock.adjust(11.minutes)
          late <- arriveOf(second, result.envelope)
        yield assertTrue(
          elsewhere.left.exists(_.isInstanceOf[MoveError.Envelope]),
          wrongUse == Left(MoveError.Envelope(CellEnvelope.Refused.WrongPurpose)),
          garbage == Left(MoveError.Envelope(CellEnvelope.Refused.Malformed)),
          late == Left(MoveError.Envelope(CellEnvelope.Refused.Expired)),
          second.moves.write.calls.isEmpty,
        )
      },
      test("is refused for a document of a version this build does not know, and for one that is not a document, or names two users") {
        val second = Cell(Some(two))
        def arrives(content: String) = envelopeOf(content).flatMap(arriveOf(second, _))
        for
          _ <- knowing(second)
          future <- arrives(documentOne.copy(version = UserMoveDocument.Version + 1).toJson)
          notADocument <- arrives("""{"hello":"world"}""")
          twoUsers <- arrives(documentOne.copy(userId = UUID.randomUUID()).toJson)
        yield assertTrue(
          future == Left(MoveError.Document(UserMoveDocument.DocumentError.UnsupportedVersion(UserMoveDocument.Version + 1))),
          notADocument == Left(MoveError.Document(UserMoveDocument.DocumentError.Invalid)),
          twoUsers == Left(MoveError.Document(UserMoveDocument.DocumentError.Invalid)),
          second.moves.write.calls.isEmpty,
        )
      },
      test("is refused as too large for a document over the cap, before it is parsed") {
        val second = Cell(Some(two))
        for
          big <- envelopeOf("x" * (UserMoves.MaxDocumentBytes + 1))
          outcome <- arriveOf(second, big)
        yield assertTrue(outcome == Left(MoveError.TooLarge), second.moves.write.calls.isEmpty)
      },
      test("is refused when the rows name a tenant, a client or a scope this cell does not know, and when it knows none") {
        val second = Cell(Some(two))
        val unknownClient = Cell(Some(two))
        val unknownTenant = Cell(Some(two))
        val narrow = Cell(Some(two))
        def invalid(what: String) = Left(MoveError.Document(UserMoveDocument.DocumentError.NotInConfiguration(what)))
        val widerToken = documentOne.copy(refreshTokens = documentOne.refreshTokens.map(_.copy(scope = List("openid", "admin"))))
        for
          _ <- second.moves.write.succeedsWith(Written.Inserted)
          _ <- owingArrival(second)
          _ <- unknownClient.configuration.findByTenant.succeedsWith(Vector(app))
          _ <- unknownClient.configuration.find.succeedsWith(None)
          _ <- unknownTenant.configuration.findByTenant.succeedsWith(Vector.empty)
          _ <- unknownTenant.configuration.find.succeedsWith(Some(app))
          _ <- knowing(narrow)
          client <- exported(Cell(Some(one))).flatMap(e => arriveOf(unknownClient, e.envelope))
          tenant <- exported(Cell(Some(one))).flatMap(e => arriveOf(unknownTenant, e.envelope))
          // sealed by hand: the exporting cell would have left such a token out, and the arrival must still refuse one that comes
          scope <- envelopeOf(widerToken.toJson).flatMap(arriveOf(narrow, _))
          // the control: the same rows with a scope the client allows are taken
          _ <- knowing(second)
          taken <- exported(Cell(Some(one))).flatMap(e => arriveOf(second, e.envelope))
        yield assertTrue(
          client == invalid("consent_client"),
          tenant == invalid("role_tenant"),
          scope == invalid("token_scope"),
          taken.isRight,
          unknownClient.moves.write.calls.isEmpty,
          unknownTenant.moves.write.calls.isEmpty,
          narrow.moves.write.calls.isEmpty,
        )
      },
      test("is refused when a session names a client this cell does not know, as the export would have left it out, and nothing is written") {
        val unknownClient = Cell(Some(two))
        val sessionsOnly = documentOne.copy(roles = Nil, consents = Nil, refreshTokens = Nil)
        for
          _ <- unknownClient.configuration.findByTenant.succeedsWith(Vector(app))
          _ <- unknownClient.configuration.find.succeedsWith(None)
          refused <- envelopeOf(sessionsOnly.toJson).flatMap(arriveOf(unknownClient, _))
        yield assertTrue(
          refused == Left(MoveError.Document(UserMoveDocument.DocumentError.NotInConfiguration("session_client"))),
          unknownClient.moves.write.calls.isEmpty,
        )
      },
    ),
    suite("keep")(
      test("keeps the arrival of the move, and refuses with no_arrival when there is none") {
        val cell = Cell(Some(two))
        for
          _ <- cell.moves.keep.succeedsWith(true)
          kept <- cell.service.flatMap(_.keep(userId, moveOne)).either
          _ <- cell.moves.keep.succeedsWith(false)
          none <- cell.service.flatMap(_.keep(userId, moveTwo)).either
        yield assertTrue(
          kept.isRight,
          none == Left(MoveError.NoArrival),
          cell.moves.keep.calls.map(call => (call._1, call._2)) == List((userId, moveOne), (userId, moveTwo)),
        )
      },
    ),
    suite("forgetArrival")(
      test("removes what a pending arrival left, with the event user.arrival_discarded naming the cell it came from") {
        val cell = Cell(Some(two))
        for
          _ <- TestClock.setTime(now)
          _ <- cell.moves.discard.succeedsWith(Some("kz-1"))
          _ <- owingArrival(cell, ArrivalEvent.Discarded)
          service <- cell.service
          _ <- service.forgetArrival(userId = userId, moveId = moveOne, from = "kz-1")
          drafts <- cell.audit.recorded
        yield assertTrue(
          // the cell's own clock stamps the discarded arrival, and the cell the move came from is the one central names
          cell.moves.discard.calls == List((userId, moveOne, "kz-1", now)),
          audited(drafts, AuthAuditKinds.UserArrivalDiscarded, AuthAuditDetails.UserMoved(cell = "kz-1")),
        )
      },
      test("refuses a cell the move came from that is not a cell id, and touches nothing") {
        val cell = Cell(Some(two))
        for
          service <- cell.service
          malformed <- service.forgetArrival(userId = userId, moveId = moveOne, from = "Not A Cell!").either
          empty <- service.forgetArrival(userId = userId, moveId = moveOne, from = "").either
          drafts <- cell.audit.recorded
        yield assertTrue(
          malformed == Left(MoveError.InvalidCell),
          empty == Left(MoveError.InvalidCell),
          cell.moves.discard.calls.isEmpty,
          drafts.isEmpty,
        )
      },
      test("does nothing, and records nothing, when the move never arrived or the arrival was done with") {
        val cell = Cell(Some(two))
        for
          _ <- cell.moves.discard.succeedsWith(None)
          _ <- cell.moves.arrivalOwed.succeedsWith(None)
          service <- cell.service
          _ <- service.forgetArrival(userId = userId, moveId = moveTwo, from = "kz-1")
          drafts <- cell.audit.recorded
        yield assertTrue(drafts.isEmpty, cell.moves.discard.calls.map(call => (call._1, call._2, call._3)) == List((userId, moveTwo, "kz-1")))
      },
      test("a repeat after the event was lost between the discard and the record records it, once") {
        val cell = Cell(Some(two))
        for
          calls <- Ref.make(0)
          _ <- cell.moves.discard.returnsZIO(_ => calls.getAndUpdate(_ + 1).map(n => Option.when(n == 0)("kz-1")))
          _ <- owingArrival(cell, ArrivalEvent.Discarded)
          service <- cell.service
          _ = cell.dying.set(true)
          attempt <- service.forgetArrival(userId = userId, moveId = moveOne, from = "kz-1").exit
          repeat <- service.forgetArrival(userId = userId, moveId = moveOne, from = "kz-1").either
          again <- service.forgetArrival(userId = userId, moveId = moveOne, from = "kz-1").either
          drafts <- cell.audit.recorded
        yield assertTrue(
          attempt.isFailure,
          repeat.isRight,
          again.isRight,
          audited(drafts, AuthAuditKinds.UserArrivalDiscarded, AuthAuditDetails.UserMoved(cell = "kz-1")),
        )
      },
    ),
  ).provide(SecureRandom.live, SecurityService.live)
