package versola.user.move

import versola.auth.TestEnvConfig
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.handoff.{CellEnvelope, CellRegistry}
import versola.user.move.UserMoveRepositorySpec.{now, tokenId, userOne, userTwo}
import versola.util.{RoutingKey, RsaKeyPair, SecureRandom, SecurityService, UnitSpecBase}
import zio.*
import zio.json.*
import zio.test.*

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID

/** The tombstones a cell that is being retired hands to its heir (`kz-1` is the cell that is retired, `kz-2` its heir), with the real envelope
  * between them. */
object TombstonesSpec extends UnitSpecBase:

  private val one = RoutingKey.CellId.parse("kz-1").toOption.get
  private val two = RoutingKey.CellId.parse("kz-2").toOption.get
  private val keys: Map[String, RsaKeyPair] = Map("kz-1" -> TestEnvConfig.authKeyPair, "kz-2" -> TestEnvConfig.anotherCellKeyPair)

  private val retirement = UUID.fromString("00000000-0000-7000-8000-0000000000a1")
  private val otherRetirement = UUID.fromString("00000000-0000-7000-8000-0000000000a2")
  private val window = 1.hour
  private val later = now.plusSeconds(86400)

  private def registry(known: Map[String, RsaKeyPair]): CellRegistry =
    new CellRegistry:
      override def keysOf(cell: String) = ZIO.succeed(known.get(cell).map(TestEnvConfig.publicKeysOf))
      override def encryptionKeyOf(cell: String) = ZIO.succeed(known.get(cell).map(_.publicKey))
      override def all = ZIO.succeed(Nil)
      override def refresh = ZIO.unit
      override def refreshAfterMiss = ZIO.unit

  private class Cell(id: Option[RoutingKey.CellId], known: Map[String, RsaKeyPair] = keys):
    val departures = stub[UserDepartureRepository]
    val configuration = stub[OAuthConfigurationService]

    def service: URIO[SecurityService, Tombstones] =
      ZIO.service[SecurityService].flatMap: security =>
        val pair = id.flatMap(cell => keys.get(cell)).getOrElse(TestEnvConfig.authKeyPair)
        val config = TestEnvConfig.withKeyPairOf(TestEnvConfig.coreConfig, pair).copy(cellId = id)
        Tombstones.live.build.map(_.get[Tombstones]).provide(
          ZLayer.succeed(config),
          ZLayer.succeed(departures),
          ZLayer.succeed[CellEnvelope](CellEnvelope.Impl(config, security, registry(known))),
          ZLayer.succeed(configuration),
          Scope.default,
        )

  private val token = Tombstone.Token(id = tokenId(1), toCell = "kz-3", clientId = "app", expiresAt = later, movedAt = now)
  private val ownToken = Tombstone.Token(id = tokenId(2), toCell = "kz-2", clientId = "app", expiresAt = later, movedAt = now)
  private val session = Tombstone.Session(id = tokenId(3), publicId = "v1.kz-1.sid", toCell = "kz-3", expiresAt = later, movedAt = now)
  private val ownSession = Tombstone.Session(id = tokenId(4), publicId = "v1.kz-1.sid2", toCell = "kz-2", expiresAt = later, movedAt = now)
  private val moved = Tombstone.User(userId = userOne, toCell = "kz-3", expiresAt = now.plus(window))
  private val ownUser = Tombstone.User(userId = userTwo, toCell = "kz-2", expiresAt = now.plus(window))

  private def rows(next: Option[TombstoneCursor]) =
    TombstoneRows(tokens = List(token, ownToken), sessions = List(session, ownSession), users = List(moved, ownUser), next = next)

  private def document(
      retirementId: UUID = retirement,
      from: String = "kz-1",
      to: String = "kz-2",
      after: Option[String] = None,
      version: Int = Tombstones.Version,
      content: TombstoneRows = rows(None),
  ) =
    TombstoneDocument(
      version = version,
      retirementId = retirementId,
      from = from,
      to = to,
      after = after,
      next = None,
      tokens = content.tokens,
      sessions = content.sessions,
      users = content.users,
    )

  private def sealedBy(text: String, purpose: String = CellEnvelope.Purpose.Tombstones, to: RoutingKey.CellId = two) =
    ZIO.service[SecurityService].flatMap: security =>
      val config = TestEnvConfig.withKeyPairOf(TestEnvConfig.coreConfig, TestEnvConfig.authKeyPair).copy(cellId = Some(one))
      CellEnvelope.Impl(config, security, registry(keys)).seal(to, purpose, text.getBytes(StandardCharsets.UTF_8))

  private def importing(heir: Cell, envelope: String, retirementId: UUID = retirement, from: String = "kz-1", after: Option[String] = None) =
    heir.service.flatMap(_.importBatch(envelope, retirementId, from, after)).either

  def spec = suite("Tombstones")(
    suite("export")(
      test("seals the batch for the heir, bound to the retirement, the cells and the place of the walk, and says where the next one starts") {
        val source = Cell(Some(one))
        val heir = Cell(Some(two))
        val next = TombstoneCursor(TombstoneKind.Session, "AQID")
        for
          _ <- source.configuration.widestAccessTokenTtl.succeedsWith(window)
          _ <- source.departures.tombstonesAfter.succeedsWith(rows(Some(next)))
          exported <- source.service.flatMap(_.exportBatch(retirement, "kz-2", Some("t:AQID"), 500))
          opened <- heir.service.flatMap(_ => ZIO.service[SecurityService]).flatMap: security =>
            val config = TestEnvConfig.withKeyPairOf(TestEnvConfig.coreConfig, TestEnvConfig.anotherCellKeyPair).copy(cellId = Some(two))
            CellEnvelope.Impl(config, security, registry(keys)).open(CellEnvelope.Purpose.Tombstones, exported.envelope)
          decoded = String(opened._2, StandardCharsets.UTF_8).fromJson[TombstoneDocument]
          call = source.departures.tombstonesAfter.calls.head
        yield assertTrue(
          opened._1 == "kz-1",
          decoded.exists(_.retirementId == retirement),
          decoded.exists(d => d.from == "kz-1" && d.to == "kz-2" && d.after.contains("t:AQID") && d.next.contains("s:AQID")),
          decoded.exists(d => d.tokens.size == 2 && d.sessions.size == 2 && d.users.size == 2),
          exported.next.contains("s:AQID"),
          exported.rows == 6,
          // read after the cursor, with the limit asked for, and the window of the widest access token
          call._1.contains(TombstoneCursor(TombstoneKind.Token, "AQID")),
          call._2 == 500,
          call._5 == window,
          RoutingKey.decode(exported.envelope).exists(_.cell.contains(two)),
        )
      },
      test("the last batch has no next") {
        val source = Cell(Some(one))
        for
          _ <- source.configuration.widestAccessTokenTtl.succeedsWith(window)
          _ <- source.departures.tombstonesAfter.succeedsWith(rows(None))
          exported <- source.service.flatMap(_.exportBatch(retirement, "kz-2", None, 10))
        yield assertTrue(exported.next.isEmpty)
      },
      test("is refused for this cell as the heir, for what is not a cell id, a cursor that is not one, and a limit out of range; nothing is read") {
        val source = Cell(Some(one))
        for
          service <- source.service
          itself <- service.exportBatch(retirement, "kz-1", None, 10).either
          notACell <- service.exportBatch(retirement, "Not A Cell", None, 10).either
          cursor <- service.exportBatch(retirement, "kz-2", Some("x:1"), 10).either
          userCursor <- service.exportBatch(retirement, "kz-2", Some("u:not-a-uuid"), 10).either
          none <- service.exportBatch(retirement, "kz-2", None, 0).either
          over <- service.exportBatch(retirement, "kz-2", None, Tombstones.MaxBatchRows + 1).either
        yield assertTrue(
          itself == Left(TombstoneError.InvalidCell),
          notACell == Left(TombstoneError.InvalidCell),
          cursor == Left(TombstoneError.InvalidCursor),
          userCursor == Left(TombstoneError.InvalidCursor),
          none == Left(TombstoneError.InvalidLimit),
          over == Left(TombstoneError.InvalidLimit),
          source.departures.tombstonesAfter.calls.isEmpty,
        )
      },
      test("is refused by an auth that is no cell, and when this cell has no key for the heir") {
        val noCell = Cell(None)
        val noKey = Cell(Some(one), known = Map("kz-1" -> TestEnvConfig.authKeyPair))
        for
          _ <- noKey.configuration.widestAccessTokenTtl.succeedsWith(window)
          _ <- noKey.departures.tombstonesAfter.succeedsWith(rows(None))
          first <- noCell.service.flatMap(_.exportBatch(retirement, "kz-2", None, 10)).either
          second <- noKey.service.flatMap(_.exportBatch(retirement, "kz-2", None, 10)).either
        yield assertTrue(first == Left(TombstoneError.NotACell), second == Left(TombstoneError.NoCellKey))
      },
      test("a batch over the byte cap is read again with half the rows") {
        val source = Cell(Some(one))
        val fat = (1 to 600).toList.map(n => token.copy(id = tokenId(n), clientId = "c" * 1000))
        for
          _ <- source.configuration.widestAccessTokenTtl.succeedsWith(window)
          // the rows of a batch of the size asked for are what is read: 600 of them are over the cap, 300 are not
          _ <- source.departures.tombstonesAfter.returnsZIO:
            case (_, limit, _, _, _) => ZIO.succeed(TombstoneRows(fat.take(limit), Nil, Nil, None))
          exported <- source.service.flatMap(_.exportBatch(retirement, "kz-2", None, 600))
        yield assertTrue(source.departures.tombstonesAfter.calls.map(_._2) == List(600, 300), exported.rows == 300)
      },
    ),
    suite("import")(
      test("stores the tombstones of the batch, but those that name this cell, which holds the carried rows itself") {
        val heir = Cell(Some(two))
        for
          _ <- heir.departures.importTombstones.succeedsWith(())
          envelope <- sealedBy(document().toJson)
          result <- importing(heir, envelope)
          stored = heir.departures.importTombstones.calls.head._1
        yield assertTrue(
          result.isRight,
          stored.tokens == List(token),
          stored.sessions == List(session),
          stored.users == List(moved),
        )
      },
      test("is bound to the retirement, the cell that sealed it and the batch: another retirement, another sealer or another place is refused") {
        val heir = Cell(Some(two))
        for
          _ <- heir.departures.importTombstones.succeedsWith(())
          envelope <- sealedBy(document(after = Some("t:AQID")).toJson)
          otherRetirement <- importing(heir, envelope, retirementId = otherRetirement, after = Some("t:AQID"))
          otherSealer <- importing(heir, envelope, from = "kz-3", after = Some("t:AQID"))
          otherBatch <- importing(heir, envelope, after = None)
          otherPlace <- importing(heir, envelope, after = Some("t:AQIE"))
          mislabelled <- sealedBy(document(from = "kz-3").toJson).flatMap(importing(heir, _))
          forThird <- sealedBy(document(to = "kz-3").toJson).flatMap(importing(heir, _))
          inside <- importing(heir, envelope, after = Some("t:AQID"))
        yield assertTrue(
          otherRetirement == Left(TombstoneError.EnvelopeOtherRetirement),
          otherSealer == Left(TombstoneError.EnvelopeOtherCell),
          otherBatch == Left(TombstoneError.EnvelopeOtherBatch),
          otherPlace == Left(TombstoneError.EnvelopeOtherBatch),
          mislabelled == Left(TombstoneError.EnvelopeOtherCell),
          forThird == Left(TombstoneError.EnvelopeOtherCell),
          inside.isRight,
          heir.departures.importTombstones.calls.size == 1,
        )
      },
      test(
        "refuses a seal made for another use, whoever made it, and the seal of tombstones is refused where a move, a handoff or a registration is expected",
      ) {
        val heir = Cell(Some(two))
        val first = Cell(Some(one))
        for
          move <- sealedBy(document().toJson, CellEnvelope.Purpose.UserMove)
          handoff <- sealedBy(document().toJson, CellEnvelope.Purpose.Handoff)
          registration <- sealedBy(document().toJson, CellEnvelope.Purpose.Registration)
          fromMove <- importing(heir, move)
          fromHandoff <- importing(heir, handoff)
          fromRegistration <- importing(heir, registration)
          tombstones <- sealedBy(document().toJson)
          security <- ZIO.service[SecurityService]
          config = TestEnvConfig.withKeyPairOf(TestEnvConfig.coreConfig, TestEnvConfig.anotherCellKeyPair).copy(cellId = Some(two))
          envelope = CellEnvelope.Impl(config, security, registry(keys))
          asMove <- envelope.open(CellEnvelope.Purpose.UserMove, tombstones).either
          asHandoff <- envelope.open(CellEnvelope.Purpose.Handoff, tombstones).either
          asRegistration <- envelope.open(CellEnvelope.Purpose.Registration, tombstones).either
        yield assertTrue(
          fromMove == Left(TombstoneError.Envelope(CellEnvelope.Refused.WrongPurpose)),
          fromHandoff == Left(TombstoneError.Envelope(CellEnvelope.Refused.WrongPurpose)),
          fromRegistration == Left(TombstoneError.Envelope(CellEnvelope.Refused.WrongPurpose)),
          asMove == Left(CellEnvelope.Refused.WrongPurpose),
          asHandoff == Left(CellEnvelope.Refused.WrongPurpose),
          asRegistration == Left(CellEnvelope.Refused.WrongPurpose),
          heir.departures.importTombstones.calls.isEmpty,
        )
      },
      test("refuses an envelope sealed for another cell, one that is not one, and one that expired") {
        val heir = Cell(Some(two))
        val third = Cell(Some(RoutingKey.CellId.parse("kz-3").toOption.get), known = keys + ("kz-3" -> TestEnvConfig.impostorKeyPair))
        for
          envelope <- sealedBy(document().toJson)
          elsewhere <- importing(third, envelope)
          garbage <- importing(heir, "not an envelope")
          _ <- TestClock.adjust(11.minutes)
          late <- importing(heir, envelope)
        yield assertTrue(
          elsewhere.left.exists(_.isInstanceOf[TombstoneError.Envelope]),
          garbage == Left(TombstoneError.Envelope(CellEnvelope.Refused.Malformed)),
          late == Left(TombstoneError.Envelope(CellEnvelope.Refused.Expired)),
          heir.departures.importTombstones.calls.isEmpty,
          third.departures.importTombstones.calls.isEmpty,
        )
      },
      test("refuses a document of another version, one that is not a document, one that names a cell that is not a cell, and one over the row cap") {
        val heir = Cell(Some(two))
        def sends(content: String) = sealedBy(content).flatMap(importing(heir, _))
        val many = (1 to Tombstones.MaxBatchRows + 1).toList.map(n => token.copy(id = tokenId(n)))
        for
          future <- sends(document(version = Tombstones.Version + 1).toJson)
          notADocument <- sends("""{"hello":"world"}""")
          badCell <- sends(document(content = rows(None).copy(tokens = List(token.copy(toCell = "Not A Cell")))).toJson)
          tooMany <- sends(document(content = TombstoneRows(many, Nil, Nil, None)).toJson)
          big <- sealedBy("x" * (Tombstones.MaxBatchBytes + 1)).flatMap(importing(heir, _))
        yield assertTrue(
          future == Left(TombstoneError.Document),
          notADocument == Left(TombstoneError.Document),
          badCell == Left(TombstoneError.Document),
          tooMany == Left(TombstoneError.TooLarge),
          big == Left(TombstoneError.TooLarge),
          heir.departures.importTombstones.calls.isEmpty,
        )
      },
      test("is refused by an auth that is no cell") {
        val noCell = Cell(None)
        for
          envelope <- sealedBy(document().toJson)
          result <- importing(noCell, envelope)
        yield assertTrue(result == Left(TombstoneError.NotACell))
      },
    ),
  ).provide(SecureRandom.live, SecurityService.live)
