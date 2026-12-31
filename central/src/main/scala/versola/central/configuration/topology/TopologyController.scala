package versola.central.configuration.topology

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.configuration.edges.{EdgeId, EdgeService}
import versola.central.configuration.resources.ResourceService
import versola.central.users.{CellRetirementResponse, HeldUsers, MoveBlockers, RetiredCell, RetiredCellResponse}
import versola.central.{Caller, CentralConfig, SecretTransport, authorizeAuth, authorizeBasic}
import versola.util.http.{Observability, Unauthorized}
import versola.util.{Base64, SecurityService}
import zio.http.{Header, Method, Request, Response, Status, handler}
import zio.json.ast.Json
import zio.json.{EncoderOps, JsonCodec}
import zio.metrics.Metric
import zio.schema.*
import zio.{Cause, Clock, Duration, IO, UIO, ZIO}

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.{Arrays, UUID}
import javax.crypto.spec.SecretKeySpec

/** The topology an operator registers (#557): partitions, regions, cells and the region of an edge site. Read with
  * `edges:read` and changed with `edges:manage`, like the edges and their groups it describes.
  */
object TopologyController extends AuditedController:
  type Env = Tracing & TopologyService & EdgeService & CellRegistry & CentralConfig & ResourceService & SecurityService

  def endpoints = List(
    getTopologyEndpoint,
    createRegionEndpoint,
    deleteRegionEndpoint,
    createCellEndpoint,
    updateCellEndpoint,
    deleteCellEndpoint,
    cancelRetirementEndpoint,
    rotateHandoffKeyEndpoint,
    releaseRetiredCellUsersEndpoint,
    setEdgeRegionEndpoint,
    cellsSyncEndpoint,
  )

  /** The cells as an `auth` knows them (#1050): where each is, whether it takes new users, and the public keys it signs its calls
    * with, which are what a cell seals a sign-in for another with and opens one with. Internal: an `auth` of a registered cell
    * or the configured one, with its token; an edge is refused (its own list is `/edge/sync/cells`, which has no keys).
    * Answered from the cells central holds in memory ([[CellRegistry]]), which every replica replaces when a change of them is
    * announced (`cell_change`).
    *
    * Each cell carries the public half of every key it seals a hand-over with (`handoffKeys`, in the order they begin to sign: one, and two while
    * a key is being replaced, the new one published before it signs and the old one after it stopped); every caller that passes the check gets
    * them for every cell. The answer also carries, as `handoffKey`, the private half of the key the caller's own cell signs with at the moment
    * of the request, by central's clock, and only when the caller is a registered cell that has a key in force: decrypted from its storage and
    * encrypted again to the key the caller proved itself with ([[SecretTransport]]), with `notAfter`, the instant the key is removed when another
    * follows it. The configured `auth`, which is no registered cell, gets none, and no caller gets another cell's. `signableFor` is how long
    * a cell may go without a successful read and still sign ([[HandoffKeySettings.signableFor]]).
    *
    * The answer has a `version` (also its `ETag`): it changes when what this caller would be answered changes, by a change of the cells or of
    * their keys and by the clock alone, when a published key reaches its `sign_from` ([[CellRegistry.Snapshot.versionFor]]). A caller that sends
    * it back as `If-None-Match` and finds it current is answered `304` with no body, and nothing is decrypted or encrypted for it. A failure
    * to make the caller's own key leaves the cells and the public keys served, without `handoffKey` and without a version (so that the caller asks
    * again in full next time); it is counted, and logged once a minute at most.
    */
  val cellsSyncEndpoint =
    (Method.GET / "configuration" / "cells" / "sync").audited(Audit.Internal) -> handler { (request: Request) =>
      for
        caller <- authorizeAuth(request)
        config <- ZIO.service[CentralConfig]
        registry <- ZIO.service[CellRegistry]
        snapshot <- registry.snapshot
        now <- Clock.instant
        version = snapshot.versionFor(caller.cellId, now)
        response <-
          if CellsSyncVersion.matches(request.headers.get("If-None-Match"), version) then
            ZIO.succeed(Response.status(Status.NotModified).addHeader(Header.Custom("ETag", CellsSyncVersion.etag(version))))
          else
            val signing =
              caller.cellId.flatMap(cell => snapshot.handoffKeys.get(cell).flatMap(keys => CellHandoffKey.signing(keys, now).map(keys -> _)))
            val prepared: ZIO[CentralConfig & SecurityService & EdgeService, Nothing, Option[Option[HandoffKeyResponse]]] =
              signing match
                case None => ZIO.succeed(Some(None))
                case Some((keys, key)) =>
                  ownKey(caller, key, CellHandoffKey.notAfter(keys, key, config.handoffKeys.keepFor)).foldCauseZIO(
                    cause => keyFailed(cause).as(None),
                    own => ZIO.succeed(Some(Some(own))),
                  )
            prepared.map: own =>
              val body = AuthCellsSyncResponse.of(
                cells = snapshot.cells,
                keys = snapshot.handoffKeys,
                handoffKey = own.flatten,
                signableFor = config.handoffKeys.signableFor,
                version = own.map(_ => version),
              )
              val json = Response.json(body.toJson)
              if own.isDefined then json.addHeader(Header.Custom("ETag", CellsSyncVersion.etag(version))) else json
      yield response
    }

  private val keySyncFailures = Metric.counter("central_handoff_key_sync_failures_total")

  /** When the failure to make a cell's key for the cells sync was last logged: once a minute at most, whatever the number of cells and calls. */
  private val keyFailureLoggedAt = AtomicLong(Long.MinValue)

  private val KeyFailureLogEvery = 60_000L

  private def keyFailed(cause: Cause[Throwable]): UIO[Unit] =
    keySyncFailures.increment *>
      Clock.currentTime(TimeUnit.MILLISECONDS).flatMap: now =>
        val last = keyFailureLoggedAt.get()
        ZIO.when(now - last >= KeyFailureLogEvery && keyFailureLoggedAt.compareAndSet(last, now))(
          ZIO.logWarningCause("a cell's handoff key could not be made for the cells sync; it is served without it", cause),
        ).unit

  /** The private half of a cell's handoff key for the cell that owns it: out of storage's encryption and into the transport's, with the
    * plain bytes cleared as soon as they are encrypted. The failure says nothing of the key. */
  private def ownKey(
      caller: Caller,
      key: CellHandoffKey,
      notAfter: Option[Instant],
  ): ZIO[CentralConfig & SecurityService & EdgeService, Throwable, HandoffKeyResponse] =
    for
      config <- ZIO.service[CentralConfig]
      security <- ZIO.service[SecurityService]
      encrypt <- SecretTransport.to(caller)
      plain <- security.decryptAes256(key.privateKey, SecretKeySpec(config.clientSecretsSecret, "AES"))
      transported <- encrypt(plain).ensuring(ZIO.succeed(Arrays.fill(plain, 0.toByte)))
    yield HandoffKeyResponse(keyId = key.keyId, privateKey = transported, notAfter = notAfter)

  val getTopologyEndpoint =
    (Method.GET / "configuration" / "topology").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        topology <- ZIO.serviceWithZIO[TopologyService](_.get)
        statuses <- ZIO.serviceWithZIO[TopologyService](_.cellStatuses)
        keys <- ZIO.serviceWithZIO[CellRegistry](_.handoffKeys)
        held <- ZIO.serviceWithZIO[TopologyService](_.retiredHeld)
        now <- Clock.instant
        response = TopologyResponse(
          partitions = topology.partitions,
          regions = topology.regions,
          cells = topology.cells.map(cell =>
            CellResponse.of(cell = cell, status = statuses.get(cell.id), handoffKey = HandoffKeyStatus.of(keys.getOrElse(cell.id, Vector.empty), now)),
          ),
          retiredCells = topology.retired.map: cell =>
            val users = held.getOrElse(cell.cellId, HeldUsers.none)
            RetiredCellResponse(
              cellId = cell.cellId,
              heir = cell.heir,
              retiredAt = cell.retiredAt,
              users = users.users,
              usersMore = users.more,
              releaseOrderedAt = cell.releaseOrderedAt,
            ),
        )
      yield Response.json(response.toJson)
    }

  val createRegionEndpoint =
    (Method.POST / "configuration" / "regions").audited(Audit.change("region", Audit.create)) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        body <- request.bodyAs[RegionRecord]
        _ <- Audit.target(body.id)
        response <- answered(Status.Created)(ZIO.serviceWithZIO[TopologyService](_.createRegion(body)))
      yield response
    }

  val deleteRegionEndpoint =
    (Method.DELETE / "configuration" / "regions").audited(Audit.change("region", Audit.delete)) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        regionId <- request.url.queryZIO[RegionId]("regionId")
        _ <- Audit.target(regionId)
        response <- answered(Status.NoContent)(ZIO.serviceWithZIO[TopologyService](_.deleteRegion(regionId)))
      yield response
    }

  val createCellEndpoint =
    (Method.POST / "configuration" / "cells").audited(Audit.change("cell", Audit.create)) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        body <- request.bodyAs[CellRecord]
        _ <- Audit.target(body.id)
        response <- answered(Status.Created)(ZIO.serviceWithZIO[TopologyService](_.createCell(body)))
      yield response
    }

  val updateCellEndpoint =
    (Method.PUT / "configuration" / "cells").audited(Audit.change("cell", Audit.update)) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        body <- request.bodyAs[CellRecord]
        _ <- Audit.target(body.id)
        _ <- Audit.changed(body, "id")
        response <- answered(Status.NoContent)(ZIO.serviceWithZIO[TopologyService](_.updateCell(body)))
      yield response
    }

  /** Deletes a closed cell with no users. Answers `204` when it is gone, and `202` with `{"retirementId", "heir"}` when the partition has another
    * cell and the cell's answers are being copied to it first (see [[TopologyService.deleteCell]]). A cell that users moved out of within the audit
    * retention holds their audit history, and is refused with `409 cell_holds_audit` unless the request says `discardAudit=true`. */
  val deleteCellEndpoint =
    (Method.DELETE / "configuration" / "cells").audited(Audit.change("cell", Audit.delete)) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        cellId <- request.url.queryZIO[CellId]("cellId")
        heir <- request.url.queryZIO[Option[CellId]]("heir")
        // `lost=true`: the cell is gone for good with the users it held (see `TopologyService.deleteCell`).
        lost = request.url.queryParams.getAll("lost").headOption.contains("true")
        // `force=true`: delete now, without handing the answers it keeps for moved users to an heir; those refresh tokens and sessions stop working.
        force = request.url.queryParams.getAll("force").headOption.contains("true")
        // `discardAudit=true`: the audit history of the users that moved out of the cell is deleted with it.
        discardAudit = request.url.queryParams.getAll("discardAudit").headOption.contains("true")
        _ <- Audit.target(cellId)
        response <- ZIO.serviceWithZIO[TopologyService](_.deleteCell(cellId, lost, force, heir, discardAudit)).tap(discarded).map:
          case CellDeletion.Deleted(_) => Response.status(Status.NoContent)
          case CellDeletion.Retiring(retirementId, heir, _) =>
            Response.json(Json.Obj("retirementId" -> Json.Str(retirementId.toString), "heir" -> Json.Str(heir)).toJson).status(Status.Accepted)
        .catchAll:
          case error: TopologyError => refusal(error)
          case failure: Throwable => ZIO.fail(failure)
      yield response
    }

  /** The audit row of a deletion that destroyed the audit history of users says so, and of how many: a count, never who. */
  private def discarded(deletion: CellDeletion): UIO[Unit] =
    val history = deletion match
      case CellDeletion.Deleted(history) => history
      case CellDeletion.Retiring(_, _, history) => history
    ZIO.foreachDiscard(history): kept =>
      Audit.note(s"audit history of ${if kept.more then "at least " else ""}${kept.users} user(s) discarded")

  /** Cancels a retirement: the cell stays registered and closed; what the heir was given stays there and expires. */
  val cancelRetirementEndpoint =
    (Method.DELETE / "configuration" / "cells" / "retirements").audited(Audit.change("cell", Audit.action("cancel-retirement"))) ->
      handler { (request: Request) =>
        for
          _ <- authorizeBasic(request)
          id <- request.url.queryZIO[UUID]("id")
          response <- answered(Status.NoContent)(ZIO.serviceWithZIO[TopologyService](_.cancelRetirement(id)))
        yield response
      }

  /** Replaces the handoff key of a cell at once (see [[TopologyService.rotateHandoffKey]]): the one for a key that may have leaked. Answers
    * `200 {"keyId"}` with the id of the new key, never the key; `404` when the cell does not exist. The audit row says that the key was replaced
    * and names the new key's id. */
  val rotateHandoffKeyEndpoint =
    (Method.POST / "configuration" / "cells" / "handoff-key" / "rotate").audited(Audit.change("cell", Audit.action("rotate-handoff-key"))) ->
      handler { (request: Request) =>
        for
          _ <- authorizeBasic(request)
          body <- request.bodyAs[RotateHandoffKeyRequest]
          _ <- Audit.target(body.cellId)
          response <- ZIO.serviceWithZIO[TopologyService](_.rotateHandoffKey(body.cellId))
            .tap(key => Audit.note(s"handoff key replaced, new key id ${key.keyId}"))
            .map(key => Response.json(RotateHandoffKeyResponse(key.keyId).toJson))
            .catchAll:
              case error: TopologyError => refusal(error)
              case failure: Throwable => ZIO.fail(failure)
        yield response
      }

  /** Orders the users the directory still places in a deleted cell to be released ([[TopologyService.releaseUsers]]): what an operator does for a
    * cell deleted as lost, once its data will not come back. Answers `202 {"users", "more"}` with how many are to be released (they are released in the
    * background); `404` when the id is not a deleted cell. The audit row says how many. */
  val releaseRetiredCellUsersEndpoint =
    (Method.POST / "configuration" / "cells" / "retired" / "release").audited(Audit.change("cell", Audit.action("release-users"))) ->
      handler { (request: Request) =>
        for
          _ <- authorizeBasic(request)
          body <- request.bodyAs[ReleaseRetiredCellUsersRequest]
          _ <- Audit.target(body.cellId)
          response <- ZIO.serviceWithZIO[TopologyService](_.releaseUsers(body.cellId))
            .tap(held => Audit.note(s"release of ${if held.more then "at least " else ""}${held.users} user(s) of the deleted cell ordered"))
            .map(held => Response.json(held.toJson).status(Status.Accepted))
            .catchAll:
              case error: TopologyError => refusal(error)
              case failure: Throwable => ZIO.fail(failure)
        yield response
      }

  /** Where one of the operator's own edge sites is. A body with no `regionId` takes the edge out of any region. */
  val setEdgeRegionEndpoint =
    (Method.PUT / "configuration" / "edges" / "region").audited(Audit.change("edge", Audit.action("region"))) -> handler {
      (request: Request) =>
        for
          _ <- authorizeBasic(request)
          edgeId <- request.url.queryZIO[EdgeId]("edgeId")
          body <- request.bodyAs[SetEdgeRegionRequest]
          _ <- Audit.target(edgeId)
          _ <- Audit.changed(body)
          response <- answered(Status.NoContent)(ZIO.serviceWithZIO[TopologyService](_.setEdgeRegion(edgeId, body.regionId)))
        yield response
    }

  private def answered[R](success: Status)(change: ZIO[R, Throwable | TopologyError, Unit]): ZIO[R, Throwable, Response] =
    change.as(Response.status(success)).catchAll:
      case error: TopologyError => refusal(error)
      case failure: Throwable => ZIO.fail(failure)

  private def refusal(error: TopologyError): IO[Nothing, Response] =
    val (code, status) = error match
      case _: TopologyError.Invalid => ("topology_invalid", Status.BadRequest)
      case _: TopologyError.Missing => ("topology_missing", Status.NotFound)
      case _: TopologyError.Conflict => ("topology_conflict", Status.Conflict)
      case _: TopologyError.SettingsDiffer => ("cell_settings_differ", Status.Conflict)
      case _: TopologyError.CellUnavailable => ("cell_unavailable", Status.ServiceUnavailable)
      case _: TopologyError.AuditHistoryKept => ("cell_holds_audit", Status.Conflict)
    val body = error match
      // the names of the settings, never their values
      case TopologyError.SettingsDiffer(settings, cells) =>
        Response.json(
          Json.Obj("error" -> Json.Str(code), "settings" -> Json.Arr(settings.map(Json.Str(_))*), "cells" -> Json.Arr(cells.map(Json.Str(_))*)).toJson,
        )
      case _: TopologyError.CellUnavailable => Response.json(Json.Obj("error" -> Json.Str(code)).toJson)
      // how many users, and until when: what the operator confirms by sending the request again with `discardAudit=true`
      case TopologyError.AuditHistoryKept(history) =>
        Response.json(
          Json.Obj(
            "error" -> Json.Str(code),
            "users" -> Json.Num(history.users),
            "more" -> Json.Bool(history.more),
            "keptUntil" -> Json.Str(history.keptUntil.toString),
          ).toJson,
        )
      case _ => Response.text(error.message)
    Observability.setError(code, Some(error.message)).as(body.status(status))

/** @param retiredCells the cells that were deleted, each with the cell that answers for it now */
case class TopologyResponse(
    partitions: Vector[PartitionRecord],
    regions: Vector[RegionRecord],
    cells: Vector[CellResponse],
    retiredCells: Vector[RetiredCellResponse],
) derives Schema, JsonCodec

/** A cell as the console reads it: the record, and what the cell's users and moves add to it (versolauth/versola#1051).
  *
  * @param users how many users the directory places in the cell, counted up to a cap (10 000)
  * @param usersMore there are more than `users`
  * @param usersEstimate about how many there are when `usersMore`: an estimate from the statistics of the directory's database, which may be stale;
  *   absent when there is none
  * @param moving how many moves that leave the cell are unfinished
  * @param arriving how many moves into the cell are unfinished; the drain of the cell waits for them
  * @param tokens refresh tokens of moved users the cell still answers `moved` for, from the cell's own report; absent when the
  *   cell did not answer
  * @param sessions the same for browser sessions that moved with their users
  * @param tokensUntil when the last of those tokens and sessions expires; absent with `tokens`, or when there are none
  * @param retirement the retirement of the cell under way (its answers are being copied to an heir before it is deleted), if there is one
  * @param auditHistory what the cell still holds of the audit history of users that moved out of it; absent when it holds none
  * @param drainBlocked set on a draining cell that no open cell of its partition can take users from: `no_open_cell`, `settings_differ`
  *   (the open cells are not configured as the cell is; the names are in `drainBlockedSettings`) or `cell_unavailable` (they did not answer)
  * @param drainBlockedSettings the names of the settings the draining cell differs in from the open cells, with `settings_differ`
  * @param settingsDiffer the names of the settings in which the cell differs from another cell of its partition that answered; empty
  *   when it agrees with them
  * @param moveBlockers the users whose last move out of the cell failed for a reason repeating does not change (`arrive_too_large`, `arrive_blocked`,
  *   `export_too_large`, `target_has_user`, `arrive_rejected`, `invalid_document`): how many (`users`) and the first few with the code (`first`); a drain or
  *   a rebalance does not empty the cell while there are any
  * @param movedPerMinute how many users left the cell per minute over the last five minutes: read from the database, so every instance gives the same number;
  *   absent for a cell that is not being emptied, and when nobody left in the last two minutes (the rate is then unknown, and the console estimates nothing)
  * @param handoffKey which key the cell signs a hand-over with, from central's memory; absent for a cell that has none in force. Never the key
  */
case class CellResponse(
    id: CellId,
    regionId: RegionId,
    internalUrl: String,
    serviceUrl: String,
    mtlsUrl: Option[String],
    trustedCertificates: List[String],
    state: CellState,
    weight: Int,
    publicKeys: List[Json.Obj],
    users: Long,
    usersMore: Boolean,
    usersEstimate: Option[Long],
    moving: Long,
    arriving: Long,
    tokens: Option[Long],
    sessions: Option[Long],
    tokensUntil: Option[Instant],
    drainBlocked: Option[String],
    drainBlockedSettings: List[String],
    settingsDiffer: List[String],
    retirement: Option[CellRetirementResponse],
    auditHistory: Option[CellAuditHistoryResponse],
    handoffKey: Option[HandoffKeyStatus],
    moveBlockers: MoveBlockers,
    movedPerMinute: Option[Double],
) derives Schema, JsonCodec

/** What an operator needs to know of the handoff key of a cell, and nothing of the key: neither the public JWK nor the private half.
  *
  * @param keyId the id (the `kid`) of the key the cell signs with now
  * @param since when it began to sign (`sign_from`)
  * @param next when a replacement that is already published begins to sign; absent when none waits */
case class HandoffKeyStatus(keyId: String, since: Instant, next: Option[Instant]) derives Schema, JsonCodec

object HandoffKeyStatus:
  /** From all the keys of one cell at `now`, by the rules of [[CellHandoffKey]]: the key in force, and the first key whose time has not come. */
  def of(keys: Vector[CellHandoffKey], now: Instant): Option[HandoffKeyStatus] =
    CellHandoffKey.signing(keys, now).map: signing =>
      HandoffKeyStatus(
        keyId = signing.keyId,
        since = signing.signFrom,
        next = keys.filter(_.signFrom.isAfter(now)).minByOption(_.signFrom).map(_.signFrom),
      )

/** What a cell still holds of the audit history of users that moved out of it: deleting the cell destroys it, so the console asks for a
  * confirmation first (`discardAudit=true` on the deletion).
  *
  * @param users how many users left the cell within the audit retention; at least that many when `more`
  * @param more more departures than one read looks at (10 000): `users` is a lower bound
  * @param keptUntil when the history of the last of them ends of itself */
case class CellAuditHistoryResponse(users: Long, more: Boolean, keptUntil: Instant) derives Schema, JsonCodec

object CellResponse:
  def of(cell: CellRecord, status: Option[CellStatus], handoffKey: Option[HandoffKeyStatus]): CellResponse =
    CellResponse(
      id = cell.id,
      regionId = cell.regionId,
      internalUrl = cell.internalUrl,
      serviceUrl = cell.serviceUrl,
      mtlsUrl = cell.mtlsUrl,
      trustedCertificates = cell.trustedCertificates,
      state = cell.state,
      weight = cell.weight,
      publicKeys = cell.publicKeys,
      users = status.fold(0L)(_.users),
      usersMore = status.exists(_.usersMore),
      usersEstimate = status.flatMap(_.usersEstimate),
      moving = status.fold(0L)(_.moving),
      arriving = status.fold(0L)(_.arriving),
      tokens = status.flatMap(_.departures).map(_.tokens),
      sessions = status.flatMap(_.departures).map(_.sessions),
      tokensUntil = status.flatMap(_.departures).flatMap(_.tokensUntil),
      drainBlocked = status.flatMap(_.drainBlocked),
      drainBlockedSettings = status.fold(Nil)(_.drainBlockedSettings),
      settingsDiffer = status.fold(Nil)(_.settingsDiffer),
      retirement = status.flatMap(_.retirement).map(CellRetirementResponse.of),
      auditHistory = status.flatMap(_.auditHistory).map(history =>
        CellAuditHistoryResponse(users = history.users, more = history.more, keptUntil = history.keptUntil),
      ),
      handoffKey = handoffKey,
      moveBlockers = status.fold(MoveBlockers.none)(_.moveBlockers),
      movedPerMinute = status.flatMap(_.movedPerMinute),
    )

case class RotateHandoffKeyRequest(cellId: CellId) derives Schema, JsonCodec

case class ReleaseRetiredCellUsersRequest(cellId: CellId) derives Schema, JsonCodec

/** @param keyId the id (the `kid`) of the new key, which signs from the moment of the answer; the key itself is never returned */
case class RotateHandoffKeyResponse(keyId: String) derives Schema, JsonCodec

case class SetEdgeRegionRequest(
    regionId: Option[RegionId],
) derives Schema, JsonCodec

/** A cell as an edge or a cell is told of it: the record, with the partition its region is in. */
case class CellSyncRecord(
    id: CellId,
    regionId: RegionId,
    partitionId: PartitionId,
    internalUrl: String,
    serviceUrl: String,
    mtlsUrl: Option[String],
    trustedCertificates: List[String],
    state: CellState,
    weight: Int,
) derives Schema, JsonCodec

/** A cell that was deleted, and the cell that answers for it now. */
case class RetiredCellSync(id: CellId, heir: CellId) derives Schema, JsonCodec

/** @param region the region of the edge that asked, which is where it looks for an open cell first; `None` for an
  *               edge in no region and for auth
  * @param retired the cells that were deleted, each with the cell that answers for it now: what names one (a cookie, a token, a `421 moved`) is
  *                routed to its heir. Never chained: an heir is a cell that is registered or is not known
  */
case class CellsSyncResponse(
    cells: Vector[CellSyncRecord],
    region: Option[RegionId],
    retired: Vector[RetiredCellSync],
) derives Schema, JsonCodec

object CellsSyncResponse:
  def of(topology: Topology, region: Option[RegionId]): CellsSyncResponse =
    val partitionOf = topology.regions.map(record => record.id -> record.partitionId).toMap
    CellsSyncResponse(
      cells = topology.cells.flatMap: cell =>
        partitionOf.get(cell.regionId).map: partition =>
          CellSyncRecord(
            id = cell.id,
            regionId = cell.regionId,
            partitionId = partition,
            internalUrl = cell.internalUrl,
            serviceUrl = cell.serviceUrl,
            mtlsUrl = cell.mtlsUrl,
            trustedCertificates = cell.trustedCertificates,
            state = cell.state,
            weight = cell.weight,
          ),
      region = region,
      // a cell deleted with no heir has nobody to route what names it to: the edge is not told of it (the id is taken for good all the same, in central)
      retired = topology.retired.flatMap(cell => cell.heir.map(heir => RetiredCellSync(id = cell.cellId, heir = heir))),
    )

/** A cell as an `auth` is told of it (`GET /configuration/cells/sync`, #1050): the state, the weight and the region, the public
  * RSA JWKs its `auth` signs its calls with and the public EC JWKs a seal from the cell is verified with (`handoffKeys`: a list, so that a
  * key can be replaced with an overlap; one now, two while a key is being replaced, none for a cell that has no key). No address and no certificate: an `auth` does not call another. */
case class AuthCellRecord(
    id: CellId,
    state: CellState,
    weight: Int,
    regionId: RegionId,
    publicKeys: List[Json.Obj],
    handoffKeys: List[Json.Obj],
) derives JsonCodec

/** The caller's own handoff key, the private half: `privateKey` is base64url of [[SecretTransport]] over the PKCS#8 bytes, encrypted to the key the
  * caller proved itself with, so that nothing but its `auth` reads it. */
case class HandoffKeyResponse(keyId: String, privateKey: String, notAfter: Option[Instant]) derives JsonCodec

/** @param handoffKey present only for the `auth` of a registered cell that has a key, and then its own
  * @param signableFor how long a cell may go without a successful read of this answer and still sign (ISO-8601 duration)
  * @param version what the caller sends back as `If-None-Match` to be answered `304` while nothing it would be told has changed; absent when
  *   the caller's own key could not be made, so that it asks again in full */
case class AuthCellsSyncResponse(
    cells: Vector[AuthCellRecord],
    handoffKey: Option[HandoffKeyResponse],
    signableFor: Duration,
    version: Option[String],
) derives JsonCodec

object AuthCellsSyncResponse:
  def of(
      cells: Vector[CellRecord],
      keys: Map[CellId, Vector[CellHandoffKey]],
      handoffKey: Option[HandoffKeyResponse],
      signableFor: Duration,
      version: Option[String],
  ): AuthCellsSyncResponse =
    AuthCellsSyncResponse(
      cells = cells.map(cell =>
        AuthCellRecord(
          id = cell.id,
          state = cell.state,
          weight = cell.weight,
          regionId = cell.regionId,
          publicKeys = cell.publicKeys,
          handoffKeys = keys.getOrElse(cell.id, Vector.empty).map(_.publicKey).toList,
        ),
      ),
      handoffKey = handoffKey,
      signableFor = signableFor,
      version = version,
    )

/** The version of a cells sync answer as an HTTP validator: a strong entity tag. */
object CellsSyncVersion:
  def etag(version: String): String = s"\"$version\""

  /** The version of a body: a digest of it, for an answer that has no snapshot of its own to take a digest of. */
  def of(body: String): String =
    Base64.urlEncode(MessageDigest.getInstance("SHA-256").digest(body.getBytes(StandardCharsets.UTF_8))).take(32)

  /** Whether an `If-None-Match` value (a list of tags, weak ones compared weakly as the RFC says for this header) names `version`. */
  def matches(ifNoneMatch: Option[String], version: String): Boolean =
    ifNoneMatch.exists(_.split(',').iterator.map(_.trim.stripPrefix("W/").stripPrefix("\"").stripSuffix("\"")).contains(version))
