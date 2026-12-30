package versola.central.configuration.edges

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.configuration.clients.ClientId
import versola.central.configuration.partners.{PartnerId, PartnerRecord, PartnerRegistry}
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.tenants.{TenantId, TenantRepository}
import versola.central.configuration.topology.CellRegistry
import versola.central.configuration.topology.{RegionId, TopologyRepository}
import versola.central.{CentralConfig, authorizeAuth, authorizeBasic}
import versola.util.Base64Url
import versola.util.http.{AccessLogPolicy, Observability, OverloadPolicy, RateLimitPolicies}
import zio.http.*
import zio.json.ast.Json
import zio.json.{EncoderOps, JsonCodec, JsonEncoder}
import zio.schema.*
import zio.{Duration, UIO, ZIO}

import java.time.Instant

object EdgeController extends AuditedController:
  type Env =
    Tracing & EdgeService & CellRegistry & EdgeGroupService & EdgeIdentityService & EdgeCertificateRepository & PartnerRegistry & ResourceService &
      CentralConfig & TenantRepository & TopologyRepository & ClientCertificateRelayService

  def endpoints = List(
    getAllEdgesEndpoint,
    registerEdgeEndpoint,
    rotateEdgeKeyEndpoint,
    deleteOldEdgeKeyEndpoint,
    deleteEdgeEndpoint,
    edgesRegistryEndpoint,
    setEdgeDpopEndpoint,
    getEdgePoliciesEndpoint,
    patchEdgePoliciesEndpoint,
    recommendedRateLimitsEndpoint,
    createEdgeGroupEndpoint,
    getEdgeGroupsEndpoint,
    createEnrollmentTokenEndpoint,
    getClientCertificateRelayEndpoint,
    setEdgeClientCertificateRelayEndpoint,
    setEdgeCertificateBoundEndpoint,
    setTenantClientCertificateRelayEndpoint,
  )

  val getAllEdgesEndpoint =
    (Method.GET / "configuration" / "edges").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[EdgeService]
        edges <- service.getAllEdges
        partners <- ZIO.serviceWithZIO[PartnerRegistry](_.getAll)
        certificates <- ZIO.serviceWithZIO[EdgeCertificateRepository](_.latest)
        regions <- ZIO.serviceWithZIO[TopologyRepository](_.getEdgeRegions)
        response = GetAllEdgesResponse(
          edges = edges
            .map: edge =>
              EdgeResponse
                .of(edge, partners.find(_.groupId == edge.groupId), certificates.get(edge.id))
                .copy(regionId = regions.get(edge.id))
            .toList,
        )
      yield Response.json(response.toJson)
    }

  val registerEdgeEndpoint =
    (Method.POST / "configuration" / "edges").audited(Audit.change("edge", Audit.create, revealsSecret = true)) -> handler {
      (request: Request) =>
        for
          _ <- authorizeBasic(request)
          service <- ZIO.service[EdgeService]
          body <- request.bodyAs[RegisterEdgeRequest]
          _ <- Audit.target(body.id)
          groupId = body.groupId.getOrElse(EdgeGroup.DefaultId)
          group <- ZIO.serviceWithZIO[EdgeGroupService](_.find(groupId))
          response <- group match
            case None => ZIO.succeed(Response.text(s"edge group '$groupId' does not exist").status(Status.UnprocessableEntity))
            // a partner's edge is registered through the partner (`POST /edge/partner/edges`), without a key: the edge makes its own and
            // central makes none for it, so the operator's route, which answers a private key, is not for a group of that kind
            case Some(group) if group.kind == EdgeGroupKind.Partner =>
              ZIO.succeed(
                Response.text(s"edge group '$groupId' is a partner's: its edges are registered through the partner, and make their own keys")
                  .status(Status.UnprocessableEntity),
              )
            case Some(_) =>
              service.registerEdge(body.id, groupId, body.publicUrl).map: keyPair =>
                val privateKeyEncoded = Base64Url.encode(keyPair.privateKey.getEncoded)
                Response.json(ServiceKeyResponse(keyId = keyPair.keyId, privateKey = privateKeyEncoded).toJson).status(Status.Created)
        yield response
    }

  /** Creates a group of edges. The kind is the operator's decision and is not changed afterwards; an existing id is
    * answered `409` and left as it was. */
  val createEdgeGroupEndpoint =
    (Method.POST / "configuration" / "edge-groups").audited(Audit.change("edge-group", Audit.create)) -> handler {
      (request: Request) =>
        for
          _ <- authorizeBasic(request)
          body <- request.bodyAs[EdgeGroupRecord]
          _ <- Audit.target(body.id)
          created <- ZIO.serviceWithZIO[EdgeGroupService](_.create(body))
        yield if created then Response.json(body.toJson).status(Status.Created) else Response.status(Status.Conflict)
    }

  val getEdgeGroupsEndpoint =
    (Method.GET / "configuration" / "edge-groups").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        groups <- ZIO.serviceWithZIO[EdgeGroupService](_.getAll)
      yield Response.json(GetEdgeGroupsResponse(groups).toJson)
    }

  /** A one-time token for the named edge to trade for its first certificate, shown once. */
  val createEnrollmentTokenEndpoint =
    (Method.POST / "configuration" / "edges" / "enrollment-tokens").audited(Audit.change(
      "edge",
      Audit.action("enrollment-tokens"),
      revealsSecret = true,
    )) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        _ <- Audit.target(edgeId)
        hours <- ZIO.succeed(request.url.queryParams.getAll("validityHours").headOption.flatMap(_.toLongOption))
        validity = hours.fold(EdgeIdentityService.TokenValidity)(h => Duration.fromSeconds(h * 3600L))
        response <- ZIO.serviceWithZIO[EdgeIdentityService](_.issueEnrollmentToken(edgeId, validity)).map: issued =>
          Response.json(EnrollmentTokenResponse(token = issued.token, expiresAt = issued.expiresAt).toJson).status(Status.Created)
        .catchSome:
          case error: EdgeIdentityService.Refused => ZIO.succeed(Response.text(error.getMessage).status(Status.NotFound))
      yield response
    }

  val rotateEdgeKeyEndpoint =
    (Method.POST / "configuration" / "edges" / "rotate-key").audited(Audit.change(
      "edge-key",
      Audit.action("rotate-key"),
      Some("edge"),
      revealsSecret = true,
    )) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[EdgeService]
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        _ <- Audit.target(edgeId)
        edge <- service.findFresh(edgeId)
        // a partner's edge replaces its key itself, with the one it makes (`signingKey` of the certificate renewal); central makes no key for it
        response <-
          if edge.exists(_.groupKind == EdgeGroupKind.Partner) then
            ZIO.succeed(
              Response.text(
                "a partner's edge makes its own signing key: it replaces it when it renews its certificate",
              ).status(Status.UnprocessableEntity),
            )
          else
            service.rotateEdgeKey(edgeId).map: keyPair =>
              Response.json(ServiceKeyResponse(keyId = keyPair.keyId, privateKey = Base64Url.encode(keyPair.privateKey.getEncoded)).toJson)
      yield response
    }

  val deleteOldEdgeKeyEndpoint =
    (Method.DELETE / "configuration" / "edges" / "old-key").audited(Audit.change(
      "edge-key",
      Audit.delete,
      Some("edge"),
    )) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[EdgeService]
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        _ <- Audit.target(edgeId)
        _ <- service.deleteOldEdgeKey(edgeId)
      yield Response.status(Status.NoContent)
    }

  val deleteEdgeEndpoint =
    (Method.DELETE / "configuration" / "edges").audited(Audit.change("edge", Audit.delete)) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[EdgeService]
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        _ <- Audit.target(edgeId)
        // before the edge goes, and its record of certificates with it
        _ <- ZIO.serviceWithZIO[ClientCertificateRelayService](_.retire(edgeId))
        _ <- service.deleteEdge(edgeId)
      yield Response.status(Status.NoContent)
    }

  val setEdgeDpopEndpoint =
    (Method.PUT / "configuration" / "edges" / "dpop").audited(Audit.change("edge", Audit.action("dpop"))) -> handler {
      (request: Request) =>
        for
          _ <- authorizeBasic(request)
          service <- ZIO.service[EdgeService]
          edgeId <- request.url.queryZIO[EdgeId]("edgeId")
          _ <- Audit.target(edgeId)
          body <- request.bodyAs[SetEdgeDpopRequest]
          edge <- service.find(edgeId)
          response <-
            if edge.isEmpty then ZIO.succeed(Response.status(Status.NotFound))
            else service.setRequireDpopNonce(edgeId, body.requireDpopNonce).as(Response.status(Status.NoContent))
        yield response
    }

  /** The policy sections of one edge as stored now (not the cache's last copy): `overload`, `accessLog` and `rateLimits`, each absent
    * when none is set, with the `revisions` and `updatedAt` of the sections that have ever changed.
    */
  val getEdgePoliciesEndpoint =
    (Method.GET / "configuration" / "edges" / "policies").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[EdgeService]
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        edge <- service.findFresh(edgeId)
        owner <- ZIO.foreach(edge)(record => ZIO.serviceWithZIO[PartnerRegistry](_.findByGroup(record.groupId))).map(_.flatten)
      yield edge.fold(Response.status(Status.NotFound))(record => Response.json(EdgePoliciesResponse.of(record, owner).toJson))
    }

  /** Changes the policy sections of one edge ([[EdgePoliciesPatch]]): the sections named in the body are changed, the others are
    * left as they are; `null` removes a section and an object replaces it as a whole. `expectedRevisions` makes a section's change
    * conditional on its revision (`409` with the current state if it has moved on). `dryRun=true` checks the body with the rules the
    * edge applies and answers what the state would be, writing nothing. `400` names the section and the first thing wrong; the edge
    * would not apply an invalid policy either, and a console that reported success for it would leave an operator believing a limit
    * was in force. The answer is the new state, so a client has the new revisions without another call.
    */
  val patchEdgePoliciesEndpoint =
    (Method.PATCH / "configuration" / "edges" / "policies").audited(Audit.change(
      "edge-policy",
      Audit.update,
      Some("edge"),
    )) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[EdgeService]
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        _ <- Audit.target(edgeId)
        dryRun <- request.url.queryZIO[Option[String]]("dryRun").map(_.contains("true"))
        body <- request.bodyAs[Json.Obj]
        response <- EdgePoliciesPatch.parse(body) match
          case Left(error) => policyError(error)
          case Right(patch) =>
            Audit.changedFields(
              "overload" -> (patch.overload != Change.Keep),
              "accessLog" -> (patch.accessLog != Change.Keep),
              "rateLimits" -> (patch.rateLimits != Change.Keep),
            ) *> service.findFresh(edgeId).flatMap:
              // the rate limits of a partner's edges are the partner's, one setting for the group, written once with `PUT /edge/partner/rate-limits`: two
              // writers of it would leave the edges with different limits. `overload` and `accessLog` stay the operator's, set per edge.
              case Some(edge) if edge.groupKind == EdgeGroupKind.Partner && patch.rateLimits != Change.Keep =>
                ZIO.succeed(
                  Response.text(
                    s"rateLimits of edge '$edgeId' are its partner's setting, one for the whole group '${edge.groupId}': the partner sets them. overload and accessLog stay yours, per edge",
                  ).status(Status.UnprocessableEntity),
                )
              case _ =>
                service.patchPolicies(edgeId, patch, dryRun).flatMap:
                  case None => ZIO.succeed(Response.status(Status.NotFound))
                  case Some(Left(error)) => policyError(error)
                  case Some(Right(record)) =>
                    ZIO.serviceWithZIO[PartnerRegistry](_.findByGroup(record.groupId)).map: owner =>
                      Response.json(EdgePoliciesResponse.of(record, owner).toJson)
      yield response
    }

  /** No body, whatever the reason: a body would be a contract (`400` is not an answer a client of the console should ever get, since the console
    * validates what it sends, and a `409` is answered by reading the state again). The reason is in central's log for the operator.
    */
  private def policyError(error: PolicyPatchError): UIO[Response] =
    val status = error match
      case _: PolicyPatchError.Conflict => Status.Conflict
      case _ => Status.BadRequest
    Observability.setError(if status == Status.Conflict then "policy_conflict" else "invalid_policy", Some(error.message)).as(Response.status(status))

  /** The starting set of rate limit policies (all in `shadow`) that the console offers with one click and an operator can send
    * to [[patchEdgePoliciesEndpoint]]; the same on every edge, so it is not read from one.
    */
  val recommendedRateLimitsEndpoint =
    (Method.GET / "configuration" / "edges" / "rate-limits" / "recommended").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      authorizeBasic(request).as(Response.json(RateLimitPolicies.recommended.toJson))
    }

  /** Which edges exist, and the tenants each is assigned to serve, for auth to decide whether a
    * certificate that names an edge (`urn:versola:edge:<id>`) belongs to one central still
    * knows: the certificate's own validity cannot be shortened from here, so deleting an edge
    * has to reach auth some other way (see `versola.oauth.mtls.EdgeCertificateTrust`). No
    * keys: auth recognises an edge by its certificate, not by a key it holds.
    *
    * First-party edges only (#549): a partner's edge verifies tokens at its own boundary and calls `/userinfo` as a
    * client with the user's token, never as a voucher, so auth must not learn it as one.
    *
    * Restricted to auth, a cell's or the configured one (`authorizeAuth`): an edge has no
    * use for its peers' identities.
    */
  val edgesRegistryEndpoint =
    (Method.GET / "configuration" / "edges" / "registry").audited(Audit.Internal) -> handler { (request: Request) =>
      for
        _ <- authorizeAuth(request)
        service <- ZIO.service[EdgeService]
        edges <- service.getAllEdges
        tenants <- ZIO.serviceWithZIO[TenantRepository](_.getAll)
        relay <- ZIO.serviceWithZIO[ClientCertificateRelayService](_.state)
        response = GetEdgesRegistryResponse(
          edges = edges.filter(_.groupKind == EdgeGroupKind.FirstParty).map: edge =>
            val served = tenants.filter(_.edgeGroupId.contains(edge.groupId)).map(_.id).toList
            EdgeRegistryEntry(
              id = edge.id,
              tenantIds = served,
              relaysClientCertificates = relay.edges.exists(decided => decided.edgeId == edge.id && decided.relaysClientCertificates),
              relayTenantIds = served.filter(relay.tenantIds.contains),
            )
          .toList,
          // Every bound, and not only those of the edges above: a certificate of a partner's edge, or of an id whose edge
          // is gone, is put out of use at a cell by the same bound.
          certificateBounds = relay.bounds.toList.sortBy(_._1).map(EdgeCertificateBound(_, _)),
        )
      yield Response.json(response.toJson)
    }

  /** Which edges may hand a client's certificate to a cell, which tenants take one, and the bounds on edges'
    * certificates, as stored now. */
  val getClientCertificateRelayEndpoint =
    (Method.GET / "configuration" / "edges" / "client-certificate-relay").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        registered <- ZIO.serviceWithZIO[EdgeService](_.getAllEdges).map(_.map(_.id))
        state <- ZIO.serviceWithZIO[ClientCertificateRelayService](_.state)
      yield Response.json(
        ClientCertificateRelayResponse(
          // every registered edge, and every id a bound is still held for
          edges = (registered ++ state.bounds.keys).distinct.sorted.map(edgeId =>
            EdgeClientCertificateRelay(
              edgeId = edgeId,
              registered = registered.contains(edgeId),
              relaysClientCertificates = state.edges.exists(decided => decided.edgeId == edgeId && decided.relaysClientCertificates),
              certificatesNotBefore = state.bounds.get(edgeId),
              latestCertificateNotBefore = state.latestNotBefore.get(edgeId),
            ),
          ).toList,
          tenantIds = state.tenantIds.toList.sorted,
        ).toJson,
      )
    }

  private def refusal(refused: ClientCertificateRelayService.Refused): UIO[Response] =
    Observability.setError("client_certificate_relay_refused", Some(refused.getMessage))
      .as(Response.text(refused.getMessage).status(Status.UnprocessableEntity))

  /** Decides whether one edge may hand client certificates to cells. */
  val setEdgeClientCertificateRelayEndpoint =
    (Method.PUT / "configuration" / "edges" / "client-certificate-relay").audited(Audit.change(
      "edge",
      Audit.action("client-certificate-relay"),
    )) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        _ <- Audit.target(edgeId)
        body <- request.bodyAs[SetEdgeClientCertificateRelayRequest]
        // the event says which way the decision went: the audit log keeps names, not values
        _ <- Audit.changedFields("permitted" -> body.relaysClientCertificates, "withdrawn" -> !body.relaysClientCertificates)
        stored <- ZIO.serviceWithZIO[ClientCertificateRelayService](_.setEdge(edgeId, body.relaysClientCertificates))
      yield Response.status(if stored.isDefined then Status.NoContent else Status.NotFound))
        .catchSome { case refused: ClientCertificateRelayService.Refused => refusal(refused) }
    }

  /** Sets the time before which a certificate that names the edge is nobody's any more: at the start of the certificate
    * central last issued to it, or at the time given; or takes that time away. Exactly one of the three is asked for, so
    * that a body that says none (a misspelt field) changes nothing. */
  val setEdgeCertificateBoundEndpoint =
    (Method.PUT / "configuration" / "edges" / "certificates-not-before").audited(Audit.change(
      "edge",
      Audit.action("certificates-not-before"),
    )) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        edgeId <- request.url.queryZIO[EdgeId]("edgeId")
        _ <- Audit.target(edgeId)
        body <- request.bodyAs[SetEdgeCertificateBoundRequest]
        relay <- ZIO.service[ClientCertificateRelayService]
        stored = (bound: ClientCertificateRelayService.Bound) =>
          relay.setBound(edgeId, bound).map:
            case Some(notBefore) => Response.json(EdgeCertificateBoundResponse(notBefore).toJson)
            case None => Response.status(Status.NotFound)
        // the event says what was asked: the audit log keeps names, not values
        asked = (name: String) => Audit.changedFields(name -> true)
        response <- (body.notBefore, body.fromLatestCertificate.contains(true), body.remove.contains(true)) match
          case (Some(at), false, false) => asked("notBefore") *> stored(ClientCertificateRelayService.Bound.At(at))
          case (None, true, false) => asked("fromLatestCertificate") *> stored(ClientCertificateRelayService.Bound.LatestCertificate)
          case (None, false, true) =>
            asked("remove") *> relay.removeBound(edgeId).map(removed =>
              Response.status(if removed.isDefined then Status.NoContent else Status.NotFound),
            )
          case _ =>
            Observability.setError("invalid_request", Some("exactly one of notBefore, fromLatestCertificate and remove is given"))
              .as(Response.text("give exactly one of notBefore, fromLatestCertificate: true and remove: true").status(Status.BadRequest))
      yield response).catchSome { case refused: ClientCertificateRelayService.Refused => refusal(refused) }
    }

  /** Records or withdraws a tenant's consent to client certificates relayed by the edges that serve it. */
  val setTenantClientCertificateRelayEndpoint =
    (Method.PUT / "configuration" / "tenants" / "client-certificate-relay").audited(Audit.change(
      "tenant",
      Audit.action("client-certificate-relay"),
    )) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        tenantId <- request.url.queryZIO[TenantId]("tenantId")
        _ <- Audit.target(tenantId)
        _ <- Audit.tenant(tenantId)
        body <- request.bodyAs[SetTenantClientCertificateRelayRequest]
        _ <- Audit.changedFields("accepted" -> body.accepts, "withdrawn" -> !body.accepts)
        stored <- ZIO.serviceWithZIO[ClientCertificateRelayService](_.setTenant(tenantId, body.accepts))
      yield Response.status(if stored.isDefined then Status.NoContent else Status.NotFound))
        .catchSome { case refused: ClientCertificateRelayService.Refused => refusal(refused) }
    }

case class RegisterEdgeRequest(
    id: EdgeId,
    /** The group the edge joins and never leaves; absent means `default`. */
    groupId: Option[EdgeGroupId],
    /** Where browsers reach the edge; absent registers none. */
    publicUrl: Option[String],
) derives Schema, JsonCodec

case class GetEdgeGroupsResponse(
    groups: Vector[EdgeGroupRecord],
) derives Schema, JsonCodec

case class EnrollmentTokenResponse(
    token: String,
    expiresAt: Instant,
) derives Schema, JsonCodec

case class EdgeResponse(
    id: EdgeId,
    hasOldKey: Boolean,
    requireDpopNonce: Boolean,
    overloadPolicy: Option[OverloadPolicy],
    accessLogPolicy: Option[AccessLogPolicy],
    rateLimitPolicies: Option[RateLimitPolicies],
    /** The revision of each policy section that has ever changed, for the compare-and-set of `PATCH /configuration/edges/policies`. */
    policyRevisions: Map[String, Int],
    groupId: EdgeGroupId,
    /** Who runs the group: the operator (`first_party`) or a partner. */
    groupKind: EdgeGroupKind,
    /** The partner whose group this is; absent for a first-party edge. */
    partnerId: Option[PartnerId],
    /** Where browsers reach the edge; absent where none was registered. */
    publicUrl: Option[String],
    /** The region the edge site is in (#557); absent for an edge in none, which a partner's edge always is. */
    regionId: Option[RegionId],
    /** The expiry of the certificate central last issued to this edge, and when it was issued; absent until the edge enrolled. */
    certificateNotAfter: Option[Instant],
    lastRenewedAt: Option[Instant],
) derives Schema, JsonCodec

object EdgeResponse:
  /** `partner` is the owner of the edge's group, if any: the rate limits of a partner's edge are the partner's, one setting for the group, so they
    * and their revision are the partner's and not the edge's own. */
  /** Without a region: the listing of the operator's edges adds the one it reads for each. */
  def of(edge: EdgeRecord, partner: Option[PartnerRecord], certificate: Option[EdgeCertificateRepository.Issued]): EdgeResponse =
    val revisions = edge.policyMeta.fold(Map.empty[String, Int])(_.view.mapValues(_.revision).toMap)
    EdgeResponse(
      id = edge.id,
      hasOldKey = edge.oldPublicKey.isDefined,
      requireDpopNonce = edge.requireDpopNonce,
      overloadPolicy = edge.overloadPolicy,
      accessLogPolicy = edge.accessLogPolicy,
      rateLimitPolicies = partner.fold(edge.rateLimitPolicies)(_.rateLimits),
      policyRevisions = partner.fold(revisions): owner =>
        val key = PolicySection.RateLimits.key
        if owner.rateLimitsRevision > 0 then revisions.updated(key, owner.rateLimitsRevision) else revisions - key
      ,
      groupId = edge.groupId,
      groupKind = edge.groupKind,
      partnerId = partner.map(_.id),
      publicUrl = edge.publicUrl,
      regionId = None,
      certificateNotAfter = certificate.map(_.notAfter),
      lastRenewedAt = certificate.map(_.issuedAt),
    )

case class SetEdgeDpopRequest(
    requireDpopNonce: Boolean,
) derives Schema, JsonCodec

case class EdgeDpopSyncResponse(
    requireDpopNonce: Boolean,
) derives Schema, JsonCodec

case class EdgeOverloadSyncResponse(
    overloadPolicy: Option[OverloadPolicy],
) derives Schema, JsonCodec

case class EdgeAccessLogSyncResponse(
    accessLogPolicy: Option[AccessLogPolicy],
) derives Schema, JsonCodec

case class EdgeRateLimitSyncResponse(
    rateLimitPolicies: Option[RateLimitPolicies],
) derives Schema, JsonCodec

/** The policy sections of an edge: absent when none is set, with how often and when each section last changed. */
case class EdgePoliciesResponse(
    edgeId: EdgeId,
    overload: Option[OverloadPolicy],
    accessLog: Option[AccessLogPolicy],
    rateLimits: Option[RateLimitPolicies],
    revisions: Map[String, Int],
    updatedAt: Map[String, Instant],
) derives Schema, JsonCodec

object EdgePoliciesResponse:
  /** `partner` is the owner of the edge's group, if any: its `rateLimits` and their revision are the partner's (one setting for the group),
    * and they carry no `updatedAt`. */
  def of(record: EdgeRecord, partner: Option[PartnerRecord] = None): EdgePoliciesResponse =
    val meta = record.policyMeta.getOrElse(Map.empty)
    val key = PolicySection.RateLimits.key
    val revisions = meta.view.mapValues(_.revision).toMap
    val updatedAt = meta.view.mapValues(_.updatedAt).toMap
    EdgePoliciesResponse(
      edgeId = record.id,
      overload = record.overloadPolicy,
      accessLog = record.accessLogPolicy,
      rateLimits = partner.fold(record.rateLimitPolicies)(_.rateLimits),
      revisions = partner.fold(revisions): owner =>
        if owner.rateLimitsRevision > 0 then revisions.updated(key, owner.rateLimitsRevision) else revisions - key,
      updatedAt = partner.fold(updatedAt)(_ => updatedAt - key),
    )

case class GetAllEdgesResponse(
    edges: List[EdgeResponse],
) derives Schema, JsonCodec

/** @param relaysClientCertificates whether the edge may hand a client's certificate to a cell
  * @param relayTenantIds those of `tenantIds` that accept a client certificate the edge relays
  */
case class EdgeRegistryEntry(
    id: EdgeId,
    tenantIds: List[TenantId],
    relaysClientCertificates: Boolean,
    relayTenantIds: List[TenantId],
) derives JsonCodec

/** A certificate that names `edgeId` and starts before `notBefore` is nobody's any more. */
case class EdgeCertificateBound(edgeId: EdgeId, notBefore: Instant) derives JsonCodec

/** @param registered whether an edge is registered under the id now; a bound outlives the edge it was set for
  * @param certificatesNotBefore the bound, if one is set
  * @param latestCertificateNotBefore when the certificate central last issued to the edge starts to be valid
  */
case class EdgeClientCertificateRelay(
    edgeId: EdgeId,
    registered: Boolean,
    relaysClientCertificates: Boolean,
    certificatesNotBefore: Option[Instant],
    latestCertificateNotBefore: Option[Instant],
) derives Schema, JsonCodec

case class ClientCertificateRelayResponse(
    edges: List[EdgeClientCertificateRelay],
    tenantIds: List[TenantId],
) derives Schema, JsonCodec

case class SetEdgeClientCertificateRelayRequest(
    relaysClientCertificates: Boolean,
) derives Schema, JsonCodec

case class SetEdgeCertificateBoundRequest(
    notBefore: Option[Instant],
    fromLatestCertificate: Option[Boolean],
    remove: Option[Boolean],
) derives Schema, JsonCodec

case class EdgeCertificateBoundResponse(
    certificatesNotBefore: Instant,
) derives Schema, JsonCodec

case class SetTenantClientCertificateRelayRequest(
    accepts: Boolean,
) derives Schema, JsonCodec

case class GetEdgesRegistryResponse(
    edges: List[EdgeRegistryEntry],
    certificateBounds: List[EdgeCertificateBound],
) derives JsonCodec

case class ServiceKeyResponse(
    keyId: String,
    privateKey: String,
) derives Schema, JsonEncoder
