package versola.central.configuration.resources

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.roles.RoleGrantGuard
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellRegistry
import versola.central.configuration.{
  CreateResourceRequest,
  CreateResourceResponse,
  GetAllResourcesResponse,
  GetResourcesRegistryResponse,
  ResourceEndpointResponse,
  ResourceRegistryEntry,
  ResourceResponse,
  RotateResourceSecretResponse,
  UpdateResourceRequest,
}
import versola.central.{CentralConfig, SecretTransport, authorizeAuth, authorizeBasic}
import versola.util.http.Observability
import versola.util.{Base64Url, SecurityService}
import zio.http.{Method, Request, Response, Status, handler}
import zio.json.EncoderOps
import zio.{RIO, Task, UIO, ZIO}

object ResourceController extends AuditedController:
  type Env = Tracing & ResourceService & CentralConfig & EdgeService & CellRegistry & SecurityService & RoleGrantGuard.Env

  def endpoints = List(
    getAllResourcesEndpoint,
    createResourceRoute,
    updateResourceRoute,
    rotateSecretEndpoint,
    deletePreviousSecretEndpoint,
    deleteResourceRoute,
    resourcesRegistryEndpoint,
  )

  val getAllResourcesEndpoint =
    (Method.GET / "configuration" / "resources").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[ResourceService]
        tenantId <- request.url.queryZIO[TenantId]("tenantId")
        offset <- request.url.queryZIO[Option[Int]]("offset").someOrElse(0)
        limit <- request.url.queryZIO[Option[Int]]("limit")
        resources <- service.getTenantResources(tenantId, offset, limit).map(_.map(toResourceResponse))
      yield Response.json(GetAllResourcesResponse(resources).toJson)
    }

  /** The reason a resource was refused goes to the request log; the answer is `400` with no body, or `409` when its id or address is
    * taken by another resource.
    */
  private def refused(result: Either[ResourceValidationError, ?]): UIO[Unit] =
    result match
      case Left(ResourceValidationError.ResourceConflict) => Observability.setError("resource_conflict")
      case Left(error) => Observability.setError("invalid_resource", Some(error.toString.take(500)))
      case Right(_) => ZIO.unit

  private def refusal(error: ResourceValidationError): Response =
    error match
      case ResourceValidationError.ResourceConflict => Response.status(Status.Conflict)
      case _ => Response.status(Status.BadRequest)

  val createResourceRoute =
    (Method.POST / "configuration" / "resources").audited(Audit.change(
      "resource",
      Audit.create,
      revealsSecret = true,
    )) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        service <- ZIO.service[ResourceService]
        body <- request.bodyAs[CreateResourceRequest]
        _ <- Audit.target(body.resourceId)
        _ <- Audit.tenant(body.tenantId)
        // an endpoint id is what a permission names, so a new resource may not define one that a permission already names
        _ <- RoleGrantGuard.checkResourceUpdate(body.resourceId, body.endpoints, Set.empty)
        result <- service.createResource(body).tap(refused)
      yield result match
        case Right((resourceId, secret)) =>
          Response.json(CreateResourceResponse(resourceId, secret.map(Base64Url.encode)).toJson).status(Status.Created)
        case Left(error) => refusal(error)
      ).catchSome(RoleGrantGuard.refused)
    }

  val updateResourceRoute =
    (Method.PUT / "configuration" / "resources").audited(Audit.change("resource", Audit.update)) -> handler {
      (request: Request) =>
        (for
          _ <- authorizeBasic(request)
          service <- ZIO.service[ResourceService]
          body <- request.bodyAs[UpdateResourceRequest]
          _ <- Audit.target(body.resourceId)
          _ <- Audit.changed(body, "resourceId")
          _ <- RoleGrantGuard.checkResourceUpdate(body.resourceId, body.createEndpoints, body.deleteEndpoints)
          result <- service.updateResource(body).tap(refused)
        yield result match
          case Right(_) => Response.status(Status.NoContent)
          case Left(error) => refusal(error)
        ).catchSome(RoleGrantGuard.refused)
    }

  val rotateSecretEndpoint =
    (Method.POST / "configuration" / "resources" / "rotate-secret").audited(Audit.change(
      "resource-secret",
      Audit.action("rotate-secret"),
      Some("resource"),
      revealsSecret = true,
    )) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        service <- ZIO.service[ResourceService]
        resourceId <- request.url.queryZIO[ResourceId]("resourceId")
        _ <- Audit.target(resourceId)
        newSecret <- service.rotateSecret(resourceId)
        response = RotateResourceSecretResponse(Base64Url.encode(newSecret))
      yield Response.json(response.toJson)).catchSome:
        case ResourceService.SecretRotationInProgress =>
          ZIO.succeed(Response.status(Status.Conflict))
    }

  val deletePreviousSecretEndpoint =
    (Method.DELETE / "configuration" / "resources" / "previous-secret").audited(Audit.change(
      "resource-secret",
      Audit.delete,
      Some("resource"),
    )) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[ResourceService]
        resourceId <- request.url.queryZIO[ResourceId]("resourceId")
        _ <- Audit.target(resourceId)
        _ <- service.deletePreviousSecret(resourceId)
      yield Response.status(Status.NoContent)
    }

  val deleteResourceRoute =
    (Method.DELETE / "configuration" / "resources").audited(Audit.change("resource", Audit.delete)) -> handler {
      (request: Request) =>
        (for
          _ <- authorizeBasic(request)
          service <- ZIO.service[ResourceService]
          resourceId <- request.url.queryZIO[ResourceId]("resourceId")
          _ <- Audit.target(resourceId)
          _ <- RoleGrantGuard.checkResourceDelete(resourceId)
          _ <- service.deleteResource(resourceId)
        yield Response.status(Status.NoContent)).catchSome(RoleGrantGuard.refused)
    }

  /** Hard-coded resourceId of the resource that proxies the account page back to auth. */
  private val authResourceId = ResourceId("auth")

  /** Lightweight resource registry for auth's RFC 8707 `resource` parameter validation:
    * only what's needed to resolve a requested resource URI to its id and tenant. The only
    * secret it carries is the "auth" resource's own, so auth can authenticate calls to its
    * account settings API.
    */
  val resourcesRegistryEndpoint =
    (Method.GET / "configuration" / "resources" / "registry").audited(Audit.Internal) -> handler { (request: Request) =>
      for
        service <- ZIO.service[ResourceService]
        caller <- authorizeAuth(request)
        edgeId = caller.edgeId
        resources <- service.getResourcesForSync(edgeId)
        entries = resources.map(toResourceRegistryEntry)
        authResource = resources.find(_.resourceId == authResourceId && edgeId.isEmpty)
        // Both halves of a rotation go to auth, which accepts either: edge stays on the
        // previous secret until it is removed, and the two refresh their caches at their
        // own pace (see GetResourcesRegistryResponse.authResourcePreviousSecret).
        // encrypted to the key of the caller that asked, which is the only one that can read it (an edge is never given them)
        transportEncryption <- SecretTransport.to(caller)
        authResourceSecret <- ZIO.foreach(authResource.flatMap(_.secret))(transportEncryption(_))
        authResourcePreviousSecret <- ZIO.foreach(authResource.flatMap(_.previousSecret))(transportEncryption(_))
        response = GetResourcesRegistryResponse(entries, authResourceSecret, authResourcePreviousSecret)
      yield Response.json(response.toJson)
    }

  private[central] def toResourceResponse(record: ResourceRecord): ResourceResponse =
    ResourceResponse(
      resourceId = record.resourceId,
      resource = record.resource,
      audience = record.audience,
      endpoints = record.endpoints.sortBy(endpoint => (endpoint.path, endpoint.method)).map { endpoint =>
        ResourceEndpointResponse(
          id = endpoint.id,
          method = endpoint.method,
          path = endpoint.path,
          fetchUserInfo = endpoint.fetchUserInfo,
          allow = endpoint.allowExpression,
          inject = endpoint.inject,
          stepUpCondition = endpoint.stepUpCondition,
          stepUpAcr = endpoint.stepUpAcr,
          maxAge = endpoint.maxAge,
          rateLimit = endpoint.rateLimit,
        )
      },
      internal = record.isInternal,
      secretRotation = record.previousSecret.nonEmpty,
      audienceRateLimits = record.audienceRateLimits,
      partnerId = record.partnerId,
    )

  private def toResourceRegistryEntry(record: ResourceRecord): ResourceRegistryEntry =
    ResourceRegistryEntry(
      resourceId = record.resourceId,
      tenantId = record.tenantId,
      resource = record.resource,
      audience = record.audience,
      internal = record.isInternal,
    )
