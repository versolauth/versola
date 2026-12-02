package versola.central.configuration.tenants

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.authorizeBasic
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.roles.RoleGrantGuard
import versola.central.configuration.{CreateTenantRequest, GetAllTenantsResponse, TenantResponse, UpdateTenantRequest}
import zio.http.{Method, Request, Response, Status, handler}
import zio.json.{EncoderOps, JsonCodec}
import zio.schema.*
import zio.{Cause, ZIO}

object TenantController extends AuditedController:
  type Env = Tracing & TenantService & ResourceService & RoleGrantGuard.Env

  def endpoints = List(
    getAllTenantsEndpoint,
    createTenantEndpoint,
    updateTenantEndpoint,
    deleteTenantEndpoint,
  )

  val getAllTenantsEndpoint =
    (Method.GET / "configuration" / "tenants").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[TenantService]
        summaries <- service.getTenantSummaries
        response = GetAllTenantsResponse(summaries.map: summary =>
          TenantResponse(
            summary.tenant.id,
            summary.tenant.description,
            summary.tenant.edgeId,
            summary.securityProfile,
            summary.signingKeyId,
          ))
      yield Response.json(response.toJson)
    }

  val createTenantEndpoint =
    (Method.POST / "configuration" / "tenants").audited(Audit.change("tenant", Audit.create)) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        service <- ZIO.service[TenantService]
        body <- request.bodyAs[CreateTenantRequest]
        _ <- Audit.target(body.id)
        _ <- RoleGrantGuard.checkTenantCreate
        _ <- service.createTenant(body)
      yield Response.status(Status.Created)).catchSome(RoleGrantGuard.refused)
    }

  val updateTenantEndpoint =
    (Method.PUT / "configuration" / "tenants").audited(Audit.change("tenant", Audit.update)) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[TenantService]
        body <- request.bodyAs[UpdateTenantRequest]
        _ <- Audit.target(body.id)
        _ <- Audit.changed(body, "id")
        _ <- service.updateTenant(body)
      yield Response.status(Status.NoContent)
    }

  val deleteTenantEndpoint =
    (Method.DELETE / "configuration" / "tenants").audited(Audit.change("tenant", Audit.delete)) -> handler {
      (request: Request) =>
        for
          _ <- authorizeBasic(request)
          service <- ZIO.service[TenantService]
          tenantId <- request.url.queryZIO[TenantId]("tenantId")
          _ <- Audit.target(tenantId)
          _ <- Audit.tenant(tenantId)
          _ <- service.deleteTenant(tenantId)
        yield Response.status(Status.NoContent)
    }
