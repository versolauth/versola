package versola.central.configuration.tenants

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.authorizeBasic
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.roles.{BuiltInAccess, RoleGrantGuard}
import versola.central.configuration.{CreateTenantRequest, GetAllTenantsResponse, TenantResponse, UpdateTenantRequest}
import versola.central.users.{UpdateUserRolesRequest, UserMoving, UserService}
import versola.util.http.BadRequest
import versola.util.http.Observability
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
            summary.tenant.edgeGroupId,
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
        users <- ZIO.service[UserService]
        // The administrator is chosen before the tenant exists, so a mistaken id leaves nothing behind
        _ <- users.findById(body.adminUserId).someOrFail(BadRequest(s"user '${body.adminUserId}' is not known, so it cannot administer the tenant"))
        _ <- service.createTenant(body)
        // Given the role the tenant was just created with; it reaches `auth` through the user outbox, like any assignment of a role
        _ <- users.updateRoles(UpdateUserRolesRequest(body.adminUserId, body.id, add = Set(BuiltInAccess.AdministratorRole), remove = Set.empty))
      yield Response.status(Status.Created)).catchAll:
        case denied: RoleGrantGuard.Denied => RoleGrantGuard.refused(denied)
        // The tenant is created and its administrator is being moved between cells: the same call again, once the move is over,
        // gives the role and changes nothing else
        case UserMoving => Observability.setError("user_moving").as(Response.status(Status.Conflict))
        case error: Throwable => ZIO.fail(error)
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
