package versola.central.configuration.tenants

import io.opentelemetry.api
import org.scalamock.stubs.{Stub, ZIOStubs}
import versola.central.TestClients
import versola.central.audit.{AuditHook, TestAuditHook}
import versola.central.configuration.*
import versola.central.configuration.clients.{OAuthClientRecord, OAuthClientService}
import versola.central.configuration.permissions.PermissionService
import versola.central.configuration.roles.RoleService
import versola.central.users.UserService
import versola.central.configuration.challenges.SecurityProfile
import versola.central.configuration.resources.ResourceService
import versola.central.{CentralConfig, TestAdminAuth, TestCentralConfig}
import versola.util.http.Observability
import zio.*
import zio.http.*
import zio.json.*
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

object TenantControllerSpec extends ZIOSpecDefault, ZIOStubs:
  private val config = TestCentralConfig.config
  private val tenantId1 = TenantId("tenant-a")
  private val tenantId2 = TenantId("tenant-b")

  private val summaries = Vector(
    TenantSummary(TenantRecord(tenantId1, "Tenant A", None), SecurityProfile.fapi2, Some("key-1")),
    TenantSummary(TenantRecord(tenantId2, "Tenant B", None), SecurityProfile.standard, None),
  )

  private val createRequest = CreateTenantRequest(
    id = tenantId1,
    description = "Tenant A",
    edgeId = None,
    securityProfile = None,
  )

  private val updateRequest = UpdateTenantRequest(
    id = tenantId1,
    description = "Updated Tenant A",
    edgeId = None,
  )

  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private def controllerTestCase(
      description: String,
      request: Request,
      expectedStatus: Status,
      setup: Stub[TenantService] => UIO[Unit] = _ => ZIO.unit,
      verify: (Response, Stub[TenantService]) => Task[TestResult] = (_, _) => ZIO.succeed(assertTrue(true)),
      /** The client that calls: one that may escalate, unless the case says otherwise. */
      caller: OAuthClientRecord = TestClients.escalating("svc"),
  ) =
    test(description) {
      for
        client <- ZIO.service[Client]
        service = stub[TenantService]
        resourceService = stub[ResourceService]
        clients = stub[OAuthClientService]
        tracing <- tracingLayer.build
        _ <- TestClient.addRoutes(
          Observability.handleErrors(
            (TenantController.routes @@ TestAuditHook.middleware).provideEnvironment(
              ZEnvironment(service) ++ tracing ++ ZEnvironment[CentralConfig](config) ++
                ZEnvironment[ResourceService](resourceService) ++ ZEnvironment[RoleService](stub[RoleService]) ++
                ZEnvironment[UserService](stub[UserService]) ++ ZEnvironment[OAuthClientService](clients) ++
                ZEnvironment[PermissionService](stub[PermissionService]) ++ TestAuditHook.silent,
            ),
          ),
        )
        _ <- resourceService.verifySecret.succeedsWith(true)
        _ <- clients.findClientFresh.succeedsWith(Some(caller))
        _ <- setup(service)
        response <- client.batched(
          request.updateURL(_.addQueryParams(List(AuditHook.ActorIdParam -> "svc", AuditHook.ActorClientParam -> "svc")))
            .addHeader(Header.Accept(MediaType.application.json))
            .addHeader(TestAdminAuth.basicAuthHeader),
        )
        verifyResult <- verify(response, service)
      yield assertTrue(response.status == expectedStatus) && verifyResult
    }.provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging

  def spec = suite("TenantController")(
    controllerTestCase(
      description = "return all tenants with the profile and signing key of each",
      request = Request.get(URL.empty / "configuration" / "tenants"),
      expectedStatus = Status.Ok,
      setup = service =>
        service.getTenantSummaries.succeedsWith(summaries),
      verify = (response, _) =>
        for
          payload <- response.body.asJson[GetAllTenantsResponse]
        yield assertTrue(
          payload == GetAllTenantsResponse(
            Vector(
              TenantResponse(tenantId1, "Tenant A", None, SecurityProfile.fapi2, Some("key-1")),
              TenantResponse(tenantId2, "Tenant B", None, SecurityProfile.standard, None),
            ),
          ),
        ),
    ),
    controllerTestCase(
      description = "a tenant is not created by a caller that may not escalate: it is created with the built-in roles",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "tenants",
        body = Body.fromString(createRequest.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Forbidden,
      caller = TestClients.holding("svc", TenantId("default"), Set(versola.central.configuration.permissions.Permission("tenants:manage"))),
      verify = (_, service) => ZIO.succeed(assertTrue(service.createTenant.calls.isEmpty)),
    ),
    controllerTestCase(
      description = "create tenant",
      request = Request(
        method = Method.POST,
        url = URL.empty / "configuration" / "tenants",
        body = Body.fromString(createRequest.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.Created,
      setup = service =>
        service.createTenant.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.createTenant.calls == List(createRequest))),
    ),
    controllerTestCase(
      description = "update tenant",
      request = Request(
        method = Method.PUT,
        url = URL.empty / "configuration" / "tenants",
        body = Body.fromString(updateRequest.toJson),
      ).addHeader(Header.ContentType(MediaType.application.json)),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.updateTenant.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.updateTenant.calls == List(updateRequest))),
    ),
    controllerTestCase(
      description = "delete tenant",
      request = Request(
        method = Method.DELETE,
        url = (URL.empty / "configuration" / "tenants")
          .addQueryParam("tenantId", tenantId1.toString),
      ),
      expectedStatus = Status.NoContent,
      setup = service =>
        service.deleteTenant.succeedsWith(()),
      verify = (_, service) =>
        ZIO.succeed(assertTrue(service.deleteTenant.calls == List(tenantId1))),
    ),
  )
