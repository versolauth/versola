package versola.central

import io.opentelemetry.api
import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.challenges.{ChallengeSettingsService, OtpChallengeController, OtpChallengeService}
import versola.central.configuration.clients.certificates.ClientCertificateService
import versola.central.configuration.clients.est.ClientEstService
import versola.central.configuration.clients.{ClientController, OAuthClientService}
import versola.central.configuration.details.{AuthorizationDetailTypeController, AuthorizationDetailTypeService}
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.forms.{FormController, FormService}
import versola.central.configuration.jwks.{JwksController, JwksService}
import versola.central.configuration.locales.{LocaleController, LocaleService}
import versola.central.configuration.metadata.{ServerMetadataController, ServerMetadataService}
import versola.central.configuration.permissions.PermissionService
import versola.central.configuration.resources.{ResourceController, ResourceService}
import versola.central.configuration.roles.{RoleRepository, RoleService}
import versola.central.configuration.scopes.{OAuthScopeService, ScopeController}
import versola.central.configuration.system.{SystemSettingsController, SystemSettingsService}
import versola.central.configuration.themes.{ThemeController, ThemeService}
import versola.central.configuration.topology.CellRegistry
import versola.central.users.UserService
import versola.util.http.Observability
import versola.util.{SecureRandom, SecurityService}
import zio.*
import zio.http.*
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.test.*

/** The sync and registry routes under `/configuration` that only an `auth` reads: a registered edge's
  * token is refused by the route itself (`authorizeAuth`), not only by `refuseEdgeCallers` in front of the group, because an edge reads
  * the routes of `/edge/sync` and has no use for them. Nothing is read for the refused call, and what an auth is served stays what the controllers'
  * own specs say. */
object InternalSyncRoutesSpec extends ZIOSpecDefault, ZIOStubs:
  private val tracingLayer: ULayer[Tracing] =
    ZLayer.make[Tracing](
      Tracing.live(logAnnotated = false),
      OpenTelemetry.contextZIO,
      ZLayer.succeed(api.OpenTelemetry.noop().getTracer("test")),
    )

  private val securityLayer: ULayer[SecurityService] = ZLayer.make[SecurityService](SecureRandom.live, SecurityService.live)

  /** The path of each route and the routes of the controller that has it, served over the stubs of everything it needs. None of them is
    * given an answer, so a call that gets past the authorisation fails the test. */
  private def controllers(edges: EdgeService): URIO[Scope, List[(String, Routes[Any, Throwable])]] =
    for
      tracing <- tracingLayer.build
      security <- securityLayer.build
      resources = stub[ResourceService]
      common = tracing ++ security ++ ZEnvironment[ResourceService](resources) ++ ZEnvironment[CentralConfig](TestCentralConfig.config) ++
        ZEnvironment[EdgeService](edges) ++ ZEnvironment[CellRegistry](TestCentralConfig.noCells) ++
        // what the role-grant guard of the writing routes reads; a sync route reads none of it
        ZEnvironment[RoleService](stub[RoleService]) ++ ZEnvironment[UserService](stub[UserService]) ++
        ZEnvironment[OAuthClientService](stub[OAuthClientService]) ++ ZEnvironment[PermissionService](stub[PermissionService])
    yield List(
      "/configuration/clients/sync" -> ClientController.routes.provideEnvironment(
        common ++ ZEnvironment[OAuthClientService](stub[OAuthClientService]) ++
          ZEnvironment[ClientCertificateService](stub[ClientCertificateService]) ++ ZEnvironment[ClientEstService](stub[ClientEstService]),
      ),
      "/configuration/resources/registry" -> ResourceController.routes.provideEnvironment(common),
      "/configuration/authorization-detail-types/sync" -> AuthorizationDetailTypeController.routes.provideEnvironment(
        common ++ ZEnvironment[AuthorizationDetailTypeService](stub[AuthorizationDetailTypeService]),
      ),
      "/configuration/locales/sync" -> LocaleController.routes.provideEnvironment(common ++ ZEnvironment[LocaleService](stub[LocaleService])),
      "/configuration/forms/sync" -> FormController.routes.provideEnvironment(common ++ ZEnvironment[FormService](stub[FormService])),
      "/configuration/system-settings/sync" -> SystemSettingsController.routes.provideEnvironment(
        common ++ ZEnvironment[SystemSettingsService](stub[SystemSettingsService]),
      ),
      "/configuration/challenges/otp-templates/sync" -> OtpChallengeController.routes.provideEnvironment(
        common ++ ZEnvironment[OtpChallengeService](stub[OtpChallengeService]) ++
          ZEnvironment[ChallengeSettingsService](stub[ChallengeSettingsService]) ++ ZEnvironment[RoleRepository](stub[RoleRepository]),
      ),
      "/configuration/challenges/challenge-settings/sync" -> OtpChallengeController.routes.provideEnvironment(
        common ++ ZEnvironment[OtpChallengeService](stub[OtpChallengeService]) ++
          ZEnvironment[ChallengeSettingsService](stub[ChallengeSettingsService]) ++ ZEnvironment[RoleRepository](stub[RoleRepository]),
      ),
      "/configuration/jwks/sync" -> JwksController.routes.provideEnvironment(common ++ ZEnvironment[JwksService](stub[JwksService])),
      "/configuration/server-metadata/sync" -> ServerMetadataController.routes.provideEnvironment(
        common ++ ZEnvironment[ServerMetadataService](stub[ServerMetadataService]),
      ),
      "/configuration/themes/sync" -> ThemeController.routes.provideEnvironment(common ++ ZEnvironment[ThemeService](stub[ThemeService])),
      "/configuration/scopes/sync" -> ScopeController.routes.provideEnvironment(common ++ ZEnvironment[OAuthScopeService](stub[OAuthScopeService])),
    )

  private def pathOf(path: String): URL = path.split('/').filter(_.nonEmpty).foldLeft(URL.empty)(_ / _)

  def spec = suite("the routes only an auth reads")(
    test("a registered edge's token is 401 on every one, a request with no token is too, and nothing is read") {
      for
        client <- ZIO.service[Client]
        edges = stub[EdgeService]
        _ <- edges.find.succeedsWith(Some(TestCentralConfig.edgeRecord))
        token <- TestCentralConfig.edgeToken
        routes <- controllers(edges)
        results <- ZIO.foreach(routes): (path, served) =>
          for
            _ <- TestClient.addRoutes(Observability.handleErrors(served))
            edge <- client.batched(Request.get(pathOf(path)).addHeader(Header.Authorization.Bearer(token)))
            anonymous <- client.batched(Request.get(pathOf(path)))
          yield (path, edge.status, anonymous.status)
      yield assertTrue(routes.size == 12, results.forall((_, edge, anonymous) => edge == Status.Unauthorized && anonymous == Status.Unauthorized))
    },
  ).provideSomeLayer(TestClient.layer) @@ TestAspect.silentLogging
