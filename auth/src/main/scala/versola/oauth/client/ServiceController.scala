package versola.oauth.client

import versola.oauth.delivery.DeliveryChannels
import versola.oauth.handoff.CellRegistry
import versola.oauth.jwks.JwksService
import versola.oauth.mtls.EdgeCertificateTrust
import versola.user.authorizeInternal
import versola.user.move.{DepartureRefusal, DepartureResponses}
import versola.util.http.{Controller, Observability}
import versola.util.{CoreConfig, EnvName}
import zio.*
import zio.http.*
import zio.telemetry.opentelemetry.tracing.Tracing

object ServiceController extends Controller:
  type Env = Tracing & OAuthConfigurationService & JwksService & EnvName & CoreConfig &
    versola.user.UserRepository & EdgeCertificateTrust & DeliveryChannels & CellRegistry

  def routes: Routes[Env, Throwable] = Routes(syncEndpoint, deleteUserEndpoint)

  val syncEndpoint =
    Method.POST / "service" / "configuration" / "sync" -> handler { (request: Request) =>
      ZIO.serviceWithZIO[EnvName]: env =>
        if env.isProd then ZIO.succeed(Response.notFound)
        else
          for
            _ <- authorizeInternal(request)
            _ <- ZIO.serviceWithZIO[OAuthConfigurationService](_.syncConfiguration)
            // The signing key a tenant points at is configuration like any other, but it
            // lives in the JWKS cache rather than the configuration one -- a sync that
            // reloaded only the selection would leave the key it names unsynced.
            _ <- ZIO.serviceWithZIO[JwksService](_.refresh)
            // And the edges central lists, which `/userinfo` checks an edge's certificate against.
            _ <- ZIO.serviceWithZIO[EdgeCertificateTrust](_.refresh)
            // And the cells with their keys, which a sign-in is sealed for another cell with.
            _ <- ZIO.serviceWithZIO[CellRegistry](_.refresh)
            // And the SMTP server and SMS provider an administrator saved in the console.
            _ <- ZIO.serviceWithZIO[DeliveryChannels](_.refresh)
          yield Response.ok
    }

  val deleteUserEndpoint =
    Method.DELETE / "service" / "users" -> handler { (request: Request) =>
      ZIO.serviceWithZIO[EnvName]: env =>
        if env.isProd then ZIO.succeed(Response.notFound)
        else
          for
            _ <- authorizeInternal(request)
            repo <- ZIO.service[versola.user.UserRepository]
            id <- request.url.queryZIO[versola.user.model.UserId]("id")
            deleted <- repo.delete(id).either
            response <- deleted match
              case Right(_) => ZIO.succeed(Response.status(Status.NoContent))
              // A user in the middle of a move, or gone from this cell, is not deleted here: answered as every endpoint of auth answers it.
              case Left(refusal: DepartureRefusal) =>
                Observability.setError(refusal match
                  case DepartureRefusal.Leaving => "user_leaving"
                  case DepartureRefusal.Moved(_) => "moved").as(DepartureResponses.of(refusal))
              case Left(error: Throwable) => ZIO.fail(error)
          yield response
    }
