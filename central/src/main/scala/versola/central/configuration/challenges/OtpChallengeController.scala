package versola.central.configuration.challenges

import versola.central.audit.{Audit, AuditedController, audited}
import versola.central.configuration.edges.EdgeService
import versola.central.configuration.resources.ResourceService
import versola.central.configuration.roles.{RoleGrantGuard, RoleId, RoleRepository}
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellRegistry
import versola.central.{CentralConfig, authorizeAuth, authorizeBasic}
import versola.util.Patch
import versola.util.Patch.applyTo
import versola.util.http.BadRequest
import zio.ZIO
import zio.http.{Method, Request, Response, Status, handler}
import zio.json.EncoderOps

object OtpChallengeController extends AuditedController:
  type Env =
    Tracing & OtpChallengeService & ChallengeSettingsService & ResourceService & CentralConfig & EdgeService & CellRegistry & RoleRepository &
      RoleGrantGuard.Env

  def endpoints = List(
    getTemplatesEndpoint,
    syncTemplatesEndpoint,
    upsertTemplateEndpoint,
    deleteTemplateEndpoint,
    getChallengeSettingsEndpoint,
    syncChallengeSettingsEndpoint,
    upsertChallengeSettingsEndpoint,
    patchChallengeSettingsEndpoint,
  )

  val getTemplatesEndpoint =
    (Method.GET / "configuration" / "challenges" / "otp-templates").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        tenantId <- request.url.queryZIO[TenantId]("tenantId")
        service <- ZIO.service[OtpChallengeService]
        templates <- service.getTemplates(tenantId)
      yield Response.json(GetOtpTemplatesResponse(templates).toJson)
    }

  val syncTemplatesEndpoint =
    (Method.GET / "configuration" / "challenges" / "otp-templates" / "sync").audited(Audit.Internal) -> handler { (request: Request) =>
      for
        _ <- authorizeAuth(request)
        service <- ZIO.service[OtpChallengeService]
        templates <- service.getSyncTemplates
      yield Response.json(GetOtpTemplatesResponse(templates).toJson)
    }

  val upsertTemplateEndpoint =
    (Method.PUT / "configuration" / "challenges" / "otp-templates").audited(Audit.change("otp-template", Audit.update)) -> handler {
      (request: Request) =>
        for
          _ <- authorizeBasic(request)
          service <- ZIO.service[OtpChallengeService]
          body <- request.bodyAs[UpsertOtpTemplateRequest]
          _ <- Audit.targetByText(body.id)
          _ <- Audit.tenant(body.tenantId)
          _ <- Audit.changed(body, "id", "tenantId")
          _ <- service.upsertTemplate(OtpTemplateRecord(body.id, body.tenantId, body.localizations, body.purpose, body.channel))
        yield Response.status(Status.NoContent)
    }

  val deleteTemplateEndpoint =
    (Method.DELETE / "configuration" / "challenges" / "otp-templates").audited(Audit.change(
      "otp-template",
      Audit.delete,
    )) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        service <- ZIO.service[OtpChallengeService]
        body <- request.bodyAs[DeleteOtpTemplateRequest]
        _ <- Audit.targetByText(body.id)
        _ <- Audit.tenant(body.tenantId)
        _ <- service.deleteTemplate(body.id, body.tenantId, body.purpose, body.channel)
      yield Response.status(Status.NoContent)
    }

  val getChallengeSettingsEndpoint =
    (Method.GET / "configuration" / "challenges" / "challenge-settings").audited(Audit.Unrecorded) -> handler { (request: Request) =>
      for
        _ <- authorizeBasic(request)
        tenantId <- request.url.queryZIO[TenantId]("tenantId")
        service <- ZIO.service[ChallengeSettingsService]
        settings <- service.getSettings(tenantId)
      yield Response.json(GetChallengeSettingsResponse(settings).toJson)
    }

  val syncChallengeSettingsEndpoint =
    (Method.GET / "configuration" / "challenges" / "challenge-settings" / "sync").audited(Audit.Internal) -> handler { (request: Request) =>
      for
        _ <- authorizeAuth(request)
        service <- ZIO.service[ChallengeSettingsService]
        settings <- service.getAllSettings
      yield Response.json(GetAllChallengeSettingsResponse(settings).toJson)
    }

  val upsertChallengeSettingsEndpoint =
    (Method.PUT / "configuration" / "challenges" / "challenge-settings").audited(Audit.change(
      "challenge-settings",
      Audit.update,
      Some("tenant"),
    )) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        service <- ZIO.service[ChallengeSettingsService]
        body <- request.bodyAs[UpsertChallengeSettingsRequest]
        _ <- Audit.target(body.tenantId)
        _ <- Audit.changed(body, "tenantId")
        _ <- Audit.tenant(body.tenantId)
        existing <- service.getSettings(body.tenantId)
        // The roles every new registration is given are held to the ceiling of whoever adds them, as a user's roles are. `existing` is
        // read before the write: a change by another administrator in between is held to the same rule by their own call.
        _ <- RoleGrantGuard.checkDefaultRoles(body.tenantId, body.defaultRoles -- existing.fold(Set.empty[RoleId])(_.defaultRoles))
        mtlsCertificateHeader = body.mtlsCertificateHeader.applyTo(existing.flatMap(_.mtlsCertificateHeader))
        mtlsCertificateEncoding = body.mtlsCertificateEncoding.applyTo(existing.flatMap(_.mtlsCertificateEncoding))
        clientAssertionMaxLifetimeSeconds = body.clientAssertionMaxLifetimeSeconds
          .orElse(existing.map(_.clientAssertionMaxLifetimeSeconds))
          .getOrElse(ChallengeSettingsRecord.DefaultClientAssertionMaxLifetimeSeconds)
        // #353: a tenant's profile is chosen when the tenant is created and never changed: its
        // clients were each admitted under it, and moving it afterwards would leave some of them
        // under a profile they were never held to. A request may name the profile it already
        // has -- the settings read back from `GET` carry it, so a client that round-trips them
        // does so unchanged -- and may leave it out; naming any other is refused.
        // Read from the repository, not the cache `existing` came from: a tenant created a
        // moment ago may not have reached the cache, and a stale miss would let a different
        // profile through.
        securityProfile <- service.getSecurityProfile(body.tenantId)
        _ <- ZIO.fail(BadRequest(
          s"securityProfile of tenant '${body.tenantId}' is $securityProfile and cannot be changed after the tenant is created",
        )).when(body.securityProfile.exists(_ != securityProfile))
        logoLight = body.logoLight.applyTo(existing.flatMap(_.logoLight))
        logoDark = body.logoDark.applyTo(existing.flatMap(_.logoDark))
        record = ChallengeSettingsRecord(
          tenantId = body.tenantId,
          phoneRegions = body.phoneRegions,
          emailRegistration = body.emailRegistration,
          defaultRoles = body.defaultRoles,
          submissionLimits = body.submissionLimits,
          otpLength = body.otpLength,
          otpResendAfter = body.otpResendAfter,
          passkeySettings = body.passkeySettings,
          authConversationTtlSeconds = body.authConversationTtlSeconds.orElse(existing.map(_.authConversationTtlSeconds)).getOrElse(900),
          sessionTtlSeconds = body.sessionTtlSeconds.orElse(existing.map(_.sessionTtlSeconds)).getOrElse(86400),
          sessionIdleTtlSeconds = body.sessionIdleTtlSeconds.orElse(existing.flatMap(_.sessionIdleTtlSeconds)),
          userAgentTtlSeconds = body.userAgentTtlSeconds.orElse(existing.map(_.userAgentTtlSeconds)).getOrElse(15552000),
          ipHeader = body.ipHeader,
          acrVocabulary = body.acrVocabulary.orElse(existing.flatMap(_.acrVocabulary)),
          postLogoutRedirectUris = body.postLogoutRedirectUris.orElse(existing.map(_.postLogoutRedirectUris)).getOrElse(Nil),
          requireDpopNonce = body.requireDpopNonce.orElse(existing.map(_.requireDpopNonce)).getOrElse(false),
          mtlsCertificateHeader = mtlsCertificateHeader,
          mtlsCertificateEncoding = mtlsCertificateEncoding,
          signingKeyId = body.signingKeyId.applyTo(existing.flatMap(_.signingKeyId)),
          clientAssertionMaxLifetimeSeconds = clientAssertionMaxLifetimeSeconds,
          securityProfile = securityProfile,
          logoLight = logoLight,
          logoDark = logoDark,
          auditSettings = body.auditSettings.orElse(existing.map(_.auditSettings)).getOrElse(AuditSettings.default),
        )
        validated <- ZIO.fromEither(ChallengeSettingsRecord.validate(record)).mapError(BadRequest(_))
        // Roles are only looked up while some credential can register, see `registrationPossible`.
        roles <- ZIO.service[RoleRepository]
        _ <- ZIO.when(ChallengeSettingsRecord.registrationPossible(validated)):
          ZIO.foreachDiscard(validated.defaultRoles): roleId =>
            roles.findRole(
              body.tenantId,
              roleId,
            ).someOrFail(BadRequest(s"defaultRoles names role '$roleId', which does not exist in tenant '${body.tenantId}'"))
        _ <- service.upsertSettings(validated)
          // A kid nothing can sign with, or one signing under a disallowed algorithm, is the
          // operator naming a key that does not fit, not a fault of this server -- and the
          // message says which of the reasons it is.
          .mapError {
            case error: ChallengeSettingsService.ValidationError => BadRequest(error.message)
            case other => other
          }
      yield Response.status(Status.NoContent))
        .catchSome(RoleGrantGuard.refused)
    }

  /** The merge patch of the record, see [[PatchChallengeSettingsRequest]]: the members named are replaced, the others
    * keep what is stored. 404 when the tenant has no settings yet -- the first write is a `PUT`. */
  val patchChallengeSettingsEndpoint =
    (Method.PATCH / "configuration" / "challenges" / "challenge-settings").audited(Audit.change(
      "challenge-settings",
      Audit.update,
      Some("tenant"),
    )) -> handler { (request: Request) =>
      (for
        _ <- authorizeBasic(request)
        service <- ZIO.service[ChallengeSettingsService]
        body <- request.bodyAs[PatchChallengeSettingsRequest]
        _ <- Audit.target(body.tenantId)
        _ <- Audit.changed(body, "tenantId")
        _ <- Audit.tenant(body.tenantId)
        // The roles this patch adds to `defaultRoles`, from what the patch says and not from whether the rest of it applies: a patch that
        // does not apply is the service's to refuse, and must not skip the check for the roles it names.
        added <- body.defaultRoles match
          case Some(Patch.Modified(roles)) =>
            service.getSettings(body.tenantId).map(record => Some(roles -- record.fold(Set.empty[RoleId])(_.defaultRoles)))
          case _ => ZIO.succeed(Option.empty[Set[RoleId]])
        _ <- ZIO.foreachDiscard(added)(RoleGrantGuard.checkDefaultRoles(body.tenantId, _))
        _ <- service.patchSettings(body)
      yield Response.status(Status.NoContent))
        .catchSome(RoleGrantGuard.refused)
        .catchAll:
          case ChallengeSettingsService.SettingsNotFound(_) => ZIO.succeed(Response.status(Status.NotFound))
          case error: ChallengeSettingsService.ValidationError => ZIO.fail(BadRequest(error.message))
          case error: Throwable => ZIO.fail(error)
    }
