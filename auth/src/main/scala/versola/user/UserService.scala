package versola.user

import versola.audit.AuditSupport.*
import versola.audit.AuthActors
import versola.audit.AuthAuditDetails
import versola.audit.AuthAuditKinds
import versola.oauth.client.model.TenantId
import versola.role.model.RoleId
import versola.user.model.{IdentifiersChanged, Login, UserId, UserRecord}
import versola.user.move.DepartureRefusal
import versola.util.audit.{AuditDraft, AuditEvents, AuditOutcome}
import versola.util.http.Observability
import versola.util.{CoreConfig, Email, Patch, Phone, RoutingKey}
import zio.*

import java.util.UUID

trait UserService:
  /**
    * Resolve the credential to an account for registration.
    *
    * Central is the sole allocator of user IDs: it claims the credential and returns the
    * canonical ID, minting one on first claim. The configured tenant roles are assigned to the
    * resolved account regardless of whether it was just created; reaching this operation already
    * means the registration flow matched.
    */
  def register(
      credential: Either[Email, Phone],
      tenantId: TenantId,
      roleIds: Set[RoleId],
  ): IO[Throwable | DepartureRefusal, UserRecord]

  /** The account of a registration whose credential another cell verified (versolauth/versola#1052), which this cell may only create:
    * fails with [[UserService.HandedRegistrationRefused]] when the credential is held already, according to central's claim or to this
    * cell's own database, and then nothing is written for any user.
    */
  def registerHanded(
      credential: Either[Email, Phone],
      tenantId: TenantId,
      roleIds: Set[RoleId],
  ): IO[Throwable | UserService.HandedRegistrationRefused, UserRecord]

  /** central's copy of an account's identifiers, written whole, and the account created when it is not here. The identifiers are what
    * takes an account over, so a write that changed one is recorded (`account.updated`, by the `central` service) with the names
    * of what changed, never the values; one that changed nothing, or was ignored behind a newer one, is not.
    */
  def putIdentifiers(
      id: UserId,
      version: UUID,
      email: Option[Email],
      phone: Option[Phone],
      login: Option[Login],
  ): IO[Throwable | DepartureRefusal, Unit]

  /** A change of the identifiers central names, the others kept (versolauth/versola#1041), recorded as [[putIdentifiers]] records
    * it. `false` when this cell has no such user: a change creates nothing.
    */
  def changeIdentifiers(
      id: UserId,
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  ): IO[Throwable | DepartureRefusal, Boolean]

object UserService:
  /** A registration handed in by another cell would not create a user: the credential is held already. `reason` is for the error record. */
  final case class HandedRegistrationRefused(reason: String) extends RuntimeException(reason)

  /** The credential is held by a user of another cell, which this cell cannot create or sign in: the address was nobody's when it was
    * typed here and was claimed there before its code was confirmed. Nothing was written. The caller sends the sign-in to that cell. */
  final case class HomeCellElsewhere(cell: RoutingKey.CellId) extends RuntimeException(s"the user is held by cell '$cell'")

  def live: ZLayer[UserRepository & UserDirectory & CoreConfig & AuditEvents, Nothing, UserService] =
    ZLayer.fromFunction(Impl(_, _, _, _))

  class Impl(
      userRepository: UserRepository,
      directory: UserDirectory,
      config: CoreConfig,
      audit: AuditEvents,
  ) extends UserService:
    override def register(
        credential: Either[Email, Phone],
        tenantId: TenantId,
        roleIds: Set[RoleId],
    ): IO[Throwable | DepartureRefusal, UserRecord] =
      for
        claim <- directory.claim(credential)
        // The credential belongs to a user another cell holds: creating one here would be a second account under the same id. An
        // address is sent to its cell when it is typed, so this is the address that was nobody's then and was claimed in another cell
        // before its code was confirmed here. Nothing is written, and the caller starts the sign-in again in that cell.
        _ <- ZIO.foreachDiscard(claim.cell.filterNot(config.cellId.contains))(home => ZIO.fail(UserService.HomeCellElsewhere(home)))
        user <- userRepository.register(claim.userId, credential, tenantId, roleIds)
        _ <- registered(user)
      yield user

    override def registerHanded(
        credential: Either[Email, Phone],
        tenantId: TenantId,
        roleIds: Set[RoleId],
    ): IO[Throwable | UserService.HandedRegistrationRefused, UserRecord] =
      for
        claim <- directory.claim(credential)
        // What is proven by a seal is that the credential was verified, not that it is nobody's: an account that exists is not
        // continued from it, here or in the directory.
        _ <- ZIO.fail(UserService.HandedRegistrationRefused("the credential is held by a user already")).unless(claim.created)
        _ <- ZIO.foreachDiscard(claim.cell.filterNot(config.cellId.contains))(home => ZIO.fail(UserService.HomeCellElsewhere(home)))
        user <- userRepository.registerNew(claim.userId, credential, tenantId, roleIds)
          .someOrFail(UserService.HandedRegistrationRefused("the credential is held by a user of this cell already"))
        _ <- registered(user)
      yield user

    override def putIdentifiers(
        id: UserId,
        version: UUID,
        email: Option[Email],
        phone: Option[Phone],
        login: Option[Login],
    ): IO[Throwable | DepartureRefusal, Unit] =
      userRepository.upsert(id = id, version = version, email = email, phone = phone, login = login).flatMap(identifiersChanged(id, _))

    override def changeIdentifiers(
        id: UserId,
        version: UUID,
        email: Option[Patch[Email]],
        phone: Option[Patch[Phone]],
        login: Option[Patch[Login]],
    ): IO[Throwable | DepartureRefusal, Boolean] =
      userRepository.patch(id = id, version = version, email = email, phone = phone, login = login).flatMap:
        case None => ZIO.succeed(false)
        case Some(changed) => identifiersChanged(id, changed).as(true)

    private def identifiersChanged(id: UserId, changed: IdentifiersChanged): Task[Unit] =
      ZIO.when(changed.names.nonEmpty)(
        audit.log(
          AuditDraft(
            kind = AuthAuditKinds.AccountUpdated,
            outcome = AuditOutcome.success,
            reason = None,
            actor = Some((AuthActors.service, Some("central"))),
            userId = Some(id),
            target = Some(("user", id.toString)),
            details = AuthAuditDetails.AccountUpdated(changed.names),
          ),
        ),
      ).unit

    private def registered(user: UserRecord) =
      audit.log(
        AuditDraft(
          kind = AuthAuditKinds.AccountRegistered,
          outcome = AuditOutcome.success,
          reason = None,
          actor = None,
          userId = Some(user.id),
          target = None,
          details = AuthAuditDetails.Account(via = "registration", detail = None),
        ),
      )
