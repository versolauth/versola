package versola

import versola.oauth.challenge.password.PasswordRepository
import versola.oauth.challenge.password.model.PasswordChangeEffect
import versola.oauth.client.model.TenantId
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.role.model.RoleId
import versola.user.model.{Login, UserId}
import versola.user.move.DepartureRefusal
import versola.user.{UserDirectory, UserRepository}
import versola.util.SequentialLayers.*
import versola.util.{CoreConfig, EnvName, Phone, RoutingKey, Salt, Secret, SecureRandom, SecurityService}
import zio.{Clock, Schedule, Task, ZIO, ZLayer, durationInt}

import java.util.UUID

trait AuthBootstrapService:
  def bootstrap: Task[Unit]

object AuthBootstrapService:
  /** TTL for the temporary bootstrap password. The admin must exchange it for a
    * permanent one on first login (via the set-password step). If it expires before
    * first login, a subsequent bootstrap run re-creates it.
    */
  private val BootstrapPasswordTtlSeconds = 24L * 60 * 60
  private val NonProdAdminPhone = Phone("+12025551234")

  /** How long a cell that could not ask central where the administrator lives keeps asking, in the background (about ten minutes). */
  private val DirectoryRetry = Schedule.spaced(15.seconds) && Schedule.recurs(40)

  private[versola] def adminPhone(envName: EnvName): Option[Phone] =
    Option.when(envName.isTest)(NonProdAdminPhone)

  val live: ZLayer[
    UserRepository & PasswordRepository & SecurityService & SecureRandom & UserDirectory & CoreConfig & EnvName,
    Throwable,
    AuthBootstrapService,
  ] =
    ZLayer.fromFunction(Impl(_, _, _, _, _, _, _)) >++>
      ZLayer(ZIO.serviceWithZIO[AuthBootstrapService](_.bootstrap))

  private[versola] class Impl(
      userRepo: UserRepository,
      passwordRepo: PasswordRepository,
      securityService: SecurityService,
      secureRandom: SecureRandom,
      directory: UserDirectory,
      config: CoreConfig,
      envName: EnvName,
  ) extends AuthBootstrapService:

    def bootstrap: Task[Unit] =
      ZIO.foreachDiscard(config.bootstrap): cfg =>
        config.cellId match
          // No cell: the one `auth` of the installation, which holds the administrator.
          case None => bootstrapAdmin(cfg)
          case Some(thisCell) => bootstrapInCell(cfg, thisCell)

    /** The administrator lives in one cell, the one central's directory names (central seeds it in the cell of its configured `auth`), and a
      * cell that is not that one must not create it: its local user would have the administrator's login, a sign-in placed in that cell
      * would be checked against it and refused, and would never be handed over to the cell that holds the administrator.
      *
      * Central is asked, and:
      *   - another cell: nothing is written here;
      *   - this cell: the administrator is made, as it always was;
      *   - no cell: central seeds the administrator before it serves anything, and this `auth` has read from it (or from the snapshot of an
      *     earlier read) before it gets here, so the directory not knowing the administrator means that central has none to seed (no bootstrap
      *     block, or no `auth.cell-id`): this cell is the one the operator configured to have it, and to refuse would leave the installation
      *     with no administrator to sign in with. It is said, as a warning;
      *   - central cannot be asked: nothing is written, and the question is repeated in the background, so that an `auth` which starts from its
      *     snapshot while central is down still starts. Once the schedule is spent it is an error in the log, and an `auth` that has not
      *     bootstrapped the administrator has to be restarted.
      */
    private def bootstrapInCell(cfg: CoreConfig.BootstrapConfig, thisCell: RoutingKey.CellId): Task[Unit] =
      val adminUserId = UserId(cfg.adminUserId)
      val ask = directory.homeOfUser(adminUserId)
      def decide(home: Option[RoutingKey.CellId]): Task[Unit] =
        home match
          case Some(other) if other != thisCell =>
            ZIO.logInfo(s"Admin user '${cfg.login}' lives in cell '$other', not in this cell '$thisCell'; the bootstrap leaves it to that cell")
          case Some(_) => bootstrapAdmin(cfg)
          case None =>
            ZIO.logWarning(
              s"Central's directory names no cell for admin user '${cfg.login}'; this cell '$thisCell' bootstraps it as the cell the operator configured",
            ) *> bootstrapAdmin(cfg)
      ask.foldZIO(
        failure =>
          ZIO.logWarning(
            s"Cannot ask central where admin user '${cfg.login}' lives (${failure.getMessage}); asking again in the background, nothing is written meanwhile",
          ) *>
            ask.tapError(again => ZIO.logWarning(s"Still cannot ask central where admin user '${cfg.login}' lives: ${again.getMessage}"))
              .retry(DirectoryRetry)
              .flatMap(decide)
              .tapError(last =>
                ZIO.logError(
                  s"Admin user '${cfg.login}' was not bootstrapped: central was not reachable for the directory (${last.getMessage}); restart this auth once central is up",
                ),
              )
              .ignore
              .forkDaemon
              .unit,
        decide,
      )

    private def bootstrapAdmin(cfg: CoreConfig.BootstrapConfig): Task[Unit] =
      (for
        _ <- ZIO.logInfo(s"Bootstrapping admin user '${cfg.login}'...")
        existing <- userRepo.findByLogin(Login(cfg.login))
        userId <- existing match
          case Some(record) =>
            ZIO.when(record.phone.isEmpty && adminPhone(envName).isDefined):
              secureRandom.nextUUIDv7.flatMap: version =>
                userRepo.upsert(record.id, version, record.email, adminPhone(envName), record.login)
            *> ZIO.logInfo(s"Admin user '${cfg.login}' already exists, skipping creation") *>
              ZIO.succeed(record.id)
          case None =>
            val adminUserId = UserId(cfg.adminUserId)
            for
              version <- secureRandom.nextUUIDv7
              _ <- userRepo.upsert(adminUserId, version, email = None, phone = adminPhone(envName), login = Some(Login(cfg.login)))
              _ <- ZIO.logInfo(s"Created admin user '${cfg.login}' with id $adminUserId")
            yield adminUserId
        _ <- userRepo.updateRoles(
          userId = userId,
          tenantId = TenantId.default,
          add = Set(RoleId("oauth-admin")),
          remove = Set.empty,
          // Only adds a role, which revokes nothing: the terms are never written.
          revocation = RevocationTerms.widest(RevocationCause.RolesChanged, Map.empty),
        )
        now <- Clock.instant
        passwords <- passwordRepo.list(userId)
        // A usable credential is any permanent password or a still-valid temporary one.
        // An expired temporary password must not block recreation, otherwise the admin
        // stays locked out until cleanup removes the stale row.
        hasUsableCredential = passwords.exists: record =>
          record.expiresAt.forall(_.isAfter(now))
        _ <- ZIO.unless(hasUsableCredential):
          for
            salt <- secureRandom.nextBytes(16).map(Salt(_))
            hash <- securityService.hashPassword(Secret.fromString(cfg.password), salt, config.security.passwordsSecret)
            expiresAt = now.plusSeconds(BootstrapPasswordTtlSeconds)
            _ <- passwordRepo.createTemporary(userId, Secret(hash), salt, expiresAt, change = PasswordChangeEffect.Untouched)
            _ <- ZIO.logInfo(s"Set temporary bootstrap password for admin user '${cfg.login}'")
          yield ()
      yield ()).catchAll:
        // The startup is no write of a user that is being moved: an admin who is leaving this cell or has left it is left as it is, here.
        case _: DepartureRefusal =>
          ZIO.logWarning(s"Admin user '${cfg.login}' is leaving this cell or has left it; the bootstrap does not change it")
        case failure: Throwable => ZIO.fail(failure)
