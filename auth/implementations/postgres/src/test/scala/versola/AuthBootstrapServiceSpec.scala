package versola

import versola.auth.TestEnvConfig
import versola.auth.model.PasswordRecord
import versola.oauth.challenge.password.PasswordRepository
import versola.role.model.RoleId
import versola.user.model.{IdentifiersChanged, UserId}
import versola.user.{UserDirectory, UserRepository}
import versola.util.{CoreConfig, EnvName, MAC, Phone, RoutingKey, SecureRandom, SecurityService, UnitSpecBase}
import zio.*
import zio.test.*

import java.util.UUID

object AuthBootstrapServiceSpec extends UnitSpecBase:

  private val adminUserId = UUID.fromString("01a1f8a2-8952-7641-b003-47211daf3920")
  private val bootstrapConfig = CoreConfig.BootstrapConfig(login = "admin", password = "Admin1234!", adminUserId = adminUserId)
  private val thisCell = TestEnvConfig.cellId
  private val otherCell = RoutingKey.CellId.parse("kz-2").toOption.get

  private class Env(config: CoreConfig):
    val userRepo = stub[UserRepository]
    val passwordRepo = stub[PasswordRepository]
    val securityService = stub[SecurityService]
    val secureRandom = stub[SecureRandom]
    val directory = stub[UserDirectory]
    userRepo.findByLogin.returnsWith(ZIO.none)
    userRepo.upsert.returnsWith(ZIO.succeed(IdentifiersChanged.none))
    userRepo.updateRoles.returnsWith(ZIO.unit)
    passwordRepo.list.returnsWith(ZIO.succeed(Vector.empty[PasswordRecord]))
    passwordRepo.createTemporary.returnsWith(ZIO.succeed(Nil))
    securityService.hashPassword.returnsWith(ZIO.succeed(MAC(Array.fill[Byte](32)(1))))
    secureRandom.nextUUIDv7.returnsWith(ZIO.succeed(UUID.fromString("01a1f8a2-8952-7641-b003-47211daf3999")))
    secureRandom.nextBytes.returnsWith(ZIO.succeed(Array.fill[Byte](16)(2)))
    val service = AuthBootstrapService.Impl(userRepo, passwordRepo, securityService, secureRandom, directory, config, EnvName.Prod)

    def nothingWritten: Boolean =
      userRepo.upsert.calls.isEmpty && userRepo.updateRoles.calls.isEmpty && passwordRepo.createTemporary.calls.isEmpty

    def administratorMade: Boolean =
      userRepo.upsert.calls.map(_._1) == List(UserId(adminUserId)) &&
        userRepo.updateRoles.calls.map(call => (call._1, call._3)) == List((UserId(adminUserId), Set(RoleId("oauth-admin")))) &&
        passwordRepo.createTemporary.calls.size == 1

  private def inCell(cell: Option[RoutingKey.CellId]) =
    new Env(TestEnvConfig.coreConfig.copy(bootstrap = Some(bootstrapConfig), cellId = cell))

  def spec = suite("AuthBootstrapService")(
    test("uses the test admin phone outside production") {
      assertTrue(
        AuthBootstrapService.adminPhone(EnvName.Test("docker-local")) == Some(Phone("+12025551234")),
        AuthBootstrapService.adminPhone(EnvName.Prod).isEmpty,
      )
    },
    test("an auth with no cell id makes the administrator without asking the directory") {
      val env = inCell(None)
      for _ <- env.service.bootstrap
      yield assertTrue(env.administratorMade, env.directory.homeOfUser.calls.isEmpty)
    },
    test("an auth with no bootstrap block does nothing, and asks nothing") {
      val env = new Env(TestEnvConfig.cellCoreConfig.copy(bootstrap = None))
      for _ <- env.service.bootstrap
      yield assertTrue(env.nothingWritten, env.directory.homeOfUser.calls.isEmpty)
    },
    test("a directory that names another cell: no user, no role, no password here") {
      val env = inCell(Some(thisCell))
      for
        _ <- env.directory.homeOfUser.succeedsWith(Some(otherCell))
        _ <- env.service.bootstrap
      yield assertTrue(
        env.nothingWritten,
        env.userRepo.findByLogin.calls.isEmpty,
        env.directory.homeOfUser.calls == List(UserId(adminUserId)),
      )
    },
    test("a directory that names this cell: the administrator is made with the role and a temporary password") {
      val env = inCell(Some(thisCell))
      for
        _ <- env.directory.homeOfUser.succeedsWith(Some(thisCell))
        _ <- env.service.bootstrap
      yield assertTrue(env.administratorMade)
    },
    test("a directory that knows no cell for the administrator: this cell, the configured one, makes it") {
      val env = inCell(Some(thisCell))
      for
        _ <- env.directory.homeOfUser.succeedsWith(None)
        _ <- env.service.bootstrap
      yield assertTrue(env.administratorMade)
    },
    test("a restart after the administrator moved away leaves it as it is") {
      val env = inCell(Some(thisCell))
      for
        _ <- env.directory.homeOfUser.succeedsWith(Some(otherCell))
        _ <- env.service.bootstrap
        _ <- env.service.bootstrap
      yield assertTrue(env.nothingWritten, env.directory.homeOfUser.calls.size == 2)
    },
    test("central that cannot be asked: nothing is written, startup does not wait, and the question is repeated until it answers") {
      val env = inCell(Some(thisCell))
      for
        asked <- Ref.make(0)
        _ = env.directory.homeOfUser.returnsWith(
          asked.updateAndGet(_ + 1).flatMap(n => if n < 4 then ZIO.fail(RuntimeException("central is down")) else ZIO.succeed(Some(thisCell))),
        )
        _ <- env.service.bootstrap
        before = env.nothingWritten
        _ <- TestClock.adjust(15.seconds).repeatN(3)
        _ <- ZIO.yieldNow.repeatN(20)
      yield assertTrue(before, env.administratorMade, env.directory.homeOfUser.calls.size == 4)
    },
    test("central that stays unreachable never makes the administrator in a cell that may not hold it") {
      val env = inCell(Some(thisCell))
      for
        _ <- env.directory.homeOfUser.failsWith(RuntimeException("central is down"))
        _ <- env.service.bootstrap
        _ <- TestClock.adjust(15.seconds).repeatN(45)
        _ <- ZIO.yieldNow.repeatN(20)
      yield assertTrue(env.nothingWritten, env.directory.homeOfUser.calls.size == 42)
        .label("the startup's own question, the background's first, and the 40 repeats of the schedule")
    },
  )
