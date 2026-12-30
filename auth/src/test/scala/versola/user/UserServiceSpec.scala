package versola.user

import versola.audit.AuthAuditKinds
import versola.audit.{AuthActors, AuthAuditDetails, AuthAuditKinds, CapturingAuditEvents}
import versola.auth.TestEnvConfig
import versola.role.model.RoleId
import versola.user.model.*
import versola.user.move.DepartureRefusal
import versola.util.{CoreConfig, Email, Patch, Phone, RoutingKey, UnitSpecBase}
import zio.*
import zio.json.ast.Json
import zio.test.*

import java.util.UUID

object UserServiceSpec extends UnitSpecBase:
  private val userId = UserId(UUID.randomUUID())
  private val tenantId = versola.oauth.client.model.TenantId("tenant-1")
  private val email = Email("new@example.com")
  private val phone = Phone("+12025551234")
  private val roleIds = Set(RoleId("user"), RoleId("member"))
  private val user = UserRecord(userId, Some(email), None, None, Json.Obj(), None)

  class Env(val config: CoreConfig = TestEnvConfig.cellCoreConfig):
    val userRepository = stub[UserRepository]
    val directory = stub[UserDirectory]
    val audit = CapturingAuditEvents.shared()
    val service = UserService.Impl(userRepository, directory, config, audit)

  def spec = suite("UserService")(
    suite("the identifiers central writes")(
      test("a write that changed some is recorded with their names, by the central service, and never with a value") {
        val env = Env()
        for
          _ <- env.userRepository.upsert.succeedsWith(IdentifiersChanged(email = true, phone = false, login = true))
          _ <- env.service.putIdentifiers(id = userId, version = UUID(0L, 1L), email = Some(email), phone = None, login = None)
          drafts <- env.audit.recorded
        yield assertTrue(
          drafts.map(_.kind) == List(AuthAuditKinds.AccountUpdated),
          drafts.head.details == AuthAuditDetails.AccountUpdated(List("email", "login")),
          drafts.head.actor == Some((AuthActors.service, Some("central"))),
          drafts.head.userId == Some(userId.asInstanceOf[UUID]),
          drafts.head.target == Some(("user", userId.toString)),
          !drafts.head.details.toJson.toString.contains(email),
          env.userRepository.upsert.calls == List((userId, UUID(0L, 1L), Some(email), None, None)),
        )
      },
      test("a write that changed nothing, or was ignored behind a newer one, is not recorded") {
        val env = Env()
        for
          _ <- env.userRepository.upsert.succeedsWith(IdentifiersChanged.none)
          _ <- env.userRepository.patch.succeedsWith(Some(IdentifiersChanged.none))
          _ <- env.service.putIdentifiers(id = userId, version = UUID(0L, 1L), email = Some(email), phone = None, login = None)
          known <- env.service.changeIdentifiers(id = userId, version = UUID(0L, 2L), email = None, phone = None, login = None)
          drafts <- env.audit.recorded
        yield assertTrue(known, drafts.isEmpty)
      },
      test("a change is recorded with what it changed, and one for a user who is not here says so and records nothing") {
        val here = Env()
        val absent = Env()
        val change = Some(Patch.Modified(phone))
        for
          _ <- here.userRepository.patch.succeedsWith(Some(IdentifiersChanged(email = false, phone = true, login = false)))
          _ <- absent.userRepository.patch.succeedsWith(None)
          known <- here.service.changeIdentifiers(id = userId, version = UUID(0L, 1L), email = None, phone = change, login = None)
          unknown <- absent.service.changeIdentifiers(id = userId, version = UUID(0L, 1L), email = None, phone = change, login = None)
          recorded <- here.audit.recorded
          nothing <- absent.audit.recorded
        yield assertTrue(
          known,
          !unknown,
          recorded.map(_.details) == List(AuthAuditDetails.AccountUpdated(List("phone"))),
          nothing.isEmpty,
          here.userRepository.patch.calls == List((userId, UUID(0L, 1L), None, change, None)),
        )
      },
      test("a write the user's departure refuses is passed on and nothing is recorded") {
        val env = Env()
        for
          _ <- env.userRepository.upsert.failsWith(DepartureRefusal.Leaving)
          result <- env.service.putIdentifiers(id = userId, version = UUID(0L, 1L), email = Some(email), phone = None, login = None).either
          drafts <- env.audit.recorded
        yield assertTrue(result == Left(DepartureRefusal.Leaving), drafts.isEmpty)
      },
    ),
    test("creates a user and assigns registration roles") {
      val env = Env()
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = user.id, cell = Some(TestEnvConfig.cellId), created = true))
        _ <- env.userRepository.register.succeedsWith(user)
        result <- env.service.register(Left(email), tenantId, roleIds)
        registerCalls = env.userRepository.register.calls
        drafts <- env.audit.recorded
      yield assertTrue(
        // account.registered: about the new user, by registration, and the address they registered with is not in it
        drafts.map(_.kind) == List(AuthAuditKinds.AccountRegistered),
        drafts.head.userId == Some(user.id.asInstanceOf[java.util.UUID]),
        drafts.head.details == AuthAuditDetails.Account(via = "registration", detail = None),
        !drafts.head.details.toJson.toString.contains(email),
        result == user,
        registerCalls.map(_._1) == List(user.id),
        registerCalls.map(_._2) == List(Left(email)),
        registerCalls.map(_._3) == List(tenantId),
        registerCalls.map(_._4) == List(roleIds),
      )
    },
    test("registers a phone credential and assigns registration roles") {
      val env = Env()
      val phoneUser = user.copy(email = None, phone = Some(phone))
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = phoneUser.id, cell = None, created = true))
        _ <- env.userRepository.register.succeedsWith(phoneUser)
        result <- env.service.register(Right(phone), tenantId, roleIds)
        repositoryCalls = env.userRepository.register.calls
      yield assertTrue(
        result == phoneUser,
        repositoryCalls.map(_._1) == List(phoneUser.id),
        repositoryCalls.map(_._2) == List(Right(phone)),
        repositoryCalls.map(_._3) == List(tenantId),
        repositoryCalls.map(_._4) == List(roleIds),
      )
    },
    // versolauth/versola#1041: the claim says which cell holds the user of the credential.
    test("does not create a user here when the credential belongs to a user of another cell") {
      val env = Env()
      val elsewhere = RoutingKey.CellId.parse("kz-2").toOption.get
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = user.id, cell = Some(elsewhere), created = true))
        result <- env.service.register(Left(email), tenantId, roleIds).either
        drafts <- env.audit.recorded
      yield assertTrue(
        result == Left(UserService.HomeCellElsewhere(elsewhere)),
        env.userRepository.register.calls.isEmpty,
        drafts.isEmpty,
      )
    },
    // versolauth/versola#1052: this cell takes no users; the caller hands the registration on, nothing is created here.
    test("does not create a user here when central refuses the claim because this cell takes no users, or no cell does") {
      val env = Env()
      val taking = RoutingKey.CellId.parse("kz-2").toOption.get
      for
        _ <- env.directory.claim.failsWith(UserDirectory.CellNotTaking(taking))
        refused <- env.service.register(Left(email), tenantId, roleIds).either
        _ <- env.directory.claim.failsWith(UserDirectory.NoCellTakesUsers)
        none <- env.service.register(Left(email), tenantId, roleIds).either
        drafts <- env.audit.recorded
      yield assertTrue(
        refused == Left(UserDirectory.CellNotTaking(taking)),
        none == Left(UserDirectory.NoCellTakesUsers),
        env.userRepository.register.calls.isEmpty,
        drafts.isEmpty,
      )
    },
    test("an auth that is no cell creates the user whatever the claim says of cells, as before cells existed") {
      val env = Env(TestEnvConfig.coreConfig)
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = user.id, cell = None, created = true))
        _ <- env.userRepository.register.succeedsWith(user)
        result <- env.service.register(Left(email), tenantId, roleIds)
      yield assertTrue(result == user)
    },
    test("does not create an auth user when the central claim fails") {
      val env = Env()
      val error = RuntimeException("central unavailable")
      for
        _ <- env.directory.claim.failsWith(error)
        result <- env.service.register(Left(email), tenantId, roleIds).either
        drafts <- env.audit.recorded
      yield assertTrue(
        result == Left(error),
        env.userRepository.register.calls.isEmpty,
        drafts.isEmpty,
      )
    },
    // A registration handed in by another cell may only create the user.
    test("a handed registration creates the user when the claim is fresh, with the roles, and records the registration") {
      val env = Env()
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = user.id, cell = Some(TestEnvConfig.cellId), created = true))
        _ <- env.userRepository.registerNew.succeedsWith(Some(user))
        result <- env.service.registerHanded(Left(email), tenantId, roleIds)
        drafts <- env.audit.recorded
      yield assertTrue(
        result == user,
        env.userRepository.registerNew.calls == List((user.id, Left(email), tenantId, roleIds)),
        env.userRepository.register.calls.isEmpty,
        drafts.map(_.kind) == List(AuthAuditKinds.AccountRegistered),
      )
    },
    test("a handed registration is refused, and writes nothing, when central says the credential was claimed before") {
      val env = Env()
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = user.id, cell = Some(TestEnvConfig.cellId), created = false))
        result <- env.service.registerHanded(Left(email), tenantId, roleIds).either
        drafts <- env.audit.recorded
      yield assertTrue(
        result.left.exists(_.isInstanceOf[UserService.HandedRegistrationRefused]),
        env.userRepository.registerNew.calls.isEmpty,
        env.userRepository.register.calls.isEmpty,
        drafts.isEmpty,
      )
    },
    test("a handed registration is refused when this cell's insert finds the user, and records nothing") {
      val env = Env()
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = user.id, cell = Some(TestEnvConfig.cellId), created = true))
        _ <- env.userRepository.registerNew.succeedsWith(None)
        result <- env.service.registerHanded(Left(email), tenantId, roleIds).either
        drafts <- env.audit.recorded
      yield assertTrue(
        result.left.exists(_.isInstanceOf[UserService.HandedRegistrationRefused]),
        env.userRepository.register.calls.isEmpty,
        drafts.isEmpty,
      )
    },
    test("a handed registration for a user another cell holds is refused as that, and writes nothing") {
      val env = Env()
      val elsewhere = RoutingKey.CellId.parse("kz-2").toOption.get
      for
        _ <- env.directory.claim.succeedsWith(UserDirectory.Claim(userId = user.id, cell = Some(elsewhere), created = true))
        result <- env.service.registerHanded(Left(email), tenantId, roleIds).either
      yield assertTrue(
        result == Left(UserService.HomeCellElsewhere(elsewhere)),
        env.userRepository.registerNew.calls.isEmpty,
      )
    },
  )
