package versola.oauth.user

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.oauth.client.model.TenantId
import versola.oauth.revocation.{RevocationCause, RevocationTerms}
import versola.role.model.RoleId
import versola.user.UserRepository
import versola.user.model.*
import versola.user.move.{DepartureFixtures, DepartureRefusal, FencedWrites}
import versola.util.revocation.{RevocationCursor, RevocationKey, RevocationRepository}
import versola.util.{DatabaseSpecBase, Email, Patch, Phone}
import zio.*
import zio.json.ast.Json
import zio.test.*

import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID

trait UserRepositorySpec extends DatabaseSpecBase[UserRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  val userIds @ Seq(userId1, userId2, userId3, userId4, userId5) = Seq(
    "f077fb08-9935-4a6d-8643-bf97c073bf0f",
    "58c5fe37-6c39-43d1-ae8c-3fab32e1ed72",
    "e9b8a7d6-c543-21f0-89ab-654321098765",
    "1a2b3c4d-5e6f-7890-abcd-ef1234567890",
    "09876543-2109-8765-4321-098765432109",
  ).map(s => UserId(UUID.fromString(s)))

  val email1 = Email("user1@example.com")
  val email2 = Email("user2@example.com")

  val phone1 = Phone("+12025551234")
  val phone2 = Phone("+12025555678")

  private val now = Instant.now().truncatedTo(ChronoUnit.MICROS)

  /** What a role removal is told about the revocation it records: the widest TTL, in the one place the
    * cases agree on. */
  private val terms = RevocationTerms(cause = RevocationCause.RolesChanged, ttl = 1.hour, tenantId = None, ttlByClient = Map.empty)

  private def recorded(env: UserRepositorySpec.Env) =
    env.revocations.activeSince(RevocationCursor.Beginning, 100).map(_.revocations.map(r => r.key -> r).toMap)

  val baseUser = UserRecord.empty(id = userId1)
    .copy(email = Some(email1))

  val user1 = baseUser

  val user2 = baseUser.copy(
    id = userId2,
    email = Some(email2),
  )

  override def testCases(env: UserRepositorySpec.Env) =
    List(
      findTests(env),
      findByCredentialTests(env),
      roleTests(env),
      registerTests(env),
      claimsTests(env),
      deleteTests(env),
      markVerifiedTests(env),
      fenceTests(env),
    )

  private def seed(
      env: UserRepositorySpec.Env,
      id: UserId,
      email: Option[Email] = None,
      phone: Option[Phone] = None,
  ) =
    env.userRepository.upsert(id, UUID.randomUUID(), email, phone, None)

  def findTests(env: UserRepositorySpec.Env) =
    suite("find")(
      test("return Some when user exists") {
        for {
          _ <- seed(env, userId1, email = Some(email1))
          found <- env.userRepository.find(userId1)
        } yield assertTrue(found.exists(_.email.contains(email1)))
      },
      test("return None when user does not exist") {
        for {
          found <- env.userRepository.find(userId1)
        } yield assertTrue(found.isEmpty)
      },
    )

  def findByCredentialTests(env: UserRepositorySpec.Env) =
    suite("findByCredential")(
      test("return Some when user with email exists") {
        for {
          _ <- seed(env, userId1, email = Some(email1))
          found <- env.userRepository.findByCredential(Left(email1))
        } yield assertTrue(found.exists(_.id == userId1))
      },
      test("return None when user with email does not exist") {
        for {
          found <- env.userRepository.findByCredential(Left(email1))
        } yield assertTrue(found.isEmpty)
      },
      test("return Some when user with phone exists") {
        for {
          _ <- seed(env, userId1, phone = Some(phone1))
          found <- env.userRepository.findByCredential(Right(phone1))
        } yield assertTrue(found.exists(_.id == userId1))
      },
      test("return None when user with phone does not exist") {
        for {
          found <- env.userRepository.findByCredential(Right(phone1))
        } yield assertTrue(found.isEmpty)
      },
    )

  def roleTests(env: UserRepositorySpec.Env) =
    suite("roles")(
      test("add roles to user") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a"), RoleId("role-b")), Set.empty, terms)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(roles.toSet == Set(RoleId("role-a"), RoleId("role-b")))
      },
      test("remove roles from user") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a"), RoleId("role-b")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set.empty, Set(RoleId("role-a")), terms)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(roles == List(RoleId("role-b")))
      },
      test("add and remove roles in one call") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a"), RoleId("role-b")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-c")), Set(RoleId("role-a")), terms)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(roles.toSet == Set(RoleId("role-b"), RoleId("role-c")))
      },
      test("empty add and remove is a no-op") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set.empty, Set.empty, terms)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(roles == List(RoleId("role-a")))
      },
      test("insert is idempotent via ON CONFLICT DO NOTHING") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a")), Set.empty, terms)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(roles == List(RoleId("role-a")))
      },
      test("remove non-existing role is a no-op") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set.empty, Set(RoleId("role-b")), terms)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(roles == List(RoleId("role-a")))
      },
    )

  def registerTests(env: UserRepositorySpec.Env) =
    suite("register")(
      test("creates the account and grants the tenant roles") {
        for
          user <- env.userRepository.register(userId1, Left(email1), TenantId("tenant-1"), Set(RoleId("role-a")))
          found <- env.userRepository.find(user.id)
          roles <- env.userRepository.findRolesByUserAndTenant(user.id, TenantId("tenant-1"))
        yield assertTrue(
          user.email == Some(email1),
          found.map(_.id) == Some(user.id),
          roles == List(RoleId("role-a")),
        )
      },
      test("creates the account from a phone credential") {
        for
          user <- env.userRepository.register(userId1, Right(phone1), TenantId("tenant-1"), Set.empty)
          found <- env.userRepository.find(user.id)
        yield assertTrue(user.phone == Some(phone1), found.flatMap(_.phone) == Some(phone1))
      },
      test("returns the existing account when the credential was already claimed") {
        for
          first <- env.userRepository.register(userId1, Left(email1), TenantId("tenant-1"), Set.empty)
          second <- env.userRepository.register(userId2, Left(email1), TenantId("tenant-1"), Set.empty)
        yield assertTrue(first.id == second.id, second.id == userId1)
      },
      test("registerNew creates the account, with its roles and the contact verified") {
        for
          user <- env.userRepository.registerNew(userId1, Left(email1), TenantId("tenant-1"), Set(RoleId("role-a")))
          found <- env.userRepository.find(userId1)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(
          user.map(_.id) == Some(userId1),
          found.flatMap(_.email) == Some(email1),
          isVerified(found, "email_verified"),
          roles == List(RoleId("role-a")),
        )
      },
      test("registerNew finds the credential held: it answers None and writes nothing, for the roles, the claims and the verification") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          before <- env.userRepository.find(userId1)
          user <- env.userRepository.registerNew(userId2, Left(email1), TenantId("tenant-1"), Set(RoleId("role-a")))
          after <- env.userRepository.find(userId1)
          other <- env.userRepository.find(userId2)
          roles <- env.userRepository.findRolesByUser(userId1)
        yield assertTrue(user.isEmpty, other.isEmpty, before == after, roles.isEmpty, !isVerified(after, "email_verified"))
      },
      test("registerNew finds the same user id held: it answers None and adds no roles") {
        for
          _ <- env.userRepository.register(userId1, Left(email1), TenantId("tenant-1"), Set.empty)
          user <- env.userRepository.registerNew(userId1, Left(email1), TenantId("tenant-1"), Set(RoleId("role-a")))
          roles <- env.userRepository.findRolesByUser(userId1)
        yield assertTrue(user.isEmpty, roles.isEmpty)
      },
      test("an email registration comes back with email_verified already set, and stores it") {
        for
          user <- env.userRepository.register(userId1, Left(email1), TenantId("tenant-1"), Set.empty)
          found <- env.userRepository.find(user.id)
        yield assertTrue(isVerified(Some(user), "email_verified"), isVerified(found, "email_verified"))
      },
      test("a phone registration comes back with phone_number_verified already set, and stores it") {
        for
          user <- env.userRepository.register(userId1, Right(phone1), TenantId("tenant-1"), Set.empty)
          found <- env.userRepository.find(user.id)
        yield assertTrue(
          isVerified(Some(user), "phone_number_verified"),
          isVerified(found, "phone_number_verified"),
          !isVerified(found, "email_verified"),
        )
      },
      test("claiming an existing account verifies its contact and keeps its other claims") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          _ <- env.userRepository.patchClaims(userId1, Json.Obj("name" -> Json.Str("Ann")))
          user <- env.userRepository.register(userId2, Left(email1), TenantId("tenant-1"), Set.empty)
        yield assertTrue(
          user.id == userId1,
          isVerified(Some(user), "email_verified"),
          user.claims.fields.toMap.get("name").contains(Json.Str("Ann")),
        )
      },
      test("grants no roles when the registration flow configures none") {
        for
          user <- env.userRepository.register(userId1, Left(email1), TenantId("tenant-1"), Set.empty)
          roles <- env.userRepository.findRolesByUser(user.id)
        yield assertTrue(roles.isEmpty)
      },
      test("re-registering with the same roles is idempotent") {
        for
          _ <- env.userRepository.register(userId1, Left(email1), TenantId("tenant-1"), Set(RoleId("role-a")))
          _ <- env.userRepository.register(userId1, Left(email1), TenantId("tenant-1"), Set(RoleId("role-a")))
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(roles == List(RoleId("role-a")))
      },
      test("removing a role records the user, bounded at the removal, and adding one records nothing") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a"), RoleId("role-b")), Set.empty, terms)
          afterAdd <- recorded(env)
          now <- Clock.instant
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set.empty, Set(RoleId("role-a")), terms)
          afterRemove <- recorded(env)
          entry = afterRemove.get(RevocationKey.Sub(userId1.toString))
        yield assertTrue(
          afterAdd.isEmpty,
          // `sub`, bounded at the removal: a token the user gets by refreshing afterwards is issued after it and works.
          afterRemove.keySet == Set(RevocationKey.Sub(userId1.toString)),
          entry.exists(_.issuedBefore.contains(now)),
          entry.exists(_.expiresAt == now.plus(terms.ttl)),
        )
      },
      test("removing a role the user does not hold, or one the same call adds back, records nothing") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set.empty, Set(RoleId("role-b")), terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-2"), Set.empty, Set(RoleId("role-a")), terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a")), Set(RoleId("role-a")), terms)
          entries <- recorded(env)
          roles <- env.userRepository.findRolesByUserAndTenant(userId1, TenantId("tenant-1"))
        yield assertTrue(entries.isEmpty, roles == List(RoleId("role-a")))
      },
      test("a call that adds one role and removes another records the user") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-c")), Set(RoleId("role-a")), terms)
          entries <- recorded(env)
        yield assertTrue(entries.keySet == Set(RevocationKey.Sub(userId1.toString)))
      },
      test("findRolesByUser groups the roles by tenant") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-1"), Set(RoleId("role-a"), RoleId("role-b")), Set.empty, terms)
          _ <- env.userRepository.updateRoles(userId1, TenantId("tenant-2"), Set(RoleId("role-c")), Set.empty, terms)
          roles <- env.userRepository.findRolesByUser(userId1)
        yield assertTrue(
          roles.keySet == Set(TenantId("tenant-1"), TenantId("tenant-2")),
          roles(TenantId("tenant-1")).toSet == Set(RoleId("role-a"), RoleId("role-b")),
          roles(TenantId("tenant-2")) == List(RoleId("role-c")),
        )
      },
      test("findRolesByUser returns nothing for a user with no roles") {
        for
          _ <- seed(env, userId1)
          roles <- env.userRepository.findRolesByUser(userId1)
        yield assertTrue(roles.isEmpty)
      },
      test("findByLogin returns the account holding that login") {
        for
          _ <- env.userRepository.upsert(userId1, UUID.randomUUID(), None, None, Some(Login("someone")))
          found <- env.userRepository.findByLogin(Login("someone"))
          missing <- env.userRepository.findByLogin(Login("nobody"))
        yield assertTrue(found.map(_.id) == Some(userId1), missing.isEmpty)
      },
    )

  def claimsTests(env: UserRepositorySpec.Env) =
    suite("patchClaims")(
      test("merges the patch into the stored claims") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          _ <- env.userRepository.patchClaims(userId1, Json.Obj("name" -> Json.Str("Ada")))
          _ <- env.userRepository.patchClaims(userId1, Json.Obj("locale" -> Json.Str("en")))
          found <- env.userRepository.find(userId1)
        yield assertTrue(
          found.map(_.claims) == Some(Json.Obj("name" -> Json.Str("Ada"), "locale" -> Json.Str("en"))),
        )
      },
      test("a null value removes the claim rather than storing null") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.patchClaims(userId1, Json.Obj("name" -> Json.Str("Ada")))
          _ <- env.userRepository.patchClaims(userId1, Json.Obj("name" -> Json.Null))
          found <- env.userRepository.find(userId1)
        yield assertTrue(found.map(_.claims) == Some(Json.Obj()))
      },
      test("patching an unknown user is a no-op") {
        for
          _ <- env.userRepository.patchClaims(userId1, Json.Obj("name" -> Json.Str("Ada")))
          found <- env.userRepository.find(userId1)
        yield assertTrue(found.isEmpty)
      },
    )

  def deleteTests(env: UserRepositorySpec.Env) =
    suite("delete")(
      test("removes the account") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          _ <- env.userRepository.delete(userId1)
          found <- env.userRepository.find(userId1)
        yield assertTrue(found.isEmpty)
      },
      test("deleting an unknown user is a no-op") {
        for
          _ <- seed(env, userId1)
          _ <- env.userRepository.delete(userId2)
          found <- env.userRepository.find(userId1)
        yield assertTrue(found.nonEmpty)
      },
    )

  /** Whether the user's `claims` carry `claim: true`. */
  private def isVerified(user: Option[UserRecord], claim: String): Boolean =
    user.exists(_.claims.fields.toMap.get(claim).contains(zio.json.ast.Json.Bool(true)))

  def markVerifiedTests(env: UserRepositorySpec.Env) =
    suite("markVerified")(
      test("sets the email_verified claim to true after successful email OTP") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          before <- env.userRepository.find(userId1)
          result <- env.userRepository.markVerified(userId1, Left(email1))
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          result.exists(_.fields.toMap.get("email_verified").contains(Json.Bool(true))),
          result == after.map(_.claims),
          !isVerified(before, "email_verified"),
          isVerified(after, "email_verified"),
        )
      },
      test("sets the phone_number_verified claim to true after successful phone OTP") {
        for
          _ <- seed(env, userId1, phone = Some(phone1))
          before <- env.userRepository.find(userId1)
          _ <- env.userRepository.markVerified(userId1, Right(phone1))
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          !isVerified(before, "phone_number_verified"),
          isVerified(after, "phone_number_verified"),
        )
      },
      test("is idempotent: calling twice leaves the flag true") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          after <- env.userRepository.find(userId1)
        yield assertTrue(isVerified(after, "email_verified"))
      },
      test("does not set the flag when the stored email differs from the credential") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          result <- env.userRepository.markVerified(userId1, Left(email2))
          after <- env.userRepository.find(userId1)
        yield assertTrue(result.isEmpty, !isVerified(after, "email_verified"))
      },
      // upsert only applies a version newer than the stored one (UUIDs compare bytewise), so these
      // tests use fixed, ordered versions: a random one would be skipped about half the time.
      test("upsert resets email_verified when email changes") {
        val older = UUID(0L, 1L)
        val newer = UUID(0L, 2L)
        for
          _ <- env.userRepository.upsert(userId1, older, Some(email1), None, None)
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          verified <- env.userRepository.find(userId1)
          _ <- env.userRepository.upsert(userId1, newer, Some(email2), None, None)
          afterChange <- env.userRepository.find(userId1)
        yield assertTrue(
          isVerified(verified, "email_verified"),
          afterChange.exists(_.email.contains(email2)),
          !isVerified(afterChange, "email_verified"),
        )
      },
      test("verifying keeps the other claims the user already has") {
        for
          _ <- seed(env, userId1, email = Some(email1))
          _ <- env.userRepository.patchClaims(userId1, zio.json.ast.Json.Obj("name" -> zio.json.ast.Json.Str("Ann")))
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          isVerified(after, "email_verified"),
          after.exists(_.claims.fields.toMap.get("name").contains(zio.json.ast.Json.Str("Ann"))),
        )
      },
      test("upsert resets phone_number_verified when the phone changes and leaves the email claim alone") {
        val older = UUID(0L, 1L)
        val newer = UUID(0L, 2L)
        for
          _ <- env.userRepository.upsert(userId1, older, Some(email1), Some(phone1), None)
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          _ <- env.userRepository.markVerified(userId1, Right(phone1))
          _ <- env.userRepository.upsert(userId1, newer, Some(email1), Some(phone2), None)
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          after.exists(_.phone.contains(phone2)),
          !isVerified(after, "phone_number_verified"),
          isVerified(after, "email_verified"),
        )
      },
      test("upsert preserves email_verified when email is unchanged") {
        val older = UUID(0L, 1L)
        val newer = UUID(0L, 2L)
        for
          _ <- env.userRepository.upsert(userId1, older, Some(email1), None, None)
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          _ <- env.userRepository.upsert(userId1, newer, Some(email1), None, Some(Login("someone")))
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          after.exists(_.login.contains(Login("someone"))),
          isVerified(after, "email_verified"),
        )
      },
      // versolauth/versola#1041: central keeps only the MACs of the identifiers, so a change names what changed.
      test("patch changes the identifiers it names, removes the one deleted and keeps the rest") {
        val older = UUID(0L, 1L)
        val newer = UUID(0L, 2L)
        for
          _ <- env.userRepository.upsert(userId1, older, Some(email1), Some(phone1), Some(Login("someone")))
          _ <-
            env.userRepository.patch(id = userId1, version = newer, email = Some(Patch.Deleted), phone = Some(Patch.Modified(phone2)), login = None)
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          after.exists(_.email.isEmpty),
          after.exists(_.phone.contains(phone2)),
          after.exists(_.login.contains(Login("someone"))),
        )
      },
      test("patch resets the verified flag of the contact it changes and leaves the other") {
        val older = UUID(0L, 1L)
        val newer = UUID(0L, 2L)
        for
          _ <- env.userRepository.upsert(userId1, older, Some(email1), Some(phone1), None)
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          _ <- env.userRepository.markVerified(userId1, Right(phone1))
          _ <- env.userRepository.patch(id = userId1, version = newer, email = None, phone = Some(Patch.Modified(phone2)), login = None)
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          !isVerified(after, "phone_number_verified"),
          isVerified(after, "email_verified"),
        )
      },
      test("patch that names the contact the user already has keeps its verified flag") {
        val older = UUID(0L, 1L)
        val newer = UUID(0L, 2L)
        for
          _ <- env.userRepository.upsert(userId1, older, Some(email1), None, None)
          _ <- env.userRepository.markVerified(userId1, Left(email1))
          _ <- env.userRepository.patch(id = userId1, version = newer, email = Some(Patch.Modified(email1)), phone = None, login = None)
          after <- env.userRepository.find(userId1)
        yield assertTrue(isVerified(after, "email_verified"))
      },
      test("patch that arrives behind a newer write is ignored, and one for an unknown user creates nothing") {
        val older = UUID(0L, 1L)
        val newer = UUID(0L, 2L)
        for
          _ <- env.userRepository.upsert(userId1, newer, Some(email1), None, None)
          ignored <- env.userRepository.patch(id = userId1, version = older, email = Some(Patch.Modified(email2)), phone = None, login = None)
          stale <- env.userRepository.find(userId1)
          missing <- env.userRepository.patch(id = userId2, version = newer, email = Some(Patch.Modified(email2)), phone = None, login = None)
          unknown <- env.userRepository.find(userId2)
        yield assertTrue(
          stale.exists(_.email.contains(email1)),
          unknown.isEmpty,
          // the two are told apart: a change that was ignored changed nothing of a user who is here, an unknown user is not here
          ignored.contains(IdentifiersChanged.none),
          missing.isEmpty,
        )
      },
      test("patch answers which identifiers it changed: one set, replaced or removed, and not one named with the value it already has") {
        val v1 = UUID(0L, 1L)
        val v2 = UUID(0L, 2L)
        val v3 = UUID(0L, 3L)
        for
          _ <- env.userRepository.upsert(userId1, v1, Some(email1), Some(phone1), None)
          first <- env.userRepository.patch(
            id = userId1,
            version = v2,
            email = Some(Patch.Modified(email1)),
            phone = Some(Patch.Modified(phone2)),
            login = Some(Patch.Modified(Login("someone"))),
          )
          second <- env.userRepository.patch(id = userId1, version = v3, email = Some(Patch.Deleted), phone = None, login = None)
        yield assertTrue(
          first.contains(IdentifiersChanged(email = false, phone = true, login = true)),
          second.contains(IdentifiersChanged(email = true, phone = false, login = false)),
        )
      },
      test("upsert answers which identifiers it changed: those of a new account that it set, those it replaced, none when ignored") {
        val v1 = UUID(0L, 1L)
        val v2 = UUID(0L, 2L)
        for
          created <- env.userRepository.upsert(userId1, v2, Some(email1), None, Some(Login("someone")))
          same <- env.userRepository.upsert(userId1, UUID(0L, 3L), Some(email1), None, Some(Login("someone")))
          replaced <- env.userRepository.upsert(userId1, UUID(0L, 4L), Some(email2), Some(phone1), None)
          ignored <- env.userRepository.upsert(userId1, v1, Some(email1), None, None)
          after <- env.userRepository.find(userId1)
        yield assertTrue(
          created == IdentifiersChanged(email = true, phone = false, login = true),
          same == IdentifiersChanged.none,
          replaced == IdentifiersChanged(email = true, phone = true, login = true),
          ignored == IdentifiersChanged.none,
          after.exists(_.email.contains(email2)),
        )
      },
    )

  /** Every write of the user's rows is behind the departure of the user (versolauth/versola#1051); the creation of an account for a credential nobody holds is not. */
  private def fenceTests(env: UserRepositorySpec.Env) =
    val repo = env.userRepository
    val first = UUID.fromString("00000000-0000-7000-8000-000000000001")
    val later = UUID.fromString("ffffffff-ffff-7fff-bfff-ffffffffffff")
    val seeded = repo.upsert(userId1, first, Some(email1), None, None)
    def cases(label: String)(
        write: IO[Throwable | DepartureRefusal, Any],
        snapshot: Task[Any] = repo.find(userId1),
        arrange: IO[Throwable | DepartureRefusal, Any] = seeded,
    ) =
      FencedWrites.cases(label, env.departures, userId1)(arrange, write, snapshot)
    suite("a user's departure")(
      cases("upsert")(repo.upsert(userId1, later, Some(email2), None, None)),
      cases("patch")(repo.patch(userId1, later, Some(Patch.Modified(email2)), None, None)),
      cases("patchClaims")(repo.patchClaims(userId1, Json.Obj("note" -> Json.Str("x")))),
      cases("delete")(repo.delete(userId1)),
      // A credential a replica did not see held: the account central named is not created, the one that holds it gets the verified claim and
      // the roles, which is a write of its rows.
      cases("register of a credential the user already holds")(
        repo.register(userId2, Left(email1), TenantId("t"), Set(RoleId("admin"))),
        snapshot = repo.find(userId1).zip(repo.findRolesByUser(userId1)),
      ),
      cases("markVerified")(repo.markVerified(userId1, Left(email1))),
      cases("updateRoles")(
        repo.updateRoles(userId1, TenantId("t"), Set(RoleId("admin")), Set.empty, terms),
        snapshot = repo.findRolesByUser(userId1),
      ),
      cases("updateRoles that takes a role away, which records a revocation")(
        repo.updateRoles(userId1, TenantId("t"), Set.empty, Set(RoleId("admin")), terms),
        snapshot = recorded(env).zip(repo.findRolesByUser(userId1)),
        arrange = seeded *> repo.updateRoles(userId1, TenantId("t"), Set(RoleId("admin")), Set.empty, terms),
      ),
    )

end UserRepositorySpec

object UserRepositorySpec:
  case class Env(userRepository: UserRepository, revocations: RevocationRepository, departures: DepartureFixtures)
