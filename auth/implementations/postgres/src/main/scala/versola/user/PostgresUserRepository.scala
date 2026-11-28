package versola.user

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.PgCodec
import com.augustnagro.magnum.pg.PgCodec.given
import versola.oauth.client.model.TenantId
import versola.oauth.revocation.{PostgresAuthRevocationRepository, RevocationTerms}
import versola.role.model.RoleId
import versola.user.model.*
import versola.user.move.UserWriteFence.Held
import versola.user.move.{DepartureRefusal, UserWriteFence}
import versola.util.Patch.toUpdate
import versola.util.postgres.BasicCodecs
import versola.util.{Email, Patch, Phone}
import zio.json.*
import zio.json.ast.Json
import zio.{Clock, IO, Task, ZIO, ZLayer}

import java.time.{Instant, LocalDate}
import java.util.UUID

class PostgresUserRepository(
    xa: TransactorZIO,
) extends UserRepository, BasicCodecs:

  override def register(
      userId: UserId,
      credential: Either[Email, Phone],
      tenantId: TenantId,
      roleIds: Set[RoleId],
  ): Task[UserRecord] =
    // Not behind [[UserWriteFence]]: an account is created for a credential nobody holds, and nobody can be moving one that is not there. (A
    // credential that is held already only gets its verified claim and the roles, for the account central named just now; the sign-in of a
    // user who is leaving is refused before a registration is reached.)
    xa.transactMeasured("register-user"):
      val (user, _) = findOrCreateSql(userId, credential)
      if roleIds.nonEmpty then
        sql"""insert into user_roles (user_id, tenant_id, role_id)
              select ${user.id}, $tenantId, unnest($roleIds)
              on conflict do nothing""".update.run()
      user

  private def createByEmailQuery(id: UserId, email: Email) =
    sql"""insert into users (id, email, phone, login, claims, ui_locales)
          values ($id, $email, null, null, '{"email_verified": true}'::jsonb, null)
          on conflict (email) where email is not null
          do update set claims = users.claims || '{"email_verified": true}'::jsonb
          returning id, email, phone, login, claims, ui_locales, (xmax = 0) as created
       """.returning[(UserRecord, Boolean)]

  private def createByPhoneQuery(id: UserId, phone: Phone) =
    sql"""insert into users (id, email, phone, login, claims, ui_locales)
          values ($id, null, $phone, null, '{"phone_number_verified": true}'::jsonb, null)
          on conflict (phone) where phone is not null
            do update set claims = users.claims || '{"phone_number_verified": true}'::jsonb
          returning id, email, phone, login, claims, ui_locales, (xmax = 0) as created
       """.returning[(UserRecord, Boolean)]

  private def findOrCreateSql(userId: UserId, credential: Either[Email, Phone])(using DbCon) =
    credential match
      case Left(email) => createByEmailQuery(userId, email).run().head
      case Right(phone) => createByPhoneQuery(userId, phone).run().head

  override def find(id: UserId): Task[Option[UserRecord]] =
    xa.connectMeasured("find-user"):
      sql"select id, email, phone, login, claims, ui_locales from users where id = $id"
        .query[UserRecord]
        .run()
        .headOption

  override def findByLogin(login: Login): Task[Option[UserRecord]] =
    xa.connectMeasured("find-user-by-login"):
      sql"select id, email, phone, login, claims, ui_locales from users where login = $login"
        .query[UserRecord]
        .run()
        .headOption

  override def findByCredential(credential: Either[Email, Phone]): Task[Option[UserRecord]] =
    xa.connectMeasured("find-user-by-credential"):
      credential match
        case Left(email) => findByEmailQuery(email).run().headOption
        case Right(phone) => findByPhoneQuery(phone).run().headOption

  override def upsert(
      id: UserId,
      version: UUID,
      email: Option[Email],
      phone: Option[Phone],
      login: Option[Login],
  ): IO[Throwable | DepartureRefusal, Unit] =
    UserWriteFence.transactMeasured(xa, "upsert-user")(id):
      upsertRow(id, version, email, phone, login)

  private def upsertRow(
      id: UserId,
      version: UUID,
      email: Option[Email],
      phone: Option[Phone],
      login: Option[Login],
  )(using DbCon, Held): Unit =
    UserWriteFence.requireFor(id)
    sql"""insert into users (id, email, phone, login, claims, last_version)
            values ($id, $email, $phone, $login, '{}'::jsonb, $version)
            on conflict (id) do update set
              email = excluded.email,
              phone = excluded.phone,
              login = excluded.login,
              last_version = excluded.last_version,
              -- A verified flag describes the contact it was earned for: when the contact changes it goes.
              claims = users.claims - array_remove(array[
                case when excluded.email is distinct from users.email then 'email_verified' end,
                case when excluded.phone is distinct from users.phone then 'phone_number_verified' end
              ]::text[], null)
            where users.last_version is null or users.last_version < excluded.last_version
         """.update.run()
    ()

  override def patch(
      id: UserId,
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  ): IO[Throwable | DepartureRefusal, Unit] =
    UserWriteFence.transactMeasured(xa, "patch-user")(id):
      patchRow(id, version, email, phone, login)

  private def patchRow(
      id: UserId,
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  )(using DbCon, Held): Unit =
    UserWriteFence.requireFor(id)
    val (updEmail, valEmail) = email.toUpdate
    val (updPhone, valPhone) = phone.toUpdate
    val (updLogin, valLogin) = login.toUpdate
    sql"""update users set
              email = case when $updEmail then $valEmail else email end,
              phone = case when $updPhone then $valPhone else phone end,
              login = case when $updLogin then $valLogin else login end,
              last_version = $version,
              -- A verified flag describes the contact it was earned for: when the contact changes it goes.
              claims = claims - array_remove(array[
                case when $updEmail and $valEmail is distinct from email then 'email_verified' end,
                case when $updPhone and $valPhone is distinct from phone then 'phone_number_verified' end
              ]::text[], null)
            where id = $id and (last_version is null or last_version < $version)
         """.update.run()
    ()

  override def patchClaims(id: UserId, patch: Json.Obj): IO[Throwable | DepartureRefusal, Unit] =
    UserWriteFence.transactMeasured(xa, "patch-user-claims")(id)(patchClaimsRow(id, patch))

  private def patchClaimsRow(id: UserId, patch: Json.Obj)(using DbCon, Held): Unit =
    UserWriteFence.requireFor(id)
    sql"update users set claims = jsonb_strip_nulls(claims || $patch::jsonb) where id = $id".update.run()
    ()

  override def delete(id: UserId): IO[Throwable | DepartureRefusal, Unit] =
    UserWriteFence.transactMeasured(xa, "delete-user")(id)(deleteRows(id))

  /** The deletion itself is the one the completion of a move runs, which is not behind the fence (it is what the fence is for). */
  private def deleteRows(id: UserId)(using DbTx, Held): Unit =
    UserWriteFence.requireFor(id)
    PostgresUserRepository.purge(id)

  override def findRolesByUserAndTenant(userId: UserId, tenantId: TenantId): Task[List[RoleId]] =
    xa.connectMeasured("find-roles-by-user-and-tenant"):
      sql"SELECT role_id FROM user_roles WHERE user_id = $userId AND tenant_id = $tenantId"
        .query[String]
        .run()
        .map(RoleId(_))
        .toList

  override def findRolesByUser(userId: UserId): Task[Map[TenantId, List[RoleId]]] =
    xa.connectMeasured("find-roles-by-user"):
      sql"SELECT tenant_id, role_id FROM user_roles WHERE user_id = $userId"
        .query[(TenantId, RoleId)]
        .run()
        .groupMap(_._1)(_._2)
        .map((tenantId, roleIds) => tenantId -> roleIds.toList)

  override def updateRoles(
      userId: UserId,
      tenantId: TenantId,
      add: Set[RoleId],
      remove: Set[RoleId],
      revocation: RevocationTerms,
  ): IO[Throwable | DepartureRefusal, Unit] =
    if add.isEmpty && remove.isEmpty then ZIO.unit
    else
      Clock.instant.flatMap: now =>
        UserWriteFence.transactMeasured(xa, "update-roles")(userId)(updateRolesRows(userId, tenantId, add, remove, now, revocation))

  private def updateRolesRows(
      userId: UserId,
      tenantId: TenantId,
      add: Set[RoleId],
      remove: Set[RoleId],
      now: Instant,
      revocation: RevocationTerms,
  )(using DbCon, Held): Unit =
    UserWriteFence.requireFor(userId)
    // A role the same call adds back is not taken away: the user holds it after as before.
    val removed = Option.when(remove.nonEmpty):
      sql"DELETE FROM user_roles WHERE user_id = $userId AND tenant_id = $tenantId AND role_id = ANY($remove) RETURNING role_id"
        .query[RoleId].run().toSet -- add
    if add.nonEmpty then
      sql"""INSERT INTO user_roles (user_id, tenant_id, role_id)
            SELECT $userId, $tenantId, unnest($add)
            ON CONFLICT DO NOTHING"""
        .update.run()
    if removed.exists(_.nonEmpty) then PostgresAuthRevocationRepository.upsertUser(userId, now, revocation)
    ()

  override def markVerified(userId: UserId, credential: Either[Email, Phone]): IO[Throwable | DepartureRefusal, Option[Json.Obj]] =
    UserWriteFence.transactMeasured(xa, "mark-credential-verified")(userId)(markVerifiedRow(userId, credential))

  private def markVerifiedRow(userId: UserId, credential: Either[Email, Phone])(using DbCon, Held): Option[Json.Obj] =
    UserWriteFence.requireFor(userId)
    credential match
      case Left(email) =>
        sql"""update users set claims = claims || jsonb_build_object('email_verified', true)
                where id = $userId and email = $email
                returning claims""".query[Json.Obj].run().headOption
      case Right(phone) =>
        sql"""update users set claims = claims || jsonb_build_object('phone_number_verified', true)
                where id = $userId and phone = $phone
                returning claims""".query[Json.Obj].run().headOption

  private def findByPhoneQuery(phone: Phone) =
    sql"select id, email, phone, login, claims, ui_locales from users where phone = $phone".query[UserRecord]

  private def findByEmailQuery(email: Email) =
    sql"select id, email, phone, login, claims, ui_locales from users where email = $email".query[UserRecord]

  given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  given DbCodec[Email] = DbCodec.StringCodec.biMap(Email(_), identity[String])
  given DbCodec[Phone] = DbCodec.StringCodec.biMap(Phone(_), identity[String])
  given DbCodec[Login] = DbCodec.StringCodec.biMap(Login(_), identity[String])
  given DbCodec[TenantId] = DbCodec.StringCodec.biMap(TenantId(_), identity[String])
  given DbCodec[RoleId] = DbCodec.StringCodec.biMap(RoleId(_), identity[String])
  given DbCodec[FirstName] = DbCodec.StringCodec.biMap(FirstName(_), identity[String])
  given DbCodec[MiddleName] = DbCodec.StringCodec.biMap(MiddleName(_), identity[String])
  given DbCodec[LastName] = DbCodec.StringCodec.biMap(LastName(_), identity[String])
  given DbCodec[BirthDate] = DbCodec.LocalDateCodec.biMap(BirthDate(_), identity[LocalDate])

  given DbCodec[Json.Obj] = jsonBCodec[Json.Obj]

  given DbCodec[List[String]] = PgCodec.SeqCodec[String].biMap(_.toList, _.toSeq)

  given DbCodec[UserRecord] = DbCodec.derived[UserRecord]

object PostgresUserRepository:
  /** Every row of the user in this cell. One set of deletions for what a deletion does and what a move completes with: the
    * difference between the two is what is done around them (the revocation, the logout, the audit event), not what goes. */
  def purge(id: UUID)(using DbTx): Unit =
    // Throttling is keyed by subject text -- the user id or the identifier a challenge was
    // sent to -- so the identifiers are read before the account row goes.
    sql"""delete from challenge_throttle
          where subject in (
            select id::text from users where id = $id
            union select email from users where id = $id and email is not null
            union select phone from users where id = $id and phone is not null
          )""".update.run()
    // A conversation that started from this user's session is as dead as the session.
    sql"delete from auth_conversations where user_id = $id or prior_session_user_id = $id".update.run()
    sql"delete from authorization_codes where user_id = $id".update.run()
    sql"delete from refresh_tokens where user_id = $id".update.run()
    sql"delete from sso_sessions where user_id = $id".update.run()
    sql"delete from user_agents where user_id = $id".update.run()
    sql"delete from passkeys where user_id = $id".update.run()
    sql"delete from user_passwords where user_id = $id".update.run()
    // user_roles and user_consents reference users and go with the row.
    sql"delete from users where id = $id".update.run()
    ()

  def live: ZLayer[TransactorZIO, Throwable, UserRepository] =
    ZLayer.fromFunction(PostgresUserRepository(_))
