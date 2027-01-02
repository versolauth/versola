package versola.user

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.PgCodec
import com.augustnagro.magnum.pg.PgCodec.given
import versola.oauth.client.model.TenantId
import versola.oauth.revocation.{PostgresAuthRevocationRepository, RevocationTerms}
import versola.role.model.RoleId
import versola.user.model.*
import versola.user.move.UserWriteFence.FencedUser
import versola.user.move.{DepartureRefusal, UserWriteFence}
import versola.util.Patch.toUpdate
import versola.util.postgres.{BasicCodecs, Pipeline, Step}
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
  ): IO[Throwable | DepartureRefusal, UserRecord] =
    // An account for a credential nobody holds is not behind [[UserWriteFence]]: nobody can be moving a user that is not there. A credential
    // that is held already (a replica that read an older state did not see it) is a write of that user's rows (the verified claim, the
    // roles), and is made under the fence of the user: the insert gives way (`do nothing`) and the update that follows is fenced, so that
    // it cannot change a user whose move has begun.
    def attempt(remaining: Int): IO[Throwable | DepartureRefusal, UserRecord] =
      xa.transactMeasured("register-user"):
        insertNew(userId, credential, tenantId, roleIds) match
          case Some(user) => Right(user)
          case None => Left(findExisting(credential))
      .flatMap:
        case Right(created) => ZIO.succeed(created)
        // The row was gone again by the time it was looked for (deleted, or moved away): the insert is tried once more, and a move that has
        // taken it is the refusal of the fence.
        case Left(None) if remaining > 0 => attempt(remaining - 1)
        case Left(None) => ZIO.fail(IllegalStateException("a credential conflicted with a user that is not there"))
        case Left(Some(existing)) =>
          UserWriteFence.transactMeasured(xa, "register-existing-user")(existing):
            verifyExisting(credential).map: user =>
              addRoles(userId = user.id, tenantId = tenantId, roleIds = roleIds)
              user
          .flatMap:
            case Some(user) => ZIO.succeed(user)
            case None if remaining > 0 => attempt(remaining - 1)
            case None => ZIO.fail(IllegalStateException("a user disappeared while its credential was registered"))
    attempt(remaining = 2)

  override def registerNew(
      userId: UserId,
      credential: Either[Email, Phone],
      tenantId: TenantId,
      roleIds: Set[RoleId],
  ): Task[Option[UserRecord]] =
    xa.transactMeasured("register-new-user"):
      insertNew(userId, credential, tenantId, roleIds)

  private def addRoles(userId: UserId, tenantId: TenantId, roleIds: Set[RoleId])(using DbCon): Unit =
    if roleIds.nonEmpty then
      sql"""insert into user_roles (user_id, tenant_id, role_id)
            select $userId, $tenantId, unnest($roleIds)
            on conflict do nothing""".update.run()

  /** The new account of the credential, when nobody held it, with its roles: one statement, so that the account and its roles are written in one
    * round trip. The roles are inserted from what the account insert returned, so they are written only when the account was; their foreign key
    * to the user is checked at the end of the statement, when the user is there. A credential that is held already inserts nothing and returns no row. */
  private def insertNew(id: UserId, credential: Either[Email, Phone], tenantId: TenantId, roleIds: Set[RoleId])(using DbCon): Option[UserRecord] =
    val account = credential match
      case Left(email) =>
        sql"""insert into users (id, email, phone, login, claims, ui_locales)
              values ($id, $email, null, null, '{"email_verified": true}'::jsonb, null)
              on conflict (email) where email is not null do nothing
              returning id, email, phone, login, claims, ui_locales"""
      case Right(phone) =>
        sql"""insert into users (id, email, phone, login, claims, ui_locales)
              values ($id, null, $phone, null, '{"phone_number_verified": true}'::jsonb, null)
              on conflict (phone) where phone is not null do nothing
              returning id, email, phone, login, claims, ui_locales"""
    val roles =
      if roleIds.isEmpty then sql""
      else
        sql""", added as (
                insert into user_roles (user_id, tenant_id, role_id)
                select created.id, $tenantId, unnest($roleIds) from created
                on conflict do nothing
              )"""
    sql"""with created as ($account)$roles
          select id, email, phone, login, claims, ui_locales from created""".query[UserRecord].run().headOption

  private def findExisting(credential: Either[Email, Phone])(using DbCon): Option[UserId] =
    credential match
      case Left(email) => findByEmailQuery(email).run().headOption.map(_.id)
      case Right(phone) => findByPhoneQuery(phone).run().headOption.map(_.id)

  /** The verified claim of the contact a confirmed code was just sent to, on the user that holds it (`None` when no such user is left). */
  private def verifyExisting(credential: Either[Email, Phone])(using DbCon, FencedUser): Option[UserRecord] =
    val id = UserWriteFence.fenced
    credential match
      case Left(email) =>
        sql"""update users set claims = claims || '{"email_verified": true}'::jsonb
              where id = $id and email = $email
              returning id, email, phone, login, claims, ui_locales""".returning[UserRecord].run().headOption
      case Right(phone) =>
        sql"""update users set claims = claims || '{"phone_number_verified": true}'::jsonb
              where id = $id and phone = $phone
              returning id, email, phone, login, claims, ui_locales""".returning[UserRecord].run().headOption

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
  ): IO[Throwable | DepartureRefusal, IdentifiersChanged] =
    UserWriteFence.transactMeasured(xa, "upsert-user")(id):
      upsertRow(version, email, phone, login)

  private def upsertRow(
      version: UUID,
      email: Option[Email],
      phone: Option[Phone],
      login: Option[Login],
  )(using DbCon, FencedUser): IdentifiersChanged =
    val id = UserWriteFence.fenced
    // What the row held is read by the statement that writes it (`before`, locked so that nothing changes it in between), and
    // compared with what the write returns: an account that was not here held nothing, a write that was ignored returns no row.
    // The insert selects from `before` so that it is read first: a row this statement has already written is skipped by a
    // locking read that comes after the write, and `before` would be empty for every account that exists.
    sql"""with before as (
              select email, phone, login from users where id = $id for update
            ), written as (
              insert into users (id, email, phone, login, claims, last_version)
              select $id, $email, $phone, $login, '{}'::jsonb, $version from (select count(*) from before) read_first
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
              returning email, phone, login
            )
            select written.email is distinct from before.email,
                   written.phone is distinct from before.phone,
                   written.login is distinct from before.login
            from written left join before on true
         """.query[(Boolean, Boolean, Boolean)].run().headOption match
      case Some((email, phone, login)) => IdentifiersChanged(email = email, phone = phone, login = login)
      case None => IdentifiersChanged.none

  override def patch(
      id: UserId,
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  ): IO[Throwable | DepartureRefusal, Option[IdentifiersChanged]] =
    UserWriteFence.transactMeasured(xa, "patch-user")(id):
      patchRow(version, email, phone, login)

  private def patchRow(
      version: UUID,
      email: Option[Patch[Email]],
      phone: Option[Patch[Phone]],
      login: Option[Patch[Login]],
  )(using DbCon, FencedUser): Option[IdentifiersChanged] =
    val id = UserWriteFence.fenced
    val (updEmail, valEmail) = email.toUpdate
    val (updPhone, valPhone) = phone.toUpdate
    val (updLogin, valLogin) = login.toUpdate
    // One statement answers all three outcomes: no row at all for an unknown user; a row of `false` when the change was ignored
    // (`written` is empty); otherwise what the row held (`before`, locked so that nothing changes it in between) against what
    // the write returns.
    sql"""with before as (
              select id, email, phone, login from users where id = $id for update
            ), written as (
              update users set
                email = case when $updEmail then $valEmail else users.email end,
                phone = case when $updPhone then $valPhone else users.phone end,
                login = case when $updLogin then $valLogin else users.login end,
                last_version = $version,
                -- A verified flag describes the contact it was earned for: when the contact changes it goes.
                claims = users.claims - array_remove(array[
                  case when $updEmail and $valEmail is distinct from users.email then 'email_verified' end,
                  case when $updPhone and $valPhone is distinct from users.phone then 'phone_number_verified' end
                ]::text[], null)
              from before
              where users.id = before.id and (users.last_version is null or users.last_version < $version)
              returning users.id, users.email, users.phone, users.login
            )
            select written.id is not null and written.email is distinct from before.email,
                   written.id is not null and written.phone is distinct from before.phone,
                   written.id is not null and written.login is distinct from before.login
            from before left join written on true
         """.query[(Boolean, Boolean, Boolean)].run().headOption.map: (email, phone, login) =>
      IdentifiersChanged(email = email, phone = phone, login = login)

  override def patchClaims(id: UserId, patch: Json.Obj): IO[Throwable | DepartureRefusal, Unit] =
    val update = Step.update(sql"update users set claims = jsonb_strip_nulls(claims || $patch::jsonb) where id = $id")
    UserWriteFence.transactWith(xa, "patch-user-claims")(id)(update)(_ => ())

  override def delete(id: UserId): IO[Throwable | DepartureRefusal, Unit] =
    // The deletion itself is the one the completion of a move runs, which is not behind the fence (it is what the fence is for): its
    // statements are sent in the message of the fence.
    UserWriteFence.transactWith(xa, "delete-user")(id)(PostgresUserRepository.purgeSteps(id)*)(_ => ())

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
        // The deletion and the insert are known before anything is read, so they go in the message of the fence; the refusal of the user's
        // tokens depends on what the deletion removed, and is the message after it.
        val removing = Option.when(remove.nonEmpty):
          Step.query[RoleId](
            sql"DELETE FROM user_roles WHERE user_id = $userId AND tenant_id = $tenantId AND role_id = ANY($remove) RETURNING role_id",
          )
        val adding = Option.when(add.nonEmpty):
          Step.update(
            sql"""INSERT INTO user_roles (user_id, tenant_id, role_id)
                  SELECT $userId, $tenantId, unnest($add)
                  ON CONFLICT DO NOTHING""",
          )
        UserWriteFence.transactWith(xa, "update-roles")(userId)(removing.toList ++ adding.toList*): results =>
          // A role the same call adds back is not taken away: the user holds it after as before.
          val removed = removing.map(step => results(step).toSet -- add)
          if removed.exists(_.nonEmpty) then PostgresAuthRevocationRepository.upsertUser(now, revocation)
          ()

  override def markVerified(userId: UserId, credential: Either[Email, Phone]): IO[Throwable | DepartureRefusal, Option[Json.Obj]] =
    val update = credential match
      case Left(email) =>
        Step.query[Json.Obj](sql"""update users set claims = claims || jsonb_build_object('email_verified', true)
                where id = $userId and email = $email
                returning claims""")
      case Right(phone) =>
        Step.query[Json.Obj](sql"""update users set claims = claims || jsonb_build_object('phone_number_verified', true)
                where id = $userId and phone = $phone
                returning claims""")
    UserWriteFence.transactWith(xa, "mark-credential-verified")(userId)(update)(_(update).headOption)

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
    Pipeline.run(purgeSteps(id))
    ()

  /** The deletions of [[purge]], in their order, for a caller that sends them in one message with statements of its own. They are ten
    * statements with one parameter each, none of which reads what another wrote, so they are sent as one round trip ([[Pipeline]]). */
  def purgeSteps(id: UUID): List[Step[Int]] =
    List(
      // Throttling is keyed by subject text -- the user id or the identifier a challenge was
      // sent to -- so the identifiers are read before the account row goes.
      sql"""delete from challenge_throttle
            where subject in (
              select id::text from users where id = $id
              union select email from users where id = $id and email is not null
              union select phone from users where id = $id and phone is not null
            )""",
      // A conversation that started from this user's session is as dead as the session.
      // Two statements, one for each column, which the planner uses an index of each for: an OR of the two reads the whole table.
      sql"delete from auth_conversations where user_id = $id",
      sql"delete from auth_conversations where prior_session_user_id = $id",
      sql"delete from authorization_codes where user_id = $id",
      sql"delete from refresh_tokens where user_id = $id",
      sql"delete from sso_sessions where user_id = $id",
      sql"delete from user_agents where user_id = $id",
      sql"delete from passkeys where user_id = $id",
      sql"delete from user_passwords where user_id = $id",
      // user_roles and user_consents reference users and go with the row.
      sql"delete from users where id = $id",
    ).map(Step.update)

  def live: ZLayer[TransactorZIO, Throwable, UserRepository] =
    ZLayer.fromFunction(PostgresUserRepository(_))
