package versola.central.users

import versola.central.CentralConfig
import versola.central.configuration.clients.{ClientId, OAuthClientService}
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.{CellId, CellPlacement, CellRecord, CellRegistry, CellState}
import versola.util.{Email, Patch, Phone, SecureRandom}
import zio.json.ast.Json
import zio.{Duration, IO, Random, Task, ZIO, ZLayer, duration2DurationOps}

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import scala.util.Try

trait UserService:
  def findById(id: UserId): Task[Option[UserSearchRecord]]
  def findByEmail(email: Email): Task[Option[UserSearchRecord]]
  def findByPhone(phone: Phone): Task[Option[UserSearchRecord]]
  def findByLogin(login: Login): Task[Option[UserSearchRecord]]

  def getRoles(id: UserId, tenantId: TenantId): IO[UserMoving | Throwable, List[RoleId]]

  def getSessions(id: UserId): IO[UserMoving | Throwable, List[SessionResponse]]

  /** Every remembered device of the user -- user agent, and the live session under it or `None` once
    * signed out -- as auth stores them. */
  def getDevices(id: UserId): IO[UserMoving | Throwable, List[DeviceResponse]]

  /** Forgets a device: its user agent, session and the refresh tokens bound to that session.
    * `false` when the user agent is not the user's. */
  def forgetUserAgent(userId: UserId, userAgentId: String): IO[UserMoving | Throwable, Boolean]

  def invalidateSession(userId: UserId): IO[UserMoving | Throwable, Unit]

  /** Signs one user agent out: ends that session of the user, relying parties told. `false`
    * when the session is not the user's or no longer live. */
  def endSession(userId: UserId, sessionId: String): IO[UserMoving | Throwable, Boolean]

  /** Passes on to the cell of the session's user that a sign-in finished in another cell took the session's place
    * (versolauth/versola#1048). `false` when that cell does not know the session as this user's. */
  def supersedeSession(request: SupersededSessionRequest): Task[Boolean]

  /** Revokes the offline access one client holds for the user. The user's sessions stay. */
  def revokeRefreshTokens(userId: UserId, clientId: ClientId): IO[UserMoving | Throwable, Unit]

  /** Every currently-live refresh token issued to the user, independent of
    * [[getSessions]]: a refresh token's expiry is fixed at issuance and independent of a
    * session's, so a token routinely outlives the session it was issued under. */
  def getRefreshTokens(id: UserId): IO[UserMoving | Throwable, List[RefreshTokenResponse]]

  /** Refused with [[NoCellTakesUsers]] when cells are registered and none of them is open with a weight: a user is not put in a cell
    * the operator closed or is emptying, as a registration is not. */
  def create(request: CreateUserRequest): IO[UserConflict | NoCellTakesUsers | Throwable, UserId]

  /** Claim credentials and return the canonical ID for self-service registration.
    *
    * A new registration is made only in a cell that takes users: when the caller is a registered cell that is not open or has weight 0, and
    * the identifiers are not claimed yet, the claim is refused with [[CellNotTaking]] naming the cell that takes the address
    * ([[UserService.placementCell]]), or with [[NoCellTakesUsers]] when no cell does. An identifier claimed before answers its owner, whatever
    * cell asks; a caller that is no registered cell (the configured `auth`) is never refused.
    */
  def indexRegistered(
      request: RegisteredUserRequest,
  ): IO[UserIndexConflict | CellNotTaking | NoCellTakesUsers | Throwable, RegistrationClaimResponse]

  /** The user that holds the identifiers and the cell that holds the user, without claiming anything; `None` when
    * nobody holds them, or when they belong to more than one user (which a claim reports, not a lookup). */
  def lookup(request: LookupUserRequest): Task[Option[RegisteredUserResponse]]

  /** The cell a sign-in by this login, by this user (the user a passkey names) or by this email or phone number is to
    * be sent to; `None` when there is nowhere to send it. Exactly one of the four is given.
    *
    * A login nobody holds answers a cell all the same, when cells are registered: the one a keyed hash of the login
    * picks, always the same for that login. A cell that sends a sign-in on when the login is held elsewhere, and not
    * when it is held nowhere, would say which logins exist to whoever submits them; this way both are sent on, and the
    * cell that receives one answers it as it answers any login it does not hold. A user id is not guessed, so an
    * unknown one answers nothing.
    *
    * An email or phone number nobody holds is sent to the cell [[UserService.observableCell]] picks (versolauth/versola#1052): the
    * same hash over every registered cell, whatever its state, so that an address is sent to a closed or draining cell as
    * likely as a held one is. Where the cell it is sent to does not take users, that cell hands a verified registration on to the
    * one that does ([[indexRegistered]]); answers nothing only when no cell is registered.
    */
  def homeCell(request: HomeCellRequest): Task[Option[CellId]]

  /** The writes below that change what travels with a user (identifiers, claims, roles, passkeys, password, refresh tokens, sessions,
    * remembered devices, and the user itself) fail with [[UserMoving]] while the user has an unfinished move (versolauth/versola#1051).
    * Ending a session and forgetting a device are among them: a session ended in one cell while the rows are in two is brought back by the
    * other's copy when the move is delivered again. The reads of what the user's cell holds (roles, sessions, devices, refresh tokens,
    * passkeys) and the reset of the limits are not blocked by the move, but fail with [[UserMoving]] when the cell says the user is leaving it. */
  def patch(request: PatchUserRequest): IO[UserNotFound | UserConflict | UserMoving | Throwable, Unit]

  def patchClaims(id: UserId, patch: Json.Obj): IO[UserMoving | Throwable, Unit]

  /** Hard-deletes the user: everything auth holds for them first -- sessions, refresh tokens,
    * passkeys, passwords, roles, throttling, pending conversations -- then the index row. Fails
    * with [[UserNotFound]] when the id is not indexed, and leaves the index row in place when
    * auth's purge fails, so the deletion can be retried rather than leaving a user nothing can
    * find but who can still sign in. */
  def delete(id: UserId): IO[UserNotFound | UserMoving | Throwable, Unit]

  def updateRoles(request: UpdateUserRolesRequest): IO[UserMoving | Throwable, Unit]

  def resetLimits(request: ResetUserLimitsRequest): IO[UserMoving | Throwable, Unit]

  def listPasskeys(userId: UserId): IO[UserMoving | Throwable, List[PasskeyInfo]]

  def renamePasskey(request: RenamePasskeyRequest): IO[UserMoving | Throwable, Unit]

  def deletePasskey(userId: UserId, credentialId: String): IO[UserMoving | Throwable, Unit]

  def resetPassword(request: ResetPasswordRequest): IO[UserMoving | Throwable, Option[String]]

  def setPassword(userId: UserId, password: String): IO[UserMoving | Throwable, Unit]

object UserService:
  /** What `auth` holds of a user once `event` has been delivered to it. */
  private[users] def applied(user: Option[AuthClient.UserDto], event: OutboxEvent): Option[AuthClient.UserDto] =
    def patched[A](current: Option[A], patch: Option[Patch[A]]): Option[A] = patch match
      case None => current
      case Some(Patch.Deleted) => None
      case Some(Patch.Modified(value)) => Some(value)
    event match
      case e: OutboxEvent.UpsertUser =>
        Some(AuthClient.UserDto(email = e.email, phone = e.phone, login = e.login, claims = user.fold(Json.Obj())(_.claims)))
      case e: OutboxEvent.PatchUser =>
        user.map(u => u.copy(email = patched(u.email, e.email), phone = patched(u.phone, e.phone), login = patched(u.login, e.login)))
      case _: OutboxEvent.DeleteUser => None
      case _: OutboxEvent.UpdateUserRoles => user

  /** The cell a login nobody holds is sent to: chosen by the MAC of the login, which is keyed, so that it cannot be
    * computed outside central and is the same every time while the cells are the same. */
  private[users] def decoyCell(cells: Vector[CellId], mac: IdentifierMac): Option[CellId] =
    Option.when(cells.nonEmpty):
      val sorted = cells.sortBy(identity[String])
      sorted((BigInt(1, mac) % sorted.size).toInt)

  /** The cell an email or a phone number nobody holds is sent to by a sign-in (versolauth/versola#1052): weighted rendezvous
    * hashing keyed by the MAC of the address, over EVERY registered cell whatever its state, with the weight `max(weight, 1)`.
    * Where every cell is open and weighted this is [[placementCell]].
    *
    * Why every cell: a cell that does not hold the address sends the browser on when another cell holds it, and registers or
    * answers "unknown" when nobody does. If an address were sent only to cells that take users, an address sent to a closed,
    * draining or weightless cell would certainly be held, and the redirect would tell which addresses are registered. The
    * answer for an unheld address therefore does not depend on the cells' states. The MAC is keyed with a secret only central has,
    * so an outside observer cannot compute which cell an address maps to; what it can see is that the same address always goes
    * to the same cell while the cells are the same, which is a property of the address and not of whether anyone holds it.
    *
    * @return `None` when no cell is registered
    */
  private[users] def observableCell(cells: Vector[CellRecord], mac: IdentifierMac): Option[CellId] =
    rendezvous(cells.map(cell => (cell.id, math.max(cell.weight, 1))), mac)

  /** The cell that takes an address when it is registered: weighted rendezvous hashing over the cells that take users (open,
    * weight above 0 -- the filter of [[CellPlacement.pick]]), keyed by the MAC of the address. Used where a registration is made
    * (a cell that does not take users is told which does, [[CellNotTaking]]), never to answer a sign-in: for that see
    * [[observableCell]].
    *
    * Why rendezvous: for each candidate cell, `u` is a number strictly inside (0, 1) from the first 8 bytes of
    * `SHA-256(mac ++ 0x00 ++ cellId utf8)` and `score = -weight / ln(u)`; the highest score wins. A cell is chosen with
    * probability proportional to its weight, and a change of one cell's weight moves addresses only to or from that
    * cell; removing a cell moves only that cell's addresses.
    *
    * `u` is built from the top 52 bits of those 8 bytes as `(bits + 0.5) / 2^52`, which is exactly representable and
    * lies in `[2^-53, 1 - 2^-53]`: an all-zero or all-one digest gives neither `ln(0)` nor `ln(1) = 0` (a division by
    * zero). Ties (equal scores) go to the smaller cell id, so the choice never depends on the order of `cells`.
    *
    * @return `None` when no cell takes users
    */
  private[users] def placementCell(cells: Vector[CellRecord], mac: IdentifierMac): Option[CellId] =
    rendezvous(cells.filter(cell => cell.state == CellState.Open && cell.weight > 0).map(cell => (cell.id, cell.weight)), mac)

  private def rendezvous(candidates: Vector[(CellId, Int)], mac: IdentifierMac): Option[CellId] =
    candidates
      .map((id, weight) => id -> rendezvousScore(weight, rendezvousUnit(mac, id)))
      .sortBy(_._1: String)
      .reduceLeftOption((best, next) => if next._2 > best._2 then next else best)
      .map(_._1)

  private[users] def rendezvousUnit(mac: IdentifierMac, cellId: CellId): Double =
    val digest = MessageDigest.getInstance("SHA-256")
    digest.update(mac.toArray)
    digest.update(0.toByte)
    digest.update((cellId: String).getBytes(StandardCharsets.UTF_8))
    unitOf(digest.digest())

  /** A number strictly inside (0, 1) from the first 8 bytes of a digest: the top 52 bits, `(bits + 0.5) / 2^52`. */
  private[users] def unitOf(digest: Array[Byte]): Double =
    val bits = ByteBuffer.wrap(digest, 0, 8).getLong >>> 12
    (bits.toDouble + 0.5) / 4503599627370496.0

  /** `-weight / ln(u)`: finite and positive for a positive weight and `u` in (0, 1), larger for a larger weight. */
  private[users] def rendezvousScore(weight: Int, u: Double): Double = -weight.toDouble / math.log(u)

  val live: ZLayer[
    UserRepository & AuthClient & OAuthClientService & SecureRandom & DirectoryKey & CellRegistry & UserMoveRepository & CentralConfig,
    Nothing,
    UserService,
  ] =
    ZLayer.fromFunction(
      (
          users: UserRepository,
          auth: AuthClient,
          clients: OAuthClientService,
          random: SecureRandom,
          key: DirectoryKey,
          registry: CellRegistry,
          moves: UserMoveRepository,
          config: CentralConfig,
      ) =>
        Impl(
          userRepository = users,
          authClient = auth,
          oAuthClientService = clients,
          secureRandom = random,
          directoryKey = key,
          registry = registry,
          moves = moves,
          configuredCell = config.auth.cellId,
        ),
    )

  class Impl(
      userRepository: UserRepository,
      authClient: AuthClient,
      oAuthClientService: OAuthClientService,
      secureRandom: SecureRandom,
      directoryKey: DirectoryKey,
      registry: CellRegistry,
      moves: UserMoveRepository,
      configuredCell: Option[CellId],
  ) extends UserService:
    /** The user with the cell [[UserPlacement]] says it is in: the one place a user of no cell is turned into a user of the configured `auth`'s cell,
      * for every answer below that names a cell. */
    private def placed(record: UserDirectoryRecord): Task[UserDirectoryRecord] =
      if record.cellId.isDefined || configuredCell.isEmpty then ZIO.succeed(record)
      else registry.all.map(cells => UserPlacement.placed(record = record, configured = configuredCell, registered = cells))

    private def placedOpt(record: Option[UserDirectoryRecord]): Task[Option[UserDirectoryRecord]] = ZIO.foreach(record)(placed)

    /** Fails with [[UserMoving]] when the user has a move that holds its writes ([[MovePhase.holdsWrites]]). */
    private def idle(id: UserId): IO[UserMoving | Throwable, Unit] =
      moves.holdsWrites(id).flatMap(moving => ZIO.fail(UserMoving).when(moving)).unit

    /** A change made in the user's cell: refused as [[UserMoving]] also when the move began after [[idle]] looked, which the
      * cell itself says. */
    private def whileIdle[A](id: UserId)(change: Task[A]): IO[UserMoving | Throwable, A] =
      idle(id) *> change.catchSome { case AuthClient.UserLeavingCell => ZIO.fail(UserMoving) }

    /** A call about a user that does not change what travels with the user (a read, a reset of the limits): the cell
      * says the user is leaving it, or has left, when a move began after the directory was read or was flipped meanwhile. The call is
      * made once more, which reads the directory again and so reaches the new cell of a move that has been flipped since; a user that
      * is still leaving is [[UserMoving]]. Any other failure is not made again. */
    private def atCell[A](call: Task[A]): IO[UserMoving | Throwable, A] =
      call.catchSome:
        case AuthClient.UserLeavingCell => call.catchSome { case AuthClient.UserLeavingCell => ZIO.fail(UserMoving) }

    override def findById(id: UserId): Task[Option[UserSearchRecord]] =
      userRepository.find(id).flatMap(placedOpt).flatMap(enrich)

    override def findByEmail(email: Email): Task[Option[UserSearchRecord]] =
      userRepository.findByIdentifier(directoryKey.email(email)).flatMap(placedOpt).flatMap(enrich)

    override def findByPhone(phone: Phone): Task[Option[UserSearchRecord]] =
      userRepository.findByIdentifier(directoryKey.phone(phone)).flatMap(placedOpt).flatMap(enrich)

    override def findByLogin(login: Login): Task[Option[UserSearchRecord]] =
      userRepository.findByIdentifier(directoryKey.login(login)).flatMap(placedOpt).flatMap(enrich)

    /** The directory says that the user exists; what its identifiers are is read from `auth`, which holds them, with
      * the changes central has queued for `auth` and not delivered yet applied on top: a user is read back as it was
      * just written, although central keeps no copy of what was written. */
    private def enrich(record: Option[UserDirectoryRecord]): Task[Option[UserSearchRecord]] =
      ZIO.foreach(record): r =>
        for
          // A cell does not answer for a user that is leaving it, and a cell removed as lost answers for nobody: the record
          // is shown with its cell (and move) and without what the cell holds.
          held <- authClient.getUser(r.id).catchSome {
            case AuthClient.UserLeavingCell => ZIO.none
            case _: AuthClient.CellNotRegistered => ZIO.none
          }
          pending <- userRepository.pendingEvents(r.id)
          move <- moves.find(r.id)
        yield
          val user = pending.foldLeft(held)(UserService.applied)
          UserSearchRecord(
            id = r.id,
            email = user.flatMap(_.email),
            phone = user.flatMap(_.phone),
            login = user.flatMap(_.login),
            claims = user.fold(Json.Obj())(_.claims),
            cell = r.cellId,
            move = move.map(UserMoveResponse.of),
          )

    private def identifiers(email: Option[Email], phone: Option[Phone], login: Option[Login]): List[DirectoryIdentifier] =
      List(email.map(directoryKey.email), phone.map(directoryKey.phone), login.map(directoryKey.login)).flatten

    override def getRoles(id: UserId, tenantId: TenantId): IO[UserMoving | Throwable, List[RoleId]] =
      atCell(authClient.getUserRoles(id, tenantId))

    override def getSessions(id: UserId): IO[UserMoving | Throwable, List[SessionResponse]] =
      for
        sessions <- atCell(authClient.getUserSessions(id))
        clients <- oAuthClientService.getAllClients
        ttlByClientId = clients.map(c => c.id -> c.accessTokenTtl).toMap
      yield sessions.map(toSessionResponse(_, ttlByClientId))

    override def getDevices(id: UserId): IO[UserMoving | Throwable, List[DeviceResponse]] =
      for
        devices <- atCell(authClient.getUserDevices(id))
        clients <- oAuthClientService.getAllClients
        ttlByClientId = clients.map(c => c.id -> c.accessTokenTtl).toMap
      yield devices.map: device =>
        DeviceResponse(
          userAgent = device.userAgent.map(toUserAgentResponse),
          session = device.session.map(toSessionResponse(_, ttlByClientId)),
          endedSessionIds = device.endedSessionIds,
        )

    override def forgetUserAgent(userId: UserId, userAgentId: String): IO[UserMoving | Throwable, Boolean] =
      whileIdle(userId)(authClient.forgetUserAgent(userId, userAgentId))

    private def toUserAgentResponse(agent: AuthClient.UserAgentDto): UserAgentResponse =
      UserAgentResponse(
        id = agent.id,
        userAgent = agent.userAgent,
        platform = agent.platform,
        os = agent.os,
        browser = agent.browser,
        version = agent.version,
        createdAt = agent.createdAt,
        expiresAt = agent.expiresAt,
      )

    private def toSessionResponse(
        session: AuthClient.SessionDto,
        ttlByClientId: Map[ClientId, Duration],
    ): SessionResponse =
      SessionResponse(
        publicId = session.publicId,
        clients = session.clients
          .flatMap { entry =>
            ttlByClientId.get(entry.clientId)
              .map { duration =>
                ClientSessionEntry(
                  entry.clientId,
                  entry.enteredAt,
                  entry.enteredAt.plus(duration.asJava),
                )
              }
          }
          .sortBy(_.enteredAt)(using Ordering[Instant].reverse),
        platform = session.platform,
        os = session.os,
        browser = session.browser,
        version = session.version,
        createdAt = session.createdAt,
        expiresAt = session.expiresAt,
        idleExpiresAt = session.idleExpiresAt,
        userAgent = session.userAgent.map(toUserAgentResponse),
      )

    override def invalidateSession(userId: UserId): IO[UserMoving | Throwable, Unit] =
      whileIdle(userId)(authClient.invalidateSession(userId))

    override def endSession(userId: UserId, sessionId: String): IO[UserMoving | Throwable, Boolean] =
      whileIdle(userId)(authClient.endSession(userId, sessionId))

    override def supersedeSession(request: SupersededSessionRequest): Task[Boolean] =
      authClient.supersedeSession(request.userId, request.sessionId)

    override def revokeRefreshTokens(userId: UserId, clientId: ClientId): IO[UserMoving | Throwable, Unit] =
      whileIdle(userId)(authClient.revokeRefreshTokens(userId, clientId))

    override def getRefreshTokens(id: UserId): IO[UserMoving | Throwable, List[RefreshTokenResponse]] =
      atCell(authClient.getUserRefreshTokens(id)).map(_.map { token =>
        RefreshTokenResponse(
          sessionId = token.sessionId,
          clientId = token.clientId,
          scope = token.scope,
          issuedAt = token.issuedAt,
          expiresAt = token.expiresAt,
          dpopBound = token.dpopBound,
        )
      })

    override def create(request: CreateUserRequest): IO[UserConflict | NoCellTakesUsers | Throwable, UserId] =
      for
        // Placed like a registration is, by the weights of the open cells. An installation with no registered cell has the one `auth`
        // central is configured with, and the user is there; with cells registered and none of them taking users there is nowhere to
        // put the user: not in a cell that is closed or being emptied. The outbox then carries the user to the cell it was placed in.
        cells <- registry.all
        roll <- Random.nextDouble
        picked = CellPlacement.pick(cells, roll)
        _ <- ZIO.fail(NoCellTakesUsers).when(cells.nonEmpty && picked.isEmpty)
        id <- secureRandom.nextUUIDv7.map(UserId(_))
        version <- secureRandom.nextUUIDv7
        _ <- userRepository.create(
          user = UserDirectoryRecord(
            id,
            cellId = UserPlacement.cellOf(stored = picked, configured = configuredCell, registered = cells),
          ),
          identifiers = identifiers(request.email, request.phone, request.login),
          event = OutboxEvent.UpsertUser(userId = id, version = version, email = request.email, phone = request.phone, login = request.login),
          eventId = version,
        )
      yield id

    override def indexRegistered(
        request: RegisteredUserRequest,
    ): IO[UserIndexConflict | CellNotTaking | NoCellTakesUsers | Throwable, RegistrationClaimResponse] =
      val claimed = identifiers(request.email, request.phone, request.login)
      for
        _ <- refusedUnlessTaking(request.cell, claimed)
        id <- secureRandom.nextUUIDv7.map(UserId(_))
        // The cell of a new claim is the caller's: the user is created where the registration was taken. An identifier
        // claimed before answers its owner and the owner's cell, whatever cell asks.
        owner <- userRepository.claim(
          identifiers = claimed,
          candidate = UserDirectoryRecord(id, cellId = request.cell),
        )
        home <- placed(owner)
      yield RegistrationClaimResponse(userId = home.id, cell = home.cellId, created = owner.id == id)

    /** A registration is made only in a cell that takes users. A caller that is a registered cell and does not (not open, or weight 0)
      * is refused for an address nobody holds, and told which cell takes it; an address that is held answers its owner as before.
      * A caller that names no registered cell (the configured `auth`) is not refused. An address is the first of the identifiers given; a
      * claim of none has no address to place and is refused as taken by no cell. */
    private def refusedUnlessTaking(
        caller: Option[CellId],
        claimed: List[DirectoryIdentifier],
    ): IO[CellNotTaking | NoCellTakesUsers | Throwable, Unit] =
      ZIO.foreachDiscard(caller): id =>
        registry.all.flatMap: cells =>
          cells.find(_.id == id) match
            case Some(cell) if !(cell.state == CellState.Open && cell.weight > 0) =>
              ZIO.foreach(claimed)(userRepository.findByIdentifier).flatMap: owners =>
                if owners.exists(_.isDefined) then ZIO.unit
                else
                  claimed.headOption.flatMap(identifier => UserService.placementCell(cells, identifier.mac)) match
                    case Some(taking) => ZIO.fail(CellNotTaking(taking))
                    case None => ZIO.fail(NoCellTakesUsers)
            case _ => ZIO.unit

    override def lookup(request: LookupUserRequest): Task[Option[RegisteredUserResponse]] =
      ZIO.foreach(identifiers(request.email, request.phone, request.login))(userRepository.findByIdentifier).flatMap: owners =>
        owners.flatten.distinctBy(_.id) match
          case owner :: Nil => placed(owner).map(home => Some(RegisteredUserResponse(userId = home.id, cell = home.cellId)))
          case _ => ZIO.none

    override def homeCell(request: HomeCellRequest): Task[Option[CellId]] =
      def ofAddress(identifier: DirectoryIdentifier): Task[Option[CellId]] =
        userRepository.findByIdentifier(identifier).flatMap(placedOpt).flatMap:
          case Some(owner) => ZIO.succeed(owner.cellId)
          case None => registry.all.map(cells => UserService.observableCell(cells, identifier.mac))
      (request.login, request.userId, request.email, request.phone) match
        case (Some(login), None, None, None) =>
          val identifier = directoryKey.login(login)
          userRepository.findByIdentifier(identifier).flatMap(placedOpt).flatMap:
            case Some(owner) => ZIO.succeed(owner.cellId)
            case None => registry.all.map(cells => UserService.decoyCell(cells.map(_.id), identifier.mac))
        case (None, Some(userId), None, None) => userRepository.find(userId).flatMap(placedOpt).map(_.flatMap(_.cellId))
        case (None, None, Some(email), None) => ofAddress(directoryKey.email(email))
        case (None, None, None, Some(phone)) => ofAddress(directoryKey.phone(phone))
        case _ => ZIO.none

    override def patch(request: PatchUserRequest): IO[UserNotFound | UserConflict | UserMoving | Throwable, Unit] =
      def change[A](kind: IdentifierKind, patch: Option[Patch[A]])(mac: A => DirectoryIdentifier) =
        patch.map:
          case Patch.Modified(value) => kind -> Some(mac(value))
          case Patch.Deleted => kind -> None
      val changes = List(
        change(IdentifierKind.Email, request.email)(directoryKey.email),
        change(IdentifierKind.Phone, request.phone)(directoryKey.phone),
        change(IdentifierKind.Login, request.login)(directoryKey.login),
      ).flatten
      for
        _ <- idle(request.id)
        version <- secureRandom.nextUUIDv7
        _ <- userRepository.replaceIdentifiers(
          id = request.id,
          set = changes.flatMap(_._2),
          remove = changes.collect { case (kind, None) => kind }.toSet,
          event = OutboxEvent.PatchUser(userId = request.id, version = version, email = request.email, phone = request.phone, login = request.login),
          eventId = version,
        )
      yield ()

    override def patchClaims(id: UserId, patch: Json.Obj): IO[UserMoving | Throwable, Unit] =
      whileIdle(id)(authClient.patchUserClaims(id, patch))

    override def delete(id: UserId): IO[UserNotFound | UserMoving | Throwable, Unit] =
      for
        _ <- userRepository.find(id).someOrFail(UserNotFound)
        _ <- whileIdle(id)(authClient.deleteUser(id))
        // The index row goes with a `DeleteUser` event queued behind it: the outbox delivers
        // per user in order, so an upsert still in flight for this user is followed by a
        // second, idempotent purge rather than resurrecting the account in auth.
        _ <- userRepository.delete(id)
      yield ()

    override def updateRoles(request: UpdateUserRolesRequest): IO[UserMoving | Throwable, Unit] =
      idle(request.userId) *> userRepository.enqueueRoleUpdate(request.userId, request.tenantId, request.add, request.remove)

    override def resetLimits(request: ResetUserLimitsRequest): IO[UserMoving | Throwable, Unit] =
      atCell(authClient.resetUserLimits(request.userId, request.tenantId, request.email, request.phone))

    override def listPasskeys(userId: UserId): IO[UserMoving | Throwable, List[PasskeyInfo]] =
      atCell(authClient.listPasskeys(userId))

    override def renamePasskey(request: RenamePasskeyRequest): IO[UserMoving | Throwable, Unit] =
      whileIdle(request.userId)(authClient.renamePasskey(request.userId, request.credentialId, request.name))

    override def deletePasskey(userId: UserId, credentialId: String): IO[UserMoving | Throwable, Unit] =
      whileIdle(userId)(authClient.deletePasskey(userId, credentialId))

    override def resetPassword(request: ResetPasswordRequest): IO[UserMoving | Throwable, Option[String]] =
      whileIdle(request.userId)(authClient.resetPassword(request.userId, request.expiresInSeconds, request.channel))

    override def setPassword(userId: UserId, password: String): IO[UserMoving | Throwable, Unit] =
      whileIdle(userId)(authClient.setPassword(userId, password))
