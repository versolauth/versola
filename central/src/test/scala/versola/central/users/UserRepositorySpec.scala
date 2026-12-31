package versola.central.users

import com.augustnagro.magnum.magzio.TransactorZIO
import versola.central.configuration.roles.RoleId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.topology.CellId
import versola.util.{DatabaseSpecBase, Email, Patch, Phone, Secret}
import zio.test.*
import zio.{Duration, Task, ZIO}

import java.time.Instant
import java.util.UUID

/** The directory (versolauth/versola#1041) and the outbox to `auth`, held to by every storage. */
trait UserRepositorySpec extends DatabaseSpecBase[UserRepositorySpec.Env]:
  self: ZIOSpec[TransactorZIO] =>

  private val userId1 = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))
  private val userId2 = UserId(UUID.fromString("00000000-0000-0000-0000-000000000002"))
  private val userId3 = UserId(UUID.fromString("00000000-0000-0000-0000-000000000003"))
  private val key = DirectoryKey.derive(Secret.Bytes32(Array.fill(32)(7.toByte)))
  private val email = key.email(Email("user@example.com"))
  private val phone = key.phone(Phone("+15551234567"))
  private val otherPhone = key.phone(Phone("+15557654321"))
  private val login = key.login(Login("nickname"))
  private val cell = CellId("kz-1")
  private val otherCell = CellId("kz-2")

  private def user(id: UserId, cellId: Option[CellId] = None) = UserDirectoryRecord(id, cellId)

  private def eventId(n: Int) = UUID.fromString(f"00000000-0000-7000-8000-$n%012d")

  private def upsert(id: UserId, n: Int) = OutboxEvent.UpsertUser(userId = id, version = eventId(n), email = None, phone = None, login = None)

  /** The event of a creation has an id of its own for each user, apart from the ids the cases use for later events. */
  private def created(id: UserId) = 100 + id.toString.last.asDigit

  private def create(env: UserRepositorySpec.Env, id: UserId, identifiers: DirectoryIdentifier*) =
    env.repository.create(user = user(id), identifiers = identifiers.toList, event = upsert(id, created(id)), eventId = eventId(created(id)))

  private def createIn(env: UserRepositorySpec.Env, id: UserId, cellId: Option[CellId], identifiers: DirectoryIdentifier*) =
    env.repository.create(user = user(id, cellId), identifiers = identifiers.toList, event = upsert(id, created(id)), eventId = eventId(created(id)))

  /** Claims and acknowledges everything currently queued, so a later assertion sees only the
    * events the test itself provoked. The outbox is per-user FIFO, so simply claiming the
    * earlier events would leave them leased and block the ones under test.
    */
  private def drainOutbox(env: UserRepositorySpec.Env) =
    env.repository.claimDueEvents(100, Duration.fromSeconds(0))
      .flatMap(ZIO.foreachDiscard(_)(record => env.repository.deleteEvent(record.id)))

  override def testCases(env: UserRepositorySpec.Env) =
    List(
      test("a created user is found by its id and by each of its identifiers, and its creation is queued for auth") {
        for
          _ <- create(env, userId1, email, phone, login)
          byId <- env.repository.find(userId1)
          byEmail <- env.repository.findByIdentifier(email)
          byPhone <- env.repository.findByIdentifier(phone)
          byLogin <- env.repository.findByIdentifier(login)
          kinds <- env.repository.identifierKinds(userId1)
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
        yield assertTrue(
          List(byId, byEmail, byPhone, byLogin).forall(_.contains(user(userId1))),
          kinds == Set(IdentifierKind.Email, IdentifierKind.Phone, IdentifierKind.Login),
          events.map(_.event) == Vector(upsert(userId1, created(userId1))),
        )
      },
      test("an identifier nobody holds, or a value of another kind, finds nobody") {
        for
          _ <- create(env, userId1, phone)
          unknown <- env.repository.findByIdentifier(otherPhone)
          // The same bytes under another kind are another row: the kind is part of the key.
          wrongKind <- env.repository.findByIdentifier(phone.copy(kind = IdentifierKind.Email))
        yield assertTrue(unknown.isEmpty, wrongKind.isEmpty)
      },
      test("create fails with UserConflict when an identifier belongs to another user, and stores nothing of the second") {
        for
          _ <- create(env, userId1, phone)
          _ <- drainOutbox(env)
          result <- create(env, userId2, email, phone).either
          second <- env.repository.find(userId2)
          byEmail <- env.repository.findByIdentifier(email)
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
        yield assertTrue(result == Left(UserConflict), second.isEmpty, byEmail.isEmpty, events.isEmpty)
      },
      test("create fails with UserConflict when the id is taken") {
        for
          _ <- create(env, userId1, phone)
          result <- create(env, userId1, email).either
        yield assertTrue(result == Left(UserConflict))
      },
      test("a claim of identifiers nobody holds gives them to the candidate, in the candidate's cell, and queues nothing") {
        for
          owner <- env.repository.claim(List(phone), user(userId1, Some(cell)))
          found <- env.repository.findByIdentifier(phone)
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
        yield assertTrue(owner == user(userId1, Some(cell)), found.contains(user(userId1, Some(cell))), events.isEmpty)
      },
      test("a repeated claim answers the first owner and its cell, whoever the candidate and whatever its cell") {
        for
          first <- env.repository.claim(List(phone), user(userId1, Some(cell)))
          second <- env.repository.claim(List(phone), user(userId2, Some(otherCell)))
          candidate <- env.repository.find(userId2)
        yield assertTrue(first == user(userId1, Some(cell)), second == first, candidate.isEmpty)
      },
      test("concurrent claims of one identifier converge on one user") {
        for
          owners <- ZIO.foreachPar(1 to 8)(n => env.repository.claim(List(phone), user(UserId(eventId(n)))))
          found <- env.repository.findByIdentifier(phone)
        yield assertTrue(owners.map(_.id).distinct.size == 1, found.map(_.id) == owners.headOption.map(_.id))
      },
      test("a claim fails with UserIndexConflict when its identifiers belong to different users, and claims nothing") {
        for
          _ <- env.repository.claim(List(email), user(userId1))
          _ <- env.repository.claim(List(phone), user(userId2))
          result <- env.repository.claim(List(email, phone), user(userId3)).either
          third <- env.repository.find(userId3)
        yield assertTrue(result == Left(UserIndexConflict), third.isEmpty)
      },
      test(
        "claims, creations and patches that take the same identifiers in opposite orders never fail on each other: every identifier is taken in one order",
      ) {
        val shared = List(email, phone, login)
        def order(n: Int) = if n % 2 == 0 then shared else shared.reverse
        for
          claims <- ZIO.foreachPar(1 to 16)(n => env.repository.claim(order(n), user(UserId(eventId(n)))).either)
          owner <- env.repository.findByIdentifier(phone)
          // a creation that loses the identifiers is a conflict, never another failure; the others of the group repeat the claims above
          creations <-
            ZIO.foreachPar(20 to 35)(n => env.repository.create(user(UserId(eventId(n))), order(n), upsert(UserId(eventId(n)), n), eventId(n)).either)
        yield assertTrue(
          claims.forall(_.isRight),
          claims.flatMap(_.toOption).map(_.id).distinct.size == 1,
          owner.nonEmpty,
          creations.forall(result => result == Left(UserConflict)),
        )
      },
      test("replaceIdentifiers of users that set the same identifiers in opposite orders ends in a conflict for the loser and in no other failure") {
        val first = UserId(eventId(61))
        val second = UserId(eventId(62))
        for
          _ <- create(env, first)
          _ <- create(env, second)
          results <- ZIO.foreachPar(1 to 16)(n =>
            env.repository.replaceIdentifiers(
              id = if n % 2 == 0 then first else second,
              set = if n % 2 == 0 then List(email, phone) else List(phone, email),
              remove = Set.empty,
              event = upsert(first, 200 + n),
              eventId = eventId(200 + n),
            ).either,
          )
        yield assertTrue(results.forall(result => result.isRight || result == Left(UserConflict)), results.exists(_.isRight))
      },
      test("replaceIdentifiers swaps the kinds it names, removes the kinds asked and keeps the rest") {
        for
          _ <- create(env, userId1, email, phone, login)
          _ <- drainOutbox(env)
          event = OutboxEvent.PatchUser(userId = userId1, version = eventId(200), email = Some(Patch.Deleted), phone = None, login = None)
          _ <- env.repository.replaceIdentifiers(
            id = userId1,
            set = List(otherPhone),
            remove = Set(IdentifierKind.Email),
            event = event,
            eventId = eventId(200),
          )
          oldPhone <- env.repository.findByIdentifier(phone)
          newPhone <- env.repository.findByIdentifier(otherPhone)
          byEmail <- env.repository.findByIdentifier(email)
          byLogin <- env.repository.findByIdentifier(login)
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
        yield assertTrue(
          oldPhone.isEmpty,
          newPhone.contains(user(userId1)),
          byEmail.isEmpty,
          byLogin.contains(user(userId1)),
          events.map(_.event) == Vector(event),
        )
      },
      test("an identifier a user gave up can be claimed by another") {
        for
          _ <- create(env, userId1, phone)
          _ <- env.repository.replaceIdentifiers(
            id = userId1,
            set = Nil,
            remove = Set(IdentifierKind.Phone),
            event = upsert(userId1, 2),
            eventId = eventId(2),
          )
          owner <- env.repository.claim(List(phone), user(userId2))
        yield assertTrue(owner == user(userId2))
      },
      test("replaceIdentifiers fails with UserNotFound for an unknown user and queues nothing") {
        for
          result <- env.repository.replaceIdentifiers(
            id = userId1,
            set = List(phone),
            remove = Set.empty,
            event = upsert(userId1, 2),
            eventId = eventId(2),
          ).either
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
        yield assertTrue(result == Left(UserNotFound), events.isEmpty)
      },
      test("replaceIdentifiers fails with UserConflict when the identifier belongs to another user, and changes nothing") {
        for
          _ <- create(env, userId1, phone)
          _ <- create(env, userId2, otherPhone, email)
          _ <- drainOutbox(env)
          result <- env.repository.replaceIdentifiers(
            id = userId2,
            set = List(phone),
            remove = Set(IdentifierKind.Email),
            event = upsert(userId2, 2),
            eventId = eventId(2),
          ).either
          owner <- env.repository.findByIdentifier(phone)
          kept <- env.repository.findByIdentifier(otherPhone)
          keptEmail <- env.repository.findByIdentifier(email)
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
        yield assertTrue(
          result == Left(UserConflict),
          owner.contains(user(userId1)),
          kept.contains(user(userId2)),
          keptEmail.contains(user(userId2)),
          events.isEmpty,
        )
      },
      test("pendingEvents are the user's undelivered events, oldest first, and no other user's") {
        val patch = OutboxEvent.PatchUser(userId = userId1, version = eventId(200), email = Some(Patch.Deleted), phone = None, login = None)
        for
          _ <- create(env, userId1, email)
          _ <- create(env, userId2, phone)
          _ <- env.repository.replaceIdentifiers(id = userId1, set = Nil, remove = Set(IdentifierKind.Email), event = patch, eventId = eventId(200))
          pending <- env.repository.pendingEvents(userId1)
          // Twice: the outbox hands out one event of a user at a time, the next only once the one before is gone.
          _ <- drainOutbox(env) *> drainOutbox(env)
          delivered <- env.repository.pendingEvents(userId1)
        yield assertTrue(pending == Vector(upsert(userId1, created(userId1)), patch), delivered.isEmpty)
      },
      test("enqueueRoleUpdate queues the role change for auth") {
        for
          _ <- create(env, userId1, email)
          _ <- drainOutbox(env)
          _ <- env.repository.enqueueRoleUpdate(userId1, TenantId("tenant-a"), Set(RoleId("role-a")), Set(RoleId("role-b")))
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
          roleUpdates = events.map(_.event).collect { case e: OutboxEvent.UpdateUserRoles => e }
        yield assertTrue(
          roleUpdates.map(_.userId) == Vector(userId1),
          roleUpdates.map(_.add) == Vector(Set(RoleId("role-a"))),
          roleUpdates.map(_.remove) == Vector(Set(RoleId("role-b"))),
        )
      },
      test("delete removes the user with its identifiers, which can be claimed again, and queues a delete for auth") {
        for
          _ <- create(env, userId1, email, phone)
          _ <- drainOutbox(env)
          _ <- env.repository.delete(userId1)
          found <- env.repository.find(userId1)
          byPhone <- env.repository.findByIdentifier(phone)
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
          deletes = events.map(_.event).collect { case e: OutboxEvent.DeleteUser => e }
          owner <- env.repository.claim(List(phone), user(userId2))
        yield assertTrue(found.isEmpty, byPhone.isEmpty, deletes.map(_.userId) == Vector(userId1), owner == user(userId2))
      },
      test("delete queues the deletion naming the cell that held the user, and None for a user of no cell") {
        for
          _ <- createIn(env, userId1, Some(cell), email)
          _ <- createIn(env, userId2, None, phone)
          _ <- drainOutbox(env)
          _ <- env.repository.delete(userId1)
          _ <- env.repository.delete(userId2)
          events <- env.repository.claimDueEvents(10, Duration.fromSeconds(60))
          deletes = events.map(_.event).collect { case e: OutboxEvent.DeleteUser => e }
        yield assertTrue(
          deletes.toSet == Set(OutboxEvent.DeleteUser(userId = userId1, cell = Some(cell)), OutboxEvent.DeleteUser(userId = userId2, cell = None)),
        )
      },
      test("countInCellUpTo counts the users of no cell with those of the cell when asked to, and not otherwise") {
        for
          _ <- createIn(env, userId1, Some(cell), email)
          _ <- create(env, userId2, phone)
          without <- env.repository.countInCellUpTo(cell, withUnplaced = false, cap = 1000L)
          withThem <- env.repository.countInCellUpTo(cell, withUnplaced = true, cap = 1000L)
          other <- env.repository.countInCellUpTo(otherCell, withUnplaced = false, cap = 1000L)
        yield assertTrue(without == 1L, withThem == 2L, other == 0L)
      },
      test("placeUnplaced gives the cell to the users that have none, at most limit at a time, and leaves the others as they are") {
        for
          _ <- env.fixtures.registerCells(cell)
          _ <- createIn(env, userId1, Some(otherCell), email)
          _ <- create(env, userId2, phone)
          _ <- create(env, userId3, login)
          first <- env.repository.placeUnplaced(cell, 1)
          second <- env.repository.placeUnplaced(cell, 10)
          third <- env.repository.placeUnplaced(cell, 10)
          users <- ZIO.foreach(List(userId1, userId2, userId3))(env.repository.find)
          _ <- env.fixtures.removeCells(cell)
        yield assertTrue(first == 1, second == 1, third == 0, users.flatten.map(_.cellId) == List(Some(otherCell), Some(cell), Some(cell)))
      },
      test(
        "placeUnplaced gives the cell to nobody once the cell is not registered: the check is in the write, not in what the caller read before it",
      ) {
        for
          _ <- env.fixtures.registerCells(cell)
          _ <- create(env, userId1, phone)
          // the caller read the cells and found this one; the cell is deleted before the write
          _ <- env.fixtures.removeCells(cell)
          placed <- env.repository.placeUnplaced(cell, 10)
          user <- env.repository.find(userId1)
        yield assertTrue(placed == 0, user.flatMap(_.cellId).isEmpty)
      },
      test("place gives the cell to a user that has none, once, and not to a user that has one or to no user") {
        for
          _ <- createIn(env, userId1, Some(otherCell), email)
          _ <- create(env, userId2, phone)
          placed <- env.repository.place(userId2, cell)
          again <- env.repository.place(userId2, otherCell)
          held <- env.repository.place(userId1, cell)
          nobody <- env.repository.place(userId3, cell)
          kept <- env.repository.find(userId2)
        yield assertTrue(placed, !again, !held, !nobody, kept.flatMap(_.cellId).contains(cell))
      },
      test(
        "the events of a user are delivered in the order they were queued even when their ids are not ascending: a later one never has a lower id",
      ) {
        val lower = eventId(2)
        for
          _ <- create(env, userId1, email)
          _ <- drainOutbox(env)
          _ <- env.repository.replaceIdentifiers(
            id = userId1,
            set = Nil,
            remove = Set(IdentifierKind.Email),
            event = upsert(userId1, 2),
            eventId = lower,
          )
          _ <- drainOutbox(env)
          _ <- env.repository.enqueueRoleUpdate(userId1, TenantId("tenant-a"), Set(RoleId("role-a")), Set.empty)
          _ <- env.repository.delete(userId1)
          events <- ZIO.foreach(1 to 3)(_ =>
            env.repository.claimDueEvents(10, Duration.fromSeconds(0)).tap(ZIO.foreachDiscard(_)(r => env.repository.deleteEvent(r.id))),
          )
          queued = events.flatten
        yield assertTrue(
          queued.nonEmpty,
          queued.map(_.id.toString) == queued.map(_.id.toString).sorted,
          queued.forall(_.id.toString > eventId(created(userId1)).toString),
          queued.map(_.id).distinct.size == queued.size,
        )
      },
      test("countInCellUpTo counts none for a cell without users") {
        for
          _ <- createIn(env, userId1, Some(otherCell), email)
          held <- env.repository.countInCellUpTo(cell, withUnplaced = false, cap = 1000L)
        yield assertTrue(held == 0L)
      },
      test("countInCellUpTo counts the users of the cell, and not those of another cell or of no cell") {
        for
          _ <- createIn(env, userId1, Some(cell), email)
          _ <- createIn(env, userId2, Some(cell), phone)
          _ <- createIn(env, userId3, Some(otherCell), otherPhone)
          _ <- create(env, UserId(UUID.fromString("00000000-0000-0000-0000-000000000004")), login)
          held <- env.repository.countInCellUpTo(cell, withUnplaced = false, cap = 1000L)
          other <- env.repository.countInCellUpTo(otherCell, withUnplaced = false, cap = 1000L)
          _ <- env.repository.delete(userId1)
          afterDelete <- env.repository.countInCellUpTo(cell, withUnplaced = false, cap = 1000L)
        yield assertTrue(held == 2L, other == 1L, afterDelete == 1L)
      },
      test("countInCellUpTo counts exactly below the cap, stops at the cap, and counts the users of no cell only when asked to") {
        for
          _ <- createIn(env, userId1, Some(cell), email)
          _ <- createIn(env, userId2, Some(cell), phone)
          _ <- createIn(env, userId3, Some(otherCell), otherPhone)
          _ <- create(env, UserId(UUID.fromString("00000000-0000-0000-0000-000000000004")), login)
          above <- env.repository.countInCellUpTo(cell, withUnplaced = false, cap = 3L)
          exact <- env.repository.countInCellUpTo(cell, withUnplaced = false, cap = 2L)
          capped <- env.repository.countInCellUpTo(cell, withUnplaced = false, cap = 1L)
          withThem <- env.repository.countInCellUpTo(cell, withUnplaced = true, cap = 10L)
          cappedWithThem <- env.repository.countInCellUpTo(cell, withUnplaced = true, cap = 2L)
          none <- env.repository.countInCellUpTo(CellId("kz-3"), withUnplaced = false, cap = 5L)
        yield assertTrue(above == 2L, exact == 2L, capped == 1L, withThem == 3L, cappedWithThem == 2L, none == 0L)
      },
      test("deleteEvent drops a dispatched event from the outbox") {
        for
          _ <- create(env, userId1, email)
          claimed <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.deleteEvent(record.id))
          remaining <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
        yield assertTrue(claimed.nonEmpty, remaining.isEmpty)
      },
      test("rescheduleEvent counts the attempt and holds the event back") {
        for
          _ <- create(env, userId1, email)
          claimed <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.rescheduleEvent(record.id, Duration.fromSeconds(60)))
          heldBack <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
        yield assertTrue(claimed.map(_.attempts) == Vector(0), heldBack.isEmpty)
      },
      test("deferEvent holds the event back without counting an attempt") {
        for
          _ <- create(env, userId1, email)
          claimed <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.deferEvent(record.id, Duration.fromSeconds(60)))
          heldBack <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.deferEvent(record.id, Duration.fromSeconds(0)))
          due <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
        yield assertTrue(heldBack.isEmpty, due.map(_.attempts) == Vector(0))
      },
      test("a dead event keeps its type and its user and no identifier: an upsert is stored as a note, the other kinds as they were") {
        val secret = Email("private.person@example.org")
        val withEmail = OutboxEvent.UpsertUser(userId = userId1, version = eventId(1), email = Some(secret), phone = None, login = None)
        for
          _ <- env.repository.create(user = user(userId1), identifiers = Nil, event = withEmail, eventId = eventId(1))
          claimed <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.moveToDeadLetter(record.id, "RuntimeException"))
          dead <- env.fixtures.deadRows
        yield assertTrue(
          dead.size == 1,
          dead.head._1 == eventId(1),
          dead.head._3 == "RuntimeException",
          // what is kept says an event was there, and nothing of what it carried
          !dead.head._2.contains(secret),
          dead.head._2.contains("redacted"),
        )
      },
      test(
        "an event that carries no identifier is kept as it was when it is given up: the roles of a user are not personal data of the kind the others are",
      ) {
        for
          _ <- create(env, userId1, email)
          _ <- drainOutbox(env)
          _ <- env.repository.enqueueRoleUpdate(userId1, TenantId("tenant-a"), Set(RoleId("role-a")), Set(RoleId("role-b")))
          claimed <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.moveToDeadLetter(record.id, "RuntimeException"))
          dead <- env.fixtures.deadRows
        yield assertTrue(dead.size == 1, dead.head._2.contains("role-a"), dead.head._2.contains("role-b"))
      },
      test("the dead events older than the retention are deleted, at most limit at a time, and counted") {
        val now = Instant.parse("2027-03-01T00:00:00Z")
        for
          _ <- create(env, userId1, email)
          _ <- create(env, userId2, phone)
          _ <- create(env, userId3, login)
          claimed <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.moveToDeadLetter(record.id, "RuntimeException"))
          counted <- env.repository.countDeadEvents
          // two are old, one is recent
          _ <- env.fixtures.failedAt(claimed(0).id, now.minusSeconds(40 * 86400))
          _ <- env.fixtures.failedAt(claimed(1).id, now.minusSeconds(31 * 86400))
          _ <- env.fixtures.failedAt(claimed(2).id, now.minusSeconds(86400))
          first <- env.repository.pruneDeadEvents(now.minusSeconds(30 * 86400), 1)
          afterFirst <- env.repository.countDeadEvents
          second <- env.repository.pruneDeadEvents(now.minusSeconds(30 * 86400), 1000)
          afterSecond <- env.repository.countDeadEvents
          third <- env.repository.pruneDeadEvents(now.minusSeconds(30 * 86400), 1000)
        yield assertTrue(counted == 3L, first == 1, afterFirst == 2L, second == 1, afterSecond == 1L, third == 0)
      },
      test("an event queued behind another is not claimed before the first is done, and is claimable at once when it is: deleted or given up") {
        for
          _ <- create(env, userId1, email)
          _ <- env.repository.enqueueRoleUpdate(userId1, TenantId("tenant-a"), Set(RoleId("role-a")), Set.empty)
          first <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          // the first is backing off: the one behind it waits
          _ <- ZIO.foreachDiscard(first)(record => env.repository.rescheduleEvent(record.id, Duration.fromSeconds(120)))
          waiting <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          // the first is delivered: the next is the first, and is due now, not when the first would have been
          _ <- env.repository.rescheduleEvent(first.head.id, Duration.fromSeconds(0))
          again <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(again)(record => env.repository.rescheduleEvent(record.id, Duration.fromSeconds(120)))
          _ <- env.repository.deleteEvent(first.head.id)
          second <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          // and the same when the first is given up
          _ <- env.repository.enqueueRoleUpdate(userId1, TenantId("tenant-a"), Set(RoleId("role-b")), Set.empty)
          _ <- ZIO.foreachDiscard(second)(record => env.repository.rescheduleEvent(record.id, Duration.fromSeconds(120)))
          _ <- ZIO.foreachDiscard(second)(record => env.repository.moveToDeadLetter(record.id, "RuntimeException"))
          third <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
        yield assertTrue(
          first.map(_.event).size == 1,
          waiting.isEmpty,
          again.map(_.id) == first.map(_.id),
          second.size == 1 && second.head.id != first.head.id,
          third.size == 1 && third.head.id != second.head.id,
        )
      },
      test("moveToDeadLetter takes the event out of the outbox for good") {
        for
          _ <- create(env, userId1, email)
          claimed <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
          _ <- ZIO.foreachDiscard(claimed)(record => env.repository.moveToDeadLetter(record.id, "auth rejected it"))
          remaining <- env.repository.claimDueEvents(10, Duration.fromSeconds(0))
        yield assertTrue(claimed.nonEmpty, remaining.isEmpty)
      },
    )

object UserRepositorySpec:
  /** What the cases need of the store that its own methods cannot produce or read. */
  trait Fixtures:
    /** Registers the cells (a cell is a row of its own), in a partition and a region of their own. */
    def registerCells(cells: CellId*): Task[Unit]

    /** Deletes the cells registered by [[registerCells]]: what a deletion of a cell does to the row the placement looks for. */
    def removeCells(cells: CellId*): Task[Unit]

    /** The rows of the dead letters: the id, the payload as stored and the error. */
    def deadRows: Task[Vector[(UUID, String, String)]]

    /** The dead event was given up at `at`. */
    def failedAt(id: UUID, at: Instant): Task[Unit]

  case class Env(repository: UserRepository, fixtures: Fixtures)
