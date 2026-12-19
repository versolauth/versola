package versola.loadgen.seed

import versola.loadgen.seed.SutSchema.SchemaOwner
import versola.util.{IdentifierDirectory, RoutingKey}
import zio.{Chunk, Task, ZIO}

import java.time.Instant
import java.util.HexFormat

/** Writes one batch of seeded users into the SUT's two databases (versola-loadgen-dev-spec.md
  * §10 steps 4-5), and runs the `ANALYZE` of step 7.
  *
  * Each database's writes are one transaction, so a batch is all-or-nothing per database. There
  * is no transaction spanning both: auth's and central's schemas live in separate databases, and
  * two-phase commit across them to make a load-test population marginally more consistent is not
  * a trade anyone would take. The consequence is bounded and stated: a crash between the two
  * commits leaves one batch of users in auth that central's directory does not know about,
  * and the resume path's [[deleteRange]] removes them before rewriting the range.
  *
  * With cells (versolauth/versola#1080) there is one `auth` database for each cell, and a user's rows go to the one
  * of its cell ([[SeededUser.cell]]). The same bound holds, one database more at a time: a crash leaves a batch in
  * some of the cells and not in central, and the retry clears the range in every one of them.
  *
  * @param auth the `auth` database of each cell; one entry under `None` for a deployment without cells
  */
final class SutWriter(auth: List[SutWriter.CellSink], central: CopySink, phonePrefix: String, directoryKey: IdentifierDirectory.Key):

  def write(
      seeded: Chunk[SeededUser],
      tenantId: String,
      now: Instant,
      from: Long,
      until: Long,
      warmSessions: Option[WarmSessionConfig],
  ): Task[Unit] =
    for
      // The range is cleared in every cell before any of it is written, not cell by cell: under shares that changed
      // since an earlier run an id may have been another cell's, and it must not be a user of two.
      _ <- ZIO.foreachDiscard(auth)(target => target.sink.atomically(deleteRange(target.sink, SchemaOwner.Auth, from, until)))
      _ <- ZIO.foreachDiscard(auth): target =>
        val own = seeded.filter(_.cell == target.cell)
        target.sink.atomically:
          for
            _ <- copy(target.sink, SutSchema.users, own.map(SeedRows.users))
            _ <- copy(target.sink, SutSchema.userPasswords, withPasswords(own, now))
            _ <- copy(target.sink, SutSchema.userRoles, own.map(SeedRows.userRoles(_, tenantId)))
            _ <- copy(target.sink, SutSchema.passkeys, withPasskeys(own, now))
            _ <- copy(target.sink, SutSchema.refreshTokens, withRefreshTokens(own, now, warmSessions))
          yield ()
      _ <- central.atomically:
        for
          _ <- deleteRange(central, SchemaOwner.Central, from, until)
          _ <- copy(central, SutSchema.userDirectory, seeded.map(SeedRows.userDirectory))
          _ <- copy(central, SutSchema.identifierDirectory, seeded.map(SeedRows.identifierDirectory(_, directoryKey)))
        yield ()
    yield ()

  /** Backfills warm sessions onto an *already-seeded* id range (§10 step 6, retrofit path):
    * `refresh_tokens` and, by the caller's own [[CopySink]], `vu_sessions` only -- never `users`,
    * `user_passwords`, `passkeys` or `user_roles`, which [[write]] would otherwise delete and
    * regenerate. That distinction matters for exactly one of those four: `passkeys`' key pair is
    * the one seeded value that is *not* a pure function of the id
    * ([[PopulationPlan.userOf]]'s doc), so rewriting it here would silently invalidate every
    * passkey credential a prior seed run (or a live campaign) already exercised, for a user this
    * call has no reason to touch at all.
    *
    * Idempotent by construction, unlike [[write]]: a MAC computation costs nothing worth
    * resuming past, so every call simply deletes and rewrites the whole range it is given,
    * rather than tracking which ids already have one.
    */
  def writeWarmSessionsOnly(
      seeded: Chunk[SeededUser],
      now: Instant,
      from: Long,
      until: Long,
      warmSessions: WarmSessionConfig,
  ): Task[Unit] =
    ZIO.foreachDiscard(auth): target =>
      target.sink.atomically:
        for
          _ <- deleteRefreshTokens(target.sink, from, until)
          _ <- copy(target.sink, SutSchema.refreshTokens, withRefreshTokens(seeded.filter(_.cell == target.cell), now, Some(warmSessions)))
        yield ()

  private def deleteRefreshTokens(sink: CopySink, from: Long, until: Long): Task[Unit] =
    val low = PopulationPlan.phoneOf(phonePrefix, from)
    val high = PopulationPlan.phoneOf(phonePrefix, until - 1)
    sink.execute(
      s"DELETE FROM refresh_tokens WHERE user_id IN (SELECT id FROM users WHERE phone BETWEEN '$low' AND '$high')",
    )

  def analyze: Task[Unit] =
    ZIO.foreachDiscard(SutSchema.all): table =>
      ZIO.foreachDiscard(sinksFor(table.owner))(_.execute(SutSchema.analyzeStatement(table)))

  private def sinksFor(owner: SchemaOwner): List[CopySink] = owner match
    case SchemaOwner.Auth => auth.map(_.sink)
    case SchemaOwner.Central => List(central)

  private def copy(sink: CopySink, table: SutSchema.SeededTable, rows: Chunk[String]): Task[Unit] =
    sink.copyIn(SutSchema.copyStatement(table), rows).flatMap: accepted =>
      ZIO
        .fail(ShortCopy(table.name, rows.size.toLong, accepted))
        .when(accepted != rows.size.toLong)
        .unit

  private def withPasswords(seeded: Chunk[SeededUser], now: Instant): Chunk[String] =
    seeded.flatMap(user => user.password.map(SeedRows.userPasswords(user, _, now)))

  private def withPasskeys(seeded: Chunk[SeededUser], now: Instant): Chunk[String] =
    seeded.flatMap(user => user.passkey.map(SeedRows.passkeys(user, _, now)))

  private def withRefreshTokens(
      seeded: Chunk[SeededUser],
      now: Instant,
      warmSessions: Option[WarmSessionConfig],
  ): Chunk[String] =
    warmSessions.fold(Chunk.empty[String]): config =>
      seeded.flatMap: seededUser =>
        seededUser.refreshToken.map: material =>
          SeedRows.refreshTokens(
            seeded = seededUser,
            material = material,
            clientId = SeedRows.mobileClientId(config.names, seededUser.user.credential),
            audience = config.audience,
            scope = config.scope,
            amr = SeedRows.amrFor(seededUser.user.credential),
            now = now,
            expiresAt = now.plusSeconds(config.refreshTokenTtl.toSeconds),
          )

  /** Clears the id range this batch is about to write, so a rerun and a resume are both safe.
    *
    * By **phone range**, not by a list of user ids. `PopulationPlan.phoneOf` is fixed-width, so
    * the id range `[from, until)` is a contiguous, lexicographically ordered `BETWEEN` -- one
    * sargable predicate against `users_phone_idx` rather than a `= ANY($array)` carrying ten
    * thousand UUID literals per batch. The dependent tables key on `user_id` and reach it through
    * a subquery on that same index.
    *
    * Correct because `users` is written first inside the transaction above: if a `users` row for
    * an id exists at all, this finds it, and if it does not, there is nothing dependent on it to
    * find. Each `COPY` is one statement, so there is no partially-written `users` batch.
    *
    * The bounds are interpolated rather than bound as parameters. They are not input: they are
    * `PopulationPlan.phoneOf` of a `Long`, which is `+49151` followed by eight digits and can
    * carry no quote, and [[CopySink.execute]] takes no parameters precisely so that the two
    * statements it is given (this and `ANALYZE`) stay visible as literals.
    */
  private[seed] def deleteRange(sink: CopySink, owner: SchemaOwner, from: Long, until: Long): Task[Unit] =
    val low = PopulationPlan.phoneOf(phonePrefix, from)
    val high = PopulationPlan.phoneOf(phonePrefix, until - 1)
    val range = s"phone BETWEEN '$low' AND '$high'"
    owner match
      case SchemaOwner.Auth =>
        val owned = s"(SELECT id FROM users WHERE $range)"
        ZIO.foreachDiscard(
          List(
            s"DELETE FROM user_passwords WHERE user_id IN $owned",
            s"DELETE FROM passkeys WHERE user_id IN $owned",
            s"DELETE FROM user_roles WHERE user_id IN $owned",
            s"DELETE FROM refresh_tokens WHERE user_id IN $owned",
            s"DELETE FROM users WHERE $range",
          ),
        )(sink.execute)
      case SchemaOwner.Central =>
        // Central keeps the MAC of a phone, not the phone, so there is no range to name: the MACs of this batch's
        // phones are listed. Whoever holds one of them goes, which is the seeded user of an earlier run under any id
        // namespace; its identifiers go with it by the cascade of the reference. Hex literals of this process's own
        // making, like the bounds above.
        val macs = (from until until).map: id =>
          s"'\\x${HexFormat.of().formatHex(directoryKey.mac(IdentifierDirectory.Phone, PopulationPlan.phoneOf(phonePrefix, id)))}'"
        sink.execute(
          s"DELETE FROM user_directory WHERE user_id IN (SELECT user_id FROM identifier_directory " +
            s"WHERE kind = '${IdentifierDirectory.Phone}' AND mac IN (${macs.mkString(", ")}))",
        ).when(macs.nonEmpty).unit

object SutWriter:
  /** One `auth` database and the cell whose users it holds; `None` is the one `auth` of a deployment without cells. */
  final case class CellSink(cell: Option[RoutingKey.CellId], sink: CopySink)
