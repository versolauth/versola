package versola.loadgen.seed

import versola.loadgen.seed.SutSchema.SchemaOwner
import versola.util.IdentifierDirectory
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
  */
final class SutWriter(auth: CopySink, central: CopySink, phonePrefix: String, directoryKey: IdentifierDirectory.Key):

  // The prefix is interpolated into SQL literals below, so it must not be able to carry a quote.

  /** @param warmSessions
    *   when defined, users carrying refresh-token material also get a `refresh_tokens` row
    */
  def write(
      seeded: Chunk[SeededUser],
      tenantId: String,
      now: Instant,
      from: Long,
      until: Long,
      warmSessions: Option[WarmSessionConfig],
  ): Task[Unit] =
    for
      _ <- auth.atomically:
        for
          _ <- deleteRange(auth, SchemaOwner.Auth, from, until)
          _ <- copy(auth, SutSchema.users, seeded.map(SeedRows.users))
          _ <- copy(auth, SutSchema.userPasswords, withPasswords(seeded, now))
          _ <- copy(auth, SutSchema.userRoles, seeded.map(SeedRows.userRoles(_, tenantId)))
          _ <- copy(auth, SutSchema.passkeys, withPasskeys(seeded, now))
          _ <- copy(auth, SutSchema.refreshTokens, withRefreshTokens(seeded, now, warmSessions))
        yield ()
      _ <- central.atomically:
        for
          _ <- deleteRange(central, SchemaOwner.Central, from, until)
          _ <- copy(central, SutSchema.userDirectory, seeded.map(SeedRows.userDirectory))
          _ <- copy(central, SutSchema.identifierDirectory, seeded.map(SeedRows.identifierDirectory(_, directoryKey)))
        yield ()
    yield ()

  /** The retrofit path: puts warm sessions on users that already exist, in one auth
    * transaction.
    *
    * It never touches `users`, `user_passwords`, `passkeys` or `user_roles`. A passkey's key pair
    * is not a function of the id and must not be regenerated, and a password rewrite would
    * rotate a salt for no reason. Every refresh token of the users in `[from, until)` is replaced
    * by those of `seeded`, so a user in the range that is not in `seeded` ends up with none.
    * Idempotent for the range it is given.
    */
  def writeWarmSessionsOnly(
      seeded: Chunk[SeededUser],
      now: Instant,
      from: Long,
      until: Long,
      warmSessions: WarmSessionConfig,
  ): Task[Unit] =
    auth.atomically:
      for
        _ <- auth.execute(s"DELETE FROM refresh_tokens WHERE user_id IN ${usersInRange(from, until)}")
        _ <- copy(auth, SutSchema.refreshTokens, withRefreshTokens(seeded, now, Some(warmSessions)))
      yield ()

  def analyze: Task[Unit] =
    ZIO.foreachDiscard(SutSchema.all): table =>
      sinkFor(table.owner).execute(SutSchema.analyzeStatement(table))

  private def sinkFor(owner: SchemaOwner): CopySink = owner match
    case SchemaOwner.Auth => auth
    case SchemaOwner.Central => central

  /** An empty row set issues no `COPY`: the sink answers 0 for it, and 0 of 0 is a success. */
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
      val expiresAt = now.plusSeconds(config.refreshTokenTtl.toSeconds)
      seeded.flatMap: seededUser =>
        seededUser.refreshToken.map: material =>
          SeedRows.refreshTokens(
            seededUser,
            material,
            clientId = SeedRows.mobileClientId(config.names, seededUser.user.credential),
            audience = config.audience,
            scope = config.scope,
            amr = SeedRows.amrFor(seededUser.user.credential),
            now = now,
            expiresAt = expiresAt,
          )

  /** The phones of the id range `[from, until)` of this population.
    *
    * `PopulationPlan.phoneOf` is fixed-width, so the range is contiguous and lexicographic order
    * is numeric order: one sargable predicate on `users_phone_idx` rather than an `= ANY` list of
    * ten thousand UUIDs per batch. The bounds are
    * interpolated rather than bound: they are the validated prefix followed by digits, and
    * [[CopySink.execute]] takes no parameters so that the few statements it is given stay
    * visible as literals.
    */
  private def phoneRange(from: Long, until: Long): String =
    val first = PopulationPlan.phoneOf(phonePrefix, from)
    val last = PopulationPlan.phoneOf(phonePrefix, until - 1)
    s"phone BETWEEN '$first' AND '$last'"

  private def usersInRange(from: Long, until: Long): String =
    s"(SELECT id FROM users WHERE ${phoneRange(from, until)})"

  /** Clears the id range this batch is about to write, so a rerun and a resume are both safe.
    *
    * Correct because `users` is written first inside the transaction above: if a `users` row for
    * an id exists at all, this finds it, and if it does not, nothing dependent on it can exist
    * either. Each `COPY` is one statement, so there is no partially written `users` batch.
    * `refresh_tokens` has no foreign key to `users`, so it is deleted explicitly, and before
    * `users` so the subquery can still find the ids.
    */
  private[seed] def deleteRange(sink: CopySink, owner: SchemaOwner, from: Long, until: Long): Task[Unit] =
    owner match
      case SchemaOwner.Auth =>
        val owned = usersInRange(from, until)
        ZIO.foreachDiscard(
          List(
            s"DELETE FROM user_passwords WHERE user_id IN $owned",
            s"DELETE FROM passkeys WHERE user_id IN $owned",
            s"DELETE FROM user_roles WHERE user_id IN $owned",
            s"DELETE FROM refresh_tokens WHERE user_id IN $owned",
            s"DELETE FROM users WHERE ${phoneRange(from, until)}",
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
