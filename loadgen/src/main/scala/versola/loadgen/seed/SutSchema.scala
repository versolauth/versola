package versola.loadgen.seed

/** Every table and column the seeder writes into the system under test, declared as data
  * (versola-loadgen-dev-spec.md §10 steps 4-5).
  *
  * This is the seeder's whole coupling to auth's and central's schemas, and it is deliberately
  * one object rather than a set of hand-written `COPY` statements, because two consumers must
  * agree on it and the whole value of the §3.4 guard rests on their agreeing *by construction*:
  *
  *   1. [[copyStatement]] builds the `COPY` the seeder actually runs, and
  *   2. [[SutSchemaGuard]] checks this declaration against a live migrated database.
  *
  * A guard reading a second, separately maintained list of columns would pass while the `COPY`
  * wrote something else -- which is the failure mode that manufactures confidence rather than
  * catching anything. There is one list.
  *
  * Column order is the `COPY` order, and [[SeedRows]] emits fields in exactly this order.
  */
object SutSchema:

  /** Which of the SUT's two databases a table lives in. Also selects which migrations directory
    * [[MigrationFingerprint]] has to cover -- see [[fingerprintedMigrationDirectories]].
    */
  enum SchemaOwner(val service: String, val migrationsDirectory: String):
    case Auth extends SchemaOwner("auth", "auth/implementations/postgres/migrations")
    case Central extends SchemaOwner("central", "central/implementations/postgres/migrations")

  /** @param name
    *   the column, exactly as `information_schema.columns` spells it
    * @param udtName
    *   the underlying type name Postgres reports in `information_schema.columns.udt_name`, not
    *   `data_type`: `data_type` collapses every array to the string `ARRAY`, which would make
    *   `passkeys.transports` unverifiable, and reports `character varying` without its length.
    */
  case class SeededColumn(name: String, udtName: String)

  case class SeededTable(owner: SchemaOwner, name: String, columns: List[SeededColumn])

  /** A table as the pairs of column name and `udt_name` it is seeded with, in `COPY` order. */
  private def table(owner: SchemaOwner, name: String)(columns: (String, String)*): SeededTable =
    SeededTable(owner = owner, name = name, columns = columns.map(SeededColumn(_, _)).toList)

  /** `id` and `claims` are the only columns of `users` that are `NOT NULL` without a default, so
    * they are the only ones the seeder is obliged to write. `phone` is written because it is the
    * credential the campaign's login flows resolve the user by; `email`, `login`, `ui_locales`
    * and `last_version` are left out of the `COPY` and land as NULL, which is what auth's own
    * `register` produces for a phone-registered user.
    *
    * `claims` is `'{}'` rather than a generated profile: nothing in the campaign's flows reads a
    * claim, and 10M rows of synthetic JSONB would change the table's size and its TOAST
    * behaviour, which the capacity plan measures (design doc §5.3).
    */
  val users: SeededTable = table(SchemaOwner.Auth, "users")(
    "id" -> "uuid",
    "phone" -> "text",
    "claims" -> "jsonb",
  )

  /** `id` is `SERIAL` and therefore the one seeded column with a default -- it is left to the
    * sequence rather than written, and [[SutSchemaGuard]]'s "every required column is written"
    * rule skips it for exactly that reason.
    *
    * `expires_at` is nullable but written explicitly as NULL: a non-null value makes the row a
    * *temporary* password, and `PasswordService.verifyPassword` partitions on precisely that,
    * answering `TemporaryExpired` for the whole cohort the moment the seeded timestamp passes.
    * Naming the column in the `COPY` is what keeps that decision visible.
    */
  val userPasswords: SeededTable = table(SchemaOwner.Auth, "user_passwords")(
    "user_id" -> "uuid",
    "password" -> "bytea",
    "salt" -> "bytea",
    "created_at" -> "timestamptz",
    "expires_at" -> "timestamptz",
  )

  val userRoles: SeededTable = table(SchemaOwner.Auth, "user_roles")(
    "user_id" -> "uuid",
    "tenant_id" -> "text",
    "role_id" -> "text",
  )

  /** `public_key` carries the COSE encoding of the P-256 public key, which is what auth stores
    * (`WebAuthnService`: `publicKey = result.getPublicKeyCose.getBytes`) and what it hands back
    * to the yubico library as `publicKeyCose` on every assertion. `signature_counter` is 0
    * because [[versola.loadgen.protocol.SoftAuthenticator]] signs with a zero counter, and
    * `PostgresPasskeyRepository.updateUsage` has an explicit `0 = 0` arm for authenticators that
    * do not implement one.
    *
    * `attestation_object`, `client_data_json` and `aaguid` are nullable and not written: they are
    * the registration ceremony's evidence, which a seeded credential never produced, and nothing
    * on the assertion path reads them.
    */
  val passkeys: SeededTable = table(SchemaOwner.Auth, "passkeys")(
    "id" -> "bytea",
    "user_id" -> "uuid",
    "public_key" -> "bytea",
    "signature_counter" -> "int8",
    "device_type" -> "text",
    "backed_up" -> "bool",
    "backup_eligible" -> "bool",
    "transports" -> "_text",
    "created_at" -> "timestamptz",
    "updated_at" -> "timestamptz",
  )

  /** A warm session's refresh token (dev spec §10 step 6), in auth's database.
    *
    * Every column is written, nullable ones as explicit NULLs, so that the guard sees the whole
    * table and a column auth adds later shows up as a finding rather than as a row that quietly
    * lacks it. There is deliberately no foreign key from this table to `users`, which is why
    * [[SutWriter]] deletes it explicitly and before `users`.
    */
  val refreshTokens: SeededTable = table(SchemaOwner.Auth, "refresh_tokens")(
    "id" -> "bytea",
    "family_id" -> "text",
    "rotated_at" -> "timestamptz",
    "idempotency_key" -> "bytea",
    "session_id" -> "bytea",
    "public_session_id" -> "text",
    "user_id" -> "uuid",
    "client_id" -> "text",
    "audience" -> "_text",
    "scope" -> "_text",
    "issued_at" -> "timestamptz",
    "expires_at" -> "timestamptz",
    "requested_claims" -> "jsonb",
    "ui_locales" -> "_text",
    "nonce" -> "text",
    "acr" -> "text",
    "amr" -> "jsonb",
    "auth_time" -> "timestamptz",
    "cnf" -> "jsonb",
    "authorization_details" -> "_jsonb",
  )

  /** Central's directory (§10 step 5; versolauth/versola#1041): the user, in no cell. Written directly rather than
    * through the outbox: the outbox exists to carry a user central created to auth, and the seeder writes both sides
    * itself, so there is nothing left to dispatch.
    */
  val userDirectory: SeededTable = table(SchemaOwner.Central, "user_directory")(
    "user_id" -> "uuid",
  )

  /** The MAC of the user's phone, which is how central finds the user of a phone and refuses a second account for
    * it: a registration of a seeded phone has to resolve to the seeded user.
    */
  val identifierDirectory: SeededTable = table(SchemaOwner.Central, "identifier_directory")(
    "kind" -> "text",
    "mac" -> "bytea",
    "user_id" -> "uuid",
  )

  /** Write order, and therefore also the reverse of the delete order. `users` first because
    * `user_roles.user_id` references it, and `userDirectory` before `identifierDirectory` for the
    * same reason in central; `refreshTokens` last of auth's tables for the same
    * reason -- it references `users.id` too, just without a declared foreign key (see
    * `refresh_tokens`'s migration).
    */
  val all: List[SeededTable] = List(users, userPasswords, userRoles, passkeys, refreshTokens, userDirectory, identifierDirectory)

  def tablesOwnedBy(owner: SchemaOwner): List[SeededTable] = all.filter(_.owner == owner)

  /** Derived from [[all]] rather than listed, so a seeded table in a service this object does not
    * yet name cannot be added without its migrations directory joining the fingerprint. That is
    * the reason `edge/implementations/postgres/migrations` is absent today despite dev spec §3.4:
    * no edge table is seeded, so an edge migration cannot invalidate anything written here.
    */
  val fingerprintedMigrationDirectories: List[String] =
    all.map(_.owner).distinct.sortBy(_.service).map(_.migrationsDirectory)

  /** The `COPY` the seeder runs, in CSV format. CSV rather than the default text format because
    * text format applies backslash de-escaping to every field, and three of the columns above
    * carry values that are themselves backslash-prefixed (`bytea` as `\x...`): the escaping would
    * have to be applied twice, in the right order, and the failure mode of getting it wrong is a
    * silently corrupted hash rather than an error. CSV does no backslash processing at all, so
    * `\x...`, `{...}` array literals and `{}` JSONB all pass through verbatim.
    *
    * `NULL ''` is CSV's default but stated explicitly, because the distinction it draws is
    * load-bearing: an *unquoted* empty field is NULL, a quoted one (`""`) is the empty string,
    * and [[SeedRows]] quotes every non-null value for exactly that reason.
    */
  def copyStatement(table: SeededTable): String =
    s"COPY ${table.name} (${table.columns.map(_.name).mkString(", ")}) FROM STDIN WITH (FORMAT csv, NULL '')"

  /** `ANALYZE` after the load (§10 step 7). Without it the planner spends the first hour of every
    * campaign on empty-table statistics, and the campaign measures that instead of the SUT.
    */
  def analyzeStatement(table: SeededTable): String = s"ANALYZE ${table.name}"
