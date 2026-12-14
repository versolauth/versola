import zio.json.*
import zio.test.*

import scala.util.Try

/** SecretSchema, the declarative list of secrets in gen-env.scala.
  *
  * The expected key sets below are written out by hand on purpose: they are the second copy that
  * makes a change to the schema (or to the Seqs gen-env.scala writes) show up here. What the
  * generator really writes is compared against the schema by .github/scripts/check-secret-schema.sh.
  */
object SecretSchemaSpec extends ZIOSpecDefault:

  private val authKeys = Set(
    "ACCESS_TOKENS_SECRET",
    "CLIENT_SECRETS_SECRET",
    "REFRESH_TOKENS_SECRET",
    "AUTH_CODES_SECRET",
    "SESSIONS_SECRET",
    "PASSWORDS_SECRET",
    "CONVERSATION_COOKIE_SECRET",
    "SESSION_COOKIE_SECRET",
    "USER_AGENT_COOKIE_SECRET",
    "PAR_REQUESTS_SECRET",
    "DPOP_NONCES_SECRET",
    "ANTIFRAUD_SUBJECT_SECRET",
    "JWT_PRIVATE_KEY",
    "AUTH_SERVICE_PRIVATE_KEY",
    "AUTH_SERVICE_KEY_ID",
    "CENTRAL_SERVICE_PUBLIC_JWK",
  )
  private val centralKeys = Set(
    "CENTRAL_SERVICE_PRIVATE_KEY",
    "CENTRAL_SERVICE_KEY_ID",
    "AUTH_SERVICE_PUBLIC_JWK",
    "CLIENT_SECRETS_SECRET",
    "DIRECTORY_SECRET",
    "ACCOUNT_RESOURCE_SECRET",
    "CENTRAL_RESOURCE_SECRET",
    "UTILITY_CLIENT_PUBLIC_JWK",
    "JWKS_JSON",
    "EDGE_PUBLIC_JWK",
  )
  private val edgeKeys = Set(
    "EDGE_PRIVATE_KEY",
    "EDGE_KEY_ID",
    "EDGE_TOKEN_ENC_KEY",
    "EDGE_SESSIONS_SECRET",
    "EDGE_INTERNAL_SECRET",
    "EDGE_DPOP_NONCE_SALT",
    "EDGE_NATIVE_BLOB_KEY",
  )

  /** target -> service -> the keys that service's *.generated-secrets.env holds there. */
  private val expected: List[(SecretTarget, String, Set[String])] =
    List(
      (SecretTarget.DockerLocal, "auth", authKeys),
      (SecretTarget.DockerLocal, "central", centralKeys),
      (SecretTarget.DockerLocal, "edge", edgeKeys),
    ) ++ List(SecretTarget.Vps, SecretTarget.K8s).flatMap { target =>
      List(
        (target, "auth", authKeys + "POSTGRES_PASSWORD" + "ADMIN_BOOTSTRAP_PASSWORD"),
        (target, "central", centralKeys + "POSTGRES_PASSWORD"),
        (target, "edge", edgeKeys + "POSTGRES_PASSWORD"),
      )
    }

  private final case class Entry(
      name: String,
      services: List[String],
      `type`: String,
      size: Option[Int],
      group: Option[String],
      onMissing: String,
      since: Int,
      file: Option[String],
  ) derives JsonDecoder

  private final case class Doc(schemaVersion: Int, revision: Int, target: String, secrets: List[Entry]) derives JsonDecoder

  private def parsed(target: SecretTarget): Doc =
    SecretSchema.toJson(target).fromJson[Doc].fold(error => throw RuntimeException(error), identity)

  /** The message `thunk` fails with, or None when it doesn't fail. */
  private def failureOf(thunk: => Unit): Option[String] =
    Try(thunk).failed.toOption.map(_.getMessage)

  private def specNamed(name: String): SecretSpec = SecretSchema.specs.find(_.name == name).get

  /** The entries called `name` that exist on `target`, in schema order. */
  private def onTarget(target: SecretTarget, name: String): List[SecretSpec] =
    SecretSchema.forTarget(target).filter(_.name == name)

  private def membersOf(group: String): Set[String] =
    SecretSchema.specs.filter(_.group.contains(group)).map(_.name).toSet

  /** A sound schema entry to break one rule of at a time. */
  private val sound = SecretSpec("A_SECRET", List("auth"), SecretType.Base64Url, Some(32), None, OnMissing.Generate, Set(SecretTarget.Vps), 1)

  private val keyTests: List[Spec[Any, Nothing]] =
    expected.map { (target, service, keys) =>
      test(s"${target.json} / $service") {
        assertTrue(SecretSchema.keysFor(target, service) == keys)
      }
    }

  private val jsonTests: List[Spec[Any, Nothing]] =
    List(SecretTarget.DockerLocal, SecretTarget.Vps, SecretTarget.K8s).map { target =>
      test(s"${target.json}: parses and describes exactly the schema for the target") {
        val doc = parsed(target)
        val described = doc.secrets.map { entry =>
          (entry.name, entry.services, entry.`type`, entry.size, entry.group, entry.onMissing, entry.since, entry.file)
        }
        val declared = SecretSchema.forTarget(target).map { s =>
          (s.name, s.services, s.tpe.json, s.size, s.group, s.onMissing.json, s.since, s.file)
        }
        assertTrue(
          doc.schemaVersion == SecretSchema.SchemaVersion,
          doc.revision == SecretSchema.Revision,
          doc.target == target.json,
          described == declared,
        )
      }
    }

  def spec: Spec[Any, Nothing] = suite("SecretSchema")(
    suite("keys per target and service")(keyTests*),
    suite("verifyKeys")(
      test("accepts exactly the schema's keys") {
        assertTrue(failureOf(SecretSchema.verifyKeys(SecretTarget.Vps, "edge", (edgeKeys + "POSTGRES_PASSWORD").toList)).isEmpty)
      },
      test("names a key that is in the schema but not written") {
        val written = (edgeKeys + "POSTGRES_PASSWORD" - "EDGE_KEY_ID").toList
        val message = failureOf(SecretSchema.verifyKeys(SecretTarget.Vps, "edge", written))
        assertTrue(message.exists(_.contains("not written: [EDGE_KEY_ID]")))
      },
      test("names a key that is written but not in the schema") {
        val written = (edgeKeys + "POSTGRES_PASSWORD" + "BRAND_NEW_SECRET").toList
        val message = failureOf(SecretSchema.verifyKeys(SecretTarget.Vps, "edge", written))
        assertTrue(message.exists(_.contains("not in the schema: [BRAND_NEW_SECRET]")))
      },
      test("rejects a key written twice") {
        val written = (edgeKeys + "POSTGRES_PASSWORD").toList :+ "EDGE_KEY_ID"
        val message = failureOf(SecretSchema.verifyKeys(SecretTarget.Vps, "edge", written))
        assertTrue(message.exists(_.contains("written twice: [EDGE_KEY_ID]")))
      },
      test("a key the run's config leaves out (a further cell's bootstrap password) is expected not to be written") {
        val written = (authKeys + "POSTGRES_PASSWORD").toList
        val omitted = Set("ADMIN_BOOTSTRAP_PASSWORD")
        assertTrue(failureOf(SecretSchema.verifyKeys(SecretTarget.Vps, "auth", written, omitted)).isEmpty)
      },
      test("a key declared omitted but written anyway is a mismatch, and so is the same run without the declaration") {
        val written = (authKeys + "POSTGRES_PASSWORD").toList
        val withIt =
          failureOf(SecretSchema.verifyKeys(SecretTarget.Vps, "auth", written :+ "ADMIN_BOOTSTRAP_PASSWORD", Set("ADMIN_BOOTSTRAP_PASSWORD")))
        val without = failureOf(SecretSchema.verifyKeys(SecretTarget.Vps, "auth", written))
        assertTrue(
          withIt.exists(_.contains("not in the schema: [ADMIN_BOOTSTRAP_PASSWORD]")),
          without.exists(_.contains("not written: [ADMIN_BOOTSTRAP_PASSWORD]")),
        )
      },
      test("a key only vps and k8s write is a mismatch on docker-local") {
        val message = failureOf(SecretSchema.verifyKeys(SecretTarget.DockerLocal, "edge", (edgeKeys + "POSTGRES_PASSWORD").toList))
        assertTrue(message.exists(_.contains("not in the schema: [POSTGRES_PASSWORD]")))
      },
    ),
    suite("verifySharedPostgresPassword")(
      test("accepts the same password for the three services") {
        assertTrue(failureOf(SecretSchema.verifySharedPostgresPassword("same", "same", "same")).isEmpty)
      },
      test("rejects a service with a different password, naming the flags and not the values") {
        val message = failureOf(SecretSchema.verifySharedPostgresPassword("one-password", "one-password", "another-password"))
        assertTrue(
          message.exists(_.contains("--edge-postgres-password")),
          message.exists(!_.contains("one-password")),
          message.exists(!_.contains("another-password")),
        )
      },
    ),
    suite("the schema itself")(
      test("has no problems") {
        assertTrue(SecretSchema.problems(SecretSchema.specs) == Nil)
      },
      test("the revision is at least 1, and every `since` is within 1..revision") {
        assertTrue(
          SecretSchema.Revision >= 1,
          SecretSchema.specs.forall(spec => spec.since >= 1 && spec.since <= SecretSchema.Revision),
        )
      },
      test("the service keys of versolauth/versola#1050 appeared in revision 2, after the baseline") {
        val serviceKeys = SecretSchema.specs.filter(_.group.exists(_.endsWith("-service-key")))
        assertTrue(
          SecretSchema.Revision >= 2,
          serviceKeys.size == 6,
          serviceKeys.forall(_.since == 2),
          SecretSchema.specs.filter(_.name == "EDGE_PRIVATE_KEY").forall(_.since == 1),
        )
      },
      test("the secret of central's directory of users appeared in revision 3, is central's alone and is 32 bytes") {
        val directory = specNamed("DIRECTORY_SECRET")
        assertTrue(
          SecretSchema.Revision >= 3,
          directory.since == 3,
          directory.services == List("central"),
          directory.size.contains(32),
          directory.onMissing == OnMissing.GenerateOnFirstInstallOnly,
        )
      },
      // Added after 0.7.5, whose schema was revision 1: see the rule at SecretSchema.Revision.
      test("ANTIFRAUD_SUBJECT_SECRET is new in revision 2, and the revision has been raised for it") {
        assertTrue(
          SecretSchema.Revision >= 2,
          specNamed("ANTIFRAUD_SUBJECT_SECRET").since == 2,
        )
      },
      test("the members of a group appeared in the same revision") {
        val byGroup = SecretSchema.specs.flatMap(spec => spec.group.map(_ -> spec.since)).groupBy(_._1)
        assertTrue(byGroup.nonEmpty, byGroup.values.forall(_.map(_._2).distinct.size == 1))
      },
      test("every service a key goes to is one gen-env.scala writes for, or `utils`") {
        val holders = SecretSchema.Services.toSet + "utils"
        assertTrue(SecretSchema.specs.forall(_.services.forall(holders.contains)))
      },
      test("groups are the five cross-service sets") {
        assertTrue(
          membersOf("auth-service-key") == Set("AUTH_SERVICE_PRIVATE_KEY", "AUTH_SERVICE_KEY_ID", "AUTH_SERVICE_PUBLIC_JWK"),
          membersOf("central-service-key") == Set("CENTRAL_SERVICE_PRIVATE_KEY", "CENTRAL_SERVICE_KEY_ID", "CENTRAL_SERVICE_PUBLIC_JWK"),
          membersOf("jwt") == Set("JWT_PRIVATE_KEY", "JWKS_JSON"),
          membersOf("edge-key") == Set("EDGE_PRIVATE_KEY", "EDGE_KEY_ID", "EDGE_PUBLIC_JWK"),
          membersOf("utils") == Set("UTILITY_CLIENT_PUBLIC_JWK", "UTILS_PRIVATE_KEY_JWK"),
          SecretSchema.specs.flatMap(_.group).toSet == Set("jwt", "edge-key", "utils", "auth-service-key", "central-service-key"),
        )
      },
      test("values shared between services are listed once, with every service") {
        assertTrue(
          // each half of a service key is held by one service only: the private half where it signs, the public one where it verifies
          specNamed("AUTH_SERVICE_PRIVATE_KEY").services == List("auth"),
          specNamed("AUTH_SERVICE_PUBLIC_JWK").services == List("central"),
          specNamed("CENTRAL_SERVICE_PRIVATE_KEY").services == List("central"),
          specNamed("CENTRAL_SERVICE_PUBLIC_JWK").services == List("auth"),
          !SecretSchema.specs.exists(_.name == "CENTRAL_SECRET_KEY"),
          specNamed("CLIENT_SECRETS_SECRET").services == List("auth", "central"),
          // vps: one Postgres host, one generated password for all three.
          onTarget(SecretTarget.Vps, "POSTGRES_PASSWORD").map(_.services) == List(List("auth", "central", "edge")),
        )
      },
      test("k8s: each service has a Postgres password of its own, typed by the operator") {
        val entries = onTarget(SecretTarget.K8s, "POSTGRES_PASSWORD")
        assertTrue(
          entries.map(_.services) == List(List("auth"), List("central"), List("edge")),
          entries.forall(_.tpe == SecretType.Opaque),
          entries.forall(_.size.isEmpty),
          entries.forall(_.onMissing == OnMissing.External),
        )
      },
      test("the admin bootstrap password has no shape: --admin-password can set it on vps and k8s") {
        val k8s = onTarget(SecretTarget.K8s, "ADMIN_BOOTSTRAP_PASSWORD")
        val vps = onTarget(SecretTarget.Vps, "ADMIN_BOOTSTRAP_PASSWORD")
        assertTrue(
          k8s.map(e => (e.services, e.tpe, e.size, e.onMissing)) == List((List("auth"), SecretType.Opaque, None, OnMissing.External)),
          vps.map(e => (e.services, e.tpe, e.size, e.onMissing)) == List((List("auth"), SecretType.Opaque, None, OnMissing.Generate)),
        )
      },
      test("a secret an operator can set is opaque: the vps Postgres password too") {
        val vps = onTarget(SecretTarget.Vps, "POSTGRES_PASSWORD")
        assertTrue(vps.map(e => (e.tpe, e.size)) == List((SecretType.Opaque, None)))
      },
      test("secrets that stored data or an external system depends on are not generated on an upgrade; k8s values are the operator's") {
        val notGenerated = SecretSchema.specs.filter(_.onMissing != OnMissing.Generate)
        val firstInstallOnly = notGenerated.filter(_.onMissing == OnMissing.GenerateOnFirstInstallOnly).map(_.name).toSet
        assertTrue(
          firstInstallOnly == Set(
            "POSTGRES_PASSWORD",
            "PASSWORDS_SECRET",
            "REFRESH_TOKENS_SECRET",
            "CLIENT_SECRETS_SECRET",
            "DIRECTORY_SECRET",
            "CENTRAL_RESOURCE_SECRET",
            "EDGE_TOKEN_ENC_KEY",
            "JWT_PRIVATE_KEY",
            "JWKS_JSON",
            "EDGE_PRIVATE_KEY",
            "EDGE_KEY_ID",
            "EDGE_PUBLIC_JWK",
            "AUTH_SERVICE_PRIVATE_KEY",
            "AUTH_SERVICE_KEY_ID",
            "AUTH_SERVICE_PUBLIC_JWK",
            "CENTRAL_SERVICE_PRIVATE_KEY",
            "CENTRAL_SERVICE_KEY_ID",
            "CENTRAL_SERVICE_PUBLIC_JWK",
            "UTILITY_CLIENT_PUBLIC_JWK",
            "UTILS_PRIVATE_KEY_JWK",
          ),
          // the ones whose loss only signs users out, fails in-flight codes, or that nothing stored depends on
          Set(
            "AUTH_CODES_SECRET",
            "SESSIONS_SECRET",
            "PAR_REQUESTS_SECRET",
            "ACCOUNT_RESOURCE_SECRET",
            "CONVERSATION_COOKIE_SECRET",
            "SESSION_COOKIE_SECRET",
            "USER_AGENT_COOKIE_SECRET",
            "DPOP_NONCES_SECRET",
            "ANTIFRAUD_SUBJECT_SECRET",
            "EDGE_SESSIONS_SECRET",
            "EDGE_INTERNAL_SECRET",
            "EDGE_DPOP_NONCE_SALT",
            "EDGE_NATIVE_BLOB_KEY",
            "ACCESS_TOKENS_SECRET",
          ).forall(specNamed(_).onMissing == OnMissing.Generate),
          notGenerated.filter(_.onMissing == OnMissing.GenerateOnFirstInstallOnly).filter(_.name == "POSTGRES_PASSWORD")
            .map(_.targets) == List(Set(SecretTarget.Vps)),
          notGenerated.filter(_.onMissing == OnMissing.External).forall(_.targets == Set(SecretTarget.K8s)),
          notGenerated.filter(_.onMissing == OnMissing.External).map(_.name).toSet ==
            Set("POSTGRES_PASSWORD", "ADMIN_BOOTSTRAP_PASSWORD"),
        )
      },
      test("a size is promised only where the services' decoder enforces it; plain `Secret` values are opaque") {
        val decodedAsPlainSecret = Set("ACCOUNT_RESOURCE_SECRET", "CENTRAL_RESOURCE_SECRET", "EDGE_INTERNAL_SECRET")
        assertTrue(
          decodedAsPlainSecret.forall(name => specNamed(name).tpe == SecretType.Opaque && specNamed(name).size.isEmpty),
          // Secret.Bytes16 / Bytes32 in the config decoders
          specNamed("PASSWORDS_SECRET").size.contains(16),
          specNamed("CLIENT_SECRETS_SECRET").size.contains(16),
          specNamed("EDGE_TOKEN_ENC_KEY").size.contains(32),
        )
      },
      test("the utils private key is held by `utils` and written to its own file") {
        assertTrue(
          specNamed("UTILS_PRIVATE_KEY_JWK").services == List("utils"),
          specNamed("UTILS_PRIVATE_KEY_JWK").file.contains("utils.private-key.jwk"),
          SecretSchema.specs.filter(_.file.nonEmpty).map(_.name) == List("UTILS_PRIVATE_KEY_JWK"),
        )
      },
      test("local has no schema") {
        assertTrue(
          SecretSchema.parseTarget("local").isEmpty,
          SecretSchema.parseTarget("docker-local").contains(SecretTarget.DockerLocal),
          SecretSchema.parseTarget("vps").contains(SecretTarget.Vps),
          SecretSchema.parseTarget("k8s").contains(SecretTarget.K8s),
        )
      },
    ),
    suite("a further cell's secrets (CellSecrets)")(
      // `CellFingerprints.Names` of `auth`, written out by hand (tools does not depend on auth): the secrets in it, by the environment name they travel under.
      // The other three of its names are not secrets: password-hashing is a constant, issuer is --auth-url, mutual-tls-external-url is --mtls-domain.
      test("the secrets central compares across cells are the ones copied") {
        val fingerprinted = Map(
          "passwords-secret" -> "PASSWORDS_SECRET",
          "refresh-tokens-secret" -> "REFRESH_TOKENS_SECRET",
          "sessions-secret" -> "SESSIONS_SECRET",
          "session-cookie-secret" -> "SESSION_COOKIE_SECRET",
          "user-agent-cookie-secret" -> "USER_AGENT_COOKIE_SECRET",
          "antifraud-subject-secret" -> "ANTIFRAUD_SUBJECT_SECRET",
        )
        assertTrue(CellSecrets.Fingerprinted.toSet == fingerprinted.values.toSet, CellSecrets.Fingerprinted.size == 6)
      },
      test("every auth secret of every target is either shared with the first cell or the cell's own: a new one has to be classified") {
        val own = Set(
          "ACCESS_TOKENS_SECRET",
          "AUTH_CODES_SECRET",
          "CONVERSATION_COOKIE_SECRET",
          "PAR_REQUESTS_SECRET",
          "DPOP_NONCES_SECRET",
          "AUTH_SERVICE_PRIVATE_KEY",
          "AUTH_SERVICE_KEY_ID",
          "POSTGRES_PASSWORD",
          "ADMIN_BOOTSTRAP_PASSWORD",
          // the same in every cell, but taken from the file central's key came in (--central-public-jwk-file), not from the first cell's secrets
          "CENTRAL_SERVICE_PUBLIC_JWK",
        )
        val shared = CellSecrets.Names.toSet
        assertTrue(
          shared.intersect(own).isEmpty,
          List(SecretTarget.DockerLocal, SecretTarget.Vps, SecretTarget.K8s).forall(target =>
            SecretSchema.keysFor(target, "auth").diff(shared ++ own).isEmpty && shared.subsetOf(SecretSchema.keysFor(target, "auth")),
          ),
        )
      },
      test("the key pair and the database password of a cell are never taken from the first cell") {
        assertTrue(
          !CellSecrets.Names.exists(name => name.startsWith("AUTH_SERVICE") || name == "POSTGRES_PASSWORD" || name == "ADMIN_BOOTSTRAP_PASSWORD"),
        )
      },
      test("an env file is read as KEY=value lines, the value being all after the first =") {
        val parsed = CellSecrets.parse("# a comment\nJWT_PRIVATE_KEY=abc==\n\n  PASSWORDS_SECRET=xyz\nnot a pair\n")
        assertTrue(parsed == Map("JWT_PRIVATE_KEY" -> "abc==", "PASSWORDS_SECRET" -> "xyz"))
      },
      test("what writeGeneratedSecrets writes is what is read back") {
        val written = CellSecrets.Names.zipWithIndex.map((name, at) => name -> s"value-$at==")
        val content = written.map((k, v) => s"$k=$v").mkString("\n") + "\nAUTH_SERVICE_KEY_ID=auth-kz-1\n"
        assertTrue(CellSecrets.sharedFrom(content, "auth.generated-secrets.env") == written.toMap)
      },
      test("a file without some of them is refused, naming the keys and none of the values") {
        val content = CellSecrets.Names.filterNot(Set("PASSWORDS_SECRET", "JWT_PRIVATE_KEY")).map(name => s"$name=very-secret-$name").mkString("\n") +
          "\nJWT_PRIVATE_KEY=\n"
        val message = failureOf(CellSecrets.sharedFrom(content, "first/auth.generated-secrets.env"))
        assertTrue(
          message.exists(_.contains("PASSWORDS_SECRET")),
          message.exists(_.contains("JWT_PRIVATE_KEY")),
          message.exists(!_.contains("REFRESH_TOKENS_SECRET")),
          message.exists(!_.contains("very-secret")),
          message.exists(_.contains("first/auth.generated-secrets.env")),
        )
      },
      test("a file that cannot be read is named") {
        val message = failureOf(CellSecrets.read("/nonexistent/auth.generated-secrets.env"))
        assertTrue(message.exists(_.contains("cannot read --shared-secrets-from /nonexistent/auth.generated-secrets.env")))
      },
      test("a further cell of vps or k8s without the flag is refused with the flag named; docker-local and local are not") {
        val vps = CellSecrets.problem(extraCell = true, hasShared = false, target = "vps")
        val k8s = CellSecrets.problem(extraCell = true, hasShared = false, target = "k8s")
        assertTrue(
          vps.exists(_.contains("--shared-secrets-from")),
          vps.exists(_.contains("cell_settings_differ")),
          vps.exists(_.contains("PASSWORDS_SECRET")),
          k8s.exists(_.contains("target k8s")),
          CellSecrets.problem(extraCell = true, hasShared = false, target = "docker-local").isEmpty,
          CellSecrets.problem(extraCell = true, hasShared = false, target = "local").isEmpty,
          CellSecrets.required(extraCell = true, target = "vps"),
          !CellSecrets.required(extraCell = false, target = "vps"),
        )
      },
      test("with the flag a further cell is accepted, and a first cell given the flag is refused") {
        assertTrue(
          CellSecrets.problem(extraCell = true, hasShared = true, target = "k8s").isEmpty,
          CellSecrets.problem(extraCell = true, hasShared = true, target = "vps").isEmpty,
          CellSecrets.problem(extraCell = false, hasShared = true, target = "k8s").exists(_.contains("--central-public-jwk-file")),
          CellSecrets.problem(extraCell = false, hasShared = false, target = "k8s").isEmpty,
        )
      },
    ),
    suite("problems")(
      test("a duplicate name") {
        assertTrue(SecretSchema.problems(List(sound, sound)).exists(_.contains("duplicate name A_SECRET")))
      },
      test("the same name for different services is fine; for the same service on the same target it is not") {
        val forAuth = sound.copy(targets = Set(SecretTarget.K8s))
        val forCentral = forAuth.copy(services = List("central"))
        val overlap = forAuth.copy(services = List("auth", "central"))
        assertTrue(
          SecretSchema.problems(List(forAuth, forCentral)) == Nil,
          SecretSchema.problems(List(forAuth, overlap)).exists(_.contains("duplicate name A_SECRET")),
          // the same name and service on different targets is two different entries, not a clash
          SecretSchema.problems(List(sound, forAuth)) == Nil,
        )
      },
      test("an unknown service") {
        assertTrue(SecretSchema.problems(List(sound.copy(services = List("billing")))).exists(_.contains("unknown service billing")))
      },
      test("no services, no targets") {
        val found = SecretSchema.problems(List(sound.copy(services = Nil, targets = Set.empty)))
        assertTrue(found.exists(_.contains("no services")), found.exists(_.contains("no targets")))
      },
      test("a base64url entry without a size, and a size where none belongs") {
        assertTrue(
          SecretSchema.problems(List(sound.copy(size = None))).exists(_.contains("needs a size")),
          SecretSchema.problems(List(sound.copy(size = Some(0)))).exists(_.contains("size must be positive")),
          SecretSchema.problems(List(sound.copy(tpe = SecretType.PublicJwk))).exists(_.contains("takes no size")),
        )
      },
      test("an RSA private key has no size: an imported 3072 or 4096-bit key is as valid as a generated one") {
        val rsa = sound.copy(tpe = SecretType.RsaPrivateKey, size = None)
        assertTrue(
          SecretSchema.problems(List(rsa)) == Nil,
          SecretSchema.problems(List(rsa.copy(size = Some(2048)))).exists(_.contains("takes no size")),
          SecretSchema.specs.filter(_.tpe == SecretType.RsaPrivateKey).map(s => (s.name, s.size)) ==
            List(("AUTH_SERVICE_PRIVATE_KEY", None), ("CENTRAL_SERVICE_PRIVATE_KEY", None), ("EDGE_PRIVATE_KEY", None)),
        )
      },
      // JWT_PRIVATE_KEY is EC from gen-env but may still be RSA in an existing store, so its type
      // promises neither; the edge key stays RSA because central encrypts to it.
      test("JWT_PRIVATE_KEY is a signing private key of either kind, with no size") {
        val signing = sound.copy(tpe = SecretType.SigningPrivateKey, size = None)
        assertTrue(
          SecretSchema.problems(List(signing)) == Nil,
          SecretSchema.problems(List(signing.copy(size = Some(256)))).exists(_.contains("takes no size")),
          SecretSchema.specs.filter(_.tpe == SecretType.SigningPrivateKey).map(s => (s.name, s.size)) ==
            List(("JWT_PRIVATE_KEY", None)),
        )
      },
      test("a file that doesn't match who holds the value") {
        assertTrue(
          SecretSchema.problems(List(sound.copy(file = Some("x.jwk")))).exists(_.contains("names a file")),
          SecretSchema.problems(List(sound.copy(services = List("utils")))).exists(_.contains("names no file")),
        )
      },
      test("a `since` after the current revision, or before the first") {
        assertTrue(
          // The revision is passed explicitly, so these hold whatever SecretSchema.Revision is.
          SecretSchema.problems(List(sound.copy(since = 3)), revision = 2).exists(_.contains("A_SECRET: since 3 is outside 1..2")),
          SecretSchema.problems(List(sound.copy(since = 0)), revision = 2).exists(_.contains("A_SECRET: since 0 is outside 1..2")),
          SecretSchema.problems(List(sound.copy(since = 2)), revision = 2) == Nil,
        )
      },
      test("a revision below 1") {
        assertTrue(SecretSchema.problems(List(sound), revision = 0).exists(_.contains("revision must be at least 1")))
      },
      test("a group whose members differ in since") {
        val first = sound.copy(name = "A_ONE", group = Some("pair"), since = 1)
        val second = sound.copy(name = "A_TWO", group = Some("pair"), since = 2)
        assertTrue(SecretSchema.problems(List(first, second), revision = 2).exists(_.contains("group pair: members have different since")))
      },
      test("a group of one") {
        assertTrue(SecretSchema.problems(List(sound.copy(group = Some("lonely")))).exists(_.contains("group lonely: fewer than two")))
      },
      test("a group whose members differ in onMissing") {
        val first = sound.copy(name = "A_ONE", group = Some("pair"))
        val second = sound.copy(name = "A_TWO", group = Some("pair"), onMissing = OnMissing.GenerateOnFirstInstallOnly)
        assertTrue(SecretSchema.problems(List(first, second)).exists(_.contains("group pair: members have different onMissing")))
      },
      test("a group whose members are on different targets") {
        val first = sound.copy(name = "A_ONE", group = Some("pair"), targets = Set(SecretTarget.Vps))
        val second = sound.copy(name = "A_TWO", group = Some("pair"), targets = Set(SecretTarget.K8s))
        assertTrue(SecretSchema.problems(List(first, second)).exists(_.contains("group pair: members are not on the same targets")))
      },
    ),
    suite("secrets.schema.json")(jsonTests*),
    suite("secrets.schema.json contents")(
      test("docker-local has no Postgres or admin-bootstrap password, vps and k8s do") {
        val names = (t: SecretTarget) => parsed(t).secrets.map(_.name).toSet
        assertTrue(
          !names(SecretTarget.DockerLocal).contains("POSTGRES_PASSWORD"),
          !names(SecretTarget.DockerLocal).contains("ADMIN_BOOTSTRAP_PASSWORD"),
          names(SecretTarget.Vps).contains("POSTGRES_PASSWORD"),
          names(SecretTarget.K8s).contains("ADMIN_BOOTSTRAP_PASSWORD"),
        )
      },
      test("k8s: the Postgres password is three entries, one per service, so a consumer keys by (name, service)") {
        val entries = parsed(SecretTarget.K8s).secrets.filter(_.name == "POSTGRES_PASSWORD")
        assertTrue(
          entries.map(_.services) == List(List("auth"), List("central"), List("edge")),
          entries.map(_.`type`).distinct == List("opaque"),
          entries.map(_.onMissing).distinct == List("external"),
          entries.forall(_.size.isEmpty),
        )
      },
      test("what the CLI needs to decide is in the entries") {
        val entries = parsed(SecretTarget.Vps).secrets.map(entry => entry.name -> entry).toMap
        assertTrue(
          entries("POSTGRES_PASSWORD").onMissing == "generate-on-first-install-only",
          entries("POSTGRES_PASSWORD").services == List("auth", "central", "edge"),
          entries("ACCESS_TOKENS_SECRET").`type` == "base64url",
          entries("ACCESS_TOKENS_SECRET").size.contains(32),
          entries("JWT_PRIVATE_KEY").group.contains("jwt"),
          entries("UTILS_PRIVATE_KEY_JWK").file.contains("utils.private-key.jwk"),
        )
      },
    ),
  )
