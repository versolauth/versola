package versola

import com.typesafe.config.ConfigFactory
import versola.central.CentralConfig
import zio.*
import zio.config.magnolia.deriveConfig
import zio.config.typesafe.FromConfigSourceTypesafe
import zio.test.*

import java.security.KeyPairGenerator
import java.util.Base64

/** The partition a central serves is a required key of its configuration, and an id that is not a well-formed one is refused at start. */
object PostgresCentralPartitionConfigSpec extends ZIOSpecDefault:

  import PostgresCentralApp.given

  private val servicePrivateKey: String =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    Base64.getEncoder.encodeToString(generator.generateKeyPair().getPrivate.getEncoded)

  private val required =
    s"""
       |client-secrets-secret = "AAAAAAAAAAAAAAAAAAAAAA"
       |directory-secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
       |service-key { key-id = "central-test", private-key = "$servicePrivateKey" }
       |auth { url = "http://localhost:9003" }
       |user-outbox { poll-interval = "1 second", batch-size = 1, lease = "1 minute", max-backoff = "1 minute", max-attempts = 3 }
       |configuration-cache-refresh-interval = "5 minutes"
       |""".stripMargin

  private def load(extra: String) =
    ConfigProvider.fromTypesafeConfigZIO(ConfigFactory.parseString(required + extra).resolve()).map(_.kebabCase)
      .flatMap(_.load(deriveConfig[CentralConfig]))

  /** What the app does with the file: read it and validate it. */
  private def started(extra: String) =
    load(extra).flatMap(config => ZIO.service[CentralConfig].provide(ZLayer.succeed(config) >>> CentralConfig.validated))

  def spec = suite("central partition-id config")(
    test("a config with no partition-id is refused: the id is the operator's to choose, and central names none itself") {
      for result <- started("").either
      yield assertTrue(result.left.exists(_.toString.contains("partition-id")))
    },
    test("the id that is given is the one central serves") {
      for config <- started("""partition-id = "kz"""")
      yield assertTrue(config.partitionId == "kz")
    },
    test("an id that is not lowercase letters, digits and hyphens is a configuration error at start") {
      def refused(id: String) = started(s"""partition-id = "$id"""").either.map(_.isLeft)
      for
        upper <- refused("KZ")
        hyphen <- refused("-kz")
        empty <- refused("")
        long <- refused("a" * 65)
      yield assertTrue(upper, hyphen, empty, long)
    },
  )
