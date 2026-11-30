package versola

import com.typesafe.config.ConfigFactory
import versola.central.CentralConfig
import versola.central.users.UserMoveSettings
import zio.*
import zio.config.magnolia.deriveConfig
import zio.config.typesafe.FromConfigSourceTypesafe
import zio.test.*

import java.security.KeyPairGenerator
import java.util.Base64

/** How moves of users between cells are driven is an optional block of central's configuration, with the documented values as defaults. */
object PostgresCentralUserMovesConfigSpec extends ZIOSpecDefault:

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

  def spec = suite("central user-moves config")(
    test("a config with no user-moves block has the documented defaults") {
      for config <- load("")
      yield assertTrue(
        config.userMoves == UserMoveSettings(),
        config.userMoves.parallel == 4,
        config.userMoves.batchSize == 16,
        config.userMoves.pollInterval == 1.second,
        config.userMoves.maxAttempts == 5,
        config.userMoves.retryAfter == 10.minutes,
        config.userMoves.parkedFor == 6.hours,
        config.userMoves.tombstoneBatch == 500,
      )
    },
    test("the keys that are given are used, and the ones that are not keep their defaults") {
      for config <-
          load("""user-moves { parallel = 8, batch-size = 64, poll-interval = "250 millis", retry-after = "1 hour", tombstone-batch = 100 }""")
      yield assertTrue(
        config.userMoves.tombstoneBatch == 100,
        config.userMoves.parallel == 8,
        config.userMoves.batchSize == 64,
        config.userMoves.pollInterval == 250.millis,
        config.userMoves.retryAfter == 1.hour,
        config.userMoves.maxAttempts == UserMoveSettings().maxAttempts,
        config.userMoves.parkedFor == UserMoveSettings().parkedFor,
      )
    },
    test("an empty block is the defaults") {
      for config <- load("user-moves {}")
      yield assertTrue(config.userMoves == UserMoveSettings())
    },
    test("a value that is not a number is a configuration error, not a default") {
      for result <- load("user-moves { parallel = many }").either
      yield assertTrue(result.isLeft)
    },
  )
