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
       |partition-id = "kz"
       |""".stripMargin

  private def load(extra: String) =
    ConfigProvider.fromTypesafeConfigZIO(ConfigFactory.parseString(required + extra).resolve()).map(_.kebabCase)
      .flatMap(_.load(deriveConfig[CentralConfig]))

  def spec = suite("central user-moves config")(
    test("a config with no user-moves block has the documented defaults") {
      for config <- load("")
      yield assertTrue(
        config.userMoves == UserMoveSettings(),
        config.userMoves.parallel == 12,
        config.userMoves.batchSize == 64,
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
    test("the time a call to a cell is given is a key of the moves: short for a call, long for the rows, and both can be set") {
      for
        defaults <- load("")
        set <- load("""user-moves { call-timeout = "3 seconds", transfer-timeout = "2 minutes", lease = "5 minutes" }""")
      yield assertTrue(
        defaults.userMoves.callTimeout == 10.seconds,
        defaults.userMoves.transferTimeout == 45.seconds,
        set.userMoves.callTimeout == 3.seconds,
        set.userMoves.transferTimeout == 2.minutes,
        set.userMoves.maxAttempts == UserMoveSettings().maxAttempts,
      )
    },
    test("the bytes of users' exports an instance holds at a time is a key of the moves, 32 MiB unless set") {
      for
        defaults <- load("")
        set <- load("""user-moves { transfer-memory-bytes = 16777216 }""")
      yield assertTrue(defaults.userMoves.transferMemoryBytes == 32L * 1024 * 1024, set.userMoves.transferMemoryBytes == 16L * 1024 * 1024)
    },
    test("the dead events of the user outbox are kept for a time, and cleaned up on a schedule, both with defaults and both keys of the block") {
      for
        defaults <- load("")
        set <- load("""user-outbox { dead-retention = "7 days", dead-cleanup-every = "10 minutes" }""")
      yield assertTrue(
        defaults.userOutbox.deadRetention == 30.days,
        defaults.userOutbox.deadCleanupEvery == 1.hour,
        set.userOutbox.deadRetention == 7.days,
        set.userOutbox.deadCleanupEvery == 10.minutes,
        // the keys the block already had are kept
        set.userOutbox.maxAttempts == 3,
      )
    },
    test("an empty block is the defaults") {
      for config <- load("user-moves {}")
      yield assertTrue(config.userMoves == UserMoveSettings())
    },
    test("a parallel above the ceiling, below 1, or above the batch size is refused at start, naming the key; the ceiling itself is accepted") {
      def started(extra: String) =
        load(extra).flatMap(config => ZIO.service[CentralConfig].provide(ZLayer.succeed(config) >>> CentralConfig.validated)).either
      for
        ceiling <- started(s"user-moves { parallel = ${UserMoveSettings.MaxParallel}, batch-size = 64 }")
        above <- started(s"user-moves { parallel = ${UserMoveSettings.MaxParallel + 1}, batch-size = 64 }")
        zero <- started("user-moves { parallel = 0 }")
        small <- started("user-moves { parallel = 12, batch-size = 8 }")
      yield assertTrue(
        ceiling.isRight,
        above.left.exists(_.getMessage.contains("user-moves.parallel")),
        zero.left.exists(_.getMessage.contains("user-moves.parallel")),
        small.left.exists(_.getMessage.contains("user-moves.batch-size")),
      )
    },
    test("a value that is not a number is a configuration error, not a default") {
      for result <- load("user-moves { parallel = many }").either
      yield assertTrue(result.isLeft)
    },
  )
