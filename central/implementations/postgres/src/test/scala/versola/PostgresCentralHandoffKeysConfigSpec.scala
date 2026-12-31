package versola

import com.typesafe.config.ConfigFactory
import versola.central.CentralConfig
import versola.central.configuration.topology.HandoffKeySettings
import zio.*
import zio.config.magnolia.deriveConfig
import zio.config.typesafe.FromConfigSourceTypesafe
import zio.test.*

import java.security.KeyPairGenerator
import java.util.Base64

/** How the handoff keys of the cells are rotated is an optional block of central's configuration, with the documented values as defaults, and a
  * value outside its limits is refused at start. */
object PostgresCentralHandoffKeysConfigSpec extends ZIOSpecDefault:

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

  /** What the app does with the file: read it and validate it. */
  private def started(extra: String) =
    load(extra).flatMap(config => ZIO.service[CentralConfig].provide(ZLayer.succeed(config) >>> CentralConfig.validated))

  def spec = suite("central handoff-keys config")(
    test("a config with no handoff-keys block has the documented defaults") {
      for config <- load("")
      yield assertTrue(
        config.handoffKeys == HandoffKeySettings(),
        config.handoffKeys.rotateEvery == 30.days,
        config.handoffKeys.publishFor == 15.minutes,
        config.handoffKeys.keepFor == 15.minutes,
        config.handoffKeys.checkEvery == 1.minute,
      )
    },
    test("the keys that are given are used, and the ones that are not keep their defaults") {
      for config <- started("""handoff-keys { rotate-every = "7 days", keep-for = "30 minutes" }""")
      yield assertTrue(
        config.handoffKeys.rotateEvery == 7.days,
        config.handoffKeys.keepFor == 30.minutes,
        config.handoffKeys.publishFor == 15.minutes,
        config.handoffKeys.checkEvery == 1.minute,
      )
    },
    test("an empty block is the defaults") {
      for config <- started("handoff-keys {}")
      yield assertTrue(config.handoffKeys == HandoffKeySettings())
    },
    test("two minutes, the lifetime of a seal with room, is the least publish-for and keep-for allow") {
      for config <- started("""handoff-keys { publish-for = "2 minutes", keep-for = "2 minutes", check-every = "1 second" }""")
      yield assertTrue(config.handoffKeys.publishFor == 2.minutes, config.handoffKeys.keepFor == 2.minutes)
    },
    test("a value outside its limits is a configuration error at start, not a default") {
      def refused(block: String) = started(s"handoff-keys { $block }").either.map(_.isLeft)
      for
        shortPublish <- refused("""publish-for = "119 seconds"""")
        shortKeep <- refused("""keep-for = "1 minute"""")
        zeroRotate <- refused("""rotate-every = "0 seconds"""")
        zeroCheck <- refused("""check-every = "0 seconds"""")
        notAnumber <- refused("""rotate-every = often""")
      yield assertTrue(shortPublish, shortKeep, zeroRotate, zeroCheck, notAnumber)
    },
  )
