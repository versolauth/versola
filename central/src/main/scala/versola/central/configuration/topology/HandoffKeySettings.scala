package versola.central.configuration.topology

import versola.central.CentralConfig
import zio.{Duration, ZLayer}

/** How the handoff keys of the cells are rotated (versolauth/versola#557). The optional block `handoff-keys` of central's configuration
  * (`CentralConfig.handoffKeys`): every key is optional and has the value below as its default; a value outside its limits is a
  * configuration error at start, not a default ([[HandoffKeySettings.problem]]).
  *
  * `publishFor` and `keepFor` must exceed the `configuration-cache-refresh-interval` of the `auth` of the cells (5 minutes by default): a
  * cell learns of a key, and of the one that replaces it, at its next poll of central, and a cell that has not polled yet still signs with
  * the old key after the switch. The defaults leave three polls.
  *
  * @param rotateEvery how long a cell signs with a key before a new one is made for it (a positive duration)
  * @param publishFor how long before a new key signs it is already published, so that every cell has read it before the first seal signed with
  *   it arrives (at least [[HandoffKeySettings.MinOverlap]])
  * @param keepFor how long after a key has been replaced as the signing key it is still published, so that a seal signed with it, and a cell
  *   that has not yet learnt of the switch, are still verified (at least [[HandoffKeySettings.MinOverlap]])
  * @param checkEvery how often each instance of central looks for a cell to rotate and for keys to delete (a positive duration)
  */
case class HandoffKeySettings(
    rotateEvery: Duration = Duration.fromSeconds(30L * 24 * 3600),
    publishFor: Duration = Duration.fromSeconds(15 * 60),
    keepFor: Duration = Duration.fromSeconds(15 * 60),
    checkEvery: Duration = Duration.fromSeconds(60),
)

object HandoffKeySettings:
  /** The least overlap: twice the lifetime of a seal (one minute), so that a seal made at the end of one is verified before the other ends. */
  val MinOverlap: Duration = Duration.fromSeconds(120)

  /** Why the settings cannot be used, if they cannot, in the key names of the configuration. */
  def problem(settings: HandoffKeySettings): Option[String] =
    def positive(value: Duration) = value.compareTo(Duration.Zero) > 0
    if !positive(settings.rotateEvery) then Some("handoff-keys.rotate-every must be positive")
    else if !positive(settings.checkEvery) then Some("handoff-keys.check-every must be positive")
    else if settings.publishFor.compareTo(MinOverlap) < 0 then Some("handoff-keys.publish-for must be at least 2 minutes")
    else if settings.keepFor.compareTo(MinOverlap) < 0 then Some("handoff-keys.keep-for must be at least 2 minutes")
    else None

  val live: ZLayer[CentralConfig, Nothing, HandoffKeySettings] = ZLayer.fromFunction((config: CentralConfig) => config.handoffKeys)
