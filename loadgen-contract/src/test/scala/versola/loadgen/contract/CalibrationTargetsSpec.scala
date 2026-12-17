package versola.loadgen.contract

import versola.loadgen.config.{CalibrationConfig, LoadgenConfigSpec}
import versola.mockapi.{DelaySampler, QuantileTargets}
import zio.Duration
import zio.test.*

/** Loadgen's calibration gate is configured with the quantiles the mock backend's delay sampler is
  * built to (versolauth/versola#376). Loadgen does not depend on mockapi, so the worked example
  * carries a copy; this is what notices when the two part.
  */
object CalibrationTargetsSpec extends ZIOSpecDefault:

  private def millis(duration: Duration): Double = duration.toNanos / 1_000_000.0

  private def decoded(profile: CalibrationConfig => (Duration, Duration), targets: QuantileTargets) =
    LoadgenConfigSpec
      .decodeCalibration(LoadgenConfigSpec.calibration)
      .map(_.calibration.map(profile).map((p50, p99) => (millis(p50), millis(p99))) -> (targets.p50Millis, targets.p99Millis))

  def spec = suite("calibration targets")(
    test("the read targets of the worked example are DelaySampler's") {
      decoded(c => (c.read.p50, c.read.p99), DelaySampler.readTargets).map: (configured, sampler) =>
        assertTrue(configured == Some(sampler))
    },
    test("the write targets of the worked example are DelaySampler's") {
      decoded(c => (c.write.p50, c.write.p99), DelaySampler.writeTargets).map: (configured, sampler) =>
        assertTrue(configured == Some(sampler))
    },
  )
