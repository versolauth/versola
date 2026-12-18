package versola.mockapi

import zio.test.*

/** Asserts on the precomputed table rather than on live draws: the table is built by
  * inverse-CDF stratification, so it is byte-for-byte the same on every run and these
  * assertions cannot flake in CI. The startup self-check is what exercises the sampling path.
  */
object DelaySamplerSpec extends ZIOSpecDefault:

  private val read = DelaySampler.make(MixtureWeights.read)
  private val write = DelaySampler.make(MixtureWeights.write)

  private val RelativeTolerance = 0.10

  /** The calibration verdict's tolerance is absolute (versolauth/versola#376), in milliseconds. */
  private val GateToleranceMillis = 2.0
  private val ClampMillis = 50.0
  private val ReadP90Millis = 24.238
  private val ReadMeanMillis = 10.597

  private def withinPercent(achieved: Double, target: Double, tolerance: Double): Boolean =
    math.abs(achieved - target) <= tolerance * target

  private def withinMillis(achieved: Double, target: Double): Boolean =
    math.abs(achieved - target) <= GateToleranceMillis

  private def millisAt(sampler: DelaySampler, quantile: Double): Double =
    sampler.tableQuantileMicros(quantile) / 1000.0

  private def shareOf(sampler: DelaySampler)(predicate: Int => Boolean): Double =
    (0 until sampler.size).count(i => predicate(sampler.microsAt(i))).toDouble / sampler.size

  def spec = suite("DelaySampler")(
    suite("construction")(
      test("rejects weights that do not sum to one or are negative") {
        assertTrue(
          scala.util.Try(DelaySampler.make(MixtureWeights(0.5, 0.5, 0.5))).isFailure,
          scala.util.Try(DelaySampler.make(MixtureWeights(1.2, -0.2, 0.0))).isFailure,
        )
      },
      test("targetsFor and weightsFor agree with the named constants") {
        assertTrue(
          DelaySampler.targetsFor(DelayProfile.Read) == DelaySampler.readTargets,
          DelaySampler.targetsFor(DelayProfile.Write) == DelaySampler.writeTargets,
          DelaySampler.weightsFor(DelayProfile.Read) == MixtureWeights.read,
          DelaySampler.weightsFor(DelayProfile.Write) == MixtureWeights.write,
        )
      },
    ),
    suite("table")(
      test("has the 65,536 entries the dev spec requires") {
        assertTrue(
          DelaySampler.TableSize == 65536,
          read.size == DelaySampler.TableSize,
          write.size == DelaySampler.TableSize,
        )
      },
      test("respects the 1 ms floor and the 50 ms clamp") {
        val readEntries = (0 until read.size).map(read.microsAt)
        val writeEntries = (0 until write.size).map(write.microsAt)
        assertTrue(
          readEntries.min >= 1000,
          readEntries.max <= 50000,
          writeEntries.min >= 1000,
          writeEntries.max <= 50000,
        )
      },
      test("durations agree with the microsecond entries") {
        val mismatches = (0 until read.size).count: i =>
          read.durationAt(i).toNanos != read.microsAt(i).toLong * 1000L
        assertTrue(mismatches == 0)
      },
    ),
    suite("read mixture")(
      test("table quantiles sit within 10% of the design targets") {
        val targets = DelaySampler.readTargets
        assertTrue(
          withinPercent(millisAt(read, 0.50), targets.p50Millis, RelativeTolerance),
          withinPercent(millisAt(read, 0.95), targets.p95Millis, RelativeTolerance),
          withinPercent(millisAt(read, 0.99), targets.p99Millis, RelativeTolerance),
        )
      },
      test("p50, p95 and p99 are inside the calibration gate's absolute tolerance") {
        val targets = DelaySampler.readTargets
        assertTrue(
          withinMillis(millisAt(read, 0.50), targets.p50Millis),
          withinMillis(millisAt(read, 0.95), targets.p95Millis),
          withinMillis(millisAt(read, 0.99), targets.p99Millis),
        )
      },
      test("p90 and the mean match the numbers derived from the branches") {
        assertTrue(
          withinPercent(millisAt(read, 0.90), ReadP90Millis, 0.15),
          withinPercent(read.tableMeanMicros / 1000.0, ReadMeanMillis, 0.10),
        )
      },
      test("keeps the bulk of its mass in the sub-10 ms cache branch") {
        val fastShare = shareOf(read)(_ <= 10000)
        val tailShare = shareOf(read)(_ >= 41000)
        assertTrue(fastShare > 0.66, fastShare < 0.70, tailShare > 0.02, tailShare < 0.05)
      },
    ),
    suite("write mixture")(
      test("is slower than the read mixture at every quantile that matters") {
        assertTrue(
          write.tableQuantileMicros(0.50) > read.tableQuantileMicros(0.50),
          write.tableQuantileMicros(0.95) > read.tableQuantileMicros(0.95),
          write.tableMeanMicros > read.tableMeanMicros,
        )
      },
      test("table quantiles sit within 10% of the design targets") {
        val targets = DelaySampler.writeTargets
        assertTrue(
          withinPercent(millisAt(write, 0.50), targets.p50Millis, RelativeTolerance),
          withinPercent(millisAt(write, 0.95), targets.p95Millis, RelativeTolerance),
          withinPercent(millisAt(write, 0.99), targets.p99Millis, RelativeTolerance),
        )
      },
      test("p50, p95 and p99 are inside the calibration gate's absolute tolerance") {
        val targets = DelaySampler.writeTargets
        assertTrue(
          withinMillis(millisAt(write, 0.50), targets.p50Millis),
          withinMillis(millisAt(write, 0.95), targets.p95Millis),
          withinMillis(millisAt(write, 0.99), targets.p99Millis),
          // the write p99 is a real quantile of the mixture, not the clamp value
          millisAt(write, 0.99) < ClampMillis,
        )
      },
      test("carries the heavier core-banking tail the write weights ask for") {
        val writeTail = shareOf(write)(_ >= 41000)
        val readTail = shareOf(read)(_ >= 41000)
        assertTrue(writeTail > 0.10, writeTail < 0.14, writeTail > 3 * readTail)
      },
    ),
    suite("sampling")(
      test("only ever returns values that are in the table") {
        val allowed = (0 until read.size).map(read.microsAt).toSet
        val drawn = (0 until 20000).map(_ => read.microsAt(read.drawIndex()))
        assertTrue(drawn.forall(allowed.contains), drawn.distinct.size > 1000)
      },
      test("a 1M-draw self-check passes the tolerance it is configured with") {
        val achieved = DelaySampler.sampleQuantiles(read, 1000000)
        assertTrue(
          DelaySampler.deviations(achieved, DelaySampler.readTargets, 0.10).isEmpty,
          DelaySampler
            .deviations(
              DelaySampler.sampleQuantiles(write, 1000000),
              DelaySampler.writeTargets,
              0.10,
            )
            .isEmpty,
        )
      },
      test("reports the quantiles that miss an unattainable target") {
        val achieved = DelaySampler.sampleQuantiles(read, 100000)
        // The p95 target is what the draws themselves achieved: sampling is random, and a fixed 30 ms sat
        // on the edge of the 10% tolerance, so some runs counted it as a miss too and reported three.
        val impossible = QuantileTargets(p50Millis = 1.0, p95Millis = achieved.p95Millis, p99Millis = 1.0)
        val failures = DelaySampler.deviations(achieved, impossible, 0.10)
        assertTrue(
          failures.size == 2,
          failures.exists(_.startsWith("p50")),
          failures.exists(_.startsWith("p99")),
        )
      },
    ),
  )
