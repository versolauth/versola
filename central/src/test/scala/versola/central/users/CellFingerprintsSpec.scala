package versola.central.users

import org.scalamock.stubs.ZIOStubs
import versola.central.configuration.topology.CellId
import zio.*
import zio.test.*

/** Whether two cells agree on what a user's rows depend on: compared by name, never by reading a value; a cell that does not answer is
  * not guessed at; an answer is remembered for a minute and a failure for a few seconds. */
object CellFingerprintsSpec extends ZIOSpecDefault, ZIOStubs:

  private val kz1 = CellId("kz-1")
  private val kz2 = CellId("kz-2")
  private val kz3 = CellId("kz-3")
  private val alike = Map("issuer" -> "aa", "passwords-secret" -> "bb", "password-hashing" -> "cc")

  private def fixture(answer: CellId => Task[Map[String, String]]) =
    for
      client = stub[AuthClient]
      _ <- client.fingerprints.returnsZIO(answer)
      cache <- Ref.make(Map.empty[CellId, CellFingerprints.Entry])
    yield (client, CellFingerprints.Impl(client, cache))

  private def failing = ZIO.fail(AuthClient.CellRefused(503, None))

  def spec = suite("CellFingerprints")(
    suite("check")(
      test("cells that give the same fingerprints agree") {
        for
          (client, fingerprints) <- fixture(_ => ZIO.succeed(alike))
          result <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(result.isRight, client.fingerprints.calls.toSet == Set(kz1, kz2))
      },
      test("cells that differ are refused with the names in which they differ, sorted, and never a value") {
        for
          (_, fingerprints) <- fixture(cell => ZIO.succeed(if cell == kz1 then alike else alike ++ Map("issuer" -> "zz", "passwords-secret" -> "yy")))
          result <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(result == Left(FingerprintRefusal.Differ(List("issuer", "passwords-secret"))))
      },
      test("a name only one of the cells gives is not compared: it is not guessed to differ") {
        for
          (_, fingerprints) <- fixture(cell => ZIO.succeed(if cell == kz1 then alike + ("mutual-tls-external-url" -> "dd") else alike))
          result <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(result.isRight)
      },
      test("a cell that does not answer is refused as unavailable, and not as agreeing with the other") {
        for
          (_, fingerprints) <- fixture(cell => if cell == kz2 then failing else ZIO.succeed(alike))
          result <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(result == Left(FingerprintRefusal.Unavailable(kz2)))
      },
      test("a cell that is not registered is unavailable too") {
        for
          (_, fingerprints) <- fixture(cell => ZIO.fail(AuthClient.CellNotRegistered(cell)))
          result <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(result.left.exists(_.isInstanceOf[FingerprintRefusal.Unavailable]))
      },
      test("a cell that was forgotten is asked anew by the next check, and one that is now silent is unavailable") {
        for
          silent <- Ref.make(false)
          (client, fingerprints) <- fixture(_ => ZIO.ifZIO(silent.get)(failing, ZIO.succeed(alike)))
          _ <- fingerprints.check(Vector(kz1, kz2))
          _ <- silent.set(true)
          believed <- fingerprints.check(Vector(kz1, kz2)).either
          _ <- fingerprints.forget(kz2)
          asked <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(
          believed.isRight,
          asked == Left(FingerprintRefusal.Unavailable(kz2)),
          client.fingerprints.calls == List(kz1, kz2, kz2) || client.fingerprints.calls == List(kz2, kz1, kz2),
        )
      },
      test("a cell that stays silent is unavailable after the time it is given, and is not waited for longer") {
        for
          (_, fingerprints) <- fixture(_ => ZIO.never)
          fiber <- fingerprints.check(Vector(kz1, kz2)).either.fork
          _ <- TestClock.adjust(CellFingerprints.AnswerTimeout + 1.second)
          result <- fiber.join
        yield assertTrue(result.left.exists(_.isInstanceOf[FingerprintRefusal.Unavailable]))
      },
    ),
    suite("the cache")(
      test("an answer is asked for once in a minute, however many checks are made, and again after it") {
        for
          (client, fingerprints) <- fixture(_ => ZIO.succeed(alike))
          _ <- ZIO.foreachDiscard(1 to 10)(_ => fingerprints.check(Vector(kz1, kz2)))
          afterMany = client.fingerprints.calls.size
          _ <- TestClock.adjust(CellFingerprints.CacheTtl.minus(1.second))
          _ <- fingerprints.check(Vector(kz1, kz2))
          stillCached = client.fingerprints.calls.size
          _ <- TestClock.adjust(2.seconds)
          _ <- fingerprints.check(Vector(kz1, kz2))
        yield assertTrue(afterMany == 2, stillCached == 2, client.fingerprints.calls.size == 4)
      },
      test("a failure is remembered for seconds only, so that a cell that was repaired is believed at once after that") {
        for
          up <- Ref.make(false)
          (client, fingerprints) <- fixture(_ => up.get.flatMap(if _ then ZIO.succeed(alike) else failing))
          first <- fingerprints.check(Vector(kz1, kz2)).either
          sameSecond <- fingerprints.check(Vector(kz1, kz2)).either
          _ <- up.set(true)
          early <- fingerprints.check(Vector(kz1, kz2)).either
          _ <- TestClock.adjust(CellFingerprints.FailureTtl + 1.second)
          later <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(first.isLeft, sameSecond.isLeft, early.isLeft, later.isRight, CellFingerprints.FailureTtl < CellFingerprints.CacheTtl)
      },
      test("a refusal because the cells differ is not kept longer than the answers it was made of") {
        for
          changed <- Ref.make(false)
          (_, fingerprints) <- fixture(cell =>
            changed.get.map(now => if cell == kz2 && !now then alike + ("issuer" -> "zz") else alike),
          )
          before <- fingerprints.check(Vector(kz1, kz2)).either
          _ <- changed.set(true)
          _ <- TestClock.adjust(CellFingerprints.CacheTtl + 1.second)
          after <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(before.isLeft, after.isRight)
      },
    ),
    suite("checkOpening")(
      test("a cell that answers and agrees with the peers that answer may be opened, and a peer that does not answer is left out") {
        for
          (_, fingerprints) <- fixture(cell => if cell == kz3 then failing else ZIO.succeed(alike))
          result <- fingerprints.checkOpening(kz1, Vector(kz2, kz3)).either
        yield assertTrue(result.isRight)
      },
      test("a cell that does not answer is not opened, whatever its peers say") {
        for
          (_, fingerprints) <- fixture(cell => if cell == kz1 then failing else ZIO.succeed(alike))
          result <- fingerprints.checkOpening(kz1, Vector(kz2)).either
        yield assertTrue(result == Left(FingerprintRefusal.Unavailable(kz1)))
      },
      test("a cell that differs from a peer that answers is not opened, with the names") {
        for
          (_, fingerprints) <- fixture(cell => ZIO.succeed(if cell == kz1 then alike else alike + ("password-hashing" -> "zz")))
          result <- fingerprints.checkOpening(kz1, Vector(kz2, kz3)).either
        yield assertTrue(result == Left(FingerprintRefusal.Differ(List("password-hashing"))))
      },
      test("a cell with no peer is opened when it answers") {
        for
          (_, fingerprints) <- fixture(_ => ZIO.succeed(alike))
          result <- fingerprints.checkOpening(kz1, Vector.empty).either
        yield assertTrue(result.isRight)
      },
      test("a cell that was restarted with other settings is not opened by what it answered a moment ago, and is once it is repaired") {
        for
          answers <- Ref.make(alike)
          (_, fingerprints) <- fixture(cell => if cell == kz1 then answers.get else ZIO.succeed(alike))
          before <- fingerprints.checkOpening(kz1, Vector(kz2)).either
          _ <- answers.set(alike + ("passwords-secret" -> "zz"))
          changed <- fingerprints.checkOpening(kz1, Vector(kz2)).either
          _ <- answers.set(alike)
          repaired <- fingerprints.checkOpening(kz1, Vector(kz2)).either
        yield assertTrue(before.isRight, changed == Left(FingerprintRefusal.Differ(List("passwords-secret"))), repaired.isRight)
      },
    ),
    suite("checkAnew")(
      test("asks every cell again, whatever was answered within the minute, and the cached check then sees the same answer") {
        for
          answers <- Ref.make(alike)
          (client, fingerprints) <- fixture(cell => if cell == kz2 then answers.get else ZIO.succeed(alike))
          cached <- fingerprints.check(Vector(kz1, kz2)).either
          _ <- answers.set(alike + ("passwords-secret" -> "zz"))
          stale <- fingerprints.check(Vector(kz1, kz2)).either
          anew <- fingerprints.checkAnew(Vector(kz1, kz2)).either
          after <- fingerprints.check(Vector(kz1, kz2)).either
        yield assertTrue(
          cached.isRight,
          stale.isRight,
          anew == Left(FingerprintRefusal.Differ(List("passwords-secret"))),
          after == Left(FingerprintRefusal.Differ(List("passwords-secret"))),
          client.fingerprints.calls.size == 4,
        )
      },
      test("a cell that does not answer now is unavailable, though it answered within the minute") {
        for
          down <- Ref.make(false)
          (_, fingerprints) <- fixture(cell => ZIO.ifZIO(down.get.map(_ && cell == kz2))(failing, ZIO.succeed(alike)))
          _ <- fingerprints.check(Vector(kz1, kz2))
          _ <- down.set(true)
          result <- fingerprints.checkAnew(Vector(kz1, kz2)).either
        yield assertTrue(result == Left(FingerprintRefusal.Unavailable(kz2)))
      },
    ),
    suite("differences")(
      test("each cell that differs from another is listed with the names, one that agrees or does not answer is not") {
        for
          (_, fingerprints) <- fixture(cell =>
            if cell == kz3 then failing else ZIO.succeed(if cell == kz2 then alike + ("issuer" -> "zz") else alike),
          )
          result <- fingerprints.differences(Vector(kz1, kz2, kz3))
        yield assertTrue(result == Map(kz1 -> List("issuer"), kz2 -> List("issuer")))
      },
      test("cells that all agree have none, and nothing fails when none answers") {
        for
          (_, agreeing) <- fixture(_ => ZIO.succeed(alike))
          (_, silent) <- fixture(_ => failing)
          same <- agreeing.differences(Vector(kz1, kz2))
          none <- silent.differences(Vector(kz1, kz2))
        yield assertTrue(same.isEmpty, none.isEmpty)
      },
    ),
  ) @@ TestAspect.silentLogging
