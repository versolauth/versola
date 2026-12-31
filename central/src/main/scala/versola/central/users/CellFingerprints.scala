package versola.central.users

import versola.central.configuration.topology.CellId
import zio.{Clock, Duration, IO, Ref, UIO, URLayer, ZIO, ZLayer, durationInt}

import java.time.Instant

/** Why two cells may not exchange a user (or one may not take users): a closed set. */
enum FingerprintRefusal:
  /** The cells answered, and the named settings (the keys of the fingerprints they both gave) are not the same. */
  case Differ(settings: List[String])

  /** A cell did not answer: its settings are not known, and a move or an opening that depends on them is not started (fail closed). */
  case Unavailable(cell: CellId)

/** Whether the cells of a partition agree on what a user's rows depend on (the secrets that sign and key them, the hashing of a
  * password, the issuer): a user moved between cells that differ in it would arrive unable to sign in, or with tokens that do not
  * verify. Each cell reports one opaque fingerprint by name (`GET /cell/fingerprints`), which central compares by name and never reads;
  * a name only one of two cells reports is not compared (it is not guessed to be different, or the same).
  *
  * A cell's answer is kept for [[CellFingerprints.CacheTtl]], so that a drain does not ask once per user; one that failed is kept for
  * [[CellFingerprints.FailureTtl]] only, so that a cell that was repaired is believed soon. What an operator asks for by hand (one
  * user's move, the opening of a cell) is rare and asks the cells anew: a cell restarted with other secrets a moment ago is refused at
  * once, and one that was repaired is accepted at once.
  */
trait CellFingerprints:
  /** Nothing when each of `cells` answered and they agree; otherwise [[FingerprintRefusal.Unavailable]] for the first that did not
    * answer, or [[FingerprintRefusal.Differ]] with the names in which any two of them differ. */
  def check(cells: Vector[CellId]): IO[FingerprintRefusal, Unit]

  /** [[check]], by what each of `cells` answers now and not by what it answered within [[CellFingerprints.CacheTtl]]. */
  def checkAnew(cells: Vector[CellId]): IO[FingerprintRefusal, Unit]

  /** `cell` is to take users: it must answer, and agree with every other of `peers` that answers (one that does not answer says
    * nothing and is left out). Every one of them is asked anew. */
  def checkOpening(cell: CellId, peers: Vector[CellId]): IO[FingerprintRefusal, Unit]

  /** For each of `cells` that answers and differs from another one that answers: the names it differs in. A cell that does not answer
    * is neither listed nor compared. Never fails. */
  def differences(cells: Vector[CellId]): UIO[Map[CellId, List[String]]]

  /** What `cell` answered is not believed any more: the next [[check]] asks it anew. For a cell that stopped answering what it is sent
    * (an arrival that timed out), so that it is given no further users until it answers again. */
  def forget(cell: CellId): UIO[Unit]

object CellFingerprints:
  /** How long a cell's answer is believed. */
  val CacheTtl: Duration = 60.seconds

  /** How long a cell's failure to answer is remembered, so that a down cell is not asked by every pass of the drain. */
  val FailureTtl: Duration = 5.seconds

  /** How long a cell is given to answer. */
  val AnswerTimeout: Duration = 3.seconds

  val live: URLayer[AuthClient, CellFingerprints] =
    ZLayer:
      for
        client <- ZIO.service[AuthClient]
        cache <- Ref.make(Map.empty[CellId, Entry])
      yield Impl(client, cache)

  /** What was learned of a cell, and until when it is believed. */
  private[users] case class Entry(until: Instant, answer: Option[Map[String, String]])

  /** The names, sorted, in which the two answers give different values; a name only one gives is not one of them. */
  private[users] def differing(a: Map[String, String], b: Map[String, String]): List[String] =
    a.keySet.intersect(b.keySet).filter(name => a(name) != b(name)).toList.sorted

  private[users] class Impl(client: AuthClient, cache: Ref[Map[CellId, Entry]]) extends CellFingerprints:

    /** The answer of `cell`, from the cache while it is believed and `anew` does not ask past it; `None` when it did not answer. What
      * a cell answers anew is remembered like any other answer. */
    private def answerOf(cell: CellId, anew: Boolean): UIO[Option[Map[String, String]]] =
      for
        now <- Clock.instant
        known <- if anew then ZIO.none else cache.get.map(_.get(cell).filter(entry => entry.until.isAfter(now)))
        entry <- known match
          case Some(entry) => ZIO.succeed(entry)
          case None =>
            client.fingerprints(cell).timeout(AnswerTimeout)
              .catchAllCause(cause => ZIO.logWarningCause(s"cell '$cell' did not report its fingerprints", cause).as(None))
              .flatMap: answer =>
                val entry = Entry(until = now.plus(if answer.isDefined then CacheTtl else FailureTtl), answer = answer)
                cache.update(_.updated(cell, entry)).as(entry)
      yield entry.answer

    private def answersOf(cells: Vector[CellId], anew: Boolean = false): UIO[Vector[(CellId, Option[Map[String, String]])]] =
      ZIO.foreachPar(cells.distinct)(cell => answerOf(cell, anew).map(cell -> _))

    override def check(cells: Vector[CellId]): IO[FingerprintRefusal, Unit] = checked(cells, anew = false)

    override def checkAnew(cells: Vector[CellId]): IO[FingerprintRefusal, Unit] = checked(cells, anew = true)

    private def checked(cells: Vector[CellId], anew: Boolean): IO[FingerprintRefusal, Unit] =
      answersOf(cells, anew).flatMap: answers =>
        answers.collectFirst { case (cell, None) => cell } match
          case Some(cell) => ZIO.fail(FingerprintRefusal.Unavailable(cell))
          case None => refuseDifferences(answers.collect { case (cell, Some(answer)) => cell -> answer })

    override def checkOpening(cell: CellId, peers: Vector[CellId]): IO[FingerprintRefusal, Unit] =
      answersOf((cell +: peers).distinct, anew = true).flatMap: answers =>
        answers.collectFirst { case (`cell`, None) => cell } match
          case Some(unavailable) => ZIO.fail(FingerprintRefusal.Unavailable(unavailable))
          case None => refuseDifferences(answers.collect { case (id, Some(answer)) => id -> answer })

    private def refuseDifferences(answers: Vector[(CellId, Map[String, String])]): IO[FingerprintRefusal, Unit] =
      val names = answers.flatMap(entry => answers.flatMap(other => differing(entry._2, other._2))).distinct.sorted
      ZIO.fail(FingerprintRefusal.Differ(names.toList)).when(names.nonEmpty).unit

    override def forget(cell: CellId): UIO[Unit] = cache.update(_ - cell)

    override def differences(cells: Vector[CellId]): UIO[Map[CellId, List[String]]] =
      answersOf(cells).map: answers =>
        val answered = answers.collect { case (cell, Some(answer)) => cell -> answer }
        answered.flatMap: (cell, answer) =>
          val names = answered.filter(_._1 != cell).flatMap((_, other) => differing(answer, other)).distinct.sorted.toList
          Option.when(names.nonEmpty)(cell -> names)
        .toMap
