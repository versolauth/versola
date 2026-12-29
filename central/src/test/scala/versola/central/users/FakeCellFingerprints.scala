package versola.central.users

import versola.central.configuration.topology.CellId
import zio.{IO, Ref, UIO, ZIO}

/** What the cells say of their settings, set by the test: a cell that has no answer of its own gives `default` (every cell the same),
  * and `None` is a cell that does not answer. The comparison is the real one's: by name, a name only one of two gives is not compared. */
final class FakeCellFingerprints private (
    answers: Ref[Map[CellId, Option[Map[String, String]]]],
    forgotten: Ref[Vector[CellId]],
    default: Option[Map[String, String]],
) extends CellFingerprints:

  def set(cell: CellId, answer: Option[Map[String, String]]): UIO[Unit] = answers.update(_.updated(cell, answer))

  /** The cells [[forget]] was called for, in order. */
  def forgottenCells: UIO[Vector[CellId]] = forgotten.get

  override def forget(cell: CellId): UIO[Unit] = forgotten.update(_ :+ cell)

  private def answerOf(cell: CellId): UIO[Option[Map[String, String]]] = answers.get.map(_.getOrElse(cell, default))

  private def differing(a: Map[String, String], b: Map[String, String]): List[String] =
    a.keySet.intersect(b.keySet).filter(name => a(name) != b(name)).toList.sorted

  override def check(cells: Vector[CellId]): IO[FingerprintRefusal, Unit] =
    ZIO.foreach(cells.distinct)(cell => answerOf(cell).map(cell -> _)).flatMap: answered =>
      answered.collectFirst { case (cell, None) => cell } match
        case Some(cell) => ZIO.fail(FingerprintRefusal.Unavailable(cell))
        case None =>
          val reported = answered.flatMap(_._2)
          val names = reported.flatMap(a => reported.flatMap(differing(a, _))).distinct.sorted.toList
          ZIO.fail(FingerprintRefusal.Differ(names)).when(names.nonEmpty).unit

  override def checkAnew(cells: Vector[CellId]): IO[FingerprintRefusal, Unit] = check(cells)

  override def checkOpening(cell: CellId, peers: Vector[CellId]): IO[FingerprintRefusal, Unit] =
    answerOf(cell).flatMap:
      case None => ZIO.fail(FingerprintRefusal.Unavailable(cell))
      case Some(_) =>
        ZIO.filter(peers)(peer => answerOf(peer).map(_.isDefined)).flatMap(answering => check(cell +: answering))

  override def differences(cells: Vector[CellId]): UIO[Map[CellId, List[String]]] =
    ZIO.foreach(cells)(cell => answerOf(cell).map(cell -> _)).map: answered =>
      val reported = answered.collect { case (cell, Some(answer)) => cell -> answer }
      reported.flatMap: (cell, answer) =>
        val names = reported.filter(_._1 != cell).flatMap((_, other) => differing(answer, other)).distinct.sorted.toList
        Option.when(names.nonEmpty)(cell -> names)
      .toMap

object FakeCellFingerprints:
  private val same = Map("issuer" -> "aaaa", "passwords-secret" -> "bbbb")

  /** Every cell answers the same. */
  def agreeing: UIO[FakeCellFingerprints] =
    for
      answers <- Ref.make(Map.empty[CellId, Option[Map[String, String]]])
      forgotten <- Ref.make(Vector.empty[CellId])
    yield FakeCellFingerprints(answers, forgotten, Some(same))

  def of(settings: Map[String, String]): Map[String, String] = same ++ settings
