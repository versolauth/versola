package versola.user.move

import versola.user.model.UserId
import zio.test.*
import zio.{IO, Task}

/** The state a departure can be in that no repository method puts a user in by itself: `leaving` with the rows still there, and `moved` with
  * the rows still there (the completion of a move deletes them). A storage's runner writes them. */
trait DepartureFixtures:
  def leaving(userId: UserId): Task[Unit]

  def moved(userId: UserId, cell: String): Task[Unit]

/** What every write of a user's rows is held to (versolauth/versola#1051): once the user is `leaving` it is refused with [[DepartureRefusal.Leaving]], once they
  * are `moved` with [[DepartureRefusal.Moved]] and the cell, and in both cases nothing is written; with no departure it is written. */
object FencedWrites:
  /** A value as it reads, with the arrays the rows hold (keys, MACs, public keys) compared by their content: a record is equal to itself
    * read again. */
  private def content(value: Any): Any = value match
    case array: Array[?] => array.toList.map(content)
    case map: Map[?, ?] => map.map((key, entry) => content(key) -> content(entry))
    case iterable: Iterable[?] => iterable.toList.map(content)
    case option: Option[?] => option.map(content)
    case product: Product => (product.productPrefix, product.productIterator.map(content).toList)
    case other => other

  /** The three cases of one write. `arrange` puts the rows the write acts on in place, `write` is the call, `snapshot` reads whatever the
  * call changes, so that "nothing is written" is the snapshot being what it was and "written" is it not being. */
  def cases(label: String, fixtures: DepartureFixtures, userId: UserId)(
      arrange: IO[Any, Any],
      write: IO[Any, Any],
      snapshot: Task[Any],
  ): List[Spec[Any, Any]] =
    List(
      test(s"$label: refused while the user is leaving, and nothing is written") {
        for
          _ <- arrange
          before <- snapshot
          _ <- fixtures.leaving(userId)
          result <- write.either
          after <- snapshot
        yield assertTrue(result == Left(DepartureRefusal.Leaving), content(before) == content(after))
      },
      test(s"$label: refused with the cell once the user has moved, and nothing is written") {
        for
          _ <- arrange
          before <- snapshot
          _ <- fixtures.moved(userId, "kz-2")
          result <- write.either
          after <- snapshot
        yield assertTrue(result == Left(DepartureRefusal.Moved("kz-2")), content(before) == content(after))
      },
      test(s"$label: written when the user has no departure") {
        for
          _ <- arrange
          before <- snapshot
          result <- write.either
          after <- snapshot
        yield assertTrue(result.isRight, content(before) != content(after))
      },
    )
