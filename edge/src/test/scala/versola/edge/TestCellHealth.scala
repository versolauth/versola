package versola.edge

import zio.{Ref, Unsafe}

/** A [[CellHealthBook]] for a spec that builds its table outside an effect: the book's memory is made unsafely, which is allowed in a test. */
object TestCellHealth:
  def book(): CellHealthBook =
    CellHealthBook(Unsafe.unsafe(u ?=> Ref.unsafe.make(Map.empty[String, Long])(using u)))
