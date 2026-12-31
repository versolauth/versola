package versola.central.users

import zio.{Duration, Queue, UIO, ULayer, ZLayer}

/** Wake-ups between the two loops that drive moves of users between cells, so that neither waits for its poll interval when the other has just
  * made work for it (versolauth/versola#1051, #557): the drain loop ([[CellDrain]]) starts a move and the processor ([[UserMoveProcessor]]) takes it at
  * once, the processor ends a move and the drain loop fills the slot it freed at once. A signal says only "look now": what to do is read from the database,
  * which is the truth on every instance, so a lost or surplus signal changes nothing but a delay of at most the poll interval, and a signal on one
  * instance is no business of another (a replica that is not signalled finds the work at its next poll, and the caps are enforced in the database).
  * Signals that arrive while a loop is working are coalesced into one.
  */
trait MoveSignals:
  /** A move was started, or the processor has capacity again: the processor is to look for due moves now. */
  def workDue: UIO[Unit]

  /** Returns when [[workDue]] was called since the last return, or after `upTo`, whichever is first. */
  def awaitWorkDue(upTo: Duration): UIO[Unit]

  /** A move ended, so a slot of its cell is free: the drain loop is to start the next candidate now. */
  def slotFreed: UIO[Unit]

  /** Returns when [[slotFreed]] was called since the last return, or after `upTo`, whichever is first. */
  def awaitSlotFreed(upTo: Duration): UIO[Unit]

object MoveSignals:
  val live: ULayer[MoveSignals] = ZLayer.fromZIO(make)

  def make: UIO[MoveSignals] =
    for
      work <- Queue.sliding[Unit](1)
      slots <- Queue.sliding[Unit](1)
    yield new MoveSignals:
      override def workDue: UIO[Unit] = work.offer(()).unit
      override def awaitWorkDue(upTo: Duration): UIO[Unit] = work.take.timeout(upTo).unit
      override def slotFreed: UIO[Unit] = slots.offer(()).unit
      override def awaitSlotFreed(upTo: Duration): UIO[Unit] = slots.take.timeout(upTo).unit
