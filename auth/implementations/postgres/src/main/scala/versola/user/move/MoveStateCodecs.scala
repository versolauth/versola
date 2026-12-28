package versola.user.move

import com.augustnagro.magnum.DbCodec
import versola.user.move.UserMoveRepository.ArrivalEvent

/** The states of a departure and of an arrival as their columns store them. A value this build does not know fails the read: a row another
  * build wrote is never read as "not leaving", or as an arrival that may be replaced. */
object MoveStateCodecs:
  private def stored[A](what: String, parse: String => Option[A], value: A => String): DbCodec[A] =
    DbCodec.StringCodec.biMap(text => parse(text).getOrElse(throw IllegalStateException(s"unknown $what")), value)

  given DbCodec[DepartureState] = stored("departure state", DepartureState.parse, _.value)
  given DbCodec[ArrivalState] = stored("arrival state", ArrivalState.parse, _.value)
  given DbCodec[ArrivalEvent] = stored("arrival event", ArrivalEvent.parse, _.value)
