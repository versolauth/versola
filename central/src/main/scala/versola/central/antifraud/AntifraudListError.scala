package versola.central.antifraud

import versola.central.configuration.topology.CellId

/** Why what the admin asked is not done. */
enum AntifraudListError:
  /** The entry, the settings or a parameter is not valid; the reason, which is auth's for what auth checks. */
  case Invalid(message: String)

  /** There is no such entry. */
  case NotFound

  /** The request is outside the caller's scope (an entry of another tenant, a tenant admin on a global one). */
  case Forbidden(message: String)

  /** The settings are no longer at the version the change was made on; `current` is the version they are at now. */
  case StaleVersion(message: String, current: Option[Long])

  /** What was asked needs the answer of every cell, and `cells` did not give theirs. `applied` are the cells that did what was
    * asked all the same (a reset of the counters, which each cell does for itself); empty where nothing is done until all answer. */
  case CellUnavailable(cells: List[CellId], applied: List[CellId])
