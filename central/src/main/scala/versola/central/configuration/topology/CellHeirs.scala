package versola.central.configuration.topology

/** Which cell takes over the answers of a cell that is deleted (`DELETE /configuration/cells`, versolauth/versola#557): the tombstones it keeps for
  * what it sent away are copied to a cell of the same partition, because the cells of a partition share the secrets the tombstones are keyed
  * with ([[versola.central.users.CellFingerprints]]) and a cell of another partition would not know the tokens.
  */
object CellHeirs:

  /** The cells that may be the heir of `cell`, in the order they are preferred: those of its partition but itself and those that are being retired
    * themselves (`retiring` are the cells a retirement is under way for), open ones first (the heaviest first, they are the ones that will go on
    * serving), then closed ones, then draining ones (which will be retired in turn), each by id. A cell whose region is not known is in no
    * partition, and so has none. */
  def candidates(cell: CellRecord, cells: Vector[CellRecord], regions: Vector[RegionRecord], retiring: Set[CellId]): Vector[CellRecord] =
    val partitionOf = regions.map(region => region.id -> region.partitionId).toMap
    partitionOf.get(cell.regionId) match
      case None => Vector.empty
      case Some(partition) =>
        def rank(other: CellRecord): Int = other.state match
          case CellState.Open => 0
          case CellState.Closed => 1
          case CellState.Draining => 2
        cells
          .filter(other => other.id != cell.id && !retiring.contains(other.id) && partitionOf.get(other.regionId).contains(partition))
          .sortBy(other => (rank(other), -other.weight, other.id: String))

  /** The heir: the one `requested`, which has to be a cell of the partition that is not being retired, or the first of [[candidates]]; none when the
    * partition has no other cell (and none was asked for: asking for one is a request that cannot be met). */
  def choose(
      cell: CellRecord,
      cells: Vector[CellRecord],
      regions: Vector[RegionRecord],
      retiring: Set[CellId],
      requested: Option[CellId],
  ): Either[TopologyError, Option[CellId]] =
    val eligible = candidates(cell, cells, regions, retiring)
    requested match
      case None => Right(eligible.headOption.map(_.id))
      case Some(named) if named == cell.id => Left(TopologyError.Invalid(s"cell '${cell.id}' cannot be its own heir"))
      case Some(named) if eligible.exists(_.id == named) => Right(Some(named))
      case Some(named) if retiring.contains(named) => Left(TopologyError.Conflict(s"cell '$named' is being retired itself and cannot be an heir"))
      case Some(named) if cells.exists(_.id == named) => Left(TopologyError.Invalid(s"cell '$named' is not in the partition of cell '${cell.id}'"))
      case Some(named) => Left(TopologyError.Invalid(s"cell '$named' does not exist"))
