-- When an operator ordered the users of a deleted cell to be released from the directory: the users the directory still places in a cell that was
-- deleted as lost (their database is gone), whose identifiers stay taken until then. Null until it is ordered, and never set by anything but that
-- order: the release cannot be undone, so it is not started by the deletion itself. The rows are released in the background, in batches
-- (UserMoveRepository.releaseOrphans), for the cells that have this set.
ALTER TABLE retired_cells ADD COLUMN release_ordered_at TIMESTAMPTZ;
