-- The cells a user left (versolauth/versola#557): `auth`'s audit log does not travel with a user that is moved, so what happened to the
-- user in a cell before the move stays in that cell's database until its retention ends. Central names those cells here, to read the
-- user's audit from them as well as from the cell that holds the user now, and to warn before a cell that still holds such history is
-- deleted.
--
-- One row per completed departure, written in the transaction that flips the move (`UserMoveRepository.flip`), so a flipped move always
-- has its row. `user_moves` cannot serve: it keeps one row per user, and a later move replaces the earlier one. Not a reference to
-- `user_directory` or to `cells`: a deleted user and a deleted cell keep their history in the cell's database until the retention ends,
-- and the rows say so until they expire.
--
-- A row is of use for as long as the audit retention (7 days) and is deleted in bounded batches by the background job of the moves
-- once `left_at` is older than that, so the table holds the departures of the last retention and no more.
CREATE TABLE user_former_cells (
    user_id UUID        NOT NULL,
    cell_id TEXT        NOT NULL,
    left_at TIMESTAMPTZ NOT NULL
);

-- What the report of one user reads: the cells they left, newest first. A departure is one row, so this is also the uniqueness of it.
CREATE UNIQUE INDEX user_former_cells_user_idx ON user_former_cells (user_id, left_at, cell_id);

-- What the deletion of a cell reads: who left it since an instant, and when the last one did.
CREATE INDEX user_former_cells_cell_idx ON user_former_cells (cell_id, left_at);

-- What the pruning reads: the oldest rows first, with no sort.
CREATE INDEX user_former_cells_left_idx ON user_former_cells (left_at);
