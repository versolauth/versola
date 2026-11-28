-- Moving a user from one cell to another (versolauth/versola#1051, #547 addendum 3.3), driven by central.
--
-- One row per user: a finished (`done`) or abandoned (`failed`) move is replaced by the next one, so the table is as large as
-- the number of users that were ever moved and no larger. Not a reference to `user_directory`: the user may be deleted while a
-- move is under way, and the move then has to be able to say so and clean up.
--
-- `phase`: leaving | exported | arrived | flipped | done | failed | abandoning (given up before the flip, the clean-up not finished).
-- `reason`: admin | drain | rebalance. The values a row may hold are
-- decided by central before it writes, not by the table.
CREATE TABLE user_moves (
    user_id     UUID        NOT NULL PRIMARY KEY,
    from_cell   TEXT        NOT NULL,
    to_cell     TEXT        NOT NULL,
    phase       TEXT        NOT NULL,
    started_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL,
    -- Failed attempts of the step the move is at; set back to 0 when it reaches the next phase.
    attempts    INT         NOT NULL,
    -- The closed code of the last failure (or the reason the move was abandoned), never the text of an answer.
    error       TEXT,
    reason      TEXT        NOT NULL,
    -- Nothing works on the move before this time: the settle time after the source cell was told, the backoff after a failure, and
    -- the lease of the instance that took it (it is moved forward when a row is claimed, so that another instance skips it and takes
    -- it over if the first one died).
    not_before  TIMESTAMPTZ NOT NULL,
    -- When the source cell acknowledged that the user is leaving; null until then. The phase stays `leaving` for as long as the
    -- settle time and the export take, and this is what tells the first step from the next one.
    departed_at TIMESTAMPTZ,
    -- Names this move at both cells, new at every start: the target binds the arrival to it, so that an envelope of another move
    -- (or a replayed one) is refused. The row of the next move of the user carries another.
    move_id     UUID        NOT NULL,
    -- The digest of the rows the target was last given, as the source computed it when it exported them; null until the first
    -- delivery. Before the flip the source is asked again and a different digest is delivered again.
    digest      TEXT,
    -- The instant the source judged the rows live at, fixed by the first export of the move and given back to it on every later export and
    -- on the completion: a token or a revocation that expires meanwhile is then no change of the rows. Stored with the digest it belongs to.
    live_at     TIMESTAMPTZ
);

-- What `claimDue` of the processor serves: the unfinished moves in the order it takes them (the longest overdue first), so that it
-- reads the first rows of the index and neither sorts nor looks at the finished moves, which are most of the table after a drain.
CREATE INDEX user_moves_due_idx ON user_moves (not_before, started_at, user_id) WHERE phase NOT IN ('done', 'failed');

-- Which rebalance (below) started the move; null for any other. Counted per rebalance for its progress, so the moves of one are
-- found by it; the row of a later move of the same user replaces this one and takes the attribution with it.
ALTER TABLE user_moves ADD COLUMN rebalance_id UUID;
CREATE INDEX user_moves_rebalance_idx ON user_moves (rebalance_id) WHERE rebalance_id IS NOT NULL;

-- What `countInCell` of the topology answer and the drain and the rebalance of a cell look the users of a cell up by: in the order
-- of the user id, from a given id on, with no sort. Built on a table with a row per user of the partition, which takes a moment and
-- a write lock while it runs.
CREATE INDEX user_directory_cell_idx ON user_directory (cell_id, user_id);

-- When the directory row of a user was written: a registration claims the address in central and then creates the user in its cell,
-- and a crash in between leaves a row with no user behind it. A move of such a row finds the source without the user, and central
-- releases the claim only when it is older than an hour, so that a registration in flight is never touched. The column is added
-- here and not in V1042 so that it is one change of the tables of a move; `user_directory` is created by V1042, which no release
-- contains, so the table may still be altered in the files of the unreleased migrations. DEFAULT: the insert of a claim does not name
-- it (the database's clock is the claim's), and the rows the seeder writes get the time of the seeding; it can go with the next
-- squash.
ALTER TABLE user_directory ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- Moving part of a cell: `count` users of `from_cell` to `to_cell`, or to the open cells of the partition by weight when `to_cell` is
-- null. The cell keeps its state and keeps serving. `started` is how many moves it has started so far (it is done when that is
-- `requested` and none of its moves is unfinished); the moved and failed ones are counted from `user_moves`.
-- `state`: running | done | stopped. A cell has at most one running rebalance: a unique index, so that two instances cannot both
-- record one; the rule itself (a cell that is draining has none) is central's.
CREATE TABLE cell_rebalances (
    id         UUID        NOT NULL PRIMARY KEY,
    from_cell  TEXT        NOT NULL,
    to_cell    TEXT,
    requested  INT         NOT NULL,
    started    INT         NOT NULL,
    state      TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX cell_rebalances_running_idx ON cell_rebalances (from_cell) WHERE state = 'running';
