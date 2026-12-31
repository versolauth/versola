-- What one cell applies in place of the stored antifraud settings, for the limits that belong to a cell: the velocity limits by
-- address (`ip`, `asn`, `prefix`) and the SMS limits. A cell without a row applies the settings as they are. The row is
-- the part of the settings the operator overrides, with a key for each (a part that is not named is the settings'); central
-- puts it into the settings it answers the cell's sync with, so the cell needs no notion of an override.
--
-- Not a version of its own: a cell compares what it was answered with what it holds (AntifraudPolicySync), so a change here
-- reaches that cell on its next poll and leaves the others as they are.
--
-- The row goes with its cell.
CREATE TABLE antifraud_cell_limits (
    cell_id    TEXT        NOT NULL PRIMARY KEY REFERENCES cells (id) ON DELETE CASCADE,
    limits     JSONB       NOT NULL,
    updated_by TEXT        NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
