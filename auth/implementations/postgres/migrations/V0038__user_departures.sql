-- Users moving to another cell, and what is left of the ones that moved (versolauth/versola#1051).
--
-- A cell that is emptied or rebalanced hands a user to another cell: central starts the move, this cell marks the user
-- `leaving` (every request that would read or change the user is then answered "temporarily unavailable"), the user's rows are
-- exported to the new cell, and once central names the new cell the old one completes the move: the rows are deleted and the
-- user is `moved`. The rules (which state follows which) are in the code, not here.
CREATE TABLE user_departures (
    user_id UUID PRIMARY KEY,
    -- The cell the user is going to, as central named it. Not a reference: cells are not rows of this database.
    to_cell TEXT NOT NULL,
    -- The id central gave the move: a repeat of the same move is accepted, another one is refused while this departure stands, and
    -- the export carries it, so that an arrival can be bound to the move it belongs to.
    move_id UUID NOT NULL,
    -- `leaving` or `moved`.
    state TEXT NOT NULL,
    -- When the user was marked, and when the move was completed.
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    -- The audit event `user.moved_out` that the completion owes, as JSON (what changed after the export and what was left out): written in the
    -- transaction of the completion and cleared once the event is recorded, so that a completion that is repeated after a failure between
    -- the two still records it, and one that was recorded is not recorded again. NULL: nothing is owed.
    moved_out_audit TEXT
);

-- The two states are read by their own partial index: the departures that are leaving (few), and the moved ones by when (the view of the
-- departures in memory, the summary, the walk of the tombstones). Rows of moved users stay in the table, and grow with every user that moves.
CREATE INDEX user_departures_leaving_idx ON user_departures (user_id) WHERE state = 'leaving';
CREATE INDEX user_departures_moved_at_idx ON user_departures (at) WHERE state = 'moved';

-- What is left of a moved user's refresh tokens, so that a token presented here later is answered `moved` and not
-- `invalid_grant`: the id is the MAC of the token (the key of `refresh_tokens`), nothing of the token itself. A row is
-- of no use past `expires_at`, which is also what the cleanup of expired rows reads.
CREATE TABLE departed_refresh_tokens (
    id BYTEA PRIMARY KEY,
    to_cell TEXT NOT NULL,
    -- The client the token was issued to: `moved` is answered only to that client, any other is told what it is told for a token
    -- that does not exist.
    client_id TEXT NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    -- When the token left this cell (the completion of its user's move). A cell that is retired hands its tombstones to an heir, which
    -- may hold one of its own for the same token (a token that went on, X to Y to H to Z): the later move is the better knowledge, so an
    -- imported tombstone replaces a stored one only when this is later in it.
    moved_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX departed_refresh_tokens_expires_at_idx ON departed_refresh_tokens (expires_at);

-- What is left of a moved user's browser sessions, so that a request whose session cookie names one is answered `moved` and the edge in
-- front of the cells sends it to the cell the session went to: the id is the key of `sso_sessions` (the MAC of the cookie's secret), nothing
-- of the cookie itself. A row is of no use past `expires_at`, the session's absolute expiry, which is also what the cleanup reads. It is
-- written only for a session that travelled, and answered only to a request that presents the cookie, which is the secret.
CREATE TABLE departed_sessions (
    id BYTEA PRIMARY KEY,
    -- The session's public id (the `sid` of its ID tokens): an RP-initiated logout that carries only an `id_token_hint` names the session by it.
    -- The id token is the secret that answer is given for, so the column is read only for a hint this cell has verified.
    public_id TEXT NOT NULL,
    to_cell TEXT NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    -- When the session left this cell; see `departed_refresh_tokens.moved_at`.
    moved_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX departed_sessions_expires_at_idx ON departed_sessions (expires_at);
CREATE INDEX departed_sessions_public_id_idx ON departed_sessions (public_id);

-- Where the users of a cell that was retired went (the cell's tombstones handed to an heir cell, `POST /cell/tombstones/import`): the
-- heir answers `moved` for what is asked about a user of the deleted cell by the user id (an access token the deleted cell issued, a
-- `/userinfo`, `/introspect` or `/revoke` call for it), as the deleted cell did from its `user_departures` rows. Written only by the
-- import, and only for a user that is not here; a user that arrives here later removes its row. `expires_at` is the end of the longest
-- access token the deleted cell could have issued before the move, after which nothing asks for the user by that token and the row is
-- removed by the hourly cleanup.
CREATE TABLE departed_users (
    user_id UUID PRIMARY KEY,
    to_cell TEXT NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX departed_users_expires_at_idx ON departed_users (expires_at);

-- A user that arrived from another cell, and the move that brought them: an envelope is acted on only for the move it was made for,
-- and a move id that was seen is not taken again (a replay of an old envelope must not resurrect or overwrite anything). The row
-- stays when the user is deleted or moves on, and is removed by the hourly cleanup once it is a day old and the user is not here.
CREATE TABLE user_arrivals (
    user_id UUID PRIMARY KEY,
    move_id UUID NOT NULL,
    -- The cell that sealed the envelope.
    from_cell TEXT NOT NULL,
    -- `pending` (the rows are here, the directory still names the other cell) or `kept` (central flipped the directory).
    state TEXT NOT NULL,
    -- When the rows were written, or last replaced, or kept.
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    -- The audit event this arrival owes, `moved_in` (the rows were written) or `discarded` (they were removed): set with the change, cleared
    -- once the event is recorded, so that a request repeated after a failure between the two still records it and a recorded one is not recorded
    -- again. NULL: nothing is owed (and for an arrival that was discarded before it ever arrived).
    audit_owed TEXT
);

CREATE INDEX user_arrivals_at_idx ON user_arrivals (at);

-- A user who moves takes with them what refuses their tokens in this cell (versolauth/versola#1051): a token revoked here and
-- presented to the cell they moved to must not be honoured there for the rest of its life. So a revocation names the user it
-- concerns when the writer knew one: `jti:` (the owner of the access token), `fam:` and `sid:` (the user of the family or the
-- session) and `sub:` (the user itself). NULL for a revocation of a token that has no user (a client's own token) and for the rows
-- written before this column: those expire within one access token lifetime and do not travel. Nullable and unnamed by the
-- previous release's inserts, which therefore keep working on this schema.
ALTER TABLE auth_revocations ADD COLUMN user_id UUID;

-- What the export reads: the unexpired revocations of one user.
CREATE INDEX auth_revocations_user_id_idx ON auth_revocations (user_id) WHERE user_id IS NOT NULL;
