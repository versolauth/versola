-- Set to TRUE on the row of a refresh token that a user's move brought from another cell and that was retired at its first use here,
-- when the token a cell issues in its place went to the client (versolauth/versola#1051). A bound token (`cnf`) is never rotated
-- otherwise, so a client that repeats it after a lost response, or two requests that race to present it, must be answered from the
-- family's live tip instead of being read as a replay: the repeat is still refused unless the presenter proves the bound key. NULL
-- or FALSE for every other retired row (an ordinary rotation), which stays a replay.
ALTER TABLE refresh_tokens ADD COLUMN retired_by_carry_over BOOLEAN;
