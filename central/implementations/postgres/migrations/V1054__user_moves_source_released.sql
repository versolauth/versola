-- When the source cell confirmed that it serves the user again in a move that is being given up (`abandoning`); null in every other move.
-- From then on the user's writes are no longer held and the events of its outbox are delivered, although the move is not over: what is
-- left is the target forgetting the arrival, which a target that is down delays and which changes nothing the user can see. Cleared when
-- the next move of the user takes the row.
ALTER TABLE user_moves ADD COLUMN source_released_at TIMESTAMPTZ;
