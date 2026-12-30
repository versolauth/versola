-- How many moves of the user in a row were given up for a reason that is not the cell's being out of reach (versolauth/versola#547). The row of the next
-- move of the user replaces this one and keeps the count; a move that finishes, and one an administrator starts, begin it anew. central decides what is
-- counted and what the count means (a drain or a rebalance stops taking the user once it reaches the limit), not the table.
ALTER TABLE user_moves ADD COLUMN failures INT NOT NULL DEFAULT 0;
