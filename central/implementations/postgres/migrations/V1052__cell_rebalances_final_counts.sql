-- What a rebalance moved and what failed in it, written once, when it leaves `running` (done, stopped, or stopped because its target is no longer open).
-- A running rebalance is counted from `user_moves` (the index `user_moves_rebalance_idx`); a finished one is not counted again each time the console or the
-- gauges list the last hundred, which cost more with every rebalance ever made. Null for a rebalance that is running, and for rows written before this
-- column existed: those are counted from `user_moves` as before. No DEFAULT: the code that ends a rebalance supplies both.
ALTER TABLE cell_rebalances ADD COLUMN moved BIGINT;
ALTER TABLE cell_rebalances ADD COLUMN failed BIGINT;
