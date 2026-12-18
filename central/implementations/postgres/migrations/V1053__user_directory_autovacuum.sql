-- A drain or a rebalance updates `cell_id` of millions of rows of `user_directory`; each update leaves a dead row version in the table and in
-- `user_directory_cell_idx`, which holds `cell_id`, so no such update is HOT. At the default 20% / 10% the table is vacuumed only after a fifth of
-- it has changed, and until then the index-only reads of a cell (`countInCellUpTo`, the candidate search of a drain) fetch the heap for every row whose page
-- is not marked all-visible (measured `Heap Fetches: 750187` after 750 thousand updates). The same 2% / 5% as `user_moves` (V1046), which is
-- changed together with this table.
ALTER TABLE user_directory SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.05);
