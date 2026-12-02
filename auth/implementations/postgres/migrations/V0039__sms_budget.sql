-- The SMS budget of the cell (SmsBudget): per tenant, range of numbers and minute, the codes sent and the codes verified.
-- Every instance of the cell reads and writes it, so the limit on codes sent to a range is one for the cell, and a restart does
-- not empty it. A request that has a code to send takes an advisory lock on its range, counts the code and reads the hour in
-- one transaction; the hour is the minutes after the minute of the request minus sixty.
--
-- Logged, unlike af_velocity: the rows are small and written once per code sent (a rate an SMS provider bills), and a failover
-- that emptied the budget would open every range an attack had closed.
--
-- tenant_id is empty for a request of no tenant. prefix is the digits that make a range (antifraud.sms-budget.prefix-length of
-- them), so a flood of made-up numbers makes at most 10^prefix-length ranges of a tenant, each with at most sixty rows. minute is
-- minutes since the epoch. The service deletes rows past the hour, in batches.
--
-- A row is updated in place (sent and verified are in no index), so the fillfactor leaves room on the page for the new version
-- and the table is vacuumed after 2% of it has died.
CREATE TABLE af_sms_budget (
    tenant_id TEXT    NOT NULL,
    prefix    TEXT    NOT NULL,
    minute    BIGINT  NOT NULL,
    sent      INTEGER NOT NULL,
    verified  INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, prefix, minute)
) WITH (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.05);

-- Pruning deletes by age.
CREATE INDEX af_sms_budget_minute_idx ON af_sms_budget (minute);
