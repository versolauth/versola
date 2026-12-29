# Alert rules

`versola-antifraud.rules.yaml` holds the first alert rules of the repository, for the antifraud module of `auth`. It is in the
Prometheus rule-group format, so Prometheus and VictoriaMetrics' vmalert read the same file. Each rule has a `for` and a
`severity` label (`warning`, or `critical` where the writer is about to lose events) and a `summary` and a `description`.
The board [`versola-antifraud`](../grafana/versola-antifraud.json) draws the same signals.

## Loading

Prometheus: add the file to `rule_files` in the configuration and reload.

```yaml
rule_files:
  - /etc/prometheus/rules/versola-antifraud.rules.yaml
```

vmalert (the cluster scrapes with vmagent, see [`k8s/monitoring/`](../../k8s/monitoring/vmagent-values.yaml)):

```bash
vmalert -rule=versola-antifraud.rules.yaml -datasource.url=<vmselect or victoria-metrics url> -notifier.url=<alertmanager url>
```

Check the file before loading it (`promtool check rules` for Prometheus, `vmalert -rule=... -dryRun` for vmalert):

```bash
promtool check rules dashboards/alerts/versola-antifraud.rules.yaml
```

The rules select by metric name and sum by `namespace`; they do not assume a `job`.

## What is in it

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `AntifraudPartitionMaintenanceFailed` | partition maintenance of the event log failed | 15m | warning |
| `AntifraudPartitionsRunningOut` | `antifraud_partition_days_ahead` below 2 | 5m | critical |
| `AntifraudPartitionOwnerMismatch` | `antifraud_partition_owner_mismatch` is 1: the service's role does not own `af_event` | 10m | warning |
| `AntifraudEventsMovedFromDefault` | a day ran without its partition and its events were moved out of the default partition | none | warning |
| `AntifraudTuningRefreshFailed` | the tuning could not be read | 5m | warning |
| `AntifraudListRefreshFailed` | the lists could not be read | 5m | warning |
| `AntifraudListsStale` | the lists were last read more than 10 minutes ago | 5m | warning |
| `AntifraudTuningStale` | the tuning was last read more than 10 minutes ago | 5m | warning |
| `AntifraudStatsRollupFailed` | the statistics rollup failed | 10m | warning |
| `AntifraudDetectorFailed` | a detector failed (by kind) | 5m | warning |
| `AntifraudProposalHousekeepingFailed` | expiring or deleting proposals failed | 5m | warning |
| `AntifraudVelocityUntracked` | requests were not counted, a key could not be admitted to the full table | 5m | warning |
| `AntifraudSmsBudgetWritesFailing` | the SMS budget could not count a verification, give a code back or prune | 10m | warning |
| `AntifraudEventsDropped` | events dropped with reason `write_failed` or `queue_full` | 10m | warning |
| `AntifraudVelocityFailed` | the velocity counters failed to flush, load or prune | 10m | warning |
| `AntifraudEvaluationFailed` | evaluations gave no decision (by reason) | 5m | warning |
| `AntifraudCountersResetFailed` | a counter reset did not complete | 5m | warning |
| `AntifraudAddressUnreadable` | more than 10 code requests in 10 minutes carried a client address that is no address | 10m | warning |

The file passes `promtool check rules` (15 rules, run by the reviewer of the PR that added it).

## `versola-audit.rules.yaml`

The audit log of `auth` and `central` (#469): the same format, loaded the same way. Every rule groups by `source`
(`auth`, `central`) as well as `namespace`, since both services write their own table (`auth_audit_event`, `central_audit_event`) with the same
writer and the same metric names.

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `AuditEventsDropped` | `audit_events_dropped_total` increases: `overflow = drop` dropped events, or a best-effort insert failed | 5m | critical |
| `AuditEventsRejected` | `audit_events_rejected_total` increases: the database refused events one by one and they are not stored | none | critical |
| `AuditEventsFailed` | `audit_events_failed_total` increases: a batch the writer could not write, or a write that was interrupted | none | critical |
| `AuditEventsUnavailable` | `audit_events_unavailable_total` increases: requests were answered `503 audit_unavailable` | 5m | critical |
| `AuditQueueHigh` | `audit_queue_size` above 25000 (the queue holds 50000) | 5m | warning |
| `AuditEventsBlocked` | `audit_events_blocked_total` increases: requests waited for room in the queue (`overflow = block`) | 5m | warning |
| `AuditPartitionsRunningOut` | `audit_partitions_ahead` below 3 | 5m | critical |
| `AuditEventsInDefault` | `audit_events_in_default` above 0: a day's events sit in the default partition and are never moved | 30m | warning |
| `AuditPartitionOwnerMismatch` | `audit_partition_owner_mismatch` is 1: the service's role does not own its audit table | 10m | warning |
| `AuditReplicationSlotRetainsWal` | `db_replication_slot_retained_bytes` of a slot above 10 GiB: a slot (the audit log's replication is one) is not read and the primary keeps its WAL | 15m | warning |

The file passes `promtool check rules` (10 rules); the tool is not in the repository, so a reviewer runs it.

The last rule reads the gauges the services publish about the database's replication slots (`db_replication_slot_retained_bytes{slot}`, `db_replication_slot_active{slot}`); there is no metric of whether a subscription to an audit table exists at all, so a replication that was never set up, or whose slot was dropped, raises no alert.

Counters appear with their first increment, so `increase()` does not see the very first failure of a new pod; a failure
that repeats is seen. The two stale-age rules read gauges the service sets after each successful refresh, so they stay
silent while lists are off (the default), and they catch a refresh that hangs, which moves no failure counter.
`antifraud_lists_refreshed_timestamp_seconds`, `antifraud_tuning_refreshed_timestamp_seconds`,
`antifraud_partition_days_ahead` and `antifraud_counters_reset_failed_total` arrive with the antifraud shadow and store changes.

## Central's audit log

`versola-audit-central.rules.yaml` holds the alerts of what central records of administrators' actions. The audit writer's own
alerts are in `versola-audit.rules.yaml`.

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `AuditActorMissing` | `audit_actor_missing_total` grows: a call to the admin API had no actor, or one that is no user and no client (refused with `401`) (`reason`: `absent`, `invalid`), or an address that is none (`invalid_ip`) | 1h | warning |
| `AuditReportWithoutAuth` | `audit_report_partial_total` grows: the per-user report was served without auth's part (`reason`: `endpoint_missing`, `unavailable`, `unreadable`) | 1h | warning |
| `AuditEventWithoutTarget` | `audit_event_without_target_total{kind}` grows: a change succeeded and its row has no target (or no user on a user's route) | 1h | warning |

## Certificates

`versola-certificates.rules.yaml` holds the alerts of the certificates Versola holds and renews (#1001). The thresholds are not days: the
services count the certificates past the middle of their renewal window (`certificates_past_renewal_midpoint{kind}`), which they work out from
the lifetimes of [`deploy.md`](../../deploy.md) and their own settings, and a listener's certificate is judged against its own length. `kind` is
`client` (the certificates `central` issues and renews for edge-fronted clients), `edge` (the identity of an edge) or `est` (a client's,
obtained through EST). Nothing is labelled by client or edge; the certificate behind an alert is found by its `cert.renewed` events in the
audit log.

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `CertificateRenewalOverdue` | `certificates_past_renewal_midpoint` is above 0: a certificate is past the middle of its renewal window and still not renewed | 15m | warning |
| `CertificateRenewalsFailing` | more than one renewal of a kind ended without a certificate in 3 hours (`certificate_renewals_total`: `outcome=failure`, and for `kind=client` also `denied`) | 5m | warning |
| `ListenerCertificateExpiring` | less than a sixth of the life of a service's mutual-TLS listener certificate is left (the middle of the last third) | 1h | warning |
| `ListenerCertificateExpiringSoon` | less than an eighteenth of it is left, or none | 15m | critical |

The file passes `promtool check rules` (4 rules), and the expressions were run against synthetic series with `promtool test rules` (a kind with nothing
past the middle is silent, one failure does not fire `CertificateRenewalsFailing`, two do, a refusal of an edge or EST caller does not, a listener certificate at 50 of 365
days fires the warning only); those tests are not kept in the repository (the rule of the TLS cipher policy below is the first to keep its test).

`central` reads the count from its own tables (`client_certificate_issuance`, `edge_certificates`, `client_est_certificates`) every five minutes, with one
aggregate query for each kind, so what is exported does not grow with the number of clients; every replica publishes the same number. The edges of a
suspended partner are not counted: they are refused renewal on purpose and their certificates are meant to run out. A certificate that expired is counted
until its edge or client is deleted (an EST client: until it is enrolled again). The scope is the failure of the automatic renewal: for `client` and `edge`
the count is the sign that it broke, and for `est` it is the only sign that a client, which renews itself, fell behind. No gauge of the earliest end of a
kind is exported: with renewal working it is always far away, and a renewal that does not work is caught by the count.

A renewal that never reaches `central` (an edge that cannot connect to it) is not counted in `certificate_renewals_total`; the edge's warning in its log and
`CertificateRenewalOverdue` are what show it. The listener gauges are set once, when a service starts: they are the end of the certificate it serves now, so a
renewed file counts only after the restart. Certificates that an edge generates for an enrolled client (`enrollEdgeClientCertificate`) are not tracked: `central`
stores only their last serial, not their end.

## TLS cipher policy

`versola-tls.rules.yaml` (#1049): `auth`, `central` and `edge` refuse the TLS 1.2 AES-CBC cipher suites (RFC 9325 §4.2, which FAPI 2.0 asks for through BCP 195).
Each exports the gauge `tls_cbc_refused` once, at start: 1 when the policy is in force, 0 when `VERSOLA_TLS_CIPHER_POLICY=jdk` turned it off. A service that is asked
for the policy and cannot apply it does not start, so there is no third value. The rule groups by namespace, like the others, and names no service: the one running
without the policy is the one whose own `tls_cbc_refused` is 0.

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `TlsCbcPolicyOff` | `tls_cbc_refused` is 0 for some service of a namespace: the policy was opted out | 10m | warning |

The file passes `promtool check rules` (1 rule), and its test, kept in [`tests/versola-tls.rules.test.yaml`](tests/versola-tls.rules.test.yaml), runs against synthetic series:

```bash
promtool test rules dashboards/alerts/tests/versola-tls.rules.test.yaml
```

(a namespace where one service exports 0 fires after the `for`, one where every service exports 1 does not, and the alert clears when the policy comes back).
On an installation that does not have to meet FAPI 2.0 an opt-out is a choice, not a fault: leave this rule out of the rules that page.
A service that exports nothing (it is down, or runs an image from before the policy) is not seen by this rule; the rules for what is down are elsewhere.

## Sign-in handoff keys

`versola-handoff-keys.rules.yaml` (#557): central makes a signing key for every cell and replaces it on a schedule (`handoff-keys.rotate-every`, 30 days by default) and on request;
each cell's `auth` signs the sign-ins it hands to another cell with it. The rules group by namespace. The board [`versola`](../grafana/versola.json) draws the same series in
"Cells — sign-in handoff keys" (the age of the oldest key against `rotate-every`, cells without a key, instances that cannot sign, refusals by reason); each panel says its question and the action.

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `HandoffKeyRotationFailing` | `central_handoff_key_rotation_failures_total` increased in 15 minutes: a cell's next key could not be made, or a retired one not deleted | none | warning |
| `HandoffKeySyncFailing` | `central_handoff_key_sync_failures_total` increased in 15 minutes: central answered a cells sync without the caller's own key, so that cell cannot sign until a later read has it | none | warning |
| `HandoffCellWithoutKey` | `central_handoff_cells_without_key` above 0: a registered cell has no key in force and cannot hand a sign-in over | 10m | critical |
| `HandoffInstanceCannotSign` | an `auth` instance of a cell publishes `auth_handoff_key_usable` 0: no key it may sign with (not read yet, central not read for `publish-for` + `keep-for`, key past its not-after time, answer not decrypted) | 5m | warning |
| `HandoffSealsForged` | more than 10 seals refused with `reason="forged"` (`auth_handoff_refused_total`) in 15 minutes | 5m | warning |

`auth_handoff_seal_chars` (a histogram by `kind`, the purpose of the seal: `address`, `submission`, `registration`, `authorize`, `sso`; its last bound is the cap of a seal, 262,144 characters) measures every seal a cell makes: the board draws its p50 and p99 ("Size of a handoff seal"). It has no alert: a seal over the cap is refused as `too_large` and surfaces in `EdgeHandoffRefusedByProtocol` and `HandoffRefusedOutnumberTaken`.

A few `forged` right after a key was replaced on request are expected (the seals signed with the key that was deleted); the threshold of 10 is a judgment, not a measured figure.
`auth_handoff_key_usable` is published by cells only, so a deployment without cells raises nothing. The file passes `promtool check rules` but has no `promtool test`: the
expressions were parsed and evaluated by a small evaluator over synthetic series with a fault (a rotation that fails from minute 45 to 100, a cell with no key from minute 30 to 70,
two of six instances unable to sign from minute 90 to 150, 3 forged seals a minute from minute 100 to 112, a cells sync answered without the cell's key every minute from minute 60 to 65) and a healthy namespace beside it; each alert fired in the faulty namespace
after its `for` and stayed silent in the healthy one. That evaluator is not PromQL.

## Cells

`versola-cells.rules.yaml` (#547, #557): the moves of users between cells, the retirement of a cell, what edge does when it cannot send a request to a cell, and the copy of the antifraud policy a cell keeps. The rules group by namespace (central's gauges are set by every replica, hence `max`). The board [`versola`](../grafana/versola.json) draws the same series in "Cells — moves, retirement and routing"; each panel says its question and the action.

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `CellDrainStalled` | `central_cell_users_remaining` of a draining (or rebalancing) cell is above 0, was above 0 30 minutes ago, and no move out of the cell finished well in those 30 minutes (`central_user_moves_finished_total{outcome="done", cell}`); the number left is not compared: past 10000 it is an estimate from the statistics of the directory's database, which moves only when PostgreSQL gathers them again (10000 when there is no estimate) | none | warning |
| `UserMoveParked` | `central_user_moves{phase="flipped"}` above 0: the directory names the target, and dropping the source's rows does not finish | 30m | warning |
| `UserMovesStalled` | moves are in progress (`central_user_moves` above 0) and `central_user_moves_finished_total` did not grow in an hour | 30m | warning |
| `UserMovesFailing` | `central_user_moves_finished_total{outcome="failed"}` grew in 30 minutes: a move was abandoned, the user stays in the source cell | none | warning |
| `UserMoveRedelivered` | `central_user_move_redelivered_total` grew in an hour: a leaving user's rows changed after the departure, an invariant broken | none | critical |
| `UserMovedWithChangedRows` | `auth_moved_out_changed_total` grew in an hour: a move completed with rows that changed after the export | none | warning |
| `CellRetirementStalled` | `central_cell_retirements{state="failed"}` above 0 | 15m | warning |
| `CellRetirementNotProgressing` | a retirement is running and `central_cell_retirement_tombstones_total` did not grow in an hour | 1h | warning |
| `EdgeCellSetAside` | `edge_cell_set_aside` is 1 for a cell: an edge could not reach it and leaves it out of placement | 5m | warning |
| `EdgeCellsUnusable` | `edge_cells_unusable` above 0: an edge leaves out registered cells because a pinned certificate is a certificate authority or cannot be read | 5m | warning |
| `EdgeIssuerRefusing` | `edge_issuer_refused_total` with `code` `cell_none_open` or `cell_unusable` grew in 10 minutes: no cell can take a new sign-in | 5m | critical |
| `AntifraudPolicyNeverSynced` | an `auth` instance publishes `antifraud_policy_synced_timestamp_seconds` 0: it has not copied central's antifraud policy yet | 15m | warning |

`AntifraudPolicyCopyStale` (`versola-antifraud.rules.yaml`) ignores a gauge at 0 (an instance that has not copied yet is `AntifraudPolicyNeverSynced`'s, not a copy 56 years old).

Not alerted here, because they are alerted elsewhere: events the audit log lost (`AuditEventsDropped`). Not alerted because nothing measures it yet: a user directory that cannot be read (`directory_unavailable` is the code of the request's log line, and no metric counts error codes). A cell that is `draining` and does not empty is `CellDrainStalled`, from `central_cell_users_remaining{cell}` (set by every replica from the database, only for a cell that is draining or under a rebalance, and 0 once it stops) and `central_cells{state}`.

### The handoff edge forwards

Second group of the same file (`versola-handoff`, #557). A sign-in that belongs to another cell is handed over by `edge`, server-side: the first cell answers edge with a directive, edge posts the seal and the original request to the cell of the user and relays its answer. The rules read what that hop counts. None is a rate against an assumed traffic: each counter counts a person who was shown a failure, and the outcomes of the first three alerts do not happen in a healthy deployment, so they fire when the counter grew in the window (as `UserMovesFailing` does); the one comparison, `HandoffRefusedOutnumberTaken`, is against the handoffs taken in the same window. The counters are created by the first increment, so a single occurrence on a fresh pod is not seen by `increase()`. The reasoning is in a comment above the group.

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `HandoffUnforwarded` | `auth_handoff_unforwarded_total` grew in 15 minutes: a cell had to hand a sign-in over and the request did not come through edge (a route past edge, or an edge older than the cell) | none | warning |
| `EdgeHandoffTargetUnavailable` | `edge_issuer_handoff_total` with outcome `unreachable` or `failed` grew in 10 minutes: the cell of the user did not answer | none | warning |
| `EdgeHandoffTargetNotUsable` | outcome `target_unknown` or `target_unusable` grew in 15 minutes: a cell edge does not know yet, or leaves out for its pin | none | warning |
| `EdgeHandoffRefusedByProtocol` | outcome `not_forwarded`, `directive_invalid`, `target_same`, `second_directive` or `too_large` grew in 15 minutes: a directive edge will not follow (versions, directory, an oversized request) | none | warning |
| `HandoffRefusedOutnumberTaken` | the seals refused (`auth_handoff_refused_total`, every reason but `forged`) outnumber the seals taken (`auth_handoff_taken_total`) over 30 minutes | 10m | warning |
| `HandoffBudgetExhausted` | `auth_handoff_budget_total` grew by more than 5 in 15 minutes: conversations that were handed over 5 times were refused a sixth (a script walking addresses through one sign-in, or a client whose page submits in a loop) | none | warning |

The outcomes `relayed`, `refused` and `retried` raise nothing by themselves: `refused` is the cell's own refusal, counted by `auth_handoff_refused_total` and alerted by the last rule, and `retried` is a second try. The outcomes are the closed set of `HandoffRelay.Outcome`. The board draws the same signals in "Cells — moves, retirement and routing" (taken by purpose, unforwarded, refusals by reason, sign-ins that could not be handed over, hops by outcome, hop latency p50/p95/p99, size of a seal). `auth_handoff_cell_unknown_total` (a session that names a cell central does not list, read as no session) has a panel and no alert: it is expected for as long as sessions last after a cell is deleted.

The tests are in [`tests/versola-cells.rules.test.yaml`](tests/versola-cells.rules.test.yaml); each block has a faulty namespace and, where it matters, a healthy one beside it:

```bash
promtool test rules dashboards/alerts/tests/versola-cells.rules.test.yaml
```

The file and the tests were checked with `promtool check rules` and `promtool test rules` (the `prom/prometheus` image's `promtool`, run from `dashboards/alerts/tests`); each new alert has a firing and a silent case.

## The limit on `/native/start` of `edge`

`versola-edge-rate-limits.rules.yaml`: the limit per source address on `/native/start` (`rateLimits.nativeStart` of an edge, or the default while it
is not set) is counted in a limiter of its own, `edge_native_start_rate_limit_*`, with `policy` `native-start` for a limit that was set and
`native-start-default` for the default. The rules group by namespace. The board [`versola`](../grafana/versola.json) draws the same series in
"edge — Rate limits".

| Alert | Fires when | For | Severity |
| --- | --- | --- | --- |
| `NativeStartLimitOverflow` | `edge_native_start_rate_limit_overflow_hits_total` grew: a pod holds 100,000 addresses and new ones share one bucket | none | warning |
| `NativeStartRefusedByDefault` | the default, where it is enforced, refuses more than 1% of the starts it counts | 15m | warning |

The first is a caller that changes its address per call: block the prefix in front of the edge, do not raise the limit. The second is a flood or
real users behind one address (a carrier's shared address, or an edge that reads its proxy's address): the access log of the edge says which.
A limit that somebody set (`native-start`) refusing is that limit working, and no rule fires on it.

The file passes `promtool check rules` (2 rules), and its test runs against synthetic series (5% refused in one namespace and 0.1% in another;
the cap passed from minute 20):

```bash
promtool test rules dashboards/alerts/tests/versola-edge-rate-limits.rules.test.yaml
```
