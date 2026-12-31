#!/usr/bin/env python3
"""Generates the Grafana boards in this directory: versola.json (auth, central, edge), versola-db.json (the database as the
services see it), versola-ingress.json (the ingress controller in full), versola-antifraud.json (the antifraud module of auth) and loadgen.json.

    python3 dashboards/grafana/generate.py

One board, so nobody switches between dashboards to follow a request across services. Top to bottom:

  1. Overview     a status matrix, two lines of four tiles per service, green/yellow/red at a glance.
                  A CTO stops reading here.
  2. auth, central, edge   one section each, same skeleton in every service:
       traffic (requests, errors, latency per endpoint) -> what the service exists to do
       (auth: sign-in and token refresh; edge: proxying and the revocation cache; central: config
       syncs and admin writes). Then two collapsed rows, Database & dependencies and Runtime, where a
       developer goes once the rows above point at a service.

The board is generated, not hand-edited: edit this script, re-run it, commit the JSON.

Selectors: Env (the deployment's name, `global.environment` in the chart: prod, stage, qa), Namespace, Tail quantile (p99, p99.9, p99.99, p99.999: the quantile of the tiles and of the graphs
that split by a dimension), and Service on the database board. Graphs that answer "how is latency?" for a whole service,
the ingress or the database draw p50, p95 and p99 plus the tail quantiles up to the selected one; see QUANTILES.

versola-db.json holds everything about the database: pool, queries, WAL, table sizes, expired-row cleanup. The system board keeps
only the pool tile of each service. The ingress's key tiles (rate, 5xx, latency, upstream latency) sit at the top of the system
board; versola-ingress.json has the rest.

A fourth board, loadgen.json, covers the load generator itself (the campaign's rates, the refresh:code ratio,
instrument health, the mock backend). It is kept apart on purpose: versola.json describes the system under test and
must read the same with or without a campaign running.

Every series is selected by `namespace` and `app_kubernetes_io_component` (the pod label the chart
sets and the vmagent job in k8s/monitoring/vmagent-values.yaml copies onto every series). All three
services are scraped under one `job`, so `job` cannot tell them apart.

Thresholds: only where a number is defensible without a written SLA -- the auth /token p99 target
(120 ms), "any 5xx is worth a look", pool and heap saturation. Anything else is plotted without one.
"""
from __future__ import annotations

import json
from pathlib import Path

OUT_DIR = Path(__file__).parent
DS = {"type": "prometheus", "uid": "${datasource}"}

GREEN, YELLOW, RED = "green", "#EAB839", "red"

# Percentile policy. A graph that is the answer to "how is latency?" for a whole service (or ingress, or the
# database) draws p50, p95 and p99, plus the tail quantiles up to the one selected at the top (nothing extra
# while the selector is on p99, p99.9 on p99.9, p99.9 and p99.99 on p99.99): the far tail is opt-in, because it is
# noise on a quiet service and makes the graph hard to read. A tile, or a graph split by a dimension (endpoint, query, peer, grant) with a
# series per value, follows the Tail quantile selector alone: a fan per value would be unreadable. p99.99 and
# p99.999 need ~10^4 / ~10^5 requests in the rate window to mean anything and are limited by the histogram's
# bucket edges.
QUANTILES = [(0.5, "p50"), (0.95, "p95"), (0.99, "p99")]
# Drawn only while the Tail quantile selector is at or beyond them: p99.99 selected draws p99.9 and p99.99.
TAIL_QUANTILES = [(0.999, "p99.9"), (0.9999, "p99.99"), (0.99999, "p99.999")]
TAIL_OPTIONS = (("p99", "0.99"), ("p99.9", "0.999"), ("p99.99", "0.9999"), ("p99.999", "0.99999"))
# Edge's own overhead: not the requests that waited on auth. A missing label (an edge build before it was added)
# matches too, so the tile keeps working across an upgrade.
OWN = ', auth_call!~"userinfo|refresh"'
TAIL_NOTE = " p99.99 needs roughly 10 000 requests in the rate window to mean anything and p99.999 roughly 100 000; both are rounded up to the histogram bucket edge."


def fan(expr_for) -> list[tuple[str, str]]:
    """p50, p95, p99 and every tail quantile up to the selected one; `expr_for(q)` builds the query for quantile q.

    A tail series is empty while the selector is below it (the epsilon keeps the float comparison exact)."""
    tails = [(f"({expr_for(q)}) and on() (vector($tail) > {q - 1e-7:.7f})", name) for q, name in TAIL_QUANTILES]
    return [(expr_for(q), name) for q, name in QUANTILES] + tails


def steps(*pairs: tuple[float | None, str]) -> dict:
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for v, c in pairs]}


class Board:
    def __init__(self, uid: str, title: str, description: str, namespace_query: str | None = None, tags: list[str] | None = None,
                 with_tail: bool = True, extra_vars: list[dict] | None = None):
        self.uid, self.title, self.description = uid, title, description
        self.namespace_query = namespace_query or 'label_values(up{app_kubernetes_io_component=~"auth|central|edge", environment=~"$env"}, namespace)'
        self.tags = tags or ["versola", "versola-service"]
        self.with_tail, self.extra_vars = with_tail, extra_vars or []
        self.panels: list[dict] = []
        self._id = 1
        self._x = 0
        self._y = 0
        self._row_h = 0
        self._collapsed: dict | None = None  # open collapsed row panels are appended to
        self._resume_y = 0
        self.component = ""
        self.phase = "overview"
        self.sel = ""

    def use(self, component: str) -> None:
        """Every query that follows selects this service; see module docstring."""
        self.component = component
        self.sel = f'namespace="$namespace", app_kubernetes_io_component="{component}"'

    # -- layout -----------------------------------------------------------------------------

    def _place(self, panel: dict, w: int, h: int) -> dict:
        if self._x + w > 24:
            self._x, self._y, self._row_h = 0, self._y + self._row_h, 0
        panel["id"] = self._id
        panel["gridPos"] = {"h": h, "w": w, "x": self._x, "y": self._y}
        self._id += 1
        self._x += w
        self._row_h = max(self._row_h, h)
        (self._collapsed["panels"] if self._collapsed is not None else self.panels).append(panel)
        return panel

    def row(self, title: str, collapsed: bool = False) -> None:
        if self._collapsed is not None:
            # a collapsed row takes one line on the page however much it holds
            self._y, self._collapsed = self._resume_y, None
        else:
            self._y += self._row_h
        self._x, self._row_h = 0, 0
        row = {"id": self._id, "type": "row", "title": title, "collapsed": collapsed, "panels": [], "gridPos": {"h": 1, "w": 24, "x": 0, "y": self._y}}
        self._id += 1
        self.panels.append(row)
        self._y += 1
        if collapsed:
            self._collapsed, self._resume_y = row, self._y

    def text(self, markdown: str, h: int = 2) -> None:
        self._place({"type": "text", "title": "", "options": {"mode": "markdown", "content": markdown}, "transparent": True}, 24, h)

    # -- panels -----------------------------------------------------------------------------

    def stat(self, title: str, expr: str, unit: str = "short", desc: str = "", thresholds: dict | None = None, w: int = 6, decimals: int | None = None) -> None:
        defaults: dict = {"unit": unit, "thresholds": thresholds or steps((None, "text"))}
        if decimals is not None:
            defaults["decimals"] = decimals
        self._place({
            "type": "stat", "title": title, "description": desc, "datasource": DS,
            "fieldConfig": {"defaults": defaults, "overrides": []},
            "options": {
                "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                "colorMode": "background" if thresholds else "none",
                "graphMode": "none", "textMode": "value",
            },
            "targets": [{"refId": "A", "datasource": DS, "expr": expr, "instant": False}],
        }, w, 3)

    def ts(self, title: str, queries: list[tuple[str, str]], unit: str = "short", desc: str = "", w: int = 12, h: int = 8,
           stack: bool = False, line: dict | None = None, minimum: float | None = None, maximum: float | None = None,
           overrides: list[dict] | None = None) -> None:
        """`line` draws a dashed threshold on the chart; it never colors the data."""
        custom: dict = {"drawStyle": "line", "lineWidth": 1, "fillOpacity": 25 if stack else 0, "showPoints": "never", "spanNulls": False}
        if stack:
            custom["stacking"] = {"mode": "normal", "group": "A"}
        defaults: dict = {"unit": unit, "custom": custom}
        if minimum is not None:
            defaults["min"] = minimum
        if maximum is not None:
            defaults["max"] = maximum
        if line:
            custom["thresholdsStyle"] = {"mode": "dashed"}
            defaults["thresholds"] = line
        self._place({
            "type": "timeseries", "title": title, "description": desc, "datasource": DS,
            "fieldConfig": {"defaults": defaults, "overrides": overrides or []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True}, "tooltip": {"mode": "multi", "sort": "desc"}},
            "targets": [{"refId": chr(ord("A") + i), "datasource": DS, "expr": e, "legendFormat": legend} for i, (e, legend) in enumerate(queries)],
        }, w, h)

    def table(self, title: str, columns: list[tuple[str, str, str]], key: str, sort: str, desc: str = "", w: int = 24, h: int = 8) -> None:
        """One row per value of the label `key`, one column per (name, expr, unit) in `columns`, joined on the
        label. Newest values only: the columns are instant queries."""
        letters = [chr(ord("A") + i) for i in range(len(columns))]
        self._place({
            "type": "table", "title": title, "description": desc, "datasource": DS,
            "fieldConfig": {"defaults": {"custom": {"align": "right"}}, "overrides": [
                {"matcher": {"id": "byName", "options": name}, "properties": [{"id": "unit", "value": unit}]}
                for name, _, unit in columns if unit != "short"
            ] + [{"matcher": {"id": "byName", "options": "Table"}, "properties": [{"id": "custom.align", "value": "left"}]}]},
            "options": {"showHeader": True, "cellHeight": "sm", "sortBy": [{"displayName": sort, "desc": True}]},
            "transformations": [
                {"id": "joinByField", "options": {"byField": key, "mode": "outer"}},
                {"id": "organize", "options": {
                    "excludeByName": {f"Time {i + 1}": True for i in range(len(columns))} | {"Time": True},
                    "renameByName": {f"Value #{letter}": name for letter, (name, _, _) in zip(letters, columns)} | {key: "Table"},
                }},
            ],
            "targets": [{"refId": letter, "datasource": DS, "expr": expr, "format": "table", "instant": True} for letter, (_, expr, _) in zip(letters, columns)],
        }, w, h)

    # -- query helpers ----------------------------------------------------------------------

    def http(self, extra: str = "") -> str:
        return f'{{{self.sel}{extra}}}'

    def rate(self, metric: str, extra: str = "") -> str:
        return f'rate({metric}{self.http(extra)}[$__rate_interval])'

    def req_rate(self, extra: str = "") -> str:
        return self.rate("http_server_requests_total", extra)

    def quantile(self, q: float, extra: str = "", by: str = "") -> str:
        group = f"le, {by}" if by else "le"
        return f'histogram_quantile({q}, sum by ({group}) ({self.rate("http_server_request_duration_seconds_bucket", extra)}))'

    def ratio(self, part: str, total: str) -> str:
        return f"(sum({part}) or vector(0)) / clamp_min(sum({total}), 0.001)"

    # -- output -----------------------------------------------------------------------------

    def render(self) -> dict:
        return {
            "uid": self.uid,
            "title": self.title,
            "description": self.description,
            "tags": self.tags,
            "editable": True,
            "graphTooltip": 1,
            "schemaVersion": 39,
            "version": 1,
            "refresh": "30s",
            "time": {"from": "now-1h", "to": "now"},
            "timezone": "utc",
            "links": [{"type": "dashboards", "title": "Services", "tags": ["versola-service"], "asDropdown": False, "includeVars": True, "keepTime": True, "icon": "external link"}],
            "templating": {"list": [
                {"name": "datasource", "label": "Data source", "type": "datasource", "query": "prometheus", "current": {}, "hide": 0},
                # The deployment's name (prod, stage, qa), from `global.environment` in the chart. A release without
                # the label still works: it matches ".*" through "All".
                *([{
                    "name": "env", "label": "Env", "type": "query", "datasource": DS,
                    "query": 'label_values(up{app_kubernetes_io_component=~"auth|central|edge"}, environment)',
                    "refresh": 1, "multi": False, "includeAll": True, "allValue": ".*", "hide": 0,
                }] if self.uid != "versola-loadgen" else []),
                {
                    "name": "namespace", "label": "Namespace", "type": "query", "datasource": DS,
                    "query": self.namespace_query,
                    "refresh": 1, "multi": False, "includeAll": False, "hide": 0,
                },
                *([{
                    "name": "tail", "label": "Tail quantile", "type": "custom",
                    "query": ", ".join(f"{t} : {v}" for t, v in TAIL_OPTIONS),
                    "current": {"text": "p99", "value": "0.99", "selected": True},
                    "options": [{"text": t, "value": v, "selected": v == "0.99"} for t, v in TAIL_OPTIONS],
                    "multi": False, "includeAll": False, "hide": 0,
                }] if self.with_tail else []),
                *self.extra_vars,
            ]},
            "panels": self.panels,
        }


# -- shared sections --------------------------------------------------------------------------

POOL_PCT = 'sum(db_client_connection_count{{{sel}, state="used"}}) / clamp_min(sum(db_client_connection_max{{{sel}}}), 1)'
HEAP_PCT = 'max(jvm_memory_used_bytes{{{sel}, area="heap"}} / jvm_memory_max_bytes{{{sel}, area="heap"}})'

NO_POOL_DATA = " Empty if `postgres.pool-metrics-interval` is not set for this service."


def overview(b: Board, specific: list[tuple]) -> None:
    """Eight tiles per service in two lines of four: four every service has, two that are its own, two saturation tiles."""
    if b.phase != "overview":
        return
    b.row(f"Overview — {b.component}")
    b.stat("Pods up", f"sum(up{b.http()})", desc="Replicas Prometheus can scrape right now. Fewer than expected means a crashed, restarting or unschedulable pod.",
           thresholds=steps((None, RED), (1, GREEN)))
    b.stat("Requests/s", f"sum({b.req_rate()})", unit="reqps", desc="All HTTP requests this service answers, any status.")
    b.stat("Server errors", b.ratio(b.req_rate(', status_class="5xx"'), b.req_rate()), unit="percentunit", decimals=2,
           desc="Share of requests answered 5xx -- the service failing, not the caller erring. Yellow from 0.1%, red from 1%.",
           thresholds=steps((None, GREEN), (0.001, YELLOW), (0.01, RED)))
    b.stat("Latency ${tail:text}", f"{b.quantile('$tail')}", unit="s", desc="Tail latency over every endpoint of the service, at the quantile chosen in the Tail quantile selector at the top (p99 by default: 99 of 100 requests are faster).")
    for args in specific:
        b.stat(args[0], args[1], **args[2])
    b.stat("DB pool", POOL_PCT.format(sel=b.sel), unit="percentunit", decimals=0,
           desc="Share of database connections checked out. Near 100% requests start queueing for a connection." + NO_POOL_DATA,
           thresholds=steps((None, GREEN), (0.7, YELLOW), (0.9, RED)))
    b.stat("Heap", HEAP_PCT.format(sel=b.sel), unit="percentunit", decimals=0,
           desc="JVM heap used / heap limit on the fullest pod. Sustained near 100% means GC thrashing, then OOM.",
           thresholds=steps((None, GREEN), (0.8, YELLOW), (0.95, RED)))


def traffic(b: Board, latency_line: dict | None = None, title: str = "Traffic, errors, latency", extra: str = "", what: str = "",
            by_resource: bool = False) -> None:
    """The same eight panels for a slice of a service's endpoints. `extra` is a label matcher
    (", route=~...") narrowing every query to that slice; empty means the whole service."""
    b.row(f"{b.component} — {title}")
    where = f" ({what})" if what else ""
    b.ts("Requests / s by endpoint", [(f"sum by (method, route) ({b.req_rate(extra)})", "{{method}} {{route}}")], unit="reqps", stack=True,
         desc="Where the traffic goes. `/token?grant_type=…` is split by grant type." + where)
    b.ts("Server errors (5xx) / s by endpoint", [(f'sum by (method, route) ({b.req_rate(extra + ", status_class=\"5xx\"")})', "{{method}} {{route}}")], unit="reqps", stack=True,
         desc="Empty is healthy. Every series here is a bug or an outage of a dependency; the endpoint says where to start.")
    b.ts("Latency", fan(lambda q: b.quantile(q, extra)), unit="s", line=latency_line,
         desc="Typical (p50), slow (p95) and slow-tail (p99, and the tail quantiles up to the selected one) request." + TAIL_NOTE + " Watch the tail -- averages hide the users who are suffering.")
    b.ts("Slowest endpoints (${tail:text})", [(f"topk(5, {b.quantile('$tail', extra, by='method, route')})", "{{method}} {{route}}")], unit="s",
         desc="The five endpoints with the highest p99. If overall latency rose, this says which endpoint to blame.")
    b.ts("Client errors (4xx) / s by endpoint", [(f'sum by (method, route, status) ({b.req_rate(extra + ", status_class=\"4xx\"")})', "{{method}} {{route}} {{status}}")], unit="reqps", stack=True,
         desc="Callers sending bad or unauthorized requests. Not an outage, but a sudden jump is a broken client, an expired credential or probing.")
    if by_resource:
        # /resources/<id>/<path>: the id is configuration, so grouping by it is bounded
        b.ts("Requests / s by resource", [(f'sum by (resource) (label_replace({b.req_rate(extra)}, "resource", "$1", "route", "/resources/([^/]+)/.*"))', "{{resource}}")], unit="reqps", stack=True,
             desc="The same traffic grouped by protected resource (fapi-core, fapi-pay, central, …) -- which API is being used.")
    else:
        route_filter = extra.replace("route=~", "route=~")
        b.ts("Requests being served right now", [(f"sum by (pod) (http_server_active_requests{b.http(route_filter)})", "{{pod}}")],
             desc="In-flight requests per pod. A pod whose line keeps climbing is stuck on something slow; a flat uneven split means poor load balancing.")


def other(b: Board) -> None:
    """Checks that belong to no one service, below Overview. For now one: a table with an expires_at that nothing cleans only ever grows, and there is no good reason for one to
    exist, so it gets a light of its own rather than a series among the others: red as soon as there is one,
    with the list of them beside it. Both services that run the cleanup manager are covered in one place."""
    sel = 'namespace="$namespace", app_kubernetes_io_component=~"auth|edge"'
    unconfigured = f"max by (app_kubernetes_io_component, table) (cleanup_configured{{{sel}}}) == 0"
    b.row("Other")
    # `== bool 0` makes the sum 0 when every table is covered and leaves it empty only when the metric is
    # missing altogether, so a service that does not report it shows No data instead of a false green
    # a service that is missing while the other reports counts as one, so partial reporting cannot read green
    b.stat("Tables without cleanup (count)",
           f"sum(max by (app_kubernetes_io_component, table) (cleanup_configured{{{sel}}}) == bool 0)"
           f" + (2 - count(count by (app_kubernetes_io_component) (cleanup_configured{{{sel}}})))",
           desc="Tables that have an expires_at column but no cleanup configured: what expires there is never removed. Must be 0. Red as soon as there is one; the list is on the right. A service that does not report it counts as one. No data means neither service is reporting it yet.",
           thresholds=steps((None, GREEN), (1, RED)), w=6)
    b._place({
        "type": "table", "title": "Which tables have no cleanup", "datasource": DS,
        "description": "Which tables, in which service. Empty when every table with an expiry is cleaned. To fix one, add it to the service's cleanup tables in its config.",
        "fieldConfig": {"defaults": {"custom": {"align": "left"}}, "overrides": []},
        "options": {"showHeader": True, "cellHeight": "sm"},
        "transformations": [{"id": "organize", "options": {
            "excludeByName": {"Time": True, "Value": True},
            "renameByName": {"app_kubernetes_io_component": "Service", "table": "Table"},
        }}],
        "targets": [{"refId": "A", "datasource": DS, "expr": unconfigured, "format": "table", "instant": True}],
    }, 18, 3)


def cleanup(b: Board, volume: list[tuple[str, str]], expiring: str) -> None:
    """Three questions, three panels: is cleanup keeping up, how fast is the data growing, is any table
    being forgotten. auth and edge run the cleanup manager (central does not).

    `volume` is (tile title, table) for the tables worth a number of their own; `expiring` is a regex of
    those that expire, for the live-versus-expired panel. Sizes are the database's row estimate
    (db_table_rows_estimate); expired counts come from cleanup_expired_rows, which is capped. Every replica
    reports the same database, hence max by (table) throughout.

    Also drawn: the removal rate (cleanup_rows_deleted_total) and the time since each table was last cleaned
    (cleanup_last_success_timestamp_seconds), the two that tell "keeping up" from "idle" from "stalled".
    """
    b.row(f"{b.component} — Data volume and cleanup of expired rows")
    s = b.sel
    est = "approximate: the database's own row estimate, refreshed by autovacuum, not a count"
    w = 24 // (len(volume) + 1)
    for title, table in volume:
        b.stat(f"{title} (approx.)", f'max(db_table_rows_estimate{{{s}, table="{table}"}})', desc=f"Rows in `{table}`, {est}.", w=w)
    b.stat("Expired rows waiting", f"sum(max by (table) (cleanup_expired_rows{{{s}}}))",
           desc="Rows past their expiry that are still in the database, across every table with an expires_at. Counted up to a cap per table, so a very large backlog reads as at least that. Near 0 is healthy.",
           w=w)
    b.table("Data in each table", [
        ("Rows (approx.)", f"max by (table) (db_table_rows_estimate{{{s}}})", "short"),
        ("Size", f"max by (table) (db_table_size_bytes{{{s}}})", "bytes"),
        ("Expired, still there", f"max by (table) (cleanup_expired_rows{{{s}}})", "short"),
    ], key="table", sort="Size", h=9,
        desc="Every table with an expires_at, plus users. Rows is the database's estimate (refreshed by autovacuum). Size is exact and includes the table's indexes. Expired counts rows past their expiry that are still there, up to a cap; empty for a table with no index on expires_at.")
    b.ts("Expired rows waiting to be removed", [(f"max by (table) (cleanup_expired_rows{{{s}}})", "{{table}}")], unit="short", minimum=0, w=8, h=9,
         desc="Is cleanup keeping up? Per table, the rows that should already be gone. A healthy table saws back to near 0 after each run; a line that only climbs is a table cleanup is losing to. Counted up to a cap per table.")
    b.ts("Live and expired rows", [
        (f'clamp_min(max by (table) (db_table_rows_estimate{{{s}, table=~"{expiring}"}}) - on (table) max by (table) (cleanup_expired_rows{{{s}, table=~"{expiring}"}}), 0)', "{{table}} live"),
        (f'max by (table) (cleanup_expired_rows{{{s}, table=~"{expiring}"}})', "{{table}} expired"),
    ], unit="short", minimum=0, w=8, h=9,
         desc="How fast is the data growing? Rows still valid against rows past their expiry and not yet removed. Live is the size estimate minus expired, so it is approximate too.")
    b.ts("How overdue the oldest expired row is", [(f"max by (table) (cleanup_oldest_expired_age_seconds{{{s}}})", "{{table}}")], unit="s", minimum=0, w=8, h=9,
         desc="How long ago the oldest row that should already be gone expired. Unlike the count it has no cap. With cleanup keeping up it stays within about one cleanup interval of the table; a line that keeps climbing is a table whose cleanup has stopped.")
    b.ts("Rows removed / s", [(f"max by (table) (rate(cleanup_rows_deleted_total{{{s}}}[$__rate_interval]))", "{{table}}")], unit="ops", minimum=0, w=12, h=8,
         desc="How fast cleanup deletes expired rows, per table. Compare with the growth of the table: removal below the expiry rate is a backlog building.")
    b.ts("Time since the last successful cleanup", [(f"time() - max by (table) (cleanup_last_success_timestamp_seconds{{{s}}})", "{{table}}")], unit="s", minimum=0, w=12, h=8,
         desc="Per table, how long ago a cleanup batch last succeeded. Resets at each run; a line that keeps climbing past a few cleanup intervals is cleanup stalled or failing (see the service's log).")


def wal(b: Board) -> None:
    """The database's write-ahead log, as the service's own database reports it (PostgresWalMetrics). Built
    around the decisions an operator makes about it, not around the raw counters:

      is WAL written faster than max_wal_size / checkpoint_timeout allows  -> headroom tile, rate vs budget
      are checkpoints already coming from volume instead of the timer       -> requested checkpoints
      what should max_wal_size be                                           -> recommended tile
      is something holding WAL back, as a stuck replication slot does       -> slot tiles and graph

    The services share a database only when the deployment shares one; each reads its own, so with one
    Postgres per service the three sections show three different databases.
    """
    b.row(f"{b.component} — Database write-ahead log (WAL)")
    s = b.sel
    budget = f"max(db_wal_max_size_bytes{{{s}}}) / max(db_checkpoint_timeout_seconds{{{s}}})"
    rate = f"max(rate(db_wal_bytes_total{{{s}}}[$__rate_interval]))"
    requested = f'max(increase(db_checkpoints_total{{{s}, type="requested"}}[$__range]))'
    timed = f'max(increase(db_checkpoints_total{{{s}, type="timed"}}[$__range]))'
    b.stat("WAL headroom", f"clamp_max({budget} / clamp_min({rate}, 1), 99)", unit="suffix:×", decimals=1,
           desc="The WAL rate the checkpoint settings allow, divided by the rate now. Below 1× WAL is written faster than max_wal_size / checkpoint_timeout allows: checkpoints start from volume instead of the timer, which writes more full-page images, which is more WAL. 99× means idle. The 1× line is the documented boundary; Postgres can start a checkpoint a little before it, so treat 1–2× as close.",
           thresholds=steps((None, RED), (1, YELLOW), (2, GREEN)), w=4)
    b.stat("Checkpoints on request", f"{requested} / clamp_min({timed} + {requested}, 1)", unit="percentunit", decimals=0,
           desc="Share of checkpoints in the selected time range that were started by WAL volume rather than the timer. The aim is 0%; anything else means max_wal_size is too small for the write rate.", w=4)
    b.stat("max_wal_size now", f"max(db_wal_max_size_bytes{{{s}}})", unit="bytes", decimals=1, desc="The database's current setting.", w=4)
    b.stat("max_wal_size suggested", f"2 * max(max_over_time(rate(db_wal_bytes_total{{{s}}}[5m])[1h:])) * max(db_checkpoint_timeout_seconds{{{s}}})",
           unit="bytes", decimals=1,
           desc="2 × the peak WAL rate of the last hour × checkpoint_timeout: the rule of thumb in loadgen-runbook/docs/07-wal-tuning.md. Compare with the setting on the left. It is a starting point; it needs disk for that much pg_wal.", w=4)
    b.stat("Idle replication slots", f"sum(max by (slot) (db_replication_slot_active{{{s}}}) == bool 0) or (max(db_wal_retained_by_slots_bytes{{{s}}}) * 0)", unit="short", decimals=0,
           desc="Replication slots nothing is reading from. WAL is kept for them without limit, which is the usual way pg_wal fills a disk. Must be 0. Red as soon as there is one; which one and how much it holds is in the graph below.",
           thresholds=steps((None, GREEN), (1, RED)), w=4)
    b.stat("WAL held by slots", f"max(db_wal_retained_by_slots_bytes{{{s}}})", unit="bytes", decimals=1,
           desc="The most WAL any one replication slot is holding back from being recycled.", w=4)
    b.ts("WAL written against what checkpoints allow", [
        (rate, "WAL written / s"),
        (budget, "limit: max_wal_size / checkpoint_timeout"),
    ], unit="Bps", minimum=0,
         overrides=[{"matcher": {"id": "byName", "options": "limit: max_wal_size / checkpoint_timeout"}, "properties": [
             {"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}},
             {"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [10, 10]}},
             {"id": "custom.lineWidth", "value": 2},
         ]}],
         desc="WAL rate against the rate this database's own settings allow. Above the dashed line checkpoints come from volume, not the timer. Raise max_wal_size (see the suggested value above) or checkpoint_timeout.")
    b.ts("Checkpoints per minute", [(f"max by (type) (rate(db_checkpoints_total{{{s}}}[$__rate_interval])) * 60", "{{type}}")], unit="short", stack=True, minimum=0,
         desc="timed = started by checkpoint_timeout, requested = started because WAL reached max_wal_size. Mostly timed is healthy; a rising 'requested' is the same problem as the headroom tile, seen from the other side.")
    b.ts("Full-page images in the WAL", [(f"clamp_max(max(rate(db_wal_fpi_total{{{s}}}[$__rate_interval])) * 8192 / clamp_min({rate}, 1), 1)", "share of WAL")], unit="percentunit", minimum=0, maximum=1,
         desc="Approximate share of WAL that is whole 8 KiB pages (images x 8 KiB, before compression). A large share is what wal_compression and fewer checkpoints reduce; see loadgen-runbook/docs/07-wal-tuning.md.")
    b.ts("WAL records / s and bytes per record", [
        (f"max(rate(db_wal_records_total{{{s}}}[$__rate_interval]))", "records / s"),
        (f"{rate} / clamp_min(max(rate(db_wal_records_total{{{s}}}[$__rate_interval])), 1)", "bytes per record"),
    ], unit="short", minimum=0,
         desc="Record rate from pg_stat_wal and the average record size. Bytes per record rises with full-page images and falls with wal_compression; the rate follows the write load (logins, token rotations). The services publish no per-commit wait metric; the cost of a commit shows in the `Slowest queries` p99 of the database row below.")
    b.ts("WAL held back by replication slots", [(f"max by (slot) (db_replication_slot_retained_bytes{{{s}}})", "{{slot}}")], unit="bytes", minimum=0,
         desc="Per slot. A line that only climbs for a slot with nothing reading it is the disk filling. Drop the slot if its consumer is gone. Empty when the database has no slots.")


def argon2(b: Board) -> None:
    """Password hashing admission (AdmissionMetrics): CPU stops following demand once all permits are held, so the
    queue and the permits in use are what to read, and what to scale on."""
    b.row("auth — Password hashing (Argon2id)")
    s = b.sel
    b.ts("Hashes waiting for a permit", [(f"sum by (pod) (argon2_hashes_waiting{{{s}}})", "{{pod}}")], unit="short", minimum=0,
         desc="Hashes queued behind the admission semaphore. Non-zero means logins arrive faster than this pod admits them (`argon2.max-concurrent`): add replicas or permits.")
    b.ts("Permits in use", [
        (f"sum by (pod) (argon2_hashes_in_flight{{{s}}}) / clamp_min(max by (pod) (argon2_max_concurrent{{{s}}}), 1)", "{{pod}}"),
    ], unit="percentunit", minimum=0, maximum=1, line=steps((None, GREEN), (0.9, RED)),
         desc="Hashes being computed over the permits the pod has. At 100% CPU no longer follows demand and the queue on the left starts to grow.")
    b.ts("Hash wait and hash time (${tail:text})", [
        (f"histogram_quantile($tail, sum by (le) (rate(argon2_hash_wait_seconds_bucket{{{s}}}[$__rate_interval])))", "waiting for a permit"),
        (f"histogram_quantile($tail, sum by (le) (rate(argon2_hash_duration_seconds_bucket{{{s}}}[$__rate_interval])))", "hashing"),
    ], unit="s", minimum=0,
         desc="The wait is the part of a login's latency that more replicas remove; the hash itself is the cost of the parameters.")
    b.ts("Hashes / s", [(f"sum(rate(argon2_hash_duration_seconds_count{{{s}}}[$__rate_interval]))", "hashes")], unit="ops", minimum=0,
         desc="Password hashes and verifications completed.")


def db_pool(b: Board, collapsed: bool = False) -> None:
    b.row(f"{b.component} — Connection pool", collapsed=collapsed)
    sel = b.sel
    b.ts("DB pool in use", [(f'sum by (pool_name) (db_client_connection_count{{{sel}, state="used"}}) / clamp_min(sum by (pool_name) (db_client_connection_max{{{sel}}}), 1)', "{{pool_name}}")],
         unit="percentunit", minimum=0, maximum=1, line=steps((None, GREEN), (0.9, RED)),
         desc="Checked-out connections / pool size, per pool. Pinned at 100% means the pool is the bottleneck, not the database." + NO_POOL_DATA)
    b.ts("Waiting for a DB connection", [
        (f"histogram_quantile($tail, sum by (le) (rate(db_client_connection_wait_time_seconds_bucket{{{sel}}}[$__rate_interval])))", "wait ${tail:text}"),
        (f"sum(db_client_connection_pending_requests{{{sel}}})", "threads waiting"),
    ], unit="s", desc="Time a request spends queued before it even reaches the database (seconds), and how many are queued. Should be ~0; anything visible is added straight to user latency.")
    b.ts("DB connection timeouts / s", [(f"sum by (pool_name) (rate(db_client_connection_timeouts_total{{{sel}}}[$__rate_interval]))", "{{pool_name}}")], unit="ops", minimum=0,
         desc="Requests that gave up waiting for a database connection (connection-timeout). Empty is healthy; any value is a request that failed because the pool was exhausted for the whole timeout." + NO_POOL_DATA)


def db_queries(b: Board) -> None:
    """Latency of the service's own database operations as the service measures them (client side: pool wait is a separate panel)."""
    b.row(f"{b.component} — Queries")
    sel = b.sel
    b.ts("Query latency", fan(lambda q: f"histogram_quantile({q}, sum by (le) (rate(db_client_operation_duration_seconds_bucket{{{sel}}}[$__rate_interval])))"), unit="s",
         desc="How long database operations take, every repository and method together: p50, p95, p99 and the tail quantiles up to the selected one." + TAIL_NOTE + " Client side: it includes the network and, for a pooler, the pooler's wait.")
    b.ts("Queries / s by operation", [(f"topk(8, sum by (repository, operation) (rate(db_client_operation_duration_seconds_count{{{sel}}}[$__rate_interval])))", "{{repository}}.{{operation}}")], unit="ops", minimum=0,
         desc="The eight busiest database operations. Pair with the slowest-queries panel: a slow query that runs rarely matters less than a medium one that runs constantly.")
    b.ts("Slowest queries (${tail:text})", [(f"topk(5, histogram_quantile($tail, sum by (le, repository, operation) (rate(db_client_operation_duration_seconds_bucket{{{sel}}}[$__rate_interval]))))", "{{repository}}.{{operation}}")], unit="s",
         desc="The five slowest database operations by repository and method. First place to look when latency rises but the pool is fine.")
    b.ts("Failed queries / s", [(f'sum by (repository, operation) (rate(db_client_operation_duration_seconds_count{{{sel}, outcome!="success"}}[$__rate_interval]))', "{{repository}}.{{operation}}")], unit="ops",
         desc="Database operations that did not succeed. Empty is healthy.")


def outbound(b: Board) -> None:
    b.row(f"{b.component} — Calls to other services", collapsed=True)
    sel = b.sel
    b.ts("Calls to other services — latency ${tail:text}", [(f"histogram_quantile($tail, sum by (le, peer) (rate(http_client_request_duration_seconds_bucket{{{sel}}}[$__rate_interval])))", "{{peer}}")], unit="s",
         desc="How long this service waits for each service it calls. Part of our own latency.")
    b.ts("Calls to other services — in flight", [(f"sum by (peer) (http_client_active_requests{{{sel}}})", "{{peer}}")], unit="short", minimum=0,
         desc="Outbound requests in flight per target, including those queued for a pooled connection (the outbound pool). Where the pool is too small this climbs long before CPU or latency averages move; a line pinned at the pool size is the outbound pool being the limit.")
    b.ts("Calls to other services — failures / s", [(f'sum by (peer) (rate(http_client_requests_total{{{sel}, status_class=~"error|5xx"}}[$__rate_interval]))', "{{peer}}")], unit="reqps",
         desc="Calls that failed: connection errors or a 5xx from the other side. Empty is healthy.")
    b.ts("Outbound guard — in flight against the limit", [
        (f"max by (peer) (http_client_guard_in_flight{{{sel}}})", "{{peer}} in flight"),
        (f"max by (peer) (http_client_guard_limit{{{sel}}})", "{{peer}} limit"),
    ], unit="short", minimum=0,
         desc="Calls the guard has let through per peer, and the most it allows at once. In flight pinned at the limit means the peer is where this service waits: read the queue and the refusals next. Empty until the outbound guard is on for this service.")
    b.ts("Outbound guard — queued calls and wait ${tail:text}", [
        (f"max by (peer) (http_client_guard_waiting{{{sel}}})", "{{peer}} queued"),
        (f"histogram_quantile($tail, sum by (le, peer) (rate(http_client_guard_wait_seconds_bucket{{{sel}}}[$__rate_interval])))", "{{peer}} wait"),
    ], unit="short", minimum=0,
         desc="Calls waiting for a place to a peer, and how long they waited (seconds, at the selected quantile). A queue that keeps growing is a peer slower than the traffic sent to it; the wait is time added to every call behind it.")
    b.ts("Outbound guard — refused / s", [(f"sum by (peer, reason, mode) (rate(http_client_guard_rejected_total{{{sel}}}[$__rate_interval]))", "{{peer}} {{reason}} ({{mode}})")], unit="reqps", minimum=0,
         desc="Calls the guard refused: `queue_full`, `queue_timeout`, `circuit_open`, `request_timeout`. `mode` shadow means the call was still made and only counted: what enforcing would refuse. Read shadow for a week before switching a peer to enforce.")
    b.ts("Outbound guard — circuit breaker", [(f"max by (peer) (http_client_guard_breaker_state{{{sel}}})", "{{peer}}")], minimum=0, maximum=2,
         line=steps((None, GREEN), (1, YELLOW), (2, RED)),
         desc="Per peer: 0 closed (calls pass), 1 half-open (probing), 2 open (calls are refused without being made). Open means the peer is failing more than the policy tolerates; it reopens by itself after the open time.")
    b.ts("Outbound guard — retries denied / s", [(f"sum by (peer, mode) (rate(http_client_retry_budget_denied_total{{{sel}}}[$__rate_interval]))", "{{peer}} ({{mode}})")], unit="reqps", minimum=0,
         desc="Retries the retry budget refused, so a failing peer is not hit with a second wave. Non-zero is the budget working; sustained means the peer is failing most calls.")
    b.ts("Calls to other services — repeated on a closed connection / s", [(f"sum by (peer) (rate(http_client_closed_connection_retries_total{{{sel}}}[$__rate_interval]))", "{{peer}}")], unit="reqps", minimum=0,
         desc="Safe calls (GET, HEAD, OPTIONS) sent a second time because the far side closed the connection while they were being written to it. An occasional one is the race every keep-alive connection has. A peer that stays above zero is closing connections under the client: its idle timeout (or the ingress's or sidecar's in front of it) is shorter than the client's 50 s idle timeout, which is not configurable. Raise the far side's idle timeout above 50 s; with a dynamic pool, HTTP_CLIENT_POOL_TTL below it also closes an idle pool before the far side does. Empty is healthy.")


def overload(b: Board) -> None:
    """Inbound admission (the overload policy): the limit, the load against it, who was refused, and the signals the adaptive limit follows."""
    b.row(f"{b.component} — Overload protection", collapsed=True)
    sel = b.sel
    b.ts("Requests in flight against the limit", [
        (f"max by (pod) (http_admission_in_flight{{{sel}}})", "{{pod}} in flight"),
        (f"max by (pod) (http_admission_in_flight_peak{{{sel}}})", "{{pod}} peak"),
        (f"max by (pod) (http_admission_limit{{{sel}}})", "{{pod}} limit"),
    ], unit="short", minimum=0,
         desc="Requests this pod is serving, the busiest second, and the most it admits at once (the adaptive limit when adaptive is on). Peak near the limit means the pod is close to refusing; a limit that falls while in flight does not is the pod slowing down. Empty while the overload policy is off.")
    b.ts("Refused by overload protection / s", [(f"sum by (tier, mode) (rate(http_admission_refused_total{{{sel}}}[$__rate_interval]))", "{{tier}} ({{mode}})")], unit="reqps", minimum=0,
         desc="Requests turned away because the pod was full. `mode` enforce answered 503 with Retry-After; shadow served the request and only counted it, so the number is what enforcing would have refused. Tiers: `start` (new sign-ins) go first, `continuation` next, `critical` last. Sustained shadow refusals: raise the limit or add pods before enforcing; any enforce refusals: the pod is saturated now.")
    b.ts("Adaptive limit — share of its ceiling", [(f"min by (pod) (http_admission_adaptive_limit_ratio{{{sel}}})", "{{pod}}")], unit="percentunit", minimum=0, maximum=1,
         line=steps((None, RED), (0.5, YELLOW), (0.8, GREEN)),
         desc="How much of `maxLimit` the adaptive limit currently allows. Near 100% the pod keeps up; low means round-trip times grew and the limit backed off to protect it. Stays flat when adaptive is off.")
    b.ts("Round trip by tier and event-loop lag", [
        (f"max by (tier) (http_admission_rtt_seconds{{{sel}}})", "{{tier}} round trip"),
        (f"max by (pod) (http_executor_lag_seconds{{{sel}}})", "{{pod}} executor lag"),
    ], unit="s", minimum=0,
         desc="What the adaptive limit follows: the mean time to answer per tier, and how late a 10 ms timer fires (a stalled pod completes no calls, so only lateness shows it). Lag of hundreds of milliseconds is a pod that is not scheduling work: GC, CPU throttling or a blocked thread, not a lack of capacity.")


def native_start_limit(b: Board) -> None:
    """The limit on /native/start per source address (edge): a limiter of its own, so a metric family of its own."""
    sel = b.sel
    d = "edge_native_start_rate_limit_decisions_total"
    b.ts("/native/start: refused and would be refused / s", [
        (f'sum by (policy) (rate({d}{{{sel}, result="limited"}}[$__rate_interval]))', "{{policy}} refused"),
        (f'sum by (policy) (rate({d}{{{sel}, result="would_limit"}}[$__rate_interval]))', "{{policy}} would be refused"),
    ], unit="reqps", minimum=0,
         desc="The limit per address on `/native/start`. `native-start-default` is the default nobody set, `native-start` a limit set in the edge's rate limits. `would be refused` (an edge of the operator starts in shadow): read it over a normal week before enforcing, and if it is not zero find out whether it is real users behind one address or a flood. `refused` on `native-start-default` is a partner's edge enforcing the default: look at the caller addresses in the access log before raising the limit; many subscribers of one carrier share an address.")
    b.ts("/native/start: share of calls over the limit", [(f'sum by (policy) (rate({d}{{{sel}, result=~"limited|would_limit"}}[$__rate_interval])) / clamp_min(sum by (policy) (rate({d}{{{sel}}}[$__rate_interval])), 0.001)', "{{policy}}")],
         unit="percentunit", minimum=0, maximum=1, line=steps((None, GREEN), (0.01, RED)),
         desc="Refused or would be refused / all starts the limit counted. Above 1% sustained without an attack, the limit is cutting into real sign-ins: raise `limit` or `burst` of `rateLimits.nativeStart`, or check that the edge reads the caller's address (`client-ip = forwarded` behind a proxy; with `socket` every caller shares the proxy's bucket).")
    b.ts("/native/start: addresses over the cap / s", [(f'sum by (policy) (rate(edge_native_start_rate_limit_overflow_hits_total{{{sel}}}[$__rate_interval]))', "{{policy}}")], unit="ops", minimum=0,
         line=steps((None, GREEN), (0.001, RED)),
         desc="Starts counted in the one shared bucket because the limiter already holds 100,000 addresses. Any value is a caller with very many addresses (an IPv6 /48 has 65,536 /64s): real callers past the cap wait with it. Block the source in front of the edge; the alert `NativeStartLimitOverflow` fires on this.")


def rate_limits(b: Board, prefix: str) -> None:
    """Rate limit policies, in the order an operator asks: who was refused, who would be, is a policy too tight, is memory bounded."""
    b.row(f"{b.component} — Rate limits")
    sel = b.sel
    d = f"{prefix}_rate_limit_decisions_total"
    b.ts("Refused by a rate limit / s", [(f'sum by (policy) (rate({d}{{{sel}, result="limited"}}[$__rate_interval]))', "{{policy}}")], unit="reqps", minimum=0,
         desc="Calls answered 429, by policy. Only `enforce` policies appear here. A policy that refuses a steady share of one client's traffic is working; one that refuses many clients at once is too tight (see the share below).")
    b.ts("Would be refused / s (shadow)", [(f'sum by (policy) (rate({d}{{{sel}, result="would_limit"}}[$__rate_interval]))', "{{policy}}")], unit="reqps", minimum=0,
         desc="What a `shadow` policy counted and did not refuse. This is the number to read before switching a policy to enforce: if it is zero over a normal week the limit is safe, if it is not, ask who it would have refused (the log line per policy, once a minute) before enforcing.")
    b.ts("Share of calls a policy refuses", [(f'sum by (policy) (rate({d}{{{sel}, result=~"limited|would_limit"}}[$__rate_interval])) / clamp_min(sum by (policy) (rate({d}{{{sel}}}[$__rate_interval])), 0.001)', "{{policy}}")],
         unit="percentunit", minimum=0, maximum=1, line=steps((None, GREEN), (0.01, RED)),
         desc="Refused (or would be) / all calls the policy decided, shadow included. Above 1% sustained, the policy is cutting into normal traffic: raise its limit or burst, or narrow what it is keyed on, before it enforces.")
    b.ts("Keys tracked per policy", [(f"max by (policy) ({prefix}_rate_limit_tracked_keys{{{sel}}})", "{{policy}}")], unit="short", minimum=0,
         line=steps((None, GREEN), (100000, RED)),
         desc="Distinct callers (clients, users, addresses) a policy holds a bucket for, on the fullest pod. Dashed line: the 100,000 cap per policy, past which new keys share one overflow bucket.")
    b.ts("Keys over the cap / s", [(f"sum by (policy) (rate({prefix}_rate_limit_overflow_hits_total{{{sel}}}[$__rate_interval]))", "{{policy}}")], unit="ops", minimum=0,
         desc="Calls counted in the shared overflow bucket because the policy was at its key cap. Empty is healthy; non-zero is either far more callers than the cap or an attacker sending distinct keys, and those callers share one limit.")
    if prefix == "edge":
        b.ts("Pods the limit is divided by", [
            (f"max by (source) (edge_rate_limit_replicas{{{sel}}})", "in force ({{source}})"),
            (f"count(count by (pod) (http_server_requests_total{{{sel}}}))", "pods serving traffic"),
        ], unit="short", minimum=0,
             desc="`in force` is the number each pod divides a limit by, and where it came from: `dns` (replicas-from) or `policy` (the replicas of the policy set). `pods serving traffic` is how many pods answer. When they differ the limit is wrong by that factor: with more pods than in force the edge allows too much, with fewer it refuses too early.")
        b.ts("Where the caller's address comes from", [(f"sum by (source) (rate(edge_client_address_total{{{sel}}}[$__rate_interval]))", "{{source}}")], unit="reqps", minimum=0,
             desc="`forwarded`: read from the proxy's header. `socket`: the connection's peer, right when callers reach the edge directly; behind a proxy or load balancer it is the proxy's own address, the same for everyone, so address limits count everyone together. `forwarded_missing`: client-ip is forwarded but the header was absent or not an address: a misconfiguration, or a caller bypassing the proxy.")


def snapshot(b: Board) -> None:
    """auth and edge only: both start from the configuration snapshot when central is unreachable (#566)."""
    b.ts("Configuration served from the snapshot — age", [(f"max by (pod, cache) (config_snapshot_age_seconds{{{b.sel}}})", "{{pod}} {{cache}}")], unit="s", minimum=0,
         desc="Age of the configuration a cache is serving from its database snapshot because central could not be reached at startup. Zero is live. Anything else means that pod runs on configuration central last confirmed that long ago, and keeps retrying central in the background.")


def saturation(b: Board) -> None:
    """USE-style row: how close is the service to a limit, before latency says so."""
    b.row(f"{b.component} — Saturation")
    sel = b.sel
    cadvisor = f'namespace="$namespace", container="{b.component}"'
    b.ts("CPU cores in use", [(f"sum by (pod) (rate(process_cpu_seconds_total{{{sel}}}[$__rate_interval]))", "{{pod}}")], unit="short", minimum=0, w=6,
         desc="Per pod. Uneven lines mean uneven load balancing or a hot pod. Compare with the pod's CPU limit.")
    b.ts("CPU throttled", [(f"sum by (pod) (rate(container_cpu_cfs_throttled_periods_total{{{cadvisor}}}[$__rate_interval])) / clamp_min(sum by (pod) (rate(container_cpu_cfs_periods_total{{{cadvisor}}}[$__rate_interval])), 0.001)", "{{pod}}")],
         unit="percentunit", minimum=0, maximum=1, line=steps((None, GREEN), (0.1, RED)), w=6,
         desc="Share of scheduler periods in which the pod hit its CPU limit and was paused. Any sustained value adds latency that no CPU graph explains. Empty when the pod has no CPU limit.")
    b.ts("Time in garbage collection", [(f"sum by (pod) (rate(jvm_gc_collection_seconds_sum{{{sel}}}[$__rate_interval]))", "{{pod}}")], unit="percentunit", minimum=0, w=6,
         desc="Share of wall-clock time the JVM is paused for GC. Above a few percent the service is starved of memory.")
    b.ts("DB pool in use", [(f'sum by (pod) (db_client_connection_count{{{sel}, state="used"}}) / clamp_min(sum by (pod) (db_client_connection_max{{{sel}}}), 1)', "{{pod}}")], unit="percentunit", minimum=0, maximum=1,
         line=steps((None, GREEN), (0.9, RED)), w=6,
         desc="Checked-out connections / pool size, per pod. The pool is sampled; a short saturation can pass between samples, so also read the wait panel on the Database board." + NO_POOL_DATA)


def runtime(b: Board) -> None:
    b.row(f"{b.component} — Runtime (per pod)", collapsed=True)
    sel = b.sel
    b.ts("Heap", [
        (f'sum by (pod) (jvm_memory_used_bytes{{{sel}, area="heap"}})', "{{pod}} used"),
        (f'sum by (pod) (jvm_memory_max_bytes{{{sel}, area="heap"}})', "{{pod}} limit"),
    ], unit="bytes", minimum=0, desc="Heap in use against its limit. A sawtooth is normal (GC working); a floor that keeps rising is a leak.")
    b.ts("Threads", [(f"sum by (pod) (jvm_threads_current{{{sel}}})", "{{pod}}")],
         desc="Live JVM threads per pod. Unbounded growth is a thread leak.")


# -- the three boards -----------------------------------------------------------------------

def add_auth(b: Board, phase: str) -> None:
    b.use("auth")
    refresh = ', route=~"/token.grant_type=refresh_token"'
    overview(b, [
        ("Refreshes/s", f"sum({b.req_rate(refresh)})", dict(unit="reqps", desc="Clients exchanging a refresh token for a new access token -- how many sessions are being kept alive.")),
        ("Refresh rejected", b.ratio(b.req_rate(refresh + ', status_class!="2xx"'), b.req_rate(refresh)), dict(
            unit="percentunit", decimals=1,
            desc="Share of refresh attempts that were turned down: token expired, revoked, already used, or server error. Users behind these are signed out.",
            thresholds=steps((None, GREEN), (0.01, YELLOW), (0.05, RED)))),
    ])
    if phase == "overview":
        return
    traffic(b, latency_line=steps((None, GREEN), (0.12, RED)))

    b.row("auth — Token refresh")
    b.ts("Refreshes / s by result", [
        (f'sum by (status_class) ({b.req_rate(refresh)})', "{{status_class}}"),
    ], unit="reqps", stack=True,
         desc="2xx = new tokens issued. 4xx = refresh refused (expired, revoked, or a refresh token replayed -- compare with revocations on the right). 5xx = our failure.")
    b.ts("Refresh latency", fan(lambda q: b.quantile(q, refresh)), unit="s",
         line=steps((None, GREEN), (0.12, RED)), desc="Time to answer a refresh. The dashed line is the 120 ms target for /token.")
    b.ts("Refresh rejections / s by status", [(f'sum by (status) ({b.req_rate(refresh + ", status_class!=\"2xx\"")})', "HTTP {{status}}")], unit="reqps", stack=True,
         desc="Why refreshes fail, by HTTP status. 400/401 are the token being refused; 5xx is the service.")
    b.ts("Refresh tokens revoked / s", [(f'sum by (status_class) ({b.req_rate(", route=~\"/revoke.token_type=refresh\"")})', "{{status_class}}")], unit="reqps",
         desc="Clients and users explicitly revoking a refresh token (logout, 'sign out everywhere'). A spike is followed by rejected refreshes.")
    b.ts("Token requests / s by grant type", [(f'sum by (route) ({b.req_rate(", route=~\"/token.*\"")})', "{{route}}")], unit="reqps", stack=True,
         desc="authorization_code = a fresh sign-in finishing, refresh_token = an existing session renewing, client_credentials = service-to-service. A healthy system is dominated by refreshes.")
    b.ts("Token issuance latency ${tail:text} by grant type", [(b.quantile("$tail", ', route=~"/token.*"', by="route"), "{{route}}")], unit="s",
         line=steps((None, GREEN), (0.12, RED)), desc="p99 of each token grant. The dashed line is the 120 ms /token target.")

    b.row("auth — Sign-in")
    s = b.sel
    b.ts("Authorize requests / s by outcome", [(f"sum by (outcome) (rate(auth_authorize_total{{{s}}}[$__rate_interval]))", "{{outcome}}")], unit="ops", stack=True,
         desc="silent = the user already had a session and went straight through; interactive = the user must sign in; error = the request was rejected (reasons on the right).")
    b.ts("Authorize errors / s by reason", [(f'sum by (reason) (rate(auth_authorize_total{{{s}, outcome="error"}}[$__rate_interval]))', "{{reason}}")], unit="ops", stack=True,
         desc="Why /authorize refused. Mostly integration mistakes in a client application (bad redirect URI, missing PKCE, …).")
    b.ts("Sign-ins started vs completed", [
        (f"sum(rate(auth_conversation_started_total{{{s}}}[$__rate_interval]))", "started"),
        (f"sum(rate(auth_conversation_completed_total{{{s}}}[$__rate_interval]))", "completed"),
    ], unit="ops", desc="Users who began signing in vs users who finished. The gap is abandonment and failure -- the conversion of the funnel.")
    b.ts("Sign-in completion rate", [(f"sum(rate(auth_conversation_completed_total{{{s}}}[$__rate_interval])) / clamp_min(sum(rate(auth_conversation_started_total{{{s}}}[$__rate_interval])), 0.001)", "completed / started")],
         unit="percentunit", minimum=0, maximum=1, desc="Share of started sign-ins that completed. A drop with no traffic change means users are getting stuck -- check the step failures next.")
    b.ts("Failed attempts by step", [(f'sum by (step) (rate(auth_conversation_step_total{{{s}, result="failed"}}[$__rate_interval])) / clamp_min(sum by (step) (rate(auth_conversation_step_total{{{s}}}[$__rate_interval])), 0.001)', "{{step}}")],
         unit="percentunit", minimum=0, desc="For each sign-in step (password, OTP, passkey, …), the share of attempts that failed. Points at the factor users trip over.")
    argon2(b)
    rate_limits(b, "auth")
    overload(b)
    outbound(b)
    snapshot(b)
    saturation(b)
    runtime(b)


def add_edge(b: Board, phase: str) -> None:
    b.use("edge")
    proxied = ', route=~"/resources/.*"'
    web = ', route=~"/login.*|/complete|/logout.*|/permissions.*"'
    mobile = ', route=~"/native/.*"'
    overview(b, [
        ("Edge overhead ${tail:text}", f"histogram_quantile($tail, sum by (le) (rate(edge_proxy_overhead_seconds_bucket{b.http(OWN)}[$__rate_interval])))", dict(
            unit="s", thresholds=steps((None, GREEN), (0.015, RED)),
            desc="What edge itself adds to a proxied request before it reaches the resource (token and DPoP checks, revocation, permissions, rules), at the quantile chosen in the Tail quantile selector. Requests that waited on auth (a /userinfo call, or a refresh of an expired token) are left out: that wait is auth's latency, shown on the graph below. Red from the 15 ms budget. Proxied traffic is in the graphs below.")),
        ("Proxied/s", f"sum({b.req_rate(proxied)})", dict(unit="reqps", desc="Requests edge forwards to protected resources -- the traffic edge exists to carry.")),
    ])
    if phase == "overview":
        return
    s = b.sel
    traffic(b, title="Resources (API proxying, /resources/*)", extra=proxied, by_resource=True,
            what="web and mobile apps share this path, so it cannot be split further")
    # edge's own cost has no metric of its own; it is what is left of the proxied request after the calls
    # edge makes on its behalf (resource backend, auth userinfo) are taken off. All three series share
    # one denominator (proxied requests), so the pieces add up to the whole.
    res_srv = f'{{{s}, route=~"/resources/.*"}}'
    backend = f'{{{s}, peer!~"versola-(auth|central)[:.].*"}}'
    auth_lookup = f'{{{s}, peer=~"versola-auth[:.].*", route="userinfo"}}'
    n = f"sum(rate(http_server_request_duration_seconds_count{res_srv}[$__rate_interval]))"
    whole = f"sum(rate(http_server_request_duration_seconds_sum{res_srv}[$__rate_interval])) / {n}"
    in_backend = f"sum(rate(http_client_request_duration_seconds_sum{backend}[$__rate_interval])) / {n}"
    in_auth = f"sum(rate(http_client_request_duration_seconds_sum{auth_lookup}[$__rate_interval])) / {n}"
    b.ts("Where a proxied request spends its time (mean)", [
        (in_backend, "resource backend"),
        (in_auth, "auth lookup (userinfo)"),
        (f"{whole} - {in_backend} - {in_auth}", "edge itself"),
    ], unit="s", stack=True, minimum=0,
         desc="Average time per proxied request, split into the resource's own answer, the token lookup at auth, and what edge adds on top. The three add up to the proxy latency.")
    b.ts("Edge overhead (measured)", fan(lambda q: f"histogram_quantile({q}, sum by (le) (rate(edge_proxy_overhead_seconds_bucket{{{s}{OWN}}}[$__rate_interval])))"),
unit="s", line=steps((None, GREEN), (0.015, RED)),
         desc="Time edge itself spends on a request before it reaches the resource: token and DPoP checks, revocation, permissions, rules. Requests that waited on auth (a /userinfo call, a refresh of an expired token) are left out and shown on the next graph. The wait for the resource is not included. Measured per request in edge (edge_proxy_overhead_seconds), so the quantiles here are real. Dashed line: 15 ms budget. Empty until edge runs a build that includes the metric.")
    b.ts("Edge overhead by what it waited on (${tail:text})", [(f"histogram_quantile($tail, sum by (le, auth_call) (rate(edge_proxy_overhead_seconds_bucket{{{s}}}[$__rate_interval])))", "{{auth_call}}")], unit="s", minimum=0,
         desc="The same overhead split by whether the request waited on auth: none (edge's own work), userinfo (the /userinfo call an endpoint asks for), refresh (an expired token refreshed at auth). The last two are mostly auth's latency, so a high line there is read as auth being slow, not edge. No label on an edge build before it was added.")

    traffic(b, title="Web apps (browser sign-in and sign-out)", extra=web,
            what="/login and /complete finish a sign-in; /complete includes a code exchange with auth, so it carries auth's latency")
    traffic(b, title="Mobile apps (/native/*)", extra=mobile,
            what="start and complete = sign-in, token = refresh, revoke = sign-out; a 401 with a DPoP nonce is part of the normal handshake, not a failure")

    b.row("edge — Token revocation")
    b.ts("Revoked tokens held in cache", [(f"sum(revocation_cache_entries{{{s}}})", "entries")], desc="Entries in the revocation list edge checks every token against.")
    b.ts("Revocation sync lag", [(f"max by (pod) (revocation_cache_staleness_seconds{{{s}}})", "{{pod}}")], unit="s", minimum=0, line=steps((None, GREEN), (1, RED)),
         desc="Per pod. Flat at 0 is healthy: the last refresh succeeded. It is only written when a refresh happens, so a non-zero value means refreshes are failing and shows how long the pod has been without one.")
    b.ts("Revocation list refresh failures / s", [(f"sum(rate(revocation_cache_reload_failures_total{{{s}}}[$__rate_interval]))", "failures")], unit="ops",
         line=steps((None, GREEN), (0.001, RED)), desc="Any failure means revocations are not reaching edge, and revoked tokens may still be accepted.")
    b.ts("Replay protection (DPoP) pressure", [
        (f"sum(rate(dpop_shared_ring_fallbacks_total{{{s}}}[$__rate_interval]))", "fell back to shared check"),
        (f"sum(rate(dpop_local_ring_capacity_hits_total{{{s}}}[$__rate_interval]))", "local ring full"),
    ], unit="ops", desc="How often the in-memory replay-proof store overflowed. Empty is healthy; sustained values mean it is undersized for the traffic.")
    rate_limits(b, "edge")
    native_start_limit(b)
    overload(b)
    outbound(b)
    snapshot(b)
    saturation(b)
    runtime(b)


def handoff_keys(b: Board) -> None:
    """The sign-in handoff keys of the cells (#557): central makes a signing key for every cell and replaces it on a schedule, and each cell's
    auth signs a sign-in it hands to another cell with it. Four panels, each answering one question of the operator; the alerts of the same
    signals are in dashboards/alerts/versola-handoff-keys.rules.yaml. Central's gauges are set by every replica (hence `max`)."""
    central = 'namespace="$namespace", app_kubernetes_io_component="central"'
    auth = 'namespace="$namespace", app_kubernetes_io_component="auth"'
    b.row("Cells — sign-in handoff keys")
    b.ts("Handoff key age against rotate-every", [
        (f"max(central_handoff_key_age_seconds{{{central}}})", "oldest signing key"),
        ("vector($rotate_every_days * 86400)", "rotate-every"),
    ], unit="s", minimum=0, w=6, h=8,
        desc="Question: is central replacing the keys on schedule? The age of the oldest key a cell signs with. It climbs to rotate-every (set the "
             "variable at the top to central's handoff-keys.rotate-every, 30 days by default) plus publish-for (15 minutes by default), which is when "
             "the next key takes over, then drops. Action: if the line passes the rotate-every line by more than an hour, rotation is failing: see "
             "the alert HandoffKeyRotationFailing and the warnings of central that name the cell; the key in use goes on signing meanwhile.")
    b.ts("Cells without a handoff key", [(f"max(central_handoff_cells_without_key{{{central}}})", "cells without a key")], minimum=0, w=6, h=8,
         desc="Question: can every cell hand a sign-in over? Registered cells that have no handoff key in force. Healthy is 0. Action: above 0 for 10 "
              "minutes raises HandoffCellWithoutKey. Open Cells in the console, open the cell named No key and use Replace key; every cell has the "
              "new key within one cells-refresh-interval (15 seconds by default).")
    b.ts("Instances that cannot sign a handoff", [
        (f"count(auth_handoff_key_usable{{{auth}}} == 0) or vector(0)", "cannot sign"),
        (f"count(auth_handoff_key_usable{{{auth}}}) or vector(0)", "cells' instances"),
    ], minimum=0, w=6, h=8,
        desc="Question: is any auth of a cell unable to sign? Instances that publish auth_handoff_key_usable 0 (no key, a key it has not confirmed "
             "with central for longer than the signable-for time, a key past its not-after time, or an answer it could not decrypt), next to the "
             "instances that publish it at all (cells only). Action: a nonzero 'cannot sign' for 5 minutes raises HandoffInstanceCannotSign. Read "
             "its warnings: could not read the cells from central (central is not reached or its cells sync fails), or could not read the handoff key central published for this cell (it cannot decrypt it).")
    b.ts("Refused handoffs by reason", [(f"sum by (reason) (rate(auth_handoff_refused_total{{{auth}}}[$__rate_interval]))", "{{reason}}")],
         unit="ops", stack=True, w=6, h=8,
         desc="Question: why are seals handed to a cell being refused? Seals refused by this cell, by reason (forged, expired, replayed, elsewhere, "
              "another_browser, malformed, and the others of the closed set). Empty is healthy. Action: a few forged right after a key was "
              "replaced on request are expected. A steady rate of forged (alert HandoffSealsForged) is a forged seal or a cell signing with a key "
              "central has not published: compare with the previous panel. Expired in numbers is clock skew between cells beyond 10 seconds, or an edge that held the seal too long.")


def cells(b: Board) -> None:
    """The cells of a deployment (#547, #557): the moves of users between them, the retirement of a cell, and what edge does when it cannot send a request to a
    cell. Each panel answers one question of the operator and says what to do; the alerts of the same signals are in dashboards/alerts/versola-cells.rules.yaml.
    Central's gauges are set by every replica (hence `max`), edge's per pod. Nothing here measures a user directory that cannot be read
    (`directory_unavailable` is a code in the request's log line, not a metric): it is not drawn rather than drawn wrongly."""
    central = 'namespace="$namespace", app_kubernetes_io_component="central"'
    auth = 'namespace="$namespace", app_kubernetes_io_component="auth"'
    edge = 'namespace="$namespace", app_kubernetes_io_component="edge"'
    b.row("Cells — moves, retirement and routing")
    b.ts("User moves by phase", [(f"max by (phase) (central_user_moves{{{central}}})", "{{phase}}")], minimum=0, stack=True, w=8, h=8,
         desc="Question: are users moving through, and is one stuck? Moves that are not finished, by phase (leaving, exported, arrived, flipped, abandoning), as central last "
              "counted them; a drain or a rebalance fills it and it empties as the moves finish. Healthy: empty, or small and changing. Action: a move that stays "
              "at flipped for 30 minutes raises UserMoveParked (the source cell does not answer; open GET /users/moves and read `error`); a total that does not change while "
              "central_user_moves_finished_total stands still raises UserMovesStalled.")
    b.ts("User moves finished by outcome", [(f"sum by (outcome) (rate(central_user_moves_finished_total{{{central}}}[$__rate_interval]))", "{{outcome}}")],
         unit="ops", stack=True, w=8, h=8,
         desc="Question: do the moves end well? Moves finished per second, done (the user is in the target cell) or failed (abandoned after the attempts were used; the user "
              "stays in the source cell). Healthy: done only. Action: failed raises UserMovesFailing; GET /users/moves lists the failed moves with the closed code in `error` "
              "(a cell that does not answer is cell_unavailable or cell_timeout: restore it; arrive_too_large, export_too_large and invalid_document are the user's own data).")
    b.ts("Users left to move out of cells", [(f"max by (cell) (central_cell_users_remaining{{{central}}})", "{{cell}}")], minimum=0, w=8, h=8,
         desc="Question: is a drain or a rebalance emptying its cell, and how long is left? For each cell that is draining, the users the directory still places in it, counted up to "
              "10000 (a larger cell stays at 10000 until fewer are left: its progress is User moves finished by outcome); for each cell a rebalance is moving users out of, the "
              "users it has not moved yet. A line that falls is healthy: its slope is the rate, and the time left is the value over the "
              "slope (the cell's page in the console says it, from the same data). A cell has a line only while it is draining or rebalancing, and ends at 0. Action: a cell with "
              "users left and no move out of it finished for 30 minutes raises CellDrainStalled: GET /configuration/topology gives `drainBlocked` of the cell (no_open_cell, settings_differ, "
              "cell_unavailable) and `moveBlockers` (users whose move cannot succeed); GET /users/moves with the cell gives the phase and `error` of the oldest moves. A drain "
              "that is slower than wanted is raised with user-moves.parallel (12 by default, 32 at most), not by starting more drains.")
    b.ts("Cells by state", [(f"max by (state) (central_cells{{{central}}})", "{{state}}")], minimum=0, stack=True, w=8, h=8,
         desc="Question: how many cells are open, closed and draining? The cells registered in each state, as central counts them. Healthy: the open cells are the ones that take "
              "sign-ins, and draining is empty except while a cell is being emptied. Action: a cell that stays draining while no move out of it finishes is "
              "CellDrainStalled; no open cell at all is EdgeIssuerRefusing (no sign-in can start).")
    b.ts("Moves that broke an invariant, rows left behind", [
        (f"sum(rate(central_user_move_redelivered_total{{{central}}}[$__rate_interval]))", "rows changed after the departure (central)"),
        (f"sum(rate(auth_moved_out_changed_total{{{auth}}}[$__rate_interval]))", "completed with changed rows (cell)"),
        (f"sum by (kind) (rate(auth_move_rows_left_out_total{{{auth}}}[$__rate_interval]))", "rows left out: {{kind}}"),
        (f"sum by (state) (rate(auth_user_write_refused_total{{{auth}}}[$__rate_interval]))", "write stopped inside the transaction: {{state}}"),
    ], unit="ops", w=8, h=8,
         desc="Question: did anything reach a user's rows while they were moving, or fail to travel with them? The first two lines must stay at 0: a source cell's rows of a "
              "leaving user changed after the departure (UserMoveRedelivered, critical) or a move completed with rows that changed after the export (UserMovedWithChangedRows). "
              "Rows left out (by kind) are rows that could not be used in the target or were over the document's cap: expected in small numbers. Writes stopped inside the "
              "transaction (by state, leaving or moved) are the guard doing its job when a move began between a request's two checks. Action: a rate on the first two lines "
              "means a write path does not check the departure; read the error lines of central that name the user and both cells.")
    b.ts("Cell retirements", [
        (f"max by (state) (central_cell_retirements{{{central}}})", "{{state}}"),
        (f"sum(rate(central_cell_retirement_tombstones_total{{{central}}}[$__rate_interval])) * 60", "tombstones copied / min"),
    ], minimum=0, w=8, h=8,
         desc="Question: is a retirement of a cell making progress? Retirements by state (running, failed) and the tombstones copied to the heir per minute while one runs. "
              "Healthy: running with a copy rate above 0, then none. Action: failed for 15 minutes raises CellRetirementStalled (GET /configuration/topology shows the cell's "
              "retirement with the closed error code of the last attempt); running for an hour without a copy raises CellRetirementNotProgressing. A retirement that is not "
              "needed is cancelled with DELETE /configuration/cells/retirements.")
    b.ts("Directory claims released", [(f"sum(increase(central_user_claims_released_total{{{central}}}[$__rate_interval]))", "claims released")], minimum=0, w=8, h=8,
         desc="Question: is the directory naming cells that hold no user? Claims central released because the cell the directory named had no user behind them (a registration that "
              "claimed an address and never created the user). Expected: rare, and only for claims older than an hour. Action: a steady count means registrations fail in a "
              "cell between the claim and the user: read the audit events user.claim_released for the cell, then that cell's auth log. Each one is also audited.")
    b.ts("Cells edge leaves out", [
        (f"max by (cell) (edge_cell_set_aside{{{edge}}})", "set aside: {{cell}}"),
        (f"max(edge_cells_unusable{{{edge}}})", "left out for their pins (count)"),
        (f"sum by (cell) (rate(edge_cell_placements_moved_total{{{edge}}}[$__rate_interval]))", "placements moved away from {{cell}} / s"),
    ], minimum=0, w=8, h=8,
         desc="Question: can edge reach every cell, and does it use all that are registered? Set aside is 1 for a cell an edge could not reach lately (30 seconds after the last "
              "failure); new sign-ins go to other cells, and the users the cell holds get a page with Retry-After. Left out for their pins counts registered cells edge does not use "
              "because a pinned certificate is a certificate authority or cannot be read. Placements moved away counts new sign-ins edge sent to another cell after the first did "
              "not serve. Healthy: all 0. Action: set aside for 5 minutes raises EdgeCellSetAside (check the cell's auth, the ingress or mesh in front of it, and "
              "networkPolicy.extraIngress between releases); left out for its pins raises EdgeCellsUnusable (replace the pin with the cell's leaf certificate in the console).")
    b.ts("Sign-in pages edge refused", [(f"sum by (code) (rate(edge_issuer_refused_total{{{edge}}}[$__rate_interval]))", "{{code}}")],
         unit="ops", stack=True, w=8, h=8,
         desc="Question: is edge turning sign-ins away itself? Pages of the sign-in that edge answered with 503 or 413 instead of sending them to a cell, by closed code: "
              "cell_none_open (every registered cell is closed, draining or weightless), cell_unusable (every registered cell is left out for its pins), cell_unreachable "
              "(the cell it belongs to did not answer), issuer_body_too_large (413, a body over 100 KiB). Healthy: empty. Action: cell_none_open or cell_unusable for 5 minutes "
              "raises EdgeIssuerRefusing (critical: nobody can start a sign-in): open a cell or fix the pin; cell_unreachable is one cell down, see the previous panel.")
    handoff_forwarded(b, auth, edge)


def handoff_forwarded(b: Board, auth: str, edge: str) -> None:
    """The handoff of a sign-in to another cell, which edge forwards server-side (#557, design-edge-handoff.md): the first cell answers edge with a directive,
    edge posts the seal and the original request to the cell of the user and relays its answer. Nothing a browser carries is involved. Alerts: the group
    versola-handoff of dashboards/alerts/versola-cells.rules.yaml. The outcomes of the hop are the closed set of HandoffRelay.Outcome; `purpose` and `kind` are
    CellHandoff.Purpose (address, submission, registration, authorize, sso)."""
    b.ts("Handoffs taken by purpose", [(f"sum by (purpose) (rate(auth_handoff_taken_total{{{auth}}}[$__rate_interval]))", "{{purpose}}")],
         unit="ops", stack=True, w=8, h=8,
         desc="Question: are sign-ins moving between cells, and which kind? Seals a cell took, by purpose (address: the typed address belongs to another cell; submission: "
              "a credential submitted; registration; authorize and sso: a session held by another cell). Empty is healthy for a deployment with one cell or with users who stay "
              "in their cell. Action: none while it is steady. If the line stops while users still arrive in the wrong cell, read the two panels below (failed hops at edge, "
              "refused seals): the sign-ins are being lost between them.")
    b.ts("Handoffs that did not come through edge", [(f"sum by (purpose) (rate(auth_handoff_unforwarded_total{{{auth}}}[$__rate_interval]))", "{{purpose}}")],
         unit="ops", stack=True, w=8, h=8,
         desc="Question: does a request reach a cell without edge? A cell had to hand a sign-in over and the request did not carry edge's mark: nothing was sent, the person saw "
              "the step as unavailable. Healthy: empty. Action: any value raises HandoffUnforwarded. Either a route leads to auth past edge (an ingress, a load balancer or a "
              "client talking to the cell's auth directly): keep only edge's routes to auth's public port; or the edge in front of the cell is older than the cell: upgrade edge "
              "first, then the cells.")
    b.ts("Handoff refusals by reason", [(f"sum by (reason) (rate(auth_handoff_refused_total{{{auth}}}[$__rate_interval]))", "{{reason}}")],
         unit="ops", stack=True, w=8, h=8,
         desc="Question: why does a cell not take the seals it is handed? Seals refused, by closed reason: forged, expired, replayed, elsewhere, not_a_cell, another_browser, "
              "body, purpose, malformed, too_large. Healthy: empty, or a few replayed (a person who submitted twice). Action: forged in numbers raises HandoffSealsForged (see the "
              "handoff keys row above); more refused than taken for 10 minutes raises HandoffRefusedOutnumberTaken. expired: clocks that differ between cells or a seal held too "
              "long, check NTP; another_browser: the conversation cookie did not reach the cell, check what sits between edge and it; body: the replayed body is not the sealed "
              "one; elsewhere or not_a_cell: edge sent the seal to the wrong cell, compare edge's topology with the cells' ids; purpose or malformed: auth versions differ; too_large: "
              "a request over the bound, see the seal-size panel.")
    b.ts("Sign-ins that could not be handed over", [
        (f"sum by (purpose) (rate(auth_handoff_budget_total{{{auth}}}[$__rate_interval]))", "over the bound: {{purpose}}"),
        (f"sum by (purpose) (rate(auth_handoff_cell_unknown_total{{{auth}}}[$__rate_interval]))", "session of an unknown cell: {{purpose}}"),
    ], unit="ops", stack=True, w=8, h=8,
         desc="Question: is a sign-in kept in its cell for a reason other than a missing edge? over the bound: a conversation was handed over 5 times and the sixth was "
              "refused, the person saw the step as unavailable. session of an unknown cell: the browser's session names a cell central does not list, so the request went on "
              "as a sign-in without the session. Healthy: both empty. Action: over the bound above 5 in 15 minutes raises HandoffBudgetExhausted (a script walking addresses "
              "through one sign-in, or a client's page submitting in a loop: read auth's log for handoff_budget). An unknown cell is expected for as long as sessions last "
              "after a cell was deleted, people sign in again; with no cell deleted it is an auth that does not read the cells from central, see the handoff keys row above.")
    b.ts("Edge handoff hops by outcome", [(f"sum by (outcome) (rate(edge_issuer_handoff_total{{{edge}}}[$__rate_interval]))", "{{outcome}}")],
         unit="ops", stack=True, w=8, h=8,
         desc="Question: does the hop edge makes to the cell of the user succeed? Hops by closed outcome. relayed: the cell answered and its answer was passed on. refused: the "
              "cell did not take the seal (read the refusals panel). retried: a first connection failed and was made again, counted besides the outcome of the hop. Healthy: relayed "
              "only. Action: unreachable or failed raises EdgeHandoffTargetUnavailable (the cell is down, slow or cut off: EdgeCellSetAside, then its ingress and network policy); "
              "target_unknown or target_unusable raises EdgeHandoffTargetNotUsable (a cell edge has not read yet, or a pin: EdgeCellsUnusable); not_forwarded, directive_invalid, "
              "target_same, second_directive or too_large raises EdgeHandoffRefusedByProtocol (versions of edge and auth, the directory, an oversized request).")
    b.ts("Edge handoff hop latency", [
        (f"histogram_quantile(0.5, sum by (le) (rate(edge_issuer_handoff_seconds_bucket{{{edge}}}[$__rate_interval])))", "p50"),
        (f"histogram_quantile(0.95, sum by (le) (rate(edge_issuer_handoff_seconds_bucket{{{edge}}}[$__rate_interval])))", "p95"),
        (f"histogram_quantile(0.99, sum by (le) (rate(edge_issuer_handoff_seconds_bucket{{{edge}}}[$__rate_interval])))", "p99"),
    ], unit="s", minimum=0, w=8, h=8,
         desc="Question: how long does a person wait for the second cell? The time from edge receiving the directive to the cell's answer, over all outcomes, from a histogram "
              "with bounds from 5 ms to the deadline of 10 s (a quantile is interpolated inside a bucket, so read it to the bucket). Healthy: p99 well under a second. "
              "Action: a p99 that climbs to the deadline is a slow cell, and the failed outcome of the panel to the left follows: look at that cell's auth latency and its "
              "database, not at edge. A p50 that climbs for every cell is the network or edge itself.")
    b.ts("Size of a handoff seal", [
        (f"histogram_quantile(0.5, sum by (le, kind) (rate(auth_handoff_seal_chars_bucket{{{auth}}}[$__rate_interval])))", "p50 {{kind}}"),
        (f"histogram_quantile(0.99, sum by (le, kind) (rate(auth_handoff_seal_chars_bucket{{{auth}}}[$__rate_interval])))", "p99 {{kind}}"),
    ], unit="none", minimum=0, w=8, h=8, line=steps((None, GREEN), (128000, YELLOW), (262144, RED)),
         desc="Question: how near do the requests of the clients come to the bound of a seal? Characters of the seals a cell made to hand a sign-in over, by purpose (kind). The "
              "parameters of a request are held to 128 KiB, so a typical seal is a few thousand characters; the dashed lines are 128000 (yellow) and the cap of 262144 (red), "
              "the last bound of the histogram. Healthy: p99 a few thousand. Action: a p99 near 128000 is a client sending very large authorization requests (claims, "
              "authorization_details, resource): find it in the auth log and have it send a smaller one before a seal passes the cap and is refused as too_large "
              "(EdgeHandoffRefusedByProtocol, the too_large reason of the refusals panel).")


def add_central(b: Board, phase: str) -> None:
    b.use("central")
    sync = ', route=~".*/sync"'
    writes = ', method=~"POST|PUT|PATCH|DELETE"'
    overview(b, [
        ("Config syncs/s", f"sum({b.req_rate(sync)})", dict(unit="reqps", desc="Auth and edge pulling configuration (clients, resources, forms, locales). If this stops, they are running on stale config.")),
        ("Changes/min", f"sum({b.req_rate(writes)}) * 60", dict(unit="short", decimals=1, desc="Admin writes: create, update and delete across all configuration.")),
    ])
    if phase == "overview":
        return
    traffic(b)

    b.row("central — Configuration")
    s = b.sel
    b.ts("Config syncs / s by resource", [(f"sum by (route) ({b.req_rate(sync)})", "{{route}}")], unit="reqps", stack=True,
         desc="Pulls by auth and edge, per configuration kind. Expect a steady rate per replica of those services.")
    b.ts("Config sync latency ${tail:text}", [(b.quantile("$tail", sync, by="route"), "{{route}}")], unit="s",
         desc="How long auth and edge wait for configuration. Slow syncs mean slow propagation of every admin change.")
    b.ts("Config changes / s by endpoint", [(f"sum by (method, route) ({b.req_rate(writes)})", "{{method}} {{route}}")], unit="reqps", stack=True,
         desc="Admin changes by endpoint. A burst here is a deployment or a bulk edit -- expect syncs and cache reloads in auth/edge shortly after.")
    b.ts("Config changes by result", [(f"sum by (status_class) ({b.req_rate(writes)})", "{{status_class}}")], unit="reqps", stack=True,
         desc="Writes that took effect (2xx) vs refused (4xx: validation, permissions) vs failed (5xx).")

    handoff_keys(b)
    cells(b)

    b.row("central — Change notifications")
    b.ts("Notification listener connected", [(f"min by (pod) (db_notification_listener_connected{{{s}}})", "{{pod}}")], minimum=0, maximum=1,
         desc="1 = this pod is listening for database change notifications, 0 = it is not and may serve stale config until it reconnects.")
    b.ts("Notifications received / s", [(f"sum(rate(db_notifications_received_total{{{s}}}[$__rate_interval]))", "received")], unit="ops",
         desc="Change notifications arriving from the database.")
    b.ts("Listener trouble / s", [
        (f"sum(rate(db_notification_listener_reconnects_total{{{s}}}[$__rate_interval]))", "reconnects"),
        (f"sum(rate(db_notification_listener_silent_total{{{s}}}[$__rate_interval]))", "silent windows"),
        (f"sum(rate(db_notification_listener_queue_overflow_total{{{s}}}[$__rate_interval]))", "queue overflows"),
    ], unit="ops", desc="Reconnects, long stretches without any message, and dropped notifications. Empty is healthy.")
    overload(b)
    outbound(b)
    saturation(b)
    runtime(b)


def build_loadgen() -> Board:
    """The load generator's own board: loadgen_* from the coordinator and drivers, mockapi_* from the mock backend.
    Selected by `namespace` only (the loadgen chart has its own release and namespace; its pods carry no
    versola component label). `loadgen_step_duration_seconds` is read through its `_count`, which counts every
    recorded step whatever its outcome, the way the campaign report's refreshToCodeRatio does."""
    b = Board(
        "versola-loadgen", "Versola load generator",
        "The campaign as the emulator sees it: arrival and exchange rates, the refresh:code ratio against the target profile, the emulator's own health, and the mock backend. Read the Versola board for the system under test.",
        namespace_query="label_values(loadgen_campaign_info, namespace)", tags=["versola", "versola-loadgen"], with_tail=False,
    )
    sel = 'namespace="$namespace"'

    def step(name: str) -> str:
        return f'loadgen_step_duration_seconds_count{{{sel}, step="{name}"}}'

    code_rate = f"sum(rate({step('token-code')}[$__rate_interval]))"
    refresh_rate = f"sum(rate({step('token-refresh')}[$__rate_interval]))"
    code_range = f"sum(increase({step('token-code')}[$__range]))"
    refresh_range = f"sum(increase({step('token-refresh')}[$__range]))"
    ratio_target = steps((None, RED), (5, GREEN), (10, YELLOW))

    b.row("Campaign")
    b.text("`loadgen_campaign_info` carries `campaign`, `tenant`, `profile` and `token_mode`. The report (`GET /report/<campaign>`) states the same ratio as `refreshToCodeRatio`, counted over the measured phases only.", h=2)
    b.stat("Refresh : code ratio", f"{refresh_range} / clamp_min({code_range}, 1)", decimals=1, w=6,
           desc="Refresh exchanges per authorization-code exchange over the selected time range (token-refresh steps over token-code steps, every scenario, every outcome). The target profile is 5 to 10 (versolauth/versola#591); below 5 is red, above 10 yellow. The range includes warm-up and ramp phases; the report's refreshToCodeRatio is the measured phases only.",
           thresholds=ratio_target)
    b.stat("Code exchanges / s", code_rate, unit="reqps", decimals=1, w=4, desc="token-code steps: mobile logins, step-ups and the native-via-edge exchange.")
    b.stat("Refresh exchanges / s", refresh_rate, unit="reqps", decimals=1, w=4, desc="token-refresh steps: a resumed mobile session, the planned `session.refresh-count` refreshes and the TTL-gated one.")
    b.stat("Arrivals / s", f"sum(rate(loadgen_arrivals_total{{{sel}}}[$__rate_interval]))", unit="reqps", decimals=1, w=4, desc="Sessions started, all scenarios.")
    b.stat("Schedule lag", f"max(loadgen_schedule_lag_seconds{{{sel}}})", unit="s", decimals=2, w=3,
           desc="How far behind its schedule the slowest driver is. Above 250 ms the emulator, not the system, is adding to the latencies.",
           thresholds=steps((None, GREEN), (0.25, RED)))
    b.stat("Driver CPU", f"max(loadgen_driver_cpu_ratio{{{sel}}})", unit="percentunit", decimals=0, w=3,
           desc="The busiest driver's CPU as a share of its allocation. Above 40% the client's own queueing starts to show in the latencies.",
           thresholds=steps((None, GREEN), (0.4, RED)))
    b.ts("Refresh and code exchanges / s", [(refresh_rate, "token-refresh"), (code_rate, "token-code")], unit="reqps", minimum=0,
         desc="The two rates the ratio is made of. At the target profile the refresh line sits 5 to 10 times above the code line.")
    b.ts("Refresh : code ratio", [(f"{refresh_rate} / clamp_min({code_rate}, 0.001)", "refresh / code")], unit="suffix:×", minimum=0, line=ratio_target,
         desc="The same ratio over time. A campaign below 5 does not exercise the refresh path at the target profile: raise `session.refresh-count.mobile-mean`. The dashed lines mark 5 and 10.")
    b.ts("Exchanges / s by scenario", [(f'sum by (scenario, step) (rate(loadgen_step_duration_seconds_count{{{sel}, step=~"token-code|token-refresh"}}[$__rate_interval]))', "{{scenario}} {{step}}")],
         unit="reqps", stack=True, minimum=0, desc="Where the code and refresh exchanges come from: the mobile logins, step-up, and the refresh scenario.")
    b.ts("Refresh rejected / s", [(f"sum by (reason) (rate(loadgen_refresh_rejected_total{{{sel}}}[$__rate_interval]))", "{{reason}}")], unit="ops", minimum=0,
         desc="Refreshes the system refused (token revoked, expired or replayed). The report allows none; each ends the session.")

    b.row("Load")
    b.ts("Arrivals / s by scenario", [(f"sum by (scenario) (rate(loadgen_arrivals_total{{{sel}}}[$__rate_interval]))", "{{scenario}}")], unit="reqps", stack=True, minimum=0,
         desc="Sessions started per scenario, the open-model schedule the campaign was asked to hold.")
    b.ts("Steps / s by outcome", [(f"sum by (outcome) (rate(loadgen_outcomes_total{{{sel}}}[$__rate_interval]))", "{{outcome}}")], unit="ops", stack=True, minimum=0,
         desc="Every step by its taxonomy bucket. ok, stepup, forbidden and unauthorized are planned branches; transport, unexpected_status and malformed consume the error budget.")
    b.ts("Step latency p99", [(f'histogram_quantile(0.99, sum by (le, step) (rate(loadgen_step_duration_seconds_bucket{{{sel}, step=~"token-code|token-refresh|action"}}[$__rate_interval])))', "{{step}}")], unit="s", minimum=0,
         desc="Measured from the intended start of the step, so a driver that falls behind shows it. The /token p99 target is 120 ms.")
    b.ts("Flow latency p99", [(f"histogram_quantile(0.99, sum by (le, flow) (rate(loadgen_flow_duration_seconds_bucket{{{sel}}}[$__rate_interval])))", "{{flow}}")], unit="s", minimum=0,
         desc="Whole flows (a login, a refresh, a step-up, a business action) rather than single hops.")
    b.ts("Users busy and requests in flight", [
        (f"sum(loadgen_busy_users{{{sel}}})", "users in a session"),
        (f"sum(loadgen_inflight_requests{{{sel}}})", "requests in flight"),
    ], unit="short", minimum=0, desc="Concurrency the emulator is holding against the system.")
    b.ts("Population", [(f"max by (state) (loadgen_population{{{sel}}})", "{{state}}")], unit="short", minimum=0,
         desc="Virtual users by state, as the store counts them.")

    b.row("Emulator health")
    b.ts("Schedule lag", [(f"max by (scenario) (loadgen_schedule_lag_seconds{{{sel}}})", "{{scenario}}")], unit="s", minimum=0, line=steps((None, GREEN), (0.25, RED)),
         desc="Per scenario, the worst driver's lag behind the schedule. The dashed line is the 250 ms ceiling.")
    b.ts("Driver CPU", [(f"loadgen_driver_cpu_ratio{{{sel}}}", "{{pod}}")], unit="percentunit", minimum=0, maximum=1, line=steps((None, GREEN), (0.4, RED)),
         desc="Per driver pod, share of its CPU allocation. The dashed line is the 40% ceiling.")
    b.ts("DPoP nonce and transport retries / s", [
        (f"sum(rate(loadgen_dpop_nonce_retried_total{{{sel}}}[$__rate_interval]))", "DPoP nonce"),
        (f"sum(rate(loadgen_transport_retried_total{{{sel}}}[$__rate_interval]))", "closed connection"),
    ], unit="ops", minimum=0,
         desc="Calls repeated once: a nonce the driver did not yet hold (flat in steady state; rising means the system rotates nonces faster than the fleet reuses them), and a connection the far side closed before answering (a proxy retiring connections).")
    b.ts("Emulator faults", [
        (f"sum(increase(loadgen_latency_clamped_total{{{sel}}}[$__rate_interval]))", "latencies clamped"),
        (f"sum(increase(loadgen_store_flush_dropped_total{{{sel}}}[$__rate_interval]))", "store rows dropped"),
    ], unit="short", minimum=0, line=steps((None, GREEN), (1, RED)),
         desc="Both must stay 0: a clamped latency makes the reported tail a floor, a dropped write-behind row loses a session's state.")

    b.row("Mock backend")
    b.ts("Requests / s by endpoint", [(f"sum by (endpoint) (rate(mockapi_requests_total{{{sel}}}[$__rate_interval]))", "{{endpoint}}")], unit="reqps", stack=True, minimum=0,
         desc="What the protected resources behind edge are asked for.")
    b.ts("Sampled delay p99 by profile", [(f"histogram_quantile(0.99, sum by (le, profile) (rate(mockapi_delay_seconds_bucket{{{sel}}}[$__rate_interval])))", "{{profile}}")], unit="s", minimum=0,
         desc="The backend's configured latency, which every measurement is taken against. It must sit within its configured 1 to 50 ms.")
    return b



# -- ingress ----------------------------------------------------------------------------------

ING = 'exported_namespace="$namespace"'
ING_REQ = f"nginx_ingress_controller_requests{{{ING}}}"


def ing_rate(extra: str = "") -> str:
    return f"sum(rate(nginx_ingress_controller_requests{{{ING}{extra}}}[$__rate_interval]))"


def ing_quantile(q, metric: str, by: str = "") -> str:
    group = f"le, {by}" if by else "le"
    return f"histogram_quantile({q}, sum by ({group}) (rate({metric}_bucket{{{ING}}}[$__rate_interval])))"


def ingress_tiles(b: Board, full: bool) -> None:
    """The front door's key signals. Metrics are ingress-nginx's (`nginx_ingress_controller_*`), selected by the namespace of the
    Ingress objects (`exported_namespace`) so they follow the Env selector; they are empty when another controller fronts the services."""
    b.stat("Requests/s", ing_rate(), unit="reqps", desc="Requests the ingress controller answers for this environment's Ingress objects, any status.")
    b.stat("Server errors", b.ratio(f"rate(nginx_ingress_controller_requests{{{ING}, status=~\"5..\"}}[$__rate_interval])", f"rate(nginx_ingress_controller_requests{{{ING}}}[$__rate_interval])"),
           unit="percentunit", decimals=2, thresholds=steps((None, GREEN), (0.001, YELLOW), (0.01, RED)),
           desc="Share of requests answered 5xx at the front door: the services failing or unreachable (502/503/504). Yellow from 0.1%, red from 1%.")
    b.stat("Latency ${tail:text}", ing_quantile("$tail", "nginx_ingress_controller_request_duration_seconds"), unit="s",
           desc="Whole request as the ingress sees it, from the first byte of the request to the last byte of the response, at the quantile chosen in Tail quantile. Includes slow clients.")
    b.stat("Upstream latency ${tail:text}", ing_quantile("$tail", "nginx_ingress_controller_response_duration_seconds"), unit="s",
           desc="Time the service behind the ingress took to answer, at the chosen quantile. The gap to the request latency is the network and the client.")
    if full:
        b.stat("Client closed (499) / s", ing_rate(', status="499"'), unit="ops", decimals=2, thresholds=steps((None, GREEN), (0.1, YELLOW)),
               desc="Requests the client abandoned before the answer came: timeouts on the client side. A burst here with a calm server is the signature of a slow or overloaded client, or a network problem.")
        b.stat("Active connections", "sum(nginx_ingress_controller_nginx_process_connections{state=\"active\"})", desc="Open client connections across controller pods.")
        b.stat("Config reload", "min(nginx_ingress_controller_config_last_reload_successful)", thresholds=steps((None, RED), (1, GREEN)),
               desc="1 = the last configuration reload succeeded on every controller pod. 0 means the controller is running an older configuration than the cluster describes.")
        b.stat("Certificate expires in", "min(nginx_ingress_controller_ssl_expire_time_seconds) - time()", unit="s",
               thresholds=steps((None, RED), (7 * 86400, YELLOW), (21 * 86400, GREEN)), desc="Soonest certificate expiry across hosts served by the controller. Red below a week.")


def add_ingress_overview(b: Board) -> None:
    b.row("Overview — ingress")
    ingress_tiles(b, full=False)


def build_ingress() -> Board:
    b = Board(
        "versola-ingress", "Versola — Ingress",
        "The front door: ingress-nginx traffic, errors and latency for the selected environment. Empty if another controller fronts the services.",
        namespace_query="label_values(nginx_ingress_controller_requests, exported_namespace)",
    )
    b.row("Overview")
    ingress_tiles(b, full=True)
    b.row("Traffic and errors")
    b.ts("Requests / s by status class", [(f'sum by (class) (label_replace(rate(nginx_ingress_controller_requests{{{ING}}}[$__rate_interval]), "class", "${{1}}xx", "status", "(.).."))', "{{class}}")], unit="reqps", stack=True,
         desc="2xx and 3xx are service; 4xx is callers (401 is part of the DPoP and token handshakes); 5xx is the service or the path to it failing.")
    b.ts("Requests / s by service", [(f"sum by (service) (rate(nginx_ingress_controller_requests{{{ING}}}[$__rate_interval]))", "{{service}}")], unit="reqps", stack=True,
         desc="Which backend Service the ingress sent the requests to.")
    b.ts("Errors / s (4xx and 5xx) by service and status", [(f'sum by (service, status) (rate(nginx_ingress_controller_requests{{{ING}, status=~"[45].."}}[$__rate_interval]))', "{{service}} {{status}}")], unit="reqps", stack=True,
         desc="Which failures, from which service. 499 is the client giving up; 502/503/504 is the service not answering.")
    b.ts("Server errors (5xx) share by service", [(f'sum by (service) (rate(nginx_ingress_controller_requests{{{ING}, status=~"5.."}}[$__rate_interval])) / clamp_min(sum by (service) (rate(nginx_ingress_controller_requests{{{ING}}}[$__rate_interval])), 0.001)', "{{service}}")],
         unit="percentunit", minimum=0, line=steps((None, GREEN), (0.01, RED)), desc="Per service, the share of its requests answered 5xx at the ingress.")
    b.row("Latency")
    b.ts("Request latency", fan(lambda q: ing_quantile(q, "nginx_ingress_controller_request_duration_seconds")), unit="s",
         desc="Whole request as the ingress sees it, p50, p95, p99 and the tail quantiles up to the selected one." + TAIL_NOTE)
    b.ts("Upstream (service) latency", fan(lambda q: ing_quantile(q, "nginx_ingress_controller_response_duration_seconds")), unit="s",
         desc="Time the backend took to answer, p50, p95, p99 and the tail quantiles up to the selected one. Compare with the request latency above: the gap is the network and the client." + TAIL_NOTE)
    b.ts("Slowest services (${tail:text})", [(f"topk(5, {ing_quantile('$tail', 'nginx_ingress_controller_request_duration_seconds', by='service')})", "{{service}}")], unit="s",
         desc="The five services with the highest request latency at the chosen quantile.")
    b.ts("Slowest ingress hosts and paths (${tail:text})", [(f"topk(5, {ing_quantile('$tail', 'nginx_ingress_controller_request_duration_seconds', by='host, path')})", "{{host}}{{path}}")], unit="s",
         desc="The five host and path pairs with the highest request latency at the chosen quantile.")
    b.row("Controller")
    b.ts("Connections", [("sum by (state) (nginx_ingress_controller_nginx_process_connections)", "{{state}}")], minimum=0,
         desc="Client connections by state across controller pods. A pile of `waiting` is idle keep-alive; `active` is work in progress.")
    b.ts("Traffic volume", [
        (f"sum(rate(nginx_ingress_controller_request_size_sum{{{ING}}}[$__rate_interval]))", "received"),
        (f"sum(rate(nginx_ingress_controller_response_size_sum{{{ING}}}[$__rate_interval]))", "sent"),
    ], unit="Bps", minimum=0, desc="Bytes per second of request and response bodies and headers.")
    b.ts("Configuration reloads", [("sum(increase(nginx_ingress_controller_success[$__rate_interval]))", "successful reloads"), ("sum(increase(nginx_ingress_controller_errors[$__rate_interval]))", "failed reloads")], minimum=0,
         desc="How often the controller reloaded its configuration. A reload during a load test is a place to look for a hiccup.")
    return b


# -- database ---------------------------------------------------------------------------------

def build_db() -> Board:
    """The database as each service sees it (client side: pool, queries, WAL as the service samples it, table sizes, cleanup).
    One board with a Service selector instead of three copies; no host metrics (CPU, disk): those belong to the database platform."""
    services = [{"text": c, "value": c, "selected": c == "auth"} for c in ("auth", "central", "edge")]
    b = Board(
        "versola-db", "Versola — Database",
        "The database as each service sees it: connection pool, query latency, write-ahead log, table sizes and expired-row cleanup. Pick the service at the top. Host metrics (CPU, disk, replication) come from the database platform, not from here.",
        extra_vars=[{
            "name": "service", "label": "Service", "type": "custom", "query": "auth,central,edge",
            "current": {"text": "auth", "value": "auth", "selected": True}, "options": services,
            "multi": False, "includeAll": False, "hide": 0,
        }],
    )
    b.component = "$service"
    b.sel = 'namespace="$namespace", app_kubernetes_io_component="$service"'
    b.phase = "detail"
    sel = b.sel
    b.row("Overview")
    b.stat("DB pool", POOL_PCT.format(sel=sel), unit="percentunit", decimals=0, thresholds=steps((None, GREEN), (0.7, YELLOW), (0.9, RED)),
           desc="Share of database connections checked out. Near 100% requests start queueing for a connection." + NO_POOL_DATA)
    b.stat("Waiting for a connection ${tail:text}", f"histogram_quantile($tail, sum by (le) (rate(db_client_connection_wait_time_seconds_bucket{{{sel}}}[$__rate_interval])))", unit="s",
           thresholds=steps((None, GREEN), (0.01, YELLOW), (0.1, RED)), desc="Time a request queues for a connection before it reaches the database, at the chosen quantile. Should be near 0.")
    b.stat("Query latency ${tail:text}", f"histogram_quantile($tail, sum by (le) (rate(db_client_operation_duration_seconds_bucket{{{sel}}}[$__rate_interval])))", unit="s",
           desc="Database operations, every repository, at the chosen quantile (client side).")
    b.stat("Failed queries / s", f'sum(rate(db_client_operation_duration_seconds_count{{{sel}, outcome!="success"}}[$__rate_interval])) or vector(0)', unit="ops", decimals=2,
           thresholds=steps((None, GREEN), (0.001, RED)), desc="Database operations that did not succeed. Must be 0.")
    db_pool(b)
    db_queries(b)
    wal(b)
    cleanup(b, volume=[], expiring=".*")
    other(b)
    return b


# -- antifraud --------------------------------------------------------------------------------

RED_SERIES = [{"matcher": {"id": "byRegexp", "options": ".*"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]}]


def build_antifraud() -> Board:
    """The antifraud module of auth, read for a shadow-mode rollout: what it decided, what it would have done had it
    enforced, and whether the pipeline that feeds and stores its decisions is healthy. Some metrics are only on `main` once
    the shadow, store and api PRs of the antifraud work are merged; a panel on a missing metric stays empty."""
    b = Board(
        "versola-antifraud", "Versola — Antifraud",
        "The antifraud module of auth: decisions and what enforcing would have changed, rules, challenges, the SMS budget, the event pipeline, "
        "velocity counters, lists, detectors and storage. Written for a shadow-mode rollout: read Decisions first. Alert rules for the same signals: dashboards/alerts/versola-antifraud.rules.yaml.",
        with_tail=False,
    )
    b.use("auth")
    s = b.sel
    r = b.rate

    def total(metric: str, extra: str = "") -> str:
        return f"sum({r(metric, extra)})"

    def rng(metric: str, extra: str = "") -> str:
        return f"sum(increase({metric}{{{s}{extra}}}[$__range])) or vector(0)"

    def share(part: str, whole: str) -> str:
        return b.ratio(part, whole)

    dec = "antifraud_decisions_total"

    # -- decisions --------------------------------------------------------------------------
    b.row("auth — Decisions")
    b.stat("Decisions / s", total(dec), unit="ops", decimals=2,
           desc="Antifraud decisions taken by this service: one per request that was judged. Empty means nothing is being judged: the engine is off, or no request has asked for a code.")
    b.stat("Would be refused or challenged", share(r(dec, ', would_action!="Allow"'), r(dec)), unit="percentunit", decimals=1,
           desc="Share of decisions whose would-be action (what the rules decided) was not Allow: Challenge, Fake or Block. In shadow mode this is the number to judge enforcing by: near the real share of bad traffic is right, a large share of ordinary traffic means a rule or a threshold is too tight.")
    b.stat("Let through, would be stopped", share(r(dec, ', action="Allow", would_action!="Allow"'), r(dec)), unit="percentunit", decimals=1,
           desc="Share of decisions that were acted on as Allow although the rules decided Challenge, Fake or Block. That is shadow mode working: the request went through and the decision was only recorded. After switching to enforce this falls to 0 (a failed evaluation under `failure-action` aside).")
    b.stat("Evaluation failures", rng("antifraud_evaluation_failed_total"), unit="short", decimals=0, thresholds=steps((None, GREEN), (1, RED)),
           desc="Evaluations that gave no decision in the selected time range (timeout, error or tuning unavailable); `failure-action` was applied instead. Must be 0: any is red.")
    b.ts("Decisions / s by would-be action", [(f"sum by (would_action) ({r(dec)})", "{{would_action}}")], unit="ops", stack=True, minimum=0,
         desc="What the rules decided, whatever was done about it. Mostly Allow is healthy; Challenge, Fake and Block here are what enforcing would do.")
    b.ts("Share not allowed: would-be vs acted", [
        (share(r(dec, ', would_action!="Allow"'), r(dec)), "would be (decided)"),
        (share(r(dec, ', action!="Allow"'), r(dec)), "acted on"),
    ], unit="percentunit", minimum=0,
         desc="Share of decisions that were not Allow, by what was decided and by what was done. In shadow mode the second line is flat at 0 while the first shows what enforcing would change; in enforce mode they are the same line.")
    b.ts("Acted on / s by action", [(f"sum by (action) ({r(dec)})", "{{action}}")], unit="ops", stack=True, minimum=0,
         desc="What was really done to requests. In shadow mode it is all Allow. Side by side with the panel on the right.")
    b.ts("Would have been / s by would-be action", [(f"sum by (would_action) ({r(dec)})", "{{would_action}}")], unit="ops", stack=True, minimum=0,
         desc="What the decisions were. Compare with the panel on the left: the gap between them is what switching to enforce would change.")
    b.ts("Evaluation failures / s by reason", [(f"sum by (reason) ({r('antifraud_evaluation_failed_total')})", "{{reason}}")], unit="ops", minimum=0, overrides=RED_SERIES,
         desc="Evaluations with no decision: `timeout` (the engine took too long), `error` (an unexpected failure), `tuning_unavailable` (the tuned settings were never read). Empty is healthy; any value is red, and `failure-action` was applied to those requests.")

    # -- rules ------------------------------------------------------------------------------
    b.row("auth — Rules")
    fired = "antifraud_rules_fired_total"
    b.ts("Rules fired / s (enforcing)", [(f'topk(10, sum by (rule) ({r(fired, ", shadow=\"false\"")}))', "{{rule}}")], unit="ops", minimum=0,
         desc="The ten rules that fired most, among rules that count towards the decision. A rule that fires on most requests is a rule that is too wide.")
    b.ts("Rules fired / s (shadow rules)", [(f'topk(10, sum by (rule) ({r(fired, ", shadow=\"true\"")}))', "{{rule}}")], unit="ops", minimum=0,
         desc="The ten most frequent rules that only record (`shadow:<name>` in the decision) and take no part in it. Read these before making a rule count: a rule that would fire on ordinary traffic must not be promoted.")
    b.ts("Rules fired — share of decisions", [(f"topk(10, sum by (rule, shadow) ({r(fired)})) / scalar(clamp_min({total(dec)}, 0.001))", "{{rule}} (shadow={{shadow}})")], unit="percentunit", minimum=0,
         desc="Each rule's firing rate over the decisions per second. Several rules can fire on one request, so the shares do not add up to 100%.")

    # -- challenges -------------------------------------------------------------------------
    ch = "antifraud_challenges_total"
    b.row("auth — Challenges")
    b.stat("Proof of work: solved", share(r(ch, ', kind="pow", outcome="challenge_passed"'), r(ch, ', kind="pow", outcome=~"challenge_passed|challenge_failed"')), unit="percentunit", decimals=0,
           desc="Of the proofs of work that were answered, the share that were right. Real browsers solve nearly all; a low share is scripts guessing, or a difficulty a phone cannot meet.")
    b.stat("Proof of work: answered", share(r(ch, ', kind="pow", outcome=~"challenge_passed|challenge_failed"'), r(ch, ', kind="pow", outcome="challenged"')), unit="percentunit", decimals=0,
           desc="Of the proofs of work put to clients, the share that came back with an answer. The rest are clients that cannot or will not do the work (no script, a bot that gave up): that is the point of the challenge. Falls if real users cannot solve it.")
    b.stat("Pause: paid", share(r(ch, ', kind="pause", outcome="challenge_passed"'), r(ch, ', kind="pause", outcome="challenged"')), unit="percentunit", decimals=0,
           desc="Of the pauses imposed on clients that cannot answer a proof of work, the share followed by the request that completed it and got the code. Real people wait and come back; a low share is traffic that leaves.")
    b.stat("Challenges / s", total(ch, ', outcome="challenged"'), unit="ops", decimals=2,
           desc="Challenges put to clients. Empty while no decision is Challenge, which in shadow mode is always: nothing is challenged until enforcing.")
    b.ts("Challenges / s by kind and outcome", [(f"sum by (kind, outcome) ({r(ch)})", "{{kind}} {{outcome}}")], unit="ops", stack=True, minimum=0,
         desc="`challenged` is a challenge put to a client, `challenge_passed` a right answer, `challenge_failed` a wrong one. `pow` is the proof of work, `pause` the wait for clients that cannot do one. Empty in shadow mode: nothing is challenged until enforcing.")
    b.ts("Pass rate and answered share", [
        (share(r(ch, ', kind="pow", outcome="challenge_passed"'), r(ch, ', kind="pow", outcome=~"challenge_passed|challenge_failed"')), "pow: right of those answered"),
        (share(r(ch, ', kind="pow", outcome=~"challenge_passed|challenge_failed"'), r(ch, ', kind="pow", outcome="challenged"')), "pow: answered of challenged"),
        (share(r(ch, ', kind="pause", outcome="challenge_passed"'), r(ch, ', kind="pause", outcome="challenged"')), "pause: paid of imposed"),
    ], unit="percentunit", minimum=0, maximum=1,
         desc="A challenge that people pass and bots do not has a high pass rate among those answered and a lower answered share. Both low at once means real users are failing it.")

    # -- sms budget -------------------------------------------------------------------------
    b.row("auth — SMS budget")
    b.ts("Refused / s by reason and mode", [(f"sum by (reason, mode) ({r('antifraud_sms_budget_refused_total')})", "{{reason}} ({{mode}})")], unit="ops", stack=True, minimum=0,
         desc="Codes the SMS budget closed a range to: `cap` (sentPerHour reached), `conversion` (too few codes verified: entered, or passed by passkey). `shadow` means the code went out all the same and the number is what enforcing would refuse; `enforce` is a refusal that happened. Empty while the budget is off (the default).")
    b.ts("SMS budget writes that failed per s", [(f"sum by (what) ({r('antifraud_sms_budget_failed_total')})", "{{what}}")], unit="ops", minimum=0,
         desc="The writes of the SMS budget (kept in the cell's database) that do not fail the request they are made on: `verify` (a verified code that was not counted, so a range looks less converted than it is), `release` (a code that was not given back, so a range looks fuller than it is) and `prune` (rows past the hour not deleted). Empty is healthy. While it is not, check the cell's database; a code to send that cannot be counted fails the sign-in step and shows as errors on that endpoint, not here.")

    # -- event pipeline ---------------------------------------------------------------------
    ev = "antifraud_events_"
    b.row("auth — Event pipeline")
    b.ts("Events enqueued, written and dropped / s", [
        (r(ev + "enqueued_total"), "enqueued"),
        (r(ev + "written_total"), "written"),
        (f"sum by (reason) ({r(ev + 'dropped_total')})", "dropped: {{reason}}"),
    ], unit="ops", minimum=0,
         desc="Every request leaves an event; a writer stores them in batches. Healthy: written follows enqueued, and dropped is empty. `throttled_shed` is the log giving way under load, `queue_full` and `write_failed` are lost events, `shutdown` is a pod stopping with a queue.")
    b.ts("Events dropped / s by reason", [(f"sum by (reason) ({r(ev + 'dropped_total')})", "{{reason}}")], unit="ops", minimum=0,
         desc="Events the log lost. Empty is healthy. `queue_full` and `write_failed` lose statistics (the decisions themselves are not affected); `build_failed` is a request that could not be described.")
    b.ts("Event queue size", [(f"max by (pod) (antifraud_event_queue_size{{{s}}})", "{{pod}}")], unit="short", minimum=0,
         desc="Events waiting for the writer, sampled each time the writer takes a batch. Near 0 is healthy; a queue that stays high is a database that cannot keep up.")
    b.ts("Backlog growth: enqueued − written − dropped", [
        (f"{total(ev + 'enqueued_total')} - {total(ev + 'written_total')} - ({total(ev + 'dropped_total', ', reason=~\"write_failed|shutdown\"')} or vector(0))", "net growth"),
    ], unit="ops",
         desc="Events that entered the queue and were neither written nor lost after entering (drops before the queue, `queue_full` and `throttled_shed`, are not in `enqueued`). Around 0 is healthy; above 0 for long is a queue filling up.")

    # -- velocity ---------------------------------------------------------------------------
    b.row("auth — Velocity")
    b.ts("Buckets flushed / s", [(r("antifraud_velocity_flushed_total"), "flushed")], unit="ops", minimum=0,
         desc="Counter buckets this service wrote to the database so that every instance sees the others' counts. Follows traffic; flat at 0 under traffic is a writer that does not run.")
    b.ts("Velocity failures / s by what", [(f"sum by (what) ({r('antifraud_velocity_failed_total')})", "{{what}}")], unit="ops", minimum=0,
         desc="`flush` (writing counts), `load` (reading the other instances' counts), `prune` (removing old rows). Empty is healthy; while it fails the counts are per instance only, so a limit is looser by the number of instances.")
    b.ts("Keys tracked", [(f"max by (pod) (antifraud_velocity_keys{{{s}}})", "{{pod}}")], unit="short", minimum=0,
         desc="Keys (networks, devices, ranges, phones) held in memory on each pod. Grows with distinct callers and is bounded by `velocity.max-keys`; a pod pinned at the bound is being flooded with keys.")
    b.ts("Keys not counted or evicted / s", [
        (r("antifraud_velocity_untracked_total"), "not counted (table full)"),
        (r("antifraud_velocity_evicted_total"), "evicted (seen once)"),
    ], unit="ops", minimum=0,
         desc="`not counted`: requests whose key could not be admitted to a full table, so no counter limited them. Rare once a full table evicts by sampling; any value is a flood of distinct keys far above `velocity.max-keys` or a table too small. `evicted`: keys that made room for a new one; a steady stream is a flood of distinct keys.")

    # -- lists ------------------------------------------------------------------------------
    b.row("auth — Lists")
    hits = "antifraud_list_hits_total"
    b.ts("List hits / s", [(f"sum by (list_type, value_type, shadow) ({r(hits)})", "{{list_type}} {{value_type}} (shadow={{shadow}})")], unit="ops", minimum=0,
         desc="Requests that matched a list entry, by list, kind of value and whether the entry is a `shadow` one (matched, enforces nothing). Written every 30 seconds, so it is stepped. A shadow entry that hits ordinary traffic must not be made enforcing.")
    b.ts("List and tuning refresh failures", [
        (f"sum(increase(antifraud_list_refresh_failed_total{{{s}}}[$__rate_interval]))", "list refresh failed"),
        (f"sum(increase(antifraud_tuning_refresh_failed_total{{{s}}}[$__rate_interval]))", "tuning refresh failed"),
        (f"sum(increase(antifraud_list_hit_flush_failed_total{{{s}}}[$__rate_interval]))", "hit counts not written"),
    ], unit="short", minimum=0,
         desc="A refresh that fails keeps the previous lists or tuning (fail open), so nothing breaks at once but changes stop arriving. Empty is healthy.")
    b.ts("List snapshot age", [(f"time() - max by (pod) (antifraud_lists_refreshed_timestamp_seconds{{{s}}})", "{{pod}}")], unit="s", minimum=0, line=steps((None, GREEN), (600, RED)),
         desc="Seconds since the lists were last read successfully. A minute or so is healthy (the refresh interval). The dashed line is the alert: 10 minutes means the pod enforces lists that old, and a hung refresh moves no failure counter, so this is the only place it shows. Empty while lists are off.")
    b.ts("Tuning age", [(f"time() - max by (pod) (antifraud_tuning_refreshed_timestamp_seconds{{{s}}})", "{{pod}}")], unit="s", minimum=0, line=steps((None, GREEN), (600, RED)),
         desc="Seconds since the tuned settings (mode, thresholds, weights) were last read successfully. A few seconds is healthy (the refresh interval). The dashed line is the alert at 10 minutes: a pod that old ignores a switch from shadow to enforce.")

    b.ts("Policy copy age", [(f"time() - max by (pod) (antifraud_policy_synced_timestamp_seconds{{{s}}})", "{{pod}}")], unit="s", minimum=0, line=steps((None, GREEN), (600, RED)),
         desc="Is every auth instance enforcing the antifraud policy central has right now, and if not, which one is behind and for how long? Seconds since each instance last copied central's antifraud settings and lists; a few seconds is healthy. "
              "The dashed line is the alert AntifraudPolicyCopyStale (10 minutes). Action: an instance over the line is not learning of changes, so a list entry or a settings change made in central is NOT enforced on it until it catches up; "
              "check that it reaches central (network, central's health, the sync token) and read the failures panel beside this one. An instance that has never copied has no value and is missing from this panel, not drawn as zero; "
              "if an instance you expect is absent, treat it as behind. Same expression as the alert, per instance instead of the oldest in the namespace.")
    b.ts("Policy copy failures / s", [(f"sum by (pod) ({r('antifraud_policy_sync_failed_total')})", "{{pod}}")], unit="ops", minimum=0, overrides=RED_SERIES,
         desc="Failed attempts to copy the antifraud policy from central, per instance. Empty is healthy. A failing instance keeps enforcing the copy it has, so nothing breaks at once, but changes made in central stop arriving; "
              "check that the instance reaches central (network, central's health, the sync token). An instance that has never copied appears here and not in the age panel beside it.")

    # -- detectors and resets ---------------------------------------------------------------
    b.row("auth — Detectors and resets")
    b.ts("Proposals created / s by kind", [(f"sum by (kind) ({r('antifraud_proposals_created_total')})", "{{kind}}")], unit="ops", minimum=0,
         desc="List entries the detectors proposed (they never create one). Empty while the detectors are off (the default) or nothing looks anomalous; a steady stream is worth reading in the console.")
    b.ts("Detector and housekeeping failures", [
        (f"sum by (kind) (increase(antifraud_detector_failed_total{{{s}}}[$__rate_interval]))", "detector {{kind}} failed"),
        (f"sum(increase(antifraud_proposal_housekeeping_failed_total{{{s}}}[$__rate_interval]))", "housekeeping failed"),
    ], unit="short", minimum=0, overrides=RED_SERIES,
         desc="A detector run that failed (it tries again next interval) or the removal of old proposals that failed. Empty is healthy.")
    b.ts("Counter resets / s by scope", [(f"sum by (scope) ({r('antifraud_counters_reset_total')})", "{{scope}}")], unit="ops", minimum=0,
         desc="Resets of the velocity counters and the SMS budget made through the API (`velocity`, `budget`, `all`). Each is an operator forgiving someone; a burst of them is worth asking about.")
    b.ts("Counter reset failures", [(f"sum by (what) (increase(antifraud_counters_reset_failed_total{{{s}}}[$__rate_interval]))", "{{what}}")], unit="short", minimum=0, overrides=RED_SERIES,
         desc="A reset that did not complete: `delete` (removing the stored rows) or `poll` (an instance reading the resets). Until it does, that instance goes on counting. Empty is healthy.")

    # -- storage ----------------------------------------------------------------------------
    b.row("auth — Storage")
    dbsel = f'{s}, operation=~".*antifraud.*"'
    b.ts("Event partitions ahead", [(f"min by (pod) (antifraud_partition_days_ahead{{{s}}})", "{{pod}}")], unit="d", minimum=0, line=steps((None, RED), (2, GREEN)),
         desc="Days of the event log that already have a partition. Healthy is the number the service keeps ahead (a few days). Below the dashed line at 2 maintenance is failing; at 0 the events of the day are written to the default partition until its partition is made.")
    b.ts("Maintenance and rollup failures", [
        (f"sum(increase(antifraud_partition_maintenance_failed_total{{{s}}}[$__rate_interval]))", "partition maintenance"),
        (f"sum(increase(antifraud_stats_rollup_failed_total{{{s}}}[$__rate_interval]))", "statistics rollup"),
    ], unit="short", minimum=0, overrides=RED_SERIES,
         desc="Creating and dropping event partitions (retried every minute) and rolling the log up into the statistics the SMS detectors read. Empty is healthy; a failed rollup is recomputed by the next run, so a single one is not an incident.")
    b.ts("Database latency, antifraud operations", [
        (f"histogram_quantile({q}, sum by (le) (rate(db_client_operation_duration_seconds_bucket{{{dbsel}}}[$__rate_interval])))", name) for q, name in QUANTILES
    ], unit="s", minimum=0,
         desc="Every antifraud database operation together (event inserts, rollups, velocity, lists, proposals). Client side, so it includes the pool and the pooler.")
    b.ts("Slowest antifraud operations (p99)", [(f"topk(5, histogram_quantile(0.99, sum by (le, operation) (rate(db_client_operation_duration_seconds_bucket{{{dbsel}}}[$__rate_interval]))))", "{{operation}}")], unit="s", minimum=0,
         desc="The five operations with the highest p99. The event insert and the rollup are expected to lead; one that was fast and is not is where to look.")
    b.ts("Failed antifraud database operations / s", [(f'sum by (operation) (rate(db_client_operation_duration_seconds_count{{{dbsel}, outcome!="success"}}[$__rate_interval]))', "{{operation}}")], unit="ops", minimum=0, overrides=RED_SERIES, w=24,
         desc="Antifraud database operations that did not succeed. Empty is healthy.")
    return b


def build() -> Board:
    b = Board(
        "versola", "Versola",
        "Whole-system health: auth, central and edge on one page. Read the Overview matrix first; open a service's rows only for the part that is not green.",
        extra_vars=[{
            # central's handoff-keys.rotate-every in days: the line the age of the handoff keys is read against; a deployment that sets another value sets it here
            "name": "rotate_every_days", "label": "Handoff keys rotate every (days)", "type": "textbox", "query": "30",
            "current": {"text": "30", "value": "30", "selected": False}, "options": [{"text": "30", "value": "30", "selected": True}], "hide": 0,
        }],
    )
    services = (add_auth, add_central, add_edge)
    b.phase = "overview"
    add_ingress_overview(b)
    for add in services:
        b.phase = "overview"
        add(b, "overview")
    for add in services:
        b.phase = "detail"
        add(b, "detail")
    return b


def main() -> None:
    for name, board in (("versola.json", build()), ("versola-db.json", build_db()), ("versola-ingress.json", build_ingress()), ("versola-antifraud.json", build_antifraud()), ("loadgen.json", build_loadgen())):
        out = OUT_DIR / name
        out.write_text(json.dumps(board.render(), indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {out}")


if __name__ == "__main__":
    main()
