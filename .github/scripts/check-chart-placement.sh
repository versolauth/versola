#!/usr/bin/env bash
#
# Checks the pod placement contract of k8s/versola and k8s/loadgen (and the remote edge chart's own
# spelling of it) by rendering the charts and comparing pod specs with literal, hand-written
# expectations. The expectations are never produced by a second render.
#
# The contract:
#   - `nodeSelector`, `tolerations` and `affinity` are read under `global` (every pod) and under a
#     component (that component's pods);
#   - a non-empty component value REPLACES the global one, it is never merged into it;
#   - an empty component value inherits the global one;
#   - the same fields at the TOP level of values are read by nobody, so the chart refuses to
#     render instead of installing a release that places nothing (versolauth/versola#404);
#   - the loadgen coordinator adds a preferred standby spread when it runs more than one replica.
# k8s/versola-edge is one workload with no `global` block and takes its placement at the top level,
# the one chart where that spelling is right.
#
# Needs: helm, python3 with PyYAML. Exits 2 (not 0) when PyYAML is missing, so a runner without it
# cannot pass this check by skipping it.

set -euo pipefail
cd "$(dirname "$0")/../.."

if ! python3 -c 'import yaml' 2>/dev/null; then
  echo "check-chart-placement.sh: python3 with PyYAML is required (pip install pyyaml)" >&2
  exit 2
fi

exec python3 - <<'PYTHON'
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

WORKLOAD_KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job")
FIELDS = ("nodeSelector", "tolerations", "affinity")

VERSOLA_BASE = {
    "secrets": {"existingSecret": "versola-secrets"},
    "services": {name: {"config": {"existingSecret": f"{name}-config"}} for name in ("auth", "central", "edge")},
}
LOADGEN_BASE = {
    "driver": {"config": {"existingSecret": "driver-config"}},
    "coordinator": {"config": {"existingSecret": "coordinator-config"}},
}
EDGE_BASE = {
    "central": {
        "mtlsUrl": "https://central-mtls.example.com",
        "enrollment": {"url": "https://central.example.com", "token": "ci-check"},
        "pins": ["-----BEGIN CERTIFICATE-----"],
    },
    "config": {"existingSecret": "edge-config"},
    "secrets": {"existingSecret": "edge-secrets"},
}

VERSOLA_PODS = {"versola-auth", "versola-central", "versola-edge", "versola-console"}
LOADGEN_PODS = {"loadgen-coordinator", "loadgen-driver", "loadgen-mockapi"}

SHARED_SELECTOR = {"pool": "shared"}
SHARED_TOLERATION = {"key": "dedicated", "operator": "Equal", "value": "shared", "effect": "NoSchedule"}
SHARED_NODE_AFFINITY = {
    "requiredDuringSchedulingIgnoredDuringExecution": {
        "nodeSelectorTerms": [{"matchExpressions": [{"key": "pool", "operator": "In", "values": ["shared"]}]}]
    }
}
COORDINATOR_SELECTOR_LABELS = {
    "app.kubernetes.io/name": "loadgen",
    "app.kubernetes.io/instance": "loadgen",
    "app.kubernetes.io/component": "coordinator",
}
STANDBY_SPREAD = {
    "preferredDuringSchedulingIgnoredDuringExecution": [
        {
            "weight": 100,
            "podAffinityTerm": {
                "topologyKey": "kubernetes.io/hostname",
                "labelSelector": {"matchLabels": COORDINATOR_SELECTOR_LABELS},
            },
        }
    ]
}


def deep_merge(base, extra):
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def helm(chart_dir, release, base, values):
    """Runs `helm template` and returns the CompletedProcess; the caller decides what a failure means."""
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
        json.dump(deep_merge(base, values), handle)
        path = handle.name
    try:
        return subprocess.run(
            ["helm", "template", release, chart_dir, "--namespace", release, "-f", path],
            capture_output=True, text=True, check=False,
        )
    finally:
        os.unlink(path)


def render(chart, release, base, values=None):
    """Pod specs of every workload the chart renders, keyed by workload name."""
    proc = helm(f"k8s/{chart}", release, base, values or {})
    assert proc.returncode == 0, f"{chart}: helm template failed:\n{proc.stderr}"
    pods = {}
    for doc in yaml.safe_load_all(proc.stdout):
        if doc and doc.get("kind") in WORKLOAD_KINDS:
            pods[doc["metadata"]["name"]] = doc["spec"]["template"]["spec"]
    return pods


def versola(values=None):
    pods = render("versola", "versola", VERSOLA_BASE, values)
    missing = VERSOLA_PODS - set(pods)
    assert not missing, f"versola did not render {sorted(missing)}; got {sorted(pods)}"
    return pods


def loadgen(values=None):
    pods = render("loadgen", "loadgen", LOADGEN_BASE, values)
    missing = LOADGEN_PODS - set(pods)
    assert not missing, f"loadgen did not render {sorted(missing)}; got {sorted(pods)}"
    return pods


def remote_edge(values=None):
    pods = render("versola-edge", "edge", EDGE_BASE, values)
    assert set(pods) == {"edge-versola-edge"}, f"versola-edge rendered {sorted(pods)}"
    return pods["edge-versola-edge"]


def expect(pod, field, got, want):
    assert got == want, f"{pod}: {field} is {got!r}, expected {want!r}"


def expect_placement(pod_name, pod, selector=None, tolerations=None, affinity=None):
    expect(pod_name, "nodeSelector", pod.get("nodeSelector"), selector)
    expect(pod_name, "tolerations", pod.get("tolerations"), tolerations)
    expect(pod_name, "affinity", pod.get("affinity"), affinity)


GLOBAL_SHARED = {
    "global": {
        "nodeSelector": SHARED_SELECTOR,
        "tolerations": [SHARED_TOLERATION],
        "affinity": {"nodeAffinity": SHARED_NODE_AFFINITY},
    }
}

failures = []


def check(name, fn):
    try:
        fn()
    except AssertionError as exc:
        failures.append(name)
        print(f"FAIL  {name}")
        for line in str(exc).splitlines():
            print(f"      {line}")
    else:
        print(f"PASS  {name}")


# Break caught: a chart that takes placement only from `global` but accepts it at the top level in
# silence. `--set nodeSelector.workload=loadgen` would install, report success and place nothing.
# The message is asserted on as well as the exit status: it has to name the path that IS read.
def top_level_placement_is_rejected():
    misplaced = {"nodeSelector": {"workload": "x"}, "tolerations": [SHARED_TOLERATION], "affinity": {"nodeAffinity": SHARED_NODE_AFFINITY}}
    for chart, base in (("versola", VERSOLA_BASE), ("loadgen", LOADGEN_BASE)):
        for field, value in misplaced.items():
            proc = helm(f"k8s/{chart}", chart, base, {field: value})
            assert proc.returncode != 0, f"{chart}: rendered with top-level {field} instead of failing"
            for want in (f"top-level `{field}`", f"global.{field}"):
                assert want in proc.stderr, f"{chart}: top-level {field} failed without naming {want}:\n{proc.stderr}"


# Break caught: a pod template that forgets to read the global placement, so one workload of the
# chart lands on the wrong node group.
def global_placement_reaches_every_pod():
    for name, pod in versola(GLOBAL_SHARED).items():
        expect_placement(name, pod, SHARED_SELECTOR, [SHARED_TOLERATION], {"nodeAffinity": SHARED_NODE_AFFINITY})
    pods = loadgen(deep_merge(GLOBAL_SHARED, {"coordinator": {"replicaCount": 2}}))
    for name, pod in pods.items():
        if name == "loadgen-coordinator":
            expect_placement(name, pod, SHARED_SELECTOR, [SHARED_TOLERATION],
                             {"nodeAffinity": SHARED_NODE_AFFINITY, "podAntiAffinity": STANDBY_SPREAD})
        else:
            expect_placement(name, pod, SHARED_SELECTOR, [SHARED_TOLERATION], {"nodeAffinity": SHARED_NODE_AFFINITY})


# Break caught: a merge of component and global values instead of a replacement.
def component_value_replaces_global():
    pods = versola({
        "global": {"nodeSelector": {"pool": "shared", "zone": "a"}},
        "services": {"edge": {"nodeSelector": {"pool": "edge"}}},
        "console": {"nodeSelector": {"pool": "console"}},
    })
    expect("versola-edge", "nodeSelector", pods["versola-edge"].get("nodeSelector"), {"pool": "edge"})
    expect("versola-console", "nodeSelector", pods["versola-console"].get("nodeSelector"), {"pool": "console"})
    for name in ("versola-auth", "versola-central"):
        expect(name, "nodeSelector", pods[name].get("nodeSelector"), {"pool": "shared", "zone": "a"})

    pods = loadgen({
        "global": {"nodeSelector": {"pool": "shared", "zone": "a"}, "tolerations": [SHARED_TOLERATION]},
        "driver": {"nodeSelector": {"pool": "drivers"}},
        "mockapi": {"tolerations": [{"key": "dedicated", "operator": "Equal", "value": "mockapi", "effect": "NoSchedule"}]},
    })
    driver, mockapi, coordinator = pods["loadgen-driver"], pods["loadgen-mockapi"], pods["loadgen-coordinator"]
    expect("loadgen-driver", "nodeSelector", driver.get("nodeSelector"), {"pool": "drivers"})
    expect("loadgen-driver", "tolerations", driver.get("tolerations"), [SHARED_TOLERATION])
    expect("loadgen-mockapi", "nodeSelector", mockapi.get("nodeSelector"), {"pool": "shared", "zone": "a"})
    expect("loadgen-mockapi", "tolerations", mockapi.get("tolerations"),
           [{"key": "dedicated", "operator": "Equal", "value": "mockapi", "effect": "NoSchedule"}])
    expect("loadgen-coordinator", "nodeSelector", coordinator.get("nodeSelector"), {"pool": "shared", "zone": "a"})


# Break caught: a default that quietly adds placement. The coordinator's standby spread is the only
# placement the charts may produce unasked.
def defaults_add_nothing_but_the_standby_spread():
    for name, pod in versola().items():
        expect_placement(name, pod)
    for name, pod in loadgen({"coordinator": {"replicaCount": 2}}).items():
        if name == "loadgen-coordinator":
            expect_placement(name, pod, affinity={"podAntiAffinity": STANDBY_SPREAD})
        else:
            expect_placement(name, pod)
    expect_placement("loadgen-coordinator (1 replica)", loadgen({"coordinator": {"replicaCount": 1}})["loadgen-coordinator"])


# Break caught: user affinity that swallows the standby spread, or a spread dropped on one replica
# count only.
def coordinator_keeps_spread_beside_node_affinity():
    node = {"nodeAffinity": SHARED_NODE_AFFINITY}
    both = {"nodeAffinity": SHARED_NODE_AFFINITY, "podAntiAffinity": STANDBY_SPREAD}
    for where, values in (("global.affinity", {"global": {"affinity": node}}), ("coordinator.affinity", {"coordinator": {"affinity": node}})):
        got = loadgen(deep_merge(values, {"coordinator": {"replicaCount": 2}}))["loadgen-coordinator"]
        expect(f"loadgen-coordinator ({where}, 2 replicas)", "affinity", got.get("affinity"), both)
    got = loadgen({"global": {"affinity": node}, "coordinator": {"replicaCount": 1}})["loadgen-coordinator"]
    expect("loadgen-coordinator (global.affinity, 1 replica)", "affinity", got.get("affinity"), node)


# Break caught: a merge of the user's anti-affinity with the built-in one.
def explicit_anti_affinity_replaces_the_builtin():
    own = {
        "requiredDuringSchedulingIgnoredDuringExecution": [
            {"topologyKey": "topology.kubernetes.io/zone", "labelSelector": {"matchLabels": COORDINATOR_SELECTOR_LABELS}}
        ]
    }
    got = loadgen({"coordinator": {"replicaCount": 2, "affinity": {"podAntiAffinity": own}}})["loadgen-coordinator"]
    expect("loadgen-coordinator", "affinity", got.get("affinity"), {"podAntiAffinity": own})


# Break caught: the coordinator template adding its spread to `global.affinity` in place. Helm
# evaluates a chart's templates in reverse alphabetical order, so a probe whose file name sorts
# first is evaluated last and sees whatever the coordinator template left behind.
def rendering_the_coordinator_leaves_global_affinity_alone():
    scratch = tempfile.mkdtemp(prefix="placement-probe-")
    try:
        chart = os.path.join(scratch, "loadgen")
        shutil.copytree("k8s/loadgen", chart)
        with open(os.path.join(chart, "templates", "0-probe.yaml"), "w") as handle:
            handle.write(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: placement-probe\n"
                "data:\n  affinity: {{ .Values.global.affinity | toJson | quote }}\n"
            )
        node = {"nodeAffinity": SHARED_NODE_AFFINITY}
        proc = helm(chart, "loadgen", LOADGEN_BASE, {"global": {"affinity": node}, "coordinator": {"replicaCount": 2}})
        assert proc.returncode == 0, proc.stderr
        probe = next(d for d in yaml.safe_load_all(proc.stdout) if d and d["metadata"]["name"] == "placement-probe")
        seen = json.loads(probe["data"]["affinity"])
        expect("placement-probe", "global.affinity after the coordinator rendered", seen, node)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# Break caught: a placement value the remote edge's template never reads, which for a remote edge
# means the wrong site.
def remote_edge_reads_its_placement():
    expect("edge-versola-edge", "nodeSelector (default)", remote_edge().get("nodeSelector"), None)
    got = remote_edge({
        "nodeSelector": {"pool": "edge-site"},
        "tolerations": [SHARED_TOLERATION],
        "affinity": {"nodeAffinity": SHARED_NODE_AFFINITY},
    })
    expect("edge-versola-edge", "nodeSelector", got.get("nodeSelector"), {"pool": "edge-site"})
    expect("edge-versola-edge", "tolerations", got.get("tolerations"), [SHARED_TOLERATION])
    expect("edge-versola-edge", "affinity", got.get("affinity"), {"nodeAffinity": SHARED_NODE_AFFINITY})


check("a top-level placement field fails the render in both charts", top_level_placement_is_rejected)
check("global placement reaches every pod in both charts", global_placement_reaches_every_pod)
check("a component's value replaces the global one, never merges", component_value_replaces_global)
check("defaults add no placement beyond the coordinator's standby spread", defaults_add_nothing_but_the_standby_spread)
check("coordinator keeps its standby spread when the user adds nodeAffinity", coordinator_keeps_spread_beside_node_affinity)
check("an explicit podAntiAffinity replaces the coordinator's built-in one", explicit_anti_affinity_replaces_the_builtin)
check("rendering the coordinator leaves global.affinity untouched", rendering_the_coordinator_leaves_global_affinity_alone)
check("the remote edge chart reads its placement from its own values", remote_edge_reads_its_placement)

if failures:
    print(f"\n{len(failures)} of 8 placement checks failed")
    sys.exit(1)
print("\nall 8 placement checks passed")
PYTHON
