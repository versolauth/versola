#!/usr/bin/env bash
#
# Checks that, for each of auth, central and edge, the secret env vars k8s/versola injects through
# `secretKeyRef` from `secrets.existingSecret` are exactly the variables scripts/gen-env.scala writes
# to `<service>.generated-secrets.env` for the `vps` target. The same is checked for the
# k8s/versola-edge chart against the generator's `edge` set.
#
# Why it exists: the chart's `versola.requiredSecretVars` and the generator are two independent
# enumerations of one fact, and they drifted once -- the DPoP work added DPOP_NONCES_SECRET to auth
# and EDGE_INTERNAL_SECRET / EDGE_DPOP_NONCE_SALT to edge without touching the chart list, so pods
# running generated configs died on an unresolved HOCON substitution. Both directions fail:
#   generated, not injected -> CrashLoopBackOff on an unresolved ${VAR};
#   injected, not generated -> `helm install` fails on a Secret key nobody has, and the operator
#                              has to invent a value.
#
# The comparison is between GENERATED ARTIFACTS: the generator is run and its output read. Reading
# Scala literals under-reports, because POSTGRES_PASSWORD and ADMIN_BOOTSTRAP_PASSWORD come from
# separately appended sequences.
#
# One extra rule: ANTIFRAUD_SUBJECT_SECRET must render with `optional: true` in auth's Deployment.
# An upgrade whose Secret predates the key must not leave pods in CreateContainerConfigError (auth
# falls back to SESSIONS_SECRET).
#
# Needs: helm, scala-cli, git. No arguments.

set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
CHART="k8s/versola"
REMOTE_EDGE_CHART="k8s/versola-edge"
SERVICES=(auth central edge)
# Secret name given to every secretKeyRef in the renders below. It is what tells an injected secret
# (`name: ci-check` under secretKeyRef) from a plain value such as PORT.
SECRET_NAME="ci-check"

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

# The generator writes `.local/env/<target>/` relative to its working directory, and `.local` is not
# gitignored in every checkout, so it runs from the scratch directory. `vps` is the one target that
# is non-interactive and writes *.generated-secrets.env.
# --server=false: the bloop path asks the Scala repository first, and a hung host once cost 25 minutes.
echo "==> generating secrets with scripts/gen-env.scala (target vps)"
(
  cd "$scratch"
  ENV_NAME=ci-check AUTH_URL=https://ci.invalid POSTGRES_HOST=ci.invalid:5432 \
    scala-cli run --server=false "$repo_root/scripts/gen-env.scala" <<<"vps" >/dev/null
)

# Variable names of one service's generated secrets, sorted and unique.
generated_vars() {
  cut -d= -f1 "$scratch/.local/env/vps/$1.generated-secrets.env" | sort -u
}

# Reads a render on stdin and prints the names of the env entries whose secretKeyRef names
# $SECRET_NAME: an UPPER_SNAKE `- name:` line followed, with nothing between but `valueFrom:` and
# `secretKeyRef:`, by a `name: ci-check` line. Any other line forgets the candidate.
secret_backed_vars() {
  awk -v secret="$SECRET_NAME" '
    /^[[:space:]]*-[[:space:]]*name:[[:space:]]*[A-Z0-9_]+[[:space:]]*$/ { candidate = $NF; next }
    $0 ~ "^[[:space:]]*name:[[:space:]]*" secret "[[:space:]]*$" { if (candidate != "") print candidate }
    /^[[:space:]]*(valueFrom|secretKeyRef):[[:space:]]*$/ { next }
    { candidate = "" }
  ' | sort -u
}

# Renders k8s/versola with only one service enabled: the point is each service's own list, not the
# union of the three.
chart_vars() {
  local service="$1" other
  local args=(--set "secrets.existingSecret=$SECRET_NAME" --set console.enabled=false
              --set "services.${service}.config.existingSecret=$SECRET_NAME")
  for other in "${SERVICES[@]}"; do
    [ "$other" = "$service" ] || args+=(--set "services.${other}.enabled=false")
  done
  helm template check "$repo_root/$CHART" "${args[@]}" | secret_backed_vars
}

# The same extraction over the remote edge chart, whose single workload is an edge.
remote_edge_vars() {
  helm template check "$repo_root/$REMOTE_EDGE_CHART" \
    --set "secrets.existingSecret=$SECRET_NAME" \
    --set config.existingSecret=ci-config \
    --set central.mtlsUrl=https://central-mtls.ci.invalid \
    --set central.enrollment.url=https://central.ci.invalid \
    --set central.enrollment.token=ci-token \
    --set 'central.pins[0]=-----BEGIN CERTIFICATE-----' \
    | secret_backed_vars
}

failed=0

# Compares the generated and injected sets for one subject and reports the difference.
compare() {
  local subject="$1" generated="$2" injected="$3" missing extra who="chart injected"
  # Only the services' lines say "chart"; the remote edge chart's line has always read without it.
  [ "$subject" != "$REMOTE_EDGE_CHART" ] || who="injected"
  if [ -z "$injected" ]; then
    echo "    ${subject}: ${who} no secret env vars -- check the chart or this script's parsing" >&2
    failed=1
    return
  fi
  missing="$(comm -23 <(echo "$generated") <(echo "$injected"))"
  extra="$(comm -13 <(echo "$generated") <(echo "$injected"))"
  if [ -z "$missing" ] && [ -z "$extra" ]; then
    echo "    ok      ${subject} ($(echo "$generated" | wc -l | tr -d ' ') vars)"
    return
  fi
  failed=1
  [ -z "$missing" ] || echo "    ${subject}: generated but NOT injected by the chart: $(echo "$missing" | tr '\n' ' ')" >&2
  [ -z "$extra" ] || echo "    ${subject}: injected by the chart but NOT generated: $(echo "$extra" | tr '\n' ' ')" >&2
}

for service in "${SERVICES[@]}"; do
  compare "$service" "$(generated_vars "$service")" "$(chart_vars "$service")"
done

compare "$REMOTE_EDGE_CHART" "$(generated_vars edge)" "$(remote_edge_vars)"

# An upgrade whose Secret predates ANTIFRAUD_SUBJECT_SECRET must still start: it has to render optional.
optional_rendered="$(helm template check "$repo_root/$CHART" \
    --set "secrets.existingSecret=$SECRET_NAME" --set console.enabled=false \
    --set services.central.enabled=false --set services.edge.enabled=false \
    --set "services.auth.config.existingSecret=$SECRET_NAME" \
  | grep -A5 'name: ANTIFRAUD_SUBJECT_SECRET' | grep -c 'optional: true' || true)"
if [ "$optional_rendered" -ne 1 ]; then
  echo "FAIL: ANTIFRAUD_SUBJECT_SECRET must be rendered with 'optional: true' (an upgrade with an older Secret would break)." >&2
  exit 1
fi

echo
if [ "$failed" -ne 0 ]; then
  cat >&2 <<'EOF'
FAIL: k8s/versola, k8s/versola-edge and scripts/gen-env.scala disagree about a service's secrets.

Update `versola.requiredSecretVars` in k8s/versola/templates/_helpers.tpl to
match what the generator writes (and `versola-edge.secretVars` in k8s/versola-edge/templates/_helpers.tpl,
which must equal the `edge` list). Check the key naming too: versola.secretKeyFor
prefixes a var with its service unless the kebab-cased name already starts with
it, and leaves CLIENT_SECRETS_SECRET bare because auth and central must read the
identical value (the service keys are not shared by name: each half of a pair is
held by one service).
EOF
  exit 1
fi

echo "OK: charts and generator agree for ${#SERVICES[@]} services and the remote edge."
