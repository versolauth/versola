#!/bin/sh
# auth and edge wait for central to be healthy, not merely started (versolauth/versola#704).
#
# Three levels, plain POSIX sh:
#   1. both shipped compose templates (docker-local and vps) give central a healthcheck that asks its
#      diagnostics port for /readiness, and auth and edge depend on central with `service_healthy` and
#      `required: false`;
#   2. with docker: the probe itself runs in the JRE image central ships on (no curl there: it is bash's
#      /dev/tcp), on a port other than the default so that following DPORT is what is proved -- it fails
#      while nothing listens and succeeds against a 200 on /readiness;
#   3. with docker: Compose runs the template's healthcheck block and auth's dependency against a
#      stand-in central -- auth waits while central is not ready, starts once it is, and still starts
#      (no "dependency failed to start") when central is unhealthy.
#   Levels 2 and 3 are skipped, and said so, without docker.
#
#   sh docker/versola-tools/test/compose-central-health.test.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dir=$(cd "$here/.." && pwd)
failures=0

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1" >&2; failures=$((failures + 1)); }

# One service: from "  <name>:" to the next service at the same indentation.
service() { awk -v n="  $2:" '$0 ~ "^"n"[ \r]*$" {p=1; print; next} p && /^  [a-z][a-z-]*:/{exit} p' "$1"; }

for t in compose.fragment.yml.template compose.fragment.vps.yml.template; do
  tpl="$dir/$t"
  central=$(service "$tpl" central)
  [ -n "$central" ] || { fail "$t has a central service"; continue; }
  printf '%s\n' "$central" | grep -q 'healthcheck:' && pass "$t: central has a healthcheck" || fail "$t: central has a healthcheck"
  printf '%s\n' "$central" | grep -qF '/dev/tcp/127.0.0.1/$${DPORT:-8091}' && printf '%s\n' "$central" | grep -q 'GET /readiness' \
    && pass "$t: the healthcheck asks the container's DPORT for /readiness" || fail "$t: the healthcheck asks the container's DPORT for /readiness"
  for s in auth edge; do
    svc=$(service "$tpl" "$s")
    cond=$(printf '%s\n' "$svc" | awk '/^    depends_on:/{d=1; next} d && /^    [a-z]/{exit} d && /^      central:/{c=1; next} c && /^        [a-z]/{print; next} c{exit}' | tr -d '\r ' | tr '\n' ';')
    [ "$cond" = "condition:service_healthy;required:false;" ] && pass "$t: $s waits for central to be healthy, and is not refused when it is unhealthy" \
      || fail "$t: $s waits for central to be healthy, and is not refused when it is unhealthy (got: ${cond:-no central dependency})"
  done
done

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  image=$(sed -n 's/^FROM \(eclipse-temurin:[^ ]*-jre@[^ ]*\).*/\1/p' "$dir/../Dockerfile.central" | tail -1)
  # The test line of the healthcheck, joined back into one command.
  probe=$(service "$dir/compose.fragment.yml.template" central | awk '/^        - >-/{p=1; next} p && /^      [a-z_]+:/{exit} p' | tr -d '\r' | sed 's/^ *//' | tr '\n' ' ' | sed 's/[$][$]/$/g')
  # `printf '...\r\n'` in the template is the text \r\n, which is what the shell's printf expands.
  if [ -z "$image" ] || [ -z "$probe" ]; then
    fail "the probe and the image can be read from the templates"
  else
    name="central-health-test-$$"
    cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
    trap cleanup EXIT
    # Nothing listening: the probe must fail.
    docker run --rm -e DPORT=28091 "$image" bash -c "$probe" >/dev/null 2>&1 && fail "the probe fails while nothing listens" || pass "the probe fails while nothing listens"
    # A server that answers 200 for /readiness (the JDK's file server over a directory holding that file).
    docker run -d --name "$name" -e DPORT=28091 "$image" sh -c 'mkdir /tmp/w && echo ok > /tmp/w/readiness && exec java -m jdk.httpserver -b 127.0.0.1 -p 28091 -d /tmp/w' >/dev/null
    i=0
    until docker exec "$name" bash -c "$probe" >/dev/null 2>&1; do
      i=$((i + 1)); [ "$i" -lt 30 ] || break
      sleep 1
    done
    [ "$i" -lt 30 ] && pass "the probe succeeds against a 200 on /readiness" || fail "the probe succeeds against a 200 on /readiness"
    # And a 404 must not pass.
    docker exec "$name" bash -c "$(printf '%s' "$probe" | sed 's#/readiness#/nothing#')" >/dev/null 2>&1 \
      && fail "the probe fails against a 404" || pass "the probe fails against a 404"
    cleanup

    # Compose itself, with the template's own healthcheck block and auth's own dependency on central
    # (only the timings shortened): a stand-in central on DPORT 28091 that answers 404 for /readiness
    # until the file appears, and a dependant that only sleeps.
    work=$(mktemp -d)
    project="central-health-test-$$"
    tpl="$dir/compose.fragment.yml.template"
    hc=$(service "$tpl" central | awk '/^    healthcheck:/{p=1} p && /^    [a-z_]+:/ && !/^    healthcheck:/{exit} p' | tr -d '\r')
    dep=$(service "$tpl" auth | awk '/^    depends_on:/{d=1; next} d && /^    [a-z]/{exit} d && /^      central:/{c=1; print; next} c && /^        [a-z]/{print; next} c{exit}' | tr -d '\r')
    # $1: start_period, $2: retries.
    gen() {
      {
        echo "name: $project"
        echo "services:"
        echo "  central:"
        echo "    image: \"$image\""
        echo "    environment: { DPORT: \"28091\" }"
        echo "    command: [\"sh\", \"-c\", \"mkdir -p /tmp/w && exec java -m jdk.httpserver -b 127.0.0.1 -p 28091 -d /tmp/w\"]"
        printf '%s\n' "$hc" | sed -e "s/^      start_period: .*/      start_period: $1/" -e "s/^      retries: .*/      retries: $2/"
        echo "  auth:"
        echo "    image: \"$image\""
        echo "    command: [\"sleep\", \"600\"]"
        echo "    depends_on:"
        printf '%s\n' "$dep"
      } > "$work/compose.yml"
    }
    compose() { docker compose -f "$work/compose.yml" "$@"; }
    state() { docker inspect -f "{{$2}}" "$project-$1-1" 2>/dev/null || echo none; }
    down() { compose down -t 0 >/dev/null 2>&1 || true; }
    trap 'down; rm -rf "$work"' EXIT

    # central is `starting` (inside start_period, no 200 yet): auth is not started until it is ready.
    gen 120s 12
    compose up -d central >/dev/null 2>&1
    compose up -d auth >"$work/up.log" 2>&1 &
    up=$!
    # Compose has reached the dependency only once auth's container exists; until then "not running"
    # would prove nothing. Then a few probe intervals, and auth must still be only created.
    i=0
    until [ "$(state auth .State.Status)" = created ] || [ "$i" -ge 60 ]; do i=$((i + 1)); sleep 1; done
    sleep 8
    [ "$(state auth .State.Status)" = created ] && [ "$(state central .State.Health.Status)" = starting ] \
      && pass "compose holds auth back while central is not ready" \
      || fail "compose holds auth back while central is not ready (auth: $(state auth .State.Status), central: $(state central .State.Health.Status))"
    docker exec "$project-central-1" sh -c 'echo ok > /tmp/w/readiness'
    # Healthy, not given up on: with `required: false` compose would also start auth once central turned
    # unhealthy, so a probe that never succeeds must not pass here.
    wait "$up" && [ "$(state auth .State.Status)" = running ] && [ "$(state central .State.Health.Status)" = healthy ] \
      && ! grep -q 'optional dependency' "$work/up.log" && pass "compose starts auth once central answers 200 on /readiness" \
      || fail "compose starts auth once central answers 200 on /readiness ($(tr '\n' ' ' <"$work/up.log"))"
    down

    # central is `unhealthy` (start_period over, probes failing): auth still starts, as before the
    # healthcheck existed, instead of `up` failing with "dependency failed to start".
    gen 1s 2
    compose up -d central >/dev/null 2>&1
    i=0
    until [ "$(state central .State.Health.Status)" = unhealthy ] || [ "$i" -ge 60 ]; do i=$((i + 1)); sleep 1; done
    if [ "$i" -ge 60 ]; then
      fail "central turns unhealthy for the next check"
    else
      compose up -d auth >"$work/up.log" 2>&1 && [ "$(state auth .State.Status)" = running ] \
        && pass "compose still starts auth when central is unhealthy" \
        || fail "compose still starts auth when central is unhealthy ($(tr '\n' ' ' <"$work/up.log"))"
    fi
    down
  fi
else
  echo "skip probe check: no docker daemon"
fi

if [ "$failures" -ne 0 ]; then echo "$failures check(s) failed" >&2; exit 1; fi
echo "all central health checks passed"
