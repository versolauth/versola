#!/usr/bin/env bash
#
# Builds the two kinds of Secret of the `versola` chart from the files `scripts/gen-env.scala` wrote
# (README section 4), so nobody applies the key-naming rule by hand:
#
#   <service>-config   one per service, key `env.conf`, from <dir>/<service>.conf
#   <shared name>      one Secret for the ${VAR} values, from <dir>/{auth,central,edge}.generated-secrets.env
#
# The key of a variable is `versola.secretKeyFor` of the chart: the variable in kebab case, prefixed with
# the service unless it already starts with it; CLIENT_SECRETS_SECRET stays bare (auth and central must
# read one value). A file that is absent is skipped, so a further cell (no central.conf) works as it is.
# Values go through files in a private temporary directory, never through the command line.
#
# Usage: k8s/secrets-from-env.sh <namespace> <dir-with-generated-files> [shared-secret-name] [--postgres-ca-secret=NAME]
#   --postgres-ca-secret=NAME  also appends `postgres.ssl-root-cert = "/app/pg-ca/ca.crt"` to every config
#                              (gen-env writes no such line for the k8s target; the CA itself is mounted
#                              through services.<name>.extraVolumes, see README section 3)
# Prints the names it applied, never a value. Needs kubectl pointing at the cluster.

set -euo pipefail

ns="${1:?usage: secrets-from-env.sh <namespace> <dir> [shared-secret-name] [--postgres-ca-secret=NAME]}"
dir="${2:?usage: secrets-from-env.sh <namespace> <dir> [shared-secret-name] [--postgres-ca-secret=NAME]}"
shared="versola-secrets"
pgca=""
for a in "${@:3}"; do
  case "$a" in
    --postgres-ca-secret=*) pgca="${a#*=}" ;;
    *) shared="$a" ;;
  esac
done

umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
args=()
count=0
for svc in auth central edge; do
  f="$dir/$svc.generated-secrets.env"
  [ -f "$f" ] || continue
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    var="${line%%=*}"
    val="${line#*=}"
    key="$(printf '%s' "$var" | tr 'A-Z_' 'a-z-')"
    if [ "$var" != CLIENT_SECRETS_SECRET ]; then
      case "$key" in "$svc"-*) ;; *) key="$svc-$key" ;; esac
    fi
    if [ -f "$tmp/$key" ] && [ "$(cat "$tmp/$key")" != "$val" ]; then
      echo "secrets-from-env: $key has two different values in $dir" >&2
      exit 1
    fi
    [ -f "$tmp/$key" ] || { printf '%s' "$val" > "$tmp/$key"; args+=("--from-file=$key=$tmp/$key"); count=$((count + 1)); }
  done < "$f"
done
[ "$count" -gt 0 ] || { echo "secrets-from-env: no *.generated-secrets.env in $dir" >&2; exit 1; }

kubectl get ns "$ns" >/dev/null 2>&1 || kubectl create ns "$ns" >/dev/null
kubectl create secret generic "$shared" -n "$ns" "${args[@]}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
echo "secret/$shared: $count keys"

for svc in auth central edge; do
  f="$dir/$svc.conf"
  [ -f "$f" ] || continue
  cp "$f" "$tmp/env.conf.$svc"
  [ -z "$pgca" ] || printf '\npostgres.ssl-root-cert = "/app/pg-ca/ca.crt"\n' >> "$tmp/env.conf.$svc"
  kubectl create secret generic "$svc-config" -n "$ns" --from-file=env.conf="$tmp/env.conf.$svc" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  echo "secret/$svc-config"
done
