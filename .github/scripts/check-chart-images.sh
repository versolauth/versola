#!/usr/bin/env bash
#
# Checks that every ghcr.io image the charts render with their DEFAULT values exists in the registry.
#
# It checks existence, not currency: a chart whose appVersion names an older published release
# passes, and only a tag that was never published fails.
#
# Why it exists: a chart's image tags default to its appVersion, which is edited by hand and bumped
# by nothing. k8s/loadgen once shipped pointing at 0.4.0 images that had never been published, and
# the pods sat in ImagePullBackOff.
#
# Usage: check-chart-images.sh [chart-dir ...]
#        With no arguments: k8s/loadgen, k8s/versola and k8s/versola-edge.
# Needs: helm, curl, sed.
#
# Not run on `release` or `workflow_dispatch` in CI: the docker-* jobs publish these very tags at the
# same time, so the check would race them.

set -euo pipefail
cd "$(dirname "$0")/../.."

REGISTRY_HOST="ghcr.io"
MANIFEST_ACCEPT=(
  -H "Accept: application/vnd.oci.image.index.v1+json"
  -H "Accept: application/vnd.oci.image.manifest.v1+json"
  -H "Accept: application/vnd.docker.distribution.manifest.list.v2+json"
  -H "Accept: application/vnd.docker.distribution.manifest.v2+json"
)

if [ "$#" -gt 0 ]; then
  charts=("$@")
else
  charts=(k8s/loadgen k8s/versola k8s/versola-edge)
fi

# Prints the --set flags a chart needs to render at all. They only satisfy `required` checks; the
# names are placeholders and nothing is deployed.
placeholder_values() {
  case "$(basename "$1")" in
    loadgen)
      printf '%s\n' \
        --set driver.config.existingSecret=ci-check \
        --set coordinator.config.existingSecret=ci-check
      ;;
    versola)
      # The migration Job mounts each service's env.conf, so the config names are needed as well.
      printf '%s\n' \
        --set secrets.existingSecret=ci-check \
        --set services.auth.config.existingSecret=ci-check \
        --set services.central.config.existingSecret=ci-check \
        --set services.edge.config.existingSecret=ci-check
      ;;
    versola-edge)
      # The pin only has to look like a certificate; nothing is contacted.
      printf '%s\n' \
        --set central.mtlsUrl=https://central-mtls.ci.invalid \
        --set central.enrollment.url=https://central.ci.invalid \
        --set central.enrollment.token=ci-check \
        --set 'central.pins[0]=-----BEGIN CERTIFICATE-----' \
        --set config.existingSecret=ci-check \
        --set secrets.existingSecret=ci-check
      ;;
  esac
}

# Prints the distinct ghcr.io image references in the manifests read from stdin.
ghcr_images() {
  sed -nE "s/^[[:space:]]*-?[[:space:]]*image:[[:space:]]*[\"']?([^\"'[:space:]]+)[\"']?[[:space:]]*\$/\\1/p" \
    | grep "^${REGISTRY_HOST}/" | sort -u || true
}

# Succeeds when the registry has a manifest for repo:tag.
image_exists() {
  local repo="$1" tag="$2" token status
  token="$(curl -fsS "https://${REGISTRY_HOST}/token?scope=repository:${repo}:pull" \
    | sed -nE 's/.*"token":"([^"]+)".*/\1/p')" || token=""
  if [ -z "$token" ]; then
    echo "    could not get a pull token for ${repo}" >&2
    return 1
  fi
  status="$(curl -sS -o /dev/null -w '%{http_code}' -I \
    -H "Authorization: Bearer ${token}" "${MANIFEST_ACCEPT[@]}" \
    "https://${REGISTRY_HOST}/v2/${repo}/manifests/${tag}")" || status=""
  [ "$status" = "200" ]
}

failed=0
checked=0

for chart in "${charts[@]}"; do
  app_version="$(helm show chart "$chart" | sed -nE 's/^appVersion:[[:space:]]*"?([^"]*)"?[[:space:]]*$/\1/p')"
  echo "==> ${chart} (appVersion ${app_version})"

  values=()
  while IFS= read -r flag; do
    [ -n "$flag" ] && values+=("$flag")
  done < <(placeholder_values "$chart")

  rendered="$(helm template check "$chart" ${values[@]+"${values[@]}"})"
  images="$(ghcr_images <<<"$rendered")"
  if [ -z "$images" ]; then
    echo "    ${chart} rendered no ${REGISTRY_HOST} images -- check the chart or this script's parsing" >&2
    failed=1
    continue
  fi

  while IFS= read -r ref; do
    path="${ref#"${REGISTRY_HOST}"/}"
    repo="${path%:*}"
    tag="${path##*:}"
    checked=$((checked + 1))
    if image_exists "$repo" "$tag"; then
      echo "    ok       ${ref}"
    else
      echo "    MISSING  ${ref}" >&2
      failed=1
    fi
  done <<<"$images"
done

if [ "$failed" -ne 0 ]; then
  cat >&2 <<'EOF'

FAIL: a chart renders an image that is not in the registry (or the chart renders none).
Either bump `appVersion` in k8s/<chart>/Chart.yaml to a release whose images were published, or
publish the missing images. Images are pushed only by the docker-* jobs on a `release` event,
tagged with the release name.
EOF
  exit 1
fi

echo "OK: all ${checked} ${REGISTRY_HOST} images the charts render by default exist."
