#!/usr/bin/env bash
# Runs the OpenID Foundation conformance suite's Basic OP plan against a
# throwaway IAM stack (runbook: docs/11-operations.md §8).
#
#   deploy/conformance/run.sh          # run, then stop the stack
#   KEEP=1 deploy/conformance/run.sh   # leave it up to read results at
#                                      # https://localhost.emobix.co.uk:8443
#
# Exit status is the runner's: 0 when every module passed or ended as
# expected (expected-failures.json, expected-skips.json). The exported
# results (one zip per plan) land in deploy/conformance/results.
set -euo pipefail

# The suite release the scripts and images come from (compose.yml pins the
# images to the same one; scripts.sha256 pins the scripts' contents).
SUITE_REF=release-v5.3.4
dir=$(cd "$(dirname "$0")" && pwd)
compose=(docker compose -p iam-conformance -f "$dir/compose.yml")

scripts="$dir/.cache/scripts"
if [[ ! -f "$scripts/.ref" || $(cat "$scripts/.ref") != "$SUITE_REF" ]]; then
  rm -rf "$scripts" && mkdir -p "$scripts"
  for f in run-test-plan.py conformance.py test_plan_parser.py requirements.txt; do
    curl -fsSL -o "$scripts/$f" "https://gitlab.com/openid/conformance-suite/-/raw/$SUITE_REF/scripts/$f"
  done
  # A tag can move: run only the exact scripts reviewed for SUITE_REF.
  if ! (cd "$scripts" && sha256sum --check --quiet "$dir/scripts.sha256"); then
    rm -rf "$scripts"
    echo "conformance scripts for $SUITE_REF do not match scripts.sha256" >&2
    exit 1
  fi
  # The runner loads client certificates for the mTLS profiles from here;
  # the Basic OP plan needs none.
  mkdir -p "$scripts/certs-keys"
  echo "$SUITE_REF" > "$scripts/.ref"
fi
mkdir -p "$dir/results"

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    "${compose[@]}" logs --no-color --tail=200 iam tls > "$dir/results/stack.log" 2>&1 || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    "${compose[@]}" --profile tools down -v --remove-orphans > /dev/null 2>&1 || true
  fi
  exit $status
}
trap cleanup EXIT

"${compose[@]}" up -d --build --wait iam tls server nginx
# The suite's server takes a while to start (Spring); fail fast if it never does.
for i in $(seq 90); do
  curl -ksf -o /dev/null --resolve localhost.emobix.co.uk:8443:127.0.0.1 \
    "https://localhost.emobix.co.uk:8443/api/plan?length=1" && break
  if [[ $i -eq 90 ]]; then
    echo "conformance suite did not start" >&2
    "${compose[@]}" logs --no-color --tail=100 server > "$dir/results/suite.log" 2>&1 || true
    exit 1
  fi
  sleep 2
done
# The secrets go straight into the runner's environment, never to a file or log.
CONFORMANCE_SECRETS=$("${compose[@]}" run --rm -T seed 2> "$dir/results/seed.log")
export CONFORMANCE_SECRETS HOST_UID=$(id -u) HOST_GID=$(id -g)
"${compose[@]}" run --rm -T runner
