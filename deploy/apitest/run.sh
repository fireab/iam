#!/usr/bin/env bash
# Runs the Postman API tests of the Management API (api/postman) against a
# throwaway IAM stack (runbook: docs/11-operations.md §9).
#
#   deploy/apitest/run.sh          # run, then stop the stack
#   KEEP=1 deploy/apitest/run.sh   # leave it up at http://localhost:18080
#
# Exit status is the Postman CLI's: not 0 when a test failed. The report
# (and, after a failure, the stack's logs) lands in deploy/apitest/results.
set -euo pipefail

dir=$(cd "$(dirname "$0")" && pwd)
postman_dir="$dir/../../api/postman"
compose=(docker compose -p iam-apitest -f "$dir/compose.yml")
mkdir -p "$dir/results"
rm -f "$dir"/results/*
private=$(mktemp -d)
environment="$private/environment.json"

cleanup() {
  status=$?
  rm -rf "$private"
  if [[ $status -ne 0 ]]; then
    "${compose[@]}" logs --no-color --tail=300 iam worker migrate > "$dir/results/stack.log" 2>&1 || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    "${compose[@]}" --profile tools down -v --remove-orphans > /dev/null 2>&1 || true
  fi
  exit $status
}
trap cleanup EXIT

"${compose[@]}" up -d --build --wait iam worker
# The keys of this run go into a private temporary file, never to the
# repository or a log.
"${compose[@]}" run --rm -T seed 2> "$dir/results/seed.log" | node -e '
  const fs = require("fs");
  const environment = JSON.parse(fs.readFileSync(process.argv[1]));
  const values = { ...JSON.parse(fs.readFileSync(0)), baseUrl: "http://localhost:18080", mailpitUrl: "http://localhost:18025" };
  for (const v of environment.values) {
    if (!(v.key in values)) throw new Error(`the seed gives no ${v.key}`);
    v.value = values[v.key];
  }
  fs.writeFileSync(process.argv[2], JSON.stringify(environment));
' "$postman_dir/compose.environment.json" "$environment"

# The CLI and not Newman: only it has the Web Crypto that signs the client
# assertions. It needs no Postman account for files; with an empty home it
# also finds no login, with which it would publish the run to Postman's cloud.
npm_cache=$(npm config get cache)
HOME="$private" npm_config_cache="$npm_cache" npx --yes "postman-cli@${POSTMAN_CLI_VERSION:?run it with make api-test}" collection run "$postman_dir/collection.json" \
  -e "$environment" -i "Provision users" -i "Refused" --no-report-events --bail failure \
  --reporters cli,junit --reporter-junit-export "$dir/results/junit.xml"
