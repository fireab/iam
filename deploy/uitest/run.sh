#!/usr/bin/env bash
# Runs the browser tests (test/ui, Playwright) against a throwaway IAM stack
# (runbook: docs/11-operations.md §10).
#
#   make ui-test                          # run all, then stop the stack
#   make ui-test ARGS="login --headed"    # arguments of `playwright test`
#   KEEP=1 make ui-test                   # leave it up at http://localhost:18180
#
# Exit status is Playwright's: not 0 when a test failed. The report, the
# Amharic screenshots and, for each failed test, its trace land in
# deploy/uitest/results, after a failure also the stack's logs.
set -euo pipefail

dir=$(cd "$(dirname "$0")" && pwd)
root="$dir/../.."
compose=(docker compose -p iam-uitest -f "$dir/compose.yml")
mkdir -p "$dir/results"
rm -rf "$dir"/results/*
private=$(mktemp -d)
stack=

cleanup() {
  status=$?
  rm -rf "$private"
  # Still building? It would start the stack again after it is taken down.
  if [[ -n "$stack" ]] && kill "$stack" 2> /dev/null; then wait "$stack" || true; fi
  if [[ $status -ne 0 ]]; then
    "${compose[@]}" logs --no-color --tail=500 iam worker migrate > "$dir/results/stack.log" 2>&1 || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    "${compose[@]}" --profile tools down -v --remove-orphans > /dev/null 2>&1 || true
  fi
  exit $status
}
trap cleanup EXIT

# Without one, every Amharic letter is an empty box and the tests of the
# Amharic pages would prove nothing.
if [[ -z "$(fc-list :lang=am || true)" ]]; then
  echo "no font for Ethiopic script found: install fontconfig and fonts-noto-core" >&2
  exit 1
fi

# A stack an earlier run left up has its Platform Admin already, and the
# bootstrap below would refuse.
"${compose[@]}" --profile tools down -v --remove-orphans > /dev/null 2>&1

# The image takes longest; the rest does not depend on it.
"${compose[@]}" up -d --build --wait iam worker receiver &
stack=$!
(cd "$root" && go build -o "$private/sample-rp" ./examples/samplerp/cmd/sample-rp)
cd "$root/test/ui"
npm ci --no-audit --no-fund
npx playwright install ${CI:+--with-deps} --only-shell chromium
npx tsc --noEmit
wait "$stack"
stack=

# The passwords and secrets of this run go into a private temporary folder. A
# trace of a failed test shows those it used: they work in this stack only.
"${compose[@]}" run --rm -T seed 2> "$dir/results/seed.log" > "$private/seed.json"
"${compose[@]}" run --rm -T bootstrap --email ops@example.com 2>> "$dir/results/seed.log" |
  grep -o 'http://.*' > "$private/setup-link"

UI_TEST_PRIVATE="$private" npx playwright test "$@"
