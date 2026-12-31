#!/usr/bin/env bash
# Runs one part of the tests of internal/web, the slowest package, so that CI
# can split them over several machines:
#
#   tools/ci/web-tests.sh 2 4                 part 2 of 4
#   LIST_ONLY=1 tools/ci/web-tests.sh 2 4     only name its tests
#
# The compiled tests name themselves and are dealt out in turn, so every test
# is in exactly one part and a new one needs no entry anywhere. The parts are
# for separate machines: tests of the rate limits disturb each other through a
# shared Redis.
set -euo pipefail
part=$1 parts=$2
if ! ((parts >= 1 && part >= 1 && part <= parts)); then
  echo "usage: $0 PART PARTS (PART from 1 to PARTS)" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$root/internal/web"
go test -race -covermode=atomic -c -o "$work/web.test" .
"$work/web.test" -test.list . > "$work/all"
grep -v '^Benchmark' "$work/all" | awk -v part="$part" -v parts="$parts" 'NR % parts == part % parts' > "$work/mine"
if [[ ! -s $work/mine ]]; then
  echo "part $part of $parts has no tests" >&2
  exit 1
fi
if [[ -n ${LIST_ONLY:-} ]]; then
  cat "$work/mine"
  exit
fi
echo "part $part of $parts: $(wc -l < "$work/mine") of $(wc -l < "$work/all") tests"
"$work/web.test" -test.run "^($(paste -sd'|' "$work/mine"))\$" -test.timeout 10m \
  -test.coverprofile "$root/coverage.out"
