#!/usr/bin/env bash
# Fills in api/postman/compose.environment.json: reads the JSON of
# `iam seed --api-tests`, prints the environment, which then holds keys.
#
#   iam seed --api-tests | deploy/apitest/environment.sh BASE_URL MAILPIT_URL
set -euo pipefail

jq --arg base "$1" --arg mailpit "$2" --slurpfile environment "$(dirname "$0")/../../api/postman/compose.environment.json" '
  (. + {baseUrl: $base, mailpitUrl: $mailpit}) as $values
  | $environment[0]
  | .values |= map(.value = ($values[.key] // error("the seed gives no \(.key)")))'
