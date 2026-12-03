#!/bin/sh
# Runs inside the "runner" container (compose.yml): renders the suite's test
# configuration from the secrets the seed printed (CONFORMANCE_SECRETS, never
# written to the repository) and runs the Basic OP plan.
set -eu

pip install --quiet --disable-pip-version-check --root-user-action=ignore -r /scripts/requirements.txt

python3 - <<'EOF'
import json, os
secrets = json.loads(os.environ["CONFORMANCE_SECRETS"])
values = {
    "EMAIL": secrets["email"], "PASSWORD": secrets["password"],
    "CLIENT_ID": secrets["client_id"], "CLIENT_SECRET": secrets["client_secret"],
    "CLIENT2_ID": secrets["client2_id"], "CLIENT2_SECRET": secrets["client2_secret"],
    "POST_CLIENT_ID": secrets["post_client_id"], "POST_CLIENT_SECRET": secrets["post_client_secret"],
}
text = open("/conformance/basic-op.json").read()
for k, v in values.items():
    text = text.replace("${" + k + "}", v)
json.loads(text)  # still valid JSON
os.makedirs("/work", exist_ok=True)
with open("/work/basic-op.json", "w") as f:
    f.write(text)
EOF

rm -f /results/*.zip
cd /scripts
status=0
python3 run-test-plan.py \
  --export-dir /results \
  --expected-failures-file /conformance/expected-failures.json \
  --expected-skips-file /conformance/expected-skips.json \
  "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" \
  /work/basic-op.json || status=$?
# Hand the results to the user who ran run.sh (this container runs as root).
chown -R "${HOST_UID:-0}:${HOST_GID:-0}" /results
exit $status
