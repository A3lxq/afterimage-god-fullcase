#!/usr/bin/env bash
# verify.sh — proves all 10 flags are genuinely recoverable from the
# shipped fullcase.zip via the from-scratch, stdlib-only verifier
# (ELF core reader + classic-libpcap reader + plain regex scanning).
# Downloads the artifact exactly as a player would (over HTTP), then
# runs the extraction INSIDE the guest against that downloaded copy,
# then compares against the expected HMAC-derived flag SET (the
# extractor's numbering reflects discovery order across the four
# artifacts, not the generator's flag numbering, so sets are
# compared rather than positions).
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2278
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

echo "== Confirming the artifact web app is actually serving the file =="
HTTP_PORT=8278
curl -fsS "http://127.0.0.1:${HTTP_PORT}/artifacts/fullcase.zip" -o /tmp/ai-fullcase-verify.zip
echo "Downloaded $(wc -c < /tmp/ai-fullcase-verify.zip) bytes."

echo "== Running the real extraction, on the guest, against the downloaded copy =="
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  /tmp/ai-fullcase-verify.zip "$HOST:/tmp/"
RESULT_JSON=$(SSH "FLAG_PREFIX=$FLAG_PREFIX python3 /tmp/verify_artifacts.py /tmp/ai-fullcase-verify.zip")
echo "Extracted: $RESULT_JSON"

echo "== Checking the extracted flag SET against the HMAC-derived expected SET =="
python3 - "$RELEASE_SECRET" "$RESULT_JSON" "$FLAG_PREFIX" <<'PYEOF'
import hmac, hashlib, json, sys

secret = sys.argv[1]
results = json.loads(sys.argv[2])
flag_prefix = sys.argv[3]

def flag_for(n):
    d = hmac.new(secret.encode(), f"afterimage-god-fullcase:{n}".encode(), hashlib.sha256).hexdigest()
    return f"{flag_prefix}{{{d[:10]}}}"

expected = {flag_for(n) for n in range(1, 11)}
got = set(results.values())

missing = expected - got
if not missing and len(got) == 10:
    print(f"All 10 flags verified end-to-end (set match, {len(got)} recovered).")
else:
    print(f"MISMATCH -- missing={missing} got_count={len(got)}", file=sys.stderr)
    sys.exit(1)
PYEOF
