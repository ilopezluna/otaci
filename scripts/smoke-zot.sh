#!/usr/bin/env bash
set -euo pipefail

REGISTRY_URL="${REGISTRY_URL:-http://127.0.0.1:5000}"
OTACI_BIN="${OTACI_BIN:-target/debug/otaci}"
AGENT_BIN="${AGENT_BIN:-target/debug/otaci-agent}"

REGISTRY_HOST="${REGISTRY_URL#http://}"
REGISTRY_HOST="${REGISTRY_HOST#https://}"
REGISTRY_HOST="${REGISTRY_HOST%/}"
REF="${REGISTRY_HOST}/acme/gateway-x1:stable"

echo "==> Waiting for OCI registry at ${REGISTRY_URL}/v2/ ..."
for _ in $(seq 1 30); do
  if curl -fsS "${REGISTRY_URL}/v2/" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -fsS "${REGISTRY_URL}/v2/" >/dev/null

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> 1. otaci keygen"
"$OTACI_BIN" keygen --key-id release-key-2026 --out-dir "$WORK/keys"

echo "==> 2. Create dummy firmware bundle + minimal CycloneDX SBOM"
printf 'OTACI-ZOT-SMOKE-FIRMWARE-PAYLOAD-v1.4.0\n' > "$WORK/firmware.raucb"
cat > "$WORK/sbom.cdx.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}
EOF

echo "==> 3. otaci push"
"$OTACI_BIN" push "$REF" \
  --plain-http \
  --firmware "$WORK/firmware.raucb" \
  --sbom "$WORK/sbom.cdx.json" \
  --key "$WORK/keys/release-key-2026.key" \
  --key-id release-key-2026 \
  --version 1.4.0 \
  --security-version 14 \
  --board raspberrypi4-64 \
  --support-until 2031-12-31 \
  --security-contact mailto:security@acme-iot.example

echo "==> 4. otaci inspect --json"
INSPECT_OUT="$("$OTACI_BIN" inspect "$REF" --plain-http --json)"
echo "$INSPECT_OUT"
grep -q '"version": "1.4.0"' <<< "$INSPECT_OUT"
grep -q '"release-key-2026"' <<< "$INSPECT_OUT"

echo "==> 5. otaci verify"
"$OTACI_BIN" verify "$REF" \
  --plain-http \
  --keyring "$WORK/keys/keyring.json" \
  --min-security-version 13

echo "==> 6. otaci pull + byte comparison"
"$OTACI_BIN" pull "$REF" \
  --plain-http \
  --keyring "$WORK/keys/keyring.json" \
  --board raspberrypi4-64 \
  --out "$WORK/pulled.raucb" \
  --min-security-version 13
cmp -s "$WORK/firmware.raucb" "$WORK/pulled.raucb"

echo "==> 7. otaci-agent --once (install into inactive slot)"
"$AGENT_BIN" \
  --reference "$REF" \
  --plain-http \
  --board raspberrypi4-64 \
  --keyring "$WORK/keys/keyring.json" \
  --state-file "$WORK/state.json" \
  --updater mock \
  --mock-dir "$WORK/slots" \
  --once
cmp -s "$WORK/firmware.raucb" "$WORK/slots/slot-b/bundle.bin"
grep -q '"pending_update": {' "$WORK/state.json"

echo "==> 8. otaci-agent --once (post-reboot confirmation -> mark_good)"
"$AGENT_BIN" \
  --reference "$REF" \
  --plain-http \
  --board raspberrypi4-64 \
  --keyring "$WORK/keys/keyring.json" \
  --state-file "$WORK/state.json" \
  --updater mock \
  --mock-dir "$WORK/slots" \
  --healthcheck-cmd "true" \
  --once
grep -q '"active_slot": "slot-b"' "$WORK/slots/slots.json"
grep -q '"last_action": "mark_good"' "$WORK/slots/slots.json"
grep -q '"current_security_version": 14' "$WORK/state.json"

echo "==> 9. otaci-agent --once (unchanged digest no-op)"
"$AGENT_BIN" \
  --reference "$REF" \
  --plain-http \
  --board raspberrypi4-64 \
  --keyring "$WORK/keys/keyring.json" \
  --state-file "$WORK/state.json" \
  --updater mock \
  --mock-dir "$WORK/slots" \
  --once
grep -q '"installs": 1' "$WORK/slots/slots.json"

echo "==> Live Zot smoke test PASSED"
