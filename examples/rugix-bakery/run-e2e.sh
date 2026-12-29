#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

REGISTRY_URL="${REGISTRY_URL:-}"
SSH_PORT="${SSH_PORT:-2222}"
VM_BOOT_TIMEOUT="${VM_BOOT_TIMEOUT:-240}"

for cmd in docker qemu-system-x86_64 qemu-img ssh ssh-keygen curl jq; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required command '$cmd' not found" >&2
        exit 1
    fi
done

find_ovmf() {
    local env_val="$1"
    shift
    if [ -n "$env_val" ] && [ -f "$env_val" ]; then
        echo "$env_val"
        return 0
    fi
    for p in "$@"; do
        if [ -f "$p" ]; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

OVMF_CODE="$(find_ovmf "${RUGIX_OVMF_CODE_AMD64:-}" \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_CODE.fd \
    /usr/share/edk2/x64/OVMF_CODE.4m.fd \
    /usr/share/qemu/edk2-x86_64-code.fd)" || {
    echo "error: OVMF code firmware not found (install ovmf or set RUGIX_OVMF_CODE_AMD64)" >&2
    exit 1
}
OVMF_VARS_SRC="$(find_ovmf "${RUGIX_OVMF_VARS_AMD64:-}" \
    /usr/share/OVMF/OVMF_VARS_4M.fd \
    /usr/share/OVMF/OVMF_VARS.fd \
    /usr/share/edk2/x64/OVMF_VARS.4m.fd \
    /usr/share/qemu/edk2-i386-vars.fd)" || {
    echo "error: OVMF vars firmware not found (install ovmf or set RUGIX_OVMF_VARS_AMD64)" >&2
    exit 1
}

WORK="$(mktemp -d)"
QEMU_PID=""
ZOT_CONTAINER=""

cleanup() {
    local rc=$?
    if [ "$rc" -ne 0 ] && [ -f "$WORK/serial.log" ]; then
        echo "=== VM serial console tail ===" >&2
        tail -n 100 "$WORK/serial.log" >&2 || true
    fi
    if [ -n "$QEMU_PID" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    if [ -n "$ZOT_CONTAINER" ]; then
        docker rm -f "$ZOT_CONTAINER" >/dev/null 2>&1 || true
    fi
    rm -f \
        "${SCRIPT_DIR}/.e2e-params.toml" \
        "${SCRIPT_DIR}/recipes/otaci-demo/files/otaci-agent" \
        "${SCRIPT_DIR}/recipes/otaci-demo/files/keyring.json"
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "==> 1. Build otaci and otaci-agent"
if [ -z "${OTACI_BIN:-}" ] || [ -z "${OTACI_AGENT_BIN:-}" ]; then
    (cd "$REPO_ROOT" && cargo build --release -p otaci-cli -p otaci-agent)
    OTACI_BIN="${OTACI_BIN:-${REPO_ROOT}/target/release/otaci}"
    OTACI_AGENT_BIN="${OTACI_AGENT_BIN:-${REPO_ROOT}/target/release/otaci-agent}"
fi

echo "==> 2. Generate Ed25519 signing keypair + ephemeral SSH key"
"$OTACI_BIN" keygen --key-id release-key-2026 --out-dir "$WORK/keys"
ssh-keygen -t ed25519 -N "" -f "$WORK/id_ed25519" -q
SSH_PUBKEY="$(cat "$WORK/id_ed25519.pub")"

cp "$OTACI_AGENT_BIN" "${SCRIPT_DIR}/recipes/otaci-demo/files/otaci-agent"
chmod +x "${SCRIPT_DIR}/recipes/otaci-demo/files/otaci-agent"
cp "$WORK/keys/keyring.json" "${SCRIPT_DIR}/recipes/otaci-demo/files/keyring.json"

cat > "${SCRIPT_DIR}/.e2e-params.toml" <<EOF
["core/ssh"]
root_authorized_keys = "${SSH_PUBKEY}"
EOF

echo "==> 3. Bake base VM image (otaci-v1) and update bundle (otaci-v2)"
(
    cd "$SCRIPT_DIR"
    ./run-bakery bake image --param-file .e2e-params.toml otaci-v1
    ./run-bakery bake bundle --disable-compression --param-file .e2e-params.toml otaci-v2
)

# Bakery runs as root inside Docker and may create mode-0600 artifacts; make them host-readable.
docker run --rm --entrypoint chmod \
    -v "${SCRIPT_DIR}/build:/build" \
    "${RUGIX_BAKERY_IMAGE:-ghcr.io/rugix/rugix-bakery:${RUGIX_VERSION:-v0.9.6}}" \
    -R a+rX /build

if [ -f "${SCRIPT_DIR}/build/otaci-v2/sbom.cdx.json" ]; then
    SBOM_FILE="${SCRIPT_DIR}/build/otaci-v2/sbom.cdx.json"
    echo "    using Rugix Bakery CycloneDX SBOM: ${SBOM_FILE}"
else
    SBOM_FILE="$WORK/sbom.cdx.json"
    cat > "$SBOM_FILE" <<'EOF'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": {
      "type": "operating-system",
      "name": "otaci-rugix-demo",
      "version": "2.0.0"
    }
  },
  "components": [
    {"type": "application", "name": "otaci-agent", "version": "0.1.0"},
    {"type": "application", "name": "rugix-ctrl", "version": "1"}
  ]
}
EOF
fi

echo "==> 4. Compute Rugix bundle header hash"
BUNDLE_HASH="$(cd "$SCRIPT_DIR" && ./run-bakery bundler hash build/otaci-v2/system.rugixb | tr -d '\r\n')"
if [ -z "$BUNDLE_HASH" ]; then
    echo "error: rugix-bundler hash returned empty output" >&2
    exit 1
fi
echo "    bundle hash: ${BUNDLE_HASH}"

echo "==> 5. Start/connect local Zot OCI 1.1 registry and push v2.rugixb"
if [ -z "$REGISTRY_URL" ]; then
    ZOT_CONTAINER="otaci-rugix-zot-$$"
    docker run -d --rm --name "$ZOT_CONTAINER" -p 127.0.0.1:5000:5000 \
        ghcr.io/project-zot/zot-linux-amd64:v2.1.24 >/dev/null
    REGISTRY_URL="http://127.0.0.1:5000"
fi

for _ in $(seq 1 30); do
    if curl -fsS "${REGISTRY_URL}/v2/" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
curl -fsS "${REGISTRY_URL}/v2/" >/dev/null

REGISTRY_HOST="${REGISTRY_URL#http://}"
REGISTRY_HOST="${REGISTRY_HOST#https://}"
REGISTRY_HOST="${REGISTRY_HOST%/}"
ZOT_PORT="${REGISTRY_HOST##*:}"
HOST_REF="${REGISTRY_HOST}/otaci/rugix-demo:stable"
VM_REF="10.0.2.2:${ZOT_PORT}/otaci/rugix-demo:stable"

"$OTACI_BIN" push "$HOST_REF" \
    --plain-http \
    --firmware "${SCRIPT_DIR}/build/otaci-v2/system.rugixb" \
    --media-type application/vnd.rugix.bundle \
    --updater rugix \
    --sbom "$SBOM_FILE" \
    --key "$WORK/keys/release-key-2026.key" \
    --key-id release-key-2026 \
    --version 2.0.0 \
    --security-version 2 \
    --board generic-grub-efi \
    --arch amd64 \
    --os linux \
    --stream-verification-type rugix-bundle-hash \
    --stream-verification-digest "$BUNDLE_HASH"

"$OTACI_BIN" verify "$HOST_REF" \
    --plain-http \
    --keyring "$WORK/keys/keyring.json" \
    --board generic-grub-efi \
    --arch amd64 \
    --os linux \
    --min-security-version 2

echo "==> 6. Boot Rugix VM in QEMU"
qemu-img create -f qcow2 -b "${SCRIPT_DIR}/build/otaci-v1/system.img" -F raw "$WORK/vm.qcow2" 16G >/dev/null
cp "$OVMF_VARS_SRC" "$WORK/ovmf-vars.fd"
chmod u+w "$WORK/ovmf-vars.fd"

KVM_ARGS=()
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    echo "    using KVM hardware acceleration"
    KVM_ARGS=(-enable-kvm -cpu host)
else
    echo "    /dev/kvm unavailable; using TCG software emulation"
    KVM_ARGS=(-cpu max)
fi

qemu-system-x86_64 \
    -machine q35 \
    -smp 2 \
    -m 2048 \
    "${KVM_ARGS[@]}" \
    -nographic \
    -serial "file:${WORK}/serial.log" \
    -device virtio-rng-pci \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/ovmf-vars.fd" \
    -drive "if=virtio,format=qcow2,cache=unsafe,file=${WORK}/vm.qcow2" \
    -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    </dev/null >/dev/null 2>&1 &
QEMU_PID=$!

vm_ssh() {
    ssh -i "$WORK/id_ed25519" \
        -p "$SSH_PORT" \
        -o BatchMode=yes \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 \
        -o LogLevel=ERROR \
        root@127.0.0.1 "$@"
}

wait_for_ssh() {
    local exclude_boot_id="${1:-}"
    local deadline=$(( $(date +%s) + VM_BOOT_TIMEOUT ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if ! kill -0 "$QEMU_PID" 2>/dev/null; then
            echo "error: QEMU exited unexpectedly" >&2
            return 1
        fi
        local bid=""
        if bid="$(vm_ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null)"; then
            if [ -n "$bid" ] && [ "$bid" != "$exclude_boot_id" ]; then
                echo "$bid"
                return 0
            fi
        fi
        sleep 2
    done
    echo "error: timed out waiting for VM SSH after ${VM_BOOT_TIMEOUT}s" >&2
    return 1
}

assert_rugix_boot() {
    local expected_active="$1"
    local expected_default="$2"
    local info active default
    info="$(vm_ssh rugix-ctrl system info --json)"
    active="$(echo "$info" | jq -r '.boot.activeGroup')"
    default="$(echo "$info" | jq -r '.boot.defaultGroup')"
    echo "    rugix-ctrl system info: activeGroup=${active} defaultGroup=${default}"
    if [ "$active" != "$expected_active" ] || [ "$default" != "$expected_default" ]; then
        echo "error: expected activeGroup=${expected_active}, defaultGroup=${expected_default}; got:" >&2
        echo "$info" >&2
        exit 1
    fi
}

echo "==> Waiting for initial VM boot..."
BOOT_ID_V1="$(wait_for_ssh)"
echo "    VM booted (boot_id=${BOOT_ID_V1})"

assert_rugix_boot "a" "a"
V1_MARKER="$(vm_ssh cat /etc/otaci/version)"
echo "    /etc/otaci/version: ${V1_MARKER}"
test "$V1_MARKER" = "1.0.0"

echo "==> 7. Run otaci-agent --once --updater rugix (streaming install via loopback RangeProxy)"
vm_ssh otaci-agent \
    --reference "$VM_REF" \
    --plain-http \
    --board generic-grub-efi \
    --arch amd64 \
    --os linux \
    --keyring /etc/otaci/keyring.json \
    --state-file /var/lib/otaci/state.json \
    --updater rugix \
    --once

STATE_AFTER_INSTALL="$(vm_ssh cat /var/lib/otaci/state.json)"
echo "$STATE_AFTER_INSTALL"
echo "$STATE_AFTER_INSTALL" | jq -e '.pending_update.target_slot == "b"' >/dev/null

echo "==> 8. Reboot VM into boot group 'b'"
vm_ssh "nohup sh -c 'sleep 1; systemctl reboot' >/dev/null 2>&1 &" || true
BOOT_ID_V2="$(wait_for_ssh "$BOOT_ID_V1")"
echo "    VM rebooted (boot_id=${BOOT_ID_V2})"

assert_rugix_boot "b" "a"
V2_MARKER="$(vm_ssh cat /etc/otaci/version)"
echo "    /etc/otaci/version: ${V2_MARKER}"
test "$V2_MARKER" = "2.0.0"

echo "==> 9. Run otaci-agent --once --updater rugix (post-reboot healthcheck + rugix-ctrl system commit)"
vm_ssh otaci-agent \
    --reference "$VM_REF" \
    --plain-http \
    --board generic-grub-efi \
    --arch amd64 \
    --os linux \
    --keyring /etc/otaci/keyring.json \
    --state-file /var/lib/otaci/state.json \
    --updater rugix \
    --healthcheck-cmd "'grep -qx 2.0.0 /etc/otaci/version'" \
    --once

assert_rugix_boot "b" "b"
STATE_AFTER_COMMIT="$(vm_ssh cat /var/lib/otaci/state.json)"
echo "$STATE_AFTER_COMMIT"
echo "$STATE_AFTER_COMMIT" | jq -e '.pending_update == null and .current_security_version == 2' >/dev/null

echo "==> 10. Run otaci-agent --once --updater rugix (idempotent no-op)"
NOOP_OUT="$(vm_ssh otaci-agent \
    --reference "$VM_REF" \
    --plain-http \
    --board generic-grub-efi \
    --arch amd64 \
    --os linux \
    --keyring /etc/otaci/keyring.json \
    --state-file /var/lib/otaci/state.json \
    --updater rugix \
    --once)"
echo "    ${NOOP_OUT}"
grep -q "up to date" <<< "$NOOP_OUT"

echo "==> Rugix Bakery VM E2E test PASSED!"
