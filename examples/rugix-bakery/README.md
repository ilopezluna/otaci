# Rugix Bakery E2E Example

Minimal `amd64` (`generic-grub-efi`) Rugix Bakery project that demonstrates a real streaming OTA update with `otaci-agent --updater rugix`, rebooting from boot group `a` (`v1.0.0`) into `b` (`v2.0.0`), and committing the update via `rugix-ctrl system commit`.

## Prerequisites

- Linux `x86_64` host (or GitHub Actions `ubuntu-latest`)
- Docker (for `ghcr.io/rugix/rugix-bakery` and local Zot OCI 1.1 registry)
- QEMU + OVMF (`qemu-system-x86_64`, `qemu-img`, `ovmf`)
- `ssh`, `ssh-keygen`, `curl`, `jq`, and Rust (`cargo`)

On Ubuntu/Debian:

```bash
sudo apt-get update && sudo apt-get install -y qemu-system-x86 qemu-utils ovmf jq
```

## Run

From the repository root:

```bash
./examples/rugix-bakery/run-e2e.sh
```

The script:
1. Builds `otaci` and `otaci-agent` and generates an Ed25519 keypair (`keyring.json`).
2. Bakes the `otaci-v1` base image (`system.img`) and `otaci-v2` update bundle (`system.rugixb`) with Rugix Bakery.
3. Computes the bundle header hash via `rugix-bundler hash`.
4. Starts a local Zot OCI 1.1 registry (unless `REGISTRY_URL` is already set) and pushes `v2.rugixb` + CycloneDX SBOM + DSSE signature with `--stream-verification-type rugix-bundle-hash`.
5. Boots `otaci-v1` in QEMU, runs `otaci-agent --once --updater rugix` (streaming over the loopback HTTP Range proxy with `--reboot set`), reboots into group `b`, runs `otaci-agent --once --updater rugix` again, and asserts `rugix-ctrl system info` reports `activeGroup == "b"` and `defaultGroup == "b"`.
