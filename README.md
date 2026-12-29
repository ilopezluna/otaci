# OTACI

[![CI](https://github.com/ilopezluna/otaci/actions/workflows/ci.yml/badge.svg)](https://github.com/ilopezluna/otaci/actions/workflows/ci.yml)

**Use any OCI 1.1 registry as a secure, CRA-ready OTA firmware distribution backend.**

## Why OTACI?

Embedded teams today either duct-tape custom HTTP/S3 update servers with ad-hoc signing and SBOM scripts, or commit to heavy, proprietary OTA platforms—even though they already run OCI registries (GHCR, Zot, Harbor, ECR, Docker Hub) and already have solid on-device A/B updaters (RAUC, SWUpdate, MCUboot).

OTACI is the lightweight open standard and Rust toolkit that bridges the two: every firmware release is published as a multi-hardware **OCI 1.1 Artifact** with a **mandatory CycloneDX/SPDX SBOM** and a **DSSE (Ed25519) signature** verified before download.

```mermaid
flowchart LR
    CI["CI / Build (Yocto, Buildroot, Cargo)"]
    REG["OCI 1.1 Registry (Firmware + SBOM + DSSE)"]
    DEV["Device Agent (Verify DSSE + SHA-256)"]
    UPD["A/B Updater (RAUC / SWUpdate / MCU)"]
    AUD["CRA Audit (SBOM & VEX by digest)"]

    CI -->|otaci push| REG
    REG -->|verify before download| DEV
    DEV -->|verified bundle| UPD
    REG -->|otaci verify| AUD
```

## Quickstart

Run a local OCI 1.1 registry (for example [Zot](https://zotregistry.dev) or `registry:3`) on `localhost:5000`, then build and run the full release → audit → device OTA flow:

```bash
# 1. Generate an Ed25519 signing keypair and keyring.json
cargo run -p otaci-cli -- keygen --key-id release-key-2026 --out-dir ./keys

# 2. Sign and push a firmware bundle + mandatory CycloneDX SBOM + DSSE referrer
cargo run -p otaci-cli -- push localhost:5000/acme/gateway-x1:stable \
  --plain-http \
  --firmware ./firmware.raucb \
  --sbom ./sbom.cdx.json \
  --key ./keys/release-key-2026.key \
  --key-id release-key-2026 \
  --version 1.4.0 \
  --security-version 14 \
  --board raspberrypi4-64 \
  --support-until 2031-12-31 \
  --security-contact mailto:security@acme-iot.example

# 3. Audit & verify the release (DSSE signature + anti-downgrade + bound SBOM)
cargo run -p otaci-cli -- verify localhost:5000/acme/gateway-x1:stable \
  --plain-http \
  --keyring ./keys/keyring.json

# 4. Inspect targets, support metadata, signatures, SBOMs, and VEX referrers
cargo run -p otaci-cli -- inspect localhost:5000/acme/gateway-x1:stable \
  --plain-http --json

# 5. Run the device agent once (installs into inactive mock A/B slot), then again to confirm
cargo run -p otaci-agent -- \
  --reference localhost:5000/acme/gateway-x1:stable \
  --plain-http \
  --board raspberrypi4-64 \
  --keyring ./keys/keyring.json \
  --state-file ./device-state.json \
  --updater mock \
  --mock-dir ./mock-slots \
  --once
```

## Standard OCI 1.1 Interoperability

Because OTACI uses standard OCI 1.1 artifacts and Referrers, existing tools like `oras` can inspect a published release directly (e.g. on Docker Hub):

```text
$ oras discover docker.io/ilopezluna/otaci-demo@sha256:113def852e083661196aa7d7b99bfb311dc5d1ac38133ee47b9aa44a98dc3068
docker.io/ilopezluna/otaci-demo@sha256:113def852e083661196aa7d7b99bfb311dc5d1ac38133ee47b9aa44a98dc3068
├── application/vnd.dsse.envelope.v1+json
│   └── sha256:574fd009843658163ec37725845a2213b3e0a32a277bcee83f420775ad18c958
└── application/vnd.cyclonedx+json
    └── sha256:9c6bb5dfa01240a977f179418445974509450118cb06bd45a1b2a877e6f10f40
```

## Specification

See [RFC 0001](spec/rfc-0001.md) for the wire format, OCI artifact layout, DSSE signing model, and EU Cyber Resilience Act (CRA) mapping.

## Workspace

- `crates/otaci-core` — OCI artifact types, DSSE PAE + Ed25519 verification, SHA-256 (`no_std`-ready)
- `crates/otaci-oci` — Minimal OCI 1.1 HTTP client (Bearer/Basic auth, Referrers API + tag fallback, streaming)
- `crates/otaci-cli` — `otaci` CLI (`keygen`, `push`, `verify`, `inspect`, `pull`)
- `crates/otaci-agent` — Embedded Linux OTA reference daemon (`mock`, `rauc`, and `rugix` updaters; for Rugix streaming updates, pass `--stream-verification-type rugix-bundle-hash` and the header hash from `rugix-bundler hash <bundle>.rugixb`)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
