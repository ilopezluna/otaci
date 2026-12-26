# OTACI

**Use any OCI 1.1 registry as a secure, CRA-ready OTA firmware distribution backend.**

## Why OTACI?

Embedded teams today either duct-tape custom HTTP/S3 update servers with ad-hoc signing and SBOM scripts, or commit to heavy, proprietary OTA platforms—even though they already run OCI registries (GHCR, Zot, Harbor, ECR, Docker Hub) and already have solid on-device A/B updaters (RAUC, SWUpdate, MCUboot).

OTACI is the lightweight open standard and Rust toolkit that bridges the two: every firmware release is published as a multi-hardware **OCI 1.1 Artifact** with a **mandatory CycloneDX/SPDX SBOM** and a **DSSE (Ed25519) signature** verified before download.

```mermaid
flowchart LR
    CI["CI / Build<br/>(Yocto, Buildroot, Cargo)"]
    REG["Any OCI 1.1 Registry<br/>Firmware + Mandatory SBOM + DSSE Sig"]
    DEV["Device Agent<br/>(Verify DSSE + SHA-256)"]
    UPD["Native A/B Updater<br/>(RAUC / SWUpdate / MCU)"]
    AUD["CRA / Security Audit<br/>(Query SBOM & VEX by digest)"]

    CI -->|"otaci push"| REG
    REG -->|"OCI pull (verify before download)"| DEV
    DEV -->|"verified bundle"| UPD
    REG -->|"otaci verify / inspect"| AUD
```

## Specification

See [RFC 0001](spec/rfc-0001.md) for the wire format, OCI artifact layout, DSSE signing model, and EU Cyber Resilience Act (CRA) mapping.

## Workspace

- `crates/otaci-core` — OCI artifact types, DSSE PAE + Ed25519 verification, SHA-256 (`no_std`-ready)
- `crates/otaci-oci` — Minimal OCI 1.1 HTTP client (Bearer/Basic auth, Referrers API + tag fallback, streaming)
- `crates/otaci-cli` — `otaci` CLI (`keygen`, `push`, `verify`, `inspect`, `pull`)
- `crates/otaci-agent` — Embedded Linux OTA reference daemon (`mock` + `rauc` updaters)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
