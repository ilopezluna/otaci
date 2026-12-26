# OTACI

OCI 1.1 firmware OTA distribution and supply-chain verification (DSSE + Ed25519 + mandatory CycloneDX/SPDX SBOMs) for IoT and embedded Linux devices.

## Specification

See [RFC 0001](spec/rfc-0001.md) for the wire format, OCI artifact layout, DSSE signing model, and EU Cyber Resilience Act (CRA) mapping.

## Workspace

- `crates/otaci-core` — OCI artifact types, DSSE PAE + Ed25519 verification, SHA-256 (`no_std`-ready)
- `crates/otaci-oci` — Minimal OCI 1.1 HTTP client (Bearer/Basic auth, Referrers API + tag fallback, streaming)
- `crates/otaci-cli` — `otaci` CLI (`keygen`, `push`, `verify`, `inspect`, `pull`)
- `crates/otaci-agent` — Embedded Linux OTA reference daemon (`mock` + `rauc` updaters)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
