#![no_std]

extern crate alloc;

mod digest;
mod dsse;
mod oci;
mod time;

use alloc::string::String;
use core::fmt;

pub use digest::{Sha256Verifier, is_valid_sha256_digest, sha256_digest, verify_sha256_digest};
pub use dsse::{
    DsseEnvelope, DsseSignature, Keyring, ReleaseStatement, VerifiedRelease, dsse_pae,
    sign_release, verify_release,
};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use oci::{
    ArtifactEntry, Descriptor, FirmwareConfig, FirmwareManifest, HardwareSpec, HardwareTarget,
    ImageIndex, Platform, ResolvedTarget, StreamVerification, SupportMetadata,
};
pub use time::parse_rfc3339_unix;

// OCI 1.1 & OTACI media types (RFC 0001)
pub const OCI_IMAGE_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OTACI_FIRMWARE_ARTIFACT_TYPE: &str = "application/vnd.otaci.firmware.v1";
pub const OTACI_FIRMWARE_CONFIG_MEDIA_TYPE: &str = "application/vnd.otaci.firmware.config.v1+json";
pub const OTACI_RELEASE_PAYLOAD_TYPE: &str = "application/vnd.otaci.release.v1+json";
pub const DSSE_ENVELOPE_MEDIA_TYPE: &str = "application/vnd.dsse.envelope.v1+json";
pub const SBOM_CYCLONEDX_MEDIA_TYPE: &str = "application/vnd.cyclonedx+json";
pub const SBOM_SPDX_MEDIA_TYPE: &str = "application/spdx+json";
pub const VEX_OPENVEX_MEDIA_TYPE: &str = "application/vnd.openvex+json";
pub const VEX_CSAF_MEDIA_TYPE: &str = "application/vnd.csaf+json";

// OTACI & OCI annotation keys (RFC 0001)
pub const ANNOTATION_HARDWARE_BOARD: &str = "io.otaci.hardware.board";
pub const ANNOTATION_HARDWARE_REVISION: &str = "io.otaci.hardware.revision";
pub const ANNOTATION_UPDATER: &str = "io.otaci.updater";
pub const ANNOTATION_OCI_TITLE: &str = "org.opencontainers.image.title";
pub const ANNOTATION_OCI_VENDOR: &str = "org.opencontainers.image.vendor";
pub const ANNOTATION_OCI_VERSION: &str = "org.opencontainers.image.version";
pub const ANNOTATION_OCI_SOURCE: &str = "org.opencontainers.image.source";

#[derive(Debug)]
pub enum Error {
    Json(serde_json::Error),
    InvalidBase64,
    InvalidKey,
    UntrustedKey,
    InvalidSignature,
    InvalidPayloadType {
        expected: &'static str,
        actual: String,
    },
    SubjectDigestMismatch {
        expected: String,
        actual: String,
    },
    MissingSbomDigest,
    InvalidDigest(String),
    DigestMismatch {
        expected: String,
        actual: String,
    },
    InvalidTimestamp(String),
    SignatureExpired {
        now: i64,
        expires_at: i64,
    },
    SecurityVersionDowngrade {
        current: u64,
        candidate: u64,
    },
    EmptyLayers,
    NoMatchingTarget,
    InvalidStreamVerification,
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::InvalidBase64 => write!(f, "invalid base64 encoding"),
            Self::InvalidKey => write!(f, "invalid Ed25519 key"),
            Self::UntrustedKey => write!(f, "no signature matched a trusted key"),
            Self::InvalidSignature => write!(f, "invalid Ed25519 signature"),
            Self::InvalidPayloadType { expected, actual } => {
                write!(f, "unexpected DSSE payloadType: expected {expected}, got {actual}")
            }
            Self::SubjectDigestMismatch { expected, actual } => {
                write!(f, "subjectDigest mismatch: expected {expected}, got {actual}")
            }
            Self::MissingSbomDigest => write!(f, "mandatory sbomDigest is missing or empty"),
            Self::InvalidDigest(d) => write!(f, "invalid sha256 digest format: {d}"),
            Self::DigestMismatch { expected, actual } => {
                write!(f, "digest mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidTimestamp(ts) => write!(f, "invalid RFC 3339 timestamp: {ts}"),
            Self::SignatureExpired { now, expires_at } => {
                write!(f, "signature expired: now ({now}) > expiresAt ({expires_at})")
            }
            Self::SecurityVersionDowngrade { current, candidate } => {
                write!(
                    f,
                    "securityVersion downgrade rejected: candidate {candidate} < current {current}"
                )
            }
            Self::EmptyLayers => write!(f, "firmware manifest must contain at least one layer"),
            Self::NoMatchingTarget => write!(f, "no manifest in Image Index matches hardware target"),
            Self::InvalidStreamVerification => {
                write!(f, "streamVerification requires non-empty type and digest")
            }
        }
    }
}

impl core::error::Error for Error {}
