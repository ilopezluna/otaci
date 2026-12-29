use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::{
    ANNOTATION_HARDWARE_BOARD, ANNOTATION_HARDWARE_REVISION, Error, OCI_IMAGE_INDEX_MEDIA_TYPE,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(
        rename = "artifactType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageIndex {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub manifests: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(
        rename = "artifactType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_type: Option<String>,
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Descriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareSpec {
    pub board: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportMetadata {
    pub until: String,
    #[serde(rename = "securityContact")]
    pub security_contact: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamVerification {
    #[serde(rename = "type")]
    pub kind: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareConfig {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub version: String,
    #[serde(rename = "securityVersion")]
    pub security_version: u64,
    pub hardware: HardwareSpec,
    pub updater: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<SupportMetadata>,
    #[serde(
        default,
        rename = "streamVerification",
        skip_serializing_if = "Option::is_none"
    )]
    pub stream_verification: Option<StreamVerification>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareTarget {
    pub os: String,
    pub architecture: String,
    pub board: String,
    pub revision: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactEntry {
    Index(ImageIndex),
    Manifest(Box<FirmwareManifest>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTarget {
    Descriptor(Descriptor),
    Manifest(Box<FirmwareManifest>),
}

impl ImageIndex {
    /// Resolve a hardware target from this OCI Image Index.
    ///
    /// Matches `platform.os`, `platform.architecture`, and `io.otaci.hardware.board`.
    /// When `target.revision` is set, prefers an exact `io.otaci.hardware.revision` match
    /// and falls back to an entry with no revision annotation.
    pub fn resolve(&self, target: &HardwareTarget) -> Result<&Descriptor, Error> {
        let mut fallback: Option<&Descriptor> = None;

        for desc in &self.manifests {
            let Some(platform) = &desc.platform else {
                continue;
            };
            if platform.os != target.os || platform.architecture != target.architecture {
                continue;
            }
            if desc.annotations.get(ANNOTATION_HARDWARE_BOARD) != Some(&target.board) {
                continue;
            }

            let desc_rev = desc.annotations.get(ANNOTATION_HARDWARE_REVISION);
            match (&target.revision, desc_rev) {
                (Some(want), Some(have)) if want == have => return Ok(desc),
                (Some(_), None) if fallback.is_none() => fallback = Some(desc),
                (None, None) => return Ok(desc),
                (None, Some(_)) if fallback.is_none() => fallback = Some(desc),
                _ => {}
            }
        }

        fallback.ok_or(Error::NoMatchingTarget)
    }
}

impl ArtifactEntry {
    /// Parse an OCI entry point (either an `ImageIndex` or a single `FirmwareManifest`).
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, Error> {
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        let is_index = value
            .get("mediaType")
            .and_then(|v| v.as_str())
            .is_some_and(|mt| mt == OCI_IMAGE_INDEX_MEDIA_TYPE)
            || value.get("manifests").is_some();

        if is_index {
            Ok(Self::Index(serde_json::from_value(value)?))
        } else {
            Ok(Self::Manifest(Box::new(serde_json::from_value(value)?)))
        }
    }

    /// Resolve a hardware target from an index, or pass through a single manifest directly.
    pub fn resolve(&self, target: &HardwareTarget) -> Result<ResolvedTarget, Error> {
        match self {
            Self::Index(index) => Ok(ResolvedTarget::Descriptor(index.resolve(target)?.clone())),
            Self::Manifest(manifest) => {
                if manifest.layers.is_empty() {
                    return Err(Error::EmptyLayers);
                }
                Ok(ResolvedTarget::Manifest(manifest.clone()))
            }
        }
    }
}
