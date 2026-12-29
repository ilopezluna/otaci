use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    Error, FirmwareConfig, FirmwareManifest, OTACI_RELEASE_PAYLOAD_TYPE, is_valid_sha256_digest,
    parse_rfc3339_unix,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStatement {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "subjectDigest")]
    pub subject_digest: String,
    #[serde(rename = "sbomDigest", default)]
    pub sbom_digest: String,
    #[serde(rename = "signedAt")]
    pub signed_at: String,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelease {
    pub keyid: String,
    pub statement: ReleaseStatement,
}

/// Pinned keyring mapping `keyid` -> Ed25519 verifying key.
#[derive(Debug, Default, Clone)]
pub struct Keyring {
    keys: BTreeMap<String, VerifyingKey>,
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, keyid: impl Into<String>, key: VerifyingKey) {
        self.keys.insert(keyid.into(), key);
    }

    pub fn insert_bytes(&mut self, keyid: impl Into<String>, bytes: &[u8; 32]) -> Result<(), Error> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidKey)?;
        self.insert(keyid, key);
        Ok(())
    }

    pub fn get(&self, keyid: &str) -> Option<&VerifyingKey> {
        self.keys.get(keyid)
    }
}

/// DSSE v1 Pre-Authentication Encoding (PAE):
/// `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

impl DsseEnvelope {
    /// Sign `payload` with a single Ed25519 key into a DSSE v1 envelope.
    pub fn sign(
        payload_type: impl Into<String>,
        payload: &[u8],
        keyid: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Self {
        let payload_type = payload_type.into();
        let pae = dsse_pae(&payload_type, payload);
        let sig = signing_key.sign(&pae);
        Self {
            payload_type,
            payload: BASE64.encode(payload),
            signatures: vec![DsseSignature {
                keyid: keyid.into(),
                sig: BASE64.encode(sig.to_bytes()),
            }],
        }
    }

    /// Append an additional Ed25519 signature to this envelope (for key rotation).
    pub fn add_signature(
        &mut self,
        keyid: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<(), Error> {
        let raw_payload = BASE64
            .decode(&self.payload)
            .map_err(|_| Error::InvalidBase64)?;
        let pae = dsse_pae(&self.payload_type, &raw_payload);
        let sig = signing_key.sign(&pae);
        self.signatures.push(DsseSignature {
            keyid: keyid.into(),
            sig: BASE64.encode(sig.to_bytes()),
        });
        Ok(())
    }

    /// Verify the DSSE envelope against a pinned keyring.
    ///
    /// Succeeds if at least one signature matches a trusted `keyid` and verifies strictly.
    pub fn verify(&self, keyring: &Keyring) -> Result<(String, Vec<u8>), Error> {
        let raw_payload = BASE64
            .decode(&self.payload)
            .map_err(|_| Error::InvalidBase64)?;
        let pae = dsse_pae(&self.payload_type, &raw_payload);

        let mut saw_trusted_key = false;
        for entry in &self.signatures {
            let Some(vk) = keyring.get(&entry.keyid) else {
                continue;
            };
            saw_trusted_key = true;
            let Ok(sig_bytes) = BASE64.decode(&entry.sig) else {
                continue;
            };
            let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
                continue;
            };
            let sig = Signature::from_bytes(&sig_arr);
            // Strict verification prevents Ed25519 signature malleability.
            if vk.verify_strict(&pae, &sig).is_ok() {
                return Ok((entry.keyid.clone(), raw_payload));
            }
        }

        if saw_trusted_key {
            Err(Error::InvalidSignature)
        } else {
            Err(Error::UntrustedKey)
        }
    }
}

/// Sign an OTACI `ReleaseStatement` into a DSSE v1 envelope.
pub fn sign_release(
    statement: &ReleaseStatement,
    keyid: impl Into<String>,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, Error> {
    let payload = serde_json::to_vec(statement)?;
    Ok(DsseEnvelope::sign(
        OTACI_RELEASE_PAYLOAD_TYPE,
        &payload,
        keyid,
        signing_key,
    ))
}

/// Run RFC 0001 §4.3 normative release verification before downloading firmware blobs.
pub fn verify_release(
    envelope: &DsseEnvelope,
    keyring: &Keyring,
    expected_manifest_digest: &str,
    manifest: &FirmwareManifest,
    config: &FirmwareConfig,
    current_security_version: u64,
    now_unix_secs: i64,
) -> Result<VerifiedRelease, Error> {
    if envelope.payload_type != OTACI_RELEASE_PAYLOAD_TYPE {
        return Err(Error::InvalidPayloadType {
            expected: OTACI_RELEASE_PAYLOAD_TYPE,
            actual: envelope.payload_type.clone(),
        });
    }

    let (keyid, raw_payload) = envelope.verify(keyring)?;
    let statement: ReleaseStatement = serde_json::from_slice(&raw_payload)?;

    if !is_valid_sha256_digest(expected_manifest_digest) {
        return Err(Error::InvalidDigest(String::from(expected_manifest_digest)));
    }
    if statement.subject_digest != expected_manifest_digest {
        return Err(Error::SubjectDigestMismatch {
            expected: String::from(expected_manifest_digest),
            actual: statement.subject_digest,
        });
    }

    if statement.sbom_digest.trim().is_empty() {
        return Err(Error::MissingSbomDigest);
    }
    if !is_valid_sha256_digest(&statement.sbom_digest) {
        return Err(Error::InvalidDigest(statement.sbom_digest));
    }

    let _ = parse_rfc3339_unix(&statement.signed_at)?;
    if let Some(ref expires_at) = statement.expires_at {
        let expires_unix = parse_rfc3339_unix(expires_at)?;
        if now_unix_secs > expires_unix {
            return Err(Error::SignatureExpired {
                now: now_unix_secs,
                expires_at: expires_unix,
            });
        }
    }

    if manifest.layers.is_empty() {
        return Err(Error::EmptyLayers);
    }

    if config.security_version < current_security_version {
        return Err(Error::SecurityVersionDowngrade {
            current: current_security_version,
            candidate: config.security_version,
        });
    }

    if let Some(ref sv) = config.stream_verification
        && (sv.kind.trim().is_empty() || sv.digest.trim().is_empty())
    {
        return Err(Error::InvalidStreamVerification);
    }

    Ok(VerifiedRelease { keyid, statement })
}
