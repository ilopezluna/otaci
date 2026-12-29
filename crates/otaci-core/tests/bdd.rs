use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use cucumber::{World, given, then, when};
use ed25519_dalek::SigningKey;
use otaci_core::{
    ANNOTATION_HARDWARE_BOARD, ANNOTATION_HARDWARE_REVISION, ANNOTATION_UPDATER, ArtifactEntry,
    Descriptor, DsseEnvelope, Error, FirmwareConfig, FirmwareManifest, HardwareSpec,
    HardwareTarget, ImageIndex, Keyring, OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    OTACI_FIRMWARE_ARTIFACT_TYPE, OTACI_FIRMWARE_CONFIG_MEDIA_TYPE, OTACI_RELEASE_PAYLOAD_TYPE,
    Platform, ReleaseStatement, ResolvedTarget, StreamVerification, SupportMetadata,
    VerifiedRelease, parse_rfc3339_unix, sha256_digest, sign_release, verify_release,
    verify_sha256_digest,
};

#[derive(Debug, Default, World)]
struct OtaciWorld {
    keyring: Keyring,
    signing_keys: HashMap<String, SigningKey>,
    manifest: Option<FirmwareManifest>,
    manifest_digest: String,
    config: Option<FirmwareConfig>,
    blob_bytes: Vec<u8>,
    envelope: Option<DsseEnvelope>,
    verify_result: Option<Result<VerifiedRelease, Error>>,
    entry_json: Vec<u8>,
    resolve_result: Option<Result<ResolvedTarget, Error>>,
}

impl OtaciWorld {
    fn key_for(&mut self, keyid: &str) -> SigningKey {
        if let Some(k) = self.signing_keys.get(keyid) {
            return k.clone();
        }
        // Deterministic 32-byte seed derived from keyid for reproducible tests.
        let mut seed = [0u8; 32];
        for (i, b) in keyid.bytes().enumerate() {
            seed[i % 32] ^= b.wrapping_add(i as u8);
        }
        let key = SigningKey::from_bytes(&seed);
        self.signing_keys.insert(keyid.to_string(), key.clone());
        key
    }
}

#[given(regex = r#"^a trusted signing key "([^"]+)"$"#)]
fn trusted_key(w: &mut OtaciWorld, keyid: String) {
    let sk = w.key_for(&keyid);
    w.keyring.insert(keyid, sk.verifying_key());
}

#[given(regex = r#"^an untrusted signing key "([^"]+)"$"#)]
fn untrusted_key(w: &mut OtaciWorld, keyid: String) {
    let _ = w.key_for(&keyid);
}

#[given(regex = r#"^a valid firmware manifest with security version (\d+) and (\d+) layer$"#)]
fn valid_manifest(w: &mut OtaciWorld, security_version: u64, layers_count: usize) {
    let blob = b"otaci-firmware-bundle-payload-v1.4.0".to_vec();
    let blob_digest = sha256_digest(&blob);

    let config = FirmwareConfig {
        schema_version: 1,
        version: "1.4.0".into(),
        security_version,
        hardware: HardwareSpec {
            board: "raspberrypi4-64".into(),
            revisions: vec!["1.2".into()],
        },
        updater: "rauc".into(),
        support: Some(SupportMetadata {
            until: "2031-12-31".into(),
            security_contact: "mailto:security@acme-iot.example".into(),
        }),
        stream_verification: None,
    };
    let config_bytes = serde_json::to_vec(&config).unwrap();

    let mut layers = Vec::with_capacity(layers_count);
    for _ in 0..layers_count {
        layers.push(Descriptor {
            media_type: "application/vnd.rauc.bundle".into(),
            digest: blob_digest.clone(),
            size: blob.len() as u64,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        });
    }

    let manifest = FirmwareManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
        artifact_type: Some(OTACI_FIRMWARE_ARTIFACT_TYPE.into()),
        config: Descriptor {
            media_type: OTACI_FIRMWARE_CONFIG_MEDIA_TYPE.into(),
            digest: sha256_digest(&config_bytes),
            size: config_bytes.len() as u64,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        },
        layers,
        subject: None,
        annotations: BTreeMap::new(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

    w.manifest_digest = sha256_digest(&manifest_bytes);
    w.manifest = Some(manifest);
    w.config = Some(config);
    w.blob_bytes = blob;
}

#[given(regex = r#"^the firmware config has streamVerification type "([^"]*)" and digest "([^"]*)"$"#)]
fn set_stream_verification(w: &mut OtaciWorld, kind: String, digest: String) {
    let cfg = w.config.as_mut().unwrap();
    cfg.stream_verification = Some(StreamVerification { kind, digest });
}

#[given(regex = r#"^a release statement signed by "([^"]+)" expiring at "([^"]+)"$"#)]
fn signed_statement_expiring(w: &mut OtaciWorld, keyid: String, expires_at: String) {
    let sk = w.key_for(&keyid);
    let stmt = ReleaseStatement {
        schema_version: 1,
        subject_digest: w.manifest_digest.clone(),
        sbom_digest: sha256_digest(b"cyclonedx-sbom-json"),
        signed_at: "2026-12-26T19:00:00Z".into(),
        expires_at: Some(expires_at),
    };
    w.envelope = Some(sign_release(&stmt, keyid, &sk).unwrap());
}

#[given(regex = r#"^a non-expiring release statement signed by "([^"]+)"$"#)]
fn signed_statement_non_expiring(w: &mut OtaciWorld, keyid: String) {
    let sk = w.key_for(&keyid);
    let stmt = ReleaseStatement {
        schema_version: 1,
        subject_digest: w.manifest_digest.clone(),
        sbom_digest: sha256_digest(b"cyclonedx-sbom-json"),
        signed_at: "2026-12-26T19:00:00Z".into(),
        expires_at: None,
    };
    w.envelope = Some(sign_release(&stmt, keyid, &sk).unwrap());
}

#[given(regex = r#"^a release statement signed by "([^"]+)" and also signed by "([^"]+)"$"#)]
fn signed_statement_multi(w: &mut OtaciWorld, key1: String, key2: String) {
    let sk1 = w.key_for(&key1);
    let sk2 = w.key_for(&key2);
    let stmt = ReleaseStatement {
        schema_version: 1,
        subject_digest: w.manifest_digest.clone(),
        sbom_digest: sha256_digest(b"cyclonedx-sbom-json"),
        signed_at: "2026-12-26T19:00:00Z".into(),
        expires_at: Some("2027-03-26T19:00:00Z".into()),
    };
    let mut env = sign_release(&stmt, key1, &sk1).unwrap();
    env.add_signature(key2, &sk2).unwrap();
    w.envelope = Some(env);
}

#[given(regex = r#"^the DSSE envelope payload is tampered$"#)]
fn tamper_payload(w: &mut OtaciWorld) {
    let env = w.envelope.as_mut().unwrap();
    let mut raw = BASE64.decode(&env.payload).unwrap();
    raw.push(b' ');
    env.payload = BASE64.encode(raw);
}

#[given(regex = r#"^a release statement with a mismatched subject digest signed by "([^"]+)"$"#)]
fn mismatched_subject_statement(w: &mut OtaciWorld, keyid: String) {
    let sk = w.key_for(&keyid);
    let stmt = ReleaseStatement {
        schema_version: 1,
        subject_digest: sha256_digest(b"some-other-manifest"),
        sbom_digest: sha256_digest(b"cyclonedx-sbom-json"),
        signed_at: "2026-12-26T19:00:00Z".into(),
        expires_at: None,
    };
    w.envelope = Some(sign_release(&stmt, keyid, &sk).unwrap());
}

#[given(regex = r#"^a release statement with an empty sbomDigest signed by "([^"]+)"$"#)]
fn empty_sbom_statement(w: &mut OtaciWorld, keyid: String) {
    let sk = w.key_for(&keyid);
    let stmt = ReleaseStatement {
        schema_version: 1,
        subject_digest: w.manifest_digest.clone(),
        sbom_digest: String::new(),
        signed_at: "2026-12-26T19:00:00Z".into(),
        expires_at: None,
    };
    w.envelope = Some(sign_release(&stmt, keyid, &sk).unwrap());
}

#[given(regex = r#"^a release statement with a missing sbomDigest field signed by "([^"]+)"$"#)]
fn missing_sbom_field_statement(w: &mut OtaciWorld, keyid: String) {
    let sk = w.key_for(&keyid);
    let raw_json = format!(
        r#"{{"schemaVersion":1,"subjectDigest":"{}","signedAt":"2026-12-26T19:00:00Z"}}"#,
        w.manifest_digest
    );
    w.envelope = Some(DsseEnvelope::sign(
        OTACI_RELEASE_PAYLOAD_TYPE,
        raw_json.as_bytes(),
        keyid,
        &sk,
    ));
}

#[when(regex = r#"^I verify the release at "([^"]+)" with current security version (\d+)$"#)]
fn do_verify_release(w: &mut OtaciWorld, now_rfc3339: String, current_sec_ver: u64) {
    let now = parse_rfc3339_unix(&now_rfc3339).unwrap();
    let res = verify_release(
        w.envelope.as_ref().unwrap(),
        &w.keyring,
        &w.manifest_digest,
        w.manifest.as_ref().unwrap(),
        w.config.as_ref().unwrap(),
        current_sec_ver,
        now,
    );
    w.verify_result = Some(res);
}

#[then(regex = r#"^verification succeeds with matched key "([^"]+)"$"#)]
fn assert_verify_ok(w: &mut OtaciWorld, expected_keyid: String) {
    let verified = w
        .verify_result
        .as_ref()
        .unwrap()
        .as_ref()
        .expect("expected verification to succeed");
    assert_eq!(verified.keyid, expected_keyid);
}

#[then(regex = r#"^verification fails with error "([^"]+)"$"#)]
fn assert_verify_err(w: &mut OtaciWorld, expected_kind: String) {
    let err = w
        .verify_result
        .as_ref()
        .unwrap()
        .as_ref()
        .expect_err("expected verification to fail");
    let matches = match expected_kind.as_str() {
        "untrusted_key" => matches!(err, Error::UntrustedKey),
        "invalid_signature" => matches!(err, Error::InvalidSignature),
        "subject_digest_mismatch" => matches!(err, Error::SubjectDigestMismatch { .. }),
        "missing_sbom_digest" => matches!(err, Error::MissingSbomDigest),
        "signature_expired" => matches!(err, Error::SignatureExpired { .. }),
        "security_version_downgrade" => matches!(err, Error::SecurityVersionDowngrade { .. }),
        "invalid_stream_verification" => matches!(err, Error::InvalidStreamVerification),
        other => panic!("unknown expected error kind: {other}"),
    };
    assert!(matches, "expected {expected_kind}, got {err:?}");
}

#[then(regex = r#"^verifying the firmware blob SHA-256 digest succeeds$"#)]
fn assert_blob_digest_ok(w: &mut OtaciWorld) {
    let expected = &w.manifest.as_ref().unwrap().layers[0].digest;
    verify_sha256_digest(&w.blob_bytes, expected).expect("blob digest should match");
}

#[then(regex = r#"^verifying a tampered firmware blob fails with digest mismatch$"#)]
fn assert_tampered_blob_fails(w: &mut OtaciWorld) {
    let expected = &w.manifest.as_ref().unwrap().layers[0].digest;
    let mut tampered = w.blob_bytes.clone();
    tampered[0] ^= 0xff;
    let err = verify_sha256_digest(&tampered, expected).expect_err("tampered blob must fail");
    assert!(matches!(err, Error::DigestMismatch { .. }));
}

#[then(regex = r#"^the serialized firmware config contains streamVerification type "([^"]+)" and digest "([^"]+)"$"#)]
fn assert_serialized_stream_verification(w: &mut OtaciWorld, kind: String, digest: String) {
    let cfg = w.config.as_ref().unwrap();
    let json = serde_json::to_vec(cfg).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(v["streamVerification"]["type"], kind);
    assert_eq!(v["streamVerification"]["digest"], digest);
    let roundtrip: FirmwareConfig = serde_json::from_slice(&json).unwrap();
    assert_eq!(&roundtrip, cfg);
}

#[given(regex = r#"^a multi-board OCI Image Index with rpi4 rev 1\.2, rpi4 rev 1\.4, and x86_64 mock$"#)]
fn multi_board_index(w: &mut OtaciWorld) {
    let make_desc = |os: &str, arch: &str, board: &str, rev: Option<&str>, digest: &str| {
        let mut annotations = BTreeMap::new();
        annotations.insert(ANNOTATION_HARDWARE_BOARD.into(), board.into());
        if let Some(r) = rev {
            annotations.insert(ANNOTATION_HARDWARE_REVISION.into(), r.into());
        }
        annotations.insert(ANNOTATION_UPDATER.into(), "rauc".into());
        Descriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
            digest: digest.into(),
            size: 742,
            platform: Some(Platform {
                os: os.into(),
                architecture: arch.into(),
                variant: None,
            }),
            annotations,
            artifact_type: None,
        }
    };

    let idx = ImageIndex {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
        manifests: vec![
            make_desc(
                "linux",
                "arm64",
                "raspberrypi4-64",
                Some("1.2"),
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
            make_desc(
                "linux",
                "arm64",
                "raspberrypi4-64",
                Some("1.4"),
                "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            ),
            make_desc(
                "linux",
                "amd64",
                "x86_64-mock",
                None,
                "sha256:3333333333333333333333333333333333333333333333333333333333333333",
            ),
        ],
        annotations: BTreeMap::new(),
    };
    w.entry_json = serde_json::to_vec(&idx).unwrap();
}

#[given(regex = r#"^a single Firmware Manifest JSON with (\d+) layers$"#)]
fn single_manifest_json(w: &mut OtaciWorld, count: usize) {
    let mut layers = Vec::with_capacity(count);
    for i in 0..count {
        layers.push(Descriptor {
            media_type: "application/octet-stream".into(),
            digest: sha256_digest(format!("partition-{i}").as_bytes()),
            size: 1024,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        });
    }
    let manifest = FirmwareManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
        artifact_type: Some(OTACI_FIRMWARE_ARTIFACT_TYPE.into()),
        config: Descriptor {
            media_type: OTACI_FIRMWARE_CONFIG_MEDIA_TYPE.into(),
            digest: sha256_digest(b"{}"),
            size: 2,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        },
        layers,
        subject: None,
        annotations: BTreeMap::new(),
    };
    w.entry_json = serde_json::to_vec(&manifest).unwrap();
}

#[when(regex = r#"^I resolve target os "([^"]+)" arch "([^"]+)" board "([^"]+)" revision "([^"]+)"$"#)]
fn resolve_with_rev(w: &mut OtaciWorld, os: String, arch: String, board: String, rev: String) {
    let entry = ArtifactEntry::from_json_slice(&w.entry_json).unwrap();
    let target = HardwareTarget {
        os,
        architecture: arch,
        board,
        revision: Some(rev),
    };
    w.resolve_result = Some(entry.resolve(&target));
}

#[when(regex = r#"^I resolve target os "([^"]+)" arch "([^"]+)" board "([^"]+)" without revision$"#)]
fn resolve_without_rev(w: &mut OtaciWorld, os: String, arch: String, board: String) {
    let entry = ArtifactEntry::from_json_slice(&w.entry_json).unwrap();
    let target = HardwareTarget {
        os,
        architecture: arch,
        board,
        revision: None,
    };
    w.resolve_result = Some(entry.resolve(&target));
}

#[then(regex = r#"^resolution returns descriptor digest "([^"]+)"$"#)]
fn assert_resolved_digest(w: &mut OtaciWorld, expected: String) {
    match w.resolve_result.as_ref().unwrap().as_ref().unwrap() {
        ResolvedTarget::Descriptor(desc) => assert_eq!(desc.digest, expected),
        other => panic!("expected Descriptor, got {other:?}"),
    }
}

#[then(regex = r#"^resolution fails with no matching target$"#)]
fn assert_resolve_no_match(w: &mut OtaciWorld) {
    let err = w
        .resolve_result
        .as_ref()
        .unwrap()
        .as_ref()
        .expect_err("expected resolution failure");
    assert!(matches!(err, Error::NoMatchingTarget));
}

#[then(regex = r#"^resolution passes through the inline manifest with (\d+) layers$"#)]
fn assert_resolve_passthrough(w: &mut OtaciWorld, expected_layers: usize) {
    match w.resolve_result.as_ref().unwrap().as_ref().unwrap() {
        ResolvedTarget::Manifest(manifest) => assert_eq!(manifest.layers.len(), expected_layers),
        other => panic!("expected inline Manifest, got {other:?}"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    OtaciWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
