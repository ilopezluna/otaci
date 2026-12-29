mod common;

use std::collections::BTreeMap;

use common::{AuthMode, MockRegistry};
use cucumber::{World, given, then, when};
use otaci_core::{
    DSSE_ENVELOPE_MEDIA_TYPE, Descriptor, DsseEnvelope, FirmwareConfig, FirmwareManifest,
    HardwareSpec, Keyring, OCI_IMAGE_MANIFEST_MEDIA_TYPE, OTACI_FIRMWARE_ARTIFACT_TYPE,
    OTACI_FIRMWARE_CONFIG_MEDIA_TYPE, ReleaseStatement, SBOM_CYCLONEDX_MEDIA_TYPE, SigningKey,
    SupportMetadata, parse_rfc3339_unix, sha256_digest, sign_release, verify_release,
};
use otaci_oci::{Auth, Error, ImageRef, OciClient, Reference, Scheme};

#[derive(Default, World)]
struct OciWorld {
    registry: Option<MockRegistry>,
    client: Option<OciClient>,
    parsed_ref: Option<ImageRef>,
    signing_key: Option<SigningKey>,
    keyring: Keyring,
    firmware_blob: Vec<u8>,
    firmware_blob_digest: String,
    firmware_manifest_digest: String,
    previous_manifest_digest: String,
    head_digest: String,
    upload_posts_before_dup: usize,
    referrers_result: Vec<Descriptor>,
    stream_result: Option<Result<u64, Error>>,
    pull_verified: bool,
    blob_head_meta: Option<(u16, Option<u64>, Option<String>)>,
    blob_range_result: Option<(u16, Option<String>, Vec<u8>)>,
}

impl std::fmt::Debug for OciWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OciWorld")
            .field("firmware_manifest_digest", &self.firmware_manifest_digest)
            .field("pull_verified", &self.pull_verified)
            .finish()
    }
}

impl OciWorld {
    fn ensure_keys(&mut self) -> SigningKey {
        if let Some(ref k) = self.signing_key {
            return k.clone();
        }
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        self.keyring.insert("release-key-2026", sk.verifying_key());
        self.signing_key = Some(sk.clone());
        sk
    }

    fn client(&mut self) -> &OciClient {
        if self.client.is_none() {
            self.client = Some(OciClient::new(Auth::Anonymous).unwrap().with_http(true));
        }
        self.client.as_ref().unwrap()
    }

    fn image_ref(&self, repo_and_tag: &str) -> ImageRef {
        let addr = self.registry.as_ref().unwrap().addr;
        ImageRef::parse(&format!("http://{addr}/{repo_and_tag}")).unwrap()
    }

    async fn push_release(&mut self, repo_and_tag: &str, version: &str, security_version: u64) {
        let sk = self.ensure_keys();
        let image = self.image_ref(repo_and_tag);
        let client = self.client().clone();

        let blob = format!("firmware-bundle-{version}-sec-{security_version}").into_bytes();
        let blob_digest = client.push_blob(&image, &blob).await.unwrap();

        let config = FirmwareConfig {
            schema_version: 1,
            version: version.into(),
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
        let config_digest = client.push_blob(&image, &config_bytes).await.unwrap();

        let manifest = FirmwareManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(OTACI_FIRMWARE_ARTIFACT_TYPE.into()),
            config: Descriptor {
                media_type: OTACI_FIRMWARE_CONFIG_MEDIA_TYPE.into(),
                digest: config_digest,
                size: config_bytes.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            },
            layers: vec![Descriptor {
                media_type: "application/vnd.rauc.bundle".into(),
                digest: blob_digest.clone(),
                size: blob.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            }],
            subject: None,
            annotations: BTreeMap::new(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_digest = client
            .push_manifest(&image, OCI_IMAGE_MANIFEST_MEDIA_TYPE, &manifest_bytes)
            .await
            .unwrap();

        let subject_desc = Descriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
            digest: manifest_digest.clone(),
            size: manifest_bytes.len() as u64,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        };

        // Empty OCI config blob for referrers
        let empty_cfg = b"{}";
        let empty_cfg_digest = client.push_blob(&image, empty_cfg).await.unwrap();
        let empty_cfg_desc = Descriptor {
            media_type: "application/vnd.oci.empty.v1+json".into(),
            digest: empty_cfg_digest,
            size: empty_cfg.len() as u64,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        };

        // Push SBOM referrer
        let sbom_bytes = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
        let sbom_digest = client.push_blob(&image, sbom_bytes).await.unwrap();
        let sbom_manifest = FirmwareManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(SBOM_CYCLONEDX_MEDIA_TYPE.into()),
            config: empty_cfg_desc.clone(),
            layers: vec![Descriptor {
                media_type: SBOM_CYCLONEDX_MEDIA_TYPE.into(),
                digest: sbom_digest.clone(),
                size: sbom_bytes.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            }],
            subject: Some(subject_desc.clone()),
            annotations: BTreeMap::new(),
        };
        client.push_referrer(&image, &sbom_manifest).await.unwrap();

        // Push DSSE signature referrer
        let stmt = ReleaseStatement {
            schema_version: 1,
            subject_digest: manifest_digest.clone(),
            sbom_digest,
            signed_at: "2026-12-26T19:00:00Z".into(),
            expires_at: Some("2027-03-26T19:00:00Z".into()),
        };
        let env = sign_release(&stmt, "release-key-2026", &sk).unwrap();
        let env_bytes = serde_json::to_vec(&env).unwrap();
        let env_digest = client.push_blob(&image, &env_bytes).await.unwrap();
        let dsse_manifest = FirmwareManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(DSSE_ENVELOPE_MEDIA_TYPE.into()),
            config: empty_cfg_desc,
            layers: vec![Descriptor {
                media_type: DSSE_ENVELOPE_MEDIA_TYPE.into(),
                digest: env_digest,
                size: env_bytes.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            }],
            subject: Some(subject_desc),
            annotations: BTreeMap::new(),
        };
        client.push_referrer(&image, &dsse_manifest).await.unwrap();

        self.previous_manifest_digest = self.firmware_manifest_digest.clone();
        self.firmware_manifest_digest = manifest_digest;
        self.firmware_blob = blob;
        self.firmware_blob_digest = blob_digest;
    }
}

#[when(regex = r#"^I parse image reference "([^"]+)"$"#)]
fn parse_ref(w: &mut OciWorld, raw: String) {
    w.parsed_ref = Some(ImageRef::parse(&raw).unwrap());
}

#[then(regex = r#"^the parsed registry is "([^"]+)" and repository is "([^"]+)" and tag is "([^"]+)" and scheme is "([^"]+)"$"#)]
fn assert_parsed_ref(
    w: &mut OciWorld,
    registry: String,
    repo: String,
    tag: String,
    scheme: String,
) {
    let r = w.parsed_ref.as_ref().unwrap();
    assert_eq!(r.registry, registry);
    assert_eq!(r.repository, repo);
    assert_eq!(r.reference, Reference::Tag(tag));
    let expected_scheme = match scheme.as_str() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        other => panic!("unexpected scheme: {other}"),
    };
    assert_eq!(r.scheme, expected_scheme);
}

#[given("a mock OCI registry with native referrers enabled")]
async fn start_native_registry(w: &mut OciWorld) {
    w.registry = Some(MockRegistry::start(true, AuthMode::None).await);
}

#[given("a mock OCI registry requiring anonymous Bearer token auth")]
async fn start_bearer_anon_registry(w: &mut OciWorld) {
    w.registry = Some(MockRegistry::start(true, AuthMode::BearerAnonymous).await);
}

#[given(regex = r#"^a mock OCI registry requiring Basic-authenticated Bearer token auth for user "([^"]+)" and password "([^"]+)"$"#)]
async fn start_bearer_basic_registry(w: &mut OciWorld, username: String, password: String) {
    w.registry = Some(
        MockRegistry::start(true, AuthMode::BearerBasic { username, password }).await,
    );
}

#[given(regex = r#"^an OCI client authenticated as "([^"]+)" with password "([^"]+)"$"#)]
fn set_basic_client(w: &mut OciWorld, username: String, password: String) {
    w.client = Some(
        OciClient::new(Auth::Basic { username, password })
            .unwrap()
            .with_http(true),
    );
}

#[given("a legacy mock OCI registry without native referrers support")]
async fn start_legacy_registry(w: &mut OciWorld) {
    w.registry = Some(MockRegistry::start(false, AuthMode::None).await);
}

#[when(regex = r#"^I push a complete OTACI release to "([^"]+)"$"#)]
async fn push_initial_release(w: &mut OciWorld, target: String) {
    w.push_release(&target, "1.4.0", 14).await;
}

#[when(regex = r#"^I push an updated OTACI release to "([^"]+)"$"#)]
async fn push_updated_release(w: &mut OciWorld, target: String) {
    w.push_release(&target, "1.5.0", 15).await;
}

#[when("I push the same firmware blob again")]
async fn push_duplicate_blob(w: &mut OciWorld) {
    w.upload_posts_before_dup = w.registry.as_ref().unwrap().state.lock().unwrap().upload_posts;
    let image = w.image_ref("acme/gateway-x1:v1.4.0");
    let client = w.client().clone();
    let digest = client.push_blob(&image, &w.firmware_blob).await.unwrap();
    assert_eq!(digest, w.firmware_blob_digest);
}

#[then("the duplicate blob upload is skipped")]
fn assert_dup_skipped(w: &mut OciWorld) {
    let posts_after = w.registry.as_ref().unwrap().state.lock().unwrap().upload_posts;
    assert_eq!(posts_after, w.upload_posts_before_dup);
}

#[when(regex = r#"^I pull and verify the OTACI release from "([^"]+)"$"#)]
async fn pull_and_verify(w: &mut OciWorld, target: String) {
    let image = w.image_ref(&target);
    let client = w.client().clone();

    let (manifest_digest, manifest_bytes) = client.get_manifest(&image).await.unwrap();
    let manifest: FirmwareManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let config_bytes = client.get_blob(&image, &manifest.config.digest).await.unwrap();
    let config: FirmwareConfig = serde_json::from_slice(&config_bytes).unwrap();

    let dsse_refs = client
        .get_referrers(&image, &manifest_digest, Some(DSSE_ENVELOPE_MEDIA_TYPE))
        .await
        .unwrap();
    assert_eq!(dsse_refs.len(), 1);
    let (_, dsse_manifest_bytes) = client
        .get_manifest(&image.with_reference(Reference::Digest(dsse_refs[0].digest.clone())))
        .await
        .unwrap();
    let dsse_manifest: FirmwareManifest = serde_json::from_slice(&dsse_manifest_bytes).unwrap();
    let dsse_bytes = client
        .get_blob(&image, &dsse_manifest.layers[0].digest)
        .await
        .unwrap();
    let envelope: DsseEnvelope = serde_json::from_slice(&dsse_bytes).unwrap();

    let now = parse_rfc3339_unix("2026-12-26T20:00:00Z").unwrap();
    verify_release(
        &envelope,
        &w.keyring,
        &manifest_digest,
        &manifest,
        &config,
        13,
        now,
    )
    .unwrap();

    let mut downloaded = Vec::new();
    let written = client
        .pull_blob_streaming(&image, &manifest.layers[0].digest, &mut downloaded)
        .await
        .unwrap();
    assert_eq!(written as usize, downloaded.len());
    assert_eq!(sha256_digest(&downloaded), manifest.layers[0].digest);
    w.pull_verified = true;
}

#[then("the pulled release passes OTACI verification and streaming blob SHA-256 matches")]
fn assert_pull_verified(w: &mut OciWorld) {
    assert!(w.pull_verified);
}

#[then("the fallback referrers tag exists on the registry")]
fn assert_fallback_tag_exists(w: &mut OciWorld) {
    let fallback_tag = w.firmware_manifest_digest.replacen(':', "-", 1);
    let st = w.registry.as_ref().unwrap().state.lock().unwrap();
    assert!(
        st.manifests
            .contains_key(&("acme/gateway-x1".to_string(), fallback_tag)),
        "expected fallback referrers tag manifest to exist"
    );
}

#[when("I query DSSE referrers for the pushed firmware manifest")]
async fn query_dsse_refs(w: &mut OciWorld) {
    let image = w.image_ref("acme/gateway-x1:v1.4.0");
    let client = w.client().clone();
    w.referrers_result = client
        .get_referrers(
            &image,
            &w.firmware_manifest_digest,
            Some(DSSE_ENVELOPE_MEDIA_TYPE),
        )
        .await
        .unwrap();
}

#[when("I query CycloneDX SBOM referrers for the pushed firmware manifest")]
async fn query_sbom_refs(w: &mut OciWorld) {
    let image = w.image_ref("acme/gateway-x1:v1.4.0");
    let client = w.client().clone();
    w.referrers_result = client
        .get_referrers(
            &image,
            &w.firmware_manifest_digest,
            Some(SBOM_CYCLONEDX_MEDIA_TYPE),
        )
        .await
        .unwrap();
}

#[then("exactly 1 DSSE referrer descriptor is returned")]
fn assert_one_dsse_ref(w: &mut OciWorld) {
    assert_eq!(w.referrers_result.len(), 1);
    assert_eq!(
        w.referrers_result[0].artifact_type.as_deref(),
        Some(DSSE_ENVELOPE_MEDIA_TYPE)
    );
}

#[then("exactly 1 SBOM referrer descriptor is returned")]
fn assert_one_sbom_ref(w: &mut OciWorld) {
    assert_eq!(w.referrers_result.len(), 1);
    assert_eq!(
        w.referrers_result[0].artifact_type.as_deref(),
        Some(SBOM_CYCLONEDX_MEDIA_TYPE)
    );
}

#[when("the registry corrupts the stored firmware blob bytes")]
fn corrupt_blob(w: &mut OciWorld) {
    let mut st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let blob = st.blobs.get_mut(&w.firmware_blob_digest).unwrap();
    blob[0] ^= 0xff;
}

#[when("I stream-pull the firmware blob by its original digest")]
async fn stream_pull_blob(w: &mut OciWorld) {
    let image = w.image_ref("acme/gateway-x1:v1.4.0");
    let client = w.client().clone();
    let mut sink = Vec::new();
    w.stream_result = Some(
        client
            .pull_blob_streaming(&image, &w.firmware_blob_digest, &mut sink)
            .await,
    );
}

#[then("the streaming blob pull fails with a digest mismatch")]
fn assert_stream_mismatch(w: &mut OciWorld) {
    let err = w
        .stream_result
        .as_ref()
        .unwrap()
        .as_ref()
        .expect_err("expected digest mismatch");
    assert!(matches!(err, Error::Core(otaci_core::Error::DigestMismatch { .. })));
}

#[when(regex = r#"^I check the HEAD digest of "([^"]+)"$"#)]
async fn check_head(w: &mut OciWorld, target: String) {
    let image = w.image_ref(&target);
    let client = w.client().clone();
    w.head_digest = client.head_manifest(&image).await.unwrap();
}

#[then("the HEAD digest matches the pushed firmware manifest digest")]
fn assert_head_matches(w: &mut OciWorld) {
    assert_eq!(w.head_digest, w.firmware_manifest_digest);
}

#[then("the HEAD digest changed to the new firmware manifest digest")]
fn assert_head_changed(w: &mut OciWorld) {
    assert_ne!(w.head_digest, w.previous_manifest_digest);
    assert_eq!(w.head_digest, w.firmware_manifest_digest);
}

#[when("I HEAD the firmware blob")]
async fn head_firmware_blob(w: &mut OciWorld) {
    let image = w.image_ref("acme/gateway-x1:v1.4.0");
    let client = w.client().clone();
    let resp = client
        .head_blob(&image, &w.firmware_blob_digest)
        .await
        .unwrap();
    w.blob_head_meta = Some((resp.status, resp.content_length, resp.accept_ranges));
}

#[then(regex = r#"^the blob HEAD response has status (\d+) and full Content-Length and Accept-Ranges "([^"]+)"$"#)]
fn assert_blob_head(w: &mut OciWorld, status: u16, accept_ranges: String) {
    let (actual_status, content_length, actual_accept) = w.blob_head_meta.as_ref().unwrap();
    assert_eq!(*actual_status, status);
    assert_eq!(*content_length, Some(w.firmware_blob.len() as u64));
    assert_eq!(actual_accept.as_deref(), Some(accept_ranges.as_str()));
}

#[when(regex = r#"^I GET the firmware blob with Range "([^"]+)"$"#)]
async fn get_firmware_blob_range(w: &mut OciWorld, range: String) {
    let image = w.image_ref("acme/gateway-x1:v1.4.0");
    let client = w.client().clone();
    let resp = client
        .get_blob_range(&image, &w.firmware_blob_digest, Some(&range))
        .await
        .unwrap();
    let status = resp.status;
    let content_range = resp.content_range.clone();
    let bytes = resp.bytes().await.unwrap();
    w.blob_range_result = Some((status, content_range, bytes));
}

#[then(regex = r#"^the blob Range response has status (\d+) and exact bytes (\d+)\.\.(\d+) and matching Content-Range$"#)]
fn assert_blob_range(w: &mut OciWorld, status: u16, start: usize, end_excl: usize) {
    let (actual_status, content_range, bytes) = w.blob_range_result.as_ref().unwrap();
    assert_eq!(*actual_status, status);
    assert_eq!(bytes.as_slice(), &w.firmware_blob[start..end_excl]);
    let expected_cr = format!("bytes {start}-{}/{}", end_excl - 1, w.firmware_blob.len());
    assert_eq!(content_range.as_deref(), Some(expected_cr.as_str()));
}

#[then(regex = r#"^the blob Range response has status (\d+) and unsatisfiable Content-Range$"#)]
fn assert_blob_range_unsatisfiable(w: &mut OciWorld, status: u16) {
    let (actual_status, content_range, _) = w.blob_range_result.as_ref().unwrap();
    assert_eq!(*actual_status, status);
    let expected_cr = format!("bytes */{}", w.firmware_blob.len());
    assert_eq!(content_range.as_deref(), Some(expected_cr.as_str()));
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    OciWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
