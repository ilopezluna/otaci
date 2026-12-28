use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use clap::Args;
use otaci_core::{
    ANNOTATION_HARDWARE_BOARD, ANNOTATION_HARDWARE_REVISION, ANNOTATION_OCI_TITLE,
    ANNOTATION_OCI_VENDOR, ANNOTATION_OCI_VERSION, ANNOTATION_UPDATER, ArtifactEntry,
    DSSE_ENVELOPE_MEDIA_TYPE, Descriptor, DsseEnvelope, FirmwareConfig, FirmwareManifest,
    HardwareSpec, HardwareTarget, ImageIndex, Keyring, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, OTACI_FIRMWARE_ARTIFACT_TYPE, OTACI_FIRMWARE_CONFIG_MEDIA_TYPE,
    Platform, ReleaseStatement, ResolvedTarget, SBOM_CYCLONEDX_MEDIA_TYPE, SBOM_SPDX_MEDIA_TYPE,
    StreamVerification, SupportMetadata, VEX_CSAF_MEDIA_TYPE, VEX_OPENVEX_MEDIA_TYPE,
    VerifiedRelease, parse_rfc3339_unix, sign_release, verify_release,
};
use otaci_oci::{ImageRef, OciClient, Reference};
use serde::Serialize;

use crate::keys::{CliError, load_keyring, load_signing_key};

const OCI_EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";

#[derive(Args)]
pub struct PushArgs {
    pub reference: String,
    #[arg(long)]
    pub firmware: PathBuf,
    #[arg(long, default_value = "application/vnd.rauc.bundle")]
    pub media_type: String,
    #[arg(long)]
    pub sbom: PathBuf,
    #[arg(long)]
    pub vex: Option<PathBuf>,
    #[arg(long)]
    pub key: PathBuf,
    #[arg(long)]
    pub key_id: String,
    #[arg(long)]
    pub expires_at: Option<String>,
    #[arg(long)]
    pub version: String,
    #[arg(long)]
    pub security_version: u64,
    #[arg(long)]
    pub board: String,
    #[arg(long, default_value = "arm64")]
    pub arch: String,
    #[arg(long, default_value = "linux")]
    pub os: String,
    #[arg(long)]
    pub revision: Option<String>,
    #[arg(long, default_value = "rauc")]
    pub updater: String,
    #[arg(long)]
    pub vendor: Option<String>,
    #[arg(long)]
    pub support_until: Option<String>,
    #[arg(long)]
    pub security_contact: Option<String>,
    #[arg(long, requires = "stream_verification_digest")]
    pub stream_verification_type: Option<String>,
    #[arg(long, requires = "stream_verification_type")]
    pub stream_verification_digest: Option<String>,
}

pub struct VerifyArgs {
    pub reference: String,
    pub keyring: PathBuf,
    pub board: Option<String>,
    pub os: String,
    pub arch: String,
    pub revision: Option<String>,
    pub min_security_version: u64,
}

pub struct InspectArgs {
    pub reference: String,
    pub json: bool,
}

pub struct PullArgs {
    pub reference: String,
    pub keyring: PathBuf,
    pub board: String,
    pub out: PathBuf,
    pub os: String,
    pub arch: String,
    pub revision: Option<String>,
    pub min_security_version: u64,
}

pub async fn push(client: &OciClient, args: PushArgs) -> Result<(), CliError> {
    if let Some(ref exp) = args.expires_at {
        let _ = parse_rfc3339_unix(exp)?;
    }

    let image = ImageRef::parse(&args.reference)?;
    let signing_key = load_signing_key(&args.key)?;
    let firmware_bytes = fs::read(&args.firmware)?;
    let sbom_bytes = fs::read(&args.sbom)?;
    let sbom_media_type = detect_sbom_media_type(&sbom_bytes);
    let vex_data = match &args.vex {
        Some(p) => {
            let bytes = fs::read(p)?;
            let mt = detect_vex_media_type(&bytes);
            Some((bytes, mt))
        }
        None => None,
    };

    let fw_digest = client.push_blob(&image, &firmware_bytes).await?;

    let support = match (args.support_until, args.security_contact) {
        (None, None) => None,
        (until, contact) => Some(SupportMetadata {
            until: until.unwrap_or_default(),
            security_contact: contact.unwrap_or_default(),
        }),
    };

    let stream_verification = match (args.stream_verification_type, args.stream_verification_digest)
    {
        (Some(kind), Some(digest)) => {
            if kind.trim().is_empty() || digest.trim().is_empty() {
                return Err(otaci_core::Error::InvalidStreamVerification.into());
            }
            Some(StreamVerification { kind, digest })
        }
        _ => None,
    };

    let revisions = args.revision.iter().cloned().collect();
    let config = FirmwareConfig {
        schema_version: 1,
        version: args.version.clone(),
        security_version: args.security_version,
        hardware: HardwareSpec {
            board: args.board.clone(),
            revisions,
        },
        updater: args.updater.clone(),
        support,
        stream_verification,
    };
    let config_bytes = serde_json::to_vec(&config)?;
    let config_digest = client.push_blob(&image, &config_bytes).await?;

    let mut layer_annotations = BTreeMap::new();
    if let Some(name) = args.firmware.file_name().and_then(|n| n.to_str()) {
        layer_annotations.insert(ANNOTATION_OCI_TITLE.to_string(), name.to_string());
    }
    let mut manifest_annotations = BTreeMap::new();
    manifest_annotations.insert(ANNOTATION_OCI_VERSION.to_string(), args.version.clone());
    if let Some(vendor) = args.vendor {
        manifest_annotations.insert(ANNOTATION_OCI_VENDOR.to_string(), vendor);
    }

    let fw_manifest = FirmwareManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string()),
        artifact_type: Some(OTACI_FIRMWARE_ARTIFACT_TYPE.to_string()),
        config: Descriptor {
            media_type: OTACI_FIRMWARE_CONFIG_MEDIA_TYPE.to_string(),
            digest: config_digest,
            size: config_bytes.len() as u64,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        },
        layers: vec![Descriptor {
            media_type: args.media_type,
            digest: fw_digest,
            size: firmware_bytes.len() as u64,
            platform: None,
            annotations: layer_annotations,
            artifact_type: None,
        }],
        subject: None,
        annotations: manifest_annotations,
    };
    let fw_manifest_bytes = serde_json::to_vec(&fw_manifest)?;
    let fw_manifest_digest = otaci_core::sha256_digest(&fw_manifest_bytes);
    let fw_manifest_ref = image.with_reference(Reference::Digest(fw_manifest_digest.clone()));
    let fw_manifest_digest = client
        .push_manifest(
            &fw_manifest_ref,
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            &fw_manifest_bytes,
        )
        .await?;

    let mut idx_annotations = BTreeMap::new();
    idx_annotations.insert(ANNOTATION_HARDWARE_BOARD.to_string(), args.board);
    if let Some(rev) = args.revision {
        idx_annotations.insert(ANNOTATION_HARDWARE_REVISION.to_string(), rev);
    }
    idx_annotations.insert(ANNOTATION_UPDATER.to_string(), args.updater);

    let index = ImageIndex {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
        manifests: vec![Descriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            digest: fw_manifest_digest.clone(),
            size: fw_manifest_bytes.len() as u64,
            platform: Some(Platform {
                os: args.os,
                architecture: args.arch,
                variant: None,
            }),
            annotations: idx_annotations,
            artifact_type: None,
        }],
        annotations: BTreeMap::new(),
    };
    let index_bytes = serde_json::to_vec(&index)?;
    let index_digest = client
        .push_manifest(&image, OCI_IMAGE_INDEX_MEDIA_TYPE, &index_bytes)
        .await?;

    let subject = Descriptor {
        media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
        digest: fw_manifest_digest.clone(),
        size: fw_manifest_bytes.len() as u64,
        platform: None,
        annotations: BTreeMap::new(),
        artifact_type: None,
    };

    let empty_cfg = b"{}";
    let empty_cfg_digest = client.push_blob(&image, empty_cfg).await?;
    let empty_cfg_desc = Descriptor {
        media_type: OCI_EMPTY_CONFIG_MEDIA_TYPE.to_string(),
        digest: empty_cfg_digest,
        size: empty_cfg.len() as u64,
        platform: None,
        annotations: BTreeMap::new(),
        artifact_type: None,
    };

    // Push SBOM referrer (mandatory)
    let sbom_digest = client.push_blob(&image, &sbom_bytes).await?;
    let sbom_manifest = build_referrer_manifest(
        sbom_media_type,
        &sbom_digest,
        sbom_bytes.len() as u64,
        empty_cfg_desc.clone(),
        subject.clone(),
    );
    client.push_referrer(&image, &sbom_manifest).await?;

    // Push optional VEX referrer
    if let Some((vex_bytes, vex_mt)) = vex_data {
        let vex_digest = client.push_blob(&image, &vex_bytes).await?;
        let vex_manifest = build_referrer_manifest(
            vex_mt,
            &vex_digest,
            vex_bytes.len() as u64,
            empty_cfg_desc.clone(),
            subject.clone(),
        );
        client.push_referrer(&image, &vex_manifest).await?;
    }

    // Sign and push DSSE referrer
    let statement = ReleaseStatement {
        schema_version: 1,
        subject_digest: fw_manifest_digest.clone(),
        sbom_digest: sbom_digest.clone(),
        signed_at: format_rfc3339_utc(now_unix_secs()),
        expires_at: args.expires_at,
    };
    let envelope = sign_release(&statement, args.key_id, &signing_key)?;
    let env_bytes = serde_json::to_vec(&envelope)?;
    let env_digest = client.push_blob(&image, &env_bytes).await?;
    let dsse_manifest = build_referrer_manifest(
        DSSE_ENVELOPE_MEDIA_TYPE,
        &env_digest,
        env_bytes.len() as u64,
        empty_cfg_desc,
        subject,
    );
    let dsse_digest = client.push_referrer(&image, &dsse_manifest).await?;

    println!("pushed {}", args.reference);
    println!("  index:    {index_digest}");
    println!("  manifest: {fw_manifest_digest}");
    println!("  sbom:     {sbom_digest}");
    println!("  dsse:     {dsse_digest}");
    Ok(())
}

pub async fn verify(client: &OciClient, args: VerifyArgs) -> Result<(), CliError> {
    let image = ImageRef::parse(&args.reference)?;
    let keyring = load_keyring(&args.keyring)?;
    let targets = resolve_manifests(
        client,
        &image,
        args.board.as_deref(),
        &args.os,
        &args.arch,
        args.revision.as_deref(),
    )
    .await?;

    let now = now_unix_secs();
    for (manifest_digest, manifest) in targets {
        let (config, verified) = verify_target(
            client,
            &image,
            &keyring,
            &manifest_digest,
            &manifest,
            args.min_security_version,
            now,
        )
        .await?;

        verify_bound_sbom_exists(client, &image, &manifest_digest, &verified.statement.sbom_digest)
            .await?;

        println!(
            "verified {manifest_digest} (version={}, securityVersion={}, keyid={}, sbom={})",
            config.version,
            config.security_version,
            verified.keyid,
            verified.statement.sbom_digest
        );
    }

    Ok(())
}

#[derive(Serialize)]
struct InspectReport {
    reference: String,
    digest: String,
    targets: Vec<InspectedTarget>,
}

#[derive(Serialize)]
struct InspectedTarget {
    digest: String,
    board: Option<String>,
    os: Option<String>,
    architecture: Option<String>,
    revision: Option<String>,
    config: FirmwareConfig,
    signatures: Vec<InspectedSignature>,
    sboms: Vec<InspectedReferrer>,
    vex: Vec<InspectedReferrer>,
}

#[derive(Serialize)]
struct InspectedSignature {
    digest: String,
    keyids: Vec<String>,
    #[serde(rename = "expiresAt", skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

#[derive(Serialize)]
struct InspectedReferrer {
    digest: String,
    #[serde(rename = "artifactType")]
    artifact_type: String,
}

pub async fn inspect(client: &OciClient, args: InspectArgs) -> Result<(), CliError> {
    let image = ImageRef::parse(&args.reference)?;
    let (top_digest, top_bytes) = client.get_manifest(&image).await?;
    let entry = ArtifactEntry::from_json_slice(&top_bytes)?;

    let mut targets = Vec::new();
    match entry {
        ArtifactEntry::Index(idx) => {
            for desc in idx.manifests {
                let (_, bytes) = client
                    .get_manifest(&image.with_reference(Reference::Digest(desc.digest.clone())))
                    .await?;
                let manifest: FirmwareManifest = serde_json::from_slice(&bytes)?;
                targets.push(
                    inspect_one(
                        client,
                        &image,
                        desc.digest,
                        &manifest,
                        desc.annotations.get(ANNOTATION_HARDWARE_BOARD).cloned(),
                        desc.platform.as_ref().map(|p| p.os.clone()),
                        desc.platform.as_ref().map(|p| p.architecture.clone()),
                        desc.annotations.get(ANNOTATION_HARDWARE_REVISION).cloned(),
                    )
                    .await?,
                );
            }
        }
        ArtifactEntry::Manifest(manifest) => {
            targets.push(
                inspect_one(
                    client,
                    &image,
                    top_digest.clone(),
                    &manifest,
                    None,
                    None,
                    None,
                    None,
                )
                .await?,
            );
        }
    }

    let report = InspectReport {
        reference: args.reference,
        digest: top_digest,
        targets,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{} ({})", report.reference, report.digest);
        for t in &report.targets {
            println!(
                "  target: {} board={} version={} securityVersion={}",
                t.digest,
                t.board.as_deref().unwrap_or(&t.config.hardware.board),
                t.config.version,
                t.config.security_version
            );
            if let Some(ref sup) = t.config.support {
                println!(
                    "    support: until={} contact={}",
                    sup.until, sup.security_contact
                );
            }
            if let Some(ref sv) = t.config.stream_verification {
                println!(
                    "    streamVerification: type={} digest={}",
                    sv.kind, sv.digest
                );
            }
            for sig in &t.signatures {
                println!("    signature: {} keys={:?}", sig.digest, sig.keyids);
            }
            for sbom in &t.sboms {
                println!("    sbom: {} ({})", sbom.digest, sbom.artifact_type);
            }
            for vex in &t.vex {
                println!("    vex: {} ({})", vex.digest, vex.artifact_type);
            }
        }
    }
    Ok(())
}

pub async fn pull(client: &OciClient, args: PullArgs) -> Result<(), CliError> {
    let image = ImageRef::parse(&args.reference)?;
    let keyring = load_keyring(&args.keyring)?;

    let (top_digest, top_bytes) = client.get_manifest(&image).await?;
    let entry = ArtifactEntry::from_json_slice(&top_bytes)?;
    let target = HardwareTarget {
        os: args.os,
        architecture: args.arch,
        board: args.board,
        revision: args.revision,
    };

    let (manifest_digest, manifest) = match entry.resolve(&target)? {
        ResolvedTarget::Descriptor(desc) => {
            let (d, bytes) = client
                .get_manifest(&image.with_reference(Reference::Digest(desc.digest)))
                .await?;
            (d, serde_json::from_slice::<FirmwareManifest>(&bytes)?)
        }
        ResolvedTarget::Manifest(m) => (top_digest, *m),
    };

    // Verify signature, expiresAt, sbomDigest, and securityVersion BEFORE downloading payload.
    let (config, verified) = verify_target(
        client,
        &image,
        &keyring,
        &manifest_digest,
        &manifest,
        args.min_security_version,
        now_unix_secs(),
    )
    .await?;

    let layer = manifest
        .layers
        .first()
        .ok_or(otaci_core::Error::EmptyLayers)?;

    if let Some(parent) = args.out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut file = File::create(&args.out)?;
    match client
        .pull_blob_streaming(&image, &layer.digest, &mut file)
        .await
    {
        Ok(bytes_written) => {
            println!(
                "pulled {} bytes to {} (version={}, securityVersion={}, keyid={})",
                bytes_written,
                args.out.display(),
                config.version,
                config.security_version,
                verified.keyid
            );
            Ok(())
        }
        Err(err) => {
            drop(file);
            let _ = fs::remove_file(&args.out);
            Err(err.into())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn inspect_one(
    client: &OciClient,
    image: &ImageRef,
    digest: String,
    manifest: &FirmwareManifest,
    board: Option<String>,
    os: Option<String>,
    architecture: Option<String>,
    revision: Option<String>,
) -> Result<InspectedTarget, CliError> {
    let config_bytes = client.get_blob(image, &manifest.config.digest).await?;
    let config: FirmwareConfig = serde_json::from_slice(&config_bytes)?;
    let referrers = client.get_referrers(image, &digest, None).await?;

    let mut signatures = Vec::new();
    let mut sboms = Vec::new();
    let mut vex = Vec::new();

    for r in referrers {
        let at = r.artifact_type.as_deref().unwrap_or("");
        match at {
            DSSE_ENVELOPE_MEDIA_TYPE => {
                let env = fetch_dsse_envelope(client, image, &r.digest).await?;
                let keyids = env.signatures.iter().map(|s| s.keyid.clone()).collect();
                let expires_at = base64::engine::general_purpose::STANDARD
                    .decode(&env.payload)
                    .ok()
                    .and_then(|p| serde_json::from_slice::<ReleaseStatement>(&p).ok())
                    .and_then(|s| s.expires_at);
                signatures.push(InspectedSignature {
                    digest: r.digest,
                    keyids,
                    expires_at,
                });
            }
            SBOM_CYCLONEDX_MEDIA_TYPE | SBOM_SPDX_MEDIA_TYPE => {
                sboms.push(InspectedReferrer {
                    digest: r.digest,
                    artifact_type: at.to_string(),
                });
            }
            VEX_OPENVEX_MEDIA_TYPE | VEX_CSAF_MEDIA_TYPE => {
                vex.push(InspectedReferrer {
                    digest: r.digest,
                    artifact_type: at.to_string(),
                });
            }
            _ => {}
        }
    }

    Ok(InspectedTarget {
        digest,
        board,
        os,
        architecture,
        revision,
        config,
        signatures,
        sboms,
        vex,
    })
}

async fn resolve_manifests(
    client: &OciClient,
    image: &ImageRef,
    board: Option<&str>,
    os: &str,
    arch: &str,
    revision: Option<&str>,
) -> Result<Vec<(String, FirmwareManifest)>, CliError> {
    let (top_digest, top_bytes) = client.get_manifest(image).await?;
    let entry = ArtifactEntry::from_json_slice(&top_bytes)?;

    match entry {
        ArtifactEntry::Manifest(m) => Ok(vec![(top_digest, *m)]),
        ArtifactEntry::Index(idx) => {
            if let Some(board_name) = board {
                let target = HardwareTarget {
                    os: os.to_string(),
                    architecture: arch.to_string(),
                    board: board_name.to_string(),
                    revision: revision.map(str::to_string),
                };
                let desc = idx.resolve(&target)?;
                let (d, bytes) = client
                    .get_manifest(&image.with_reference(Reference::Digest(desc.digest.clone())))
                    .await?;
                Ok(vec![(d, serde_json::from_slice(&bytes)?)])
            } else {
                if idx.manifests.is_empty() {
                    return Err(otaci_core::Error::NoMatchingTarget.into());
                }
                let mut out = Vec::with_capacity(idx.manifests.len());
                for desc in idx.manifests {
                    let (d, bytes) = client
                        .get_manifest(&image.with_reference(Reference::Digest(desc.digest)))
                        .await?;
                    out.push((d, serde_json::from_slice(&bytes)?));
                }
                Ok(out)
            }
        }
    }
}

async fn verify_target(
    client: &OciClient,
    image: &ImageRef,
    keyring: &Keyring,
    manifest_digest: &str,
    manifest: &FirmwareManifest,
    min_security_version: u64,
    now_unix: i64,
) -> Result<(FirmwareConfig, VerifiedRelease), CliError> {
    let config_bytes = client.get_blob(image, &manifest.config.digest).await?;
    let config: FirmwareConfig = serde_json::from_slice(&config_bytes)?;

    let dsse_refs = client
        .get_referrers(image, manifest_digest, Some(DSSE_ENVELOPE_MEDIA_TYPE))
        .await?;
    if dsse_refs.is_empty() {
        return Err(format!("no DSSE signature referrer attached to {manifest_digest}").into());
    }

    let mut last_err: Option<CliError> = None;
    for dsse_desc in dsse_refs {
        let envelope = match fetch_dsse_envelope(client, image, &dsse_desc.digest).await {
            Ok(env) => env,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        match verify_release(
            &envelope,
            keyring,
            manifest_digest,
            manifest,
            &config,
            min_security_version,
            now_unix,
        ) {
            Ok(verified) => return Ok((config, verified)),
            Err(e) => last_err = Some(e.into()),
        }
    }

    Err(last_err.unwrap_or_else(|| "DSSE verification failed".into()))
}

async fn fetch_dsse_envelope(
    client: &OciClient,
    image: &ImageRef,
    dsse_manifest_digest: &str,
) -> Result<DsseEnvelope, CliError> {
    let (_, bytes) = client
        .get_manifest(&image.with_reference(Reference::Digest(dsse_manifest_digest.to_string())))
        .await?;
    let dsse_manifest: FirmwareManifest = serde_json::from_slice(&bytes)?;
    let layer = dsse_manifest
        .layers
        .first()
        .ok_or(otaci_core::Error::EmptyLayers)?;
    let env_bytes = client.get_blob(image, &layer.digest).await?;
    Ok(serde_json::from_slice(&env_bytes)?)
}

async fn verify_bound_sbom_exists(
    client: &OciClient,
    image: &ImageRef,
    manifest_digest: &str,
    expected_sbom_digest: &str,
) -> Result<(), CliError> {
    let mut sbom_refs = client
        .get_referrers(image, manifest_digest, Some(SBOM_CYCLONEDX_MEDIA_TYPE))
        .await?;
    sbom_refs.extend(
        client
            .get_referrers(image, manifest_digest, Some(SBOM_SPDX_MEDIA_TYPE))
            .await?,
    );

    for desc in sbom_refs {
        let Ok((_, bytes)) = client
            .get_manifest(&image.with_reference(Reference::Digest(desc.digest)))
            .await
        else {
            continue;
        };
        let Ok(sbom_manifest) = serde_json::from_slice::<FirmwareManifest>(&bytes) else {
            continue;
        };
        if sbom_manifest
            .layers
            .iter()
            .any(|l| l.digest == expected_sbom_digest)
        {
            // Verify SBOM blob is actually present and matches expected digest.
            let _ = client.get_blob(image, expected_sbom_digest).await?;
            return Ok(());
        }
    }

    Err(format!(
        "bound SBOM referrer ({expected_sbom_digest}) not found for {manifest_digest}"
    )
    .into())
}

fn build_referrer_manifest(
    artifact_type: &str,
    blob_digest: &str,
    blob_size: u64,
    empty_config: Descriptor,
    subject: Descriptor,
) -> FirmwareManifest {
    FirmwareManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string()),
        artifact_type: Some(artifact_type.to_string()),
        config: empty_config,
        layers: vec![Descriptor {
            media_type: artifact_type.to_string(),
            digest: blob_digest.to_string(),
            size: blob_size,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        }],
        subject: Some(subject),
        annotations: BTreeMap::new(),
    }
}

fn detect_sbom_media_type(bytes: &[u8]) -> &'static str {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes)
        && v.get("spdxVersion").is_some()
    {
        return SBOM_SPDX_MEDIA_TYPE;
    }
    SBOM_CYCLONEDX_MEDIA_TYPE
}

fn detect_vex_media_type(bytes: &[u8]) -> &'static str {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes)
        && v.get("document").is_some()
    {
        return VEX_CSAF_MEDIA_TYPE;
    }
    VEX_OPENVEX_MEDIA_TYPE
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format UTC Unix seconds as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) using Hinnant's civil-from-days.
fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
