use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use otaci_core::{
    ArtifactEntry, DSSE_ENVELOPE_MEDIA_TYPE, DsseEnvelope, FirmwareConfig, FirmwareManifest,
    HardwareTarget, Keyring, ResolvedTarget, verify_release,
};
use otaci_oci::{ImageRef, OciClient, Reference};

use crate::proxy::RangeProxy;
use crate::state::{AgentError, AgentState, PendingUpdate};
use crate::updater::{StreamSource, Updater};

pub struct AgentConfig {
    pub reference: String,
    pub target: HardwareTarget,
    pub keyring_path: PathBuf,
    pub state_file: PathBuf,
    pub healthcheck_cmd: Option<String>,
}

/// Run one OTACI agent cycle:
/// - Phase A: confirm or roll back any `pending_update` from a prior install.
/// - Phase B: poll `HEAD` digest; if changed, verify DSSE + anti-downgrade, stream blob, install.
pub async fn run_once(
    client: &OciClient,
    updater: &Arc<dyn Updater>,
    cfg: &AgentConfig,
) -> Result<(), AgentError> {
    let image = ImageRef::parse(&cfg.reference)?;
    let mut state = AgentState::load(&cfg.state_file)?;

    // Phase A: Post-reboot confirmation
    if let Some(pending) = state.pending_update.clone() {
        if !pending.install_boot_id.is_empty() && updater.boot_id()? == pending.install_boot_id {
            println!(
                "waiting for reboot into slot '{}' before confirming {}",
                pending.target_slot, pending.digest
            );
            return Ok(());
        }

        let active_slot = updater.active_slot()?;
        if active_slot != pending.target_slot {
            state.pending_update = None;
            state.failed_digest = Some(pending.digest.clone());
            state.save_atomic(&cfg.state_file)?;
            return Err(format!(
                "bootloader rolled back: active slot '{active_slot}' != expected target slot '{}'",
                pending.target_slot
            )
            .into());
        }

        let registry_ok = client.head_manifest(&image).await.is_ok();
        let health_ok = match &cfg.healthcheck_cmd {
            Some(cmd) => run_healthcheck(cmd),
            None => true,
        };

        if registry_ok && health_ok {
            updater.mark_good()?;
            state.current_digest = Some(pending.digest.clone());
            state.current_security_version = pending.security_version;
            state.pending_update = None;
            state.failed_digest = None;
            state.save_atomic(&cfg.state_file)?;
            println!(
                "confirmed update {} on slot '{}' (securityVersion={})",
                pending.digest, pending.target_slot, pending.security_version
            );
            return Ok(());
        } else {
            // Persist failed_digest before mark_bad() in case it triggers a reboot (e.g. Rugix),
            // while keeping pending_update on disk so a failed mark_bad() is retried next cycle.
            state.failed_digest = Some(pending.digest.clone());
            state.save_atomic(&cfg.state_file)?;
            updater.mark_bad()?;
            state.pending_update = None;
            state.save_atomic(&cfg.state_file)?;
            return Err(format!(
                "post-reboot healthcheck failed (registry_ok={registry_ok}, health_ok={health_ok}); marked slot bad"
            )
            .into());
        }
    }

    // Phase B: Poll & verify-before-download
    let remote_digest = client.head_manifest(&image).await?;
    if state.current_digest.as_deref() == Some(remote_digest.as_str()) {
        println!("up to date ({remote_digest})");
        return Ok(());
    }
    if state.failed_digest.as_deref() == Some(remote_digest.as_str()) {
        println!("skipping previously failed release ({remote_digest})");
        return Ok(());
    }

    let keyring = load_keyring(&cfg.keyring_path)?;
    let (top_digest, top_bytes) = client
        .get_manifest(&image.with_reference(Reference::Digest(remote_digest.clone())))
        .await?;
    let entry = ArtifactEntry::from_json_slice(&top_bytes)?;

    let (fw_digest, fw_manifest) = match entry.resolve(&cfg.target)? {
        ResolvedTarget::Descriptor(desc) => {
            let (d, bytes) = client
                .get_manifest(&image.with_reference(Reference::Digest(desc.digest)))
                .await?;
            (d, serde_json::from_slice::<FirmwareManifest>(&bytes)?)
        }
        ResolvedTarget::Manifest(m) => (top_digest, *m),
    };

    let config_bytes = client.get_blob(&image, &fw_manifest.config.digest).await?;
    let config: FirmwareConfig = serde_json::from_slice(&config_bytes)?;

    let dsse_refs = client
        .get_referrers(&image, &fw_digest, Some(DSSE_ENVELOPE_MEDIA_TYPE))
        .await?;
    if dsse_refs.is_empty() {
        return Err(format!("no DSSE signature referrer attached to {fw_digest}").into());
    }

    let now = now_unix_secs();
    let mut verified_ok = None;
    let mut last_err: Option<AgentError> = None;
    for dsse_desc in dsse_refs {
        let envelope = match fetch_dsse_envelope(client, &image, &dsse_desc.digest).await {
            Ok(env) => env,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        match verify_release(
            &envelope,
            &keyring,
            &fw_digest,
            &fw_manifest,
            &config,
            state.current_security_version,
            now,
        ) {
            Ok(v) => {
                verified_ok = Some(v);
                break;
            }
            Err(e) => last_err = Some(e.into()),
        }
    }
    let verified = match verified_ok {
        Some(v) => v,
        None => return Err(last_err.unwrap_or_else(|| "DSSE verification failed".into())),
    };

    let fw_layer = fw_manifest
        .layers
        .first()
        .ok_or(otaci_core::Error::EmptyLayers)?;

    let install_boot_id = updater.boot_id()?;
    let streamed_slot = if let Some(sv) = config
        .stream_verification
        .clone()
        .filter(|sv| updater.supports_stream(&sv.kind))
    {
        let proxy =
            RangeProxy::start(client.clone(), image.clone(), fw_layer.digest.clone()).await?;
        let proxy_url = proxy.url();
        let updater_clone = Arc::clone(updater);
        let res = tokio::task::spawn_blocking(move || {
            let source = StreamSource {
                url: &proxy_url,
                verification: &sv,
            };
            updater_clone.install_stream(&source)
        })
        .await
        .map_err(|e| format!("streaming install task failed: {e}"))?;
        proxy.shutdown().await;
        match res {
            Some(Ok(slot)) => Some(slot),
            Some(Err(err)) => return Err(err),
            None => None,
        }
    } else {
        None
    };

    let target_slot = match streamed_slot {
        Some(slot) => slot,
        None => {
            let tmp_bundle = temp_bundle_path(&cfg.state_file);
            if let Some(parent) = tmp_bundle.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }

            let mut tmp_file = File::create(&tmp_bundle)?;
            let stream_res = client
                .pull_blob_streaming(&image, &fw_layer.digest, &mut tmp_file)
                .await;
            drop(tmp_file);

            if let Err(err) = stream_res {
                let _ = fs::remove_file(&tmp_bundle);
                return Err(err.into());
            }

            let install_res = updater.install(&tmp_bundle);
            let _ = fs::remove_file(&tmp_bundle);
            install_res?
        }
    };

    state.pending_update = Some(PendingUpdate {
        digest: remote_digest.clone(),
        security_version: config.security_version,
        target_slot,
        install_boot_id,
    });
    state.save_atomic(&cfg.state_file)?;

    println!(
        "installed {} (version={}, securityVersion={}, keyid={}); pending reboot confirmation",
        remote_digest, config.version, config.security_version, verified.keyid
    );
    Ok(())
}

async fn fetch_dsse_envelope(
    client: &OciClient,
    image: &ImageRef,
    dsse_manifest_digest: &str,
) -> Result<DsseEnvelope, AgentError> {
    let (_, m_bytes) = client
        .get_manifest(&image.with_reference(Reference::Digest(dsse_manifest_digest.to_string())))
        .await?;
    let dsse_manifest: FirmwareManifest = serde_json::from_slice(&m_bytes)?;
    let layer = dsse_manifest
        .layers
        .first()
        .ok_or(otaci_core::Error::EmptyLayers)?;
    let env_bytes = client.get_blob(image, &layer.digest).await?;
    Ok(serde_json::from_slice(&env_bytes)?)
}

fn temp_bundle_path(state_file: &Path) -> PathBuf {
    let dir = state_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    dir.join(format!("otaci-bundle-{}.tmp", std::process::id()))
}

fn run_healthcheck(cmd: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .status()
        .is_ok_and(|s| s.success())
}

fn load_keyring(path: &Path) -> Result<Keyring, AgentError> {
    let map: BTreeMap<String, String> = serde_json::from_slice(&fs::read(path)?)?;
    let mut keyring = Keyring::new();
    for (key_id, pub_b64) in map {
        let bytes = BASE64
            .decode(pub_b64.trim())
            .map_err(|e| format!("invalid base64 public key for '{key_id}': {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("public key for '{key_id}' must be 32 bytes"))?;
        keyring.insert_bytes(key_id, &arr)?;
    }
    Ok(keyring)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
