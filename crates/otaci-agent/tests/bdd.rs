mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::MockRegistry;
use cucumber::{World, given, then, when};
use otaci_core::{
    DSSE_ENVELOPE_MEDIA_TYPE, Descriptor, OCI_IMAGE_MANIFEST_MEDIA_TYPE, SigningKey,
    StreamVerification, sha256_digest,
};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new() -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "otaci-agent-bdd-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default, World)]
struct AgentWorld {
    registry: Option<MockRegistry>,
    ws: Option<TempWorkspace>,
    signing_key: Option<SigningKey>,
    reference: String,
    firmware_bytes: Vec<u8>,
    firmware_digest: String,
    keyring_path: PathBuf,
    state_file: PathBuf,
    mock_dir: PathBuf,
    rugix_bin_dir: Option<PathBuf>,
    rugix_state_dir: Option<PathBuf>,
    boot_id_file: Option<PathBuf>,
    last_output: Option<Output>,
}

impl std::fmt::Debug for AgentWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentWorld")
            .field("reference", &self.reference)
            .finish()
    }
}

impl AgentWorld {
    fn signing_key(&mut self) -> SigningKey {
        if let Some(ref k) = self.signing_key {
            return k.clone();
        }
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        self.signing_key = Some(sk.clone());
        sk
    }

    async fn run_agent(&mut self, healthcheck: Option<&str>) {
        let addr = self.registry.as_ref().unwrap().addr;
        let mut args = vec![
            "--reference".into(),
            format!("{addr}/{}", self.reference),
            "--plain-http".into(),
            "--board".into(),
            "raspberrypi4-64".into(),
            "--keyring".into(),
            self.keyring_path.display().to_string(),
            "--state-file".into(),
            self.state_file.display().to_string(),
            "--updater".into(),
            "mock".into(),
            "--mock-dir".into(),
            self.mock_dir.display().to_string(),
            "--once".into(),
        ];
        if let Some(cmd) = healthcheck {
            args.push("--healthcheck-cmd".into());
            args.push(cmd.into());
        }

        let output = tokio::task::spawn_blocking(move || {
            let bin = env!("CARGO_BIN_EXE_otaci-agent");
            Command::new(bin)
                .args(&args)
                .output()
                .expect("failed to execute otaci-agent binary")
        })
        .await
        .unwrap();
        self.last_output = Some(output);
    }

    async fn run_agent_rugix(&mut self, healthcheck: Option<&str>) {
        let addr = self.registry.as_ref().unwrap().addr;
        let mut args = vec![
            "--reference".into(),
            format!("{addr}/{}", self.reference),
            "--plain-http".into(),
            "--board".into(),
            "raspberrypi4-64".into(),
            "--keyring".into(),
            self.keyring_path.display().to_string(),
            "--state-file".into(),
            self.state_file.display().to_string(),
            "--updater".into(),
            "rugix".into(),
            "--once".into(),
        ];
        if let Some(cmd) = healthcheck {
            args.push("--healthcheck-cmd".into());
            args.push(cmd.into());
        }

        let bin_dir = self.rugix_bin_dir.clone().unwrap();
        let boot_id_file = self.boot_id_file.clone().unwrap();
        let rugix_bin = bin_dir.join("rugix-ctrl");

        let output = tokio::task::spawn_blocking(move || {
            let bin = env!("CARGO_BIN_EXE_otaci-agent");
            Command::new(bin)
                .args(&args)
                .env("OTACI_RUGIX_CTRL", rugix_bin)
                .env("OTACI_BOOT_ID_FILE", boot_id_file)
                .output()
                .expect("failed to execute otaci-agent binary")
        })
        .await
        .unwrap();
        self.last_output = Some(output);
    }

    fn read_state(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(&self.state_file).unwrap()).unwrap()
    }

    fn read_slots(&self) -> serde_json::Value {
        let path = self.mock_dir.join("slots.json");
        if !path.exists() {
            return serde_json::json!({ "active_slot": "slot-a", "installs": 0 });
        }
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }
}

#[given(regex = r#"^a mock OCI registry with a signed release ([^\s]+) at security version (\d+) on "([^"]+)"$"#)]
async fn seed_registry(w: &mut AgentWorld, version: String, sec_ver: u64, repo_and_tag: String) {
    let reg = MockRegistry::start().await;
    let sk = w.signing_key();
    let (repo, tag) = repo_and_tag.split_once(':').unwrap();
    let (bytes, digest) = reg.seed_release(repo, tag, &version, sec_ver, &sk, "release-key-2026");
    w.registry = Some(reg);
    w.reference = repo_and_tag;
    w.firmware_bytes = bytes;
    w.firmware_digest = digest;
}

#[given(regex = r#"^a mock OCI registry with a signed streaming release ([^\s]+) at security version (\d+) on "([^"]+)" with streamVerification type "([^"]+)" and matching digest$"#)]
async fn seed_streaming_registry_matching(
    w: &mut AgentWorld,
    version: String,
    sec_ver: u64,
    repo_and_tag: String,
    sv_type: String,
) {
    let fw_bytes = format!("OTACI-AGENT-BUNDLE-{version}-sec-{sec_ver}").into_bytes();
    let expected_digest = sha256_digest(&fw_bytes[..16]);
    seed_streaming_registry(w, version, sec_ver, repo_and_tag, sv_type, expected_digest).await;
}

#[given(regex = r#"^a mock OCI registry with a signed streaming release ([^\s]+) at security version (\d+) on "([^"]+)" with streamVerification type "([^"]+)" and digest "([^"]+)"$"#)]
async fn seed_streaming_registry(
    w: &mut AgentWorld,
    version: String,
    sec_ver: u64,
    repo_and_tag: String,
    sv_type: String,
    sv_digest: String,
) {
    let reg = MockRegistry::start().await;
    let sk = w.signing_key();
    let (repo, tag) = repo_and_tag.split_once(':').unwrap();
    let (bytes, digest) = reg.seed_release_with_stream(
        repo,
        tag,
        &version,
        sec_ver,
        &sk,
        "release-key-2026",
        Some(StreamVerification {
            kind: sv_type,
            digest: sv_digest,
        }),
    );
    w.registry = Some(reg);
    w.reference = repo_and_tag;
    w.firmware_bytes = bytes;
    w.firmware_digest = digest;
}

#[given(regex = r#"^an agent workspace with an untrusted keyring at initial security version (\d+)$"#)]
fn setup_untrusted_agent_ws(w: &mut AgentWorld, initial_sec: u64) {
    setup_agent_ws_with_sec(w, initial_sec);
    let rogue_key = SigningKey::from_bytes(&[42u8; 32]);
    let mut map = BTreeMap::new();
    map.insert(
        "other-key-2026".to_string(),
        BASE64.encode(rogue_key.verifying_key().to_bytes()),
    );
    fs::write(&w.keyring_path, serde_json::to_vec(&map).unwrap()).unwrap();
}

#[given("mock updater streaming mode is enabled")]
fn enable_mock_streaming_mode(w: &mut AgentWorld) {
    fs::create_dir_all(&w.mock_dir).unwrap();
    let slots = serde_json::json!({
        "active_slot": "slot-a",
        "pending_slot": null,
        "boot_id": 1,
        "simulate_reboot": true,
        "stream_mode": true,
        "last_action": "init",
        "installs": 0
    });
    fs::write(
        w.mock_dir.join("slots.json"),
        serde_json::to_vec_pretty(&slots).unwrap(),
    )
    .unwrap();
}

#[then("zero full firmware blobs were downloaded from the registry")]
fn assert_zero_full_fw_gets(w: &mut AgentWorld) {
    let st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let full = st
        .blob_full_gets
        .get(&w.firmware_digest)
        .copied()
        .unwrap_or(0);
    assert_eq!(full, 0, "expected 0 full firmware blob GETs, got {full}");
}

#[then(regex = r#"^exactly (\d+) full firmware blob was downloaded from the registry$"#)]
fn assert_exact_full_fw_gets(w: &mut AgentWorld, expected: usize) {
    let st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let full = st
        .blob_full_gets
        .get(&w.firmware_digest)
        .copied()
        .unwrap_or(0);
    assert_eq!(full, expected, "expected {expected} full firmware blob GETs, got {full}");
}

#[then(regex = r#"^at least (\d+) Range request was served for the firmware blob$"#)]
fn assert_range_fw_gets(w: &mut AgentWorld, min_ranges: usize) {
    let st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let ranges = st
        .blob_range_gets
        .get(&w.firmware_digest)
        .copied()
        .unwrap_or(0);
    assert!(
        ranges >= min_ranges,
        "expected at least {min_ranges} Range requests for firmware blob, got {ranges}"
    );
}

#[then("zero firmware blob requests of any kind hit the registry")]
fn assert_zero_any_fw_requests(w: &mut AgentWorld) {
    let st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let full = st
        .blob_full_gets
        .get(&w.firmware_digest)
        .copied()
        .unwrap_or(0);
    let ranges = st
        .blob_range_gets
        .get(&w.firmware_digest)
        .copied()
        .unwrap_or(0);
    let heads = st.blob_heads.get(&w.firmware_digest).copied().unwrap_or(0);
    assert_eq!(
        full + ranges + heads,
        0,
        "expected 0 firmware blob requests (full={full}, ranges={ranges}, heads={heads})"
    );
}

#[then(regex = r#"^mock updater slot-b contains the first (\d+) bytes of the firmware bundle and last action is "([^"]+)"$"#)]
fn assert_slot_b_range_bytes(w: &mut AgentWorld, count: usize, action: String) {
    let slots = w.read_slots();
    assert_eq!(slots["last_action"], action);
    let installed = fs::read(w.mock_dir.join("slot-b").join("bundle.bin")).unwrap();
    assert_eq!(installed, &w.firmware_bytes[..count]);
}

#[given("an agent workspace with trusted keyring")]
fn setup_agent_ws(w: &mut AgentWorld) {
    setup_agent_ws_with_sec(w, 0);
}

#[given(regex = r#"^an agent workspace with trusted keyring at initial security version (\d+)$"#)]
fn setup_agent_ws_with_sec(w: &mut AgentWorld, initial_sec: u64) {
    let ws = TempWorkspace::new();
    let keyring_path = ws.dir.join("keyring.json");
    let state_file = ws.dir.join("state.json");
    let mock_dir = ws.dir.join("mock-slots");

    let sk = w.signing_key();
    let mut map = BTreeMap::new();
    map.insert(
        "release-key-2026".to_string(),
        BASE64.encode(sk.verifying_key().to_bytes()),
    );
    fs::write(&keyring_path, serde_json::to_vec(&map).unwrap()).unwrap();

    if initial_sec > 0 {
        let state = serde_json::json!({
            "current_digest": null,
            "current_security_version": initial_sec,
            "pending_update": null
        });
        fs::write(&state_file, serde_json::to_vec(&state).unwrap()).unwrap();
    }

    w.keyring_path = keyring_path;
    w.state_file = state_file;
    w.mock_dir = mock_dir;
    w.ws = Some(ws);
}

#[given("the registry corrupts the firmware blob")]
fn corrupt_blob(w: &mut AgentWorld) {
    let mut st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let blob = st.blobs.get_mut(&w.firmware_digest).unwrap();
    blob[0] ^= 0xff;
}

#[given("the registry prepends a broken DSSE referrer")]
fn prepend_broken_dsse_referrer(w: &mut AgentWorld) {
    let mut st = w.registry.as_ref().unwrap().state.lock().unwrap();
    for list in st.referrers.values_mut() {
        list.insert(
            0,
            Descriptor {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .into(),
                size: 0,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: Some(DSSE_ENVELOPE_MEDIA_TYPE.into()),
            },
        );
    }
}

#[when("I run otaci-agent --once")]
async fn run_once_default(w: &mut AgentWorld) {
    w.run_agent(None).await;
}

#[when(regex = r#"^I run otaci-agent --once with healthcheck "([^"]+)"$"#)]
async fn run_once_healthcheck(w: &mut AgentWorld, cmd: String) {
    w.run_agent(Some(&cmd)).await;
}

#[when("I reset the registry blob download counter")]
fn reset_blob_counter(w: &mut AgentWorld) {
    w.registry.as_ref().unwrap().state.lock().unwrap().blob_gets = 0;
}

#[then("the agent exits successfully")]
fn assert_agent_ok(w: &mut AgentWorld) {
    let out = w.last_output.as_ref().unwrap();
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[then("the agent exits with an error")]
fn assert_agent_err(w: &mut AgentWorld) {
    let out = w.last_output.as_ref().unwrap();
    assert!(
        !out.status.success(),
        "expected failure, got success\nstdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[then(regex = r#"^state\.json has a pending update for security version (\d+)$"#)]
fn assert_pending(w: &mut AgentWorld, sec_ver: u64) {
    let state = w.read_state();
    assert_eq!(state["pending_update"]["security_version"], sec_ver);
}

#[then(regex = r#"^state\.json has current security version (\d+) and no pending update$"#)]
fn assert_current_no_pending(w: &mut AgentWorld, sec_ver: u64) {
    let state = w.read_state();
    assert_eq!(state["current_security_version"], sec_ver);
    assert!(state["pending_update"].is_null());
}

#[then(regex = r#"^mock updater slot-b contains the firmware bundle and active slot is still "([^"]+)"$"#)]
fn assert_slot_b_bundle(w: &mut AgentWorld, active: String) {
    let slots = w.read_slots();
    assert_eq!(slots["active_slot"], active);
    let installed = fs::read(w.mock_dir.join("slot-b").join("bundle.bin")).unwrap();
    assert_eq!(installed, w.firmware_bytes);
}

#[then(regex = r#"^mock updater active slot is "([^"]+)" and last action is "([^"]+)"$"#)]
fn assert_slot_and_action(w: &mut AgentWorld, active: String, action: String) {
    let slots = w.read_slots();
    assert_eq!(slots["active_slot"], active);
    assert_eq!(slots["last_action"], action);
}

#[then("zero firmware blobs were downloaded from the registry")]
fn assert_zero_blob_gets(w: &mut AgentWorld) {
    let gets = w.registry.as_ref().unwrap().state.lock().unwrap().blob_gets;
    assert_eq!(gets, 0, "expected 0 blob downloads, got {gets}");
}

#[then(regex = r#"^mock updater has (\d+) installs$"#)]
fn assert_installs(w: &mut AgentWorld, expected: u64) {
    let slots = w.read_slots();
    assert_eq!(slots["installs"], expected);
}

#[when(regex = r#"^the bootloader automatically rolls back to "([^"]+)"$"#)]
fn simulate_bootloader_rollback(w: &mut AgentWorld, slot: String) {
    let path = w.mock_dir.join("slots.json");
    let mut slots: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let next_boot = slots["boot_id"].as_u64().unwrap_or(1) + 1;
    slots["active_slot"] = serde_json::Value::String(slot);
    slots["pending_slot"] = serde_json::Value::Null;
    slots["boot_id"] = serde_json::Value::from(next_boot);
    fs::write(&path, serde_json::to_vec_pretty(&slots).unwrap()).unwrap();
}

#[when("the device has not rebooted yet")]
fn simulate_not_rebooted(w: &mut AgentWorld) {
    let path = w.mock_dir.join("slots.json");
    let mut slots: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    slots["simulate_reboot"] = serde_json::Value::Bool(false);
    fs::write(&path, serde_json::to_vec_pretty(&slots).unwrap()).unwrap();
}

#[given(regex = r#"^an agent workspace with a legacy state\.json pending update for security version (\d+) at current security version (\d+)$"#)]
fn setup_legacy_state_ws(w: &mut AgentWorld, pending_sec: u64, current_sec: u64) {
    setup_agent_ws_with_sec(w, current_sec);
    let legacy = serde_json::json!({
        "current_digest": null,
        "current_security_version": current_sec,
        "pending_update": {
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "security_version": pending_sec
        }
    });
    fs::write(&w.state_file, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();
}

#[then("state.json current digest is null")]
fn assert_current_digest_null(w: &mut AgentWorld) {
    let state = w.read_state();
    assert!(
        state["current_digest"].is_null(),
        "expected current_digest to remain null, got {}",
        state["current_digest"]
    );
}

#[then(regex = r#"^mock updater did not call mark_good and active slot is "([^"]+)"$"#)]
fn assert_no_mark_good(w: &mut AgentWorld, active: String) {
    let slots = w.read_slots();
    assert_eq!(slots["active_slot"], active);
    assert_ne!(
        slots["last_action"], "mark_good",
        "mark_good must not be called after automatic bootloader rollback"
    );
}

#[given(regex = r#"^a fake rugix-ctrl binary on PATH with active group "([^"]+)"$"#)]
fn setup_fake_rugix_ctrl(w: &mut AgentWorld, active_group: String) {
    let ws_dir = w.ws.as_ref().unwrap().dir.clone();
    let bin_dir = ws_dir.join("bin");
    let state_dir = ws_dir.join("rugix-state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    fs::write(state_dir.join("active"), &active_group).unwrap();
    fs::write(state_dir.join("default"), &active_group).unwrap();
    let boot_id_file = ws_dir.join("boot_id");
    fs::write(&boot_id_file, "boot-1\n").unwrap();

    let script = format!(
        r#"#!/bin/sh
set -eu
STATE_DIR="{}"
BOOT_ID_FILE="{}"
AGENT_STATE_FILE="{}"
if [ "$1" = "system" ] && [ "$2" = "info" ]; then
  ACTIVE=$(cat "$STATE_DIR/active")
  DEFAULT=$(cat "$STATE_DIR/default")
  printf '{{"boot":{{"activeGroup":"%s","defaultGroup":"%s","groups":{{"a":{{}},"b":{{}}}}}}}}\n' "$ACTIVE" "$DEFAULT"
  exit 0
fi
if [ "$1" = "system" ] && [ "$2" = "commit" ]; then
  cp "$STATE_DIR/active" "$STATE_DIR/default"
  echo "committed" > "$STATE_DIR/commit"
  exit 0
fi
if [ "$1" = "system" ] && [ "$2" = "reboot" ]; then
  if ! grep -q '"failed_digest": "sha256:' "$AGENT_STATE_FILE"; then
    echo "state.json missing persisted failed_digest before system reboot" >&2
    exit 1
  fi
  cp "$STATE_DIR/default" "$STATE_DIR/active"
  rm -f "$STATE_DIR/try_next"
  echo "boot-rebooted" > "$BOOT_ID_FILE"
  echo "rebooted" > "$STATE_DIR/reboot"
  exit 0
fi
if [ "$1" = "update" ] && [ "$2" = "install" ]; then
  ACTIVE=$(cat "$STATE_DIR/active")
  DEFAULT=$(cat "$STATE_DIR/default")
  if [ "$ACTIVE" != "$DEFAULT" ]; then
    echo "system needs to be committed before installing an update" >&2
    exit 1
  fi
  printf '%s\n' "$@" > "$STATE_DIR/install_args"
  shift 2
  REBOOT=""
  BOOT_GROUP=""
  BUNDLE_HASH=""
  URL=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --reboot)
        REBOOT="$2"
        shift 2
        ;;
      --boot-group)
        BOOT_GROUP="$2"
        shift 2
        ;;
      --bundle-hash)
        BUNDLE_HASH="$2"
        shift 2
        ;;
      *)
        URL="$1"
        shift
        ;;
    esac
  done
  HTTP_CODE=$(curl -sS -r 0-15 -o "$STATE_DIR/fetched.bin" -w "%{{http_code}}" "$URL")
  if [ "$HTTP_CODE" != "206" ]; then
    echo "expected 206 from Range proxy, got $HTTP_CODE" >&2
    exit 1
  fi
  case "$BUNDLE_HASH" in
    sha256:*)
      EXPECTED="${{BUNDLE_HASH#sha256:}}"
      if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL=$(sha256sum "$STATE_DIR/fetched.bin" | awk '{{print $1}}')
      else
        ACTUAL=$(shasum -a 256 "$STATE_DIR/fetched.bin" | awk '{{print $1}}')
      fi
      if [ "$ACTUAL" != "$EXPECTED" ]; then
        echo "bundle hash mismatch: expected $EXPECTED got $ACTUAL" >&2
        exit 1
      fi
      ;;
  esac
  case "$REBOOT" in
    set|yes|deferred)
      if [ -z "$BOOT_GROUP" ]; then
        echo "missing --boot-group for --reboot $REBOOT" >&2
        exit 1
      fi
      printf '%s' "$BOOT_GROUP" > "$STATE_DIR/try_next"
      ;;
    no)
      ;;
    *)
      echo "unexpected --reboot mode: $REBOOT" >&2
      exit 1
      ;;
  esac
  exit 0
fi
echo "unexpected rugix-ctrl args: $*" >&2
exit 1
"#,
        state_dir.display(),
        boot_id_file.display(),
        w.state_file.display()
    );

    let script_path = bin_dir.join("rugix-ctrl");
    fs::write(&script_path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    w.rugix_bin_dir = Some(bin_dir);
    w.rugix_state_dir = Some(state_dir);
    w.boot_id_file = Some(boot_id_file);
}

#[when("I run otaci-agent --once with rugix updater")]
async fn run_once_rugix(w: &mut AgentWorld) {
    w.run_agent_rugix(None).await;
}

#[when(regex = r#"^I run otaci-agent --once with rugix updater and healthcheck "([^"]+)"$"#)]
async fn run_once_rugix_healthcheck(w: &mut AgentWorld, cmd: String) {
    w.run_agent_rugix(Some(&cmd)).await;
}

#[when("the Rugix device reboots")]
fn reboot_rugix_device(w: &mut AgentWorld) {
    let state_dir = w.rugix_state_dir.as_ref().unwrap();
    let try_next = state_dir.join("try_next");
    let next_group = if try_next.exists() {
        let g = fs::read_to_string(&try_next).unwrap();
        let _ = fs::remove_file(&try_next);
        g
    } else {
        fs::read_to_string(state_dir.join("default")).unwrap()
    };
    fs::write(state_dir.join("active"), next_group.trim()).unwrap();
    let boot_id_file = w.boot_id_file.as_ref().unwrap();
    let current = fs::read_to_string(boot_id_file).unwrap_or_default();
    fs::write(boot_id_file, format!("{}-next\n", current.trim())).unwrap();
}

#[when(regex = r#"^the device reboots into rugix group "([^"]+)"$"#)]
fn reboot_into_rugix_group(w: &mut AgentWorld, group: String) {
    let state_dir = w.rugix_state_dir.as_ref().unwrap();
    let _ = fs::remove_file(state_dir.join("try_next"));
    fs::write(state_dir.join("active"), &group).unwrap();
    let boot_id_file = w.boot_id_file.as_ref().unwrap();
    let current = fs::read_to_string(boot_id_file).unwrap_or_default();
    fs::write(boot_id_file, format!("{}-rollback\n", current.trim())).unwrap();
}

#[when(regex = r#"^the registry publishes a newer signed streaming release ([^\s]+) at security version (\d+) on "([^"]+)" with streamVerification type "([^"]+)" and matching digest$"#)]
fn publish_newer_streaming_release(
    w: &mut AgentWorld,
    version: String,
    sec_ver: u64,
    repo_and_tag: String,
    sv_type: String,
) {
    let sk = w.signing_key();
    let (repo, tag) = repo_and_tag.split_once(':').unwrap();
    let fw_bytes = format!("OTACI-AGENT-BUNDLE-{version}-sec-{sec_ver}").into_bytes();
    let expected_digest = sha256_digest(&fw_bytes[..16]);
    let (bytes, digest) = w
        .registry
        .as_ref()
        .unwrap()
        .seed_release_with_stream(
            repo,
            tag,
            &version,
            sec_ver,
            &sk,
            "release-key-2026",
            Some(StreamVerification {
                kind: sv_type,
                digest: expected_digest,
            }),
        );
    w.firmware_bytes = bytes;
    w.firmware_digest = digest;
}

#[then(regex = r#"^fake rugix-ctrl received --reboot set, --boot-group "([^"]+)", and matching --bundle-hash and fetched the first (\d+) bytes$"#)]
fn assert_fake_rugix_install(w: &mut AgentWorld, expected_group: String, count: usize) {
    let state_dir = w.rugix_state_dir.as_ref().unwrap();
    let args = fs::read_to_string(state_dir.join("install_args")).unwrap();
    let lines: Vec<&str> = args.lines().collect();
    let expected_hash = sha256_digest(&w.firmware_bytes[..count]);
    assert!(
        lines.windows(2).any(|w| w == ["--reboot", "set"]),
        "expected --reboot set in args: {lines:?}"
    );
    assert!(
        lines
            .windows(2)
            .any(|w| w == ["--boot-group", expected_group.as_str()]),
        "expected --boot-group {expected_group} in args: {lines:?}"
    );
    assert!(
        lines
            .windows(2)
            .any(|w| w == ["--bundle-hash", expected_hash.as_str()]),
        "expected --bundle-hash {expected_hash} in args: {lines:?}"
    );
    let fetched = fs::read(state_dir.join("fetched.bin")).unwrap();
    assert_eq!(fetched, &w.firmware_bytes[..count]);
}

#[then("fake rugix-ctrl committed the update")]
fn assert_rugix_committed(w: &mut AgentWorld) {
    let state_dir = w.rugix_state_dir.as_ref().unwrap();
    assert!(
        state_dir.join("commit").exists(),
        "expected rugix-ctrl system commit to be called"
    );
}

#[then("fake rugix-ctrl did not commit the update")]
fn assert_rugix_not_committed(w: &mut AgentWorld) {
    let state_dir = w.rugix_state_dir.as_ref().unwrap();
    assert!(
        !state_dir.join("commit").exists(),
        "rugix-ctrl system commit must not be called on rollback"
    );
}

#[then("fake rugix-ctrl rebooted back to default group without committing")]
fn assert_rugix_rebooted_no_commit(w: &mut AgentWorld) {
    let state_dir = w.rugix_state_dir.as_ref().unwrap();
    assert!(
        state_dir.join("reboot").exists(),
        "expected rugix-ctrl system reboot to be called on mark_bad"
    );
    assert!(
        !state_dir.join("commit").exists(),
        "rugix-ctrl system commit must not be called on failed healthcheck"
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    AgentWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
