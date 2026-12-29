mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::MockRegistry;
use cucumber::{World, given, then, when};
use otaci_core::{
    DSSE_ENVELOPE_MEDIA_TYPE, Descriptor, OCI_IMAGE_MANIFEST_MEDIA_TYPE, SBOM_CYCLONEDX_MEDIA_TYPE,
    sha256_digest,
};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new() -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "otaci-cli-bdd-{}-{id}",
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
struct CliWorld {
    registry: Option<MockRegistry>,
    ws: Option<TempWorkspace>,
    firmware_bytes: Vec<u8>,
    firmware_path: PathBuf,
    sbom_path: PathBuf,
    vex_path: Option<PathBuf>,
    key_id: String,
    key_path: PathBuf,
    keyring_path: PathBuf,
    untrusted_keyring_path: PathBuf,
    out_path: PathBuf,
    last_output: Option<Output>,
}

impl std::fmt::Debug for CliWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliWorld")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl CliWorld {
    async fn run_cli(&mut self, args: Vec<String>) {
        let output = tokio::task::spawn_blocking(move || {
            let bin = env!("CARGO_BIN_EXE_otaci");
            Command::new(bin)
                .args(&args)
                .output()
                .expect("failed to execute otaci binary")
        })
        .await
        .unwrap();
        self.last_output = Some(output);
    }

    fn full_ref(&self, repo_and_tag: &str) -> String {
        let addr = self.registry.as_ref().unwrap().addr;
        format!("{addr}/{repo_and_tag}")
    }

    fn last_stdout(&self) -> String {
        String::from_utf8_lossy(&self.last_output.as_ref().unwrap().stdout).into_owned()
    }

    fn last_stderr(&self) -> String {
        String::from_utf8_lossy(&self.last_output.as_ref().unwrap().stderr).into_owned()
    }
}

#[given("a running mock OCI registry")]
async fn start_registry(w: &mut CliWorld) {
    w.registry = Some(MockRegistry::start().await);
}

#[given("a temporary workspace with a firmware image and CycloneDX SBOM")]
fn setup_workspace(w: &mut CliWorld) {
    let ws = TempWorkspace::new();
    let fw_bytes = b"OTACI-RAUC-BUNDLE-PAYLOAD-DATA-0123456789".to_vec();
    let fw_path = ws.dir.join("firmware.raucb");
    let sbom_path = ws.dir.join("sbom.cdx.json");
    fs::write(&fw_path, &fw_bytes).unwrap();
    fs::write(
        &sbom_path,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#,
    )
    .unwrap();

    w.out_path = ws.dir.join("pulled.raucb");
    w.firmware_bytes = fw_bytes;
    w.firmware_path = fw_path;
    w.sbom_path = sbom_path;
    w.ws = Some(ws);
}

#[given("a temporary workspace with a firmware image, CycloneDX SBOM, and OpenVEX document")]
fn setup_workspace_with_vex(w: &mut CliWorld) {
    setup_workspace(w);
    let vex_path = w.ws.as_ref().unwrap().dir.join("advisory.openvex.json");
    fs::write(
        &vex_path,
        r#"{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}"#,
    )
    .unwrap();
    w.vex_path = Some(vex_path);
}

#[when(regex = r#"^I run otaci keygen for key "([^"]+)"$"#)]
async fn run_keygen(w: &mut CliWorld, key_id: String) {
    let dir = w.ws.as_ref().unwrap().dir.join("keys");
    let args = vec![
        "keygen".into(),
        "--key-id".into(),
        key_id.clone(),
        "--out-dir".into(),
        dir.display().to_string(),
    ];
    w.run_cli(args).await;
    assert!(
        w.last_output.as_ref().unwrap().status.success(),
        "keygen failed: {}",
        w.last_stderr()
    );
    w.key_id = key_id.clone();
    w.key_path = dir.join(format!("{key_id}.key"));
    w.keyring_path = dir.join("keyring.json");
}

#[then("the private key file has 0600 permissions on Unix and keyring.json exists")]
fn check_keygen_outputs(w: &mut CliWorld) {
    assert!(w.key_path.exists(), "private key file missing");
    assert!(w.keyring_path.exists(), "keyring.json missing");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&w.key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 key permissions, got {mode:o}");
    }
}

#[when(regex = r#"^I generate a different untrusted keyring for key "([^"]+)"$"#)]
async fn run_untrusted_keygen(w: &mut CliWorld, key_id: String) {
    let dir = w.ws.as_ref().unwrap().dir.join("untrusted-keys");
    let args = vec![
        "keygen".into(),
        "--key-id".into(),
        key_id,
        "--out-dir".into(),
        dir.display().to_string(),
    ];
    w.run_cli(args).await;
    assert!(w.last_output.as_ref().unwrap().status.success());
    w.untrusted_keyring_path = dir.join("keyring.json");
}

#[when(regex = r#"^I run otaci push to "([^"]+)" with version "([^"]+)" security version (\d+) and board "([^"]+)"$"#)]
async fn run_push(w: &mut CliWorld, target: String, version: String, sec_ver: u64, board: String) {
    let args = vec![
        "push".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--firmware".into(),
        w.firmware_path.display().to_string(),
        "--sbom".into(),
        w.sbom_path.display().to_string(),
        "--key".into(),
        w.key_path.display().to_string(),
        "--key-id".into(),
        w.key_id.clone(),
        "--version".into(),
        version,
        "--security-version".into(),
        sec_ver.to_string(),
        "--board".into(),
        board,
        "--support-until".into(),
        "2031-12-31".into(),
        "--security-contact".into(),
        "mailto:security@acme-iot.example".into(),
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci push with VEX to "([^"]+)" with version "([^"]+)" security version (\d+) and board "([^"]+)"$"#)]
async fn run_push_with_vex(
    w: &mut CliWorld,
    target: String,
    version: String,
    sec_ver: u64,
    board: String,
) {
    let args = vec![
        "push".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--firmware".into(),
        w.firmware_path.display().to_string(),
        "--sbom".into(),
        w.sbom_path.display().to_string(),
        "--vex".into(),
        w.vex_path.as_ref().unwrap().display().to_string(),
        "--key".into(),
        w.key_path.display().to_string(),
        "--key-id".into(),
        w.key_id.clone(),
        "--version".into(),
        version,
        "--security-version".into(),
        sec_ver.to_string(),
        "--board".into(),
        board,
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci push without --sbom to "([^"]+)"$"#)]
async fn run_push_no_sbom(w: &mut CliWorld, target: String) {
    let args = vec![
        "push".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--firmware".into(),
        w.firmware_path.display().to_string(),
        "--key".into(),
        w.key_path.display().to_string(),
        "--key-id".into(),
        w.key_id.clone(),
        "--version".into(),
        "1.4.0".into(),
        "--security-version".into(),
        "14".into(),
        "--board".into(),
        "raspberrypi4-64".into(),
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci push with stream verification type "([^"]+)" and digest "([^"]+)" to "([^"]+)"$"#)]
async fn run_push_with_stream_verification(
    w: &mut CliWorld,
    sv_type: String,
    sv_digest: String,
    target: String,
) {
    let args = vec![
        "push".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--firmware".into(),
        w.firmware_path.display().to_string(),
        "--sbom".into(),
        w.sbom_path.display().to_string(),
        "--key".into(),
        w.key_path.display().to_string(),
        "--key-id".into(),
        w.key_id.clone(),
        "--version".into(),
        "1.5.0".into(),
        "--security-version".into(),
        "15".into(),
        "--board".into(),
        "raspberrypi4-64".into(),
        "--stream-verification-type".into(),
        sv_type,
        "--stream-verification-digest".into(),
        sv_digest,
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci push with only stream verification type "([^"]+)" to "([^"]+)"$"#)]
async fn run_push_only_sv_type(w: &mut CliWorld, sv_type: String, target: String) {
    let args = vec![
        "push".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--firmware".into(),
        w.firmware_path.display().to_string(),
        "--sbom".into(),
        w.sbom_path.display().to_string(),
        "--key".into(),
        w.key_path.display().to_string(),
        "--key-id".into(),
        w.key_id.clone(),
        "--version".into(),
        "1.5.0".into(),
        "--security-version".into(),
        "15".into(),
        "--board".into(),
        "raspberrypi4-64".into(),
        "--stream-verification-type".into(),
        sv_type,
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci inspect on "([^"]+)"$"#)]
async fn run_inspect_text(w: &mut CliWorld, target: String) {
    let args = vec![
        "inspect".into(),
        w.full_ref(&target),
        "--plain-http".into(),
    ];
    w.run_cli(args).await;
}

#[then(regex = r#"^the inspect JSON contains streamVerification type "([^"]+)" and digest "([^"]+)"$"#)]
fn check_inspect_stream_verification_json(w: &mut CliWorld, sv_type: String, sv_digest: String) {
    let json: serde_json::Value = serde_json::from_str(&w.last_stdout()).unwrap();
    let sv = &json["targets"][0]["config"]["streamVerification"];
    assert_eq!(sv["type"], sv_type, "unexpected inspect JSON: {json}");
    assert_eq!(sv["digest"], sv_digest, "unexpected inspect JSON: {json}");
}

#[then(regex = r#"^the inspect text output contains "([^"]+)"$"#)]
fn check_inspect_text_contains(w: &mut CliWorld, needle: String) {
    let stdout = w.last_stdout();
    assert!(
        stdout.contains(&needle),
        "expected inspect output to contain {needle:?}, got:\n{stdout}"
    );
}

#[when(regex = r#"^I run otaci inspect with json output on "([^"]+)"$"#)]
async fn run_inspect_json(w: &mut CliWorld, target: String) {
    let args = vec![
        "inspect".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--json".into(),
    ];
    w.run_cli(args).await;
}

#[then(regex = r#"^the inspect JSON contains version "([^"]+)", securityVersion (\d+), keyid "([^"]+)", and an SBOM referrer$"#)]
fn check_inspect_json(w: &mut CliWorld, version: String, sec_ver: u64, keyid: String) {
    let json: serde_json::Value = serde_json::from_str(&w.last_stdout()).unwrap();
    let t = &json["targets"][0];
    assert_eq!(t["config"]["version"], version);
    assert_eq!(t["config"]["securityVersion"], sec_ver);
    assert!(
        t["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["keyids"].as_array().unwrap().iter().any(|k| k == &keyid)),
        "expected keyid {keyid} in inspect output: {json}"
    );
    assert!(
        !t["sboms"].as_array().unwrap().is_empty(),
        "expected at least one SBOM referrer: {json}"
    );
}

#[then("the inspect JSON includes a VEX referrer")]
fn check_inspect_vex(w: &mut CliWorld) {
    let json: serde_json::Value = serde_json::from_str(&w.last_stdout()).unwrap();
    assert!(
        !json["targets"][0]["vex"].as_array().unwrap().is_empty(),
        "expected VEX referrer in inspect output: {json}"
    );
}

#[when(regex = r#"^I run otaci verify on "([^"]+)" with min security version (\d+)$"#)]
async fn run_verify(w: &mut CliWorld, target: String, min_sec: u64) {
    let args = vec![
        "verify".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--keyring".into(),
        w.keyring_path.display().to_string(),
        "--min-security-version".into(),
        min_sec.to_string(),
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci verify on "([^"]+)" with the untrusted keyring$"#)]
async fn run_verify_untrusted(w: &mut CliWorld, target: String) {
    let args = vec![
        "verify".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--keyring".into(),
        w.untrusted_keyring_path.display().to_string(),
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci pull on "([^"]+)" for board "([^"]+)" with min security version (\d+)$"#)]
async fn run_pull(w: &mut CliWorld, target: String, board: String, min_sec: u64) {
    let args = vec![
        "pull".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--keyring".into(),
        w.keyring_path.display().to_string(),
        "--board".into(),
        board,
        "--out".into(),
        w.out_path.display().to_string(),
        "--min-security-version".into(),
        min_sec.to_string(),
    ];
    w.run_cli(args).await;
}

#[when(regex = r#"^I run otaci pull on "([^"]+)" for board "([^"]+)" with the untrusted keyring$"#)]
async fn run_pull_untrusted(w: &mut CliWorld, target: String, board: String) {
    let args = vec![
        "pull".into(),
        w.full_ref(&target),
        "--plain-http".into(),
        "--keyring".into(),
        w.untrusted_keyring_path.display().to_string(),
        "--board".into(),
        board,
        "--out".into(),
        w.out_path.display().to_string(),
    ];
    w.run_cli(args).await;
}

#[when("the mock registry corrupts the firmware blob")]
fn corrupt_firmware_blob(w: &mut CliWorld) {
    let digest = sha256_digest(&w.firmware_bytes);
    let mut st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let blob = st.blobs.get_mut(&digest).unwrap();
    blob[0] ^= 0xff;
}

#[when("the mock registry prepends broken DSSE and SBOM referrers")]
fn prepend_broken_referrers(w: &mut CliWorld) {
    let mut st = w.registry.as_ref().unwrap().state.lock().unwrap();
    let invalid_body = b"not-json".to_vec();
    let invalid_digest = sha256_digest(&invalid_body);
    let missing_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();

    let keys: Vec<(String, String)> = st.referrers.keys().cloned().collect();
    for (repo, subject_digest) in keys {
        st.manifests.insert(
            (repo.clone(), invalid_digest.clone()),
            common::StoredManifest {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                body: invalid_body.clone(),
                digest: invalid_digest.clone(),
            },
        );
        let list = st.referrers.get_mut(&(repo, subject_digest)).unwrap();
        list.insert(
            0,
            Descriptor {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                digest: invalid_digest.clone(),
                size: invalid_body.len() as u64,
                platform: None,
                annotations: Default::default(),
                artifact_type: Some(SBOM_CYCLONEDX_MEDIA_TYPE.into()),
            },
        );
        list.insert(
            0,
            Descriptor {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                digest: missing_digest.clone(),
                size: 0,
                platform: None,
                annotations: Default::default(),
                artifact_type: Some(DSSE_ENVELOPE_MEDIA_TYPE.into()),
            },
        );
    }
}

#[then("the last CLI command succeeds")]
fn assert_cli_ok(w: &mut CliWorld) {
    let out = w.last_output.as_ref().unwrap();
    assert!(
        out.status.success(),
        "expected CLI success, got {:?}\nstdout: {}\nstderr: {}",
        out.status,
        w.last_stdout(),
        w.last_stderr()
    );
}

#[then("the last CLI command fails")]
fn assert_cli_err(w: &mut CliWorld) {
    let out = w.last_output.as_ref().unwrap();
    assert!(
        !out.status.success(),
        "expected CLI failure, got success\nstdout: {}",
        w.last_stdout()
    );
}

#[then("the pulled firmware file matches the original firmware bytes")]
fn assert_pulled_bytes(w: &mut CliWorld) {
    let actual = fs::read(&w.out_path).unwrap();
    assert_eq!(actual, w.firmware_bytes);
}

#[then("the pulled output file does not exist")]
fn assert_no_output_file(w: &mut CliWorld) {
    assert!(!w.out_path.exists(), "output file should have been cleaned up");
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    CliWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
