mod agent;
mod proxy;
mod state;
mod updater;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use otaci_core::HardwareTarget;
use otaci_oci::{Auth, OciClient};

use crate::agent::AgentConfig;
use crate::updater::{MockUpdater, RaucUpdater, RugixUpdater, Updater};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum UpdaterKind {
    Mock,
    Rauc,
    Rugix,
}

#[derive(Parser)]
#[command(
    name = "otaci-agent",
    version,
    about = "Embedded Linux reference OTA daemon for OTACI"
)]
struct Cli {
    /// OCI channel reference (e.g. registry/org/device:stable)
    #[arg(long)]
    reference: String,

    /// Target hardware board identifier
    #[arg(long)]
    board: String,

    /// Target OS
    #[arg(long, default_value = "linux")]
    os: String,

    /// Target CPU architecture
    #[arg(long, default_value = "arm64")]
    arch: String,

    /// Optional hardware revision
    #[arg(long)]
    revision: Option<String>,

    /// Path to pinned JSON keyring
    #[arg(long)]
    keyring: PathBuf,

    /// Path to atomic local agent state file (state.json)
    #[arg(long, default_value = "/var/lib/otaci/state.json")]
    state_file: PathBuf,

    /// A/B updater backend
    #[arg(long, value_enum, default_value_t = UpdaterKind::Rauc)]
    updater: UpdaterKind,

    /// Directory for simulated A/B slots when --updater=mock
    #[arg(long, default_value = "/tmp/otaci-mock-slots")]
    mock_dir: PathBuf,

    /// Poll interval in seconds (ignored when --once is set)
    #[arg(long, default_value_t = 300)]
    poll_interval: u64,

    /// Run a single check/confirm cycle and exit
    #[arg(long, default_value_t = false)]
    once: bool,

    /// Optional shell command run during post-reboot healthcheck
    #[arg(long)]
    healthcheck_cmd: Option<String>,

    /// Registry username (or OTACI_USERNAME)
    #[arg(long, env = "OTACI_USERNAME")]
    username: Option<String>,

    /// Registry password (or OTACI_PASSWORD)
    #[arg(long, env = "OTACI_PASSWORD")]
    password: Option<String>,

    /// Use plain HTTP instead of HTTPS (for local registries)
    #[arg(long, default_value_t = false)]
    plain_http: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let auth = match (cli.username, cli.password) {
        (Some(username), Some(password)) => Auth::Basic { username, password },
        (Some(username), None) => Auth::Basic {
            username,
            password: String::new(),
        },
        _ => Auth::Anonymous,
    };

    let client = match OciClient::new(auth) {
        Ok(c) => c.with_http(cli.plain_http),
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let updater: Arc<dyn Updater> = match cli.updater {
        UpdaterKind::Mock => Arc::new(MockUpdater::new(cli.mock_dir)),
        UpdaterKind::Rauc => Arc::new(RaucUpdater),
        UpdaterKind::Rugix => Arc::new(RugixUpdater::new()),
    };

    let cfg = AgentConfig {
        reference: cli.reference,
        target: HardwareTarget {
            os: cli.os,
            architecture: cli.arch,
            board: cli.board,
            revision: cli.revision,
        },
        keyring_path: cli.keyring,
        state_file: cli.state_file,
        healthcheck_cmd: cli.healthcheck_cmd,
    };

    if cli.once {
        return match agent::run_once(&client, &updater, &cfg).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    loop {
        if let Err(err) = agent::run_once(&client, &updater, &cfg).await {
            eprintln!("error: {err}");
        }
        tokio::time::sleep(Duration::from_secs(cli.poll_interval)).await;
    }
}
