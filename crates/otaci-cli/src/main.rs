mod commands;
mod keys;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use otaci_oci::{Auth, OciClient};

#[derive(Parser)]
#[command(name = "otaci", version, about = "OTACI OCI 1.1 firmware OTA toolkit")]
struct Cli {
    /// Registry username (or OTACI_USERNAME)
    #[arg(long, global = true, env = "OTACI_USERNAME")]
    username: Option<String>,

    /// Registry password (or OTACI_PASSWORD)
    #[arg(long, global = true, env = "OTACI_PASSWORD")]
    password: Option<String>,

    /// Use plain HTTP instead of HTTPS (for local registries)
    #[arg(long, global = true, default_value_t = false)]
    plain_http: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an Ed25519 signing keypair and update keyring.json
    Keygen {
        #[arg(long)]
        key_id: String,
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },

    /// Sign and push an OTACI firmware release with mandatory SBOM and DSSE referrer
    Push(Box<commands::PushArgs>),

    /// Verify DSSE signature, anti-downgrade, and bound SBOM referrer
    Verify {
        reference: String,
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        board: Option<String>,
        #[arg(long, default_value = "linux")]
        os: String,
        #[arg(long, default_value = "arm64")]
        arch: String,
        #[arg(long)]
        revision: Option<String>,
        #[arg(long, default_value_t = 0)]
        min_security_version: u64,
    },

    /// Inspect an OTACI release, hardware targets, and attached referrers
    Inspect {
        reference: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Verify and stream-download a firmware payload for a target board
    Pull {
        reference: String,
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        board: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "linux")]
        os: String,
        #[arg(long, default_value = "arm64")]
        arch: String,
        #[arg(long)]
        revision: Option<String>,
        #[arg(long, default_value_t = 0)]
        min_security_version: u64,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), keys::CliError> {
    let cli = Cli::parse();
    let auth = match (cli.username, cli.password) {
        (Some(username), Some(password)) => Auth::Basic { username, password },
        (Some(username), None) => Auth::Basic {
            username,
            password: String::new(),
        },
        _ => Auth::Anonymous,
    };

    match cli.command {
        Command::Keygen { key_id, out_dir } => keys::generate_keypair(&key_id, &out_dir),
        Command::Push(args) => {
            let client = OciClient::new(auth)?.with_http(cli.plain_http);
            commands::push(&client, *args).await
        }
        Command::Verify {
            reference,
            keyring,
            board,
            os,
            arch,
            revision,
            min_security_version,
        } => {
            let client = OciClient::new(auth)?.with_http(cli.plain_http);
            commands::verify(
                &client,
                commands::VerifyArgs {
                    reference,
                    keyring,
                    board,
                    os,
                    arch,
                    revision,
                    min_security_version,
                },
            )
            .await
        }
        Command::Inspect { reference, json } => {
            let client = OciClient::new(auth)?.with_http(cli.plain_http);
            commands::inspect(&client, commands::InspectArgs { reference, json }).await
        }
        Command::Pull {
            reference,
            keyring,
            board,
            out,
            os,
            arch,
            revision,
            min_security_version,
        } => {
            let client = OciClient::new(auth)?.with_http(cli.plain_http);
            commands::pull(
                &client,
                commands::PullArgs {
                    reference,
                    keyring,
                    board,
                    out,
                    os,
                    arch,
                    revision,
                    min_security_version,
                },
            )
            .await
        }
    }
}
