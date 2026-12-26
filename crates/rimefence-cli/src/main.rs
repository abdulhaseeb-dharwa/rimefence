//! `rimefence`: argument parsing only; each command lives in its own module.

mod alerts;
mod files;
mod freeze;
mod input;
mod keygen;
mod learn;
mod record;
mod replay;
mod store;
mod watch;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "rimefence",
    version,
    about = "Learns how AI pipeline workloads behave and alerts on drift"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a signing key pair for frozen profiles.
    Keygen(keygen::Args),
    /// Save Tetragon events to a JSON-lines file.
    Record(record::Args),
    /// Check that a recording decodes with no lost fields.
    VerifyRecording { file: PathBuf },
    /// Add one clean run to the draft profiles.
    Learn(learn::Args),
    /// Freeze and sign drafts that have enough clean runs.
    Freeze(freeze::Args),
    /// Check events against frozen profiles and write alerts.
    Watch(watch::Args),
    /// Show alerts.
    Alerts(alerts::Args),
    /// Learn, freeze and watch a recorded lab scenario in one go.
    Replay(replay::Args),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Keygen(a) => keygen::run(&a),
        Command::Record(a) => record::run(&a).await,
        Command::VerifyRecording { file } => record::verify(&file),
        Command::Learn(a) => learn::run(&a).await,
        Command::Freeze(a) => freeze::run(&a),
        Command::Watch(a) => watch::run(&a).await,
        Command::Alerts(a) => alerts::run(&a),
        Command::Replay(a) => replay::run(&a),
    }
}
