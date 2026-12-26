//! `rimefence watch`: checks events against frozen profiles; alert-only.

use std::path::PathBuf;

use anyhow::bail;
use rimefence_core::{AlertBook, Detector};

use crate::input::{self, Source};
use crate::{files, store};

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    pub source: Source,
    #[arg(long, default_value = "profiles")]
    pub profiles: PathBuf,
    #[arg(long, default_value = "priors")]
    pub priors: PathBuf,
    /// Public key that signed the profiles.
    #[arg(long)]
    pub trust: PathBuf,
    /// Alert book to write.
    #[arg(long, default_value = "alerts.json")]
    pub alerts: PathBuf,
}

pub async fn run(args: &Args) -> anyhow::Result<()> {
    let detector = load(args)?;
    let mut book = files::read_alerts(&args.alerts)?;
    let mut learning = std::collections::BTreeSet::new();
    input::for_each(&args.source, |ev| {
        if detector.is_learning(&ev.workload) {
            learning.insert(ev.workload.clone());
        }
        on_event(&detector, &mut book, &ev, &args.alerts)
    })
    .await?;
    files::write_alerts(&args.alerts, &book)?;
    eprintln!("{} alerts in {}", book.len(), args.alerts.display());
    for w in learning {
        eprintln!("still learning (prior rules only): {w}");
    }
    Ok(())
}

fn load(args: &Args) -> anyhow::Result<Detector> {
    let trusted = files::read_key(&args.trust)?;
    let profiles = store::load_frozen(&args.profiles, &trusted)?;
    let detector = Detector::new(profiles, files::load_priors(&args.priors)?);
    let missing = detector.missing_priors();
    if !missing.is_empty() {
        bail!(
            "profiles name priors that are not loaded: {}",
            missing.join(", ")
        );
    }
    eprintln!("watching with {} signed profiles", detector.profiles.len());
    Ok(detector)
}

fn on_event(
    detector: &Detector,
    book: &mut AlertBook,
    ev: &rimefence_core::Event,
    out: &std::path::Path,
) -> anyhow::Result<()> {
    let Some(drift) = detector.inspect(ev) else {
        return Ok(());
    };
    if let Some(alert) = book.add(drift) {
        println!("{}", serde_json::to_string(alert)?);
        files::write_alerts(out, book)?;
    }
    Ok(())
}
