//! `rimefence learn`: adds one clean run to the draft profiles.

use std::path::PathBuf;

use rimefence_core::learn::{CLEAN_RUNS_TO_FREEZE, learn_run};

use crate::input::{self, Source};
use crate::store;

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    pub source: Source,
    /// Directory of draft profiles.
    #[arg(long, default_value = "drafts")]
    pub drafts: PathBuf,
    /// Priors, used to spot per-run input and output files.
    #[arg(long, default_value = "priors")]
    pub priors: PathBuf,
}

pub async fn run(args: &Args) -> anyhow::Result<()> {
    if args.source.tetragon.is_some() && args.source.seconds.is_none() {
        anyhow::bail!("a live run needs --seconds, so one run has a clear end");
    }
    let mut events = Vec::new();
    input::for_each(&args.source, |ev| {
        events.push(ev);
        Ok(())
    })
    .await?;
    let mut drafts = store::read_drafts(&args.drafts)?;
    let priors = crate::files::load_priors(&args.priors)?;
    let summary = learn_run(&mut drafts, &priors, &events);
    for s in &summary {
        store::write_draft(&args.drafts, &drafts[&s.workload])?;
        let state = if s.clean_runs >= CLEAN_RUNS_TO_FREEZE {
            "ready to freeze"
        } else {
            "learning"
        };
        println!(
            "{}: +{} entries, {}/{} clean runs, {state}",
            s.workload, s.added, s.clean_runs, CLEAN_RUNS_TO_FREEZE
        );
    }
    if summary.is_empty() {
        println!("no pod events in this run");
    }
    Ok(())
}
