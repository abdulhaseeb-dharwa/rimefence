//! `rimefence freeze`: signs drafts that have enough clean runs.

use std::path::PathBuf;

use anyhow::bail;
use rimefence_core::learn::{CLEAN_RUNS_TO_FREEZE, freeze, ready};

use crate::{files, store};

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "drafts")]
    pub drafts: PathBuf,
    /// Directory of frozen, signed profiles.
    #[arg(long, default_value = "profiles")]
    pub profiles: PathBuf,
    #[arg(long, default_value = "priors")]
    pub priors: PathBuf,
    /// Secret key from `rimefence keygen`.
    #[arg(long)]
    pub key: PathBuf,
}

pub fn run(args: &Args) -> anyhow::Result<()> {
    let secret = files::read_key(&args.key)?;
    let priors = files::load_priors(&args.priors)?;
    let versions = store::frozen_versions(&args.profiles)?;
    for draft in store::read_drafts(&args.drafts)?.values() {
        if !ready(draft) {
            println!(
                "{}: {}/{CLEAN_RUNS_TO_FREEZE} clean runs, not frozen",
                draft.workload, draft.clean_runs
            );
            continue;
        }
        let prior = match &draft.prior {
            Some(name) => match priors.get(name) {
                Some(p) => Some(p),
                None => bail!(
                    "{}: prior {name} not found in {}",
                    draft.workload,
                    args.priors.display()
                ),
            },
            None => None,
        };
        let last = versions.get(&draft.workload).copied().unwrap_or(0);
        let (frozen, removed) = freeze(draft, prior, last);
        let path = store::write_frozen(&args.profiles, &frozen, &secret)?;
        println!(
            "{}: froze v{} at {}",
            frozen.workload,
            frozen.version,
            path.display()
        );
        for action in removed {
            println!("  removed by prior: {}", action.describe());
        }
    }
    Ok(())
}
