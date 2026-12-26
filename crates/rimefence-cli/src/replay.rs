//! `rimefence replay`: the lab gate on recorded events, in one process.
//!
//! Learns the benign runs, freezes and signs with a throwaway key, verifies
//! the signatures, then watches one more benign run (must be silent) and
//! the attack run (must catch every expected step).

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use rimefence_core::learn::{freeze, learn_run, ready};
use rimefence_core::seal::{keypair_from_seed, sign, verify};
use rimefence_core::{AlertBook, Detector, Event};
use serde::Deserialize;

use crate::{alerts::check_steps, files, input, store};

#[derive(clap::Args)]
pub struct Args {
    /// Scenario file (JSON); its paths are relative to it.
    pub scenario: PathBuf,
    /// Exit non-zero unless the gate passes.
    #[arg(long)]
    pub check_gate: bool,
}

#[derive(Deserialize)]
struct Scenario {
    name: String,
    priors: PathBuf,
    benign_runs: Vec<PathBuf>,
    holdout_run: PathBuf,
    attack_runs: Vec<PathBuf>,
    expect_steps: Vec<u8>,
}

pub fn run(args: &Args) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(&args.scenario).context("read scenario")?;
    let sc: Scenario = serde_json::from_str(&text).context("parse scenario")?;
    let base = args.scenario.parent().unwrap_or(Path::new("."));
    let detector = learn_and_freeze(&sc, base)?;
    let holdout = watch(&detector, &input::from_file(&base.join(&sc.holdout_run))?);
    println!(
        "{}: benign holdout run raised {} alerts",
        sc.name,
        holdout.len()
    );
    let mut failed = !holdout.is_empty();
    for (i, run) in sc.attack_runs.iter().enumerate() {
        let book = watch(&detector, &input::from_file(&base.join(run))?);
        let result = check_steps(&book, &sc.expect_steps);
        println!(
            "attack run {}: steps caught {:?}, {} alerts",
            i + 1,
            book.steps_caught(),
            book.len()
        );
        failed |= result.is_err();
    }
    if args.check_gate && failed {
        bail!(
            "gate failed: want steps {:?} on every attack run and a silent holdout",
            sc.expect_steps
        );
    }
    if args.check_gate {
        println!("gate passed");
    }
    Ok(())
}

fn learn_and_freeze(sc: &Scenario, base: &Path) -> anyhow::Result<Detector> {
    let priors = files::load_priors(&base.join(&sc.priors))?;
    let mut drafts = store::Profiles::new();
    for run in &sc.benign_runs {
        learn_run(&mut drafts, &priors, &input::from_file(&base.join(run))?);
    }
    let kp = keypair_from_seed(rand_seed()?);
    let mut frozen = store::Profiles::new();
    for draft in drafts.values() {
        if !ready(draft) {
            bail!(
                "{} has only {} clean runs",
                draft.workload,
                draft.clean_runs
            );
        }
        let prior = draft.prior.as_ref().and_then(|n| priors.get(n));
        let (profile, _) = freeze(draft, prior, 0);
        let bytes = store::profile_bytes(&profile)?;
        verify(&kp.public_hex, &bytes, &sign(&kp.secret_hex, &bytes)?)?;
        frozen.insert(profile.workload.clone(), profile);
    }
    Ok(Detector::new(frozen, priors))
}

fn watch(detector: &Detector, events: &[Event]) -> AlertBook {
    let mut book = AlertBook::default();
    for drift in events.iter().filter_map(|e| detector.inspect(e)) {
        book.add(drift);
    }
    book
}

fn rand_seed() -> anyhow::Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("random seed: {e}"))?;
    Ok(seed)
}
