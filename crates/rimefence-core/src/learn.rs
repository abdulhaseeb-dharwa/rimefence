//! Learner: builds profiles from clean runs.

use std::collections::BTreeMap;

use crate::event::{Action, Event};
use crate::prior::Prior;
use crate::profile::Profile;
use crate::workload::WorkloadKey;

/// Clean runs a profile needs before it may be frozen.
pub const CLEAN_RUNS_TO_FREEZE: u32 = 7;

/// What one run added to one workload's profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub workload: WorkloadKey,
    pub added: usize,
    pub clean_runs: u32,
}

/// Adds one clean run's events to the draft profiles.
///
/// Every workload seen in the run gets its run count bumped once. The prior
/// a pod names decides which files count as per-run (see [`Prior::generalize`]).
pub fn learn_run(
    drafts: &mut BTreeMap<WorkloadKey, Profile>,
    priors: &BTreeMap<String, Prior>,
    events: &[Event],
) -> Vec<RunSummary> {
    let mut added: BTreeMap<WorkloadKey, usize> = BTreeMap::new();
    for ev in events {
        let draft = drafts
            .entry(ev.workload.clone())
            .or_insert_with(|| Profile::new(ev.workload.clone()));
        if draft.prior.is_none() {
            draft.prior.clone_from(&ev.prior);
        }
        let action = match draft.prior.as_ref().and_then(|n| priors.get(n)) {
            Some(prior) => prior.generalize(&ev.action),
            None => ev.action.clone(),
        };
        let grew = draft.record(&action);
        *added.entry(ev.workload.clone()).or_default() += usize::from(grew);
    }
    added
        .into_iter()
        .map(|(workload, added)| {
            let draft = drafts.get_mut(&workload).expect("draft inserted above");
            draft.clean_runs += 1;
            RunSummary {
                workload,
                added,
                clean_runs: draft.clean_runs,
            }
        })
        .collect()
}

/// True once the profile has seen enough clean runs to freeze.
pub fn ready(profile: &Profile) -> bool {
    profile.clean_runs >= CLEAN_RUNS_TO_FREEZE
}

/// Turns a ready draft into the next frozen version. The prior narrows it
/// first; the removed entries are returned so the operator sees them.
pub fn freeze(draft: &Profile, prior: Option<&Prior>, last_version: u32) -> (Profile, Vec<Action>) {
    let mut frozen = draft.clone();
    let removed = prior.map(|p| p.narrow(&mut frozen)).unwrap_or_default();
    frozen.version = last_version + 1;
    (frozen, removed)
}

#[cfg(test)]
#[path = "learn_tests.rs"]
mod tests;
