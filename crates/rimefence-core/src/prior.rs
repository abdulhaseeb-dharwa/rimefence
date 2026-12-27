//! Pipeline priors: what a kind of workload never does.
//!
//! Learned profiles can narrow a prior, never widen it: anything a prior
//! forbids is drift even if a profile lists it.

use serde::{Deserialize, Serialize};

use crate::event::Action;
use crate::profile::{Profile, path_matches};

/// Pod label that names the prior a workload follows.
pub const PRIOR_LABEL: &str = "rimefence.io/prior";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prior {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Binaries by basename (`sh`) or full path (`/usr/bin/curl`).
    #[serde(default)]
    pub never_run: Vec<String>,
    /// Paths, exact or a prefix ending in `/**`.
    #[serde(default)]
    pub never_open: Vec<String>,
    /// Addresses, as `addr` or `addr:port`.
    #[serde(default)]
    pub never_connect: Vec<String>,
    /// Directories whose files change every run (inputs, outputs, scratch).
    /// The learner records a file under one as `<dir>/**`, not its name.
    #[serde(default)]
    pub per_run_dirs: Vec<String>,
}

impl Prior {
    /// The rule this action breaks, if any.
    pub fn forbids(&self, action: &Action) -> Option<String> {
        match action {
            Action::ProcessStart { binary, .. } => self
                .never_run
                .iter()
                .find(|r| binary_matches(r, binary))
                .map(|r| format!("{}: never_run {r}", self.name)),
            Action::FileOpen { path } => self
                .never_open
                .iter()
                .find(|r| path_matches(r, path))
                .map(|r| format!("{}: never_open {r}", self.name)),
            Action::NetConnect { addr, port } => self
                .never_connect
                .iter()
                .find(|r| *r == addr || **r == format!("{addr}:{port}"))
                .map(|r| format!("{}: never_connect {r}", self.name)),
            Action::Unknown { .. } => None,
        }
    }

    /// What the learner should record for this action: a file under a
    /// per-run directory becomes that directory's `/**` rule.
    pub fn generalize(&self, action: &Action) -> Action {
        let Action::FileOpen { path } = action else {
            return action.clone();
        };
        match self.per_run_dirs.iter().find(|d| under(d, path)) {
            Some(dir) => Action::FileOpen {
                path: format!("{}/**", dir.trim_end_matches('/')),
            },
            None => action.clone(),
        }
    }

    /// Strips every profile entry this prior forbids. Returns what was removed.
    pub fn narrow(&self, profile: &mut Profile) -> Vec<Action> {
        let removed: Vec<Action> = profile
            .entries()
            .into_iter()
            .filter(|a| self.forbids(a).is_some())
            .collect();
        for action in &removed {
            profile.remove(action);
        }
        removed
    }
}

fn under(dir: &str, path: &str) -> bool {
    let dir = dir.trim_end_matches('/');
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn binary_matches(rule: &str, binary: &str) -> bool {
    if rule.contains('/') {
        return path_matches(rule, binary);
    }
    binary.rsplit('/').next() == Some(rule)
}

#[cfg(test)]
#[path = "prior_tests.rs"]
mod tests;
