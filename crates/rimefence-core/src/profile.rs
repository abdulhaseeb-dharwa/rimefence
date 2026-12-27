//! Profile: what one workload normally does, and the rules for adding to it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::event::Action;
use crate::workload::WorkloadKey;

/// Profile file format version.
pub const FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessRule {
    pub binary: String,
    pub parent: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Endpoint {
    pub addr: String,
    pub port: u16,
}

/// Allowed behaviour for one workload. Anything not listed is drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub format: u32,
    pub workload: WorkloadKey,
    /// Bumped on every freeze.
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior: Option<String>,
    pub clean_runs: u32,
    pub processes: BTreeSet<ProcessRule>,
    /// Exact paths, or a prefix ending in `/**`.
    pub files: BTreeSet<String>,
    pub connects: BTreeSet<Endpoint>,
}

impl Profile {
    pub fn new(workload: WorkloadKey) -> Self {
        Self {
            format: FORMAT,
            workload,
            version: 0,
            prior: None,
            clean_runs: 0,
            processes: BTreeSet::new(),
            files: BTreeSet::new(),
            connects: BTreeSet::new(),
        }
    }

    /// True if the profile lists this action. Unknown actions never match.
    pub fn allows(&self, action: &Action) -> bool {
        match action {
            Action::ProcessStart { binary, parent } => self.processes.contains(&ProcessRule {
                binary: binary.clone(),
                parent: parent.clone(),
            }),
            Action::FileOpen { path } => self.files.iter().any(|rule| path_matches(rule, path)),
            Action::NetConnect { addr, port } => self.connects.contains(&Endpoint {
                addr: addr.clone(),
                port: *port,
            }),
            Action::Unknown { .. } => false,
        }
    }

    /// Adds an action. Returns true if the profile grew.
    pub fn record(&mut self, action: &Action) -> bool {
        if self.allows(action) {
            return false;
        }
        match action {
            Action::ProcessStart { binary, parent } => self.processes.insert(ProcessRule {
                binary: binary.clone(),
                parent: parent.clone(),
            }),
            Action::FileOpen { path } => self.files.insert(path.clone()),
            Action::NetConnect { addr, port } => self.connects.insert(Endpoint {
                addr: addr.clone(),
                port: *port,
            }),
            Action::Unknown { .. } => false,
        }
    }

    /// Every allowed entry as an action, for prior checks.
    pub fn entries(&self) -> Vec<Action> {
        let procs = self.processes.iter().map(|p| Action::ProcessStart {
            binary: p.binary.clone(),
            parent: p.parent.clone(),
        });
        let files = self
            .files
            .iter()
            .map(|f| Action::FileOpen { path: f.clone() });
        let nets = self.connects.iter().map(|c| Action::NetConnect {
            addr: c.addr.clone(),
            port: c.port,
        });
        procs.chain(files).chain(nets).collect()
    }

    /// Removes an entry, used when a prior narrows the profile.
    pub fn remove(&mut self, action: &Action) {
        match action {
            Action::ProcessStart { binary, parent } => {
                self.processes.remove(&ProcessRule {
                    binary: binary.clone(),
                    parent: parent.clone(),
                });
            }
            Action::FileOpen { path } => {
                self.files.remove(path);
            }
            Action::NetConnect { addr, port } => {
                self.connects.remove(&Endpoint {
                    addr: addr.clone(),
                    port: *port,
                });
            }
            Action::Unknown { .. } => {}
        }
    }

    pub fn len(&self) -> usize {
        self.processes.len() + self.files.len() + self.connects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Exact match, or prefix match for a rule ending in `/**`.
pub fn path_matches(rule: &str, path: &str) -> bool {
    match rule.strip_suffix("**") {
        Some(prefix) if prefix.ends_with('/') => path.starts_with(prefix),
        _ => rule == path,
    }
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
