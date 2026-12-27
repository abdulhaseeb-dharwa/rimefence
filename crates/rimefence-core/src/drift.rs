//! Drift detector: deny by default against the frozen profile.

use serde::{Deserialize, Serialize};

use crate::event::{Action, Event};
use crate::prior::Prior;
use crate::profile::Profile;

/// Why an event is drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Reason {
    /// The frozen profile does not list it.
    NotInProfile,
    /// The workload's prior forbids it, whatever the profile says.
    ForbiddenByPrior { rule: String },
    /// The core does not model this event kind.
    UnknownKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    pub event: Event,
    #[serde(flatten)]
    pub reason: Reason,
}

/// Checks one event.
///
/// With no frozen profile the workload is still learning: only unknown kinds
/// and prior rules raise drift.
pub fn check(profile: Option<&Profile>, prior: Option<&Prior>, event: &Event) -> Option<Drift> {
    reason(profile, prior, &event.action).map(|reason| Drift {
        event: event.clone(),
        reason,
    })
}

fn reason(profile: Option<&Profile>, prior: Option<&Prior>, action: &Action) -> Option<Reason> {
    if matches!(action, Action::Unknown { .. }) {
        return Some(Reason::UnknownKind);
    }
    if let Some(rule) = prior.and_then(|p| p.forbids(action)) {
        return Some(Reason::ForbiddenByPrior { rule });
    }
    match profile {
        Some(p) if !p.allows(action) => Some(Reason::NotInProfile),
        _ => None,
    }
}

#[cfg(test)]
#[path = "drift_tests.rs"]
mod tests;
