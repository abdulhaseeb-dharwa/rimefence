//! Alerts: drift with its evidence, each distinct drift reported once.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::drift::{Drift, Reason};
use crate::event::Event;
use crate::step::{Step, classify_action};
use crate::workload::WorkloadKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// Stable id: the same drift on the same workload always gets it.
    pub id: String,
    pub severity: Severity,
    pub step: Step,
    pub workload: WorkloadKey,
    pub summary: String,
    #[serde(flatten)]
    pub reason: Reason,
    pub first_seen: String,
    pub last_seen: String,
    /// How many times this drift was seen.
    pub count: u64,
    /// The first event that showed it.
    pub evidence: Event,
}

impl Alert {
    fn from_drift(drift: Drift) -> Self {
        let step = classify_action(&drift.event.action);
        let severity = severity(&drift.reason, step);
        let ev = drift.event;
        Self {
            id: alert_id(&ev),
            severity,
            step,
            workload: ev.workload.clone(),
            summary: format!("{} {}", ev.pod, ev.action.describe()),
            reason: drift.reason,
            first_seen: ev.time.clone(),
            last_seen: ev.time.clone(),
            count: 1,
            evidence: ev,
        }
    }
}

fn severity(reason: &Reason, step: Step) -> Severity {
    let high_step = matches!(step, Step::CodeExecution | Step::CredentialTheft);
    if high_step || matches!(reason, Reason::ForbiddenByPrior { .. }) {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// Id from the workload and the action, not the time or the pod.
pub fn alert_id(ev: &Event) -> String {
    let action = serde_json::to_string(&ev.action).unwrap_or_default();
    let digest = Sha256::digest(format!("{}|{action}", ev.workload).as_bytes());
    hex::encode(&digest[..8])
}

/// All alerts, keyed by id, so repeats fold into one entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertBook {
    pub alerts: BTreeMap<String, Alert>,
}

impl AlertBook {
    /// Adds drift. Returns the new alert the first time, `None` on a repeat.
    pub fn add(&mut self, drift: Drift) -> Option<&Alert> {
        let id = alert_id(&drift.event);
        if let Some(existing) = self.alerts.get_mut(&id) {
            existing.count += 1;
            existing.last_seen.clone_from(&drift.event.time);
            return None;
        }
        self.alerts.insert(id.clone(), Alert::from_drift(drift));
        self.alerts.get(&id)
    }

    /// Threat-model step numbers caught so far.
    pub fn steps_caught(&self) -> Vec<u8> {
        let mut steps: Vec<u8> = self
            .alerts
            .values()
            .filter_map(|a| a.step.number())
            .collect();
        steps.sort_unstable();
        steps.dedup();
        steps
    }

    pub fn len(&self) -> usize {
        self.alerts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.alerts.is_empty()
    }
}

#[cfg(test)]
#[path = "alert_tests.rs"]
mod tests;
