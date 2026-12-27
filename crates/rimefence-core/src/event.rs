//! Event model: what a workload did, in sensor-neutral terms.

use serde::{Deserialize, Serialize};

use crate::workload::WorkloadKey;

/// One thing a workload did, as reported by the sensor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Sensor time in RFC 3339, kept as text.
    pub time: String,
    pub workload: WorkloadKey,
    /// Pod that did it, as `namespace/name`.
    pub pod: String,
    /// Prior named by the pod's `rimefence.io/prior` label, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior: Option<String>,
    pub action: Action,
}

/// The kinds of behaviour v0.1 models. Anything else is [`Action::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// A process started: its binary and its parent's binary.
    ProcessStart { binary: String, parent: String },
    /// A file was opened.
    FileOpen { path: String },
    /// An outbound connection to an address and port.
    NetConnect { addr: String, port: u16 },
    /// A sensor event the core does not model. Always drift.
    Unknown { name: String },
}

impl Action {
    /// Short human text for alerts and logs.
    pub fn describe(&self) -> String {
        match self {
            Action::ProcessStart { binary, parent } => format!("ran {binary} (parent {parent})"),
            Action::FileOpen { path } => format!("opened {path}"),
            Action::NetConnect { addr, port } => format!("connected to {addr}:{port}"),
            Action::Unknown { name } => format!("unmodelled event {name}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(action: Action) -> Event {
        Event {
            time: "2026-12-26T10:00:00Z".into(),
            workload: WorkloadKey::new("lab", "Deployment", "worker", "sha256:aa"),
            pod: "lab/worker-1".into(),
            prior: Some("dataset-worker".into()),
            action,
        }
    }

    fn round_trip(ev: &Event) -> Event {
        let text = serde_json::to_string(ev).expect("serialize");
        serde_json::from_str(&text).expect("deserialize")
    }

    #[test]
    fn every_action_round_trips_through_json() {
        let actions = [
            Action::ProcessStart {
                binary: "/usr/bin/python3".into(),
                parent: "/bin/tini".into(),
            },
            Action::FileOpen {
                path: "/data/in/a.jsonl".into(),
            },
            Action::NetConnect {
                addr: "10.96.0.12".into(),
                port: 8080,
            },
            Action::Unknown {
                name: "process_lsm".into(),
            },
        ];
        for action in actions {
            let ev = sample(action);
            assert_eq!(round_trip(&ev), ev);
        }
    }

    #[test]
    fn json_uses_snake_case_kind_tag() {
        let ev = sample(Action::FileOpen { path: "/x".into() });
        let v: serde_json::Value = serde_json::to_value(&ev).expect("value");
        assert_eq!(v["action"]["kind"], "file_open");
    }

    #[test]
    fn missing_prior_is_none() {
        let mut ev = sample(Action::FileOpen { path: "/x".into() });
        ev.prior = None;
        let text = serde_json::to_string(&ev).expect("serialize");
        assert!(!text.contains("prior"));
        assert_eq!(round_trip(&ev).prior, None);
    }
}
