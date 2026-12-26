//! Maps drift to a step of the threat model (the July 2026 breach chain).

use serde::{Deserialize, Serialize};

use crate::event::Action;
use crate::net::{AddrClass, classify};

/// Threat-model steps that runtime events can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// 1: a worker reads files it never read before.
    Entry,
    /// 2: a shell or a new binary runs.
    CodeExecution,
    /// 4: a token, secret or metadata endpoint is read.
    CredentialTheft,
    /// 5: a new in-cluster service is reached.
    LateralMovement,
    /// 6: a new outside host is reached.
    CommandAndControl,
    /// Drift that maps to no step.
    Other,
}

impl Step {
    /// The step number in the threat-model table, if it has one.
    pub fn number(self) -> Option<u8> {
        match self {
            Step::Entry => Some(1),
            Step::CodeExecution => Some(2),
            Step::CredentialTheft => Some(4),
            Step::LateralMovement => Some(5),
            Step::CommandAndControl => Some(6),
            Step::Other => None,
        }
    }
}

/// Paths that hold credentials. Reading one is step 4.
const SECRET_MARKERS: &[&str] = &[
    "/var/run/secrets/",
    "/run/secrets/",
    "/.aws/",
    "/.kube/config",
    "/.config/gcloud/",
    "/.azure/",
    "/etc/shadow",
    "/.ssh/",
    "/.docker/config.json",
];

/// Picks the step a drifting action belongs to.
pub fn classify_action(action: &Action) -> Step {
    match action {
        Action::ProcessStart { .. } => Step::CodeExecution,
        Action::FileOpen { path } if is_secret(path) => Step::CredentialTheft,
        Action::FileOpen { .. } => Step::Entry,
        Action::NetConnect { addr, .. } => match classify(addr) {
            AddrClass::Metadata => Step::CredentialTheft,
            AddrClass::Private => Step::LateralMovement,
            AddrClass::Public => Step::CommandAndControl,
            AddrClass::Loopback | AddrClass::Other => Step::Other,
        },
        Action::Unknown { .. } => Step::Other,
    }
}

fn is_secret(path: &str) -> bool {
    SECRET_MARKERS.iter().any(|m| path.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(addr: &str) -> Action {
        Action::NetConnect {
            addr: addr.into(),
            port: 80,
        }
    }

    #[test]
    fn steps_for_each_kind() {
        let sh = Action::ProcessStart {
            binary: "/bin/sh".into(),
            parent: "/p".into(),
        };
        assert_eq!(classify_action(&sh), Step::CodeExecution);
        let token = Action::FileOpen {
            path: "/var/run/secrets/kubernetes.io/serviceaccount/token".into(),
        };
        assert_eq!(classify_action(&token), Step::CredentialTheft);
        let aws = Action::FileOpen {
            path: "/root/.aws/credentials".into(),
        };
        assert_eq!(classify_action(&aws), Step::CredentialTheft);
        assert_eq!(
            classify_action(&Action::FileOpen {
                path: "/etc/x".into()
            }),
            Step::Entry
        );
        assert_eq!(
            classify_action(&net("169.254.169.254")),
            Step::CredentialTheft
        );
        assert_eq!(classify_action(&net("10.96.4.4")), Step::LateralMovement);
        assert_eq!(
            classify_action(&net("198.51.100.7")),
            Step::CommandAndControl
        );
        assert_eq!(classify_action(&net("127.0.0.1")), Step::Other);
    }

    #[test]
    fn numbers_match_the_table() {
        assert_eq!(Step::CodeExecution.number(), Some(2));
        assert_eq!(Step::CredentialTheft.number(), Some(4));
        assert_eq!(Step::LateralMovement.number(), Some(5));
        assert_eq!(Step::Other.number(), None);
    }
}
