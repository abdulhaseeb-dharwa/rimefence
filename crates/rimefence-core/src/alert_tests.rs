use super::*;
use crate::event::Action;

fn drift(pod: &str, time: &str, action: Action) -> Drift {
    Drift {
        event: Event {
            time: time.into(),
            workload: WorkloadKey::new("lab", "Deployment", "w", "sha256:aa"),
            pod: pod.into(),
            prior: None,
            action,
        },
        reason: Reason::NotInProfile,
    }
}

fn shell() -> Action {
    Action::ProcessStart {
        binary: "/bin/sh".into(),
        parent: "/usr/bin/python3".into(),
    }
}

#[test]
fn each_drift_appears_once() {
    let mut book = AlertBook::default();
    assert!(book.add(drift("lab/w-1", "t1", shell())).is_some());
    assert!(
        book.add(drift("lab/w-2", "t2", shell())).is_none(),
        "repeat folds in"
    );
    let token = Action::FileOpen {
        path: "/var/run/secrets/x/token".into(),
    };
    assert!(book.add(drift("lab/w-1", "t3", token)).is_some());
    assert_eq!(book.len(), 2);
    let sh = book
        .alerts
        .values()
        .find(|a| a.step == Step::CodeExecution)
        .expect("shell");
    assert_eq!(
        (sh.count, sh.first_seen.as_str(), sh.last_seen.as_str()),
        (2, "t1", "t2")
    );
}

#[test]
fn severity_rules() {
    let mut book = AlertBook::default();
    let a = book.add(drift("p", "t", shell())).expect("new").severity;
    assert_eq!(a, Severity::High);
    let lateral = Action::NetConnect {
        addr: "10.96.0.9".into(),
        port: 80,
    };
    let b = book.add(drift("p", "t", lateral)).expect("new").severity;
    assert_eq!(b, Severity::Medium);
    let mut forbidden = drift(
        "p",
        "t",
        Action::FileOpen {
            path: "/etc/x".into(),
        },
    );
    forbidden.reason = Reason::ForbiddenByPrior { rule: "r".into() };
    assert_eq!(book.add(forbidden).expect("new").severity, Severity::High);
}

#[test]
fn steps_caught_are_sorted_and_unique() {
    let mut book = AlertBook::default();
    book.add(drift(
        "p",
        "t",
        Action::NetConnect {
            addr: "10.0.0.1".into(),
            port: 1,
        },
    ));
    book.add(drift("p", "t", shell()));
    book.add(drift(
        "p",
        "t",
        Action::NetConnect {
            addr: "10.0.0.2".into(),
            port: 1,
        },
    ));
    assert_eq!(book.steps_caught(), vec![2, 5]);
}

#[test]
fn alert_json_round_trips() {
    let mut book = AlertBook::default();
    book.add(drift("p", "t", shell()));
    let text = serde_json::to_string(&book).expect("json");
    let back: AlertBook = serde_json::from_str(&text).expect("parse");
    assert_eq!(back, book);
}
