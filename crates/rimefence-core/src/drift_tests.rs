use super::*;
use crate::workload::WorkloadKey;

fn ev(action: Action) -> Event {
    Event {
        time: "t".into(),
        workload: WorkloadKey::new("lab", "Deployment", "w", "sha256:aa"),
        pod: "lab/w-1".into(),
        prior: None,
        action,
    }
}

fn proc_(binary: &str) -> Action {
    Action::ProcessStart {
        binary: binary.into(),
        parent: "/tini".into(),
    }
}

fn file(path: &str) -> Action {
    Action::FileOpen { path: path.into() }
}

fn net(addr: &str, port: u16) -> Action {
    Action::NetConnect {
        addr: addr.into(),
        port,
    }
}

fn profile() -> Profile {
    let mut p = Profile::new(ev(file("/x")).workload);
    p.record(&proc_("/usr/bin/python3"));
    p.record(&file("/data/in/a"));
    p.record(&net("10.96.0.20", 8080));
    p
}

fn prior() -> Prior {
    serde_json::from_str(r#"{"name":"dw","never_run":["python3"]}"#).expect("prior")
}

fn verdict(action: Action) -> Option<Reason> {
    check(Some(&profile()), None, &ev(action)).map(|d| d.reason)
}

#[test]
fn process_allowed_and_denied() {
    assert_eq!(verdict(proc_("/usr/bin/python3")), None);
    assert_eq!(verdict(proc_("/bin/sh")), Some(Reason::NotInProfile));
}

#[test]
fn file_allowed_and_denied() {
    assert_eq!(verdict(file("/data/in/a")), None);
    assert_eq!(
        verdict(file("/var/run/secrets/token")),
        Some(Reason::NotInProfile)
    );
}

#[test]
fn connect_allowed_and_denied() {
    assert_eq!(verdict(net("10.96.0.20", 8080)), None);
    assert_eq!(verdict(net("10.96.0.20", 22)), Some(Reason::NotInProfile));
}

#[test]
fn unknown_kind_is_always_drift() {
    let unknown = Action::Unknown {
        name: "process_lsm".into(),
    };
    assert_eq!(verdict(unknown.clone()), Some(Reason::UnknownKind));
    assert_eq!(
        check(None, None, &ev(unknown)).map(|d| d.reason),
        Some(Reason::UnknownKind)
    );
}

#[test]
fn prior_beats_profile() {
    let d = check(
        Some(&profile()),
        Some(&prior()),
        &ev(proc_("/usr/bin/python3")),
    );
    let rule = "dw: never_run python3".to_string();
    assert_eq!(d.map(|d| d.reason), Some(Reason::ForbiddenByPrior { rule }));
}

#[test]
fn learning_workload_only_alerts_on_prior() {
    assert_eq!(check(None, None, &ev(proc_("/bin/sh"))), None);
    assert!(check(None, Some(&prior()), &ev(proc_("/usr/bin/python3"))).is_some());
}
