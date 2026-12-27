use super::*;

fn key() -> WorkloadKey {
    WorkloadKey::new("lab", "Deployment", "worker", "sha256:aa")
}

#[test]
fn record_then_allows() {
    let mut p = Profile::new(key());
    let a = Action::FileOpen {
        path: "/data/in/a".into(),
    };
    assert!(!p.allows(&a));
    assert!(p.record(&a));
    assert!(p.allows(&a));
    assert!(!p.record(&a), "second record adds nothing");
}

#[test]
fn unknown_is_never_recorded() {
    let mut p = Profile::new(key());
    let a = Action::Unknown {
        name: "process_lsm".into(),
    };
    assert!(!p.record(&a));
    assert!(!p.allows(&a));
    assert!(p.is_empty());
}

#[test]
fn process_rule_needs_same_parent() {
    let mut p = Profile::new(key());
    p.record(&Action::ProcessStart {
        binary: "/usr/bin/python3".into(),
        parent: "/tini".into(),
    });
    let other = Action::ProcessStart {
        binary: "/usr/bin/python3".into(),
        parent: "/bin/sh".into(),
    };
    assert!(!p.allows(&other));
}

#[test]
fn prefix_rules() {
    assert!(path_matches("/data/in/**", "/data/in/x/y"));
    assert!(!path_matches("/data/in/**", "/data/out/x"));
    assert!(!path_matches("/data/in**", "/data/inner"));
    assert!(path_matches("/etc/hosts", "/etc/hosts"));
}

#[test]
fn entries_and_remove_cover_all_kinds() {
    let mut p = Profile::new(key());
    p.record(&Action::ProcessStart {
        binary: "/b".into(),
        parent: "/p".into(),
    });
    p.record(&Action::FileOpen { path: "/f".into() });
    p.record(&Action::NetConnect {
        addr: "10.0.0.1".into(),
        port: 80,
    });
    let entries = p.entries();
    assert_eq!(entries.len(), 3);
    for e in &entries {
        p.remove(e);
    }
    assert!(p.is_empty());
}
