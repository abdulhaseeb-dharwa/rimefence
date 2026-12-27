use super::*;
use crate::workload::WorkloadKey;

fn prior() -> Prior {
    Prior {
        name: "dataset-worker".into(),
        description: String::new(),
        never_run: vec!["sh".into(), "bash".into(), "/usr/bin/curl".into()],
        never_open: vec!["/var/run/secrets/**".into()],
        never_connect: vec!["169.254.169.254".into(), "10.0.0.9:22".into()],
        per_run_dirs: vec!["/data/in/".into()],
    }
}

fn shell() -> Action {
    Action::ProcessStart {
        binary: "/bin/sh".into(),
        parent: "/usr/bin/python3".into(),
    }
}

#[test]
fn learned_profile_cannot_add_a_forbidden_shell() {
    let mut p = Profile::new(WorkloadKey::new("lab", "Deployment", "w", "sha256:aa"));
    p.record(&shell());
    p.record(&Action::FileOpen {
        path: "/data/in/a".into(),
    });
    let removed = prior().narrow(&mut p);
    assert_eq!(removed, vec![shell()]);
    assert!(!p.allows(&shell()));
    assert_eq!(p.len(), 1);
}

#[test]
fn forbids_by_basename_path_prefix_and_address() {
    let pr = prior();
    assert!(pr.forbids(&shell()).is_some());
    let curl = Action::ProcessStart {
        binary: "/usr/bin/curl".into(),
        parent: "/x".into(),
    };
    assert!(pr.forbids(&curl).is_some());
    let token = "/var/run/secrets/kubernetes.io/serviceaccount/token";
    assert!(
        pr.forbids(&Action::FileOpen { path: token.into() })
            .is_some()
    );
    let meta = Action::NetConnect {
        addr: "169.254.169.254".into(),
        port: 80,
    };
    assert!(pr.forbids(&meta).is_some());
    let ssh = Action::NetConnect {
        addr: "10.0.0.9".into(),
        port: 22,
    };
    assert!(pr.forbids(&ssh).is_some());
}

#[test]
fn allows_what_it_does_not_name() {
    let pr = prior();
    let py = Action::ProcessStart {
        binary: "/usr/bin/python3".into(),
        parent: "/tini".into(),
    };
    assert_eq!(pr.forbids(&py), None);
    let shasum = Action::ProcessStart {
        binary: "/usr/bin/shasum".into(),
        parent: "/x".into(),
    };
    assert_eq!(pr.forbids(&shasum), None, "basename must match whole name");
    let web = Action::NetConnect {
        addr: "10.0.0.9".into(),
        port: 443,
    };
    assert_eq!(pr.forbids(&web), None);
}

#[test]
fn rule_text_names_the_prior() {
    let rule = prior().forbids(&shell()).expect("forbidden");
    assert_eq!(rule, "dataset-worker: never_run sh");
}

#[test]
fn per_run_files_generalize_to_their_dir() {
    let pr = prior();
    let file = |p: &str| Action::FileOpen { path: p.into() };
    assert_eq!(
        pr.generalize(&file("/data/in/b-17.jsonl")),
        file("/data/in/**")
    );
    assert_eq!(pr.generalize(&file("/data/inner/x")), file("/data/inner/x"));
    assert_eq!(pr.generalize(&shell()), shell());
}
