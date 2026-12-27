use super::*;
use crate::record::read_all;

const SAMPLE: &str = include_str!("../tests/fixtures/sample.jsonl");

fn mapped() -> Vec<Option<Event>> {
    read_all(SAMPLE.as_bytes())
        .expect("read")
        .iter()
        .map(map)
        .collect()
}

#[test]
fn exec_becomes_process_start() {
    let ev = mapped()[0].clone().expect("exec maps");
    let want = Action::ProcessStart {
        binary: "/usr/local/bin/python3".into(),
        parent: "/usr/bin/tini".into(),
    };
    assert_eq!(ev.action, want);
    assert_eq!(ev.pod, "rimefence-lab/dataset-worker-6f7c9d-x2k8q");
    assert_eq!(ev.prior.as_deref(), Some("dataset-worker"));
    assert_eq!(ev.workload.name, "dataset-worker");
    assert!(ev.workload.image_digest.starts_with("sha256:3f1c9a7b"));
    assert!(ev.time.starts_with("2026-12-26T10:00:00.12"));
}

#[test]
fn file_hook_becomes_file_open() {
    let ev = mapped()[1].clone().expect("kprobe maps");
    assert_eq!(
        ev.action,
        Action::FileOpen {
            path: "/data/in/batch.jsonl".into()
        }
    );
}

#[test]
fn connect_hook_becomes_net_connect() {
    let ev = mapped()[2].clone().expect("kprobe maps");
    assert_eq!(
        ev.action,
        Action::NetConnect {
            addr: "10.96.120.7".into(),
            port: 8080
        }
    );
}

#[test]
fn exits_and_host_processes_are_skipped() {
    let all = mapped();
    assert!(all[3].is_none(), "exit");
    assert!(all[4].is_none(), "host process has no pod");
}

#[test]
fn unmodelled_kinds_are_unknown() {
    let ev = mapped()[5].clone().expect("lsm maps");
    assert_eq!(
        ev.action,
        Action::Unknown {
            name: "process_lsm".into()
        }
    );
}

#[test]
fn unmodelled_kprobe_is_unknown() {
    let line = SAMPLE.lines().nth(1).expect("kprobe line");
    let line = line
        .replace("security_file_permission", "commit_creds")
        .replace(
            r#"{"file_arg":{"path":"/data/in/batch.jsonl","permission":"-rw-r--r--"}},"#,
            "",
        );
    let resp: pb::GetEventsResponse = serde_json::from_str(&line).expect("parse");
    let ev = map(&resp).expect("maps");
    assert_eq!(
        ev.action,
        Action::Unknown {
            name: "kprobe:commit_creds".into()
        }
    );
}
