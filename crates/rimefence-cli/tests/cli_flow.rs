//! End to end through the binary: keygen, learn, freeze, watch, alerts.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn lab() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/recorded")
}

fn priors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../priors")
}

fn rf(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rimefence"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run rimefence")
}

fn ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn path(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

/// Learns 7 benign runs and freezes them in `dir`.
fn learned(dir: &Path) {
    ok(&rf(dir, &["keygen", "--out", "keys"]));
    let pri = priors();
    for n in 1..=7 {
        let ev = lab().join(format!("benign-{n}.jsonl"));
        ok(&rf(
            dir,
            &["learn", "--events", path(&ev), "--priors", path(&pri)],
        ));
    }
    let out = ok(&rf(
        dir,
        &[
            "freeze",
            "--key",
            "keys/rimefence.key",
            "--priors",
            path(&pri),
        ],
    ));
    assert_eq!(out.matches("froze v1").count(), 3, "{out}");
}

fn watch(dir: &Path, events: &str) -> Output {
    let ev = lab().join(events);
    let pri = priors();
    rf(
        dir,
        &[
            "watch",
            "--events",
            path(&ev),
            "--trust",
            "keys/rimefence.pub",
            "--priors",
            path(&pri),
        ],
    )
}

#[test]
fn attack_is_caught_and_holdout_is_silent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    learned(tmp.path());
    ok(&watch(tmp.path(), "holdout.jsonl"));
    assert_eq!(
        ok(&rf(tmp.path(), &["alerts"])),
        "",
        "holdout run must be silent"
    );
    ok(&watch(tmp.path(), "attack-1.jsonl"));
    let table = ok(&rf(tmp.path(), &["alerts", "--expect-steps", "2,4,5"]));
    assert!(table.contains("ran /bin/sh"), "{table}");
}

#[test]
fn watcher_refuses_a_tampered_profile() {
    let tmp = tempfile::tempdir().expect("tempdir");
    learned(tmp.path());
    let profile = std::fs::read_dir(tmp.path().join("profiles"))
        .expect("profiles")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".profile.json"))
        .expect("a profile");
    let mut bytes = std::fs::read(&profile).expect("read");
    bytes.push(b' ');
    std::fs::write(&profile, bytes).expect("tamper");
    let out = watch(tmp.path(), "attack-1.jsonl");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("failed its signature check"));
}

#[test]
fn freeze_waits_for_seven_runs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    ok(&rf(tmp.path(), &["keygen", "--out", "keys"]));
    let ev = lab().join("benign-1.jsonl");
    let pri = priors();
    ok(&rf(
        tmp.path(),
        &["learn", "--events", path(&ev), "--priors", path(&pri)],
    ));
    let out = ok(&rf(
        tmp.path(),
        &[
            "freeze",
            "--key",
            "keys/rimefence.key",
            "--priors",
            path(&pri),
        ],
    ));
    assert_eq!(
        out.matches("1/7 clean runs, not frozen").count(),
        3,
        "{out}"
    );
}
