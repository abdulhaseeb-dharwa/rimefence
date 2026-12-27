//! The replay gate passes on the lab recordings and fails when it should.

use std::path::{Path, PathBuf};
use std::process::Command;

fn recorded() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/recorded")
}

fn replay(scenario: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rimefence"))
        .args(["replay", scenario.to_str().expect("utf-8"), "--check-gate"])
        .output()
        .expect("run rimefence")
}

#[test]
fn gate_passes_on_lab_recordings() {
    let out = replay(&recorded().join("replay.json"));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("gate passed"));
}

#[test]
fn gate_fails_when_an_attack_run_is_benign() {
    let base = recorded();
    let text = std::fs::read_to_string(base.join("replay.json")).expect("scenario");
    let mut sc: serde_json::Value = serde_json::from_str(&text).expect("json");
    sc["attack_runs"] = serde_json::json!(["attack-1.jsonl", "benign-3.jsonl"]);
    let tmp = tempfile::Builder::new()
        .suffix(".json")
        .tempfile_in(&base)
        .expect("temp scenario");
    std::fs::write(tmp.path(), sc.to_string()).expect("write");
    let out = replay(tmp.path());
    assert!(
        !out.status.success(),
        "a benign run must not pass as an attack"
    );
}
