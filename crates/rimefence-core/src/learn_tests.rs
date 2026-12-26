use super::*;
use crate::event::Action;

fn key() -> WorkloadKey {
    WorkloadKey::new("lab", "Deployment", "worker", "sha256:aa")
}

fn ev(action: Action) -> Event {
    Event {
        time: "t".into(),
        workload: key(),
        pod: "lab/worker-1".into(),
        prior: Some("dataset-worker".into()),
        action,
    }
}

/// A clean run: the same work every time, plus the run's own input file
/// on the first few runs, the way a real batch job warms up.
fn clean_run(n: u32) -> Vec<Event> {
    let mut run = vec![
        ev(Action::ProcessStart {
            binary: "/usr/bin/python3".into(),
            parent: "/tini".into(),
        }),
        ev(Action::FileOpen {
            path: "/data/in/batch.jsonl".into(),
        }),
        ev(Action::NetConnect {
            addr: "10.96.0.20".into(),
            port: 8080,
        }),
    ];
    if n <= 3 {
        run.push(ev(Action::FileOpen {
            path: format!("/etc/warmup-{n}"),
        }));
    }
    run
}

#[test]
fn eighth_clean_run_adds_nothing() {
    let mut drafts = BTreeMap::new();
    for n in 1..=CLEAN_RUNS_TO_FREEZE {
        learn_run(&mut drafts, &BTreeMap::new(), &clean_run(n));
    }
    let before = drafts[&key()].clone();
    assert!(ready(&before));
    let summary = learn_run(
        &mut drafts,
        &BTreeMap::new(),
        &clean_run(CLEAN_RUNS_TO_FREEZE + 1),
    );
    assert_eq!(summary[0].added, 0);
    assert_eq!(drafts[&key()].len(), before.len());
}

#[test]
fn not_ready_before_seven_runs() {
    let mut drafts = BTreeMap::new();
    for n in 1..CLEAN_RUNS_TO_FREEZE {
        learn_run(&mut drafts, &BTreeMap::new(), &clean_run(n));
    }
    assert!(!ready(&drafts[&key()]));
}

#[test]
fn run_count_bumps_once_per_run_and_prior_is_kept() {
    let mut drafts = BTreeMap::new();
    let summary = learn_run(&mut drafts, &BTreeMap::new(), &clean_run(1));
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0].clean_runs, 1);
    assert_eq!(summary[0].added, 4);
    assert_eq!(drafts[&key()].prior.as_deref(), Some("dataset-worker"));
}

#[test]
fn freeze_narrows_and_bumps_version() {
    let mut drafts = BTreeMap::new();
    let mut run = clean_run(1);
    let shell = Action::ProcessStart {
        binary: "/bin/sh".into(),
        parent: "/usr/bin/python3".into(),
    };
    run.push(ev(shell.clone()));
    learn_run(&mut drafts, &BTreeMap::new(), &run);
    let prior: Prior = serde_json::from_str(r#"{"name":"dw","never_run":["sh"]}"#).expect("prior");
    let (frozen, removed) = freeze(&drafts[&key()], Some(&prior), 2);
    assert_eq!(removed, vec![shell.clone()]);
    assert_eq!(frozen.version, 3);
    assert!(!frozen.allows(&shell));
}

#[test]
fn per_run_input_names_do_not_grow_the_profile() {
    let prior: Prior =
        serde_json::from_str(r#"{"name":"dataset-worker","per_run_dirs":["/data/in"]}"#)
            .expect("prior");
    let priors: BTreeMap<String, Prior> = [(prior.name.clone(), prior)].into_iter().collect();
    let mut drafts = BTreeMap::new();
    for n in 1..=3 {
        let run = vec![ev(Action::FileOpen {
            path: format!("/data/in/batch-{n}.jsonl"),
        })];
        let s = learn_run(&mut drafts, &priors, &run);
        assert_eq!(s[0].added, usize::from(n == 1));
    }
    assert!(drafts[&key()].files.contains("/data/in/**"));
}
