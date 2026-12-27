use super::*;

fn pod(name: &str, workload: &str, kind: &str, image: &str) -> PodMeta {
    PodMeta {
        namespace: "lab".into(),
        pod_name: name.into(),
        workload: workload.into(),
        workload_kind: kind.into(),
        image_id: image.into(),
        workload_label: None,
    }
}

const IMG_A: &str = "docker.io/lab/worker@sha256:aaaa1111";
const IMG_B: &str = "docker.io/lab/worker@sha256:bbbb2222";

#[test]
fn two_replicas_share_a_key() {
    let a = key_for(&pod("worker-7d9f-abcde", "worker", "Deployment", IMG_A));
    let b = key_for(&pod("worker-7d9f-fghij", "worker", "Deployment", IMG_A));
    assert_eq!(a, b);
}

#[test]
fn new_image_gets_new_key() {
    let a = key_for(&pod("worker-1", "worker", "Deployment", IMG_A));
    let b = key_for(&pod("worker-2", "worker", "Deployment", IMG_B));
    assert_ne!(a, b);
    assert_eq!(b.image_digest, "sha256:bbbb2222");
}

#[test]
fn cronjob_runs_share_a_key() {
    let a = key_for(&pod("p1", "nightly-ingest-29011440", "Job", IMG_A));
    let b = key_for(&pod("p2", "nightly-ingest-29012880", "Job", IMG_A));
    assert_eq!(a, b);
    assert_eq!(a.kind, "CronJob");
    assert_eq!(a.name, "nightly-ingest");
}

#[test]
fn label_overrides_job_name() {
    let mut p = pod("p1", "ingest-run-x7k2", "Job", IMG_A);
    p.workload_label = Some("ingest".into());
    let k = key_for(&p);
    assert_eq!((k.kind.as_str(), k.name.as_str()), ("Labelled", "ingest"));
}

#[test]
fn bare_pod_uses_pod_name() {
    let k = key_for(&pod("debug", "", "", IMG_A));
    assert_eq!((k.kind.as_str(), k.name.as_str()), ("Pod", "debug"));
}

#[test]
fn digest_handles_plain_and_empty_ids() {
    assert_eq!(digest_of("sha256:cc"), "sha256:cc");
    assert_eq!(digest_of(""), "unknown");
    assert_eq!(digest_of("local-image"), "local-image");
}

#[test]
fn file_stem_is_safe() {
    let k = WorkloadKey::new("lab", "Deployment", "Worker.v2", "sha256:0123456789abcdef");
    assert_eq!(k.file_stem(), "lab_deployment_worker-v2_0123456789ab");
}
