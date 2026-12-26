//! Pod metadata from Tetragon to the core workload key.
//!
//! Tetragon already resolves each pod's top owner and image, so v0.1 makes
//! no Kubernetes API calls and needs no cluster RBAC of its own.

use rimefence_core::prior::PRIOR_LABEL;
use rimefence_core::workload::{PodMeta, WORKLOAD_LABEL, WorkloadKey, key_for};

use crate::pb;

/// Pod facts the mapper needs.
pub struct PodFacts {
    pub key: WorkloadKey,
    /// `namespace/name`.
    pub pod: String,
    pub prior: Option<String>,
}

/// Reads key, pod name and prior label from Tetragon's pod record.
pub fn facts(pod: &pb::Pod) -> PodFacts {
    let meta = PodMeta {
        namespace: pod.namespace.clone(),
        pod_name: pod.name.clone(),
        workload: pod.workload.clone(),
        workload_kind: pod.workload_kind.clone(),
        image_id: image_id(pod),
        workload_label: pod.pod_labels.get(WORKLOAD_LABEL).cloned(),
    };
    PodFacts {
        key: key_for(&meta),
        pod: format!("{}/{}", pod.namespace, pod.name),
        prior: pod.pod_labels.get(PRIOR_LABEL).cloned(),
    }
}

fn image_id(pod: &pb::Pod) -> String {
    let image = pod.container.as_ref().and_then(|c| c.image.as_ref());
    match image {
        Some(img) if img.id.contains("sha256:") => img.id.clone(),
        Some(img) => img.name.clone(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(labels: &[(&str, &str)]) -> pb::Pod {
        pb::Pod {
            namespace: "lab".into(),
            name: "worker-abc".into(),
            workload: "worker".into(),
            workload_kind: "Deployment".into(),
            pod_labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            container: Some(pb::Container {
                image: Some(pb::Image {
                    id: "docker.io/lab/worker@sha256:abcd".into(),
                    name: "lab/worker:1".into(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn reads_key_pod_and_prior() {
        let f = facts(&pod(&[(PRIOR_LABEL, "dataset-worker")]));
        assert_eq!(f.key.to_string(), "lab/Deployment/worker@sha256:abcd");
        assert_eq!(f.pod, "lab/worker-abc");
        assert_eq!(f.prior.as_deref(), Some("dataset-worker"));
    }

    #[test]
    fn workload_label_wins() {
        let f = facts(&pod(&[(WORKLOAD_LABEL, "ingest")]));
        assert_eq!(
            (f.key.kind.as_str(), f.key.name.as_str()),
            ("Labelled", "ingest")
        );
    }
}
