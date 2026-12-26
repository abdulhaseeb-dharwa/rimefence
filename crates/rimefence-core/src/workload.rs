//! Workload key: which profile an event belongs to.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Pod label that overrides the workload name, for Jobs with per-run names.
pub const WORKLOAD_LABEL: &str = "rimefence.io/workload";

/// A Deployment or Job template plus the image digest it runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WorkloadKey {
    pub namespace: String,
    pub kind: String,
    pub name: String,
    pub image_digest: String,
}

impl WorkloadKey {
    pub fn new(namespace: &str, kind: &str, name: &str, image_digest: &str) -> Self {
        Self {
            namespace: namespace.into(),
            kind: kind.into(),
            name: name.into(),
            image_digest: image_digest.into(),
        }
    }

    /// A file-name-safe form, used to name profile files.
    pub fn file_stem(&self) -> String {
        let digest = self.image_digest.trim_start_matches("sha256:");
        let short = &digest[..digest.len().min(12)];
        let raw = format!("{}_{}_{}_{}", self.namespace, self.kind, self.name, short);
        raw.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .to_lowercase()
    }
}

impl fmt::Display for WorkloadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}@{}",
            self.namespace, self.kind, self.name, self.image_digest
        )
    }
}

/// Pod facts the sensor knows, enough to derive a key.
#[derive(Debug, Clone, Default)]
pub struct PodMeta {
    pub namespace: String,
    pub pod_name: String,
    pub workload: String,
    pub workload_kind: String,
    pub image_id: String,
    pub workload_label: Option<String>,
}

/// Derives the workload key for a pod.
pub fn key_for(pod: &PodMeta) -> WorkloadKey {
    let (kind, name) = owner(pod);
    WorkloadKey::new(&pod.namespace, &kind, &name, &digest_of(&pod.image_id))
}

fn owner(pod: &PodMeta) -> (String, String) {
    if let Some(name) = pod.workload_label.as_deref().filter(|n| !n.is_empty()) {
        return ("Labelled".into(), name.into());
    }
    if pod.workload.is_empty() {
        return ("Pod".into(), pod.pod_name.clone());
    }
    if pod.workload_kind == "Job" {
        if let Some(base) = cron_base(&pod.workload) {
            return ("CronJob".into(), base.into());
        }
    }
    (pod.workload_kind.clone(), pod.workload.clone())
}

/// CronJob runs are named `<cronjob>-<schedule time>`; strip the time.
fn cron_base(job: &str) -> Option<&str> {
    let (base, suffix) = job.rsplit_once('-')?;
    let is_time = suffix.len() >= 8 && suffix.chars().all(|c| c.is_ascii_digit());
    is_time.then_some(base)
}

/// Pulls `sha256:...` out of an image id like `repo@sha256:...`.
pub fn digest_of(image_id: &str) -> String {
    match image_id.find("sha256:") {
        Some(i) => image_id[i..].to_string(),
        None if image_id.is_empty() => "unknown".into(),
        None => image_id.to_string(),
    }
}

#[cfg(test)]
#[path = "workload_tests.rs"]
mod tests;
