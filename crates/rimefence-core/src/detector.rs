//! Detector: frozen profiles and priors together, one event at a time.

use std::collections::BTreeMap;

use crate::drift::{Drift, check};
use crate::event::Event;
use crate::prior::Prior;
use crate::profile::Profile;
use crate::workload::WorkloadKey;

#[derive(Debug, Clone, Default)]
pub struct Detector {
    pub profiles: BTreeMap<WorkloadKey, Profile>,
    pub priors: BTreeMap<String, Prior>,
}

impl Detector {
    pub fn new(profiles: BTreeMap<WorkloadKey, Profile>, priors: BTreeMap<String, Prior>) -> Self {
        Self { profiles, priors }
    }

    /// Checks one event. The prior named in a frozen (signed) profile wins
    /// over the pod's label, so relabelling a pod can't drop its prior.
    pub fn inspect(&self, event: &Event) -> Option<Drift> {
        let profile = self.profiles.get(&event.workload);
        let prior_name = profile
            .and_then(|p| p.prior.as_ref())
            .or(event.prior.as_ref());
        let prior = prior_name.and_then(|n| self.priors.get(n));
        check(profile, prior, event)
    }

    /// True if this workload has no frozen profile and is still learning.
    pub fn is_learning(&self, workload: &WorkloadKey) -> bool {
        !self.profiles.contains_key(workload)
    }

    /// Priors a profile names that are not loaded. Watching without them
    /// would silently drop rules, so callers refuse to start.
    pub fn missing_priors(&self) -> Vec<String> {
        let mut missing: Vec<String> = self
            .profiles
            .values()
            .filter_map(|p| p.prior.clone())
            .filter(|n| !self.priors.contains_key(n))
            .collect();
        missing.sort();
        missing.dedup();
        missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drift::Reason;
    use crate::event::Action;

    fn key() -> WorkloadKey {
        WorkloadKey::new("lab", "Deployment", "w", "sha256:aa")
    }

    fn shell_event(label: Option<&str>) -> Event {
        Event {
            time: "t".into(),
            workload: key(),
            pod: "lab/w-1".into(),
            prior: label.map(str::to_owned),
            action: Action::ProcessStart {
                binary: "/bin/sh".into(),
                parent: "/py".into(),
            },
        }
    }

    fn detector(profile_prior: Option<&str>) -> Detector {
        let mut profile = Profile::new(key());
        profile.prior = profile_prior.map(str::to_owned);
        profile.record(&shell_event(None).action);
        let prior: Prior =
            serde_json::from_str(r#"{"name":"dw","never_run":["sh"]}"#).expect("prior");
        Detector::new(
            [(key(), profile)].into_iter().collect(),
            [("dw".to_string(), prior)].into_iter().collect(),
        )
    }

    #[test]
    fn signed_prior_wins_over_pod_label() {
        let d = detector(Some("dw")).inspect(&shell_event(Some("other")));
        assert!(matches!(
            d.map(|d| d.reason),
            Some(Reason::ForbiddenByPrior { .. })
        ));
    }

    #[test]
    fn label_prior_used_when_profile_names_none() {
        let d = detector(None);
        assert!(d.inspect(&shell_event(Some("dw"))).is_some());
        assert!(d.inspect(&shell_event(None)).is_none());
    }

    #[test]
    fn missing_priors_are_reported() {
        let mut d = detector(Some("dw"));
        assert!(d.missing_priors().is_empty());
        d.priors.clear();
        assert_eq!(d.missing_priors(), vec!["dw".to_string()]);
        assert!(!d.is_learning(&key()));
    }
}
