//! `rimefence alerts`: shows the alert book.

use std::path::PathBuf;

use anyhow::bail;
use rimefence_core::{Alert, AlertBook};

use crate::files;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "alerts.json")]
    pub alerts: PathBuf,
    /// Print JSON lines instead of a table.
    #[arg(long)]
    pub json: bool,
    /// Fail unless these threat-model steps were caught, e.g. 2,4,5.
    #[arg(long, value_delimiter = ',')]
    pub expect_steps: Vec<u8>,
}

pub fn run(args: &Args) -> anyhow::Result<()> {
    let book = files::read_alerts(&args.alerts)?;
    let mut alerts: Vec<&Alert> = book.alerts.values().collect();
    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.first_seen.cmp(&b.first_seen))
    });
    for a in alerts {
        if args.json {
            println!("{}", serde_json::to_string(a)?);
        } else {
            println!("{}", line(a));
        }
    }
    check_steps(&book, &args.expect_steps)
}

fn line(a: &Alert) -> String {
    let step = a.step.number().map_or("-".to_string(), |n| n.to_string());
    let sev = format!("{:?}", a.severity).to_uppercase();
    format!(
        "{sev:6} step {step} {} {} (x{}) [{}]",
        a.workload, a.summary, a.count, a.id
    )
}

/// Fails with the missing steps listed, so scripts can gate on it.
pub fn check_steps(book: &AlertBook, expect: &[u8]) -> anyhow::Result<()> {
    let caught = book.steps_caught();
    let missing: Vec<String> = expect
        .iter()
        .filter(|s| !caught.contains(s))
        .map(u8::to_string)
        .collect();
    if !missing.is_empty() {
        bail!("steps not caught: {}", missing.join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rimefence_core::{Action, Drift, Event, Reason, WorkloadKey};

    fn book() -> AlertBook {
        let mut b = AlertBook::default();
        b.add(Drift {
            event: Event {
                time: "t".into(),
                workload: WorkloadKey::new("lab", "Deployment", "w", "sha256:aa"),
                pod: "lab/w-1".into(),
                prior: None,
                action: Action::ProcessStart {
                    binary: "/bin/sh".into(),
                    parent: "/py".into(),
                },
            },
            reason: Reason::NotInProfile,
        });
        b
    }

    #[test]
    fn expected_steps_gate() {
        assert!(check_steps(&book(), &[2]).is_ok());
        let err = check_steps(&book(), &[2, 4, 5]).expect_err("4 and 5 missing");
        assert_eq!(err.to_string(), "steps not caught: 4, 5");
    }

    #[test]
    fn table_line_names_step_and_count() {
        let b = book();
        let text = line(b.alerts.values().next().expect("one"));
        assert!(text.starts_with("HIGH   step 2 lab/Deployment/w@sha256:aa"));
        assert!(text.contains("(x1)"));
    }
}
