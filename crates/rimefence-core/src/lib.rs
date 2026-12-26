//! rimefence core: types and decisions with no I/O.
//!
//! The sensor crate turns Tetragon events into [`event::Event`]s; this crate
//! learns profiles from them, checks new events against frozen profiles and
//! pipeline priors, and turns drift into alerts.

pub mod alert;
pub mod detector;
pub mod drift;
pub mod event;
pub mod learn;
pub mod net;
pub mod prior;
pub mod profile;
pub mod seal;
pub mod step;
pub mod workload;

pub use alert::{Alert, AlertBook, Severity};
pub use detector::Detector;
pub use drift::{Drift, Reason};
pub use event::{Action, Event};
pub use prior::Prior;
pub use profile::Profile;
pub use step::Step;
pub use workload::{PodMeta, WorkloadKey};
