//! rimefence sensor: Tetragon events in, core events out.

pub mod kube;
pub mod map;
pub mod record;
pub mod tetragon;

/// Tetragon's API types, generated at build time from `proto/tetragon`.
#[allow(clippy::all, clippy::pedantic, missing_docs)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/tetragon.rs"));
    include!(concat!(env!("OUT_DIR"), "/tetragon.serde.rs"));
}
