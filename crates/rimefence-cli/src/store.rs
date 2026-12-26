//! Profile files: drafts, and frozen profiles with detached signatures.
//!
//! A frozen profile is `<stem>.profile.json` plus `<stem>.profile.sig`, an
//! ed25519 signature over the exact file bytes, so any change is rejected.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use rimefence_core::seal;
use rimefence_core::{Profile, WorkloadKey};

use crate::files::list;

const DRAFT: &str = ".draft.json";
const FROZEN: &str = ".profile.json";

pub type Profiles = BTreeMap<WorkloadKey, Profile>;

pub fn profile_bytes(p: &Profile) -> anyhow::Result<Vec<u8>> {
    Ok((serde_json::to_string_pretty(p)? + "\n").into_bytes())
}

pub fn read_drafts(dir: &Path) -> anyhow::Result<Profiles> {
    let mut out = Profiles::new();
    for path in list(dir, DRAFT)? {
        let p: Profile = parse(&fs::read(&path)?, &path)?;
        out.insert(p.workload.clone(), p);
    }
    Ok(out)
}

pub fn write_draft(dir: &Path, p: &Profile) -> anyhow::Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}{DRAFT}", p.workload.file_stem()));
    fs::write(&path, profile_bytes(p)?).with_context(|| format!("write {}", path.display()))
}

/// Writes a frozen profile and its signature. Returns the profile path.
pub fn write_frozen(dir: &Path, p: &Profile, secret_hex: &str) -> anyhow::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let bytes = profile_bytes(p)?;
    let sig = seal::sign(secret_hex, &bytes).context("sign profile")?;
    let path = dir.join(format!("{}{FROZEN}", p.workload.file_stem()));
    fs::write(&path, &bytes)?;
    fs::write(sig_path(&path), sig)?;
    Ok(path)
}

/// Loads every frozen profile. Fails on the first missing or bad signature:
/// the watcher must not start on a profile it cannot trust.
pub fn load_frozen(dir: &Path, trusted_public: &str) -> anyhow::Result<Profiles> {
    let mut out = Profiles::new();
    for path in list(dir, FROZEN)? {
        let bytes = fs::read(&path)?;
        let sig_file = sig_path(&path);
        let Ok(sig) = fs::read_to_string(&sig_file) else {
            bail!("{} has no signature file", path.display());
        };
        seal::verify(trusted_public, &bytes, &sig)
            .with_context(|| format!("{} failed its signature check", path.display()))?;
        let p = parse(&bytes, &path)?;
        if out.insert(p.workload.clone(), p).is_some() {
            bail!("{} repeats a workload already loaded", path.display());
        }
    }
    Ok(out)
}

/// Highest frozen version per workload, read without trusting signatures.
pub fn frozen_versions(dir: &Path) -> anyhow::Result<BTreeMap<WorkloadKey, u32>> {
    let mut out = BTreeMap::new();
    for path in list(dir, FROZEN)? {
        let p: Profile = parse(&fs::read(&path)?, &path)?;
        out.insert(p.workload, p.version);
    }
    Ok(out)
}

fn sig_path(profile: &Path) -> PathBuf {
    profile.with_extension("sig")
}

fn parse(bytes: &[u8], path: &Path) -> anyhow::Result<Profile> {
    let p: Profile =
        serde_json::from_slice(bytes).with_context(|| format!("parse {}", path.display()))?;
    if p.format != rimefence_core::profile::FORMAT {
        bail!(
            "{}: unsupported profile format {}",
            path.display(),
            p.format
        );
    }
    Ok(p)
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
