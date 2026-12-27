//! Small file helpers: keys, priors and the alert book.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Context;
use rimefence_core::{AlertBook, Prior};

/// Writes a secret readable only by its owner.
pub fn write_secret(path: &Path, text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    writeln!(f, "{text}").context("write secret key")?;
    Ok(())
}

pub fn read_key(path: &Path) -> anyhow::Result<String> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(text.trim().to_string())
}

/// Loads every `*.toml` prior in a directory, keyed by its name.
pub fn load_priors(dir: &Path) -> anyhow::Result<BTreeMap<String, Prior>> {
    let mut priors = BTreeMap::new();
    for path in list(dir, ".toml")? {
        let text = fs::read_to_string(&path)?;
        let prior: Prior =
            toml::from_str(&text).with_context(|| format!("parse prior {}", path.display()))?;
        priors.insert(prior.name.clone(), prior);
    }
    Ok(priors)
}

/// Files in `dir` whose names end in `suffix`, sorted.
pub fn list(dir: &Path, suffix: &str) -> anyhow::Result<Vec<std::path::PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("read {}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().ends_with(suffix))
        .collect();
    out.sort();
    Ok(out)
}

pub fn read_alerts(path: &Path) -> anyhow::Result<AlertBook> {
    if !path.exists() {
        return Ok(AlertBook::default());
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

/// Writes the alert book through a temp file, so readers never see half.
pub fn write_alerts(path: &Path, book: &AlertBook) -> anyhow::Result<()> {
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(book)? + "\n")?;
    fs::rename(&tmp, path).with_context(|| format!("write {}", path.display()))
}
