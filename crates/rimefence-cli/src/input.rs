//! Where events come from: a recording file or Tetragon's live stream.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use rimefence_core::Event;
use rimefence_sensor::{map::map, record::read_all, tetragon};
use tokio_stream::StreamExt;

#[derive(clap::Args, Clone)]
pub struct Source {
    /// Read a JSON-lines recording (Tetragon's export format).
    #[arg(long, conflicts_with = "tetragon")]
    pub events: Option<PathBuf>,
    /// Read live from Tetragon's gRPC address, e.g. http://localhost:54321.
    #[arg(long)]
    pub tetragon: Option<String>,
    /// With --tetragon: stop after this many seconds (default: until Ctrl-C).
    #[arg(long)]
    pub seconds: Option<u64>,
}

/// Every modelled event in a recording.
pub fn from_file(path: &Path) -> anyhow::Result<Vec<Event>> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let raw = read_all(std::io::BufReader::new(file))
        .with_context(|| format!("read {}", path.display()))?;
    Ok(raw.iter().filter_map(map).collect())
}

/// Calls `f` for each event until the source ends, time runs out or Ctrl-C.
pub async fn for_each(
    src: &Source,
    mut f: impl FnMut(Event) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    match (&src.events, &src.tetragon) {
        (Some(path), _) => from_file(path)?.into_iter().try_for_each(f),
        (None, Some(addr)) => {
            let deadline = src
                .seconds
                .map(|s| tokio::time::Instant::now() + Duration::from_secs(s));
            let mut stream = Box::pin(tetragon::events(addr).await?);
            loop {
                let next = tokio::select! {
                    item = stream.next() => item,
                    () = sleep_until(deadline) => None,
                    _ = tokio::signal::ctrl_c() => None,
                };
                let Some(item) = next else { return Ok(()) };
                if let Some(ev) = map(&item?) {
                    f(ev)?;
                }
            }
        }
        (None, None) => bail!("give --events FILE or --tetragon ADDR"),
    }
}

async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}
