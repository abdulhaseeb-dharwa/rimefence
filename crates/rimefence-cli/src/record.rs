//! `rimefence record` and `rimefence verify-recording`.

use std::io::{BufRead, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use rimefence_sensor::record::{lost_field, write_one};
use rimefence_sensor::tetragon;
use tokio_stream::StreamExt;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = tetragon::DEFAULT_ADDR)]
    pub tetragon: String,
    #[arg(long)]
    pub out: PathBuf,
    /// Stop after this many seconds.
    #[arg(long)]
    pub seconds: u64,
}

/// Saves raw Tetragon events, unmapped, so nothing is lost before decoding.
pub async fn run(args: &Args) -> anyhow::Result<()> {
    let file = std::fs::File::create(&args.out)
        .with_context(|| format!("create {}", args.out.display()))?;
    let mut out = BufWriter::new(file);
    let mut stream = Box::pin(tetragon::events(&args.tetragon).await?);
    let stop = tokio::time::sleep(Duration::from_secs(args.seconds));
    tokio::pin!(stop);
    let mut count = 0u64;
    loop {
        let item = tokio::select! {
            item = stream.next() => item,
            () = &mut stop => None,
        };
        let Some(item) = item else { break };
        write_one(&mut out, &item?)?;
        count += 1;
    }
    out.flush()?;
    println!("recorded {count} events to {}", args.out.display());
    Ok(())
}

/// Checks every line of a recording decodes and re-encodes with no loss.
pub fn verify(path: &Path) -> anyhow::Result<()> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut checked = 0u64;
    for (i, line) in std::io::BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(field) = lost_field(&line).with_context(|| format!("line {}", i + 1))? {
            bail!("line {}: field {field} did not survive decoding", i + 1);
        }
        checked += 1;
    }
    println!("{checked} events decode with no loss");
    Ok(())
}
