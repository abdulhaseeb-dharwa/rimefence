//! `rimefence keygen`: a signing key pair for frozen profiles.

use std::path::PathBuf;

use anyhow::Context;
use rimefence_core::seal::keypair_from_seed;

use crate::files;

#[derive(clap::Args)]
pub struct Args {
    /// Directory for `rimefence.key` (secret) and `rimefence.pub`.
    #[arg(long, default_value = ".")]
    pub out: PathBuf,
}

pub fn run(args: &Args) -> anyhow::Result<()> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("random seed: {e}"))?;
    let kp = keypair_from_seed(seed);
    std::fs::create_dir_all(&args.out).context("create key directory")?;
    let secret = args.out.join("rimefence.key");
    let public = args.out.join("rimefence.pub");
    if secret.exists() {
        anyhow::bail!("{} exists; refusing to overwrite a key", secret.display());
    }
    files::write_secret(&secret, &kp.secret_hex)?;
    std::fs::write(&public, format!("{}\n", kp.public_hex)).context("write public key")?;
    println!("secret key: {} (keep it off the cluster)", secret.display());
    println!("public key: {}", public.display());
    Ok(())
}
