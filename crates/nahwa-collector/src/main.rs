//! Emit a single bound evidence frame for the measured launcher.
use anyhow::{Context, Result, ensure};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    ensure!(
        args.next().as_deref() == Some("--bound"),
        "a bound challenge is required"
    );
    let mut digest = || nahwa_evidence::hex_bytes::<32>(&args.next().context("expected digest")?);
    let context = digest()?;
    let reference = digest()?;
    let profile = digest()?;
    let cli = args.next().unwrap_or_else(|| nvattest::NVATTEST.to_owned());
    ensure!(args.next().is_none(), "unexpected collector argument");
    let evidence = nahwa_collector::collect_bound(context, reference, profile, &cli).await?;
    std::io::Write::write_all(&mut std::io::stdout().lock(), evidence.encode())?;
    Ok(())
}
