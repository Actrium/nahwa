//! Operator tools. Only the live Verifier can issue a compute grant.
use anyhow::{Result, bail};
use nahwa_evidence::{hex_bytes, profile::cloud_h20};
use serde_json::json;

mod evidence;
mod release;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
mod runtime;
#[cfg(target_os = "linux")]
mod spool;

pub async fn run(args: Vec<String>) -> Result<()> {
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        ["runtime", "stage", root, bundle] => {
            let bundle = std::path::Path::new(bundle);
            runtime::stage(root.as_ref(), bundle, &bundle.join("bin/actr"))?
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        ["runtime", "stage", root, bundle, entry] => {
            runtime::stage(root.as_ref(), bundle.as_ref(), entry.as_ref())?
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        ["runtime", "activate", root, manifest] => {
            runtime::activate(root.as_ref(), manifest).await?
        }
        #[cfg(target_os = "linux")]
        ["recover", root, lease] => {
            nahwa_launcher::recover::reconcile(root.as_ref(), lease.as_ref()).await?;
            json!({"released":true,"admission":false})
        }
        #[cfg(target_os = "linux")]
        ["check-spool", root, policy] => spool::check(root.as_ref(), policy.as_ref()).await?,
        ["sign-deployment", document, key, release, out] => release::deployment(
            document.as_ref(),
            key.as_ref(),
            release.as_ref(),
            out.as_ref(),
        )?,
        #[cfg(target_os = "linux")]
        ["inventory", root] => {
            let snapshot = nahwa_launcher::inventory::measure(root.as_ref())?;
            snapshot.plan(root.as_ref())?;
            json!({"inventory":snapshot,"sha256":hex::encode(snapshot.digest())})
        }
        ["approve", document, key, folder] => {
            release::approve(document.as_ref(), key.as_ref(), folder.as_ref())?
        }
        #[cfg(unix)]
        ["policy", spec] => {
            let input = release::read(spec.as_ref(), 65536)?;
            let spec: nahwa_launcher::spec::Workload =
                serde_json::from_value(actr_protocol::signed_json::parse(&input)?)?;
            spec.validate()?;
            print!(
                "{}",
                nahwa_launcher::bundle::policy(&spec.entry, &spec.runtime_dir)?
            );
            return Ok(());
        }
        ["profile", reference] => {
            let profile = cloud_h20(hex_bytes(reference)?);
            let digest = profile.digest().map_err(anyhow::Error::msg)?;
            json!({"profile_sha256": hex::encode(digest)})
        }
        ["evidence", "inspect", context, reference, profile, frame] => {
            evidence::inspect(context, reference, profile, frame)?
        }
        [
            "evidence",
            "verify",
            context,
            reference,
            profile,
            frame,
            config,
        ] => evidence::verify(context, reference, profile, frame, config.as_ref()).await?,
        ["evidence", "audit", operator, directory] => {
            evidence::audit(operator, directory.as_ref())?
        }
        _ => bail!(
            "Usage: actr confidential runtime stage ROOT BUNDLE [ENTRY] | runtime activate ROOT MANIFEST_SHA256 | policy WORKLOAD | profile REFERENCE | evidence inspect CONTEXT REFERENCE PROFILE FRAME_SHA256 <frame | evidence verify CONTEXT REFERENCE PROFILE FRAME_SHA256 CONFIG <frame | evidence audit OPERATOR_PUB_HEX DEPLOYMENT_DIR <receipts.jsonl | approve DOCUMENT KEY FOLDER | sign-deployment DOCUMENT KEY RELEASE OUTPUT | recover ROOT LEASE | inventory ROOT | check-spool ROOT POLICY"
        ),
    };
    println!("{result}");
    Ok(())
}
