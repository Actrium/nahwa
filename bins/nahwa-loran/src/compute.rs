//! Explicit public-data Test composition. The signer remains inside Loran.
use actr_protocol::uri::parse_realm_name;
use anyhow::{Context, Result, ensure};
use issuer::{
    app_profile::{AppProfiles, ProviderEndpoints},
    signer_client_wrapper::SignerClientWrapper,
};
use signer::GrpcClientConfig;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

pub(super) async fn authority(
    config: &Path,
    realm: &str,
    signer_endpoint: &str,
) -> Result<(AppProfiles, [u8; 32])> {
    let audience = parse_realm_name(realm)?.domain().to_owned();
    let provider = fs::read_to_string(std::env::current_dir()?.join("provider"))?;
    ensure!(provider.trim() == audience, "unapproved Realm provider");
    let meta = fs::metadata(config)?;
    ensure!(
        meta.is_file() && meta.len() <= 64 * 1024,
        "unsafe local Signer configuration"
    );
    let cfg: toml::Value = toml::from_str(&fs::read_to_string(config)?)
        .map_err(|_| anyhow::anyhow!("invalid Signer configuration"))?;
    let psk = cfg
        .get("loran_shared_key")
        .and_then(toml::Value::as_str)
        .filter(|s| (32..=4096).contains(&s.len()))
        .context("missing Signer policy")?;
    let signer = SignerClientWrapper::new(GrpcClientConfig {
        endpoint: signer_endpoint.into(),
        loran_shared_key: psk.to_owned(),
        timeout_seconds: 5,
        enable_tls: false,
        tls_domain: None,
        ca_cert: None,
        client_cert: None,
        client_key: None,
    });
    let (_, public) = signer
        .ensure_named_key(&format!("realm-verifier:{realm}"))
        .await?;
    let profiles = AppProfiles::new(
        ProviderEndpoints {
            provider_id: audience.clone(),
            issuer_url: format!("https://{audience}/issuer"),
            signaling: vec![],
            ice: vec![],
            apps_base: format!("https://{audience}/actr/apps/"),
        },
        signer,
        600,
        std::env::current_dir()?.join("records"),
    );
    profiles.ensure_signing_keys().await?;
    Ok((profiles, public))
}

use crate::hardware::Hardware;
use actr_protocol::{
    app_profile::jcs,
    signed_json,
    verifier::{compute::execution::Deployment, hash_bytes},
};
use asp_protocol::{authorization::DirectDeploymentApproval, local::SignedRelease};
use ed25519_dalek::VerifyingKey;
use loran_asp::store::Store;
use loran_server::service::http::attestation::{
    live::{self, DeploymentAuthorization, Settings},
    provider::{Measurements, Policy, launch_digest},
};
use nahwa_appraiser::{Config, PinnedFile};
use nahwa_evidence::{hex_bytes, profile::cloud_h20};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::{sync::Arc, time::Duration};

mod approved_release;
use crate::release_baseline::TrustBinding;

#[derive(Deserialize, Serialize)]
struct Reference {
    mrtd: String,
    rtmrs: [String; 4],
    ccel_digest: String,
    uki_pe_sha384: String,
    kernel_pe_sha384: String,
    load_options_sha384: String,
    initrd_sha384: String,
    service_td: String,
    device_digest: String,
}

#[derive(Deserialize)]
struct Endorsements {
    model: String,
    driver: String,
    vbios: String,
    cli_sha256: String,
    lib_sha256: String,
    collateral_origin: String,
    #[serde(default)]
    allow_unknown_accelerator_expiry: Option<bool>,
    #[serde(default)]
    development_deployment: Option<String>,
    #[serde(default)]
    missing_expiry_deployment: Option<String>,
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>> {
    let path = dir.join(name);
    let meta = fs::metadata(&path)?;
    ensure!(
        meta.is_file() && (1..=512 * 1024).contains(&meta.len()),
        "untrusted verification input"
    );
    Ok(fs::read(path)?)
}
fn json<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> Result<T> {
    Ok(serde_json::from_value(signed_json::parse(&read(
        dir, name,
    )?)?)?)
}

pub(super) async fn serve(
    config: &Path,
    dir: &Path,
    vendor: &Path,
    operator: Option<&str>,
    fresh_asp_profile_sha256: Option<&str>,
    asp_audience: &str,
    release_baseline: Option<(PathBuf, u64)>,
    signer_endpoint: &str,
    asp_store: Option<&Path>,
    listen_port: u16,
) -> Result<()> {
    let root = std::env::current_dir()?;
    let authority_dir = root.parent().context("missing Test service")?;
    ensure!(dir.is_dir(), "unexpected Test service layout");
    let deployment: Deployment = json(dir, "deployment.json")?;
    let (authorization, trust) = match (operator, fresh_asp_profile_sha256) {
        (Some(operator), None) => {
            let operator = VerifyingKey::from_bytes(&hex_bytes(operator)?)?;
            let signature = read(dir, "deployment.sig")?;
            deployment.verify(&operator, &signature, actr_protocol::verifier::now_ms())
                .map_err(anyhow::Error::msg)?;
            let trust = TrustBinding::Operator(operator);
            let authorization = DeploymentAuthorization::Operator {
                operator: Box::new(operator), deployment_signature: signature.as_slice().try_into()?,
                release: Box::new(json::<SignedRelease>(dir, "approval.json")?),
            };
            (authorization, trust)
        }
        (None, Some(profile_digest)) => {
            let profile_sha256 = hex_bytes(profile_digest)?;
            let approval: DirectDeploymentApproval = json(dir, "direct-approval.json")?;
            ensure!(
                approval.deployment == deployment
                    && profile_sha256 != [0; 32]
                    && release_baseline.is_some()
                    && approval.release.audience == asp_audience,
                "unapproved direct Test deployment"
            );
            (DeploymentAuthorization::DirectTest { approval: Box::new(approval), bootstrap_profile_sha256: profile_sha256 },
             TrustBinding::FreshAsp { profile_sha256 })
        }
        _ => anyhow::bail!("select exactly one deployment authority"),
    };
    let reference: Reference = json(dir, "reference.json")?;
    let endorsements: Endorsements = json(dir, "endorsements.json")?;
    ensure!(
        hash_bytes(jcs(&serde_json::json!(reference)).as_bytes()) == deployment.reference,
        "different measured reference"
    );
    let profile = read(dir, "profile.json")?;
    let (profiles, public) = authority(config, &deployment.realm, signer_endpoint).await?;
    ensure!(
        deployment.verifier == public,
        "unexpected verifier identity"
    );
    let development = endorsements.development_deployment.is_some()
        || endorsements.allow_unknown_accelerator_expiry == Some(true);
    let allow_unknown_accelerator_expiry = endorsements
        .allow_unknown_accelerator_expiry
        .unwrap_or_else(|| {
            endorsements.development_deployment.is_some()
                || endorsements.missing_expiry_deployment.is_some()
        });
    let policy = Policy {
        pool_id: deployment.pool,
        realm: deployment.realm.clone(),
        service_id: deployment.service,
        profile_sequence: deployment.profile_sequence,
        deployment_digest: deployment.digest().map_err(anyhow::Error::msg)?,
        release_digest: deployment.release,
        profile: cloud_h20(deployment.reference),
        measurements: Measurements {
            launch: launch_digest(
                &reference.mrtd,
                &reference.rtmrs,
                Some(&reference.service_td),
            )?,
            device: hex_bytes(&reference.device_digest)?,
            model: endorsements.model,
            driver: endorsements.driver,
            firmware: endorsements.vbios,
        },
        boot_digest: hex_bytes(&reference.ccel_digest)?,
        // NVAT authenticates all three chains, but exposes no OCSP nextUpdate.
        allow_unknown_accelerator_expiry,
    };
    let baseline = release_baseline
        .map(|(directory, minimum)| {
            ensure!(
                !directory.starts_with(dir),
                "the verifier baseline must be independent of the operator deployment"
            );
            approved_release::Authority::new(
                &directory,
                minimum,
                trust,
                &deployment,
                &reference,
                &policy,
            )
            .map(Arc::new)
        })
        .transpose()?;
    let appraisal = root.join("appraisal");
    match fs::DirBuilder::new().mode(0o700).create(&appraisal) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let provider = Arc::new(Hardware::new(
        Config {
            nvattest: PinnedFile {
                path: vendor.join("bin/nvattest"),
                sha256: hex_bytes(&endorsements.cli_sha256)?,
            },
            libnvat: PinnedFile {
                path: vendor.join("lib/x86_64-linux-gnu/libnvat.so.2"),
                sha256: hex_bytes(&endorsements.lib_sha256)?,
            },
            service_td: Some(hex_bytes(&reference.service_td)?),
            work_dir: appraisal,
            pccs_url: endorsements.collateral_origin,
        },
        deployment.reference,
        [
            hex_bytes(&reference.uki_pe_sha384)?,
            hex_bytes(&reference.kernel_pe_sha384)?,
            hex_bytes(&reference.load_options_sha384)?,
            hex_bytes(&reference.initrd_sha384)?,
        ],
    )?);
    let conn = |path: &Path| {
        SqliteConnectOptions::new()
            .filename(path)
            .busy_timeout(Duration::from_secs(3))
    };
    let pool = || {
        SqlitePoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(5))
    };
    let identities = pool()
        .connect_with(conn(&authority_dir.join("state/loran.db")).read_only(true))
        .await?;
    let asp_path = asp_store
        .map(Path::to_path_buf)
        .unwrap_or_else(|| authority_dir.join("state/asp/asp.sqlite3"));
    ensure!(fs::metadata(&asp_path)?.is_file(), "missing ASP state");
    let asp = Arc::new(Store::open_existing(&asp_path)?);
    let settings = Settings {
        asp_audience: asp_audience.to_owned(),
        deployment,
        authorization,
        profile,
        policy,
        profiles,
        provider,
        asp,
        identities,
        allow_development_credentials: development,
    };
    let router = match baseline {
        Some(authority) => live::router_with_baseline(settings, authority).await?,
        None => live::router(settings).await?,
    };
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", listen_port)).await?;
    eprintln!("Test compute authority listening");
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            stop.recv().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endorsements_accepts_unknown_fields_and_decouples_expiry_from_digest() -> Result<()> {
        let legacy: Endorsements = serde_json::from_value(serde_json::json!({
            "model": "H20",
            "driver": "580.178.04",
            "vbios": "96.00.89.00.01",
            "cli_sha256": "11".repeat(32),
            "lib_sha256": "22".repeat(32),
            "collateral_origin": "https://pccs.local",
            "development_deployment": "old-digest",
            "missing_expiry_deployment": "old-digest",
            "extra_note": "ignored"
        }))?;
        assert!(
            legacy
                .allow_unknown_accelerator_expiry
                .unwrap_or_else(|| legacy.development_deployment.is_some()
                    || legacy.missing_expiry_deployment.is_some())
        );

        let explicit: Endorsements = serde_json::from_value(serde_json::json!({
            "model": "H20",
            "driver": "580.178.04",
            "vbios": "96.00.89.00.01",
            "cli_sha256": "11".repeat(32),
            "lib_sha256": "22".repeat(32),
            "collateral_origin": "https://pccs.local",
            "allow_unknown_accelerator_expiry": true
        }))?;
        assert_eq!(explicit.allow_unknown_accelerator_expiry, Some(true));
        Ok(())
    }
}
