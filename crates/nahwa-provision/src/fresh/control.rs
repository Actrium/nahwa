//! Privileged fresh-boot requests to the measured ASP mTLS authority.
use super::{Binding, load, placement_digest};
use crate::enrollment::{self, Enrollment};
use anyhow::{Context, Result, ensure};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

use crate::state::POOL;
const MAX_REPLY: usize = 144 * 1024;

#[derive(Debug)]
pub(crate) struct TransientAspError(pub(crate) &'static str);

impl std::fmt::Display for TransientAspError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TransientAspError {}

pub(crate) fn is_transient_asp_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<TransientAspError>())
}

struct BootIdentity {
    pool: Uuid,
    agent: [u8; 32],
    rootfs: [u8; 32],
    host: [u8; 32],
    tls: reqwest::Identity,
}

fn local_identity(root: &Path) -> Result<BootIdentity> {
    let (pool, agent, tls) = enrollment::fresh_tls_identity(root)?;
    let rootfs: [u8; 32] = hex::decode(crate::boot::root_hash()?)?
        .try_into()
        .ok()
        .context("invalid OS root hash")?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = Uuid::parse_str(boot.trim())?;
    ensure!(
        !boot.is_nil() && rootfs != [0; 32],
        "unavailable boot identity"
    );
    let host = Sha256::new()
        .chain_update(b"nahwa/fresh-asp-boot/1\0")
        .chain_update(rootfs)
        .chain_update(boot.as_bytes())
        .chain_update(pool.as_bytes())
        .chain_update(agent)
        .finalize()
        .into();
    Ok(BootIdentity {
        pool,
        agent,
        rootfs,
        host,
        tls,
    })
}

pub(crate) fn public_boot_identity() -> Result<Value> {
    load()?.context("missing measured fresh ASP profile")?;
    let identity = local_identity(Path::new(POOL))?;
    Ok(
        json!({ "pool":identity.pool, "agent_sha256":hex::encode(identity.agent),
        "rootfs_sha256":hex::encode(identity.rootfs), "boot_identity_sha256":hex::encode(identity.host) }),
    )
}

fn nonce() -> Result<[u8; 32]> {
    let mut value = [0; 32];
    SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| anyhow::anyhow!("authority nonce unavailable"))?;
    Ok(value)
}

fn client(ca_pem: &str, identity: &reqwest::Identity) -> Result<reqwest::Client> {
    let certificates = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())?;
    ensure!(certificates.len() == 1, "invalid ASP server CA");
    Ok(reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(certificates[0].clone())
        .identity(identity.clone())
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?)
}

pub(crate) fn confirm_agent(root: &Path, pool: Uuid, tls: &reqwest::Identity) -> Result<()> {
    let (provider, port, ca_pem, _) = enrollment::read_fresh_endpoint(root)?;
    let url = format!("https://{provider}:{port}/v1/agent/{pool}/identity");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let response = client(&ca_pem, tls)?.get(url).send().await?;
            ensure!(
                response.status() == reqwest::StatusCode::NO_CONTENT,
                "ASP did not confirm the Agent identity"
            );
            Ok(())
        })
}

fn request_with_options(
    ca_pem: &str,
    provider: &str,
    port: u16,
    identity: &BootIdentity,
    path: &str,
    query: &Value,
    check_query: bool,
) -> Result<Value> {
    let url = format!(
        "https://{provider}:{port}/v1/agent/{}/{path}",
        identity.pool
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let client = client(ca_pem, &identity.tls)?;
        let response = client
            .post(url)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(query)?)
            .send()
            .await
            .map_err(|_| anyhow::Error::new(TransientAspError("ASP control plane unavailable")))?;
        if matches!(
            response.status(),
            reqwest::StatusCode::REQUEST_TIMEOUT
                | reqwest::StatusCode::BAD_GATEWAY
                | reqwest::StatusCode::SERVICE_UNAVAILABLE
                | reqwest::StatusCode::GATEWAY_TIMEOUT
        ) {
            return Err(anyhow::Error::new(TransientAspError(
                "ASP control plane temporarily unavailable",
            )));
        }
        let mut response = response.error_for_status()?;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::Error::new(TransientAspError("ASP control plane read failed")))?
        {
            ensure!(
                chunk.len() <= MAX_REPLY - body.len(),
                "oversized ASP approval"
            );
            body.extend_from_slice(&chunk);
        }
        let value: Value = serde_json::from_slice(&body)?;
        if check_query {
            ensure!(
                &value["query"] == query,
                "ASP approval nonce or scope changed"
            );
        }
        Ok(value)
    })
}

fn request(
    ca_pem: &str,
    provider: &str,
    port: u16,
    identity: &BootIdentity,
    path: &str,
    query: &Value,
) -> Result<Value> {
    request_with_options(ca_pem, provider, port, identity, path, query, true)
}

fn released(
    provider: &str,
    port: u16,
    ca_pem: &str,
    identity: &BootIdentity,
    service: Uuid,
) -> Result<bool> {
    let url = format!(
        "https://{provider}:{port}/v1/agent/{}/services/{service}/released",
        identity.pool
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let response = client(ca_pem, &identity.tls)?.get(url).send().await?;
            match response.status() {
                reqwest::StatusCode::NO_CONTENT => Ok(true),
                reqwest::StatusCode::NOT_FOUND => Ok(false),
                _ => anyhow::bail!("ASP could not confirm Service release"),
            }
        })
}

pub(crate) fn sync_boot() -> Result<()> {
    enrollment::refresh_cache();
    let (_, free_bytes) = crate::vm_capacity::mounted_data()?;
    let profile = load()?.context("missing measured fresh ASP profile")?;
    let registration = Path::new(POOL);
    let (provider, port, ca_pem, mut budget) = enrollment::read_fresh_endpoint(registration)?;
    let identity = local_identity(registration)?;
    // A missing approval or an unreachable server never releases local state.
    if let Some(service) = enrollment::assigned_service()? {
        if released(&provider, port, &ca_pem, &identity, service)? {
            enrollment::release_service(service)?;
            return Ok(());
        }
        if fs::read("/run/actrium/provision.state")? == b"registered\n" {
            return Ok(());
        }
    }
    ensure!(free_bytes > 0, "no local storage capacity");
    let query = json!({"rootfs_sha256":identity.rootfs,"host_identity_sha256":identity.host,"nonce":nonce()?});
    let approval = request(&ca_pem, &provider, port, &identity, "boot-binding", &query)?;
    let binding: Binding = serde_json::from_value(approval["binding"].clone())?;
    ensure!(
        binding.pool_id == identity.pool
            && binding.agent_spki_sha256 == identity.agent
            && binding.rootfs_sha256 == identity.rootfs
            && binding.host_identity_sha256 == identity.host
            && !binding.service_id.is_nil(),
        "ASP confirmation does not match this boot"
    );
    let record = serde_json::to_vec(&binding)?;
    let (cpu_millis, memory_bytes) = profile.capacity()?;
    budget.cpu_millis = budget.cpu_millis.min(cpu_millis);
    budget.memory_bytes = budget.memory_bytes.min(memory_bytes);
    let enrollment = Enrollment {
        service: binding.service_id,
        registration_profile: placement_digest(&record)?,
        invitation: None,
        provider,
        port,
        ca_pem,
        budget,
        storage_bytes: budget.storage_bytes(free_bytes),
        tools: profile.tools,
    };
    enrollment::prepare_service(&enrollment, binding.pool_id, &identity.agent, &record)
}

pub(crate) fn deployment_approval(service: Uuid, operation: Uuid, revision: u64) -> Result<Value> {
    load()?.context("missing measured fresh ASP profile")?;
    crate::vm_capacity::mounted_data()?;
    let root = PathBuf::from(format!("/data/nahwa-{}", service.simple()));
    let (provider, port, ca_pem, _) = enrollment::read_fresh_endpoint(Path::new(POOL))?;
    let identity = local_identity(Path::new(POOL))?;
    let raw = enrollment::read_boot_binding(&root)?;
    let local: Binding = serde_json::from_slice(&raw)?;
    ensure!(
        local.service_id == service
            && local.pool_id == identity.pool
            && local.agent_spki_sha256 == identity.agent
            && local.host_identity_sha256 == identity.host
            && local.rootfs_sha256 == identity.rootfs,
        "workload belongs to another boot"
    );
    let query =
        json!({"service_id":service,"operation_id":operation,"revision":revision,"nonce":nonce()?});
    let result = request(
        &ca_pem,
        &provider,
        port,
        &identity,
        "direct-deployment",
        &query,
    )?;
    let approval = &result["approval"];
    let binding: Binding = serde_json::from_value(approval["boot"].clone())?;
    ensure!(
        binding == local,
        "deployment approval selected a different boot"
    );
    Ok(approval.clone())
}

pub(crate) fn accelerator_slot(op: &str, service: Uuid, request_raw: &[u8]) -> Result<Value> {
    ensure!(
        matches!(
            op,
            "acquire" | "status" | "revoke" | "fence-generation" | "quarantine" | "release"
        ) && (1..=4096).contains(&request_raw.len()),
        "invalid accelerator transition"
    );
    load()?.context("missing measured fresh ASP profile")?;
    crate::vm_capacity::mounted_data()?;
    let root = PathBuf::from(format!("/data/nahwa-{}", service.simple()));
    let (provider, port, ca_pem, _) = enrollment::read_fresh_endpoint(Path::new(POOL))?;
    let identity = local_identity(Path::new(POOL))?;
    let raw = enrollment::read_boot_binding(&root)?;
    let local: Binding = serde_json::from_slice(&raw)?;
    ensure!(
        local.service_id == service
            && local.pool_id == identity.pool
            && local.agent_spki_sha256 == identity.agent
            && local.host_identity_sha256 == identity.host
            && local.rootfs_sha256 == identity.rootfs,
        "workload belongs to another boot"
    );
    let payload: Value = serde_json::from_slice(request_raw)?;
    ensure!(
        payload["owner"]["pool_id"] == json!(identity.pool)
            && payload["owner"]["service_id"] == json!(service),
        "unrelated accelerator owner"
    );
    let path = format!("accelerator/{op}");
    let reply = request_with_options(&ca_pem, &provider, port, &identity, &path, &payload, false)?;
    ensure!(
        reply["observation"]["lease"]["owner"] == payload["owner"]
            && reply["observation"]["challenge"] == payload["challenge"]
            && reply["observation"]["device_digest"] == payload["device_digest"]
            && reply["observation"]["deployment_digest"] == payload["deployment_digest"],
        "ASP accelerator observation changed scope"
    );
    Ok(reply)
}
