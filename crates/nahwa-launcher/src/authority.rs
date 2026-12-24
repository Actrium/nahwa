//! Launcher side of the signed compute channel over authenticated HTTPS.
//! Both directions verify exact signed bytes and a fresh request nonce.

use actr_protocol::{
    app_profile::AppProfile,
    signed_json,
    uri::parse_realm_name,
    verifier::{
        compute::{
            execution::Deployment,
            proofs::{Possession, VerifiedChallenge},
            transport::{MAX_WIRE_BYTES, Request, Response, Scope},
        },
        hash_bytes, now_ms,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use asp_protocol::accelerator::{Lease, Observation};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use nahwa_gpu::{Assignment, VerifiedSlot};
use reqwest::{StatusCode, header};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

const SKEW_MS: u64 = 250;
const NORMAL: Duration = Duration::from_secs(12);
const LONG: Duration = Duration::from_secs(110);

#[derive(Debug)]
pub(crate) struct TransientVerifierError(pub(crate) &'static str);

impl std::fmt::Display for TransientVerifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TransientVerifierError {}

pub(crate) fn is_transient_verifier_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<TransientVerifierError>())
}

#[derive(Clone)]
pub struct Client {
    scope: Scope,
    key: Arc<SigningKey>,
    verifier: VerifyingKey,
    http: reqwest::Client,
    base: String,
}

/// Recorded by the trusted launcher after the original lease has been revoked.
#[derive(Clone, Copy, Serialize)]
pub struct Cleanup {
    pub cgroup_drained: bool,
    pub nodes_removed: bool,
    pub engine_idle: bool,
}

/// Accelerator transitions within the compute authority. A reservation has
/// no prior generation; every later transition must name the original one.
#[derive(Clone, Copy)]
pub(crate) enum AcceleratorAction {
    Reserve,
    Observe(Lease),
    Revoke(Lease),
    FenceGeneration(Lease),
    Quarantine(Lease),
    Release(Lease, Cleanup),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotReply {
    observation: Observation,
    signature: String,
}

impl Client {
    /// Select the verifier from the Profile committed by the checked deployment.
    pub fn from_profile(approved: &Deployment, raw: &[u8], key: SigningKey) -> Result<Self> {
        ensure!(
            hash_bytes(raw) == approved.profile,
            "Verifier Profile commitment mismatch"
        );
        let profile: AppProfile = serde_json::from_value(signed_json::parse(raw)?)?;
        profile
            .validate_fields(&approved.realm)
            .map_err(anyhow::Error::msg)?;
        ensure!(
            profile.app.name == approved.realm && profile.sequence == approved.profile_sequence,
            "unrelated Verifier Profile"
        );
        let verifier = profile
            .verifier
            .as_ref()
            .ok_or_else(|| anyhow!("missing Realm Verifier"))?;
        verifier.validate().map_err(anyhow::Error::msg)?;
        let pin = verifier.key().map_err(anyhow::Error::msg)?;
        ensure!(
            pin.as_bytes() == &approved.verifier,
            "unapproved Verifier key"
        );
        let url = reqwest::Url::parse(&verifier.url)?;
        let realm = parse_realm_name(&approved.realm)?;
        ensure!(
            url.scheme() == "https"
                && url.host_str() == Some(realm.domain())
                && url.port_or_known_default() == Some(443),
            "Verifier must use the Realm HTTPS origin"
        );
        Self::create(
            approved.service,
            approved.realm.clone(),
            key,
            pin,
            verifier.endpoint("/compute"),
            true,
        )
    }

    #[cfg(test)]
    pub(crate) fn new(
        service: Uuid,
        realm: String,
        key: SigningKey,
        verifier: VerifyingKey,
    ) -> Result<Self> {
        Self::create(
            service,
            realm,
            key,
            verifier,
            "http://127.0.0.1:0/verifier/v1/compute".into(),
            false,
        )
    }

    fn create(
        service: Uuid,
        realm: String,
        key: SigningKey,
        verifier: VerifyingKey,
        base: String,
        https_only: bool,
    ) -> Result<Self> {
        let audience = parse_realm_name(&realm)?.domain().to_owned();
        ensure!(
            !service.is_nil()
                && realm.len() <= 512
                && !audience.is_empty()
                && !verifier.is_weak()
                && !key.verifying_key().is_weak()
                && verifier != key.verifying_key(),
            "invalid Test verifier scope or key"
        );
        let http = reqwest::Client::builder()
            .https_only(https_only)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .build()?;
        Ok(Self {
            scope: Scope {
                realm,
                audience,
                identity: service.to_string(),
                role: "launcher".into(),
            },
            key: Arc::new(key),
            verifier,
            http,
            base,
        })
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn sign_evidence(
        &self,
        challenge: &VerifiedChallenge<'_>,
        evidence_digest: [u8; 32],
    ) -> Result<[u8; 64]> {
        let context = challenge.context();
        ensure!(
            context.realm == self.scope.realm
                && context.service_id.to_string() == self.scope.identity,
            "unrelated launcher challenge"
        );
        challenge
            .sign(
                Possession::Launcher { evidence_digest },
                &self.key,
                now_ms(),
            )
            .map_err(anyhow::Error::msg)
    }

    pub async fn call(&self, op: &str, payload: Value) -> Result<Value> {
        let timeout = match op {
            "registration" | "evidence" => LONG,
            "challenge" | "ready" | "current" | "receipt" | "invalidate" => NORMAL,
            _ => anyhow::bail!("invalid launcher operation"),
        };
        self.exchange(op, payload, timeout).await
    }

    async fn exchange(&self, op: &str, payload: Value, timeout: Duration) -> Result<Value> {
        tokio::time::timeout(timeout, async {
            let mut nonce = [0; 32];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| anyhow!("verifier nonce unavailable"))?;
            let now = now_ms();
            let request = Request::new(
                &self.scope,
                op,
                &self.public_key(),
                nonce,
                now.saturating_sub(SKEW_MS),
                now + timeout.as_millis() as u64,
                payload,
            )
            .map_err(anyhow::Error::msg)?;
            let body = request
                .encode(&self.key.sign(&request.sign_input()).to_bytes())
                .map_err(anyhow::Error::msg)?;
            let mut response = self
                .http
                .post(format!("{}/{op}", self.base))
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .send()
                .await
                .map_err(|_| anyhow::Error::new(TransientVerifierError("verifier unavailable")))?;
            if matches!(
                response.status(),
                StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE
            ) {
                return Err(anyhow::Error::new(TransientVerifierError(
                    "verifier temporarily unavailable",
                )));
            }
            ensure!(
                response.status() == StatusCode::OK
                    && !response.headers().contains_key(header::CONTENT_ENCODING)
                    && response
                        .content_length()
                        .is_none_or(|n| n < MAX_WIRE_BYTES as u64),
                "unexpected verifier HTTP response"
            );
            let mut wire = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| anyhow::Error::new(TransientVerifierError("verifier read failed")))?
            {
                ensure!(
                    chunk.len() < MAX_WIRE_BYTES - wire.len(),
                    "oversized verifier response"
                );
                wire.extend_from_slice(&chunk);
            }
            self.verify(&wire, &request).await
        })
        .await
        .map_err(|_| anyhow::Error::new(TransientVerifierError("verifier timed out")))?
    }

    async fn verify(&self, wire: &[u8], request: &Request) -> Result<Value> {
        let now = now_ms();
        let reply = Response::verify(wire, request, &self.verifier, now)
            .or_else(|_| {
                Response::verify(wire, request, &self.verifier, now.saturating_add(SKEW_MS))
            })
            .map_err(|_| anyhow!("invalid verifier response"))?;
        let wait = reply.issued_ms().saturating_sub(now_ms());
        ensure!(wait <= SKEW_MS, "verifier clock drift");
        if wait != 0 {
            tokio::time::sleep(Duration::from_millis(wait)).await;
        }
        let now = now_ms();
        ensure!(
            reply.issued_ms() <= now && now < reply.expires_ms(),
            "verifier response outside its validity window"
        );
        Ok(reply.payload().clone())
    }

    pub(crate) async fn accelerator(
        &self,
        a: &Assignment,
        action: AcceleratorAction,
    ) -> Result<(VerifiedSlot, Lease)> {
        use AcceleratorAction::*;
        let (op, previous, cleanup) = match action {
            Reserve => ("acquire", None, None),
            Observe(lease) => ("status", Some(lease), None),
            Revoke(lease) => ("revoke", Some(lease), None),
            FenceGeneration(lease) => ("fence-generation", Some(lease), None),
            Quarantine(lease) => ("quarantine", Some(lease), None),
            Release(lease, cleanup) => {
                ensure!(
                    cleanup.cgroup_drained && cleanup.nodes_removed && cleanup.engine_idle,
                    "incomplete accelerator cleanup"
                );
                ("release", Some(lease), Some(cleanup))
            }
        };
        ensure!(
            a.owner.service_id.to_string() == self.scope.identity,
            "wrong accelerator service"
        );
        if let Some(old) = previous {
            old.validate()?;
            ensure!(old.owner == a.owner, "unrelated accelerator lease");
        }
        let lookup = a.lookup()?;
        let mut payload = json!({
            "owner":a.owner,
            "lease":previous,
            "device_digest":a.device_digest,
            "deployment_digest":a.deployment_digest,
            "challenge":lookup.challenge(),
        });
        if let Some(witness) = cleanup {
            payload["cleanup"] = json!(witness);
        }
        let fresh = match std::path::Path::new("/etc/actrium/fresh-asp-profile.json")
            .symlink_metadata()
        {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(err.into()),
        };
        let (slot, observation) = if fresh {
            let encoded = serde_json::to_vec(&payload)?;
            let mut child = tokio::process::Command::new("/usr/local/libexec/nahwa-provision")
                .args(["accelerator-slot", op, &a.owner.service_id.to_string()])
                .env_clear()
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .context("ASP accelerator authority unavailable")?;
            {
                use tokio::io::AsyncWriteExt;
                let mut stdin = child.stdin.take().context("missing request pipe")?;
                stdin.write_all(&encoded).await?;
                stdin.shutdown().await?;
            }
            let output = tokio::time::timeout(NORMAL, child.wait_with_output())
                .await
                .map_err(|_| {
                    anyhow::Error::new(TransientVerifierError("ASP accelerator request timed out"))
                })??;
            if output.status.code() == Some(75) {
                return Err(anyhow::Error::new(TransientVerifierError(
                    "ASP accelerator temporarily unavailable",
                )));
            }
            ensure!(
                output.status.success() && (1..=16 * 1024).contains(&output.stdout.len()),
                "ASP refused accelerator transition"
            );
            let value: Value = serde_json::from_value(
                actr_protocol::signed_json::parse(&output.stdout)
                    .map_err(|_| anyhow!("invalid ASP accelerator reply"))?,
            )?;
            ensure!(
                value["observation"]["lease"]["owner"].is_object(),
                "invalid accelerator observation"
            );
            let observation: asp_protocol::accelerator::Observation =
                serde_json::from_value(value["observation"].clone())
                    .map_err(|_| anyhow!("invalid ASP accelerator observation"))?;
            let slot = lookup.verify_authenticated(&observation)?;
            (slot, observation)
        } else {
            let value = self.exchange(op, payload, NORMAL).await?;
            // Serde also accepts positional arrays for structs. Require named
            // objects throughout, as in the authority's signed schema.
            ensure!(
                value["observation"]["lease"]["owner"].is_object(),
                "invalid accelerator observation"
            );
            let reply: SlotReply =
                serde_json::from_value(value).map_err(|_| anyhow!("invalid accelerator reply"))?;
            let mut signature = [0; 64];
            hex::decode_to_slice(&reply.signature, &mut signature)
                .map_err(|_| anyhow!("invalid observation signature"))?;
            let observation = reply.observation;
            let slot = lookup.verify(&observation, &signature)?;
            (slot, observation)
        };
        let lease = observation.lease;
        ensure!(
            observation.revoked == !matches!(action, Reserve | Observe(_)),
            "unexpected accelerator state"
        );
        if let Some(old) = previous {
            if matches!(action, Observe(_) | FenceGeneration(_)) {
                ensure!(
                    lease.generation == old.generation
                        && (lease == old || lease.issued_at_ms > old.issued_at_ms),
                    "changed accelerator generation"
                );
            } else {
                ensure!(lease == old, "changed accelerator lease");
            }
        }
        Ok((slot, lease))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asp_protocol::accelerator::Owner;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        task::JoinHandle,
    };

    const SERVICE: Uuid = Uuid::from_u128(1);

    fn verifier() -> SigningKey {
        SigningKey::from_bytes(&[5; 32])
    }

    fn client(realm: &str) -> Result<Client> {
        Client::new(
            SERVICE,
            realm.into(),
            SigningKey::from_bytes(&[6; 32]),
            verifier().verifying_key(),
        )
    }

    fn signed(request: &Request, payload: Value, issued: u64, expires: u64) -> Vec<u8> {
        let key = verifier();
        let response =
            Response::new(request, &key.verifying_key(), issued, expires, payload).unwrap();
        response
            .encode(&key.sign(&response.sign_input()).to_bytes())
            .unwrap()
    }

    fn reply(request: &Request, payload: Value) -> Vec<u8> {
        signed(request, payload, now_ms(), request.expires_ms())
    }

    // Only the test build can select an ephemeral loopback port.
    async fn mock(
        op: &'static str,
        answer: impl FnOnce(&Request) -> Vec<u8> + Send + 'static,
    ) -> (Client, JoinHandle<()>) {
        let mut client = client("example@example.invalid").unwrap();
        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        client.base = format!(
            "http://{}/verifier/v1/compute",
            socket.local_addr().unwrap()
        );
        let key = client.public_key();
        let scope = client.scope.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = socket.accept().await.unwrap();
            let mut io = BufReader::new(stream);
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("POST /verifier/v1/compute/{op} HTTP/1.1\r\n"));
            let mut len = None;
            loop {
                line.clear();
                assert!(io.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                    len = Some(n.trim().parse::<usize>().unwrap());
                }
            }
            let mut body = vec![0; len.unwrap()];
            io.read_exact(&mut body).await.unwrap();
            let request = Request::verify(&body, &scope, op, &key, now_ms()).unwrap();
            let wire = answer(&request);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                wire.len()
            );
            io.write_all(header.as_bytes()).await.unwrap();
            if wire.len() < MAX_WIRE_BYTES {
                io.write_all(&wire).await.unwrap();
            }
        });
        (client, server)
    }

    #[tokio::test]
    async fn response_requires_the_exact_live_request() {
        assert!(client("example@@invalid").is_err());
        let c = client("example@example.invalid").unwrap();
        let now = now_ms();
        let req = |op, nonce| {
            Request::new(
                &c.scope,
                op,
                &c.public_key(),
                nonce,
                now - 1000,
                now + 5000,
                json!({}),
            )
            .unwrap()
        };
        let original = req("ready", [1; 32]);
        let mut wire = reply(&original, json!({"ok":true}));
        assert!(c.verify(&wire, &original).await.is_ok());
        let mut wrong = c.clone();
        wrong.verifier = SigningKey::from_bytes(&[11; 32]).verifying_key();
        assert!(wrong.verify(&wire, &original).await.is_err());
        assert!(c.verify(&wire, &req("current", [1; 32])).await.is_err());
        assert!(c.verify(&wire, &req("ready", [2; 32])).await.is_err());
        wire.push(b'\n');
        assert!(c.verify(&wire, &original).await.is_err());
        let expired = signed(&original, json!({}), now - 500, now);
        assert!(c.verify(&expired, &original).await.is_err());
        let future = signed(&original, json!({}), now + 4000, now + 5000);
        assert!(c.verify(&future, &original).await.is_err());
        let too_early = signed(&original, json!({}), now_ms() + 800, now + 5000);
        assert!(c.verify(&too_early, &original).await.is_err());
        let ahead = now_ms() + 70;
        let near = signed(&original, json!({}), ahead, now + 5000);
        assert!(c.verify(&near, &original).await.is_ok());
        assert!(now_ms() >= ahead);
    }

    #[tokio::test]
    async fn bounded_signed_transport_and_timeout() {
        let (c, server) = mock("evidence", |req| {
            assert_eq!(req.payload(), &json!({"ok":true}));
            assert_eq!(req.expires_ms() - req.issued_ms(), 110_000 + SKEW_MS);
            reply(req, json!({"accepted":true}))
        })
        .await;
        assert_eq!(
            c.call("evidence", json!({"ok":true})).await.unwrap(),
            json!({"accepted":true})
        );
        server.await.unwrap();
        assert!(c.call("release", json!({})).await.is_err());
        assert!(c.call("../ready", json!({})).await.is_err());
        assert!(
            c.call("ready", json!({"x":"X".repeat(MAX_WIRE_BYTES)}))
                .await
                .is_err()
        );

        let (c, server) = mock("current", |_| vec![b' '; MAX_WIRE_BYTES]).await;
        assert_eq!(
            c.call("current", json!({})).await.unwrap_err().to_string(),
            "unexpected verifier HTTP response"
        );
        server.await.unwrap();

        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut c = c;
        c.base = format!(
            "http://{}/verifier/v1/compute",
            socket.local_addr().unwrap()
        );
        let error = c
            .exchange("current", json!({}), Duration::from_millis(150))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "verifier timed out");
    }

    fn assignment() -> (Assignment, Lease) {
        let owner = Owner {
            service_id: SERVICE,
            pool_id: Uuid::from_u128(2),
            operation_id: Uuid::from_u128(3),
            instance_id: Uuid::from_u128(4),
            revision: 1,
            slot: 0,
            release_digest: [3; 32],
        };
        let lease = Lease {
            owner,
            generation: 2,
            issued_at_ms: now_ms() - 1000,
            expires_at_ms: now_ms() + 20_000,
        };
        let assignment = Assignment {
            owner,
            device_digest: [8; 32],
            deployment_digest: [4; 32],
            authority: SigningKey::from_bytes(&[7; 32]).verifying_key(),
        };
        (assignment, lease)
    }

    fn slot_reply(req: &Request, lease: Lease, revoked: bool, fresh: bool) -> Vec<u8> {
        let observation = Observation {
            lease,
            device_digest: [8; 32],
            deployment_digest: [4; 32],
            revoked,
            observed_at_ms: now_ms(),
            challenge: if fresh {
                serde_json::from_value(req.payload()["challenge"].clone()).unwrap()
            } else {
                [1; 32]
            },
        };
        let signature =
            SigningKey::from_bytes(&[7; 32]).sign(&observation.signing_input().unwrap());
        reply(
            req,
            json!({"observation":observation,"signature":hex::encode(signature.to_bytes())}),
        )
    }

    #[tokio::test]
    async fn grant_renewal_and_revocation_preserve_the_exact_owner_and_generation() {
        let (assignment, lease) = assignment();
        let renewed = Lease {
            issued_at_ms: now_ms(),
            expires_at_ms: lease.expires_at_ms + 1000,
            ..lease
        };
        let changed = Lease {
            generation: 3,
            ..renewed
        };
        let shortened = Lease {
            expires_at_ms: lease.expires_at_ms - 1000,
            ..renewed
        };
        let ambiguous = Lease {
            issued_at_ms: lease.issued_at_ms,
            ..renewed
        };
        assert!(
            client("example@example.invalid")
                .unwrap()
                .call("renew", json!({}))
                .await
                .is_err()
        );
        for (op, action, result, revoked, ok) in [
            ("acquire", AcceleratorAction::Reserve, lease, false, true),
            (
                "status",
                AcceleratorAction::Observe(lease),
                lease,
                false,
                true,
            ),
            (
                "status",
                AcceleratorAction::Observe(lease),
                renewed,
                false,
                true,
            ),
            (
                "status",
                AcceleratorAction::Observe(lease),
                shortened,
                false,
                true,
            ),
            (
                "status",
                AcceleratorAction::Observe(lease),
                changed,
                false,
                false,
            ),
            (
                "status",
                AcceleratorAction::Observe(lease),
                ambiguous,
                false,
                false,
            ),
            (
                "fence-generation",
                AcceleratorAction::FenceGeneration(lease),
                shortened,
                true,
                true,
            ),
            (
                "revoke",
                AcceleratorAction::Revoke(lease),
                lease,
                true,
                true,
            ),
            (
                "revoke",
                AcceleratorAction::Revoke(lease),
                renewed,
                true,
                false,
            ),
            (
                "quarantine",
                AcceleratorAction::Quarantine(lease),
                lease,
                true,
                true,
            ),
            (
                "quarantine",
                AcceleratorAction::Quarantine(lease),
                lease,
                false,
                false,
            ),
        ] {
            let previous = (op != "acquire").then_some(lease);
            let (c, server) = mock(op, move |req| {
                assert_eq!(req.payload()["lease"], json!(previous));
                assert!(req.payload().get("cleanup").is_none());
                slot_reply(req, result, revoked, true)
            })
            .await;
            assert_eq!(c.accelerator(&assignment, action).await.is_ok(), ok, "{op}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn release_requires_cleanup_and_a_fresh_revoked_observation() {
        let (assignment, lease) = assignment();
        for (revoked, fresh, ok) in [
            (true, true, true),
            (false, true, false),
            (true, false, false),
        ] {
            let (c, server) = mock("release", move |req| {
                assert_eq!(req.payload()["lease"], json!(lease));
                assert_eq!(
                    req.payload()["cleanup"],
                    json!({
                        "engine_idle":true, "nodes_removed":true, "cgroup_drained":true
                    })
                );
                slot_reply(req, lease, revoked, fresh)
            })
            .await;
            let mut cleanup = Cleanup {
                cgroup_drained: true,
                nodes_removed: true,
                engine_idle: false,
            };
            assert!(
                c.accelerator(&assignment, AcceleratorAction::Release(lease, cleanup))
                    .await
                    .is_err()
            );
            cleanup.engine_idle = true;
            assert_eq!(
                c.accelerator(&assignment, AcceleratorAction::Release(lease, cleanup))
                    .await
                    .is_ok(),
                ok
            );
            server.await.unwrap();
        }
    }

    async fn mock_status(status: StatusCode) -> (Client, JoinHandle<()>) {
        let mut c = client("example@example.invalid").unwrap();
        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        c.base = format!(
            "http://{}/verifier/v1/compute",
            socket.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            let (stream, _) = socket.accept().await.unwrap();
            let mut io = BufReader::new(stream);
            let mut line = String::new();
            let mut len = 0usize;
            loop {
                line.clear();
                if io.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                    len = n.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; len];
            if len > 0 {
                let _ = io.read_exact(&mut body).await;
            }
            let reason = status.canonical_reason().unwrap_or("Error");
            let header = format!(
                "HTTP/1.1 {} {reason}\r\nContent-Length: 0\r\n\r\n",
                status.as_u16()
            );
            let _ = io.write_all(header.as_bytes()).await;
        });
        (c, server)
    }

    #[tokio::test]
    async fn transient_vs_permanent_verifier_error_classification() {
        for status in [StatusCode::BAD_GATEWAY, StatusCode::SERVICE_UNAVAILABLE] {
            let (c, server) = mock_status(status).await;
            let err = c.call("current", json!({})).await.unwrap_err();
            assert!(
                is_transient_verifier_error(&err),
                "expected {status} to be transient, got: {err}"
            );
            server.await.unwrap();
        }
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::FORBIDDEN,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let (c, server) = mock_status(status).await;
            let err = c.call("current", json!({})).await.unwrap_err();
            assert!(
                !is_transient_verifier_error(&err),
                "expected {status} to be non-transient, got: {err}"
            );
            server.await.unwrap();
        }
        // Connection refused is transient.
        let closed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let mut c = client("example@example.invalid").unwrap();
        c.base = format!("http://{addr}/verifier/v1/compute");
        let err = c.call("current", json!({})).await.unwrap_err();
        assert!(is_transient_verifier_error(&err), "connect refused: {err}");
        // Timeout is transient.
        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        c.base = format!(
            "http://{}/verifier/v1/compute",
            socket.local_addr().unwrap()
        );
        let err = c
            .exchange("current", json!({}), Duration::from_millis(120))
            .await
            .unwrap_err();
        assert!(is_transient_verifier_error(&err), "timeout: {err}");
        // Invalid signature is non-transient.
        let (c, server) = mock("current", |req| {
            let mut bad = reply(req, json!({"ok":true}));
            bad[0] ^= 0x01;
            bad
        })
        .await;
        let err = c.call("current", json!({})).await.unwrap_err();
        assert!(!is_transient_verifier_error(&err), "invalid reply: {err}");
        server.await.unwrap();
    }
}
