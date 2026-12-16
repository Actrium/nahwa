//! Runtime-side transport for an ASP-owned Guest. The isolated launcher
//! authenticates the assignment and retains all hardware and model privileges.
use crate::{Stage, front, managed};
use actr_hyper::{ActrRef, oci::ExternalGuest};
use actr_protocol::{
    app_profile::jcs,
    prost::Message,
    signed_json,
    verifier::{
        ActrStateRef,
        compute::{
            context::{Context as Claim, Purpose},
            proofs::verify_challenge,
        },
        decode_digest, now_ms,
    },
};
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore, watch},
    task::JoinSet,
};

fn digest(s: &str) -> Result<[u8; 32]> {
    decode_digest(s).context("invalid compute digest")
}

struct Authority {
    verifier: VerifyingKey,
    model: [u8; 32],
    archive: [u8; 32],
    profile: u64,
    routes: managed::Routes,
}

impl Authority {
    // Hyper only signs for its live credential. The launcher and verifier
    // separately reconstruct the assignment, lease, measurements and channel.
    async fn prove(&self, live: &ActrRef, req: &Value) -> Result<Value> {
        let x: [String; 24] = serde_json::from_value(req["context"].clone())?;
        let now = now_ms();
        let expected = Claim {
            challenge_id: hex::decode(&x[1])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad challenge ID"))?,
            nonce: digest(&x[2])?,
            realm: live.actr_id().realm,
            subject: ActrStateRef {
                actr_id: live.actr_id().to_string_repr(),
                principal_id: x[5].clone(),
                revision: x[6].parse()?,
                actr_state_digest: digest(&x[7])?.to_vec().into(),
            },
            actr_key_digest: digest(&x[8])?,
            instance_id: x[9].parse()?,
            service_id: x[10].parse()?,
            deployment_revision: x[11].parse()?,
            lease_generation: x[12].parse()?,
            profile_sequence: self.profile,
            policy_digest: digest(&x[14])?,
            deployment_digest: digest(&x[15])?,
            reference_digest: digest(&x[16])?,
            launch_digest: digest(&x[17])?,
            audience: x[18].clone(),
            purpose: match x[19].as_str() {
                "runtime-admission" => Purpose::RuntimeAdmission,
                "serve-session" => Purpose::ServeSession,
                _ => bail!("unknown compute purpose"),
            },
            model_digest: self.model,
            archive_digest: self.archive,
            recipient_key_digest: digest(&x[21])?,
            channel_digest: digest(&x[22])?,
            expires_at_ms: x[23].parse()?,
        };
        ensure!(
            expected.expires_at_ms.saturating_sub(now) <= 120_000
                && expected.audience == purpose_audience(expected.purpose),
            "invalid challenge lifetime"
        );
        let signature = hex::decode(
            req["signature"]
                .as_str()
                .context("missing challenge signature")?,
        )?;
        let challenge = verify_challenge(
            &expected,
            jcs(&json!(x)).as_bytes(),
            &self.verifier,
            &signature,
            now,
        )
        .map_err(anyhow::Error::msg)?;
        let proof = live.compute_possession(&challenge).await?;
        Ok(
            json!({"signature":hex::encode(proof.signature),"credential":hex::encode(proof.credential)}),
        )
    }
}

type Peer = Option<watch::Receiver<Option<Arc<front::Front>>>>;

// Reject extra selectors rather than allowing a purported caller or
// destination in a local control packet. The peer comes from Hyper.
fn operation(value: &Value, local_front: bool) -> Result<&str> {
    let obj = value.as_object().context("invalid control frame")?;
    let op = value["op"].as_str().context("missing operation")?;
    let fields: &[&str] = match op {
        "identity" => &["op"],
        "prove" => &["op", "context", "signature"],
        "rpc" if local_front => &["op", "method", "data"],
        "front-identity" if local_front => &["op"],
        _ => bail!("unsupported control operation"),
    };
    ensure!(
        obj.len() == fields.len() && fields.iter().all(|name| obj.contains_key(*name)),
        "unexpected control fields"
    );
    Ok(op)
}

async fn client(
    socket: UnixStream,
    actor: ActrRef,
    authority: Arc<Authority>,
    mut peer: Peer,
) -> Result<()> {
    let mut socket = BufReader::new(socket);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = tokio::time::timeout(
            Duration::from_secs(60),
            (&mut socket).take(2_200_000).read_until(b'\n', &mut buf),
        )
        .await??;
        if n == 0 {
            return Ok(());
        }
        ensure!(
            buf.last() == Some(&b'\n') && !actor.is_shutting_down(),
            "incomplete managed operation"
        );
        let value = signed_json::parse(&buf)?;
        let reply = match operation(&value, peer.is_some())? {
            "identity" => {
                let credential = actor
                    .session_state()
                    .context("no active identity")?
                    .credential()
                    .await;
                json!({"id":actor.actr_id().to_string_repr(),"credential":hex::encode(credential.encode_to_vec())})
            }
            "prove" => authority.prove(&actor, &value).await?,
            "rpc" | "front-identity" => {
                let peer = peer.as_mut().context("co-located Front disabled")?;
                let front =
                    tokio::time::timeout(Duration::from_secs(115), peer.wait_for(Option::is_some))
                        .await??
                        .clone()
                        .context("Front unavailable")?;
                front.request(&actor, &value, &authority.routes).await?
            }
            _ => bail!("unsupported protected operation"),
        };
        let mut out = serde_json::to_vec(&reply)?;
        out.push(b'\n');
        tokio::time::timeout(Duration::from_secs(10), socket.get_mut().write_all(&out)).await??;
    }
}

struct Service(ActrRef);
impl Drop for Service {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

// Reopen the executable selected by the kernel. A correct filename or
// version string alone cannot establish which Runtime accepted this launch.
fn verify_running_runtime(input: &Path) -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;

    let approved = digest(std::str::from_utf8(&front::load(
        input,
        "runtime.sha256",
        64,
    )?)?)?;
    let mut program = fs::File::open("/proc/self/exe")?;
    let identity = |md: &fs::Metadata| (md.dev(), md.ino(), md.len(), md.ctime(), md.ctime_nsec());
    let before = program.metadata()?;
    ensure!(
        before.is_file()
            && before.nlink() == 1
            && before.uid() == 0
            && before.mode() & 0o6022 == 0
            && (64..=512 << 20).contains(&before.len()),
        "unsafe Runtime executable"
    );
    let mut hash = Sha256::new();
    ensure!(
        std::io::copy(&mut program, &mut hash)? == before.len()
            && <[u8; 32]>::from(hash.finalize()) == approved
            && identity(&before) == identity(&program.metadata()?)
            && identity(&before) == identity(&fs::metadata("/proc/self/exe")?),
        "unexpected running Runtime"
    );
    Ok(())
}

pub(super) async fn managed_service(
    dir: &Path,
    ipc: &Path,
    guest_uid: u32,
    input: &Path,
) -> Result<()> {
    ensure!(
        guest_uid != 0 && dir != ipc && dir.canonicalize()? == dir && ipc.canonicalize()? == ipc,
        "invalid private channel layout"
    );
    use std::os::unix::fs::MetadataExt;
    let uid = dir.metadata()?.uid();
    // The only supported entry runs as a dedicated OS account.
    ensure!(
        uid == std::fs::metadata("/proc/self")?.uid(),
        "wrong relay account"
    );
    ensure!(
        uid != 0
            && uid != guest_uid
            && dir.metadata()?.mode() & 0o7777 == 0o700
            && ipc.metadata()?.uid() == uid
            && ipc.metadata()?.mode() & 0o7777 == 0o2750
            && input.is_absolute()
            && input.canonicalize()? == input
            && input.is_dir(),
        "unsafe channel ownership"
    );
    for path in input.ancestors() {
        let md = path.symlink_metadata()?;
        ensure!(
            md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
            "untrusted deployment path"
        );
    }
    verify_running_runtime(input)?;
    let verifier = VerifyingKey::from_bytes(&digest(std::str::from_utf8(&front::load(
        input,
        "verifier.pub",
        64,
    )?)?)?)?;
    ensure!(!verifier.is_weak(), "invalid verifier key");
    let control = UnixListener::bind(dir.join("control.sock"))?;
    fs::set_permissions(dir.join("control.sock"), fs::Permissions::from_mode(0o600))?;
    let path = ipc.join("guest.sock");
    let incoming = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
    let shared = Arc::new(Mutex::new(None));
    let managed::Registration {
        actor,
        profile,
        publisher: public,
        service_key,
        model,
        archive,
        routes,
        access,
        capabilities,
    } = managed::register(input, dir, shared.clone()).await?;
    let authority = Arc::new(Authority {
        verifier,
        model,
        archive,
        profile: profile.sequence,
        routes,
    });
    let running = Service(actor);
    let actor = &running.0;
    let (guest, _) = tokio::time::timeout(Duration::from_secs(120), incoming.accept()).await??;
    ensure!(
        guest.peer_cred()?.uid() == guest_uid,
        "wrong sandbox identity"
    );
    let relay = ExternalGuest::start(guest, actor.actr_id(), capabilities)
        .await
        .context(Stage("Guest initialization"))?;
    *shared.lock().await = Some(relay);
    // Registration and discovery cannot block the launcher's identity and
    // evidence requests, which must succeed before Service readiness.
    let managed::Access::CoLocated(bound) = access else {
        // No Front credential, local application node, or local RPC ingress.
        return tokio::select! {
            result=serve_clients(control,actor,authority,None)=>result,
            _=actor.wait_for_shutdown()=>bail!("managed Service stopped"),
            _=actor.clone().wait_for_ctrl_c_and_shutdown()=>Ok(()),
        };
    };
    let (ready, peer) = watch::channel(None);
    let connect = async {
        let front = Arc::new(
            front::Front::connect(
                input,
                dir,
                actor.actr_id(),
                profile,
                public,
                &service_key,
                &bound,
            )
            .await
            .context(Stage("Front connection"))?,
        );
        ready.send_replace(Some(front.clone()));
        front.stopped().await;
        bail!("Front stopped")
    };
    tokio::select! {
        result=connect=>result,
        result=serve_clients(control,actor,authority,Some(peer))=>result,
        _=actor.wait_for_shutdown()=>bail!("managed Service stopped"),
        _=actor.clone().wait_for_ctrl_c_and_shutdown()=>Ok(()),
    }
}

async fn serve_clients(
    control: UnixListener,
    actor: &ActrRef,
    authority: Arc<Authority>,
    peer: Peer,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(160));
    let mut clients = JoinSet::new();
    loop {
        while clients.try_join_next().is_some() {}
        let guard = permits.clone().acquire_owned().await?;
        let (socket, _) = control.accept().await?;
        if socket.peer_cred()?.uid() != 0 {
            continue;
        }
        let actor = actor.clone();
        let authority = authority.clone();
        let peer = peer.clone();
        clients.spawn(async move {
            let _permit = guard;
            // Errors are intentionally scoped to this connection. Never log
            // credential bytes, ciphertext, prompts or raw attestation data.
            let _ = client(socket, actor, authority, peer).await;
        });
    }
}

fn purpose_audience(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::RuntimeAdmission => "runtime-verifier",
        Purpose::ServeSession => "session-peer",
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn external_channel_rejects_local_rpc_and_identity_substitution() {
        let mut rpc = json!({"op":"rpc","method":"fixture.v1.Example.Two","data":"01"});
        assert_eq!(operation(&rpc, true).unwrap(), "rpc");
        assert!(operation(&rpc, false).is_err());
        assert!(operation(&json!({"op":"front-identity"}), false).is_err());
        assert_eq!(
            operation(&json!({"op":"identity"}), false).unwrap(),
            "identity"
        );
        rpc["caller"] = "untrusted".into();
        assert!(operation(&rpc, true).is_err());
        assert!(
            operation(
                &json!({"op":"prove","context":[],"signature":"","target":"other"}),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn purposes_have_distinct_audiences() {
        assert_eq!(
            purpose_audience(Purpose::RuntimeAdmission),
            "runtime-verifier"
        );
        assert_eq!(purpose_audience(Purpose::ServeSession), "session-peer");
    }
}
